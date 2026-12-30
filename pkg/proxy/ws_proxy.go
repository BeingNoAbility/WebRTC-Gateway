package proxy

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/coder/websocket"

	"webrtc-gateway/pkg/mux"
	"webrtc-gateway/pkg/protocol"
)

type wsRawConnCapture struct {
	mu   sync.Mutex
	conn net.Conn
}

func (c *wsRawConnCapture) set(nc net.Conn) {
	c.mu.Lock()
	c.conn = nc
	c.mu.Unlock()
}

func (c *wsRawConnCapture) forceClose() bool {
	c.mu.Lock()
	nc := c.conn
	c.mu.Unlock()
	if nc != nil {
		_ = nc.SetDeadline(time.Now())
		_ = nc.Close()
		return true
	}
	return false
}

type wsDialCaptureKey struct{}

func withWSRawConnCapture(ctx context.Context, cap *wsRawConnCapture) context.Context {
	return context.WithValue(ctx, wsDialCaptureKey{}, cap)
}

const (
	MaxWSFramePayloadBytes = protocol.MaxWSMessageBytes // 16 MiB
	wsStreamChunkSize      = 16 * 1024                  // O(1) 16 KiB streaming chunk size
	wsDialTimeout          = 15 * time.Second
	wsBackendWriteTimeout  = 30 * time.Second
)

type WSProxyOptions struct {
	Policy             *DestinationPolicy
	InsecureSkipVerify bool
	SNI                string
	ProxyURL           *url.URL
	OnUpstreamError    func() // Optional lock-free hook invoked on upstream dial/upgrade errors
}

// WSProxy bridges P2PMux V8 streaming WebSocket lanes to the Agent's single configured WS backend
// using O(1)-memory 16 KiB streaming WSText/WSBinary/WSClose frames.
type WSProxy struct {
	policy          *DestinationPolicy
	client          *http.Client
	errLogGate      errorLogGate
	onUpstreamError func()
}

func NewWSProxy(opts WSProxyOptions) (*WSProxy, error) {
	if opts.Policy == nil {
		return nil, errors.New("proxy/ws: DestinationPolicy is required")
	}
	// NEVER follow HTTP redirects automatically during WebSocket dial!
	noRedirect := func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}

	targetTLS := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: opts.InsecureSkipVerify, // #nosec G402 -- Fail-Closed default false; explicitly opt-in via -insecure-target for self-signed intranet upstreams
	}
	if sni := opts.Policy.DefaultTLSServerName(opts.SNI); sni != "" {
		targetTLS.ServerName = sni
	}
	baseDial := newTargetDialContext()
	targetTr := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			nc, err := baseDial(ctx, network, addr)
			if err == nil {
				if cap, ok := ctx.Value(wsDialCaptureKey{}).(*wsRawConnCapture); ok && cap != nil {
					cap.set(nc)
				}
			}
			return nc, err
		},
		DisableKeepAlives:   true,
		TLSClientConfig:     targetTLS,
		TLSHandshakeTimeout: defaultTLSHandshakeTimeout,
	}
	if opts.ProxyURL != nil {
		targetTr.Proxy = http.ProxyURL(opts.ProxyURL)
	}

	return &WSProxy{
		policy:          opts.Policy,
		client:          &http.Client{Transport: targetTr, CheckRedirect: noRedirect},
		onUpstreamError: opts.OnUpstreamError,
	}, nil
}

func (wp *WSProxy) HandleStream(
	stream *mux.Stream,
	reqHdr *protocol.RequestHeaders,
	clientIP string,
	jar *ProxyCookieJar,
	capScope *CapabilityScope,
) {
	// Step 1: Resolve destination first, then enforce capability scope against canonical path.
	dest, err := wp.policy.Resolve(reqHdr.Target, true)
	if err != nil {
		wp.writeError(stream, http.StatusForbidden, nil)
		_ = stream.Close()
		return
	}
	if !capScope.AllowsDestination(protocol.StreamKindWS, reqHdr.Method, dest) {
		wp.writeError(stream, http.StatusForbidden, nil)
		_ = stream.Close()
		return
	}

	credentialsOmit := (reqHdr.FetchCtx & protocol.FetchCtxCredentialsOmit) != 0
	upstreamHeaders, subprotocols, rollbackDeltas := wp.prepareWSUpgradeHeaders(
		reqHdr, dest, clientIP, jar, capScope, credentialsOmit,
	)

	conn, setCookies, rawCapture, ok := wp.dialBackendWS(stream, dest, upstreamHeaders, subprotocols, rollbackDeltas)
	if !ok {
		return
	}
	if !wp.sendWSUpgradeResponse(stream, dest, setCookies, conn.Subprotocol(), credentialsOmit, jar, rollbackDeltas) {
		_ = conn.CloseNow()
		stream.Reset(protocol.ErrCodeInternalError)
		return
	}

	bridge := newWSBridge(stream, conn, rawCapture)
	bridge.run()
}

func (wp *WSProxy) prepareWSUpgradeHeaders(
	reqHdr *protocol.RequestHeaders,
	dest *ResolvedDestination,
	clientIP string,
	jar *ProxyCookieJar,
	capScope *CapabilityScope,
	credentialsOmit bool,
) (http.Header, []string, []CookieDelta) {
	var rollbackDeltas []CookieDelta
	if jar != nil && !credentialsOmit && len(reqHdr.CookieMutations) > 0 {
		rollbackDeltas = jar.ApplyClientMutations(wp.policy.CookieURL(dest.URL), cookieEntriesToMutations(reqHdr.CookieMutations))
	}
	readonly := capScope != nil && capScope.Readonly
	upstreamHeaders := wp.policy.SanitizeRequestHeaders(
		reqHdr.Headers, reqHdr.FetchCtx, http.MethodGet, dest, clientIP, jar, true, readonly,
	)
	// Same-origin WS upgrades default to injecting Origin: EffectiveOrigin() when absent
	// (fixes backends like Code-Server / Jupyter / Grafana that require an Origin header on WS upgrades).
	if (reqHdr.FetchCtx&protocol.FetchCtxSameOriginClient) != 0 && upstreamHeaders.Get("Origin") == "" {
		upstreamHeaders.Set("Origin", wp.policy.EffectiveOrigin())
	}

	// Preserve ALL Sec-WebSocket-Protocol values across multiple header lines.
	var subprotocols []string
	for _, protoHdr := range upstreamHeaders.Values("Sec-WebSocket-Protocol") {
		for _, p := range strings.Split(protoHdr, ",") {
			if t := strings.TrimSpace(p); t != "" {
				subprotocols = append(subprotocols, t)
			}
		}
	}
	upstreamHeaders.Del("Sec-WebSocket-Protocol")
	return upstreamHeaders, subprotocols, rollbackDeltas
}

func (wp *WSProxy) dialBackendWS(
	stream *mux.Stream,
	dest *ResolvedDestination,
	upstreamHeaders http.Header,
	subprotocols []string,
	rollbackDeltas []CookieDelta,
) (*websocket.Conn, []string, *wsRawConnCapture, bool) {
	rawCapture := &wsRawConnCapture{}
	dialCtx, dialCancel := context.WithTimeout(withWSRawConnCapture(stream.Context(), rawCapture), wsDialTimeout)
	conn, resp, err := websocket.Dial(dialCtx, dest.URL.String(), &websocket.DialOptions{
		HTTPClient:   wp.client,
		HTTPHeader:   upstreamHeaders,
		Host:         wp.policy.EffectiveHost(),
		Subprotocols: subprotocols,
	})
	dialCancel()
	if resp != nil && resp.Body != nil {
		_ = resp.Body.Close()
	}
	if err != nil {
		status := uint16(http.StatusBadGateway)
		if resp != nil && resp.StatusCode >= 300 && resp.StatusCode <= 599 {
			status = uint16(resp.StatusCode)
		}
		if stream.Context().Err() == nil {
			if wp.onUpstreamError != nil && (resp == nil || resp.StatusCode < 300 || resp.StatusCode >= 500) {
				wp.onUpstreamError()
			}
			logUpstreamFailure(&wp.errLogGate, "WSProxy", wp.policy.TargetHostPort, err)
		}
		wp.writeError(stream, status, rollbackDeltas)
		_ = stream.Close()
		return nil, nil, nil, false
	}
	if !validateWSSubprotocolResponse(subprotocols, resp, conn.Subprotocol()) {
		if wp.onUpstreamError != nil {
			wp.onUpstreamError()
		}
		_ = conn.CloseNow()
		wp.writeError(stream, http.StatusBadGateway, rollbackDeltas)
		_ = stream.Close()
		return nil, nil, nil, false
	}
	conn.SetReadLimit(MaxWSFramePayloadBytes)
	var setCookies []string
	if resp != nil {
		setCookies = resp.Header.Values("Set-Cookie")
	}
	return conn, setCookies, rawCapture, true
}

// validateWSSubprotocolResponse enforces WHATWG WebSockets / Fetch §4.5 & RFC 6455 §4.1
// raw Sec-WebSocket-Protocol response header cardinality and exact token match (coder/websocket
// only inspects Header.Get, so duplicate headers or an empty-then-unsolicited pair would slip through).
func validateWSSubprotocolResponse(requested []string, resp *http.Response, negotiated string) bool {
	var spVals []string
	if resp != nil {
		spVals = resp.Header.Values("Sec-WebSocket-Protocol")
	}
	if len(requested) == 0 {
		return len(spVals) == 0 && negotiated == ""
	}
	matched := false
	for _, sp := range requested {
		if sp == negotiated {
			matched = true
			break
		}
	}
	return len(spVals) == 1 && spVals[0] != "" && negotiated == spVals[0] && matched
}

func (wp *WSProxy) sendWSUpgradeResponse(
	stream *mux.Stream,
	dest *ResolvedDestination,
	setCookies []string,
	negotiatedSubprotocol string,
	credentialsOmit bool,
	jar *ProxyCookieJar,
	rollbackDeltas []CookieDelta,
) bool {
	// Mark long-lived only after 101 Switching Protocols succeeds so failed upgrades never leak slots
	// (Stream kind is already frozen as StreamKindWS by mux upon inbound HEADERS completion).
	stream.SetLongLived(true)

	var respFields []protocol.HeaderField
	var wsDeltas []CookieDelta
	if len(rollbackDeltas) > 0 {
		wsDeltas = append(wsDeltas, rollbackDeltas...)
	}
	if !credentialsOmit && len(setCookies) > 0 && jar != nil {
		wsDeltas = append(wsDeltas, jar.SaveResponseCookies(wp.policy.CookieURL(dest.URL), setCookies)...)
	}
	if negotiatedSubprotocol != "" {
		respFields = append(respFields, protocol.HeaderField{Name: "sec-websocket-protocol", Value: negotiatedSubprotocol})
	}
	respTLV, err := encodeBoundedResponseHeaders(
		http.StatusSwitchingProtocols,
		0,
		respFields,
		prepareResponseCookieEntries(wsDeltas),
	)
	return err == nil && stream.WriteHeaders(respTLV, false) == nil
}

type wsBridge struct {
	stream     *mux.Stream
	conn       *websocket.Conn
	rawCapture *wsRawConnCapture
	pumpCtx    context.Context
	pumpCancel context.CancelFunc

	closeOnce              sync.Once
	wsCloseSentOnce        sync.Once
	wsCloseSent            atomic.Bool
	wsTxMu                 sync.Mutex
	wsPartialMsgSent       bool
	backendClosedClean     atomic.Bool
	backendCloseMu         sync.Mutex
	backendPeerCloseCode   uint16
	backendPeerCloseReason string
	backendHasPeerClose    bool
}

func newWSBridge(stream *mux.Stream, conn *websocket.Conn, rawCapture *wsRawConnCapture) *wsBridge {
	pumpCtx, pumpCancel := context.WithCancel(stream.Context())
	return &wsBridge{
		stream:     stream,
		conn:       conn,
		rawCapture: rawCapture,
		pumpCtx:    pumpCtx,
		pumpCancel: pumpCancel,
	}
}

func (b *wsBridge) run() {
	defer b.pumpCancel()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		defer b.pumpCancel()
		b.pumpBackendToStream()
	}()
	go func() {
		defer wg.Done()
		defer b.pumpCancel()
		b.pumpStreamToBackend()
	}()

	wg.Wait()
	b.closeBackend(websocket.StatusNormalClosure, "")
	if !b.wsCloseSent.Load() && b.stream.Context().Err() == nil {
		b.stream.Reset(protocol.ErrCodeInternalError)
	}
	_ = b.stream.Close()
}

func (b *wsBridge) writeBackendChunk(op uint8, fin bool, payload []byte) error {
	b.wsTxMu.Lock()
	defer b.wsTxMu.Unlock()
	if b.wsCloseSent.Load() {
		return mux.ErrStreamClosed
	}
	if err := b.stream.WriteWSChunk(b.pumpCtx, op, fin, payload); err != nil {
		return err
	}
	b.wsPartialMsgSent = !fin
	return nil
}

func (b *wsBridge) sendWSClose(code uint16, reason string, allowPartial bool) {
	b.wsCloseSentOnce.Do(func() {
		b.wsTxMu.Lock()
		b.wsCloseSent.Store(true)
		partial := b.wsPartialMsgSent
		b.wsTxMu.Unlock()
		if partial && !allowPartial {
			// Never emit a clean WS_CLOSE on top of an unterminated half-message (P1-7).
			b.stream.Reset(protocol.ErrCodeCancel)
			return
		}
		_ = b.stream.WriteWSClose(code, reason)
	})
}

func (b *wsBridge) closeBackend(code websocket.StatusCode, reason string) (bool, uint16, string) {
	b.closeOnce.Do(func() {
		reason = sanitizeUTF8CloseReason(reason, 120)
		// Attempt a strictly bounded 1s RFC 6455 Close handshake BEFORE cancelling pumpCtx:
		// coder/websocket's Reader(pumpCtx) registers context.AfterFunc -> c.close(), so calling
		// pumpCancel() first tears down the TCP socket before conn.Close writes the Close frame (P1-1 / G19).
		// While conn.Close writes the Close frame via writeFrameMu, Goroutine A reads the peer's
		// Close reply and releases readMu. If the backend stalls, the 1s timer cancels pumpCtx
		// and force-closes the raw net.Conn (bypassing coder/websocket's casClosing stall, H-10b).
		done := make(chan error, 1)
		go func() {
			done <- b.conn.Close(code, reason)
		}()
		timer := time.NewTimer(1 * time.Second)
		select {
		case err := <-done:
			timer.Stop()
			b.handleBackendCloseResult(err)
		case <-timer.C:
			b.pumpCancel()
			b.rawCapture.forceClose()
			_ = b.conn.CloseNow()
		}
		b.pumpCancel()
	})
	if !b.backendClosedClean.Load() {
		return false, 0, ""
	}
	b.backendCloseMu.Lock()
	defer b.backendCloseMu.Unlock()
	if b.backendHasPeerClose {
		return true, b.backendPeerCloseCode, b.backendPeerCloseReason
	}
	return true, validPeerWSCloseCode(int(code)), reason
}

func (b *wsBridge) handleBackendCloseResult(err error) {
	if err == nil {
		b.backendClosedClean.Store(true)
		return
	}
	var peerClose websocket.CloseError
	if errors.As(err, &peerClose) {
		// coder/websocket returns a non-nil CloseError whenever the peer's Close reply
		// code differs from our sent code (e.g., client sent empty 1005 and upstream
		// replied 1000, or client sent 3000 and upstream replied 1000). This IS a clean
		// RFC 6455 close handshake; capture the peer's code/reason to report to the browser.
		replyCode := validPeerWSCloseCode(int(peerClose.Code))
		replyReason := peerClose.Reason
		if replyCode == uint16(websocket.StatusNoStatusRcvd) {
			replyReason = ""
		}
		b.backendCloseMu.Lock()
		b.backendPeerCloseCode = replyCode
		b.backendPeerCloseReason = replyReason
		b.backendHasPeerClose = true
		b.backendCloseMu.Unlock()
		b.backendClosedClean.Store(true)
		return
	}
	b.pumpCancel()
	b.rawCapture.forceClose()
	_ = b.conn.CloseNow()
}

func (b *wsBridge) handleBackendReadErr(err error) {
	// Check peer-initiated RFC 6455 Close frames FIRST so an upstream `close(1009, customReason)`
	// preserves its exact reason text instead of being mistaken for our local 16 MiB read limit.
	var closeErr websocket.CloseError
	if errors.As(err, &closeErr) {
		peerCode := validPeerWSCloseCode(int(closeErr.Code))
		peerReason := closeErr.Reason
		if peerCode == uint16(websocket.StatusNoStatusRcvd) {
			peerReason = ""
		}
		b.sendWSClose(peerCode, peerReason, false)
		return
	}
	if isWSMessageTooBigErr(err) {
		// Emit WS_CLOSE(1009) immediately even when streaming chunks already went out
		// (browser WSStream.onInboundWSClose cleanly drops the partial assembly).
		b.sendWSClose(uint16(websocket.StatusMessageTooBig), "frame exceeds 16 MiB", true)
		b.closeBackend(websocket.StatusMessageTooBig, "frame exceeds 16 MiB")
	}
}

func (b *wsBridge) rejectOversizedBackendMessage(reader io.Reader) {
	// Emit WS_CLOSE(1009) to the browser immediately, then trigger coder/websocket's
	// limitReader (lr.n == 0) so the backend receives Close(1009) and releases readMu
	// synchronously without waiting 1s in closeBackend.
	b.sendWSClose(uint16(websocket.StatusMessageTooBig), "frame exceeds 16 MiB", true)
	var extra [1]byte
	_, _ = reader.Read(extra[:])
	b.closeBackend(websocket.StatusMessageTooBig, "frame exceeds 16 MiB")
}

// pumpBackendToStream streams backend WS messages to P2PMux V8 with O(1)-memory 16 KiB chunks
// and 1-chunk lookahead so FlagMsgFin is exact without emitting 0-byte non-final continuations.
func (b *wsBridge) pumpBackendToStream() {
	bufA := make([]byte, wsStreamChunkSize)
	bufB := make([]byte, wsStreamChunkSize)

	for {
		msgType, reader, rerr := b.conn.Reader(b.pumpCtx)
		if rerr != nil {
			b.handleBackendReadErr(rerr)
			return
		}
		if !b.forwardBackendMessage(msgType, reader, bufA, bufB) {
			return
		}
	}
}

func (b *wsBridge) forwardBackendMessage(
	msgType websocket.MessageType,
	reader io.Reader,
	bufA, bufB []byte,
) bool {
	curOp := protocol.TypeWSText
	if msgType != websocket.MessageText {
		curOp = protocol.TypeWSBinary
	}

	curBuf, nextBuf := bufA, bufB
	nCur, errCur := readChunkNonEmptyOrEOF(reader, curBuf)
	if errCur != nil && !errors.Is(errCur, io.EOF) {
		b.handleBackendReadErr(errCur)
		return false
	}
	totalBytes := nCur
	if totalBytes > MaxWSFramePayloadBytes {
		b.rejectOversizedBackendMessage(reader)
		return false
	}
	// Empty 0-byte WS message (e.g. `ws.send("")`) -> single final frame.
	if nCur == 0 && errors.Is(errCur, io.EOF) {
		return b.writeBackendChunk(curOp, true, nil) == nil
	}

	for {
		if errors.Is(errCur, io.EOF) {
			return b.writeBackendChunk(curOp, true, curBuf[:nCur]) == nil
		}
		// Peek next chunk to determine exact FlagMsgFin without ever emitting 0B non-final WS_CONT.
		nNext, errNext := readChunkNonEmptyOrEOF(reader, nextBuf)
		if errNext != nil && !errors.Is(errNext, io.EOF) {
			b.handleBackendReadErr(errNext)
			return false
		}
		if nNext == 0 && errors.Is(errNext, io.EOF) {
			return b.writeBackendChunk(curOp, true, curBuf[:nCur]) == nil
		}
		totalBytes += nNext
		if totalBytes > MaxWSFramePayloadBytes {
			b.rejectOversizedBackendMessage(reader)
			return false
		}
		if b.writeBackendChunk(curOp, false, curBuf[:nCur]) != nil {
			return false
		}
		curBuf, nextBuf = nextBuf, curBuf
		nCur, errCur = nNext, errNext
	}
}

func withWSWriteDeadline(cancel context.CancelFunc, fn func() error) error {
	t := time.AfterFunc(wsBackendWriteTimeout, cancel)
	err := fn()
	t.Stop()
	return err
}

type wsOutboundWriter struct {
	bridge    *wsBridge
	curWriter io.WriteCloser
	curCancel context.CancelFunc
	curBytes  int
}

func (w *wsOutboundWriter) abort() {
	if w.curCancel != nil {
		w.curCancel()
		w.curCancel = nil
	}
	// H-10a: NEVER call curWriter.Close() on abort — coder/websocket can acquire the write lock
	// on a cancelled context and flush a truncated FIN=1 frame to the backend! Force-close raw socket instead.
	if w.curWriter != nil {
		w.curWriter = nil
		if !w.bridge.rawCapture.forceClose() {
			_ = w.bridge.conn.CloseNow()
		}
	}
	w.curBytes = 0
}

func (w *wsOutboundWriter) handleClientClose(payload []byte) {
	if w.curWriter != nil {
		w.abort()
	}
	code, reason, derr := protocol.DecodeWSClosePayload(payload)
	if derr != nil {
		code = uint16(websocket.StatusNormalClosure)
		reason = ""
	}
	validCode := validPeerWSCloseCode(int(code))
	if validCode == uint16(websocket.StatusNoStatusRcvd) {
		reason = ""
	}
	if clean, replyCode, replyReason := w.bridge.closeBackend(websocket.StatusCode(validCode), reason); clean {
		// Echo RFC 6455 peer Close ack back to browser so CloseEvent.wasClean === true immediately!
		w.bridge.sendWSClose(replyCode, replyReason, false)
	}
}

func (w *wsOutboundWriter) writeSingleChunk(wsType websocket.MessageType, payload []byte) bool {
	if len(payload) > MaxWSFramePayloadBytes {
		w.bridge.closeBackend(websocket.StatusMessageTooBig, "client frame exceeds 16 MiB")
		w.bridge.pumpCancel()
		w.bridge.sendWSClose(uint16(websocket.StatusMessageTooBig), "client frame exceeds 16 MiB", true)
		return false
	}
	wctx, wcancel := context.WithCancel(w.bridge.pumpCtx)
	var writeTimedOut atomic.Bool
	werr := withWSWriteDeadline(func() {
		writeTimedOut.Store(true)
		wcancel()
	}, func() error {
		return w.bridge.conn.Write(wctx, wsType, payload)
	})
	wcancel()
	if werr != nil {
		if writeTimedOut.Load() && !w.bridge.rawCapture.forceClose() {
			_ = w.bridge.conn.CloseNow()
		}
		return false
	}
	return true
}

func (w *wsOutboundWriter) openStreamingWriter(wsType websocket.MessageType) bool {
	wctx, wcancel := context.WithCancel(w.bridge.pumpCtx)
	var writer io.WriteCloser
	werr := withWSWriteDeadline(wcancel, func() error {
		var err error
		writer, err = w.bridge.conn.Writer(wctx, wsType)
		return err
	})
	if werr != nil {
		wcancel()
		return false
	}
	w.curWriter = writer
	w.curCancel = wcancel
	w.curBytes = 0
	return true
}

func (w *wsOutboundWriter) handleDataChunk(op uint8, fin bool, payload []byte) bool {
	if op != protocol.TypeWSText && op != protocol.TypeWSBinary {
		w.bridge.closeBackend(websocket.StatusUnsupportedData, "unknown ws opcode")
		w.bridge.sendWSClose(uint16(websocket.StatusUnsupportedData), "unknown ws opcode", false)
		return false
	}

	if w.curWriter == nil {
		wsType := websocket.MessageBinary
		if op == protocol.TypeWSText {
			wsType = websocket.MessageText
		}
		// Fast path for complete single-chunk messages (<= 32 KiB): emit a single
		// unfragmented RFC 6455 FIN=1 frame via conn.Write instead of FIN=0 + empty FIN=1.
		if fin {
			return w.writeSingleChunk(wsType, payload)
		}
		if !w.openStreamingWriter(wsType) {
			return false
		}
	}

	w.curBytes += len(payload)
	if w.curBytes > MaxWSFramePayloadBytes {
		w.abort()
		w.bridge.pumpCancel()
		w.bridge.closeBackend(websocket.StatusMessageTooBig, "client frame exceeds 16 MiB")
		w.bridge.sendWSClose(uint16(websocket.StatusMessageTooBig), "client frame exceeds 16 MiB", true)
		return false
	}
	if len(payload) > 0 {
		werr := withWSWriteDeadline(w.curCancel, func() error {
			_, err := w.curWriter.Write(payload)
			return err
		})
		if werr != nil {
			w.abort()
			return false
		}
	}
	// ONLY call writer.Close() when chunk.Fin (FlagMsgFin) is explicitly set!
	if fin {
		clErr := withWSWriteDeadline(w.curCancel, func() error {
			return w.curWriter.Close()
		})
		w.curCancel()
		w.curWriter = nil
		w.curCancel = nil
		w.curBytes = 0
		if clErr != nil {
			return false
		}
	}
	return true
}

// pumpStreamToBackend streams P2PMux V8 chunks to the backend WS, committing writer.Close
// ONLY on FlagMsgFin and enforcing per-chunk progress deadlines.
func (b *wsBridge) pumpStreamToBackend() {
	out := &wsOutboundWriter{bridge: b}
	defer out.abort()

	for {
		readCtx := b.pumpCtx
		var readCancel context.CancelFunc
		if out.curWriter != nil {
			readCtx, readCancel = context.WithTimeout(b.pumpCtx, wsBackendWriteTimeout)
		}
		chunk, rerr := b.stream.ReadWSChunk(readCtx)
		if readCancel != nil {
			readCancel()
		}
		if rerr != nil {
			return
		}
		if chunk.Op == protocol.TypeWSClose {
			out.handleClientClose(chunk.Payload)
			return
		}
		if !out.handleDataChunk(chunk.Op, chunk.Fin, chunk.Payload) {
			return
		}
	}
}

func readChunkNonEmptyOrEOF(r io.Reader, buf []byte) (int, error) {
	for {
		n, err := r.Read(buf)
		if n > 0 || err != nil {
			return n, err
		}
	}
}

func isWSMessageTooBigErr(err error) bool {
	if err == nil {
		return false
	}
	var closeErr websocket.CloseError
	if errors.As(err, &closeErr) {
		return false
	}
	if errors.Is(err, websocket.ErrMessageTooBig) {
		return true
	}
	return strings.Contains(strings.ToLower(err.Error()), "read limited")
}

func (wp *WSProxy) writeError(stream *mux.Stream, status uint16, deltas []CookieDelta) {
	respTLV, err := encodeBoundedResponseHeaders(
		status,
		0,
		[]protocol.HeaderField{{Name: "cache-control", Value: "no-store"}},
		prepareResponseCookieEntries(deltas),
	)
	if err == nil {
		_ = stream.WriteHeaders(respTLV, true)
	} else {
		stream.Reset(protocol.ErrCodeInternalError)
	}
}

// validPeerWSCloseCode preserves all wire-valid RFC 6455 close codes PLUS 1005 (StatusNoStatusRcvd)
// when an upstream sends a valid 0-byte empty Close frame so the browser CloseEvent sees code 1005.
func validPeerWSCloseCode(code int) uint16 {
	if code == int(websocket.StatusNoStatusRcvd) {
		return uint16(websocket.StatusNoStatusRcvd)
	}
	return validWSCloseCode(code)
}

// validWSCloseCode preserves ALL RFC 6455 §7.4.1 wire-valid status codes (1000..1003, 1007..1014,
// 3000..4999) while strictly blocking wire-forbidden pseudo-codes (1004, 1005, 1006, 1015).
func validWSCloseCode(code int) uint16 {
	if code < 1000 || code > 4999 {
		return uint16(websocket.StatusNormalClosure)
	}
	if code <= 1003 || (code >= 1007 && code <= 1014) || code >= 3000 {
		return uint16(code)
	}
	return uint16(websocket.StatusNormalClosure)
}

func sanitizeUTF8CloseReason(s string, maxBytes int) string {
	if !utf8.ValidString(s) {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	for maxBytes > 0 && !utf8.RuneStart(s[maxBytes]) {
		maxBytes--
	}
	return s[:maxBytes]
}
