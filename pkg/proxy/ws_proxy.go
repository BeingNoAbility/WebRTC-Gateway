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
		return
	}
	// WHATWG WebSockets / Fetch §4.5 & RFC 6455 §4.1: validate raw Sec-WebSocket-Protocol
	// response header cardinality and exact token match (coder/websocket only inspects Header.Get,
	// so duplicate headers or an empty-then-unsolicited pair would otherwise slip through).
	var spVals []string
	if resp != nil {
		spVals = resp.Header.Values("Sec-WebSocket-Protocol")
	}
	if len(subprotocols) == 0 {
		if len(spVals) > 0 || conn.Subprotocol() != "" {
			if wp.onUpstreamError != nil {
				wp.onUpstreamError()
			}
			_ = conn.CloseNow()
			wp.writeError(stream, http.StatusBadGateway, rollbackDeltas)
			_ = stream.Close()
			return
		}
	} else {
		negotiated := conn.Subprotocol()
		matched := false
		for _, sp := range subprotocols {
			if sp == negotiated {
				matched = true
				break
			}
		}
		if len(spVals) != 1 || spVals[0] == "" || negotiated != spVals[0] || !matched {
			if wp.onUpstreamError != nil {
				wp.onUpstreamError()
			}
			_ = conn.CloseNow()
			wp.writeError(stream, http.StatusBadGateway, rollbackDeltas)
			_ = stream.Close()
			return
		}
	}
	conn.SetReadLimit(MaxWSFramePayloadBytes)

	// Mark long-lived only after 101 Switching Protocols succeeds so failed upgrades never leak slots
	// (Stream kind is already frozen as StreamKindWS by mux upon inbound HEADERS completion).
	stream.SetLongLived(true)

	var respFields []protocol.HeaderField
	var wsDeltas []CookieDelta
	if len(rollbackDeltas) > 0 {
		wsDeltas = append(wsDeltas, rollbackDeltas...)
	}
	if resp != nil && !credentialsOmit {
		if setCookies := resp.Header.Values("Set-Cookie"); len(setCookies) > 0 && jar != nil {
			wsDeltas = append(wsDeltas, jar.SaveResponseCookies(wp.policy.CookieURL(dest.URL), setCookies)...)
		}
	}
	if sp := conn.Subprotocol(); sp != "" {
		respFields = append(respFields, protocol.HeaderField{Name: "sec-websocket-protocol", Value: sp})
	}
	respTLV, err := encodeBoundedResponseHeaders(
		http.StatusSwitchingProtocols,
		0,
		respFields,
		prepareResponseCookieEntries(wsDeltas),
	)
	if err != nil || stream.WriteHeaders(respTLV, false) != nil {
		_ = conn.CloseNow()
		stream.Reset(protocol.ErrCodeInternalError)
		return
	}

	pumpCtx, pumpCancel := context.WithCancel(stream.Context())
	defer pumpCancel()

	var closeOnce sync.Once
	var wsCloseSentOnce sync.Once
	var wsCloseSent atomic.Bool
	var wsTxMu sync.Mutex
	var wsPartialMsgSent bool
	writeBackendChunk := func(op uint8, fin bool, payload []byte) error {
		wsTxMu.Lock()
		defer wsTxMu.Unlock()
		if wsCloseSent.Load() {
			return mux.ErrStreamClosed
		}
		if err := stream.WriteWSChunk(pumpCtx, op, fin, payload); err != nil {
			return err
		}
		wsPartialMsgSent = !fin
		return nil
	}
	sendWSClose := func(code uint16, reason string, allowPartial bool) {
		wsCloseSentOnce.Do(func() {
			wsTxMu.Lock()
			wsCloseSent.Store(true)
			partial := wsPartialMsgSent
			wsTxMu.Unlock()
			if partial && !allowPartial {
				// Never emit a clean WS_CLOSE on top of an unterminated half-message (P1-7).
				stream.Reset(protocol.ErrCodeCancel)
				return
			}
			_ = stream.WriteWSClose(code, reason)
		})
	}
	var backendClosedClean atomic.Bool
	var backendCloseMu sync.Mutex
	var backendPeerCloseCode uint16
	var backendPeerCloseReason string
	var backendHasPeerClose bool
	closeBackend := func(code websocket.StatusCode, reason string) (bool, uint16, string) {
		closeOnce.Do(func() {
			reason = sanitizeUTF8CloseReason(reason, 120)
			// Attempt a strictly bounded 1s RFC 6455 Close handshake BEFORE cancelling pumpCtx:
			// coder/websocket's Reader(pumpCtx) registers context.AfterFunc -> c.close(), so calling
			// pumpCancel() first tears down the TCP socket before conn.Close writes the Close frame (P1-1 / G19).
			// While conn.Close writes the Close frame via writeFrameMu, Goroutine A reads the peer's
			// Close reply and releases readMu. If the backend stalls, the 1s timer cancels pumpCtx
			// and force-closes the raw net.Conn (bypassing coder/websocket's casClosing stall, H-10b).
			done := make(chan error, 1)
			go func() {
				done <- conn.Close(code, reason)
			}()
			timer := time.NewTimer(1 * time.Second)
			select {
			case err := <-done:
				timer.Stop()
				var peerClose websocket.CloseError
				if err == nil {
					backendClosedClean.Store(true)
				} else if errors.As(err, &peerClose) {
					// coder/websocket returns a non-nil CloseError whenever the peer's Close reply
					// code differs from our sent code (e.g., client sent empty 1005 and upstream
					// replied 1000, or client sent 3000 and upstream replied 1000). This IS a clean
					// RFC 6455 close handshake; capture the peer's code/reason to report to the browser.
					replyCode := validPeerWSCloseCode(int(peerClose.Code))
					replyReason := peerClose.Reason
					if replyCode == uint16(websocket.StatusNoStatusRcvd) {
						replyReason = ""
					}
					backendCloseMu.Lock()
					backendPeerCloseCode = replyCode
					backendPeerCloseReason = replyReason
					backendHasPeerClose = true
					backendCloseMu.Unlock()
					backendClosedClean.Store(true)
				} else {
					pumpCancel()
					rawCapture.forceClose()
					_ = conn.CloseNow()
				}
			case <-timer.C:
				pumpCancel()
				rawCapture.forceClose()
				_ = conn.CloseNow()
			}
			pumpCancel()
		})
		if !backendClosedClean.Load() {
			return false, 0, ""
		}
		backendCloseMu.Lock()
		defer backendCloseMu.Unlock()
		if backendHasPeerClose {
			return true, backendPeerCloseCode, backendPeerCloseReason
		}
		return true, validPeerWSCloseCode(int(code)), reason
	}

	var wg sync.WaitGroup
	wg.Add(2)

	// Goroutine A: Backend WS -> Pooled P2PMux V8 stream (true O(1)-memory 16 KiB streaming with 1-chunk lookahead!).
	go func() {
		defer wg.Done()
		defer pumpCancel()
		bufA := make([]byte, wsStreamChunkSize)
		bufB := make([]byte, wsStreamChunkSize)

		handleBackendReadErr := func(err error) {
			// Check peer-initiated RFC 6455 Close frames FIRST so an upstream `close(1009, customReason)`
			// preserves its exact reason text instead of being mistaken for our local 16 MiB read limit.
			var closeErr websocket.CloseError
			if errors.As(err, &closeErr) {
				peerCode := validPeerWSCloseCode(int(closeErr.Code))
				peerReason := closeErr.Reason
				if peerCode == uint16(websocket.StatusNoStatusRcvd) {
					peerReason = ""
				}
				sendWSClose(peerCode, peerReason, false)
				return
			}
			if isWSMessageTooBigErr(err) {
				// Emit WS_CLOSE(1009) immediately even when streaming chunks already went out
				// (browser WSStream.onInboundWSClose cleanly drops the partial assembly).
				sendWSClose(uint16(websocket.StatusMessageTooBig), "frame exceeds 16 MiB", true)
				closeBackend(websocket.StatusMessageTooBig, "frame exceeds 16 MiB")
			}
		}

		for {
			msgType, reader, rerr := conn.Reader(pumpCtx)
			if rerr != nil {
				handleBackendReadErr(rerr)
				return
			}

			firstOp := protocol.TypeWSText
			if msgType != websocket.MessageText {
				firstOp = protocol.TypeWSBinary
			}

			curOp := firstOp
			curBuf, nextBuf := bufA, bufB
			totalBytes := 0

			nCur, errCur := readChunkNonEmptyOrEOF(reader, curBuf)
			if errCur != nil && errCur != io.EOF {
				handleBackendReadErr(errCur)
				return
			}
			totalBytes += nCur
			if totalBytes > MaxWSFramePayloadBytes {
				sendWSClose(uint16(websocket.StatusMessageTooBig), "frame exceeds 16 MiB", true)
				var extra [1]byte
				_, _ = reader.Read(extra[:])
				closeBackend(websocket.StatusMessageTooBig, "frame exceeds 16 MiB")
				return
			}
			// Empty 0-byte WS message (e.g. `ws.send("")`) -> single final frame.
			if nCur == 0 && errCur == io.EOF {
				if werr := writeBackendChunk(firstOp, true, nil); werr != nil {
					return
				}
				continue
			}

			for {
				if errCur == io.EOF {
					if werr := writeBackendChunk(curOp, true, curBuf[:nCur]); werr != nil {
						return
					}
					break
				}
				// Peek next chunk to determine exact FlagMsgFin without ever emitting 0B non-final WS_CONT.
				nNext, errNext := readChunkNonEmptyOrEOF(reader, nextBuf)
				if errNext != nil && errNext != io.EOF {
					handleBackendReadErr(errNext)
					return
				}
				if nNext == 0 && errNext == io.EOF {
					if werr := writeBackendChunk(curOp, true, curBuf[:nCur]); werr != nil {
						return
					}
					break
				}
				totalBytes += nNext
				if totalBytes > MaxWSFramePayloadBytes {
					// Emit WS_CLOSE(1009) to the browser immediately, then trigger coder/websocket's
					// limitReader (lr.n == 0) so the backend receives Close(1009) and releases readMu
					// synchronously without waiting 1s in closeBackend.
					sendWSClose(uint16(websocket.StatusMessageTooBig), "frame exceeds 16 MiB", true)
					var extra [1]byte
					_, _ = reader.Read(extra[:])
					closeBackend(websocket.StatusMessageTooBig, "frame exceeds 16 MiB")
					return
				}
				if werr := writeBackendChunk(curOp, false, curBuf[:nCur]); werr != nil {
					return
				}
				curBuf, nextBuf = nextBuf, curBuf
				nCur, errCur = nNext, errNext
			}
		}
	}()

	// Goroutine B: Pooled P2PMux V8 stream -> Backend WS (commits writer.Close ONLY on FlagMsgFin!).
	// Enforces per-chunk progress deadlines instead of one fixed timeout across an entire 16 MiB message.
	go func() {
		defer wg.Done()
		defer pumpCancel()
		var curWriter io.WriteCloser
		var curCancel context.CancelFunc
		var curBytes int
		abortWriter := func() {
			if curCancel != nil {
				curCancel()
				curCancel = nil
			}
			// H-10a: NEVER call curWriter.Close() on abort — coder/websocket can acquire the write lock
			// on a cancelled context and flush a truncated FIN=1 frame to the backend! Force-close raw socket instead.
			if curWriter != nil {
				curWriter = nil
				if !rawCapture.forceClose() {
					_ = conn.CloseNow()
				}
			}
			curBytes = 0
		}
		defer abortWriter()

		withWriteDeadline := func(cancel context.CancelFunc, fn func() error) error {
			t := time.AfterFunc(wsBackendWriteTimeout, cancel)
			err := fn()
			t.Stop()
			return err
		}

		for {
			readCtx := pumpCtx
			var readCancel context.CancelFunc
			if curWriter != nil {
				readCtx, readCancel = context.WithTimeout(pumpCtx, wsBackendWriteTimeout)
			}
			chunk, rerr := stream.ReadWSChunk(readCtx)
			if readCancel != nil {
				readCancel()
			}
			if rerr != nil {
				return
			}
			if chunk.Op == protocol.TypeWSClose {
				if curWriter != nil {
					abortWriter()
				}
				code, reason, derr := protocol.DecodeWSClosePayload(chunk.Payload)
				if derr != nil {
					code = uint16(websocket.StatusNormalClosure)
					reason = ""
				}
				validCode := validPeerWSCloseCode(int(code))
				if validCode == uint16(websocket.StatusNoStatusRcvd) {
					reason = ""
				}
				if clean, replyCode, replyReason := closeBackend(websocket.StatusCode(validCode), reason); clean {
					// Echo RFC 6455 peer Close ack back to browser so CloseEvent.wasClean === true immediately!
					sendWSClose(replyCode, replyReason, false)
				}
				return
			}

			if chunk.Op == protocol.TypeWSText || chunk.Op == protocol.TypeWSBinary {
				if curWriter == nil {
					wsType := websocket.MessageBinary
					if chunk.Op == protocol.TypeWSText {
						wsType = websocket.MessageText
					}
					// Fast path for complete single-chunk messages (<= 32 KiB): emit a single
					// unfragmented RFC 6455 FIN=1 frame via conn.Write instead of FIN=0 + empty FIN=1.
					if chunk.Fin {
						if len(chunk.Payload) > MaxWSFramePayloadBytes {
							closeBackend(websocket.StatusMessageTooBig, "client frame exceeds 16 MiB")
							pumpCancel()
							sendWSClose(uint16(websocket.StatusMessageTooBig), "client frame exceeds 16 MiB", true)
							return
						}
						wctx, wcancel := context.WithCancel(pumpCtx)
						var writeTimedOut atomic.Bool
						werr := withWriteDeadline(func() {
							writeTimedOut.Store(true)
							wcancel()
						}, func() error {
							return conn.Write(wctx, wsType, chunk.Payload)
						})
						wcancel()
						if werr != nil {
							if writeTimedOut.Load() {
								if !rawCapture.forceClose() {
									_ = conn.CloseNow()
								}
							}
							return
						}
						continue
					}
					wctx, wcancel := context.WithCancel(pumpCtx)
					var w io.WriteCloser
					werr := withWriteDeadline(wcancel, func() error {
						var err error
						w, err = conn.Writer(wctx, wsType)
						return err
					})
					if werr != nil {
						wcancel()
						return
					}
					curWriter = w
					curCancel = wcancel
					curBytes = 0
				}
			} else {
				closeBackend(websocket.StatusUnsupportedData, "unknown ws opcode")
				sendWSClose(uint16(websocket.StatusUnsupportedData), "unknown ws opcode", false)
				return
			}

			curBytes += len(chunk.Payload)
			if curBytes > MaxWSFramePayloadBytes {
				abortWriter()
				pumpCancel()
				closeBackend(websocket.StatusMessageTooBig, "client frame exceeds 16 MiB")
				sendWSClose(uint16(websocket.StatusMessageTooBig), "client frame exceeds 16 MiB", true)
				return
			}
			if len(chunk.Payload) > 0 {
				werr := withWriteDeadline(curCancel, func() error {
					_, err := curWriter.Write(chunk.Payload)
					return err
				})
				if werr != nil {
					abortWriter()
					return
				}
			}
			// ONLY call writer.Close() when chunk.Fin (FlagMsgFin) is explicitly set!
			if chunk.Fin {
				clErr := withWriteDeadline(curCancel, func() error {
					return curWriter.Close()
				})
				curCancel()
				curWriter = nil
				curCancel = nil
				curBytes = 0
				if clErr != nil {
					return
				}
			}
		}
	}()

	wg.Wait()
	closeBackend(websocket.StatusNormalClosure, "")
	if !wsCloseSent.Load() && stream.Context().Err() == nil {
		stream.Reset(protocol.ErrCodeInternalError)
	}
	_ = stream.Close()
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
