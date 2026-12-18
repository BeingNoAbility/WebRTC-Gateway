package proxy

import (
	"bytes"
	"context"
	"crypto/sha1" // #nosec G505 -- RFC 6455 Sec-WebSocket-Accept handshake test fixture
	"encoding/base64"
	"encoding/binary"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"

	"webrtc-gateway/pkg/mux"
	"webrtc-gateway/pkg/protocol"
)

func TestProxyV7_WSProxy_NoDeadlockAndBlocks302Escape(t *testing.T) {
	// 302 redirect on /public/redir must not follow into /admin/ws.
	var hitAdminWS atomic.Bool
	wsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/public/redir" {
			http.Redirect(w, r, "/admin/ws", http.StatusFound)
			return
		}
		if r.URL.Path == "/admin/ws" {
			hitAdminWS.Store(true)
			c, err := websocket.Accept(w, r, nil)
			if err == nil {
				_ = c.Close(websocket.StatusNormalClosure, "pwned")
			}
			return
		}
		if r.Header.Get("X-Forwarded-Host") != "" {
			t.Errorf("X-Forwarded-Host not stripped")
		}
		c, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		time.Sleep(50 * time.Millisecond)
		_ = c.Close(websocket.StatusNormalClosure, "bye")
	}))
	defer wsSrv.Close()

	pol, _ := NewDestinationPolicy(wsSrv.URL, "")
	wsp, _ := NewWSProxy(WSProxyOptions{Policy: pol})

	// Test 1: 302 redirect must return 302 and never touch /admin/ws.
	cm, sm := newTestMuxPair(t)

	doneRedir := make(chan struct{})
	go func() {
		defer close(doneRedir)
		st, err := sm.AcceptStream(context.Background())
		if err != nil {
			return
		}
		reqHdr, _ := protocol.DecodeRequestHeaders(st.HeadersRaw())
		wsp.HandleStream(st, reqHdr, "198.51.100.1", NewProxyCookieJar(), &CapabilityScope{PathPrefix: "/public"})
	}()

	reqTLV, _ := protocol.EncodeRequestHeaders(&protocol.RequestHeaders{
		Kind: protocol.StreamKindWS, Method: "GET", Target: "/public/redir",
	})
	cs, err := cm.OpenStream(reqTLV, true)
	if err != nil {
		t.Fatal(err)
	}
	defer cs.Close()

	respBytes, err := cs.ReadResponseHeaders(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	resp, _ := protocol.DecodeResponseHeaders(respBytes)
	if resp.Status != http.StatusFound || hitAdminWS.Load() {
		t.Fatalf("WSProxy followed 302 redirect: status=%d hitAdminWS=%v", resp.Status, hitAdminWS.Load())
	}
	<-doneRedir

	// Test 2: Partial WS frame + backend close exits promptly without deadlock.
	doneClose := make(chan struct{})
	go func() {
		defer close(doneClose)
		st, err := sm.AcceptStream(context.Background())
		if err != nil {
			return
		}
		reqHdr, _ := protocol.DecodeRequestHeaders(st.HeadersRaw())
		wsp.HandleStream(st, reqHdr, "198.51.100.1", NewProxyCookieJar(), nil)
	}()

	reqTLV2, _ := protocol.EncodeRequestHeaders(&protocol.RequestHeaders{
		Kind: protocol.StreamKindWS, Method: "GET", Target: "/ws",
		Headers: []protocol.HeaderField{{Name: "x-forwarded-host", Value: "evil.example.com"}},
	})
	cs2, err := cm.OpenStream(reqTLV2, true)
	if err != nil {
		t.Fatal(err)
	}
	defer cs2.Close()

	rb2, err := cs2.ReadResponseHeaders(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	resp2, _ := protocol.DecodeResponseHeaders(rb2)
	if resp2.Status != http.StatusSwitchingProtocols {
		t.Fatalf("expected 101, got %d", resp2.Status)
	}
	select {
	case <-doneClose:
	case <-time.After(3 * time.Second):
		t.Fatal("WSProxy hung after backend close")
	}
}

func TestWSProxyStreamingCloseCodesAndDefaultOrigin(t *testing.T) {
	// Verify validWSCloseCode preserves RFC 6455 wire-valid codes and blocks wire-forbidden codes.
	for _, valid := range []int{1000, 1001, 1002, 1003, 1007, 1008, 1009, 1010, 1011, 1012, 1013, 1014, 3000, 4999} {
		if got := validWSCloseCode(valid); int(got) != valid {
			t.Fatalf("RFC 6455 valid close code %d was altered to %d", valid, got)
		}
	}
	for _, forbidden := range []int{-1, 999, 1004, 1005, 1006, 1015, 2999, 5000, 70000} {
		if got := validWSCloseCode(forbidden); got != uint16(websocket.StatusNormalClosure) {
			t.Fatalf("RFC 6455 wire-forbidden close code %d leaked as %d", forbidden, got)
		}
	}

	var gotOrigin string
	wsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotOrigin = r.Header.Get("Origin")
		c, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer c.CloseNow()
		if r.URL.Path == "/close1008" {
			_ = c.Close(websocket.StatusPolicyViolation, "policy-denied")
			return
		}
		// Stream a 96 KiB binary message back to test 16 KiB multi-chunk O(1) streaming.
		payload := bytes.Repeat([]byte{0xde, 0xad, 0xbe, 0xef}, 24*1024)
		_ = c.Write(r.Context(), websocket.MessageBinary, payload)
		_ = c.Close(websocket.StatusNormalClosure, "ok")
	}))
	defer wsSrv.Close()

	pol, _ := NewDestinationPolicy(wsSrv.URL, "")
	wsp, _ := NewWSProxy(WSProxyOptions{Policy: pol})

	openWS := func(target string) (uint16, []byte, uint16, string) {
		cm, sm := newTestMuxPair(t)

		done := make(chan struct{})
		go func() {
			defer close(done)
			st, err := sm.AcceptStream(context.Background())
			if err != nil {
				return
			}
			rh, _ := protocol.DecodeRequestHeaders(st.HeadersRaw())
			wsp.HandleStream(st, rh, "198.51.100.5", NewProxyCookieJar(), nil)
		}()

		// Intentionally omit Origin header; WSProxy must inject EffectiveOrigin for SameOriginClient.
		reqTLV, _ := protocol.EncodeRequestHeaders(&protocol.RequestHeaders{
			Kind: protocol.StreamKindWS, FetchCtx: protocol.FetchCtxSameOriginClient, Method: "GET", Target: target,
		})
		cs, err := cm.OpenStream(reqTLV, true)
		if err != nil {
			t.Fatal(err)
		}
		defer cs.Close()

		rb, err := cs.ReadResponseHeaders(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		rh, _ := protocol.DecodeResponseHeaders(rb)

		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		var buf bytes.Buffer
		var closeCode uint16
		var closeReason string
		for {
			ch, rerr := cs.ReadWSChunk(ctx)
			if rerr != nil {
				break
			}
			if ch.Op == protocol.TypeWSClose {
				closeCode, closeReason, _ = protocol.DecodeWSClosePayload(ch.Payload)
				break
			}
			buf.Write(ch.Payload)
		}
		<-done
		return rh.Status, buf.Bytes(), closeCode, closeReason
	}

	st1, _, cc1, cr1 := openWS("/close1008")
	if st1 != 101 || cc1 != 1008 || cr1 != "policy-denied" {
		t.Fatalf("expected 1008 policy-denied close passthrough, got status=%d code=%d reason=%q", st1, cc1, cr1)
	}
	if gotOrigin != pol.EffectiveOrigin() {
		t.Fatalf("expected default WS Origin %q, got %q", pol.EffectiveOrigin(), gotOrigin)
	}

	st2, data2, cc2, _ := openWS("/stream96k")
	want := bytes.Repeat([]byte{0xde, 0xad, 0xbe, 0xef}, 24*1024)
	if st2 != 101 || cc2 != 1000 || !bytes.Equal(data2, want) {
		t.Fatalf("streaming 96 KiB WS mismatch: status=%d code=%d len=%d", st2, cc2, len(data2))
	}
}

func TestRegression_P1_WSProxyAbruptBackendCloseNeverEmitsTypeDataFin(t *testing.T) {
	wsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		// Abruptly close TCP without sending RFC 6455 close frame!
		_ = c.CloseNow()
	}))
	defer wsSrv.Close()

	pol, _ := NewDestinationPolicy(wsSrv.URL, "")
	wsp, _ := NewWSProxy(WSProxyOptions{Policy: pol})
	cm, sm := newTestMuxPair(t)

	done := make(chan struct{})
	go func() {
		defer close(done)
		st, err := sm.AcceptStream(context.Background())
		if err != nil {
			return
		}
		rh, _ := protocol.DecodeRequestHeaders(st.TakeHeadersRaw())
		wsp.HandleStream(st, rh, "198.51.100.5", NewProxyCookieJar(), nil)
	}()

	reqTLV, _ := protocol.EncodeRequestHeaders(&protocol.RequestHeaders{
		Kind: protocol.StreamKindWS, Method: "GET", Target: "/abrupt",
	})
	cs, err := cm.OpenStream(reqTLV, true)
	if err != nil {
		t.Fatal(err)
	}
	defer cs.Close()

	if _, err := cs.ReadResponseHeaders(context.Background()); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	// Reading WS chunk must terminate cleanly with an error (reset/EOF) and NEVER hang or panic.
	_, rerr := cs.ReadWSChunk(ctx)
	if rerr == nil {
		t.Fatal("expected error on abrupt backend WS termination")
	}
	<-done
}

func TestRegression_P1_1_ClientInitiatedWSCloseDeliversCloseFrameAndBoundsStall(t *testing.T) {
	backendGotClose := make(chan error, 1)
	wsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := websocket.Accept(w, r, nil)
		if err != nil {
			backendGotClose <- err
			return
		}
		defer c.CloseNow()
		_, _, rerr := c.Read(r.Context())
		backendGotClose <- rerr
	}))
	defer wsSrv.Close()

	pol, _ := NewDestinationPolicy(wsSrv.URL, "")
	wsp, _ := NewWSProxy(WSProxyOptions{Policy: pol})

	for i := 0; i < 6; i++ {
		cm, sm := newTestMuxPair(t)
		done := make(chan struct{})
		go func() {
			defer close(done)
			st, err := sm.AcceptStream(context.Background())
			if err != nil {
				return
			}
			rh, _ := protocol.DecodeRequestHeaders(st.TakeHeadersRaw())
			wsp.HandleStream(st, rh, "198.51.100.5", NewProxyCookieJar(), nil)
		}()

		reqTLV, _ := protocol.EncodeRequestHeaders(&protocol.RequestHeaders{
			Kind: protocol.StreamKindWS, Method: "GET", Target: "/ws",
		})
		cs, err := cm.OpenStream(reqTLV, true)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := cs.ReadResponseHeaders(context.Background()); err != nil {
			t.Fatal(err)
		}
		time.Sleep(10 * time.Millisecond)

		if err := cs.WriteWSClose(3000, "client-bye"); err != nil {
			t.Fatal(err)
		}
		rctx, rcancel := context.WithTimeout(context.Background(), 2*time.Second)
		ch, rerr := cs.ReadWSChunk(rctx)
		rcancel()
		berr := <-backendGotClose
		if websocket.CloseStatus(berr) != 3000 {
			t.Fatalf("run %d: P1-1/G19 regression: backend lost RFC 6455 close frame: status=%d err=%v", i, websocket.CloseStatus(berr), berr)
		}
		if rerr != nil || ch.Op != protocol.TypeWSClose {
			t.Fatalf("run %d: expected client WS_CLOSE echo, got op=%d err=%v", i, ch.Op, rerr)
		}
		_ = cs.Close()
		<-done
	}

	// Backend that stalls and ignores close handshake must still exit cleanly within <=2s.
	stallBlock := make(chan struct{})
	stallSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer c.CloseNow()
		<-stallBlock
	}))
	defer func() {
		close(stallBlock)
		stallSrv.Close()
	}()

	pol2, _ := NewDestinationPolicy(stallSrv.URL, "")
	wsp2, _ := NewWSProxy(WSProxyOptions{Policy: pol2})
	cm, sm := newTestMuxPair(t)
	done := make(chan struct{})
	go func() {
		defer close(done)
		st, err := sm.AcceptStream(context.Background())
		if err != nil {
			return
		}
		rh, _ := protocol.DecodeRequestHeaders(st.TakeHeadersRaw())
		wsp2.HandleStream(st, rh, "198.51.100.5", NewProxyCookieJar(), nil)
	}()
	reqTLV, _ := protocol.EncodeRequestHeaders(&protocol.RequestHeaders{
		Kind: protocol.StreamKindWS, Method: "GET", Target: "/stall",
	})
	cs, err := cm.OpenStream(reqTLV, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cs.ReadResponseHeaders(context.Background()); err != nil {
		t.Fatal(err)
	}
	time.Sleep(10 * time.Millisecond)
	start := time.Now()
	_ = cs.WriteWSClose(1000, "bye")
	<-done
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("stalled backend close exceeded 2s bound: %v", elapsed)
	}
	_ = cs.Close()
}

func TestWSProxySubprotocolStrictnessAndEmptyClose1005(t *testing.T) {
	// Unit check: validPeerWSCloseCode preserves 1005 while validWSCloseCode still maps outbound 1005 -> 1000.
	if got := validPeerWSCloseCode(int(websocket.StatusNoStatusRcvd)); got != 1005 {
		t.Fatalf("expected validPeerWSCloseCode(1005) == 1005, got %d", got)
	}
	if got := validWSCloseCode(int(websocket.StatusNoStatusRcvd)); got != 1000 {
		t.Fatalf("expected outbound validWSCloseCode(1005) == 1000, got %d", got)
	}

	wsAcceptKey := func(clientKey string) string {
		h := sha1.New() // #nosec G401 -- RFC 6455 Sec-WebSocket-Accept test fixture
		_, _ = h.Write([]byte(clientKey + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
		return base64.StdEncoding.EncodeToString(h.Sum(nil))
	}

	rejectedConnClosedCh := make(chan string, 8)
	rawSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hj, ok := w.(http.Hijacker)
		if !ok {
			http.Error(w, "no hijack", 500)
			return
		}
		nc, rw, err := hj.Hijack()
		if err != nil {
			return
		}
		defer nc.Close()

		accept := wsAcceptKey(r.Header.Get("Sec-WebSocket-Key"))
		var hdr strings.Builder
		hdr.WriteString("HTTP/1.1 101 Switching Protocols\r\n")
		hdr.WriteString("Upgrade: websocket\r\n")
		hdr.WriteString("Connection: Upgrade\r\n")
		hdr.WriteString("Sec-WebSocket-Accept: " + accept + "\r\n")
		switch r.URL.Path {
		case "/ws/no-subproto":
			// Deliberately omit Sec-WebSocket-Protocol even though client requested subprotocols.
		case "/ws/wrong-case-subproto":
			// Case mismatch: client asked for chat.v2, server sends CHAT.V2 (WHATWG requires exact match).
			hdr.WriteString("Sec-WebSocket-Protocol: CHAT.V2\r\n")
		case "/ws/dup-subproto":
			// Duplicate Sec-WebSocket-Protocol headers violate RFC 6455 §4.1.
			hdr.WriteString("Sec-WebSocket-Protocol: chat.v2\r\n")
			hdr.WriteString("Sec-WebSocket-Protocol: evil.v1\r\n")
		case "/ws/empty-then-unsolicited":
			// Empty first header + unsolicited second header when client offered no subprotocols.
			hdr.WriteString("Sec-WebSocket-Protocol: \r\n")
			hdr.WriteString("Sec-WebSocket-Protocol: evil.v1\r\n")
		case "/ws/ok-subproto":
			hdr.WriteString("Sec-WebSocket-Protocol: chat.v2\r\n")
		}
		hdr.WriteString("\r\n")
		_, _ = rw.WriteString(hdr.String())
		_ = rw.Flush()

		if r.URL.Path == "/ws/empty-close" {
			// RFC 6455 §5.5.1: FIN=1, opcode=8 (Close), MASK=0, payload len=0 (empty Close frame).
			_, _ = nc.Write([]byte{0x88, 0x00})
			_ = nc.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
			var tmp [64]byte
			_, _ = nc.Read(tmp[:])
			return
		}
		if r.URL.Path == "/ws/ok-subproto" {
			// Send normal 1000 close frame (FIN=1, opcode=8, len=2, code=1000).
			_, _ = nc.Write([]byte{0x88, 0x02, 0x03, 0xe8})
			return
		}
		// For rejected handshakes, verify WSProxy tears down the TCP socket promptly.
		_ = nc.SetReadDeadline(time.Now().Add(2 * time.Second))
		var tmp [16]byte
		if _, rerr := nc.Read(tmp[:]); rerr != nil {
			rejectedConnClosedCh <- r.URL.Path
		}
	}))
	defer rawSrv.Close()
	waitRejectedClosed := func(wantPath string) {
		t.Helper()
		select {
		case got := <-rejectedConnClosedCh:
			if got != wantPath {
				t.Fatalf("expected backend socket close for %q, got %q", wantPath, got)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("timed out waiting for WSProxy to close backend socket for %q", wantPath)
		}
	}

	pol, _ := NewDestinationPolicy(rawSrv.URL, "")
	wsp, _ := NewWSProxy(WSProxyOptions{Policy: pol})

	dialWS := func(target string, subprotoHdr string) (uint16, string, uint16, string) {
		cm, sm := newTestMuxPair(t)
		done := make(chan struct{})
		go func() {
			defer close(done)
			st, err := sm.AcceptStream(context.Background())
			if err != nil {
				return
			}
			rh, _ := protocol.DecodeRequestHeaders(st.TakeHeadersRaw())
			wsp.HandleStream(st, rh, "198.51.100.5", NewProxyCookieJar(), nil)
		}()
		var hdrs []protocol.HeaderField
		if subprotoHdr != "" {
			hdrs = append(hdrs, protocol.HeaderField{Name: "sec-websocket-protocol", Value: subprotoHdr})
		}
		reqTLV, _ := protocol.EncodeRequestHeaders(&protocol.RequestHeaders{
			Kind: protocol.StreamKindWS, FetchCtx: protocol.FetchCtxSameOriginClient,
			Method: "GET", Target: target, Headers: hdrs,
		})
		cs, err := cm.OpenStream(reqTLV, true)
		if err != nil {
			t.Fatal(err)
		}
		defer cs.Close()
		rb, err := cs.ReadResponseHeaders(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		resp, _ := protocol.DecodeResponseHeaders(rb)
		var selProto string
		for _, h := range resp.Headers {
			if h.Name == "sec-websocket-protocol" {
				selProto = h.Value
			}
		}
		var closeCode uint16
		var closeReason string
		if resp.Status == http.StatusSwitchingProtocols {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			ch, rerr := cs.ReadWSChunk(ctx)
			cancel()
			if rerr == nil && ch.Op == protocol.TypeWSClose {
				closeCode, closeReason, _ = protocol.DecodeWSClosePayload(ch.Payload)
			}
		}
		<-done
		return resp.Status, selProto, closeCode, closeReason
	}

	// 1. Negative: upstream 101 omitting Sec-WebSocket-Protocol when client offered subprotocols -> rejected (502).
	stNo, _, _, _ := dialWS("/ws/no-subproto", "chat.v2, chat.v1")
	if stNo != http.StatusBadGateway {
		t.Fatalf("Ticket 9 regression: expected 502 when upstream 101 omits requested subprotocol, got %d", stNo)
	}
	waitRejectedClosed("/ws/no-subproto")

	// 2. Negative: case-mismatched subprotocol (CHAT.V2 vs chat.v2) -> rejected (502).
	stCase, _, _, _ := dialWS("/ws/wrong-case-subproto", "chat.v2, chat.v1")
	if stCase != http.StatusBadGateway {
		t.Fatalf("expected 502 on case-mismatched subprotocol, got %d", stCase)
	}
	waitRejectedClosed("/ws/wrong-case-subproto")

	// 2b. Negative (P2-1): duplicate Sec-WebSocket-Protocol headers -> rejected (502).
	stDup, _, _, _ := dialWS("/ws/dup-subproto", "chat.v2")
	if stDup != http.StatusBadGateway {
		t.Fatalf("P2-1: expected 502 on duplicate Sec-WebSocket-Protocol headers, got %d", stDup)
	}
	waitRejectedClosed("/ws/dup-subproto")

	// 2c. Negative (P2-1): empty + unsolicited Sec-WebSocket-Protocol when client offered none -> rejected (502).
	stUnsol, _, _, _ := dialWS("/ws/empty-then-unsolicited", "")
	if stUnsol != http.StatusBadGateway {
		t.Fatalf("P2-1: expected 502 on empty+unsolicited Sec-WebSocket-Protocol headers, got %d", stUnsol)
	}
	waitRejectedClosed("/ws/empty-then-unsolicited")

	// 3. Positive: exact matching subprotocol succeeds with 101 and echoes chat.v2.
	stOk, protoOk, ccOk, _ := dialWS("/ws/ok-subproto", "chat.v2, chat.v1")
	if stOk != http.StatusSwitchingProtocols || protoOk != "chat.v2" || ccOk != 1000 {
		t.Fatalf("expected 101 chat.v2 close=1000, got status=%d proto=%q close=%d", stOk, protoOk, ccOk)
	}

	// 4. Ticket 10: upstream empty Close frame (0-byte payload) MUST be delivered as 1005 with empty reason!
	stEmpty, _, ccEmpty, crEmpty := dialWS("/ws/empty-close", "")
	if stEmpty != http.StatusSwitchingProtocols || ccEmpty != 1005 || crEmpty != "" {
		t.Fatalf("Ticket 10 regression: expected empty Close frame -> code=1005 reason=\"\", got status=%d code=%d reason=%q",
			stEmpty, ccEmpty, crEmpty)
	}
}

func TestWSProxyRound4_1009Reason_Client1005_SingleFrameFIN(t *testing.T) {
	type rawWSFrame struct {
		fin     bool
		opcode  byte
		payload []byte
	}
	readRawWSFrame := func(r io.Reader) (rawWSFrame, error) {
		var hdr [2]byte
		if _, err := io.ReadFull(r, hdr[:]); err != nil {
			return rawWSFrame{}, err
		}
		fin := (hdr[0] & 0x80) != 0
		op := hdr[0] & 0x0f
		masked := (hdr[1] & 0x80) != 0
		n := uint64(hdr[1] & 0x7f)
		switch n {
		case 126:
			var ext [2]byte
			if _, err := io.ReadFull(r, ext[:]); err != nil {
				return rawWSFrame{}, err
			}
			n = uint64(binary.BigEndian.Uint16(ext[:]))
		case 127:
			var ext [8]byte
			if _, err := io.ReadFull(r, ext[:]); err != nil {
				return rawWSFrame{}, err
			}
			n = binary.BigEndian.Uint64(ext[:])
		}
		var maskKey [4]byte
		if masked {
			if _, err := io.ReadFull(r, maskKey[:]); err != nil {
				return rawWSFrame{}, err
			}
		}
		payload := make([]byte, n)
		if _, err := io.ReadFull(r, payload); err != nil {
			return rawWSFrame{}, err
		}
		if masked {
			for i := range payload {
				payload[i] ^= maskKey[i%4]
			}
		}
		return rawWSFrame{fin: fin, opcode: op, payload: payload}, nil
	}
	writeRawServerWSFrame := func(w io.Writer, op byte, payload []byte) {
		var hdr []byte
		if len(payload) < 126 {
			hdr = []byte{0x80 | op, byte(len(payload))}
		} else {
			hdr = []byte{0x80 | op, 126, byte(len(payload) >> 8), byte(len(payload))}
		}
		_, _ = w.Write(hdr)
		if len(payload) > 0 {
			_, _ = w.Write(payload)
		}
	}

	var mu sync.Mutex
	captured := map[string][]rawWSFrame{}
	closedCh := map[string]chan struct{}{
		"/ws/capture":              make(chan struct{}),
		"/ws/client1005":           make(chan struct{}),
		"/ws/client1005-reply1000": make(chan struct{}),
		"/ws/client3000-reply1000": make(chan struct{}),
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ws/close1009-ascii":
			c, err := websocket.Accept(w, r, nil)
			if err != nil {
				return
			}
			_ = c.Close(websocket.StatusMessageTooBig, "alpha")
			return
		case "/ws/close1009-utf8":
			c, err := websocket.Accept(w, r, nil)
			if err != nil {
				return
			}
			_ = c.Close(websocket.StatusMessageTooBig, "中文reason")
			return
		case "/ws/oversize":
			c, err := websocket.Accept(w, r, nil)
			if err != nil {
				return
			}
			defer c.CloseNow()
			big := make([]byte, MaxWSFramePayloadBytes+1024)
			_ = c.Write(r.Context(), websocket.MessageBinary, big)
			return
		case "/ws/capture", "/ws/client1005", "/ws/client1005-reply1000", "/ws/client3000-reply1000":
			hj, ok := w.(http.Hijacker)
			if !ok {
				http.Error(w, "no hijack", http.StatusInternalServerError)
				return
			}
			conn, rw, err := hj.Hijack()
			if err != nil {
				return
			}
			defer conn.Close()
			sum := sha1.Sum([]byte(strings.TrimSpace(r.Header.Get("Sec-WebSocket-Key")) + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
			accept := base64.StdEncoding.EncodeToString(sum[:])
			_, _ = rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + accept + "\r\n\r\n")
			_ = rw.Flush()
			var frames []rawWSFrame
			for {
				fr, rerr := readRawWSFrame(rw)
				if rerr != nil {
					break
				}
				frames = append(frames, fr)
				if fr.opcode == 8 {
					if r.URL.Path == "/ws/client1005-reply1000" {
						// Standard RFC 6455 server replies Close(1000, "server-bye") to client's empty Close (1005).
						pl := append([]byte{0x03, 0xe8}, []byte("server-bye")...)
						writeRawServerWSFrame(conn, 8, pl)
					} else if r.URL.Path == "/ws/client3000-reply1000" {
						pl := append([]byte{0x03, 0xe8}, []byte("ok")...)
						writeRawServerWSFrame(conn, 8, pl)
					} else if len(fr.payload) >= 2 {
						writeRawServerWSFrame(conn, 8, fr.payload[:2])
					} else {
						writeRawServerWSFrame(conn, 8, nil)
					}
					break
				}
			}
			mu.Lock()
			captured[r.URL.Path] = frames
			mu.Unlock()
			close(closedCh[r.URL.Path])
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	pol, err := NewDestinationPolicy(srv.URL, "")
	if err != nil {
		t.Fatal(err)
	}
	wp, err := NewWSProxy(WSProxyOptions{Policy: pol})
	if err != nil {
		t.Fatal(err)
	}

	openTunnelWS := func(target string) (*testWSHandle, func()) {
		cMux, sMux := newTestMuxPair(t)
		done := make(chan struct{})
		go func() {
			defer close(done)
			st, err := sMux.AcceptStream(context.Background())
			if err != nil {
				return
			}
			rh, _ := protocol.DecodeRequestHeaders(st.TakeHeadersRaw())
			wp.HandleStream(st, rh, "198.51.100.1", nil, nil)
		}()
		hdr, err := protocol.EncodeRequestHeaders(&protocol.RequestHeaders{
			Kind:     protocol.StreamKindWS,
			FetchCtx: protocol.FetchCtxSameOriginClient,
			Method:   http.MethodGet,
			Target:   target,
		})
		if err != nil {
			t.Fatal(err)
		}
		cs, err := cMux.OpenStream(hdr, true)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		rawResp, err := cs.ReadResponseHeaders(ctx)
		cancel()
		if err != nil {
			t.Fatalf("ReadResponseHeaders(%s) failed: %v", target, err)
		}
		resp, err := protocol.DecodeResponseHeaders(rawResp)
		if err != nil || resp.Status != http.StatusSwitchingProtocols {
			t.Fatalf("expected 101 for %s, got status=%v err=%v", target, resp, err)
		}
		return &testWSHandle{stream: cs, done: done}, func() { _ = cs.Close() }
	}

	// 1. Bug 3: upstream close(1009, "alpha") and close(1009, "中文reason") MUST preserve custom reason.
	for _, tc := range []struct {
		path   string
		reason string
	}{
		{"/ws/close1009-ascii", "alpha"},
		{"/ws/close1009-utf8", "中文reason"},
	} {
		h, cleanup := openTunnelWS(tc.path)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		ch, err := h.stream.ReadWSChunk(ctx)
		cancel()
		if err != nil || ch.Op != protocol.TypeWSClose {
			t.Fatalf("expected WS_CLOSE on %s, got ch=%+v err=%v", tc.path, ch, err)
		}
		code, reason, err := protocol.DecodeWSClosePayload(ch.Payload)
		if err != nil || code != 1009 || reason != tc.reason {
			t.Fatalf("Bug 3 regression on %s: got code=%d reason=%q err=%v, want 1009 %q", tc.path, code, reason, err, tc.reason)
		}
		<-h.done
		cleanup()
	}

	// 1b. Negative (BUG-07): real local >16 MiB message from upstream MUST strictly close with 1009 "frame exceeds 16 MiB" (never Reset).
	{
		h, cleanup := openTunnelWS("/ws/oversize")
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		var gotClose bool
		var afterCloseStart time.Time
		for {
			ch, err := h.stream.ReadWSChunk(ctx)
			if err != nil {
				t.Fatalf("BUG-07 regression: oversize WS stream errored/reset instead of delivering WS_CLOSE(1009): %v", err)
			}
			if ch.Op == protocol.TypeWSClose {
				code, reason, derr := protocol.DecodeWSClosePayload(ch.Payload)
				if derr != nil || code != 1009 || reason != "frame exceeds 16 MiB" {
					t.Fatalf("oversize WS expected 1009 'frame exceeds 16 MiB', got code=%d reason=%q err=%v", code, reason, derr)
				}
				gotClose = true
				afterCloseStart = time.Now()
				break
			}
		}
		if !gotClose {
			t.Fatal("BUG-07 regression: oversize WS stream did not emit WS_CLOSE(1009)")
		}
		<-h.done
		if stall := time.Since(afterCloseStart); stall > 800*time.Millisecond {
			t.Fatalf("BUG-07 regression: backend teardown stalled after WS_CLOSE(1009) (readMu contention?): %v", stall)
		}
		cleanup()
	}

	// 2. Bug 8: single-chunk client text & binary messages MUST arrive as single FIN=1 frames (no FIN=0 + empty FIN=1).
	{
		h, cleanup := openTunnelWS("/ws/capture")
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := h.stream.WriteWSChunk(ctx, protocol.TypeWSText, true, []byte(`{"MessageType":"KeepAlive"}`)); err != nil {
			t.Fatal(err)
		}
		if err := h.stream.WriteWSChunk(ctx, protocol.TypeWSBinary, true, []byte{1, 2, 3, 4}); err != nil {
			t.Fatal(err)
		}
		if err := h.stream.WriteWSClose(1000, "done"); err != nil {
			t.Fatal(err)
		}
		<-closedCh["/ws/capture"]
		<-h.done
		cleanup()

		mu.Lock()
		frames := captured["/ws/capture"]
		mu.Unlock()
		if len(frames) != 3 {
			t.Fatalf("Bug 8 regression: expected exactly 3 frames (text FIN=1, binary FIN=1, close), got %d: %+v", len(frames), frames)
		}
		if !frames[0].fin || frames[0].opcode != 1 || string(frames[0].payload) != `{"MessageType":"KeepAlive"}` {
			t.Fatalf("Bug 8 regression: text frame mismatch: %+v", frames[0])
		}
		if !frames[1].fin || frames[1].opcode != 2 || !bytes.Equal(frames[1].payload, []byte{1, 2, 3, 4}) {
			t.Fatalf("Bug 8 regression: binary frame mismatch: %+v", frames[1])
		}
		if frames[2].opcode != 8 || len(frames[2].payload) < 2 || binary.BigEndian.Uint16(frames[2].payload[:2]) != 1000 {
			t.Fatalf("unexpected close frame: %+v", frames[2])
		}
	}

	// 3. Bug 7: client WS_CLOSE(1005, "") MUST send an empty 0-byte Close frame upstream and echo 1005 back.
	{
		h, cleanup := openTunnelWS("/ws/client1005")
		if err := h.stream.WriteWSClose(uint16(websocket.StatusNoStatusRcvd), "ignored-for-1005"); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		ch, err := h.stream.ReadWSChunk(ctx)
		cancel()
		if err != nil || ch.Op != protocol.TypeWSClose {
			t.Fatalf("expected echoed WS_CLOSE 1005, got ch=%+v err=%v", ch, err)
		}
		code, reason, derr := protocol.DecodeWSClosePayload(ch.Payload)
		if derr != nil || code != 1005 || reason != "" {
			t.Fatalf("Bug 7 regression: expected echoed 1005 empty reason, got code=%d reason=%q err=%v", code, reason, derr)
		}
		<-closedCh["/ws/client1005"]
		<-h.done
		cleanup()

		mu.Lock()
		frames := captured["/ws/client1005"]
		mu.Unlock()
		if len(frames) != 1 || frames[0].opcode != 8 || len(frames[0].payload) != 0 {
			t.Fatalf("Bug 7 regression: upstream MUST receive a 0-byte empty Close frame, got %+v", frames)
		}
	}

	// 4. Adversarial P1-1: client sends WS_CLOSE(1005, "") (or 3000) and upstream replies Close(1000, reason)
	//    with a different status code; MUST complete cleanly with peer's Close(1000, reason), NEVER 1006/Reset!
	for _, tc := range []struct {
		path       string
		sendCode   uint16
		sendReason string
		wantCode   uint16
		wantReason string
	}{
		{"/ws/client1005-reply1000", uint16(websocket.StatusNoStatusRcvd), "", 1000, "server-bye"},
		{"/ws/client3000-reply1000", 3000, "client-bye", 1000, "ok"},
	} {
		h, cleanup := openTunnelWS(tc.path)
		if err := h.stream.WriteWSClose(tc.sendCode, tc.sendReason); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		ch, err := h.stream.ReadWSChunk(ctx)
		cancel()
		if err != nil || ch.Op != protocol.TypeWSClose {
			t.Fatalf("P1-1 regression on %s: expected clean peer WS_CLOSE %d, got ch=%+v err=%v", tc.path, tc.wantCode, ch, err)
		}
		code, reason, derr := protocol.DecodeWSClosePayload(ch.Payload)
		if derr != nil || code != tc.wantCode || reason != tc.wantReason {
			t.Fatalf("P1-1 regression on %s: got code=%d reason=%q err=%v, want %d %q", tc.path, code, reason, derr, tc.wantCode, tc.wantReason)
		}
		<-closedCh[tc.path]
		<-h.done
		cleanup()
	}
}

type testWSHandle struct {
	stream *mux.Stream
	done   chan struct{}
}

func TestWSProxyRound7_Oversize1009BoundaryAndPartialDisconnectReset(t *testing.T) {
	backendCloseStatus := make(chan websocket.StatusCode, 4)
	partialRelease := map[string]chan struct{}{
		"/ws/partial-close1000": make(chan struct{}),
		"/ws/partial-eof":       make(chan struct{}),
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ws/exact16m":
			c, err := websocket.Accept(w, r, nil)
			if err != nil {
				return
			}
			defer c.CloseNow()
			exact := bytes.Repeat([]byte{'A'}, MaxWSFramePayloadBytes)
			if err := c.Write(r.Context(), websocket.MessageText, exact); err != nil {
				return
			}
			_ = c.Close(websocket.StatusNormalClosure, "exact-ok")
		case "/ws/over16m-plus1", "/ws/over17m":
			c, err := websocket.Accept(w, r, nil)
			if err != nil {
				return
			}
			defer c.CloseNow()
			sz := MaxWSFramePayloadBytes + 1
			if r.URL.Path == "/ws/over17m" {
				sz = 17 * 1024 * 1024
			}
			big := bytes.Repeat([]byte{'B'}, sz)
			_ = c.Write(r.Context(), websocket.MessageText, big)
			// Read the close frame sent by WSProxy's limitReader/closeBackend so we verify RFC 6455 1009 reaches upstream.
			rctx, rcancel := context.WithTimeout(context.Background(), 3*time.Second)
			_, _, rerr := c.Read(rctx)
			rcancel()
			backendCloseStatus <- websocket.CloseStatus(rerr)
		case "/ws/partial-close1000", "/ws/partial-eof":
			hj, ok := w.(http.Hijacker)
			if !ok {
				http.Error(w, "no hijack", http.StatusInternalServerError)
				return
			}
			nc, rw, err := hj.Hijack()
			if err != nil {
				return
			}
			defer nc.Close()
			sum := sha1.Sum([]byte(strings.TrimSpace(r.Header.Get("Sec-WebSocket-Key")) + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
			accept := base64.StdEncoding.EncodeToString(sum[:])
			_, _ = rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + accept + "\r\n\r\n")
			_ = rw.Flush()
			// Emit FIN=0, opcode=1 (TEXT), 32 KiB (> 16 KiB wsChunkSize so wsPartialMsgSent becomes true).
			payload := bytes.Repeat([]byte{'P'}, 32*1024)
			hdr := []byte{0x01, 126, byte(len(payload) >> 8), byte(len(payload))}
			_, _ = nc.Write(hdr)
			_, _ = nc.Write(payload)
			// Synchronize with client after it observes 101 and the first partial chunk so an immediate
			// stream.Reset() never races ahead of ReadResponseHeaders/ReadWSChunk on loaded CI runners.
			select {
			case <-partialRelease[r.URL.Path]:
			case <-time.After(5 * time.Second):
			}
			if r.URL.Path == "/ws/partial-close1000" {
				// RFC 6455 allows control frames between fragments; send Close(1000) without completing the message.
				_, _ = nc.Write([]byte{0x88, 0x02, 0x03, 0xe8})
			}
			// Abruptly close TCP without sending the final continuation frame.
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	pol, err := NewDestinationPolicy(srv.URL, "")
	if err != nil {
		t.Fatal(err)
	}
	wp, err := NewWSProxy(WSProxyOptions{Policy: pol})
	if err != nil {
		t.Fatal(err)
	}

	openTunnel := func(target string) (*testWSHandle, func()) {
		cMux, sMux := newTestMuxPair(t)
		done := make(chan struct{})
		go func() {
			defer close(done)
			st, aerr := sMux.AcceptStream(context.Background())
			if aerr != nil {
				return
			}
			rh, _ := protocol.DecodeRequestHeaders(st.TakeHeadersRaw())
			wp.HandleStream(st, rh, "198.51.100.1", nil, nil)
		}()
		tlv, _ := protocol.EncodeRequestHeaders(&protocol.RequestHeaders{
			Kind: protocol.StreamKindWS, FetchCtx: protocol.FetchCtxSameOriginClient, Method: http.MethodGet, Target: target,
		})
		cs, err := cMux.OpenStream(tlv, true)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		rawResp, err := cs.ReadResponseHeaders(ctx)
		cancel()
		if err != nil {
			t.Fatalf("ReadResponseHeaders(%s): %v", target, err)
		}
		resp, err := protocol.DecodeResponseHeaders(rawResp)
		if err != nil || resp.Status != http.StatusSwitchingProtocols {
			t.Fatalf("expected 101 for %s, got %+v err=%v", target, resp, err)
		}
		return &testWSHandle{stream: cs, done: done}, func() { _ = cs.Close() }
	}

	// 1. Exact 16 MiB message MUST succeed completely and close with 1000 "exact-ok".
	{
		h, cleanup := openTunnel("/ws/exact16m")
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		totalBytes := 0
		gotFinal := false
		var closeCode uint16
		var closeReason string
		for {
			ch, rerr := h.stream.ReadWSChunk(ctx)
			if rerr != nil {
				t.Fatalf("exact 16 MiB read failed after %d bytes: %v", totalBytes, rerr)
			}
			if ch.Op == protocol.TypeWSClose {
				closeCode, closeReason, _ = protocol.DecodeWSClosePayload(ch.Payload)
				break
			}
			totalBytes += len(ch.Payload)
			if ch.Fin {
				gotFinal = true
			}
		}
		if totalBytes != MaxWSFramePayloadBytes || !gotFinal || closeCode != 1000 || closeReason != "exact-ok" {
			t.Fatalf("exact 16 MiB mismatch: bytes=%d final=%v close=%d reason=%q", totalBytes, gotFinal, closeCode, closeReason)
		}
		<-h.done
		cleanup()
	}

	// 2. Both 16 MiB + 1 B and 17 MiB MUST emit WS_CLOSE(1009, "frame exceeds 16 MiB") cleanly without readMu stall,
	//    and send RFC 6455 Close(1009) back to the upstream backend.
	for _, p := range []string{"/ws/over16m-plus1", "/ws/over17m"} {
		h, cleanup := openTunnel(p)
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		var gotClose bool
		var afterClose time.Time
		for {
			ch, rerr := h.stream.ReadWSChunk(ctx)
			if rerr != nil {
				cancel()
				t.Fatalf("BUG-07 %s: expected WS_CLOSE(1009), got stream error: %v", p, rerr)
			}
			if ch.Op == protocol.TypeWSClose {
				code, reason, derr := protocol.DecodeWSClosePayload(ch.Payload)
				if derr != nil || code != 1009 || reason != "frame exceeds 16 MiB" {
					cancel()
					t.Fatalf("BUG-07 %s: got code=%d reason=%q err=%v", p, code, reason, derr)
				}
				gotClose = true
				afterClose = time.Now()
				break
			}
		}
		cancel()
		if !gotClose {
			t.Fatalf("BUG-07 %s: never received WS_CLOSE(1009)", p)
		}
		<-h.done
		if stall := time.Since(afterClose); stall > 800*time.Millisecond {
			t.Fatalf("BUG-07 %s: teardown stalled %v after WS_CLOSE(1009)", p, stall)
		}
		select {
		case bc := <-backendCloseStatus:
			if bc != websocket.StatusMessageTooBig {
				t.Fatalf("BUG-07 %s: expected backend to receive Close(1009), got %d", p, bc)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("BUG-07 %s: timed out waiting for backend Close(1009)", p)
		}
		cleanup()
	}

	// 3. P1-7 Negative: mid-message upstream Close(1000) or abrupt TCP EOF MUST still Reset (never deliver WS_CLOSE 1000).
	for _, p := range []string{"/ws/partial-close1000", "/ws/partial-eof"} {
		h, cleanup := openTunnel(p)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		sawPartial := false
		var releaseOnce sync.Once
		release := func() { releaseOnce.Do(func() { close(partialRelease[p]) }) }
		var readErr error
		for {
			ch, rerr := h.stream.ReadWSChunk(ctx)
			if rerr != nil {
				readErr = rerr
				break
			}
			if ch.Op == protocol.TypeWSClose {
				code, reason, _ := protocol.DecodeWSClosePayload(ch.Payload)
				release()
				cancel()
				t.Fatalf("P1-7 regression on %s: mid-message disconnect delivered WS_CLOSE(%d, %q) instead of Reset", p, code, reason)
			}
			if len(ch.Payload) > 0 && !ch.Fin {
				sawPartial = true
				release()
			}
		}
		release()
		cancel()
		if !sawPartial || readErr == nil {
			t.Fatalf("P1-7 %s: expected partial chunk followed by Reset error, sawPartial=%v err=%v", p, sawPartial, readErr)
		}
		<-h.done
		cleanup()
	}

	// 4. Adversarial P1-3: client sends >16 MiB message while Goroutine A is blocked on outbound
	//    flow-control backpressure (holding wsTxMu). Goroutine B MUST cancel pumpCtx and finish
	//    teardown in < 1s (NEVER stall 30s on StreamWindowWaitTimeout)!
	{
		floodSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			c, err := websocket.Accept(w, r, nil)
			if err != nil {
				return
			}
			defer c.CloseNow()
			// Allow client to push >16 MiB so WSProxy's Goroutine B (not floodSrv!) hits the 16 MiB limit.
			c.SetReadLimit(MaxWSFramePayloadBytes + 2*1024*1024)
			// Flood 2.25 MiB (> 2 MiB InitialStreamWindow, fits in loopback TCP buffer) so Goroutine A
			// blocks inside stream.WriteWSChunk(pumpCtx, ...) holding wsTxMu while client stops reading.
			go func() {
				chunk := bytes.Repeat([]byte{'F'}, 256*1024)
				for i := 0; i < 9; i++ {
					if err := c.Write(r.Context(), websocket.MessageBinary, chunk); err != nil {
						return
					}
				}
			}()
			for {
				if _, _, rerr := c.Read(r.Context()); rerr != nil {
					return
				}
			}
		}))
		defer floodSrv.Close()

		fPol, err := NewDestinationPolicy(floodSrv.URL, "")
		if err != nil {
			t.Fatal(err)
		}
		fWp, err := NewWSProxy(WSProxyOptions{Policy: fPol})
		if err != nil {
			t.Fatal(err)
		}
		cMux, sMux := newTestMuxPair(t)
		done := make(chan struct{})
		go func() {
			defer close(done)
			st, aerr := sMux.AcceptStream(context.Background())
			if aerr != nil {
				return
			}
			rh, _ := protocol.DecodeRequestHeaders(st.TakeHeadersRaw())
			fWp.HandleStream(st, rh, "198.51.100.1", nil, nil)
		}()
		tlv, _ := protocol.EncodeRequestHeaders(&protocol.RequestHeaders{
			Kind: protocol.StreamKindWS, FetchCtx: protocol.FetchCtxSameOriginClient, Method: http.MethodGet, Target: "/flood",
		})
		cs, err := cMux.OpenStream(tlv, true)
		if err != nil {
			t.Fatal(err)
		}
		defer cs.Close()
		if _, err := cs.ReadResponseHeaders(context.Background()); err != nil {
			t.Fatal(err)
		}
		// Give Goroutine A a moment to saturate the 2 MiB client receive window and block inside WriteWSChunk holding wsTxMu.
		// Do NOT call cs.ReadWSChunk() yet!
		time.Sleep(100 * time.Millisecond)

		// Now push >16 MiB from client across multi-chunk WS_BINARY frames (triggering Goroutine B's curBytes > 16 MiB path).
		wctx, wcancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer wcancel()
		payload32k := bytes.Repeat([]byte{'C'}, 32*1024)
		breachStart := time.Now()
		for i := 0; i < 514; i++ {
			if err := cs.WriteWSChunk(wctx, protocol.TypeWSBinary, false, payload32k); err != nil {
				break
			}
			if i == 512 {
				breachStart = time.Now()
			}
		}
		select {
		case <-done:
			if elapsed := time.Since(breachStart); elapsed > 1500*time.Millisecond {
				t.Fatalf("P1-3 regression: WSProxy teardown stalled under outbound backpressure: %v", elapsed)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("P1-3 regression: WSProxy deadlocked on wsTxMu under outbound backpressure + >16 MiB client message")
		}
	}
}

func TestV505_WSProxyDisableKeepAlivesAndRollbackDeltasOnFailure(t *testing.T) {
	// A2-02: WSProxy transport MUST set DisableKeepAlives=true and forceClose() returns bool.
	rejectSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "forbidden", http.StatusForbidden)
	}))
	defer rejectSrv.Close()

	pol, err := NewDestinationPolicy(rejectSrv.URL, "")
	if err != nil {
		t.Fatal(err)
	}
	wp, err := NewWSProxy(WSProxyOptions{Policy: pol})
	if err != nil {
		t.Fatal(err)
	}
	if tr, ok := wp.client.Transport.(*http.Transport); !ok || !tr.DisableKeepAlives {
		t.Fatal("A2-02 regression: WSProxy http.Transport must set DisableKeepAlives=true")
	}
	var capEmpty wsRawConnCapture
	if capEmpty.forceClose() {
		t.Fatal("A2-02: empty wsRawConnCapture.forceClose() must return false")
	}

	// A2-03: Failed WS upgrade (403) MUST still propagate rollbackDeltas when a racing JS cookie mutation collides with HttpOnly.
	jar := NewProxyCookieJar()
	targetURL, _ := url.Parse(rejectSrv.URL + "/ws")
	jar.SaveResponseCookies(targetURL, []string{"sid=secret_val; Path=/; HttpOnly"})

	cMux, sMux := newTestMuxPair(t)
	done := make(chan struct{})
	go func() {
		defer close(done)
		st, aerr := sMux.AcceptStream(context.Background())
		if aerr != nil {
			return
		}
		rh, _ := protocol.DecodeRequestHeaders(st.TakeHeadersRaw())
		wp.HandleStream(st, rh, "198.51.100.1", jar, nil)
	}()

	tlv, _ := protocol.EncodeRequestHeaders(&protocol.RequestHeaders{
		Kind:     protocol.StreamKindWS,
		FetchCtx: protocol.FetchCtxSameOriginClient,
		Method:   http.MethodGet,
		Target:   "/ws",
		CookieMutations: []protocol.CookieEntry{
			{Op: protocol.CookieOpSet, Name: "sid", Value: "phantom", Path: "/"},
		},
	})
	cs, err := cMux.OpenStream(tlv, false)
	if err != nil {
		t.Fatal(err)
	}
	defer cs.Close()
	rawResp, err := cs.ReadResponseHeaders(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	respHdr, err := protocol.DecodeResponseHeaders(rawResp)
	if err != nil {
		t.Fatal(err)
	}
	<-done
	if respHdr.Status != http.StatusForbidden {
		t.Fatalf("expected 403 status on rejected WS upgrade, got %d", respHdr.Status)
	}
	var sawDelVisible, sawHttpOnlyGuard bool
	for _, cd := range respHdr.CookieDeltas {
		if cd.Name == "sid" && cd.Op == protocol.CookieOpDel && !cd.HttpOnly {
			sawDelVisible = true
		}
		if cd.Name == "sid" && cd.Op == protocol.CookieOpSet && cd.HttpOnly && cd.Value == "" {
			sawHttpOnlyGuard = true
		}
	}
	if !sawDelVisible || !sawHttpOnlyGuard {
		t.Fatalf("A2-03 regression: failed WS upgrade dropped rollbackDeltas: %+v", respHdr.CookieDeltas)
	}
}
