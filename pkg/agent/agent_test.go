package agent

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pion/webrtc/v4"

	"webrtc-gateway/pkg/mux"
	"webrtc-gateway/pkg/protocol"
	"webrtc-gateway/pkg/proxy"
	"webrtc-gateway/pkg/signaling"
)

type chanDC struct {
	ch chan []byte
}

func (d *chanDC) Send(b []byte) error {
	cp := append([]byte(nil), b...)
	d.ch <- cp
	return nil
}
func (d *chanDC) BufferedAmount() uint64 { return 0 }
func (d *chanDC) Close() error           { return nil }

func TestAgentV7_Negative_SDPParserDifferentialAndDelimiterInjectionBlocked(t *testing.T) {
	// Conflicting session-level vs media-level fingerprints must be rejected.
	dualFPSdp := "v=0\r\no=- 1 2 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\n" +
		"a=fingerprint:sha-256 " + FormatColonFingerprint(strings.Repeat("11", 32)) + "\r\n" +
		"m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\nc=IN IP4 0.0.0.0\r\n" +
		"a=ice-ufrag:ufrag1\r\na=ice-pwd:password1234567890123456\r\n" +
		"a=fingerprint:sha-256 " + FormatColonFingerprint(strings.Repeat("22", 32)) + "\r\n" +
		"a=setup:active\r\na=mid:0\r\na=sctp-port:5000\r\n"
	if _, err := ExtractSessionDescriptor(dualFPSdp, 2); err == nil {
		t.Fatal("conflicting session/media fingerprints accepted")
	}

	// Multi-m= BUNDLE SDP must be rejected.
	multiMSdp := "v=0\r\no=- 1 2 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\na=group:BUNDLE 1\r\n" +
		"m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\na=mid:0\r\n" +
		"m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\na=mid:1\r\n"
	if _, err := ExtractSessionDescriptor(multiMSdp, 2); err == nil {
		t.Fatal("multi-section BUNDLE SDP accepted")
	}

	// NUL / pipe characters in SessionDescriptor rejected strictly.
	badDesc := &signaling.SessionDescriptor{
		FP: strings.Repeat("aa", 32), IceUfrag: "ufrag\x00|evil", IcePwd: "password1234567890123456",
		Setup: "actpass", Mid: "0", SCTPPort: 5000, MaxMsgSize: 262144, SDPVer: 2,
	}
	if err := badDesc.Validate(true); err == nil {
		t.Fatal("NUL/pipe injection in descriptor accepted")
	}
}

func TestMultiAlgoSDPFingerprintAndShortExpectedFP(t *testing.T) {
	sha256FP := strings.Repeat("ab", 32)
	sha512FP := strings.Repeat("cd", 64)
	sdp := "v=0\r\no=- 1 2 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\n" +
		"m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\nc=IN IP4 0.0.0.0\r\n" +
		"a=ice-ufrag:ufrag1234\r\na=ice-pwd:password1234567890123456\r\n" +
		"a=fingerprint:sha-512 " + FormatColonFingerprint(sha512FP) + "\r\n" +
		"a=fingerprint:sha-256 " + FormatColonFingerprint(sha256FP) + "\r\n" +
		"a=setup:actpass\r\na=mid:0\r\na=sctp-port:5000\r\n"
	desc, err := ExtractSessionDescriptor(sdp, 2)
	if err != nil {
		t.Fatalf("multi-algo SDP with sha-512 + sha-256 should succeed, got: %v", err)
	}
	if desc.FP != sha256FP {
		t.Fatalf("extracted FP mismatch: got %q want %q", desc.FP, sha256FP)
	}

	// VerifyRemoteCertFingerprint with short expectedFPHex must return error without panic.
	if err := VerifyRemoteCertFingerprint(nil, "abcd"); err == nil {
		t.Fatal("expected error for nil PC / short expectedFPHex")
	}
}

func TestSignalURLWhitespacePlaintextRejected(t *testing.T) {
	id, err := GenerateEphemeralIdentity()
	if err != nil {
		t.Fatal(err)
	}
	pol, err := proxy.NewDestinationPolicy("http://127.0.0.1:8080", "")
	if err != nil {
		t.Fatal(err)
	}
	hp, err := proxy.NewHTTPProxy(proxy.HTTPProxyOptions{Policy: pol})
	if err != nil {
		t.Fatal(err)
	}

	// Leading space before non-loopback ws:// must not bypass plaintext SIGNAL_SECRET check.
	if _, err := New(Config{
		NodeID:       "nas",
		SignalURL:    "  ws://portal.example.com/ws",
		SignalSecret: "signal-secret-16bytes-ok",
		AccessSecret: "visitor-pass",
		Identity:     id,
		HTTPProxy:    hp,
	}); err == nil || !strings.Contains(err.Error(), "plaintext") {
		t.Fatalf("leading whitespace bypassed non-loopback plaintext ws:// SIGNAL_SECRET rejection, got err=%v", err)
	}

	// Short (<16 byte) SIGNAL_SECRET must fail closed symmetrically with Signal server.
	if _, err := New(Config{
		NodeID:       "nas",
		SignalURL:    "wss://portal.example.com/ws",
		SignalSecret: "short-15-bytes!",
		AccessSecret: "visitor-pass",
		Identity:     id,
		HTTPProxy:    hp,
	}); err == nil || !strings.Contains(err.Error(), "at least 16 bytes") {
		t.Fatalf("expected <16-byte SIGNAL_SECRET to fail closed, got err=%v", err)
	}

	// Whitespace-only ACCESS_SECRET or SIGNAL_SECRET must fail closed.
	if _, err := New(Config{
		NodeID:       "nas",
		SignalURL:    "wss://portal.example.com/ws",
		SignalSecret: "   ",
		AccessSecret: "visitor-pass",
		Identity:     id,
		HTTPProxy:    hp,
	}); err == nil {
		t.Fatal("whitespace-only SIGNAL_SECRET must be rejected")
	}
	if _, err := New(Config{
		NodeID:       "nas",
		SignalURL:    "wss://portal.example.com/ws",
		SignalSecret: "signal-secret-16bytes-ok",
		AccessSecret: "\t  ",
		Identity:     id,
		HTTPProxy:    hp,
	}); err == nil || !strings.Contains(err.Error(), "ACCESS_SECRET") {
		t.Fatalf("whitespace-only ACCESS_SECRET must be rejected, got err=%v", err)
	}

	// Missing host in SignalURL must fail closed.
	if _, err := New(Config{
		NodeID:       "nas",
		SignalURL:    "wss://",
		SignalSecret: "signal-secret-16bytes-ok",
		AccessSecret: "visitor-pass",
		Identity:     id,
		HTTPProxy:    hp,
	}); err == nil || !strings.Contains(err.Error(), "invalid signal URL") {
		t.Fatalf("missing host in SignalURL must be rejected, got err=%v", err)
	}
}

func TestHandleCandidateRejectsOutOfRangeMLineIndex(t *testing.T) {
	pol, _ := proxy.NewDestinationPolicy("http://127.0.0.1:18080", "")
	hp, _ := proxy.NewHTTPProxy(proxy.HTTPProxyOptions{Policy: pol})
	id, _ := GenerateEphemeralIdentity()
	ag, err := New(Config{
		NodeID:       "nas",
		AccessSecret: "secret-cand-range",
		Identity:     id,
		HTTPProxy:    hp,
		ICEMDNS:      false,
		STUNServers:  []string{},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ag.Close()

	sess := &VisitorSession{
		signalSessionID: "cand-range-1",
		state:           StateHandshaking,
		offerInFlight:   true,
		pc:              &webrtc.PeerConnection{},
	}
	ag.sessMu.Lock()
	ag.sessions[sess.signalSessionID] = sess
	ag.sessMu.Unlock()
	defer func() {
		ag.sessMu.Lock()
		delete(ag.sessions, sess.signalSessionID)
		ag.sessMu.Unlock()
	}()

	for _, badIdx := range []int{-1, -99999, 65536, 1 << 20} {
		idx := badIdx
		ag.HandleCandidate(signaling.CandidateRelayDTO{
			Type:          signaling.TypeCandidate,
			NodeID:        "nas",
			SessionID:     sess.signalSessionID,
			Candidate:     "candidate:1 1 udp 2122260223 192.0.2.1 50000 typ host",
			SDPMid:        "0",
			SDPMLineIndex: &idx,
		})
	}
	if len(sess.stagedCands) != 0 {
		t.Fatalf("expected out-of-range SDPMLineIndex candidates to be dropped, staged=%d", len(sess.stagedCands))
	}
}

func TestAgentV7_Negative_NoRateLimitBypassAndZeroABBADeadlock(t *testing.T) {
	// Zero limiter leak check.
	lim := NewVisitorAuthLimiter()
	now := time.Now()
	for i := 0; i < 10000; i++ {
		lim.RecordFailure("198.51.100.1", now)
		lim.Reset("198.51.100.1")
	}
	if lim.Len() != 0 || lim.ListLen() != 0 {
		t.Fatalf("VisitorAuthLimiter leaked memory: entries=%d list=%d", lim.Len(), lim.ListLen())
	}

	id, _ := GenerateEphemeralIdentity()
	pol, _ := proxy.NewDestinationPolicy("http://127.0.0.1:8080", "")
	hp, _ := proxy.NewHTTPProxy(proxy.HTTPProxyOptions{Policy: pol})
	var mu sync.Mutex
	var lastCodes []string
	ag, err := New(Config{
		NodeID:       "nas",
		AccessSecret: "strong-secret-v7",
		Identity:     id,
		HTTPProxy:    hp,
		SendSignal: func(v any) error {
			if e, ok := v.(signaling.ErrorDTO); ok {
				mu.Lock()
				lastCodes = append(lastCodes, e.Code)
				mu.Unlock()
			}
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ag.Close()

	// Locked-out IP must be rejected before creating a PeerConnection.
	for f := 0; f < visitorAuthMaxFailures; f++ {
		ag.authLimiter.RecordFailure("198.51.100.77", time.Now())
	}
	validDesc := &signaling.SessionDescriptor{
		FP:         strings.Repeat("ab", 32),
		IceUfrag:   "ufrag1234",
		IcePwd:     "password1234567890123456",
		Setup:      "actpass",
		Mid:        "0",
		SCTPPort:   5000,
		MaxMsgSize: 262144,
		SDPVer:     3,
	}
	for i := 0; i < 5; i++ {
		ag.HandleOffer(signaling.OfferRelayDTO{
			Type:      signaling.TypeOffer,
			NodeID:    "nas",
			SessionID: "sess-attack",
			ClientIP:  "198.51.100.77",
			Desc:      validDesc,
			Nonce:     "0123456789abcdef0123",
		})
	}
	mu.Lock()
	if len(lastCodes) != 5 || lastCodes[0] != "RATE_LIMITED" || lastCodes[4] != "RATE_LIMITED" {
		t.Fatalf("locked-out client bypassed VisitorAuthLimiter: codes=%v", lastCodes)
	}
	mu.Unlock()

	// Concurrent HandleCandidate + disconnectCapabilitySessions must never AB-BA deadlock.
	fakeSess := &VisitorSession{
		signalSessionID: "cand-race",
		state:           StateHandshaking,
		offerInFlight:   true,
		pc:              &webrtc.PeerConnection{},
	}
	ag.sessMu.Lock()
	ag.sessions["cand-race"] = fakeSess
	ag.sessMu.Unlock()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 5000; i++ {
			ag.HandleCandidate(signaling.CandidateRelayDTO{
				SessionID: "cand-race",
				Candidate: "candidate:1 1 udp 1 127.0.0.1 9 typ host",
			})
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 5000; i++ {
			ag.disconnectCapabilitySessions("other-jti")
		}
	}()
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("AB-BA deadlock between HandleCandidate and disconnectCapabilitySessions")
	}
	ag.sessMu.Lock()
	delete(ag.sessions, "cand-race")
	ag.sessMu.Unlock()

	// Plaintext ws:// with SIGNAL_SECRET to non-loopback host must fail closed.
	if _, err := New(Config{
		NodeID:       "nas",
		SignalURL:    "ws://signal.example.com/ws",
		SignalSecret: "signal-secret-16bytes-ok",
		AllowPublic:  true,
		Identity:     id,
		HTTPProxy:    hp,
	}); err == nil || !strings.Contains(err.Error(), "plaintext") {
		t.Fatalf("expected plaintext ws:// with SIGNAL_SECRET to non-loopback host to fail closed, got err=%v", err)
	}
}

func TestCapabilityRevocationTOCTOUAndContinuousEnforcement(t *testing.T) {
	id, _ := GenerateEphemeralIdentity()
	pol, _ := proxy.NewDestinationPolicy("http://127.0.0.1:18080", "")
	hp, _ := proxy.NewHTTPProxy(proxy.HTTPProxyOptions{Policy: pol})
	ag, err := New(Config{
		NodeID:       "nas",
		AccessSecret: "owner-pass",
		Identity:     id,
		HTTPProxy:    hp,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ag.Close()

	capPayload := CapabilityPayload{
		V: CapabilityVersion, JTI: "jti-live-revoke", Node: "nas",
		Exp: time.Now().Add(time.Hour).Unix(), PathPrefix: "/", Readonly: true, MaxConns: 2,
	}
	if err := ag.capStore.Track(capPayload); err != nil {
		t.Fatal(err)
	}

	// Authenticated capability session: once capStore.Revoke is called, dispatchStream must reject immediately.
	var gotReset protocol.ErrorCode
	resetCh := make(chan protocol.ErrorCode, 1)
	clientMux := mux.New(mux.Config{PoolSize: 1})
	serverMux := mux.New(mux.Config{PoolSize: 1})
	defer clientMux.Close()
	defer serverMux.Close()

	c2s := make(chan []byte, 32)
	s2c := make(chan []byte, 32)
	go func() {
		for b := range c2s {
			serverMux.HandleLaneMessage(0, b)
		}
	}()
	go func() {
		for b := range s2c {
			if f, derr := protocol.Decode(b); derr == nil && f.Type == protocol.TypeReset {
				if code, cerr := protocol.DecodeResetPayload(f.Payload); cerr == nil {
					select {
					case resetCh <- code:
					default:
					}
				}
			}
			clientMux.HandleLaneMessage(0, b)
		}
	}()
	clientMux.AttachLaneDC(0, &chanDC{ch: c2s})
	serverMux.AttachLaneDC(0, &chanDC{ch: s2c})

	sess := &VisitorSession{
		signalSessionID: "cap-sess-1",
		state:           StateAuthenticated,
		role:            "capability",
		capJTI:          capPayload.JTI,
		capExp:          capPayload.Exp,
		mux:             serverMux,
	}
	sess.authDone.Store(true)

	if err := ag.capStore.Revoke(capPayload.JTI); err != nil {
		t.Fatal(err)
	}

	// 1. GW-17: Revoked capability HTTP stream returns clean HTTP 403 Forbidden (instead of opaque stream reset -> 502).
	reqTLV, _ := protocol.EncodeRequestHeaders(&protocol.RequestHeaders{
		Kind: protocol.StreamKindHTTP, Method: "GET", Target: "/check",
	})
	httpStream, err := clientMux.OpenStream(reqTLV, false)
	if err != nil {
		t.Fatal(err)
	}
	st, err := serverMux.AcceptStream(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	ag.dispatchStream(sess, st)

	respRaw, err := httpStream.ReadResponseHeaders(context.Background())
	if err != nil {
		t.Fatalf("GW-17: revoked capability HTTP stream failed instead of returning HTTP 403: %v", err)
	}
	respHdr, err := protocol.DecodeResponseHeaders(respRaw)
	if err != nil {
		t.Fatal(err)
	}
	if respHdr.Status != http.StatusForbidden {
		t.Fatalf("expected HTTP 403 on revoked capability HTTP stream, got %d", respHdr.Status)
	}
	_ = httpStream.Close()

	// 2. Revoked capability WebSocket stream MUST still fail closed with RESET(ErrCodeAuthRequired).
	wsTLV, _ := protocol.EncodeRequestHeaders(&protocol.RequestHeaders{
		Kind: protocol.StreamKindWS, Method: "GET", Target: "/ws",
	})
	_, err = clientMux.OpenStream(wsTLV, false)
	if err != nil {
		t.Fatal(err)
	}
	stWS, err := serverMux.AcceptStream(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	ag.dispatchStream(sess, stWS)

	select {
	case gotReset = <-resetCh:
	case <-time.After(time.Second):
		t.Fatal("revoked capability WS stream did not receive RESET")
	}
	if gotReset != protocol.ErrCodeAuthRequired {
		t.Fatalf("expected ErrCodeAuthRequired on revoked capability WS stream, got %v", gotReset)
	}
}

type pionTestSession struct {
	ag           *Agent
	clientPC     *webrtc.PeerConnection
	ctrlDC       *webrtc.DataChannel
	poolDCs      []*webrtc.DataChannel
	offerDesc    *signaling.SessionDescriptor
	answer       signaling.AnswerRelayDTO
	visitorNonce string
	cleanup      func()
}

func startPionTestHandshake(t *testing.T, backendURL, accessSecret, sessionID string, poolSize int) *pionTestSession {
	t.Helper()
	pol, err := proxy.NewDestinationPolicy(backendURL, "")
	if err != nil {
		t.Fatal(err)
	}
	hp, err := proxy.NewHTTPProxy(proxy.HTTPProxyOptions{Policy: pol})
	if err != nil {
		t.Fatal(err)
	}
	id, err := GenerateEphemeralIdentity()
	if err != nil {
		t.Fatal(err)
	}

	answerCh := make(chan signaling.AnswerRelayDTO, 1)
	candCh := make(chan signaling.CandidateRelayDTO, 64)

	ag, err := New(Config{
		NodeID:       "nas",
		AccessSecret: accessSecret,
		Identity:     id,
		HTTPProxy:    hp,
		ICEMDNS:      false,
		STUNServers:  []string{},
		PoolSize:     poolSize,
		SendSignal: func(v any) error {
			switch m := v.(type) {
			case signaling.AnswerRelayDTO:
				answerCh <- m
			case signaling.CandidateRelayDTO:
				select {
				case candCh <- m:
				default:
				}
			}
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	clientPC, err := webrtc.NewPeerConnection(webrtc.Configuration{})
	if err != nil {
		ag.Close()
		t.Fatal(err)
	}

	neg, ord := true, true
	cid := protocol.ControlChannelID
	ctrlDC, err := clientPC.CreateDataChannel(protocol.ControlChannelLabel, &webrtc.DataChannelInit{
		Negotiated: &neg, ID: &cid, Ordered: &ord,
	})
	if err != nil {
		_ = clientPC.Close()
		ag.Close()
		t.Fatal(err)
	}
	poolDCs := make([]*webrtc.DataChannel, poolSize)
	for i := 0; i < poolSize; i++ {
		pid := protocol.PoolChannelID(i)
		dc, err := clientPC.CreateDataChannel(protocol.PoolChannelLabel(i), &webrtc.DataChannelInit{
			Negotiated: &neg, ID: &pid, Ordered: &ord,
		})
		if err != nil {
			_ = clientPC.Close()
			ag.Close()
			t.Fatal(err)
		}
		poolDCs[i] = dc
	}

	clientPC.OnICECandidate(func(c *webrtc.ICECandidate) {
		if c == nil {
			return
		}
		j := c.ToJSON()
		var idx *int
		if j.SDPMLineIndex != nil {
			v := int(*j.SDPMLineIndex)
			idx = &v
		}
		mid := ""
		if j.SDPMid != nil {
			mid = *j.SDPMid
		}
		ag.HandleCandidate(signaling.CandidateRelayDTO{
			Type:          signaling.TypeCandidate,
			NodeID:        "nas",
			SessionID:     sessionID,
			Candidate:     j.Candidate,
			SDPMid:        mid,
			SDPMLineIndex: idx,
		})
	})

	offer, err := clientPC.CreateOffer(nil)
	if err != nil {
		_ = clientPC.Close()
		ag.Close()
		t.Fatal(err)
	}
	if err := clientPC.SetLocalDescription(offer); err != nil {
		_ = clientPC.Close()
		ag.Close()
		t.Fatal(err)
	}
	offerDesc, err := ExtractSessionDescriptor(offer.SDP, 2)
	if err != nil {
		_ = clientPC.Close()
		ag.Close()
		t.Fatal(err)
	}

	visitorNonce := randomTokenB64(32)
	go ag.HandleOffer(signaling.OfferRelayDTO{
		Type:      signaling.TypeOffer,
		NodeID:    "nas",
		SessionID: sessionID,
		ClientIP:  "198.51.100.50",
		Desc:      offerDesc,
		Nonce:     visitorNonce,
	})

	var ans signaling.AnswerRelayDTO
	select {
	case ans = <-answerCh:
	case <-time.After(5 * time.Second):
		_ = clientPC.Close()
		ag.Close()
		t.Fatal("timed out waiting for Answer")
	}

	ansSDP, err := SynthesizeSDP(ans.Desc, false)
	if err != nil {
		_ = clientPC.Close()
		ag.Close()
		t.Fatal(err)
	}
	if err := clientPC.SetRemoteDescription(webrtc.SessionDescription{Type: webrtc.SDPTypeAnswer, SDP: ansSDP}); err != nil {
		_ = clientPC.Close()
		ag.Close()
		t.Fatal(err)
	}
	stopCand := make(chan struct{})
	go func() {
		for {
			select {
			case <-stopCand:
				return
			case c := <-candCh:
				init := webrtc.ICECandidateInit{Candidate: c.Candidate}
				if c.SDPMid != "" {
					m := c.SDPMid
					init.SDPMid = &m
				}
				if c.SDPMLineIndex != nil {
					u := uint16(*c.SDPMLineIndex)
					init.SDPMLineIndex = &u
				}
				_ = clientPC.AddICECandidate(init)
			}
		}
	}()

	return &pionTestSession{
		ag:           ag,
		clientPC:     clientPC,
		ctrlDC:       ctrlDC,
		poolDCs:      poolDCs,
		offerDesc:    offerDesc,
		answer:       ans,
		visitorNonce: visitorNonce,
		cleanup: func() {
			close(stopCand)
			_ = clientPC.Close()
			ag.Close()
		},
	}
}

func TestPreAuthPoolDCBlocked(t *testing.T) {
	var backendHits atomic.Int32
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		backendHits.Add(1)
		w.WriteHeader(200)
	}))
	defer backend.Close()

	h := startPionTestHandshake(t, backend.URL, "secret-pass-preauth", "unauth-1", 2)
	defer h.cleanup()

	pool0 := h.poolDCs[0]
	poolOpen := make(chan struct{})
	poolClosed := make(chan struct{})
	if pool0.ReadyState() == webrtc.DataChannelStateOpen {
		close(poolOpen)
	} else {
		pool0.OnOpen(func() {
			select {
			case <-poolOpen:
			default:
				close(poolOpen)
			}
		})
	}
	pool0.OnClose(func() {
		select {
		case <-poolClosed:
		default:
			close(poolClosed)
		}
	})

	select {
	case <-poolOpen:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for pool DC open")
	}

	// Send an HTTP HEADERS frame on Pool DC before completing SPAKE2+ auth.
	reqTLV, _ := protocol.EncodeRequestHeaders(&protocol.RequestHeaders{
		Kind: protocol.StreamKindHTTP, Method: "GET", Target: "/secret",
	})
	wire, _ := (&protocol.Frame{StreamID: 1, Type: protocol.TypeHeaders, Flags: protocol.FlagFin, Payload: reqTLV}).Encode()
	_ = pool0.Send(wire)

	// Agent must terminate the unauthenticated session and never hit backend.
	select {
	case <-poolClosed:
	case <-time.After(3 * time.Second):
		t.Fatal("pre-auth Pool DC traffic did not terminate unauthenticated session")
	}
	if backendHits.Load() != 0 {
		t.Fatalf("pre-auth Pool DC traffic reached backend %d times", backendHits.Load())
	}
}

func TestAgentV7_EndToEnd_RealPionSPAKE2P_StructuredSDP_DTLSBind_AndHTTPProxy(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "admin_sid", Value: "secret-cookie", Path: "/", HttpOnly: true})
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, "hello-v7:"+r.URL.Path+":"+r.Header.Get("Cookie"))
	}))
	defer backend.Close()

	const poolSize = 4
	h := startPionTestHandshake(t, backend.URL, "owner-pass-2026", "client-1", poolSize)
	defer h.cleanup()

	// Verify Pure Ed25519 structured transcript signature.
	pk, err := VerifyAnswerTranscript(h.answer.PK, "nas", h.visitorNonce, h.offerDesc, h.answer.Desc, h.answer.Sig)
	if err != nil {
		t.Fatalf("Ed25519 structured answer transcript verification failed: %v", err)
	}
	if PKHashFromPublicKey(pk) != h.ag.Identity().PKHash() {
		t.Fatal("pinned PKHash mismatch")
	}

	type authResDTO struct {
		OK                bool   `json:"ok"`
		ConfirmV          string `json:"confirm_v"`
		Role              string `json:"role"`
		CookieResumeToken string `json:"cookie_resume_token"`
	}
	type capRespDTO struct {
		OK     bool   `json:"ok"`
		Token  string `json:"token"`
		PKHash string `json:"pk_hash"`
	}
	authResultCh := make(chan authResDTO, 1)
	capRespCh := make(chan capRespDTO, 1)
	goAwayCh := make(chan protocol.ErrorCode, 1)
	var expectedConfirmV []byte

	var clientMux *mux.Mux
	clientMux = mux.New(mux.Config{
		PoolSize: poolSize,
		OnGoAway: func(code protocol.ErrorCode) {
			select {
			case goAwayCh <- code:
			default:
			}
		},
		OnControlFrame: func(frame *protocol.Frame) {
			switch frame.Type {
			case protocol.TypeAuthChallenge:
				var chal struct {
					AgentNonce string `json:"agent_nonce"`
					ShareV     string `json:"share_v"`
				}
				_ = json.Unmarshal(frame.Payload, &chal)
				shareV, _ := base64.RawURLEncoding.DecodeString(chal.ShareV)
				creds, err := DeriveSPAKE2PProverCreds("owner-pass-2026", "nas", h.answer.PK)
				if err != nil {
					t.Errorf("DeriveSPAKE2PProverCreds failed: %v", err)
					return
				}
				ctxBytes, err := BuildSPAKE2PContext("nas", h.offerDesc.FP, h.answer.Desc.FP, h.answer.PK, h.visitorNonce, chal.AgentNonce)
				if err != nil {
					t.Errorf("BuildSPAKE2PContext failed: %v", err)
					return
				}
				shareP, confirmP, wantCV, _, err := SPAKE2PProverCompute(creds, ctxBytes, shareV)
				if err != nil {
					t.Errorf("SPAKE2PProverCompute failed: %v", err)
					return
				}
				expectedConfirmV = wantCV
				respRaw, _ := json.Marshal(authResponseEnvelope{
					Method:   "spake2p",
					ShareP:   base64.RawURLEncoding.EncodeToString(shareP),
					ConfirmP: base64.RawURLEncoding.EncodeToString(confirmP),
				})
				_ = clientMux.SendControlFrame(protocol.TypeAuthResponse, respRaw)
			case protocol.TypeAuthResult:
				var res authResDTO
				_ = json.Unmarshal(frame.Payload, &res)
				authResultCh <- res
			case protocol.TypeCapResp:
				var cr capRespDTO
				_ = json.Unmarshal(frame.Payload, &cr)
				capRespCh <- cr
			}
		},
	})
	defer clientMux.Close()

	clientMux.AttachControlDC(h.ctrlDC)
	h.ctrlDC.OnMessage(func(msg webrtc.DataChannelMessage) { clientMux.HandleControlMessage(msg.Data) })
	for i, pdc := range h.poolDCs {
		idx := i
		dc := pdc
		if dc.ReadyState() == webrtc.DataChannelStateOpen {
			clientMux.AttachLaneDC(idx, dc)
		} else {
			dc.OnOpen(func() {
				clientMux.AttachLaneDC(idx, dc)
			})
		}
		dc.OnMessage(func(msg webrtc.DataChannelMessage) { clientMux.HandleLaneMessage(idx, msg.Data) })
	}

	var authRes authResDTO
	select {
	case authRes = <-authResultCh:
	case <-time.After(8 * time.Second):
		t.Fatal("timed out waiting for in-DTLS SPAKE2+ AUTH_RESULT")
	}
	if !authRes.OK || authRes.Role != "owner" || authRes.CookieResumeToken == "" {
		t.Fatalf("unexpected AUTH_RESULT: %+v", authRes)
	}
	gotCV, err := base64.RawURLEncoding.DecodeString(authRes.ConfirmV)
	if err != nil || !bytes.Equal(gotCV, expectedConfirmV) {
		t.Fatalf("SPAKE2+ verifier mutual confirmation mismatch")
	}

	// Request 1: sets HttpOnly cookie in Agent ProxyCookieJar.
	req1, _ := protocol.EncodeRequestHeaders(&protocol.RequestHeaders{Kind: protocol.StreamKindHTTP, FetchCtx: protocol.FetchCtxSameOriginClient, Method: "GET", Target: "/first"})
	st1, err := clientMux.OpenStream(req1, false)
	if err != nil {
		t.Fatal(err)
	}
	rh1, err := st1.ReadResponseHeaders(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	resp1, _ := protocol.DecodeResponseHeaders(rh1)
	body1, _ := io.ReadAll(st1)
	_ = st1.Close()
	if resp1.Status != 200 || !strings.HasPrefix(string(body1), "hello-v7:/first:") {
		t.Fatalf("unexpected req1: status=%d body=%q", resp1.Status, string(body1))
	}

	// Request 2: verifies HttpOnly admin_sid cookie is automatically sent by Agent's ProxyCookieJar.
	req2, _ := protocol.EncodeRequestHeaders(&protocol.RequestHeaders{Kind: protocol.StreamKindHTTP, FetchCtx: protocol.FetchCtxSameOriginClient, Method: "GET", Target: "/second"})
	st2, err := clientMux.OpenStream(req2, false)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = st2.ReadResponseHeaders(context.Background())
	body2, _ := io.ReadAll(st2)
	_ = st2.Close()
	if !strings.Contains(string(body2), "admin_sid=secret-cookie") {
		t.Fatalf("HttpOnly cookie missing on 2nd request: %q", string(body2))
	}

	// Owner mints a capability token over DTLS p2pctrl.
	mintReq, _ := json.Marshal(capReqEnvelope{
		ReqID: "m1", Action: "mint", TTLSec: 3600, PathPrefix: "/shared", Readonly: true,
	})
	_ = clientMux.SendControlFrame(protocol.TypeCapReq, mintReq)
	select {
	case cr := <-capRespCh:
		if !cr.OK || cr.Token == "" || cr.PKHash != h.ag.Identity().PKHash() {
			t.Fatalf("DTLS CAP_REQ mint failed: %+v", cr)
		}
		if _, err := h.ag.Identity().VerifyCapability(cr.Token, "nas", time.Now()); err != nil {
			t.Fatalf("minted capability failed verify: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for CAP_RESP")
	}

	// Graceful Agent shutdown MUST emit GOAWAY(GOING_AWAY) before closing DataChannels.
	h.ag.Close()
	select {
	case code := <-goAwayCh:
		if code != protocol.ErrCodeGoingAway {
			t.Fatalf("expected GOAWAY(GOING_AWAY), got %v", code)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for GOAWAY on graceful Agent.Close()")
	}
}

func TestRegression_P1_AuthResultBoundedWithinMaxControlJSONSize(t *testing.T) {
	// Populate a valid ProxyCookieJar with 35 RFC 6265 cookies containing `<` (which Go's default
	// encoding/json would expand 6x into `\u003c`, exploding past MaxControlJSONSize = 128 KiB).
	jar := proxy.NewProxyCookieJar()
	targetURL := mustParseTestURL("https://app.example.com/")
	val := strings.Repeat("<", 1500)
	for i := 0; i < 40; i++ {
		jar.SaveResponseCookies(targetURL, []string{
			"c" + string(rune('a'+i/26)) + string(rune('a'+i%26)) + "=" + val + "; Path=/",
		})
	}
	// Also append huge client cookies to push raw JSON past 128 KiB even without HTML escaping.
	var bigDeltas []proxy.CookieDelta
	bigDeltas = append(bigDeltas, jar.ExportNonHttpOnlySnapshot(targetURL)...)
	for i := 0; i < 80; i++ {
		bigDeltas = append(bigDeltas, proxy.CookieDelta{
			Op:    "set",
			Name:  "extra_" + strings.Repeat("k", 20) + string(rune('0'+i%10)),
			Value: strings.Repeat("v", 2000),
			Path:  "/",
		})
	}

	raw, err := marshalBoundedAuthResult("owner", "resume-tok", "", BackendMeta{
		NodeID:              "demo",
		BackendOrigin:       "https://app.example.com",
		CookieSecureContext: proxy.IsSecureCookieOrigin(targetURL),
		InitialCookies:      bigDeltas,
	})
	if err != nil {
		t.Fatalf("marshalBoundedAuthResult failed: %v", err)
	}
	if len(raw) > protocol.MaxControlJSONSize {
		t.Fatalf("P1-6 regression: AUTH_RESULT exceeded MaxControlJSONSize: got %d > %d", len(raw), protocol.MaxControlJSONSize)
	}
	if bytes.Contains(raw, []byte(`\u003c`)) {
		t.Fatal("expected SetEscapeHTML(false) to avoid 6x JSON escaping bloat")
	}

	var decoded struct {
		OK   bool        `json:"ok"`
		Meta BackendMeta `json:"meta"`
	}
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("unmarshal AUTH_RESULT: %v", err)
	}
	if !decoded.OK || !decoded.Meta.CookieSecureContext || len(decoded.Meta.InitialCookies) == 0 {
		t.Fatalf("unexpected decoded AUTH_RESULT: ok=%v secure=%v cookies=%d", decoded.OK, decoded.Meta.CookieSecureContext, len(decoded.Meta.InitialCookies))
	}

	if got, err := NormalizeAndValidateCapPathPrefix("api/v1"); err != nil || got != "/api/v1" {
		t.Fatalf("expected leading slash on cap path prefix, got %q err=%v", got, err)
	}
	if got, err := NormalizeAndValidateCapPathPrefix("  "); err != nil || got != "" {
		t.Fatalf("expected empty cap path prefix, got %q err=%v", got, err)
	}
}

func mustParseTestURL(raw string) *url.URL {
	u, err := url.Parse(raw)
	if err != nil {
		panic(err)
	}
	return u
}

type syncLogBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (s *syncLogBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.Write(p)
}

func (s *syncLogBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.String()
}

func TestAgent_TargetSubpathMetaAndVisitorLifecycleLogs(t *testing.T) {
	// Negative: sanitizeLogField must strip CR/LF/control/whitespace and cap length.
	if got := sanitizeLogField("sess-1\r\n[Agent] FAKE LOG\t "); got != "sess-1[Agent]FAKELOG" {
		t.Fatalf("sanitizeLogField failed to strip control/whitespace: got %q", got)
	}
	if got := sanitizeLogField("   \r\n\t"); got != "unknown" {
		t.Fatalf("sanitizeLogField empty fallback mismatch: got %q", got)
	}

	// Verify marshalBoundedAuthResult preserves TargetSubpath even under heavy cookie truncation.
	rawBounded, err := marshalBoundedAuthResult("owner", "rtok", "", BackendMeta{
		NodeID:        "sub",
		BackendOrigin: "https://app.example.com",
		TargetSubpath: "/subapp",
	})
	if err != nil {
		t.Fatalf("marshalBoundedAuthResult: %v", err)
	}
	var boundedDec struct {
		Meta BackendMeta `json:"meta"`
	}
	if err := json.Unmarshal(rawBounded, &boundedDec); err != nil || boundedDec.Meta.TargetSubpath != "/subapp" {
		t.Fatalf("TargetSubpath lost in AUTH_RESULT: %q (%v)", string(rawBounded), err)
	}

	// Real Pion DTLS + SPAKE2+ handshake with subpath target + slog capture.
	var logBuf syncLogBuffer
	origLogger := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelInfo})))
	defer slog.SetDefault(origLogger)

	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "ok:"+r.URL.Path)
	}))
	defer backend.Close()

	const accessSecret = "secret-subpath-never-log"
	h := startPionTestHandshake(t, backend.URL+"/subapp", accessSecret, "sess-sub-1", 4)
	defer h.cleanup()

	type authResDTO struct {
		OK   bool        `json:"ok"`
		Role string      `json:"role"`
		Meta BackendMeta `json:"meta"`
	}
	authResultCh := make(chan authResDTO, 1)

	var clientMux *mux.Mux
	clientMux = mux.New(mux.Config{
		PoolSize: 4,
		OnControlFrame: func(frame *protocol.Frame) {
			switch frame.Type {
			case protocol.TypeAuthChallenge:
				var chal struct {
					AgentNonce string `json:"agent_nonce"`
					ShareV     string `json:"share_v"`
				}
				_ = json.Unmarshal(frame.Payload, &chal)
				shareV, _ := base64.RawURLEncoding.DecodeString(chal.ShareV)
				creds, err := DeriveSPAKE2PProverCreds(accessSecret, "nas", h.answer.PK)
				if err != nil {
					t.Errorf("DeriveSPAKE2PProverCreds: %v", err)
					return
				}
				ctxBytes, _ := BuildSPAKE2PContext("nas", h.offerDesc.FP, h.answer.Desc.FP, h.answer.PK, h.visitorNonce, chal.AgentNonce)
				shareP, confirmP, _, _, _ := SPAKE2PProverCompute(creds, ctxBytes, shareV)
				respRaw, _ := json.Marshal(authResponseEnvelope{
					Method:   "spake2p",
					ShareP:   base64.RawURLEncoding.EncodeToString(shareP),
					ConfirmP: base64.RawURLEncoding.EncodeToString(confirmP),
				})
				_ = clientMux.SendControlFrame(protocol.TypeAuthResponse, respRaw)
			case protocol.TypeAuthResult:
				var res authResDTO
				_ = json.Unmarshal(frame.Payload, &res)
				authResultCh <- res
			}
		},
	})
	defer clientMux.Close()

	clientMux.AttachControlDC(h.ctrlDC)
	h.ctrlDC.OnMessage(func(msg webrtc.DataChannelMessage) { clientMux.HandleControlMessage(msg.Data) })

	var authRes authResDTO
	select {
	case authRes = <-authResultCh:
	case <-time.After(8 * time.Second):
		t.Fatal("timed out waiting for AUTH_RESULT")
	}
	if !authRes.OK || authRes.Role != "owner" {
		t.Fatalf("unexpected AUTH_RESULT: %+v", authRes)
	}
	if authRes.Meta.TargetSubpath != "/subapp" {
		t.Fatalf("expected AUTH_RESULT meta.targetSubpath=/subapp, got %q", authRes.Meta.TargetSubpath)
	}

	// Exercise rejected auth logging via a second synthetic session.
	badSess := &VisitorSession{
		signalSessionID: "sess-bad\r\ninject",
		clientIP:        "198.51.100.7",
		state:           StateHandshaking,
		challengeReady:  true,
		mux:             mux.New(mux.Config{PoolSize: 1}),
	}
	defer badSess.mux.Close()
	h.ag.rejectDTLSAuth(badSess, "AUTH_FAILED", "invalid access password", 0)

	// Close agent -> triggers Visitor disconnected log for authenticated session.
	h.ag.Close()

	logs := logBuf.String()
	if !strings.Contains(logs, `msg="Visitor connected"`) || !strings.Contains(logs, "session=sess-sub-1 remote=198.51.100.50 role=owner") {
		t.Fatalf("missing Visitor connected slog entry; got:\n%s", logs)
	}
	if !strings.Contains(logs, `msg="Visitor auth rejected"`) || !strings.Contains(logs, "session=sess-badinject remote=198.51.100.7 code=AUTH_FAILED") {
		t.Fatalf("missing sanitized Visitor auth rejected slog entry; got:\n%s", logs)
	}
	if !strings.Contains(logs, `msg="Visitor disconnected"`) || !strings.Contains(logs, "session=sess-sub-1 remote=198.51.100.50 role=owner duration=") {
		t.Fatalf("missing Visitor disconnected slog entry; got:\n%s", logs)
	}
	if strings.Contains(logs, accessSecret) {
		t.Fatalf("access secret leaked into agent logs!")
	}
	// Ensure no unescaped fake injected line appeared.
	if strings.Contains(logs, "\ninject ") {
		t.Fatalf("CRLF log injection not neutralized:\n%s", logs)
	}
	_ = os.Stderr
}

func TestV51Wave2_AgentMetricsExpansion(t *testing.T) {
	// 1. Real Pion DTLS handshake + HTTP request exercises TxBytesTotal, RxBytesTotal, UpstreamErrorsTotal, and build_info.
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "hello-metrics-payload")
	}))
	upstreamURL := upstream.URL
	upstream.Close() // Force deterministic upstream dial error -> UpstreamErrorsTotal increments!

	id, err := GenerateEphemeralIdentity()
	if err != nil {
		t.Fatal(err)
	}
	pol, err := proxy.NewDestinationPolicy(upstreamURL, "")
	if err != nil {
		t.Fatal(err)
	}
	agentMetrics := &Metrics{}
	hp, err := proxy.NewHTTPProxy(proxy.HTTPProxyOptions{
		Policy:          pol,
		OnUpstreamError: func() { agentMetrics.UpstreamErrorsTotal.Add(1) },
	})
	if err != nil {
		t.Fatal(err)
	}
	ag, err := New(Config{
		NodeID:      "metricsnode",
		AllowPublic: true,
		Identity:    id,
		HTTPProxy:   hp,
		Version:     `v5.1.0-test"quote`,
		Metrics:     agentMetrics,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ag.Close()

	// Exercise mux TX tracking + upstream error hook through real HTTPProxy.HandleStream.
	cMux, sMux := newPairedTestMuxesWithTx(t, &ag.Metrics().TxBytesTotal)
	defer cMux.Close()
	defer sMux.Close()
	reqRaw, err := protocol.EncodeRequestHeaders(&protocol.RequestHeaders{
		Kind:   protocol.StreamKindHTTP,
		Method: http.MethodGet,
		Target: "/fail",
	})
	if err != nil {
		t.Fatal(err)
	}
	cs, err := cMux.OpenStream(reqRaw, false)
	if err != nil {
		t.Fatal(err)
	}
	ss, err := sMux.AcceptStream(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	reqHdr, err := protocol.DecodeRequestHeaders(ss.TakeHeadersRaw())
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		hp.HandleStream(ss, reqHdr, "198.51.100.9", nil, nil, false)
	}()
	rawResp, err := cs.ReadResponseHeaders(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	resp, err := protocol.DecodeResponseHeaders(rawResp)
	if err != nil || resp.Status != http.StatusBadGateway {
		t.Fatalf("expected 502 from closed upstream, got status=%d err=%v", resp.Status, err)
	}
	_, _ = io.ReadAll(cs)
	<-done

	if ag.Metrics().TxBytesTotal.Load() == 0 {
		t.Fatal("expected TxBytesTotal > 0 after mux response frame transmission")
	}
	if ag.Metrics().UpstreamErrorsTotal.Load() != 1 {
		t.Fatalf("expected UpstreamErrorsTotal == 1, got %d", ag.Metrics().UpstreamErrorsTotal.Load())
	}

	// 2. Verify real Pion handshake increments both TxBytesTotal and RxBytesTotal.
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	defer backend.Close()
	h := startPionTestHandshake(t, backend.URL, "metrics-pass-1234", "sess-metrics-1", 2)
	defer h.cleanup()

	gotChal := make(chan struct{}, 1)
	h.ctrlDC.OnMessage(func(msg webrtc.DataChannelMessage) {
		select {
		case gotChal <- struct{}{}:
		default:
		}
	})
	select {
	case <-gotChal:
	case <-time.After(8 * time.Second):
		t.Fatal("timed out waiting for control channel frame")
	}
	// Send a valid control PING/frame so Agent's ctrlDC.OnMessage counts RX bytes too.
	pingPkt, _ := (&protocol.Frame{StreamID: 0, Type: protocol.TypePing, Payload: protocol.EncodePingPayload(1)}).Encode()
	if err := h.ctrlDC.Send(pingPkt); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && h.ag.Metrics().RxBytesTotal.Load() == 0 {
		time.Sleep(15 * time.Millisecond)
	}
	if h.ag.Metrics().TxBytesTotal.Load() == 0 || h.ag.Metrics().RxBytesTotal.Load() == 0 {
		t.Fatalf("expected non-zero Tx/Rx bytes on real DataChannel, got tx=%d rx=%d",
			h.ag.Metrics().TxBytesTotal.Load(), h.ag.Metrics().RxBytesTotal.Load())
	}

	// 3. Verify WSProxy OnUpstreamError: upstream HTTP 403 must NOT increment counter, whereas closed-backend 502 MUST increment.
	ws403Server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "forbidden", http.StatusForbidden)
	}))
	defer ws403Server.Close()
	ws403Pol, err := proxy.NewDestinationPolicy(ws403Server.URL, "")
	if err != nil {
		t.Fatal(err)
	}
	ws403Proxy, err := proxy.NewWSProxy(proxy.WSProxyOptions{
		Policy:          ws403Pol,
		OnUpstreamError: func() { agentMetrics.UpstreamErrorsTotal.Add(1) },
	})
	if err != nil {
		t.Fatal(err)
	}
	wcMux, wsMux := newPairedTestMuxesWithTx(t, nil)
	defer wcMux.Close()
	defer wsMux.Close()
	wsReqRaw, _ := protocol.EncodeRequestHeaders(&protocol.RequestHeaders{
		Kind:   protocol.StreamKindWS,
		Method: http.MethodGet,
		Target: "/ws",
	})
	wcs, err := wcMux.OpenStream(wsReqRaw, false)
	if err != nil {
		t.Fatal(err)
	}
	wss, err := wsMux.AcceptStream(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	wsReqHdr, _ := protocol.DecodeRequestHeaders(wss.TakeHeadersRaw())
	wsDone := make(chan struct{})
	go func() {
		defer close(wsDone)
		ws403Proxy.HandleStream(wss, wsReqHdr, "198.51.100.9", nil, nil)
	}()
	wsRespRaw, err := wcs.ReadResponseHeaders(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	wsResp, _ := protocol.DecodeResponseHeaders(wsRespRaw)
	<-wsDone
	if wsResp.Status != http.StatusForbidden {
		t.Fatalf("expected 403 from WS upstream, got %d", wsResp.Status)
	}
	if ag.Metrics().UpstreamErrorsTotal.Load() != 1 {
		t.Fatalf("WS upstream 403 must NOT increment UpstreamErrorsTotal, got %d", ag.Metrics().UpstreamErrorsTotal.Load())
	}

	// 4. Verify real RunSignalingLoop updates SignalingConnected (0->1->0->1->0) and SignalingReconnectsTotal (>=1).
	sigSrv, err := signaling.NewSignalServer(signaling.ServerOptions{
		Addr:                 "127.0.0.1:0",
		DevMode:              true,
		AllowAnonymousAgents: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer sigSrv.Shutdown()
	sigTS := httptest.NewServer(sigSrv.Handler())
	defer sigTS.Close()

	sigID, err := GenerateEphemeralIdentity()
	if err != nil {
		t.Fatal(err)
	}
	sigAgent, err := New(Config{
		NodeID:      "sigmetrics",
		SignalURL:   "ws" + strings.TrimPrefix(sigTS.URL, "http") + "/ws",
		AllowPublic: true,
		Identity:    sigID,
		HTTPProxy:   hp,
		Version:     `v5.1.0-test"quote`,
		Metrics:     agentMetrics,
	})
	if err != nil {
		t.Fatal(err)
	}
	sigCtx, sigCancel := context.WithCancel(context.Background())
	loopDone := make(chan error, 1)
	go func() {
		loopDone <- sigAgent.RunSignalingLoop(sigCtx)
	}()

	waitMetric := func(cond func() bool, desc string) {
		t.Helper()
		dl := time.Now().Add(5 * time.Second)
		for time.Now().Before(dl) {
			if cond() {
				return
			}
			time.Sleep(15 * time.Millisecond)
		}
		t.Fatalf("timed out waiting for %s", desc)
	}
	waitMetric(func() bool { return agentMetrics.SignalingConnected.Load() == 1 }, "initial SignalingConnected == 1")
	if agentMetrics.SignalingReconnectsTotal.Load() != 0 {
		t.Fatalf("initial connect must not count as reconnect, got %d", agentMetrics.SignalingReconnectsTotal.Load())
	}

	// Force disconnect of the agent's active WS session so RunSignalingLoop really reconnects.
	sigSrv.Broker.CloseAll()
	// Recreate a fresh SignalServer on a second httptest? No, CloseAll closes sessions but sets broker closed;
	// so verify reconnect attempt increments SignalingReconnectsTotal and SignalingConnected drops to 0.
	waitMetric(func() bool { return agentMetrics.SignalingConnected.Load() == 0 }, "SignalingConnected == 0 after disconnect")
	waitMetric(func() bool { return agentMetrics.SignalingReconnectsTotal.Load() >= 1 }, "SignalingReconnectsTotal >= 1 after real reconnect attempt")

	sigCancel()
	<-loopDone

	reconnects := agentMetrics.SignalingReconnectsTotal.Load()
	if reconnects < 1 {
		t.Fatalf("expected SignalingReconnectsTotal >= 1 after real reconnect attempt, got %d", reconnects)
	}

	// 5. Verify Prometheus exposition formatting & label escaping across all metrics.
	prom := ag.Metrics().ExportPrometheus(4096)
	for _, want := range []string{
		"webrtc_agent_active_sessions ",
		"webrtc_agent_active_streams ",
		"webrtc_agent_auth_success_total ",
		"webrtc_agent_auth_failure_total ",
		"webrtc_agent_streams_served_total ",
		"webrtc_agent_mux_inbound_bytes 4096",
		"webrtc_agent_tx_bytes_total ",
		"webrtc_agent_rx_bytes_total ",
		"webrtc_agent_signaling_connected 0",
		fmt.Sprintf("webrtc_agent_signaling_reconnects_total %d", reconnects),
		"webrtc_agent_ice_failed_total 0",
		"webrtc_agent_upstream_errors_total 1",
		`webrtc_agent_build_info{version="v5.1.0-test\"quote"} 1`,
	} {
		if !strings.Contains(prom, want) {
			t.Fatalf("missing expected Prometheus metric line %q in:\n%s", want, prom)
		}
	}
}

func newPairedTestMuxesWithTx(t *testing.T, serverTx *atomic.Uint64) (*mux.Mux, *mux.Mux) {
	t.Helper()
	cToS := &chanDC{ch: make(chan []byte, 64)}
	sToC := &chanDC{ch: make(chan []byte, 64)}
	cMux := mux.New(mux.Config{PoolSize: 1})
	sMux := mux.New(mux.Config{PoolSize: 1, TxBytes: serverTx})
	cMux.AttachLaneDC(0, cToS)
	sMux.AttachLaneDC(0, sToC)
	stopPipe := make(chan struct{})
	t.Cleanup(func() { close(stopPipe) })
	go func() {
		for {
			select {
			case pkt := <-cToS.ch:
				sMux.HandleLaneMessage(0, pkt)
			case <-stopPipe:
				return
			}
		}
	}()
	go func() {
		for {
			select {
			case pkt := <-sToC.ch:
				cMux.HandleLaneMessage(0, pkt)
			case <-stopPipe:
				return
			}
		}
	}()
	return cMux, sMux
}

func TestRegression_Round3_NonOwnerCapReqRejectedExplicitly_And_FastCLIRevoke(t *testing.T) {
	dir := t.TempDir()
	stateFile := dir + "/cap-state.json"
	id, err := LoadOrCreateIdentity(dir + "/id.key")
	if err != nil {
		t.Fatal(err)
	}
	pol, err := proxy.NewDestinationPolicy("http://127.0.0.1:18080", "")
	if err != nil {
		t.Fatal(err)
	}
	hp, err := proxy.NewHTTPProxy(proxy.HTTPProxyOptions{Policy: pol})
	if err != nil {
		t.Fatal(err)
	}
	ag, err := New(Config{
		NodeID:      "r3node",
		AllowPublic: true,
		Identity:    id,
		StateFile:   stateFile,
		HTTPProxy:   hp,
		ICEMDNS:     false,
		STUNServers: nil,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ag.Close()

	// Seed a tracked capability so stateFile exists on disk.
	capPayload := CapabilityPayload{
		V:          CapabilityVersion,
		JTI:        "cap-r3-fast-revoke",
		Node:       "r3node",
		Exp:        time.Now().Add(time.Hour).Unix(),
		PathPrefix: "/pub",
		Readonly:   true,
	}
	if err := ag.capStore.Track(capPayload); err != nil {
		t.Fatalf("Track capability: %v", err)
	}
	beforeRaw, err := os.ReadFile(stateFile)
	if err != nil {
		t.Fatalf("read initial stateFile: %v", err)
	}

	makeCtrlPair := func() (*mux.Mux, chan map[string]any) {
		ch := make(chan map[string]any, 8)
		dc := &chanDC{ch: make(chan []byte, 16)}
		m := mux.New(mux.Config{PoolSize: 1})
		m.AttachControlDC(dc)
		go func() {
			for raw := range dc.ch {
				f, decErr := protocol.Decode(raw)
				if decErr != nil {
					continue
				}
				if f.Type == protocol.TypeCapResp {
					var obj map[string]any
					if json.Unmarshal(f.Payload, &obj) == nil {
						ch <- obj
					}
				}
			}
		}()
		return m, ch
	}

	// 1. Pre-auth session MUST still stay silent (zero unauthenticated amplification).
	preMux, preCh := makeCtrlPair()
	defer preMux.Close()
	preSess := &VisitorSession{
		signalSessionID: "sess-preauth",
		state:           StateHandshaking,
		role:            "",
		mux:             preMux,
	}
	ag.handleCapabilityRPC(preSess, []byte(`{"req_id":"pre-1","action":"list"}`))
	select {
	case resp := <-preCh:
		t.Fatalf("pre-auth CAP_REQ must stay silent, got %+v", resp)
	case <-time.After(100 * time.Millisecond):
	}

	// 2. Authenticated public & capability sessions MUST receive explicit ok=false error CAP_RESP
	//    with bounded req_id and ZERO mutation to stateFile.
	for _, role := range []string{"public", "capability"} {
		m, ch := makeCtrlPair()
		defer m.Close()
		sess := &VisitorSession{
			signalSessionID: "sess-" + role,
			state:           StateAuthenticated,
			role:            role,
			mux:             m,
		}
		sess.authDone.Store(true)

		for _, action := range []string{"list", "mint", "revoke"} {
			reqID := role + "-" + action
			body, _ := json.Marshal(capReqEnvelope{ReqID: reqID, Action: action, JTI: capPayload.JTI})
			ag.handleCapabilityRPC(sess, body)
			select {
			case resp := <-ch:
				if resp["ok"] != false || resp["req_id"] != reqID || resp["error"] != "owner role required" {
					t.Fatalf("role=%s action=%s unexpected CAP_RESP: %+v", role, action, resp)
				}
			case <-time.After(2 * time.Second):
				t.Fatalf("role=%s action=%s timed out waiting for explicit CAP_RESP rejection", role, action)
			}
		}

		// Oversized req_id (>64 bytes) MUST be cleared to prevent reflection.
		longID := strings.Repeat("A", 128)
		body, _ := json.Marshal(capReqEnvelope{ReqID: longID, Action: "list"})
		ag.handleCapabilityRPC(sess, body)
		select {
		case resp := <-ch:
			if resp["ok"] != false || resp["req_id"] != "" || resp["error"] != "owner role required" {
				t.Fatalf("role=%s oversized req_id not bounded: %+v", role, resp)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("role=%s timed out on oversized req_id CAP_REQ", role)
		}
	}

	afterRaw, err := os.ReadFile(stateFile)
	if err != nil {
		t.Fatalf("read stateFile after non-owner CAP_REQ: %v", err)
	}
	if !bytes.Equal(beforeRaw, afterRaw) {
		t.Fatalf("non-owner CAP_REQ mutated stateFile!\nbefore=%s\nafter=%s", string(beforeRaw), string(afterRaw))
	}

	// 3. O2: Fast 1s active capability session sweep detects external CLI -revoke-cap atomically.
	capMux := mux.New(mux.Config{PoolSize: 1})
	defer capMux.Close()
	activeCapSess := &VisitorSession{
		signalSessionID: "sess-cap-live",
		state:           StateAuthenticated,
		role:            "capability",
		capJTI:          capPayload.JTI,
		capExp:          capPayload.Exp,
		mux:             capMux,
	}
	activeCapSess.authDone.Store(true)

	ag.sessMu.Lock()
	ag.sessions[activeCapSess.signalSessionID] = activeCapSess
	ag.sessMu.Unlock()

	if !ag.hasActiveCapabilitySession() {
		t.Fatal("expected hasActiveCapabilitySession() == true with active capability session")
	}

	// Simulate an external CLI `-revoke-cap` writing a new atomic inode to stateFile.
	cliStore, err := NewCapabilityStoreWithFile(stateFile)
	if err != nil {
		t.Fatalf("open external cliStore: %v", err)
	}
	if err := cliStore.Revoke(capPayload.JTI); err != nil {
		t.Fatalf("cliStore.Revoke: %v", err)
	}

	// Fast poll pass (fullSweep=false) MUST reload stateFile and immediately disconnect the revoked session!
	ag.sweepCapabilitySessions(time.Now(), false)

	activeCapSess.mu.Lock()
	st := activeCapSess.state
	activeCapSess.mu.Unlock()
	if st != StateClosed {
		t.Fatalf("O2 regression: active capability session was NOT closed after fast CLI revoke sweep (state=%v)", st)
	}
	if !ag.capStore.IsRevoked(capPayload.JTI) {
		t.Fatal("O2 regression: capStore snapshot not updated with CLI revocation")
	}
	if ag.hasActiveCapabilitySession() {
		t.Fatal("expected hasActiveCapabilitySession() == false after revoked session closed")
	}
}

func TestRound9_SecretHygieneAndRateLimitedRetryAfter(t *testing.T) {
	id, err := GenerateEphemeralIdentity()
	if err != nil {
		t.Fatal(err)
	}
	pol, err := proxy.NewDestinationPolicy("http://127.0.0.1:8080", "")
	if err != nil {
		t.Fatal(err)
	}
	hp, err := proxy.NewHTTPProxy(proxy.HTTPProxyOptions{Policy: pol})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Negative (R-05): Agent New() MUST reject leading/trailing whitespace & control chars in AccessSecret / TURNPass.
	for _, bad := range []string{" change-me", "change-me ", "change-me\t", "change\x00me"} {
		if _, err := New(Config{
			NodeID:       "r9-sec",
			Identity:     id,
			AccessSecret: bad,
			HTTPProxy:    hp,
		}); err == nil {
			t.Fatalf("R-05 regression: expected New() to reject AccessSecret %q", bad)
		}
		if _, err := New(Config{
			NodeID:       "r9-sec",
			Identity:     id,
			AccessSecret: "clean-pass",
			TURNURL:      "turn:turn.example.com:3478",
			TURNUser:     "u1",
			TURNPass:     bad,
			HTTPProxy:    hp,
		}); err == nil {
			t.Fatalf("R-05 regression: expected New() to reject TURNPass %q", bad)
		}
	}

	// 2. R-08: After 10 auth failures lock client IP, acceptOffer emits RATE_LIMITED with positive "(retry after Xs)".
	ag, err := New(Config{
		NodeID:       "r9-rl",
		Identity:     id,
		AccessSecret: "correct-pass",
		HTTPProxy:    hp,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ag.Close()

	var sentMu sync.Mutex
	var sentErrs []signaling.ErrorDTO
	ag.sigMu.Lock()
	ag.sigSend = func(msg any) error {
		if dto, ok := msg.(signaling.ErrorDTO); ok {
			sentMu.Lock()
			sentErrs = append(sentErrs, dto)
			sentMu.Unlock()
		}
		return nil
	}
	ag.sigMu.Unlock()

	now := time.Now()
	clientIP := "198.51.100.77"
	for i := 0; i < visitorAuthMaxFailures; i++ {
		ag.authLimiter.RecordFailure(clientIP, now)
	}

	validDesc := &signaling.SessionDescriptor{
		FP:         strings.Repeat("a", 64),
		IceUfrag:   "ufrag1234",
		IcePwd:     "icepwd01234567890123456789",
		Setup:      "actpass",
		Mid:        "0",
		SCTPPort:   5000,
		MaxMsgSize: 262144,
		SDPVer:     2,
	}
	_, _, ok := ag.prepareOffer(signaling.OfferRelayDTO{
		Type:      signaling.TypeOffer,
		SessionID: "sess-rl-11",
		ClientIP:  clientIP,
		Nonce:     "0123456789abcdef0123456789abcdef",
		Desc:      validDesc,
	})
	if ok {
		t.Fatal("R-08 regression: locked IP offer must be rejected")
	}

	sentMu.Lock()
	defer sentMu.Unlock()
	if len(sentErrs) != 1 || sentErrs[0].Code != "RATE_LIMITED" {
		t.Fatalf("R-08 regression: expected single RATE_LIMITED ErrorDTO, got %+v", sentErrs)
	}
	msg := sentErrs[0].Error
	if !strings.HasPrefix(msg, "too many failed authentication attempts (retry after ") || !strings.HasSuffix(msg, "s)") {
		t.Fatalf("R-08 regression: expected retry-after suffix in RATE_LIMITED error, got %q", msg)
	}
}

func TestCapRespList_BoundedControlFrameNoOwnerKill(t *testing.T) {
	id, err := GenerateEphemeralIdentity()
	if err != nil {
		t.Fatal(err)
	}
	pol, err := proxy.NewDestinationPolicy("http://127.0.0.1:8080", "")
	if err != nil {
		t.Fatal(err)
	}
	hp, err := proxy.NewHTTPProxy(proxy.HTTPProxyOptions{Policy: pol})
	if err != nil {
		t.Fatal(err)
	}

	runCase := func(t *testing.T, count int, prefixBuilder func(i int) string, reqLimit int) {
		t.Helper()
		ag, err := New(Config{
			NodeID:       "cap-list-bounded",
			Identity:     id,
			AccessSecret: "owner-secret-1234",
			HTTPProxy:    hp,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer ag.Close()

		expBase := time.Now().Unix() + 7200
		for i := 0; i < count; i++ {
			jti := fmt.Sprintf("cap-%04d-%s", i, strings.Repeat("x", 96))
			if err := ag.capStore.Track(CapabilityPayload{
				V:          CapabilityVersion,
				JTI:        jti,
				Node:       "cap-list-bounded",
				Exp:        expBase + int64(i),
				PathPrefix: prefixBuilder(i),
			}); err != nil {
				t.Fatalf("Track %d: %v", i, err)
			}
		}

		respCh := make(chan []byte, 8)
		cm, sm := newAgentTestMuxPair(t, func(f *protocol.Frame) {
			if f.Type == protocol.TypeCapResp {
				respCh <- append([]byte(nil), f.Payload...)
			}
		})
		_ = cm

		sess := &VisitorSession{
			signalSessionID: "owner-sess-bounded",
			state:           StateAuthenticated,
			role:            "owner",
			mux:             sm,
		}
		sess.authDone.Store(true)
		ag.sessMu.Lock()
		ag.sessions[sess.signalSessionID] = sess
		ag.sessMu.Unlock()

		// Paginate through ALL seeded records using the server's bounded responses.
		seen := make(map[string]bool, count)
		offset := 0
		for page := 0; page < 10; page++ {
			reqRaw, _ := json.Marshal(capReqEnvelope{
				ReqID:  fmt.Sprintf("req-%d", page),
				Action: "list",
				Offset: offset,
				Limit:  reqLimit,
			})
			ag.handleCapabilityRPC(sess, reqRaw)

			var payload []byte
			select {
			case payload = <-respCh:
			case <-time.After(3 * time.Second):
				t.Fatalf("timed out waiting for CAP_RESP page %d (session may have been killed)", page)
			}
			if len(payload) > protocol.MaxControlJSONSize {
				t.Fatalf("CAP_RESP page %d exceeded MaxControlJSONSize: %d", page, len(payload))
			}

			var env struct {
				ReqID   string             `json:"req_id"`
				OK      bool               `json:"ok"`
				Error   string             `json:"error"`
				Items   []CapabilityRecord `json:"items"`
				Total   int                `json:"total"`
				Offset  int                `json:"offset"`
				Limit   int                `json:"limit"`
				HasMore bool               `json:"has_more"`
			}
			if err := json.Unmarshal(payload, &env); err != nil {
				t.Fatalf("unmarshal CAP_RESP page %d: %v", page, err)
			}
			if !env.OK {
				t.Fatalf("CAP_RESP page %d failed: %s", page, env.Error)
			}
			if env.Total != count {
				t.Fatalf("CAP_RESP page %d total=%d, want %d", page, env.Total, count)
			}
			if len(env.Items) == 0 {
				t.Fatalf("CAP_RESP page %d returned 0 items at offset=%d", page, offset)
			}
			for _, rec := range env.Items {
				seen[rec.Payload.JTI] = true
			}
			offset += len(env.Items)
			if !env.HasMore {
				break
			}
		}

		if len(seen) != count {
			t.Fatalf("pagination covered %d/%d unique capabilities", len(seen), count)
		}
		sess.mu.Lock()
		st := sess.state
		sess.mu.Unlock()
		if st != StateAuthenticated {
			t.Fatalf("CA-01/EXT-05 regression: Owner session killed (state=%v)", st)
		}

		// Direct negative test: sendRawCapResp on oversized payload returns clean error CAP_RESP without killing Owner session.
		oversized := make([]byte, protocol.MaxControlJSONSize+128)
		for i := range oversized {
			oversized[i] = 'a'
		}
		ag.sendRawCapResp(sess, sm, "req-oversized", oversized)
		select {
		case payload := <-respCh:
			var env struct {
				ReqID string `json:"req_id"`
				OK    bool   `json:"ok"`
				Error string `json:"error"`
			}
			if err := json.Unmarshal(payload, &env); err != nil {
				t.Fatalf("unmarshal fallback error: %v", err)
			}
			if env.ReqID != "req-oversized" || env.OK || !strings.Contains(env.Error, "exceeds control limit") {
				t.Fatalf("unexpected oversized fallback CAP_RESP: %+v", env)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for oversized fallback CAP_RESP")
		}
		sess.mu.Lock()
		st = sess.state
		sess.mu.Unlock()
		if st != StateAuthenticated {
			t.Fatalf("oversized CAP_RESP fallback must not kill Owner session (state=%v)", st)
		}
	}

	t.Run("200-pure-ascii-512B-prefix", func(t *testing.T) {
		runCase(t, 200, func(i int) string {
			return "/" + strings.Repeat("p", 500)
		}, MaxCapListLimit)
	})

	t.Run("50-default-limit-with-html-chars", func(t *testing.T) {
		runCase(t, DefaultCapListLimit, func(i int) string {
			return "/" + strings.Repeat("<>&", 160)
		}, DefaultCapListLimit)
	})
}

func TestOfflineRevokeCap_PurgesSessionCookieJars(t *testing.T) {
	dir := t.TempDir()
	stateFile := dir + "/cap-state.json"
	id, err := GenerateEphemeralIdentity()
	if err != nil {
		t.Fatal(err)
	}
	pol, err := proxy.NewDestinationPolicy("http://127.0.0.1:8080", "")
	if err != nil {
		t.Fatal(err)
	}
	hp, err := proxy.NewHTTPProxy(proxy.HTTPProxyOptions{Policy: pol})
	if err != nil {
		t.Fatal(err)
	}
	ag, err := New(Config{
		NodeID:       "offline-revoke-cookie",
		Identity:     id,
		AccessSecret: "owner-secret-1234",
		StateFile:    stateFile,
		HTTPProxy:    hp,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ag.Close()

	now := time.Now()
	jtiActive := "cap-offline-active"
	jtiIdle := "cap-offline-idle"
	for _, jti := range []string{jtiActive, jtiIdle} {
		if err := ag.capStore.Track(CapabilityPayload{
			V:    CapabilityVersion,
			JTI:  jti,
			Node: "offline-revoke-cookie",
			Exp:  now.Unix() + 3600,
		}); err != nil {
			t.Fatalf("Track %s: %v", jti, err)
		}
	}

	// Seed resident cookie jars for both active and already-disconnected idle capability sessions
	// using the exact production prefix `"cap:" + jti` (matches ctrl_auth.go).
	targetURL, _ := url.Parse("http://127.0.0.1:8080/")
	activeCookieKey, activeTok, jarActive := ag.cookieMgr.AcquireOrMint("cap:"+jtiActive, "")
	jarActive.SaveResponseCookies(targetURL, []string{"sid=secret-active; Path=/; HttpOnly"})
	idleCookieKey, idleTok, jarIdle := ag.cookieMgr.AcquireOrMint("cap:"+jtiIdle, "")
	jarIdle.SaveResponseCookies(targetURL, []string{"sid=secret-idle; Path=/; HttpOnly"})
	ag.cookieMgr.Release(idleCookieKey) // Idle jar remains cached in RAM (refCount=0) until TTL or DeleteByPrefix.

	capMux := mux.New(mux.Config{PoolSize: 1})
	defer capMux.Close()
	activeSess := &VisitorSession{
		signalSessionID: "sess-cap-offline-cookie",
		state:           StateAuthenticated,
		role:            "capability",
		capJTI:          jtiActive,
		capExp:          now.Unix() + 3600,
		cookieKey:       activeCookieKey,
		cookieJar:       jarActive,
		mux:             capMux,
	}
	activeSess.authDone.Store(true)
	ag.sessMu.Lock()
	ag.sessions[activeSess.signalSessionID] = activeSess
	ag.sessMu.Unlock()

	// Simulate external CLI `-revoke-cap` revoking BOTH JTIs on disk.
	cliStore, err := NewCapabilityStoreWithFile(stateFile)
	if err != nil {
		t.Fatalf("open cliStore: %v", err)
	}
	if err := cliStore.Revoke(jtiActive); err != nil {
		t.Fatalf("cliStore.Revoke(active): %v", err)
	}
	if err := cliStore.Revoke(jtiIdle); err != nil {
		t.Fatalf("cliStore.Revoke(idle): %v", err)
	}

	// Even if ListPage() calls MaybeReload() BEFORE sweepCapabilitySessions(), pendingRevoked must not be lost!
	_, _, _ = ag.capStore.ListPage(now, 0, 10)
	ag.sweepCapabilitySessions(now, true)

	// Attempting to resume either token must yield a brand-new empty jar (old cookies purged immediately from RAM!).
	freshActiveKey, _, freshActive := ag.cookieMgr.AcquireOrMint("cap:"+jtiActive, activeTok)
	defer ag.cookieMgr.Release(freshActiveKey)
	if got := freshActive.BuildCookieHeaderWithContext(targetURL, proxy.CookieRequestContext{Method: "GET", SameOriginClient: true}); got != "" {
		t.Fatalf("CA-04 regression: active revoked capability cookie jar was not purged: %q", got)
	}
	freshIdleKey, _, freshIdle := ag.cookieMgr.AcquireOrMint("cap:"+jtiIdle, idleTok)
	defer ag.cookieMgr.Release(freshIdleKey)
	if got := freshIdle.BuildCookieHeaderWithContext(targetURL, proxy.CookieRequestContext{Method: "GET", SameOriginClient: true}); got != "" {
		t.Fatalf("CA-04 regression: idle revoked capability cookie jar was not purged: %q", got)
	}
}

func TestA201_NonOwnerRolesCannotProbeRealTargetOrUpstreamHostViaDestination(t *testing.T) {
	var upstreamHits atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits.Add(1)
		w.WriteHeader(http.StatusCreated)
	}))
	defer upstream.Close()

	pol, err := proxy.NewDestinationPolicy(upstream.URL, "secret-vhost.internal")
	if err != nil {
		t.Fatal(err)
	}
	hp, err := proxy.NewHTTPProxy(proxy.HTTPProxyOptions{Policy: pol})
	if err != nil {
		t.Fatal(err)
	}
	id, err := GenerateEphemeralIdentity()
	if err != nil {
		t.Fatal(err)
	}
	ag, err := New(Config{
		NodeID:      "davprobe",
		SignalURL:   "ws://127.0.0.1:8888/ws",
		AllowPublic: true,
		Identity:    id,
		HTTPProxy:   hp,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ag.Close()

	sendMove := func(role string, scope *proxy.CapabilityScope, destHdr string) uint16 {
		t.Helper()
		cm := mux.New(mux.Config{PoolSize: 1})
		sm := mux.New(mux.Config{PoolSize: 1})
		defer cm.Close()
		defer sm.Close()
		cToS := &chanDC{ch: make(chan []byte, 64)}
		sToC := &chanDC{ch: make(chan []byte, 64)}
		cm.AttachLaneDC(0, cToS)
		sm.AttachLaneDC(0, sToC)
		stopPipe := make(chan struct{})
		defer close(stopPipe)
		go func() {
			for {
				select {
				case b := <-cToS.ch:
					sm.HandleLaneMessage(0, b)
				case <-stopPipe:
					return
				}
			}
		}()
		go func() {
			for {
				select {
				case b := <-sToC.ch:
					cm.HandleLaneMessage(0, b)
				case <-stopPipe:
					return
				}
			}
		}()
		cm.SetAuthenticated(true)
		sm.SetAuthenticated(true)

		sess := &VisitorSession{
			signalSessionID: "sess-" + role,
			state:           StateAuthenticated,
			role:            role,
			capScope:        scope,
			clientIP:        "198.51.100.7",
			mux:             sm,
		}
		sess.authDone.Store(true)

		done := make(chan struct{})
		go func() {
			defer close(done)
			st, aerr := sm.AcceptStream(context.Background())
			if aerr != nil {
				return
			}
			ag.dispatchStream(sess, st)
		}()

		reqTLV, _ := protocol.EncodeRequestHeaders(&protocol.RequestHeaders{
			Kind:     protocol.StreamKindHTTP,
			FetchCtx: protocol.FetchCtxSameOriginClient,
			Method:   "MOVE",
			Target:   "/a.txt",
			Headers:  []protocol.HeaderField{{Name: "Destination", Value: destHdr}},
		})
		cs, err := cm.OpenStream(reqTLV, false)
		if err != nil {
			t.Fatal(err)
		}
		defer cs.Close()
		rawResp, err := cs.ReadResponseHeaders(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		resp, err := protocol.DecodeResponseHeaders(rawResp)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.ReadAll(cs)
		<-done
		return resp.Status
	}

	// 1. Public role (capScope == nil!) MUST be rejected when probing real target or -upstream-host.
	for _, hidden := range []string{upstream.URL + "/b.txt", "http://secret-vhost.internal/b.txt"} {
		if st := sendMove("public", nil, hidden); st != http.StatusForbidden {
			t.Fatalf("A2-01 regression: public role with Destination=%q got HTTP %d, want 403", hidden, st)
		}
	}
	// 2. Capability role MUST also be rejected for real target / -upstream-host.
	capScope := &proxy.CapabilityScope{PathPrefix: "/"}
	for _, hidden := range []string{upstream.URL + "/b.txt", "http://secret-vhost.internal/b.txt"} {
		if st := sendMove("capability", capScope, hidden); st != http.StatusForbidden {
			t.Fatalf("A2-01 regression: capability role with Destination=%q got HTTP %d, want 403", hidden, st)
		}
	}
	if hits := upstreamHits.Load(); hits != 0 {
		t.Fatalf("A2-01 regression: rejected non-owner probe reached upstream %d times", hits)
	}

	// 3. Non-owner roles STILL succeed with virtualOrigin and relative Destinations.
	if st := sendMove("public", nil, "http://davprobe.internal/b.txt"); st != http.StatusCreated {
		t.Fatalf("A2-01: public role virtualOrigin Destination expected 201, got %d", st)
	}
	if st := sendMove("capability", capScope, "http://davprobe.internal/b.txt"); st != http.StatusCreated {
		t.Fatalf("A2-01: capability role virtualOrigin Destination expected 201, got %d", st)
	}

	// 4. Owner role continues to allow real target & -upstream-host Destinations.
	if st := sendMove("owner", nil, upstream.URL+"/b.txt"); st != http.StatusCreated {
		t.Fatalf("A2-01: owner role real target Destination expected 201, got %d", st)
	}
	if st := sendMove("owner", nil, "http://secret-vhost.internal/b.txt"); st != http.StatusCreated {
		t.Fatalf("A2-01: owner role -upstream-host Destination expected 201, got %d", st)
	}
}
