package agent

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"

	"webrtc-gateway/pkg/mux"
	"webrtc-gateway/pkg/protocol"
	"webrtc-gateway/pkg/proxy"
	"webrtc-gateway/pkg/signaling"
)

func newTestHTTPProxy(t *testing.T, targetURL string) *proxy.HTTPProxy {
	t.Helper()
	pol, err := proxy.NewDestinationPolicy(targetURL, "")
	if err != nil {
		t.Fatalf("NewDestinationPolicy(%q): %v", targetURL, err)
	}
	hp, err := proxy.NewHTTPProxy(proxy.HTTPProxyOptions{Policy: pol})
	if err != nil {
		t.Fatalf("NewHTTPProxy: %v", err)
	}
	return hp
}

type testMemDC struct {
	mu      sync.Mutex
	sent    [][]byte
	closed  atomic.Bool
	sendErr error
}

func (d *testMemDC) Send(data []byte) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed.Load() {
		return mux.ErrMuxClosed
	}
	if d.sendErr != nil {
		return d.sendErr
	}
	d.sent = append(d.sent, append([]byte(nil), data...))
	return nil
}

func (d *testMemDC) BufferedAmount() uint64 { return 0 }
func (d *testMemDC) Close() error           { d.closed.Store(true); return nil }

func (d *testMemDC) decodedFrames(t *testing.T) []*protocol.Frame {
	t.Helper()
	d.mu.Lock()
	defer d.mu.Unlock()
	out := make([]*protocol.Frame, 0, len(d.sent))
	for _, raw := range d.sent {
		f, err := protocol.Decode(raw)
		if err != nil {
			t.Fatalf("decode sent frame failed: %v", err)
		}
		out = append(out, f)
	}
	return out
}

func (d *testMemDC) lastJSONFrame(t *testing.T) (uint8, map[string]any) {
	t.Helper()
	frames := d.decodedFrames(t)
	if len(frames) == 0 {
		t.Fatal("expected at least 1 frame on control DC")
	}
	last := frames[len(frames)-1]
	var obj map[string]any
	if err := json.Unmarshal(last.Payload, &obj); err != nil {
		t.Fatalf("unmarshal frame payload %q: %v", string(last.Payload), err)
	}
	return last.Type, obj
}

func TestNS05_ForceRekeyAndBuildAgentSignalURL(t *testing.T) {
	id, err := GenerateEphemeralIdentity()
	if err != nil {
		t.Fatal(err)
	}
	hp := newTestHTTPProxy(t, "http://127.0.0.1:8080")

	// NS-05: ForceRekey without SignalSecret MUST fail closed in agent.New.
	if _, err := New(Config{
		NodeID:      "rekey-test",
		SignalURL:   "wss://portal.example.com/ws",
		ForceRekey:  true,
		AllowPublic: true,
		Identity:    id,
		HTTPProxy:   hp,
		ReadOnly:    true,
	}); err == nil || !strings.Contains(err.Error(), "-force-rekey requires SIGNAL_SECRET") {
		t.Fatalf("NS-05 regression: expected agent.New to reject ForceRekey without SignalSecret, got %v", err)
	}

	// Positive control: ForceRekey with valid SignalSecret succeeds.
	ag, err := New(Config{
		NodeID:       "rekey-test",
		SignalURL:    "wss://portal.example.com/ws",
		SignalSecret: "0123456789abcdef-secret",
		ForceRekey:   true,
		AllowPublic:  true,
		Identity:     id,
		HTTPProxy:    hp,
		ReadOnly:     true,
	})
	if err != nil {
		t.Fatalf("expected ForceRekey with SignalSecret to succeed, got %v", err)
	}
	defer ag.Close()

	// NS-05: BuildAgentSignalURL rejects empty host, empty hostname (ws://:8888), embedded userinfo, and bad schemes.
	badURLs := []string{
		"",
		"   ",
		"ws://:8888",
		"ws://:8888/ws",
		"wss://:443",
		"ws:///ws",
		"wss://user:pass@portal.example.com/ws",
		"wss://user@portal.example.com",
		"http://alice:pw@127.0.0.1:8888/ws",
		"ftp://portal.example.com/ws",
		"://bad-url",
	}
	for _, raw := range badURLs {
		if got, _, err := BuildAgentSignalURL(raw, "nas"); err == nil {
			t.Fatalf("NS-05 regression: BuildAgentSignalURL(%q) unexpectedly succeeded: %q", raw, got)
		}
	}

	// Valid URL normalizations.
	goodCases := []struct {
		raw  string
		want string
	}{
		{"http://127.0.0.1:8888/ws?ignored=1#frag", "ws://127.0.0.1:8888/ws/agent/nas"},
		{"https://portal.example.com/custom", "wss://portal.example.com/ws/agent/nas"},
		{"ws://[::1]:8888", "ws://[::1]:8888/ws/agent/nas"},
		{"wss://portal.example.com:8443/ws", "wss://portal.example.com:8443/ws/agent/nas"},
	}
	for _, tc := range goodCases {
		got, redacted, err := BuildAgentSignalURL(tc.raw, "nas")
		if err != nil || got != tc.want || redacted != tc.want {
			t.Fatalf("BuildAgentSignalURL(%q) = (%q, %q, %v), want %q", tc.raw, got, redacted, err, tc.want)
		}
	}
}

func TestIdentityHelpersAndAgentAccessors(t *testing.T) {
	dir := t.TempDir()

	// LoadIdentityIfExists on missing path returns (nil, false, nil) and does NOT create file.
	missingPath := filepath.Join(dir, "missing.key")
	id, exists, err := LoadIdentityIfExists(missingPath)
	if err != nil || exists || id != nil {
		t.Fatalf("LoadIdentityIfExists(missing) = (%v, %v, %v)", id, exists, err)
	}
	if _, serr := os.Stat(missingPath); !os.IsNotExist(serr) {
		t.Fatalf("LoadIdentityIfExists must not create missing key file")
	}

	// LoadOrCreateIdentity creates and persists key; LoadIdentityIfExists reads identical key.
	keyPath := filepath.Join(dir, "agent.ed25519.key")
	created, err := LoadOrCreateIdentity(keyPath)
	if err != nil {
		t.Fatalf("LoadOrCreateIdentity failed: %v", err)
	}
	loaded, exists, err := LoadIdentityIfExists(keyPath)
	if err != nil || !exists || loaded.PKHash() != created.PKHash() {
		t.Fatalf("LoadIdentityIfExists(valid) = (%v, %v, %v)", loaded, exists, err)
	}

	// Invalid PEM, corrupt PKCS8, and non-Ed25519 key (ECDSA) all fail closed.
	badPEM := filepath.Join(dir, "bad.pem")
	_ = os.WriteFile(badPEM, []byte("not-a-pem"), 0600)
	if _, _, err := LoadIdentityIfExists(badPEM); err == nil {
		t.Fatal("expected invalid PEM to fail")
	}
	badPKCS8 := filepath.Join(dir, "badpkcs8.pem")
	_ = os.WriteFile(badPKCS8, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte{1, 2, 3}}), 0600)
	if _, _, err := LoadIdentityIfExists(badPKCS8); err == nil {
		t.Fatal("expected corrupt PKCS8 to fail")
	}
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecDER, err := x509.MarshalPKCS8PrivateKey(ecKey)
	if err != nil {
		t.Fatal(err)
	}
	ecPath := filepath.Join(dir, "ecdsa.pem")
	_ = os.WriteFile(ecPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: ecDER}), 0600)
	if _, _, err := LoadIdentityIfExists(ecPath); err == nil || !strings.Contains(err.Error(), "not Ed25519") {
		t.Fatalf("expected non-Ed25519 key rejection, got %v", err)
	}
	if _, err := LoadOrCreateIdentity(ecPath); err == nil {
		t.Fatal("LoadOrCreateIdentity must not overwrite invalid key file")
	}

	// Agent accessors, isLoopbackHost, sanitizeLogMessage, and Prometheus escaping.
	hp := newTestHTTPProxy(t, "http://127.0.0.1:8080")
	ag, err := New(Config{
		NodeID:      "acc-node",
		AllowPublic: true,
		Identity:    created,
		HTTPProxy:   hp,
		ReadOnly:    true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ag.Close()

	if ag.GlobalMemUsed() != 0 {
		t.Fatalf("expected initial GlobalMemUsed=0, got %d", ag.GlobalMemUsed())
	}
	if ag.IsSignalingRegistered() {
		t.Fatal("expected IsSignalingRegistered=false before signaling connects")
	}
	if err := ag.sendSignal(map[string]any{"type": "ping"}); err == nil {
		t.Fatal("expected sendSignal without attached sender to fail")
	}
	if ag.Identity().PKHash() != created.PKHash() {
		t.Fatal("Identity() mismatch")
	}

	for host, want := range map[string]bool{
		"localhost":     true,
		"LOCALHOST":     true,
		"127.0.0.1":     true,
		"::1":           true,
		"[::1]":         true,
		"sub.localhost": false,
		"192.0.2.1":     false,
		"example.com":   false,
	} {
		if got := isLoopbackHost(host); got != want {
			t.Fatalf("isLoopbackHost(%q) = %v, want %v", host, got, want)
		}
	}
	if got := sanitizeLogMessage("\x00\x01\r\n", 16); got != "unknown" {
		t.Fatalf("sanitizeLogMessage control-only = %q", got)
	}
	if got := sanitizeLogMessage("hello\nworld\r!", 8); got != "hello wo" {
		t.Fatalf("sanitizeLogMessage = %q", got)
	}
	if got := escapePromLabelValue("v1\"a\\b\nc\rd"); got != `v1\"a\\b\ncd` {
		t.Fatalf("escapePromLabelValue = %q", got)
	}
	prom := (&Metrics{}).ExportPrometheus(123)
	if !strings.Contains(prom, `version="dev"`) || !strings.Contains(prom, "webrtc_agent_mux_inbound_bytes 123") {
		t.Fatalf("unexpected ExportPrometheus output: %s", prom)
	}
}

func TestCapabilityStoreEdgeAndLifecyclePaths(t *testing.T) {
	dir := t.TempDir()
	stateFile := filepath.Join(dir, "caps.state.json")

	// Empty state file loads cleanly; read-only store rejects mutations.
	if err := os.WriteFile(stateFile, []byte("   \n"), 0600); err != nil {
		t.Fatal(err)
	}
	roStore, err := NewCapabilityStoreWithFileReadOnly(stateFile)
	if err != nil {
		t.Fatalf("NewCapabilityStoreWithFileReadOnly(empty): %v", err)
	}
	if err := roStore.Track(CapabilityPayload{JTI: "j1", Node: "n", Exp: time.Now().Add(time.Hour).Unix()}); err == nil {
		t.Fatal("read-only store must reject Track")
	}
	if err := roStore.Revoke("j1"); err == nil {
		t.Fatal("read-only store must reject Revoke")
	}

	// Corrupt state file fails closed on read-only open.
	corruptFile := filepath.Join(dir, "corrupt.state.json")
	_ = os.WriteFile(corruptFile, []byte("{bad-json"), 0600)
	if _, err := NewCapabilityStoreWithFileReadOnly(corruptFile); err == nil {
		t.Fatal("expected corrupt capability state file to fail closed")
	}

	store, err := NewCapabilityStoreWithFile(stateFile)
	if err != nil {
		t.Fatalf("NewCapabilityStoreWithFile: %v", err)
	}
	now := time.Now()
	pActive := CapabilityPayload{V: CapabilityVersion, JTI: "cap-active", Node: "nas", Exp: now.Add(time.Hour).Unix(), MaxConns: 1}
	pExpiring := CapabilityPayload{V: CapabilityVersion, JTI: "cap-exp", Node: "nas", Exp: now.Add(2 * time.Second).Unix()}

	if err := store.Track(CapabilityPayload{JTI: ""}); err == nil {
		t.Fatal("expected empty JTI Track to fail")
	}
	if err := store.Revoke(""); err == nil {
		t.Fatal("expected empty JTI Revoke to fail")
	}
	if err := store.Track(pActive); err != nil {
		t.Fatal(err)
	}
	if err := store.Track(pExpiring); err != nil {
		t.Fatal(err)
	}

	// HasRecord, IsRevoked, AcquireConn, MaxConns enforcement, ReleaseConn.
	if store.HasRecord("") || store.HasRecord("unknown") || !store.HasRecord("cap-active") {
		t.Fatal("unexpected HasRecord results")
	}
	if store.IsRevoked("") || store.IsRevoked("cap-active") {
		t.Fatal("unexpected IsRevoked=true before revocation")
	}
	if !store.AcquireConn(&pActive) {
		t.Fatal("first AcquireConn should succeed")
	}
	if store.AcquireConn(&pActive) {
		t.Fatal("second AcquireConn must fail when MaxConns=1")
	}
	store.ReleaseConn("")
	store.ReleaseConn("cap-active")
	if !store.AcquireConn(&pActive) {
		t.Fatal("AcquireConn should succeed after ReleaseConn")
	}
	store.ReleaseConn("cap-active")

	// Revoke marks revoked and blocks AcquireConn.
	if err := store.Revoke("cap-active"); err != nil {
		t.Fatal(err)
	}
	if !store.IsRevoked("cap-active") {
		t.Fatal("expected IsRevoked=true after Revoke")
	}
	if store.AcquireConn(&pActive) {
		t.Fatal("AcquireConn must reject revoked JTI")
	}
	// Unknown/immortal revocation tombstone (exp=0) survives PruneExpired.
	if err := store.Revoke("cap-immortal"); err != nil {
		t.Fatal(err)
	}

	// ListPage pagination bounds (negative offset, oversized limit, offset >= total).
	items, total, hasMore := store.ListPage(now, -5, 9999)
	if total != 2 || len(items) != 2 || hasMore {
		t.Fatalf("unexpected ListPage: len=%d total=%d hasMore=%v", len(items), total, hasMore)
	}
	emptyItems, _, _ := store.ListPage(now, 100, 0)
	if len(emptyItems) != 0 {
		t.Fatalf("expected empty slice when offset >= total, got %d", len(emptyItems))
	}

	// PruneExpired removes expired records and expired revocations while keeping immortal tombstone.
	store.PruneExpired(now.Add(2 * time.Hour))
	if store.HasRecord("cap-exp") || store.HasRecord("cap-active") {
		t.Fatal("expected expired records to be pruned")
	}
	if store.IsRevoked("cap-active") {
		t.Fatal("expected expired revocation tombstone to be pruned")
	}
	if !store.IsRevoked("cap-immortal") {
		t.Fatal("expected immortal revocation tombstone (exp=0) to persist")
	}

	// In-memory store lockPath/loadFromDisk no-op cleanly.
	memStore := NewCapabilityStore()
	if memStore.lockPath() != "" {
		t.Fatalf("expected empty lockPath for in-memory store")
	}
	memStore.MaybeReload()
	if err := memStore.loadFromDisk(); err != nil {
		t.Fatalf("in-memory loadFromDisk failed: %v", err)
	}
	if err := memStore.loadFromDiskReadOnly(); err != nil {
		t.Fatalf("in-memory loadFromDiskReadOnly failed: %v", err)
	}
}

func TestSDPAndTranscriptEdgeErrors(t *testing.T) {
	// parseSHA256FingerprintHex branches.
	if _, matched, err := parseSHA256FingerprintHex("malformed-single-field"); err == nil || matched {
		t.Fatalf("expected malformed fingerprint error")
	}
	if fp, matched, err := parseSHA256FingerprintHex("sha-512 AA:BB"); err != nil || matched || fp != "" {
		t.Fatalf("expected non-sha-256 algorithm ignored, got (%q, %v, %v)", fp, matched, err)
	}
	if _, _, err := parseSHA256FingerprintHex("sha-256 AA:BB"); err == nil {
		t.Fatal("expected short sha-256 fingerprint error")
	}
	if _, _, err := parseSHA256FingerprintHex("sha-256 " + strings.Repeat("zz", 32)); err == nil {
		t.Fatal("expected invalid hex sha-256 fingerprint error")
	}

	// VerifyRemoteCertFingerprint branches (empty DER, wrong expected len, mismatch exercising safePrefix16, match).
	der := []byte("fake-certificate-der-bytes")
	sum := sha256.Sum256(der)
	goodFP := hex.EncodeToString(sum[:])
	if err := VerifyRemoteCertFingerprint(nil, goodFP); err == nil {
		t.Fatal("expected empty cert DER error")
	}
	if err := VerifyRemoteCertFingerprint(der, "short"); err == nil {
		t.Fatal("expected short expected fingerprint error")
	}
	if err := VerifyRemoteCertFingerprint(der, strings.Repeat("00", 32)); err == nil || !strings.Contains(err.Error(), "mismatch") {
		t.Fatalf("expected fingerprint mismatch error, got %v", err)
	}
	if err := VerifyRemoteCertFingerprint(der, strings.ToUpper(goodFP)); err != nil {
		t.Fatalf("expected matching fingerprint to succeed, got %v", err)
	}
	if got := safePrefix16("short"); got != "short" {
		t.Fatalf("safePrefix16(short) = %q", got)
	}

	// EncodeAnswerTranscript error branches.
	validOffer := &signaling.SessionDescriptor{
		FP: strings.Repeat("aa", 32), IceUfrag: "ufrag1234", IcePwd: "password1234567890123456",
		Setup: "actpass", Mid: "0", SCTPPort: 5000, MaxMsgSize: 65536, SDPVer: 2,
	}
	validAnswer := &signaling.SessionDescriptor{
		FP: strings.Repeat("bb", 32), IceUfrag: "ufrag5678", IcePwd: "password6543210987654321",
		Setup: "active", Mid: "0", SCTPPort: 5000, MaxMsgSize: 65536, SDPVer: 2,
	}
	badDesc := &signaling.SessionDescriptor{FP: "bad"}
	if _, err := EncodeAnswerTranscript("", "nonce123456789012", validOffer, validAnswer); err == nil {
		t.Fatal("expected empty nodeID error")
	}
	if _, err := EncodeAnswerTranscript("nas", "nonce123456789012", badDesc, validAnswer); err == nil {
		t.Fatal("expected invalid offer error")
	}
	if _, err := EncodeAnswerTranscript("nas", "nonce123456789012", validOffer, badDesc); err == nil {
		t.Fatal("expected invalid answer error")
	}

	// ExtractSessionDescriptor error and normalization branches.
	fpA := FormatColonFingerprint(strings.Repeat("aa", 32))
	fpB := FormatColonFingerprint(strings.Repeat("bb", 32))
	badSDPs := []string{
		"",
		"not valid sdp",
		"v=0\r\no=- 1 2 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\n", // 0 media descriptions
		"v=0\r\no=- 1 2 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\nm=audio 9 UDP/TLS/RTP/SAVPF 111\r\n",
		"v=0\r\no=- 1 2 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\na=fingerprint:sha-256 " + fpA + "\r\na=fingerprint:sha-256 " + fpB + "\r\nm=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\n",
		"v=0\r\no=- 1 2 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\nm=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\na=fingerprint:sha-256 " + fpA + "\r\na=fingerprint:sha-256 " + fpB + "\r\n",
		"v=0\r\no=- 1 2 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\na=fingerprint:sha-256 " + fpA + "\r\nm=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\na=fingerprint:sha-256 " + fpB + "\r\n",
		"v=0\r\no=- 1 2 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\nm=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\na=sctp-port:notanint\r\n",
		"v=0\r\no=- 1 2 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\nm=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\na=max-message-size:notanint\r\n",
	}
	for i, raw := range badSDPs {
		if _, err := ExtractSessionDescriptor(raw, 2); err == nil {
			t.Fatalf("badSDP[%d] unexpectedly succeeded", i)
		}
	}

	// Valid SDP with session-level sha-256 + ignored sha-512 + oversized max-message-size (>1GiB clamped) + sdpVer=0 -> 2.
	validSDP := strings.Join([]string{
		"v=0",
		"o=- 1 2 IN IP4 127.0.0.1",
		"s=-",
		"t=0 0",
		"a=fingerprint:sha-512 AA:BB",
		"a=fingerprint:sha-256 " + fpA,
		"m=application 9 UDP/DTLS/SCTP webrtc-datachannel",
		"c=IN IP4 0.0.0.0",
		"a=ice-ufrag:ufrag1234",
		"a=ice-pwd:password1234567890123456",
		"a=setup:actpass",
		"a=sctp-port:5000",
		"a=max-message-size:2000000000",
	}, "\r\n") + "\r\n"
	desc, err := ExtractSessionDescriptor(validSDP, 0)
	if err != nil {
		t.Fatalf("valid SDP failed: %v", err)
	}
	if desc.SDPVer != 2 || desc.Mid != "0" || desc.MaxMsgSize != 1073741824 {
		t.Fatalf("unexpected normalized SDP desc: %+v", desc)
	}
}

func TestControlAuthAndCapabilityRPCBranches(t *testing.T) {
	id, err := GenerateEphemeralIdentity()
	if err != nil {
		t.Fatal(err)
	}
	hp := newTestHTTPProxy(t, "http://127.0.0.1:8080")
	ag, err := New(Config{
		NodeID:       "auth-node",
		AccessSecret: "owner-pass-123456",
		Identity:     id,
		HTTPProxy:    hp,
		ReadOnly:     true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ag.Close()
	// Use an in-memory writable CapabilityStore for mint/list/revoke RPC tests.
	ag.capStore = NewCapabilityStore()

	newHandshakingSess := func(sid, ip string, ready bool) (*VisitorSession, *testMemDC) {
		m := mux.New(mux.Config{PoolSize: 1})
		dc := &testMemDC{}
		m.AttachControlDC(dc)
		spakeSess, err := NewSPAKE2PVerifierSession(ag.spakeVerifier)
		if err != nil {
			t.Fatal(err)
		}
		sess := &VisitorSession{
			signalSessionID: sid,
			clientIP:        ip,
			state:           StateHandshaking,
			visitorFP:       strings.Repeat("aa", 32),
			agentFP:         strings.Repeat("bb", 32),
			visitorNonce:    "visitor-nonce-12345678",
			agentNonce:      "agent-nonce-1234567890",
			spakeSess:       spakeSess,
			challengeReady:  ready,
			mux:             m,
		}
		ag.sessMu.Lock()
		ag.sessions[sid] = sess
		ag.sessMu.Unlock()
		return sess, dc
	}

	// 1. handleControlFrame(TypeSettings) narrows mux chunkSize.
	sSettings, _ := newHandshakingSess("s-settings", "198.51.100.1", true)
	ag.handleControlFrame(sSettings, &protocol.Frame{
		Type:    protocol.TypeSettings,
		Payload: []byte(`{"max_frame_payload":8192}`),
	})
	if sSettings.mux.ChunkSize() != 8192 {
		t.Fatalf("TypeSettings did not update ChunkSize: got %d", sSettings.mux.ChunkSize())
	}
	ag.closeSession(sSettings)

	// 2. !challengeReady closes session without sending AUTH_RESULT.
	sNotReady, dcNotReady := newHandshakingSess("s-notready", "198.51.100.2", false)
	ag.handleDTLSAuthResponse(sNotReady, []byte(`{"method":"public"}`))
	if len(dcNotReady.decodedFrames(t)) != 0 {
		t.Fatal("!challengeReady must fail closed without sending AUTH_RESULT")
	}

	// 3. Error branches: malformed JSON, disabled public, bad spake2p b64, bad spake2p password, bad cap, unsupported method.
	rejectCases := []struct {
		name     string
		payload  string
		wantCode string
	}{
		{"malformed_json", "{broken", "INVALID_AUTH"},
		{"public_disabled", `{"method":"public"}`, "AUTH_REQUIRED"},
		{"spake2p_bad_b64", `{"method":"spake2p","share_p":"***","confirm_p":"***"}`, "AUTH_FAILED"},
		{"spake2p_wrong_pw", `{"method":"spake2p","share_p":"AAAA","confirm_p":"BBBB"}`, "AUTH_FAILED"},
		{"cap_invalid", `{"method":"cap","cap_token":"bad.tok"}`, "CAP_INVALID"},
		{"unsupported", `{"method":"kerberos"}`, "UNSUPPORTED_AUTH_METHOD"},
	}
	for _, tc := range rejectCases {
		sess, dc := newHandshakingSess("s-rej-"+tc.name, "198.51.100.10", true)
		ag.handleDTLSAuthResponse(sess, []byte(tc.payload))
		ft, obj := dc.lastJSONFrame(t)
		if ft != protocol.TypeAuthResult || obj["ok"] != false || obj["code"] != tc.wantCode {
			t.Fatalf("%s: got type=%d obj=%v, want code=%s", tc.name, ft, obj, tc.wantCode)
		}
		ag.closeSession(sess)
	}

	// 4. Rate limit rejection after exceeding failure threshold on a single IP.
	lockIP := "198.51.100.99"
	now := time.Now()
	for i := 0; i < visitorAuthMaxFailures; i++ {
		ag.authLimiter.RecordFailure(lockIP, now)
	}
	sRL, dcRL := newHandshakingSess("s-rl", lockIP, true)
	ag.handleDTLSAuthResponse(sRL, []byte(`{"method":"public"}`))
	if _, obj := dcRL.lastJSONFrame(t); obj["code"] != "RATE_LIMITED" {
		t.Fatalf("expected RATE_LIMITED, got %v", obj)
	}
	ag.closeSession(sRL)

	// 5. Public-mode Agent rejects spake2p as AUTH_UNAVAILABLE and accepts public.
	pubAg, err := New(Config{
		NodeID:      "pub-node",
		AllowPublic: true,
		Identity:    id,
		HTTPProxy:   hp,
		ReadOnly:    true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer pubAg.Close()
	mPub := mux.New(mux.Config{PoolSize: 1})
	dcPub := &testMemDC{}
	mPub.AttachControlDC(dcPub)
	sPubFail := &VisitorSession{signalSessionID: "pub-1", clientIP: "198.51.100.20", state: StateHandshaking, challengeReady: true, mux: mPub}
	pubAg.handleDTLSAuthResponse(sPubFail, []byte(`{"method":"spake2p"}`))
	if _, obj := dcPub.lastJSONFrame(t); obj["code"] != "AUTH_UNAVAILABLE" {
		t.Fatalf("expected AUTH_UNAVAILABLE on public agent, got %v", obj)
	}
	pubAg.closeSession(sPubFail)

	mPub2 := mux.New(mux.Config{PoolSize: 1})
	dcPub2 := &testMemDC{}
	mPub2.AttachControlDC(dcPub2)
	sPubOK := &VisitorSession{signalSessionID: "pub-2", clientIP: "198.51.100.21", state: StateHandshaking, challengeReady: true, mux: mPub2}
	pubAg.handleDTLSAuthResponse(sPubOK, []byte(`{"method":"public"}`))
	if _, obj := dcPub2.lastJSONFrame(t); obj["ok"] != true || obj["role"] != "public" {
		t.Fatalf("expected public auth success, got %v", obj)
	}
	pubAg.closeSession(sPubOK)

	// 6. handleCapabilityRPC branches: unauth ignored, non-owner denied, owner invalid JSON, mint errors/ok, list, revoke, unknown action.
	mCap := mux.New(mux.Config{PoolSize: 1})
	dcCap := &testMemDC{}
	mCap.AttachControlDC(dcCap)
	unauthSess := &VisitorSession{signalSessionID: "c-unauth", state: StateHandshaking, mux: mCap}
	ag.handleCapabilityRPC(unauthSess, []byte(`{"req_id":"r0","action":"list"}`))
	if len(dcCap.decodedFrames(t)) != 0 {
		t.Fatal("unauthenticated session must not receive CAP_RESP")
	}

	nonOwnerSess := &VisitorSession{signalSessionID: "c-guest", state: StateAuthenticated, role: "capability", mux: mCap}
	ag.handleCapabilityRPC(nonOwnerSess, []byte(`{"req_id":"r1","action":"list"}`))
	if _, obj := dcCap.lastJSONFrame(t); obj["ok"] != false || obj["error"] != "owner role required" {
		t.Fatalf("expected owner role required, got %v", obj)
	}

	ownerSess := &VisitorSession{signalSessionID: "c-owner", state: StateAuthenticated, role: "owner", mux: mCap}
	ag.handleCapabilityRPC(ownerSess, []byte("{bad"))
	if _, obj := dcCap.lastJSONFrame(t); obj["ok"] != false || obj["error"] != "invalid cap request" {
		t.Fatalf("expected invalid cap request, got %v", obj)
	}
	ag.handleCapabilityRPC(ownerSess, []byte(`{"req_id":"r-neg","action":"mint","max_conns":-1}`))
	if _, obj := dcCap.lastJSONFrame(t); obj["ok"] != false {
		t.Fatalf("expected negative max_conns rejection, got %v", obj)
	}
	ag.handleCapabilityRPC(ownerSess, []byte(`{"req_id":"r-path","action":"mint","path_prefix":"/../etc"}`))
	if _, obj := dcCap.lastJSONFrame(t); obj["ok"] != false {
		t.Fatalf("expected traversal path_prefix rejection, got %v", obj)
	}
	// Successful mint with clamped ttl_sec and oversized req_id sanitized to "".
	longReqID := strings.Repeat("x", maxCapReqIDLen+5)
	ag.handleCapabilityRPC(ownerSess, []byte(`{"req_id":"`+longReqID+`","action":"mint","ttl_sec":999999999,"path_prefix":"/public","readonly":true,"max_conns":2}`))
	_, mintObj := dcCap.lastJSONFrame(t)
	if mintObj["ok"] != true || mintObj["req_id"] != "" {
		t.Fatalf("unexpected mint resp: %v", mintObj)
	}
	payloadObj := mintObj["payload"].(map[string]any)
	mintedJTI := payloadObj["jti"].(string)

	// List returns the minted item.
	ag.handleCapabilityRPC(ownerSess, []byte(`{"req_id":"r-list","action":"list","offset":-1,"limit":9999}`))
	if _, obj := dcCap.lastJSONFrame(t); obj["ok"] != true || obj["total"].(float64) < 1 {
		t.Fatalf("unexpected list resp: %v", obj)
	}

	// Revoke invalid JTI, valid JTI, and unknown action.
	ag.handleCapabilityRPC(ownerSess, []byte(`{"req_id":"r-rev-bad","action":"revoke","jti":""}`))
	if _, obj := dcCap.lastJSONFrame(t); obj["ok"] != false {
		t.Fatalf("expected invalid jti rejection, got %v", obj)
	}
	ag.handleCapabilityRPC(ownerSess, []byte(`{"req_id":"r-rev-ok","action":"revoke","jti":"`+mintedJTI+`"}`))
	if _, obj := dcCap.lastJSONFrame(t); obj["ok"] != true || !ag.capStore.IsRevoked(mintedJTI) {
		t.Fatalf("expected successful revoke, got %v", obj)
	}
	ag.handleCapabilityRPC(ownerSess, []byte(`{"req_id":"r-unk","action":"bogus"}`))
	if _, obj := dcCap.lastJSONFrame(t); obj["ok"] != false || !strings.Contains(obj["error"].(string), "unknown action") {
		t.Fatalf("expected unknown action error, got %v", obj)
	}
	mCap.Close()
}

func TestDispatchStreamErrorBranches(t *testing.T) {
	id, err := GenerateEphemeralIdentity()
	if err != nil {
		t.Fatal(err)
	}
	hp := newTestHTTPProxy(t, "http://127.0.0.1:8080")
	ag, err := New(Config{
		NodeID:      "disp-node",
		AllowPublic: true,
		Identity:    id,
		HTTPProxy:   hp,
		WSProxy:     nil, // deliberately nil to test ErrCodeForbidden for WS
		ReadOnly:    true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ag.Close()

	makeStreamPair := func(reqRaw []byte) (*mux.Stream, *mux.Stream, func()) {
		srv := mux.New(mux.Config{PoolSize: 1})
		cli := mux.New(mux.Config{PoolSize: 1})
		// Wire direct loopback via in-memory channels.
		cIn := make(chan []byte, 64)
		sIn := make(chan []byte, 64)
		stop := make(chan struct{})
		cDC := &pipeDC{out: sIn, stop: stop}
		sDC := &pipeDC{out: cIn, stop: stop}
		cli.AttachLaneDC(0, cDC)
		srv.AttachLaneDC(0, sDC)
		go func() {
			for {
				select {
				case <-stop:
					return
				case b := <-cIn:
					cli.HandleLaneMessage(0, b)
				}
			}
		}()
		go func() {
			for {
				select {
				case <-stop:
					return
				case b := <-sIn:
					srv.HandleLaneMessage(0, b)
				}
			}
		}()
		cs, err := cli.OpenStream(reqRaw, false)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		ss, err := srv.AcceptStream(ctx)
		cancel()
		if err != nil {
			t.Fatal(err)
		}
		return cs, ss, func() {
			close(stop)
			cli.Close()
			srv.Close()
		}
	}

	httpReq, _ := protocol.EncodeRequestHeaders(&protocol.RequestHeaders{
		Kind: protocol.StreamKindHTTP, Method: "GET", Target: "/",
	})
	wsReq, _ := protocol.EncodeRequestHeaders(&protocol.RequestHeaders{
		Kind: protocol.StreamKindWS, Method: "GET", Target: "/ws",
	})

	// 1. Pre-canceled stream context exits cleanly.
	cs1, ss1, clean1 := makeStreamPair(httpReq)
	ss1.Reset(protocol.ErrCodeCancel)
	ag.dispatchStream(&VisitorSession{state: StateAuthenticated}, ss1)
	_ = cs1.Close()
	clean1()

	// 2. Unauthenticated session resets stream.
	cs2, ss2, clean2 := makeStreamPair(httpReq)
	ag.dispatchStream(&VisitorSession{state: StateHandshaking}, ss2)
	if _, err := cs2.ReadResponseHeaders(context.Background()); err == nil {
		t.Fatal("expected unauth stream to be reset")
	}
	clean2()

	// 3. Expired capability on HTTP stream returns 403 Forbidden.
	cs3, ss3, clean3 := makeStreamPair(httpReq)
	expSess := &VisitorSession{
		signalSessionID: "exp-http",
		state:           StateAuthenticated,
		role:            "capability",
		capExp:          time.Now().Add(-time.Minute).Unix(),
	}
	expSess.authDone.Store(true)
	ag.dispatchStream(expSess, ss3)
	rawResp, err := cs3.ReadResponseHeaders(context.Background())
	if err != nil {
		t.Fatalf("expected 403 Forbidden headers on expired HTTP cap, got %v", err)
	}
	rh, err := protocol.DecodeResponseHeaders(rawResp)
	if err != nil || rh.Status != http.StatusForbidden {
		t.Fatalf("expected 403 status, got %+v err=%v", rh, err)
	}
	clean3()

	// 4. Expired capability on WS stream resets stream immediately.
	cs4, ss4, clean4 := makeStreamPair(wsReq)
	expWSSess := &VisitorSession{
		signalSessionID: "exp-ws",
		state:           StateAuthenticated,
		role:            "capability",
		capExp:          time.Now().Add(-time.Minute).Unix(),
	}
	expWSSess.authDone.Store(true)
	ag.dispatchStream(expWSSess, ss4)
	if _, err := cs4.ReadResponseHeaders(context.Background()); err == nil {
		t.Fatal("expected expired WS cap stream to be reset")
	}
	clean4()

	// 5. WS stream with WSProxy == nil resets stream with Forbidden.
	cs5, ss5, clean5 := makeStreamPair(wsReq)
	okSess := &VisitorSession{signalSessionID: "no-ws", state: StateAuthenticated, role: "owner"}
	okSess.authDone.Store(true)
	ag.dispatchStream(okSess, ss5)
	if _, err := cs5.ReadResponseHeaders(context.Background()); err == nil {
		t.Fatal("expected WS stream with nil WSProxy to be reset")
	}
	clean5()
}

type pipeDC struct {
	out    chan []byte
	stop   chan struct{}
	closed atomic.Bool
}

func (p *pipeDC) Send(data []byte) error {
	if p.closed.Load() {
		return mux.ErrMuxClosed
	}
	cp := append([]byte(nil), data...)
	select {
	case <-p.stop:
		return mux.ErrMuxClosed
	case p.out <- cp:
		return nil
	}
}

func (p *pipeDC) BufferedAmount() uint64 { return 0 }
func (p *pipeDC) Close() error           { p.closed.Store(true); return nil }

func TestSignalingClientHandshakeAndErrorPaths(t *testing.T) {
	// Verify signalingDialErrorHint covers all documented HTTP statuses.
	if signalingDialErrorHint(nil) != "" {
		t.Fatal("nil response must have empty hint")
	}
	for code, substr := range map[int]string{
		http.StatusUnauthorized:        "SIGNAL_SECRET",
		http.StatusForbidden:           "-portal-origin",
		http.StatusMisdirectedRequest:  "-portal-origin",
		http.StatusTooManyRequests:     "rate-limited",
		http.StatusInternalServerError: "",
	} {
		got := signalingDialErrorHint(&http.Response{StatusCode: code})
		if substr == "" && got != "" {
			t.Fatalf("status %d expected empty hint, got %q", code, got)
		}
		if substr != "" && !strings.Contains(got, substr) {
			t.Fatalf("status %d hint %q missing %q", code, got, substr)
		}
	}

	id, err := GenerateEphemeralIdentity()
	if err != nil {
		t.Fatal(err)
	}
	hp := newTestHTTPProxy(t, "http://127.0.0.1:8080")
	ag, err := New(Config{
		NodeID:              "sig-cli-node",
		AllowPublic:         true,
		CrossOriginIsolated: true,
		Identity:            id,
		HTTPProxy:           hp,
		ReadOnly:            true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ag.Close()

	// 1. HTTP 401 dial error includes SIGNAL_SECRET hint.
	s401 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer s401.Close()
	dial401, red401, err := BuildAgentSignalURL(s401.URL, "sig-cli-node")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ag.runOneSignalingConn(context.Background(), dial401, red401); err == nil || !strings.Contains(err.Error(), "SIGNAL_SECRET") {
		t.Fatalf("expected 401 SIGNAL_SECRET hint, got %v", err)
	}

	// 2. Invalid challenge rejected.
	sBadChal := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer func() { _ = c.CloseNow() }()
		_ = c.Write(r.Context(), websocket.MessageText, []byte(`{"type":"bogus"}`))
		time.Sleep(50 * time.Millisecond)
	}))
	defer sBadChal.Close()
	dBadChal, rBadChal, _ := BuildAgentSignalURL(sBadChal.URL, "sig-cli-node")
	if _, err := ag.runOneSignalingConn(context.Background(), dBadChal, rBadChal); err == nil || !strings.Contains(err.Error(), "invalid signaling challenge") {
		t.Fatalf("expected invalid challenge error, got %v", err)
	}

	// 3. NODE_OWNERSHIP_CONFLICT rejection includes -force-rekey hint.
	sConflict := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer func() { _ = c.CloseNow() }()
		_ = c.Write(r.Context(), websocket.MessageText, []byte(`{"type":"challenge","nonce":"nonce-1234567890123456"}`))
		_, _, _ = c.Read(r.Context())
		_ = c.Write(r.Context(), websocket.MessageText, []byte(`{"type":"error","code":"NODE_OWNERSHIP_CONFLICT","error":"key mismatch"}`))
		time.Sleep(50 * time.Millisecond)
	}))
	defer sConflict.Close()
	dConf, rConf, _ := BuildAgentSignalURL(sConflict.URL, "sig-cli-node")
	if _, err := ag.runOneSignalingConn(context.Background(), dConf, rConf); err == nil || !strings.Contains(err.Error(), "-force-rekey") {
		t.Fatalf("expected NODE_OWNERSHIP_CONFLICT rekey hint, got %v", err)
	}

	// 4. Successful registration + steady-state message dispatch (pong, error, invalid JSON) + clean cancel.
	ctx, cancel := context.WithCancel(context.Background())
	sOK := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer func() { _ = c.CloseNow() }()
		_ = c.Write(r.Context(), websocket.MessageText, []byte(`{"type":"challenge","nonce":"nonce-ok-12345678901234"}`))
		_, regRaw, err := c.Read(r.Context())
		if err != nil {
			return
		}
		if !strings.Contains(string(regRaw), `"cross_origin_isolated":true`) {
			t.Errorf("expected cross_origin_isolated:true in register payload: %s", string(regRaw))
		}
		_ = c.Write(r.Context(), websocket.MessageText, []byte(`{"type":"registered"}`))
		_ = c.Write(r.Context(), websocket.MessageText, []byte(`not-json`))
		_ = c.Write(r.Context(), websocket.MessageText, []byte(`{"type":"pong"}`))
		_ = c.Write(r.Context(), websocket.MessageText, []byte(`{"type":"error","code":"WARN","error":"test error"}`))
		time.Sleep(40 * time.Millisecond)
		cancel()
	}))
	defer sOK.Close()
	dOK, rOK, _ := BuildAgentSignalURL(sOK.URL, "sig-cli-node")
	regAt, _ := ag.runOneSignalingConn(ctx, dOK, rOK)
	if regAt.IsZero() {
		t.Fatal("expected non-zero registeredAt after successful registration")
	}
}

func TestSPAKE2PEdgeErrors(t *testing.T) {
	if _, err := DeriveSPAKE2PProverCreds("pw", "", "pk"); err == nil {
		t.Fatal("expected empty nodeID error")
	}
	if _, err := DeriveSPAKE2PVerifier("pw", "nas", ""); err == nil {
		t.Fatal("expected empty agentPK error")
	}
	creds, err := DeriveSPAKE2PProverCreds("secret-pw", "nas", "pk-b64")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, _, err := SPAKE2PProverCompute(creds, []byte("ctx"), []byte{0x04, 0x01}); err == nil {
		t.Fatal("expected invalid shareV point error")
	}
	rec, err := DeriveSPAKE2PVerifier("secret-pw", "nas", "pk-b64")
	if err != nil {
		t.Fatal(err)
	}
	vSess, err := NewSPAKE2PVerifierSession(rec)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := vSess.Finish([]byte("ctx"), []byte{0x00}, []byte("bad")); err == nil {
		t.Fatal("expected invalid shareP point error")
	}
}
