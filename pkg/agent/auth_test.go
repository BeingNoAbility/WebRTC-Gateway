package agent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"webrtc-gateway/pkg/mux"
	"webrtc-gateway/pkg/protocol"
	"webrtc-gateway/pkg/proxy"
	"webrtc-gateway/pkg/signaling"
)

func TestAgentV7_IdentityPersistenceAndCapabilityRevocationPersistence(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "nas.ed25519.key")
	id1, err := LoadOrCreateIdentity(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	id2, err := LoadOrCreateIdentity(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if id1.PKHash() != id2.PKHash() || len(id1.PKHash()) != PKHashChars {
		t.Fatalf("persisted identity mismatch: %q vs %q", id1.PKHash(), id2.PKHash())
	}

	p := CapabilityPayload{
		V: CapabilityVersion, JTI: "cap-1", Node: "nas", Exp: time.Now().Add(time.Hour).Unix(),
		PathPrefix: "/docs", Readonly: true, MaxConns: 2,
	}
	tok, err := id1.MintCapability(p)
	if err != nil {
		t.Fatal(err)
	}
	got, err := id2.VerifyCapability(tok, "nas", time.Now())
	if err != nil || got.JTI != "cap-1" || !got.Readonly || got.PathPrefix != "/docs" {
		t.Fatalf("capability verification failed: %+v err=%v", got, err)
	}
	if _, err := id2.VerifyCapability(tok, "other-node", time.Now()); err == nil {
		t.Fatal("capability accepted for wrong node")
	}
	if _, err := id2.VerifyCapability(tok, "nas", time.Now().Add(2*time.Hour)); err == nil {
		t.Fatal("expired capability accepted")
	}

	// Revoked capability must remain revoked across Agent restart.
	stateFile := filepath.Join(dir, "nas.state.json")
	cs1, err := NewCapabilityStoreWithFile(stateFile)
	if err != nil {
		t.Fatal(err)
	}
	if err := cs1.Track(p); err != nil {
		t.Fatal(err)
	}
	if err := cs1.Revoke("cap-1"); err != nil {
		t.Fatal(err)
	}

	cs2, err := NewCapabilityStoreWithFile(stateFile)
	if err != nil {
		t.Fatal(err)
	}
	if cs2.AcquireConn(&p) {
		t.Fatal("revoked capability token resurrected after restart")
	}
}

func TestCapabilityListPagination(t *testing.T) {
	cs := NewCapabilityStore()
	now := time.Now().Unix()
	for i := 0; i < 65; i++ {
		if err := cs.Track(CapabilityPayload{
			V: CapabilityVersion, JTI: fmt.Sprintf("cap-%03d", i), Node: "nas",
			Exp: now + 3600 + int64(i), PathPrefix: "/",
		}); err != nil {
			t.Fatal(err)
		}
	}
	nowTime := time.Now()
	page1, total, hasMore1 := cs.ListPage(nowTime, 0, 0)
	if total != 65 || len(page1) != DefaultCapListLimit || !hasMore1 {
		t.Fatalf("default page mismatch: len=%d total=%d hasMore=%v", len(page1), total, hasMore1)
	}
	page2, total2, hasMore2 := cs.ListPage(nowTime, 50, 20)
	if total2 != 65 || len(page2) != 15 || hasMore2 {
		t.Fatalf("page2 mismatch: len=%d total=%d hasMore=%v", len(page2), total2, hasMore2)
	}
	pageEmpty, _, hasMore3 := cs.ListPage(nowTime, 999, 10)
	if len(pageEmpty) != 0 || hasMore3 {
		t.Fatalf("out-of-range page must be empty, got %d hasMore=%v", len(pageEmpty), hasMore3)
	}
}

func TestAuthLimiterFailClosedWhenSaturated(t *testing.T) {
	lim := NewVisitorAuthLimiter()
	now := time.Now()

	// Fill every slot with an active unexpired lockout.
	for i := 0; i < visitorAuthMaxKeys; i++ {
		ip := fmt.Sprintf("10.%d.%d.%d", (i>>16)&0xff, (i>>8)&0xff, i&0xff)
		for f := 0; f < visitorAuthMaxFailures; f++ {
			lim.RecordFailure(ip, now)
		}
	}

	// Unseen IP must fail closed with positive retryAfter while saturated.
	allowed, retryAfter := lim.Allow("198.51.100.200", now)
	if allowed {
		t.Fatal("VisitorAuthLimiter failed open when saturated with active lockouts")
	}
	if retryAfter <= 0 {
		t.Fatalf("expected positive retryAfter when saturated, got %v", retryAfter)
	}
	if !lim.RecordFailure("198.51.100.201", now) {
		t.Fatal("RecordFailure must return true when saturated")
	}

	// Once the lockout window expires, new IPs must recover cleanly.
	afterWindow := now.Add(visitorAuthWindow + time.Second)
	allowed, _ = lim.Allow("198.51.100.202", afterWindow)
	if !allowed {
		t.Fatal("VisitorAuthLimiter stayed stuck locked after lockout window expired")
	}
}

func TestAgentV7_SPAKE2P_MutualAuthAndNegativeAttacks(t *testing.T) {
	const testAgentPK = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	verifierRec, err := DeriveSPAKE2PVerifier("hunter2-strong-pass", "nas", testAgentPK)
	if err != nil {
		t.Fatal(err)
	}
	vs, err := NewSPAKE2PVerifierSession(verifierRec)
	if err != nil {
		t.Fatal(err)
	}

	ctxBytes, err := BuildSPAKE2PContext("nas", strings.Repeat("aa", 32), strings.Repeat("bb", 32), testAgentPK, "vnonce", "anonce")
	if err != nil {
		t.Fatal(err)
	}
	proverCreds, err := DeriveSPAKE2PProverCreds("hunter2-strong-pass", "nas", testAgentPK)
	if err != nil {
		t.Fatal(err)
	}
	shareP, confirmP, wantConfirmV, proverKey, err := SPAKE2PProverCompute(proverCreds, ctxBytes, vs.ShareV())
	if err != nil {
		t.Fatalf("SPAKE2PProverCompute: %v", err)
	}
	gotConfirmV, verifierKey, err := vs.Finish(ctxBytes, shareP, confirmP)
	if err != nil {
		t.Fatalf("SPAKE2P Verifier Finish failed: %v", err)
	}
	if !bytes.Equal(gotConfirmV, wantConfirmV) || !bytes.Equal(proverKey, verifierKey) {
		t.Fatal("SPAKE2+ mutual confirmation or shared key mismatch")
	}

	// Negative 1: Wrong password fails.
	vs2, _ := NewSPAKE2PVerifierSession(verifierRec)
	wrongCreds, err := DeriveSPAKE2PProverCreds("wrong-password", "nas", testAgentPK)
	if err != nil {
		t.Fatal(err)
	}
	sp2, cp2, _, _, err := SPAKE2PProverCompute(wrongCreds, ctxBytes, vs2.ShareV())
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := vs2.Finish(ctxBytes, sp2, cp2); err == nil {
		t.Fatal("SPAKE2+ accepted wrong password")
	}

	// Negative 2: Mismatched DTLS context fails (anti-MITM channel binding).
	vs3, _ := NewSPAKE2PVerifierSession(verifierRec)
	sp3, cp3, _, _, _ := SPAKE2PProverCompute(proverCreds, ctxBytes, vs3.ShareV())
	otherCtx, err := BuildSPAKE2PContext("nas", strings.Repeat("cc", 32), strings.Repeat("bb", 32), testAgentPK, "vnonce", "anonce")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := vs3.Finish(otherCtx, sp3, cp3); err == nil {
		t.Fatal("SPAKE2+ accepted mismatched DTLS fingerprint context")
	}

	// Negative 3: Off-curve / bogus shareP rejected.
	if _, _, err := vs3.Finish(ctxBytes, make([]byte, 65), cp3); err == nil {
		t.Fatal("SPAKE2+ accepted off-curve shareP")
	}
}

func TestRFC9383AppendixCVectorAndV7KDF(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "test", "fixtures", "protocol_v8_golden_vectors.json"))
	if err != nil {
		t.Fatalf("read golden vectors: %v", err)
	}
	var doc struct {
		RFC9383 struct {
			Context      string `json:"context"`
			IDProver     string `json:"id_prover"`
			IDVerifier   string `json:"id_verifier"`
			W0Hex        string `json:"w0_hex"`
			W1Hex        string `json:"w1_hex"`
			LHex         string `json:"L_hex"`
			XHex         string `json:"x_hex"`
			SharePHex    string `json:"share_p_hex"`
			YHex         string `json:"y_hex"`
			ShareVHex    string `json:"share_v_hex"`
			ConfirmPHex  string `json:"confirm_p_hex"`
			ConfirmVHex  string `json:"confirm_v_hex"`
			SharedKeyHex string `json:"shared_key_hex"`
		} `json:"rfc9383_appendix_c"`
		V7KDF struct {
			Password   string `json:"password"`
			NodeID     string `json:"node_id"`
			AgentPKB64 string `json:"agent_pk_b64"`
			W0Hex      string `json:"w0_hex"`
			W1Hex      string `json:"w1_hex"`
		} `json:"v7_spake2p_kdf"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}

	mustHex := func(s string) []byte {
		b, err := hex.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}

	var w0, w1, x, y [32]byte
	copy(w0[:], mustHex(doc.RFC9383.W0Hex))
	copy(w1[:], mustHex(doc.RFC9383.W1Hex))
	copy(x[:], mustHex(doc.RFC9383.XHex))
	copy(y[:], mustHex(doc.RFC9383.YHex))
	L := mustHex(doc.RFC9383.LHex)

	vs, err := NewSPAKE2PVerifierSessionWithScalar(
		&SPAKE2PVerifierRecord{W0: w0, L: L},
		y,
		[]byte(doc.RFC9383.IDProver),
		[]byte(doc.RFC9383.IDVerifier),
	)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(vs.ShareV(), mustHex(doc.RFC9383.ShareVHex)) {
		t.Fatalf("RFC 9383 shareV mismatch:\ngot:  %x\nwant: %s", vs.ShareV(), doc.RFC9383.ShareVHex)
	}

	shareP, confirmP, wantConfirmV, proverKey, err := SPAKE2PProverComputeWithScalar(
		SPAKE2PProverCreds{W0: w0, W1: w1},
		x,
		[]byte(doc.RFC9383.Context),
		[]byte(doc.RFC9383.IDProver),
		[]byte(doc.RFC9383.IDVerifier),
		vs.ShareV(),
	)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(shareP, mustHex(doc.RFC9383.SharePHex)) {
		t.Fatalf("RFC 9383 shareP mismatch: %x", shareP)
	}
	if !bytes.Equal(confirmP, mustHex(doc.RFC9383.ConfirmPHex)) {
		t.Fatalf("RFC 9383 confirmP mismatch:\ngot:  %x\nwant: %s", confirmP, doc.RFC9383.ConfirmPHex)
	}
	if !bytes.Equal(wantConfirmV, mustHex(doc.RFC9383.ConfirmVHex)) {
		t.Fatalf("RFC 9383 confirmV mismatch:\ngot:  %x\nwant: %s", wantConfirmV, doc.RFC9383.ConfirmVHex)
	}
	if !bytes.Equal(proverKey, mustHex(doc.RFC9383.SharedKeyHex)) {
		t.Fatalf("RFC 9383 sharedKey mismatch:\ngot:  %x\nwant: %s", proverKey, doc.RFC9383.SharedKeyHex)
	}

	gotConfirmV, verifierKey, err := vs.Finish([]byte(doc.RFC9383.Context), shareP, confirmP)
	if err != nil {
		t.Fatalf("RFC 9383 verifier Finish failed: %v", err)
	}
	if !bytes.Equal(gotConfirmV, mustHex(doc.RFC9383.ConfirmVHex)) || !bytes.Equal(verifierKey, mustHex(doc.RFC9383.SharedKeyHex)) {
		t.Fatal("RFC 9383 verifier Finish key mismatch")
	}

	// Verify V7 SPAKE2+ KDF vector parity (shared with TypeScript).
	creds, err := DeriveSPAKE2PProverCreds(doc.V7KDF.Password, doc.V7KDF.NodeID, doc.V7KDF.AgentPKB64)
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(creds.W0[:]) != doc.V7KDF.W0Hex || hex.EncodeToString(creds.W1[:]) != doc.V7KDF.W1Hex {
		t.Fatalf("V7 KDF mismatch: w0=%x w1=%x", creds.W0, creds.W1)
	}
}

func TestAgentSecurityRegressions(t *testing.T) {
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

	// P1-09: Contradictory AccessSecret + AllowPublic MUST fail closed at startup!
	if _, err := New(Config{
		NodeID:       "nas",
		AccessSecret: "hunter2",
		AllowPublic:  true,
		Identity:     id,
		HTTPProxy:    hp,
	}); err == nil {
		t.Fatal("P1-09 regression: Agent allowed AccessSecret != '' together with AllowPublic == true")
	}

	// P1-11: mDNS Fail-Closed outbound ICE candidate scrubber drops raw host IPs and scrubs TURN/STUN raddr.
	if _, ok := sanitizeOutboundICECandidate("candidate:1 1 udp 2122260223 192.168.1.42 54321 typ host", true); ok {
		t.Fatal("P1-11 regression: raw IPv4 typ host candidate was not dropped when ICEMDNS=true")
	}
	if _, ok := sanitizeOutboundICECandidate("candidate:2 1 udp 2122260223 fd00::1234 54321 typ host", true); ok {
		t.Fatal("P1-11 regression: raw IPv6 typ host candidate was not dropped when ICEMDNS=true")
	}
	if c, ok := sanitizeOutboundICECandidate("candidate:3 1 udp 2122260223 abcdef01-2345.local 54321 typ host", true); !ok || !strings.Contains(c, ".local") {
		t.Fatalf("valid .local mDNS host candidate rejected: ok=%v cand=%q", ok, c)
	}
	scrubbedRelay, ok := sanitizeOutboundICECandidate(
		"candidate:4 1 udp 16777295 203.0.113.10 49152 typ relay raddr 10.244.1.7 rport 51234 generation 0",
		true,
	)
	if !ok || strings.Contains(scrubbedRelay, "10.244.1.7") || strings.Contains(scrubbedRelay, "51234") || !strings.Contains(scrubbedRelay, "raddr 0.0.0.0 rport 0") {
		t.Fatalf("P1-11 regression: TURN relay raddr/rport leaked internal IP: ok=%v cand=%q", ok, scrubbedRelay)
	}

	// P1-12: Global auth failure cap defeats 9-failures/IP distributed LRU eviction bypass.
	lim := NewVisitorAuthLimiter()
	now := time.Now()
	for i := 0; i < 8; i++ {
		ip := fmt.Sprintf("2001:db8:%x::1", i+1)
		for f := 0; f < 9; f++ {
			lim.RecordFailure(ip, now)
		}
	}
	if allowed, _ := lim.Allow("2001:db8:ffff::1", now); allowed {
		t.Fatal("P1-12 regression: global auth failure cap failed to block 9-failures/IP distributed flood")
	}

	// P1-12: Per-IP handshaking cap (MaxHandshakingPerIP = 4) and invalid ClientIP normalization.
	if normalizeClientIP("127.0.0.1, 10.0.0.1") != "" || normalizeClientIP("evil-spoof") != "" {
		t.Fatal("P1-12 regression: unparseable ClientIP accepted")
	}
	ag, err := New(Config{
		NodeID:      "nas",
		AllowPublic: true,
		Identity:    id,
		HTTPProxy:   hp,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ag.Close()

	fp := strings.Repeat("aa", 32)
	for i := 0; i < MaxHandshakingPerIP; i++ {
		if _, err := ag.createHandshakingSession(fmt.Sprintf("sess-%d", i), "198.51.100.7", fp, "visitor-nonce-123456"); err != nil {
			t.Fatalf("unexpected rejection on handshake %d: %v", i, err)
		}
	}
	if _, err := ag.createHandshakingSession("sess-overflow", "198.51.100.7", fp, "visitor-nonce-123456"); err == nil {
		t.Fatal("P1-12 regression: single IP exceeded MaxHandshakingPerIP")
	}
	// Different IP still allowed.
	if _, err := ag.createHandshakingSession("sess-other-ip", "198.51.100.8", fp, "visitor-nonce-123456"); err != nil {
		t.Fatalf("unrelated IP blocked by another IP's handshake cap: %v", err)
	}

	// H-3 / M-2: CapabilityStore refuses to overwrite corrupt disk state (Fail-Closed) and
	// IsRevoked is pure-memory lock-free without triggering disk I/O.
	corruptPath := filepath.Join(t.TempDir(), "corrupt.state.json")
	if err := os.WriteFile(corruptPath, []byte("{corrupt-json"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewCapabilityStoreWithFile(corruptPath); err == nil {
		t.Fatal("expected NewCapabilityStoreWithFile to fail closed on corrupt JSON")
	}

	// M-5: Strict base64url rejects embedded CR/LF and non-canonical trailing bits.
	if _, err := decodeStrictBase64URL("AAAA\n"); err == nil {
		t.Fatal("M-5 regression: decodeStrictBase64URL accepted newline")
	}

	// P1-14: Cross-process CapabilityStore merge preserves monotonic revocations & exposes CLI-minted records.
	stateFile := filepath.Join(t.TempDir(), "cap.state.json")
	liveStore, err := NewCapabilityStoreWithFile(stateFile)
	if err != nil {
		t.Fatal(err)
	}
	cliStore, err := NewCapabilityStoreWithFile(stateFile)
	if err != nil {
		t.Fatal(err)
	}
	exp := time.Now().Add(time.Hour).Unix()
	p1 := CapabilityPayload{V: CapabilityVersion, JTI: "cap-old", Node: "nas", Exp: exp}
	p2 := CapabilityPayload{V: CapabilityVersion, JTI: "cap-cli-new", Node: "nas", Exp: exp}
	if err := liveStore.Track(p1); err != nil {
		t.Fatal(err)
	}
	// Live agent revokes cap-old.
	if err := liveStore.Revoke("cap-old"); err != nil {
		t.Fatal(err)
	}
	// Stale CLI process mints cap-cli-new into the same state file: MUST NOT resurrect cap-old!
	if err := cliStore.Track(p2); err != nil {
		t.Fatal(err)
	}
	// Reload in a fresh store AND check liveStore sees cap-cli-new without losing cap-old revocation!
	if !liveStore.IsRevoked("cap-old") {
		t.Fatal("P1-14 regression: cap-old lost revocation in liveStore")
	}
	items, _, _ := liveStore.ListPage(time.Now(), 0, 50)
	sawNew := false
	for _, it := range items {
		if it.Payload.JTI == "cap-cli-new" {
			sawNew = true
		}
	}
	if !sawNew {
		t.Fatal("P1-14 regression: liveStore did not reload CLI-minted cap-cli-new")
	}
	freshStore, err := NewCapabilityStoreWithFile(stateFile)
	if err != nil {
		t.Fatal(err)
	}
	if !freshStore.IsRevoked("cap-old") {
		t.Fatal("P1-14 regression: CLI -mint-link resurrected revoked cap-old on disk!")
	}

	// MintCapability validation.
	if _, err := id.MintCapability(CapabilityPayload{JTI: "ok", Node: "nas", Exp: exp, MaxConns: -1}); err == nil {
		t.Fatal("P2-09 regression: MintCapability accepted negative MaxConns")
	}
	if _, err := id.MintCapability(CapabilityPayload{JTI: "ok", Node: "nas", Exp: exp, PathPrefix: strings.Repeat("a", 600)}); err == nil {
		t.Fatal("P2-09 regression: MintCapability accepted oversized PathPrefix")
	}

	// P2-12: RFC 8841 a=max-message-size:0 -> 262144; 1..4095 -> error!
	mkSDP := func(mms string) string {
		return strings.Join([]string{
			"v=0",
			"o=- 1 2 IN IP4 127.0.0.1",
			"s=-",
			"t=0 0",
			"m=application 9 UDP/DTLS/SCTP webrtc-datachannel",
			"c=IN IP4 0.0.0.0",
			"a=ice-ufrag:ufrag1234",
			"a=ice-pwd:passwordpasswordpassword1234",
			"a=fingerprint:sha-256 " + FormatColonFingerprint(fp),
			"a=setup:actpass",
			"a=mid:0",
			"a=sctp-port:5000",
			"a=max-message-size:" + mms,
			"",
		}, "\r\n")
	}
	d0, err := ExtractSessionDescriptor(mkSDP("0"), 2)
	if err != nil || d0.MaxMsgSize != 262144 {
		t.Fatalf("P2-12 regression: max-message-size:0 expected 262144, got %+v err=%v", d0, err)
	}
	if _, err := ExtractSessionDescriptor(mkSDP("1024"), 2); err == nil {
		t.Fatal("P2-12 regression: max-message-size:1024 below 4096 must fail closed")
	}
}

func TestCapabilityStoreTrackAtomicNoPhantomOnPersistFailure(t *testing.T) {
	dir := t.TempDir()
	stateFile := filepath.Join(dir, "cap-state.json")
	store, err := NewCapabilityStoreWithFile(stateFile)
	if err != nil {
		t.Fatalf("NewCapabilityStoreWithFile: %v", err)
	}
	now := time.Now()
	if err := store.Track(CapabilityPayload{V: CapabilityVersion, JTI: "persisted-ok", Node: "nas", Exp: now.Unix() + 3600}); err != nil {
		t.Fatalf("seed Track: %v", err)
	}
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatalf("chmod read-only: %v", err)
	}
	defer func() { _ = os.Chmod(dir, 0o700) }()
	// Root / CAP_DAC_OVERRIDE (and Windows) bypass 0500 directory permissions; verify the OS
	// actually enforces read-only directory writes before asserting persist failure.
	if probe, perr := os.CreateTemp(dir, ".ro-probe-*"); perr == nil {
		probePath := probe.Name()
		_ = probe.Close()
		_ = os.Remove(probePath)
		t.Skip("skipping read-only directory test: current process bypasses 0500 directory permissions")
	}

	err = store.Track(CapabilityPayload{V: CapabilityVersion, JTI: "phantom-must-not-commit", Node: "nas", Exp: now.Unix() + 3600})
	if err == nil {
		t.Fatal("expected Track to fail when state directory is read-only")
	}
	items, total, _ := store.ListPage(now, 0, 10)
	if total != 1 || len(items) != 1 || items[0].Payload.JTI != "persisted-ok" {
		t.Fatalf("P1-6 regression: failed Track left phantom JTI in memory: total=%d items=%+v", total, items)
	}
}

func TestCapRespRevokeWireSchemaMatchesTS(t *testing.T) {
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
		NodeID:       "nas",
		AccessSecret: "owner-pass",
		Identity:     id,
		HTTPProxy:    hp,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ag.Close()

	var captured []byte
	ctrlDC := &capTestDC{onSend: func(b []byte) { captured = append([]byte(nil), b...) }}
	m := mux.New(mux.Config{PoolSize: 1})
	defer m.Close()
	m.AttachControlDC(ctrlDC)
	sess := &VisitorSession{state: StateAuthenticated, role: "owner", mux: m}

	reqRaw, _ := json.Marshal(capReqEnvelope{ReqID: "r-rev-1", Action: "revoke", JTI: "jti-abc-123"})
	ag.handleCapabilityRPC(sess, reqRaw)

	f, err := protocol.Decode(captured)
	if err != nil || f.Type != protocol.TypeCapResp {
		t.Fatalf("expected CAP_RESP frame, got err=%v frame=%+v", err, f)
	}
	var parsed map[string]any
	if err := json.Unmarshal(f.Payload, &parsed); err != nil {
		t.Fatalf("unmarshal CAP_RESP: %v", err)
	}
	if parsed["ok"] != true || parsed["jti"] != "jti-abc-123" || parsed["revoked"] != true {
		t.Fatalf("P1-4 regression: CAP_RESP revoke wire schema drifted from TS contract: %+v", parsed)
	}
}

type capTestDC struct {
	onSend func([]byte)
}

func (d *capTestDC) Send(b []byte) error    { d.onSend(b); return nil }
func (d *capTestDC) BufferedAmount() uint64 { return 0 }
func (d *capTestDC) Close() error           { return nil }

func TestRegression_P1_3_SignalingNoRedirectDowngradeAndStrictLoopback(t *testing.T) {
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

	// 1. Plaintext ws://*.localhost with SIGNAL_SECRET must fail closed (Go httpproxy only bypasses exact localhost/loopback IPs).
	if _, err := New(Config{
		NodeID:       "nas",
		SignalURL:    "ws://sub.localhost:8888/ws",
		SignalSecret: "secret-at-least-16-bytes",
		AccessSecret: "owner-pass",
		Identity:     id,
		HTTPProxy:    hp,
	}); err == nil {
		t.Fatal("P1-3 (G1) regression: plaintext ws://sub.localhost with SIGNAL_SECRET must fail closed")
	}

	// 2. Signaling WebSocket dial MUST NOT follow 302 redirects (which could downgrade https->http with Authorization).
	var leakedAuth atomic.Bool
	sinkSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			leakedAuth.Store(true)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer sinkSrv.Close()

	redirSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, sinkSrv.URL+"/ws/agent/nas", http.StatusFound)
	}))
	defer redirSrv.Close()

	ag, err := New(Config{
		NodeID:       "nas",
		SignalURL:    "ws" + strings.TrimPrefix(redirSrv.URL, "http") + "/ws",
		SignalSecret: "secret-at-least-16-bytes",
		AccessSecret: "owner-pass",
		Identity:     id,
		HTTPProxy:    hp,
	})
	if err != nil {
		t.Fatalf("New agent against loopback redirect server: %v", err)
	}
	defer ag.Close()

	dialURL, redacted, err := BuildAgentSignalURL(ag.cfg.SignalURL, ag.cfg.NodeID)
	if err != nil {
		t.Fatal(err)
	}
	_, runErr := ag.runOneSignalingConn(context.Background(), dialURL, redacted)
	if runErr == nil {
		t.Fatal("expected 302 redirect on signaling dial to fail")
	}
	if leakedAuth.Load() {
		t.Fatal("P1-3 (G1) regression: signaling dial followed 302 redirect and leaked Authorization header")
	}
}

func TestCapabilityPathPrefixValidationAndRuntimeExpiryHTTP403(t *testing.T) {
	// 1. GW-09: NormalizeAndValidateCapPathPrefix, MintCapability, and VerifyCapability reject
	//    dot-segments, empty segments (//), backslashes, query/fragment, control chars, and encoded traversal.
	id, err := GenerateEphemeralIdentity()
	if err != nil {
		t.Fatal(err)
	}
	for _, valid := range []struct{ in, want string }{
		{"", ""},
		{"/", "/"},
		{"/public", "/public"},
		{"public/sub", "/public/sub"},
		{"/public/", "/public"},
		{"/shared docs", "/shared docs"},
		{"/文档/报告", "/文档/报告"},
		{"/100%", "/100%"},
	} {
		got, verr := NormalizeAndValidateCapPathPrefix(valid.in)
		if verr != nil || got != valid.want {
			t.Fatalf("expected valid path_prefix %q -> %q, got %q err=%v", valid.in, valid.want, got, verr)
		}
	}
	for _, bad := range []string{
		"/public/../private",
		"//private",
		"/public//sub",
		"/public/./../private",
		"/public/.",
		"/public/..",
		"/public/%2e%2e/private",
		"/public/%2E/a",
		"/public/a%2fb",
		"/public/..;jsessionid=1",
		"/public\\private",
		"/public?x=1",
		"/public#frag",
		"/public\r\n",
		"/public/%2e%2e%2f%ZZ",
		"/public/%0a%ZZ",
		"/public/%0a",
		"/public/%3f",
		"/public/%23",
		strings.Repeat("a", 512), // P2-1: 512B relative would become 513B after leading "/"
	} {
		if _, err := NormalizeAndValidateCapPathPrefix(bad); err == nil {
			t.Fatalf("GW-09 regression: expected invalid path_prefix %q to fail closed", bad)
		}
		if _, err := id.MintCapability(CapabilityPayload{
			V:          CapabilityVersion,
			JTI:        "cap-bad-path",
			Node:       "nas",
			Exp:        time.Now().Add(time.Hour).Unix(),
			PathPrefix: bad,
		}); err == nil {
			t.Fatalf("GW-09 regression: MintCapability accepted non-canonical path_prefix %q", bad)
		}
	}

	// P2-1 boundary: 511-byte relative prefix normalizes to exact 512 bytes and round-trips cleanly.
	rel511 := strings.Repeat("a", 511)
	tok511, err := id.MintCapability(CapabilityPayload{
		V:          CapabilityVersion,
		JTI:        "cap-511-ok",
		Node:       "nas",
		Exp:        time.Now().Add(time.Hour).Unix(),
		PathPrefix: rel511,
	})
	if err != nil {
		t.Fatalf("P2-1: 511-byte relative prefix should mint cleanly: %v", err)
	}
	if verified511, verr := id.VerifyCapability(tok511, "nas", time.Now()); verr != nil || len(verified511.PathPrefix) != 512 {
		t.Fatalf("P2-1: 512-byte canonical prefix failed verify: payload=%+v err=%v", verified511, verr)
	}

	// Defense-in-depth: even a pre-signed token with non-canonical path_prefix MUST fail VerifyCapability.
	badPayloadJSON := []byte(`{"v":7,"jti":"cap-forged-dot","node":"nas","exp":4102444800,"path_prefix":"/public/../private"}`)
	msg, err := signaling.AppendLenPrefixed([]byte("p2pgw-v7:cap-v2:"), string(badPayloadJSON))
	if err != nil {
		t.Fatal(err)
	}
	sig := ed25519.Sign(id.PrivateKey, msg)
	badTok := base64.RawURLEncoding.EncodeToString(badPayloadJSON) + "." + base64.RawURLEncoding.EncodeToString(sig)
	if _, err := id.VerifyCapability(badTok, "nas", time.Now()); err == nil {
		t.Fatal("GW-09 regression: VerifyCapability accepted signed token with /public/../private")
	}

	// P2-4 compatibility: pre-Round-5 signed legacy token with a single trailing slash ("/docs/")
	// verifies cleanly and normalizes to "/docs", while double trailing slash ("/docs//") fails closed.
	legacyJSON := []byte(`{"v":7,"jti":"cap-legacy-slash","node":"nas","exp":4102444800,"path_prefix":"/docs/"}`)
	legacyMsg, _ := signaling.AppendLenPrefixed([]byte("p2pgw-v7:cap-v2:"), string(legacyJSON))
	legacyTok := base64.RawURLEncoding.EncodeToString(legacyJSON) + "." + base64.RawURLEncoding.EncodeToString(ed25519.Sign(id.PrivateKey, legacyMsg))
	if verifiedLegacy, lerr := id.VerifyCapability(legacyTok, "nas", time.Now()); lerr != nil || verifiedLegacy.PathPrefix != "/docs" {
		t.Fatalf("P2-4 regression: legacy trailing-slash token failed verify: payload=%+v err=%v", verifiedLegacy, lerr)
	}
	dblSlashJSON := []byte(`{"v":7,"jti":"cap-dbl-slash","node":"nas","exp":4102444800,"path_prefix":"/docs//"}`)
	dblMsg, _ := signaling.AppendLenPrefixed([]byte("p2pgw-v7:cap-v2:"), string(dblSlashJSON))
	dblTok := base64.RawURLEncoding.EncodeToString(dblSlashJSON) + "." + base64.RawURLEncoding.EncodeToString(ed25519.Sign(id.PrivateKey, dblMsg))
	if _, derr := id.VerifyCapability(dblTok, "nas", time.Now()); derr == nil {
		t.Fatal("P2-4 negative: double trailing slash token must fail closed")
	}

	// 2. GW-17: Runtime capability expiry on an HTTP stream returns clean HTTP 403 Forbidden (never Reset(7) / 502).
	pol, err := proxy.NewDestinationPolicy("http://127.0.0.1:8080", "")
	if err != nil {
		t.Fatal(err)
	}
	hp, err := proxy.NewHTTPProxy(proxy.HTTPProxyOptions{Policy: pol})
	if err != nil {
		t.Fatal(err)
	}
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

	// Build an in-memory paired mux to observe exact HTTP response frames from dispatchStream.
	capRespCh := make(chan []byte, 1)
	cMux, sMux := newAgentTestMuxPair(t, func(f *protocol.Frame) {
		if f.Type == protocol.TypeCapResp {
			capRespCh <- append([]byte(nil), f.Payload...)
		}
	})
	cMux.SetAuthenticated(true)
	sMux.SetAuthenticated(true)

	// 2a. GW-09: Portal CAP_REQ RPC mint MUST also reject dot-segment path_prefix.
	ownerSess := &VisitorSession{
		signalSessionID: "owner-sess-cap-check",
		clientIP:        "198.51.100.11",
		state:           StateAuthenticated,
		role:            "owner",
		mux:             sMux,
	}
	ownerSess.authDone.Store(true)
	ag.handleCapabilityRPC(ownerSess, []byte(`{"req_id":"r1","action":"mint","ttl_sec":600,"path_prefix":"/public/../private"}`))
	select {
	case rawResp := <-capRespCh:
		var parsed struct {
			OK    bool   `json:"ok"`
			Error string `json:"error"`
		}
		if err := json.Unmarshal(rawResp, &parsed); err != nil {
			t.Fatalf("unmarshal CAP_RESP: %v", err)
		}
		if parsed.OK || parsed.Error == "" {
			t.Fatalf("GW-09 regression: CAP_REQ mint accepted /public/../private: %s", rawResp)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for CAP_RESP rejection")
	}

	// 2b. GW-17: Expired capability stream returns clean HTTP 403 Forbidden (never Reset(7) / 502).
	sess := &VisitorSession{
		signalSessionID: "exp-sess-1",
		clientIP:        "198.51.100.10",
		state:           StateAuthenticated,
		role:            "capability",
		capJTI:          "cap-exp-test",
		capExp:          time.Now().Add(-2 * time.Second).Unix(), // already expired!
		mux:             sMux,
	}
	sess.authDone.Store(true)

	reqTLV, err := protocol.EncodeRequestHeaders(&protocol.RequestHeaders{
		Kind:   protocol.StreamKindHTTP,
		Method: "GET",
		Target: "/public/a",
	})
	if err != nil {
		t.Fatal(err)
	}
	doneAccept := make(chan struct{})
	go func() {
		defer close(doneAccept)
		st, aerr := sMux.AcceptStream(context.Background())
		if aerr == nil {
			ag.dispatchStream(sess, st)
		}
	}()

	cliStream, err := cMux.OpenStream(reqTLV, false)
	if err != nil {
		t.Fatalf("OpenStream failed: %v", err)
	}
	defer cliStream.Close()
	respRaw, err := cliStream.ReadResponseHeaders(context.Background())
	if err != nil {
		t.Fatalf("GW-17 regression: expired capability stream reset instead of returning HTTP 403: %v", err)
	}
	respHdr, err := protocol.DecodeResponseHeaders(respRaw)
	if err != nil {
		t.Fatalf("DecodeResponseHeaders failed: %v", err)
	}
	if respHdr.Status != http.StatusForbidden {
		t.Fatalf("GW-17 regression: expected HTTP 403 on runtime capability expiry, got %d", respHdr.Status)
	}
	bodyBytes, _ := io.ReadAll(cliStream)
	if !strings.Contains(string(bodyBytes), "expired or revoked") {
		t.Fatalf("unexpected 403 body: %q", string(bodyBytes))
	}
	<-doneAccept
}

type agentTestPipe struct {
	peer   *agentTestPipe
	inbox  chan []byte
	stopCh chan struct{}
	closed atomic.Bool
	once   sync.Once
}

func newAgentTestPipePair() (*agentTestPipe, *agentTestPipe) {
	a := &agentTestPipe{inbox: make(chan []byte, 256), stopCh: make(chan struct{})}
	b := &agentTestPipe{inbox: make(chan []byte, 256), stopCh: make(chan struct{})}
	a.peer = b
	b.peer = a
	return a, b
}

func (p *agentTestPipe) start(fn func([]byte)) {
	go func() {
		for {
			select {
			case <-p.stopCh:
				return
			case b := <-p.inbox:
				fn(b)
			}
		}
	}()
}

func (p *agentTestPipe) Send(data []byte) error {
	if p.closed.Load() {
		return mux.ErrMuxClosed
	}
	cp := append([]byte(nil), data...)
	select {
	case <-p.peer.stopCh:
		return mux.ErrMuxClosed
	case p.peer.inbox <- cp:
		return nil
	}
}

func (p *agentTestPipe) BufferedAmount() uint64 { return 0 }

func (p *agentTestPipe) Close() error {
	p.closed.Store(true)
	p.once.Do(func() { close(p.stopCh) })
	return nil
}

func newAgentTestMuxPair(t *testing.T, onClientCtrl func(*protocol.Frame)) (*mux.Mux, *mux.Mux) {
	t.Helper()
	cm := mux.New(mux.Config{PoolSize: 2, OnControlFrame: onClientCtrl})
	sm := mux.New(mux.Config{PoolSize: 2})
	cc, sc := newAgentTestPipePair()
	pipes := []*agentTestPipe{cc, sc}
	cm.AttachControlDC(cc)
	sm.AttachControlDC(sc)
	cc.start(cm.HandleControlMessage)
	sc.start(sm.HandleControlMessage)
	for i := 0; i < 2; i++ {
		idx := i
		cDC, sDC := newAgentTestPipePair()
		pipes = append(pipes, cDC, sDC)
		cm.AttachLaneDC(idx, cDC)
		sm.AttachLaneDC(idx, sDC)
		cDC.start(func(b []byte) { cm.HandleLaneMessage(idx, b) })
		sDC.start(func(b []byte) { sm.HandleLaneMessage(idx, b) })
	}
	t.Cleanup(func() {
		cm.Close()
		sm.Close()
		for _, p := range pipes {
			_ = p.Close()
		}
	})
	return cm, sm
}

func TestCapabilityStoreReadOnly_NoDiskWritesAndRejectsMutators(t *testing.T) {
	dir := t.TempDir()
	stateFile := filepath.Join(dir, "state.json")
	seed, err := NewCapabilityStoreWithFile(stateFile)
	if err != nil {
		t.Fatalf("seed store: %v", err)
	}
	now := time.Now()
	if err := seed.Track(CapabilityPayload{V: CapabilityVersion, JTI: "cap-ro-1", Node: "nas", Exp: now.Unix() + 3600}); err != nil {
		t.Fatalf("seed Track: %v", err)
	}
	if err := seed.Revoke("cap-ro-rev"); err != nil {
		t.Fatalf("seed Revoke: %v", err)
	}
	// Remove .lock created by writer so we can prove ReadOnly never recreates it.
	_ = os.Remove(stateFile + ".lock")

	ro, err := NewCapabilityStoreWithFileReadOnly(stateFile)
	if err != nil {
		t.Fatalf("NewCapabilityStoreWithFileReadOnly: %v", err)
	}
	if !ro.IsRevoked("cap-ro-rev") {
		t.Fatal("expected read-only store to load persisted revocation tombstone")
	}
	items, total, _ := ro.ListPage(now, 0, 10)
	if total != 1 || len(items) != 1 || items[0].Payload.JTI != "cap-ro-1" {
		t.Fatalf("expected 1 tracked record in read-only store, got total=%d items=%+v", total, items)
	}
	if _, statErr := os.Stat(stateFile + ".lock"); !os.IsNotExist(statErr) {
		t.Fatalf("EXT-06 regression: NewCapabilityStoreWithFileReadOnly created %s.lock", stateFile)
	}
	if err := ro.Track(CapabilityPayload{V: CapabilityVersion, JTI: "cap-ro-write", Node: "nas", Exp: now.Unix() + 3600}); err == nil {
		t.Fatal("expected Track on read-only CapabilityStore to fail closed")
	}
	if err := ro.Revoke("cap-ro-1"); err == nil {
		t.Fatal("expected Revoke on read-only CapabilityStore to fail closed")
	}

	// Corrupt state file must still fail closed in read-only mode.
	corruptFile := filepath.Join(dir, "corrupt.json")
	if err := os.WriteFile(corruptFile, []byte("{bad json"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewCapabilityStoreWithFileReadOnly(corruptFile); err == nil {
		t.Fatal("expected NewCapabilityStoreWithFileReadOnly to fail closed on corrupt JSON")
	}
}
