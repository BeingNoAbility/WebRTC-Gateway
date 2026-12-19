package signaling

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
)

func sampleOfferDescriptor() *SessionDescriptor {
	return &SessionDescriptor{
		FP:         strings.Repeat("ab", 32),
		IceUfrag:   "ufrag1234",
		IcePwd:     "icepwd12345678901234567890",
		Setup:      "actpass",
		Mid:        "0",
		SCTPPort:   5000,
		MaxMsgSize: 262144,
		SDPVer:     2,
	}
}

func sampleAnswerDescriptor() *SessionDescriptor {
	return &SessionDescriptor{
		FP:         strings.Repeat("cd", 32),
		IceUfrag:   "ufrag5678",
		IcePwd:     "icepwd09876543210987654321",
		Setup:      "active",
		Mid:        "0",
		SCTPPort:   5000,
		MaxMsgSize: 262144,
		SDPVer:     2,
	}
}

func registerTestAgent(t *testing.T, wsURL string, secret string, pub ed25519.PublicKey, priv ed25519.PrivateKey, nodeID string, requireVisitorAuth bool) *websocket.Conn {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	hdr := http.Header{}
	if secret != "" {
		hdr.Set("Authorization", "Bearer "+secret)
	}
	conn, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{HTTPHeader: hdr})
	if err != nil {
		t.Fatalf("dial agent: %v", err)
	}
	_, raw, err := conn.Read(ctx)
	if err != nil {
		t.Fatalf("read challenge: %v", err)
	}
	var ch ChallengeDTO
	if err := json.Unmarshal(raw, &ch); err != nil || ch.Type != TypeChallenge || ch.Nonce == "" {
		t.Fatalf("unexpected challenge: %s", string(raw))
	}
	sig := ed25519.Sign(priv, RegisterSignPayload(nodeID, ch.Nonce))
	reg, _ := json.Marshal(map[string]any{
		"type":                 TypeRegister,
		"pk":                   base64.RawURLEncoding.EncodeToString(pub),
		"sig":                  base64.RawURLEncoding.EncodeToString(sig),
		"require_visitor_auth": requireVisitorAuth,
	})
	if err := conn.Write(ctx, websocket.MessageText, reg); err != nil {
		t.Fatalf("write register: %v", err)
	}
	_, ackRaw, err := conn.Read(ctx)
	if err != nil {
		t.Fatalf("read registered: %v", err)
	}
	var ack RegisteredDTO
	if err := json.Unmarshal(ackRaw, &ack); err != nil || ack.Type != TypeRegistered {
		t.Fatalf("unexpected register ack: %s", string(ackRaw))
	}
	return conn
}

func TestSignalV7_AgentDisconnectNotifiesClientAndVisitorFloodNeverKillsAgent(t *testing.T) {
	srv, err := NewSignalServer(ServerOptions{
		Addr:          "127.0.0.1:0",
		SignalSecret:  testStrongSecret,
		StaticFS:      testDistFS(),
		MaxIPMessages: 1000,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Shutdown()

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	wsBase := "ws" + strings.TrimPrefix(ts.URL, "http")

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, resp, err := websocket.Dial(ctx, wsBase+"/ws/agent/nas", nil); err == nil || resp == nil || resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on missing SIGNAL_SECRET, err=%v resp=%v", err, resp)
	}

	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	agentConn := registerTestAgent(t, wsBase+"/ws/agent/nas", testStrongSecret, pub, priv, "nas", true)
	defer agentConn.CloseNow()

	// Wrong Ed25519 key for same node must be rejected (NODE_OWNERSHIP_CONFLICT).
	pub2, priv2, _ := ed25519.GenerateKey(rand.Reader)
	badConn, _, err := websocket.Dial(ctx, wsBase+"/ws/agent/nas", &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": []string{"Bearer " + testStrongSecret}},
	})
	if err != nil {
		t.Fatal(err)
	}
	_, chRaw, _ := badConn.Read(ctx)
	var ch ChallengeDTO
	_ = json.Unmarshal(chRaw, &ch)
	badReg, _ := json.Marshal(map[string]any{
		"type": TypeRegister,
		"pk":   base64.RawURLEncoding.EncodeToString(pub2),
		"sig":  base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv2, RegisterSignPayload("nas", ch.Nonce))),
	})
	_ = badConn.Write(ctx, websocket.MessageText, badReg)
	_, errMsg, _ := badConn.Read(ctx)
	if !strings.Contains(string(errMsg), "NODE_OWNERSHIP_CONFLICT") {
		t.Fatalf("expected NODE_OWNERSHIP_CONFLICT, got %s", string(errMsg))
	}
	_ = badConn.CloseNow()

	// Connect visitor client and verify JoinedDTO carries authoritative AgentPK.
	clientConn, _, err := websocket.Dial(ctx, wsBase+"/ws/client/nas", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer clientConn.CloseNow()
	_, joinedRaw, err := clientConn.Read(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var joined JoinedDTO
	wantPK := base64.RawURLEncoding.EncodeToString(pub)
	if err := json.Unmarshal(joinedRaw, &joined); err != nil || !joined.Online || !joined.RequireVisitorAuth || joined.AgentPK != wantPK {
		t.Fatalf("unexpected joined msg: %s", string(joinedRaw))
	}

	// Pre-Offer candidate must be rejected.
	preCand, _ := json.Marshal(map[string]any{"type": TypeCandidate, "candidate": "candidate:1 1 udp 1 127.0.0.1 9 typ host"})
	_ = clientConn.Write(ctx, websocket.MessageText, preCand)
	_, preResp, err := clientConn.Read(ctx)
	if err != nil || !strings.Contains(string(preResp), "PRE_OFFER_CANDIDATE") {
		t.Fatalf("expected PRE_OFFER_CANDIDATE, got %s err=%v", string(preResp), err)
	}

	// Visitor flood using valid structured OfferDescriptor must not kill Agent.
	offerMsg, _ := json.Marshal(map[string]any{
		"type":  TypeOffer,
		"desc":  sampleOfferDescriptor(),
		"nonce": "0123456789abcdef012345",
	})
	_ = clientConn.Write(ctx, websocket.MessageText, offerMsg)
	for i := 0; i < 60; i++ {
		_ = clientConn.Write(ctx, websocket.MessageText, preCand)
	}
	time.Sleep(50 * time.Millisecond)
	if srv.Broker.GetAgent("nas") == nil {
		t.Fatal("visitor flood disconnected legitimate Agent")
	}

	// Answer with mismatched PK must be rejected by SignalServer itself (L-10: actually assert PK_MISMATCH!).
	badAns, _ := json.Marshal(map[string]any{
		"type":       TypeAnswer,
		"session_id": joined.SessionID,
		"desc":       sampleAnswerDescriptor(),
		"pk":         base64.RawURLEncoding.EncodeToString(pub2),
		"sig":        "fakesig",
	})
	_ = agentConn.Write(ctx, websocket.MessageText, badAns)
	gotPKMismatch := false
	for i := 0; i < 80; i++ {
		rctx, rcancel := context.WithTimeout(context.Background(), 2*time.Second)
		_, raw, rerr := agentConn.Read(rctx)
		rcancel()
		if rerr != nil {
			t.Fatalf("failed reading agentConn while waiting for PK_MISMATCH: %v", rerr)
		}
		var ed ErrorDTO
		if json.Unmarshal(raw, &ed) == nil && ed.Type == TypeError && ed.Code == "PK_MISMATCH" {
			gotPKMismatch = true
			break
		}
	}
	if !gotPKMismatch {
		t.Fatal("agentConn never received PK_MISMATCH error for mismatched Answer PK")
	}

	// Disconnecting agent must notify client with peer_status offline.
	_ = agentConn.Close(websocket.StatusNormalClosure, "bye")
	gotOffline := false
	for i := 0; i < 10; i++ {
		rctx, rcancel := context.WithTimeout(context.Background(), 2*time.Second)
		_, raw, rerr := clientConn.Read(rctx)
		rcancel()
		if rerr != nil {
			break
		}
		var ps PeerStatusDTO
		if json.Unmarshal(raw, &ps) == nil && ps.Type == TypePeerStatus && !ps.Online {
			gotOffline = true
			break
		}
	}
	if !gotOffline {
		t.Fatal("client never received peer_status offline when Agent disconnected")
	}
}

func TestSignalV7_IPv6PrefixRateLimitAndLockoutPreservation(t *testing.T) {
	lim := NewIPRateLimiter(64, 120)
	// Two different hosts in the same /64 must share the same auth lockout bucket.
	for i := 0; i < authLockoutThreshold; i++ {
		lim.RecordFailedAuth("2001:db8:abcd:1234::1")
	}
	if !lim.IsAuthLocked("2001:db8:abcd:1234::9999") {
		t.Fatal("IPv6 /64 rotation bypassed auth lockout")
	}

	// Filling the table with unlocked single failures must not evict the actively locked IPv6 /64.
	for i := 0; i < maxAuthFailedIPs+50; i++ {
		lim.RecordFailedAuth(RateLimitKey("198.51.100."+string(rune('0'+i%10))) + "_" + string(rune(i)))
	}
	if !lim.IsAuthLocked("2001:db8:abcd:1234::1") {
		t.Fatal("active auth lockout entry was evicted by LRU flood")
	}
}

func TestAuthLimiterFailClosedWhenSaturated(t *testing.T) {
	// Default AuthLockoutTable (AllowEvictLockedOnFull=false, used by Agent SPAKE2+ password auth)
	// MUST fail closed globally when every slot holds an unexpired lockout.
	tab := NewAuthLockoutTable(AuthLockoutConfig{
		MaxFailures:     authLockoutThreshold,
		LockoutDuration: authLockoutDuration,
		MaxPendingKeys:  64,
		MaxLockedKeys:   64,
	})
	now := time.Now()
	for i := 0; i < 64; i++ {
		ip := fmt.Sprintf("10.0.%d.%d", i/256, i%256)
		for f := 0; f < authLockoutThreshold; f++ {
			tab.RecordFailure(ip, now)
		}
	}
	if allowed, _ := tab.Allow("198.51.100.250", now); allowed {
		t.Fatal("default AuthLockoutTable failed open when saturated with active lockouts")
	}
	if !tab.RecordFailure("198.51.100.251", now) {
		t.Fatal("RecordFailure must return true (locked) when saturated in fail-closed mode")
	}
}

func TestAuthLimiterScopedKeyIsolationAndVerbatimKeys(t *testing.T) {
	tab := NewAuthLockoutTable(AuthLockoutConfig{
		MaxFailures:     3,
		LockoutDuration: time.Minute,
		MaxPendingKeys:  32,
		MaxLockedKeys:   32,
	})
	now := time.Now()
	kA := AuthScopeKey("192.0.2.10", "nodeA")
	kATrailSpace := AuthScopeKey("192.0.2.10", "nodeA ")
	kB := AuthScopeKey("192.0.2.10", "nodeB")

	// Lock kA explicitly via RecordFailureKey; neither kATrailSpace nor kB may collide or mutate.
	for i := 0; i < 3; i++ {
		tab.RecordFailureKey(kA, now)
	}
	if ok, _ := tab.AllowKey(kA, now); ok {
		t.Fatal("expected kA to be locked")
	}
	if ok, _ := tab.AllowKey(kATrailSpace, now); !ok {
		t.Fatal("AllowKey must not TrimSpace composite scoped keys (kATrailSpace collided with kA)")
	}
	if ok, _ := tab.AllowKey(kB, now); !ok {
		t.Fatal("expected kB to remain unlocked when kA is locked")
	}

	// Resetting kB or kATrailSpace must NOT clear kA.
	tab.ResetKey(kB)
	tab.ResetKey(kATrailSpace)
	if ok, _ := tab.AllowKey(kA, now); ok {
		t.Fatal("ResetKey on unrelated scope cleared kA lockout")
	}
	tab.ResetKey(kA)
	if ok, _ := tab.AllowKey(kA, now); !ok {
		t.Fatal("ResetKey(kA) did not clear kA lockout")
	}

	// Verify IPRateLimiter scoped helpers share IPv6 /64 prefix within a scope while isolating across scopes.
	lim := NewIPRateLimiter(64, 120)
	for i := 0; i < authLockoutThreshold; i++ {
		lim.RecordFailedAuthScoped("2001:db8:abcd:1234::1", "node-alpha")
	}
	if !lim.IsAuthLockedScoped("2001:db8:abcd:1234::beef", "node-alpha") {
		t.Fatal("expected IPv6 /64 sibling to share lockout for same scope")
	}
	if lim.IsAuthLockedScoped("2001:db8:abcd:1234::1", "node-beta") {
		t.Fatal("lockout on node-alpha leaked into node-beta")
	}
	lim.ResetFailedAuthScoped("2001:db8:abcd:1234::1", "node-beta")
	if !lim.IsAuthLockedScoped("2001:db8:abcd:1234::1", "node-alpha") {
		t.Fatal("reset on node-beta cleared lockout on node-alpha")
	}
}

func TestSignalV7_BoundKeyPersistenceAndNonEviction(t *testing.T) {
	dir := t.TempDir()
	bkPath := filepath.Join(dir, "bound_keys.json")

	pub1, _, _ := ed25519.GenerateKey(rand.Reader)
	pub2, _, _ := ed25519.GenerateKey(rand.Reader)

	b1, err := NewSignalBrokerWithFile(bkPath)
	if err != nil {
		t.Fatal(err)
	}
	s1 := &Session{ID: "a1", Role: RoleAgent, NodeID: "persistnode"}
	if err := b1.RegisterAgent(s1, pub1, false, false); err != nil {
		t.Fatal(err)
	}
	b1.CleanupSession(s1)
	b1.CloseAll()

	// Restart broker from disk: pub2 must be rejected because pub1 binding persisted.
	b2, err := NewSignalBrokerWithFile(bkPath)
	if err != nil {
		t.Fatal(err)
	}
	defer b2.CloseAll()
	s2 := &Session{ID: "a2", Role: RoleAgent, NodeID: "persistnode"}
	if err := b2.RegisterAgent(s2, pub2, false, false); err != ErrNodeOwnershipConflict {
		t.Fatalf("expected persisted ErrNodeOwnershipConflict, got %v", err)
	}
}

func TestClientPostOfferLifetimeReaped(t *testing.T) {
	b := NewSignalBroker()
	defer b.CloseAll()

	now := time.Now()
	// Client 1: post-offer idle beyond DefaultPostOfferIdleTimeout (45s) -> must be reaped.
	cIdle := &Session{
		ID:           "c-idle",
		Role:         RoleClient,
		NodeID:       "nas",
		joinedAt:     now.Add(-50 * time.Second),
		lastActivity: now.Add(-(DefaultPostOfferIdleTimeout + 5*time.Second)),
		hasSentOffer: true,
		outCh:        make(chan []byte, 4),
	}
	cIdle.ctx, cIdle.cancel = context.WithCancel(context.Background())

	// Client 2: active candidates, but total lifetime exceeded DefaultMaxClientLifetime (2m) -> must be reaped.
	cOld := &Session{
		ID:           "c-old",
		Role:         RoleClient,
		NodeID:       "nas",
		joinedAt:     now.Add(-(DefaultMaxClientLifetime + 5*time.Second)),
		lastActivity: now,
		hasSentOffer: true,
		outCh:        make(chan []byte, 4),
	}
	cOld.ctx, cOld.cancel = context.WithCancel(context.Background())

	// Client 3: fresh post-offer client -> must survive.
	cFresh := &Session{
		ID:           "c-fresh",
		Role:         RoleClient,
		NodeID:       "nas",
		joinedAt:     now.Add(-10 * time.Second),
		lastActivity: now.Add(-2 * time.Second),
		hasSentOffer: true,
		outCh:        make(chan []byte, 4),
	}
	cFresh.ctx, cFresh.cancel = context.WithCancel(context.Background())

	b.mu.Lock()
	b.clients[cIdle.ID] = cIdle
	b.clients[cOld.ID] = cOld
	b.clients[cFresh.ID] = cFresh
	b.nodeClients["nas"] = map[string]*Session{
		cIdle.ID:  cIdle,
		cOld.ID:   cOld,
		cFresh.ID: cFresh,
	}
	b.mu.Unlock()

	b.reapTimedOutClients(now)

	b.mu.Lock()
	_, idleExists := b.clients[cIdle.ID]
	_, oldExists := b.clients[cOld.ID]
	_, freshExists := b.clients[cFresh.ID]
	b.mu.Unlock()

	if idleExists {
		t.Fatal("post-offer idle client was not reaped")
	}
	if oldExists {
		t.Fatal("client exceeding MaxClientLifetime was not reaped")
	}
	if !freshExists {
		t.Fatal("fresh active client was wrongly reaped")
	}
}

func TestBrokerCloseAllBoundedTimeout(t *testing.T) {
	srv, err := NewSignalServer(ServerOptions{
		Addr:         "127.0.0.1:0",
		SignalSecret: testStrongSecret,
		StaticFS:     testDistFS(),
	})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	wsBase := "ws" + strings.TrimPrefix(ts.URL, "http")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Open several client connections and leave them unread so close handshakes won't be acked quickly.
	var conns []*websocket.Conn
	for i := 0; i < 8; i++ {
		c, _, err := websocket.Dial(ctx, wsBase+"/ws/client/nas", nil)
		if err != nil {
			t.Fatalf("dial client %d: %v", i, err)
		}
		conns = append(conns, c)
	}
	defer func() {
		for _, c := range conns {
			_ = c.CloseNow()
		}
	}()

	start := time.Now()
	srv.Shutdown()
	elapsed := time.Since(start)
	if elapsed > 3500*time.Millisecond {
		t.Fatalf("Broker.CloseAll exceeded bounded 2s fan-out timeout: took %v", elapsed)
	}
}

func TestSharedSecretDisablesForceRekeyByDefault(t *testing.T) {
	srv, err := NewSignalServer(ServerOptions{
		Addr:         "127.0.0.1:0",
		SignalSecret: "shared-cluster-secret",
		StaticFS:     testDistFS(),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Shutdown()

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	wsBase := "ws" + strings.TrimPrefix(ts.URL, "http")

	pub1, priv1, _ := ed25519.GenerateKey(rand.Reader)
	ag1 := registerTestAgent(t, wsBase+"/ws/agent/nas", "shared-cluster-secret", pub1, priv1, "nas", true)
	_ = ag1.CloseNow()

	// Another node holding the shared secret trying force_rekey must fail by default.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	pub2, priv2, _ := ed25519.GenerateKey(rand.Reader)
	conn2, _, err := websocket.Dial(ctx, wsBase+"/ws/agent/nas", &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": []string{"Bearer shared-cluster-secret"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer conn2.CloseNow()
	_, chRaw, _ := conn2.Read(ctx)
	var ch ChallengeDTO
	_ = json.Unmarshal(chRaw, &ch)
	reg, _ := json.Marshal(map[string]any{
		"type":        TypeRegister,
		"pk":          base64.RawURLEncoding.EncodeToString(pub2),
		"sig":         base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv2, RegisterSignPayload("nas", ch.Nonce))),
		"force_rekey": true,
	})
	_ = conn2.Write(ctx, websocket.MessageText, reg)
	_, respRaw, _ := conn2.Read(ctx)
	if !strings.Contains(string(respRaw), "NODE_OWNERSHIP_CONFLICT") {
		t.Fatalf("expected force_rekey under shared SIGNAL_SECRET to fail closed by default, got %s", string(respRaw))
	}
}

type syncSignalLogBuf struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (s *syncSignalLogBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.Write(p)
}

func (s *syncSignalLogBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.String()
}

func TestSignal_AgentLifecycleLogsAndSanitization(t *testing.T) {
	// Negative: sanitizeLogField strips CR/LF, control chars, and whitespace.
	if got := sanitizeLogField("node\r\nFAKE\t "); got != "nodeFAKE" {
		t.Fatalf("sanitizeLogField failed: got %q", got)
	}
	if got := sanitizeLogField(""); got != "unknown" {
		t.Fatalf("sanitizeLogField empty fallback mismatch: got %q", got)
	}

	var logBuf syncSignalLogBuf
	origLogger := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelInfo})))
	defer slog.SetDefault(origLogger)

	const secret = "signal-log-secret-never-print"
	srv, err := NewSignalServer(ServerOptions{
		Addr:         "127.0.0.1:0",
		SignalSecret: secret,
		StaticFS:     testDistFS(),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Shutdown()

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	wsBase := "ws" + strings.TrimPrefix(ts.URL, "http")

	// 1. Agent #1 registers -> Agent online.
	pub1, priv1, _ := ed25519.GenerateKey(rand.Reader)
	wantPK := agentPKHash(pub1)
	if len(wantPK) != 22 {
		t.Fatalf("expected 22-char pkHash matching agent PKHash, got %d (%q)", len(wantPK), wantPK)
	}
	ag1 := registerTestAgent(t, wsBase+"/ws/agent/lognode", secret, pub1, priv1, "lognode", true)

	// 2. Agent #2 with same key replaces Agent #1 -> old logs reason=replaced, new logs online.
	ag2 := registerTestAgent(t, wsBase+"/ws/agent/lognode", secret, pub1, priv1, "lognode", true)
	_ = ag1.CloseNow()

	// 3. Agent #3 with different key is rejected -> Agent rejected code=NODE_OWNERSHIP_CONFLICT.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	pub3, priv3, _ := ed25519.GenerateKey(rand.Reader)
	conn3, _, err := websocket.Dial(ctx, wsBase+"/ws/agent/lognode", &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": []string{"Bearer " + secret}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer conn3.CloseNow()
	_, chRaw, _ := conn3.Read(ctx)
	var ch ChallengeDTO
	_ = json.Unmarshal(chRaw, &ch)
	reg3, _ := json.Marshal(map[string]any{
		"type": TypeRegister,
		"pk":   base64.RawURLEncoding.EncodeToString(pub3),
		"sig":  base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv3, RegisterSignPayload("lognode", ch.Nonce))),
	})
	_ = conn3.Write(ctx, websocket.MessageText, reg3)
	_, _, _ = conn3.Read(ctx)

	// 4. Close Agent #2 -> Agent offline reason=disconnected.
	_ = ag2.Close(websocket.StatusNormalClosure, "bye")

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		logs := logBuf.String()
		if strings.Contains(logs, "reason=replaced") && strings.Contains(logs, "reason=disconnected") {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}

	logs := logBuf.String()
	for _, want := range []string{
		`msg="Agent online" component=signal node=lognode pk=` + wantPK + ` remote=127.0.0.1 auth=true`,
		`msg="Agent rejected" component=signal node=lognode pk=` + agentPKHash(pub3) + ` remote=127.0.0.1 code=NODE_OWNERSHIP_CONFLICT`,
		`msg="Agent offline" component=signal node=lognode pk=` + wantPK + ` remote=127.0.0.1 reason=replaced uptime=`,
		`msg="Agent offline" component=signal node=lognode pk=` + wantPK + ` remote=127.0.0.1 reason=disconnected uptime=`,
	} {
		if !strings.Contains(logs, want) {
			t.Fatalf("missing expected signal slog %q in:\n%s", want, logs)
		}
	}
	if strings.Contains(logs, secret) {
		t.Fatalf("SIGNAL_SECRET leaked into signaling logs!")
	}
}

func TestSignalServer_BearerSecretWhitespaceAndServeHealthz(t *testing.T) {
	// GW-16: Trailing/leading spaces or tabs in SignalSecret or NodeSecrets MUST fail closed.
	for _, bad := range []string{"0123456789abcdef ", " 0123456789abcdef", "0123456789abcdef\t"} {
		if _, err := NewSignalServer(ServerOptions{
			Addr:         "127.0.0.1:0",
			DevMode:      true,
			SignalSecret: bad,
		}); err == nil {
			t.Fatalf("GW-16: expected SignalSecret %q to fail closed", bad)
		}
		if _, err := NewSignalServer(ServerOptions{
			Addr:        "127.0.0.1:0",
			DevMode:     true,
			NodeSecrets: map[string]string{"nas": bad},
		}); err == nil {
			t.Fatalf("GW-16: expected NodeSecrets entry %q to fail closed", bad)
		}
	}

	// GW-15: ServeHealthz serves 200 JSON on GET/HEAD and 405 on POST.
	srv, err := NewSignalServer(ServerOptions{
		Addr:         "127.0.0.1:0",
		DevMode:      true,
		SignalSecret: "0123456789abcdef",
		Version:      "v5.0.0-test",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Shutdown()

	recGet := httptest.NewRecorder()
	srv.ServeHealthz(recGet, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if recGet.Code != http.StatusOK || !strings.Contains(recGet.Body.String(), `"v5.0.0-test"`) {
		t.Fatalf("ServeHealthz GET failed: code=%d body=%q", recGet.Code, recGet.Body.String())
	}
	recPost := httptest.NewRecorder()
	srv.ServeHealthz(recPost, httptest.NewRequest(http.MethodPost, "/healthz", nil))
	if recPost.Code != http.StatusMethodNotAllowed {
		t.Fatalf("ServeHealthz POST expected 405, got %d", recPost.Code)
	}
}

func TestRound6_CrossOriginIsolationHeadersAndSignaling(t *testing.T) {
	srv, err := NewSignalServer(ServerOptions{
		Addr:         "127.0.0.1:0",
		DevMode:      true,
		SignalSecret: "0123456789abcdef",
		StaticFS:     testDistFS(),
		Version:      "v5.0.0-test",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Shutdown()

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	port := strings.Split(strings.TrimPrefix(ts.URL, "http://"), ":")[1]

	// 1. Default `/` MUST NOT carry COEP; `/?coi=1` MUST carry COOP + COEP: require-corp.
	doGet := func(host, path string) *http.Response {
		req, _ := http.NewRequest(http.MethodGet, ts.URL+path, nil)
		req.Host = host
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("GET %s%s failed: %v", host, path, err)
		}
		_ = resp.Body.Close()
		return resp
	}

	portalHost := "localhost:" + port
	sbxHost := "sbx-coitest.localhost:" + port

	rDefault := doGet(portalHost, "/")
	if rDefault.StatusCode != 200 || rDefault.Header.Get("Cross-Origin-Opener-Policy") != "same-origin" || rDefault.Header.Get("Cross-Origin-Embedder-Policy") != "" {
		t.Fatalf("default portal headers mismatch: status=%d coop=%q coep=%q",
			rDefault.StatusCode, rDefault.Header.Get("Cross-Origin-Opener-Policy"), rDefault.Header.Get("Cross-Origin-Embedder-Policy"))
	}
	rCoi := doGet(portalHost, "/?coi=1")
	if rCoi.StatusCode != 200 || rCoi.Header.Get("Cross-Origin-Opener-Policy") != "same-origin" || rCoi.Header.Get("Cross-Origin-Embedder-Policy") != "require-corp" {
		t.Fatalf("?coi=1 portal headers mismatch: status=%d coop=%q coep=%q",
			rCoi.StatusCode, rCoi.Header.Get("Cross-Origin-Opener-Policy"), rCoi.Header.Get("Cross-Origin-Embedder-Policy"))
	}

	bDefault := doGet(sbxHost, "/__p2p_gw__/bridge.html?tab=t1")
	if bDefault.StatusCode != 200 || bDefault.Header.Get("Cross-Origin-Embedder-Policy") != "" || bDefault.Header.Get("Cross-Origin-Resource-Policy") != "" {
		t.Fatalf("default bridge headers mismatch: status=%d coep=%q corp=%q",
			bDefault.StatusCode, bDefault.Header.Get("Cross-Origin-Embedder-Policy"), bDefault.Header.Get("Cross-Origin-Resource-Policy"))
	}
	bCoi := doGet(sbxHost, "/__p2p_gw__/bridge.html?tab=t1&coi=1")
	if bCoi.StatusCode != 200 ||
		bCoi.Header.Get("Cross-Origin-Opener-Policy") != "same-origin" ||
		bCoi.Header.Get("Cross-Origin-Embedder-Policy") != "require-corp" ||
		bCoi.Header.Get("Cross-Origin-Resource-Policy") != "cross-origin" {
		t.Fatalf("?coi=1 bridge headers mismatch: status=%d coop=%q coep=%q corp=%q",
			bCoi.StatusCode,
			bCoi.Header.Get("Cross-Origin-Opener-Policy"),
			bCoi.Header.Get("Cross-Origin-Embedder-Policy"),
			bCoi.Header.Get("Cross-Origin-Resource-Policy"))
	}

	// 2. Agent registering with cross_origin_isolated: true relays flag via PeerStatusDTO and JoinedDTO.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	wsBase := "ws://" + strings.TrimPrefix(ts.URL, "http://")
	clientOpts := &websocket.DialOptions{
		Host:       portalHost,
		HTTPHeader: http.Header{"Origin": {"http://localhost:" + port}},
	}
	clientConn, _, err := websocket.Dial(ctx, wsBase+"/ws/client/coinode", clientOpts)
	if err != nil {
		t.Fatalf("client dial failed: %v", err)
	}
	defer clientConn.CloseNow()
	_, rawJoined, err := clientConn.Read(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var initJoined JoinedDTO
	if err := json.Unmarshal(rawJoined, &initJoined); err != nil {
		t.Fatal(err)
	}
	if initJoined.Online || initJoined.CrossOriginIsolated {
		t.Fatalf("expected offline non-COI initial joined, got %+v", initJoined)
	}

	// Register COI Agent.
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	agentConn, _, err := websocket.Dial(ctx, wsBase+"/ws/agent/coinode", &websocket.DialOptions{
		Host:       portalHost,
		HTTPHeader: http.Header{"Authorization": {"Bearer 0123456789abcdef"}},
	})
	if err != nil {
		t.Fatalf("agent dial failed: %v", err)
	}
	defer agentConn.CloseNow()
	_, rawChal, err := agentConn.Read(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var chal ChallengeDTO
	if err := json.Unmarshal(rawChal, &chal); err != nil {
		t.Fatal(err)
	}
	pkB64 := base64.RawURLEncoding.EncodeToString(pub)
	sig := ed25519.Sign(priv, RegisterSignPayload("coinode", chal.Nonce))
	regPayload, _ := json.Marshal(map[string]any{
		"type":                  "register",
		"pk":                    pkB64,
		"sig":                   base64.RawURLEncoding.EncodeToString(sig),
		"require_visitor_auth":  true,
		"cross_origin_isolated": true,
	})
	if err := agentConn.Write(ctx, websocket.MessageText, regPayload); err != nil {
		t.Fatal(err)
	}
	_, rawAck, err := agentConn.Read(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var regAck RegisteredDTO
	if err := json.Unmarshal(rawAck, &regAck); err != nil || regAck.Type != "registered" {
		t.Fatalf("expected registered ack, got %+v err=%v", regAck, err)
	}

	_, rawStatus, err := clientConn.Read(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var peerStatus PeerStatusDTO
	if err := json.Unmarshal(rawStatus, &peerStatus); err != nil {
		t.Fatal(err)
	}
	if !peerStatus.Online || !peerStatus.CrossOriginIsolated {
		t.Fatalf("expected PeerStatusDTO online=true cross_origin_isolated=true, got %+v", peerStatus)
	}

	// Second client joining after registration sees cross_origin_isolated: true in JoinedDTO.
	client2, _, err := websocket.Dial(ctx, wsBase+"/ws/client/coinode", clientOpts)
	if err != nil {
		t.Fatal(err)
	}
	defer client2.CloseNow()
	_, rawJoined2, err := client2.Read(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var joined2 JoinedDTO
	if err := json.Unmarshal(rawJoined2, &joined2); err != nil {
		t.Fatal(err)
	}
	if !joined2.Online || !joined2.CrossOriginIsolated {
		t.Fatalf("expected JoinedDTO online=true cross_origin_isolated=true, got %+v", joined2)
	}
}

func TestRound8_H2UpgradeRequiredAndHealthJSONAndConcurrentCFIP(t *testing.T) {
	// 1. A8 (RFC 9113 §8.2.2): HTTP/2 426 MUST NOT emit Upgrade or Connection headers; HTTP/1.1 426 still emits them.
	srv, err := NewSignalServer(ServerOptions{
		Addr:         "127.0.0.1:8888",
		DevMode:      true,
		SignalSecret: "0123456789abcdef",
	})
	if err != nil {
		t.Fatalf("NewSignalServer: %v", err)
	}
	h := srv.Handler()

	h2Req := httptest.NewRequest(http.MethodGet, "https://localhost:8888/ws/client/demo", nil)
	h2Req.ProtoMajor = 2
	h2Req.ProtoMinor = 0
	h2Req.Proto = "HTTP/2.0"
	h2Req.Host = "localhost:8888"
	h2Rec := httptest.NewRecorder()
	h.ServeHTTP(h2Rec, h2Req)
	if h2Rec.Code != http.StatusUpgradeRequired {
		t.Fatalf("expected 426 for non-WS HTTP/2 request, got %d", h2Rec.Code)
	}
	if h2Rec.Header().Get("Connection") != "" || h2Rec.Header().Get("Upgrade") != "" {
		t.Fatalf("A8 regression: HTTP/2 426 must NOT set Connection/Upgrade headers, got Connection=%q Upgrade=%q",
			h2Rec.Header().Get("Connection"), h2Rec.Header().Get("Upgrade"))
	}

	h1Req := httptest.NewRequest(http.MethodGet, "http://localhost:8888/ws/client/demo", nil)
	h1Req.ProtoMajor = 1
	h1Req.ProtoMinor = 1
	h1Req.Host = "localhost:8888"
	h1Rec := httptest.NewRecorder()
	h.ServeHTTP(h1Rec, h1Req)
	if h1Rec.Code != http.StatusUpgradeRequired {
		t.Fatalf("expected 426 for non-WS HTTP/1.1 request, got %d", h1Rec.Code)
	}
	if h1Rec.Header().Get("Connection") != "Upgrade" || h1Rec.Header().Get("Upgrade") != "websocket" {
		t.Fatalf("expected HTTP/1.1 426 Connection=Upgrade Upgrade=websocket, got Connection=%q Upgrade=%q",
			h1Rec.Header().Get("Connection"), h1Rec.Header().Get("Upgrade"))
	}

	// 2. A11: RunHealthCheck rejects non-JSON 200 and wrong-status JSON 200, accepts {"status":"ok"}.
	okHealth := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok","version":"v5.0.0"}`))
	}))
	defer okHealth.Close()
	if err := RunHealthCheck("", false, okHealth.URL); err != nil {
		t.Fatalf("expected valid JSON healthz to pass, got: %v", err)
	}

	plainHealth := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("OK"))
	}))
	defer plainHealth.Close()
	if err := RunHealthCheck("", false, plainHealth.URL); err == nil {
		t.Fatal("A11 regression: RunHealthCheck must reject non-JSON 200 response")
	}

	badStatusHealth := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"degraded"}`))
	}))
	defer badStatusHealth.Close()
	if err := RunHealthCheck("", false, badStatusHealth.URL); err == nil {
		t.Fatal("A11 regression: RunHealthCheck must reject status!=ok JSON 200 response")
	}

	// 3. Concurrent CF-Connecting-IP under MaxIPConns=2: 6 concurrent distinct client IPs must experience 0 spurious 429s.
	cfSrv, err := NewSignalServer(ServerOptions{
		Addr:           "127.0.0.1:0",
		DevMode:        true,
		SignalSecret:   "0123456789abcdef",
		MaxIPConns:     2,
		ClientIPHeader: "CF-Connecting-IP",
		TrustedProxies: "127.0.0.1/32",
	})
	if err != nil {
		t.Fatalf("NewSignalServer cfSrv: %v", err)
	}
	cfTS := httptest.NewServer(cfSrv.Handler())
	defer cfTS.Close()
	_, cfPort, _ := net.SplitHostPort(strings.TrimPrefix(cfTS.URL, "http://"))
	cfSrv.Policy.PortalHost = "localhost:" + cfPort
	cfSrv.Policy.PortalOrigin = "http://localhost:" + cfPort
	cfWSBase := "ws://" + strings.TrimPrefix(cfTS.URL, "http://")

	clientIPs := []string{
		"198.51.100.1",
		"198.51.100.2",
		"198.51.100.3",
		"198.51.100.4",
		"198.51.100.5",
		"198.51.100.6",
	}
	type dialRes struct {
		ip   string
		conn *websocket.Conn
		err  error
	}
	resCh := make(chan dialRes, len(clientIPs))
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, ip := range clientIPs {
		ip := ip
		go func() {
			c, _, derr := websocket.Dial(ctx, cfWSBase+"/ws/client/cfnode", &websocket.DialOptions{
				Host: "localhost:" + cfPort,
				HTTPHeader: http.Header{
					"Origin":           {"http://localhost:" + cfPort},
					"CF-Connecting-IP": {ip},
				},
			})
			resCh <- dialRes{ip: ip, conn: c, err: derr}
		}()
	}
	var openConns []*websocket.Conn
	defer func() {
		for _, c := range openConns {
			_ = c.CloseNow()
		}
	}()
	for range clientIPs {
		r := <-resCh
		if r.err != nil {
			t.Fatalf("concurrent distinct CF-Connecting-IP %s failed under maxIPConns=2: %v", r.ip, r.err)
		}
		openConns = append(openConns, r.conn)
	}
}

func TestV505_Sandbox404NoStoreAndShutdownWSRace(t *testing.T) {
	srv, err := NewSignalServer(ServerOptions{
		Addr:                 "127.0.0.1:0",
		DevMode:              true,
		AllowAnonymousAgents: true,
		StaticFS:             testDistFS(),
	})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	port := strings.Split(strings.TrimPrefix(ts.URL, "http://"), ":")[1]

	// B2-F03: Sandbox unknown-path 404 MUST send Cache-Control: no-store.
	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/app-route-uncontrolled", nil)
	req.Host = "sbx-abc123.localhost:" + port
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("B2-F03: expected 404 on sandbox unknown path, got %d", resp.StatusCode)
	}
	if cc := resp.Header.Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("B2-F03 regression: expected Cache-Control: no-store on sandbox 404, got %q", cc)
	}

	// A2-04: Concurrent Shutdown() racing against incoming WS upgrades must not race/panic on wsWG,
	// and post-shutdown upgrades must fail closed with 503.
	wsBase := "ws://" + strings.TrimPrefix(ts.URL, "http://")
	var dialWG sync.WaitGroup
	for i := 0; i < 6; i++ {
		dialWG.Add(1)
		go func(idx int) {
			defer dialWG.Done()
			dctx, dcancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer dcancel()
			path := "/ws/client/rnode"
			if idx%2 == 0 {
				path = "/ws/agent/rnode"
			}
			c, _, derr := websocket.Dial(dctx, wsBase+path, &websocket.DialOptions{
				Host:       "localhost:" + port,
				HTTPHeader: http.Header{"Origin": {"http://localhost:" + port}},
			})
			if derr == nil && c != nil {
				_ = c.CloseNow()
			}
		}(i)
	}
	srv.Shutdown()
	dialWG.Wait()

	// Post-shutdown upgrade must receive 503 Service Unavailable.
	dctx, dcancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer dcancel()
	c, upResp, derr := websocket.Dial(dctx, wsBase+"/ws/client/rnode", &websocket.DialOptions{
		Host:       "localhost:" + port,
		HTTPHeader: http.Header{"Origin": {"http://localhost:" + port}},
	})
	if c != nil {
		_ = c.CloseNow()
	}
	if derr == nil || upResp == nil || upResp.StatusCode != http.StatusServiceUnavailable {
		status := 0
		if upResp != nil {
			status = upResp.StatusCode
		}
		t.Fatalf("A2-04 regression: post-Shutdown WS upgrade expected 503, got status=%d err=%v", status, derr)
	}
}

func TestStaticDirRequiresWorkerEsmPatchAsset(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "__p2p_gw__", "assets"), 0o755); err != nil {
		t.Fatal(err)
	}
	baseFiles := map[string]string{
		"index.html":                  "<!doctype html><html><head></head><body>ok</body></html>",
		"__p2p_gw__/portal.js":        "console.log('portal');",
		"__p2p_gw__/portal.css":       "body{}",
		"__p2p_gw__/bridge.html":      "<!doctype html><html><head></head><body></body></html>",
		"__p2p_gw__/sw.js":            "// sw",
		"__p2p_gw__/assets/bridge.js": "// bridge",
		"__p2p_gw__/assets/patch.js":  "// patch",
	}
	for rel, content := range baseFiles {
		if err := os.WriteFile(filepath.Join(dir, rel), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// Missing worker_esm_patch.js MUST fail closed at startup.
	if _, err := NewSignalServer(ServerOptions{
		Addr:         "127.0.0.1:0",
		DevMode:      true,
		SignalSecret: testStrongSecret,
		StaticDir:    dir,
	}); err == nil || !strings.Contains(err.Error(), "worker_esm_patch") {
		t.Fatalf("expected missing worker_esm_patch.js to fail closed, got: %v", err)
	}

	// Adding hashed worker_esm_patch.<hash>.js in manifest succeeds, serves 200 on script, 403 on serviceworker.
	hashedName := "worker_esm_patch.0123456789.js"
	if err := os.WriteFile(filepath.Join(dir, "__p2p_gw__", "assets", hashedName), []byte("export {};"), 0o600); err != nil {
		t.Fatal(err)
	}
	manifestBody := `{"worker_esm_patch_js":"/__p2p_gw__/assets/` + hashedName + `"}`
	if err := os.WriteFile(filepath.Join(dir, "__p2p_gw__", "manifest.json"), []byte(manifestBody), 0o600); err != nil {
		t.Fatal(err)
	}
	srv, err := NewSignalServer(ServerOptions{
		Addr:          "127.0.0.1:8888",
		PortalOrigin:  "https://portal.example.com",
		SandboxOrigin: "https://*.sandbox.example.net",
		SignalSecret:  testStrongSecret,
		StaticDir:     dir,
	})
	if err != nil {
		t.Fatalf("expected complete static dir with hashed worker_esm_patch to succeed, got: %v", err)
	}
	defer srv.Shutdown()

	reqOK := httptest.NewRequest("GET", "https://sbx-1.sandbox.example.net/__p2p_gw__/assets/"+hashedName, nil)
	reqOK.Host = "sbx-1.sandbox.example.net"
	reqOK.Header.Set("Sec-Fetch-Dest", "worker")
	recOK := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recOK, reqOK)
	if recOK.Code != http.StatusOK {
		t.Fatalf("expected 200 for hashed worker_esm_patch with Sec-Fetch-Dest: worker, got %d", recOK.Code)
	}
	if !strings.Contains(recOK.Header().Get("Cache-Control"), "immutable") {
		t.Fatalf("expected immutable Cache-Control on hashed worker_esm_patch, got %q", recOK.Header().Get("Cache-Control"))
	}

	reqBad := httptest.NewRequest("GET", "https://sbx-1.sandbox.example.net/__p2p_gw__/assets/"+hashedName, nil)
	reqBad.Host = "sbx-1.sandbox.example.net"
	reqBad.Header.Set("Sec-Fetch-Dest", "serviceworker")
	recBad := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recBad, reqBad)
	if recBad.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for Sec-Fetch-Dest: serviceworker on worker_esm_patch, got %d", recBad.Code)
	}
}

func TestAllowAllOriginsNonLoopbackWarningAndAnonymousContradiction(t *testing.T) {
	// Contradiction: AllowAnonymousAgents + SignalSecret or NodeSecrets must fail closed.
	if _, err := NewSignalServer(ServerOptions{
		Addr:                 "127.0.0.1:8888",
		DevMode:              true,
		SignalSecret:         testStrongSecret,
		AllowAnonymousAgents: true,
		StaticFS:             testDistFS(),
	}); err == nil {
		t.Fatal("expected AllowAnonymousAgents + SignalSecret to fail closed")
	}
	if _, err := NewSignalServer(ServerOptions{
		Addr:                 "127.0.0.1:8888",
		DevMode:              true,
		NodeSecrets:          map[string]string{"nas": testStrongSecret},
		AllowAnonymousAgents: true,
		StaticFS:             testDistFS(),
	}); err == nil {
		t.Fatal("expected AllowAnonymousAgents + NodeSecrets to fail closed")
	}

	// Non-loopback AllowAllOrigins must emit a loud WARNING in PrintStartupSummary().
	srvPub, err := NewSignalServer(ServerOptions{
		Addr:            "0.0.0.0:8888",
		PortalOrigin:    "https://portal.example.com",
		SandboxOrigin:   "https://*.sandbox.example.net",
		SignalSecret:    testStrongSecret,
		AllowAllOrigins: true,
		StaticFS:        testDistFS(),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srvPub.Shutdown()

	var pubBuf bytes.Buffer
	origLogger := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&pubBuf, &slog.HandlerOptions{Level: slog.LevelInfo})))
	srvPub.PrintStartupSummary()
	slog.SetDefault(origLogger)
	if !strings.Contains(pubBuf.String(), "level=WARN") || !strings.Contains(pubBuf.String(), "-allow-all-origins is enabled on non-loopback address") {
		t.Fatalf("expected non-loopback -allow-all-origins warning, got: %q", pubBuf.String())
	}

	// Loopback AllowAllOrigins does not emit the non-loopback warning.
	srvLocal, err := NewSignalServer(ServerOptions{
		Addr:            "127.0.0.1:8888",
		DevMode:         true,
		SignalSecret:    testStrongSecret,
		AllowAllOrigins: true,
		StaticFS:        testDistFS(),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srvLocal.Shutdown()

	var localBuf bytes.Buffer
	slog.SetDefault(slog.New(slog.NewTextHandler(&localBuf, &slog.HandlerOptions{Level: slog.LevelInfo})))
	srvLocal.PrintStartupSummary()
	slog.SetDefault(origLogger)
	if strings.Contains(localBuf.String(), "-allow-all-origins is enabled on non-loopback") {
		t.Fatalf("did not expect non-loopback -allow-all-origins warning on loopback bind, got: %q", localBuf.String())
	}
}

func TestV51Wave2_SignalMetricsRejectionsAndBuildInfo(t *testing.T) {
	srv, err := NewSignalServer(ServerOptions{
		Addr:         "127.0.0.1:0",
		DevMode:      true,
		SignalSecret: testStrongSecret,
		MaxIPConns:   1,
		Version:      `v5.1.0-rc"1`,
		StaticFS:     testDistFS(),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Shutdown()

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	wsBase := "ws" + strings.TrimPrefix(ts.URL, "http")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// 1. invalid_node: reserved sbx-* node ID on /ws/agent/
	resp, err := http.Get(ts.URL + "/ws/agent/sbx-reserved")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for sbx-* agent node, got %d", resp.StatusCode)
	}

	// 2. protocol_error: non-WS HTTP GET on valid /ws/agent/node
	resp, err = http.Get(ts.URL + "/ws/agent/mnode")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUpgradeRequired {
		t.Fatalf("expected 426 for non-WS agent GET, got %d", resp.StatusCode)
	}

	// 3. auth_failed: wrong Bearer secret on WS upgrade
	_, resp, err = websocket.Dial(ctx, wsBase+"/ws/agent/mnode", &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": []string{"Bearer wrong-secret-value-1234"}},
	})
	if err == nil || resp == nil || resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on wrong agent secret, got resp=%v err=%v", resp, err)
	}
	if resp.Body != nil {
		_ = resp.Body.Close()
	}

	// 4. Register ag1 (binds mnode to pub1 and occupies the 1 allowed agent conn for 127.0.0.1).
	pub1, priv1, _ := ed25519.GenerateKey(rand.Reader)
	ag1 := registerTestAgent(t, wsBase+"/ws/agent/mnode", testStrongSecret, pub1, priv1, "mnode", true)

	// 5. rate_limited: real 429 from AcquireAgentConn when exceeding MaxIPConns=1
	_, resp, err = websocket.Dial(ctx, wsBase+"/ws/agent/mnode2", &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": []string{"Bearer " + testStrongSecret}},
	})
	if err == nil || resp == nil || resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("expected 429 when exceeding MaxIPConns=1, got resp=%v err=%v", resp, err)
	}
	if resp.Body != nil {
		_ = resp.Body.Close()
	}

	waitAgentSlotsReleased := func(desc string) {
		t.Helper()
		dl := time.Now().Add(3 * time.Second)
		for time.Now().Before(dl) {
			srv.Limiter.mu.Lock()
			active := srv.Limiter.agentGlobalConns
			srv.Limiter.mu.Unlock()
			if active == 0 && srv.Broker.AgentCount() == 0 {
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
		t.Fatalf("timed out waiting for agent limiter slot release (%s)", desc)
	}

	// Release ag1 and wait for ReleaseAgentConn so the single IP slot frees while mnode remains bound to pub1.
	_ = ag1.Close(websocket.StatusNormalClosure, "done")
	waitAgentSlotsReleased("after ag1 close")

	// 6. key_mismatch: attempt mnode with different Ed25519 key -> real NODE_OWNERSHIP_CONFLICT
	pub2, priv2, _ := ed25519.GenerateKey(rand.Reader)
	conn2, _, err := websocket.Dial(ctx, wsBase+"/ws/agent/mnode", &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": []string{"Bearer " + testStrongSecret}},
	})
	if err != nil {
		t.Fatal(err)
	}
	_, chRaw, _ := conn2.Read(ctx)
	var ch ChallengeDTO
	_ = json.Unmarshal(chRaw, &ch)
	reg2, _ := json.Marshal(map[string]any{
		"type": TypeRegister,
		"pk":   base64.RawURLEncoding.EncodeToString(pub2),
		"sig":  base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv2, RegisterSignPayload("mnode", ch.Nonce))),
	})
	_ = conn2.Write(ctx, websocket.MessageText, reg2)
	_, _, _ = conn2.Read(ctx)
	_ = conn2.CloseNow()

	// Wait for conn2 rejection metric AND defer ReleaseAgentConn to finish before dialing conn3
	// so conn3 never trips a spurious 429 rate_limited counter under -race scheduling jitter.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && srv.agentRejections.keyMismatch.Load() == 0 {
		time.Sleep(5 * time.Millisecond)
	}
	waitAgentSlotsReleased("after conn2 key_mismatch close")

	// 7. capacity: fill boundKeys table to MaxBoundNodeKeys with fresh timestamps and attempt a real new node registration.
	now := time.Now()
	srv.Broker.mu.Lock()
	for i := len(srv.Broker.boundKeys); i < MaxBoundNodeKeys; i++ {
		srv.Broker.boundKeys[fmt.Sprintf("capfill-%d", i)] = &boundKeyEntry{
			pk:          pub1,
			lastOffline: now,
		}
	}
	srv.Broker.mu.Unlock()

	conn3, resp3, err := websocket.Dial(ctx, wsBase+"/ws/agent/cap-overflow", &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": []string{"Bearer " + testStrongSecret}},
	})
	if resp3 != nil && resp3.Body != nil {
		_ = resp3.Body.Close()
	}
	if err != nil {
		t.Fatalf("failed to dial conn3 for capacity test after conn2 slot release: %v", err)
	}
	_, chRaw3, _ := conn3.Read(ctx)
	var ch3 ChallengeDTO
	_ = json.Unmarshal(chRaw3, &ch3)
	reg3, _ := json.Marshal(map[string]any{
		"type": TypeRegister,
		"pk":   base64.RawURLEncoding.EncodeToString(pub2),
		"sig":  base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv2, RegisterSignPayload("cap-overflow", ch3.Nonce))),
	})
	_ = conn3.Write(ctx, websocket.MessageText, reg3)
	_, errFrame, _ := conn3.Read(ctx)
	_ = conn3.CloseNow()
	if !strings.Contains(string(errFrame), "REGISTRY_FULL") {
		t.Fatalf("expected REGISTRY_FULL error frame on capacity exhaustion, got %q", string(errFrame))
	}
	waitAgentSlotsReleased("after conn3 capacity close")

	// Re-register already-bound mnode to confirm existing bound nodes still succeed and registered_nodes=1.
	agFinal, respF, err := websocket.Dial(ctx, wsBase+"/ws/agent/mnode", &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": []string{"Bearer " + testStrongSecret}},
	})
	if respF != nil && respF.Body != nil {
		_ = respF.Body.Close()
	}
	if err != nil {
		t.Fatalf("failed to re-dial bound mnode after conn3 slot release: %v", err)
	}
	defer agFinal.CloseNow()
	_, chRawF, _ := agFinal.Read(ctx)
	var chF ChallengeDTO
	_ = json.Unmarshal(chRawF, &chF)
	regF, _ := json.Marshal(map[string]any{
		"type": TypeRegister,
		"pk":   base64.RawURLEncoding.EncodeToString(pub1),
		"sig":  base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv1, RegisterSignPayload("mnode", chF.Nonce))),
	})
	_ = agFinal.Write(ctx, websocket.MessageText, regF)
	_, ackF, err := agFinal.Read(ctx)
	if err != nil || !strings.Contains(string(ackF), `"registered"`) {
		t.Fatalf("expected registered ack for bound mnode, got %q err=%v", string(ackF), err)
	}

	prom := srv.ExportMetrics()
	for _, want := range []string{
		"webrtc_gateway_registered_nodes 1",
		"webrtc_gateway_active_clients 0",
		"webrtc_gateway_signaling_messages_total ",
		"webrtc_gateway_ratelimit_rejected_total ",
		`webrtc_gateway_agent_rejections_total{code="auth_failed"} 1`,
		`webrtc_gateway_agent_rejections_total{code="key_mismatch"} 1`,
		`webrtc_gateway_agent_rejections_total{code="rate_limited"} 1`,
		`webrtc_gateway_agent_rejections_total{code="invalid_node"} 1`,
		`webrtc_gateway_agent_rejections_total{code="capacity"} 1`,
		`webrtc_gateway_agent_rejections_total{code="protocol_error"} 1`,
		`webrtc_gateway_build_info{version="v5.1.0-rc\"1"} 1`,
	} {
		if !strings.Contains(prom, want) {
			t.Fatalf("missing expected signal Prometheus line %q in:\n%s", want, prom)
		}
	}
}
