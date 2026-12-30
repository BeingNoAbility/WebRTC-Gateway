package signaling

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
)

type ed25519GoldenVectors struct {
	SmallOrderPubkeys []struct {
		Name   string `json:"name"`
		Order  int    `json:"order"`
		PKHex  string `json:"pk_hex"`
		PKB64  string `json:"pk_b64"`
		NodeID string `json:"node_id"`
		Nonce  string `json:"nonce"`
		SigHex string `json:"sig_hex"`
		SigB64 string `json:"sig_b64"`
	} `json:"ed25519_small_order_pubkeys"`
	NonCanonicalB64 struct {
		NodeID            string `json:"node_id"`
		Nonce             string `json:"nonce"`
		ValidPKHex        string `json:"valid_pk_hex"`
		ValidPKB64        string `json:"valid_pk_b64"`
		ValidSigB64       string `json:"valid_sig_b64"`
		InvalidPKVariants []struct {
			Name  string `json:"name"`
			Value string `json:"value"`
		} `json:"invalid_pk_variants"`
		InvalidSigVariants []struct {
			Name  string `json:"name"`
			Value string `json:"value"`
		} `json:"invalid_sig_variants"`
	} `json:"ed25519_non_canonical_b64"`
}

func loadEd25519GoldenVectors(t *testing.T) ed25519GoldenVectors {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "test", "fixtures", "protocol_v8_golden_vectors.json"))
	if err != nil {
		t.Fatalf("read protocol_v8_golden_vectors.json: %v", err)
	}
	var v ed25519GoldenVectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("unmarshal golden vectors: %v", err)
	}
	if len(v.SmallOrderPubkeys) != 8 {
		t.Fatalf("expected 8 small-order Ed25519 pubkey vectors, got %d", len(v.SmallOrderPubkeys))
	}
	return v
}

func TestNS02_SmallOrderEd25519AndStrictBase64URL(t *testing.T) {
	vec := loadEd25519GoldenVectors(t)

	// 1. All 8 canonical small-order torsion keys MUST be flagged and rejected by VerifyAgentRegistrationSignature,
	// even when their zero-private-key forged signatures satisfy raw crypto/ed25519.Verify!
	for _, tc := range vec.SmallOrderPubkeys {
		pkBytes, err := hex.DecodeString(tc.PKHex)
		if err != nil {
			t.Fatalf("%s: decode pk_hex: %v", tc.Name, err)
		}
		sigBytes, err := hex.DecodeString(tc.SigHex)
		if err != nil {
			t.Fatalf("%s: decode sig_hex: %v", tc.Name, err)
		}
		if !IsSmallOrderEd25519PublicKey(pkBytes) {
			t.Fatalf("%s: IsSmallOrderEd25519PublicKey returned false", tc.Name)
		}
		payload := RegisterSignPayload(tc.NodeID, tc.Nonce)
		if !ed25519.Verify(ed25519.PublicKey(pkBytes), payload, sigBytes) {
			t.Fatalf("%s: fixture precondition failed — raw ed25519.Verify did not accept forged torsion vector", tc.Name)
		}
		if _, err := VerifyAgentRegistrationSignature(tc.NodeID, tc.Nonce, tc.PKB64, tc.SigB64); err == nil {
			t.Fatalf("NS-02 regression: VerifyAgentRegistrationSignature accepted small-order key %s (order=%d)", tc.Name, tc.Order)
		}
	}

	// Non-canonical small-order representations (x=0 with sign=1, y=p, y=p+1) must also be flagged.
	for _, hx := range []string{
		"0100000000000000000000000000000000000000000000000000000000000080",
		"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
		"edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
		"edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
		"eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
		"eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
	} {
		b, err := hex.DecodeString(hx)
		if err != nil {
			t.Fatal(err)
		}
		if !IsSmallOrderEd25519PublicKey(b) {
			t.Fatalf("non-canonical torsion encoding %s was not flagged", hx)
		}
	}

	// 2. Canonical valid key + signature succeeds; all non-canonical Base64URL variants MUST fail closed.
	nc := vec.NonCanonicalB64
	validPK, err := hex.DecodeString(nc.ValidPKHex)
	if err != nil {
		t.Fatal(err)
	}
	if IsSmallOrderEd25519PublicKey(validPK) {
		t.Fatal("valid RFC 8032 Ed25519 public key falsely flagged as small-order")
	}
	if _, err := VerifyAgentRegistrationSignature(nc.NodeID, nc.Nonce, nc.ValidPKB64, nc.ValidSigB64); err != nil {
		t.Fatalf("canonical Ed25519 registration signature rejected: %v", err)
	}
	for _, v := range nc.InvalidPKVariants {
		if _, err := DecodeStrictBase64URL(v.Value); err == nil {
			t.Fatalf("DecodeStrictBase64URL accepted non-canonical pk variant %s", v.Name)
		}
		if _, err := VerifyAgentRegistrationSignature(nc.NodeID, nc.Nonce, v.Value, nc.ValidSigB64); err == nil {
			t.Fatalf("NS-02 regression: VerifyAgentRegistrationSignature accepted non-canonical pk variant %s", v.Name)
		}
	}
	for _, v := range nc.InvalidSigVariants {
		if _, err := DecodeStrictBase64URL(v.Value); err == nil {
			t.Fatalf("DecodeStrictBase64URL accepted non-canonical sig variant %s", v.Name)
		}
		if _, err := VerifyAgentRegistrationSignature(nc.NodeID, nc.Nonce, nc.ValidPKB64, v.Value); err == nil {
			t.Fatalf("NS-02 regression: VerifyAgentRegistrationSignature accepted non-canonical sig variant %s", v.Name)
		}
	}
}

func TestNS02_BrokerRejectsSmallOrderAndNonCanonicalPersistedKeys(t *testing.T) {
	vec := loadEd25519GoldenVectors(t)
	nc := vec.NonCanonicalB64
	dir := t.TempDir()
	bkPath := filepath.Join(dir, "bound_keys.json")

	// Pre-seed disk file with a small-order identity key, a non-canonical Base64URL key, and one valid key.
	seed := map[string]persistedBoundKey{
		"smallnode": {PK: vec.SmallOrderPubkeys[0].PKB64},
		"noncanon":  {PK: nc.InvalidPKVariants[0].Value},
		"lfnode":    {PK: nc.InvalidPKVariants[1].Value},
		"goodnode":  {PK: nc.ValidPKB64},
	}
	raw, err := json.Marshal(seed)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bkPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	b, err := NewSignalBrokerWithFile(bkPath)
	if err != nil {
		t.Fatalf("NewSignalBrokerWithFile: %v", err)
	}
	defer b.CloseAll()

	b.mu.RLock()
	_, hasSmall := b.boundKeys["smallnode"]
	_, hasNonCanon := b.boundKeys["noncanon"]
	_, hasLF := b.boundKeys["lfnode"]
	_, hasGood := b.boundKeys["goodnode"]
	b.mu.RUnlock()

	if hasSmall || hasNonCanon || hasLF {
		t.Fatalf("NS-02 regression: broker loaded unsafe persisted keys (small=%v noncanon=%v lf=%v)", hasSmall, hasNonCanon, hasLF)
	}
	if !hasGood {
		t.Fatal("valid persisted bound key was unexpectedly dropped")
	}

	// Direct RegisterAgentWithOptions call with small-order key must also fail closed.
	smallPK, _ := hex.DecodeString(vec.SmallOrderPubkeys[0].PKHex)
	sess := &Session{ID: "s-small", Role: RoleAgent, NodeID: "smallnode"}
	if err := b.RegisterAgent(sess, ed25519.PublicKey(smallPK), false, false); err == nil {
		t.Fatal("NS-02 regression: SignalBroker.RegisterAgent accepted small-order Ed25519 public key")
	}
}

func TestNS02_LiveWSRejectsSmallOrderIdentityRegistration(t *testing.T) {
	vec := loadEd25519GoldenVectors(t)
	srv, err := NewSignalServer(ServerOptions{
		Addr:                 "127.0.0.1:0",
		AllowAnonymousAgents: true,
		StaticFS:             testDistFS(),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Shutdown()

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/ws/agent/idnode"
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	conn, _, err := websocket.Dial(ctx, wsURL, nil)
	if err != nil {
		t.Fatalf("dial agent WS: %v", err)
	}
	defer func() { _ = conn.CloseNow() }()

	_, chalRaw, err := conn.Read(ctx)
	if err != nil {
		t.Fatalf("read challenge: %v", err)
	}
	var chal ChallengeDTO
	if err := json.Unmarshal(chalRaw, &chal); err != nil || chal.Type != TypeChallenge {
		t.Fatalf("unexpected challenge: %s (%v)", string(chalRaw), err)
	}

	// Send identity point A=(0,1) + universal forged signature R=(0,1), S=0 (passes raw ed25519.Verify for ANY nonce).
	idVec := vec.SmallOrderPubkeys[0]
	regRaw, _ := json.Marshal(map[string]any{
		"type": TypeRegister,
		"pk":   idVec.PKB64,
		"sig":  idVec.SigB64,
	})
	if err := conn.Write(ctx, websocket.MessageText, regRaw); err != nil {
		t.Fatalf("write register: %v", err)
	}

	_, respRaw, err := conn.Read(ctx)
	if err != nil {
		t.Fatalf("read register response: %v", err)
	}
	var errDTO ErrorDTO
	if err := json.Unmarshal(respRaw, &errDTO); err != nil || errDTO.Type != TypeError || errDTO.Code != "INVALID_SIGNATURE" {
		t.Fatalf("NS-02 regression: live WS expected INVALID_SIGNATURE for identity key, got: %s", string(respRaw))
	}
	if srv.Broker.AgentCount() != 0 {
		t.Fatalf("NS-02 regression: rejected identity agent remained registered (count=%d)", srv.Broker.AgentCount())
	}
}
