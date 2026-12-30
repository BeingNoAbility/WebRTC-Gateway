package agent

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pion/webrtc/v4"

	"webrtc-gateway/pkg/mux"
	"webrtc-gateway/pkg/protocol"
	"webrtc-gateway/pkg/signaling"
)

func TestNS03_ControlChannelCloseReleasesSession(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer backend.Close()

	const poolSize = 2
	h := startPionTestHandshake(t, backend.URL, "ctrl-close-secret-2026", "ctrl-close-sess", poolSize)
	defer h.cleanup()

	authResultCh := make(chan bool, 1)
	var clientMux *mux.Mux
	clientMux = mux.New(mux.Config{
		PoolSize: poolSize,
		OnControlFrame: func(frame *protocol.Frame) {
			switch frame.Type {
			case protocol.TypeAuthChallenge:
				var chal struct {
					AgentNonce string `json:"agent_nonce"`
					ShareV     string `json:"share_v"`
				}
				_ = json.Unmarshal(frame.Payload, &chal)
				shareV, _ := base64.RawURLEncoding.DecodeString(chal.ShareV)
				creds, err := DeriveSPAKE2PProverCreds("ctrl-close-secret-2026", "nas", h.answer.PK)
				if err != nil {
					t.Errorf("DeriveSPAKE2PProverCreds: %v", err)
					return
				}
				ctxBytes, err := BuildSPAKE2PContext("nas", h.offerDesc.FP, h.answer.Desc.FP, h.answer.PK, h.visitorNonce, chal.AgentNonce)
				if err != nil {
					t.Errorf("BuildSPAKE2PContext: %v", err)
					return
				}
				shareP, confirmP, _, _, err := SPAKE2PProverCompute(creds, ctxBytes, shareV)
				if err != nil {
					t.Errorf("SPAKE2PProverCompute: %v", err)
					return
				}
				respRaw, _ := json.Marshal(authResponseEnvelope{
					Method:   "spake2p",
					ShareP:   base64.RawURLEncoding.EncodeToString(shareP),
					ConfirmP: base64.RawURLEncoding.EncodeToString(confirmP),
				})
				_ = clientMux.SendControlFrame(protocol.TypeAuthResponse, respRaw)
			case protocol.TypeAuthResult:
				var res struct {
					OK bool `json:"ok"`
				}
				_ = json.Unmarshal(frame.Payload, &res)
				select {
				case authResultCh <- res.OK:
				default:
				}
			}
		},
	})
	defer clientMux.Close()

	clientMux.AttachControlDC(h.ctrlDC)
	h.ctrlDC.OnMessage(func(msg webrtc.DataChannelMessage) {
		clientMux.HandleControlMessage(msg.Data)
	})

	select {
	case ok := <-authResultCh:
		if !ok {
			t.Fatal("in-DTLS SPAKE2+ auth returned ok=false")
		}
	case <-time.After(8 * time.Second):
		t.Fatal("timed out waiting for in-DTLS SPAKE2+ AUTH_RESULT")
	}

	if got := h.ag.Metrics().ActiveSessions.Load(); got != 1 {
		t.Fatalf("expected ActiveSessions=1 after auth, got %d", got)
	}
	if st := h.clientPC.ConnectionState(); st != webrtc.PeerConnectionStateConnected {
		t.Fatalf("expected clientPC Connected before closing ctrlDC, got %s", st)
	}

	// Close ONLY the control DataChannel (p2pctrl) while keeping the PeerConnection open!
	// Without ctrlDC.OnClose -> a.closeSession(sess), the Agent would retain a zombie VisitorSession.
	if err := h.ctrlDC.Close(); err != nil {
		t.Fatalf("close client ctrlDC: %v", err)
	}

	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		h.ag.sessMu.Lock()
		sessCount := len(h.ag.sessions)
		h.ag.sessMu.Unlock()
		if h.ag.Metrics().ActiveSessions.Load() == 0 && sessCount == 0 {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	h.ag.sessMu.Lock()
	remaining := len(h.ag.sessions)
	h.ag.sessMu.Unlock()
	t.Fatalf("NS-03 regression: closing p2pctrl left zombie VisitorSession (ActiveSessions=%d sessions=%d)",
		h.ag.Metrics().ActiveSessions.Load(), remaining)
}

func TestNS02_AgentVerifyRejectsSmallOrderEd25519AndNonCanonicalB64(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "test", "fixtures", "protocol_v8_golden_vectors.json"))
	if err != nil {
		t.Fatalf("read protocol_v8_golden_vectors.json: %v", err)
	}
	var doc struct {
		SmallOrder []struct {
			Name   string `json:"name"`
			Order  int    `json:"order"`
			PKHex  string `json:"pk_hex"`
			PKB64  string `json:"pk_b64"`
			SigHex string `json:"sig_hex"`
			SigB64 string `json:"sig_b64"`
		} `json:"ed25519_small_order_pubkeys"`
		NonCanonical struct {
			InvalidPKVariants []struct {
				Name  string `json:"name"`
				Value string `json:"value"`
			} `json:"invalid_pk_variants"`
		} `json:"ed25519_non_canonical_b64"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("unmarshal golden vectors: %v", err)
	}

	offer := &signaling.SessionDescriptor{
		FP: strings.Repeat("aa", 32), IceUfrag: "ufrag1234", IcePwd: "password1234567890123456",
		Setup: "actpass", Mid: "0", SCTPPort: 5000, MaxMsgSize: 65536, SDPVer: 2,
	}
	answer := &signaling.SessionDescriptor{
		FP: strings.Repeat("bb", 32), IceUfrag: "ufrag5678", IcePwd: "password6543210987654321",
		Setup: "active", Mid: "0", SCTPPort: 5000, MaxMsgSize: 65536, SDPVer: 2,
	}

	// For each of the 8 small-order torsion keys, find a visitorNonce where R=(0,1), S=0
	// passes raw crypto/ed25519.Verify, and prove VerifyAnswerTranscript still rejects it!
	for _, tc := range doc.SmallOrder {
		pkBytes, _ := hex.DecodeString(tc.PKHex)
		sigBytes, _ := hex.DecodeString(tc.SigHex)

		var forgedNonce string
		for i := 0; i < 200; i++ {
			cand := fmt.Sprintf("forged-answer-nonce-%d", i)
			transcript, terr := EncodeAnswerTranscript("testnode", cand, offer, answer)
			if terr != nil {
				t.Fatal(terr)
			}
			if ed25519.Verify(ed25519.PublicKey(pkBytes), transcript, sigBytes) {
				forgedNonce = cand
				break
			}
		}
		if forgedNonce == "" {
			t.Fatalf("%s: failed to construct raw-valid forged answer transcript", tc.Name)
		}
		if _, err := VerifyAnswerTranscript(tc.PKB64, "testnode", forgedNonce, offer, answer, tc.SigB64); err == nil {
			t.Fatalf("NS-02 regression: VerifyAnswerTranscript accepted small-order key %s", tc.Name)
		}

		// VerifyCapability must likewise reject a small-order Identity.PublicKey even with a raw-valid forged sig.
		weakID := &Identity{PublicKey: ed25519.PublicKey(pkBytes)}
		exp := time.Now().Add(time.Hour).Unix()
		var forgedToken string
		for i := 0; i < 200; i++ {
			payloadJSON, _ := json.Marshal(CapabilityPayload{
				V: CapabilityVersion, JTI: fmt.Sprintf("jti-%d", i), Node: "testnode", Exp: exp,
			})
			msg, _ := signaling.AppendLenPrefixed([]byte("p2pgw-v7:cap-v2:"), string(payloadJSON))
			if ed25519.Verify(ed25519.PublicKey(pkBytes), msg, sigBytes) {
				forgedToken = base64.RawURLEncoding.EncodeToString(payloadJSON) + "." + tc.SigB64
				break
			}
		}
		if forgedToken == "" {
			t.Fatalf("%s: failed to construct raw-valid forged capability token", tc.Name)
		}
		if _, err := weakID.VerifyCapability(forgedToken, "testnode", time.Now()); err == nil {
			t.Fatalf("NS-02 regression: VerifyCapability accepted small-order key %s", tc.Name)
		}
	}

	// Non-canonical Base64URL keys must fail closed in VerifyAnswerTranscript.
	id, err := GenerateEphemeralIdentity()
	if err != nil {
		t.Fatal(err)
	}
	sig, err := id.SignAnswerTranscript("testnode", "valid-nonce-123456", offer, answer)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyAnswerTranscript(id.PublicKeyBase64(), "testnode", "valid-nonce-123456", offer, answer, sig); err != nil {
		t.Fatalf("valid VerifyAnswerTranscript failed: %v", err)
	}
	for _, v := range doc.NonCanonical.InvalidPKVariants {
		if _, err := VerifyAnswerTranscript(v.Value, "testnode", "valid-nonce-123456", offer, answer, sig); err == nil {
			t.Fatalf("NS-02 regression: VerifyAnswerTranscript accepted non-canonical pk %s", v.Name)
		}
	}
}

func TestNS04_SDPMaxMessageSizeRFC8841Defaults(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "test", "fixtures", "protocol_v8_golden_vectors.json"))
	if err != nil {
		t.Fatalf("read protocol_v8_golden_vectors.json: %v", err)
	}
	var doc struct {
		Cases []struct {
			Name      string  `json:"name"`
			AttrValue *string `json:"attr_value"`
			Expected  int     `json:"expected"`
			Valid     bool    `json:"valid"`
		} `json:"sdp_max_message_size"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("unmarshal golden vectors: %v", err)
	}
	if len(doc.Cases) == 0 {
		t.Fatal("sdp_max_message_size golden vectors must be non-empty")
	}

	fp := strings.Repeat("ab", 32)
	buildSDP := func(mms *string) string {
		lines := []string{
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
		}
		if mms != nil {
			lines = append(lines, "a=max-message-size:"+*mms)
		}
		return strings.Join(lines, "\r\n") + "\r\n"
	}

	for _, tc := range doc.Cases {
		desc, err := ExtractSessionDescriptor(buildSDP(tc.AttrValue), 2)
		if tc.Valid {
			if err != nil {
				t.Fatalf("NS-04 %s: expected valid max_msg_size=%d, got err=%v", tc.Name, tc.Expected, err)
			}
			if desc.MaxMsgSize != tc.Expected {
				t.Fatalf("NS-04 %s: got max_msg_size=%d, want %d", tc.Name, desc.MaxMsgSize, tc.Expected)
			}
		} else if err == nil {
			t.Fatalf("NS-04 %s: expected failure, got desc=%+v", tc.Name, desc)
		}
	}
}
