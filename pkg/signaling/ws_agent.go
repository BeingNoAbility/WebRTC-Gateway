package signaling

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/coder/websocket"
)

const agentPKHashChars = 22

func agentPKHash(pk []byte) string {
	sum := sha256.Sum256(pk)
	return base64.RawURLEncoding.EncodeToString(sum[:])[:agentPKHashChars]
}

// sanitizeLogField strips control/whitespace bytes and bounds length to prevent CRLF log injection.
func sanitizeLogField(raw string) string {
	var b strings.Builder
	for i := 0; i < len(raw) && b.Len() < 64; i++ {
		c := raw[i]
		if c > 0x20 && c < 0x7f {
			b.WriteByte(c)
		}
	}
	if b.Len() == 0 {
		return "unknown"
	}
	return b.String()
}

func (s *SignalServer) verifyAgentUpgradeSecret(nodeID, authHdr string) (required bool, verified bool) {
	nodeSecret, hasNodeSecret := s.nodeSecrets[nodeID]
	clusterSecret := s.opts.SignalSecret
	if !hasNodeSecret && clusterSecret == "" {
		if len(s.nodeSecrets) > 0 {
			return true, false
		}
		return false, false
	}
	const prefix = "Bearer "
	if !strings.HasPrefix(authHdr, prefix) {
		return true, false
	}
	got := []byte(authHdr[len(prefix):])
	if hasNodeSecret {
		return true, subtle.ConstantTimeCompare(got, []byte(nodeSecret)) == 1
	}
	return true, subtle.ConstantTimeCompare(got, []byte(clusterSecret)) == 1
}

func (s *SignalServer) handleAgentWS(w http.ResponseWriter, r *http.Request, nodeID, clientIP string) {
	// HTTP Upgrade stage secret verification (rejects before spawning WS goroutines).
	// When per-node secrets are active, scope failure tracking by (clientIP, nodeID) ONLY for
	// configured nodeIDs so unknown/fake nodeIDs bucket under pure clientIP and cannot amplify
	// lockout slots, while authenticating with one node still cannot reset another node's lockout.
	secretVerified := false
	needsAuth := s.opts.SignalSecret != "" || len(s.nodeSecrets) > 0
	if needsAuth {
		authScope := ""
		if len(s.nodeSecrets) > 0 {
			if _, exists := s.nodeSecrets[nodeID]; exists {
				authScope = nodeID
			}
		}
		unlock := s.Limiter.LockAuthScope(clientIP, authScope)
		if s.Limiter.IsAuthLockedScoped(clientIP, authScope) {
			unlock()
			s.agentRejections.rateLimited.Add(1)
			if ok, sup := s.errLogAgentLocked.allow(signalErrorLogInterval); ok {
				slog.Warn("Agent auth locked (429)",
					"component", "signal", "node", sanitizeLogField(nodeID), "ip", sanitizeLogField(clientIP), "suppressed", sup)
			}
			http.Error(w, "Too Many Requests: IP temporarily locked", http.StatusTooManyRequests)
			return
		}
		_, ok := s.verifyAgentUpgradeSecret(nodeID, r.Header.Get("Authorization"))
		if !ok {
			s.Limiter.RecordFailedAuthScoped(clientIP, authScope)
			unlock()
			s.agentRejections.authFailed.Add(1)
			if ok, sup := s.errLogAgentAuth.allow(signalErrorLogInterval); ok {
				slog.Warn("Agent unauthorized (401) (check SIGNAL_SECRET / -node-secrets-file)",
					"component", "signal", "node", sanitizeLogField(nodeID), "ip", sanitizeLogField(clientIP), "suppressed", sup)
			}
			http.Error(w, "Unauthorized: invalid or missing Bearer secret", http.StatusUnauthorized)
			return
		}
		s.Limiter.ResetFailedAuthScoped(clientIP, authScope)
		unlock()
		secretVerified = true
	}

	// Rate-limit Agent upgrades in an isolated bucket AFTER secret verification so unauthenticated
	// client floods or invalid-secret probes can never starve legitimate Agents.
	if !s.Limiter.AllowAgentUpgrade(clientIP) {
		s.agentRejections.rateLimited.Add(1)
		http.Error(w, "Too Many Requests", http.StatusTooManyRequests)
		return
	}

	if !s.Limiter.AcquireAgentConn(clientIP) {
		s.agentRejections.rateLimited.Add(1)
		http.Error(w, "Too Many Requests: Agent connection limit reached", http.StatusTooManyRequests)
		return
	}

	if !s.tryEnterWS() {
		s.Limiter.ReleaseAgentConn(clientIP)
		http.Error(w, "Service Unavailable: server shutting down", http.StatusServiceUnavailable)
		return
	}
	defer s.wsWG.Done()

	clearStaticDeadlines(w)
	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		InsecureSkipVerify: true, // Origin & Host already strictly verified in handleWSRoute.
	})
	if err != nil {
		applyStaticDeadlines(w, r)
		s.Limiter.ReleaseAgentConn(clientIP)
		return
	}
	conn.SetReadLimit(MaxWSMessageBytes)

	sess := NewSession(s.rootCtx, conn, RoleAgent, nodeID, newSessionID(), clientIP)
	var registered bool
	var registeredAt time.Time
	var pkHash string
	closeStatus := websocket.StatusNormalClosure
	closeReason := ""
	defer func() {
		// CleanupSession acquires and releases Broker.mu; reading IsEvicted() strictly AFTER
		// CleanupSession (and BEFORE sess.Close, which sets evicted=true) establishes a happens-before
		// edge with RegisterAgent's MarkEvicted() so protocol errors log reason=disconnected and
		// never stall broker eviction for wsCloseGraceTimeout.
		s.Broker.CleanupSession(sess)
		wasEvicted := sess.IsEvicted()
		sess.Close(closeStatus, closeReason)
		s.Limiter.ReleaseAgentConn(clientIP)
		if registered {
			reason := "disconnected"
			if s.rootCtx.Err() != nil {
				reason = "shutdown"
			} else if wasEvicted {
				reason = "replaced"
			}
			slog.Info("Agent offline", // #nosec G706 -- fields sanitized to printable non-whitespace ASCII without CR/LF
				"component", "signal",
				"node", sanitizeLogField(nodeID),
				"pk", pkHash,
				"remote", sanitizeLogField(clientIP),
				"reason", reason,
				"uptime", time.Since(registeredAt).Round(time.Millisecond).String(),
			)
		}
	}()

	// Step 1: Send Ed25519 ownership challenge and enforce 10s handshake timeout.
	nonceBytes := make([]byte, 32)
	if _, err := rand.Read(nonceBytes); err != nil {
		sess.Close(websocket.StatusInternalError, "rng failure")
		return
	}
	nonce := base64.RawURLEncoding.EncodeToString(nonceBytes)
	if err := sess.TrySend(ChallengeDTO{Type: TypeChallenge, NodeID: nodeID, Nonce: nonce}); err != nil {
		return
	}

	hctx, hcancel := context.WithTimeout(sess.Context(), agentHandshakeTimeout)
	_, rawReg, err := conn.Read(hctx)
	hcancel()
	if err != nil {
		if s.rootCtx.Err() == nil {
			s.agentRejections.protocolError.Add(1)
		}
		if isWSProtocolReadError(err) {
			closeStatus = websocket.StatusProtocolError
			closeReason = "protocol error"
			return
		}
		sess.SendErrorAndClose("HANDSHAKE_TIMEOUT", "agent registration timed out", websocket.StatusCode(4008))
		return
	}

	var regEnv InboundEnvelope
	if err := json.Unmarshal(rawReg, &regEnv); err != nil || regEnv.Type != TypeRegister {
		s.agentRejections.protocolError.Add(1)
		sess.SendErrorAndClose("INVALID_REGISTER", "expected register message", websocket.StatusPolicyViolation)
		return
	}
	pk, err := VerifyAgentRegistrationSignature(nodeID, nonce, regEnv.PK, regEnv.Sig)
	if err != nil {
		s.agentRejections.authFailed.Add(1)
		sess.SendErrorAndClose("INVALID_SIGNATURE", err.Error(), websocket.StatusCode(4003))
		return
	}
	allowRekey := secretVerified && s.allowForceRekey && regEnv.ForceRekey
	// RegisterAgent atomically enqueues RegisteredDTO inside b.mu before exposing the agent or
	// notifying waiting clients so OfferRelayDTO can never overtake RegisteredDTO.
	pkHash = agentPKHash(pk)
	if err := s.Broker.RegisterAgentWithOptions(sess, pk, regEnv.RequireVisitorAuth, regEnv.CrossOriginIsolated, allowRekey); err != nil {
		code := "REGISTER_FAILED"
		if errors.Is(err, ErrNodeOwnershipConflict) {
			code = "NODE_OWNERSHIP_CONFLICT"
			s.agentRejections.keyMismatch.Add(1)
		} else if errors.Is(err, ErrBoundKeyCapacityFull) {
			code = "REGISTRY_FULL"
			s.agentRejections.capacity.Add(1)
		} else if !errors.Is(err, ErrBrokerClosed) {
			s.agentRejections.protocolError.Add(1)
		}
		slog.Warn("Agent rejected", // #nosec G706 -- fields sanitized to printable non-whitespace ASCII without CR/LF
			"component", "signal",
			"node", sanitizeLogField(nodeID),
			"pk", pkHash,
			"remote", sanitizeLogField(clientIP),
			"code", code,
		)
		sess.SendErrorAndClose(code, err.Error(), websocket.StatusCode(4003))
		return
	}
	registered = true
	registeredAt = time.Now()
	slog.Info("Agent online", // #nosec G706 -- fields sanitized to printable non-whitespace ASCII without CR/LF
		"component", "signal",
		"node", sanitizeLogField(nodeID),
		"pk", pkHash,
		"remote", sanitizeLogField(clientIP),
		"auth", regEnv.RequireVisitorAuth,
	)

	// Authenticated Agent gets its own high-throughput per-session message limiter (decoupled from visitor IP buckets).
	agentMsgLim := NewSessionMessageLimiter(DefaultMaxAgentSessionMsgs)

	// Step 2: Steady-state Agent signaling loop.
	for {
		_, raw, err := conn.Read(sess.Context())
		if err != nil {
			if isWSProtocolReadError(err) {
				closeStatus = websocket.StatusProtocolError
				closeReason = "protocol error"
			}
			return
		}
		if sess.IsEvicted() || s.Broker.GetAgent(nodeID) != sess {
			return
		}
		if !agentMsgLim.Allow(time.Now()) {
			_ = sess.TrySend(ErrorDTO{Type: TypeError, NodeID: nodeID, Code: "RATE_LIMITED", Error: "rate limit exceeded"})
			continue
		}
		s.messagesTotal.Add(1)

		var env InboundEnvelope
		if err := json.Unmarshal(raw, &env); err != nil {
			sess.SendErrorAndClose("INVALID_JSON", "malformed JSON frame", websocket.StatusPolicyViolation)
			return
		}
		switch env.Type {
		case TypePing:
			_ = sess.TrySend(PongDTO{Type: TypePong})
		case TypeAnswer:
			if env.SessionID == "" || env.Desc == nil || env.Desc.Validate(false) != nil || env.PK == "" || env.Sig == "" || len(env.Sig) > maxAnswerSigLen {
				_ = sess.TrySend(ErrorDTO{Type: TypeError, NodeID: nodeID, SessionID: env.SessionID, Code: "INVALID_ANSWER", Error: "invalid answer descriptor or signature fields"})
				continue
			}
			if env.PK != sess.AgentPKBase64() {
				_ = sess.TrySend(ErrorDTO{Type: TypeError, NodeID: nodeID, SessionID: env.SessionID, Code: "PK_MISMATCH", Error: "answer pk does not match registered agent identity"})
				continue
			}
			client := s.Broker.GetClientForNode(nodeID, env.SessionID)
			if client == nil {
				continue
			}
			client.ClearOfferPending()
			_ = client.TrySend(AnswerRelayDTO{
				Type:      TypeAnswer,
				NodeID:    nodeID,
				SessionID: client.ID,
				Desc:      env.Desc,
				PK:        env.PK,
				Sig:       env.Sig,
			})
		case TypeCandidate:
			if env.SessionID == "" || len(env.Candidate) > MaxCandidateBytes || len(env.SDPMid) > maxSDPMidLen || !isValidSDPMLineIndex(env.SDPMLineIndex) {
				continue
			}
			client := s.Broker.GetClientForNode(nodeID, env.SessionID)
			if client == nil {
				continue
			}
			_ = client.TrySend(CandidateRelayDTO{
				Type:          TypeCandidate,
				NodeID:        nodeID,
				SessionID:     client.ID,
				Candidate:     env.Candidate,
				SDPMid:        env.SDPMid,
				SDPMLineIndex: env.SDPMLineIndex,
			})
		case TypeError:
			if env.SessionID == "" {
				continue
			}
			if len(env.Code) > maxErrorCodeLen {
				env.Code = truncateUTF8Bytes(env.Code, maxErrorCodeLen)
			}
			if len(env.Error) > maxErrorMsgLen {
				env.Error = truncateUTF8Bytes(env.Error, maxErrorMsgLen)
			}
			client := s.Broker.GetClientForNode(nodeID, env.SessionID)
			if client == nil {
				continue
			}
			client.ClearOfferPending()
			_ = client.TrySend(ErrorDTO{
				Type:      TypeError,
				NodeID:    nodeID,
				SessionID: client.ID,
				Code:      env.Code,
				Error:     env.Error,
			})
		default:
			_ = sess.TrySend(ErrorDTO{Type: TypeError, NodeID: nodeID, Code: "UNSUPPORTED_TYPE", Error: "unsupported agent message type"})
		}
	}
}
