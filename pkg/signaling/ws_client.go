package signaling

import (
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/coder/websocket"
)

func (s *SignalServer) handleClientWS(w http.ResponseWriter, r *http.Request, nodeID, clientIP string) {
	if !s.Limiter.AcquireConn(clientIP) {
		http.Error(w, "Too Many Requests: IP connection limit reached", http.StatusTooManyRequests)
		return
	}

	if !s.tryEnterWS() {
		s.Limiter.ReleaseConn(clientIP)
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
		s.Limiter.ReleaseConn(clientIP)
		return
	}
	conn.SetReadLimit(MaxWSMessageBytes)

	sess := NewSession(s.rootCtx, conn, RoleClient, nodeID, newSessionID(), clientIP)
	closeStatus := websocket.StatusNormalClosure
	closeReason := ""
	defer func() {
		s.Broker.CleanupSession(sess)
		sess.Close(closeStatus, closeReason)
		s.Limiter.ReleaseConn(clientIP)
	}()

	// JoinClient atomically enqueues JoinedDTO inside b.mu before any PeerStatusDTO can race ahead.
	if _, _, _, err := s.Broker.JoinClient(sess); err != nil {
		code := "WAITING_QUEUE_FULL"
		if errors.Is(err, ErrNodeClientLimitFull) {
			code = "NODE_CLIENT_LIMIT"
		} else if errors.Is(err, ErrBrokerClosed) {
			code = "SERVER_SHUTTING_DOWN"
		}
		sess.SendErrorAndClose(code, err.Error(), websocket.StatusCode(4029))
		return
	}

	closeStatus, closeReason = s.runClientSignalLoop(conn, sess, nodeID, clientIP)
}

func (s *SignalServer) runClientSignalLoop(conn *websocket.Conn, sess *Session, nodeID, clientIP string) (websocket.StatusCode, string) {
	for {
		_, raw, err := conn.Read(sess.Context())
		if err != nil {
			if isWSProtocolReadError(err) {
				return websocket.StatusProtocolError, "protocol error"
			}
			return websocket.StatusNormalClosure, ""
		}
		if sess.IsEvicted() {
			return websocket.StatusNormalClosure, ""
		}
		if !s.Limiter.AllowMessage(clientIP) {
			_ = sess.TrySend(ErrorDTO{Type: TypeError, NodeID: nodeID, SessionID: sess.ID, Code: "RATE_LIMITED", Error: "rate limit exceeded"})
			continue
		}
		s.messagesTotal.Add(1)

		var env InboundEnvelope
		if err := json.Unmarshal(raw, &env); err != nil {
			sess.SendErrorAndClose("INVALID_JSON", "malformed JSON frame", websocket.StatusPolicyViolation)
			return websocket.StatusNormalClosure, ""
		}
		s.dispatchClientMessage(sess, nodeID, clientIP, &env, time.Now())
	}
}

func (s *SignalServer) dispatchClientMessage(sess *Session, nodeID, clientIP string, env *InboundEnvelope, now time.Time) {
	switch env.Type {
	case TypePing:
		_ = sess.TrySend(PongDTO{Type: TypePong})
	case TypeOffer:
		s.handleClientOffer(sess, nodeID, clientIP, env, now)
	case TypeCandidate:
		s.handleClientCandidate(sess, nodeID, env, now)
	default:
		_ = sess.TrySend(ErrorDTO{Type: TypeError, NodeID: nodeID, SessionID: sess.ID, Code: "UNSUPPORTED_TYPE", Error: "unsupported client message type"})
	}
}

func (s *SignalServer) handleClientOffer(sess *Session, nodeID, clientIP string, env *InboundEnvelope, now time.Time) {
	if env.Desc == nil || env.Desc.Validate(true) != nil || len(env.Nonce) < 16 || len(env.Nonce) > 128 {
		_ = sess.TrySend(ErrorDTO{Type: TypeError, NodeID: nodeID, SessionID: sess.ID, Code: "INVALID_OFFER", Error: "invalid offer descriptor or nonce"})
		return
	}
	allowed, prevHasOffer, prevOfferPend := sess.RecordOffer(now)
	if !allowed {
		_ = sess.TrySend(ErrorDTO{Type: TypeError, NodeID: nodeID, SessionID: sess.ID, Code: "OFFER_RATE_LIMITED", Error: "too many offers"})
		return
	}
	agent := s.Broker.GetAgent(nodeID)
	if agent == nil {
		sess.RollbackOffer(prevHasOffer, prevOfferPend)
		_ = sess.TrySend(ErrorDTO{Type: TypeError, NodeID: nodeID, SessionID: sess.ID, Code: "PEER_OFFLINE", Error: "agent offline"})
		return
	}
	err := agent.TrySend(OfferRelayDTO{
		Type:      TypeOffer,
		NodeID:    nodeID,
		SessionID: sess.ID,
		ClientIP:  clientIP,
		Desc:      env.Desc,
		Nonce:     env.Nonce,
	})
	if err != nil {
		sess.RollbackOffer(prevHasOffer, prevOfferPend)
		_ = sess.TrySend(ErrorDTO{Type: TypeError, NodeID: nodeID, SessionID: sess.ID, Code: "AGENT_BUSY", Error: "agent signaling queue busy"})
	}
}

func (s *SignalServer) handleClientCandidate(sess *Session, nodeID string, env *InboundEnvelope, now time.Time) {
	if len(env.Candidate) > MaxCandidateBytes || len(env.SDPMid) > maxSDPMidLen || !isValidSDPMLineIndex(env.SDPMLineIndex) {
		_ = sess.TrySend(ErrorDTO{Type: TypeError, NodeID: nodeID, SessionID: sess.ID, Code: "CANDIDATE_TOO_LARGE", Error: "candidate or sdp_mid exceeds limit"})
		return
	}
	allowed, preOffer := sess.AllowCandidate(now)
	if !allowed {
		code := "CANDIDATE_LIMIT"
		msg := "candidate quota exceeded"
		if preOffer {
			code = "PRE_OFFER_CANDIDATE"
			msg = "candidate rejected before offer"
		}
		_ = sess.TrySend(ErrorDTO{Type: TypeError, NodeID: nodeID, SessionID: sess.ID, Code: code, Error: msg})
		return
	}
	sess.TouchActivity(now)
	agent := s.Broker.GetAgent(nodeID)
	if agent == nil {
		return
	}
	if err := agent.TrySend(CandidateRelayDTO{
		Type:          TypeCandidate,
		NodeID:        nodeID,
		SessionID:     sess.ID,
		Candidate:     env.Candidate,
		SDPMid:        env.SDPMid,
		SDPMLineIndex: env.SDPMLineIndex,
	}); err != nil {
		_ = sess.TrySend(ErrorDTO{Type: TypeError, NodeID: nodeID, SessionID: sess.ID, Code: "AGENT_BUSY", Error: "agent signaling queue busy"})
	}
}
