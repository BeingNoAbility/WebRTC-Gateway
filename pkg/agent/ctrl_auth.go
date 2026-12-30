package agent

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"webrtc-gateway/pkg/mux"
	"webrtc-gateway/pkg/protocol"
	"webrtc-gateway/pkg/proxy"
)

const (
	maxCapTTLSec      int64 = 365 * 24 * 3600
	maxCapRPCInFlight int32 = 4
	maxCapReqIDLen          = 64
)

type authResponseEnvelope struct {
	Method            string `json:"method"` // "spake2p", "cap", or "public"
	ShareP            string `json:"share_p,omitempty"`
	ConfirmP          string `json:"confirm_p,omitempty"`
	CapToken          string `json:"cap_token,omitempty"`
	CookieResumeToken string `json:"cookie_resume_token,omitempty"`
}

type capReqEnvelope struct {
	ReqID      string `json:"req_id"`
	Action     string `json:"action"` // "mint", "list", "revoke"
	TTLSec     int64  `json:"ttl_sec,omitempty"`
	PathPrefix string `json:"path_prefix,omitempty"`
	Readonly   bool   `json:"readonly,omitempty"`
	MaxConns   int    `json:"max_conns,omitempty"`
	JTI        string `json:"jti,omitempty"`
	Offset     int    `json:"offset,omitempty"`
	Limit      int    `json:"limit,omitempty"`
}

type settingsEnvelope struct {
	MaxFramePayload int `json:"max_frame_payload"`
}

// BackendMeta is delivered to Portal in AUTH_RESULT (never exposes internal IP to capability guests).
type BackendMeta struct {
	NodeID              string              `json:"nodeId"`
	BackendOrigin       string              `json:"backendOrigin"`
	TargetSubpath       string              `json:"targetSubpath,omitempty"`
	CookieSecureContext bool                `json:"cookieSecureContext"`
	InitialCookies      []proxy.CookieDelta `json:"initialCookies,omitempty"`
}

func marshalNoHTMLEscape(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	b := buf.Bytes()
	if len(b) > 0 && b[len(b)-1] == '\n' {
		b = b[:len(b)-1]
	}
	return b, nil
}

// marshalBoundedAuthResult serializes AUTH_RESULT without HTML escaping and trims the lowest-priority
// tail of initialCookies via binary search if the JSON payload would exceed MaxControlJSONSize (128 KiB),
// ensuring valid large cookie jars can never brick session reconnects.
func marshalBoundedAuthResult(role, resumeTok, confirmVB64 string, meta BackendMeta) ([]byte, error) {
	build := func(cookies []proxy.CookieDelta) ([]byte, error) {
		m := meta
		m.InitialCookies = cookies
		resObj := map[string]any{
			"ok":                  true,
			"role":                role,
			"cookie_resume_token": resumeTok,
			"meta":                m,
		}
		if confirmVB64 != "" {
			resObj["confirm_v"] = confirmVB64
		}
		return marshalNoHTMLEscape(resObj)
	}

	raw, err := build(meta.InitialCookies)
	if err != nil || len(raw) <= protocol.MaxControlJSONSize || len(meta.InitialCookies) == 0 {
		return raw, err
	}

	// Binary-search the maximum prefix of deterministically sorted cookies that fits within MaxControlJSONSize.
	lo, hi := 0, len(meta.InitialCookies)-1
	var best []byte
	for lo <= hi {
		mid := (lo + hi) / 2
		cand, cerr := build(meta.InitialCookies[:mid])
		if cerr != nil {
			return nil, cerr
		}
		if len(cand) <= protocol.MaxControlJSONSize {
			best = cand
			lo = mid + 1
		} else {
			hi = mid - 1
		}
	}
	if best != nil {
		return best, nil
	}
	return build(nil)
}

func (a *Agent) handleControlFrame(sess *VisitorSession, f *protocol.Frame) {
	switch f.Type {
	case protocol.TypeSettings:
		var env settingsEnvelope
		if json.Unmarshal(f.Payload, &env) == nil && env.MaxFramePayload >= protocol.MinChunkSize {
			sess.mu.Lock()
			m := sess.mux
			sess.mu.Unlock()
			if m != nil {
				m.SetMaxMessageSize(env.MaxFramePayload + protocol.HeaderSize)
			}
		}
	case protocol.TypeAuthResponse:
		if !sess.authDispatched.CompareAndSwap(false, true) {
			return
		}
		payload := append([]byte(nil), f.Payload...)
		go func() {
			defer func() {
				if rec := recover(); rec != nil {
					slog.Error("Recovered panic in auth handler", "component", "agent", "panic", fmt.Sprint(rec))
					a.closeSession(sess)
				}
			}()
			a.handleDTLSAuthResponse(sess, payload)
		}()
	case protocol.TypeCapReq:
		if sess.capInFlight.Add(1) > maxCapRPCInFlight {
			sess.capInFlight.Add(-1)
			return
		}
		payload := append([]byte(nil), f.Payload...)
		go func() {
			defer sess.capInFlight.Add(-1)
			defer func() {
				if rec := recover(); rec != nil {
					slog.Error("Recovered panic in cap RPC handler", "component", "agent", "panic", fmt.Sprint(rec))
				}
			}()
			a.handleCapabilityRPC(sess, payload)
		}()
	}
}

type dtlsAuthSnapshot struct {
	clientIP     string
	visitorFP    string
	agentFP      string
	visitorNonce string
	agentNonce   string
	spakeSess    *SPAKE2PVerifierSession
}

type dtlsAuthOutcome struct {
	role         string
	capScope     *proxy.CapabilityScope
	capJTI       string
	capExp       int64
	confirmVB64  string
	cookiePrefix string
	rejectCode   string
	rejectMsg    string
	retryAfter   int
}

type authRejectEnvelope struct {
	OK            bool   `json:"ok"`
	Code          string `json:"code"`
	Error         string `json:"error"`
	RetryAfterSec int    `json:"retry_after_sec"`
}

func (a *Agent) latchDTLSAuthAttempt(sess *VisitorSession) (dtlsAuthSnapshot, bool) {
	sess.mu.Lock()
	// Single auth attempt per connection MUST be latched BEFORE json.Unmarshal so malformed JSON
	// cannot be replayed during the 150ms rejection window!
	// Also Fail-Closed if AUTH_RESPONSE raced ahead of DTLS cert FP verification (`!challengeReady`).
	if sess.state != StateHandshaking || sess.authAttempt || sess.mux == nil {
		sess.mu.Unlock()
		return dtlsAuthSnapshot{}, false
	}
	if !sess.challengeReady {
		sess.authAttempt = true
		sess.mu.Unlock()
		go a.closeSession(sess)
		return dtlsAuthSnapshot{}, false
	}
	sess.authAttempt = true
	snap := dtlsAuthSnapshot{
		clientIP:     sess.clientIP,
		visitorFP:    sess.visitorFP,
		agentFP:      sess.agentFP,
		visitorNonce: sess.visitorNonce,
		agentNonce:   sess.agentNonce,
		spakeSess:    sess.spakeSess,
	}
	sess.spakeSess = nil // Single-use SPAKE2+ verifier session!
	sess.mu.Unlock()
	return snap, true
}

func (a *Agent) evalSPAKE2PAuth(req authResponseEnvelope, snap dtlsAuthSnapshot, now time.Time) (dtlsAuthOutcome, bool) {
	if a.spakeVerifier == nil || snap.spakeSess == nil {
		a.authLimiter.RecordFailure(snap.clientIP, now)
		a.metrics.AuthFailureTotal.Add(1)
		return dtlsAuthOutcome{rejectCode: "AUTH_UNAVAILABLE", rejectMsg: "owner password authentication not configured"}, false
	}
	shareP, err1 := decodeStrictBase64URL(req.ShareP)
	confirmP, err2 := decodeStrictBase64URL(req.ConfirmP)
	if err1 != nil || err2 != nil {
		a.authLimiter.RecordFailure(snap.clientIP, now)
		a.metrics.AuthFailureTotal.Add(1)
		return dtlsAuthOutcome{rejectCode: "AUTH_FAILED", rejectMsg: "malformed SPAKE2+ parameters"}, false
	}
	ctxBytes, ctxErr := BuildSPAKE2PContext(
		a.cfg.NodeID, snap.visitorFP, snap.agentFP, a.cfg.Identity.PublicKeyBase64(), snap.visitorNonce, snap.agentNonce,
	)
	if ctxErr != nil {
		a.authLimiter.RecordFailure(snap.clientIP, now)
		a.metrics.AuthFailureTotal.Add(1)
		return dtlsAuthOutcome{rejectCode: "AUTH_FAILED", rejectMsg: "invalid SPAKE2+ context"}, false
	}
	confirmV, _, err := snap.spakeSess.Finish(ctxBytes, shareP, confirmP)
	if err != nil {
		a.authLimiter.RecordFailure(snap.clientIP, now)
		a.metrics.AuthFailureTotal.Add(1)
		return dtlsAuthOutcome{rejectCode: "AUTH_FAILED", rejectMsg: "invalid access password"}, false
	}
	return dtlsAuthOutcome{
		confirmVB64:  base64.RawURLEncoding.EncodeToString(confirmV),
		role:         "owner",
		cookiePrefix: "owner",
	}, true
}

func (a *Agent) evalCapAuth(req authResponseEnvelope, clientIP string, now time.Time) dtlsAuthOutcome {
	p, err := a.cfg.Identity.VerifyCapability(req.CapToken, a.cfg.NodeID, now)
	if err != nil {
		a.authLimiter.RecordFailure(clientIP, now)
		a.metrics.AuthFailureTotal.Add(1)
		return dtlsAuthOutcome{rejectCode: "CAP_INVALID", rejectMsg: err.Error()}
	}
	if !a.capStore.AcquireConn(p) {
		a.metrics.AuthFailureTotal.Add(1)
		return dtlsAuthOutcome{rejectCode: "CAP_REVOKED_OR_FULL", rejectMsg: "capability token revoked or connection limit reached"}
	}
	return dtlsAuthOutcome{
		role:         "capability",
		capJTI:       p.JTI,
		capExp:       p.Exp,
		capScope:     &proxy.CapabilityScope{PathPrefix: p.PathPrefix, Readonly: p.Readonly},
		cookiePrefix: "cap:" + p.JTI,
	}
}

func (a *Agent) evaluateDTLSAuth(req authResponseEnvelope, snap dtlsAuthSnapshot, now time.Time) dtlsAuthOutcome {
	// Serialize auth attempts per IP bucket to eliminate concurrent multi-session brute-force windows.
	unlockIP := a.authLimiter.LockKey(snap.clientIP)
	defer unlockIP()

	if allowed, retryAfter := a.authLimiter.Allow(snap.clientIP, now); !allowed {
		a.metrics.AuthFailureTotal.Add(1)
		return dtlsAuthOutcome{
			rejectCode: "RATE_LIMITED",
			rejectMsg:  "too many failed authentication attempts",
			retryAfter: int(retryAfter.Seconds()) + 1,
		}
	}

	switch req.Method {
	case "public":
		if !a.cfg.AllowPublic || a.spakeVerifier != nil {
			a.authLimiter.RecordFailure(snap.clientIP, now)
			a.metrics.AuthFailureTotal.Add(1)
			return dtlsAuthOutcome{rejectCode: "AUTH_REQUIRED", rejectMsg: "public access is disabled on this node"}
		}
		return dtlsAuthOutcome{role: "public", cookiePrefix: "public"}
	case "spake2p":
		out, ok := a.evalSPAKE2PAuth(req, snap, now)
		if ok {
			a.authLimiter.Reset(snap.clientIP)
		}
		return out
	case "cap":
		return a.evalCapAuth(req, snap.clientIP, now)
	default:
		a.authLimiter.RecordFailure(snap.clientIP, now)
		a.metrics.AuthFailureTotal.Add(1)
		return dtlsAuthOutcome{rejectCode: "UNSUPPORTED_AUTH_METHOD", rejectMsg: "unsupported auth method"}
	}
}

func (a *Agent) commitDTLSAuth(sess *VisitorSession, out dtlsAuthOutcome, clientIP, cookieResumeToken string) (*mux.Mux, *proxy.ProxyCookieJar, string, bool) {
	cookieKey, resumeTok, jar := a.cookieMgr.AcquireOrMint(out.cookiePrefix, cookieResumeToken)

	// STRICT LOCK ORDER: a.sessMu -> sess.mu.
	// Re-check !IsRevoked(capJTI) atomically right before committing StateAuthenticated
	// to close the TOCTOU window between AcquireConn and concurrent Revoke + disconnectCapabilitySessions!
	a.sessMu.Lock()
	sess.mu.Lock()
	if sess.state != StateHandshaking {
		sess.mu.Unlock()
		a.sessMu.Unlock()
		if out.capJTI != "" {
			a.capStore.ReleaseConn(out.capJTI)
		}
		a.cookieMgr.Release(cookieKey)
		return nil, nil, "", false
	}
	if out.capJTI != "" && a.capStore.IsRevoked(out.capJTI) {
		sess.mu.Unlock()
		a.sessMu.Unlock()
		a.capStore.ReleaseConn(out.capJTI)
		a.cookieMgr.DeleteByPrefix(cookieKey)
		a.metrics.AuthFailureTotal.Add(1)
		a.rejectDTLSAuth(sess, "CAP_REVOKED_OR_FULL", "capability token revoked", 0)
		return nil, nil, "", false
	}
	if sess.unauthTimer != nil {
		sess.unauthTimer.Stop()
		sess.unauthTimer = nil
	}
	sess.state = StateAuthenticated
	sess.role = out.role
	sess.authAt = time.Now()
	sess.capScope = out.capScope
	sess.capJTI = out.capJTI
	sess.capExp = out.capExp
	sess.cookieKey = cookieKey
	sess.cookieJar = jar
	sess.authDone.Store(true)
	sigID := sess.signalSessionID
	m := sess.mux
	if m != nil {
		m.SetAuthenticated(true)
	}
	sess.mu.Unlock()
	a.sessMu.Unlock()

	a.metrics.ActiveSessions.Add(1)
	a.metrics.AuthSuccessTotal.Add(1)
	logVisitorConnected(sigID, clientIP, out.role, out.capJTI)
	return m, jar, resumeTok, true
}

func logVisitorConnected(sigID, clientIP, role, capJTI string) {
	if capJTI != "" {
		slog.Info("Visitor connected", // #nosec G706 -- fields sanitized to printable non-whitespace ASCII without CR/LF
			"component", "agent",
			"session", sanitizeLogField(sigID),
			"remote", sanitizeLogField(clientIP),
			"role", role,
			"jti", sanitizeLogField(capJTI),
		)
		return
	}
	slog.Info("Visitor connected", // #nosec G706 -- fields sanitized to printable non-whitespace ASCII without CR/LF
		"component", "agent",
		"session", sanitizeLogField(sigID),
		"remote", sanitizeLogField(clientIP),
		"role", role,
	)
}

func (a *Agent) handleDTLSAuthResponse(sess *VisitorSession, raw []byte) {
	now := time.Now()
	snap, ok := a.latchDTLSAuthAttempt(sess)
	if !ok {
		return
	}

	var req authResponseEnvelope
	if err := json.Unmarshal(raw, &req); err != nil {
		a.rejectDTLSAuth(sess, "INVALID_AUTH", "malformed auth response", 0)
		return
	}

	// Reload capability store from disk OUTSIDE authLimiter.LockKey(clientIP) so disk I/O
	// never holds the per-IP auth mutex.
	if req.Method == "cap" {
		a.capStore.MaybeReload()
	}

	outcome := a.evaluateDTLSAuth(req, snap, now)
	if outcome.rejectCode != "" {
		a.rejectDTLSAuth(sess, outcome.rejectCode, outcome.rejectMsg, outcome.retryAfter)
		return
	}

	m, jar, resumeTok, committed := a.commitDTLSAuth(sess, outcome, snap.clientIP, req.CookieResumeToken)
	if !committed {
		return
	}

	pol := a.cfg.HTTPProxy.Policy()
	backendOrigin := pol.EffectiveOrigin()
	if outcome.role != "owner" {
		backendOrigin = "http://" + a.cfg.NodeID + ".internal"
	}

	meta := BackendMeta{
		NodeID:              a.cfg.NodeID,
		BackendOrigin:       backendOrigin,
		TargetSubpath:       pol.TargetSubpath,
		CookieSecureContext: proxy.IsSecureCookieOrigin(pol.EffectiveBaseURL()),
		InitialCookies:      jar.ExportNonHttpOnlySnapshot(pol.EffectiveBaseURL()),
	}
	resPayload, err := marshalBoundedAuthResult(outcome.role, resumeTok, outcome.confirmVB64, meta)
	if err != nil || m.SendControlFrame(protocol.TypeAuthResult, resPayload) != nil {
		go a.closeSession(sess)
	}
}

func (a *Agent) rejectDTLSAuth(sess *VisitorSession, code, msg string, retryAfterSec int) {
	sess.mu.Lock()
	if sess.unauthTimer != nil {
		sess.unauthTimer.Stop()
		sess.unauthTimer = nil
	}
	sigID := sess.signalSessionID
	clientIP := sess.clientIP
	m := sess.mux
	sess.mu.Unlock()
	slog.Warn("Visitor auth rejected", // #nosec G706 -- fields sanitized to printable non-whitespace ASCII without CR/LF
		"component", "agent",
		"session", sanitizeLogField(sigID),
		"remote", sanitizeLogField(clientIP),
		"code", sanitizeLogField(code),
	)
	if m != nil {
		if resPayload, err := json.Marshal(authRejectEnvelope{
			OK:            false,
			Code:          code,
			Error:         msg,
			RetryAfterSec: retryAfterSec,
		}); err == nil {
			_ = m.SendControlFrame(protocol.TypeAuthResult, resPayload)
		}
	}
	time.AfterFunc(150*time.Millisecond, func() {
		a.closeSession(sess)
	})
}

func (a *Agent) handleCapabilityRPC(sess *VisitorSession, raw []byte) {
	sess.mu.Lock()
	isAuth := sess.state == StateAuthenticated
	isOwner := isAuth && sess.role == "owner"
	m := sess.mux
	sess.mu.Unlock()
	if !isAuth || m == nil {
		return
	}
	if !isOwner {
		var req struct {
			ReqID string `json:"req_id"`
		}
		_ = json.Unmarshal(raw, &req)
		if len(req.ReqID) > maxCapReqIDLen {
			req.ReqID = ""
		}
		a.sendCapResp(sess, m, req.ReqID, false, "owner role required", nil)
		return
	}

	var req capReqEnvelope
	if err := json.Unmarshal(raw, &req); err != nil {
		if len(req.ReqID) > maxCapReqIDLen {
			req.ReqID = ""
		}
		a.sendCapResp(sess, m, req.ReqID, false, "invalid cap request", nil)
		return
	}
	if len(req.ReqID) > maxCapReqIDLen {
		req.ReqID = ""
	}

	now := time.Now()
	switch req.Action {
	case "mint":
		if req.MaxConns < 0 {
			a.sendCapResp(sess, m, req.ReqID, false, "max_conns cannot be negative", nil)
			return
		}
		ttlSec := req.TTLSec
		if ttlSec <= 0 {
			ttlSec = 2 * 3600
		}
		if ttlSec > maxCapTTLSec {
			ttlSec = maxCapTTLSec
		}
		normPathPrefix, perr := NormalizeAndValidateCapPathPrefix(req.PathPrefix)
		if perr != nil {
			a.sendCapResp(sess, m, req.ReqID, false, perr.Error(), nil)
			return
		}
		ttl := time.Duration(ttlSec) * time.Second
		jti := "cap-" + randomTokenB64(12)
		payload := CapabilityPayload{
			V:          CapabilityVersion,
			JTI:        jti,
			Node:       a.cfg.NodeID,
			Exp:        now.Add(ttl).Unix(),
			PathPrefix: normPathPrefix,
			Readonly:   req.Readonly,
			MaxConns:   req.MaxConns,
		}
		tok, err := a.cfg.Identity.MintCapability(payload)
		if err != nil {
			a.sendCapResp(sess, m, req.ReqID, false, err.Error(), nil)
			return
		}
		if err := a.capStore.Track(payload); err != nil {
			a.sendCapResp(sess, m, req.ReqID, false, "failed to persist capability state", nil)
			return
		}
		a.sendCapResp(sess, m, req.ReqID, true, "", map[string]any{
			"token":   tok,
			"pk_hash": a.cfg.Identity.PKHash(),
			"payload": payload,
		})

	case "list":
		offset := req.Offset
		if offset < 0 {
			offset = 0
		}
		limit := req.Limit
		if limit <= 0 {
			limit = DefaultCapListLimit
		}
		if limit > MaxCapListLimit {
			limit = MaxCapListLimit
		}
		items, total, hasMore := a.capStore.ListPage(now, offset, limit)
		raw, merr := marshalBoundedCapListResp(req.ReqID, items, total, offset, limit, hasMore)
		if merr != nil {
			a.sendCapResp(sess, m, req.ReqID, false, "response payload exceeds control limit", nil)
			return
		}
		a.sendRawCapResp(sess, m, req.ReqID, raw)

	case "revoke":
		jti := strings.TrimSpace(req.JTI)
		if jti == "" || len(jti) > maxCapabilityJTILen {
			a.sendCapResp(sess, m, req.ReqID, false, "invalid jti", nil)
			return
		}
		revokeErr := a.capStore.Revoke(jti)
		if revokeErr != nil && !errors.Is(revokeErr, ErrCapPersistFailed) {
			a.sendCapResp(sess, m, req.ReqID, false, revokeErr.Error(), nil)
			return
		}
		a.cookieMgr.DeleteByPrefix("cap:" + jti + ":")
		go a.disconnectCapabilitySessions(jti)
		if revokeErr != nil {
			a.sendCapResp(sess, m, req.ReqID, false, "revoked in memory but failed to persist state", map[string]any{"jti": jti, "revoked": true})
			return
		}
		a.sendCapResp(sess, m, req.ReqID, true, "", map[string]any{"jti": jti, "revoked": true})

	default:
		a.sendCapResp(sess, m, req.ReqID, false, fmt.Sprintf("unknown action %q", req.Action), nil)
	}
}

// marshalBoundedCapListResp serializes CAP_RESP(list) without HTML escaping and trims the page
// tail via binary search whenever the serialized payload would exceed MaxControlJSONSize (128 KiB),
// accurately adjusting `limit` and `has_more` so Owners can paginate cleanly without killing their session.
func marshalBoundedCapListResp(reqID string, items []CapabilityRecord, total, offset, requestedLimit int, baseHasMore bool) ([]byte, error) {
	build := func(slice []CapabilityRecord, lim int, hasMore bool) ([]byte, error) {
		if slice == nil {
			slice = []CapabilityRecord{}
		}
		return marshalNoHTMLEscape(map[string]any{
			"req_id":   reqID,
			"ok":       true,
			"items":    slice,
			"total":    total,
			"offset":   offset,
			"limit":    lim,
			"has_more": hasMore,
		})
	}

	raw, err := build(items, requestedLimit, baseHasMore)
	if err != nil {
		return nil, err
	}
	if len(raw) <= protocol.MaxControlJSONSize {
		return raw, nil
	}
	if len(items) == 0 {
		return nil, protocol.ErrInvalidPayloadSize
	}

	lo, hi := 1, len(items)-1
	var best []byte
	for lo <= hi {
		mid := (lo + hi) / 2
		cand, cerr := build(items[:mid], mid, true)
		if cerr != nil {
			return nil, cerr
		}
		if len(cand) <= protocol.MaxControlJSONSize {
			best = cand
			lo = mid + 1
		} else {
			hi = mid - 1
		}
	}
	if best != nil {
		return best, nil
	}
	return nil, protocol.ErrInvalidPayloadSize
}

func (a *Agent) sendCapResp(sess *VisitorSession, m *mux.Mux, reqID string, ok bool, errMsg string, data map[string]any) {
	out := map[string]any{
		"req_id": reqID,
		"ok":     ok,
	}
	if errMsg != "" {
		out["error"] = errMsg
	}
	for k, v := range data {
		out[k] = v
	}
	raw, err := marshalNoHTMLEscape(out)
	if err != nil {
		fallback, _ := marshalNoHTMLEscape(map[string]any{
			"req_id": reqID,
			"ok":     false,
			"error":  "failed to encode capability response",
		})
		a.sendRawCapResp(sess, m, reqID, fallback)
		return
	}
	a.sendRawCapResp(sess, m, reqID, raw)
}

func (a *Agent) sendRawCapResp(sess *VisitorSession, m *mux.Mux, reqID string, raw []byte) {
	if err := m.SendControlFrame(protocol.TypeCapResp, raw); err != nil {
		if errors.Is(err, protocol.ErrInvalidPayloadSize) {
			safeReqID := reqID
			if len(safeReqID) > maxCapReqIDLen {
				safeReqID = ""
			}
			fallback, ferr := marshalNoHTMLEscape(map[string]any{
				"req_id": safeReqID,
				"ok":     false,
				"error":  "response payload exceeds control limit",
			})
			if ferr == nil && m.SendControlFrame(protocol.TypeCapResp, fallback) == nil {
				return
			}
		}
		go a.closeSession(sess)
	}
}
