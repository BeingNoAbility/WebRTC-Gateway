package agent

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"

	"webrtc-gateway/pkg/signaling"
)

const (
	agentSignalPingInterval = 25 * time.Second
	agentSignalPingTimeout  = 10 * time.Second
	agentSignalReadTimeout  = 60 * time.Second
)

// noRedirectSignalingHTTPClient refuses HTTP redirects on signaling WebSocket upgrades so
// Go net/http never forwards Authorization headers across same-host https->http downgrades (P1-3 / G1).
var noRedirectSignalingHTTPClient = &http.Client{
	CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	},
}

func jitterDuration(base time.Duration) time.Duration {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return base
	}
	// Uniform jitter in [0.75, 1.25] (+/-25%) to avoid thundering-herd reconnect storms.
	frac := float64(binary.LittleEndian.Uint64(b[:])%10000) / 10000.0
	factor := 0.75 + 0.50*frac
	return time.Duration(float64(base) * factor)
}

// BuildAgentSignalURL converts a base signal URL (e.g. wss://portal.example.com/ws or wss://portal.example.com)
// into the canonical endpoint `/ws/agent/<node_id>`.
func BuildAgentSignalURL(rawBase, nodeID string) (string, string, error) {
	u, err := url.Parse(strings.TrimSpace(rawBase))
	if err != nil {
		return "", "", err
	}
	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "http":
		u.Scheme = "ws"
	case "https":
		u.Scheme = "wss"
	case "ws", "wss":
	default:
		return "", "", fmt.Errorf("unsupported signal URL scheme %q", u.Scheme)
	}
	if u.User != nil {
		return "", "", errors.New("embedded userinfo is not allowed in signal URL")
	}
	if strings.TrimSpace(u.Host) == "" || strings.TrimSpace(u.Hostname()) == "" {
		return "", "", errors.New("missing host in signal URL")
	}
	u.Path = "/ws/agent/" + nodeID
	u.RawQuery = ""
	u.Fragment = ""
	return u.String(), u.Redacted(), nil
}

// RunSignalingLoop maintains the Agent's persistent WebSocket connection to the signaling server
// with context-aware shutdown, ping keepalive, and jittered exponential backoff that resets after healthy uptime.
func (a *Agent) RunSignalingLoop(ctx context.Context) error {
	dialURL, redactedURL, err := BuildAgentSignalURL(a.cfg.SignalURL, a.cfg.NodeID)
	if err != nil {
		return err
	}

	backoff := 1 * time.Second
	const maxBackoff = 30 * time.Second
	attempt := 0

	for {
		if ctx.Err() != nil {
			a.Close()
			return ctx.Err()
		}
		if attempt > 0 {
			a.metrics.SignalingReconnectsTotal.Add(1)
		}
		attempt++

		registeredAt, connErr := a.runOneSignalingConn(ctx, dialURL, redactedURL)
		a.sigRegistered.Store(false)
		a.metrics.SignalingConnected.Store(0)
		if ctx.Err() != nil {
			a.Close()
			return ctx.Err()
		}
		// Reset backoff ONLY if registration succeeded and stayed healthy for >= 15 seconds.
		if !registeredAt.IsZero() && time.Since(registeredAt) >= 15*time.Second {
			backoff = 1 * time.Second
		}
		wait := jitterDuration(backoff)
		if connErr != nil {
			slog.Warn("Signaling disconnected; retrying",
				"component", "agent",
				"err", sanitizeLogMessage(connErr.Error(), 240),
				"retry_in", wait.Round(time.Millisecond).String(),
			)
		}

		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			a.Close()
			return ctx.Err()
		case <-timer.C:
		}
		backoff *= 2
		if backoff > maxBackoff {
			backoff = maxBackoff
		}
	}
}

func (a *Agent) dialSignalingWS(ctx context.Context, dialURL, redactedURL string) (*websocket.Conn, error) {
	hdr := http.Header{}
	if a.cfg.SignalSecret != "" {
		hdr.Set("Authorization", "Bearer "+a.cfg.SignalSecret)
	}

	dialCtx, dialCancel := context.WithTimeout(ctx, 15*time.Second)
	conn, resp, err := websocket.Dial(dialCtx, dialURL, &websocket.DialOptions{
		HTTPClient: noRedirectSignalingHTTPClient,
		HTTPHeader: hdr,
	})
	dialCancel()
	if resp != nil && resp.Body != nil {
		_ = resp.Body.Close()
	}
	if err != nil {
		return nil, fmt.Errorf("dial %s: %w%s", redactedURL, err, signalingDialErrorHint(resp))
	}
	conn.SetReadLimit(signaling.MaxWSMessageBytes)
	return conn, nil
}

func signalingDialErrorHint(resp *http.Response) string {
	if resp == nil {
		return ""
	}
	switch resp.StatusCode {
	case http.StatusUnauthorized:
		return " (hint: verify SIGNAL_SECRET / -node-secrets-file matches the signaling server)"
	case http.StatusForbidden, http.StatusMisdirectedRequest:
		return " (hint: verify -signal URL host/scheme and reverse proxy Host forwarding match -portal-origin)"
	case http.StatusTooManyRequests:
		return " (hint: rate-limited or auth-locked by signaling server; check credentials and retry later)"
	default:
		return ""
	}
}

func runSignalingWriter(connCtx context.Context, connCancel context.CancelFunc, conn *websocket.Conn, sendCh <-chan []byte, touchAlive func()) {
	defer func() {
		if rec := recover(); rec != nil {
			slog.Error("Recovered panic in signaling writer", "component", "agent", "panic", fmt.Sprint(rec))
			connCancel()
		}
	}()
	pingTicker := time.NewTicker(agentSignalPingInterval)
	defer pingTicker.Stop()
	for {
		select {
		case <-connCtx.Done():
			return
		case raw := <-sendCh:
			wctx, wcancel := context.WithTimeout(connCtx, agentSignalPingTimeout)
			werr := conn.Write(wctx, websocket.MessageText, raw)
			wcancel()
			if werr != nil {
				connCancel()
				return
			}
		case <-pingTicker.C:
			pctx, pcancel := context.WithTimeout(connCtx, agentSignalPingTimeout)
			perr := conn.Ping(pctx)
			pcancel()
			if perr != nil {
				connCancel()
				return
			}
			touchAlive()
		}
	}
}

func runSignalingWatchdog(connCtx context.Context, connCancel context.CancelFunc, connStart time.Time, lastAliveNanos *atomic.Int64) {
	defer func() {
		if rec := recover(); rec != nil {
			slog.Error("Recovered panic in signaling watchdog", "component", "agent", "panic", fmt.Sprint(rec))
			connCancel()
		}
	}()
	watchTicker := time.NewTicker(agentSignalPingTimeout)
	defer watchTicker.Stop()
	for {
		select {
		case <-connCtx.Done():
			return
		case <-watchTicker.C:
			idle := time.Since(connStart) - time.Duration(lastAliveNanos.Load())
			if idle > agentSignalReadTimeout {
				slog.Warn("Signaling connection read/keepalive timeout", "component", "agent", "timeout", agentSignalReadTimeout.String())
				connCancel()
				return
			}
		}
	}
}

func (a *Agent) registerSignalingConn(connCtx context.Context, conn *websocket.Conn, enqueue func(any) error, touchAlive func()) error {
	hctx, hcancel := context.WithTimeout(connCtx, 10*time.Second)
	_, chRaw, err := conn.Read(hctx)
	hcancel()
	if err != nil {
		return fmt.Errorf("read challenge: %w", err)
	}
	touchAlive()
	var ch signaling.ChallengeDTO
	if err := json.Unmarshal(chRaw, &ch); err != nil || ch.Type != signaling.TypeChallenge || ch.Nonce == "" {
		return errors.New("invalid signaling challenge")
	}

	sigBytes := ed25519.Sign(a.cfg.Identity.PrivateKey, signaling.RegisterSignPayload(a.cfg.NodeID, ch.Nonce))
	regMsg := map[string]any{
		"type":                 signaling.TypeRegister,
		"pk":                   a.cfg.Identity.PublicKeyBase64(),
		"sig":                  base64.RawURLEncoding.EncodeToString(sigBytes),
		"require_visitor_auth": a.RequiresVisitorAuth(),
		"force_rekey":          a.cfg.ForceRekey,
	}
	if a.cfg.CrossOriginIsolated {
		regMsg["cross_origin_isolated"] = true
	}
	if err := enqueue(regMsg); err != nil {
		return err
	}

	ackCtx, ackCancel := context.WithTimeout(connCtx, 10*time.Second)
	_, ackRaw, err := conn.Read(ackCtx)
	ackCancel()
	if err != nil {
		return fmt.Errorf("read register ack: %w", err)
	}
	touchAlive()
	var ack signaling.InboundEnvelope
	if err := json.Unmarshal(ackRaw, &ack); err != nil || ack.Type != signaling.TypeRegistered {
		code := sanitizeLogField(ack.Code)
		msg := sanitizeLogMessage(ack.Error, 120)
		hint := ""
		if code == "NODE_OWNERSHIP_CONFLICT" {
			hint = " (hint: restore the original -identity-key file, or pass -force-rekey if intentionally rotating keys and enabled on signal)"
		}
		return fmt.Errorf("registration rejected: %s (%s)%s", code, msg, hint)
	}
	return nil
}

func (a *Agent) dispatchSignalingMessage(raw []byte) {
	var env signaling.InboundEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return
	}
	switch env.Type {
	case signaling.TypePong:
	case signaling.TypeOffer:
		var offer signaling.OfferRelayDTO
		if json.Unmarshal(raw, &offer) == nil {
			// Synchronously stage handshaking session before spawning heavy WebRTC setup so
			// immediately following TypeCandidate frames never race and get dropped.
			if offerSDP, sess, ok := a.prepareOffer(offer); ok {
				go func(o signaling.OfferRelayDTO, sdp string, s *VisitorSession) {
					defer func() {
						if rec := recover(); rec != nil {
							slog.Error("Recovered panic in completeOffer", "component", "agent", "session", sanitizeLogField(o.SessionID), "panic", fmt.Sprint(rec))
							a.closeSession(s)
						}
					}()
					a.completeOffer(o, sdp, s)
				}(offer, offerSDP, sess)
			}
		}
	case signaling.TypeCandidate:
		var cand signaling.CandidateRelayDTO
		if json.Unmarshal(raw, &cand) == nil {
			a.HandleCandidate(cand)
		}
	case signaling.TypeError:
		slog.Warn("Signal error", "component", "agent", "code", sanitizeLogField(env.Code), "err", sanitizeLogMessage(env.Error, 120))
	}
}

func (a *Agent) runOneSignalingConn(ctx context.Context, dialURL, redactedURL string) (registeredAt time.Time, runErr error) {
	conn, err := a.dialSignalingWS(ctx, dialURL, redactedURL)
	if err != nil {
		return time.Time{}, err
	}
	defer func() {
		if ctx.Err() != nil {
			_ = conn.Close(websocket.StatusNormalClosure, "agent stopping")
		} else {
			_ = conn.CloseNow()
		}
	}()

	connCtx, connCancel := context.WithCancel(ctx)
	defer connCancel()
	sendCh := make(chan []byte, 1024)

	connStart := time.Now()
	var lastAliveNanos atomic.Int64
	touchAlive := func() {
		lastAliveNanos.Store(int64(time.Since(connStart)))
	}
	touchAlive()

	// Writer & RFC 6455 Ping keepalive goroutine + 60s monotonic liveness watchdog.
	go runSignalingWriter(connCtx, connCancel, conn, sendCh, touchAlive)
	go runSignalingWatchdog(connCtx, connCancel, connStart, &lastAliveNanos)

	enqueue := func(v any) error {
		raw, err := json.Marshal(v)
		if err != nil {
			return err
		}
		select {
		case <-connCtx.Done():
			return errors.New("agent: signaling connection closed")
		case sendCh <- raw:
			return nil
		default:
			return errors.New("agent: signaling outbound queue full")
		}
	}

	// Step 1: Read challenge & complete Pure Ed25519 ownership handshake.
	if err := a.registerSignalingConn(connCtx, conn, enqueue, touchAlive); err != nil {
		return time.Time{}, err
	}

	a.sigMu.Lock()
	a.sigSend = enqueue
	a.sigMu.Unlock()
	a.sigRegistered.Store(true)
	a.metrics.SignalingConnected.Store(1)
	registeredAt = time.Now()
	defer func() {
		a.sigRegistered.Store(false)
		a.metrics.SignalingConnected.Store(0)
		a.sigMu.Lock()
		a.sigSend = a.cfg.SendSignal
		a.sigMu.Unlock()
	}()

	slog.Info("Agent registered", "component", "agent", "node", a.cfg.NodeID, "pk", a.cfg.Identity.PKHash(), "signal", redactedURL)

	// Step 2: Steady-state read loop.
	for {
		_, raw, err := conn.Read(connCtx)
		if err != nil {
			return registeredAt, err
		}
		touchAlive()
		a.dispatchSignalingMessage(raw)
	}
}
