package agent

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pion/ice/v4"
	"github.com/pion/webrtc/v4"

	"webrtc-gateway/pkg/config"
	"webrtc-gateway/pkg/mux"
	"webrtc-gateway/pkg/protocol"
	"webrtc-gateway/pkg/proxy"
	"webrtc-gateway/pkg/signaling"
)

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

// sanitizeLogMessage strips ASCII control chars while keeping printable spaces readable.
func sanitizeLogMessage(raw string, maxLen int) string {
	var b strings.Builder
	for i := 0; i < len(raw) && b.Len() < maxLen; i++ {
		c := raw[i]
		if c >= 0x20 && c < 0x7f {
			b.WriteByte(c)
		} else {
			b.WriteByte(' ')
		}
	}
	out := strings.TrimSpace(b.String())
	if out == "" {
		return "unknown"
	}
	return out
}

const (
	DefaultMaxGlobalStreams   = 512
	MaxConcurrentSessions     = 128
	MaxHandshakingSessions    = 32
	MaxHandshakingPerIP       = 4
	MaxOfferConcurrency       = 32
	UnauthSessionTimeout      = 10 * time.Second
	MaxStagedCandBytesSession = 32 * 1024
	MaxStagedCandBytesGlobal  = 1 * 1024 * 1024
	MaxStagedCandCountSession = 128
	DisconnectGraceTimeout    = 30 * time.Second
	capRevokePollInterval     = 1 * time.Second
	expiryFullSweepInterval   = 15 * time.Second
)

// Config configures the Intranet Agent.
type Config struct {
	NodeID              string
	SignalURL           string
	SignalSecret        string
	AllowInsecureSignal bool // Fail-Closed: required to send SignalSecret over non-loopback ws://
	ForceRekey          bool
	AccessSecret        string
	AllowPublic         bool // Fail-Closed: required if AccessSecret == ""
	Identity            *Identity
	StateFile           string // Optional explicit capability revocation persistence path
	HTTPProxy           *proxy.HTTPProxy
	WSProxy             *proxy.WSProxy
	ICEMDNS             bool // Default true: obfuscate local LAN/Docker/VPN IPs via mDNS
	STUNServers         []string
	TURNURL             string
	TURNUser            string
	TURNPass            string
	MaxGlobalStream     int
	PoolSize            int
	CrossOriginIsolated bool                // Opt-in: advertise COOP/COEP isolation preference to Portal
	ReadOnly            bool                // Dry-run (-check): strictly read-only state validation, zero disk writes/locks
	Version             string              // Optional build version for webrtc_agent_build_info metric
	Metrics             *Metrics            // Optional shared Metrics instance (allocated automatically if nil)
	SendSignal          func(msg any) error // Injectable signaling sender for tests
}

type SessionState int

const (
	StateHandshaking SessionState = iota
	StateAuthenticated
	StateClosed
)

// VisitorSession tracks one visitor's WebRTC PeerConnection, PoolMux, SPAKE2+ auth state,
// and capability scope.
//
// LOCK HIERARCHY INVARIANT: ALWAYS acquire `a.sessMu` BEFORE `sess.mu`, NEVER reverse!
type VisitorSession struct {
	mu              sync.Mutex
	signalSessionID string
	clientIP        string
	state           SessionState
	authDone        atomic.Bool // Fast atomic gate blocking pre-auth Pool & WS DC frames!
	role            string      // "owner", "capability", or "public"
	authAt          time.Time

	visitorFP         string
	agentFP           string
	visitorNonce      string
	agentNonce        string
	spakeSess         *SPAKE2PVerifierSession
	challengeReady    bool // True ONLY after DTLS cert FP verified and challenge state populated.
	authAttempt       bool
	authDispatched    atomic.Bool
	capInFlight       atomic.Int32
	capCloseScheduled atomic.Bool
	activeWS          atomic.Int32

	capScope  *proxy.CapabilityScope
	capJTI    string
	capExp    int64 // 0 = no expiry
	cookieKey string
	cookieJar *proxy.ProxyCookieJar

	pc          *webrtc.PeerConnection
	mux         *mux.Mux
	unauthTimer *time.Timer
	discTimer   *time.Timer

	offerInFlight bool
	stagedCands   []webrtc.ICECandidateInit
	stagedBytes   int64
	candCh        chan webrtc.ICECandidateInit
	candStop      chan struct{}
	candStopOnce  sync.Once
}

// Agent orchestrates signaling registration, WebRTC handshakes, SPAKE2+ / Ed25519 auth,
// and Pure Pipe HTTP/WS stream dispatching.
type Agent struct {
	cfg           Config
	webrtcAPI     *webrtc.API
	webrtcConfig  webrtc.Configuration
	spakeVerifier *SPAKE2PVerifierRecord
	globalMem     *mux.MemoryBudget
	cookieMgr     *proxy.SessionCookieManager
	authLimiter   *VisitorAuthLimiter
	capStore      *CapabilityStore
	metrics       *Metrics

	rootCtx       context.Context
	rootCancel    context.CancelFunc
	activeStreams atomic.Int64
	sigRegistered atomic.Bool
	stagedGlobal  atomic.Int64
	offerSem      chan struct{}

	sigMu   sync.RWMutex
	sigSend func(msg any) error

	// LOCK HIERARCHY: a.sessMu -> sess.mu (NEVER acquire a.sessMu while holding sess.mu!).
	sessMu   sync.Mutex
	sessions map[string]*VisitorSession // signalSessionID -> VisitorSession

	// Lock-free rate-limited operational error log gates (zero dynamic allocations).
	errLogOfferReject   agentLogGate
	errLogHandshakeFail agentLogGate
	errLogWSLimit       agentLogGate
}

const agentErrorLogInterval = 5 * time.Second

// Monotonic epoch immune to wall-clock NTP backward jumps (REVIEW_GUIDELINES §4.4).
var agentLogGateEpoch = time.Now()

type agentLogGate struct {
	lastMonoNano atomic.Int64
	suppressed   atomic.Int64
}

func (g *agentLogGate) allow() (bool, int64) {
	now := time.Since(agentLogGateEpoch).Nanoseconds() + 1
	for {
		prev := g.lastMonoNano.Load()
		if prev != 0 && now >= prev && now-prev < agentErrorLogInterval.Nanoseconds() {
			g.suppressed.Add(1)
			return false, 0
		}
		if g.lastMonoNano.CompareAndSwap(prev, now) {
			return true, g.suppressed.Swap(0)
		}
	}
}

func (s *VisitorSession) tryAcquireWSSlot() bool {
	for {
		cur := s.activeWS.Load()
		if cur >= protocol.DefaultMaxWSConns {
			return false
		}
		if s.activeWS.CompareAndSwap(cur, cur+1) {
			return true
		}
	}
}

func validateAgentConfig(cfg *Config) error {
	normNode, ok := signaling.NormalizeAndValidateNodeID(cfg.NodeID)
	if !ok {
		return fmt.Errorf("agent: invalid node_id %q", cfg.NodeID)
	}
	cfg.NodeID = normNode

	if cfg.AccessSecret == "" && !cfg.AllowPublic {
		return errors.New("agent: ACCESS_SECRET is required unless -allow-public is explicitly set (Fail-Closed)")
	}
	if cfg.AccessSecret != "" && cfg.AllowPublic {
		return errors.New("agent: ACCESS_SECRET and -allow-public are mutually exclusive (Fail-Closed)")
	}
	if cfg.ForceRekey && cfg.SignalSecret == "" {
		return errors.New("agent: -force-rekey requires SIGNAL_SECRET (Fail-Closed)")
	}
	if cfg.Identity == nil {
		return errors.New("agent: persistent Ed25519 Identity is required")
	}
	if cfg.HTTPProxy == nil {
		return errors.New("agent: HTTPProxy is required")
	}
	if pol := cfg.HTTPProxy.Policy(); pol != nil {
		pol.SetVirtualOrigin("http://" + cfg.NodeID + ".internal")
	}
	if cfg.MaxGlobalStream <= 0 {
		cfg.MaxGlobalStream = DefaultMaxGlobalStreams
	}
	if cfg.PoolSize <= 0 {
		cfg.PoolSize = protocol.DefaultPoolSize
	}
	if err := validateAgentSecrets(*cfg); err != nil {
		return err
	}
	return validateAgentSignalURL(*cfg)
}

func validateAgentSecrets(cfg Config) error {
	if cfg.SignalSecret != "" {
		if err := config.ValidateBearerSecret("SIGNAL_SECRET", cfg.SignalSecret, signaling.MinSignalSecretBytes); err != nil {
			return fmt.Errorf("agent: %w", err)
		}
	}
	if cfg.AccessSecret != "" {
		if err := config.ValidateSecret("ACCESS_SECRET", cfg.AccessSecret, 0); err != nil {
			return fmt.Errorf("agent: %w", err)
		}
	}
	if cfg.TURNPass != "" {
		if err := config.ValidateSecret("TURN_PASS", cfg.TURNPass, 0); err != nil {
			return fmt.Errorf("agent: %w", err)
		}
	}
	return nil
}

func validateAgentSignalURL(cfg Config) error {
	// Refuse sending SIGNAL_SECRET over plaintext non-loopback ws:// unless explicitly opted in.
	// Always validate trimmed SignalURL Fail-Closed (matching BuildAgentSignalURL).
	if strings.TrimSpace(cfg.SignalURL) == "" {
		return nil
	}
	builtURL, _, berr := BuildAgentSignalURL(cfg.SignalURL, cfg.NodeID)
	if berr != nil {
		return fmt.Errorf("agent: invalid signal URL: %w", berr)
	}
	if cfg.SignalSecret == "" || cfg.AllowInsecureSignal {
		return nil
	}
	u, uerr := url.Parse(builtURL)
	if uerr != nil {
		return fmt.Errorf("agent: invalid parsed signal URL: %w", uerr)
	}
	sch := strings.ToLower(u.Scheme)
	if (sch == "ws" || sch == "http") && !signaling.IsLoopbackBindAddr(u.Host) && !isLoopbackHost(u.Hostname()) {
		return fmt.Errorf("agent: refusing to send SIGNAL_SECRET over plaintext %s to non-loopback host %q (use wss:// or -allow-insecure-signal)", sch, u.Hostname())
	}
	return nil
}

func loadAgentCapabilityStore(cfg Config) (*CapabilityStore, error) {
	// Persistent capability revocation store (defaults to sibling of persistent Identity key).
	statePath := cfg.StateFile
	if statePath == "" && cfg.Identity.KeyPath != "" {
		statePath = cfg.Identity.KeyPath + ".state.json"
	}
	if cfg.ReadOnly {
		return NewCapabilityStoreWithFileReadOnly(statePath)
	}
	return NewCapabilityStoreWithFile(statePath)
}

func buildAgentWebRTC(cfg Config) (*webrtc.API, webrtc.Configuration) {
	se := webrtc.SettingEngine{}
	if cfg.ICEMDNS {
		se.SetICEMulticastDNSMode(ice.MulticastDNSModeQueryAndGather)
	} else {
		se.SetICEMulticastDNSMode(ice.MulticastDNSModeDisabled)
	}
	api := webrtc.NewAPI(webrtc.WithSettingEngine(se))

	var iceServers []webrtc.ICEServer
	if len(cfg.STUNServers) > 0 {
		iceServers = append(iceServers, webrtc.ICEServer{URLs: cfg.STUNServers})
	}
	if cfg.TURNURL != "" {
		iceServers = append(iceServers, webrtc.ICEServer{
			URLs:           []string{cfg.TURNURL},
			Username:       cfg.TURNUser,
			Credential:     cfg.TURNPass,
			CredentialType: webrtc.ICECredentialTypePassword,
		})
	}
	return api, webrtc.Configuration{ICEServers: iceServers}
}

func New(cfg Config) (*Agent, error) {
	if err := validateAgentConfig(&cfg); err != nil {
		return nil, err
	}

	// Precompute V7 SPAKE2+ verifier (w0, L=w1*G) salted with (nodeID, agentPKB64) ONCE at startup.
	var spakeRec *SPAKE2PVerifierRecord
	if cfg.AccessSecret != "" {
		rec, err := DeriveSPAKE2PVerifier(cfg.AccessSecret, cfg.NodeID, cfg.Identity.PublicKeyBase64())
		if err != nil {
			return nil, fmt.Errorf("agent: derive SPAKE2+ verifier: %w", err)
		}
		spakeRec = rec
		cfg.AccessSecret = "" // Wipe plaintext secret from memory after deriving verifier!
	}

	capStore, err := loadAgentCapabilityStore(cfg)
	if err != nil {
		return nil, fmt.Errorf("agent: load capability state: %w", err)
	}

	api, webrtcCfg := buildAgentWebRTC(cfg)

	metrics := cfg.Metrics
	if metrics == nil {
		metrics = &Metrics{}
	}
	if cfg.Version != "" {
		metrics.Version = cfg.Version
	}

	rootCtx, rootCancel := context.WithCancel(context.Background())
	a := &Agent{
		cfg:           cfg,
		webrtcAPI:     api,
		webrtcConfig:  webrtcCfg,
		spakeVerifier: spakeRec,
		globalMem:     mux.NewMemoryBudget(mux.DefaultGlobalMemoryBudget),
		cookieMgr:     proxy.NewSessionCookieManager(proxy.MaxCookieSessions),
		authLimiter:   NewVisitorAuthLimiter(),
		capStore:      capStore,
		metrics:       metrics,
		rootCtx:       rootCtx,
		rootCancel:    rootCancel,
		offerSem:      make(chan struct{}, MaxOfferConcurrency),
		sigSend:       cfg.SendSignal,
		sessions:      make(map[string]*VisitorSession),
	}
	if !cfg.ReadOnly {
		go a.expirySweepLoop()
	}
	return a, nil
}

func isLoopbackHost(host string) bool {
	h := strings.ToLower(strings.Trim(host, "[]"))
	// Match Go net/http httpproxy.useProxy() exact loopback bypass ("localhost" or loopback IP only;
	// never exempt *.localhost subdomains because HTTP_PROXY forwards them off-host, P1-3 / G1).
	if h == "localhost" {
		return true
	}
	if ip, err := netip.ParseAddr(h); err == nil && ip.IsLoopback() {
		return true
	}
	return false
}

func (a *Agent) Identity() *Identity         { return a.cfg.Identity }
func (a *Agent) Metrics() *Metrics           { return a.metrics }
func (a *Agent) GlobalMemUsed() int64        { return a.globalMem.Used() }
func (a *Agent) RequiresVisitorAuth() bool   { return a.spakeVerifier != nil }
func (a *Agent) IsSignalingRegistered() bool { return a.sigRegistered.Load() }

func (a *Agent) sendSignal(msg any) error {
	a.sigMu.RLock()
	fn := a.sigSend
	a.sigMu.RUnlock()
	if fn == nil {
		return errors.New("agent: signaling sender not attached")
	}
	return fn(msg)
}

func (a *Agent) sendSignalError(sessionID, code, msg string) {
	_ = a.sendSignal(signaling.ErrorDTO{
		Type:      signaling.TypeError,
		NodeID:    a.cfg.NodeID,
		SessionID: sessionID,
		Code:      code,
		Error:     msg,
	})
}

func (a *Agent) hasActiveCapabilitySession() bool {
	a.sessMu.Lock()
	defer a.sessMu.Unlock()
	for _, s := range a.sessions {
		s.mu.Lock()
		activeCap := s.state == StateAuthenticated && (s.capJTI != "" || s.capExp > 0)
		s.mu.Unlock()
		if activeCap {
			return true
		}
	}
	return false
}

func (a *Agent) sweepCapabilitySessions(now time.Time, fullSweep bool) {
	if !fullSweep && !a.hasActiveCapabilitySession() {
		return
	}
	// Reload external CLI changes OUTSIDE a.sessMu so no disk I/O or flock runs under session locks.
	a.capStore.MaybeReload()
	// Purge SessionCookieManager jars immediately for any JTIs newly revoked via external CLI
	// `-revoke-cap` (even if the capability session already disconnected and left an idle jar in RAM).
	for _, jti := range a.capStore.DrainPendingRevoked() {
		a.cookieMgr.DeleteByPrefix("cap:" + jti + ":")
	}
	nowUnix := now.Unix()
	var victims []*VisitorSession
	var revokedJTIs []string
	a.sessMu.Lock()
	for _, s := range a.sessions {
		s.mu.Lock()
		expired := s.state == StateAuthenticated && s.capExp > 0 && nowUnix >= s.capExp
		revoked := s.state == StateAuthenticated && s.capJTI != "" && a.capStore.IsRevoked(s.capJTI)
		if (expired || revoked) && !s.capCloseScheduled.Load() {
			victims = append(victims, s)
			if revoked {
				revokedJTIs = append(revokedJTIs, s.capJTI)
			}
		}
		s.mu.Unlock()
	}
	a.sessMu.Unlock()
	for _, jti := range revokedJTIs {
		a.cookieMgr.DeleteByPrefix("cap:" + jti + ":")
	}
	for _, s := range victims {
		a.closeSession(s)
	}
	if fullSweep {
		a.capStore.PruneExpired(now)
	}
}

// expirySweepLoop actively disconnects expired or revoked capability sessions and prunes stale records.
// When any capability session is active, it performs a lightweight 1s stat check so external CLI
// -revoke-cap updates converge within ~1s while keeping idle polling at 15s.
func (a *Agent) expirySweepLoop() {
	pollTicker := time.NewTicker(capRevokePollInterval)
	defer pollTicker.Stop()
	lastFullSweep := time.Now()
	for {
		select {
		case <-a.rootCtx.Done():
			return
		case now := <-pollTicker.C:
			fullSweep := now.Sub(lastFullSweep) >= expiryFullSweepInterval
			if fullSweep {
				lastFullSweep = now
			}
			a.sweepCapabilitySessions(now, fullSweep)
		}
	}
}

// Close shuts down the Agent and all active visitor PeerConnections cleanly.
func (a *Agent) Close() {
	a.rootCancel()
	a.sessMu.Lock()
	all := make([]*VisitorSession, 0, len(a.sessions))
	for _, s := range a.sessions {
		all = append(all, s)
	}
	a.sessions = make(map[string]*VisitorSession)
	a.sessMu.Unlock()

	// Notify active sessions via GOAWAY before tearing down SCTP/DTLS sockets so browsers
	// can begin silent reconnect immediately without waiting on ICE consent timeouts.
	sentGoAway := false
	for _, s := range all {
		s.mu.Lock()
		m := s.mux
		closed := s.state == StateClosed
		s.mu.Unlock()
		if !closed && m != nil {
			if m.SendGoAway(protocol.ErrCodeGoingAway) == nil {
				sentGoAway = true
			}
		}
	}
	if sentGoAway {
		time.Sleep(50 * time.Millisecond)
	}

	for _, s := range all {
		a.closeSession(s)
	}
}

func (a *Agent) closeSession(sess *VisitorSession) {
	a.sessMu.Lock()
	sess.mu.Lock()
	if sess.state == StateClosed {
		sess.mu.Unlock()
		a.sessMu.Unlock()
		return
	}
	wasAuth := sess.state == StateAuthenticated
	sess.state = StateClosed
	sess.authDone.Store(false)
	sigID := sess.signalSessionID
	clientIP := sess.clientIP
	role := sess.role
	authAt := sess.authAt
	capJTI := sess.capJTI
	cookieKey := sess.cookieKey
	if sess.unauthTimer != nil {
		sess.unauthTimer.Stop()
		sess.unauthTimer = nil
	}
	if sess.discTimer != nil {
		sess.discTimer.Stop()
		sess.discTimer = nil
	}
	if sess.stagedBytes > 0 {
		a.stagedGlobal.Add(-sess.stagedBytes)
		sess.stagedBytes = 0
		sess.stagedCands = nil
	}
	if sess.candStop != nil {
		sess.candStopOnce.Do(func() { close(sess.candStop) })
	}
	m := sess.mux
	pc := sess.pc
	sess.mux = nil
	sess.pc = nil
	sess.spakeSess = nil
	sess.mu.Unlock()

	if cur, ok := a.sessions[sigID]; ok && cur == sess {
		delete(a.sessions, sigID)
	}
	a.sessMu.Unlock()

	if wasAuth {
		a.metrics.ActiveSessions.Add(-1)
		var dur time.Duration
		if !authAt.IsZero() {
			dur = time.Since(authAt).Round(time.Millisecond)
		}
		if capJTI != "" {
			slog.Info("Visitor disconnected", // #nosec G706 -- fields sanitized to printable non-whitespace ASCII without CR/LF
				"component", "agent",
				"session", sanitizeLogField(sigID),
				"remote", sanitizeLogField(clientIP),
				"role", role,
				"jti", sanitizeLogField(capJTI),
				"duration", dur.String(),
			)
		} else {
			slog.Info("Visitor disconnected", // #nosec G706 -- fields sanitized to printable non-whitespace ASCII without CR/LF
				"component", "agent",
				"session", sanitizeLogField(sigID),
				"remote", sanitizeLogField(clientIP),
				"role", role,
				"duration", dur.String(),
			)
		}
	}
	if capJTI != "" {
		a.capStore.ReleaseConn(capJTI)
	}
	if cookieKey != "" {
		a.cookieMgr.Release(cookieKey)
	}
	if m != nil {
		m.Close()
	}
	if pc != nil {
		_ = pc.Close()
	}
}

func (a *Agent) disconnectCapabilitySessions(jti string) {
	var victims []*VisitorSession
	a.sessMu.Lock()
	for _, s := range a.sessions {
		s.mu.Lock()
		if s.capJTI == jti {
			victims = append(victims, s)
		}
		s.mu.Unlock()
	}
	a.sessMu.Unlock()

	for _, v := range victims {
		a.closeSession(v)
	}
}
