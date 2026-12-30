package signaling

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"math"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"webrtc-gateway/pkg/config"
)

func newSessionID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

const (
	agentHandshakeTimeout = 10 * time.Second
	staticRequestDeadline = 15 * time.Second
	maxHTTPHeaderBytes    = 64 * 1024
	maxSDPMidLen          = 16
	maxAnswerSigLen       = 128
	maxErrorCodeLen       = 64
	maxErrorMsgLen        = 256
	MinSignalSecretBytes  = 16 // 128-bit minimum entropy for machine secrets
)

// ServerOptions configures the authoritative Go SignalServer.
type ServerOptions struct {
	Addr                 string
	StaticDir            string
	StaticFS             fs.FS
	TLSAuto              bool
	TLSCert              string
	TLSKey               string
	SignalSecret         string
	NodeSecrets          map[string]string // Optional per-node secrets (prevents cross-node hijacking)
	AllowForceRekey      *bool             // Optional override; default false for shared secret, true for per-node secrets
	AllowAnonymousAgents bool              // Fail-Closed: required if SignalSecret == "" && len(NodeSecrets) == 0
	BoundKeysFile        string            // Optional JSON file persisting Ed25519 node bindings
	PortalOrigin         string            // Explicit Portal origin, e.g. https://gw.example.com
	SandboxOrigin        string            // Explicit Sandbox origin, e.g. https://*.sandbox.example.net (Tier 1) or https://app.example.net (Tier 2)
	DevMode              bool              // Explicit local loopback dev mode (*.localhost)
	AllowSameSiteSandbox bool              // Tier 2 opt-in when wildcard sandbox shares eTLD+1 with portal
	AllowAllOrigins      bool
	MaxIPConns           int
	MaxIPMessages        int
	TrustedProxies       string
	ClientIPHeader       string // Optional single-value header from trusted proxies
	Version              string
	ReadOnly             bool // Read-only preflight mode (-check): never create or mutate bound_keys_file
}

// SignalServer is the authoritative HTTP/WebSocket signaling broker and static Portal/Sandbox host.
type SignalServer struct {
	opts            ServerOptions
	Broker          *SignalBroker
	Limiter         *IPRateLimiter
	Policy          *DomainPolicy
	manifest        assetManifest
	assets          assetStore
	trustedProxies  []netip.Prefix
	clientIPHeader  string
	nodeSecrets     map[string]string
	allowForceRekey bool
	messagesTotal   atomic.Uint64
	agentRejections agentRejectionCounters
	rootCtx         context.Context
	rootCancel      context.CancelFunc
	wsStateMu       sync.Mutex
	wsClosing       bool
	wsWG            sync.WaitGroup

	// Lock-free rate-limited operational rejection log gates (zero dynamic allocations).
	errLogHost        signalLogGate
	errLogOrigin      signalLogGate
	errLogAgentAuth   signalLogGate
	errLogAgentLocked signalLogGate
}

const signalErrorLogInterval = 5 * time.Second

// Monotonic epoch immune to wall-clock NTP backward jumps (REVIEW_GUIDELINES §4.4).
var signalLogGateEpoch = time.Now()

type signalLogGate struct {
	lastMonoNano atomic.Int64
	suppressed   atomic.Int64
}

func (g *signalLogGate) allow() (bool, int64) {
	now := time.Since(signalLogGateEpoch).Nanoseconds() + 1
	for {
		prev := g.lastMonoNano.Load()
		if prev != 0 && now >= prev && now-prev < signalErrorLogInterval.Nanoseconds() {
			g.suppressed.Add(1)
			return false, 0
		}
		if g.lastMonoNano.CompareAndSwap(prev, now) {
			return true, g.suppressed.Swap(0)
		}
	}
}

// NewSignalServer validates all Fail-Closed invariants, pre-renders static assets, and builds a SignalServer.
func NewSignalServer(opts ServerOptions) (*SignalServer, error) {
	if strings.TrimSpace(opts.Addr) == "" {
		opts.Addr = "127.0.0.1:8888"
	}
	if (opts.TLSCert != "") != (opts.TLSKey != "") {
		return nil, errors.New("signaling: both -tls-cert and -tls-key must be provided together (Fail-Closed)")
	}
	if opts.TLSAuto && (opts.TLSCert != "" || opts.TLSKey != "") {
		return nil, errors.New("signaling: -tls-auto cannot be combined with -tls-cert/-tls-key (Fail-Closed)")
	}
	if opts.SignalSecret != "" {
		if err := config.ValidateBearerSecret("SIGNAL_SECRET", opts.SignalSecret, MinSignalSecretBytes); err != nil {
			return nil, fmt.Errorf("signaling: %w", err)
		}
	}
	normNodeSecrets := make(map[string]string, len(opts.NodeSecrets))
	for k, v := range opts.NodeSecrets {
		nk, ok := NormalizeAndValidateNodeID(k)
		if !ok || strings.TrimSpace(v) == "" {
			return nil, fmt.Errorf("signaling: invalid node_secrets entry for %q", k)
		}
		if err := config.ValidateBearerSecret(fmt.Sprintf("node_secrets entry for %q", nk), v, MinSignalSecretBytes); err != nil {
			return nil, fmt.Errorf("signaling: %w", err)
		}
		if _, dup := normNodeSecrets[nk]; dup {
			return nil, fmt.Errorf("signaling: duplicate normalized node_secrets entry for %q (Fail-Closed)", nk)
		}
		normNodeSecrets[nk] = v
	}
	if opts.SignalSecret == "" && len(normNodeSecrets) == 0 && !opts.AllowAnonymousAgents {
		return nil, errors.New("signaling: SIGNAL_SECRET (or node_secrets_file) is required unless -allow-anonymous-agents is explicitly enabled (Fail-Closed)")
	}
	if opts.AllowAnonymousAgents && (opts.SignalSecret != "" || len(normNodeSecrets) > 0) {
		return nil, errors.New("signaling: -allow-anonymous-agents cannot be combined with SIGNAL_SECRET or -node-secrets-file (Fail-Closed)")
	}
	if opts.AllowAnonymousAgents && opts.AllowForceRekey != nil && *opts.AllowForceRekey {
		return nil, errors.New("signaling: -allow-anonymous-agents cannot be combined with -allow-force-rekey (Fail-Closed)")
	}
	trusted, err := ParseTrustedProxies(opts.TrustedProxies)
	if err != nil {
		return nil, fmt.Errorf("signaling: %w", err)
	}
	clientIPHeader, err := NormalizeClientIPHeader(opts.ClientIPHeader)
	if err != nil {
		return nil, fmt.Errorf("signaling: %w", err)
	}
	tlsEnabled := opts.TLSAuto || (opts.TLSCert != "" && opts.TLSKey != "")
	policy, err := NewDomainPolicy(
		opts.Addr,
		opts.PortalOrigin,
		opts.SandboxOrigin,
		opts.DevMode,
		tlsEnabled,
		opts.AllowSameSiteSandbox,
		opts.AllowAllOrigins,
	)
	if err != nil {
		return nil, err
	}

	broker, err := newSignalBroker(opts.BoundKeysFile, opts.ReadOnly)
	if err != nil {
		return nil, fmt.Errorf("signaling: load bound keys: %w", err)
	}

	allowRekey := len(normNodeSecrets) > 0 && opts.SignalSecret == ""
	if opts.AllowForceRekey != nil {
		allowRekey = *opts.AllowForceRekey
	}

	rootCtx, rootCancel := context.WithCancel(context.Background())
	srv := &SignalServer{
		opts:            opts,
		Broker:          broker,
		Limiter:         NewIPRateLimiter(opts.MaxIPConns, opts.MaxIPMessages),
		Policy:          policy,
		manifest:        defaultAssetManifest(),
		trustedProxies:  trusted,
		clientIPHeader:  clientIPHeader,
		nodeSecrets:     normNodeSecrets,
		allowForceRekey: allowRekey,
		rootCtx:         rootCtx,
		rootCancel:      rootCancel,
	}
	if err := srv.loadAndPreRenderAssets(); err != nil {
		rootCancel()
		broker.CloseAll()
		return nil, err
	}
	return srv, nil
}

// Handler returns the root HTTP handler (usable directly with httptest.NewServer).
func (s *SignalServer) Handler() http.Handler {
	return http.HandlerFunc(s.serveHTTP)
}

type healthzResponse struct {
	Status  string `json:"status"`
	Version string `json:"version"`
}

// ServeHealthz serves the JSON /healthz endpoint (GET/HEAD only) for both the main listener
// and the optional -metrics-addr observability listener.
func (s *SignalServer) ServeHealthz(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		ver := s.opts.Version
		if ver == "" {
			ver = "dev"
		}
		if err := json.NewEncoder(w).Encode(healthzResponse{Status: "ok", Version: ver}); err != nil {
			slog.Debug("Write /healthz response failed", "component", "signal", "err", err)
		}
	}
}

// tryEnterWS atomically admits a WebSocket upgrade into wsWG strictly BEFORE websocket.Accept
// (http.Hijacker) runs, preventing a race with Shutdown()'s wsWG.Wait() (A2-04).
func (s *SignalServer) tryEnterWS() bool {
	s.wsStateMu.Lock()
	defer s.wsStateMu.Unlock()
	if s.wsClosing || s.rootCtx.Err() != nil {
		return false
	}
	s.wsWG.Add(1)
	return true
}

// Shutdown closes active sessions cleanly (1001 GoingAway + single bound-key flush),
// then cancels rootCtx and waits boundedly for active WS handlers to exit their defers.
func (s *SignalServer) Shutdown() {
	s.wsStateMu.Lock()
	s.wsClosing = true
	s.wsStateMu.Unlock()

	s.Broker.CloseAll()
	s.rootCancel()

	done := make(chan struct{})
	go func() {
		s.wsWG.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
	}
}

func isValidSDPMLineIndex(idx *int) bool {
	if idx == nil {
		return true
	}
	return *idx >= 0 && *idx <= math.MaxUint16
}

func applyStaticDeadlines(w http.ResponseWriter, r *http.Request) {
	rc := http.NewResponseController(w)
	deadline := time.Now().Add(staticRequestDeadline)
	_ = rc.SetReadDeadline(deadline)
	_ = rc.SetWriteDeadline(deadline)
	// Prevent net/http finishRequest() from blocking indefinitely draining an unexpected body.
	// RFC 9113 §8.2.2 forbids Connection-specific headers on HTTP/2 responses.
	if r.ProtoMajor == 1 && (r.ContentLength > 0 || len(r.TransferEncoding) > 0) {
		w.Header().Set("Connection", "close")
	}
}

func clearStaticDeadlines(w http.ResponseWriter) {
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Time{})
	_ = rc.SetWriteDeadline(time.Time{})
}

func headerContainsToken(h http.Header, key, want string) bool {
	for _, val := range h.Values(key) {
		for _, part := range strings.Split(val, ",") {
			if strings.EqualFold(strings.TrimSpace(part), want) {
				return true
			}
		}
	}
	return false
}

func isValidWSUpgradeRequest(r *http.Request) bool {
	if !r.ProtoAtLeast(1, 1) {
		return false
	}
	if !headerContainsToken(r.Header, "Connection", "upgrade") {
		return false
	}
	if !headerContainsToken(r.Header, "Upgrade", "websocket") {
		return false
	}
	if r.Header.Get("Sec-WebSocket-Version") != "13" {
		return false
	}
	keys := r.Header.Values("Sec-WebSocket-Key")
	return len(keys) == 1 && strings.TrimSpace(keys[0]) != ""
}

func (s *SignalServer) serveHTTP(w http.ResponseWriter, r *http.Request) {
	// Apply bounded read/write deadlines by default for ALL requests (cleared only right
	// before a validated RFC 6455 WebSocket upgrade) so failed upgrades or slow body drains
	// can never stall goroutines or file descriptors indefinitely.
	applyStaticDeadlines(w, r)

	// Step 1: Single-pass canonicalization on r.URL.EscapedPath().
	canonPath, err := CanonicalizeHTTPPath(r.URL.EscapedPath())
	if err != nil {
		http.Error(w, "Bad Request: invalid path", http.StatusBadRequest)
		return
	}

	// Step 2: Health check (GET/HEAD only).
	if canonPath == "/healthz" {
		s.ServeHealthz(w, r)
		return
	}

	// Step 3: Strict Host allowlist (blocks DNS rebinding, direct IP bypass, sibling subdomain bypass).
	hostClass := s.Policy.ClassifyHost(r.Host)
	if hostClass == HostRejected {
		if ok, sup := s.errLogHost.allow(); ok {
			ip := ExtractClientIP(r, s.trustedProxies, s.clientIPHeader)
			slog.Warn("Rejected 421 Misdirected Request (check reverse proxy Host forwarding and -portal-origin/-sandbox-origin)",
				"component", "signal", "host", sanitizeLogField(r.Host), "ip", sanitizeLogField(ip), "suppressed", sup)
		}
		http.Error(w, "Misdirected Request: unauthorized Host header", http.StatusMisdirectedRequest)
		return
	}

	// Common security headers.
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if s.Policy.IsSameSite {
		w.Header().Set("Origin-Agent-Cluster", "?1")
	}
	if s.Policy.IsHTTPS() && !s.Policy.LocalDevMode {
		w.Header().Set("Strict-Transport-Security", "max-age=31536000")
	}

	// Step 4: Split WebSocket endpoints (/ws/agent/{node} & /ws/client/{node}).
	if strings.HasPrefix(canonPath, "/ws/") {
		if hostClass != HostPortal {
			http.Error(w, "Forbidden: signaling WebSocket disabled on sandbox host", http.StatusForbidden)
			return
		}
		s.handleWSRoute(w, r, canonPath)
		return
	}

	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}

	// Step 5: Strict Portal vs Sandbox static asset air-gap.
	switch hostClass {
	case HostPortal:
		s.servePortalAsset(w, r, canonPath)
	case HostSandbox:
		s.serveSandboxAsset(w, r, canonPath)
	case HostRejected:
		http.Error(w, "Misdirected Request: unauthorized Host header", http.StatusMisdirectedRequest)
	}
}

func (s *SignalServer) handleWSRoute(w http.ResponseWriter, r *http.Request, canonPath string) {
	rest := strings.TrimPrefix(canonPath, "/ws/")
	parts := strings.Split(rest, "/")
	if len(parts) != 2 {
		http.Error(w, "Not Found", http.StatusNotFound)
		return
	}
	kind := parts[0]
	if kind != "agent" && kind != "client" {
		http.Error(w, "Not Found", http.StatusNotFound)
		return
	}
	nodeID, ok := NormalizeAndValidateNodeID(parts[1])
	if !ok {
		if kind == "agent" {
			s.agentRejections.invalidNode.Add(1)
		}
		http.Error(w, "Bad Request: invalid node_id", http.StatusBadRequest)
		return
	}

	// Validate Origin, method, absence of body, and RFC 6455 Upgrade headers BEFORE
	// burning AllowUpgrade or auth lockout quotas so cross-origin no-cors fetch floods
	// cannot exhaust a victim's NAT rate limit.
	if !s.Policy.CheckWSOrigin(r) {
		if ok, sup := s.errLogOrigin.allow(); ok {
			ip := ExtractClientIP(r, s.trustedProxies, s.clientIPHeader)
			slog.Warn("Rejected 403 WS Origin (verify -portal-origin matches browser Origin)",
				"component", "signal", "origin", sanitizeLogField(r.Header.Get("Origin")), "host", sanitizeLogField(r.Host), "ip", sanitizeLogField(ip), "suppressed", sup)
		}
		if kind == "agent" {
			s.agentRejections.authFailed.Add(1)
		}
		http.Error(w, "Forbidden: origin rejected", http.StatusForbidden)
		return
	}
	if r.Method != http.MethodGet {
		if kind == "agent" {
			s.agentRejections.protocolError.Add(1)
		}
		w.Header().Set("Allow", "GET")
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	if r.ContentLength > 0 || len(r.TransferEncoding) > 0 {
		if kind == "agent" {
			s.agentRejections.protocolError.Add(1)
		}
		http.Error(w, "Bad Request: WebSocket upgrade must not carry a body", http.StatusBadRequest)
		return
	}
	if !isValidWSUpgradeRequest(r) {
		if kind == "agent" {
			s.agentRejections.protocolError.Add(1)
		}
		// RFC 9113 §8.2.2 forbids connection-specific Connection/Upgrade headers in HTTP/2 frames.
		if r.ProtoMajor == 1 {
			w.Header().Set("Connection", "Upgrade")
			w.Header().Set("Upgrade", "websocket")
		}
		http.Error(w, "Upgrade Required: valid WebSocket upgrade required", http.StatusUpgradeRequired)
		return
	}

	clientIP := ExtractClientIP(r, s.trustedProxies, s.clientIPHeader)
	if kind == "agent" {
		s.handleAgentWS(w, r, nodeID, clientIP)
		return
	}
	if !s.Limiter.AllowUpgrade(clientIP) {
		http.Error(w, "Too Many Requests", http.StatusTooManyRequests)
		return
	}
	s.handleClientWS(w, r, nodeID, clientIP)
}

// NewHTTPServer creates the hardened HTTP/HTTPS server for graceful shutdown.
func (s *SignalServer) NewHTTPServer() (*http.Server, error) {
	srv := &http.Server{
		Addr:              s.opts.Addr,
		Handler:           s.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    maxHTTPHeaderBytes,
	}

	aeadCipherSuites := []uint16{
		tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
		tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
		tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
		tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
		tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
		tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
	}

	if s.opts.TLSCert != "" && s.opts.TLSKey != "" {
		var expectedHosts []string
		if !s.Policy.LocalDevMode {
			if s.Policy.PortalHost != "" {
				expectedHosts = append(expectedHosts, s.Policy.PortalHost)
			}
			if s.Policy.SandboxHost != "" {
				if s.Policy.Mode == SandboxModeWildcard {
					expectedHosts = append(expectedHosts, "sbx-probe."+s.Policy.SandboxHost)
				} else {
					expectedHosts = append(expectedHosts, s.Policy.SandboxHost)
				}
			}
		}
		prov, err := NewReloadingCertProvider(s.opts.TLSCert, s.opts.TLSKey, expectedHosts...)
		if err != nil {
			return nil, err
		}
		srv.TLSConfig = &tls.Config{
			MinVersion:     tls.VersionTLS12,
			CipherSuites:   aeadCipherSuites,
			GetCertificate: prov.GetCertificate,
		}
	} else if s.opts.TLSAuto {
		var extraDNS []string
		if s.Policy.PortalHost != "" {
			extraDNS = append(extraDNS, s.Policy.PortalHost)
		}
		if s.Policy.SandboxHost != "" {
			extraDNS = append(extraDNS, s.Policy.SandboxHost)
			if s.Policy.Mode == SandboxModeWildcard {
				extraDNS = append(extraDNS, "*."+s.Policy.SandboxHost)
			}
		}
		cert, err := GenerateSelfSignedCert(extraDNS...)
		if err != nil {
			return nil, err
		}
		srv.TLSConfig = &tls.Config{
			MinVersion:   tls.VersionTLS12,
			CipherSuites: aeadCipherSuites,
			Certificates: []tls.Certificate{cert},
		}
	}
	return srv, nil
}

// RunHealthCheck probes /healthz locally (IPv4 & IPv6 :: safe, bypassing HTTP_PROXY) or a custom URL.
func RunHealthCheck(addr string, tlsEnabled bool, customURL string) (retErr error) {
	targetURL := strings.TrimSpace(customURL)
	isLocal := false
	if targetURL == "" {
		isLocal = true
		scheme := "http"
		if tlsEnabled {
			scheme = "https"
		}
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			host = "127.0.0.1"
			port = "8888"
		}
		switch host {
		case "", "0.0.0.0":
			host = "127.0.0.1"
		case "::":
			host = "::1"
		}
		targetURL = fmt.Sprintf("%s://%s/healthz", scheme, net.JoinHostPort(host, port))
	} else {
		if _, err := url.Parse(targetURL); err != nil {
			return err
		}
	}

	tr := &http.Transport{
		Proxy: nil,
		TLSClientConfig: &tls.Config{
			MinVersion:         tls.VersionTLS12,
			InsecureSkipVerify: isLocal && tlsEnabled, // #nosec G402 -- loopback-only healthcheck against local self-signed TLS
		},
	}
	client := &http.Client{
		Timeout:   5 * time.Second,
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	reqCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, targetURL, nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer func() {
		if cerr := resp.Body.Close(); cerr != nil && retErr == nil {
			retErr = fmt.Errorf("close health check response: %w", cerr)
		}
	}()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("health check returned HTTP %d", resp.StatusCode)
	}
	rawBody, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if err != nil {
		return fmt.Errorf("read health check response: %w", err)
	}
	var payload struct {
		Status string `json:"status"`
	}
	if err := json.Unmarshal(rawBody, &payload); err != nil || payload.Status != "ok" {
		return fmt.Errorf("unexpected health check payload (expected JSON status=\"ok\")")
	}
	return nil
}

// PrintStartupSummary logs clean operational diagnostics.
func (s *SignalServer) PrintStartupSummary() {
	mode := "tier1-cross-site-wildcard"
	switch {
	case s.Policy.LocalDevMode:
		mode = "local-dev (*.localhost)"
	case s.Policy.Mode == SandboxModeFixed:
		mode = "tier2-restricted-fixed-sandbox"
	case s.Policy.IsSameSite:
		mode = "tier2-same-site-wildcard (Origin-Agent-Cluster)"
	}
	var authMode string
	switch {
	case len(s.nodeSecrets) > 0 && s.opts.SignalSecret != "":
		authMode = fmt.Sprintf("PER-NODE SECRETS (%d nodes) + SIGNAL_SECRET fallback", len(s.nodeSecrets))
	case len(s.nodeSecrets) > 0:
		authMode = fmt.Sprintf("PER-NODE SECRETS (%d nodes)", len(s.nodeSecrets))
	case s.opts.SignalSecret != "":
		authMode = "SIGNAL_SECRET (Upgrade Bearer)"
	default:
		authMode = "ANONYMOUS (-allow-anonymous-agents)"
	}
	ipHeaderMode := "xff-only"
	if s.clientIPHeader != "" {
		ipHeaderMode = s.clientIPHeader
	}
	slog.Info("Signal server configured",
		"component", "signal",
		"version", s.opts.Version,
		"addr", s.opts.Addr,
		"sandbox_mode", mode,
		"agent_auth", authMode,
		"max_ip_conns", s.opts.MaxIPConns,
		"max_ip_msgs", s.opts.MaxIPMessages,
		"client_ip_header", ipHeaderMode,
	)
	if s.opts.AllowAnonymousAgents && !IsLoopbackBindAddr(s.opts.Addr) {
		slog.Warn("-allow-anonymous-agents is enabled on non-loopback address; any reachable host may register unbound nodes (configure SIGNAL_SECRET or -node-secrets-file for production)",
			"component", "signal", "addr", s.opts.Addr)
	}
	if s.opts.AllowAllOrigins && !IsLoopbackBindAddr(s.opts.Addr) {
		slog.Warn("-allow-all-origins is enabled on non-loopback address; cross-site WebSocket hijacking (CSWSH) Origin validation is disabled (dev/testing only)",
			"component", "signal", "addr", s.opts.Addr)
	}
}
