package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"webrtc-gateway/pkg/config"
	"webrtc-gateway/pkg/signaling"
	"webrtc-gateway/web"
)

const configGeneratorDocURL = "https://beingnoability.github.io/WebRTC-Gateway/guide/config-generator"

// Version is injected at build time via `-ldflags="-X main.Version=vX.Y.Z"`.
var Version = "dev"

type serverFileConfig struct {
	Addr                 string `yaml:"addr"`
	StaticDir            string `yaml:"static_dir"`
	TLSAuto              bool   `yaml:"tls_auto"`
	TLSCert              string `yaml:"tls_cert"`
	TLSKey               string `yaml:"tls_key"`
	SignalSecret         string `yaml:"signal_secret"`
	NodeSecretsFile      string `yaml:"node_secrets_file"`
	AllowForceRekey      *bool  `yaml:"allow_force_rekey"`
	AllowAnonymousAgents bool   `yaml:"allow_anonymous_agents"`
	BoundKeysFile        string `yaml:"bound_keys_file"`
	PortalOrigin         string `yaml:"portal_origin"`
	SandboxOrigin        string `yaml:"sandbox_origin"`
	DevMode              bool   `yaml:"dev"`
	AllowSameSiteSandbox bool   `yaml:"allow_same_site_sandbox"`
	AllowAllOrigins      bool   `yaml:"allow_all_origins"`
	MaxIPConns           *int   `yaml:"max_ip_conns"`
	MaxIPMessages        *int   `yaml:"max_ip_msgs"`
	TrustedProxies       string `yaml:"trusted_proxies"`
	ClientIPHeader       string `yaml:"client_ip_header"`
	MetricsAddr          string `yaml:"metrics_addr"`
}

var cliLogSanitizer = strings.NewReplacer("\r", " ", "\n", " ")

func hasTrailingPathSeparator(p string) bool {
	return p != "" && (strings.HasSuffix(p, "/") || strings.HasSuffix(p, string(os.PathSeparator)))
}

func formatCLIError(err error) string {
	s := cliLogSanitizer.Replace(err.Error())
	if len(s) > 0 && s[0] >= 'a' && s[0] <= 'z' {
		return string(s[0]-('a'-'A')) + s[1:]
	}
	return s
}

func main() {
	if err := runSignal(os.Args[1:]); err != nil {
		if hint := signalStartupHint(err); hint != "" {
			log.Printf("[Signal] Hint: %s", hint)
		}
		log.Fatalf("[Signal] %s", formatCLIError(err)) // #nosec G706 -- CR/LF stripped by cliLogSanitizer
	}
}

func signalStartupHint(err error) string {
	if err == nil {
		return ""
	}
	msg := err.Error()
	switch {
	case errors.Is(err, signaling.ErrPublicRequiresOrigins):
		return "For local loopback testing, pass '-addr 127.0.0.1:8888 -dev'. For public deployment, set '-portal-origin' and '-sandbox-origin' (config generator: " + configGeneratorDocURL + ")."
	case errors.Is(err, signaling.ErrSameSiteRequiresOpt):
		return "Use two distinct registrable domains for full cross-site isolation, or add '-allow-same-site-sandbox' (ALLOW_SAME_SITE_SANDBOX=true) for single-domain Tier 2 mode."
	case strings.Contains(msg, "SIGNAL_SECRET (or node_secrets_file) is required"):
		return "Set SIGNAL_SECRET (>=16 bytes) or SIGNAL_SECRET_FILE (e.g. 'openssl rand -hex 24'), or pass '-allow-anonymous-agents' for local testing only."
	case strings.Contains(msg, "SIGNAL_SECRET must be at least"):
		return "Use a random secret of at least 16 bytes (e.g. 'openssl rand -hex 24')."
	case strings.Contains(msg, "both -portal-origin and -sandbox-origin must be configured together"):
		return "Provide both '-portal-origin' and '-sandbox-origin' (e.g. 'https://portal.example.com' and 'https://*.sandbox.example.net'), or generate a complete config at " + configGeneratorDocURL + "."
	default:
		return ""
	}
}

func runSignal(args []string) error {
	fs := flag.NewFlagSet("signal", flag.ContinueOnError)
	vShort := fs.Bool("v", false, "Print version and exit")
	vLong := fs.Bool("version", false, "Print version and exit")
	checkFlag := fs.Bool("check", false, "Validate configuration, origins, and TLS setup, print resolved summary, and exit")
	cfgFlag := fs.String("config", "", "Explicit YAML/JSON config file path (also CONFIG_FILE; never auto-loaded from CWD)")
	addrFlag := fs.String("addr", "", "Listen address (default 127.0.0.1:8888; non-loopback requires explicit origins)")
	staticFlag := fs.String("static", "", "Optional external static directory (overrides embedded web assets)")
	tlsAutoFlag := fs.Bool("tls-auto", false, "Generate self-signed loopback/domain TLS certificate")
	tlsCertFlag := fs.String("tls-cert", "", "TLS certificate PEM path (hot-reloaded)")
	tlsKeyFlag := fs.String("tls-key", "", "TLS private key PEM path (hot-reloaded)")
	signalSecretFlag := fs.String("signal-secret", "", "Shared secret (>=16 bytes) for Agent HTTP Upgrade Bearer auth (prefer SIGNAL_SECRET_FILE or SIGNAL_SECRET)")
	nodeSecretsFlag := fs.String("node-secrets-file", "", "Optional YAML/JSON map of node_id -> per-node registration secret (>=16 bytes)")
	allowForceRekeyFlag := fs.Bool("allow-force-rekey", false, "Allow authenticated agents to rotate bound node keys via force_rekey (default false for shared secret)")
	allowAnonFlag := fs.Bool("allow-anonymous-agents", false, "[DEV/DANGER] Explicitly permit anonymous Agent registration without SIGNAL_SECRET")
	boundKeysFlag := fs.String("bound-keys-file", "", "Optional JSON file path to persist Ed25519 node bindings across restarts")
	portalOriginFlag := fs.String("portal-origin", "", "Explicit Portal origin (e.g. https://portal.example.com)")
	sandboxOriginFlag := fs.String("sandbox-origin", "", "Explicit Sandbox origin: wildcard https://*.sandbox.example.net (Tier 1) or fixed https://app.example.net (Tier 2 restricted)")
	devFlag := fs.Bool("dev", false, "Explicit local loopback dev mode (*.localhost; requires loopback -addr)")
	allowSameSiteFlag := fs.Bool("allow-same-site-sandbox", false, "Allow Tier 2 same-site wildcard sandbox with Origin-Agent-Cluster isolation")
	allowAllOriginsFlag := fs.Bool("allow-all-origins", false, "[DEV/DANGER] Disable WebSocket Origin CSWSH checks (allow all origins; dev/testing only)")
	maxIPConnsFlag := fs.Int("max-ip-conns", 0, "Max concurrent WebSocket connections per IP (default 64)")
	maxIPMsgsFlag := fs.Int("max-ip-msgs", 0, "Max signaling messages per IP per 10s (default 120)")
	trustedProxiesFlag := fs.String("trusted-proxies", "", "Comma-separated trusted proxy IPs/CIDRs (default loopback only)")
	clientIPHeaderFlag := fs.String("client-ip-header", "", "Optional single-value client IP header from trusted proxies (e.g. CF-Connecting-IP, Fastly-Client-IP, CloudFront-Viewer-Address, X-Real-IP)")
	metricsAddrFlag := fs.String("metrics-addr", "", "Optional Prometheus /metrics + /healthz listen address (prefer loopback)")
	healthFlag := fs.Bool("health", false, "Run health probe against /healthz and exit")
	healthURLFlag := fs.String("health-url", "", "Optional custom URL for -health")
	fs.Usage = func() {
		config.PrintGroupedFlagUsage(
			fs.Output(),
			fmt.Sprintf("Usage: %s [options]\nWebRTC Gateway Signaling Server (%s)", fs.Name(), Version),
			fs,
			signalFlagGroups(),
		)
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}

	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected positional arguments: %v (did you forget a leading '-' on a flag?)", fs.Args())
	}
	if *vShort || *vLong {
		fmt.Printf("webrtc-gateway-signal %s\n", Version)
		return nil
	}
	if *checkFlag && *healthFlag {
		return errors.New("-check and -health are mutually exclusive (Fail-Closed)")
	}

	explicit := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { explicit[f.Name] = true })
	if !*healthFlag && explicit["health-url"] {
		return errors.New("-health-url requires -health (Fail-Closed)")
	}

	var fileCfg serverFileConfig
	if cfgPath := config.ResolveExplicitConfigPath(*cfgFlag); cfgPath != "" {
		if err := config.LoadYAMLFile(cfgPath, &fileCfg); err != nil {
			return fmt.Errorf("failed to load config: %w", err)
		}
	}

	addr := config.ResolveString(*addrFlag, explicit["addr"], "ADDR", fileCfg.Addr, "127.0.0.1:8888")
	staticDir := config.ResolveString(*staticFlag, explicit["static"], "STATIC_DIR", fileCfg.StaticDir, "")
	tlsAuto, _, err := config.ResolveBool(*tlsAutoFlag, explicit["tls-auto"], "TLS_AUTO", nil, fileCfg.TLSAuto, false)
	if err != nil {
		return err
	}
	tlsCert := strings.TrimSpace(config.ResolveString(*tlsCertFlag, explicit["tls-cert"], "TLS_CERT", fileCfg.TLSCert, ""))
	tlsKey := strings.TrimSpace(config.ResolveString(*tlsKeyFlag, explicit["tls-key"], "TLS_KEY", fileCfg.TLSKey, ""))
	nodeSecretsFile := strings.TrimSpace(config.ResolveString(*nodeSecretsFlag, explicit["node-secrets-file"], "NODE_SECRETS_FILE", fileCfg.NodeSecretsFile, ""))
	allowForceRekey, allowForceRekeySet, err := config.ResolveBool(*allowForceRekeyFlag, explicit["allow-force-rekey"], "ALLOW_FORCE_REKEY", fileCfg.AllowForceRekey, false, false)
	if err != nil {
		return err
	}
	allowAnon, _, err := config.ResolveBool(*allowAnonFlag, explicit["allow-anonymous-agents"], "ALLOW_ANONYMOUS_AGENTS", nil, fileCfg.AllowAnonymousAgents, false)
	if err != nil {
		return err
	}
	boundKeysFile := strings.TrimSpace(config.ResolveString(*boundKeysFlag, explicit["bound-keys-file"], "BOUND_KEYS_FILE", fileCfg.BoundKeysFile, ""))
	portalOrigin := config.ResolveString(*portalOriginFlag, explicit["portal-origin"], "PORTAL_ORIGIN", fileCfg.PortalOrigin, "")
	sandboxOrigin := config.ResolveString(*sandboxOriginFlag, explicit["sandbox-origin"], "SANDBOX_ORIGIN", fileCfg.SandboxOrigin, "")
	devMode, _, err := config.ResolveBool(*devFlag, explicit["dev"], "DEV_MODE", nil, fileCfg.DevMode, false)
	if err != nil {
		return err
	}
	allowSameSite, _, err := config.ResolveBool(*allowSameSiteFlag, explicit["allow-same-site-sandbox"], "ALLOW_SAME_SITE_SANDBOX", nil, fileCfg.AllowSameSiteSandbox, false)
	if err != nil {
		return err
	}
	allowAllOrigins, _, err := config.ResolveBool(*allowAllOriginsFlag, explicit["allow-all-origins"], "ALLOW_ALL_ORIGINS", nil, fileCfg.AllowAllOrigins, false)
	if err != nil {
		return err
	}
	maxIPConns, err := config.ResolveIntPtr(*maxIPConnsFlag, explicit["max-ip-conns"], "MAX_IP_CONNS", fileCfg.MaxIPConns, signaling.DefaultMaxIPConns, 1, 10000)
	if err != nil {
		return err
	}
	maxIPMsgs, err := config.ResolveIntPtr(*maxIPMsgsFlag, explicit["max-ip-msgs"], "MAX_IP_MSGS", fileCfg.MaxIPMessages, signaling.DefaultMaxIPMessages, 1, 100000)
	if err != nil {
		return err
	}
	trustedProxies := config.ResolveString(*trustedProxiesFlag, explicit["trusted-proxies"], "TRUSTED_PROXIES", fileCfg.TrustedProxies, "")
	clientIPHeader := config.ResolveString(*clientIPHeaderFlag, explicit["client-ip-header"], "CLIENT_IP_HEADER", fileCfg.ClientIPHeader, "")
	metricsAddr := config.ResolveString(*metricsAddrFlag, explicit["metrics-addr"], "METRICS_ADDR", fileCfg.MetricsAddr, "")

	if *healthFlag {
		tlsOn := tlsAuto || (tlsCert != "" && tlsKey != "")
		resolvedHealthURL := config.ResolveString(*healthURLFlag, explicit["health-url"], "HEALTH_URL", "", "")
		if err := signaling.RunHealthCheck(addr, tlsOn, resolvedHealthURL); err != nil {
			return fmt.Errorf("health check failed: %w", err)
		}
		return nil
	}

	if hasTrailingPathSeparator(boundKeysFile) {
		return fmt.Errorf("invalid -bound-keys-file %q: must be a file path, not a directory", boundKeysFile)
	}
	if hasTrailingPathSeparator(nodeSecretsFile) {
		return fmt.Errorf("invalid -node-secrets-file %q: must be a file path, not a directory", nodeSecretsFile)
	}
	if hasTrailingPathSeparator(tlsCert) {
		return fmt.Errorf("invalid -tls-cert %q: must be a file path, not a directory", tlsCert)
	}
	if hasTrailingPathSeparator(tlsKey) {
		return fmt.Errorf("invalid -tls-key %q: must be a file path, not a directory", tlsKey)
	}
	if _, err := parseTCPListenPort(addr); err != nil {
		return fmt.Errorf("invalid -addr %q: %w", addr, err)
	}
	if metricsAddr != "" {
		if _, err := parseTCPListenPort(metricsAddr); err != nil {
			return fmt.Errorf("invalid -metrics-addr %q: %w", metricsAddr, err)
		}
		if listenAddrsConflict(addr, metricsAddr) {
			return fmt.Errorf("-addr (%q) and -metrics-addr (%q) listen on conflicting endpoints (Fail-Closed)", addr, metricsAddr)
		}
	}

	resolvedSecret, fromCLI, err := config.ResolveSecret(
		*signalSecretFlag, explicit["signal-secret"],
		"SIGNAL_SECRET", "SIGNAL_SECRET_FILE", fileCfg.SignalSecret,
	)
	if err != nil {
		return err
	}
	if fromCLI {
		log.Printf("[Signal] WARNING: -signal-secret passed via CLI args (visible in process list); prefer SIGNAL_SECRET_FILE or SIGNAL_SECRET env")
	}

	var nodeSecrets map[string]string
	if nodeSecretsFile != "" {
		if err := config.LoadYAMLFile(nodeSecretsFile, &nodeSecrets); err != nil {
			return fmt.Errorf("failed to load node-secrets-file: %w", err)
		}
		if len(nodeSecrets) == 0 {
			return fmt.Errorf("node-secrets-file %q is empty (Fail-Closed)", nodeSecretsFile)
		}
	}

	var allowForceRekeyPtr *bool
	if allowForceRekeySet {
		v := allowForceRekey
		allowForceRekeyPtr = &v
	}

	srv, err := signaling.NewSignalServer(signaling.ServerOptions{
		Addr:                 addr,
		StaticDir:            staticDir,
		StaticFS:             web.DistFS,
		TLSAuto:              tlsAuto,
		TLSCert:              tlsCert,
		TLSKey:               tlsKey,
		SignalSecret:         resolvedSecret,
		NodeSecrets:          nodeSecrets,
		AllowForceRekey:      allowForceRekeyPtr,
		AllowAnonymousAgents: allowAnon,
		BoundKeysFile:        boundKeysFile,
		PortalOrigin:         portalOrigin,
		SandboxOrigin:        sandboxOrigin,
		DevMode:              devMode,
		AllowSameSiteSandbox: allowSameSite,
		AllowAllOrigins:      allowAllOrigins,
		MaxIPConns:           maxIPConns,
		MaxIPMessages:        maxIPMsgs,
		TrustedProxies:       trustedProxies,
		ClientIPHeader:       clientIPHeader,
		Version:              Version,
		ReadOnly:             *checkFlag,
	})
	if err != nil {
		return fmt.Errorf("startup rejected: %w", err)
	}

	httpSrv, err := srv.NewHTTPServer()
	if err != nil {
		srv.Shutdown()
		return fmt.Errorf("TLS init failed: %w", err)
	}

	if *checkFlag {
		srv.PrintStartupSummary()
		srv.Shutdown()
		log.Printf("[Signal] Configuration check passed.")
		return nil
	}

	var metricsSrv *http.Server
	if metricsAddr != "" {
		if !signaling.IsLoopbackBindAddr(metricsAddr) {
			log.Printf("[Signal] WARNING: metrics-addr %q binds non-loopback; restrict access via firewall", metricsAddr)
		}
		metricsLn, err := net.Listen("tcp", metricsAddr)
		if err != nil {
			srv.Shutdown()
			return fmt.Errorf("metrics listener on %q failed: %w", metricsAddr, err)
		}
		mux := http.NewServeMux()
		mux.HandleFunc("/metrics", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				w.Header().Set("Allow", "GET, HEAD")
				http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
				return
			}
			w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
			if r.Method == http.MethodGet {
				_, _ = fmt.Fprint(w, srv.ExportMetrics())
			}
		})
		mux.HandleFunc("/healthz", srv.ServeHealthz)
		metricsSrv = &http.Server{
			Addr:              metricsAddr,
			Handler:           mux,
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       10 * time.Second,
			WriteTimeout:      10 * time.Second,
			IdleTimeout:       30 * time.Second,
			MaxHeaderBytes:    64 * 1024,
		}
		go func() {
			log.Printf("[Signal] Metrics listening on %s", metricsLn.Addr().String())
			if err := metricsSrv.Serve(metricsLn); err != nil && err != http.ErrServerClosed {
				log.Printf("[Signal] Metrics server error: %v", err)
			}
		}()
	}

	srv.PrintStartupSummary()

	errCh := make(chan error, 1)
	go func() {
		if httpSrv.TLSConfig != nil {
			errCh <- httpSrv.ListenAndServeTLS("", "")
		} else {
			errCh <- httpSrv.ListenAndServe()
		}
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	select {
	case sig := <-sigCh:
		log.Printf("[Signal] Received %v, draining listeners and WebSockets...", sig)
	case serveErr := <-errCh:
		if serveErr != nil && serveErr != http.ErrServerClosed {
			srv.Shutdown()
			if metricsSrv != nil {
				shutCtx, shutCancel := context.WithTimeout(context.Background(), 5*time.Second)
				_ = metricsSrv.Shutdown(shutCtx)
				shutCancel()
			}
			return fmt.Errorf("server error: %w", serveErr)
		}
	}

	// Stop accepting new HTTP/WS connections BEFORE draining active WebSockets so no new
	// upgrades slip in during shutdown.
	shutCtx, shutCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer shutCancel()
	_ = httpSrv.Shutdown(shutCtx)
	srv.Shutdown()
	if metricsSrv != nil {
		_ = metricsSrv.Shutdown(shutCtx)
	}
	return nil
}

func signalFlagGroups() []config.FlagGroup {
	return []config.FlagGroup{
		{
			Title: "Core Listener & TLS",
			Flags: []string{"addr", "static", "tls-auto", "tls-cert", "tls-key", "config"},
		},
		{
			Title: "Origins & Sandbox Isolation",
			Flags: []string{"portal-origin", "sandbox-origin", "allow-same-site-sandbox"},
		},
		{
			Title: "Agent Auth & Rate Limits",
			Flags: []string{"signal-secret", "node-secrets-file", "allow-force-rekey", "bound-keys-file", "max-ip-conns", "max-ip-msgs"},
		},
		{
			Title: "Reverse Proxy & Metrics",
			Flags: []string{"trusted-proxies", "client-ip-header", "metrics-addr"},
		},
		{
			Title: "One-Shot Commands / Dev Danger Flags",
			Flags: []string{"check", "health", "health-url", "v", "version", "dev", "allow-all-origins", "allow-anonymous-agents"},
		},
	}
}

// parseTCPListenPort validates a host:port listen address with a strict numeric TCP port (0..65535).
func parseTCPListenPort(raw string) (int, error) {
	_, portStr, err := net.SplitHostPort(strings.TrimSpace(raw))
	if err != nil {
		return 0, err
	}
	if portStr == "" {
		return 0, errors.New("empty port")
	}
	for i := 0; i < len(portStr); i++ {
		if portStr[i] < '0' || portStr[i] > '9' {
			return 0, fmt.Errorf("non-numeric port %q", portStr)
		}
	}
	pNum, err := strconv.Atoi(portStr)
	if err != nil || pNum < 0 || pNum > 65535 {
		return 0, fmt.Errorf("port %q out of range (0..65535)", portStr)
	}
	return pNum, nil
}

// listenAddrsConflict reports whether two TCP listen addresses would collide on the same port.
// Ephemeral port ":0" never collides; empty host / "::" binds dual-stack wildcard and collides
// with any host on the same port; "0.0.0.0" collides with IPv4/localhost endpoints on the same port.
func listenAddrsConflict(addrA, addrB string) bool {
	hA, _, errA := net.SplitHostPort(strings.TrimSpace(addrA))
	hB, _, errB := net.SplitHostPort(strings.TrimSpace(addrB))
	portA, pErrA := parseTCPListenPort(addrA)
	portB, pErrB := parseTCPListenPort(addrB)
	if errA != nil || errB != nil || pErrA != nil || pErrB != nil || portA == 0 || portB == 0 || portA != portB {
		return false
	}
	norm := func(h string) (kind string, ip netip.Addr) {
		lh := strings.ToLower(strings.TrimSpace(h))
		switch lh {
		case "", "::", "*":
			return "any", netip.Addr{}
		case "0.0.0.0":
			return "any4", netip.Addr{}
		case "localhost":
			return "localhost", netip.Addr{}
		}
		if parsed, err := netip.ParseAddr(lh); err == nil {
			parsed = parsed.WithZone("").Unmap()
			if parsed.IsUnspecified() {
				if parsed.Is4() {
					return "any4", netip.Addr{}
				}
				return "any", netip.Addr{}
			}
			return "ip", parsed
		}
		return "host:" + lh, netip.Addr{}
	}
	kA, ipA := norm(hA)
	kB, ipB := norm(hB)
	if kA == "any" || kB == "any" {
		return true
	}
	if kA == kB {
		if kA == "ip" {
			return ipA == ipB
		}
		return true
	}
	checkWildcard4 := func(k string, ip netip.Addr) bool {
		return k == "localhost" || (k == "ip" && ip.Is4())
	}
	if kA == "any4" && checkWildcard4(kB, ipB) {
		return true
	}
	if kB == "any4" && checkWildcard4(kA, ipA) {
		return true
	}
	if (kA == "localhost" && kB == "ip" && ipB.IsLoopback()) || (kB == "localhost" && kA == "ip" && ipA.IsLoopback()) {
		return true
	}
	return false
}
