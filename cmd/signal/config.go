package main

import (
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"

	"webrtc-gateway/pkg/config"
	"webrtc-gateway/pkg/signaling"
)

const configGeneratorDocURL = "https://beingnoability.github.io/WebRTC-Gateway/guide/config-generator"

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
	ReadyFile            string `yaml:"ready_file"`
	LogLevel             string `yaml:"log_level"`
	LogFormat            string `yaml:"log_format"`
}

type signalConfig struct {
	showHelp    bool
	showVersion bool

	checkFlag  bool
	healthFlag bool
	healthURL  string

	addr               string
	staticDir          string
	tlsAuto            bool
	tlsCert            string
	tlsKey             string
	signalSecretRaw    string
	nodeSecretsFile    string
	allowForceRekey    bool
	allowForceRekeySet bool
	allowAnon          bool
	boundKeysFile      string
	portalOrigin       string
	sandboxOrigin      string
	devMode            bool
	allowSameSite      bool
	allowAllOrigins    bool
	maxIPConns         int
	maxIPMsgs          int
	trustedProxies     string
	clientIPHeader     string
	metricsAddr        string
	readyFile          string
	exitOnStdinEOF     bool
	logLevel           slog.Level
	logFormat          string

	explicit map[string]bool
	fileCfg  serverFileConfig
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

type rawSignalFlags struct {
	vShort          *bool
	vLong           *bool
	check           *bool
	cfgPath         *string
	addr            *string
	staticDir       *string
	tlsAuto         *bool
	tlsCert         *string
	tlsKey          *string
	signalSecret    *string
	nodeSecretsFile *string
	allowForceRekey *bool
	allowAnon       *bool
	boundKeysFile   *string
	portalOrigin    *string
	sandboxOrigin   *string
	dev             *bool
	allowSameSite   *bool
	allowAllOrigins *bool
	maxIPConns      *int
	maxIPMsgs       *int
	trustedProxies  *string
	clientIPHeader  *string
	metricsAddr     *string
	readyFile       *string
	exitOnStdinEOF  *bool
	logLevel        *string
	logFormat       *string
	health          *bool
	healthURL       *string
}

func registerSignalFlags(fs *flag.FlagSet) *rawSignalFlags {
	return &rawSignalFlags{
		vShort:          fs.Bool("v", false, "Print version and exit"),
		vLong:           fs.Bool("version", false, "Print version and exit"),
		check:           fs.Bool("check", false, "Validate configuration, origins, and TLS setup, print resolved summary, and exit"),
		cfgPath:         fs.String("config", "", "Explicit YAML/JSON config file path (also CONFIG_FILE; never auto-loaded from CWD)"),
		addr:            fs.String("addr", "", "Listen address (default 127.0.0.1:8888; non-loopback requires explicit origins)"),
		staticDir:       fs.String("static", "", "Optional external static directory (overrides embedded web assets)"),
		tlsAuto:         fs.Bool("tls-auto", false, "Generate self-signed loopback/domain TLS certificate"),
		tlsCert:         fs.String("tls-cert", "", "TLS certificate PEM path (hot-reloaded)"),
		tlsKey:          fs.String("tls-key", "", "TLS private key PEM path (hot-reloaded)"),
		signalSecret:    fs.String("signal-secret", "", "Shared secret (>=16 bytes) for Agent HTTP Upgrade Bearer auth (prefer SIGNAL_SECRET_FILE or SIGNAL_SECRET)"),
		nodeSecretsFile: fs.String("node-secrets-file", "", "Optional YAML/JSON map of node_id -> per-node registration secret (>=16 bytes)"),
		allowForceRekey: fs.Bool("allow-force-rekey", false, "Allow authenticated agents to rotate bound node keys via force_rekey (default false for shared secret)"),
		allowAnon:       fs.Bool("allow-anonymous-agents", false, "[DEV/DANGER] Explicitly permit anonymous Agent registration without SIGNAL_SECRET"),
		boundKeysFile:   fs.String("bound-keys-file", "", "Optional JSON file path to persist Ed25519 node bindings across restarts"),
		portalOrigin:    fs.String("portal-origin", "", "Explicit Portal origin (e.g. https://portal.example.com)"),
		sandboxOrigin:   fs.String("sandbox-origin", "", "Explicit Sandbox origin: wildcard https://*.sandbox.example.net (Tier 1) or fixed https://app.example.net (Tier 2 restricted)"),
		dev:             fs.Bool("dev", false, "Explicit local loopback dev mode (*.localhost; requires loopback -addr)"),
		allowSameSite:   fs.Bool("allow-same-site-sandbox", false, "Allow Tier 2 same-site wildcard sandbox with Origin-Agent-Cluster isolation"),
		allowAllOrigins: fs.Bool("allow-all-origins", false, "[DEV/DANGER] Disable WebSocket Origin CSWSH checks (allow all origins; dev/testing only)"),
		maxIPConns:      fs.Int("max-ip-conns", 0, "Max concurrent WebSocket connections per IP (default 64)"),
		maxIPMsgs:       fs.Int("max-ip-msgs", 0, "Max signaling messages per IP per 10s (default 120)"),
		trustedProxies:  fs.String("trusted-proxies", "", "Comma-separated trusted proxy IPs/CIDRs (default loopback only)"),
		clientIPHeader:  fs.String("client-ip-header", "", "Optional single-value client IP header from trusted proxies (e.g. CF-Connecting-IP, Fastly-Client-IP, CloudFront-Viewer-Address, X-Real-IP)"),
		metricsAddr:     fs.String("metrics-addr", "", "Optional Prometheus /metrics + /healthz listen address (prefer loopback)"),
		readyFile:       fs.String("ready-file", "", "Optional path to write compact 0600 JSON readiness payload after binding listeners (removed on graceful exit)"),
		exitOnStdinEOF:  fs.Bool("exit-on-stdin-eof", false, "Exit cleanly (code 0) when stdin reaches EOF (for supervisor/GUI integration; CLI-only)"),
		logLevel:        fs.String("log-level", "", "Log level: debug, info, warn, or error (default info)"),
		logFormat:       fs.String("log-format", "", "Log format: text or json (default text)"),
		health:          fs.Bool("health", false, "Run health probe against /healthz and exit"),
		healthURL:       fs.String("health-url", "", "Optional custom URL for -health"),
	}
}

func validateSignalFlagCombinations(raw *rawSignalFlags, explicit map[string]bool) error {
	if *raw.check && *raw.health {
		return errors.New("-check and -health are mutually exclusive (Fail-Closed)")
	}
	if !*raw.health && explicit["health-url"] {
		return errors.New("-health-url requires -health (Fail-Closed)")
	}
	if (*raw.check || *raw.health) && explicit["ready-file"] {
		return errors.New("-ready-file cannot be used with -check or -health (Fail-Closed)")
	}
	if (*raw.check || *raw.health) && explicit["exit-on-stdin-eof"] {
		return errors.New("-exit-on-stdin-eof cannot be used with -check or -health (Fail-Closed)")
	}
	return nil
}

func resolveSignalConfig(raw *rawSignalFlags, explicit map[string]bool) (*signalConfig, error) {
	var fileCfg serverFileConfig
	if cfgPath := config.ResolveExplicitConfigPath(*raw.cfgPath); cfgPath != "" {
		if err := config.LoadYAMLFile(cfgPath, &fileCfg); err != nil {
			return nil, fmt.Errorf("failed to load config: %w", err)
		}
	}

	tlsAuto, _, err := config.ResolveBool(*raw.tlsAuto, explicit["tls-auto"], "TLS_AUTO", nil, fileCfg.TLSAuto, false)
	if err != nil {
		return nil, err
	}
	allowForceRekey, allowForceRekeySet, err := config.ResolveBool(*raw.allowForceRekey, explicit["allow-force-rekey"], "ALLOW_FORCE_REKEY", fileCfg.AllowForceRekey, false, false)
	if err != nil {
		return nil, err
	}
	allowAnon, _, err := config.ResolveBool(*raw.allowAnon, explicit["allow-anonymous-agents"], "ALLOW_ANONYMOUS_AGENTS", nil, fileCfg.AllowAnonymousAgents, false)
	if err != nil {
		return nil, err
	}
	devMode, _, err := config.ResolveBool(*raw.dev, explicit["dev"], "DEV_MODE", nil, fileCfg.DevMode, false)
	if err != nil {
		return nil, err
	}
	allowSameSite, _, err := config.ResolveBool(*raw.allowSameSite, explicit["allow-same-site-sandbox"], "ALLOW_SAME_SITE_SANDBOX", nil, fileCfg.AllowSameSiteSandbox, false)
	if err != nil {
		return nil, err
	}
	allowAllOrigins, _, err := config.ResolveBool(*raw.allowAllOrigins, explicit["allow-all-origins"], "ALLOW_ALL_ORIGINS", nil, fileCfg.AllowAllOrigins, false)
	if err != nil {
		return nil, err
	}
	maxIPConns, err := config.ResolveIntPtr(*raw.maxIPConns, explicit["max-ip-conns"], "MAX_IP_CONNS", fileCfg.MaxIPConns, signaling.DefaultMaxIPConns, 1, 10000)
	if err != nil {
		return nil, err
	}
	maxIPMsgs, err := config.ResolveIntPtr(*raw.maxIPMsgs, explicit["max-ip-msgs"], "MAX_IP_MSGS", fileCfg.MaxIPMessages, signaling.DefaultMaxIPMessages, 1, 100000)
	if err != nil {
		return nil, err
	}
	logLevel, err := config.ParseLogLevel(config.ResolveString(*raw.logLevel, explicit["log-level"], "LOG_LEVEL", fileCfg.LogLevel, "info"))
	if err != nil {
		return nil, err
	}
	logFormat, err := config.ParseLogFormat(config.ResolveString(*raw.logFormat, explicit["log-format"], "LOG_FORMAT", fileCfg.LogFormat, "text"))
	if err != nil {
		return nil, err
	}

	return &signalConfig{
		checkFlag:          *raw.check,
		healthFlag:         *raw.health,
		healthURL:          *raw.healthURL,
		addr:               config.ResolveString(*raw.addr, explicit["addr"], "ADDR", fileCfg.Addr, "127.0.0.1:8888"),
		staticDir:          config.ResolveString(*raw.staticDir, explicit["static"], "STATIC_DIR", fileCfg.StaticDir, ""),
		tlsAuto:            tlsAuto,
		tlsCert:            strings.TrimSpace(config.ResolveString(*raw.tlsCert, explicit["tls-cert"], "TLS_CERT", fileCfg.TLSCert, "")),
		tlsKey:             strings.TrimSpace(config.ResolveString(*raw.tlsKey, explicit["tls-key"], "TLS_KEY", fileCfg.TLSKey, "")),
		signalSecretRaw:    *raw.signalSecret,
		nodeSecretsFile:    strings.TrimSpace(config.ResolveString(*raw.nodeSecretsFile, explicit["node-secrets-file"], "NODE_SECRETS_FILE", fileCfg.NodeSecretsFile, "")),
		allowForceRekey:    allowForceRekey,
		allowForceRekeySet: allowForceRekeySet,
		allowAnon:          allowAnon,
		boundKeysFile:      strings.TrimSpace(config.ResolveString(*raw.boundKeysFile, explicit["bound-keys-file"], "BOUND_KEYS_FILE", fileCfg.BoundKeysFile, "")),
		portalOrigin:       config.ResolveString(*raw.portalOrigin, explicit["portal-origin"], "PORTAL_ORIGIN", fileCfg.PortalOrigin, ""),
		sandboxOrigin:      config.ResolveString(*raw.sandboxOrigin, explicit["sandbox-origin"], "SANDBOX_ORIGIN", fileCfg.SandboxOrigin, ""),
		devMode:            devMode,
		allowSameSite:      allowSameSite,
		allowAllOrigins:    allowAllOrigins,
		maxIPConns:         maxIPConns,
		maxIPMsgs:          maxIPMsgs,
		trustedProxies:     config.ResolveString(*raw.trustedProxies, explicit["trusted-proxies"], "TRUSTED_PROXIES", fileCfg.TrustedProxies, ""),
		clientIPHeader:     config.ResolveString(*raw.clientIPHeader, explicit["client-ip-header"], "CLIENT_IP_HEADER", fileCfg.ClientIPHeader, ""),
		metricsAddr:        config.ResolveString(*raw.metricsAddr, explicit["metrics-addr"], "METRICS_ADDR", fileCfg.MetricsAddr, ""),
		readyFile:          strings.TrimSpace(config.ResolveString(*raw.readyFile, explicit["ready-file"], "READY_FILE", fileCfg.ReadyFile, "")),
		exitOnStdinEOF:     *raw.exitOnStdinEOF,
		logLevel:           logLevel,
		logFormat:          logFormat,
		explicit:           explicit,
		fileCfg:            fileCfg,
	}, nil
}

func parseSignalConfig(args []string) (*signalConfig, error) {
	fs := flag.NewFlagSet("signal", flag.ContinueOnError)
	raw := registerSignalFlags(fs)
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
			return &signalConfig{showHelp: true}, nil
		}
		return nil, err
	}

	if fs.NArg() > 0 {
		return nil, fmt.Errorf("unexpected positional arguments: %v (did you forget a leading '-' on a flag?)", fs.Args())
	}
	if *raw.vShort || *raw.vLong {
		return &signalConfig{showVersion: true}, nil
	}

	explicit := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { explicit[f.Name] = true })
	if err := validateSignalFlagCombinations(raw, explicit); err != nil {
		return nil, err
	}
	return resolveSignalConfig(raw, explicit)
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
			Flags: []string{"trusted-proxies", "client-ip-header", "metrics-addr", "ready-file", "exit-on-stdin-eof", "log-level", "log-format"},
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
