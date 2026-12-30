package main

import (
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"webrtc-gateway/pkg/agent"
	"webrtc-gateway/pkg/config"
)

const (
	defaultSTUNServers    = "stun:stun.cloudflare.com:3478,stun:stun.l.google.com:19302"
	configGeneratorDocURL = "https://beingnoability.github.io/WebRTC-Gateway/guide/config-generator"
)

type agentFileConfig struct {
	NodeID              string `yaml:"node_id"`
	SignalURL           string `yaml:"signal_url"`
	SignalSecret        string `yaml:"signal_secret"`
	AllowInsecureSignal bool   `yaml:"allow_insecure_signal"`
	ForceRekey          bool   `yaml:"force_rekey"`
	AccessSecret        string `yaml:"access_secret"`
	AllowPublic         bool   `yaml:"allow_public"`
	IdentityKey         string `yaml:"identity_key"`
	StateFile           string `yaml:"state_file"`
	EphemeralIdentity   bool   `yaml:"ephemeral_identity"`
	TargetURL           string `yaml:"target_url"`
	DirPath             string `yaml:"dir_path"`
	FilePath            string `yaml:"file_path"`
	HideDotfiles        *bool  `yaml:"hide_dotfiles"`
	FileInlineActive    bool   `yaml:"file_inline_active"`
	FollowSymlinks      bool   `yaml:"follow_symlinks"`
	UpstreamHost        string `yaml:"upstream_host"`
	ProxyURL            string `yaml:"proxy_url"`
	SNI                 string `yaml:"sni"`
	InsecureTarget      bool   `yaml:"insecure_target"`
	ICEMDNS             *bool  `yaml:"ice_mdns"`
	STUNServers         string `yaml:"stun_servers"`
	TURNURL             string `yaml:"turn_url"`
	TURNUser            string `yaml:"turn_user"`
	TURNPass            string `yaml:"turn_pass"`
	MaxStreams          *int   `yaml:"max_streams"`
	MetricsAddr         string `yaml:"metrics_addr"`
	PortalURL           string `yaml:"portal_url"`
	CrossOriginIsolated bool   `yaml:"cross_origin_isolated"`
	ReadyFile           string `yaml:"ready_file"`
	LogLevel            string `yaml:"log_level"`
	LogFormat           string `yaml:"log_format"`
}

type agentConfig struct {
	showHelp    bool
	showVersion bool

	checkFlag  bool
	healthFlag bool
	healthURL  string
	mintLink   string
	mintPath   string
	mintRO     bool
	mintMax    int
	revokeCap  string

	nodeID              string
	signalURL           string
	signalSecretRaw     string
	allowInsecureSignal bool
	forceRekey          bool
	accessSecretRaw     string
	allowPublic         bool
	identityKey         string
	stateFile           string
	ephemeralID         bool
	targetURL           string
	dirPath             string
	filePath            string
	hideDotfiles        bool
	hideDotfilesSet     bool
	fileInlineActive    bool
	fileInlineActiveSet bool
	followSymlinks      bool
	followSymlinksSet   bool
	upstreamHost        string
	proxyURLRaw         string
	sni                 string
	insecureTarget      bool
	iceMDNS             bool
	stunServers         string
	turnURL             string
	turnUser            string
	turnPassRaw         string
	maxStreams          int
	metricsAddr         string
	portalURL           string
	crossOriginIsolated bool
	readyFile           string
	exitOnStdinEOF      bool
	logLevel            slog.Level
	logFormat           string

	explicit map[string]bool
	fileCfg  agentFileConfig
}

var cliLogSanitizer = strings.NewReplacer("\r", " ", "\n", " ")

func formatCLIError(err error) string {
	s := cliLogSanitizer.Replace(err.Error())
	if len(s) > 0 && s[0] >= 'a' && s[0] <= 'z' {
		return string(s[0]-('a'-'A')) + s[1:]
	}
	return s
}

func agentStartupHint(err error) string {
	if err == nil {
		return ""
	}
	msg := err.Error()
	switch {
	case strings.Contains(msg, "ACCESS_SECRET is required unless -allow-public"):
		return "Set ACCESS_SECRET or ACCESS_SECRET_FILE (e.g. 'openssl rand -base64 18'), or pass '-allow-public' if the target is intentionally public."
	case strings.Contains(msg, "specify exactly ONE of -target, -dir, or -file"):
		return "Choose one backend mode: '-target http://127.0.0.1:8080', '-dir /srv/share', or '-file /path/to/file' (config generator: " + configGeneratorDocURL + ")."
	case strings.Contains(msg, "refusing to send SIGNAL_SECRET over plaintext"):
		return "Switch '-signal' to 'wss://...' for public signaling servers, or pass '-allow-insecure-signal' for isolated testing only."
	case strings.Contains(msg, "SIGNAL_SECRET must be at least"):
		return "Use a random secret of at least 16 bytes (e.g. 'openssl rand -hex 24') matching the signaling server."
	case strings.Contains(msg, "-turn-url requires non-empty -turn-user and -turn-pass"):
		return "When setting '-turn-url', also set '-turn-user' and TURN_PASS / TURN_PASS_FILE."
	default:
		return ""
	}
}

type agentRawMetaFlags struct {
	showVerShort bool
	showVerLong  bool
	cfgPath      string
	logLevelRaw  string
	logFormatRaw string
}

func bindAgentFlags(fs *flag.FlagSet, cfg *agentConfig, meta *agentRawMetaFlags) {
	fs.BoolVar(&meta.showVerShort, "v", false, "Print version and exit")
	fs.BoolVar(&meta.showVerLong, "version", false, "Print version and exit")
	fs.BoolVar(&cfg.checkFlag, "check", false, "Validate configuration, credentials, and target/static setup, print resolved summary, and exit")
	fs.StringVar(&meta.cfgPath, "config", "", "Explicit YAML/JSON config path (also CONFIG_FILE; never auto-loaded from CWD)")
	fs.StringVar(&cfg.nodeID, "id", "", "Node ID (lowercase DNS-safe, default homeserver)")
	fs.StringVar(&cfg.signalURL, "signal", "", "Signaling server base URL (e.g. wss://portal.example.com/ws)")
	fs.StringVar(&cfg.signalSecretRaw, "signal-secret", "", "Shared signaling secret (>=16 bytes; prefer SIGNAL_SECRET_FILE or SIGNAL_SECRET)")
	fs.BoolVar(&cfg.allowInsecureSignal, "allow-insecure-signal", false, "Allow sending SIGNAL_SECRET over plaintext non-loopback ws:// (dev only)")
	fs.BoolVar(&cfg.forceRekey, "force-rekey", false, "Force update bound Ed25519 key on signaling server (requires SIGNAL_SECRET)")
	fs.StringVar(&cfg.accessSecretRaw, "access-secret", "", "Visitor access password (prefer ACCESS_SECRET_FILE or ACCESS_SECRET)")
	fs.BoolVar(&cfg.allowPublic, "allow-public", false, "Explicitly permit visitor connections without ACCESS_SECRET")
	fs.StringVar(&cfg.identityKey, "identity-key", "", "Path to persistent Ed25519 private key PEM")
	fs.StringVar(&cfg.stateFile, "state-file", "", "Optional path for persistent capability revocation state JSON")
	fs.BoolVar(&cfg.ephemeralID, "ephemeral-identity", false, "Use ephemeral in-memory Ed25519 identity (breaks pinned links across restarts)")
	fs.StringVar(&cfg.targetURL, "target", "", "Backend HTTP/HTTPS target URL (e.g. http://127.0.0.1:8080)")
	fs.StringVar(&cfg.dirPath, "dir", "", "Serve a local directory read-only via os.Root adapter")
	fs.StringVar(&cfg.filePath, "file", "", "Serve a single local file read-only via os.Root adapter")
	fs.BoolVar(&cfg.hideDotfiles, "hide-dotfiles", true, "Hide dotfiles and symlinks pointing to dotfiles in -dir/-file mode")
	fs.BoolVar(&cfg.fileInlineActive, "file-inline-active", false, "Allow inline script execution on static files (disables CSP: sandbox)")
	fs.BoolVar(&cfg.followSymlinks, "follow-symlinks", false, "Allow following in-root symlinks in -dir/-file mode (default false: Fail-Closed O_NOFOLLOW)")
	fs.StringVar(&cfg.upstreamHost, "upstream-host", "", "Optional Host header override (RFC 9110 host[:port]) for virtual-host -target backends")
	fs.StringVar(&cfg.proxyURLRaw, "proxy", "", "Optional outbound HTTP/SOCKS proxy URL for -target (use standard HTTPS_PROXY/HTTP_PROXY env vars for signaling egress)")
	fs.StringVar(&cfg.sni, "sni", "", "Optional TLS SNI override for HTTPS -target")
	fs.BoolVar(&cfg.insecureTarget, "insecure-target", false, "Skip TLS verification for self-signed HTTPS -target ONLY")
	fs.BoolVar(&cfg.iceMDNS, "ice-mdns", true, "Obfuscate local LAN/Docker/VPN host ICE candidates via mDNS")
	fs.StringVar(&cfg.stunServers, "stun-servers", "", "Comma-separated STUN server URLs (default built-in STUN; set 'none' to disable)")
	fs.StringVar(&cfg.turnURL, "turn-url", "", "Optional TURN server URL (turn: or turns:)")
	fs.StringVar(&cfg.turnUser, "turn-user", "", "Optional TURN username")
	fs.StringVar(&cfg.turnPassRaw, "turn-pass", "", "Optional TURN password (prefer TURN_PASS_FILE or TURN_PASS)")
	fs.IntVar(&cfg.maxStreams, "max-streams", 0, "Max concurrent global streams (default 512)")
	fs.StringVar(&cfg.metricsAddr, "metrics-addr", "", "Optional Prometheus /metrics + /healthz listen address (prefer loopback)")
	fs.StringVar(&cfg.portalURL, "portal-url", "", "Portal base URL for printing pinned/share links")
	fs.BoolVar(&cfg.crossOriginIsolated, "cross-origin-isolated", false, "Request Cross-Origin Isolation (COOP/COEP for SharedArrayBuffer apps; default false)")
	fs.StringVar(&cfg.readyFile, "ready-file", "", "Optional path to write compact 0600 JSON readiness payload on startup (removed on graceful exit)")
	fs.BoolVar(&cfg.exitOnStdinEOF, "exit-on-stdin-eof", false, "Exit cleanly (code 0) when stdin reaches EOF (for supervisor/GUI integration; CLI-only)")
	fs.StringVar(&meta.logLevelRaw, "log-level", "", "Log level: debug, info, warn, or error (default info)")
	fs.StringVar(&meta.logFormatRaw, "log-format", "", "Log format: text or json (default text)")
	fs.StringVar(&cfg.mintLink, "mint-link", "", "Mint a scoped Ed25519 capability share link with duration (e.g. 2h, 7d) and exit")
	fs.StringVar(&cfg.mintPath, "mint-path", "", "Optional path prefix scope for -mint-link (e.g. /public)")
	fs.BoolVar(&cfg.mintRO, "mint-readonly", false, "Restrict -mint-link to GET/HEAD/OPTIONS only (blocks WS)")
	fs.IntVar(&cfg.mintMax, "mint-max-conns", 0, "Optional max concurrent connections for -mint-link")
	fs.StringVar(&cfg.revokeCap, "revoke-cap", "", "Revoke a capability token by JTI in the persistent state file and exit")
	fs.BoolVar(&cfg.healthFlag, "health", false, "Probe local Agent /healthz endpoint and exit")
	fs.StringVar(&cfg.healthURL, "health-url", "", "Optional custom URL for -health")
}

func validateOneShotFlags(cfg *agentConfig, explicit map[string]bool) error {
	if explicit["mint-link"] && strings.TrimSpace(cfg.mintLink) == "" {
		return errors.New("-mint-link requires a non-empty duration (e.g. 2h, 7d) (Fail-Closed)")
	}
	if explicit["revoke-cap"] && strings.TrimSpace(cfg.revokeCap) == "" {
		return errors.New("-revoke-cap requires a non-empty capability JTI (Fail-Closed)")
	}
	oneShotCount := 0
	if cfg.checkFlag {
		oneShotCount++
	}
	if cfg.healthFlag {
		oneShotCount++
	}
	if explicit["mint-link"] || strings.TrimSpace(cfg.mintLink) != "" {
		oneShotCount++
	}
	if explicit["revoke-cap"] || strings.TrimSpace(cfg.revokeCap) != "" {
		oneShotCount++
	}
	if oneShotCount > 1 {
		return errors.New("-check, -health, -mint-link, and -revoke-cap are mutually exclusive (Fail-Closed)")
	}
	if oneShotCount > 0 && explicit["ready-file"] {
		return errors.New("-ready-file cannot be used with -check, -health, -mint-link, or -revoke-cap (Fail-Closed)")
	}
	if oneShotCount > 0 && explicit["exit-on-stdin-eof"] {
		return errors.New("-exit-on-stdin-eof cannot be used with -check, -health, -mint-link, or -revoke-cap (Fail-Closed)")
	}
	if !explicit["mint-link"] && strings.TrimSpace(cfg.mintLink) == "" {
		if explicit["mint-path"] || explicit["mint-readonly"] || explicit["mint-max-conns"] {
			return errors.New("-mint-path, -mint-readonly, and -mint-max-conns require -mint-link (Fail-Closed)")
		}
	}
	if !cfg.healthFlag && explicit["health-url"] {
		return errors.New("-health-url requires -health (Fail-Closed)")
	}
	return nil
}

func resolveAgentBoolFlags(cfg *agentConfig, explicit map[string]bool, fileCfg agentFileConfig) error {
	boolItems := []struct {
		flagName   string
		envName    string
		cfgPtr     *bool
		cfgBool    bool
		defaultVal bool
		dst        *bool
		setDst     *bool
	}{
		{"allow-insecure-signal", "ALLOW_INSECURE_SIGNAL", nil, fileCfg.AllowInsecureSignal, false, &cfg.allowInsecureSignal, nil},
		{"force-rekey", "FORCE_REKEY", nil, fileCfg.ForceRekey, false, &cfg.forceRekey, nil},
		{"allow-public", "ALLOW_PUBLIC", nil, fileCfg.AllowPublic, false, &cfg.allowPublic, nil},
		{"ephemeral-identity", "EPHEMERAL_IDENTITY", nil, fileCfg.EphemeralIdentity, false, &cfg.ephemeralID, nil},
		{"hide-dotfiles", "HIDE_DOTFILES", fileCfg.HideDotfiles, false, true, &cfg.hideDotfiles, &cfg.hideDotfilesSet},
		{"file-inline-active", "FILE_INLINE_ACTIVE", nil, fileCfg.FileInlineActive, false, &cfg.fileInlineActive, &cfg.fileInlineActiveSet},
		{"follow-symlinks", "FOLLOW_SYMLINKS", nil, fileCfg.FollowSymlinks, false, &cfg.followSymlinks, &cfg.followSymlinksSet},
		{"insecure-target", "INSECURE_TARGET", nil, fileCfg.InsecureTarget, false, &cfg.insecureTarget, nil},
		{"ice-mdns", "ICE_MDNS", fileCfg.ICEMDNS, false, true, &cfg.iceMDNS, nil},
		{"cross-origin-isolated", "CROSS_ORIGIN_ISOLATED", nil, fileCfg.CrossOriginIsolated, false, &cfg.crossOriginIsolated, nil},
	}
	for _, b := range boolItems {
		v, set, err := config.ResolveBool(*b.dst, explicit[b.flagName], b.envName, b.cfgPtr, b.cfgBool, b.defaultVal)
		if err != nil {
			return err
		}
		*b.dst = v
		if b.setDst != nil {
			*b.setDst = set
		}
	}
	return nil
}

func resolveAgentConfigValues(cfg *agentConfig, explicit map[string]bool, fileCfg agentFileConfig, meta *agentRawMetaFlags) error {
	resolveStr := func(flagName, envName, fileVal, defaultVal string, ptr *string) {
		*ptr = config.ResolveString(*ptr, explicit[flagName], envName, fileVal, defaultVal)
	}
	resolveStr("id", "NODE_ID", fileCfg.NodeID, "homeserver", &cfg.nodeID)
	resolveStr("signal", "SIGNAL_URL", fileCfg.SignalURL, "ws://127.0.0.1:8888/ws", &cfg.signalURL)
	resolveStr("identity-key", "IDENTITY_KEY", fileCfg.IdentityKey, "", &cfg.identityKey)
	resolveStr("state-file", "STATE_FILE", fileCfg.StateFile, "", &cfg.stateFile)
	resolveStr("target", "TARGET_URL", fileCfg.TargetURL, "", &cfg.targetURL)
	resolveStr("dir", "DIR_PATH", fileCfg.DirPath, "", &cfg.dirPath)
	resolveStr("file", "FILE_PATH", fileCfg.FilePath, "", &cfg.filePath)
	resolveStr("upstream-host", "UPSTREAM_HOST", fileCfg.UpstreamHost, "", &cfg.upstreamHost)
	resolveStr("proxy", "PROXY_URL", fileCfg.ProxyURL, "", &cfg.proxyURLRaw)
	resolveStr("sni", "SNI", fileCfg.SNI, "", &cfg.sni)
	resolveStr("stun-servers", "STUN_SERVERS", fileCfg.STUNServers, defaultSTUNServers, &cfg.stunServers)
	resolveStr("turn-url", "TURN_URL", fileCfg.TURNURL, "", &cfg.turnURL)
	resolveStr("turn-user", "TURN_USER", fileCfg.TURNUser, "", &cfg.turnUser)
	resolveStr("metrics-addr", "METRICS_ADDR", fileCfg.MetricsAddr, "", &cfg.metricsAddr)
	resolveStr("portal-url", "PORTAL_URL", fileCfg.PortalURL, "", &cfg.portalURL)
	resolveStr("ready-file", "READY_FILE", fileCfg.ReadyFile, "", &cfg.readyFile)
	resolveStr("log-level", "LOG_LEVEL", fileCfg.LogLevel, "info", &meta.logLevelRaw)
	resolveStr("log-format", "LOG_FORMAT", fileCfg.LogFormat, "text", &meta.logFormatRaw)

	if err := resolveAgentBoolFlags(cfg, explicit, fileCfg); err != nil {
		return err
	}
	v, err := config.ResolveIntPtr(cfg.maxStreams, explicit["max-streams"], "MAX_STREAMS", fileCfg.MaxStreams, agent.DefaultMaxGlobalStreams, 1, 16384)
	if err != nil {
		return err
	}
	cfg.maxStreams = v

	cfg.identityKey = strings.TrimSpace(cfg.identityKey)
	cfg.stateFile = strings.TrimSpace(cfg.stateFile)
	cfg.targetURL = strings.TrimSpace(cfg.targetURL)
	cfg.dirPath = strings.TrimSpace(cfg.dirPath)
	cfg.filePath = strings.TrimSpace(cfg.filePath)
	cfg.readyFile = strings.TrimSpace(cfg.readyFile)

	cfg.logLevel, err = config.ParseLogLevel(meta.logLevelRaw)
	if err != nil {
		return err
	}
	cfg.logFormat, err = config.ParseLogFormat(meta.logFormatRaw)
	return err
}

func parseAgentConfig(args []string) (*agentConfig, error) {
	fs := flag.NewFlagSet("agent", flag.ContinueOnError)
	cfg := &agentConfig{}
	var meta agentRawMetaFlags
	bindAgentFlags(fs, cfg, &meta)
	fs.Usage = func() {
		config.PrintGroupedFlagUsage(
			fs.Output(),
			fmt.Sprintf("Usage: %s [options]\nWebRTC Gateway Intranet Agent (%s)", fs.Name(), Version),
			fs,
			agentFlagGroups(),
		)
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return &agentConfig{showHelp: true}, nil
		}
		return nil, err
	}

	if meta.showVerShort || meta.showVerLong {
		return &agentConfig{showVersion: true}, nil
	}
	if fs.NArg() > 0 {
		return nil, fmt.Errorf("unexpected positional arguments: %v", fs.Args())
	}
	explicit := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { explicit[f.Name] = true })

	if err := validateOneShotFlags(cfg, explicit); err != nil {
		return nil, err
	}

	var fileCfg agentFileConfig
	if cfgPath := config.ResolveExplicitConfigPath(meta.cfgPath); cfgPath != "" {
		if err := config.LoadYAMLFile(cfgPath, &fileCfg); err != nil {
			return nil, fmt.Errorf("failed to load config: %w", err)
		}
	}
	if err := resolveAgentConfigValues(cfg, explicit, fileCfg, &meta); err != nil {
		return nil, err
	}
	cfg.explicit = explicit
	cfg.fileCfg = fileCfg
	return cfg, nil
}

func agentFlagGroups() []config.FlagGroup {
	return []config.FlagGroup{
		{
			Title: "Core Connection",
			Flags: []string{"id", "signal", "signal-secret", "allow-insecure-signal", "force-rekey", "portal-url", "cross-origin-isolated"},
		},
		{
			Title: "Target / Static Mode",
			Flags: []string{"target", "upstream-host", "proxy", "sni", "insecure-target", "dir", "file", "hide-dotfiles", "file-inline-active", "follow-symlinks"},
		},
		{
			Title: "Security & ICE",
			Flags: []string{"access-secret", "allow-public", "identity-key", "state-file", "ephemeral-identity", "ice-mdns", "stun-servers", "turn-url", "turn-user", "turn-pass", "max-streams"},
		},
		{
			Title: "Diagnostics & Config",
			Flags: []string{"config", "metrics-addr", "ready-file", "exit-on-stdin-eof", "log-level", "log-format", "check", "v", "version"},
		},
		{
			Title: "One-Shot Management Commands",
			Flags: []string{"mint-link", "mint-path", "mint-readonly", "mint-max-conns", "revoke-cap", "health", "health-url"},
		},
	}
}

func parseFlexDuration(s string) (time.Duration, error) {
	s = strings.TrimSpace(strings.ToLower(s))
	const maxDays = 365
	const maxDur = maxDays * 24 * time.Hour
	if strings.HasSuffix(s, "d") {
		days, err := strconv.Atoi(strings.TrimSuffix(s, "d"))
		if err != nil || days <= 0 || days > maxDays {
			return 0, fmt.Errorf("days must be between 1 and %d", maxDays)
		}
		return time.Duration(days) * 24 * time.Hour, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil || d < time.Second || d > maxDur {
		return 0, fmt.Errorf("duration must be >=1s and <=365d")
	}
	return d, nil
}

var rfc7064STUNURIRe = regexp.MustCompile(`(?i)^stuns?:(\[[0-9a-fA-F:]+\]|[A-Za-z0-9.-]+)(?::(\d{1,5}))?$`)

func hasTrailingPathSeparator(p string) bool {
	return p != "" && (strings.HasSuffix(p, "/") || strings.HasSuffix(p, string(os.PathSeparator)))
}

func parseSTUNServers(raw string) ([]string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || strings.EqualFold(trimmed, "none") || strings.EqualFold(trimmed, "off") {
		return nil, nil
	}
	parts := config.SplitNonEmptyCSV(trimmed)
	if len(parts) == 0 {
		return nil, fmt.Errorf("no valid STUN server entries in %q", raw)
	}
	out := make([]string, 0, len(parts))
	for _, s := range parts {
		if strings.Contains(s, "//") {
			return nil, fmt.Errorf("entry %q must follow RFC 7064 without \"//\" (e.g. stun:stun.cloudflare.com:3478)", s)
		}
		m := rfc7064STUNURIRe.FindStringSubmatch(s)
		if m == nil {
			return nil, fmt.Errorf("entry %q must match RFC 7064 stun[s]:host[:port]", s)
		}
		host := m[1]
		if strings.Trim(host, ".") == "" || strings.HasPrefix(host, ".") || strings.HasSuffix(host, ".") || strings.Contains(host, "..") {
			return nil, fmt.Errorf("entry %q: malformed host", s)
		}
		if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
			if net.ParseIP(host[1:len(host)-1]) == nil {
				return nil, fmt.Errorf("entry %q: invalid IPv6 host", s)
			}
		}
		if m[2] != "" {
			pNum, err := strconv.Atoi(m[2])
			if err != nil || pNum < 1 || pNum > 65535 || strconv.Itoa(pNum) != m[2] {
				return nil, fmt.Errorf("entry %q: port must be between 1 and 65535", s)
			}
		}
		out = append(out, strings.ToLower(s))
	}
	return out, nil
}

// parseTargetProxyURL enforces Fail-Closed outbound proxy URL parsing and supported schemes
// (http, https, socks5, socks5h) at startup / -check time.
func parseTargetProxyURL(raw string) (*url.URL, error) {
	for i := 0; i < len(raw); i++ {
		if raw[i] < 0x20 || raw[i] == 0x7f {
			return nil, errors.New("invalid -proxy URL: contains control characters (Fail-Closed)")
		}
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, nil
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Scheme == "" || u.Hostname() == "" || strings.HasSuffix(u.Host, ":") {
		return nil, errors.New("invalid -proxy URL (Fail-Closed)")
	}
	if port := u.Port(); port != "" {
		pNum, perr := strconv.Atoi(port)
		if perr != nil || pNum < 1 || pNum > 65535 {
			return nil, fmt.Errorf("invalid -proxy port %q (must be 1..65535) (Fail-Closed)", port)
		}
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https", "socks5", "socks5h":
		return u, nil
	default:
		return nil, fmt.Errorf("unsupported -proxy scheme %q (must be http, https, socks5, or socks5h)", u.Scheme)
	}
}

// validateTCPListenAddr validates a host:port listen address with a strict numeric TCP port (0..65535).
func validateTCPListenAddr(raw string) error {
	_, portStr, err := net.SplitHostPort(strings.TrimSpace(raw))
	if err != nil {
		return err
	}
	if portStr == "" {
		return errors.New("empty port")
	}
	for i := 0; i < len(portStr); i++ {
		if portStr[i] < '0' || portStr[i] > '9' {
			return fmt.Errorf("non-numeric port %q", portStr)
		}
	}
	pNum, err := strconv.Atoi(portStr)
	if err != nil || pNum < 0 || pNum > 65535 {
		return fmt.Errorf("port %q out of range (0..65535)", portStr)
	}
	return nil
}

var rfc7065TURNURIRe = regexp.MustCompile(`(?i)^turns?:(\[[0-9a-fA-F:]+\]|[A-Za-z0-9.-]+)(?::(\d{1,5}))?(?:\?transport=(udp|tcp))?$`)

// validateTURNConfig enforces Fail-Closed RFC 7065 TURN URI syntax and credential completeness
// at startup / -check time, returning a lowercased canonical URI compatible with pion/stun/v4's
// case-sensitive ?transport=udp|tcp parser.
func validateTURNConfig(turnURL, turnUser, turnPass string) (string, error) {
	trimmed := strings.TrimSpace(turnURL)
	if trimmed == "" {
		return "", nil
	}
	if strings.Contains(trimmed, "//") {
		return "", fmt.Errorf("invalid -turn-url %q (RFC 7065 TURN URI must not contain \"//\", e.g. turn:host:3478?transport=udp)", trimmed)
	}
	m := rfc7065TURNURIRe.FindStringSubmatch(trimmed)
	if m == nil {
		return "", fmt.Errorf("invalid -turn-url %q (must match RFC 7065 turn[s]:host[:port][?transport=udp|tcp])", trimmed)
	}
	host := m[1]
	if strings.Trim(host, ".") == "" || strings.HasPrefix(host, ".") || strings.HasSuffix(host, ".") || strings.Contains(host, "..") {
		return "", fmt.Errorf("invalid -turn-url %q: malformed host", trimmed)
	}
	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		if net.ParseIP(host[1:len(host)-1]) == nil {
			return "", fmt.Errorf("invalid -turn-url %q: invalid IPv6 host", trimmed)
		}
	}
	if m[2] != "" {
		pNum, err := strconv.Atoi(m[2])
		if err != nil || pNum < 1 || pNum > 65535 || strconv.Itoa(pNum) != m[2] {
			return "", fmt.Errorf("invalid -turn-url %q: port must be between 1 and 65535", trimmed)
		}
	}
	if strings.TrimSpace(turnUser) == "" || turnPass == "" {
		return "", fmt.Errorf("-turn-url requires non-empty -turn-user and -turn-pass (TURN_PASS / TURN_PASS_FILE)")
	}
	return strings.ToLower(trimmed), nil
}

// validatePortalURL validates an explicit -portal-url Fail-Closed (http:// or https:// origin only,
// rejecting javascript:/ftp: schemes, embedded userinfo, paths, queries, fragments, or CTL bytes).
func validatePortalURL(raw string) (string, error) {
	for i := 0; i < len(raw); i++ {
		if raw[i] < 0x20 || raw[i] == 0x7f {
			return "", fmt.Errorf("invalid -portal-url: contains control characters (Fail-Closed)")
		}
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", nil
	}
	pu, err := url.Parse(trimmed)
	if err != nil || pu.Hostname() == "" {
		return "", fmt.Errorf("invalid -portal-url %q (expected https://portal.example.com)", cliLogSanitizer.Replace(trimmed))
	}
	scheme := strings.ToLower(pu.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", fmt.Errorf("invalid -portal-url scheme %q (must be http or https) (Fail-Closed)", cliLogSanitizer.Replace(pu.Scheme))
	}
	if pu.User != nil {
		return "", errors.New("invalid -portal-url: embedded userinfo is not allowed (Fail-Closed)")
	}
	if strings.HasSuffix(pu.Host, ":") || strings.ContainsAny(pu.Host, " \t\\;'\"<>") {
		return "", fmt.Errorf("invalid -portal-url %q: malformed host (Fail-Closed)", cliLogSanitizer.Replace(trimmed))
	}
	if strings.HasPrefix(pu.Host, "[") {
		if net.ParseIP(pu.Hostname()) == nil {
			return "", fmt.Errorf("invalid -portal-url %q: invalid IPv6 host (Fail-Closed)", cliLogSanitizer.Replace(trimmed))
		}
	}
	if (pu.Path != "" && pu.Path != "/") || pu.ForceQuery || pu.RawQuery != "" || pu.Fragment != "" || strings.Contains(trimmed, "#") {
		return "", fmt.Errorf("invalid -portal-url %q: must be an origin without path, query, or fragment (Fail-Closed)", cliLogSanitizer.Replace(trimmed))
	}
	if port := pu.Port(); port != "" {
		pNum, perr := strconv.Atoi(port)
		if perr != nil || pNum < 1 || pNum > 65535 {
			return "", fmt.Errorf("invalid -portal-url %q: port must be between 1 and 65535", cliLogSanitizer.Replace(trimmed))
		}
	}
	return scheme + "://" + pu.Host, nil
}

// formatSafePortalOrigin returns canonical "scheme://host" for startup Pinned Portal URL logging,
// stripping any path, query, or fragment and rejecting URLs carrying embedded userinfo.
func formatSafePortalOrigin(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	pu, err := url.Parse(trimmed)
	if err != nil || pu.User != nil || pu.Hostname() == "" {
		return ""
	}
	scheme := strings.ToLower(pu.Scheme)
	if scheme != "http" && scheme != "https" {
		return ""
	}
	return cliLogSanitizer.Replace(scheme + "://" + pu.Host)
}

// formatSafeSignalURL redacts userinfo and strips query/fragment strings before logging -signal.
func formatSafeSignalURL(raw string) string {
	trimmed := strings.TrimSpace(raw)
	su, err := url.Parse(trimmed)
	if err != nil {
		return cliLogSanitizer.Replace(trimmed)
	}
	su.RawQuery = ""
	su.Fragment = ""
	return cliLogSanitizer.Replace(su.Redacted())
}
