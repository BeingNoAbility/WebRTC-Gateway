package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"webrtc-gateway/pkg/agent"
	"webrtc-gateway/pkg/config"
	"webrtc-gateway/pkg/proxy"
	"webrtc-gateway/pkg/signaling"
)

// Version is injected at build time via `-ldflags="-X main.Version=vX.Y.Z"`.
var Version = "dev"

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
}

var cliLogSanitizer = strings.NewReplacer("\r", " ", "\n", " ")

func formatCLIError(err error) string {
	s := cliLogSanitizer.Replace(err.Error())
	if len(s) > 0 && s[0] >= 'a' && s[0] <= 'z' {
		return string(s[0]-('a'-'A')) + s[1:]
	}
	return s
}

func main() {
	if err := runAgent(os.Args[1:]); err != nil {
		if errors.Is(err, errAgentHealthNoEndpoint) {
			fmt.Fprintf(os.Stderr, "agent health check: %v\n", err)
			os.Exit(2)
		}
		if hint := agentStartupHint(err); hint != "" {
			log.Printf("[Agent] Hint: %s", hint)
		}
		log.Fatalf("[Agent] %s", formatCLIError(err)) // #nosec G706 -- CR/LF stripped by cliLogSanitizer
	}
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

func runAgent(args []string) error {
	fs := flag.NewFlagSet("agent", flag.ContinueOnError)
	showVerShort := fs.Bool("v", false, "Print version and exit")
	showVerLong := fs.Bool("version", false, "Print version and exit")
	checkFlag := fs.Bool("check", false, "Validate configuration, credentials, and target/static setup, print resolved summary, and exit")
	cfgFlag := fs.String("config", "", "Explicit YAML/JSON config path (also CONFIG_FILE; never auto-loaded from CWD)")
	nodeID := fs.String("id", "", "Node ID (lowercase DNS-safe, default homeserver)")
	signalURL := fs.String("signal", "", "Signaling server base URL (e.g. wss://portal.example.com/ws)")
	signalSecret := fs.String("signal-secret", "", "Shared signaling secret (>=16 bytes; prefer SIGNAL_SECRET_FILE or SIGNAL_SECRET)")
	allowInsecureSignal := fs.Bool("allow-insecure-signal", false, "Allow sending SIGNAL_SECRET over plaintext non-loopback ws:// (dev only)")
	forceRekey := fs.Bool("force-rekey", false, "Force update bound Ed25519 key on signaling server (requires SIGNAL_SECRET)")
	accessSecret := fs.String("access-secret", "", "Visitor access password (prefer ACCESS_SECRET_FILE or ACCESS_SECRET)")
	allowPublic := fs.Bool("allow-public", false, "Explicitly permit visitor connections without ACCESS_SECRET")
	identityKey := fs.String("identity-key", "", "Path to persistent Ed25519 private key PEM")
	stateFile := fs.String("state-file", "", "Optional path for persistent capability revocation state JSON")
	ephemeralID := fs.Bool("ephemeral-identity", false, "Use ephemeral in-memory Ed25519 identity (breaks pinned links across restarts)")
	targetURL := fs.String("target", "", "Backend HTTP/HTTPS target URL (e.g. http://127.0.0.1:8080)")
	dirPath := fs.String("dir", "", "Serve a local directory read-only via os.Root adapter")
	filePath := fs.String("file", "", "Serve a single local file read-only via os.Root adapter")
	hideDotfiles := fs.Bool("hide-dotfiles", true, "Hide dotfiles and symlinks pointing to dotfiles in -dir/-file mode")
	fileInlineActive := fs.Bool("file-inline-active", false, "Allow inline script execution on static files (disables CSP: sandbox)")
	followSymlinks := fs.Bool("follow-symlinks", false, "Allow following in-root symlinks in -dir/-file mode (default false: Fail-Closed O_NOFOLLOW)")
	upstreamHost := fs.String("upstream-host", "", "Optional Host header override (RFC 9110 host[:port]) for virtual-host -target backends")
	proxyURLRaw := fs.String("proxy", "", "Optional outbound HTTP/SOCKS proxy URL for -target (use standard HTTPS_PROXY/HTTP_PROXY env vars for signaling egress)")
	sni := fs.String("sni", "", "Optional TLS SNI override for HTTPS -target")
	insecureTarget := fs.Bool("insecure-target", false, "Skip TLS verification for self-signed HTTPS -target ONLY")
	iceMDNS := fs.Bool("ice-mdns", true, "Obfuscate local LAN/Docker/VPN host ICE candidates via mDNS")
	stunServers := fs.String("stun-servers", "", "Comma-separated STUN server URLs (default built-in STUN; set 'none' to disable)")
	turnURL := fs.String("turn-url", "", "Optional TURN server URL (turn: or turns:)")
	turnUser := fs.String("turn-user", "", "Optional TURN username")
	turnPass := fs.String("turn-pass", "", "Optional TURN password (prefer TURN_PASS_FILE or TURN_PASS)")
	maxStreams := fs.Int("max-streams", 0, "Max concurrent global streams (default 512)")
	metricsAddr := fs.String("metrics-addr", "", "Optional Prometheus /metrics + /healthz listen address (prefer loopback)")
	portalURL := fs.String("portal-url", "", "Portal base URL for printing pinned/share links")
	crossOriginIsolated := fs.Bool("cross-origin-isolated", false, "Request Cross-Origin Isolation (COOP/COEP for SharedArrayBuffer apps; default false)")

	mintLink := fs.String("mint-link", "", "Mint a scoped Ed25519 capability share link with duration (e.g. 2h, 7d) and exit")
	mintPath := fs.String("mint-path", "", "Optional path prefix scope for -mint-link (e.g. /public)")
	mintReadonly := fs.Bool("mint-readonly", false, "Restrict -mint-link to GET/HEAD/OPTIONS only (blocks WS)")
	mintMaxConns := fs.Int("mint-max-conns", 0, "Optional max concurrent connections for -mint-link")
	revokeCap := fs.String("revoke-cap", "", "Revoke a capability token by JTI in the persistent state file and exit")

	healthFlag := fs.Bool("health", false, "Probe local Agent /healthz endpoint and exit")
	healthURL := fs.String("health-url", "", "Optional custom URL for -health")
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
			return nil
		}
		return err
	}

	if *showVerShort || *showVerLong {
		fmt.Printf("webrtc-gateway-agent %s\n", Version)
		return nil
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected positional arguments: %v", fs.Args())
	}
	explicit := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { explicit[f.Name] = true })

	if explicit["mint-link"] && strings.TrimSpace(*mintLink) == "" {
		return errors.New("-mint-link requires a non-empty duration (e.g. 2h, 7d) (Fail-Closed)")
	}
	if explicit["revoke-cap"] && strings.TrimSpace(*revokeCap) == "" {
		return errors.New("-revoke-cap requires a non-empty capability JTI (Fail-Closed)")
	}
	oneShotCount := 0
	if *checkFlag {
		oneShotCount++
	}
	if *healthFlag {
		oneShotCount++
	}
	if explicit["mint-link"] || strings.TrimSpace(*mintLink) != "" {
		oneShotCount++
	}
	if explicit["revoke-cap"] || strings.TrimSpace(*revokeCap) != "" {
		oneShotCount++
	}
	if oneShotCount > 1 {
		return errors.New("-check, -health, -mint-link, and -revoke-cap are mutually exclusive (Fail-Closed)")
	}
	if !explicit["mint-link"] && strings.TrimSpace(*mintLink) == "" {
		if explicit["mint-path"] || explicit["mint-readonly"] || explicit["mint-max-conns"] {
			return errors.New("-mint-path, -mint-readonly, and -mint-max-conns require -mint-link (Fail-Closed)")
		}
	}
	if !*healthFlag && explicit["health-url"] {
		return errors.New("-health-url requires -health (Fail-Closed)")
	}

	var fileCfg agentFileConfig
	if cfgPath := config.ResolveExplicitConfigPath(*cfgFlag); cfgPath != "" {
		if err := config.LoadYAMLFile(cfgPath, &fileCfg); err != nil {
			return fmt.Errorf("failed to load config: %w", err)
		}
	}

	resolveStr := func(flagName, envName, fileVal, defaultVal string, ptr *string) {
		*ptr = config.ResolveString(*ptr, explicit[flagName], envName, fileVal, defaultVal)
	}
	resolveBoolWithSet := func(flagName, envName string, cfgPtr *bool, cfgBool, defaultVal bool, ptr *bool) (bool, error) {
		v, set, err := config.ResolveBool(*ptr, explicit[flagName], envName, cfgPtr, cfgBool, defaultVal)
		if err != nil {
			return false, err
		}
		*ptr = v
		return set, nil
	}
	resolveBool := func(flagName, envName string, cfgPtr *bool, cfgBool, defaultVal bool, ptr *bool) error {
		_, err := resolveBoolWithSet(flagName, envName, cfgPtr, cfgBool, defaultVal, ptr)
		return err
	}
	resolveInt := func(flagName, envName string, fileVal *int, defaultVal, minVal, maxVal int, ptr *int) error {
		v, err := config.ResolveIntPtr(*ptr, explicit[flagName], envName, fileVal, defaultVal, minVal, maxVal)
		if err != nil {
			return err
		}
		*ptr = v
		return nil
	}

	resolveStr("id", "NODE_ID", fileCfg.NodeID, "homeserver", nodeID)
	resolveStr("signal", "SIGNAL_URL", fileCfg.SignalURL, "ws://127.0.0.1:8888/ws", signalURL)
	if err := resolveBool("allow-insecure-signal", "ALLOW_INSECURE_SIGNAL", nil, fileCfg.AllowInsecureSignal, false, allowInsecureSignal); err != nil {
		return err
	}
	if err := resolveBool("force-rekey", "FORCE_REKEY", nil, fileCfg.ForceRekey, false, forceRekey); err != nil {
		return err
	}
	if err := resolveBool("allow-public", "ALLOW_PUBLIC", nil, fileCfg.AllowPublic, false, allowPublic); err != nil {
		return err
	}
	resolveStr("identity-key", "IDENTITY_KEY", fileCfg.IdentityKey, "", identityKey)
	resolveStr("state-file", "STATE_FILE", fileCfg.StateFile, "", stateFile)
	if err := resolveBool("ephemeral-identity", "EPHEMERAL_IDENTITY", nil, fileCfg.EphemeralIdentity, false, ephemeralID); err != nil {
		return err
	}
	resolveStr("target", "TARGET_URL", fileCfg.TargetURL, "", targetURL)
	resolveStr("dir", "DIR_PATH", fileCfg.DirPath, "", dirPath)
	resolveStr("file", "FILE_PATH", fileCfg.FilePath, "", filePath)
	hideDotfilesSet, err := resolveBoolWithSet("hide-dotfiles", "HIDE_DOTFILES", fileCfg.HideDotfiles, false, true, hideDotfiles)
	if err != nil {
		return err
	}
	fileInlineActiveSet, err := resolveBoolWithSet("file-inline-active", "FILE_INLINE_ACTIVE", nil, fileCfg.FileInlineActive, false, fileInlineActive)
	if err != nil {
		return err
	}
	followSymlinksSet, err := resolveBoolWithSet("follow-symlinks", "FOLLOW_SYMLINKS", nil, fileCfg.FollowSymlinks, false, followSymlinks)
	if err != nil {
		return err
	}
	*identityKey = strings.TrimSpace(*identityKey)
	*stateFile = strings.TrimSpace(*stateFile)
	*targetURL = strings.TrimSpace(*targetURL)
	*dirPath = strings.TrimSpace(*dirPath)
	*filePath = strings.TrimSpace(*filePath)
	resolveStr("upstream-host", "UPSTREAM_HOST", fileCfg.UpstreamHost, "", upstreamHost)
	resolveStr("proxy", "PROXY_URL", fileCfg.ProxyURL, "", proxyURLRaw)
	resolveStr("sni", "SNI", fileCfg.SNI, "", sni)
	if err := resolveBool("insecure-target", "INSECURE_TARGET", nil, fileCfg.InsecureTarget, false, insecureTarget); err != nil {
		return err
	}
	if err := resolveBool("ice-mdns", "ICE_MDNS", fileCfg.ICEMDNS, false, true, iceMDNS); err != nil {
		return err
	}
	resolveStr("stun-servers", "STUN_SERVERS", fileCfg.STUNServers, defaultSTUNServers, stunServers)
	resolveStr("turn-url", "TURN_URL", fileCfg.TURNURL, "", turnURL)
	resolveStr("turn-user", "TURN_USER", fileCfg.TURNUser, "", turnUser)
	if err := resolveInt("max-streams", "MAX_STREAMS", fileCfg.MaxStreams, agent.DefaultMaxGlobalStreams, 1, 16384, maxStreams); err != nil {
		return err
	}
	resolveStr("metrics-addr", "METRICS_ADDR", fileCfg.MetricsAddr, "", metricsAddr)
	resolveStr("portal-url", "PORTAL_URL", fileCfg.PortalURL, "", portalURL)
	if err := resolveBool("cross-origin-isolated", "CROSS_ORIGIN_ISOLATED", nil, fileCfg.CrossOriginIsolated, false, crossOriginIsolated); err != nil {
		return err
	}

	if *healthFlag {
		probeURL, err := resolveAgentHealthURL(
			config.ResolveString(*healthURL, explicit["health-url"], "HEALTH_URL", "", ""),
			*metricsAddr,
		)
		if err != nil {
			return err
		}
		if err := runAgentHealthCheck(probeURL); err != nil {
			return fmt.Errorf("health check failed: %w", err)
		}
		return nil
	}

	if *metricsAddr != "" {
		if err := validateTCPListenAddr(*metricsAddr); err != nil {
			return fmt.Errorf("invalid -metrics-addr %q: %w", *metricsAddr, err)
		}
	}

	normNodeID, ok := signaling.NormalizeAndValidateNodeID(*nodeID)
	if !ok {
		return fmt.Errorf("invalid node ID %q (must be lowercase alphanumeric/hyphen/dot, never sbx-*)", *nodeID)
	}
	*nodeID = normNodeID

	if hasTrailingPathSeparator(*identityKey) {
		return fmt.Errorf("invalid -identity-key %q: must be a file path, not a directory", *identityKey)
	}
	if hasTrailingPathSeparator(*stateFile) {
		return fmt.Errorf("invalid -state-file %q: must be a file path, not a directory", *stateFile)
	}
	if hasTrailingPathSeparator(*filePath) {
		return fmt.Errorf("invalid -file %q: must be a file path, not a directory", *filePath)
	}
	if *ephemeralID && *identityKey != "" {
		return errors.New("-ephemeral-identity and -identity-key are mutually exclusive (Fail-Closed)")
	}
	if *ephemeralID && *mintLink != "" {
		return errors.New("-mint-link cannot be used with -ephemeral-identity (Fail-Closed)")
	}
	if *mintMaxConns < 0 {
		return fmt.Errorf("-mint-max-conns cannot be negative (%d)", *mintMaxConns)
	}
	if *portalURL != "" {
		normPortalURL, perr := validatePortalURL(*portalURL)
		if perr != nil {
			return perr
		}
		*portalURL = normPortalURL
	}

	// Handle -revoke-cap strictly BEFORE loading/creating an Ed25519 identity key so
	// revoking a capability in a state file never creates a spurious private key on disk.
	if strings.TrimSpace(*revokeCap) != "" {
		if *ephemeralID {
			return errors.New("-revoke-cap requires persistent identity/state (cannot combine with -ephemeral-identity)")
		}
		statePath := strings.TrimSpace(*stateFile)
		if statePath == "" {
			keyPath := strings.TrimSpace(*identityKey)
			if keyPath == "" {
				cfgDir, err := os.UserConfigDir()
				if err != nil {
					return fmt.Errorf("cannot resolve user config dir for state file (pass -state-file or -identity-key): %w", err)
				}
				keyPath = filepath.Join(cfgDir, "webrtc-gateway", normNodeID+".ed25519.key")
			}
			statePath = keyPath + ".state.json"
		}
		return runRevokeCap(statePath, strings.TrimSpace(*revokeCap), os.Stdout, os.Stderr)
	}

	var mintDur time.Duration
	var normMintPath string
	if *mintLink != "" {
		var err error
		mintDur, err = parseFlexDuration(*mintLink)
		if err != nil {
			return fmt.Errorf("invalid -mint-link duration %q: %w", *mintLink, err)
		}
		normMintPath, err = normalizeMintPath(*mintPath)
		if err != nil {
			return fmt.Errorf("invalid -mint-path %q: %w", *mintPath, err)
		}
	}

	var identity *agent.Identity
	var idErr error
	identityDesc := ""
	if *ephemeralID {
		identity, idErr = agent.GenerateEphemeralIdentity()
		identityDesc = "ephemeral"
		if !*checkFlag {
			log.Printf("[Agent] WARNING: running with ephemeral Ed25519 identity; pinned URLs will break on restart")
		}
	} else {
		keyPath := *identityKey
		if keyPath == "" {
			cfgDir, err := os.UserConfigDir()
			if err != nil {
				return fmt.Errorf("cannot resolve user config dir for identity key (pass -identity-key or -ephemeral-identity): %w", err)
			}
			keyPath = filepath.Join(cfgDir, "webrtc-gateway", normNodeID+".ed25519.key")
		}
		if *checkFlag {
			loaded, exists, lerr := agent.LoadIdentityIfExists(keyPath)
			if lerr != nil {
				return fmt.Errorf("identity key error: %w", lerr)
			}
			if exists {
				identity = loaded
				identityDesc = "pk:" + identity.PKHash()
			} else {
				identity, idErr = agent.GenerateEphemeralIdentity()
				identityDesc = fmt.Sprintf("will-create(%s)", keyPath)
			}
		} else {
			identity, idErr = agent.LoadOrCreateIdentity(keyPath)
		}
	}
	if idErr != nil {
		return fmt.Errorf("identity key error: %w", idErr)
	}

	if *mintLink != "" {
		var jtiBuf [12]byte
		if _, err := rand.Read(jtiBuf[:]); err != nil {
			return fmt.Errorf("CSPRNG failure generating capability JTI: %w", err)
		}
		jti := "cap-" + base64.RawURLEncoding.EncodeToString(jtiBuf[:])
		payload := agent.CapabilityPayload{
			V:          agent.CapabilityVersion,
			JTI:        jti,
			Node:       normNodeID,
			Exp:        time.Now().Add(mintDur).Unix(),
			PathPrefix: normMintPath,
			Readonly:   *mintReadonly,
			MaxConns:   *mintMaxConns,
		}
		tok, err := identity.MintCapability(payload)
		if err != nil {
			return fmt.Errorf("mint capability failed: %w", err)
		}
		statePath := strings.TrimSpace(*stateFile)
		if statePath == "" && identity.KeyPath != "" {
			statePath = identity.KeyPath + ".state.json"
		}
		if statePath != "" {
			capStore, serr := agent.NewCapabilityStoreWithFile(statePath)
			if serr != nil {
				return fmt.Errorf("load capability state %q failed: %w", statePath, serr)
			}
			if terr := capStore.Track(payload); terr != nil {
				return fmt.Errorf("persist minted capability to %q failed: %w", statePath, terr)
			}
		}
		shareLink, usedPlaceholder := formatShareLink(*portalURL, normNodeID, identity.PKHash(), tok, payload.PathPrefix)
		if usedPlaceholder {
			fmt.Fprintln(os.Stderr, "[Agent] WARNING: -portal-url is not set; using placeholder https://portal.example.com (pass -portal-url with your Portal origin)")
		}
		fmt.Println(shareLink)
		return nil
	}

	resolvedSignalSecret, sigFromCLI, err := config.ResolveSecret(
		*signalSecret, explicit["signal-secret"],
		"SIGNAL_SECRET", "SIGNAL_SECRET_FILE", fileCfg.SignalSecret,
	)
	if err != nil {
		return err
	}
	if err := config.ValidateBearerSecret("SIGNAL_SECRET", resolvedSignalSecret, signaling.MinSignalSecretBytes); err != nil {
		return err
	}
	resolvedAccessSecret, accFromCLI, err := config.ResolveSecret(
		*accessSecret, explicit["access-secret"],
		"ACCESS_SECRET", "ACCESS_SECRET_FILE", fileCfg.AccessSecret,
	)
	if err != nil {
		return err
	}
	if err := config.ValidateSecret("ACCESS_SECRET", resolvedAccessSecret, 0); err != nil {
		return err
	}
	resolvedTurnPass, turnFromCLI, err := config.ResolveSecret(
		*turnPass, explicit["turn-pass"],
		"TURN_PASS", "TURN_PASS_FILE", fileCfg.TURNPass,
	)
	if err != nil {
		return err
	}
	if err := config.ValidateSecret("TURN_PASS", resolvedTurnPass, 0); err != nil {
		return err
	}
	if sigFromCLI || accFromCLI || turnFromCLI {
		log.Printf("[Agent] WARNING: secret passed via CLI flag (visible in process list); prefer *_FILE or environment variables")
	}

	parsedSTUN, err := parseSTUNServers(*stunServers)
	if err != nil {
		return fmt.Errorf("invalid -stun-servers: %w", err)
	}
	normalizedTurnURL, err := validateTURNConfig(*turnURL, *turnUser, resolvedTurnPass)
	if err != nil {
		return err
	}

	parsedProxyURL, err := parseTargetProxyURL(*proxyURLRaw)
	if err != nil {
		return err
	}

	modeCount := 0
	if *targetURL != "" {
		modeCount++
	}
	if *dirPath != "" {
		modeCount++
	}
	if *filePath != "" {
		modeCount++
	}
	if modeCount != 1 {
		return errors.New("specify exactly ONE of -target, -dir, or -file")
	}

	var httpProxy *proxy.HTTPProxy
	var wsProxy *proxy.WSProxy
	var staticHandler *proxy.StaticFSHandler

	if *targetURL != "" {
		if hideDotfilesSet || fileInlineActiveSet || followSymlinksSet {
			return errors.New("-hide-dotfiles, -file-inline-active, and -follow-symlinks are only valid with -dir or -file")
		}
		pol, err := proxy.NewDestinationPolicy(*targetURL, *upstreamHost)
		if err != nil {
			if errors.Is(err, proxy.ErrInvalidUpstreamHost) {
				return errors.New("invalid -upstream-host (must be valid RFC 9110 host[:port] without scheme, path, or userinfo)")
			}
			return fmt.Errorf("invalid -target URL: %w", err)
		}
		if pol.TargetScheme != "https" && (strings.TrimSpace(*sni) != "" || *insecureTarget) {
			return errors.New("-sni and -insecure-target are only valid for https:// -target URLs (Fail-Closed)")
		}
		httpProxy, err = proxy.NewHTTPProxy(proxy.HTTPProxyOptions{
			Policy:             pol,
			InsecureSkipVerify: *insecureTarget,
			SNI:                *sni,
			ProxyURL:           parsedProxyURL,
		})
		if err != nil {
			return fmt.Errorf("HTTPProxy init failed: %w", err)
		}
		wsProxy, err = proxy.NewWSProxy(proxy.WSProxyOptions{
			Policy:             pol,
			InsecureSkipVerify: *insecureTarget,
			SNI:                *sni,
			ProxyURL:           parsedProxyURL,
		})
		if err != nil {
			return fmt.Errorf("WSProxy init failed: %w", err)
		}
	} else {
		if strings.TrimSpace(*upstreamHost) != "" {
			return errors.New("-upstream-host is only valid with -target")
		}
		if parsedProxyURL != nil || strings.TrimSpace(*sni) != "" || *insecureTarget {
			return errors.New("-proxy, -sni, and -insecure-target are only valid with -target")
		}
		staticHandler, err = proxy.NewStaticFSHandler(proxy.StaticFSOptions{
			RootDir:        *dirPath,
			SingleFile:     *filePath,
			HideDotfiles:   *hideDotfiles,
			InlineActive:   *fileInlineActive,
			FollowSymlinks: *followSymlinks,
		})
		if err != nil {
			return fmt.Errorf("static os.Root init failed: %w", err)
		}
		defer staticHandler.Close()

		pol, err := proxy.NewDestinationPolicy("http://static.internal", "")
		if err != nil {
			return fmt.Errorf("static policy init failed: %w", err)
		}
		httpProxy, err = proxy.NewHTTPProxy(proxy.HTTPProxyOptions{
			Policy:          pol,
			CustomTransport: proxy.NewInProcessTransport(staticHandler),
		})
		if err != nil {
			return fmt.Errorf("static HTTPProxy init failed: %w", err)
		}
	}

	effectiveStateFile := *stateFile
	if *checkFlag {
		// Keep -check strictly read-only: validate an existing state file if present,
		// without creating new files or directories on disk.
		checkStatePath := strings.TrimSpace(effectiveStateFile)
		if checkStatePath == "" && identity.KeyPath != "" {
			checkStatePath = identity.KeyPath + ".state.json"
		}
		if checkStatePath != "" {
			if _, statErr := os.Stat(checkStatePath); statErr != nil {
				if os.IsNotExist(statErr) {
					effectiveStateFile = ""
					// Clear KeyPath on the temporary copy so agent.New does not derive a missing sibling path.
					identityCopy := *identity
					identityCopy.KeyPath = ""
					identity = &identityCopy
				} else {
					return fmt.Errorf("state file %q check failed: %w", checkStatePath, statErr)
				}
			}
		}
	}

	ag, err := agent.New(agent.Config{
		NodeID:              normNodeID,
		SignalURL:           *signalURL,
		SignalSecret:        resolvedSignalSecret,
		AllowInsecureSignal: *allowInsecureSignal,
		ForceRekey:          *forceRekey,
		AccessSecret:        resolvedAccessSecret,
		AllowPublic:         *allowPublic,
		Identity:            identity,
		StateFile:           effectiveStateFile,
		HTTPProxy:           httpProxy,
		WSProxy:             wsProxy,
		ICEMDNS:             *iceMDNS,
		STUNServers:         parsedSTUN,
		TURNURL:             normalizedTurnURL,
		TURNUser:            *turnUser,
		TURNPass:            resolvedTurnPass,
		MaxGlobalStream:     *maxStreams,
		CrossOriginIsolated: *crossOriginIsolated,
		ReadOnly:            *checkFlag,
	})
	if err != nil {
		return fmt.Errorf("startup rejected: %w", err)
	}
	// Clear plaintext secret references from startup config structs after SPAKE2+ verifier derivation.
	fileCfg.AccessSecret = ""
	fileCfg.SignalSecret = ""
	fileCfg.TURNPass = ""
	resolvedAccessSecret = ""
	*accessSecret = ""

	targetDisplay := cliLogSanitizer.Replace(*dirPath)
	if *filePath != "" {
		targetDisplay = cliLogSanitizer.Replace(*filePath)
	} else if *targetURL != "" {
		if tu, perr := url.Parse(*targetURL); perr == nil {
			targetDisplay = cliLogSanitizer.Replace(tu.Redacted())
		}
	}
	signalDisplay := formatSafeSignalURL(*signalURL)

	if *checkFlag {
		ag.Close()
		log.Printf("[Agent %s] Config check OK | Node=%s | Signal=%s | Identity=%s | Target=%s | mDNS=%v | Public=%v",
			Version, normNodeID, signalDisplay, identityDesc, targetDisplay, *iceMDNS, *allowPublic)
		return nil
	}

	var msrv *http.Server
	if *metricsAddr != "" {
		if !signaling.IsLoopbackBindAddr(*metricsAddr) {
			log.Printf("[Agent] WARNING: metrics-addr %q binds non-loopback; restrict access via firewall", *metricsAddr)
		}
		metricsLn, err := net.Listen("tcp", *metricsAddr)
		if err != nil {
			ag.Close()
			return fmt.Errorf("metrics listener on %q failed: %w", *metricsAddr, err)
		}
		mmux := http.NewServeMux()
		mmux.HandleFunc("/metrics", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				w.Header().Set("Allow", "GET, HEAD")
				http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
				return
			}
			w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
			if r.Method == http.MethodHead {
				w.WriteHeader(http.StatusOK)
				return
			}
			_, _ = fmt.Fprint(w, ag.Metrics().ExportPrometheus(ag.GlobalMemUsed()))
		})
		mmux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet && r.Method != http.MethodHead {
				w.Header().Set("Allow", "GET, HEAD")
				http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			statusStr := "ok"
			code := http.StatusOK
			if !ag.IsSignalingRegistered() {
				statusStr = "connecting"
				code = http.StatusServiceUnavailable
			}
			w.WriteHeader(code)
			if r.Method == http.MethodGet {
				_ = json.NewEncoder(w).Encode(struct {
					Status  string `json:"status"`
					Version string `json:"version"`
					Node    string `json:"node"`
				}{
					Status:  statusStr,
					Version: Version,
					Node:    normNodeID,
				})
			}
		})
		msrv = &http.Server{
			Addr:              *metricsAddr,
			Handler:           mmux,
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       10 * time.Second,
			WriteTimeout:      10 * time.Second,
			IdleTimeout:       30 * time.Second,
			MaxHeaderBytes:    64 * 1024,
		}
		go func() {
			log.Printf("[Agent] Metrics/Health listening on %s", metricsLn.Addr().String())
			if err := msrv.Serve(metricsLn); err != nil && err != http.ErrServerClosed {
				log.Printf("[Agent] Metrics error: %v", err)
			}
		}()
	}

	log.Printf("[Agent %s] Node=%s | Signal=%s | PK=%s | Target=%s | mDNS=%v | Public=%v",
		Version, normNodeID, signalDisplay, identity.PKHash(), targetDisplay, *iceMDNS, *allowPublic)
	if safePortalOrigin := formatSafePortalOrigin(*portalURL); safePortalOrigin != "" {
		log.Printf("[Agent] Pinned Portal URL: %s/#%s?pk=%s",
			safePortalOrigin, normNodeID, identity.PKHash())
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	loopErr := ag.RunSignalingLoop(ctx)
	if msrv != nil {
		sctx, scancel := context.WithTimeout(context.Background(), 3*time.Second)
		_ = msrv.Shutdown(sctx)
		scancel()
	}
	if loopErr != nil && ctx.Err() == nil {
		return fmt.Errorf("fatal signaling error: %w", loopErr)
	}
	log.Printf("[Agent] Clean shutdown complete.")
	return nil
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

var errAgentHealthNoEndpoint = errors.New("requires -metrics-addr / METRICS_ADDR or -health-url / HEALTH_URL")

func resolveAgentHealthURL(healthURL, metricsAddr string) (string, error) {
	probeURL := strings.TrimSpace(healthURL)
	if probeURL != "" {
		return probeURL, nil
	}
	rawAddr := strings.TrimSpace(metricsAddr)
	if rawAddr == "" {
		return "", errAgentHealthNoEndpoint
	}
	host, port, err := net.SplitHostPort(rawAddr)
	if err != nil {
		return "", fmt.Errorf("invalid -metrics-addr %q: %w", rawAddr, err)
	}
	switch host {
	case "", "0.0.0.0":
		host = "127.0.0.1"
	case "::":
		host = "::1"
	}
	return "http://" + net.JoinHostPort(host, port) + "/healthz", nil
}

func runAgentHealthCheck(probeURL string) error {
	client := &http.Client{
		Timeout:   5 * time.Second,
		Transport: &http.Transport{Proxy: nil},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Get(probeURL)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	rawBody, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if err != nil {
		return fmt.Errorf("read health response: %w", err)
	}
	var payload struct {
		Status string `json:"status"`
	}
	if err := json.Unmarshal(rawBody, &payload); err != nil || payload.Status != "ok" {
		return errors.New("unexpected health payload (expected JSON status=\"ok\")")
	}
	return nil
}

func normalizeMintPath(raw string) (string, error) {
	return agent.NormalizeAndValidateCapPathPrefix(raw)
}

// formatShareLink constructs a capability share URL, appending &path= for non-root path prefixes (P1-5 / G11).
func formatShareLink(portalURL, nodeID, pkHash, tok, pathPrefix string) (link string, usedPlaceholder bool) {
	base := strings.TrimRight(strings.TrimSpace(portalURL), "/")
	if base == "" {
		base = "https://portal.example.com"
		usedPlaceholder = true
	}
	link = fmt.Sprintf("%s/#%s?pk=%s&cap=%s", base, url.PathEscape(nodeID), url.QueryEscape(pkHash), url.QueryEscape(tok))
	if pathPrefix != "" && pathPrefix != "/" {
		link += "&path=" + url.QueryEscape(pathPrefix)
	}
	return link, usedPlaceholder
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
			Flags: []string{"config", "metrics-addr", "check", "v", "version"},
		},
		{
			Title: "One-Shot Management Commands",
			Flags: []string{"mint-link", "mint-path", "mint-readonly", "mint-max-conns", "revoke-cap", "health", "health-url"},
		},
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

func runRevokeCap(statePath, jti string, stdout, stderr io.Writer) error {
	_, statErr := os.Stat(statePath)
	stateExisted := statErr == nil
	capStore, serr := agent.NewCapabilityStoreWithFile(statePath)
	if serr != nil {
		return fmt.Errorf("load capability state %q failed: %w", statePath, serr)
	}
	knownRecord := capStore.HasRecord(jti)
	alreadyRevoked := capStore.IsRevoked(jti)
	if rerr := capStore.Revoke(jti); rerr != nil {
		return fmt.Errorf("revoke capability %q failed: %w", jti, rerr)
	}
	if !stateExisted {
		fmt.Fprintf(stderr, "[Agent] WARNING: capability state file %q did not exist and was newly created; verify -id / -identity-key / -state-file matches the running Agent\n", statePath)
	} else if !knownRecord && !alreadyRevoked {
		fmt.Fprintf(stderr, "[Agent] WARNING: capability %q was not found in %q (offline revocation tombstone recorded; verify JTI and -id / -state-file)\n", jti, statePath)
	}
	fmt.Fprintf(stdout, "revoked %s (state: %s)\n", jti, statePath)
	return nil
}
