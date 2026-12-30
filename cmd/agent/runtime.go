package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"webrtc-gateway/pkg/agent"
	"webrtc-gateway/pkg/config"
	"webrtc-gateway/pkg/proxy"
	"webrtc-gateway/pkg/signaling"
)

type agentReadyPayload struct {
	Component   string `json:"component"`
	Version     string `json:"version"`
	PID         int    `json:"pid"`
	Node        string `json:"node"`
	PKHash      string `json:"pk_hash"`
	MetricsAddr string `json:"metrics_addr"`
}

type agentHealthPayload struct {
	Status  string `json:"status"`
	Version string `json:"version"`
	Node    string `json:"node"`
	PKHash  string `json:"pk_hash"`
}

type resolvedAgentSecrets struct {
	signalSecret string
	accessSecret string
	turnPass     string
}

func runAgentHealthMode(cfg *agentConfig) error {
	probeURL, err := resolveAgentHealthURL(
		config.ResolveString(cfg.healthURL, cfg.explicit["health-url"], "HEALTH_URL", "", ""),
		cfg.metricsAddr,
	)
	if err != nil {
		return err
	}
	if err := runAgentHealthCheck(probeURL); err != nil {
		return fmt.Errorf("health check failed: %w", err)
	}
	return nil
}

func validateAgentStartupFlags(cfg *agentConfig) (string, error) {
	if cfg.metricsAddr != "" {
		if err := validateTCPListenAddr(cfg.metricsAddr); err != nil {
			return "", fmt.Errorf("invalid -metrics-addr %q: %w", cfg.metricsAddr, err)
		}
	}
	if err := config.ValidateReadyFilePath(cfg.readyFile); err != nil {
		return "", err
	}
	normNodeID, ok := signaling.NormalizeAndValidateNodeID(cfg.nodeID)
	if !ok {
		return "", fmt.Errorf("invalid node ID %q (must be lowercase alphanumeric/hyphen/dot, never sbx-*)", cfg.nodeID)
	}
	cfg.nodeID = normNodeID

	if hasTrailingPathSeparator(cfg.identityKey) {
		return "", fmt.Errorf("invalid -identity-key %q: must be a file path, not a directory", cfg.identityKey)
	}
	if hasTrailingPathSeparator(cfg.stateFile) {
		return "", fmt.Errorf("invalid -state-file %q: must be a file path, not a directory", cfg.stateFile)
	}
	if hasTrailingPathSeparator(cfg.filePath) {
		return "", fmt.Errorf("invalid -file %q: must be a file path, not a directory", cfg.filePath)
	}
	if cfg.ephemeralID && cfg.identityKey != "" {
		return "", errors.New("-ephemeral-identity and -identity-key are mutually exclusive (Fail-Closed)")
	}
	if cfg.ephemeralID && cfg.mintLink != "" {
		return "", errors.New("-mint-link cannot be used with -ephemeral-identity (Fail-Closed)")
	}
	if cfg.mintMax < 0 {
		return "", fmt.Errorf("-mint-max-conns cannot be negative (%d)", cfg.mintMax)
	}
	if cfg.portalURL != "" {
		normPortalURL, perr := validatePortalURL(cfg.portalURL)
		if perr != nil {
			return "", perr
		}
		cfg.portalURL = normPortalURL
	}
	return normNodeID, nil
}

func runAgentRevokeMode(cfg *agentConfig, normNodeID string) error {
	if cfg.ephemeralID {
		return errors.New("-revoke-cap requires persistent identity/state (cannot combine with -ephemeral-identity)")
	}
	statePath := strings.TrimSpace(cfg.stateFile)
	if statePath == "" {
		keyPath := strings.TrimSpace(cfg.identityKey)
		if keyPath == "" {
			cfgDir, err := os.UserConfigDir()
			if err != nil {
				return fmt.Errorf("cannot resolve user config dir for state file (pass -state-file or -identity-key): %w", err)
			}
			keyPath = filepath.Join(cfgDir, "webrtc-gateway", normNodeID+".ed25519.key")
		}
		statePath = keyPath + ".state.json"
	}
	return runRevokeCap(statePath, strings.TrimSpace(cfg.revokeCap), os.Stdout, os.Stderr)
}

func resolveAgentIdentity(cfg *agentConfig, normNodeID string) (*agent.Identity, string, error) {
	if cfg.ephemeralID {
		id, err := agent.GenerateEphemeralIdentity()
		if err != nil {
			return nil, "", fmt.Errorf("identity key error: %w", err)
		}
		if !cfg.checkFlag {
			slog.Warn("Running with ephemeral Ed25519 identity; pinned URLs will break on restart", "component", "agent")
		}
		return id, "ephemeral", nil
	}
	keyPath := cfg.identityKey
	if keyPath == "" {
		cfgDir, err := os.UserConfigDir()
		if err != nil {
			return nil, "", fmt.Errorf("cannot resolve user config dir for identity key (pass -identity-key or -ephemeral-identity): %w", err)
		}
		keyPath = filepath.Join(cfgDir, "webrtc-gateway", normNodeID+".ed25519.key")
	}
	if cfg.checkFlag {
		loaded, exists, lerr := agent.LoadIdentityIfExists(keyPath)
		if lerr != nil {
			return nil, "", fmt.Errorf("identity key error: %w", lerr)
		}
		if exists {
			return loaded, "pk:" + loaded.PKHash(), nil
		}
		id, err := agent.GenerateEphemeralIdentity()
		if err != nil {
			return nil, "", fmt.Errorf("identity key error: %w", err)
		}
		return id, fmt.Sprintf("will-create(%s)", keyPath), nil
	}
	id, err := agent.LoadOrCreateIdentity(keyPath)
	if err != nil {
		return nil, "", fmt.Errorf("identity key error: %w", err)
	}
	return id, "", nil
}

func resolveAgentSecrets(cfg *agentConfig) (*resolvedAgentSecrets, error) {
	resolvedSignalSecret, sigFromCLI, err := config.ResolveSecret(
		cfg.signalSecretRaw, cfg.explicit["signal-secret"],
		"SIGNAL_SECRET", "SIGNAL_SECRET_FILE", cfg.fileCfg.SignalSecret,
	)
	if err != nil {
		return nil, err
	}
	if err := config.ValidateBearerSecret("SIGNAL_SECRET", resolvedSignalSecret, signaling.MinSignalSecretBytes); err != nil {
		return nil, err
	}
	if cfg.forceRekey && resolvedSignalSecret == "" {
		return nil, errors.New("-force-rekey requires SIGNAL_SECRET (Fail-Closed)")
	}
	resolvedAccessSecret, accFromCLI, err := config.ResolveSecret(
		cfg.accessSecretRaw, cfg.explicit["access-secret"],
		"ACCESS_SECRET", "ACCESS_SECRET_FILE", cfg.fileCfg.AccessSecret,
	)
	if err != nil {
		return nil, err
	}
	if err := config.ValidateSecret("ACCESS_SECRET", resolvedAccessSecret, 0); err != nil {
		return nil, err
	}
	resolvedTurnPass, turnFromCLI, err := config.ResolveSecret(
		cfg.turnPassRaw, cfg.explicit["turn-pass"],
		"TURN_PASS", "TURN_PASS_FILE", cfg.fileCfg.TURNPass,
	)
	if err != nil {
		return nil, err
	}
	if err := config.ValidateSecret("TURN_PASS", resolvedTurnPass, 0); err != nil {
		return nil, err
	}
	if sigFromCLI || accFromCLI || turnFromCLI {
		slog.Warn("Secret passed via CLI flag (visible in process list); prefer *_FILE or environment variables", "component", "agent")
	}
	return &resolvedAgentSecrets{
		signalSecret: resolvedSignalSecret,
		accessSecret: resolvedAccessSecret,
		turnPass:     resolvedTurnPass,
	}, nil
}

func initAgentBackends(cfg *agentConfig, parsedProxyURL *url.URL, onUpstreamError func()) (*proxy.HTTPProxy, *proxy.WSProxy, func(), error) {
	modeCount := 0
	if cfg.targetURL != "" {
		modeCount++
	}
	if cfg.dirPath != "" {
		modeCount++
	}
	if cfg.filePath != "" {
		modeCount++
	}
	if modeCount != 1 {
		return nil, nil, nil, errors.New("specify exactly ONE of -target, -dir, or -file")
	}

	if cfg.targetURL != "" {
		return initTargetBackends(cfg, parsedProxyURL, onUpstreamError)
	}
	return initStaticBackends(cfg, parsedProxyURL, onUpstreamError)
}

func initTargetBackends(cfg *agentConfig, parsedProxyURL *url.URL, onUpstreamError func()) (*proxy.HTTPProxy, *proxy.WSProxy, func(), error) {
	if cfg.hideDotfilesSet || cfg.fileInlineActiveSet || cfg.followSymlinksSet {
		return nil, nil, nil, errors.New("-hide-dotfiles, -file-inline-active, and -follow-symlinks are only valid with -dir or -file")
	}
	pol, err := proxy.NewDestinationPolicy(cfg.targetURL, cfg.upstreamHost)
	if err != nil {
		if errors.Is(err, proxy.ErrInvalidUpstreamHost) {
			return nil, nil, nil, errors.New("invalid -upstream-host (must be valid RFC 9110 host[:port] without scheme, path, or userinfo)")
		}
		return nil, nil, nil, fmt.Errorf("invalid -target URL: %w", err)
	}
	if pol.TargetScheme != "https" && (strings.TrimSpace(cfg.sni) != "" || cfg.insecureTarget) {
		return nil, nil, nil, errors.New("-sni and -insecure-target are only valid for https:// -target URLs (Fail-Closed)")
	}
	httpProxy, err := proxy.NewHTTPProxy(proxy.HTTPProxyOptions{
		Policy:             pol,
		InsecureSkipVerify: cfg.insecureTarget,
		SNI:                cfg.sni,
		ProxyURL:           parsedProxyURL,
		OnUpstreamError:    onUpstreamError,
	})
	if err != nil {
		return nil, nil, nil, fmt.Errorf("HTTPProxy init failed: %w", err)
	}
	wsProxy, err := proxy.NewWSProxy(proxy.WSProxyOptions{
		Policy:             pol,
		InsecureSkipVerify: cfg.insecureTarget,
		SNI:                cfg.sni,
		ProxyURL:           parsedProxyURL,
		OnUpstreamError:    onUpstreamError,
	})
	if err != nil {
		return nil, nil, nil, fmt.Errorf("WSProxy init failed: %w", err)
	}
	return httpProxy, wsProxy, func() {}, nil
}

func initStaticBackends(cfg *agentConfig, parsedProxyURL *url.URL, onUpstreamError func()) (*proxy.HTTPProxy, *proxy.WSProxy, func(), error) {
	if strings.TrimSpace(cfg.upstreamHost) != "" {
		return nil, nil, nil, errors.New("-upstream-host is only valid with -target")
	}
	if parsedProxyURL != nil || strings.TrimSpace(cfg.sni) != "" || cfg.insecureTarget {
		return nil, nil, nil, errors.New("-proxy, -sni, and -insecure-target are only valid with -target")
	}
	staticHandler, err := proxy.NewStaticFSHandler(proxy.StaticFSOptions{
		RootDir:        cfg.dirPath,
		SingleFile:     cfg.filePath,
		HideDotfiles:   cfg.hideDotfiles,
		InlineActive:   cfg.fileInlineActive,
		FollowSymlinks: cfg.followSymlinks,
	})
	if err != nil {
		return nil, nil, nil, fmt.Errorf("static os.Root init failed: %w", err)
	}
	pol, err := proxy.NewDestinationPolicy("http://static.internal", "")
	if err != nil {
		_ = staticHandler.Close()
		return nil, nil, nil, fmt.Errorf("static policy init failed: %w", err)
	}
	httpProxy, err := proxy.NewHTTPProxy(proxy.HTTPProxyOptions{
		Policy:          pol,
		CustomTransport: proxy.NewInProcessTransport(staticHandler),
		OnUpstreamError: onUpstreamError,
	})
	if err != nil {
		_ = staticHandler.Close()
		return nil, nil, nil, fmt.Errorf("static HTTPProxy init failed: %w", err)
	}
	return httpProxy, nil, func() { _ = staticHandler.Close() }, nil
}

func prepareCheckStateFile(cfg *agentConfig, identity *agent.Identity) (string, *agent.Identity, error) {
	effectiveStateFile := cfg.stateFile
	if !cfg.checkFlag {
		return effectiveStateFile, identity, nil
	}
	// Keep -check strictly read-only: validate an existing state file if present,
	// without creating new files or directories on disk.
	checkStatePath := strings.TrimSpace(effectiveStateFile)
	if checkStatePath == "" && identity.KeyPath != "" {
		checkStatePath = identity.KeyPath + ".state.json"
	}
	if checkStatePath == "" {
		return effectiveStateFile, identity, nil
	}
	if _, statErr := os.Stat(filepath.Clean(checkStatePath)); statErr != nil { // #nosec G703 -- operator-configured capability state file path
		if os.IsNotExist(statErr) {
			// Clear KeyPath on the temporary copy so agent.New does not derive a missing sibling path.
			identityCopy := *identity
			identityCopy.KeyPath = ""
			return "", &identityCopy, nil
		}
		return "", nil, fmt.Errorf("state file %q check failed: %w", checkStatePath, statErr)
	}
	return effectiveStateFile, identity, nil
}

func formatTargetDisplay(cfg *agentConfig) string {
	targetDisplay := cliLogSanitizer.Replace(cfg.dirPath)
	if cfg.filePath != "" {
		return cliLogSanitizer.Replace(cfg.filePath)
	}
	if cfg.targetURL != "" {
		if tu, perr := url.Parse(cfg.targetURL); perr == nil {
			return cliLogSanitizer.Replace(tu.Redacted())
		}
	}
	return targetDisplay
}

func clearStartupSecrets(cfg *agentConfig, secrets *resolvedAgentSecrets) {
	// Clear plaintext secret references from startup config structs after SPAKE2+ verifier derivation.
	cfg.fileCfg.AccessSecret = ""
	cfg.fileCfg.SignalSecret = ""
	cfg.fileCfg.TURNPass = ""
	cfg.accessSecretRaw = ""
	cfg.signalSecretRaw = ""
	cfg.turnPassRaw = ""
	if secrets != nil {
		secrets.accessSecret = ""
		secrets.signalSecret = ""
		secrets.turnPass = ""
	}
}

func runAgentServingLoop(cfg *agentConfig, stdin io.Reader, normNodeID string, identity *agent.Identity, signalDisplay, targetDisplay string, ag *agent.Agent) error {
	ctx, stop := config.WithGracefulShutdown(context.Background(), cfg.exitOnStdinEOF, stdin)
	defer stop()

	var msrv *http.Server
	var metricsLn net.Listener
	boundMetricsAddr := ""
	if cfg.metricsAddr != "" {
		if !signaling.IsLoopbackBindAddr(cfg.metricsAddr) {
			slog.Warn("metrics-addr binds non-loopback; restrict access via firewall", "component", "agent", "metrics_addr", cfg.metricsAddr)
		}
		var lc net.ListenConfig
		var lerr error
		metricsLn, lerr = lc.Listen(ctx, "tcp", cfg.metricsAddr)
		if lerr != nil {
			return fmt.Errorf("metrics listener on %q failed: %w", cfg.metricsAddr, lerr)
		}
		boundMetricsAddr = metricsLn.Addr().String()
		msrv = newAgentMetricsServer(cfg.metricsAddr, normNodeID, identity.PKHash(), ag)
	}

	if ctx.Err() != nil {
		if metricsLn != nil {
			_ = metricsLn.Close()
		}
		return nil
	}

	if cfg.readyFile != "" {
		if err := config.WriteReadyFile(cfg.readyFile, agentReadyPayload{
			Component:   "agent",
			Version:     Version,
			PID:         os.Getpid(),
			Node:        normNodeID,
			PKHash:      identity.PKHash(),
			MetricsAddr: boundMetricsAddr,
		}); err != nil {
			if metricsLn != nil {
				_ = metricsLn.Close()
			}
			return err
		}
		defer config.RemoveReadyFile(cfg.readyFile)
	}

	if msrv != nil && metricsLn != nil {
		go func(ln net.Listener) {
			slog.Info("Metrics/Health listening", "component", "agent", "addr", ln.Addr().String())
			if err := msrv.Serve(ln); err != nil && err != http.ErrServerClosed {
				slog.Error("Metrics server error", "component", "agent", "err", err)
			}
		}(metricsLn)
	}

	slog.Info("Agent starting",
		"component", "agent",
		"version", Version,
		"node", normNodeID,
		"signal", signalDisplay,
		"pk", identity.PKHash(),
		"target", targetDisplay,
		"mdns", cfg.iceMDNS,
		"public", cfg.allowPublic,
	)
	if safePortalOrigin := formatSafePortalOrigin(cfg.portalURL); safePortalOrigin != "" {
		slog.Info("Pinned Portal URL",
			"component", "agent",
			"url", fmt.Sprintf("%s/#%s?pk=%s", safePortalOrigin, normNodeID, identity.PKHash()),
		)
	}

	loopErr := ag.RunSignalingLoop(ctx)
	if msrv != nil {
		sctx, scancel := context.WithTimeout(context.Background(), 3*time.Second)
		_ = msrv.Shutdown(sctx)
		scancel()
	}
	if loopErr != nil && ctx.Err() == nil {
		return fmt.Errorf("fatal signaling error: %w", loopErr)
	}
	slog.Info("Clean shutdown complete", "component", "agent")
	return nil
}

func runAgentWithIO(args []string, stdin io.Reader, logOut io.Writer) error {
	cfg, err := parseAgentConfig(args)
	if err != nil {
		return err
	}
	if cfg.showHelp {
		return nil
	}
	if cfg.showVersion {
		fmt.Printf("webrtc-gateway-agent %s\n", Version)
		return nil
	}

	config.ConfigureLogger(logOut, cfg.logLevel, cfg.logFormat)

	if cfg.healthFlag {
		return runAgentHealthMode(cfg)
	}
	normNodeID, err := validateAgentStartupFlags(cfg)
	if err != nil {
		return err
	}

	// Handle -revoke-cap strictly BEFORE loading/creating an Ed25519 identity key so
	// revoking a capability in a state file never creates a spurious private key on disk.
	if strings.TrimSpace(cfg.revokeCap) != "" {
		return runAgentRevokeMode(cfg, normNodeID)
	}

	var mintDur time.Duration
	var normMintPath string
	if cfg.mintLink != "" {
		mintDur, err = parseFlexDuration(cfg.mintLink)
		if err != nil {
			return fmt.Errorf("invalid -mint-link duration %q: %w", cfg.mintLink, err)
		}
		normMintPath, err = normalizeMintPath(cfg.mintPath)
		if err != nil {
			return fmt.Errorf("invalid -mint-path %q: %w", cfg.mintPath, err)
		}
	}

	identity, identityDesc, err := resolveAgentIdentity(cfg, normNodeID)
	if err != nil {
		return err
	}
	if cfg.mintLink != "" {
		return runMintLink(cfg, normNodeID, identity, mintDur, normMintPath)
	}

	secrets, err := resolveAgentSecrets(cfg)
	if err != nil {
		return err
	}
	defer clearStartupSecrets(cfg, secrets)
	parsedSTUN, err := parseSTUNServers(cfg.stunServers)
	if err != nil {
		return fmt.Errorf("invalid -stun-servers: %w", err)
	}
	normalizedTurnURL, err := validateTURNConfig(cfg.turnURL, cfg.turnUser, secrets.turnPass)
	if err != nil {
		return err
	}
	parsedProxyURL, err := parseTargetProxyURL(cfg.proxyURLRaw)
	if err != nil {
		return err
	}

	agentMetrics := &agent.Metrics{Version: Version}
	httpProxy, wsProxy, backendCleanup, err := initAgentBackends(cfg, parsedProxyURL, func() {
		agentMetrics.UpstreamErrorsTotal.Add(1)
	})
	if err != nil {
		return err
	}
	defer backendCleanup()

	effectiveStateFile, effectiveIdentity, err := prepareCheckStateFile(cfg, identity)
	if err != nil {
		return err
	}

	ag, err := agent.New(agent.Config{
		NodeID:              normNodeID,
		SignalURL:           cfg.signalURL,
		SignalSecret:        secrets.signalSecret,
		AllowInsecureSignal: cfg.allowInsecureSignal,
		ForceRekey:          cfg.forceRekey,
		AccessSecret:        secrets.accessSecret,
		AllowPublic:         cfg.allowPublic,
		Identity:            effectiveIdentity,
		StateFile:           effectiveStateFile,
		HTTPProxy:           httpProxy,
		WSProxy:             wsProxy,
		ICEMDNS:             cfg.iceMDNS,
		STUNServers:         parsedSTUN,
		TURNURL:             normalizedTurnURL,
		TURNUser:            cfg.turnUser,
		TURNPass:            secrets.turnPass,
		MaxGlobalStream:     cfg.maxStreams,
		CrossOriginIsolated: cfg.crossOriginIsolated,
		ReadOnly:            cfg.checkFlag,
		Version:             Version,
		Metrics:             agentMetrics,
	})
	if err != nil {
		return fmt.Errorf("startup rejected: %w", err)
	}
	defer ag.Close()
	clearStartupSecrets(cfg, secrets)

	targetDisplay := formatTargetDisplay(cfg)
	signalDisplay := formatSafeSignalURL(cfg.signalURL)
	if cfg.checkFlag {
		ag.Close()
		slog.Info("Config check OK",
			"component", "agent",
			"version", Version,
			"node", normNodeID,
			"signal", signalDisplay,
			"identity", identityDesc,
			"target", targetDisplay,
			"mdns", cfg.iceMDNS,
			"public", cfg.allowPublic,
		)
		return nil
	}
	return runAgentServingLoop(cfg, stdin, normNodeID, effectiveIdentity, signalDisplay, targetDisplay, ag)
}

func newAgentMetricsServer(addr, normNodeID, pkHash string, ag *agent.Agent) *http.Server {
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
			if err := json.NewEncoder(w).Encode(agentHealthPayload{
				Status:  statusStr,
				Version: Version,
				Node:    normNodeID,
				PKHash:  pkHash,
			}); err != nil {
				slog.Debug("Write /healthz response failed", "component", "agent", "err", err)
			}
		}
	})
	return &http.Server{
		Addr:              addr,
		Handler:           mmux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    64 * 1024,
	}
}
