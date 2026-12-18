package main

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"time"

	"webrtc-gateway/pkg/config"
	"webrtc-gateway/pkg/signaling"
	"webrtc-gateway/web"
)

type signalReadyPayload struct {
	Component   string `json:"component"`
	Version     string `json:"version"`
	PID         int    `json:"pid"`
	Addr        string `json:"addr"`
	TLS         bool   `json:"tls"`
	MetricsAddr string `json:"metrics_addr"`
}

func runSignalWithIO(args []string, stdin io.Reader, logOut io.Writer) error {
	cfg, err := parseSignalConfig(args)
	if err != nil {
		return err
	}
	if cfg.showHelp {
		return nil
	}
	if cfg.showVersion {
		fmt.Printf("webrtc-gateway-signal %s\n", Version)
		return nil
	}

	config.ConfigureLogger(logOut, cfg.logLevel, cfg.logFormat)

	if cfg.healthFlag {
		tlsOn := cfg.tlsAuto || (cfg.tlsCert != "" && cfg.tlsKey != "")
		resolvedHealthURL := config.ResolveString(cfg.healthURL, cfg.explicit["health-url"], "HEALTH_URL", "", "")
		if err := signaling.RunHealthCheck(cfg.addr, tlsOn, resolvedHealthURL); err != nil {
			return fmt.Errorf("health check failed: %w", err)
		}
		return nil
	}

	if hasTrailingPathSeparator(cfg.boundKeysFile) {
		return fmt.Errorf("invalid -bound-keys-file %q: must be a file path, not a directory", cfg.boundKeysFile)
	}
	if hasTrailingPathSeparator(cfg.nodeSecretsFile) {
		return fmt.Errorf("invalid -node-secrets-file %q: must be a file path, not a directory", cfg.nodeSecretsFile)
	}
	if hasTrailingPathSeparator(cfg.tlsCert) {
		return fmt.Errorf("invalid -tls-cert %q: must be a file path, not a directory", cfg.tlsCert)
	}
	if hasTrailingPathSeparator(cfg.tlsKey) {
		return fmt.Errorf("invalid -tls-key %q: must be a file path, not a directory", cfg.tlsKey)
	}
	if err := config.ValidateReadyFilePath(cfg.readyFile); err != nil {
		return err
	}
	if _, err := parseTCPListenPort(cfg.addr); err != nil {
		return fmt.Errorf("invalid -addr %q: %w", cfg.addr, err)
	}
	if cfg.metricsAddr != "" {
		if _, err := parseTCPListenPort(cfg.metricsAddr); err != nil {
			return fmt.Errorf("invalid -metrics-addr %q: %w", cfg.metricsAddr, err)
		}
		if listenAddrsConflict(cfg.addr, cfg.metricsAddr) {
			return fmt.Errorf("-addr (%q) and -metrics-addr (%q) listen on conflicting endpoints (Fail-Closed)", cfg.addr, cfg.metricsAddr)
		}
	}

	resolvedSecret, fromCLI, err := config.ResolveSecret(
		cfg.signalSecretRaw, cfg.explicit["signal-secret"],
		"SIGNAL_SECRET", "SIGNAL_SECRET_FILE", cfg.fileCfg.SignalSecret,
	)
	if err != nil {
		return err
	}
	if fromCLI {
		slog.Warn("-signal-secret passed via CLI args (visible in process list); prefer SIGNAL_SECRET_FILE or SIGNAL_SECRET env", "component", "signal")
	}

	var nodeSecrets map[string]string
	if cfg.nodeSecretsFile != "" {
		if err := config.LoadYAMLFile(cfg.nodeSecretsFile, &nodeSecrets); err != nil {
			return fmt.Errorf("failed to load node-secrets-file: %w", err)
		}
		if len(nodeSecrets) == 0 {
			return fmt.Errorf("node-secrets-file %q is empty (Fail-Closed)", cfg.nodeSecretsFile)
		}
	}

	var allowForceRekeyPtr *bool
	if cfg.allowForceRekeySet {
		v := cfg.allowForceRekey
		allowForceRekeyPtr = &v
	}

	srv, err := signaling.NewSignalServer(signaling.ServerOptions{
		Addr:                 cfg.addr,
		StaticDir:            cfg.staticDir,
		StaticFS:             web.DistFS,
		TLSAuto:              cfg.tlsAuto,
		TLSCert:              cfg.tlsCert,
		TLSKey:               cfg.tlsKey,
		SignalSecret:         resolvedSecret,
		NodeSecrets:          nodeSecrets,
		AllowForceRekey:      allowForceRekeyPtr,
		AllowAnonymousAgents: cfg.allowAnon,
		BoundKeysFile:        cfg.boundKeysFile,
		PortalOrigin:         cfg.portalOrigin,
		SandboxOrigin:        cfg.sandboxOrigin,
		DevMode:              cfg.devMode,
		AllowSameSiteSandbox: cfg.allowSameSite,
		AllowAllOrigins:      cfg.allowAllOrigins,
		MaxIPConns:           cfg.maxIPConns,
		MaxIPMessages:        cfg.maxIPMsgs,
		TrustedProxies:       cfg.trustedProxies,
		ClientIPHeader:       cfg.clientIPHeader,
		Version:              Version,
		ReadOnly:             cfg.checkFlag,
	})
	if err != nil {
		return fmt.Errorf("startup rejected: %w", err)
	}
	cfg.fileCfg.SignalSecret = ""
	cfg.signalSecretRaw = ""

	httpSrv, err := srv.NewHTTPServer()
	if err != nil {
		srv.Shutdown()
		return fmt.Errorf("TLS init failed: %w", err)
	}

	if cfg.checkFlag {
		srv.PrintStartupSummary()
		srv.Shutdown()
		slog.Info("Configuration check passed", "component", "signal")
		return nil
	}

	ctx, stop := config.WithGracefulShutdown(context.Background(), cfg.exitOnStdinEOF, stdin)
	defer stop()

	var metricsSrv *http.Server
	var metricsLn net.Listener
	boundMetricsAddr := ""
	if cfg.metricsAddr != "" {
		if !signaling.IsLoopbackBindAddr(cfg.metricsAddr) {
			slog.Warn("metrics-addr binds non-loopback; restrict access via firewall", "component", "signal", "metrics_addr", cfg.metricsAddr)
		}
		var lerr error
		metricsLn, lerr = net.Listen("tcp", cfg.metricsAddr)
		if lerr != nil {
			srv.Shutdown()
			return fmt.Errorf("metrics listener on %q failed: %w", cfg.metricsAddr, lerr)
		}
		boundMetricsAddr = metricsLn.Addr().String()
		metricsSrv = newSignalMetricsServer(cfg.metricsAddr, srv)
	}

	// Synchronously bind the main HTTP/HTTPS listener BEFORE writing -ready-file so ephemeral ":0"
	// ports resolve deterministically and fail-fast on port conflicts.
	mainLn, err := net.Listen("tcp", cfg.addr)
	if err != nil {
		if metricsLn != nil {
			_ = metricsLn.Close()
		}
		srv.Shutdown()
		return fmt.Errorf("listen on %q failed: %w", cfg.addr, err)
	}
	boundAddr := mainLn.Addr().String()

	if ctx.Err() != nil {
		_ = mainLn.Close()
		if metricsLn != nil {
			_ = metricsLn.Close()
		}
		srv.Shutdown()
		return nil
	}

	if cfg.readyFile != "" {
		if err := config.WriteReadyFile(cfg.readyFile, signalReadyPayload{
			Component:   "signal",
			Version:     Version,
			PID:         os.Getpid(),
			Addr:        boundAddr,
			TLS:         httpSrv.TLSConfig != nil,
			MetricsAddr: boundMetricsAddr,
		}); err != nil {
			_ = mainLn.Close()
			if metricsLn != nil {
				_ = metricsLn.Close()
			}
			srv.Shutdown()
			return err
		}
		defer config.RemoveReadyFile(cfg.readyFile)
	}

	if metricsSrv != nil && metricsLn != nil {
		go func(ln net.Listener) {
			slog.Info("Metrics listening", "component", "signal", "addr", ln.Addr().String())
			if err := metricsSrv.Serve(ln); err != nil && err != http.ErrServerClosed {
				slog.Error("Metrics server error", "component", "signal", "err", err)
			}
		}(metricsLn)
	}

	srv.PrintStartupSummary()
	slog.Info("Signal server listening", "component", "signal", "addr", boundAddr, "tls", httpSrv.TLSConfig != nil)

	errCh := make(chan error, 1)
	go func(ln net.Listener) {
		if httpSrv.TLSConfig != nil {
			errCh <- httpSrv.ServeTLS(ln, "", "")
		} else {
			errCh <- httpSrv.Serve(ln)
		}
	}(mainLn)

	select {
	case <-ctx.Done():
		slog.Info("Shutdown signal received, draining listeners and WebSockets", "component", "signal")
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

func newSignalMetricsServer(addr string, srv *signaling.SignalServer) *http.Server {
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
	return &http.Server{
		Addr:              addr,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    64 * 1024,
	}
}
