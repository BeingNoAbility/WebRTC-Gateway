package main

import (
	"log/slog"
	"os"

	"webrtc-gateway/pkg/config"
)

// Version is injected at build time via `-ldflags="-X main.Version=vX.Y.Z"`.
var Version = "dev"

func main() {
	config.ConfigureLogger(os.Stderr, slog.LevelInfo, "text")
	if err := runSignal(os.Args[1:]); err != nil {
		if hint := signalStartupHint(err); hint != "" {
			slog.Info("Startup hint", "component", "signal", "hint", hint)
		}
		slog.Error(formatCLIError(err), "component", "signal") // #nosec G706 -- CR/LF stripped by cliLogSanitizer
		os.Exit(1)
	}
}

func runSignal(args []string) error {
	return runSignalWithIO(args, os.Stdin, os.Stderr)
}
