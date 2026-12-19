package main

import (
	"errors"
	"fmt"
	"log/slog"
	"os"

	"webrtc-gateway/pkg/config"
)

// Version is injected at build time via `-ldflags="-X main.Version=vX.Y.Z"`.
var Version = "dev"

func main() {
	config.ConfigureLogger(os.Stderr, slog.LevelInfo, "text")
	if err := runAgent(os.Args[1:]); err != nil {
		if errors.Is(err, errAgentHealthNoEndpoint) {
			fmt.Fprintf(os.Stderr, "agent health check: %v\n", err)
			os.Exit(2)
		}
		if hint := agentStartupHint(err); hint != "" {
			slog.Info("Startup hint", "component", "agent", "hint", hint)
		}
		slog.Error(formatCLIError(err), "component", "agent") // #nosec G706 -- CR/LF stripped by cliLogSanitizer
		os.Exit(1)
	}
}

func runAgent(args []string) error {
	return runAgentWithIO(args, os.Stdin, os.Stderr)
}
