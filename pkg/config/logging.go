package config

import (
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
)

// ParseLogLevel strictly parses a log level string ("debug", "info", "warn", "error",
// case-insensitive). Empty input defaults to slog.LevelInfo; unknown values fail closed.
func ParseLogLevel(raw string) (slog.Level, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "info":
		return slog.LevelInfo, nil
	case "debug":
		return slog.LevelDebug, nil
	case "warn":
		return slog.LevelWarn, nil
	case "error":
		return slog.LevelError, nil
	default:
		return slog.LevelInfo, fmt.Errorf("invalid -log-level %q (expected debug, info, warn, or error) (Fail-Closed)", raw)
	}
}

// ParseLogFormat strictly parses a log format string ("text" or "json", case-insensitive).
// Empty input defaults to "text"; unknown values fail closed.
func ParseLogFormat(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "text":
		return "text", nil
	case "json":
		return "json", nil
	default:
		return "", fmt.Errorf("invalid -log-format %q (expected text or json) (Fail-Closed)", raw)
	}
}

// ConfigureLogger builds a stdlib log/slog logger writing to w (default os.Stderr) with
// the given level and format ("text" or "json"), installs it as slog.Default(), and returns it.
func ConfigureLogger(w io.Writer, level slog.Level, format string) *slog.Logger {
	if w == nil {
		w = os.Stderr
	}
	opts := &slog.HandlerOptions{Level: level}
	var handler slog.Handler
	if strings.EqualFold(strings.TrimSpace(format), "json") {
		handler = slog.NewJSONHandler(w, opts)
	} else {
		handler = slog.NewTextHandler(w, opts)
	}
	logger := slog.New(handler)
	slog.SetDefault(logger)
	return logger
}
