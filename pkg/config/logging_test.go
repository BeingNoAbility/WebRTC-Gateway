package config

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"
)

func TestParseLogLevel(t *testing.T) {
	valid := []struct {
		in   string
		want slog.Level
	}{
		{"", slog.LevelInfo},
		{"  ", slog.LevelInfo},
		{"debug", slog.LevelDebug},
		{"DEBUG", slog.LevelDebug},
		{"info", slog.LevelInfo},
		{"INFO", slog.LevelInfo},
		{"warn", slog.LevelWarn},
		{"Warn", slog.LevelWarn},
		{"error", slog.LevelError},
		{"ERROR", slog.LevelError},
	}
	for _, tc := range valid {
		got, err := ParseLogLevel(tc.in)
		if err != nil || got != tc.want {
			t.Fatalf("ParseLogLevel(%q) = (%v, %v), want (%v, nil)", tc.in, got, err, tc.want)
		}
	}

	for _, bad := range []string{"warning", "trace", "fatal", "off", "0", "verbose"} {
		if _, err := ParseLogLevel(bad); err == nil {
			t.Fatalf("ParseLogLevel(%q) expected Fail-Closed error, got nil", bad)
		}
	}
}

func TestParseLogFormat(t *testing.T) {
	valid := []struct {
		in   string
		want string
	}{
		{"", "text"},
		{"  ", "text"},
		{"text", "text"},
		{"TEXT", "text"},
		{"json", "json"},
		{"JSON", "json"},
	}
	for _, tc := range valid {
		got, err := ParseLogFormat(tc.in)
		if err != nil || got != tc.want {
			t.Fatalf("ParseLogFormat(%q) = (%q, %v), want (%q, nil)", tc.in, got, err, tc.want)
		}
	}

	for _, bad := range []string{"yaml", "logfmt", "ndjson", "xml", "console"} {
		if _, err := ParseLogFormat(bad); err == nil {
			t.Fatalf("ParseLogFormat(%q) expected Fail-Closed error, got nil", bad)
		}
	}
}

func TestConfigureLogger_TextJSONAndLevelFiltering(t *testing.T) {
	orig := slog.Default()
	defer slog.SetDefault(orig)

	// JSON format emits valid NDJSON and respects level threshold.
	var jsonBuf bytes.Buffer
	ConfigureLogger(&jsonBuf, slog.LevelWarn, "json")
	slog.Info("suppressed info", "node", "n1")
	slog.Warn("emitted warn", "node", "n1", "code", "RATE_LIMITED")

	lines := strings.Split(strings.TrimSpace(jsonBuf.String()), "\n")
	if len(lines) != 1 {
		t.Fatalf("expected exactly 1 JSON log line, got %d: %q", len(lines), jsonBuf.String())
	}
	var obj map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &obj); err != nil {
		t.Fatalf("invalid JSON log line: %v (%q)", err, lines[0])
	}
	if obj["level"] != "WARN" || obj["msg"] != "emitted warn" || obj["node"] != "n1" || obj["code"] != "RATE_LIMITED" {
		t.Fatalf("unexpected JSON log object: %+v", obj)
	}

	// Text format emits structured key=val lines and suppresses INFO at ERROR level.
	var textBuf bytes.Buffer
	ConfigureLogger(&textBuf, slog.LevelError, "text")
	slog.Info("info hidden")
	slog.Warn("warn hidden")
	slog.Error("error visible", "component", "agent")
	out := textBuf.String()
	if strings.Contains(out, "info hidden") || strings.Contains(out, "warn hidden") {
		t.Fatalf("expected INFO/WARN to be suppressed at error level, got: %q", out)
	}
	if !strings.Contains(out, "level=ERROR") || !strings.Contains(out, `msg="error visible"`) || !strings.Contains(out, "component=agent") {
		t.Fatalf("unexpected text slog output: %q", out)
	}
}
