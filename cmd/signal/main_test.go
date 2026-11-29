package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"webrtc-gateway/pkg/config"
)

func TestServerFileConfigStrictYAML(t *testing.T) {
	dir := t.TempDir()
	validPath := filepath.Join(dir, "server.yaml")
	validYAML := "addr: 127.0.0.1:8888\ndev: true\nallow_anonymous_agents: true\nallow_force_rekey: false\n"
	if err := os.WriteFile(validPath, []byte(validYAML), 0600); err != nil {
		t.Fatal(err)
	}
	var cfg serverFileConfig
	if err := config.LoadYAMLFile(validPath, &cfg); err != nil {
		t.Fatalf("valid server YAML failed: %v", err)
	}
	if cfg.Addr != "127.0.0.1:8888" || !cfg.DevMode || !cfg.AllowAnonymousAgents || cfg.AllowForceRekey == nil || *cfg.AllowForceRekey {
		t.Fatalf("unexpected parsed serverFileConfig: %+v", cfg)
	}

	badPath := filepath.Join(dir, "bad.yaml")
	if err := os.WriteFile(badPath, []byte("unknown_field: 123\n"), 0600); err != nil {
		t.Fatal(err)
	}
	var badCfg serverFileConfig
	if err := config.LoadYAMLFile(badPath, &badCfg); err == nil {
		t.Fatal("expected strict YAML loader to reject unknown field")
	}
}

func TestSignalCheckAndStartupHints(t *testing.T) {
	t.Setenv("SIGNAL_SECRET", "")
	t.Setenv("SIGNAL_SECRET_FILE", "")
	t.Setenv("PORTAL_ORIGIN", "")
	t.Setenv("SANDBOX_ORIGIN", "")
	t.Setenv("CONFIG_FILE", "")

	// 1. Valid local -dev config passes -check without binding any port.
	if err := runSignal([]string{"-addr", "127.0.0.1:8888", "-dev", "-signal-secret", "test-cluster-secret-16b", "-check"}); err != nil {
		t.Fatalf("expected valid -dev -check to pass, got: %v", err)
	}

	// 2. Valid production Tier 1 YAML passes -check.
	dir := t.TempDir()
	t1Path := filepath.Join(dir, "server-tier1.yaml")
	t1YAML := "addr: \"127.0.0.1:8888\"\nportal_origin: \"https://portal.example.com\"\nsandbox_origin: \"https://*.sandbox.example.net\"\n"
	if err := os.WriteFile(t1Path, []byte(t1YAML), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SIGNAL_SECRET", "prod-cluster-secret-24bytes")
	if err := runSignal([]string{"-config", t1Path, "-check"}); err != nil {
		t.Fatalf("expected valid Tier 1 YAML -check to pass, got: %v", err)
	}

	// 3. Negative: non-loopback without explicit origins fails closed with actionable hint.
	err := runSignal([]string{"-addr", "0.0.0.0:8888", "-check"})
	if err == nil {
		t.Fatal("expected non-loopback -check without origins to fail")
	}
	if hint := signalStartupHint(err); !strings.Contains(hint, "-dev") || !strings.Contains(hint, "-portal-origin") {
		t.Fatalf("expected actionable origin hint, got %q (err=%v)", hint, err)
	}

	// 4. Negative: same-site wildcard without opt-in fails closed with actionable hint.
	err = runSignal([]string{
		"-addr", "127.0.0.1:8888",
		"-portal-origin", "https://portal.example.com",
		"-sandbox-origin", "https://*.sbx.example.com",
		"-check",
	})
	if err == nil {
		t.Fatal("expected same-site wildcard without -allow-same-site-sandbox to fail")
	}
	if hint := signalStartupHint(err); !strings.Contains(hint, "-allow-same-site-sandbox") {
		t.Fatalf("expected same-site opt-in hint, got %q (err=%v)", hint, err)
	}

	// 5. Negative: missing SIGNAL_SECRET without anonymous flag fails closed with actionable hint.
	t.Setenv("SIGNAL_SECRET", "")
	err = runSignal([]string{"-addr", "127.0.0.1:8888", "-dev", "-check"})
	if err == nil {
		t.Fatal("expected missing SIGNAL_SECRET to fail closed")
	}
	if hint := signalStartupHint(err); !strings.Contains(hint, "SIGNAL_SECRET") {
		t.Fatalf("expected SIGNAL_SECRET hint, got %q (err=%v)", hint, err)
	}

	// 6. Negative: mutually exclusive -check and -health rejected.
	if err := runSignal([]string{"-check", "-health"}); err == nil {
		t.Fatal("expected -check + -health to fail closed")
	}

	// 7. Unified ALLOW_ALL_ORIGINS env var is honored (and invalid boolean fails closed).
	t.Setenv("SIGNAL_SECRET", "test-cluster-secret-16b")
	t.Setenv("ALLOW_ALL_ORIGINS", "not-a-bool")
	if err := runSignal([]string{"-addr", "127.0.0.1:8888", "-dev", "-check"}); err == nil {
		t.Fatal("expected invalid ALLOW_ALL_ORIGINS boolean to fail closed")
	}
	t.Setenv("ALLOW_ALL_ORIGINS", "true")
	if err := runSignal([]string{"-addr", "127.0.0.1:8888", "-dev", "-check"}); err != nil {
		t.Fatalf("expected valid ALLOW_ALL_ORIGINS=true to pass -check, got: %v", err)
	}
}
