package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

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

func TestSignalCheckBoundKeysStrictlyReadOnly(t *testing.T) {
	t.Setenv("SIGNAL_SECRET", "test-cluster-secret-16b")
	t.Setenv("SIGNAL_SECRET_FILE", "")
	t.Setenv("PORTAL_ORIGIN", "")
	t.Setenv("SANDBOX_ORIGIN", "")
	t.Setenv("CONFIG_FILE", "")
	t.Setenv("ALLOW_ALL_ORIGINS", "")

	dir := t.TempDir()

	// 1. Absent bound_keys_file in non-existent subdir: -check passes and creates neither dir nor file.
	absentDir := filepath.Join(dir, "never-created")
	absentPath := filepath.Join(absentDir, "bk.json")
	if err := runSignal([]string{"-addr", "127.0.0.1:18099", "-dev", "-check", "-bound-keys-file", absentPath}); err != nil {
		t.Fatalf("absent bound_keys_file -check failed: %v", err)
	}
	if _, err := os.Stat(absentPath); !os.IsNotExist(err) {
		t.Fatalf("Bug 4 regression: -check created absent bound_keys_file %q", absentPath)
	}
	if _, err := os.Stat(absentDir); !os.IsNotExist(err) {
		t.Fatalf("Bug 4 regression: -check created parent directory %q", absentDir)
	}

	// 2. Existing valid 32B Ed25519 entry without last_offline: content and mtime MUST remain untouched.
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	validPK := base64.RawURLEncoding.EncodeToString(pub)
	validRaw, _ := json.Marshal(map[string]any{"node": map[string]any{"pk": validPK}})
	validPath := filepath.Join(dir, "valid.json")
	if err := os.WriteFile(validPath, validRaw, 0600); err != nil {
		t.Fatal(err)
	}
	past := time.Now().Add(-10 * time.Second).Truncate(time.Second)
	_ = os.Chtimes(validPath, past, past)
	beforeStat, _ := os.Stat(validPath)
	if err := runSignal([]string{"-addr", "127.0.0.1:18099", "-dev", "-check", "-bound-keys-file", validPath}); err != nil {
		t.Fatalf("valid bound_keys_file -check failed: %v", err)
	}
	afterRaw, _ := os.ReadFile(validPath)
	afterStat, _ := os.Stat(validPath)
	if string(afterRaw) != string(validRaw) {
		t.Fatalf("Bug 4 regression: -check mutated valid bound_keys_file: before=%s after=%s", validRaw, afterRaw)
	}
	if !afterStat.ModTime().Equal(beforeStat.ModTime()) {
		t.Fatalf("Bug 4 regression: -check changed mtime of valid bound_keys_file")
	}

	// 3. Mixed valid + invalid PK entries: -check MUST NOT drop invalid entry or rewrite file.
	mixedRaw := `{"good":{"pk":"` + validPK + `"},"bad":{"pk":"AAAA"}}`
	mixedPath := filepath.Join(dir, "mixed.json")
	if err := os.WriteFile(mixedPath, []byte(mixedRaw), 0600); err != nil {
		t.Fatal(err)
	}
	if err := runSignal([]string{"-addr", "127.0.0.1:18099", "-dev", "-check", "-bound-keys-file", mixedPath}); err != nil {
		t.Fatalf("mixed bound_keys_file -check failed: %v", err)
	}
	afterMixed, _ := os.ReadFile(mixedPath)
	if string(afterMixed) != mixedRaw {
		t.Fatalf("Bug 4 regression: -check rewrote mixed bound_keys_file: got=%s want=%s", afterMixed, mixedRaw)
	}

	// 4. Negative: corrupt JSON MUST fail -check and leave file untouched.
	corruptRaw := `{"broken":`
	corruptPath := filepath.Join(dir, "corrupt.json")
	if err := os.WriteFile(corruptPath, []byte(corruptRaw), 0600); err != nil {
		t.Fatal(err)
	}
	if err := runSignal([]string{"-addr", "127.0.0.1:18099", "-dev", "-check", "-bound-keys-file", corruptPath}); err == nil {
		t.Fatal("expected corrupt bound_keys_file JSON to fail -check")
	}
	afterCorrupt, _ := os.ReadFile(corruptPath)
	if string(afterCorrupt) != corruptRaw {
		t.Fatalf("corrupt bound_keys_file mutated on failed -check: %s", afterCorrupt)
	}

	// 5. Negative: bound_keys_file pointing to an existing directory MUST fail -check.
	if err := runSignal([]string{"-addr", "127.0.0.1:18099", "-dev", "-check", "-bound-keys-file", dir}); err == nil {
		t.Fatal("expected directory bound_keys_file to fail -check")
	}

	// 6. Negative (P2-9): non-existent path ending with trailing slash MUST fail -check without creating anything.
	trailingDir := filepath.Join(dir, "nonexistent-dir")
	if err := runSignal([]string{"-addr", "127.0.0.1:18099", "-dev", "-check", "-bound-keys-file", trailingDir + "/"}); err == nil {
		t.Fatal("expected trailing-slash bound_keys_file to fail -check")
	}
	if _, err := os.Stat(trailingDir); !os.IsNotExist(err) {
		t.Fatalf("trailing-slash failed -check must not create directory %q", trailingDir)
	}
}

func TestSignalCheckRejectsTrailingSpaceSecretFile(t *testing.T) {
	dir := t.TempDir()
	secFile := filepath.Join(dir, "signal.secret")
	if err := os.WriteFile(secFile, []byte("0123456789abcdef \n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SIGNAL_SECRET", "")
	t.Setenv("SIGNAL_SECRET_FILE", secFile)

	if err := runSignal([]string{"-addr", "127.0.0.1:18099", "-dev", "-check"}); err == nil {
		t.Fatal("GW-16 regression: expected SIGNAL_SECRET_FILE with trailing space to fail closed in signal -check")
	}

	// Clean secret with trailing newline MUST pass.
	if err := os.WriteFile(secFile, []byte("0123456789abcdef\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := runSignal([]string{"-addr", "127.0.0.1:18099", "-dev", "-check"}); err != nil {
		t.Fatalf("expected clean SIGNAL_SECRET_FILE with trailing newline to pass -check, got %v", err)
	}
}

func TestSignal_MetricsAddrOccupiedFailsFast(t *testing.T) {
	t.Setenv("SIGNAL_SECRET", "0123456789abcdef")
	t.Setenv("SIGNAL_SECRET_FILE", "")

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	err = runSignal([]string{
		"-addr", "127.0.0.1:0",
		"-dev",
		"-metrics-addr", ln.Addr().String(),
	})
	if err == nil || !strings.Contains(err.Error(), "metrics listener") {
		t.Fatalf("expected fail-fast metrics listener error, got: %v", err)
	}
}
