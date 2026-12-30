package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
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

func writeTestSignalCert(t *testing.T, dir string, dnsNames []string, notBefore, notAfter time.Time) (string, string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: dnsNames[0]},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     dnsNames,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPath := filepath.Join(dir, "cert.pem")
	keyPath := filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	return certPath, keyPath
}

func TestRound8_SignalPreflightChecks(t *testing.T) {
	t.Setenv("SIGNAL_SECRET", "0123456789abcdef")
	t.Setenv("SIGNAL_SECRET_FILE", "")
	t.Setenv("PORTAL_ORIGIN", "")
	t.Setenv("SANDBOX_ORIGIN", "")
	t.Setenv("CONFIG_FILE", "")
	t.Setenv("ALLOW_ALL_ORIGINS", "")

	// 1. A10: -addr and -metrics-addr collision & port range validation rejected in -check.
	collisionCases := [][2]string{
		{"127.0.0.1:18101", "127.0.0.1:18101"},
		{"127.0.0.1:18101", "127.0.0.1:018101"},
		{":18101", "127.0.0.1:18101"},
		{"0.0.0.0:18101", "localhost:18101"},
		{"[::]:18101", "[::1]:18101"},
	}
	for _, pair := range collisionCases {
		if !listenAddrsConflict(pair[0], pair[1]) {
			t.Fatalf("expected listenAddrsConflict(%q, %q) == true", pair[0], pair[1])
		}
	}
	for _, badAddr := range []string{"127.0.0.1:", "127.0.0.1:abc", "127.0.0.1:99999"} {
		if err := runSignal([]string{"-addr", badAddr, "-dev", "-check"}); err == nil {
			t.Fatalf("expected invalid -addr %q to fail -check", badAddr)
		}
		if err := runSignal([]string{"-addr", "127.0.0.1:18101", "-metrics-addr", badAddr, "-dev", "-check"}); err == nil {
			t.Fatalf("expected invalid -metrics-addr %q to fail -check", badAddr)
		}
	}
	if err := runSignal([]string{"-addr", "127.0.0.1:18101", "-metrics-addr", "127.0.0.1:18101", "-dev", "-check"}); err == nil {
		t.Fatal("A10 regression: expected -addr == -metrics-addr to fail -check")
	}
	if err := runSignal([]string{"-addr", "127.0.0.1:18101", "-metrics-addr", "127.0.0.1:18102", "-dev", "-check"}); err != nil {
		t.Fatalf("expected distinct -addr and -metrics-addr to pass -check, got: %v", err)
	}
	if listenAddrsConflict("127.0.0.1:0", "127.0.0.1:0") {
		t.Fatal("ephemeral port :0 must not conflict with :0")
	}

	// 2. A10: -static nonexistent or incomplete directory MUST fail closed in -check; complete bundle passes.
	dir := t.TempDir()
	missingStatic := filepath.Join(dir, "does-not-exist")
	if err := runSignal([]string{"-addr", "127.0.0.1:18103", "-dev", "-static", missingStatic, "-check"}); err == nil {
		t.Fatal("A10 regression: nonexistent -static dir must fail -check")
	}

	partialStatic := filepath.Join(dir, "partial-static")
	if err := os.MkdirAll(partialStatic, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(partialStatic, "index.html"), []byte("<!doctype html>"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := runSignal([]string{"-addr", "127.0.0.1:18103", "-dev", "-static", partialStatic, "-check"}); err == nil {
		t.Fatal("A10 regression: incomplete -static dir (missing portal.js/sw.js/bridge.html/etc.) must fail -check")
	}

	completeStatic := filepath.Join(dir, "complete-static")
	if err := os.MkdirAll(filepath.Join(completeStatic, "__p2p_gw__", "assets"), 0o755); err != nil {
		t.Fatal(err)
	}
	requiredFiles := map[string]string{
		"index.html":                            "<!doctype html>",
		"__p2p_gw__/portal.js":                  "console.log('portal');",
		"__p2p_gw__/portal.css":                 "body{}",
		"__p2p_gw__/bridge.html":                "<!doctype html>",
		"__p2p_gw__/sw.js":                      "// sw",
		"__p2p_gw__/assets/bridge.js":           "// bridge",
		"__p2p_gw__/assets/patch.js":            "// patch",
		"__p2p_gw__/assets/worker_esm_patch.js": "// worker esm patch",
	}
	for rel, body := range requiredFiles {
		if err := os.WriteFile(filepath.Join(completeStatic, rel), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := runSignal([]string{"-addr", "127.0.0.1:18103", "-dev", "-static", completeStatic, "-check"}); err != nil {
		t.Fatalf("expected complete -static dir to pass -check, got: %v", err)
	}

	// 3. A9: -tls-cert expired or SAN-mismatched MUST fail -check; valid matching SAN passes.
	now := time.Now()
	expCert, expKey := writeTestSignalCert(t, filepath.Join(dir, "exp"), []string{"portal.example.com", "*.sandbox.example.net"}, now.Add(-2*time.Hour), now.Add(-time.Hour))
	if err := runSignal([]string{
		"-addr", "127.0.0.1:18443",
		"-portal-origin", "https://portal.example.com",
		"-sandbox-origin", "https://*.sandbox.example.net",
		"-tls-cert", expCert,
		"-tls-key", expKey,
		"-check",
	}); err == nil {
		t.Fatal("A9 regression: expired -tls-cert must fail -check")
	}

	badSanCert, badSanKey := writeTestSignalCert(t, filepath.Join(dir, "badsan"), []string{"wrong.example.com"}, now.Add(-time.Hour), now.Add(time.Hour))
	if err := runSignal([]string{
		"-addr", "127.0.0.1:18443",
		"-portal-origin", "https://portal.example.com",
		"-sandbox-origin", "https://*.sandbox.example.net",
		"-tls-cert", badSanCert,
		"-tls-key", badSanKey,
		"-check",
	}); err == nil {
		t.Fatal("A9 regression: SAN-mismatched -tls-cert must fail -check")
	}

	goodCert, goodKey := writeTestSignalCert(t, filepath.Join(dir, "good"), []string{"portal.example.com", "*.sandbox.example.net"}, now.Add(-time.Hour), now.Add(time.Hour))
	if err := runSignal([]string{
		"-addr", "127.0.0.1:18443",
		"-portal-origin", "https://portal.example.com",
		"-sandbox-origin", "https://*.sandbox.example.net",
		"-tls-cert", goodCert,
		"-tls-key", goodKey,
		"-check",
	}); err != nil {
		t.Fatalf("expected valid matching -tls-cert to pass -check, got: %v", err)
	}
}

func TestYAML_MaxIPZeroFailsClosed(t *testing.T) {
	t.Setenv("SIGNAL_SECRET", "")
	t.Setenv("SIGNAL_SECRET_FILE", "")
	t.Setenv("MAX_IP_CONNS", "")
	t.Setenv("MAX_IP_MSGS", "")
	t.Setenv("CONFIG_FILE", "")

	dir := t.TempDir()
	connsZeroCfg := filepath.Join(dir, "signal-conns-zero.yaml")
	if err := os.WriteFile(connsZeroCfg, []byte("addr: 127.0.0.1:18111\ndev: true\nallow_anonymous_agents: true\nmax_ip_conns: 0\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := runSignal([]string{"-config", connsZeroCfg, "-check"}); err == nil {
		t.Fatal("CA-02 regression: YAML max_ip_conns: 0 must fail closed instead of falling back to default")
	}

	msgsZeroCfg := filepath.Join(dir, "signal-msgs-zero.yaml")
	if err := os.WriteFile(msgsZeroCfg, []byte("addr: 127.0.0.1:18112\ndev: true\nallow_anonymous_agents: true\nmax_ip_msgs: 0\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := runSignal([]string{"-config", msgsZeroCfg, "-check"}); err == nil {
		t.Fatal("CA-02 regression: YAML max_ip_msgs: 0 must fail closed instead of falling back to default")
	}

	// Explicit CLI override wins over YAML 0.
	if err := runSignal([]string{"-config", connsZeroCfg, "-max-ip-conns", "32", "-check"}); err != nil {
		t.Fatalf("expected CLI -max-ip-conns 32 to override YAML 0, got: %v", err)
	}
}

func TestV51Wave1_FailClosedContradictionsAndGroupedUsage(t *testing.T) {
	t.Setenv("CONFIG_FILE", "")
	t.Setenv("SIGNAL_SECRET", "")
	t.Setenv("SIGNAL_SECRET_FILE", "")

	// 1. Explicit -health-url without -health MUST fail closed.
	if err := runSignal([]string{
		"-addr", "127.0.0.1:18120",
		"-dev",
		"-allow-anonymous-agents",
		"-health-url", "http://127.0.0.1:18120/healthz",
		"-check",
	}); err == nil || !strings.Contains(err.Error(), "-health-url requires -health") {
		t.Fatalf("expected -health-url without -health to fail closed, got: %v", err)
	}

	// 2. -allow-anonymous-agents combined with SIGNAL_SECRET or -node-secrets-file MUST fail closed.
	if err := runSignal([]string{
		"-addr", "127.0.0.1:18121",
		"-dev",
		"-signal-secret", "signal-secret-16bytes-ok",
		"-allow-anonymous-agents",
		"-check",
	}); err == nil || !strings.Contains(err.Error(), "-allow-anonymous-agents cannot be combined") {
		t.Fatalf("expected -allow-anonymous-agents + SIGNAL_SECRET to fail closed, got: %v", err)
	}
	dir := t.TempDir()
	nsFile := filepath.Join(dir, "node-secrets.yaml")
	if err := os.WriteFile(nsFile, []byte("nas: per-node-secret-16bytes\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := runSignal([]string{
		"-addr", "127.0.0.1:18122",
		"-dev",
		"-node-secrets-file", nsFile,
		"-allow-anonymous-agents",
		"-check",
	}); err == nil || !strings.Contains(err.Error(), "-allow-anonymous-agents cannot be combined") {
		t.Fatalf("expected -allow-anonymous-agents + -node-secrets-file to fail closed, got: %v", err)
	}

	// 3. -allow-same-site-sandbox in inapplicable modes (-dev, Tier 1 cross-site wildcard, Tier 2 fixed) MUST fail closed.
	for _, badArgs := range [][]string{
		{"-addr", "127.0.0.1:18123", "-dev", "-allow-anonymous-agents", "-allow-same-site-sandbox", "-check"},
		{
			"-addr", "0.0.0.0:18124",
			"-portal-origin", "https://portal.example.com",
			"-sandbox-origin", "https://*.sandbox.example.net",
			"-signal-secret", "signal-secret-16bytes-ok",
			"-allow-same-site-sandbox",
			"-check",
		},
		{
			"-addr", "0.0.0.0:18125",
			"-portal-origin", "https://portal.example.com",
			"-sandbox-origin", "https://app.example.net",
			"-signal-secret", "signal-secret-16bytes-ok",
			"-allow-same-site-sandbox",
			"-check",
		},
	} {
		if err := runSignal(badArgs); err == nil || !strings.Contains(err.Error(), "-allow-same-site-sandbox") {
			t.Fatalf("expected inapplicable -allow-same-site-sandbox %v to fail closed, got: %v", badArgs, err)
		}
	}

	// 4. Grouped -h usage prints all 5 sections, marks dev danger flags, and has zero "Other:" flags.
	origStderr := os.Stderr
	r, w, perr := os.Pipe()
	if perr != nil {
		t.Fatal(perr)
	}
	os.Stderr = w
	helpErr := runSignal([]string{"-h"})
	_ = w.Close()
	os.Stderr = origStderr
	helpBytes, _ := io.ReadAll(r)
	_ = r.Close()
	if helpErr != nil {
		t.Fatalf("runSignal(-h) returned unexpected error: %v", helpErr)
	}
	helpOut := string(helpBytes)
	for _, want := range []string{
		"Core Listener & TLS:",
		"Origins & Sandbox Isolation:",
		"Agent Auth & Rate Limits:",
		"Reverse Proxy & Metrics:",
		"One-Shot Commands / Dev Danger Flags:",
		"[DEV/DANGER]",
	} {
		if !strings.Contains(helpOut, want) {
			t.Fatalf("signal -h missing %q:\n%s", want, helpOut)
		}
	}
	if strings.Contains(helpOut, "\nOther:\n") {
		t.Fatalf("signal -h contains uncategorized Other flags:\n%s", helpOut)
	}
}

type syncSignalTestBuf struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncSignalTestBuf) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncSignalTestBuf) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestV51Wave2_SignalDaemonContractsAndLogging(t *testing.T) {
	origLogger := slog.Default()
	defer slog.SetDefault(origLogger)

	t.Setenv("CONFIG_FILE", "")
	t.Setenv("READY_FILE", "")
	t.Setenv("LOG_LEVEL", "")
	t.Setenv("LOG_FORMAT", "")
	t.Setenv("SIGNAL_SECRET", "signal-contract-secret-16b")
	t.Setenv("SIGNAL_SECRET_FILE", "")
	t.Setenv("PORTAL_ORIGIN", "")
	t.Setenv("SANDBOX_ORIGIN", "")

	// 1. -version single-line output contract.
	origStdout := os.Stdout
	vr, vw, perr := os.Pipe()
	if perr != nil {
		t.Fatal(perr)
	}
	os.Stdout = vw
	verErr := runSignal([]string{"-version"})
	_ = vw.Close()
	os.Stdout = origStdout
	verBytes, _ := io.ReadAll(vr)
	_ = vr.Close()
	if verErr != nil {
		t.Fatalf("runSignal(-version) failed: %v", verErr)
	}
	wantVerLine := "webrtc-gateway-signal " + Version + "\n"
	if string(verBytes) != wantVerLine {
		t.Fatalf("-version output = %q, want %q", string(verBytes), wantVerLine)
	}

	// 2. Mutual exclusion: -ready-file and -exit-on-stdin-eof with -check / -health MUST fail closed.
	dir := t.TempDir()
	readyPath := filepath.Join(dir, "signal.ready.json")
	for _, badArgs := range [][]string{
		{"-ready-file", readyPath, "-check", "-addr", "127.0.0.1:0", "-dev"},
		{"-ready-file", readyPath, "-health"},
		{"-exit-on-stdin-eof", "-check", "-addr", "127.0.0.1:0", "-dev"},
		{"-exit-on-stdin-eof", "-health"},
	} {
		if err := runSignal(badArgs); err == nil {
			t.Fatalf("expected mutual-exclusion failure for %v", badArgs)
		}
	}

	// 3. -exit-on-stdin-eof is CLI-only: YAML exit_on_stdin_eof MUST fail closed via KnownFields(true).
	badYAML := filepath.Join(dir, "bad-signal-eof.yaml")
	if err := os.WriteFile(badYAML, []byte("exit_on_stdin_eof: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := runSignal([]string{"-config", badYAML, "-check"}); err == nil || !strings.Contains(err.Error(), "exit_on_stdin_eof") {
		t.Fatalf("expected YAML exit_on_stdin_eof to be rejected Fail-Closed, got: %v", err)
	}

	// 4. Trailing slash -ready-file fails closed; -check with ready_file in YAML is strictly read-only.
	if err := runSignal([]string{"-ready-file", dir + "/", "-addr", "127.0.0.1:0", "-dev"}); err == nil {
		t.Fatal("expected trailing slash -ready-file to fail closed")
	}
	roReady := filepath.Join(dir, "never-created", "signal.ready.json")
	checkYAML := filepath.Join(dir, "check-signal.yaml")
	if err := os.WriteFile(checkYAML, []byte("addr: 127.0.0.1:8888\ndev: true\nready_file: "+roReady+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := runSignal([]string{"-config", checkYAML, "-check"}); err != nil {
		t.Fatalf("-check with ready_file in YAML failed: %v", err)
	}
	if _, err := os.Stat(filepath.Dir(roReady)); !os.IsNotExist(err) {
		t.Fatalf("-check must never create ready_file parent dir, stat err=%v", err)
	}

	// 5. Invalid -log-level / -log-format fail closed; JSON & error-level filtering work deterministically.
	if err := runSignal([]string{"-addr", "127.0.0.1:8888", "-dev", "-log-level", "verbose", "-check"}); err == nil {
		t.Fatal("expected invalid -log-level to fail closed")
	}
	if err := runSignal([]string{"-addr", "127.0.0.1:8888", "-dev", "-log-format", "yaml", "-check"}); err == nil {
		t.Fatal("expected invalid -log-format to fail closed")
	}

	var jsonLogs syncSignalTestBuf
	if err := runSignalWithIO([]string{"-addr", "127.0.0.1:8888", "-dev", "-log-format", "json", "-check"}, nil, &jsonLogs); err != nil {
		t.Fatalf("-log-format json -check failed: %v", err)
	}
	jLines := strings.Split(strings.TrimSpace(jsonLogs.String()), "\n")
	if len(jLines) == 0 {
		t.Fatal("expected NDJSON log lines from -check")
	}
	for _, line := range jLines {
		var obj map[string]any
		if err := json.Unmarshal([]byte(line), &obj); err != nil {
			t.Fatalf("invalid NDJSON log line %q: %v", line, err)
		}
	}

	var errOnlyLogs syncSignalTestBuf
	if err := runSignalWithIO([]string{"-addr", "127.0.0.1:8888", "-dev", "-log-level", "error", "-check"}, nil, &errOnlyLogs); err != nil {
		t.Fatalf("-log-level error -check failed: %v", err)
	}
	if strings.TrimSpace(errOnlyLogs.String()) != "" {
		t.Fatalf("expected -log-level error to suppress INFO logs, got: %q", errOnlyLogs.String())
	}

	// 6. Live daemon contract: synchronous net.Listen on ephemeral :0 resolves exact addr + metrics_addr
	// into 0600 compact JSON -ready-file, metrics listener serves /healthz + new /metrics counters,
	// and -exit-on-stdin-eof triggers clean exit (nil) + ready-file cleanup.
	pr, pw := io.Pipe()
	defer pr.Close()
	defer pw.Close()

	var daemonLogs syncSignalTestBuf
	errCh := make(chan error, 1)
	go func() {
		errCh <- runSignalWithIO([]string{
			"-addr", "127.0.0.1:0",
			"-dev",
			"-metrics-addr", "127.0.0.1:0",
			"-ready-file", readyPath,
			"-exit-on-stdin-eof",
			"-log-format", "json",
		}, pr, &daemonLogs)
	}()

	var readyRaw []byte
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if b, rerr := os.ReadFile(readyPath); rerr == nil && len(b) > 0 {
			readyRaw = b
			break
		}
		select {
		case err := <-errCh:
			t.Fatalf("signal exited before writing ready-file: %v\nlogs:\n%s", err, daemonLogs.String())
		case <-time.After(20 * time.Millisecond):
		}
	}
	if len(readyRaw) == 0 {
		t.Fatalf("timed out waiting for signal ready-file; logs:\n%s", daemonLogs.String())
	}
	if runtime.GOOS != "windows" {
		fi, serr := os.Stat(readyPath)
		if serr != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("signal ready-file mode = %v (err=%v), want 0600", fi.Mode().Perm(), serr)
		}
	}
	var rp signalReadyPayload
	if err := json.Unmarshal(readyRaw, &rp); err != nil {
		t.Fatalf("invalid signal ready-file JSON %q: %v", string(readyRaw), err)
	}
	if rp.Component != "signal" || rp.PID != os.Getpid() || rp.TLS {
		t.Fatalf("unexpected signal ready payload: %+v", rp)
	}
	_, mainPort, err := net.SplitHostPort(rp.Addr)
	if err != nil || mainPort == "0" || mainPort == "" {
		t.Fatalf("expected resolved non-zero ephemeral addr, got %q (err=%v)", rp.Addr, err)
	}
	_, metPort, err := net.SplitHostPort(rp.MetricsAddr)
	if err != nil || metPort == "0" || metPort == "" {
		t.Fatalf("expected resolved non-zero ephemeral metrics_addr, got %q (err=%v)", rp.MetricsAddr, err)
	}

	// Probe both main /healthz and metrics listener /healthz + /metrics.
	for _, url := range []string{
		"http://" + rp.Addr + "/healthz",
		"http://" + rp.MetricsAddr + "/healthz",
	} {
		resp, gerr := http.Get(url)
		if gerr != nil {
			t.Fatalf("GET %s failed: %v", url, gerr)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `"status":"ok"`) {
			t.Fatalf("GET %s returned %d body=%s", url, resp.StatusCode, string(body))
		}
	}
	mResp, err := http.Get("http://" + rp.MetricsAddr + "/metrics")
	if err != nil {
		t.Fatalf("GET metrics failed: %v", err)
	}
	mBody, _ := io.ReadAll(mResp.Body)
	_ = mResp.Body.Close()
	for _, want := range []string{
		`webrtc_gateway_agent_rejections_total{code="auth_failed"} 0`,
		`webrtc_gateway_agent_rejections_total{code="key_mismatch"} 0`,
		`webrtc_gateway_agent_rejections_total{code="rate_limited"} 0`,
		`webrtc_gateway_agent_rejections_total{code="invalid_node"} 0`,
		`webrtc_gateway_agent_rejections_total{code="capacity"} 0`,
		`webrtc_gateway_agent_rejections_total{code="protocol_error"} 0`,
		`webrtc_gateway_build_info{version=`,
	} {
		if !strings.Contains(string(mBody), want) {
			t.Fatalf("signal /metrics missing %q:\n%s", want, string(mBody))
		}
	}

	// Close stdin pipe -> clean shutdown (nil) AND ready-file removed.
	_ = pw.Close()
	select {
	case runErr := <-errCh:
		if runErr != nil {
			t.Fatalf("expected clean exit (nil) on stdin EOF, got: %v", runErr)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for signal clean shutdown on stdin EOF")
	}
	if _, err := os.Stat(readyPath); !os.IsNotExist(err) {
		t.Fatalf("expected signal ready-file to be removed after shutdown, stat err=%v", err)
	}
}

func TestNS05_AnonymousAgentsWithForceRekeyRejected(t *testing.T) {
	t.Setenv("CONFIG_FILE", "")
	t.Setenv("SIGNAL_SECRET", "")
	t.Setenv("SIGNAL_SECRET_FILE", "")
	t.Setenv("ALLOW_FORCE_REKEY", "")
	t.Setenv("ALLOW_ANONYMOUS_AGENTS", "")

	// 1. CLI flags: -allow-anonymous-agents + -allow-force-rekey MUST fail closed.
	if err := runSignal([]string{
		"-addr", "127.0.0.1:18130",
		"-dev",
		"-allow-anonymous-agents",
		"-allow-force-rekey",
		"-check",
	}); err == nil || !strings.Contains(err.Error(), "-allow-force-rekey") {
		t.Fatalf("NS-05 regression: expected CLI -allow-anonymous-agents + -allow-force-rekey to fail closed, got: %v", err)
	}

	// 2. Env var: ALLOW_FORCE_REKEY=true + -allow-anonymous-agents MUST fail closed.
	t.Setenv("ALLOW_FORCE_REKEY", "true")
	if err := runSignal([]string{
		"-addr", "127.0.0.1:18131",
		"-dev",
		"-allow-anonymous-agents",
		"-check",
	}); err == nil || !strings.Contains(err.Error(), "-allow-force-rekey") {
		t.Fatalf("NS-05 regression: expected ALLOW_FORCE_REKEY=true + -allow-anonymous-agents to fail closed, got: %v", err)
	}
	t.Setenv("ALLOW_FORCE_REKEY", "")

	// 3. YAML: allow_anonymous_agents: true + allow_force_rekey: true MUST fail closed.
	dir := t.TempDir()
	badYAML := filepath.Join(dir, "anon-rekey-true.yaml")
	if err := os.WriteFile(badYAML, []byte("addr: 127.0.0.1:18132\ndev: true\nallow_anonymous_agents: true\nallow_force_rekey: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := runSignal([]string{"-config", badYAML, "-check"}); err == nil || !strings.Contains(err.Error(), "-allow-force-rekey") {
		t.Fatalf("NS-05 regression: expected YAML allow_anonymous_agents + allow_force_rekey:true to fail closed, got: %v", err)
	}

	// 4. Positive control: YAML allow_anonymous_agents: true + allow_force_rekey: false passes -check.
	okYAML := filepath.Join(dir, "anon-rekey-false.yaml")
	if err := os.WriteFile(okYAML, []byte("addr: 127.0.0.1:18133\ndev: true\nallow_anonymous_agents: true\nallow_force_rekey: false\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := runSignal([]string{"-config", okYAML, "-check"}); err != nil {
		t.Fatalf("expected YAML allow_anonymous_agents + allow_force_rekey:false to pass -check, got: %v", err)
	}
}

func TestSignalCLI_HelpersAndHealthProbe(t *testing.T) {
	// formatCLIError strips newlines and capitalizes lowercase start.
	if got := formatCLIError(os.ErrNotExist); got == "" || strings.ContainsAny(got, "\r\n") {
		t.Fatalf("unexpected formatCLIError: %q", got)
	}
	if got := formatCLIError(io.ErrUnexpectedEOF); got[0] < 'A' || got[0] > 'Z' {
		t.Fatalf("expected capitalized formatCLIError, got %q", got)
	}
	if got := signalStartupHint(nil); got != "" {
		t.Fatalf("expected empty hint for nil, got %q", got)
	}
	if got := signalStartupHint(os.ErrInvalid); got != "" {
		t.Fatalf("expected empty hint for generic err, got %q", got)
	}

	// listenAddrsConflict non-conflicting and edge pairs.
	if listenAddrsConflict("127.0.0.1:18140", "192.0.2.1:18140") {
		t.Fatal("distinct IPv4 addresses must not conflict")
	}
	if !listenAddrsConflict("localhost:18140", "[::1]:18140") {
		t.Fatal("localhost and [::1] on same port must conflict")
	}
	if !listenAddrsConflict("127.0.0.1:18140", "0.0.0.0:18140") {
		t.Fatal("127.0.0.1 and 0.0.0.0 on same port must conflict")
	}

	// Live -health probe against running signal daemon + metrics HEAD/405.
	t.Setenv("CONFIG_FILE", "")
	t.Setenv("SIGNAL_SECRET", "signal-health-secret-16b")
	t.Setenv("SIGNAL_SECRET_FILE", "")
	dir := t.TempDir()
	readyPath := filepath.Join(dir, "health.ready.json")
	pr, pw := io.Pipe()
	defer pr.Close()
	defer pw.Close()

	var logs syncSignalTestBuf
	errCh := make(chan error, 1)
	go func() {
		errCh <- runSignalWithIO([]string{
			"-addr", "127.0.0.1:0",
			"-dev",
			"-metrics-addr", "127.0.0.1:0",
			"-ready-file", readyPath,
			"-exit-on-stdin-eof",
		}, pr, &logs)
	}()

	var rp signalReadyPayload
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if b, rerr := os.ReadFile(readyPath); rerr == nil && len(b) > 0 {
			if err := json.Unmarshal(b, &rp); err == nil && rp.Addr != "" {
				break
			}
		}
		time.Sleep(15 * time.Millisecond)
	}
	if rp.Addr == "" {
		t.Fatalf("timed out waiting for ready file; logs:\n%s", logs.String())
	}

	if err := runSignal([]string{"-health", "-addr", rp.Addr}); err != nil {
		t.Fatalf("-health -addr failed: %v", err)
	}
	if err := runSignal([]string{"-health", "-health-url", "http://" + rp.Addr + "/healthz"}); err != nil {
		t.Fatalf("-health -health-url failed: %v", err)
	}
	if err := runSignal([]string{"-health", "-health-url", "http://" + rp.Addr + "/nonexistent"}); err == nil {
		t.Fatal("expected -health against 404 endpoint to fail")
	}

	headResp, err := http.Head("http://" + rp.MetricsAddr + "/metrics")
	if err != nil {
		t.Fatalf("HEAD /metrics failed: %v", err)
	}
	_ = headResp.Body.Close()
	if headResp.StatusCode != http.StatusOK {
		t.Fatalf("HEAD /metrics status = %d, want 200", headResp.StatusCode)
	}
	postResp, err := http.Post("http://"+rp.MetricsAddr+"/metrics", "text/plain", nil)
	if err != nil {
		t.Fatalf("POST /metrics failed: %v", err)
	}
	_ = postResp.Body.Close()
	if postResp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("POST /metrics status = %d, want 405", postResp.StatusCode)
	}

	_ = pw.Close()
	select {
	case runErr := <-errCh:
		if runErr != nil {
			t.Fatalf("expected clean exit on stdin EOF, got: %v", runErr)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for daemon exit")
	}
}
