package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"webrtc-gateway/pkg/agent"
	"webrtc-gateway/pkg/config"
	"webrtc-gateway/pkg/proxy"
	"webrtc-gateway/pkg/signaling"
)

func TestAgentCLIHelpers(t *testing.T) {
	// 1. resolveAgentHealthURL: explicit URL, wildcard bind normalization, and missing-endpoint sentinel.
	if u, err := resolveAgentHealthURL("http://127.0.0.1:9090/healthz", ""); err != nil || u != "http://127.0.0.1:9090/healthz" {
		t.Fatalf("explicit health URL failed: u=%q err=%v", u, err)
	}
	if u, err := resolveAgentHealthURL("", ":9091"); err != nil || u != "http://127.0.0.1:9091/healthz" {
		t.Fatalf("empty-host metrics addr failed: u=%q err=%v", u, err)
	}
	if u, err := resolveAgentHealthURL("", "0.0.0.0:9092"); err != nil || u != "http://127.0.0.1:9092/healthz" {
		t.Fatalf("0.0.0.0 metrics addr failed: u=%q err=%v", u, err)
	}
	if u, err := resolveAgentHealthURL("", "[::]:9093"); err != nil || u != "http://[::1]:9093/healthz" {
		t.Fatalf("IPv6 wildcard metrics addr failed: u=%q err=%v", u, err)
	}
	if _, err := resolveAgentHealthURL("", ""); !errors.Is(err, errAgentHealthNoEndpoint) {
		t.Fatalf("expected errAgentHealthNoEndpoint, got %v", err)
	}
	if _, err := resolveAgentHealthURL("", "bad-addr"); err == nil || errors.Is(err, errAgentHealthNoEndpoint) {
		t.Fatalf("expected parse error for invalid metrics addr, got %v", err)
	}

	// 2. runAgentHealthCheck against live httptest servers (valid JSON 200 OK vs non-JSON 200 vs bad status JSON vs 503).
	okSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ok","version":"v5.0.0","node":"test"}`))
	}))
	defer okSrv.Close()
	if err := runAgentHealthCheck(okSrv.URL); err != nil {
		t.Fatalf("expected valid JSON 200 health check to pass, got %v", err)
	}

	plain200Srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("OK"))
	}))
	defer plain200Srv.Close()
	if err := runAgentHealthCheck(plain200Srv.URL); err == nil {
		t.Fatal("expected non-JSON 200 health check to fail closed")
	}

	wrongStatusSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"connecting"}`))
	}))
	defer wrongStatusSrv.Close()
	if err := runAgentHealthCheck(wrongStatusSrv.URL); err == nil {
		t.Fatal("expected status!=ok 200 health check to fail closed")
	}

	badSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer badSrv.Close()
	if err := runAgentHealthCheck(badSrv.URL); err == nil {
		t.Fatal("expected 503 health check to fail")
	}

	// 3. normalizeMintPath ensures canonical leading slash and rejects dot-segments / empty segments (GW-09).
	if got, err := normalizeMintPath("docs/reports"); err != nil || got != "/docs/reports" {
		t.Fatalf("normalizeMintPath relative: got %q err=%v", got, err)
	}
	if got, err := normalizeMintPath("/docs"); err != nil || got != "/docs" {
		t.Fatalf("normalizeMintPath absolute: got %q err=%v", got, err)
	}
	if got, err := normalizeMintPath("/docs/"); err != nil || got != "/docs" {
		t.Fatalf("normalizeMintPath trailing slash: got %q err=%v", got, err)
	}
	if got, err := normalizeMintPath("   "); err != nil || got != "" {
		t.Fatalf("normalizeMintPath empty: got %q err=%v", got, err)
	}
	for _, badPath := range []string{
		"/public/../private",
		"//private",
		"/public/./../private",
		"/public/..",
		"/public/%2e%2e/private",
		"/public/..;a",
		"/public\\private",
		"/public?a=1",
		"/public#frag",
		"/public\x00a",
	} {
		if got, err := normalizeMintPath(badPath); err == nil {
			t.Fatalf("GW-09 regression: expected -mint-path %q to fail closed, got %q", badPath, got)
		}
	}

	// 4. parseFlexDuration & parseSTUNServers validation.
	if d, err := parseFlexDuration("7d"); err != nil || d != 7*24*time.Hour {
		t.Fatalf("parseFlexDuration 7d: d=%v err=%v", d, err)
	}
	if _, err := parseFlexDuration("400d"); err == nil {
		t.Fatal("expected >365d duration to fail")
	}
	if _, err := parseFlexDuration("0s"); err == nil {
		t.Fatal("expected 0s duration to fail")
	}
	if s, err := parseSTUNServers("off"); err != nil || len(s) != 0 {
		t.Fatalf("parseSTUNServers off: %v %v", s, err)
	}
	if _, err := parseSTUNServers("http://not-stun.example"); err == nil {
		t.Fatal("expected invalid STUN scheme to fail")
	}

	// 5. YAML schema strict parsing rejects unknown fields.
	cfgPath := filepath.Join(t.TempDir(), "agent.yaml")
	var cfg agentFileConfig
	if err := config.LoadYAMLFile(cfgPath, &cfg); err == nil {
		t.Fatal("expected missing config file to fail")
	}

	// 6. P1-5 (G11): formatShareLink appends &path= for non-root path prefixes and reports placeholder portal URL.
	link, placeholder := formatShareLink("https://portal.example.com/", "homeserver", "PKHASH", "TOK", "/public/docs")
	if placeholder || link != "https://portal.example.com/#homeserver?pk=PKHASH&cap=TOK&path=%2Fpublic%2Fdocs" {
		t.Fatalf("P1-5 (G11) subpath share link mismatch: link=%q placeholder=%v", link, placeholder)
	}
	rootLink, rootPlaceholder := formatShareLink("", "homeserver", "PKHASH", "TOK", "/")
	if !rootPlaceholder || rootLink != "https://portal.example.com/#homeserver?pk=PKHASH&cap=TOK" {
		t.Fatalf("P1-5 (G11) root/placeholder share link mismatch: link=%q placeholder=%v", rootLink, rootPlaceholder)
	}

	// 7. P1-6 (G29): validateTURNConfig enforces username + password when -turn-url is set.
	if norm, err := validateTURNConfig("", "", ""); err != nil || norm != "" {
		t.Fatalf("empty TURN config must pass: norm=%q err=%v", norm, err)
	}
	if _, err := validateTURNConfig("turn:turn.example.com:3478", "", "pass"); err == nil {
		t.Fatal("P1-6 (G29): missing -turn-user must fail closed")
	}
	if _, err := validateTURNConfig("turn:turn.example.com:3478", "user", ""); err == nil {
		t.Fatal("P1-6 (G29): missing -turn-pass must fail closed")
	}
	if norm, err := validateTURNConfig("turns:turn.example.com:5349?transport=tcp", "user", "pass"); err != nil || norm != "turns:turn.example.com:5349?transport=tcp" {
		t.Fatalf("valid TURN config must pass: norm=%q err=%v", norm, err)
	}

	// 8. Outbound -proxy URL scheme Fail-Closed validation.
	for _, validProxy := range []string{"", "http://127.0.0.1:8080", "https://proxy.example:8443", "socks5://127.0.0.1:1080", "socks5h://127.0.0.1:1080"} {
		if _, err := parseTargetProxyURL(validProxy); err != nil {
			t.Fatalf("expected valid -proxy %q to pass, got %v", validProxy, err)
		}
	}
	for _, badProxy := range []string{"ftp://127.0.0.1:21", "sock5://127.0.0.1:1080", "ws://127.0.0.1:8080", "http://", "not-a-url"} {
		if _, err := parseTargetProxyURL(badProxy); err == nil {
			t.Fatalf("expected invalid -proxy %q to fail closed", badProxy)
		}
	}
}

func TestAgentCheckAndStartupHints(t *testing.T) {
	t.Setenv("SIGNAL_SECRET", "")
	t.Setenv("SIGNAL_SECRET_FILE", "")
	t.Setenv("ACCESS_SECRET", "")
	t.Setenv("ACCESS_SECRET_FILE", "")
	t.Setenv("TURN_PASS", "")
	t.Setenv("TURN_PASS_FILE", "")
	t.Setenv("CONFIG_FILE", "")

	dir := t.TempDir()
	keyPath := filepath.Join(dir, "node.ed25519.key")
	statePath := filepath.Join(dir, "node.state.json")

	// 1. Valid agent YAML passes -check without creating identity key or state files on disk.
	cfgPath := filepath.Join(dir, "agent.yaml")
	cfgYAML := "node_id: \"homeserver\"\nsignal_url: \"wss://portal.example.com/ws\"\ntarget_url: \"http://127.0.0.1:8080\"\nidentity_key: " + keyPath + "\nstate_file: " + statePath + "\n"
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SIGNAL_SECRET", "cluster-secret-16bytes")
	t.Setenv("ACCESS_SECRET", "visitor-secret-pass")
	if err := runAgent([]string{"-config", cfgPath, "-check"}); err != nil {
		t.Fatalf("expected valid agent YAML -check to pass, got: %v", err)
	}
	if _, err := os.Stat(keyPath); !os.IsNotExist(err) {
		t.Fatalf("agent -check must not create identity key on disk (stat err=%v)", err)
	}
	if _, err := os.Stat(statePath); !os.IsNotExist(err) {
		t.Fatalf("agent -check must not create state file on disk (stat err=%v)", err)
	}

	// 2. Negative: corrupted existing identity key fails closed in -check.
	if err := os.WriteFile(keyPath, []byte("not-a-valid-pem"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := runAgent([]string{"-config", cfgPath, "-check"}); err == nil {
		t.Fatal("expected corrupted existing identity key to fail -check")
	}
	_ = os.Remove(keyPath)

	// 3. Negative: missing ACCESS_SECRET fails closed with actionable hint.
	t.Setenv("ACCESS_SECRET", "")
	err := runAgent([]string{"-config", cfgPath, "-check"})
	if err == nil {
		t.Fatal("expected missing ACCESS_SECRET to fail closed")
	}
	if hint := agentStartupHint(err); !strings.Contains(hint, "ACCESS_SECRET") || !strings.Contains(hint, "-allow-public") {
		t.Fatalf("expected ACCESS_SECRET hint, got %q (err=%v)", hint, err)
	}

	// 4. Negative: missing target/dir/file fails closed with actionable hint.
	t.Setenv("ACCESS_SECRET", "visitor-secret-pass")
	err = runAgent([]string{"-id", "homeserver", "-signal", "ws://127.0.0.1:8888/ws", "-ephemeral-identity", "-check"})
	if err == nil {
		t.Fatal("expected missing target/dir/file to fail closed")
	}
	if hint := agentStartupHint(err); !strings.Contains(hint, "-target") || !strings.Contains(hint, "-dir") {
		t.Fatalf("expected target/dir/file hint, got %q (err=%v)", hint, err)
	}

	// 5. Negative: plaintext non-loopback ws:// with SIGNAL_SECRET fails closed with hint.
	err = runAgent([]string{
		"-id", "homeserver",
		"-signal", "ws://portal.example.com/ws",
		"-target", "http://127.0.0.1:8080",
		"-ephemeral-identity",
		"-check",
	})
	if err == nil {
		t.Fatal("expected plaintext non-loopback ws:// with SIGNAL_SECRET to fail closed")
	}
	if hint := agentStartupHint(err); !strings.Contains(hint, "wss://") {
		t.Fatalf("expected wss:// hint, got %q (err=%v)", hint, err)
	}

	// 6. Negative: mutually exclusive -check and -mint-link rejected.
	if err := runAgent([]string{"-check", "-mint-link", "2h"}); err == nil {
		t.Fatal("expected -check + -mint-link to fail closed")
	}

	// 7. Negative: unsupported -proxy scheme rejected during -check.
	if err := runAgent([]string{
		"-id", "homeserver",
		"-signal", "ws://127.0.0.1:8888/ws",
		"-target", "http://127.0.0.1:8080",
		"-proxy", "ftp://127.0.0.1:21",
		"-ephemeral-identity",
		"-check",
	}); err == nil {
		t.Fatal("expected unsupported -proxy scheme to fail closed during -check")
	}

	// 8. Unified HIDE_DOTFILES env var is honored (and invalid boolean fails closed).
	t.Setenv("HIDE_DOTFILES", "not-a-bool")
	if err := runAgent([]string{"-id", "homeserver", "-signal", "ws://127.0.0.1:8888/ws", "-dir", dir, "-ephemeral-identity", "-check"}); err == nil {
		t.Fatal("expected invalid HIDE_DOTFILES boolean to fail closed")
	}
	t.Setenv("HIDE_DOTFILES", "false")
	if err := runAgent([]string{"-id", "homeserver", "-signal", "ws://127.0.0.1:8888/ws", "-dir", dir, "-ephemeral-identity", "-check"}); err != nil {
		t.Fatalf("expected valid HIDE_DOTFILES=false to pass -check, got: %v", err)
	}

	// 9. GW-16: SIGNAL_SECRET_FILE with trailing space fails closed instead of silent HTTP header OWS mismatch.
	t.Setenv("SIGNAL_SECRET", "")
	badSecretFile := filepath.Join(dir, "signal.secret")
	if err := os.WriteFile(badSecretFile, []byte("cluster-secret-with-space \n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SIGNAL_SECRET_FILE", badSecretFile)
	if err := runAgent([]string{"-id", "homeserver", "-signal", "ws://127.0.0.1:8888/ws", "-dir", dir, "-ephemeral-identity", "-check"}); err == nil {
		t.Fatal("GW-16 regression: expected SIGNAL_SECRET_FILE with trailing space to fail closed during -check")
	}
	if err := os.WriteFile(badSecretFile, []byte("cluster-secret-clean\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := runAgent([]string{"-id", "homeserver", "-signal", "ws://127.0.0.1:8888/ws", "-dir", dir, "-ephemeral-identity", "-check"}); err != nil {
		t.Fatalf("GW-16 regression: expected clean SIGNAL_SECRET_FILE with trailing LF to pass -check, got: %v", err)
	}
}

func TestRound6_CLIMutualExclusivitySubSecondMintAndCOI(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "node.ed25519.key")
	statePath := filepath.Join(dir, "node.state.json")

	t.Setenv("SIGNAL_SECRET", "0123456789abcdef")
	t.Setenv("ACCESS_SECRET", "visitor-secret-pass")

	// 1. Ticket 4: All pairwise combinations of -check, -health, -mint-link, -revoke-cap MUST fail closed without creating state.
	combos := [][]string{
		{"-mint-link", "1h", "-revoke-cap", "cap-1", "-identity-key", keyPath, "-state-file", statePath},
		{"-health", "-mint-link", "1h", "-identity-key", keyPath, "-state-file", statePath},
		{"-health", "-revoke-cap", "cap-1", "-identity-key", keyPath, "-state-file", statePath},
		{"-check", "-health"},
		{"-check", "-revoke-cap", "cap-1", "-state-file", statePath},
		{"-mint-link", ""},
		{"-revoke-cap", "   "},
	}
	for _, args := range combos {
		if err := runAgent(args); err == nil {
			t.Fatalf("Ticket 4: expected args %v to fail closed", args)
		}
	}
	if _, err := os.Stat(statePath); !os.IsNotExist(err) {
		t.Fatalf("Ticket 4: rejected mutually exclusive CLI invocations must not create state file (err=%v)", err)
	}

	// 2. §3#5: Sub-second -mint-link durations MUST fail closed; >= 1s succeeds.
	for _, badDur := range []string{"1ns", "1us", "500ms", "999ms", "0s", "-5s"} {
		if _, err := parseFlexDuration(badDur); err == nil {
			t.Fatalf("§3#5: expected parseFlexDuration(%q) to fail closed", badDur)
		}
	}
	if d, err := parseFlexDuration("1s"); err != nil || d != time.Second {
		t.Fatalf("§3#5: expected parseFlexDuration(\"1s\") == 1s, got %v err=%v", d, err)
	}
	// P2-4: Rejected -mint-link duration or -mint-path MUST NOT create identity key or state file on disk.
	freshKeyPath := filepath.Join(dir, "fresh-rejected.ed25519.key")
	freshStatePath := filepath.Join(dir, "fresh-rejected.state.json")
	if err := runAgent([]string{
		"-id", "homeserver",
		"-identity-key", freshKeyPath,
		"-state-file", freshStatePath,
		"-portal-url", "https://portal.example.com",
		"-mint-link", "1ns",
	}); err == nil {
		t.Fatal("§3#5: expected -mint-link 1ns to fail closed")
	}
	if err := runAgent([]string{
		"-id", "homeserver",
		"-identity-key", freshKeyPath,
		"-state-file", freshStatePath,
		"-portal-url", "https://portal.example.com",
		"-mint-link", "1h",
		"-mint-path", "/a/../b",
	}); err == nil {
		t.Fatal("P2-4: expected invalid -mint-path to fail closed")
	}
	if _, err := os.Stat(freshKeyPath); !os.IsNotExist(err) {
		t.Fatalf("P2-4: rejected -mint-link must not create identity key file on disk (err=%v)", err)
	}
	if _, err := os.Stat(freshStatePath); !os.IsNotExist(err) {
		t.Fatalf("P2-4: rejected -mint-link must not create state file on disk (err=%v)", err)
	}
	if err := runAgent([]string{
		"-id", "homeserver",
		"-identity-key", keyPath,
		"-state-file", statePath,
		"-portal-url", "https://portal.example.com",
		"-mint-link", "1s",
	}); err != nil {
		t.Fatalf("§3#5: expected -mint-link 1s to succeed, got %v", err)
	}

	// 3. Ticket 1: -cross-origin-isolated flag, CROSS_ORIGIN_ISOLATED env, and YAML cross_origin_isolated: true pass -check.
	if err := runAgent([]string{
		"-id", "homeserver",
		"-signal", "ws://127.0.0.1:8888/ws",
		"-target", "http://127.0.0.1:8080",
		"-ephemeral-identity",
		"-cross-origin-isolated",
		"-check",
	}); err != nil {
		t.Fatalf("Ticket 1: expected -cross-origin-isolated to pass -check, got %v", err)
	}
	cfgPath := filepath.Join(dir, "coi.yaml")
	if err := os.WriteFile(cfgPath, []byte(`
node_id: "coi-node"
signal_url: "ws://127.0.0.1:8888/ws"
target_url: "http://127.0.0.1:8080"
ephemeral_identity: true
cross_origin_isolated: true
`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := runAgent([]string{"-config", cfgPath, "-check"}); err != nil {
		t.Fatalf("Ticket 1: expected YAML cross_origin_isolated: true to pass -check, got %v", err)
	}
	t.Setenv("CROSS_ORIGIN_ISOLATED", "not-a-bool")
	if err := runAgent([]string{"-config", cfgPath, "-check"}); err == nil {
		t.Fatal("Ticket 1: expected invalid CROSS_ORIGIN_ISOLATED env to fail closed")
	}
}

func TestAgent_TargetReasonNoSecretLeakAndMetricsFailFast(t *testing.T) {
	t.Setenv("SIGNAL_SECRET", "")
	t.Setenv("ACCESS_SECRET", "")

	// 1. -target with embedded userinfo reports clear reason without echoing credentials.
	err := runAgent([]string{
		"-id", "t-userinfo",
		"-allow-public",
		"-ephemeral-identity",
		"-target", "http://alice:my-secret-pw@127.0.0.1:8080",
		"-check",
	})
	if err == nil {
		t.Fatal("expected userinfo target to fail closed")
	}
	if !strings.Contains(err.Error(), "userinfo is not allowed") {
		t.Fatalf("expected specific userinfo error reason, got: %v", err)
	}
	if strings.Contains(err.Error(), "my-secret-pw") {
		t.Fatalf("error echoed target password: %v", err)
	}

	// 2. Occupied -metrics-addr fails fast at startup rather than silently logging in background.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	err = runAgent([]string{
		"-id", "t-metrics-busy",
		"-allow-public",
		"-ephemeral-identity",
		"-target", "http://127.0.0.1:8080",
		"-metrics-addr", ln.Addr().String(),
	})
	if err == nil || !strings.Contains(err.Error(), "metrics listener") {
		t.Fatalf("expected fail-fast metrics listener error, got: %v", err)
	}

	// 3. Startup URL formatters strip query/fragment/userinfo and neutralize CRLF.
	if got := formatSafePortalOrigin("https://admin:topsecret@portal.example.com/sub?tok=leak#h"); got != "" {
		t.Fatalf("formatSafePortalOrigin should reject userinfo URL, got %q", got)
	}
	if got := formatSafePortalOrigin("https://portal.example.com:8443/sub?tok=leak#frag"); got != "https://portal.example.com:8443" {
		t.Fatalf("formatSafePortalOrigin = %q, want canonical origin only", got)
	}
	if got := formatSafeSignalURL("wss://user:sigpass@sig.example.com/ws?token=qsecret#frag"); strings.Contains(got, "sigpass") || strings.Contains(got, "qsecret") || strings.Contains(got, "frag") {
		t.Fatalf("formatSafeSignalURL leaked sensitive components: %q", got)
	}
}

func TestRound8_AgentRevokeNoKeygenAndTurnAndPortalURL(t *testing.T) {
	t.Setenv("SIGNAL_SECRET", "0123456789abcdef")
	t.Setenv("ACCESS_SECRET", "visitor-secret-pass")

	// 1. A11a: -revoke-cap MUST NOT create a spurious Ed25519 key file (with or without -state-file).
	dir := t.TempDir()
	keyPath1 := filepath.Join(dir, "never-created-1.ed25519.key")
	statePath1 := filepath.Join(dir, "rev-state.json")
	if err := runAgent([]string{
		"-id", "revoke-test",
		"-identity-key", keyPath1,
		"-state-file", statePath1,
		"-revoke-cap", "cap-nonexistent",
	}); err != nil {
		t.Fatalf("-revoke-cap with explicit state-file failed: %v", err)
	}
	if _, err := os.Stat(keyPath1); !os.IsNotExist(err) {
		t.Fatalf("A11a regression: -revoke-cap created identity key %q (stat err=%v)", keyPath1, err)
	}

	keyPath2 := filepath.Join(dir, "never-created-2.ed25519.key")
	if err := runAgent([]string{
		"-id", "revoke-test",
		"-identity-key", keyPath2,
		"-revoke-cap", "cap-nonexistent-2",
	}); err != nil {
		t.Fatalf("-revoke-cap with derived state-file failed: %v", err)
	}
	if _, err := os.Stat(keyPath2); !os.IsNotExist(err) {
		t.Fatalf("A11a regression: -revoke-cap without -state-file created identity key %q (stat err=%v)", keyPath2, err)
	}

	// 2. A11b: validateTURNConfig strictly enforces RFC 7065 URI syntax and normalizes case for pion/stun/v4.
	for _, tc := range [][2]string{
		{"turn:turn.example.com", "turn:turn.example.com"},
		{"turn:198.51.100.10:3478", "turn:198.51.100.10:3478"},
		{"turn:198.51.100.10:3478?transport=udp", "turn:198.51.100.10:3478?transport=udp"},
		{"TURNS:Turn.Example.Com:5349?TRANSPORT=TCP", "turns:turn.example.com:5349?transport=tcp"},
		{"turns:[2001:db8::1]:5349?transport=tcp", "turns:[2001:db8::1]:5349?transport=tcp"},
	} {
		if norm, err := validateTURNConfig(tc[0], "u", "p"); err != nil || norm != tc[1] {
			t.Fatalf("expected valid RFC 7065 TURN URL %q -> %q, got norm=%q err=%v", tc[0], tc[1], norm, err)
		}
	}
	for _, badURL := range []string{
		"turn://turn.example.com:3478",
		"turns://turn.example.com:5349",
		"turn:turn.example.com:3478?transport=sctp",
		"turn:turn.example.com:99999",
		"turn:turn.example.com:0",
		"turn:turn.example.com:03478",
		"turn:[::1:3478",
		"turn:bad host:3478",
		"turn:.leadingdot.example:3478",
		"turn:trailingdot.example.:3478",
		"turn:..doubledot.example:3478",
		"turn:.:3478",
		"http://turn.example.com:3478",
	} {
		if _, err := validateTURNConfig(badURL, "u", "p"); err == nil {
			t.Fatalf("A11b regression: expected invalid TURN URL %q to fail closed", badURL)
		}
	}

	// 3. A11c: validatePortalURL rejects javascript:, ftp:, userinfo, paths, queries, trailing ?, trailing :, whitespace/backslash, fragments; enforced in -mint-link & -check.
	for _, validPortal := range []string{
		"https://portal.example.com",
		"https://portal.example.com/",
		"http://127.0.0.1:8888",
		"http://[::1]:8888",
	} {
		if _, err := validatePortalURL(validPortal); err != nil {
			t.Fatalf("expected valid -portal-url %q to pass, got: %v", validPortal, err)
		}
	}
	for _, badPortal := range []string{
		"javascript:alert(1)",
		"ftp://portal.example.com",
		"https://user:pass@portal.example.com",
		"https://portal.example.com/subpath",
		"https://portal.example.com?x=1",
		"https://portal.example.com?",
		"https://portal.example.com:",
		"https://portal.example.com#",
		"https://[::not-an-ip]",
		"https://portal.example.com evil",
		"https://portal.example.com\\evil",
		"https://portal.example.com#frag",
		"https://",
	} {
		if _, err := validatePortalURL(badPortal); err == nil {
			t.Fatalf("A11c regression: expected invalid -portal-url %q to fail closed", badPortal)
		}
	}

	// 4. Invalid -metrics-addr port rejected during -check.
	for _, badMetrics := range []string{"127.0.0.1:", "127.0.0.1:abc", "127.0.0.1:99999"} {
		if err := runAgent([]string{
			"-id", "metrics-port-test",
			"-signal", "ws://127.0.0.1:8888/ws",
			"-target", "http://127.0.0.1:8080",
			"-ephemeral-identity",
			"-metrics-addr", badMetrics,
			"-check",
		}); err == nil {
			t.Fatalf("expected invalid -metrics-addr %q to fail -check", badMetrics)
		}
	}

	mintKey := filepath.Join(dir, "mint-bad-portal.ed25519.key")
	if err := runAgent([]string{
		"-id", "portal-url-test",
		"-identity-key", mintKey,
		"-portal-url", "javascript:alert(1)",
		"-mint-link", "1h",
	}); err == nil {
		t.Fatal("A11c regression: -mint-link with javascript: -portal-url must fail closed")
	}
	if _, err := os.Stat(mintKey); !os.IsNotExist(err) {
		t.Fatalf("A11c regression: failed -mint-link must not create key file %q", mintKey)
	}
	if err := runAgent([]string{
		"-id", "portal-url-test",
		"-signal", "ws://127.0.0.1:8888/ws",
		"-target", "http://127.0.0.1:8080",
		"-ephemeral-identity",
		"-portal-url", "ftp://portal.example.com",
		"-check",
	}); err == nil {
		t.Fatal("A11c regression: -check with ftp:// -portal-url must fail closed")
	}
}

func TestRound9_SecretHygieneFailClosed(t *testing.T) {
	t.Setenv("SIGNAL_SECRET", "")
	t.Setenv("SIGNAL_SECRET_FILE", "")
	t.Setenv("ACCESS_SECRET", "")
	t.Setenv("ACCESS_SECRET_FILE", "")
	t.Setenv("TURN_PASS", "")
	t.Setenv("TURN_PASS_FILE", "")
	t.Setenv("CONFIG_FILE", "")

	dir := t.TempDir()
	baseArgs := []string{
		"-id", "r9-secret-node",
		"-signal", "ws://127.0.0.1:8888/ws",
		"-target", "http://127.0.0.1:8080",
		"-ephemeral-identity",
		"-check",
	}

	// 1. Negative (R-05): ACCESS_SECRET_FILE with leading/trailing spaces or control chars MUST fail -check.
	for name, content := range map[string]string{
		"leading-space":  " change-me\n",
		"trailing-space": "change-me \n",
		"both-spaces":    " change-me \n",
		"trailing-tab":   "change-me\t\n",
		"control-nul":    "change\x00me\n",
	} {
		p := filepath.Join(dir, "acc-"+name+".txt")
		if err := os.WriteFile(p, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
		t.Setenv("ACCESS_SECRET_FILE", p)
		err := runAgent(baseArgs)
		if err == nil {
			t.Fatalf("R-05 regression (%s): expected ACCESS_SECRET_FILE %q to fail -check", name, content)
		}
		if !strings.Contains(err.Error(), "ACCESS_SECRET") {
			t.Fatalf("R-05 (%s): expected ACCESS_SECRET in error, got: %v", name, err)
		}
	}

	// 2. Positive: ACCESS_SECRET_FILE with trailing LF and interior spaces passes -check cleanly.
	goodAcc := filepath.Join(dir, "acc-good.txt")
	if err := os.WriteFile(goodAcc, []byte("my pass phrase\r\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ACCESS_SECRET_FILE", goodAcc)
	if err := runAgent(baseArgs); err != nil {
		t.Fatalf("R-05: clean ACCESS_SECRET_FILE with interior space must pass -check, got: %v", err)
	}

	// 3. Negative (R-05): ACCESS_SECRET env with outer whitespace fails -check.
	t.Setenv("ACCESS_SECRET_FILE", "")
	t.Setenv("ACCESS_SECRET", " change-me ")
	if err := runAgent(baseArgs); err == nil {
		t.Fatal("R-05 regression: ACCESS_SECRET env with outer whitespace must fail -check")
	}

	// 4. Negative (R-05): TURN_PASS_FILE with trailing space fails -check when TURN is configured.
	t.Setenv("ACCESS_SECRET", "clean-pass")
	badTurn := filepath.Join(dir, "turn-bad.txt")
	if err := os.WriteFile(badTurn, []byte("turn-pass \n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TURN_PASS_FILE", badTurn)
	turnArgs := append(append([]string(nil), baseArgs...), "-turn-url", "turn:turn.example.com:3478", "-turn-user", "u1")
	if err := runAgent(turnArgs); err == nil {
		t.Fatal("R-05 regression: TURN_PASS_FILE with trailing space must fail -check")
	}
}

func TestYAML_MaxStreamsZeroFailsClosed(t *testing.T) {
	t.Setenv("SIGNAL_SECRET", "")
	t.Setenv("SIGNAL_SECRET_FILE", "")
	t.Setenv("ACCESS_SECRET", "clean-pass")
	t.Setenv("ACCESS_SECRET_FILE", "")
	t.Setenv("MAX_STREAMS", "")
	t.Setenv("CONFIG_FILE", "")

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "agent-zero-streams.yaml")
	yamlBody := "node_id: yaml-zero-node\nsignal_url: ws://127.0.0.1:8888/ws\ntarget_url: http://127.0.0.1:8080\nephemeral_identity: true\nmax_streams: 0\n"
	if err := os.WriteFile(cfgPath, []byte(yamlBody), 0600); err != nil {
		t.Fatal(err)
	}
	if err := runAgent([]string{"-config", cfgPath, "-check"}); err == nil {
		t.Fatal("CA-02/TD-GO-05 regression: YAML max_streams: 0 must fail closed instead of falling back to default")
	}
	// Explicit CLI override wins over YAML 0.
	if err := runAgent([]string{"-config", cfgPath, "-max-streams", "128", "-check"}); err != nil {
		t.Fatalf("expected CLI -max-streams 128 to override YAML 0, got: %v", err)
	}
}

func TestAgentCheck_StrictlyReadOnlyWithExistingStateFile(t *testing.T) {
	t.Setenv("SIGNAL_SECRET", "")
	t.Setenv("SIGNAL_SECRET_FILE", "")
	t.Setenv("ACCESS_SECRET", "clean-pass")
	t.Setenv("ACCESS_SECRET_FILE", "")
	t.Setenv("CONFIG_FILE", "")

	dir := t.TempDir()
	keyPath := filepath.Join(dir, "node.ed25519.key")
	statePath := filepath.Join(dir, "agent.state.json")
	if _, err := agent.LoadOrCreateIdentity(keyPath); err != nil {
		t.Fatalf("seed identity: %v", err)
	}
	_ = os.Remove(keyPath + ".lock")
	if err := os.WriteFile(statePath, []byte(`{"records":{},"revoked":{"cap-old":0}}`), 0600); err != nil {
		t.Fatal(err)
	}

	args := []string{
		"-id", "ro-check-node",
		"-signal", "ws://127.0.0.1:8888/ws",
		"-target", "http://127.0.0.1:8080",
		"-identity-key", keyPath,
		"-state-file", statePath,
		"-check",
	}

	// Case A: writable directory with existing state file MUST NOT create .lock or any extra file.
	if err := runAgent(args); err != nil {
		t.Fatalf("expected -check with valid existing state file to pass, got: %v", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 {
		names := make([]string, 0, len(entries))
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Fatalf("EXT-06 regression: agent -check created unexpected files on disk: %v", names)
	}

	// Case B: read-only directory (0555) with existing state file MUST still pass -check.
	if err := os.Chmod(dir, 0o555); err != nil {
		t.Fatalf("chmod 0555: %v", err)
	}
	defer func() { _ = os.Chmod(dir, 0o700) }()
	if err := runAgent(args); err != nil {
		t.Fatalf("EXT-06 regression: agent -check on read-only 0555 dir must pass, got: %v", err)
	}

	// Case C: corrupt existing state file MUST fail closed during -check.
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(statePath, []byte(`{corrupt`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := runAgent(args); err == nil {
		t.Fatal("expected -check to fail closed when existing state file is corrupt JSON")
	}
}

func TestF08a_RunRevokeCapOperatorWarningsAndStatePath(t *testing.T) {
	dir := t.TempDir()
	statePath := filepath.Join(dir, "node.state.json")

	// 1. State file does not exist -> creates state file, prints statePath on stdout, warns on stderr.
	var out1, err1 bytes.Buffer
	if err := runRevokeCap(statePath, "cap-brand-new", &out1, &err1); err != nil {
		t.Fatalf("runRevokeCap on new state file failed: %v", err)
	}
	if !strings.Contains(out1.String(), "revoked cap-brand-new") || !strings.Contains(out1.String(), statePath) {
		t.Fatalf("stdout missing jti or statePath: %q", out1.String())
	}
	if !strings.Contains(err1.String(), "WARNING") || !strings.Contains(err1.String(), "did not exist") {
		t.Fatalf("stderr missing newly-created state file warning: %q", err1.String())
	}

	// 2. Existing state file without the target JTI -> warns on stderr about missing JTI, still records tombstone.
	var out2, err2 bytes.Buffer
	if err := runRevokeCap(statePath, "cap-unknown-jti", &out2, &err2); err != nil {
		t.Fatalf("runRevokeCap on missing JTI failed: %v", err)
	}
	if !strings.Contains(err2.String(), "WARNING") || !strings.Contains(err2.String(), "was not found") {
		t.Fatalf("stderr missing untracked JTI warning: %q", err2.String())
	}

	// 3. Existing state file containing a tracked JTI -> prints statePath on stdout, zero warnings on stderr!
	store, err := agent.NewCapabilityStoreWithFile(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Track(agent.CapabilityPayload{
		V:    agent.CapabilityVersion,
		JTI:  "cap-known-1",
		Node: "demo",
		Exp:  time.Now().Add(time.Hour).Unix(),
	}); err != nil {
		t.Fatal(err)
	}
	var out3, err3 bytes.Buffer
	if err := runRevokeCap(statePath, "cap-known-1", &out3, &err3); err != nil {
		t.Fatalf("runRevokeCap on tracked JTI failed: %v", err)
	}
	if !strings.Contains(out3.String(), "revoked cap-known-1") || !strings.Contains(out3.String(), statePath) {
		t.Fatalf("stdout missing tracked jti or statePath: %q", out3.String())
	}
	if err3.Len() != 0 {
		t.Fatalf("expected zero stderr warnings when revoking tracked JTI in existing state file, got: %q", err3.String())
	}
}

func TestV505_STUNValidationAndStaticFlagGating(t *testing.T) {
	// A1-04: RFC 7064 STUN URI validation & lowercase normalization.
	got, err := parseSTUNServers("STUN:STUN.EXAMPLE.COM:3478, stuns:[2001:db8::1]:5349, stun:stun2.example.com")
	if err != nil {
		t.Fatalf("A1-04: valid RFC 7064 STUN list rejected: %v", err)
	}
	want := []string{"stun:stun.example.com:3478", "stuns:[2001:db8::1]:5349", "stun:stun2.example.com"}
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] || got[2] != want[2] {
		t.Fatalf("A1-04: unexpected normalized STUN list: got=%v want=%v", got, want)
	}
	for _, bad := range []string{
		"stun://stun.example.com:3478",
		"stuns://stun.example.com:5349",
		"stun:stun.example.com:0",
		"stun:stun.example.com:70000",
		"stun:stun.example.com:03478",
		"stun:stun.example.com/path",
		"stun:stun.example.com?transport=udp",
		"stun:user@stun.example.com:3478",
		"stun:[invalid-v6]:3478",
		"stun:..badhost:3478",
		"stun:.leadingdot:3478",
		"stun:trailingdot.example.:3478",
		", ,",
	} {
		if _, err := parseSTUNServers(bad); err == nil {
			t.Fatalf("A1-04 regression: invalid STUN URI %q must fail closed", bad)
		}
	}

	// A1-06: Trim + reject trailing slash on file paths + reject explicitly-set static flags under -target.
	dir := t.TempDir()
	t.Setenv("SIGNAL_SECRET", "0123456789abcdef")
	t.Setenv("ACCESS_SECRET", "visitor-pass-1234")
	t.Setenv("HIDE_DOTFILES", "")
	t.Setenv("FILE_INLINE_ACTIVE", "")
	t.Setenv("FOLLOW_SYMLINKS", "")

	// Default -hide-dotfiles (true, unset) with -target MUST pass!
	if err := runAgent([]string{
		"-id", "t-trim",
		"-target", "  http://127.0.0.1:8080  ",
		"-ephemeral-identity",
		"-check",
	}); err != nil {
		t.Fatalf("A1-06: trimmed -target with default static flags must pass -check: %v", err)
	}

	// Explicit static flags under -target MUST fail closed.
	for _, badArgs := range [][]string{
		{"-id", "t-s1", "-target", "http://127.0.0.1:8080", "-hide-dotfiles=false", "-ephemeral-identity", "-check"},
		{"-id", "t-s2", "-target", "http://127.0.0.1:8080", "-hide-dotfiles=true", "-ephemeral-identity", "-check"},
		{"-id", "t-s3", "-target", "http://127.0.0.1:8080", "-file-inline-active", "-ephemeral-identity", "-check"},
		{"-id", "t-s4", "-target", "http://127.0.0.1:8080", "-follow-symlinks", "-ephemeral-identity", "-check"},
		{"-id", "t-s5", "-target", "http://127.0.0.1:8080", "-identity-key", filepath.Join(dir, "k") + "/", "-check"},
		{"-id", "t-s6", "-target", "http://127.0.0.1:8080", "-state-file", filepath.Join(dir, "s") + "/", "-ephemeral-identity", "-check"},
		{"-id", "t-s7", "-file", filepath.Join(dir, "f") + "/", "-ephemeral-identity", "-check"},
	} {
		if err := runAgent(badArgs); err == nil {
			t.Fatalf("A1-06 regression: expected %v to fail closed", badArgs)
		}
	}
}

func TestV51Wave1_FailClosedContradictionsAndGroupedUsage(t *testing.T) {
	t.Setenv("CONFIG_FILE", "")
	t.Setenv("SIGNAL_SECRET", "0123456789abcdef")
	t.Setenv("SIGNAL_SECRET_FILE", "")
	t.Setenv("ACCESS_SECRET", "visitor-pass-1234")
	t.Setenv("ACCESS_SECRET_FILE", "")
	t.Setenv("HIDE_DOTFILES", "")
	t.Setenv("FILE_INLINE_ACTIVE", "")
	t.Setenv("FOLLOW_SYMLINKS", "")

	// 1. Orphan -mint-* flags without -mint-link MUST fail closed.
	for _, badArgs := range [][]string{
		{"-id", "m1", "-mint-path", "/public", "-target", "http://127.0.0.1:8080", "-ephemeral-identity", "-check"},
		{"-id", "m2", "-mint-readonly", "-target", "http://127.0.0.1:8080", "-ephemeral-identity", "-check"},
		{"-id", "m3", "-mint-max-conns", "3", "-target", "http://127.0.0.1:8080", "-ephemeral-identity", "-check"},
	} {
		if err := runAgent(badArgs); err == nil || !strings.Contains(err.Error(), "-mint-link") {
			t.Fatalf("expected orphan mint flag %v to fail closed with -mint-link error, got: %v", badArgs, err)
		}
	}

	// 2. Explicit -health-url without -health MUST fail closed.
	if err := runAgent([]string{
		"-id", "h1",
		"-target", "http://127.0.0.1:8080",
		"-health-url", "http://127.0.0.1:9090/healthz",
		"-ephemeral-identity",
		"-check",
	}); err == nil || !strings.Contains(err.Error(), "-health-url requires -health") {
		t.Fatalf("expected explicit -health-url without -health to fail closed, got: %v", err)
	}

	// 3. -sni and -insecure-target on plaintext http:// -target MUST fail closed, while https:// passes.
	for _, badArgs := range [][]string{
		{"-id", "tls1", "-target", "http://127.0.0.1:8080", "-sni", "app.example.com", "-ephemeral-identity", "-check"},
		{"-id", "tls2", "-target", "http://127.0.0.1:8080", "-insecure-target", "-ephemeral-identity", "-check"},
	} {
		if err := runAgent(badArgs); err == nil || !strings.Contains(err.Error(), "https://") {
			t.Fatalf("expected TLS flag on http:// target %v to fail closed, got: %v", badArgs, err)
		}
	}
	if err := runAgent([]string{
		"-id", "tls-ok",
		"-target", "https://127.0.0.1:8443",
		"-sni", "app.example.com",
		"-insecure-target",
		"-ephemeral-identity",
		"-check",
	}); err != nil {
		t.Fatalf("expected -sni + -insecure-target on https:// target to pass -check, got: %v", err)
	}

	// 4. Agent SIGNAL_SECRET shorter than 16 bytes MUST fail closed with actionable hint.
	t.Setenv("SIGNAL_SECRET", "short-15-bytes!")
	err := runAgent([]string{"-id", "sec1", "-target", "http://127.0.0.1:8080", "-ephemeral-identity", "-check"})
	if err == nil || !strings.Contains(err.Error(), "at least 16 bytes") {
		t.Fatalf("expected <16-byte SIGNAL_SECRET on agent to fail closed, got: %v", err)
	}
	if hint := agentStartupHint(err); !strings.Contains(hint, "16 bytes") {
		t.Fatalf("expected actionable 16-byte hint for short SIGNAL_SECRET, got %q", hint)
	}

	// 5. Grouped -h usage prints all 5 sections and zero uncategorized "Other:" flags.
	origStderr := os.Stderr
	r, w, perr := os.Pipe()
	if perr != nil {
		t.Fatal(perr)
	}
	os.Stderr = w
	helpErr := runAgent([]string{"-h"})
	_ = w.Close()
	os.Stderr = origStderr
	helpBytes, _ := io.ReadAll(r)
	_ = r.Close()
	if helpErr != nil {
		t.Fatalf("runAgent(-h) returned unexpected error: %v", helpErr)
	}
	helpOut := string(helpBytes)
	for _, group := range []string{
		"Core Connection:",
		"Target / Static Mode:",
		"Security & ICE:",
		"Diagnostics & Config:",
		"One-Shot Management Commands:",
	} {
		if !strings.Contains(helpOut, group) {
			t.Fatalf("agent -h missing group %q:\n%s", group, helpOut)
		}
	}
	if strings.Contains(helpOut, "\nOther:\n") {
		t.Fatalf("agent -h contains uncategorized Other flags:\n%s", helpOut)
	}
}

func TestConfigValidationVectors_Agent(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "test", "fixtures", "config_validation_vectors.json"))
	if err != nil {
		t.Fatalf("read shared validation vectors: %v", err)
	}
	var vec struct {
		NodeID struct {
			Valid   []string `json:"valid"`
			Invalid []string `json:"invalid"`
		} `json:"node_id"`
		PortalURL struct {
			Valid   []string `json:"valid"`
			Invalid []string `json:"invalid"`
		} `json:"portal_url"`
		TurnURL struct {
			Valid   []string `json:"valid"`
			Invalid []string `json:"invalid"`
		} `json:"turn_url"`
		ProxyURL struct {
			Valid   []string `json:"valid"`
			Invalid []string `json:"invalid"`
		} `json:"proxy_url"`
		UpstreamHost struct {
			Valid   []string `json:"valid"`
			Invalid []string `json:"invalid"`
		} `json:"upstream_host"`
		CapPath struct {
			Valid   []string `json:"valid"`
			Invalid []string `json:"invalid"`
		} `json:"cap_path"`
	}
	if err := json.Unmarshal(raw, &vec); err != nil {
		t.Fatalf("parse shared validation vectors: %v", err)
	}

	for _, okID := range vec.NodeID.Valid {
		if _, ok := signaling.NormalizeAndValidateNodeID(okID); !ok {
			t.Fatalf("node_id.valid %q rejected", okID)
		}
	}
	for _, badID := range vec.NodeID.Invalid {
		if _, ok := signaling.NormalizeAndValidateNodeID(badID); ok {
			t.Fatalf("node_id.invalid %q accepted", badID)
		}
	}

	for _, okURL := range vec.PortalURL.Valid {
		if _, err := validatePortalURL(okURL); err != nil {
			t.Fatalf("portal_url.valid %q rejected: %v", okURL, err)
		}
	}
	for _, badURL := range vec.PortalURL.Invalid {
		if _, err := validatePortalURL(badURL); err == nil {
			t.Fatalf("portal_url.invalid %q accepted", badURL)
		}
	}

	for _, okTurn := range vec.TurnURL.Valid {
		if _, err := validateTURNConfig(okTurn, "relay-user", "relay-pass-123456"); err != nil {
			t.Fatalf("turn_url.valid %q rejected: %v", okTurn, err)
		}
	}
	for _, badTurn := range vec.TurnURL.Invalid {
		if _, err := validateTURNConfig(badTurn, "relay-user", "relay-pass-123456"); err == nil {
			t.Fatalf("turn_url.invalid %q accepted", badTurn)
		}
	}

	for _, okProxy := range vec.ProxyURL.Valid {
		if _, err := parseTargetProxyURL(okProxy); err != nil {
			t.Fatalf("proxy_url.valid %q rejected: %v", okProxy, err)
		}
	}
	for _, badProxy := range vec.ProxyURL.Invalid {
		if _, err := parseTargetProxyURL(badProxy); err == nil {
			t.Fatalf("proxy_url.invalid %q accepted", badProxy)
		}
	}

	for _, okHost := range vec.UpstreamHost.Valid {
		if _, _, _, err := proxy.NormalizeUpstreamHost("http", okHost); err != nil {
			t.Fatalf("upstream_host.valid %q rejected: %v", okHost, err)
		}
	}
	for _, badHost := range vec.UpstreamHost.Invalid {
		if _, _, _, err := proxy.NormalizeUpstreamHost("http", badHost); err == nil {
			t.Fatalf("upstream_host.invalid %q accepted", badHost)
		}
	}

	for _, okPath := range vec.CapPath.Valid {
		if _, err := normalizeMintPath(okPath); err != nil {
			t.Fatalf("cap_path.valid %q rejected: %v", okPath, err)
		}
	}
	for _, badPath := range vec.CapPath.Invalid {
		if _, err := normalizeMintPath(badPath); err == nil {
			t.Fatalf("cap_path.invalid %q accepted", badPath)
		}
	}
}

type syncTestBuf struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncTestBuf) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncTestBuf) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestV51Wave2_AgentDaemonContractsAndLogging(t *testing.T) {
	origLogger := slog.Default()
	defer slog.SetDefault(origLogger)

	t.Setenv("CONFIG_FILE", "")
	t.Setenv("READY_FILE", "")
	t.Setenv("LOG_LEVEL", "")
	t.Setenv("LOG_FORMAT", "")
	t.Setenv("SIGNAL_SECRET", "agent-contract-secret-16b")
	t.Setenv("SIGNAL_SECRET_FILE", "")
	t.Setenv("ACCESS_SECRET", "agent-access-secret")
	t.Setenv("ACCESS_SECRET_FILE", "")
	t.Setenv("TURN_PASS", "")
	t.Setenv("TURN_PASS_FILE", "")

	// 1. -version single-line output contract.
	origStdout := os.Stdout
	vr, vw, perr := os.Pipe()
	if perr != nil {
		t.Fatal(perr)
	}
	os.Stdout = vw
	verErr := runAgent([]string{"-version"})
	_ = vw.Close()
	os.Stdout = origStdout
	verBytes, _ := io.ReadAll(vr)
	_ = vr.Close()
	if verErr != nil {
		t.Fatalf("runAgent(-version) failed: %v", verErr)
	}
	wantVerLine := "webrtc-gateway-agent " + Version + "\n"
	if string(verBytes) != wantVerLine {
		t.Fatalf("-version output = %q, want %q", string(verBytes), wantVerLine)
	}

	// 2. Mutual exclusion: -ready-file and -exit-on-stdin-eof with one-shot commands MUST fail closed.
	dir := t.TempDir()
	readyPath := filepath.Join(dir, "agent.ready.json")
	for _, badArgs := range [][]string{
		{"-ready-file", readyPath, "-check", "-id", "a1", "-target", "http://127.0.0.1:8080", "-ephemeral-identity"},
		{"-ready-file", readyPath, "-health", "-health-url", "http://127.0.0.1:9091/healthz"},
		{"-ready-file", readyPath, "-mint-link", "1h", "-id", "a1"},
		{"-ready-file", readyPath, "-revoke-cap", "cap-123", "-id", "a1"},
		{"-exit-on-stdin-eof", "-check", "-id", "a1", "-target", "http://127.0.0.1:8080", "-ephemeral-identity"},
		{"-exit-on-stdin-eof", "-health", "-health-url", "http://127.0.0.1:9091/healthz"},
		{"-exit-on-stdin-eof", "-mint-link", "1h", "-id", "a1"},
		{"-exit-on-stdin-eof", "-revoke-cap", "cap-123", "-id", "a1"},
	} {
		if err := runAgent(badArgs); err == nil {
			t.Fatalf("expected mutual-exclusion failure for %v", badArgs)
		}
	}

	// 3. -exit-on-stdin-eof is CLI-only: YAML exit_on_stdin_eof MUST fail closed via KnownFields(true).
	badYAML := filepath.Join(dir, "bad-exit-eof.yaml")
	if err := os.WriteFile(badYAML, []byte("exit_on_stdin_eof: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := runAgent([]string{"-config", badYAML, "-check"}); err == nil || !strings.Contains(err.Error(), "exit_on_stdin_eof") {
		t.Fatalf("expected YAML exit_on_stdin_eof to be rejected Fail-Closed, got: %v", err)
	}

	// 4. Trailing slash -ready-file fails closed; -check with valid ready_file in YAML writes ZERO files.
	if err := runAgent([]string{"-ready-file", dir + "/", "-id", "a1", "-target", "http://127.0.0.1:8080", "-ephemeral-identity"}); err == nil {
		t.Fatal("expected trailing slash -ready-file to fail closed")
	}
	checkYAML := filepath.Join(dir, "check-ready.yaml")
	roReady := filepath.Join(dir, "never-created-dir", "agent.ready.json")
	if err := os.WriteFile(checkYAML, []byte("node_id: checknode\ntarget_url: http://127.0.0.1:8080\nephemeral_identity: true\nready_file: "+roReady+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := runAgent([]string{"-config", checkYAML, "-check"}); err != nil {
		t.Fatalf("-check with ready_file in YAML failed: %v", err)
	}
	if _, err := os.Stat(filepath.Dir(roReady)); !os.IsNotExist(err) {
		t.Fatalf("-check must be strictly read-only and never create ready_file parent dir, stat err=%v", err)
	}

	// 5. Env var precedence for SIGNAL_SECRET / ACCESS_SECRET / TURN_PASS: CLI > *_FILE > ENV > YAML.
	secretFile := filepath.Join(dir, "turn.secret")
	if err := os.WriteFile(secretFile, []byte("file-turn-pass\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TURN_PASS_FILE", secretFile)
	t.Setenv("TURN_PASS", "env-turn-pass")
	if val, fromCLI, err := config.ResolveSecret("", false, "TURN_PASS", "TURN_PASS_FILE", "yaml-turn-pass"); err != nil || fromCLI || val != "file-turn-pass" {
		t.Fatalf("expected *_FILE > ENV > YAML precedence, got val=%q fromCLI=%v err=%v", val, fromCLI, err)
	}
	t.Setenv("TURN_PASS_FILE", "")
	if val, fromCLI, err := config.ResolveSecret("", false, "TURN_PASS", "TURN_PASS_FILE", "yaml-turn-pass"); err != nil || fromCLI || val != "env-turn-pass" {
		t.Fatalf("expected ENV > YAML precedence, got val=%q fromCLI=%v err=%v", val, fromCLI, err)
	}
	if val, fromCLI, err := config.ResolveSecret("cli-turn-pass", true, "TURN_PASS", "TURN_PASS_FILE", "yaml-turn-pass"); err != nil || !fromCLI || val != "cli-turn-pass" {
		t.Fatalf("expected CLI > ENV precedence, got val=%q fromCLI=%v err=%v", val, fromCLI, err)
	}

	// 6. Invalid -log-level / -log-format fail closed; JSON & error-level filtering work deterministically.
	if err := runAgent([]string{"-id", "a1", "-target", "http://127.0.0.1:8080", "-ephemeral-identity", "-log-level", "trace", "-check"}); err == nil {
		t.Fatal("expected invalid -log-level to fail closed")
	}
	if err := runAgent([]string{"-id", "a1", "-target", "http://127.0.0.1:8080", "-ephemeral-identity", "-log-format", "xml", "-check"}); err == nil {
		t.Fatal("expected invalid -log-format to fail closed")
	}

	var jsonLogs syncTestBuf
	if err := runAgentWithIO([]string{"-id", "jsonnode", "-target", "http://127.0.0.1:8080", "-ephemeral-identity", "-log-format", "json", "-check"}, nil, &jsonLogs); err != nil {
		t.Fatalf("-log-format json -check failed: %v", err)
	}
	jLines := strings.Split(strings.TrimSpace(jsonLogs.String()), "\n")
	if len(jLines) == 0 {
		t.Fatal("expected at least 1 JSON log line from -check")
	}
	for _, line := range jLines {
		var obj map[string]any
		if err := json.Unmarshal([]byte(line), &obj); err != nil {
			t.Fatalf("invalid NDJSON log line %q: %v", line, err)
		}
	}

	var errOnlyLogs syncTestBuf
	if err := runAgentWithIO([]string{"-id", "quietnode", "-target", "http://127.0.0.1:8080", "-ephemeral-identity", "-log-level", "error", "-check"}, nil, &errOnlyLogs); err != nil {
		t.Fatalf("-log-level error -check failed: %v", err)
	}
	if strings.TrimSpace(errOnlyLogs.String()) != "" {
		t.Fatalf("expected -log-level error to suppress INFO logs, got: %q", errOnlyLogs.String())
	}

	// 7. Live daemon contract: -ready-file (0600 compact JSON + ephemeral :0 metrics_addr),
	// Agent /healthz includes "pk_hash" and NEVER "pinned_portal_url", and -exit-on-stdin-eof
	// triggers clean exit (nil) + ready-file removal.
	pr, pw := io.Pipe()
	defer pr.Close()
	defer pw.Close()

	var daemonLogs syncTestBuf
	errCh := make(chan error, 1)
	go func() {
		errCh <- runAgentWithIO([]string{
			"-id", "liveagent",
			"-signal", "ws://127.0.0.1:1/ws",
			"-target", "http://127.0.0.1:8080",
			"-portal-url", "https://portal.example.com",
			"-ephemeral-identity",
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
			t.Fatalf("agent exited before writing ready-file: %v\nlogs:\n%s", err, daemonLogs.String())
		case <-time.After(20 * time.Millisecond):
		}
	}
	if len(readyRaw) == 0 {
		t.Fatalf("timed out waiting for agent ready-file; logs:\n%s", daemonLogs.String())
	}
	if runtime.GOOS != "windows" {
		fi, serr := os.Stat(readyPath)
		if serr != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("agent ready-file mode = %v (err=%v), want 0600", fi.Mode().Perm(), serr)
		}
	}
	var rp agentReadyPayload
	if err := json.Unmarshal(readyRaw, &rp); err != nil {
		t.Fatalf("invalid ready-file JSON %q: %v", string(readyRaw), err)
	}
	if rp.Component != "agent" || rp.Node != "liveagent" || rp.PID != os.Getpid() || len(rp.PKHash) != 22 {
		t.Fatalf("unexpected agent ready payload: %+v", rp)
	}
	host, port, err := net.SplitHostPort(rp.MetricsAddr)
	if err != nil || host != "127.0.0.1" || port == "0" || port == "" {
		t.Fatalf("expected resolved non-zero ephemeral metrics_addr, got %q (err=%v)", rp.MetricsAddr, err)
	}

	// Probe /healthz: must return 503 (connecting) with pk_hash and NEVER pinned_portal_url.
	resp, err := http.Get("http://" + rp.MetricsAddr + "/healthz")
	if err != nil {
		t.Fatalf("GET /healthz failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 while signaling offline, got %d (%s)", resp.StatusCode, string(body))
	}
	var hz map[string]any
	if err := json.Unmarshal(body, &hz); err != nil {
		t.Fatalf("invalid /healthz JSON: %v (%s)", err, string(body))
	}
	if hz["pk_hash"] != rp.PKHash || hz["node"] != "liveagent" || hz["status"] != "connecting" {
		t.Fatalf("unexpected /healthz payload: %+v", hz)
	}
	if _, leaked := hz["pinned_portal_url"]; leaked {
		t.Fatalf("/healthz MUST NOT include pinned_portal_url: %+v", hz)
	}

	// Probe /metrics: verify new additive counters are exported.
	mResp, err := http.Get("http://" + rp.MetricsAddr + "/metrics")
	if err != nil {
		t.Fatalf("GET /metrics failed: %v", err)
	}
	mBody, _ := io.ReadAll(mResp.Body)
	_ = mResp.Body.Close()
	if mResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /metrics status = %d, want 200", mResp.StatusCode)
	}
	for _, want := range []string{
		"webrtc_agent_tx_bytes_total ",
		"webrtc_agent_rx_bytes_total ",
		"webrtc_agent_signaling_connected 0",
		"webrtc_agent_signaling_reconnects_total ",
		"webrtc_agent_ice_failed_total ",
		"webrtc_agent_upstream_errors_total ",
		"webrtc_agent_build_info{version=",
	} {
		if !strings.Contains(string(mBody), want) {
			t.Fatalf("agent /metrics missing %q:\n%s", want, string(mBody))
		}
	}

	// Close stdin pipe -> graceful exit (nil) AND ready-file removed.
	_ = pw.Close()
	select {
	case runErr := <-errCh:
		if runErr != nil {
			t.Fatalf("expected clean exit (nil) on stdin EOF, got: %v", runErr)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for agent clean shutdown on stdin EOF")
	}
	if _, err := os.Stat(readyPath); !os.IsNotExist(err) {
		t.Fatalf("expected agent ready-file to be removed after shutdown, stat err=%v", err)
	}
}
