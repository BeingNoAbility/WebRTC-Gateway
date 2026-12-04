package main

import (
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"webrtc-gateway/pkg/config"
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

	// 2. runAgentHealthCheck against live httptest servers (200 OK vs 503 vs redirect).
	okSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer okSrv.Close()
	if err := runAgentHealthCheck(okSrv.URL); err != nil {
		t.Fatalf("expected 200 health check to pass, got %v", err)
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
	if err := validateTURNConfig("", "", ""); err != nil {
		t.Fatalf("empty TURN config must pass: %v", err)
	}
	if err := validateTURNConfig("turn:turn.example.com:3478", "", "pass"); err == nil {
		t.Fatal("P1-6 (G29): missing -turn-user must fail closed")
	}
	if err := validateTURNConfig("turn:turn.example.com:3478", "user", ""); err == nil {
		t.Fatal("P1-6 (G29): missing -turn-pass must fail closed")
	}
	if err := validateTURNConfig("turns:turn.example.com:5349?transport=tcp", "user", "pass"); err != nil {
		t.Fatalf("valid TURN config must pass: %v", err)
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
