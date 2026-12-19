package config

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadYAMLFile_BOMAndKnownFields(t *testing.T) {
	type sample struct {
		Host string `yaml:"host"`
		Port int    `yaml:"port"`
	}
	dir := t.TempDir()

	bomPath := filepath.Join(dir, "bom.yaml")
	if err := os.WriteFile(bomPath, append([]byte{0xEF, 0xBB, 0xBF}, []byte("host: example.com\nport: 8443\n")...), 0600); err != nil {
		t.Fatal(err)
	}
	var got sample
	if err := LoadYAMLFile(bomPath, &got); err != nil {
		t.Fatalf("expected BOM YAML to parse, got %v", err)
	}
	if got.Host != "example.com" || got.Port != 8443 {
		t.Fatalf("unexpected decoded value: %+v", got)
	}

	jsonPath := filepath.Join(dir, "cfg.json")
	if err := os.WriteFile(jsonPath, []byte(`{"host":"127.0.0.1","port":8888}`), 0600); err != nil {
		t.Fatal(err)
	}
	got = sample{}
	if err := LoadYAMLFile(jsonPath, &got); err != nil {
		t.Fatalf("expected JSON to parse, got %v", err)
	}
	if got.Host != "127.0.0.1" || got.Port != 8888 {
		t.Fatalf("unexpected JSON decode: %+v", got)
	}

	badPath := filepath.Join(dir, "bad.yaml")
	if err := os.WriteFile(badPath, []byte("host: ok\ntypo_field: true\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := LoadYAMLFile(badPath, &got); err == nil {
		t.Fatal("expected unknown YAML field to fail, got nil")
	}

	multiPath := filepath.Join(dir, "multi.yaml")
	if err := os.WriteFile(multiPath, []byte("host: one\n---\nhost: two\n"), 0600); err == nil {
		if err := LoadYAMLFile(multiPath, &got); err == nil {
			t.Fatal("expected multi-document YAML to fail, got nil")
		}
	}
}

func TestResolveExplicitConfigPath_NeverAutoloadsCWD(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "agent.yaml"), []byte("allow_public: true\n"), 0600); err != nil {
		t.Fatal(err)
	}
	oldWD, _ := os.Getwd()
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(oldWD) })

	t.Setenv("CONFIG_FILE", "")
	if p := ResolveExplicitConfigPath(""); p != "" {
		t.Fatalf("must not autoload CWD config file, got %q", p)
	}
	t.Setenv("CONFIG_FILE", "/etc/p2p/agent.yaml")
	if p := ResolveExplicitConfigPath(""); p != "/etc/p2p/agent.yaml" {
		t.Fatalf("expected CONFIG_FILE path, got %q", p)
	}
	if p := ResolveExplicitConfigPath("/cli/override.yaml"); p != "/cli/override.yaml" {
		t.Fatalf("expected CLI override path, got %q", p)
	}
}

func TestResolveHelpers_Precedence(t *testing.T) {
	t.Setenv("TEST_STR", "from-env")
	if got := ResolveString("from-cli", true, "TEST_STR", "from-cfg", "default"); got != "from-cli" {
		t.Fatalf("expected CLI to win, got %q", got)
	}
	if got := ResolveString("", false, "TEST_STR", "from-cfg", "default"); got != "from-env" {
		t.Fatalf("expected Env to win, got %q", got)
	}
	t.Setenv("TEST_STR", "")
	if got := ResolveString("", false, "TEST_STR", "from-cfg", "default"); got != "from-cfg" {
		t.Fatalf("expected YAML to win, got %q", got)
	}
	if got := ResolveString("", false, "TEST_STR", "", "default"); got != "default" {
		t.Fatalf("expected default, got %q", got)
	}

	falsePtr := false
	t.Setenv("TEST_BOOL_P", "true")
	if v, set, err := ResolveBool(false, true, "TEST_BOOL_P", &falsePtr, true, true); err != nil || !set || v {
		t.Fatalf("expected CLI false override, got (%v, %v, %v)", v, set, err)
	}
	if v, set, err := ResolveBool(false, false, "TEST_BOOL_P", &falsePtr, false, false); err != nil || !set || !v {
		t.Fatalf("expected Env true override, got (%v, %v, %v)", v, set, err)
	}
	t.Setenv("TEST_BOOL_P", "")
	if v, set, err := ResolveBool(false, false, "TEST_BOOL_P", &falsePtr, false, true); err != nil || !set || v {
		t.Fatalf("expected YAML *bool=false to win over default true, got (%v, %v, %v)", v, set, err)
	}

	t.Setenv("TEST_INT_P", "")
	if _, err := ResolveInt(0, true, "TEST_INT_P", 10, 64, 1, 100); err == nil {
		t.Fatal("expected out-of-range CLI int to fail")
	}
	if n, err := ResolveInt(0, false, "TEST_INT_P", 0, 64, 1, 100); err != nil || n != 64 {
		t.Fatalf("expected default 64, got (%d, %v)", n, err)
	}

	// ResolveIntPtr distinguishes absent YAML (nil -> default) from explicit YAML 0 (Fail-Closed).
	zeroVal := 0
	if _, err := ResolveIntPtr(0, false, "TEST_INT_P", &zeroVal, 64, 1, 100); err == nil {
		t.Fatal("expected explicit YAML *int=0 to fail closed")
	}
	if n, err := ResolveIntPtr(0, false, "TEST_INT_P", nil, 64, 1, 100); err != nil || n != 64 {
		t.Fatalf("expected nil YAML *int to fall back to default 64, got (%d, %v)", n, err)
	}
	t.Setenv("TEST_INT_P", "42")
	if n, err := ResolveIntPtr(0, false, "TEST_INT_P", &zeroVal, 64, 1, 100); err != nil || n != 42 {
		t.Fatalf("expected env 42 to override YAML *int=0, got (%d, %v)", n, err)
	}
	if n, err := ResolveIntPtr(88, true, "TEST_INT_P", &zeroVal, 64, 1, 100); err != nil || n != 88 {
		t.Fatalf("expected CLI 88 to override env and YAML, got (%d, %v)", n, err)
	}
}

func TestResolveSecret_FileEnvPriority(t *testing.T) {
	dir := t.TempDir()
	secFile := filepath.Join(dir, "secret.txt")
	if err := os.WriteFile(secFile, []byte("super-secret-value\r\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TEST_SECRET_FILE", secFile)
	t.Setenv("TEST_SECRET", "env-value")

	val, fromCLI, err := ResolveSecret("", false, "TEST_SECRET", "TEST_SECRET_FILE", "cfg-value")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if val != "super-secret-value" || fromCLI {
		t.Fatalf("expected file secret with fromCLI=false, got (%q, %v)", val, fromCLI)
	}

	val, fromCLI, err = ResolveSecret("cli-value", true, "TEST_SECRET", "TEST_SECRET_FILE", "cfg-value")
	if err != nil || val != "cli-value" || !fromCLI {
		t.Fatalf("expected CLI override with fromCLI=true, got (%q, %v, %v)", val, fromCLI, err)
	}

	emptyFile := filepath.Join(dir, "empty.txt")
	if err := os.WriteFile(emptyFile, []byte("\r\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TEST_SECRET_FILE", emptyFile)
	if _, _, err := ResolveSecret("", false, "TEST_SECRET", "TEST_SECRET_FILE", "cfg-value"); err == nil {
		t.Fatal("expected empty secret file to fail closed")
	}
}

func TestParseEnvStrict(t *testing.T) {
	t.Setenv("TEST_BOOL", "ture")
	if _, _, err := ParseEnvBool("TEST_BOOL"); err == nil {
		t.Fatal("expected typo boolean `ture` to fail fast")
	}
	t.Setenv("TEST_BOOL", "yes")
	if b, set, err := ParseEnvBool("TEST_BOOL"); err != nil || !set || !b {
		t.Fatalf("expected (true, true, nil), got (%v, %v, %v)", b, set, err)
	}

	t.Setenv("TEST_INT", "0")
	if _, _, err := ParseEnvInt("TEST_INT", 1, 100); err == nil {
		t.Fatal("expected out-of-range integer to fail fast")
	}
	t.Setenv("TEST_INT", "42")
	if n, set, err := ParseEnvInt("TEST_INT", 1, 100); err != nil || !set || n != 42 {
		t.Fatalf("expected (42, true, nil), got (%v, %v, %v)", n, set, err)
	}

	got := SplitNonEmptyCSV(" stun:a:3478 , , stun:b:3478 ")
	if len(got) != 2 || got[0] != "stun:a:3478" || got[1] != "stun:b:3478" {
		t.Fatalf("unexpected CSV split: %#v", got)
	}
}

func TestValidateBearerSecret(t *testing.T) {
	// Valid secrets (including interior UTF-8 or interior space, >=16B) pass.
	for _, good := range []string{"", "0123456789abcdef", "secret-with-utf8-测试-0123456"} {
		if err := ValidateBearerSecret("SIGNAL_SECRET", good, 16); err != nil {
			t.Fatalf("expected valid secret %q to pass, got %v", good, err)
		}
	}
	// Negative (GW-16): leading/trailing ASCII whitespace, control chars, whitespace-only, or short length MUST fail closed.
	for _, bad := range []string{
		"0123456789abcdef ",
		" 0123456789abcdef",
		"0123456789abcdef\t",
		"\t0123456789abcdef",
		"0123456789abcdef\r",
		"0123456789abcdef\n",
		"01234567\x0089abcdef",
		"                ",
		"short-15-bytes!",
	} {
		if err := ValidateBearerSecret("SIGNAL_SECRET", bad, 16); err == nil {
			t.Fatalf("expected invalid bearer secret %q to fail closed", bad)
		}
	}
	// Agent-side minBytes=0 still rejects trailing space while allowing <16B secrets.
	if err := ValidateBearerSecret("SIGNAL_SECRET", "short-15-bytes!", 0); err != nil {
		t.Fatalf("expected minBytes=0 clean secret to pass, got %v", err)
	}
	if err := ValidateBearerSecret("SIGNAL_SECRET", "0123456789abcdef ", 0); err == nil {
		t.Fatal("expected minBytes=0 trailing space to fail closed")
	}
}

func TestValidateSecret(t *testing.T) {
	// Clean passwords (including interior spaces and UTF-8) pass.
	for _, good := range []string{"", "change-me", "my pass phrase", "密码-utf8-ok"} {
		if err := ValidateSecret("ACCESS_SECRET", good, 0); err != nil {
			t.Fatalf("expected valid secret %q to pass, got %v", good, err)
		}
	}
	// Negative (R-05): whitespace-only, leading/trailing ASCII whitespace, control chars, or <minBytes fail closed.
	for _, bad := range []string{
		" ",
		"\t",
		" change-me",
		"change-me ",
		" change-me ",
		"\tchange-me",
		"change-me\t",
		"change-me\r",
		"change-me\n",
		"change\x00me",
		"change\x1fme",
		"change\x7fme",
	} {
		if err := ValidateSecret("ACCESS_SECRET", bad, 0); err == nil {
			t.Fatalf("R-05 regression: expected invalid secret %q to fail closed", bad)
		}
	}
	if err := ValidateSecret("ACCESS_SECRET", "short", 8); err == nil {
		t.Fatal("expected <minBytes secret to fail closed")
	}
}

func TestLoadYAMLFile_CommentOnlySucceeds(t *testing.T) {
	dir := t.TempDir()
	commentFile := filepath.Join(dir, "comments.yaml")
	if err := os.WriteFile(commentFile, []byte("# All options commented out\n   # Second comment\n"), 0600); err != nil {
		t.Fatal(err)
	}
	var cfg struct {
		NodeID string `yaml:"node_id"`
	}
	if err := LoadYAMLFile(commentFile, &cfg); err != nil {
		t.Fatalf("A1-07 regression: comment-only YAML file should load cleanly, got %v", err)
	}
}

func TestConfigValidationVectors_Secrets(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "test", "fixtures", "config_validation_vectors.json"))
	if err != nil {
		t.Fatalf("read shared validation vectors: %v", err)
	}
	var vec struct {
		Secret struct {
			BearerValid   []string `json:"bearer_valid"`
			BearerInvalid []string `json:"bearer_invalid"`
			AccessValid   []string `json:"access_valid"`
			AccessInvalid []string `json:"access_invalid"`
		} `json:"secret"`
	}
	if err := json.Unmarshal(raw, &vec); err != nil {
		t.Fatalf("parse shared validation vectors: %v", err)
	}
	for _, okVal := range vec.Secret.BearerValid {
		if err := ValidateBearerSecret("SIGNAL_SECRET", okVal, 16); err != nil {
			t.Fatalf("bearer_valid vector %q rejected: %v", okVal, err)
		}
	}
	for _, badVal := range vec.Secret.BearerInvalid {
		if err := ValidateBearerSecret("SIGNAL_SECRET", badVal, 16); err == nil {
			t.Fatalf("bearer_invalid vector %q unexpectedly accepted", badVal)
		}
	}
	for _, okVal := range vec.Secret.AccessValid {
		if err := ValidateSecret("ACCESS_SECRET", okVal, 0); err != nil {
			t.Fatalf("access_valid vector %q rejected: %v", okVal, err)
		}
	}
	for _, badVal := range vec.Secret.AccessInvalid {
		if err := ValidateSecret("ACCESS_SECRET", badVal, 0); err == nil {
			t.Fatalf("access_invalid vector %q unexpectedly accepted", badVal)
		}
	}
}

func TestPrintGroupedFlagUsage(t *testing.T) {
	fs := flag.NewFlagSet("demo", flag.ContinueOnError)
	fs.String("addr", "127.0.0.1:8888", "Listen address")
	fs.Bool("dev", false, "Dev mode")
	fs.Bool("extra", false, "Uncategorized flag")

	var buf bytes.Buffer
	PrintGroupedFlagUsage(&buf, "Usage: demo [options]", fs, []FlagGroup{
		{Title: "Core", Flags: []string{"addr"}},
		{Title: "Modes", Flags: []string{"dev"}},
	})
	out := buf.String()
	for _, want := range []string{"Usage: demo [options]", "Core:", "-addr", "Modes:", "-dev", "Other:", "-extra"} {
		if !strings.Contains(out, want) {
			t.Fatalf("expected grouped usage output to contain %q, got:\n%s", want, out)
		}
	}
}
