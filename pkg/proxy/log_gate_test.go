package proxy

import (
	"crypto/x509"
	"errors"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestSummarizeUpstreamError_TLSHintAndNoSecretLeak(t *testing.T) {
	tlsSummary := summarizeUpstreamError(&url.Error{
		Op:  "Get",
		URL: "https://127.0.0.1:8443/secret?token=super-secret-token",
		Err: x509.UnknownAuthorityError{},
	})
	if !strings.Contains(tlsSummary, "-insecure-target") {
		t.Fatalf("expected TLS summary to hint -insecure-target, got %q", tlsSummary)
	}
	if strings.Contains(tlsSummary, "super-secret-token") {
		t.Fatalf("TLS summary leaked query secret: %q", tlsSummary)
	}

	urlSummary := summarizeUpstreamError(&url.Error{
		Op:  "Post",
		URL: "http://alice:topsecret@127.0.0.1:8080/api?key=leakme",
		Err: &url.Error{
			Op:  "Proxy",
			URL: "http://bob:nestedsecret@127.0.0.1:3128?tok=innerleak",
			Err: errors.New("broken\r\npipe"),
		},
	})
	if strings.Contains(urlSummary, "topsecret") || strings.Contains(urlSummary, "leakme") ||
		strings.Contains(urlSummary, "nestedsecret") || strings.Contains(urlSummary, "innerleak") {
		t.Fatalf("summary leaked URL credentials/query: %q", urlSummary)
	}
	if strings.ContainsAny(urlSummary, "\r\n") {
		t.Fatalf("summary contained raw CRLF: %q", urlSummary)
	}

	// Rune-safe truncation & C1 control stripping.
	utf8Out := sanitizeProxyLogText("你好\u0085世界", 7)
	if !strings.HasPrefix(utf8Out, "你好") || strings.ContainsRune(utf8Out, '\u0085') || strings.ContainsRune(utf8Out, '\ufffd') {
		t.Fatalf("unexpected UTF-8/C1 sanitized output: %q", utf8Out)
	}
}

func TestErrorLogGate_RateLimitsAndCountsSuppressed(t *testing.T) {
	var gate errorLogGate
	ok, sup := gate.allowAt(100_000_000, 10*time.Millisecond)
	if !ok || sup != 0 {
		t.Fatalf("first allowAt = (%v, %d), want (true, 0)", ok, sup)
	}
	for i := 0; i < 3; i++ {
		if ok, _ := gate.allowAt(100_000_000+int64(i+1)*1_000_000, 10*time.Millisecond); ok {
			t.Fatalf("burst call %d unexpectedly allowed", i)
		}
	}
	ok, sup = gate.allowAt(115_000_000, 10*time.Millisecond)
	if !ok || sup != 3 {
		t.Fatalf("post-interval allowAt = (%v, %d), want (true, 3)", ok, sup)
	}
	// Defensive check: backward timestamp never permanently silences the gate.
	ok, _ = gate.allowAt(50_000_000, 10*time.Millisecond)
	if !ok {
		t.Fatal("backward timestamp permanently silenced errorLogGate")
	}
}

func TestNewDestinationPolicy_SpecificReasonsWithoutUserinfoLeak(t *testing.T) {
	cases := []struct {
		raw       string
		wantSub   string
		forbidSub string
	}{
		{"ftp://127.0.0.1:21", "scheme must be http or https", ""},
		{"http://user:s3cr3tpass@127.0.0.1:8080", "userinfo is not allowed", "s3cr3tpass"},
		{"http://127.0.0.1:8080/app?token=qsecret", "query string is not allowed", "qsecret"},
		{"http://127.0.0.1:8080/app#fragsecret", "fragment is not allowed", "fragsecret"},
		{"http://127.0.0.1:99999", "port must be between 1 and 65535", ""},
	}
	for _, tc := range cases {
		_, err := NewDestinationPolicy(tc.raw, "")
		if err == nil {
			t.Fatalf("NewDestinationPolicy(%q) unexpectedly succeeded", tc.raw)
		}
		if !errors.Is(err, ErrInvalidTargetURL) {
			t.Fatalf("NewDestinationPolicy(%q) err=%v does not wrap ErrInvalidTargetURL", tc.raw, err)
		}
		if !strings.Contains(err.Error(), tc.wantSub) {
			t.Fatalf("NewDestinationPolicy(%q) err=%q missing %q", tc.raw, err.Error(), tc.wantSub)
		}
		if tc.forbidSub != "" && strings.Contains(err.Error(), tc.forbidSub) {
			t.Fatalf("NewDestinationPolicy(%q) err=%q leaked %q", tc.raw, err.Error(), tc.forbidSub)
		}
	}
}
