package proxy

import (
	"net/url"
	"strings"
	"testing"

	"webrtc-gateway/pkg/protocol"
)

func FuzzApplyClientMutations(f *testing.F) {
	f.Add("set", "theme", "dark", "/")
	f.Add("set", "a", "1; sid=attacker", "/app")
	f.Add("set", "sid", "forged", "/")
	f.Add("set", "__Host-x", "1", "/")
	f.Add("del", "sid", "", "/")
	f.Add("set", "bad\r\nname", "ok", "/;evil")

	targetURL, _ := url.Parse("https://app.example.com/app/page")
	f.Fuzz(func(t *testing.T, op, name, val, p string) {
		jar := NewProxyCookieJar()
		jar.SaveResponseCookies(targetURL, []string{
			"sid=protected-admin; Path=/; HttpOnly; Secure; SameSite=Strict",
		})
		jar.ApplyClientMutations(targetURL, []ClientCookieMutation{
			{Op: op, Name: name, Value: val, Path: p},
		})
		hdr := jar.BuildCookieHeaderWithContext(targetURL, CookieRequestContext{
			Method:           "GET",
			SameOriginClient: true,
		})
		// Invariants that MUST hold for ALL adversarial inputs:
		// 1. Protected HttpOnly/Secure server cookie `sid=protected-admin` NEVER evicted/overwritten!
		if !strings.Contains(hdr, "sid=protected-admin") {
			t.Fatalf("protected server cookie lost or tampered: %q", hdr)
		}
		// 2. Output Cookie header NEVER contains CR/LF/NUL!
		if strings.ContainsAny(hdr, "\r\n\x00") {
			t.Fatalf("CTL leaked into Cookie header: %q", hdr)
		}
		// 3. Parse every Cookie pair strictly: zero semicolon smuggling, exact single `sid=protected-admin`!
		sidCount := 0
		for _, pair := range strings.Split(hdr, "; ") {
			k, v, ok := strings.Cut(pair, "=")
			if !ok {
				t.Fatalf("malformed cookie pair in %q: %q", hdr, pair)
			}
			if strings.ContainsAny(k, "; \t\r\n") || strings.ContainsAny(v, ";\r\n") {
				t.Fatalf("smuggled delimiter in cookie pair %q of %q", pair, hdr)
			}
			if k == "sid" {
				sidCount++
				if v != "protected-admin" {
					t.Fatalf("sid cookie tampered: %q in %q", pair, hdr)
				}
			}
		}
		if sidCount != 1 {
			t.Fatalf("expected exactly 1 sid cookie, got %d in %q", sidCount, hdr)
		}
	})
}

func FuzzResolveSafeRootPath(f *testing.F) {
	f.Add("/")
	f.Add("/docs/readme.txt")
	f.Add("/../.env")
	f.Add("/%2e%2e/%2e%2e/etc/passwd")
	f.Add("/a\\b\\c")
	f.Add("/..;/admin")
	f.Add("/sub/.hidden/file")

	pol, err := NewDestinationPolicy("http://127.0.0.1:8080/sub", "")
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, rawTarget string) {
		dest, err := pol.Resolve(rawTarget, false)
		if err != nil {
			return
		}
		// Invariant: resolved URL MUST NEVER escape TargetSubpath (in decoded, canonical, OR wire-escaped form)
		// and MUST NEVER contain backslashes or NUL!
		if dest.CanonicalPath != "/sub" && !strings.HasPrefix(dest.CanonicalPath, "/sub/") {
			t.Fatalf("TargetSubpath canonical escape: raw=%q -> canonical=%q", rawTarget, dest.CanonicalPath)
		}
		if dest.URL.Path != "/sub" && !strings.HasPrefix(dest.URL.Path, "/sub/") {
			t.Fatalf("TargetSubpath path escape: raw=%q -> %q", rawTarget, dest.URL.Path)
		}
		if wire := dest.URL.EscapedPath(); wire != "/sub" && !strings.HasPrefix(wire, "/sub/") {
			t.Fatalf("TargetSubpath wire escape: raw=%q -> wire=%q", rawTarget, wire)
		}
		if strings.ContainsAny(dest.URL.Path, "\\\x00") {
			t.Fatalf("forbidden char in resolved path: %q", dest.URL.Path)
		}
	})
}

func FuzzAllowsDestinationHeader(f *testing.F) {
	f.Add("/sub/docs/file.txt")
	f.Add("http://127.0.0.1:8080/sub/docs/file.txt")
	f.Add("/sub/docs/../secret")
	f.Add("/sub/%2e%2e/etc/passwd")
	f.Add("/sub/docs/a%2fb")
	f.Add("http://127.0.0.1:8080//sub/docs/./x")
	f.Add("http://evil.example/sub/docs/x")
	f.Add("/sub/docs/\r\nX-Injected: 1")
	f.Add("/other/file.txt")

	pol, err := NewDestinationPolicy("http://127.0.0.1:8080/sub", "")
	if err != nil {
		f.Fatal(err)
	}
	polRoot, err := NewDestinationPolicy("http://127.0.0.1:8080", "")
	if err != nil {
		f.Fatal(err)
	}
	scope := &CapabilityScope{PathPrefix: "/sub/docs"}
	f.Fuzz(func(t *testing.T, rawDest string) {
		hdrs := []protocol.HeaderField{{Name: "Destination", Value: rawDest}}
		// Root policy (no subpath, nil capScope) MUST still reject cross-origin / unsafe Destinations!
		if polRoot.AllowsDestinationHeader(hdrs, protocol.FetchCtxSameOriginClient, nil, true) {
			trimmed := strings.Trim(rawDest, " \t")
			if !strings.HasPrefix(trimmed, "/") {
				u, uerr := url.Parse(trimmed)
				if uerr != nil || !polRoot.IsExactTargetOrigin(u.Scheme, u.Hostname(), u.Port()) {
					t.Fatalf("F-05 fuzz invariant: root policy allowed cross-origin Destination %q", rawDest)
				}
			}
		}
		// Non-owner (allowRealTargetOrigin=false, even with capScope=nil like public role) MUST reject real target origin!
		if polRoot.AllowsDestinationHeader(hdrs, protocol.FetchCtxSameOriginClient, nil, false) {
			trimmed := strings.Trim(rawDest, " \t")
			if !strings.HasPrefix(trimmed, "/") {
				t.Fatalf("A2-01 fuzz invariant: non-owner without virtualOrigin allowed absolute Destination %q", rawDest)
			}
		}
		allowed := pol.AllowsDestinationHeader(hdrs, protocol.FetchCtxSameOriginClient, scope, true)
		if !allowed {
			return
		}
		// Invariant: any allowed Destination MUST stay within exact origin + TargetSubpath ("/sub") +
		// CapabilityScope ("/sub/docs") without CR/LF/NUL/fragment/dot-segments.
		trimmed := strings.Trim(rawDest, " \t")
		if trimmed == "" || strings.ContainsRune(trimmed, '#') {
			t.Fatalf("allowed empty or fragment Destination: %q", rawDest)
		}
		for i := 0; i < len(trimmed); i++ {
			if trimmed[i] < 0x20 || trimmed[i] == 0x7f {
				t.Fatalf("allowed CTL in Destination: %q", rawDest)
			}
		}
		var rawPath string
		if strings.HasPrefix(trimmed, "/") {
			if strings.HasPrefix(trimmed, "//") {
				t.Fatalf("allowed protocol-relative Destination: %q", rawDest)
			}
			rawPath = trimmed
		} else {
			u, uerr := url.Parse(trimmed)
			if uerr != nil {
				t.Fatalf("allowed unparseable Destination %q: %v", rawDest, uerr)
			}
			if !pol.IsExactTargetOrigin(u.Scheme, u.Hostname(), u.Port()) {
				t.Fatalf("F-05 fuzz invariant: subpath policy allowed foreign-origin Destination %q", rawDest)
			}
			rawPath = u.RawPath
			if rawPath == "" {
				rawPath = u.EscapedPath()
			}
		}
		resolved, rerr := pol.Resolve(rawPath, false)
		if rerr != nil {
			t.Fatalf("allowed Destination failed Resolve(%q): %v", rawPath, rerr)
		}
		if !isUnderSubpath(resolved.CanonicalPath, "/sub") || !isUnderSubpath(resolved.CanonicalPath, "/sub/docs") {
			t.Fatalf("Destination escaped scope: raw=%q -> canonical=%q", rawDest, resolved.CanonicalPath)
		}
	})
}

func FuzzRewriteLocationHeader(f *testing.F) {
	f.Add("http://127.0.0.1:8080/app/next?k=1#top")
	f.Add("http://127.0.0.1:8080//evil.example/path")
	f.Add("/\t/evil.example/path")
	f.Add("/\\evil.example/path")
	f.Add("\\evil.example/path")
	f.Add("https://external.example/ok")
	f.Add("/relative/path?x=1\r\nSet-Cookie: a=1")
	f.Add("javascript:alert(1)")

	pol, err := NewDestinationPolicy("http://127.0.0.1:8080", "")
	if err != nil {
		f.Fatal(err)
	}
	curDest, err := pol.Resolve("/app/index", false)
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, rawLoc string) {
		out := pol.RewriteLocationHeader(rawLoc, curDest)
		// Invariant 1: Output NEVER contains control characters (CR/LF/NUL/HTAB/etc.).
		for i := 0; i < len(out); i++ {
			if out[i] < 0x20 || out[i] == 0x7f {
				t.Fatalf("RewriteLocationHeader leaked CTL byte 0x%02x: in=%q out=%q", out[i], rawLoc, out)
			}
		}
		// Invariant 2: Backslash or tab-smuggled leading-`//` MUST NEVER survive as protocol-relative redirect.
		origTrimmed := strings.TrimSpace(rawLoc)
		if strings.HasPrefix(out, "\\") || strings.HasPrefix(out, "/\\") {
			t.Fatalf("RewriteLocationHeader produced backslash-prefixed redirect: in=%q out=%q", rawLoc, out)
		}
		if strings.HasPrefix(out, "//") && !strings.HasPrefix(origTrimmed, "//") {
			t.Fatalf("RewriteLocationHeader smuggled protocol-relative redirect: in=%q out=%q", rawLoc, out)
		}
		// Invariant 3: Target-origin inputs MUST rewrite to single-slash relative paths (never `//`).
		if strings.HasPrefix(strings.ToLower(origTrimmed), "http://127.0.0.1:8080/") && strings.HasPrefix(out, "//") {
			t.Fatalf("RewriteLocationHeader failed to collapse target-origin double slash: in=%q out=%q", rawLoc, out)
		}
	})
}
