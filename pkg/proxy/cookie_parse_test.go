package proxy

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"unicode/utf8"

	"webrtc-gateway/pkg/protocol"
)

func TestWC06_SetCookieUTF8BackslashAndLiteralQuotesRoundTrip(t *testing.T) {
	u, _ := url.Parse("https://app.example.com/app/page")
	jar := NewProxyCookieJar()

	rawHeaders := []string{
		"lang=中文值; Path=/; Secure",
		"emoji=こんにちは🌍; Path=/",
		`win=CORP\alice; Path=/; Secure`,
		`json_esc="{\"k\":\"a\\b\"}"; Path=/`,
		`quoted="a, b"; Path=/`,
		`empty_q=""; Path=/`,
		`single_q="; Path=/`,
		`spaced_q=  "  keep inner  "  ; Path=/`,
		"b64=YWJj==; Path=/",
		"empty_val=; Path=/",
		"ho_utf8=机密\\token; Path=/; HttpOnly; Secure",
	}

	deltas := jar.SaveResponseCookies(u, rawHeaders)
	if len(deltas) != len(rawHeaders) {
		t.Fatalf("expected %d cookie deltas, got %d: %+v", len(rawHeaders), len(deltas), deltas)
	}

	wantDeltaValues := map[string]string{
		"lang":      "中文值",
		"emoji":     "こんにちは🌍",
		"win":       `CORP\alice`,
		"json_esc":  `"{\"k\":\"a\\b\"}"`,
		"quoted":    `"a, b"`,
		"empty_q":   `""`,
		"single_q":  `"`,
		"spaced_q":  `"  keep inner  "`,
		"b64":       "YWJj==",
		"empty_val": "",
		"ho_utf8":   "", // HttpOnly guard MUST remain value-less!
	}
	for _, d := range deltas {
		want, ok := wantDeltaValues[d.Name]
		if !ok {
			t.Fatalf("unexpected cookie delta: %+v", d)
		}
		if d.Op != "set" || d.Value != want {
			t.Fatalf("delta %q: got op=%q val=%q, want op=\"set\" val=%q", d.Name, d.Op, d.Value, want)
		}
		if d.Name == "ho_utf8" && !d.HttpOnly {
			t.Fatalf("expected ho_utf8 delta to be HttpOnly guard: %+v", d)
		}
	}

	hdr := jar.BuildCookieHeaderWithContext(u, CookieRequestContext{Method: http.MethodGet, SameOriginClient: true})
	wantPairs := []string{
		"lang=中文值",
		"emoji=こんにちは🌍",
		`win=CORP\alice`,
		`json_esc="{\"k\":\"a\\b\"}"`,
		`quoted="a, b"`,
		`empty_q=""`,
		`single_q="`,
		`spaced_q="  keep inner  "`,
		"b64=YWJj==",
		"empty_val=",
		`ho_utf8=机密\token`,
	}
	for _, pair := range wantPairs {
		if !strings.Contains(hdr, pair) {
			t.Fatalf("Cookie header missing %q: got %q", pair, hdr)
		}
	}

	// Verify ExportNonHttpOnlySnapshot also preserves UTF-8, backslashes, and literal quotes
	// while keeping HttpOnly values hidden.
	snap := jar.ExportNonHttpOnlySnapshot(u)
	snapByName := make(map[string]CookieDelta, len(snap))
	for _, d := range snap {
		snapByName[d.Name] = d
	}
	if snapByName["lang"].Value != "中文值" || snapByName["win"].Value != `CORP\alice` || snapByName["quoted"].Value != `"a, b"` {
		t.Fatalf("snapshot corrupted WC-06 cookie values: %+v", snapByName)
	}
	if !snapByName["ho_utf8"].HttpOnly || snapByName["ho_utf8"].Value != "" {
		t.Fatalf("snapshot leaked HttpOnly UTF-8 cookie value: %+v", snapByName["ho_utf8"])
	}

	// Verify semicolon inside quoted cookie splits strictly at first ';' per RFC 6265 §5.2.
	jarSemi := NewProxyCookieJar()
	dSemi := jarSemi.SaveResponseCookies(u, []string{`semi="left;right"; Path=/`})
	if len(dSemi) != 1 || dSemi[0].Name != "semi" || dSemi[0].Value != `"left` || dSemi[0].Path != "/" {
		t.Fatalf("RFC 6265 §5.2 first-semicolon split mismatch: %+v", dSemi)
	}
}

func TestWC06_SetCookieRejectsCTLSemicolonInvalidUTF8AndBadName(t *testing.T) {
	u, _ := url.Parse("https://app.example.com/")
	jar := NewProxyCookieJar()

	invalidHeaders := []string{
		"",
		"noequals; Path=/",
		"=emptyname; Path=/",
		"bad name=1; Path=/",
		"bad\tname=1; Path=/",
		"bad\rname=1; Path=/",
		"bad\nname=1; Path=/",
		"nul=a\x00b; Path=/",
		"cr=a\rb; Path=/",
		"lf=a\nb; Path=/",
		"crlf=a\r\nb; Path=/",
		"lead_cr=\rabc; Path=/",
		"trail_lf=abc\n; Path=/",
		"tab_inside=a\tb; Path=/",
		"vt=a\x0bb; Path=/",
		"ff=a\x0cb; Path=/",
		"esc=a\x1bb; Path=/",
		"del=a\x7fb; Path=/",
		"bad_utf8_ff=\xff; Path=/",
		"bad_utf8_trunc=\xe4\xb8; Path=/",
		"bad_utf8_overlong=\xc0\xaf; Path=/",
		"bad_utf8_surrogate=\xed\xa0\x80; Path=/",
		"too_big=" + strings.Repeat("中", 1366) + "; Path=/", // 7 + 4098 = 4105 > 4096 bytes
	}

	deltas := jar.SaveResponseCookies(u, invalidHeaders)
	if len(deltas) != 0 {
		t.Fatalf("WC-06 negative check failed: accepted invalid Set-Cookie headers: %+v", deltas)
	}
	if hdr := jar.BuildCookieHeaderWithContext(u, CookieRequestContext{Method: http.MethodGet, SameOriginClient: true}); hdr != "" {
		t.Fatalf("WC-06 negative check failed: jar stored invalid cookies: %q", hdr)
	}

	// Direct unit check on isValidCookieValue rejecting ';', CTL, and invalid UTF-8.
	for _, bad := range []string{"a;b", "a\x00b", "a\tb", "a\x7fb", "\xff"} {
		if isValidCookieValue(bad) {
			t.Fatalf("isValidCookieValue unexpectedly accepted %q", bad)
		}
	}

	// Boundary check: multi-byte UTF-8 cookie whose exact name+value byte length == 4096 MUST succeed,
	// while 4097 bytes MUST fail.
	ok4096 := "k=" + strings.Repeat("a", 4092) + "中" // 1 + 4092 + 3 = 4096 bytes
	bad4097 := "k2=" + strings.Repeat("a", 4092) + "中"
	if len("k")+len(strings.Repeat("a", 4092)+"中") != MaxCookieNameValueBytes {
		t.Fatal("test setup mismatch for 4096-byte UTF-8 boundary")
	}
	dBound := jar.SaveResponseCookies(u, []string{ok4096 + "; Path=/", bad4097 + "; Path=/"})
	if len(dBound) != 1 || dBound[0].Name != "k" {
		t.Fatalf("4096-byte UTF-8 boundary failed: got %+v", dBound)
	}
}

func TestWC06_HostPrefixRejectsEmptyAndAnyDomainAttribute(t *testing.T) {
	u, _ := url.Parse("https://app.example.com/")
	jar := NewProxyCookieJar()

	rejected := []string{
		"__Host-empty=1; Domain=; Path=/; Secure",
		"__Host-spaces=1; Domain = ; Path=/; Secure",
		"__Host-bare=1; Domain; Path=/; Secure",
		"__Host-mixed=1; dOmAiN=; Path=/; Secure",
		"__Host-dup=1; Domain=app.example.com; Domain=; Path=/; Secure",
		`__Host-quoted=1; Domain="app.example.com"; Path=/; Secure`,
		"__Host-explicit=1; Domain=app.example.com; Path=/; Secure",
		"__Host-badpath=1; Path=/; Path=/sub; Secure",
		"__Host-nosec=1; Path=/",
	}
	deltas := jar.SaveResponseCookies(u, rejected)
	if len(deltas) != 0 {
		t.Fatalf("WC-06 Fail-Closed violation: __Host- with Domain/bad attrs accepted: %+v", deltas)
	}
	if hdr := jar.BuildCookieHeaderWithContext(u, CookieRequestContext{Method: http.MethodGet, SameOriginClient: true}); hdr != "" {
		t.Fatalf("WC-06 Fail-Closed violation: jar stored forbidden __Host- cookie: %q", hdr)
	}

	// Compliant __Host- with UTF-8 & backslash (NO Domain attribute, Path=/, Secure) MUST succeed.
	okDeltas := jar.SaveResponseCookies(u, []string{`__Host-ok=值\1; Path=/; Secure`})
	if len(okDeltas) != 1 || okDeltas[0].Name != "__Host-ok" || okDeltas[0].Value != `值\1` {
		t.Fatalf("valid __Host- UTF-8/backslash cookie rejected: %+v", okDeltas)
	}

	// Regular cookie with empty `Domain=` remains host-only (does not leak to subdomains).
	subURL, _ := url.Parse("https://sub.app.example.com/")
	jar.SaveResponseCookies(u, []string{"regular=hostonly; Domain=; Path=/"})
	if got := jar.BuildCookieHeaderWithContext(u, CookieRequestContext{Method: http.MethodGet, SameOriginClient: true}); !strings.Contains(got, "regular=hostonly") {
		t.Fatalf("expected regular cookie with empty Domain= on exact host, got %q", got)
	}
	if gotSub := jar.BuildCookieHeaderWithContext(subURL, CookieRequestContext{Method: http.MethodGet, SameOriginClient: true}); strings.Contains(gotSub, "regular=hostonly") {
		t.Fatalf("regular cookie with empty Domain= leaked to subdomain: %q", gotSub)
	}
}

func TestWC06_DuplicateAttributesBehaviorUnderStdlibParseSetCookie(t *testing.T) {
	u, _ := url.Parse("https://app.example.com/a/b")
	jar := NewProxyCookieJar()

	// 1. Duplicate Path: Go 1.26 http.ParseSetCookie applies attributes left-to-right (last valid wins).
	dPath := jar.SaveResponseCookies(u, []string{"p=值; Path=/first; Path=/second"})
	if len(dPath) != 1 || dPath[0].Path != "/second" {
		t.Fatalf("duplicate Path: expected last Path=/second to win, got %+v", dPath)
	}

	// 2. Duplicate Max-Age: last valid wins; Max-Age=0 deletes; invalid trailing Max-Age is ignored.
	jar.SaveResponseCookies(u, []string{"ma=1; Path=/; Max-Age=3600; Max-Age=bogus"})
	if got := jar.BuildCookieHeaderWithContext(u, CookieRequestContext{Method: http.MethodGet, SameOriginClient: true}); !strings.Contains(got, "ma=1") {
		t.Fatalf("expected valid Max-Age=3600 to survive trailing invalid Max-Age, got %q", got)
	}
	dDel := jar.SaveResponseCookies(u, []string{"ma=1; Path=/; Max-Age=3600; Max-Age=0"})
	if len(dDel) != 1 || dDel[0].Op != "del" || dDel[0].Name != "ma" {
		t.Fatalf("duplicate Max-Age ending in 0 should delete cookie, got %+v", dDel)
	}

	// 3. Duplicate SameSite: last wins (Strict -> None sent cross-site; None -> Strict blocked cross-site).
	jar.SaveResponseCookies(u, []string{
		"ss_none=1; Path=/; Secure; SameSite=Strict; SameSite=None",
		"ss_strict=1; Path=/; Secure; SameSite=None; SameSite=Strict",
	})
	csHdr := jar.BuildCookieHeaderWithContext(u, CookieRequestContext{Method: http.MethodGet, SameOriginClient: false})
	if !strings.Contains(csHdr, "ss_none=1") || strings.Contains(csHdr, "ss_strict=1") {
		t.Fatalf("duplicate SameSite last-wins mismatch on cross-site Cookie header: %q", csHdr)
	}

	// 4. Duplicate Domain: last valid wins (foreign last -> Fail-Closed reject; matching last -> accept).
	dDomBad := jar.SaveResponseCookies(u, []string{"dom_bad=1; Path=/; Domain=app.example.com; Domain=evil.example"})
	if len(dDomBad) != 0 {
		t.Fatalf("duplicate Domain ending in foreign domain must be rejected: %+v", dDomBad)
	}
	dDomOk := jar.SaveResponseCookies(u, []string{"dom_ok=1; Path=/; Domain=evil.example; Domain=app.example.com"})
	if len(dDomOk) != 1 || dDomOk[0].Name != "dom_ok" {
		t.Fatalf("duplicate Domain ending in matching domain should be accepted: %+v", dDomOk)
	}

	// 5. Duplicate Expires + Netscape hyphenated date format + Max-Age precedence over Expires.
	dExp := jar.SaveResponseCookies(u, []string{
		"exp_ok=1; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Expires=Wed, 21-Oct-2035 07:28:00 GMT",
	})
	if len(dExp) != 1 || dExp[0].Op != "set" || dExp[0].Expires == 0 {
		t.Fatalf("duplicate Expires ending in future hyphenated date should store cookie: %+v", dExp)
	}
	dPrec := jar.SaveResponseCookies(u, []string{
		"exp_ok=1; Path=/; Max-Age=0; Expires=Wed, 21 Oct 2035 07:28:00 GMT",
	})
	if len(dPrec) != 1 || dPrec[0].Op != "del" {
		t.Fatalf("Max-Age=0 must take precedence over future Expires: %+v", dPrec)
	}
}

func TestWC06_EndToEndHTTPUpstreamCookieRoundTrip(t *testing.T) {
	var seenCookie string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/set" {
			w.Header().Add("Set-Cookie", "lang=中文; Path=/")
			w.Header().Add("Set-Cookie", `win=CORP\alice; Path=/; HttpOnly`)
			w.Header().Add("Set-Cookie", `q="a, b"; Path=/`)
			w.WriteHeader(http.StatusOK)
			return
		}
		seenCookie = r.Header.Get("Cookie")
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	pol, err := NewDestinationPolicy(ts.URL, "")
	if err != nil {
		t.Fatal(err)
	}
	jar := NewProxyCookieJar()

	resp, err := http.Get(ts.URL + "/set")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()

	destSet, err := pol.Resolve("/set", false)
	if err != nil {
		t.Fatal(err)
	}
	jar.SaveResponseCookies(pol.CookieURL(destSet.URL), resp.Header.Values("Set-Cookie"))

	destGet, err := pol.Resolve("/echo", false)
	if err != nil {
		t.Fatal(err)
	}
	hdrs := pol.SanitizeRequestHeaders(nil, protocol.FetchCtxSameOriginClient, http.MethodGet, destGet, "198.51.100.1", jar, false, false)
	req, err := http.NewRequest(http.MethodGet, destGet.URL.String(), nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header = hdrs
	resp2, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("net/http rejected WC-06 Cookie header %q: %v", hdrs.Get("Cookie"), err)
	}
	_ = resp2.Body.Close()

	for _, want := range []string{"lang=中文", `win=CORP\alice`, `q="a, b"`} {
		if !strings.Contains(seenCookie, want) {
			t.Fatalf("upstream did not receive %q in Cookie header: got %q", want, seenCookie)
		}
	}
}

func FuzzSaveResponseCookies(f *testing.F) {
	f.Add("lang=中文; Path=/; Secure")
	f.Add(`win=CORP\alice; Path=/; HttpOnly`)
	f.Add(`prefs="a, b"; Path=/`)
	f.Add("__Host-s=1; Domain=; Path=/; Secure")
	f.Add("__Host-s=1; Domain=app.example.com; Path=/; Secure")
	f.Add("bad=a\r\nb; Path=/")
	f.Add("bad=\xff\xfe; Path=/")

	u, _ := url.Parse("https://app.example.com/sub/page")
	f.Fuzz(func(t *testing.T, rawHeader string) {
		jar := NewProxyCookieJar()
		deltas := jar.SaveResponseCookies(u, []string{rawHeader})
		for _, d := range deltas {
			if !utf8.ValidString(d.Name) || !utf8.ValidString(d.Value) {
				t.Fatalf("invalid UTF-8 delta emitted for %q: %+v", rawHeader, d)
			}
			if strings.ContainsAny(d.Value, "\r\n\x00\x7f;") {
				t.Fatalf("forbidden byte in delta value for %q: %+v", rawHeader, d)
			}
			if d.HttpOnly && d.Value != "" {
				t.Fatalf("HttpOnly delta leaked value for %q: %+v", rawHeader, d)
			}
		}
		hdr := jar.BuildCookieHeaderWithContext(u, CookieRequestContext{Method: http.MethodGet, SameOriginClient: true})
		if hdr == "" {
			return
		}
		if !utf8.ValidString(hdr) {
			t.Fatalf("invalid UTF-8 in Cookie header for %q: %q", rawHeader, hdr)
		}
		for i := 0; i < len(hdr); i++ {
			if hdr[i] < 0x20 || hdr[i] == 0x7f {
				t.Fatalf("CTL byte 0x%02x in Cookie header for %q: %q", hdr[i], rawHeader, hdr)
			}
		}
		// Invariant: if rawHeader contains a Domain attribute and __Host- name, jar MUST NOT store it.
		if nameVal, rawAttrs, hasAttrs := strings.Cut(rawHeader, ";"); hasAttrs {
			if rawName, _, hasEq := strings.Cut(nameVal, "="); hasEq {
				if strings.HasPrefix(strings.ToLower(strings.Trim(rawName, " \t")), "__host-") && hasRawDomainAttr(rawAttrs) {
					t.Fatalf("__Host- cookie with raw Domain attribute stored in jar: raw=%q hdr=%q", rawHeader, hdr)
				}
			}
		}
	})
}
