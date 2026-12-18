package proxy

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/coder/websocket"

	"webrtc-gateway/pkg/protocol"
)

func TestProxyV7_SingleTargetPolicyAndUpstreamHost(t *testing.T) {
	// 1. Invalid -upstream-host values must fail closed.
	for _, badHost := range []string{
		"http://app.internal.example",
		"https://app.internal.example",
		"app.internal.example/path",
		"app.internal.example?x=1",
		"app.internal.example#frag",
		"user@app.internal.example",
		"app.internal.example:99999",
		"app.internal.example:0",
		"app.internal.example bad",
		"app.internal.example\r\nX-Inject: 1",
	} {
		if _, err := NewDestinationPolicy("http://127.0.0.1:8080", badHost); err == nil {
			t.Fatalf("expected NewDestinationPolicy to reject invalid upstream-host %q", badHost)
		}
	}

	pol, err := NewDestinationPolicy("https://app.example.com:8443/subpath", "")
	if err != nil {
		t.Fatal(err)
	}

	// 2. Cross-origin proxy prefix and path traversal smuggling must fail closed.
	for _, badTarget := range []string{
		"/__p2p_proxy__/https/169.254.169.254/latest/meta-data",
		"/__p2p_proxy__/http/127.0.0.1:8080/admin",
		"/__p2p_proxy__/https/app.example.com:8443/subpath/admin",
		"/..;/admin",
		"/a\\b",
		"/a%5cb",
	} {
		if _, err := pol.Resolve(badTarget, false); err == nil {
			t.Fatalf("expected Resolve to reject unsafe target %q", badTarget)
		}
	}

	// 3. Subpath escape must stay confined and %2F preserved.
	res, err := pol.Resolve("/../admin?k=1", false)
	if err != nil {
		t.Fatal(err)
	}
	if res.URL.Path != "/subpath/admin" || res.URL.RawQuery != "k=1" {
		t.Fatalf("subpath escape or query corruption: %s", res.URL.String())
	}
	escRes, err := pol.Resolve("/items/a%2Fb", false)
	if err != nil || escRes.URL.EscapedPath() != "/subpath/items/a%2Fb" {
		t.Fatalf("expected %%2F preserved under subpath, got %v (%v)", escRes, err)
	}

	// 4. Virtual-host -upstream-host policy: EffectiveHost, EffectiveOrigin, and Location rewriting.
	polVHost, err := NewDestinationPolicy("http://127.0.0.1:8080/app", "App.Internal.Example:80")
	if err != nil {
		t.Fatal(err)
	}
	if polVHost.EffectiveHost() != "app.internal.example" {
		t.Fatalf("unexpected canonical EffectiveHost: %q", polVHost.EffectiveHost())
	}
	if polVHost.EffectiveOrigin() != "http://app.internal.example" {
		t.Fatalf("unexpected EffectiveOrigin: %q", polVHost.EffectiveOrigin())
	}
	if polVHost.TargetOrigin() != "http://127.0.0.1:8080" {
		t.Fatalf("unexpected TargetOrigin: %q", polVHost.TargetOrigin())
	}
	vhostDest, err := polVHost.Resolve("/login", false)
	if err != nil {
		t.Fatal(err)
	}
	if got := polVHost.RewriteLocationHeader("http://app.internal.example/app/next?a=1#top", vhostDest); got != "/app/next?a=1#top" {
		t.Fatalf("expected upstream-host Location rewrite to relative path, got %q", got)
	}
	if got := polVHost.RewriteLocationHeader("http://127.0.0.1:8080/app/home", vhostDest); got != "/app/home" {
		t.Fatalf("expected target-origin Location rewrite to relative path, got %q", got)
	}
	if got := polVHost.RewriteLocationHeader("https://external.example/oauth", vhostDest); got != "https://external.example/oauth" {
		t.Fatalf("external redirect must remain unmodified, got %q", got)
	}

	// 5. End-to-end HTTPProxy + WSProxy + ProxyCookieJar with -upstream-host against real local server.
	var sawCrossOriginHit atomic.Bool
	var wsHost, wsOrigin, wsCookie string
	var wsMu sync.Mutex
	vhostSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/__p2p_proxy__/") {
			sawCrossOriginHit.Store(true)
			w.WriteHeader(200)
			return
		}
		if r.URL.Path == "/vhost-ws" {
			wsMu.Lock()
			wsHost = r.Host
			wsOrigin = r.Header.Get("Origin")
			wsCookie = r.Header.Get("Cookie")
			wsMu.Unlock()
			c, err := websocket.Accept(w, r, nil)
			if err == nil {
				_ = c.Close(websocket.StatusNormalClosure, "ok")
			}
			return
		}
		if r.URL.Path == "/vhost-login" {
			if r.Host != "app.internal.example" ||
				r.Header.Get("Origin") != "http://app.internal.example" ||
				r.Header.Get("Referer") != "http://app.internal.example/start" {
				http.Error(w, "header mismatch: host="+r.Host+" origin="+r.Header.Get("Origin")+" ref="+r.Header.Get("Referer"), 400)
				return
			}
			w.Header().Add("Set-Cookie", "vhost_sid=secret-vhost; Domain=app.internal.example; Path=/; HttpOnly")
			w.Header().Set("Location", "http://app.internal.example/dashboard")
			w.WriteHeader(http.StatusFound)
			return
		}
		if r.URL.Path == "/vhost-check" {
			_, _ = io.WriteString(w, r.Host+"|"+r.Header.Get("Cookie"))
			return
		}
		w.WriteHeader(404)
	}))
	defer vhostSrv.Close()

	polLive, err := NewDestinationPolicy(vhostSrv.URL, "app.internal.example")
	if err != nil {
		t.Fatal(err)
	}
	hpLive, _ := NewHTTPProxy(HTTPProxyOptions{Policy: polLive})
	wpLive, _ := NewWSProxy(WSProxyOptions{Policy: polLive})
	jarLive := NewProxyCookieJar()

	doHTTP := func(target string, hdrs []protocol.HeaderField) (*protocol.ResponseHeaders, string) {
		cm, sm := newTestMuxPair(t)
		go func() {
			st, err := sm.AcceptStream(context.Background())
			if err != nil {
				return
			}
			rh, _ := protocol.DecodeRequestHeaders(st.HeadersRaw())
			hpLive.HandleStream(st, rh, "198.51.100.9", jarLive, nil, true)
		}()
		tlv, _ := protocol.EncodeRequestHeaders(&protocol.RequestHeaders{
			Kind: protocol.StreamKindHTTP, FetchCtx: protocol.FetchCtxSameOriginClient, Method: "GET", Target: target, Headers: hdrs,
		})
		s, err := cm.OpenStream(tlv, false)
		if err != nil {
			t.Fatal(err)
		}
		rb, err := s.ReadResponseHeaders(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		resp, _ := protocol.DecodeResponseHeaders(rb)
		body, _ := io.ReadAll(s)
		_ = s.Close()
		return resp, string(body)
	}

	// HTTPProxy returns 403 for cross-origin proxy prefix and never dials backend.
	respBad, _ := doHTTP("/__p2p_proxy__/http/169.254.169.254/latest/meta-data", nil)
	if respBad.Status != http.StatusForbidden || sawCrossOriginHit.Load() {
		t.Fatalf("expected 403 blocking /__p2p_proxy__/, got status=%d hit=%v", respBad.Status, sawCrossOriginHit.Load())
	}

	// HTTP virtual-host Host/Origin/Referer + Location rewrite + virtual-host Set-Cookie jar storage.
	respLogin, bodyLogin := doHTTP("/vhost-login", []protocol.HeaderField{
		{Name: "origin", Value: "https://sbx-test.sandbox.example"},
		{Name: "referer", Value: "https://sbx-test.sandbox.example/start"},
	})
	if respLogin.Status != http.StatusFound {
		t.Fatalf("expected 302 from /vhost-login, got %d body=%q", respLogin.Status, bodyLogin)
	}
	var gotLoc string
	for _, h := range respLogin.Headers {
		if h.Name == "location" {
			gotLoc = h.Value
		}
	}
	if gotLoc != "/dashboard" {
		t.Fatalf("expected Location rewritten to /dashboard, got %q", gotLoc)
	}

	// Subsequent HTTP request sends virtual-host HttpOnly cookie automatically.
	respCheck, bodyCheck := doHTTP("/vhost-check", nil)
	if respCheck.Status != http.StatusOK || !strings.Contains(bodyCheck, "app.internal.example|") || !strings.Contains(bodyCheck, "vhost_sid=secret-vhost") {
		t.Fatalf("virtual-host cookie/Host mismatch: status=%d body=%q", respCheck.Status, bodyCheck)
	}

	// Subsequent WS request also sends virtual-host Host, Origin, and HttpOnly cookie over multiplexed lanes.
	cmWS, smWS := newTestMuxPair(t)
	doneWS := make(chan struct{})
	go func() {
		defer close(doneWS)
		st, err := smWS.AcceptStream(context.Background())
		if err != nil {
			return
		}
		rh, _ := protocol.DecodeRequestHeaders(st.HeadersRaw())
		wpLive.HandleStream(st, rh, "198.51.100.9", jarLive, nil)
	}()
	wsTLV, _ := protocol.EncodeRequestHeaders(&protocol.RequestHeaders{
		Kind: protocol.StreamKindWS, FetchCtx: protocol.FetchCtxSameOriginClient, Method: "GET", Target: "/vhost-ws",
		Headers: []protocol.HeaderField{
			{Name: "origin", Value: "https://sbx-test.sandbox.example"},
		},
	})
	csWS, err := cmWS.OpenStream(wsTLV, true)
	if err != nil {
		t.Fatal(err)
	}
	defer csWS.Close()
	rbWS, err := csWS.ReadResponseHeaders(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	respWS, _ := protocol.DecodeResponseHeaders(rbWS)
	if respWS.Status != http.StatusSwitchingProtocols {
		t.Fatalf("expected 101 for /vhost-ws, got %d", respWS.Status)
	}
	<-doneWS
	wsMu.Lock()
	if wsHost != "app.internal.example" || wsOrigin != "http://app.internal.example" || !strings.Contains(wsCookie, "vhost_sid=secret-vhost") {
		t.Fatalf("WS -upstream-host mismatch: host=%q origin=%q cookie=%q", wsHost, wsOrigin, wsCookie)
	}
	wsMu.Unlock()

	// 6. CapabilityScope checked after Resolve blocks %2e%2e and query traversal bypasses,
	//    while allowing legitimate /report?page=2.
	pol2, _ := NewDestinationPolicy("http://127.0.0.1:8080", "")
	scope := &CapabilityScope{PathPrefix: "/public", Readonly: true}
	for _, bypass := range []string{"/public/%2e%2e/admin/secrets", "/admin/secrets?x=/../../public"} {
		d, err := pol2.Resolve(bypass, false)
		if err != nil {
			continue
		}
		if scope.AllowsDestination(protocol.StreamKindHTTP, "GET", d) {
			t.Fatalf("capability bypass allowed %q -> %s", bypass, d.URL.Path)
		}
	}
	scopeRep := &CapabilityScope{PathPrefix: "/report", Readonly: true}
	dRep, err := pol2.Resolve("/report?page=2", false)
	if err != nil || !scopeRep.AllowsDestination(protocol.StreamKindHTTP, "GET", dRep) {
		t.Fatalf("legitimate /report?page=2 falsely rejected")
	}
}

func TestFetchContextFailClosed(t *testing.T) {
	pol, err := NewDestinationPolicy("https://192.0.2.50:8443/subapp", "app.internal.example")
	if err != nil {
		t.Fatal(err)
	}
	jar := NewProxyCookieJar()
	dest, err := pol.Resolve("/docs/report", false)
	if err != nil {
		t.Fatal(err)
	}
	cookieURL := pol.CookieURL(dest.URL)
	jar.SaveResponseCookies(cookieURL, []string{
		"strict_sid=secret; Path=/; HttpOnly; Secure; SameSite=Strict",
		"lax_sid=laxval; Path=/; HttpOnly; Secure; SameSite=Lax",
	})

	// 1. Fail-Closed: FetchCtx=0 (SameOriginClient unset) treats request as cross-site,
	//    blocks SameSite=Strict/Lax on POST, and never rewrites external Origin/Referer.
	csHdrs := pol.SanitizeRequestHeaders(
		[]protocol.HeaderField{
			{Name: "origin", Value: "https://evil.example"},
			{Name: "referer", Value: "https://evil.example/csrf"},
		},
		0, "POST", dest, "198.51.100.1", jar, false, false,
	)
	if csHdrs.Get("Origin") == pol.EffectiveOrigin() {
		t.Fatalf("cross-site Origin rewritten to EffectiveOrigin: %q", csHdrs.Get("Origin"))
	}
	if csHdrs.Get("Referer") != "" {
		t.Fatalf("cross-site Referer leaked/rewritten: %q", csHdrs.Get("Referer"))
	}
	if strings.Contains(csHdrs.Get("Cookie"), "strict_sid") || strings.Contains(csHdrs.Get("Cookie"), "lax_sid") {
		t.Fatalf("SameSite cookies leaked when FetchCtx=0: %q", csHdrs.Get("Cookie"))
	}

	// 2. Origin: null must never be rewritten to EffectiveOrigin even when SameOriginClient is set.
	nullOriginHdrs := pol.SanitizeRequestHeaders(
		[]protocol.HeaderField{{Name: "origin", Value: "null"}},
		protocol.FetchCtxSameOriginClient, "POST", dest, "198.51.100.1", jar, false, false,
	)
	if nullOriginHdrs.Get("Origin") != "null" {
		t.Fatalf("Origin: null was rewritten to %q", nullOriginHdrs.Get("Origin"))
	}

	// 3. FetchCtxCredentialsOmit must omit Cookie header completely.
	omitHdrs := pol.SanitizeRequestHeaders(
		nil,
		protocol.FetchCtxSameOriginClient|protocol.FetchCtxCredentialsOmit,
		"GET", dest, "198.51.100.1", jar, false, false,
	)
	if omitHdrs.Get("Cookie") != "" {
		t.Fatalf("FetchCtxCredentialsOmit still attached Cookie: %q", omitHdrs.Get("Cookie"))
	}

	// 4. Readonly capability strips X-HTTP-Method-Override / X-Method-Override.
	roHdrs := pol.SanitizeRequestHeaders(
		[]protocol.HeaderField{
			{Name: "x-http-method-override", Value: "DELETE"},
			{Name: "x-method-override", Value: "POST"},
		},
		protocol.FetchCtxSameOriginClient, "GET", dest, "198.51.100.1", nil, false, true,
	)
	if roHdrs.Get("X-Http-Method-Override") != "" || roHdrs.Get("X-Method-Override") != "" {
		t.Fatalf("readonly mode failed to strip method override headers: %+v", roHdrs)
	}

	// 5. TargetSubpath + CapabilityScope.PathPrefix composition.
	scope := &CapabilityScope{PathPrefix: "/docs", Readonly: true}
	if !scope.AllowsDestination(protocol.StreamKindHTTP, "GET", dest) {
		t.Fatalf("TargetSubpath (/subapp) + PathPrefix (/docs) falsely rejected %s", dest.URL.Path)
	}
	adminDest, _ := pol.Resolve("/admin", false)
	if scope.AllowsDestination(protocol.StreamKindHTTP, "GET", adminDest) {
		t.Fatalf("TargetSubpath + PathPrefix allowed /admin: %s", adminDest.URL.Path)
	}

	// 6. RewriteLocationHeader collapses leading `//` on same-origin target to block open redirect.
	if got := pol.RewriteLocationHeader("https://app.internal.example//evil.example/steal?x=1", dest); got != "/evil.example/steal?x=1" {
		t.Fatalf("open redirect via same-origin leading // not normalized: got %q", got)
	}

	// 7. HTTPS target with -upstream-host defaults TLS ServerName (SNI) to UpstreamHostName.
	if sni := pol.DefaultTLSServerName(""); sni != "app.internal.example" {
		t.Fatalf("expected default TLS SNI app.internal.example, got %q", sni)
	}
	if sni := pol.DefaultTLSServerName("custom.sni.example"); sni != "custom.sni.example" {
		t.Fatalf("explicit SNI not honored: got %q", sni)
	}

	// 8. P1-4 (G2) + F-05: WebDAV Destination header validation enforces exact origin AND blocks escapes outside capability PathPrefix.
	polRoot, err := NewDestinationPolicy("http://127.0.0.1:8080", "")
	if err != nil {
		t.Fatal(err)
	}
	polRoot.SetVirtualOrigin("http://rootnode.internal")
	writableScope := &CapabilityScope{PathPrefix: "/public", Readonly: false}
	if !polRoot.AllowsDestinationHeader([]protocol.HeaderField{{Name: "Destination", Value: "http://127.0.0.1:8080/public/sub/copy.txt"}}, protocol.FetchCtxSameOriginClient, writableScope, true) {
		t.Fatal("valid exact-origin Destination inside /public must be allowed when allowRealTargetOrigin=true")
	}
	if polRoot.AllowsDestinationHeader([]protocol.HeaderField{{Name: "Destination", Value: "http://127.0.0.1:8080/public/sub/copy.txt"}}, protocol.FetchCtxSameOriginClient, writableScope, false) {
		t.Fatal("A2-01 regression: non-owner capability session MUST reject real target origin Destination")
	}
	if !polRoot.AllowsDestinationHeader([]protocol.HeaderField{{Name: "Destination", Value: "http://rootnode.internal/public/sub/copy.txt"}}, protocol.FetchCtxSameOriginClient, writableScope, false) {
		t.Fatal("valid same-origin virtualOrigin Destination inside /public must be allowed")
	}
	if !polRoot.AllowsDestinationHeader([]protocol.HeaderField{{Name: "Destination", Value: "/public/moved.txt"}}, protocol.FetchCtxSameOriginClient, writableScope, false) {
		t.Fatal("valid relative Destination inside /public must be allowed")
	}
	for _, badDest := range []string{
		"https://sbx.example.net/public/sub/copy.txt",
		"https://evil.example.org/public/sub/copy.txt",
		"http://127.0.0.1:8080/secret/pwned.txt",
		"http://127.0.0.1:8080/public/../secret/pwned.txt",
		"http://127.0.0.1:8080/public%2F..%2Fsecret/pwned.txt",
		"/secret/pwned.txt",
		"//evil.example.org/public/x",
		"ftp://evil.example.org/public/x",
		"",
	} {
		if polRoot.AllowsDestinationHeader([]protocol.HeaderField{{Name: "Destination", Value: badDest}}, protocol.FetchCtxSameOriginClient, writableScope, true) {
			t.Fatalf("P1-4 / F-05 regression: Destination %q bypassed origin or /public capability scope", badDest)
		}
	}
	// Duplicate Destination headers must fail closed.
	if polRoot.AllowsDestinationHeader([]protocol.HeaderField{
		{Name: "Destination", Value: "/public/a"},
		{Name: "Destination", Value: "/public/b"},
	}, protocol.FetchCtxSameOriginClient, writableScope, true) {
		t.Fatal("duplicate Destination headers must fail closed")
	}
	// TargetSubpath (/subapp) must also reject Destination outside /subapp.
	subScope := &CapabilityScope{PathPrefix: "/docs", Readonly: false}
	if pol.AllowsDestinationHeader([]protocol.HeaderField{{Name: "Destination", Value: "/docs/escape.txt"}}, protocol.FetchCtxSameOriginClient, subScope, true) {
		t.Fatal("Destination missing TargetSubpath (/subapp) must fail closed")
	}
	if !pol.AllowsDestinationHeader([]protocol.HeaderField{{Name: "Destination", Value: "https://app.internal.example/subapp/docs/ok.txt"}}, protocol.FetchCtxSameOriginClient, subScope, true) {
		t.Fatal("Destination inside /subapp/docs must be allowed when allowRealTargetOrigin=true")
	}
	if pol.AllowsDestinationHeader([]protocol.HeaderField{{Name: "Destination", Value: "https://app.internal.example/subapp/docs/ok.txt"}}, protocol.FetchCtxSameOriginClient, subScope, false) {
		t.Fatal("A2-01 regression: non-owner session MUST reject -upstream-host EffectiveOrigin Destination")
	}
	// AllowsDestinationHeader checks path confinement directly (independent of Readonly method gating).
	roScope := &CapabilityScope{PathPrefix: "/public", Readonly: true}
	if !polRoot.AllowsDestinationHeader([]protocol.HeaderField{{Name: "Destination", Value: "/public/view.txt"}}, protocol.FetchCtxSameOriginClient, roScope, false) {
		t.Fatal("in-prefix Destination header on readonly scope must pass AllowsPath check")
	}
	if polRoot.AllowsDestinationHeader([]protocol.HeaderField{{Name: "Destination", Value: "/secret/view.txt"}}, protocol.FetchCtxSameOriginClient, roScope, false) {
		t.Fatal("out-of-prefix Destination header on readonly scope must fail closed")
	}

	// 9. Internal gateway upload-progress tracking header must never leak upstream.
	upHdrs := pol.SanitizeRequestHeaders(
		[]protocol.HeaderField{{Name: "X-P2P-Upload-Id", Value: "u_0123456789abcdef01234567"}},
		protocol.FetchCtxSameOriginClient, "POST", dest, "198.51.100.1", nil, false, false,
	)
	if upHdrs.Get("X-P2P-Upload-Id") != "" {
		t.Fatalf("internal X-P2P-Upload-Id header leaked upstream: %q", upHdrs.Get("X-P2P-Upload-Id"))
	}
}

func TestDestinationPolicyWirePathPreservationAndConfinement(t *testing.T) {
	polRoot, err := NewDestinationPolicy("http://192.0.2.10:8080", "")
	if err != nil {
		t.Fatal(err)
	}

	// 1. Tickets 1-3: Preserve %2F, ..%2F, consecutive slashes, empty query '?',
	//    RFC 3986 sub-delims/brackets, and percent-hex case verbatim on the wire!
	verbatimCases := []string{
		"/public/..%2f..%2fadmin/secret",
		"/bucket/a//b.txt",
		"/bucket/dir//deep.txt",
		"/bucket/%2Fleading.txt",
		"/bucket/..%2F..%2Fescape.txt",
		"/echo?",
		"/echo//double///slash",
		"/echo/~user/!$&'()*+,;=:@[]",
		"/echo/a%0d%0aX-Injected:1",
		"/%2f%2fevil.example/x",
		"/api/v4/projects/team%2Fcore/files/src%2Fmain.go",
	}
	for _, tc := range verbatimCases {
		dest, rerr := polRoot.Resolve(tc, false)
		if rerr != nil {
			t.Fatalf("Resolve(%q) unexpectedly failed: %v", tc, rerr)
		}
		if got := dest.URL.RequestURI(); got != tc {
			t.Fatalf("wire RequestURI altered: want=%q got=%q (Path=%q RawPath=%q ForceQuery=%v)",
				tc, got, dest.URL.Path, dest.URL.RawPath, dest.URL.ForceQuery)
		}
	}

	// 2. Negative tests: CapabilityScope.PathPrefix MUST still reject ..%2f escapes (dual canonical + wire check).
	scope := &CapabilityScope{PathPrefix: "/public", Readonly: true}
	for _, escape := range []string{
		"/public/..%2f..%2fadmin/secret",
		"/public//..%2f..%2fadmin/secret",
		"/public%2Fsecret",
		"/public%2f..%2fadmin",
		"/public/%2e%2e/admin",
	} {
		dest, rerr := polRoot.Resolve(escape, false)
		if rerr != nil {
			continue
		}
		if scope.AllowsDestination(protocol.StreamKindHTTP, http.MethodGet, dest) {
			t.Fatalf("capability scope /public MUST reject %q (canonical=%q wire=%q)", escape, dest.CanonicalPath, dest.URL.RequestURI())
		}
	}
	// Legitimate consecutive-slash and %2F keys strictly inside /public remain allowed.
	for _, allowed := range []string{
		"/public/a//b.txt",
		"/public/group%2Frepo",
		"/public/sub/a/..%2fb",
	} {
		dest, rerr := polRoot.Resolve(allowed, false)
		if rerr != nil || !scope.AllowsDestination(protocol.StreamKindHTTP, http.MethodGet, dest) {
			t.Fatalf("legitimate in-scope path %q rejected: err=%v dest=%+v", allowed, rerr, dest)
		}
	}

	// 3. Negative tests: TargetSubpath confinement MUST reject ..%2f escapes Fail-Closed while preserving in-subpath keys.
	polSub, err := NewDestinationPolicy("http://192.0.2.10:8080/app", "")
	if err != nil {
		t.Fatal(err)
	}
	for _, subEscape := range []string{
		"/app/..%2f..%2fadmin",
		"/..%2f..%2fadmin",
		"/app/sub/..%2f..%2f..%2fadmin",
	} {
		if d, rerr := polSub.Resolve(subEscape, false); rerr == nil {
			t.Fatalf("TargetSubpath=/app MUST fail closed on %q, got canonical=%q wire=%q", subEscape, d.CanonicalPath, d.URL.RequestURI())
		}
	}
	// Raw dot-segment under TargetSubpath must NOT double-prefix `/app/app/...`.
	subDot, err := polSub.Resolve("/app/./items?k=1", false)
	if err != nil || subDot.URL.RequestURI() != "/app/items?k=1" {
		t.Fatalf("TargetSubpath raw dot segment corrupted: err=%v got=%v", err, subDot)
	}
	// Raw CTLs and ..; remain Fail-Closed.
	for _, bad := range []string{"/echo/..;/..;/etc/passwd", "/bad\r\npath", "/bad\x7fpath", "/a/..%2f..%2f__p2p_proxy__/evil"} {
		if _, rerr := polRoot.Resolve(bad, false); rerr == nil {
			t.Fatalf("expected Fail-Closed rejection for %q", bad)
		}
	}

	// 4. Adversarial review P1-1: non-ASCII / space CapabilityScope.PathPrefix & TargetSubpath,
	//    plus WHATWG-valid '|' preserving %2F in Go RawPath.
	for _, tc := range []struct {
		prefix string
		allow  []string
		deny   []string
	}{
		{
			prefix: "/shared docs",
			allow:  []string{"/shared%20docs/a.txt", "/shared%20docs/sub/a%2Fb.txt"},
			deny:   []string{"/shared%20docs%2Fsecret", "/shared%20docs/..%2Fsecret", "//shared%20docs/a.txt", "/%73hared%20docs/a.txt"},
		},
		{
			prefix: "/文档",
			allow:  []string{"/%E6%96%87%E6%A1%A3/a.txt", "/%e6%96%87%e6%a1%a3/sub/a%2Fb.txt"},
			deny:   []string{"/%E6%96%87%E6%A1%A3%2Fsecret", "/%E6%96%87%E6%A1%A3/..%2f..%2fsecret"},
		},
	} {
		sc := &CapabilityScope{PathPrefix: tc.prefix, Readonly: true}
		for _, okPath := range tc.allow {
			dest, rerr := polRoot.Resolve(okPath, false)
			if rerr != nil || !sc.AllowsPath(dest) {
				t.Fatalf("P1-1: PathPrefix=%q MUST allow %q (err=%v dest=%+v)", tc.prefix, okPath, rerr, dest)
			}
		}
		for _, badPath := range tc.deny {
			dest, rerr := polRoot.Resolve(badPath, false)
			if rerr == nil && sc.AllowsPath(dest) {
				t.Fatalf("P1-1: PathPrefix=%q MUST deny %q (canonical=%q wire=%q)", tc.prefix, badPath, dest.CanonicalPath, dest.URL.EscapedPath())
			}
		}
	}

	polSpaceSub, err := NewDestinationPolicy("http://192.0.2.10:8080/my%20app", "")
	if err != nil {
		t.Fatal(err)
	}
	if d, rerr := polSpaceSub.Resolve("/my%20app/page", false); rerr != nil || d.URL.EscapedPath() != "/my%20app/page" {
		t.Fatalf("P1-1: TargetSubpath=/my%%20app must not double-prefix: err=%v got=%v", rerr, d)
	}
	if d, rerr := polSpaceSub.Resolve("/item/a%2Fb", false); rerr != nil || d.URL.EscapedPath() != "/my%20app/item/a%2Fb" {
		t.Fatalf("P1-1: TargetSubpath=/my%%20app must preserve %%2F: err=%v got=%v", rerr, d)
	}
	if d, rerr := polRoot.Resolve("/a%2Fb/c|d", false); rerr != nil || d.URL.EscapedPath() != "/a%2Fb/c%7Cd" {
		t.Fatalf("P1-1: WHATWG-valid '|' must preserve %%2F in RawPath: err=%v got=%v", rerr, d)
	}
	if !polSpaceSub.AllowsDestinationHeader(
		[]protocol.HeaderField{{Name: "Destination", Value: "/my%20app/docs/a.txt"}},
		protocol.FetchCtxSameOriginClient,
		&CapabilityScope{PathPrefix: "/my app/docs"},
		false,
	) {
		t.Fatal("P1-1: AllowsDestinationHeader must allow space-encoded TargetSubpath")
	}

	// 5. Adversarial review P2-3: RewriteLocationHeader and sanitizeReferer preserve lone trailing '?'.
	curDest, err := polRoot.Resolve("/api/items?", false)
	if err != nil {
		t.Fatal(err)
	}
	if got := polRoot.RewriteLocationHeader("http://192.0.2.10:8080/api/items?#h", curDest); got != "/api/items?#h" {
		t.Fatalf("P2-3: RewriteLocationHeader dropped lone '?': got=%q", got)
	}
	if got := polRoot.sanitizeReferer("https://sbx.example/api/items?"); got != "http://192.0.2.10:8080/api/items?" {
		t.Fatalf("P2-3: sanitizeReferer dropped lone '?': got=%q", got)
	}

	// 6. Round 4 Bug 1 defense-in-depth: internal x-p2p-body-length MUST be stripped before upstream.
	san := polRoot.SanitizeRequestHeaders(
		[]protocol.HeaderField{
			{Name: "x-p2p-body-length", Value: "1234"},
			{Name: "x-p2p-upload-id", Value: "u_12345678"},
			{Name: "sec-fetch-site", Value: "same-origin"},
		},
		protocol.FetchCtxSameOriginClient,
		"POST",
		curDest,
		"198.51.100.7",
		nil,
		false,
		false,
	)
	if san.Get("X-P2p-Body-Length") != "" || san.Get("X-P2p-Upload-Id") != "" {
		t.Fatalf("internal X-P2P-* headers leaked to upstream: %+v", san)
	}
	if san.Get("Sec-Fetch-Site") != "same-origin" {
		t.Fatalf("Sec-Fetch-Site must pass through SanitizeRequestHeaders, got %q", san.Get("Sec-Fetch-Site"))
	}
	// 7. Round 7 BUG-02: absent User-Agent sets explicit empty User-Agent key so Go net/http never emits Go-http-client/1.1;
	//    explicit User-Agent is preserved verbatim.
	if vals, exists := san["User-Agent"]; !exists || len(vals) != 1 || vals[0] != "" {
		t.Fatalf("BUG-02: expected explicit empty User-Agent entry when absent, got exists=%v vals=%q", exists, vals)
	}
	sanWithUA := polRoot.SanitizeRequestHeaders(
		[]protocol.HeaderField{{Name: "user-agent", Value: "Mozilla/5.0 (TestEngine)"}},
		protocol.FetchCtxSameOriginClient,
		"GET",
		curDest,
		"198.51.100.7",
		nil,
		false,
		false,
	)
	if got := sanWithUA.Get("User-Agent"); got != "Mozilla/5.0 (TestEngine)" {
		t.Fatalf("BUG-02: expected explicit User-Agent preserved verbatim, got %q", got)
	}

	// 8. Round 7 BUG-01: non-owner virtualOrigin ("http://<nodeID>.internal") WebDAV Destination translates to
	//    EffectiveOrigin() ONLY for same-origin clients, preserving raw path/query and leaving foreign hosts untouched.
	polRoot.SetVirtualOrigin("http://demo-node.internal")
	sanDav := polRoot.SanitizeRequestHeaders(
		[]protocol.HeaderField{{Name: "destination", Value: "http://demo-node.internal/dav/a%2Fb?k=1"}},
		protocol.FetchCtxSameOriginClient,
		"MOVE",
		curDest,
		"198.51.100.7",
		nil,
		false,
		false,
	)
	if got := sanDav.Get("Destination"); got != "http://192.0.2.10:8080/dav/a%2Fb?k=1" {
		t.Fatalf("BUG-01: expected virtualOrigin Destination translated to EffectiveOrigin, got %q", got)
	}
	// Negative: foreign host, wrong scheme/port, userinfo, and cross-site FetchCtx=0 MUST NOT be rewritten!
	for _, tc := range []struct {
		fetchCtx uint8
		val      string
	}{
		{0, "http://demo-node.internal/dav/cross-site"},
		{protocol.FetchCtxSameOriginClient, "https://evil.example/dav/x"},
		{protocol.FetchCtxSameOriginClient, "https://demo-node.internal/dav/wrong-scheme"},
		{protocol.FetchCtxSameOriginClient, "http://demo-node.internal:8080/dav/wrong-port"},
		{protocol.FetchCtxSameOriginClient, "http://user@demo-node.internal/dav/userinfo"},
		{protocol.FetchCtxSameOriginClient, "http://demo-node.internal.evil/dav/prefix"},
		{protocol.FetchCtxSameOriginClient, "/dav/relative"},
	} {
		h := polRoot.SanitizeRequestHeaders(
			[]protocol.HeaderField{{Name: "destination", Value: tc.val}},
			tc.fetchCtx,
			"MOVE",
			curDest,
			"198.51.100.7",
			nil,
			false,
			false,
		)
		if got := h.Get("Destination"); got != tc.val {
			t.Fatalf("BUG-01 negative: fetchCtx=%d Destination %q unexpectedly rewritten to %q", tc.fetchCtx, tc.val, got)
		}
	}
}

func TestAllowsDestinationHeader_TargetSubpathEnforcedWithoutCapPrefix(t *testing.T) {
	polSub, err := NewDestinationPolicy("http://192.0.2.10:8080/dav", "")
	if err != nil {
		t.Fatal(err)
	}
	polSub.SetVirtualOrigin("http://demo.internal")
	polRoot, err := NewDestinationPolicy("http://192.0.2.10:8080", "")
	if err != nil {
		t.Fatal(err)
	}
	polRoot.SetVirtualOrigin("http://demo.internal")

	scopes := []struct {
		name  string
		scope *CapabilityScope
	}{
		{"owner_or_public_nil", nil},
		{"empty_cap_prefix", &CapabilityScope{PathPrefix: ""}},
		{"root_cap_prefix", &CapabilityScope{PathPrefix: "/"}},
	}

	// Negative: all escapes, traversals, cross-origin URIs, parser differentials (P1-1/P1-2/P1-3),
	// bad schemes, userinfo, fragments, CTLs, and duplicates MUST fail closed!
	badDestinations := []string{
		"",
		"/secret.txt",
		"http://192.0.2.10:8080/secret.txt",
		"http://demo.internal/secret.txt",
		"https://evil.example.org/dav/ok.txt",
		"https://192.0.2.10:8080/dav/ok.txt",
		"http://192.0.2.10:8081/dav/ok.txt",
		"http://192.0.2.10:08080/dav/ok.txt",
		"http://192.0.2.10:/dav/ok.txt",
		"http://169.254.169.254/dav/latest/meta-data",
		"/dav2/escape.txt",
		"/dav%2Fescape.txt",
		"/dav/../secret.txt",
		"/dav/..%2fsecret.txt",
		"/dav/%2e%2e/secret.txt",
		"http://192.0.2.10:8080/dav/..%2fsecret.txt",
		"http://192.0.2.10:8080/dav/..;/secret.txt",
		"//192.0.2.10:8080/dav/ok.txt",
		"ftp://192.0.2.10:8080/dav/ok.txt",
		"http://user:pass@192.0.2.10:8080/dav/ok.txt",
		// P1-1: non-validEncoded chars ('|', space, UTF-8) must NOT discard u.RawPath & decode %2F/%64!
		"http://192.0.2.10:8080/dav%2Fsecret|x",
		"http://demo.internal/dav%2Fsecret|x",
		"http://192.0.2.10:8080/%64av/ok|x",
		"http://192.0.2.10:8080/dav%2F文档",
		// P1-2: dot-segments must NOT trigger parseAndCleanPath collapse to bypass %2F/%64/leading-// wire checks!
		"/dav%2Fsecret/./x",
		"/%64av/./x",
		"http://192.0.2.10:8080//dav/./x",
		"http://192.0.2.10:8080//dav/ok.txt",
		"/../dav/ok.txt",
		"/dav/a/../../dav/ok.txt",
		"/dav/%2e/x",
		// P1-3: '#' fragment smuggling & raw CTL/HTAB in query/fragment
		"http://192.0.2.10:8080/dav/ok#/../../secret",
		"http://demo.internal/dav/ok#/../../secret",
		"/dav/ok#frag",
		"/dav/ok?k=\t1",
		"http://192.0.2.10:8080/dav/ok?k=\t1",
		// P1-4: Unicode whitespace & non-OWS ASCII CTLs must NOT be stripped before prefix/CTL validation!
		"/dav\u00a0",
		"http://192.0.2.10:8080/dav\u3000",
		"\u00a0/dav",
		"/dav\x0b",
		"/dav\x0c",
		"\r\n/dav",
	}
	goodDestinations := []string{
		"/dav",
		"/dav/",
		" \t/dav/ok\t ",
		"/dav/sub/ok.txt",
		"/dav/a%2Fb?k=1",
		"/dav/ok|pipe",
		"http://192.0.2.10:8080/dav/sub/ok.txt",
		"http://192.0.2.10:8080/dav/ok|pipe",
		"http://demo.internal/dav/a%2Fb?k=1",
	}

	for _, sc := range scopes {
		if !polSub.AllowsDestinationHeader(nil, protocol.FetchCtxSameOriginClient, sc.scope, true) {
			t.Fatalf("%s: request without Destination header must be allowed", sc.name)
		}
		for _, bad := range badDestinations {
			if polSub.AllowsDestinationHeader([]protocol.HeaderField{{Name: "Destination", Value: bad}}, protocol.FetchCtxSameOriginClient, sc.scope, true) {
				t.Fatalf("%s: TargetSubpath=/dav MUST reject Destination %q", sc.name, bad)
			}
		}
		if polSub.AllowsDestinationHeader([]protocol.HeaderField{
			{Name: "Destination", Value: "/dav/a"},
			{Name: "Destination", Value: "/dav/b"},
		}, protocol.FetchCtxSameOriginClient, sc.scope, true) {
			t.Fatalf("%s: TargetSubpath=/dav MUST reject duplicate Destination headers", sc.name)
		}
		for _, good := range goodDestinations {
			if !polSub.AllowsDestinationHeader([]protocol.HeaderField{{Name: "Destination", Value: good}}, protocol.FetchCtxSameOriginClient, sc.scope, true) {
				t.Fatalf("%s: TargetSubpath=/dav MUST allow valid in-subpath Destination %q", sc.name, good)
			}
		}
	}

	// Scoped capability under TargetSubpath enforces BOTH TargetSubpath and PathPrefix.
	scoped := &CapabilityScope{PathPrefix: "/dav/pub"}
	if polSub.AllowsDestinationHeader([]protocol.HeaderField{{Name: "Destination", Value: "/dav/private/x"}}, protocol.FetchCtxSameOriginClient, scoped, false) {
		t.Fatal("scoped /dav/pub MUST reject /dav/private/x")
	}
	if !polSub.AllowsDestinationHeader([]protocol.HeaderField{{Name: "Destination", Value: "http://demo.internal/dav/pub/ok.txt"}}, protocol.FetchCtxSameOriginClient, scoped, false) {
		t.Fatal("scoped /dav/pub MUST allow /dav/pub/ok.txt")
	}

	// P1-1/P1-2/P1-3/P1-4 negative tests also apply when TargetSubpath == "" and ONLY CapabilityScope.PathPrefix is set!
	pubCap := &CapabilityScope{PathPrefix: "/public"}
	for _, capBypass := range []string{
		"http://192.0.2.10:8080/public%2Fsecret|x",
		"/public%2Fsecret/./x",
		"/%70ublic/./x",
		"http://192.0.2.10:8080//public/./x",
		"http://192.0.2.10:8080/public/ok#/../../secret",
		"https://evil.example.org/public/pwn.txt",
		"/public\u00a0",
		"/public\u3000",
		"/public\x0b",
	} {
		if polRoot.AllowsDestinationHeader([]protocol.HeaderField{{Name: "Destination", Value: capBypass}}, protocol.FetchCtxSameOriginClient, pubCap, true) {
			t.Fatalf("CapabilityScope=/public MUST reject parser-differential or cross-origin Destination %q", capBypass)
		}
	}

	// Positive + negative with spaces & non-ASCII UTF-8 TargetSubpath (zero regressions on valid paths!).
	polSpace, err := NewDestinationPolicy("http://192.0.2.10:8080/my%20dir", "")
	if err != nil {
		t.Fatal(err)
	}
	polSpace.SetVirtualOrigin("http://demo.internal")
	for _, okSpace := range []string{
		"/my%20dir/sub/a.txt",
		"http://192.0.2.10:8080/my%20dir/文档.txt",
		"http://demo.internal/my%20dir/a%2Fb.txt",
	} {
		if !polSpace.AllowsDestinationHeader([]protocol.HeaderField{{Name: "Destination", Value: okSpace}}, protocol.FetchCtxSameOriginClient, nil, true) {
			t.Fatalf("TargetSubpath='/my dir' MUST allow valid Destination %q", okSpace)
		}
	}
	for _, badSpace := range []string{
		"http://192.0.2.10:8080/my%20dir%2Fescape|x",
		"/my%20dir%2Fescape/./x",
		"https://evil.example/my%20dir/sub/a.txt",
	} {
		if polSpace.AllowsDestinationHeader([]protocol.HeaderField{{Name: "Destination", Value: badSpace}}, protocol.FetchCtxSameOriginClient, nil, true) {
			t.Fatalf("TargetSubpath='/my dir' MUST reject escape Destination %q", badSpace)
		}
	}

	// F-05 Fail-Closed: Root target (TargetSubpath == "") with capScope == nil MUST reject cross-origin,
	// SSRF, wrong-scheme, wrong-port, protocol-relative, duplicate, and non-same-origin virtualOrigin Destinations!
	polRootVHost, err := NewDestinationPolicy("http://192.0.2.10:8080", "dav.internal.example")
	if err != nil {
		t.Fatal(err)
	}
	polRootVHost.SetVirtualOrigin("http://demo.internal")
	for _, okRoot := range []string{
		"/dav/x.txt",
		"http://192.0.2.10:8080",
		"http://192.0.2.10:8080/dav/x.txt?k=1",
		"http://dav.internal.example/dav/x.txt",
		"HTTP://DAV.INTERNAL.EXAMPLE:80/dav/x.txt",
		"http://demo.internal/dav/x.txt",
	} {
		if !polRootVHost.AllowsDestinationHeader([]protocol.HeaderField{{Name: "Destination", Value: okRoot}}, protocol.FetchCtxSameOriginClient, nil, true) {
			t.Fatalf("F-05: root target must allow same-origin/effective/virtual Destination %q", okRoot)
		}
	}
	// A2-01: Public/non-owner visitors (capScope == nil, allowRealTargetOrigin == false) MUST NOT probe
	// hidden -target or -upstream-host origins, while still allowing relative & virtualOrigin Destinations!
	for _, hiddenOriginDest := range []string{
		"http://192.0.2.10:8080/dav/x.txt",
		"http://dav.internal.example/dav/x.txt",
	} {
		if polRootVHost.AllowsDestinationHeader([]protocol.HeaderField{{Name: "Destination", Value: hiddenOriginDest}}, protocol.FetchCtxSameOriginClient, nil, false) {
			t.Fatalf("A2-01 regression: non-owner (allowRealTargetOrigin=false, capScope=nil) allowed probing real/vhost origin %q", hiddenOriginDest)
		}
	}
	for _, nonOwnerOk := range []string{"/dav/x.txt", "http://demo.internal/dav/x.txt"} {
		if !polRootVHost.AllowsDestinationHeader([]protocol.HeaderField{{Name: "Destination", Value: nonOwnerOk}}, protocol.FetchCtxSameOriginClient, nil, false) {
			t.Fatalf("A2-01: non-owner must still allow relative/virtual Destination %q", nonOwnerOk)
		}
	}
	for _, badRoot := range []string{
		"https://evil.example/dav/x",
		"https://evil.example.org/pwn.txt",
		"http://169.254.169.254/latest/meta-data",
		"https://192.0.2.10:8080/dav/wrong-scheme",
		"http://192.0.2.10:8081/dav/wrong-port",
		"http://192.0.2.10:08080/dav/leading-zero-port",
		"http://dav.internal.example:8080/dav/wrong-port",
		"http://user@192.0.2.10:8080/dav/userinfo",
		"http://192.0.2.10:8080%40evil.example/dav/x",
		"//192.0.2.10:8080/dav/proto-rel",
		"//evil.example/dav/proto-rel",
		"ftp://192.0.2.10:8080/dav/ftp",
		"http:192.0.2.10:8080/dav/opaque",
		"/__p2p_proxy__/http/169.254.169.254/latest/meta-data",
		"http://192.0.2.10:8080/__p2p_proxy__/http/169.254.169.254/x",
		"http://192.0.2.10:8080/dav/../secret",
		"/dav/a#frag",
		"",
	} {
		if polRootVHost.AllowsDestinationHeader([]protocol.HeaderField{{Name: "Destination", Value: badRoot}}, protocol.FetchCtxSameOriginClient, nil, true) {
			t.Fatalf("F-05 regression: root target MUST reject unsafe/cross-origin Destination %q", badRoot)
		}
	}
	// virtualOrigin MUST be rejected when FetchCtxSameOriginClient is unset (fetchCtx == 0) or virtualOrigin not configured.
	if polRootVHost.AllowsDestinationHeader([]protocol.HeaderField{{Name: "Destination", Value: "http://demo.internal/dav/x"}}, 0, nil, true) {
		t.Fatal("F-05 regression: cross-site (fetchCtx=0) MUST reject virtualOrigin Destination")
	}
	polNoVirt, _ := NewDestinationPolicy("http://192.0.2.10:8080", "")
	if polNoVirt.AllowsDestinationHeader([]protocol.HeaderField{{Name: "Destination", Value: "http://demo.internal/dav/x"}}, protocol.FetchCtxSameOriginClient, nil, true) {
		t.Fatal("F-05 regression: policy without SetVirtualOrigin MUST reject virtualOrigin Destination")
	}
	// Duplicate Destination on root target with nil capScope MUST fail closed.
	if polRootVHost.AllowsDestinationHeader([]protocol.HeaderField{
		{Name: "Destination", Value: "/dav/a"},
		{Name: "Destination", Value: "/dav/b"},
	}, protocol.FetchCtxSameOriginClient, nil, true) {
		t.Fatal("F-05 regression: duplicate Destination headers on root target MUST fail closed")
	}

	// F-05 adversarial edge cases: IPv6 targets, zone-ID, non-default -upstream-host port,
	// query-only absolute URI, uppercase escapes (%2E/%2F/%5C), and virtualOrigin + TargetSubpath.
	polIPv6, err := NewDestinationPolicy("http://[::1]:8080/dav", "dav.internal.example:8443")
	if err != nil {
		t.Fatal(err)
	}
	polIPv6.SetVirtualOrigin("http://v6node.internal")
	for _, okV6 := range []string{
		"/dav/a.txt",
		"http://[::1]:8080/dav/a.txt",
		"http://dav.internal.example:8443/dav/a.txt",
		"http://v6node.internal/dav/a.txt",
		"http://v6node.internal:80/dav/a.txt",
	} {
		if !polIPv6.AllowsDestinationHeader([]protocol.HeaderField{{Name: "Destination", Value: okV6}}, protocol.FetchCtxSameOriginClient, nil, true) {
			t.Fatalf("F-05 IPv6/vhost: must allow valid Destination %q", okV6)
		}
	}
	for _, badV6 := range []string{
		"http://[::1]/dav/wrong-default-port",
		"http://[::1]:/dav/empty-port",
		"http://[::1%25lo]:8080/dav/zone-id",
		"http://dav.internal.example/dav/missing-nondefault-port",
		"http://dav.internal.example:8443/other/outside-subpath",
		"http://v6node.internal/other/outside-subpath",
		"http://v6node.internal?q=1",
		"http://[::1]:8080/dav/%2E%2E/secret",
		"http://[::1]:8080/dav%2Fescape",
		"http://[::1]:8080/dav/a%5Cb",
	} {
		if polIPv6.AllowsDestinationHeader([]protocol.HeaderField{{Name: "Destination", Value: badV6}}, protocol.FetchCtxSameOriginClient, nil, true) {
			t.Fatalf("F-05 IPv6/vhost: MUST reject unsafe Destination %q", badV6)
		}
	}
	// Query-only absolute URI on root target is normalized to "/?a=1" and allowed only for exact origin.
	if !polRootVHost.AllowsDestinationHeader([]protocol.HeaderField{{Name: "Destination", Value: "http://192.0.2.10:8080?a=1"}}, protocol.FetchCtxSameOriginClient, nil, true) {
		t.Fatal("F-05: root target should allow exact-origin query-only Destination")
	}
	if polRootVHost.AllowsDestinationHeader([]protocol.HeaderField{{Name: "Destination", Value: "https://evil.example?a=1"}}, protocol.FetchCtxSameOriginClient, nil, true) {
		t.Fatal("F-05: root target MUST reject cross-origin query-only Destination")
	}
}

func TestA205_StripClientSecWebSocketHeaders(t *testing.T) {
	pol, err := NewDestinationPolicy("http://192.0.2.10:8080", "")
	if err != nil {
		t.Fatal(err)
	}
	dest, err := pol.Resolve("/ws", true)
	if err != nil {
		t.Fatal(err)
	}
	fields := []protocol.HeaderField{
		{Name: "Sec-WebSocket-Key", Value: "dGhlIHNhbXBsZSBub25jZQ=="},
		{Name: "Sec-WebSocket-Version", Value: "13"},
		{Name: "Sec-WebSocket-Extensions", Value: "permessage-deflate"},
		{Name: "Sec-WebSocket-Accept", Value: "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="},
		{Name: "Sec-WebSocket-Protocol", Value: "chat, superchat"},
		{Name: "X-Custom", Value: "ok"},
	}

	httpHdrs := pol.SanitizeRequestHeaders(fields, protocol.FetchCtxSameOriginClient, "GET", dest, "198.51.100.1", nil, false, false)
	for _, forbidden := range []string{"Sec-WebSocket-Key", "Sec-WebSocket-Version", "Sec-WebSocket-Extensions", "Sec-WebSocket-Accept", "Sec-WebSocket-Protocol"} {
		if httpHdrs.Get(forbidden) != "" {
			t.Fatalf("A2-05 regression: HTTP request leaked %s=%q", forbidden, httpHdrs.Get(forbidden))
		}
	}
	if httpHdrs.Get("X-Custom") != "ok" {
		t.Fatalf("expected X-Custom preserved, got %q", httpHdrs.Get("X-Custom"))
	}

	wsHdrs := pol.SanitizeRequestHeaders(fields, protocol.FetchCtxSameOriginClient, "GET", dest, "198.51.100.1", nil, true, false)
	for _, forbidden := range []string{"Sec-WebSocket-Key", "Sec-WebSocket-Version", "Sec-WebSocket-Extensions", "Sec-WebSocket-Accept"} {
		if wsHdrs.Get(forbidden) != "" {
			t.Fatalf("A2-05 regression: WS request leaked %s=%q", forbidden, wsHdrs.Get(forbidden))
		}
	}
	if wsHdrs.Get("Sec-WebSocket-Protocol") != "chat, superchat" {
		t.Fatalf("A2-05: WS request must preserve Sec-WebSocket-Protocol, got %q", wsHdrs.Get("Sec-WebSocket-Protocol"))
	}
}
