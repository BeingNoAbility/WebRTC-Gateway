package proxy

import (
	"fmt"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestProxyV7_CookieJarRFC6265bisAndMutations(t *testing.T) {
	jar := NewProxyCookieJar()
	httpsURL, _ := url.Parse("https://app.example.com/dashboard")
	httpURL, _ := url.Parse("http://app.example.com/dashboard")

	// Target sets HttpOnly Secure + non-HttpOnly + SameSite=Strict cookies.
	// HttpOnly emits a value-less guard delta (Value=="", HttpOnly==true); visible emits its value.
	deltas := jar.SaveResponseCookies(httpsURL, []string{
		"sid=admin-secret; Path=/; HttpOnly; Secure; SameSite=Strict",
		"theme=dark; Path=/",
	})
	if len(deltas) != 2 ||
		!deltas[0].HttpOnly || deltas[0].Name != "sid" || deltas[0].Value != "" || deltas[0].Op != "set" ||
		deltas[1].HttpOnly || deltas[1].Name != "theme" || deltas[1].Value != "dark" || deltas[1].Op != "set" {
		t.Fatalf("unexpected cookie deltas: %+v", deltas)
	}

	// RFC 6265: Cookie with unrelated Domain attribute must be rejected and emit zero deltas.
	badDomDeltas := jar.SaveResponseCookies(httpsURL, []string{"evil=1; Domain=other.example; Path=/"})
	if len(badDomDeltas) != 0 {
		t.Fatalf("mismatched Domain cookie emitted deltas: %+v", badDomDeltas)
	}

	// Plain HTTP must not overwrite or delete existing Secure cookie ("Leave Secure Cookies Alone").
	jar.SaveResponseCookies(httpURL, []string{"sid=downgraded; Path=/; Max-Age=-1"})

	// Cross-site subrequest (SameOriginClient=false, Fail-Closed) must not receive SameSite=Strict cookie.
	csHdr := jar.BuildCookieHeaderWithContext(httpsURL, CookieRequestContext{
		Method: "POST", SameOriginClient: false,
	})
	if strings.Contains(csHdr, "sid=") {
		t.Fatalf("SameSite=Strict cookie leaked on cross-site request: %q", csHdr)
	}

	// Same-origin request receives both sid and theme.
	soHdr := jar.BuildCookieHeaderWithContext(httpsURL, CookieRequestContext{
		Method: "GET", SameOriginClient: true,
	})
	if !strings.Contains(soHdr, "sid=admin-secret") || !strings.Contains(soHdr, "theme=dark") {
		t.Fatalf("missing expected cookies on same-origin: %q", soHdr)
	}

	// JS mutation attempting to overwrite HttpOnly or __Host- without Secure fails,
	// while compliant __Host-/__Secure- with Secure=true on HTTPS succeeds and deleting `theme` succeeds.
	jar.ApplyClientMutations(httpsURL, []ClientCookieMutation{
		{Op: "set", Name: "sid", Value: "forged", Path: "/"},
		{Op: "set", Name: "__Host-evil", Value: "1", Path: "/"},
		{Op: "set", Name: "__Host-badpath", Value: "1", Path: "/sub", Secure: true},
		{Op: "set", Name: "__Host-csrf", Value: "ok-csrf", Path: "/", Secure: true},
		{Op: "set", Name: "__Secure-pref", Value: "ok-sec", Path: "/", Secure: true},
		{Op: "del", Name: "theme", Path: "/"},
	})
	afterDel := jar.BuildCookieHeaderWithContext(httpsURL, CookieRequestContext{
		Method: "GET", SameOriginClient: true,
	})
	if !strings.Contains(afterDel, "sid=admin-secret") {
		t.Fatalf("HttpOnly cookie tampered: %q", afterDel)
	}
	if strings.Contains(afterDel, "__Host-evil") || strings.Contains(afterDel, "__Host-badpath") {
		t.Fatalf("JS forged invalid __Host- cookie: %q", afterDel)
	}
	if !strings.Contains(afterDel, "__Host-csrf=ok-csrf") || !strings.Contains(afterDel, "__Secure-pref=ok-sec") {
		t.Fatalf("P1-9 regression: compliant HTTPS JS __Host-/__Secure- cookies dropped: %q", afterDel)
	}
	if strings.Contains(afterDel, "theme=") {
		t.Fatalf("JS-deleted cookie remained as zombie: %q", afterDel)
	}
	// Non-secure HTTP origin MUST reject __Host- and __Secure- even when Secure=true is claimed.
	insecureURL, _ := url.Parse("http://app.example.com/")
	jar.ApplyClientMutations(insecureURL, []ClientCookieMutation{
		{Op: "set", Name: "__Host-http", Value: "bad", Path: "/", Secure: true},
		{Op: "set", Name: "__Secure-http", Value: "bad", Path: "/", Secure: true},
	})
	if httpHdr := jar.BuildCookieHeaderWithContext(insecureURL, CookieRequestContext{Method: "GET", SameOriginClient: true}); strings.Contains(httpHdr, "__Host-http") || strings.Contains(httpHdr, "__Secure-http") {
		t.Fatalf("non-secure HTTP origin accepted __Host-/__Secure- cookie: %q", httpHdr)
	}

	// SessionCookieManager.AcquireOrMint rejects client-chosen token fixation.
	mgr := NewSessionCookieManager(4)
	k1, tok1, j1 := mgr.AcquireOrMint("owner", "attacker-chosen-token")
	if tok1 == "attacker-chosen-token" || j1 == nil || k1 == "" {
		t.Fatalf("accepted client-chosen CookieResumeToken %q", tok1)
	}
	k2, tok2, j2 := mgr.AcquireOrMint("owner", tok1)
	if k2 != k1 || tok2 != tok1 || j2 != j1 {
		t.Fatalf("expected valid server-issued resume token to resume same jar")
	}
}

func TestCookieJarSplitPoolInjectionAndEvictionBlocked(t *testing.T) {
	jar := NewProxyCookieJar()
	httpsURL, _ := url.Parse("https://app.example.com/app/page")
	ipURL, _ := url.Parse("https://192.0.2.10/app/page")

	// 1. Upstream sets HttpOnly Secure session + Secure non-HttpOnly CSRF + plain non-HttpOnly pref.
	deltas := jar.SaveResponseCookies(httpsURL, []string{
		"sid=real-admin; Path=/; HttpOnly; Secure; SameSite=Strict",
		"csrf_sec=real-csrf; Path=/; Secure",
		"pref=v1; Path=/",
	})
	if len(deltas) != 3 || !deltas[0].HttpOnly || deltas[0].Name != "sid" || deltas[0].Value != "" {
		t.Fatalf("expected 1 value-less HttpOnly guard + 2 visible deltas, got %+v", deltas)
	}

	// 2. Semicolon / CTL value injection via ApplyClientMutations must be rejected.
	jar.ApplyClientMutations(httpsURL, []ClientCookieMutation{
		{Op: "set", Name: "evil", Value: "1; sid=attacker; __Host-x=1", Path: "/app/page"},
		{Op: "set", Name: "evil_del", Value: "bad\x7fvalue", Path: "/"},
		{Op: "set", Name: "evil_ctl", Value: "bad\r\nval", Path: "/"},
		{Op: "set", Name: "evil_path", Value: "ok", Path: "/;sid=hack"},
	})
	hdr := jar.BuildCookieHeaderWithContext(httpsURL, CookieRequestContext{Method: "GET", SameOriginClient: true})
	if strings.Contains(hdr, "evil") || strings.Contains(hdr, "attacker") || strings.Contains(hdr, "__Host-x") {
		t.Fatalf("semicolon/CTL injection passed ApplyClientMutations: %q", hdr)
	}

	// 3. Flooding clientCookies (100 x 3.5 KiB) must never evict serverCookies.
	bigVal := strings.Repeat("A", 3500)
	for batch := 0; batch < 4; batch++ {
		var muts []ClientCookieMutation
		for i := 0; i < 25; i++ {
			muts = append(muts, ClientCookieMutation{
				Op: "set", Name: fmt.Sprintf("spam_%d_%d", batch, i), Value: bigVal, Path: "/",
			})
		}
		jar.ApplyClientMutations(httpsURL, muts)
	}
	// HttpOnly `sid` is structurally immune to JS mutation/deletion/shadowing.
	// On a secure HTTPS origin, non-HttpOnly Secure `csrf_sec` CAN be updated by JS per RFC 6265bis
	// (eliminating CookieMirror split-brain, H-18), while on a non-secure origin it remains protected.
	jar.ApplyClientMutations(httpsURL, []ClientCookieMutation{
		{Op: "set", Name: "sid", Value: "pwned", Path: "/app"},
		{Op: "del", Name: "sid", Path: "/"},
	})
	afterFlood := jar.BuildCookieHeaderWithContext(httpsURL, CookieRequestContext{Method: "GET", SameOriginClient: true})
	if !strings.Contains(afterFlood, "sid=real-admin") || !strings.Contains(afterFlood, "csrf_sec=real-csrf") {
		t.Fatalf("JS flood evicted or altered serverCookies: got %q", afterFlood)
	}
	if strings.Contains(afterFlood, "pwned") {
		t.Fatalf("JS overwrote HttpOnly server cookie: got %q", afterFlood)
	}
	// Verify non-secure origin still protects Secure non-HttpOnly `csrf_sec` ("Leave Secure Cookies Alone").
	nonSecureURL, _ := url.Parse("http://app.example.com/app/page")
	jar.ApplyClientMutations(nonSecureURL, []ClientCookieMutation{
		{Op: "set", Name: "csrf_sec", Value: "downgraded", Path: "/"},
		{Op: "del", Name: "csrf_sec", Path: "/"},
	})
	afterNonSec := jar.BuildCookieHeaderWithContext(httpsURL, CookieRequestContext{Method: "GET", SameOriginClient: true})
	if !strings.Contains(afterNonSec, "csrf_sec=real-csrf") || strings.Contains(afterNonSec, "downgraded") {
		t.Fatalf("non-secure JS mutated Secure cookie: got %q", afterNonSec)
	}
	// Verify HTTPS JS CAN update non-HttpOnly Secure `csrf_sec` cleanly (no split-brain).
	jar.ApplyClientMutations(httpsURL, []ClientCookieMutation{
		{Op: "set", Name: "csrf_sec", Value: "updated-by-js", Path: "/"},
	})
	afterHTTPSJS := jar.BuildCookieHeaderWithContext(httpsURL, CookieRequestContext{Method: "GET", SameOriginClient: true})
	if !strings.Contains(afterHTTPSJS, "csrf_sec=updated-by-js") {
		t.Fatalf("HTTPS JS update to non-HttpOnly Secure cookie failed (split-brain): got %q", afterHTTPSJS)
	}

	// 4. __Host- with explicit Domain attribute must be rejected even on IP host.
	hostDomDeltas := jar.SaveResponseCookies(ipURL, []string{
		"__Host-bad=1; Domain=192.0.2.10; Path=/; Secure",
	})
	if len(hostDomDeltas) != 0 {
		t.Fatalf("__Host- with explicit Domain= was accepted on IP host: %+v", hostDomDeltas)
	}
	if ipHdr := jar.BuildCookieHeaderWithContext(ipURL, CookieRequestContext{Method: "GET", SameOriginClient: true}); strings.Contains(ipHdr, "__Host-bad") {
		t.Fatalf("__Host- with explicit Domain= stored in jar: %q", ipHdr)
	}

	// 5. Upgrading non-HttpOnly `pref` to HttpOnly must emit a "del" delta to scrub CookieMirror
	//    plus a value-less HttpOnly guard so subsequent JS writes cannot recreate a phantom entry.
	upgradeDeltas := jar.SaveResponseCookies(httpsURL, []string{"pref=now-secret; Path=/; HttpOnly"})
	if len(upgradeDeltas) != 2 ||
		upgradeDeltas[0].Op != "del" || upgradeDeltas[0].Name != "pref" || upgradeDeltas[0].HttpOnly ||
		upgradeDeltas[1].Op != "set" || upgradeDeltas[1].Name != "pref" || !upgradeDeltas[1].HttpOnly || upgradeDeltas[1].Value != "" {
		t.Fatalf("upgrading non-HttpOnly -> HttpOnly must emit del + HttpOnly guard, got: %+v", upgradeDeltas)
	}

	// 6. Failed write (oversized > 4096 B per RFC 6265bis §5.6) must never emit a "set" delta.
	oversizedDeltas := jar.SaveResponseCookies(httpsURL, []string{"huge=" + strings.Repeat("x", 9000) + "; Path=/"})
	if len(oversizedDeltas) != 0 {
		t.Fatalf("failed oversized cookie write emitted delta: %+v", oversizedDeltas)
	}

	// 7. SessionCookieManager split pools: guest flood never evicts owner, and 2h idle TTL enforced.
	mgr := NewSessionCookieManager(16) // owner=4, guest=12
	ownerKey, ownerTok, ownerJar := mgr.AcquireOrMint("owner", "")
	ownerJar.SaveResponseCookies(httpsURL, []string{"owner_sid=keep; Path=/; HttpOnly"})
	mgr.Release(ownerKey)

	for i := 0; i < 50; i++ {
		gk, _, _ := mgr.AcquireOrMint(fmt.Sprintf("cap:jti-%d", i), "")
		mgr.Release(gk)
	}
	resumedKey, resumedTok, resumedJar := mgr.AcquireOrMint("owner", ownerTok)
	if resumedKey != ownerKey || resumedTok != ownerTok || resumedJar != ownerJar {
		t.Fatal("guest session flood evicted owner cookie jar")
	}
	mgr.Release(resumedKey)

	expiredKey, expiredTok, expiredJar := mgr.acquireOrMintAt("owner", ownerTok, time.Now().Add(CookieSessionIdleExpiry+time.Minute))
	if expiredKey == ownerKey || expiredTok == ownerTok || expiredJar == ownerJar {
		t.Fatal("SessionCookieManager resurrected idle-expired cookie jar after 2h TTL")
	}
}

func TestCookieJarSecurityRegressions(t *testing.T) {
	// P1-20: Pre-login JS cookie on specific path /api MUST NOT shadow post-login HttpOnly/Secure cookie on /.
	jar := NewProxyCookieJar()
	apiURL, _ := url.Parse("https://app.example.com/api/profile")
	rootURL, _ := url.Parse("https://app.example.com/")

	jar.ApplyClientMutations(rootURL, []ClientCookieMutation{
		{Op: "set", Name: "sid", Value: "evil-prelogin", Path: "/api"},
		{Op: "set", Name: "csrf", Value: "evil-csrf", Path: "/api"},
	})
	deltas := jar.SaveResponseCookies(rootURL, []string{
		"sid=real-admin; Path=/; HttpOnly; Secure; SameSite=Strict",
		"csrf=real-csrf; Path=/; Secure",
	})
	hdr := jar.BuildCookieHeaderWithContext(apiURL, CookieRequestContext{Method: "POST", SameOriginClient: true})
	if strings.Contains(hdr, "evil-prelogin") || strings.Contains(hdr, "evil-csrf") {
		t.Fatalf("P1-20 regression: pre-login JS /api cookie shadowed protected server cookie: %q", hdr)
	}
	if !strings.Contains(hdr, "sid=real-admin") || !strings.Contains(hdr, "csrf=real-csrf") {
		t.Fatalf("expected protected server cookies present, got %q", hdr)
	}
	sawSidDel := false
	sawCsrfDel := false
	for _, d := range deltas {
		if d.Op == "del" && d.Name == "sid" && d.Path == "/api" {
			sawSidDel = true
		}
		if d.Op == "del" && d.Name == "csrf" && d.Path == "/api" {
			sawCsrfDel = true
		}
	}
	if !sawSidDel || !sawCsrfDel {
		t.Fatalf("expected del deltas scrubbing swept /api JS cookies, got %+v", deltas)
	}

	// P1-21a: Mode 4.1 loopback HTTP target (e.g. local Nginx setting X-Forwarded-Proto: https) MUST support Secure cookies.
	loopbackURL, _ := url.Parse("http://127.0.0.1:18083/login")
	jarLoop := NewProxyCookieJar()
	jarLoop.SaveResponseCookies(loopbackURL, []string{
		"sid=loopback-secure; Path=/; HttpOnly; Secure; SameSite=Lax",
		"__Host-token=host-tok; Path=/; Secure",
	})
	loopHdr := jarLoop.BuildCookieHeaderWithContext(loopbackURL, CookieRequestContext{Method: "GET", SameOriginClient: true})
	if !strings.Contains(loopHdr, "sid=loopback-secure") || !strings.Contains(loopHdr, "__Host-token=host-tok") {
		t.Fatalf("P1-21 regression: loopback Mode 4.1 dropped Secure/__Host- cookies: %q", loopHdr)
	}
	// Non-loopback plaintext HTTP must STILL reject Secure cookies ("Leave Secure Cookies Alone").
	lanHTTPURL, _ := url.Parse("http://192.0.2.20:8080/login")
	jarLAN := NewProxyCookieJar()
	jarLAN.SaveResponseCookies(lanHTTPURL, []string{"sid=lan-sec; Path=/; HttpOnly; Secure"})
	if lanHdr := jarLAN.BuildCookieHeaderWithContext(lanHTTPURL, CookieRequestContext{Method: "GET", SameOriginClient: true}); lanHdr != "" {
		t.Fatalf("non-loopback plaintext HTTP must reject Secure cookie, got %q", lanHdr)
	}

	// P1-21b: JS MUST be able to update ordinary non-HttpOnly non-Secure server cookies (no split-brain).
	jarJS := NewProxyCookieJar()
	jarJS.SaveResponseCookies(rootURL, []string{"theme=dark; Path=/"})
	jarJS.ApplyClientMutations(rootURL, []ClientCookieMutation{
		{Op: "set", Name: "theme", Value: "light", Path: "/"},
	})
	jsHdr := jarJS.BuildCookieHeaderWithContext(rootURL, CookieRequestContext{Method: "GET", SameOriginClient: true})
	if jsHdr != "theme=light" {
		t.Fatalf("P1-21 regression: JS update to non-HttpOnly non-Secure cookie failed (split-brain): %q", jsHdr)
	}

	// P2-21: Release() updates LRU order so recently released session is NOT evicted ahead of older idle session.
	mgr := NewSessionCookieManager(4) // owner=1, guest=3
	k1, tok1, _ := mgr.AcquireOrMint("guest", "")
	k2, tok2, _ := mgr.AcquireOrMint("guest", "")
	k3, tok3, _ := mgr.AcquireOrMint("guest", "")
	// Release k2 and k3 first, then release k1 LAST so k1 is most-recently-used.
	mgr.Release(k2)
	mgr.Release(k3)
	mgr.Release(k1)
	// Minting a 4th guest session must evict k2 (oldest released), NOT k1!
	k4, _, _ := mgr.AcquireOrMint("guest", "")
	defer mgr.Release(k4)
	r1, _, _ := mgr.AcquireOrMint("guest", tok1)
	if r1 != k1 {
		t.Fatalf("P2-21 regression: most-recently-released session %q was evicted (got %q; tok2=%q tok3=%q)", k1, r1, tok2, tok3)
	}
	mgr.Release(r1)
}

func TestRegression_P2_OversizedClientMutationPreservesExistingCookie(t *testing.T) {
	u, _ := url.Parse("http://app.local/")
	jar := NewProxyCookieJar()
	jar.SaveResponseCookies(u, []string{"session_state=valid; Path=/"})

	// 4090-byte value passes isValidClientCookieValue (<= 4096) but entry.byteSize() exceeds 4096
	// once name + domain + path are included. The rejected write MUST NOT wipe the existing cookie!
	jar.ApplyClientMutations(u, []ClientCookieMutation{
		{Op: "set", Name: "session_state", Value: strings.Repeat("x", 4090), Path: "/"},
	})
	hdr := jar.BuildCookieHeaderWithContext(u, CookieRequestContext{Method: "GET", SameOriginClient: true})
	if !strings.Contains(hdr, "session_state=valid") {
		t.Fatalf("P2-1 regression: rejected oversized mutation wiped existing valid cookie: %q", hdr)
	}
}

func TestRegression_P0_1_CookieJarExportConcurrentRaceFree(t *testing.T) {
	u, _ := url.Parse("https://app.example/dashboard")
	jar := NewProxyCookieJar()
	jar.SaveResponseCookies(u, []string{
		"a=1; Path=/",
		"b=2; Path=/",
		"c=3; Path=/",
	})

	var wg sync.WaitGroup
	stop := make(chan struct{})
	wg.Add(3)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
				_ = jar.ExportNonHttpOnlySnapshot(u)
			}
		}
	}()
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
				_ = jar.BuildCookieHeaderWithContext(u, CookieRequestContext{SameOriginClient: true, Method: "GET"})
			}
		}
	}()
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
				jar.ApplyClientMutations(u, []ClientCookieMutation{
					{Op: "set", Name: "prefs", Value: "en,zh", Path: "/"},
				})
			}
		}
	}()
	time.Sleep(100 * time.Millisecond)
	close(stop)
	wg.Wait()
}

func TestRegression_P1_4_BrowserAlignedCookieValuesAndAttributePreservation(t *testing.T) {
	u, _ := url.Parse("https://app.example/")
	jar := NewProxyCookieJar()

	// 1. Server sets a non-HttpOnly Secure; SameSite=None cookie (e.g. XSRF-TOKEN).
	jar.SaveResponseCookies(u, []string{"xsrf=v1; Path=/; Secure; SameSite=None"})

	// 2. JS updates xsrf and writes real-world comma/space/JSON cookies.
	jar.ApplyClientMutations(u, []ClientCookieMutation{
		{Op: "set", Name: "xsrf", Value: "v2", Path: "/"},
		{Op: "set", Name: "prefs", Value: "en,zh", Path: "/"},
		{Op: "set", Name: "ui", Value: `{"theme":"dark","tz":"UTC +8"}`, Path: "/"},
	})

	sameSiteHdr := jar.BuildCookieHeaderWithContext(u, CookieRequestContext{SameOriginClient: true, Method: "GET"})
	if !strings.Contains(sameSiteHdr, "prefs=en,zh") || !strings.Contains(sameSiteHdr, `ui={"theme":"dark","tz":"UTC +8"}`) {
		t.Fatalf("P1-4 regression: browser-valid comma/space/JSON cookies were dropped: %q", sameSiteHdr)
	}
	// Cross-site request MUST still carry xsrf=v2 (Secure; SameSite=None inherited, not downgraded to Lax!).
	crossSiteHdr := jar.BuildCookieHeaderWithContext(u, CookieRequestContext{SameOriginClient: false, Method: "GET"})
	if crossSiteHdr != "xsrf=v2" {
		t.Fatalf("P1-4 regression: JS update downgraded Secure; SameSite=None cookie: crossSite=%q", crossSiteHdr)
	}
}

func TestRegression_P1_15_SurvivingSiblingAfterDeletePreservesSecureFlag(t *testing.T) {
	u, _ := url.Parse("https://sub.app.example/")
	jar := NewProxyCookieJar()

	// Set both parent-domain and host-only Secure visible cookies on same (name, path).
	jar.SaveResponseCookies(u, []string{
		"__Secure-tok=parent; Domain=app.example; Path=/; Secure",
		"__Secure-tok=host; Path=/; Secure",
	})

	// Delete the host-only cookie; surviving parent-domain sibling MUST emit delta with Secure=true.
	deltas := jar.SaveResponseCookies(u, []string{"__Secure-tok=; Path=/; Max-Age=0; Secure"})
	if len(deltas) != 1 || deltas[0].Op != "set" || deltas[0].Value != "parent" || !deltas[0].Secure {
		t.Fatalf("P1-15 regression: surviving sibling delta lost Secure flag: %+v", deltas)
	}
}

func TestCookieJarDeterministicSerializationOrder(t *testing.T) {
	u, _ := url.Parse("http://192.0.2.10:8080/")
	jar := NewProxyCookieJar()

	// All 5 cookies share the exact same createdAt timestamp and Path=/ in one response batch.
	jar.SaveResponseCookies(u, []string{
		"c1=v1; Path=/",
		"c2=v2; Path=/",
		"c3=v3; Path=/",
		"c4=v4; Path=/",
		"c5=v5; Path=/",
	})

	want := "c1=v1; c2=v2; c3=v3; c4=v4; c5=v5"
	for i := 0; i < 200; i++ {
		got := jar.BuildCookieHeaderWithContext(u, CookieRequestContext{SameOriginClient: true, Method: "GET"})
		if got != want {
			t.Fatalf("Bug 11 regression (iter %d): unstable Cookie header order: got=%q want=%q", i, got, want)
		}
	}

	// Updating c2 in-place MUST preserve its original creation slot per RFC 6265 §5.3.
	jar.SaveResponseCookies(u, []string{"c2=v2b; Path=/"})
	wantUpdated := "c1=v1; c2=v2b; c3=v3; c4=v4; c5=v5"
	for i := 0; i < 100; i++ {
		got := jar.BuildCookieHeaderWithContext(u, CookieRequestContext{SameOriginClient: true, Method: "GET"})
		if got != wantUpdated {
			t.Fatalf("Bug 11 regression after update (iter %d): got=%q want=%q", i, got, wantUpdated)
		}
	}
}

func TestRound6_CookieLimit4096AndHttpOnlyGuardLifecycle(t *testing.T) {
	u, _ := url.Parse("https://app.example/")
	jar := NewProxyCookieJar()

	// Ticket 6: RFC 6265bis §5.6 4096-byte name+value ceiling on both server Set-Cookie and client mutations.
	// len("sz") + 4094 == 4096 -> accepted; 4095 (4097 total), 5000, 8000 -> rejected.
	val4094 := strings.Repeat("a", 4094)
	val4095 := strings.Repeat("b", 4095)
	val5000 := strings.Repeat("c", 5000)
	deltas := jar.SaveResponseCookies(u, []string{
		"sz=" + val4094 + "; Path=/",
		"over1=" + val4095 + "; Path=/",
		"over2=" + val5000 + "; Path=/",
		"longpath=1; Path=/" + strings.Repeat("p", MaxCookiePathBytes+10),
	})
	if len(deltas) != 1 || deltas[0].Name != "sz" || len(deltas[0].Value) != 4094 {
		t.Fatalf("Ticket 6 server 4096B ceiling failed: got %d deltas: %+v", len(deltas), deltas)
	}
	// Client mutation boundary: 4096 accepted, 4097 rejected.
	jar.ApplyClientMutations(u, []ClientCookieMutation{
		{Op: "set", Name: "ck", Value: strings.Repeat("x", 4094), Path: "/"},
		{Op: "set", Name: "ck_bad", Value: strings.Repeat("y", 4095), Path: "/"},
	})
	hdr := jar.BuildCookieHeaderWithContext(u, CookieRequestContext{SameOriginClient: true, Method: "GET"})
	if !strings.Contains(hdr, "ck=") || strings.Contains(hdr, "ck_bad=") {
		t.Fatalf("Ticket 6 client 4096B ceiling failed: hdr len=%d hasCk=%v hasBad=%v", len(hdr), strings.Contains(hdr, "ck="), strings.Contains(hdr, "ck_bad="))
	}

	// Ticket 5: HttpOnly value-less guard emit, snapshot priority, racing client mutation rollback, delete, and downgrade.
	dSet := jar.SaveResponseCookies(u, []string{"sid=topsecret; Path=/; HttpOnly"})
	if len(dSet) != 1 || dSet[0].Op != "set" || dSet[0].Name != "sid" || !dSet[0].HttpOnly || dSet[0].Value != "" {
		t.Fatalf("Ticket 5: expected value-less HttpOnly guard delta, got %+v", dSet)
	}
	snap := jar.ExportNonHttpOnlySnapshot(u)
	if len(snap) < 2 || !snap[0].HttpOnly || snap[0].Name != "sid" || snap[0].Value != "" {
		t.Fatalf("Ticket 5: expected HttpOnly guard first in snapshot, got %+v", snap[:min(len(snap), 3)])
	}

	// Racing JS mutation attempting to overwrite or delete HttpOnly 'sid' returns self-healing rollback deltas!
	rollbacks := jar.ApplyClientMutations(u, []ClientCookieMutation{
		{Op: "set", Name: "sid", Value: "phantom", Path: "/sub"},
	})
	if len(rollbacks) != 2 || rollbacks[0].Op != "del" || rollbacks[0].HttpOnly || rollbacks[0].Path != "/sub" ||
		rollbacks[1].Op != "set" || !rollbacks[1].HttpOnly || rollbacks[1].Value != "" || rollbacks[1].Name != "sid" {
		t.Fatalf("Ticket 5: unexpected rollback deltas on HttpOnly collision: %+v", rollbacks)
	}
	if got := jar.BuildCookieHeaderWithContext(u, CookieRequestContext{SameOriginClient: true, Method: "GET"}); !strings.Contains(got, "sid=topsecret") || strings.Contains(got, "phantom") {
		t.Fatalf("Ticket 5: HttpOnly cookie corrupted by JS mutation: %q", got)
	}

	// Downgrade HttpOnly -> visible emits del(HttpOnly) + set(visible).
	dDown := jar.SaveResponseCookies(u, []string{"sid=visible_now; Path=/"})
	if len(dDown) != 2 || dDown[0].Op != "del" || !dDown[0].HttpOnly || dDown[0].Value != "" ||
		dDown[1].Op != "set" || dDown[1].HttpOnly || dDown[1].Value != "visible_now" {
		t.Fatalf("Ticket 5: expected del(HttpOnly) + set(visible) on downgrade, got %+v", dDown)
	}

	// Re-set HttpOnly then delete without HttpOnly attribute in Set-Cookie -> emits del(HttpOnly) (and defensive visible del).
	jar.SaveResponseCookies(u, []string{"sid2=secret2; Path=/; HttpOnly"})
	dDel := jar.SaveResponseCookies(u, []string{"sid2=; Path=/; Max-Age=0"})
	if len(dDel) < 1 || dDel[0].Op != "del" || !dDel[0].HttpOnly || dDel[0].Value != "" {
		t.Fatalf("Ticket 5: expected del(HttpOnly) on Max-Age=0 deletion, got %+v", dDel)
	}
}

func TestRound9_CookieJarDualTableIsolationAndDeterministicEviction(t *testing.T) {
	u, _ := url.Parse("https://app.example/")

	// 1. R-14b: Independent 256-entry httpOnly & server-visible buckets — flooding 300 visible
	//    cookies MUST NEVER evict any HttpOnly cookie (and vice versa).
	{
		jar := NewProxyCookieJar()
		jar.SaveResponseCookies(u, []string{
			"h_auth=secret1; Path=/; HttpOnly",
			"h_csrf=secret2; Path=/; HttpOnly",
		})
		visBatch := make([]string, 300)
		for i := 0; i < 300; i++ {
			visBatch[i] = fmt.Sprintf("v%03d=val; Path=/", i)
		}
		deltas := jar.SaveResponseCookies(u, visBatch)
		hdr := jar.BuildCookieHeaderWithContext(u, CookieRequestContext{SameOriginClient: true, Method: "GET"})
		if !strings.Contains(hdr, "h_auth=secret1") || !strings.Contains(hdr, "h_csrf=secret2") {
			t.Fatalf("R-14b regression: visible cookie flood evicted HttpOnly cookies! hdr len=%d", len(hdr))
		}
		if len(jar.httpOnly) != 2 || jar.httpOnlyCount != 2 {
			t.Fatalf("expected 2 HttpOnly entries intact, got len=%d count=%d", len(jar.httpOnly), jar.httpOnlyCount)
		}
		if len(jar.visible) != MaxServerCookiesPerJar || jar.serverVisCount != MaxServerCookiesPerJar {
			t.Fatalf("expected %d visible entries, got len=%d count=%d", MaxServerCookiesPerJar, len(jar.visible), jar.serverVisCount)
		}
		// Intra-response transient victims v000..v043 MUST be pruned instead of emitting spurious "del" deltas.
		if len(deltas) != MaxServerCookiesPerJar {
			t.Fatalf("R-14b: expected exactly %d set deltas for fresh 300-cookie flood, got %d", MaxServerCookiesPerJar, len(deltas))
		}
		for idx, d := range deltas {
			wantName := fmt.Sprintf("v%03d", idx+44)
			if d.Op != "set" || d.Name != wantName {
				t.Fatalf("A-27 deterministic order mismatch at %d: got %+v want set %s", idx, d, wantName)
			}
		}

		// Reverse direction: flooding 300 HttpOnly cookies MUST NEVER evict surviving visible cookies.
		hoBatch := make([]string, 300)
		for i := 0; i < 300; i++ {
			hoBatch[i] = fmt.Sprintf("ho%03d=sec; Path=/; HttpOnly", i)
		}
		hoDeltas := jar.SaveResponseCookies(u, hoBatch)
		if len(jar.visible) != MaxServerCookiesPerJar {
			t.Fatalf("R-14b regression: HttpOnly flood evicted visible cookies (got %d)", len(jar.visible))
		}
		if len(jar.httpOnly) != MaxServerCookiesPerJar || jar.httpOnlyCount != MaxServerCookiesPerJar {
			t.Fatalf("expected %d HttpOnly entries, got len=%d count=%d", MaxServerCookiesPerJar, len(jar.httpOnly), jar.httpOnlyCount)
		}
		// Pre-existing h_auth and h_csrf WERE evicted by 300 HttpOnly cookies -> MUST emit del(HttpOnly) guards!
		delGuards := map[string]bool{}
		for _, d := range hoDeltas {
			if d.Op == "del" && d.HttpOnly {
				delGuards[d.Name] = true
			}
		}
		if !delGuards["h_auth"] || !delGuards["h_csrf"] {
			t.Fatalf("R-14b regression: evicted pre-existing HttpOnly cookies must emit del(HttpOnly) guards, got %+v", delGuards)
		}
	}

	// 2. A-27: Deterministic FIFO/LRU eviction across 20 runs (zero Go map-iteration randomness).
	for iter := 0; iter < 20; iter++ {
		jar := NewProxyCookieJar()
		batch := make([]string, 300)
		for i := 0; i < 300; i++ {
			batch[i] = fmt.Sprintf("c%03d=1; Path=/", i)
		}
		deltas := jar.SaveResponseCookies(u, batch)
		if len(deltas) != 256 || deltas[0].Name != "c044" || deltas[255].Name != "c299" {
			t.Fatalf("A-27 nondeterminism at iter %d: len=%d first=%v last=%v", iter, len(deltas), deltas[0].Name, deltas[len(deltas)-1].Name)
		}
		// Cross-response 257th cookie MUST deterministically evict c044 and emit Op:"del" for c044!
		d2 := jar.SaveResponseCookies(u, []string{"c300=1; Path=/"})
		if len(d2) != 2 || d2[0].Op != "del" || d2[0].Name != "c044" || d2[1].Op != "set" || d2[1].Name != "c300" {
			t.Fatalf("R-14b cross-response eviction delta mismatch at iter %d: %+v", iter, d2)
		}
	}

	// 3. Edge case: pre-existing cookie deleted, re-created twice, then evicted within ONE response
	//    MUST retain the original Op:"del" and remove BOTH transient Op:"set" entries.
	{
		jar := NewProxyCookieJar()
		jar.SaveResponseCookies(u, []string{"victim=old; Path=/"})
		batch := make([]string, 0, 260)
		batch = append(batch, "victim=; Path=/; Max-Age=0", "victim=tmp1; Path=/", "victim=tmp2; Path=/")
		for i := 0; i < 256; i++ {
			batch = append(batch, fmt.Sprintf("k%03d=1; Path=/", i))
		}
		deltas := jar.SaveResponseCookies(u, batch)
		foundDel := false
		for _, d := range deltas {
			if d.Name == "victim" {
				if d.Op == "set" {
					t.Fatalf("transient intra-response set for evicted victim leaked into deltas: %+v", d)
				}
				if d.Op == "del" {
					foundDel = true
				}
			}
		}
		if !foundDel {
			t.Fatalf("expected original Op:\"del\" for pre-existing victim to survive transient pruning")
		}
	}

	// 4. P1-3 Case A: Pre-existing JS client cookie overwritten by server Set-Cookie, then evicted
	//    in the SAME response -> MUST emit Op:"del" so browser CookieMirror removes the stale client entry.
	{
		jar := NewProxyCookieJar()
		jar.ApplyClientMutations(u, []ClientCookieMutation{{Op: "set", Name: "foo", Value: "client", Path: "/"}})
		batch := make([]string, 0, 257)
		batch = append(batch, "foo=server; Path=/")
		for i := 0; i < 256; i++ {
			batch = append(batch, fmt.Sprintf("k%03d=1; Path=/", i))
		}
		deltas := jar.SaveResponseCookies(u, batch)
		foundFooDel := false
		for _, d := range deltas {
			if d.Name == "foo" {
				if d.Op == "set" {
					t.Fatalf("P1-3 Case A: evicted foo must not emit Op:\"set\", got %+v", d)
				}
				if d.Op == "del" && !d.HttpOnly {
					foundFooDel = true
				}
			}
		}
		if !foundFooDel {
			t.Fatalf("P1-3 Case A regression: pre-existing client cookie overwritten & evicted in same response must emit Op:\"del\"")
		}
	}

	// 5. P1-3 Case B: Pre-existing parent-domain cookie + newly-created host-only cookie on same (name, path),
	//    BOTH evicted in the same response -> MUST emit Op:"del" (verified for both visible and HttpOnly).
	{
		subURL, _ := url.Parse("https://sub.example.com/")
		for _, isHO := range []bool{false, true} {
			jar := NewProxyCookieJar()
			hoAttr := ""
			if isHO {
				hoAttr = "; HttpOnly"
			}
			jar.SaveResponseCookies(subURL, []string{"sib=parent; Domain=example.com; Path=/" + hoAttr})
			batch := make([]string, 0, 257)
			batch = append(batch, "sib=host; Path=/"+hoAttr)
			for i := 0; i < 256; i++ {
				batch = append(batch, fmt.Sprintf("m%03d=1; Path=/%s", i, hoAttr))
			}
			deltas := jar.SaveResponseCookies(subURL, batch)
			foundDel := false
			for _, d := range deltas {
				if d.Name == "sib" && d.HttpOnly == isHO {
					if d.Op == "set" {
						t.Fatalf("P1-3 Case B (httpOnly=%v): evicted sib must not emit Op:\"set\", got %+v", isHO, d)
					}
					if d.Op == "del" {
						foundDel = true
					}
				}
			}
			if !foundDel {
				t.Fatalf("P1-3 Case B (httpOnly=%v) regression: evicting both parent & host siblings must emit Op:\"del\"", isHO)
			}
		}
	}

	// 6. P1-3 Case C: Intra-response parent-domain + host-only siblings where ONLY parent-domain is evicted
	//    -> MUST keep/re-emit Op:"set" for the surviving host-only sibling!
	{
		subURL, _ := url.Parse("https://sub.example.com/")
		jar := NewProxyCookieJar()
		batch := make([]string, 0, 257)
		batch = append(batch, "dup=parent; Domain=example.com; Path=/", "dup=host; Path=/")
		for i := 0; i < 255; i++ {
			batch = append(batch, fmt.Sprintf("p%03d=1; Path=/", i))
		}
		deltas := jar.SaveResponseCookies(subURL, batch)
		foundHostSet := false
		for _, d := range deltas {
			if d.Name == "dup" && d.Op == "set" && d.Value == "host" {
				foundHostSet = true
			}
		}
		if !foundHostSet {
			t.Fatalf("P1-3 Case C regression: evicting parent sibling wiped surviving host sibling delta!")
		}
	}

	// 7. P2-3: Byte-size eviction (MaxServerCookieBytes = 64 KiB) deterministically evicts oldest entries
	//    both on new large insertions and on in-place value growth, emitting Op:"del" for pre-existing victims.
	{
		jar := NewProxyCookieJar()
		bigVal := strings.Repeat("v", 3900)
		// 16 * ~3950 B ~= 63.2 KiB (fits within 64 KiB).
		initBatch := make([]string, 16)
		for i := 0; i < 16; i++ {
			initBatch[i] = fmt.Sprintf("b%02d=%s; Path=/", i, bigVal)
		}
		jar.SaveResponseCookies(u, initBatch)
		// Adding 17th 3900 B cookie exceeds 64 KiB and MUST deterministically evict b00 (oldest) with Op:"del".
		dBig := jar.SaveResponseCookies(u, []string{fmt.Sprintf("b16=%s; Path=/", bigVal)})
		if len(dBig) < 2 || dBig[0].Op != "del" || dBig[0].Name != "b00" {
			t.Fatalf("P2-3 byte-size eviction regression: expected del b00 first, got %+v", dBig)
		}
		if jar.serverVisBytes > MaxServerCookieBytes {
			t.Fatalf("serverVisBytes %d exceeded MaxServerCookieBytes %d", jar.serverVisBytes, MaxServerCookieBytes)
		}
		// In-place growth of a small pre-existing cookie to 3900 B MUST evict b01 (next oldest) with Op:"del".
		jar.SaveResponseCookies(u, []string{"grow=1; Path=/"})
		dGrow := jar.SaveResponseCookies(u, []string{"grow=" + bigVal + "; Path=/"})
		foundB01Del := false
		for _, d := range dGrow {
			if d.Op == "del" && d.Name == "b01" {
				foundB01Del = true
			}
		}
		if !foundB01Del {
			t.Fatalf("P2-3 in-place byte-growth eviction regression: expected del b01, got %+v", dGrow)
		}
	}

	// 8. P2-1: ApplyClientMutations syncs client-pool evictions (>128 count and >16 KiB bytes) back via
	//    rollbackDeltas, while skipping intra-batch re-created client entries.
	{
		// 8a. Count eviction (>128 client entries) emits Op:"del" for oldest js000.
		jar := NewProxyCookieJar()
		for batchStart := 0; batchStart < MaxClientCookiesPerJar; batchStart += MaxClientMutationsPerCall {
			muts := make([]ClientCookieMutation, 0, MaxClientMutationsPerCall)
			for i := batchStart; i < batchStart+MaxClientMutationsPerCall && i < MaxClientCookiesPerJar; i++ {
				muts = append(muts, ClientCookieMutation{Op: "set", Name: fmt.Sprintf("js%03d", i), Value: "1", Path: "/"})
			}
			if rb := jar.ApplyClientMutations(u, muts); len(rb) != 0 {
				t.Fatalf("unexpected rollback before client pool filled: %+v", rb)
			}
		}
		rbCount := jar.ApplyClientMutations(u, []ClientCookieMutation{{Op: "set", Name: "js128", Value: "1", Path: "/"}})
		if len(rbCount) != 1 || rbCount[0].Op != "del" || rbCount[0].Name != "js000" || rbCount[0].HttpOnly {
			t.Fatalf("P2-1 count eviction regression: expected single del js000, got %+v", rbCount)
		}

		// 8b. Intra-batch eviction + immediate re-set of js001 MUST NOT emit a clobbering del for js001.
		rbReset := jar.ApplyClientMutations(u, []ClientCookieMutation{
			{Op: "set", Name: "js129", Value: "1", Path: "/"},       // evicts js001
			{Op: "set", Name: "js001", Value: "revived", Path: "/"}, // revives js001 (evicts js002)
		})
		foundJs001Del := false
		foundJs002Del := false
		for _, d := range rbReset {
			if d.Name == "js001" && d.Op == "del" {
				foundJs001Del = true
			}
			if d.Name == "js002" && d.Op == "del" {
				foundJs002Del = true
			}
		}
		if foundJs001Del || !foundJs002Del {
			t.Fatalf("P2-1 intra-batch revive mismatch: foundJs001Del=%v foundJs002Del=%v deltas=%+v", foundJs001Del, foundJs002Del, rbReset)
		}

		// 8c. Byte eviction (>16 KiB client pool) emits Op:"del" for oldest big client cookie.
		jarB := NewProxyCookieJar()
		big := strings.Repeat("z", 3500)
		jarB.ApplyClientMutations(u, []ClientCookieMutation{
			{Op: "set", Name: "cb0", Value: big, Path: "/"},
			{Op: "set", Name: "cb1", Value: big, Path: "/"},
			{Op: "set", Name: "cb2", Value: big, Path: "/"},
			{Op: "set", Name: "cb3", Value: big, Path: "/"},
		})
		rbBytes := jarB.ApplyClientMutations(u, []ClientCookieMutation{{Op: "set", Name: "cb4", Value: big, Path: "/"}})
		if len(rbBytes) != 1 || rbBytes[0].Op != "del" || rbBytes[0].Name != "cb0" {
			t.Fatalf("P2-1 byte eviction regression: expected single del cb0, got %+v", rbBytes)
		}

		// 8d. Client eviction with surviving parent-domain fromServer sibling restores authoritative server cookie,
		//     while skipping Secure server siblings on non-secure origins (defense-in-depth).
		subHTTPS, _ := url.Parse("https://sub.example.com/")
		subHTTP, _ := url.Parse("http://sub.example.com/")
		jarSib := NewProxyCookieJar()
		// Seed client cookie `sh=cli` first (oldest in client bucket), then add non-Secure server parent-domain `sh=srv`.
		jarSib.ApplyClientMutations(subHTTPS, []ClientCookieMutation{{Op: "set", Name: "sh", Value: "cli", Path: "/"}})
		jarSib.SaveResponseCookies(subHTTPS, []string{"sh=srv; Domain=example.com; Path=/"})
		// Fill remaining 127 client slots, then evict `sh=cli` -> must emit Op:"set" sh=srv!
		for i := 1; i < MaxClientCookiesPerJar; i += MaxClientMutationsPerCall {
			muts := make([]ClientCookieMutation, 0, MaxClientMutationsPerCall)
			for j := i; j < i+MaxClientMutationsPerCall && j < MaxClientCookiesPerJar; j++ {
				muts = append(muts, ClientCookieMutation{Op: "set", Name: fmt.Sprintf("fill%03d", j), Value: "1", Path: "/"})
			}
			jarSib.ApplyClientMutations(subHTTPS, muts)
		}
		rbSib := jarSib.ApplyClientMutations(subHTTPS, []ClientCookieMutation{{Op: "set", Name: "overflow", Value: "1", Path: "/"}})
		if len(rbSib) != 1 || rbSib[0].Op != "set" || rbSib[0].Name != "sh" || rbSib[0].Value != "srv" {
			t.Fatalf("P2-1 sibling restore on HTTPS failed: got %+v", rbSib)
		}
		// Defense-in-depth: on plain HTTP (non-secure origin), a Secure parent-domain sibling MUST NOT be exposed -> emits Op:"del".
		jarHTTP := NewProxyCookieJar()
		jarHTTP.ApplyClientMutations(subHTTP, []ClientCookieMutation{{Op: "set", Name: "sh2", Value: "cli", Path: "/"}})
		jarHTTP.upsertLocked(cookieKey{domain: "example.com", path: "/", name: "sh2"}, &storedCookie{
			name:       "sh2",
			value:      "srvsec",
			domain:     "example.com",
			hostOnly:   false,
			path:       "/",
			secure:     true,
			fromServer: true,
		})
		for i := 1; i < MaxClientCookiesPerJar; i += MaxClientMutationsPerCall {
			muts := make([]ClientCookieMutation, 0, MaxClientMutationsPerCall)
			for j := i; j < i+MaxClientMutationsPerCall && j < MaxClientCookiesPerJar; j++ {
				muts = append(muts, ClientCookieMutation{Op: "set", Name: fmt.Sprintf("hf%03d", j), Value: "1", Path: "/"})
			}
			jarHTTP.ApplyClientMutations(subHTTP, muts)
		}
		rbHTTP := jarHTTP.ApplyClientMutations(subHTTP, []ClientCookieMutation{{Op: "set", Name: "hover", Value: "1", Path: "/"}})
		if len(rbHTTP) != 1 || rbHTTP[0].Op != "del" || rbHTTP[0].Name != "sh2" {
			t.Fatalf("P2-1 non-secure origin must not restore Secure server sibling, got %+v", rbHTTP)
		}
	}
}

func TestA206_DeterministicCookieSnapshotAndInheritanceOrder(t *testing.T) {
	u, _ := url.Parse("https://sub.example.com/")
	// Run multiple trials to expose Go map iteration randomization on unfixed code.
	for trial := 0; trial < 32; trial++ {
		jar := NewProxyCookieJar()
		jar.SaveResponseCookies(u, []string{
			"tok=parent_val; Domain=example.com; Path=/; Secure; SameSite=Strict",
			"tok=host_val; Path=/; Secure; SameSite=None",
		})
		// 1. ExportNonHttpOnlySnapshot must deduplicate (tok, /) and deterministically emit host_val (hostOnly wins).
		snap := jar.ExportNonHttpOnlySnapshot(u)
		tokMatches := 0
		for _, d := range snap {
			if d.Name == "tok" && d.Path == "/" && !d.HttpOnly {
				tokMatches++
				if d.Value != "host_val" {
					t.Fatalf("A2-06 regression (trial %d): expected deterministic hostOnly snapshot 'host_val', got %q", trial, d.Value)
				}
			}
		}
		if tokMatches != 1 {
			t.Fatalf("A2-06 regression (trial %d): expected 1 deduplicated snapshot entry for (tok, /), got %d", trial, tokMatches)
		}

		// 2. ApplyClientMutations updating (tok, /) must deterministically inherit hostOnly SameSite=None (not parent Strict).
		jar.ApplyClientMutations(u, []ClientCookieMutation{
			{Op: "set", Name: "tok", Value: "js_updated", Path: "/", Secure: true},
		})
		// Cross-site request sends cookie ONLY when SameSite=None + Secure was inherited!
		crossHdr := jar.BuildCookieHeaderWithContext(u, CookieRequestContext{Method: "GET", SameOriginClient: false})
		if crossHdr != "tok=js_updated" {
			t.Fatalf("A2-06 regression (trial %d): expected inherited SameSite=None from hostOnly cookie, cross-site Cookie=%q", trial, crossHdr)
		}
	}
}
