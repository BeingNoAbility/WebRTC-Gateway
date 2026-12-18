package proxy

import (
	"crypto/rand"
	"encoding/base64"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"golang.org/x/net/publicsuffix"
)

const (
	// Server-authored Set-Cookie quotas (isolated from JS client writes).
	MaxServerCookiesPerJar = 256
	MaxServerCookieBytes   = 64 * 1024

	// Browser JS document.cookie quotas (can NEVER evict or shadow HttpOnly/server cookies).
	MaxClientCookiesPerJar    = 128
	MaxClientCookieBytes      = 16 * 1024
	MaxClientMutationsPerCall = 32
	MaxCookiePathBytes        = 1024
	MaxCookieNameBytes        = 255
	// RFC 6265bis §5.6 single-cookie name+value ceiling (matches Chromium/Firefox 4096-octet cap).
	MaxCookieNameValueBytes = 4096

	// Bounded serialized Cookie: header budgets (prevents JS-triggered 431 DoS against 8K/16K upstreams).
	MaxSerializedCookieHeaderBytes = 16 * 1024
	MaxSerializedClientCookieBytes = 4 * 1024

	MaxCookieMaxAgeSeconds  = 400 * 24 * 3600 // RFC 6265bis 400-day cap
	MaxCookieSessions       = 1024
	OwnerCookieSessionCap   = 256
	GuestCookieSessionCap   = 768
	CookieSessionIdleExpiry = 2 * time.Hour
)

// CookieDelta describes one validated target cookie update sent to the browser's in-memory mirror.
// When HttpOnly is true, Value is ALWAYS empty — the entry acts strictly as a value-less guard so
// browser `document.cookie` / `window.cookieStore` reject colliding JS writes per RFC 6265bis §5.7.
type CookieDelta struct {
	Op       string `json:"op"` // "set" or "del"
	Name     string `json:"name"`
	Value    string `json:"value,omitempty"`
	Path     string `json:"path"`
	Expires  int64  `json:"expires,omitempty"` // unix ms (0 = session cookie)
	Secure   bool   `json:"secure,omitempty"`
	HttpOnly bool   `json:"httpOnly,omitempty"`
}

// ClientCookieMutation describes a JS `document.cookie = ...` write or deletion sent from browser.
type ClientCookieMutation struct {
	Op      string `json:"op"` // "set" or "del"
	Name    string `json:"name"`
	Value   string `json:"value,omitempty"`
	Path    string `json:"path,omitempty"`
	Expires int64  `json:"expires,omitempty"` // unix ms (0 = session cookie)
	Secure  bool   `json:"secure,omitempty"`
}

// CookieRequestContext carries FetchCtx-derived SameSite context.
// Zero value is Fail-Closed (`SameOriginClient == false` => treated as cross-site).
type CookieRequestContext struct {
	Method           string
	SameOriginClient bool
}

type storedCookie struct {
	name         string
	value        string
	quoted       bool
	domain       string
	hostOnly     bool
	path         string
	secure       bool
	httpOnly     bool
	sameSite     http.SameSite
	fromServer   bool
	expires      time.Time
	hasExpiry    bool
	createdAt    time.Time
	createSeq    uint64
	lastAccessed time.Time
}

func (c *storedCookie) byteSize() int {
	return len(c.name) + len(c.value) + len(c.domain) + len(c.path) + 32
}

func (c *storedCookie) wireValue() string {
	if c.quoted {
		return `"` + c.value + `"`
	}
	return c.value
}

type cookieKey struct {
	domain string
	path   string
	name   string
}

type cookieBucket uint8

const (
	bucketHttpOnly cookieBucket = iota
	bucketServerVisible
	bucketClientVisible
)

func cookieBucketOf(fromServer, httpOnly bool) cookieBucket {
	if httpOnly {
		return bucketHttpOnly
	}
	if fromServer {
		return bucketServerVisible
	}
	return bucketClientVisible
}

// ProxyCookieJar is the authoritative RFC 6265bis cookie store on the Go Agent,
// structurally split along the security boundary with independent per-pool quotas:
//   - httpOnly: server-only cookies (256 entries / 64 KiB; invisible to JS/CookieMirror,
//     immune to JS mutation, path-shadowing, or eviction by visible cookie floods).
//   - visible: non-HttpOnly cookies split into independent server-visible (256 / 64 KiB)
//     and client-JS (128 / 16 KiB) quotas so JS can never evict server-authored entries and
//     on non-secure origins cannot overwrite Secure entries per RFC 6265bis §5.7.
type ProxyCookieJar struct {
	mu             sync.RWMutex
	httpOnly       map[cookieKey]*storedCookie
	visible        map[cookieKey]*storedCookie
	httpOnlyCount  int
	httpOnlyBytes  int
	serverVisCount int
	serverVisBytes int
	clientCount    int
	clientBytes    int
	nextSeq        uint64
}

func NewProxyCookieJar() *ProxyCookieJar {
	return &ProxyCookieJar{
		httpOnly: make(map[cookieKey]*storedCookie),
		visible:  make(map[cookieKey]*storedCookie),
	}
}

func (j *ProxyCookieJar) tableFor(httpOnly bool) map[cookieKey]*storedCookie {
	if httpOnly {
		return j.httpOnly
	}
	return j.visible
}

func (j *ProxyCookieJar) adjustBucket(bucket cookieBucket, deltaCount, deltaBytes int) {
	switch bucket {
	case bucketHttpOnly:
		j.httpOnlyCount += deltaCount
		j.httpOnlyBytes += deltaBytes
	case bucketServerVisible:
		j.serverVisCount += deltaCount
		j.serverVisBytes += deltaBytes
	default:
		j.clientCount += deltaCount
		j.clientBytes += deltaBytes
	}
}

func (j *ProxyCookieJar) bucketLimits(bucket cookieBucket) (maxCount, maxBytes int) {
	switch bucket {
	case bucketHttpOnly, bucketServerVisible:
		return MaxServerCookiesPerJar, MaxServerCookieBytes
	default:
		return MaxClientCookiesPerJar, MaxClientCookieBytes
	}
}

func (j *ProxyCookieJar) bucketStats(bucket cookieBucket) (count, totalBytes int) {
	switch bucket {
	case bucketHttpOnly:
		return j.httpOnlyCount, j.httpOnlyBytes
	case bucketServerVisible:
		return j.serverVisCount, j.serverVisBytes
	default:
		return j.clientCount, j.clientBytes
	}
}

func (j *ProxyCookieJar) deleteEntryLocked(tbl map[cookieKey]*storedCookie, k cookieKey) {
	if existing, ok := tbl[k]; ok {
		j.adjustBucket(cookieBucketOf(existing.fromServer, existing.httpOnly), -1, -existing.byteSize())
		delete(tbl, k)
	}
}

func (j *ProxyCookieJar) pruneExpiredLocked(now time.Time) {
	for _, tbl := range []map[cookieKey]*storedCookie{j.httpOnly, j.visible} {
		for k, c := range tbl {
			if c.hasExpiry && !c.expires.After(now) {
				j.adjustBucket(cookieBucketOf(c.fromServer, c.httpOnly), -1, -c.byteSize())
				delete(tbl, k)
			}
		}
	}
}

// evictOldestLocked performs an allocation-free linear scan (<= 256 entries, < 1µs) to free space
// strictly within the caller's isolated bucket (visible floods can NEVER evict HttpOnly cookies,
// and client JS writes can NEVER evict server cookies). Ties on equal lastAccessed are broken
// deterministically by monotonic createSeq (oldest created first per RFC 6265 §5.3).
func (j *ProxyCookieJar) evictOldestLocked(bucket cookieBucket, needCount, needBytes int, protect cookieKey) []*storedCookie {
	maxCount, maxBytes := j.bucketLimits(bucket)
	tbl := j.visible
	if bucket == bucketHttpOnly {
		tbl = j.httpOnly
	}
	var evicted []*storedCookie
	for {
		cnt, bytes := j.bucketStats(bucket)
		if cnt+needCount <= maxCount && bytes+needBytes <= maxBytes {
			return evicted
		}
		var victimKey cookieKey
		var victim *storedCookie
		for k, c := range tbl {
			if cookieBucketOf(c.fromServer, c.httpOnly) != bucket || k == protect {
				continue
			}
			if victim == nil ||
				c.lastAccessed.Before(victim.lastAccessed) ||
				(c.lastAccessed.Equal(victim.lastAccessed) && c.createSeq < victim.createSeq) {
				victimKey = k
				victim = c
			}
		}
		if victim == nil {
			return evicted
		}
		evicted = append(evicted, victim)
		j.deleteEntryLocked(tbl, victimKey)
	}
}

func (j *ProxyCookieJar) upsertLocked(key cookieKey, entry *storedCookie) (bool, []*storedCookie) {
	tbl := j.tableFor(entry.httpOnly)
	bucket := cookieBucketOf(entry.fromServer, entry.httpOnly)
	maxCount, maxBytes := j.bucketLimits(bucket)

	if existing, exists := tbl[key]; exists && existing.fromServer == entry.fromServer {
		deltaBytes := entry.byteSize() - existing.byteSize()
		_, bytes := j.bucketStats(bucket)
		var evicted []*storedCookie
		if bytes+deltaBytes > maxBytes {
			evicted = j.evictOldestLocked(bucket, 0, deltaBytes, key)
		}
		_, bytes = j.bucketStats(bucket)
		if bytes+deltaBytes <= maxBytes {
			entry.createdAt = existing.createdAt
			entry.createSeq = existing.createSeq
			j.adjustBucket(bucket, 0, deltaBytes)
			tbl[key] = entry
			return true, evicted
		}
		return false, evicted
	}

	cnt, bytes := j.bucketStats(bucket)
	var evicted []*storedCookie
	if cnt+1 > maxCount || bytes+entry.byteSize() > maxBytes {
		evicted = j.evictOldestLocked(bucket, 1, entry.byteSize(), key)
	}
	cnt, bytes = j.bucketStats(bucket)
	if cnt+1 <= maxCount && bytes+entry.byteSize() <= maxBytes {
		if existing, exists := tbl[key]; exists {
			j.adjustBucket(cookieBucketOf(existing.fromServer, existing.httpOnly), -1, -existing.byteSize())
		}
		j.nextSeq++
		entry.createSeq = j.nextSeq
		tbl[key] = entry
		j.adjustBucket(bucket, 1, entry.byteSize())
		return true, evicted
	}
	return false, evicted
}

// isLoopbackHost returns true for W3C Secure Contexts potentially trustworthy loopback hosts.
func isLoopbackHost(host string) bool {
	h := strings.ToLower(strings.Trim(host, "[]"))
	if h == "localhost" || strings.HasSuffix(h, ".localhost") {
		return true
	}
	if ip, err := netip.ParseAddr(h); err == nil && ip.IsLoopback() {
		return true
	}
	return false
}

// IsSecureCookieOrigin implements RFC 6265bis / W3C Secure Contexts trustworthy origin matching.
func IsSecureCookieOrigin(u *url.URL) bool {
	if u == nil {
		return false
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme == "https" || scheme == "wss" {
		return true
	}
	return isLoopbackHost(u.Hostname())
}

func isSecureCookieOrigin(u *url.URL) bool {
	return IsSecureCookieOrigin(u)
}

func cookieDomainsOverlap(domA string, hostOnlyA bool, domB string, hostOnlyB bool) bool {
	return cookieDomainMatches(domA, domB, hostOnlyB) || cookieDomainMatches(domB, domA, hostOnlyA)
}

func isValidCookieName(s string) bool {
	if len(s) == 0 || len(s) > MaxCookieNameBytes {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') {
			continue
		}
		switch c {
		case '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~':
		default:
			return false
		}
	}
	return true
}

// isValidClientCookieValue enforces browser-aligned document.cookie hygiene (matching TS
// parseDocumentCookieAssignment and Go TLV header validation): allows printable ASCII, spaces,
// commas, JSON punctuation, and valid UTF-8 while strictly rejecting CTLs (< 0x20, 0x7F) and ';'.
func isValidClientCookieValue(v string) bool {
	if len(v) > 4096 || !utf8.ValidString(v) {
		return false
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		if c < 0x20 || c == 0x7f || c == ';' {
			return false
		}
	}
	return true
}

func isValidClientCookiePath(p string) bool {
	if len(p) == 0 || len(p) > MaxCookiePathBytes || p[0] != '/' {
		return false
	}
	for i := 0; i < len(p); i++ {
		c := p[i]
		if c < 0x20 || c == 0x7f || c == ';' {
			return false
		}
	}
	return true
}

// SaveResponseCookies validates and stores Set-Cookie headers from reqURL and returns validated
// non-HttpOnly CookieDeltas for the browser's in-memory mirror.
// When an HttpOnly cookie is set/deleted, any pre-existing visible cookies with the same name
// on overlapping domains (any path) are swept to eliminate pre-login path-shadowing.
func (j *ProxyCookieJar) SaveResponseCookies(reqURL *url.URL, rawSetCookies []string) []CookieDelta {
	if reqURL == nil || len(rawSetCookies) == 0 {
		return nil
	}
	reqHost := strings.ToLower(reqURL.Hostname())
	isSecureOrigin := isSecureCookieOrigin(reqURL)
	now := time.Now()

	dummyResp := &http.Response{Header: http.Header{"Set-Cookie": rawSetCookies}}
	parsed := dummyResp.Cookies()
	if len(parsed) == 0 {
		return nil
	}

	var deltas []CookieDelta
	j.mu.Lock()
	defer j.mu.Unlock()

	j.pruneExpiredLocked(now)

	type deltaKey struct {
		name     string
		path     string
		httpOnly bool
	}
	preExisting := make(map[deltaKey]struct{}, len(j.httpOnly)+len(j.visible))
	for _, c := range j.httpOnly {
		if cookieDomainMatches(reqHost, c.domain, c.hostOnly) {
			preExisting[deltaKey{name: c.name, path: c.path, httpOnly: true}] = struct{}{}
		}
	}
	for _, c := range j.visible {
		if cookieDomainMatches(reqHost, c.domain, c.hostOnly) {
			preExisting[deltaKey{name: c.name, path: c.path, httpOnly: false}] = struct{}{}
		}
	}

	sweepVisibleCookies := func(name, dom string, hostOnly bool, clientOnly bool) {
		for k, existing := range j.visible {
			if clientOnly && existing.fromServer {
				continue
			}
			if existing.name == name && cookieDomainsOverlap(existing.domain, existing.hostOnly, dom, hostOnly) {
				j.deleteEntryLocked(j.visible, k)
				deltas = append(deltas, CookieDelta{Op: "del", Name: existing.name, Path: existing.path})
			}
		}
	}

	emitVisibleDeltaAfterDelete := func(name, cPath string) {
		// If a surviving sibling exists on the same (name, path) for reqHost, deterministically
		// pick the most specific domain (hostOnly > longer domain > newest createSeq > domain) and emit "set".
		var chosen *storedCookie
		for _, surv := range j.visible {
			if surv.name == name && surv.path == cPath && cookieDomainMatches(reqHost, surv.domain, surv.hostOnly) {
				if chosen == nil || isMoreSpecificVisibleCookie(surv, chosen) {
					chosen = surv
				}
			}
		}
		if chosen != nil {
			var expMs int64
			if chosen.hasExpiry {
				expMs = chosen.expires.UnixMilli()
			}
			deltas = append(deltas, CookieDelta{
				Op:      "set",
				Name:    chosen.name,
				Value:   chosen.wireValue(),
				Path:    chosen.path,
				Expires: expMs,
				Secure:  chosen.secure,
			})
			return
		}
		deltas = append(deltas, CookieDelta{Op: "del", Name: name, Path: cPath})
	}

	emitHttpOnlyGuardAfterDelete := func(name, cPath string) {
		var chosen *storedCookie
		for _, surv := range j.httpOnly {
			if surv.name == name && surv.path == cPath && cookieDomainMatches(reqHost, surv.domain, surv.hostOnly) {
				if chosen == nil || !surv.hasExpiry || (chosen.hasExpiry && surv.expires.After(chosen.expires)) {
					chosen = surv
				}
			}
		}
		if chosen != nil {
			var expMs int64
			if chosen.hasExpiry {
				expMs = chosen.expires.UnixMilli()
			}
			deltas = append(deltas, CookieDelta{
				Op:       "set",
				Name:     chosen.name,
				Path:     chosen.path,
				Expires:  expMs,
				HttpOnly: true,
			})
			return
		}
		deltas = append(deltas, CookieDelta{Op: "del", Name: name, Path: cPath, HttpOnly: true})
	}

	// pruneTransientSetDeltas removes intra-response Op:"set" entries for an evicted cookie that
	// was created inside this same SaveResponseCookies call (never sent to the browser), preserving
	// any earlier Op:"del" for the same (name, path, httpOnly).
	pruneTransientSetDeltas := func(name, cPath string, httpOnly bool) {
		cut := -1
		for i := len(deltas) - 1; i >= 0; i-- {
			d := deltas[i]
			if d.Name == name && d.Path == cPath && d.HttpOnly == httpOnly {
				if d.Op == "del" {
					cut = i
					break
				}
			}
		}
		writeIdx := cut + 1
		for i := cut + 1; i < len(deltas); i++ {
			d := deltas[i]
			if d.Op == "set" && d.Name == name && d.Path == cPath && d.HttpOnly == httpOnly {
				continue
			}
			deltas[writeIdx] = d
			writeIdx++
		}
		deltas = deltas[:writeIdx]
	}

	hasActiveDel := func(name, cPath string, httpOnly bool) bool {
		for i := len(deltas) - 1; i >= 0; i-- {
			d := deltas[i]
			if d.Name == name && d.Path == cPath && d.HttpOnly == httpOnly {
				return d.Op == "del"
			}
		}
		return false
	}

	hasMatchingSurvivor := func(name, cPath string, httpOnly bool) bool {
		tbl := j.tableFor(httpOnly)
		for _, surv := range tbl {
			if surv.name == name && surv.path == cPath && cookieDomainMatches(reqHost, surv.domain, surv.hostOnly) {
				return true
			}
		}
		return false
	}

	emitEvictions := func(evicted []*storedCookie) {
		for _, ev := range evicted {
			if !cookieDomainMatches(reqHost, ev.domain, ev.hostOnly) {
				continue
			}
			pruneTransientSetDeltas(ev.name, ev.path, ev.httpOnly)
			if hasMatchingSurvivor(ev.name, ev.path, ev.httpOnly) {
				// Another sibling on (reqHost, name, path) still survives in this table:
				// re-emit its authoritative set/guard delta so Mirror never drops the survivor.
				if ev.httpOnly {
					emitHttpOnlyGuardAfterDelete(ev.name, ev.path)
				} else {
					emitVisibleDeltaAfterDelete(ev.name, ev.path)
				}
				continue
			}
			dk := deltaKey{name: ev.name, path: ev.path, httpOnly: ev.httpOnly}
			if _, existed := preExisting[dk]; existed && !hasActiveDel(ev.name, ev.path, ev.httpOnly) {
				if ev.httpOnly {
					emitHttpOnlyGuardAfterDelete(ev.name, ev.path)
				} else {
					emitVisibleDeltaAfterDelete(ev.name, ev.path)
				}
			}
		}
	}

	for _, c := range parsed {
		if !isValidCookieName(c.Name) {
			continue
		}
		rawDomainAttr := strings.TrimSpace(c.Domain)
		dom, hostOnly, ok := validateCookieDomain(reqHost, rawDomainAttr)
		if !ok {
			continue
		}
		explicitPath := c.Path
		cPath := explicitPath
		if cPath == "" || !strings.HasPrefix(cPath, "/") {
			cPath = defaultCookiePath(reqURL.Path)
		}
		if len(cPath) > MaxCookiePathBytes {
			continue
		}

		lowerName := strings.ToLower(c.Name)
		if strings.HasPrefix(lowerName, "__secure-") && (!c.Secure || !isSecureOrigin) {
			continue
		}
		if strings.HasPrefix(lowerName, "__host-") {
			if !c.Secure || !isSecureOrigin || rawDomainAttr != "" || !hostOnly || explicitPath != "/" {
				continue
			}
		}
		if c.SameSite == http.SameSiteNoneMode && !c.Secure {
			continue
		}

		var expires time.Time
		hasExpiry := false
		if c.MaxAge < 0 {
			expires = now.Add(-time.Second)
			hasExpiry = true
		} else if c.MaxAge > 0 {
			ma := c.MaxAge
			if ma > MaxCookieMaxAgeSeconds {
				ma = MaxCookieMaxAgeSeconds
			}
			expires = now.Add(time.Duration(ma) * time.Second)
			hasExpiry = true
		} else if !c.Expires.IsZero() {
			maxExp := now.Add(time.Duration(MaxCookieMaxAgeSeconds) * time.Second)
			expires = c.Expires
			if expires.After(maxExp) {
				expires = maxExp
			}
			hasExpiry = true
		}

		key := cookieKey{domain: dom, path: cPath, name: c.Name}

		// RFC 6265bis §5.7 "Leave Secure Cookies Alone": non-trustworthy origin MUST NOT overwrite
		// or delete an existing Secure cookie, nor mint a Secure cookie.
		if !isSecureOrigin {
			if existing, exists := j.httpOnly[key]; exists && existing.secure {
				continue
			}
			if existing, exists := j.visible[key]; exists && existing.secure {
				continue
			}
			if c.Secure {
				continue
			}
		}

		_, wasVisible := j.visible[key]
		_, wasHttpOnly := j.httpOnly[key]
		isDelete := hasExpiry && !expires.After(now)
		if isDelete {
			j.deleteEntryLocked(j.httpOnly, key)
			j.deleteEntryLocked(j.visible, key)
			if c.HttpOnly || wasHttpOnly {
				emitHttpOnlyGuardAfterDelete(c.Name, cPath)
			}
			if !c.HttpOnly || wasVisible {
				emitVisibleDeltaAfterDelete(c.Name, cPath)
			}
			if c.HttpOnly {
				sweepVisibleCookies(c.Name, dom, hostOnly, false)
			} else if c.Secure {
				sweepVisibleCookies(c.Name, dom, hostOnly, true)
			}
			continue
		}

		entry := &storedCookie{
			name:         c.Name,
			value:        c.Value,
			quoted:       c.Quoted,
			domain:       dom,
			hostOnly:     hostOnly,
			path:         cPath,
			secure:       c.Secure,
			httpOnly:     c.HttpOnly,
			sameSite:     c.SameSite,
			fromServer:   true,
			expires:      expires,
			hasExpiry:    hasExpiry,
			createdAt:    now,
			lastAccessed: now,
		}
		// RFC 6265bis §5.6: reject cookies whose name + wire value exceed 4096 octets (browser parity).
		if len(entry.name)+len(entry.wireValue()) > MaxCookieNameValueBytes {
			continue
		}

		inserted, evicted := j.upsertLocked(key, entry)
		emitEvictions(evicted)
		if !inserted {
			continue
		}

		var expMs int64
		if hasExpiry {
			expMs = expires.UnixMilli()
		}
		if c.HttpOnly {
			// Upgrading non-HttpOnly -> HttpOnly or setting HttpOnly: remove any visible entry,
			// scrub mirror, and emit a value-less HttpOnly guard so JS writes fail closed synchronously.
			if wasVisible {
				j.deleteEntryLocked(j.visible, key)
				deltas = append(deltas, CookieDelta{Op: "del", Name: c.Name, Path: cPath})
			}
			sweepVisibleCookies(c.Name, dom, hostOnly, false)
			deltas = append(deltas, CookieDelta{
				Op:       "set",
				Name:     c.Name,
				Path:     cPath,
				Expires:  expMs,
				HttpOnly: true,
			})
		} else {
			// Downgrading HttpOnly -> non-HttpOnly on exact key removes old httpOnly record & guard.
			if wasHttpOnly {
				j.deleteEntryLocked(j.httpOnly, key)
				emitHttpOnlyGuardAfterDelete(c.Name, cPath)
			}
			if c.Secure {
				// Sweep any lower-privilege pre-login JS cookies shadowing this Secure server cookie on other paths.
				for k, existing := range j.visible {
					if k == key || existing.fromServer {
						continue
					}
					if existing.name == c.Name && cookieDomainsOverlap(existing.domain, existing.hostOnly, dom, hostOnly) {
						j.deleteEntryLocked(j.visible, k)
						deltas = append(deltas, CookieDelta{Op: "del", Name: existing.name, Path: existing.path})
					}
				}
			}
			deltas = append(deltas, CookieDelta{
				Op:      "set",
				Name:    c.Name,
				Value:   entry.wireValue(),
				Path:    cPath,
				Expires: expMs,
				Secure:  entry.secure,
			})
		}
	}

	return deltas
}

// ApplyClientMutations applies browser JS `document.cookie` writes and deletions billed to the
// isolated client quota and returns self-healing rollback CookieDeltas whenever a client write
// raced with and was blocked by an authoritative HttpOnly cookie.
//   - HttpOnly table is structurally untouchable (never mutated, shadowed, or evicted by JS).
//   - On non-secure origins, existing Secure visible cookies are protected (RFC 6265bis §5.7).
//   - On secure origins (HTTPS/loopback), JS may legitimately update/delete non-HttpOnly Secure
//     cookies (e.g. csrftoken / XSRF-TOKEN), eliminating CookieMirror split-brain (H-18 / M-13).
func (j *ProxyCookieJar) ApplyClientMutations(targetURL *url.URL, muts []ClientCookieMutation) []CookieDelta {
	if targetURL == nil || len(muts) == 0 {
		return nil
	}
	if len(muts) > MaxClientMutationsPerCall {
		muts = muts[:MaxClientMutationsPerCall]
	}
	reqHost := strings.ToLower(targetURL.Hostname())
	isSecureOrigin := isSecureCookieOrigin(targetURL)
	now := time.Now()

	var rollbackDeltas []CookieDelta
	var evictedClient []*storedCookie
	j.mu.Lock()
	defer j.mu.Unlock()
	j.pruneExpiredLocked(now)

	deleteVisibleMatching := func(name, cPath string) {
		for k, existing := range j.visible {
			if existing.name == name && existing.path == cPath && cookieDomainMatches(reqHost, existing.domain, existing.hostOnly) {
				if existing.secure && !isSecureOrigin {
					continue
				}
				j.deleteEntryLocked(j.visible, k)
			}
		}
	}

	for _, m := range muts {
		name := strings.TrimSpace(m.Name)
		if !isValidCookieName(name) {
			continue
		}
		cPath := m.Path
		if cPath == "" {
			cPath = defaultCookiePath(targetURL.Path)
		}
		if !isValidClientCookiePath(cPath) {
			continue
		}
		if m.Secure && !isSecureOrigin {
			continue
		}
		// RFC 6265bis §4.1.3: enforce __Secure- and __Host- prefix invariants using wire Secure flag.
		lowerName := strings.ToLower(name)
		if strings.HasPrefix(lowerName, "__secure-") && (!isSecureOrigin || !m.Secure) {
			continue
		}
		if strings.HasPrefix(lowerName, "__host-") && (!isSecureOrigin || !m.Secure || cPath != "/") {
			continue
		}

		// Structural HttpOnly boundary: JS can NEVER shadow or mutate any HttpOnly cookie on any path.
		// Emit a self-healing rollback delta (delete visible phantom + re-assert value-less guard)
		// so concurrent login/document.cookie races never leave phantom entries in CookieMirror.
		var blocker *storedCookie
		for _, existing := range j.httpOnly {
			if existing.name == name && cookieDomainMatches(reqHost, existing.domain, existing.hostOnly) {
				if blocker == nil || !existing.hasExpiry || (blocker.hasExpiry && existing.expires.After(blocker.expires)) {
					blocker = existing
				}
			}
		}
		if blocker != nil {
			var blockerExpMs int64
			if blocker.hasExpiry {
				blockerExpMs = blocker.expires.UnixMilli()
			}
			rollbackDeltas = append(rollbackDeltas,
				CookieDelta{Op: "del", Name: name, Path: cPath},
				CookieDelta{Op: "set", Name: name, Path: blocker.path, Expires: blockerExpMs, HttpOnly: true},
			)
			continue
		}

		if m.Op == "del" {
			deleteVisibleMatching(name, cPath)
			continue
		}

		if m.Op == "set" {
			if !isValidClientCookieValue(m.Value) {
				continue
			}

			var expires time.Time
			hasExpiry := false
			if m.Expires > 0 {
				expires = time.UnixMilli(m.Expires)
				maxExp := now.Add(time.Duration(MaxCookieMaxAgeSeconds) * time.Second)
				if expires.After(maxExp) {
					expires = maxExp
				}
				hasExpiry = true
				if !expires.After(now) {
					deleteVisibleMatching(name, cPath)
					continue
				}
			}

			// RFC 6265bis §5.7: non-secure origin cannot overwrite an existing Secure cookie.
			// On a secure origin, inherit existing Secure / SameSite attributes deterministically
			// (most specific domain wins SameSite) when JS updates an existing visible cookie on
			// (name, path) so e.g. Secure; SameSite=None XSRF tokens are never silently downgraded.
			inheritedSecure := false
			inheritedSameSite := http.SameSiteLaxMode
			var bestSameSite *storedCookie
			for _, existing := range j.visible {
				if existing.name == name && existing.path == cPath &&
					cookieDomainMatches(reqHost, existing.domain, existing.hostOnly) {
					if existing.secure {
						if !isSecureOrigin {
							inheritedSecure = true // marker to reject below
							break
						}
						inheritedSecure = true
					}
					if existing.sameSite != http.SameSiteDefaultMode {
						if bestSameSite == nil || isMoreSpecificVisibleCookie(existing, bestSameSite) {
							bestSameSite = existing
						}
					}
				}
			}
			if !isSecureOrigin && inheritedSecure {
				continue
			}
			if bestSameSite != nil {
				inheritedSameSite = bestSameSite.sameSite
			}

			val := m.Value
			quoted := false
			if len(val) >= 2 && val[0] == '"' && val[len(val)-1] == '"' {
				val = val[1 : len(val)-1]
				quoted = true
			}

			key := cookieKey{domain: reqHost, path: cPath, name: name}
			entry := &storedCookie{
				name:         name,
				value:        val,
				quoted:       quoted,
				domain:       reqHost,
				hostOnly:     true,
				path:         cPath,
				secure:       inheritedSecure || m.Secure,
				httpOnly:     false,
				sameSite:     inheritedSameSite,
				fromServer:   false,
				expires:      expires,
				hasExpiry:    hasExpiry,
				createdAt:    now,
				lastAccessed: now,
			}
			// Validate full RFC 6265bis §5.6 name+value budget BEFORE deleting any existing visible
			// cookie on (name, path) so a rejected oversized write never destroys an existing cookie.
			if len(entry.name)+len(entry.wireValue()) > MaxCookieNameValueBytes {
				continue
			}

			// Remove matching non-HttpOnly parent-domain cookie on exact (name, path) so JS update
			// cleanly supersedes it without duplicate/stale shadowing (M-13).
			deleteVisibleMatching(name, cPath)
			_, ev := j.upsertLocked(key, entry)
			if len(ev) > 0 {
				evictedClient = append(evictedClient, ev...)
			}
		}
	}

	if len(evictedClient) > 0 {
		type npKey struct {
			name string
			path string
		}
		seen := make(map[npKey]struct{}, len(evictedClient))
		for _, d := range rollbackDeltas {
			if !d.HttpOnly && d.Op == "del" {
				seen[npKey{name: d.Name, path: d.Path}] = struct{}{}
			}
		}
		for _, ev := range evictedClient {
			if !cookieDomainMatches(reqHost, ev.domain, ev.hostOnly) {
				continue
			}
			nk := npKey{name: ev.name, path: ev.path}
			if _, dup := seen[nk]; dup {
				continue
			}
			seen[nk] = struct{}{}

			hasClientSurvivor := false
			var serverSurvivor *storedCookie
			for _, surv := range j.visible {
				if surv.name != ev.name || surv.path != ev.path || !cookieDomainMatches(reqHost, surv.domain, surv.hostOnly) {
					continue
				}
				if !surv.fromServer {
					hasClientSurvivor = true
					break
				}
				if surv.secure && !isSecureOrigin {
					continue
				}
				if serverSurvivor == nil || isMoreSpecificVisibleCookie(surv, serverSurvivor) {
					serverSurvivor = surv
				}
			}
			if hasClientSurvivor {
				continue
			}
			if serverSurvivor != nil {
				var expMs int64
				if serverSurvivor.hasExpiry {
					expMs = serverSurvivor.expires.UnixMilli()
				}
				rollbackDeltas = append(rollbackDeltas, CookieDelta{
					Op:      "set",
					Name:    serverSurvivor.name,
					Value:   serverSurvivor.wireValue(),
					Path:    serverSurvivor.path,
					Expires: expMs,
					Secure:  serverSurvivor.secure,
				})
				continue
			}
			rollbackDeltas = append(rollbackDeltas, CookieDelta{Op: "del", Name: ev.name, Path: ev.path})
		}
	}
	return rollbackDeltas
}

// ExportNonHttpOnlySnapshot returns a deterministically sorted mirror snapshot for initial page
// sync: value-less HttpOnly guards first (so browser document.cookie rejects colliding JS writes
// synchronously without ever exposing HttpOnly values), followed by active non-HttpOnly cookies.
func (j *ProxyCookieJar) ExportNonHttpOnlySnapshot(targetURL *url.URL) []CookieDelta {
	if targetURL == nil {
		return nil
	}
	reqHost := strings.ToLower(targetURL.Hostname())
	isSecure := isSecureCookieOrigin(targetURL)
	now := time.Now()

	type snapshotItem struct {
		fromServer   bool
		lastAccessed time.Time
		name         string
		wireVal      string
		path         string
		expiresMs    int64
		secure       bool
	}
	type guardKey struct {
		name string
		path string
	}

	j.mu.RLock()
	guardMap := make(map[guardKey]int64, len(j.httpOnly))
	for _, c := range j.httpOnly {
		if c.hasExpiry && !c.expires.After(now) {
			continue
		}
		if !cookieDomainMatches(reqHost, c.domain, c.hostOnly) {
			continue
		}
		var expMs int64
		if c.hasExpiry {
			expMs = c.expires.UnixMilli()
		}
		gk := guardKey{name: c.name, path: c.path}
		if prev, exists := guardMap[gk]; !exists || expMs == 0 || (prev != 0 && expMs > prev) {
			guardMap[gk] = expMs
		}
	}

	visibleWinners := make(map[guardKey]*storedCookie, len(j.visible))
	for _, c := range j.visible {
		if c.hasExpiry && !c.expires.After(now) {
			continue
		}
		if c.secure && !isSecure {
			continue
		}
		if !cookieDomainMatches(reqHost, c.domain, c.hostOnly) {
			continue
		}
		vk := guardKey{name: c.name, path: c.path}
		if prev, exists := visibleWinners[vk]; !exists || isMoreSpecificVisibleCookie(c, prev) {
			visibleWinners[vk] = c
		}
	}
	matched := make([]snapshotItem, 0, len(visibleWinners))
	for _, c := range visibleWinners {
		var expMs int64
		if c.hasExpiry {
			expMs = c.expires.UnixMilli()
		}
		matched = append(matched, snapshotItem{
			fromServer:   c.fromServer,
			lastAccessed: c.lastAccessed,
			name:         c.name,
			wireVal:      c.wireValue(),
			path:         c.path,
			expiresMs:    expMs,
			secure:       c.secure,
		})
	}
	j.mu.RUnlock()

	guards := make([]CookieDelta, 0, len(guardMap))
	for gk, expMs := range guardMap {
		guards = append(guards, CookieDelta{
			Op:       "set",
			Name:     gk.name,
			Path:     gk.path,
			Expires:  expMs,
			HttpOnly: true,
		})
	}
	sort.Slice(guards, func(i, k int) bool {
		if guards[i].Name != guards[k].Name {
			return guards[i].Name < guards[k].Name
		}
		return guards[i].Path < guards[k].Path
	})

	sort.Slice(matched, func(i, k int) bool {
		if matched[i].fromServer != matched[k].fromServer {
			return matched[i].fromServer
		}
		if !matched[i].lastAccessed.Equal(matched[k].lastAccessed) {
			return matched[i].lastAccessed.After(matched[k].lastAccessed)
		}
		if matched[i].name != matched[k].name {
			return matched[i].name < matched[k].name
		}
		return matched[i].path < matched[k].path
	})

	out := make([]CookieDelta, 0, len(guards)+len(matched))
	out = append(out, guards...)
	for _, c := range matched {
		out = append(out, CookieDelta{
			Op:      "set",
			Name:    c.name,
			Value:   c.wireVal,
			Path:    c.path,
			Expires: c.expiresMs,
			Secure:  c.secure,
		})
	}
	return out
}

// BuildCookieHeaderWithContext builds a bounded upstream Cookie header for reqURL enforcing
// RFC 6265bis SameSite, Secure, Domain, and Path rules.
// Enforces MaxSerializedCookieHeaderBytes (16 KiB) with priority reserved for HttpOnly & server
// cookies ahead of JS-written entries (capped at 4 KiB) to prevent JS-triggered 431 DoS (H-11).
func (j *ProxyCookieJar) BuildCookieHeaderWithContext(reqURL *url.URL, ctx CookieRequestContext) string {
	if reqURL == nil {
		return ""
	}
	reqHost := strings.ToLower(reqURL.Hostname())
	reqPath := reqURL.Path
	if reqPath == "" {
		reqPath = "/"
	}
	isSecure := isSecureCookieOrigin(reqURL)
	isCrossSite := !ctx.SameOriginClient
	now := time.Now()

	matches := func(c *storedCookie) bool {
		if c.hasExpiry && !c.expires.After(now) {
			return false
		}
		if c.secure && !isSecure {
			return false
		}
		if !cookieDomainMatches(reqHost, c.domain, c.hostOnly) {
			return false
		}
		if !cookiePathMatches(reqPath, c.path) {
			return false
		}
		if isCrossSite {
			switch c.sameSite {
			case http.SameSiteStrictMode, http.SameSiteLaxMode, http.SameSiteDefaultMode:
				return false
			case http.SameSiteNoneMode:
				if !c.secure || !isSecure {
					return false
				}
			}
		}
		return true
	}

	j.mu.Lock()
	var serverMatched []*storedCookie
	var clientMatched []*storedCookie
	for _, c := range j.httpOnly {
		if matches(c) {
			c.lastAccessed = now
			serverMatched = append(serverMatched, c)
		}
	}
	for _, c := range j.visible {
		if matches(c) {
			c.lastAccessed = now
			if c.fromServer {
				serverMatched = append(serverMatched, c)
			} else {
				clientMatched = append(clientMatched, c)
			}
		}
	}
	j.mu.Unlock()

	if len(serverMatched) == 0 && len(clientMatched) == 0 {
		return ""
	}

	// RFC 6265 §5.4 ordering within each tier; select within bounded byte budgets so JS cookies
	// can never crowd out HttpOnly/server cookies or trigger HTTP 431.
	sortRFC := func(list []*storedCookie) {
		sort.Slice(list, func(i, k int) bool {
			if len(list[i].path) != len(list[k].path) {
				return len(list[i].path) > len(list[k].path)
			}
			if list[i].httpOnly != list[k].httpOnly {
				return list[i].httpOnly
			}
			if list[i].fromServer != list[k].fromServer {
				return list[i].fromServer
			}
			if !list[i].createdAt.Equal(list[k].createdAt) {
				return list[i].createdAt.Before(list[k].createdAt)
			}
			if list[i].createSeq != list[k].createSeq {
				return list[i].createSeq < list[k].createSeq
			}
			if list[i].name != list[k].name {
				return list[i].name < list[k].name
			}
			return list[i].path < list[k].path
		})
	}
	sortRFC(serverMatched)
	sortRFC(clientMatched)

	selected := make([]*storedCookie, 0, len(serverMatched)+len(clientMatched))
	totalBytes := 0
	for _, c := range serverMatched {
		pairLen := len(c.name) + 1 + len(c.wireValue())
		sep := 0
		if len(selected) > 0 {
			sep = 2
		}
		if totalBytes+sep+pairLen > MaxSerializedCookieHeaderBytes {
			continue
		}
		selected = append(selected, c)
		totalBytes += sep + pairLen
	}

	clientBytes := 0
	for _, c := range clientMatched {
		nvLen := len(c.name) + len(c.wireValue())
		pairLen := nvLen + 1
		sep := 0
		if len(selected) > 0 {
			sep = 2
		}
		if clientBytes+nvLen > MaxSerializedClientCookieBytes || totalBytes+sep+pairLen > MaxSerializedCookieHeaderBytes {
			continue
		}
		selected = append(selected, c)
		clientBytes += nvLen
		totalBytes += sep + pairLen
	}

	// Final RFC 6265 path-length sort across admitted cookies (HttpOnly still ahead on equal path length).
	sortRFC(selected)

	var b strings.Builder
	b.Grow(totalBytes)
	for i, c := range selected {
		if i > 0 {
			b.WriteString("; ")
		}
		b.WriteString(c.name)
		b.WriteByte('=')
		b.WriteString(c.wireValue())
	}
	return b.String()
}

func validateCookieDomain(reqHost, rawDomain string) (dom string, hostOnly bool, ok bool) {
	d := strings.ToLower(strings.TrimSpace(rawDomain))
	if d == "" {
		return reqHost, true, true
	}
	d = strings.TrimPrefix(d, ".")
	if d == "" {
		return "", false, false
	}
	if _, ipErr := netip.ParseAddr(reqHost); ipErr == nil {
		return reqHost, true, d == reqHost
	}
	// RFC 6265bis: treat localhost as a public suffix (sub.localhost cannot set Domain=localhost).
	if d == "localhost" {
		if reqHost == "localhost" {
			return reqHost, true, true
		}
		return "", false, false
	}
	if !strings.HasSuffix(d, ".localhost") {
		etld, err := publicsuffix.EffectiveTLDPlusOne(d)
		if err != nil || etld == "" {
			if d == reqHost {
				return reqHost, true, true
			}
			return "", false, false
		}
	}
	if d == reqHost || strings.HasSuffix(reqHost, "."+d) {
		return d, false, true
	}
	return "", false, false
}

func cookieDomainMatches(reqHost, dom string, hostOnly bool) bool {
	if hostOnly {
		return reqHost == dom
	}
	return reqHost == dom || strings.HasSuffix(reqHost, "."+dom)
}

// isMoreSpecificVisibleCookie defines a total deterministic tie-break order among visible cookies
// matching the same (reqHost, name, path): hostOnly > longer domain > newer createSeq > domain.
func isMoreSpecificVisibleCookie(a, b *storedCookie) bool {
	if a.hostOnly != b.hostOnly {
		return a.hostOnly
	}
	if len(a.domain) != len(b.domain) {
		return len(a.domain) > len(b.domain)
	}
	if a.createSeq != b.createSeq {
		return a.createSeq > b.createSeq
	}
	return a.domain > b.domain
}

func cookiePathMatches(reqPath, cPath string) bool {
	if reqPath == cPath {
		return true
	}
	if strings.HasPrefix(reqPath, cPath) {
		return strings.HasSuffix(cPath, "/") || reqPath[len(cPath)] == '/'
	}
	return false
}

func defaultCookiePath(reqPath string) string {
	if reqPath == "" || !strings.HasPrefix(reqPath, "/") {
		return "/"
	}
	idx := strings.LastIndexByte(reqPath, '/')
	if idx <= 0 {
		return "/"
	}
	return reqPath[:idx]
}

// ---- Split-Pool Bounded SessionCookieManager (Owner 256 / Guest 768) ----

type cookieSessionEntry struct {
	key        string
	jar        *ProxyCookieJar
	refCount   int
	lastActive time.Time
	seq        uint64
}

type sessionPool struct {
	entries map[string]*cookieSessionEntry
	maxSize int
	seq     uint64
}

func newSessionPool(maxSize int) *sessionPool {
	return &sessionPool{
		entries: make(map[string]*cookieSessionEntry),
		maxSize: maxSize,
	}
}

func (sp *sessionPool) touch(e *cookieSessionEntry, now time.Time) {
	sp.seq++
	e.lastActive = now
	e.seq = sp.seq
}

func (sp *sessionPool) evictIdle(now time.Time) {
	for k, e := range sp.entries {
		if e.refCount == 0 && now.Sub(e.lastActive) > CookieSessionIdleExpiry {
			delete(sp.entries, k)
		}
	}
	for len(sp.entries) >= sp.maxSize {
		var oldestKey string
		var oldestSeq uint64
		found := false
		for k, e := range sp.entries {
			if e.refCount != 0 {
				continue
			}
			if !found || e.seq < oldestSeq {
				found = true
				oldestKey = k
				oldestSeq = e.seq
			}
		}
		if !found {
			return
		}
		delete(sp.entries, oldestKey)
	}
}

// SessionCookieManager manages per-principal cookie jars across two isolated pools:
//   - ownerPool (256 reserved slots): public/capability floods can NEVER evict owner sessions.
//   - guestPool (768 slots): capability and public visitor sessions.
//
// Enforces CookieSessionIdleExpiry (2h) and strict maxSize hard cap (if all slots are actively
// pinned with refCount > 0, returns an untracked ephemeral jar rather than breaching maxSize).
type SessionCookieManager struct {
	mu        sync.Mutex
	ownerPool *sessionPool
	guestPool *sessionPool
}

func NewSessionCookieManager(maxSessions int) *SessionCookieManager {
	ownerCap := OwnerCookieSessionCap
	guestCap := GuestCookieSessionCap
	if maxSessions > 0 && maxSessions < MaxCookieSessions {
		ownerCap = maxSessions / 4
		if ownerCap < 1 {
			ownerCap = 1
		}
		guestCap = maxSessions - ownerCap
		if guestCap < 1 {
			guestCap = 1
		}
	}
	return &SessionCookieManager{
		ownerPool: newSessionPool(ownerCap),
		guestPool: newSessionPool(guestCap),
	}
}

func (m *SessionCookieManager) poolForPrefix(prefix string) *sessionPool {
	if prefix == "owner" || strings.HasPrefix(prefix, "owner:") {
		return m.ownerPool
	}
	return m.guestPool
}

func newServerCookieToken() string {
	var b [24]byte
	_, _ = rand.Read(b[:])
	return base64.RawURLEncoding.EncodeToString(b[:])
}

func (m *SessionCookieManager) AcquireOrMint(prefix, requestedToken string) (key string, token string, jar *ProxyCookieJar) {
	return m.acquireOrMintAt(prefix, requestedToken, time.Now())
}

func (m *SessionCookieManager) acquireOrMintAt(prefix, requestedToken string, now time.Time) (key string, token string, jar *ProxyCookieJar) {
	m.mu.Lock()
	defer m.mu.Unlock()

	sp := m.poolForPrefix(prefix)
	if requestedToken != "" {
		candKey := prefix + ":" + requestedToken
		if e, ok := sp.entries[candKey]; ok {
			if e.refCount == 0 && now.Sub(e.lastActive) > CookieSessionIdleExpiry {
				delete(sp.entries, candKey)
			} else {
				e.refCount++
				sp.touch(e, now)
				return candKey, requestedToken, e.jar
			}
		}
	}

	sp.evictIdle(now)
	token = newServerCookieToken()
	key = prefix + ":" + token
	jar = NewProxyCookieJar()
	if len(sp.entries) >= sp.maxSize {
		// Hard cap enforced: all slots are actively held; return an ephemeral untracked jar.
		return "", "", jar
	}
	e := &cookieSessionEntry{
		key:      key,
		jar:      jar,
		refCount: 1,
	}
	sp.touch(e, now)
	sp.entries[key] = e
	return key, token, jar
}

func (m *SessionCookieManager) Release(key string) {
	if key == "" {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	sp := m.poolForPrefix(key)
	if e, ok := sp.entries[key]; ok {
		if e.refCount > 0 {
			e.refCount--
		}
		sp.touch(e, time.Now())
	}
}

// DeleteByPrefix deletes all jars matching prefix (e.g. "cap:<jti>:" on capability revocation).
func (m *SessionCookieManager) DeleteByPrefix(prefix string) {
	if prefix == "" {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, sp := range []*sessionPool{m.ownerPool, m.guestPool} {
		for k := range sp.entries {
			if strings.HasPrefix(k, prefix) {
				delete(sp.entries, k)
			}
		}
	}
}
