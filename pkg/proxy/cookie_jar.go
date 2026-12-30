package proxy

import (
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"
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
	case bucketClientVisible:
		j.clientCount += deltaCount
		j.clientBytes += deltaBytes
	}
}

func (j *ProxyCookieJar) bucketLimits(bucket cookieBucket) (maxCount, maxBytes int) {
	switch bucket {
	case bucketHttpOnly, bucketServerVisible:
		return MaxServerCookiesPerJar, MaxServerCookieBytes
	case bucketClientVisible:
		return MaxClientCookiesPerJar, MaxClientCookieBytes
	}
	return MaxClientCookiesPerJar, MaxClientCookieBytes
}

func (j *ProxyCookieJar) bucketStats(bucket cookieBucket) (count, totalBytes int) {
	switch bucket {
	case bucketHttpOnly:
		return j.httpOnlyCount, j.httpOnlyBytes
	case bucketServerVisible:
		return j.serverVisCount, j.serverVisBytes
	case bucketClientVisible:
		return j.clientCount, j.clientBytes
	}
	return j.clientCount, j.clientBytes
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

func cookieMatchesRequest(
	c *storedCookie,
	reqHost, reqPath string,
	isSecure, isCrossSite bool,
	now time.Time,
) bool {
	if c.hasExpiry && !c.expires.After(now) {
		return false
	}
	if c.secure && !isSecure {
		return false
	}
	if !cookieDomainMatches(reqHost, c.domain, c.hostOnly) || !cookiePathMatches(reqPath, c.path) {
		return false
	}
	if !isCrossSite {
		return true
	}
	switch c.sameSite {
	case http.SameSiteNoneMode:
		return c.secure && isSecure
	case http.SameSiteStrictMode, http.SameSiteLaxMode, http.SameSiteDefaultMode:
		return false
	default:
		return false
	}
}

func sortCookiesRFC6265(list []*storedCookie) {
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

func selectBoundedCookies(serverMatched, clientMatched []*storedCookie) ([]*storedCookie, int) {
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
	return selected, totalBytes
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

	j.mu.Lock()
	var serverMatched []*storedCookie
	var clientMatched []*storedCookie
	for _, c := range j.httpOnly {
		if cookieMatchesRequest(c, reqHost, reqPath, isSecure, isCrossSite, now) {
			c.lastAccessed = now
			serverMatched = append(serverMatched, c)
		}
	}
	for _, c := range j.visible {
		if cookieMatchesRequest(c, reqHost, reqPath, isSecure, isCrossSite, now) {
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
	sortCookiesRFC6265(serverMatched)
	sortCookiesRFC6265(clientMatched)

	selected, totalBytes := selectBoundedCookies(serverMatched, clientMatched)
	// Final RFC 6265 path-length sort across admitted cookies (HttpOnly still ahead on equal path length).
	sortCookiesRFC6265(selected)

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
