package proxy

import (
	"net/http"
	"net/url"
	"strings"
	"time"
)

type cookieDeltaKey struct {
	name     string
	path     string
	httpOnly bool
}

type cookieResponseSaver struct {
	jar            *ProxyCookieJar
	reqHost        string
	reqPath        string
	isSecureOrigin bool
	now            time.Time
	preExisting    map[cookieDeltaKey]struct{}
	deltas         []CookieDelta
}

func newCookieResponseSaver(jar *ProxyCookieJar, reqHost, reqPath string, isSecureOrigin bool, now time.Time) *cookieResponseSaver {
	preExisting := make(map[cookieDeltaKey]struct{}, len(jar.httpOnly)+len(jar.visible))
	for _, c := range jar.httpOnly {
		if cookieDomainMatches(reqHost, c.domain, c.hostOnly) {
			preExisting[cookieDeltaKey{name: c.name, path: c.path, httpOnly: true}] = struct{}{}
		}
	}
	for _, c := range jar.visible {
		if cookieDomainMatches(reqHost, c.domain, c.hostOnly) {
			preExisting[cookieDeltaKey{name: c.name, path: c.path, httpOnly: false}] = struct{}{}
		}
	}
	return &cookieResponseSaver{
		jar:            jar,
		reqHost:        reqHost,
		reqPath:        reqPath,
		isSecureOrigin: isSecureOrigin,
		now:            now,
		preExisting:    preExisting,
	}
}

func (s *cookieResponseSaver) sweepVisibleCookies(name, dom string, hostOnly, clientOnly bool) {
	for k, existing := range s.jar.visible {
		if clientOnly && existing.fromServer {
			continue
		}
		if existing.name == name && cookieDomainsOverlap(existing.domain, existing.hostOnly, dom, hostOnly) {
			s.jar.deleteEntryLocked(s.jar.visible, k)
			s.deltas = append(s.deltas, CookieDelta{Op: "del", Name: existing.name, Path: existing.path})
		}
	}
}

func (s *cookieResponseSaver) emitVisibleDeltaAfterDelete(name, cPath string) {
	// If a surviving sibling exists on the same (name, path) for reqHost, deterministically
	// pick the most specific domain (hostOnly > longer domain > newest createSeq > domain) and emit "set".
	var chosen *storedCookie
	for _, surv := range s.jar.visible {
		if surv.name == name && surv.path == cPath && cookieDomainMatches(s.reqHost, surv.domain, surv.hostOnly) {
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
		s.deltas = append(s.deltas, CookieDelta{
			Op:      "set",
			Name:    chosen.name,
			Value:   chosen.wireValue(),
			Path:    chosen.path,
			Expires: expMs,
			Secure:  chosen.secure,
		})
		return
	}
	s.deltas = append(s.deltas, CookieDelta{Op: "del", Name: name, Path: cPath})
}

func (s *cookieResponseSaver) emitHttpOnlyGuardAfterDelete(name, cPath string) {
	var chosen *storedCookie
	for _, surv := range s.jar.httpOnly {
		if surv.name == name && surv.path == cPath && cookieDomainMatches(s.reqHost, surv.domain, surv.hostOnly) {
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
		s.deltas = append(s.deltas, CookieDelta{
			Op:       "set",
			Name:     chosen.name,
			Path:     chosen.path,
			Expires:  expMs,
			HttpOnly: true,
		})
		return
	}
	s.deltas = append(s.deltas, CookieDelta{Op: "del", Name: name, Path: cPath, HttpOnly: true})
}

// pruneTransientSetDeltas removes intra-response Op:"set" entries for an evicted cookie that
// was created inside this same SaveResponseCookies call (never sent to the browser), preserving
// any earlier Op:"del" for the same (name, path, httpOnly).
func (s *cookieResponseSaver) pruneTransientSetDeltas(name, cPath string, httpOnly bool) {
	cut := -1
	for i := len(s.deltas) - 1; i >= 0; i-- {
		d := s.deltas[i]
		if d.Name == name && d.Path == cPath && d.HttpOnly == httpOnly && d.Op == "del" {
			cut = i
			break
		}
	}
	writeIdx := cut + 1
	for i := cut + 1; i < len(s.deltas); i++ {
		d := s.deltas[i]
		if d.Op == "set" && d.Name == name && d.Path == cPath && d.HttpOnly == httpOnly {
			continue
		}
		s.deltas[writeIdx] = d
		writeIdx++
	}
	s.deltas = s.deltas[:writeIdx]
}

func (s *cookieResponseSaver) hasActiveDel(name, cPath string, httpOnly bool) bool {
	for i := len(s.deltas) - 1; i >= 0; i-- {
		d := s.deltas[i]
		if d.Name == name && d.Path == cPath && d.HttpOnly == httpOnly {
			return d.Op == "del"
		}
	}
	return false
}

func (s *cookieResponseSaver) hasMatchingSurvivor(name, cPath string, httpOnly bool) bool {
	for _, surv := range s.jar.tableFor(httpOnly) {
		if surv.name == name && surv.path == cPath && cookieDomainMatches(s.reqHost, surv.domain, surv.hostOnly) {
			return true
		}
	}
	return false
}

func (s *cookieResponseSaver) emitEvictions(evicted []*storedCookie) {
	for _, ev := range evicted {
		if !cookieDomainMatches(s.reqHost, ev.domain, ev.hostOnly) {
			continue
		}
		s.pruneTransientSetDeltas(ev.name, ev.path, ev.httpOnly)
		if s.hasMatchingSurvivor(ev.name, ev.path, ev.httpOnly) {
			// Another sibling on (reqHost, name, path) still survives in this table:
			// re-emit its authoritative set/guard delta so Mirror never drops the survivor.
			s.emitDeltaAfterDelete(ev.name, ev.path, ev.httpOnly)
			continue
		}
		dk := cookieDeltaKey{name: ev.name, path: ev.path, httpOnly: ev.httpOnly}
		if _, existed := s.preExisting[dk]; existed && !s.hasActiveDel(ev.name, ev.path, ev.httpOnly) {
			s.emitDeltaAfterDelete(ev.name, ev.path, ev.httpOnly)
		}
	}
}

func (s *cookieResponseSaver) emitDeltaAfterDelete(name, cPath string, httpOnly bool) {
	if httpOnly {
		s.emitHttpOnlyGuardAfterDelete(name, cPath)
	} else {
		s.emitVisibleDeltaAfterDelete(name, cPath)
	}
}

func computeCookieExpiry(c *parsedSetCookie, now time.Time) (expires time.Time, hasExpiry bool) {
	if c.maxAge < 0 {
		return now.Add(-time.Second), true
	}
	if c.maxAge > 0 {
		ma := min(c.maxAge, MaxCookieMaxAgeSeconds)
		return now.Add(time.Duration(ma) * time.Second), true
	}
	if !c.expires.IsZero() {
		maxExp := now.Add(time.Duration(MaxCookieMaxAgeSeconds) * time.Second)
		expires = c.expires
		if expires.After(maxExp) {
			expires = maxExp
		}
		return expires, true
	}
	return time.Time{}, false
}

func (s *cookieResponseSaver) applyDelete(
	c *parsedSetCookie,
	key cookieKey,
	dom string,
	hostOnly, wasVisible, wasHttpOnly bool,
) {
	s.jar.deleteEntryLocked(s.jar.httpOnly, key)
	s.jar.deleteEntryLocked(s.jar.visible, key)
	if c.httpOnly || wasHttpOnly {
		s.emitHttpOnlyGuardAfterDelete(c.name, key.path)
	}
	if !c.httpOnly || wasVisible {
		s.emitVisibleDeltaAfterDelete(c.name, key.path)
	}
	if c.httpOnly {
		s.sweepVisibleCookies(c.name, dom, hostOnly, false)
	} else if c.secure {
		s.sweepVisibleCookies(c.name, dom, hostOnly, true)
	}
}

func (s *cookieResponseSaver) applyUpsert(
	c *parsedSetCookie,
	key cookieKey,
	dom string,
	hostOnly, wasVisible, wasHttpOnly bool,
	expires time.Time,
	hasExpiry bool,
) {
	entry := &storedCookie{
		name:         c.name,
		value:        c.value,
		domain:       dom,
		hostOnly:     hostOnly,
		path:         key.path,
		secure:       c.secure,
		httpOnly:     c.httpOnly,
		sameSite:     c.sameSite,
		fromServer:   true,
		expires:      expires,
		hasExpiry:    hasExpiry,
		createdAt:    s.now,
		lastAccessed: s.now,
	}
	// RFC 6265bis §5.6: reject cookies whose name + wire value exceed 4096 octets (browser parity).
	if len(entry.name)+len(entry.wireValue()) > MaxCookieNameValueBytes {
		return
	}

	inserted, evicted := s.jar.upsertLocked(key, entry)
	s.emitEvictions(evicted)
	if !inserted {
		return
	}

	var expMs int64
	if hasExpiry {
		expMs = expires.UnixMilli()
	}
	if c.httpOnly {
		// Upgrading non-HttpOnly -> HttpOnly or setting HttpOnly: remove any visible entry,
		// scrub mirror, and emit a value-less HttpOnly guard so JS writes fail closed synchronously.
		if wasVisible {
			s.jar.deleteEntryLocked(s.jar.visible, key)
			s.deltas = append(s.deltas, CookieDelta{Op: "del", Name: c.name, Path: key.path})
		}
		s.sweepVisibleCookies(c.name, dom, hostOnly, false)
		s.deltas = append(s.deltas, CookieDelta{
			Op:       "set",
			Name:     c.name,
			Path:     key.path,
			Expires:  expMs,
			HttpOnly: true,
		})
		return
	}

	// Downgrading HttpOnly -> non-HttpOnly on exact key removes old httpOnly record & guard.
	if wasHttpOnly {
		s.jar.deleteEntryLocked(s.jar.httpOnly, key)
		s.emitHttpOnlyGuardAfterDelete(c.name, key.path)
	}
	if c.secure {
		// Sweep any lower-privilege pre-login JS cookies shadowing this Secure server cookie on other paths.
		for k, existing := range s.jar.visible {
			if k == key || existing.fromServer {
				continue
			}
			if existing.name == c.name && cookieDomainsOverlap(existing.domain, existing.hostOnly, dom, hostOnly) {
				s.jar.deleteEntryLocked(s.jar.visible, k)
				s.deltas = append(s.deltas, CookieDelta{Op: "del", Name: existing.name, Path: existing.path})
			}
		}
	}
	s.deltas = append(s.deltas, CookieDelta{
		Op:      "set",
		Name:    c.name,
		Value:   entry.wireValue(),
		Path:    key.path,
		Expires: expMs,
		Secure:  entry.secure,
	})
}

func (s *cookieResponseSaver) applyCookie(c *parsedSetCookie) {
	rawDomainAttr := strings.TrimSpace(c.domain)
	dom, hostOnly, ok := validateCookieDomain(s.reqHost, rawDomainAttr)
	if !ok {
		return
	}
	explicitPath := c.path
	cPath := explicitPath
	if cPath == "" || !strings.HasPrefix(cPath, "/") {
		cPath = defaultCookiePath(s.reqPath)
	}
	if len(cPath) > MaxCookiePathBytes {
		return
	}

	lowerName := strings.ToLower(c.name)
	if strings.HasPrefix(lowerName, "__secure-") && (!c.secure || !s.isSecureOrigin) {
		return
	}
	if strings.HasPrefix(lowerName, "__host-") {
		if !c.secure || !s.isSecureOrigin || c.hasDomainAttr || rawDomainAttr != "" || !hostOnly || explicitPath != "/" {
			return
		}
	}
	if c.sameSite == http.SameSiteNoneMode && !c.secure {
		return
	}

	expires, hasExpiry := computeCookieExpiry(c, s.now)
	key := cookieKey{domain: dom, path: cPath, name: c.name}

	// RFC 6265bis §5.7 "Leave Secure Cookies Alone": non-trustworthy origin MUST NOT overwrite
	// or delete an existing Secure cookie, nor mint a Secure cookie.
	if !s.isSecureOrigin {
		if existing, exists := s.jar.httpOnly[key]; exists && existing.secure {
			return
		}
		if existing, exists := s.jar.visible[key]; exists && existing.secure {
			return
		}
		if c.secure {
			return
		}
	}

	_, wasVisible := s.jar.visible[key]
	_, wasHttpOnly := s.jar.httpOnly[key]
	if hasExpiry && !expires.After(s.now) {
		s.applyDelete(c, key, dom, hostOnly, wasVisible, wasHttpOnly)
		return
	}
	s.applyUpsert(c, key, dom, hostOnly, wasVisible, wasHttpOnly, expires, hasExpiry)
}

// SaveResponseCookies validates and stores Set-Cookie headers from reqURL and returns validated
// non-HttpOnly CookieDeltas for the browser's in-memory mirror.
// When an HttpOnly cookie is set/deleted, any pre-existing visible cookies with the same name
// on overlapping domains (any path) are swept to eliminate pre-login path-shadowing.
func (j *ProxyCookieJar) SaveResponseCookies(reqURL *url.URL, rawSetCookies []string) []CookieDelta {
	if reqURL == nil || len(rawSetCookies) == 0 {
		return nil
	}
	parsed := make([]*parsedSetCookie, 0, len(rawSetCookies))
	for _, raw := range rawSetCookies {
		if c, ok := parseSetCookieHeader(raw); ok {
			parsed = append(parsed, c)
		}
	}
	if len(parsed) == 0 {
		return nil
	}

	reqHost := strings.ToLower(reqURL.Hostname())
	isSecureOrigin := isSecureCookieOrigin(reqURL)
	now := time.Now()

	j.mu.Lock()
	defer j.mu.Unlock()

	j.pruneExpiredLocked(now)
	saver := newCookieResponseSaver(j, reqHost, reqURL.Path, isSecureOrigin, now)
	for _, c := range parsed {
		saver.applyCookie(c)
	}
	return saver.deltas
}

func (j *ProxyCookieJar) deleteVisibleMatchingLocked(reqHost, name, cPath string, isSecureOrigin bool) {
	for k, existing := range j.visible {
		if existing.name == name && existing.path == cPath && cookieDomainMatches(reqHost, existing.domain, existing.hostOnly) {
			if existing.secure && !isSecureOrigin {
				continue
			}
			j.deleteEntryLocked(j.visible, k)
		}
	}
}

func (j *ProxyCookieJar) findHttpOnlyBlockerLocked(reqHost, name string) *storedCookie {
	var blocker *storedCookie
	for _, existing := range j.httpOnly {
		if existing.name == name && cookieDomainMatches(reqHost, existing.domain, existing.hostOnly) {
			if blocker == nil || !existing.hasExpiry || (blocker.hasExpiry && existing.expires.After(blocker.expires)) {
				blocker = existing
			}
		}
	}
	return blocker
}

// inheritVisibleAttrsLocked enforces RFC 6265bis §5.7 ("Leave Secure Cookies Alone") on non-secure
// origins and deterministically inherits Secure / SameSite attributes (most specific domain wins)
// on secure origins when JS updates an existing visible cookie on (name, path).
func (j *ProxyCookieJar) inheritVisibleAttrsLocked(
	reqHost, name, cPath string,
	isSecureOrigin bool,
) (secure bool, sameSite http.SameSite, blocked bool) {
	sameSite = http.SameSiteLaxMode
	var bestSameSite *storedCookie
	for _, existing := range j.visible {
		if existing.name != name || existing.path != cPath || !cookieDomainMatches(reqHost, existing.domain, existing.hostOnly) {
			continue
		}
		if existing.secure {
			if !isSecureOrigin {
				return false, sameSite, true
			}
			secure = true
		}
		if existing.sameSite != http.SameSiteDefaultMode {
			if bestSameSite == nil || isMoreSpecificVisibleCookie(existing, bestSameSite) {
				bestSameSite = existing
			}
		}
	}
	if bestSameSite != nil {
		sameSite = bestSameSite.sameSite
	}
	return secure, sameSite, false
}

func (j *ProxyCookieJar) applySingleClientMutationLocked(
	reqHost, targetPath string,
	isSecureOrigin bool,
	now time.Time,
	m ClientCookieMutation,
) (rollbacks []CookieDelta, evicted []*storedCookie) {
	name := strings.TrimSpace(m.Name)
	if !isValidCookieName(name) {
		return nil, nil
	}
	cPath := m.Path
	if cPath == "" {
		cPath = defaultCookiePath(targetPath)
	}
	if !isValidClientCookiePath(cPath) || (m.Secure && !isSecureOrigin) {
		return nil, nil
	}
	// RFC 6265bis §4.1.3: enforce __Secure- and __Host- prefix invariants using wire Secure flag.
	lowerName := strings.ToLower(name)
	if strings.HasPrefix(lowerName, "__secure-") && (!isSecureOrigin || !m.Secure) {
		return nil, nil
	}
	if strings.HasPrefix(lowerName, "__host-") && (!isSecureOrigin || !m.Secure || cPath != "/") {
		return nil, nil
	}

	// Structural HttpOnly boundary: JS can NEVER shadow or mutate any HttpOnly cookie on any path.
	// Emit a self-healing rollback delta (delete visible phantom + re-assert value-less guard)
	// so concurrent login/document.cookie races never leave phantom entries in CookieMirror.
	if blocker := j.findHttpOnlyBlockerLocked(reqHost, name); blocker != nil {
		var blockerExpMs int64
		if blocker.hasExpiry {
			blockerExpMs = blocker.expires.UnixMilli()
		}
		return []CookieDelta{
			{Op: "del", Name: name, Path: cPath},
			{Op: "set", Name: name, Path: blocker.path, Expires: blockerExpMs, HttpOnly: true},
		}, nil
	}

	if m.Op == "del" {
		j.deleteVisibleMatchingLocked(reqHost, name, cPath, isSecureOrigin)
		return nil, nil
	}
	if m.Op != "set" || !isValidCookieValue(m.Value) {
		return nil, nil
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
			j.deleteVisibleMatchingLocked(reqHost, name, cPath, isSecureOrigin)
			return nil, nil
		}
	}

	inheritedSecure, inheritedSameSite, blocked := j.inheritVisibleAttrsLocked(reqHost, name, cPath, isSecureOrigin)
	if blocked {
		return nil, nil
	}

	key := cookieKey{domain: reqHost, path: cPath, name: name}
	entry := &storedCookie{
		name:         name,
		value:        m.Value,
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
		return nil, nil
	}

	// Remove matching non-HttpOnly parent-domain cookie on exact (name, path) so JS update
	// cleanly supersedes it without duplicate/stale shadowing (M-13).
	j.deleteVisibleMatchingLocked(reqHost, name, cPath, isSecureOrigin)
	_, ev := j.upsertLocked(key, entry)
	return nil, ev
}

func (j *ProxyCookieJar) appendClientEvictionDeltasLocked(
	reqHost string,
	isSecureOrigin bool,
	evictedClient []*storedCookie,
	rollbackDeltas []CookieDelta,
) []CookieDelta {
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

		delta, emit := j.buildClientEvictionDeltaLocked(reqHost, ev.name, ev.path, isSecureOrigin)
		if emit {
			rollbackDeltas = append(rollbackDeltas, delta)
		}
	}
	return rollbackDeltas
}

func (j *ProxyCookieJar) buildClientEvictionDeltaLocked(
	reqHost, name, cPath string,
	isSecureOrigin bool,
) (CookieDelta, bool) {
	var serverSurvivor *storedCookie
	for _, surv := range j.visible {
		if surv.name != name || surv.path != cPath || !cookieDomainMatches(reqHost, surv.domain, surv.hostOnly) {
			continue
		}
		if !surv.fromServer {
			return CookieDelta{}, false
		}
		if surv.secure && !isSecureOrigin {
			continue
		}
		if serverSurvivor == nil || isMoreSpecificVisibleCookie(surv, serverSurvivor) {
			serverSurvivor = surv
		}
	}
	if serverSurvivor != nil {
		var expMs int64
		if serverSurvivor.hasExpiry {
			expMs = serverSurvivor.expires.UnixMilli()
		}
		return CookieDelta{
			Op:      "set",
			Name:    serverSurvivor.name,
			Value:   serverSurvivor.wireValue(),
			Path:    serverSurvivor.path,
			Expires: expMs,
			Secure:  serverSurvivor.secure,
		}, true
	}
	return CookieDelta{Op: "del", Name: name, Path: cPath}, true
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

	for _, m := range muts {
		rb, ev := j.applySingleClientMutationLocked(reqHost, targetURL.Path, isSecureOrigin, now, m)
		if len(rb) > 0 {
			rollbackDeltas = append(rollbackDeltas, rb...)
		}
		if len(ev) > 0 {
			evictedClient = append(evictedClient, ev...)
		}
	}

	if len(evictedClient) > 0 {
		rollbackDeltas = j.appendClientEvictionDeltasLocked(reqHost, isSecureOrigin, evictedClient, rollbackDeltas)
	}
	return rollbackDeltas
}
