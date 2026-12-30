package proxy

import (
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"webrtc-gateway/pkg/protocol"
)

func hasASCIIControlByte(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

// AllowsDestinationHeader validates RFC 4918 WebDAV Destination headers (e.g. COPY/MOVE)
// Fail-Closed for ALL requests (including root targets without TargetSubpath or CapabilityScope):
//   - Rejects duplicate headers, fragments, control chars, protocol-relative URIs (`//...`),
//     non-HTTP(S) schemes, userinfo, and cross-origin absolute URIs.
//   - When allowRealTargetOrigin is true (strictly owner sessions: sess.role == "owner"), permits
//     TargetOrigin(), EffectiveOrigin(), or verified same-origin virtualOrigin.
//   - When allowRealTargetOrigin is false (capability or public non-owner visitors), rejects
//     TargetOrigin()/EffectiveOrigin() so non-owner visitors cannot probe hidden internal -target
//     or -upstream-host via Destination header differential status codes (A2-01), permitting only
//     single-slash relative paths or verified same-origin virtualOrigin.
//   - Enforces TargetSubpath (unconditionally across all roles) and CapabilityScope.PathPrefix
//     in both canonical decoded and un-collapsed wire forms.
func (p *DestinationPolicy) AllowsDestinationHeader(
	headers []protocol.HeaderField,
	fetchCtx uint8,
	capScope *CapabilityScope,
	allowRealTargetOrigin bool,
) bool {
	hasCapPrefix := capScope != nil && capScope.PathPrefix != "" && capScope.PathPrefix != "/"
	sameOriginClient := (fetchCtx & protocol.FetchCtxSameOriginClient) != 0
	seen := false
	for _, f := range headers {
		if !strings.EqualFold(f.Name, "destination") {
			continue
		}
		if seen {
			return false
		}
		seen = true
		if !p.validateSingleDestinationHeader(f.Value, sameOriginClient, hasCapPrefix, capScope, allowRealTargetOrigin) {
			return false
		}
	}
	return true
}

func (p *DestinationPolicy) validateSingleDestinationHeader(
	rawVal string,
	sameOriginClient, hasCapPrefix bool,
	capScope *CapabilityScope,
	allowRealTargetOrigin bool,
) bool {
	// Trim ONLY RFC 9110 §5.5 OWS (SP / HTAB), matching net/textproto.TrimString.
	// Using strings.TrimSpace would strip Unicode whitespace (\u00a0, \u3000) and ASCII
	// \v/\f/\r/\n before the CTL and prefix checks while net/http transmits them verbatim (P1-4).
	raw := strings.Trim(rawVal, " \t")
	if raw == "" || strings.ContainsRune(raw, '#') || hasASCIIControlByte(raw) {
		return false
	}

	var rawPath string
	if strings.HasPrefix(raw, "/") {
		if strings.HasPrefix(raw, "//") {
			return false
		}
		rawPath = raw
	} else {
		var ok bool
		rawPath, ok = p.parseAbsoluteDestinationPath(raw, sameOriginClient, allowRealTargetOrigin)
		if !ok {
			return false
		}
	}

	// Because the proxy forwards Destination headers verbatim without path normalization,
	// reject any literal or percent-encoded dot-segments (`.`/`..`/`%2e`/`%2e%2e`) before
	// parseAndCleanPath can collapse them and mask wire-boundary bypasses such as
	// `/dav%2Fsecret/./x`, `/%64av/./x`, or `http://host//dav/./x` (P1-2).
	destReqPath, _, _ := splitPathQuery(rawPath)
	if hasRawDotSegment(destReqPath) {
		return false
	}
	parsedDest, perr := parseAndCleanPath(rawPath)
	if perr != nil {
		return false
	}
	// If TargetSubpath is configured, require BOTH canonical decoded and un-collapsed wire
	// paths to stay inside TargetSubpath instead of relying on Resolve auto-prefixing.
	if p.TargetSubpath != "" {
		rawCheck := parsedDest.wireRawPath
		if rawCheck == "" {
			rawCheck = (&url.URL{Path: parsedDest.wirePath}).EscapedPath()
		}
		if !isUnderSubpath(parsedDest.canonicalPath, p.TargetSubpath) ||
			!isWireUnderPrefix(rawCheck, p.TargetSubpath) {
			return false
		}
	}
	resolved, err := p.Resolve(rawPath, false)
	if err != nil {
		return false
	}
	if hasCapPrefix && !capScope.AllowsPath(resolved) {
		return false
	}
	return true
}

func (p *DestinationPolicy) parseAbsoluteDestinationPath(
	raw string,
	sameOriginClient, allowRealTargetOrigin bool,
) (string, bool) {
	sep := strings.Index(raw, "://")
	if sep <= 0 {
		return "", false
	}
	scheme := strings.ToLower(raw[:sep])
	if scheme != "http" && scheme != "https" {
		return "", false
	}
	restStart := sep + 3
	restIdx := strings.IndexAny(raw[restStart:], "/?")
	var authority string
	if restIdx == -1 {
		authority = raw[restStart:]
	} else {
		restIdx += restStart
		authority = raw[restStart:restIdx]
	}
	if authority == "" || strings.HasSuffix(authority, ":") || strings.ContainsAny(authority, "@\\ \t%") {
		return "", false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Opaque != "" || u.User != nil || u.Host == "" || u.Host != authority || u.Hostname() == "" || strings.ToLower(u.Scheme) != scheme {
		return "", false
	}
	port, ok := parseStrictDestinationPort(scheme, u.Port())
	if !ok {
		return "", false
	}
	host := strings.ToLower(u.Hostname())
	originAllowed := (sameOriginClient && p.isVirtualOrigin(scheme, host, port)) ||
		(allowRealTargetOrigin && (p.IsExactTargetOrigin(scheme, host, port) || p.isEffectiveOrigin(scheme, host, port)))
	if !originAllowed {
		return "", false
	}
	// Extract the exact un-collapsed wire suffix directly from `raw` (matching
	// rewriteVirtualDestinationHeader) so Go's EscapedPath() never silently discards
	// u.RawPath on bytes like '|' or non-ASCII UTF-8 and turns `%2F` into '/' (P1-1).
	if restIdx == -1 {
		return "/", true
	}
	if raw[restIdx] == '/' {
		return raw[restIdx:], true
	}
	return "/" + raw[restIdx:], true
}

func parseStrictDestinationPort(scheme, port string) (string, bool) {
	if port == "" {
		return defaultSchemePort(scheme), true
	}
	pNum, err := strconv.Atoi(port)
	if err != nil || pNum < 1 || pNum > 65535 || strconv.Itoa(pNum) != port {
		return "", false
	}
	return port, true
}

func (p *DestinationPolicy) rewriteVirtualDestinationHeader(raw string) string {
	vp := p.virtualOrigin.Load()
	if vp == nil || *vp == "" {
		return raw
	}
	virtualOrigin := *vp
	// Trim ONLY RFC 9110 §5.5 OWS (SP / HTAB) to stay consistent with net/http and AllowsDestinationHeader (P1-4).
	trimmed := strings.Trim(raw, " \t")
	if trimmed == "" || hasASCIIControlByte(trimmed) {
		return raw
	}
	sep := strings.Index(trimmed, "://")
	if sep <= 0 {
		return raw
	}
	sch := strings.ToLower(trimmed[:sep])
	if sch != "http" && sch != "https" {
		return raw
	}
	restStart := sep + 3
	restIdx := strings.IndexAny(trimmed[restStart:], "/?#")
	var authority string
	if restIdx == -1 {
		authority = trimmed[restStart:]
	} else {
		restIdx += restStart
		authority = trimmed[restStart:restIdx]
	}
	if authority == "" || strings.ContainsAny(authority, "@\\ \t") {
		return raw
	}
	u, err := url.Parse(sch + "://" + authority)
	if err != nil || u.User != nil || u.Hostname() == "" {
		return raw
	}
	port := u.Port()
	if port == "" {
		port = defaultSchemePort(sch)
	}
	if sch+"://"+canonicalHostPort(sch, strings.ToLower(u.Hostname()), port) != virtualOrigin {
		return raw
	}
	var rawSuffix string
	if restIdx == -1 {
		rawSuffix = "/"
	} else if trimmed[restIdx] == '/' {
		rawSuffix = trimmed[restIdx:]
	} else {
		rawSuffix = "/" + trimmed[restIdx:]
	}
	return p.EffectiveOrigin() + rawSuffix
}

// RewriteLocationHeader rewrites same-target (or same-upstream-host) Location headers to safe
// single-slash relative paths while preserving #fragment. Strips WHATWG-ignored ASCII tabs/CR/LF
// before parsing so `/\t/evil.example` can NEVER bypass leading-`//` collapse (H-9)!
func (p *DestinationPolicy) RewriteLocationHeader(loc string, currentDest *ResolvedDestination) string {
	// WHATWG URL Standard §4.3: browsers strip 0x09 (HTAB), 0x0A (LF), 0x0D (CR) before parsing.
	cleaned := strings.Map(func(r rune) rune {
		if r == '\t' || r == '\r' || r == '\n' {
			return -1
		}
		return r
	}, loc)
	origTrimmed := strings.TrimSpace(loc)
	cleaned = strings.TrimSpace(cleaned)
	if cleaned == "" {
		return ""
	}
	if hasASCIIControlByte(cleaned) {
		return "/"
	}
	// Block HTAB/CR/LF-smuggled protocol-relative redirects (`/\t/evil.example` -> `//evil.example`)
	// and backslash-smuggled authority redirects (`/\evil.example`).
	if strings.HasPrefix(cleaned, "\\") || strings.HasPrefix(cleaned, "/\\") ||
		(strings.HasPrefix(cleaned, "//") && !strings.HasPrefix(origTrimmed, "//")) {
		return "/" + strings.TrimLeft(cleaned, "/\\")
	}
	baseURL := p.CookieURL(currentDest.URL)
	if baseURL.Scheme == "ws" {
		cp := *baseURL
		cp.Scheme = "http"
		baseURL = &cp
	} else if baseURL.Scheme == "wss" {
		cp := *baseURL
		cp.Scheme = "https"
		baseURL = &cp
	}

	u, err := url.Parse(cleaned)
	if err != nil {
		// Fail-Closed on unparseable relative-looking URLs: collapse leading '/' and '\'.
		if strings.HasPrefix(cleaned, "/") || strings.HasPrefix(cleaned, "\\") {
			return "/" + strings.TrimLeft(cleaned, "/\\")
		}
		return cleaned
	}
	resolved := baseURL.ResolveReference(u)
	scheme := strings.ToLower(resolved.Scheme)
	if scheme != "http" && scheme != "https" {
		return cleaned
	}
	host := strings.ToLower(resolved.Hostname())
	port := resolved.Port()
	if port == "" {
		port = defaultSchemePort(scheme)
	}

	if !(p.IsExactTargetOrigin(scheme, host, port) || p.isEffectiveOrigin(scheme, host, port)) {
		return cleaned
	}

	suffix := resolved.EscapedPath()
	// Normalize leading multiple slashes (`//evil.example` -> `/evil.example`) to block protocol-relative redirects.
	suffix = "/" + strings.TrimLeft(suffix, "/")
	if resolved.RawQuery != "" || resolved.ForceQuery {
		suffix += "?" + resolved.RawQuery
	}
	if frag := resolved.EscapedFragment(); frag != "" {
		suffix += "#" + frag
	}
	return suffix
}

// ---- Unified Request & Response Header Sanitization (HTTP + WS Parity) ----

var forbiddenRequestHeaders = map[string]bool{
	"connection":              true,
	"keep-alive":              true,
	"proxy-authenticate":      true,
	"proxy-authorization":     true,
	"te":                      true,
	"trailer":                 true,
	"transfer-encoding":       true,
	"upgrade":                 true,
	"host":                    true,
	"cookie":                  true,
	"x-client-cookie":         true,
	"x-p2p-cookie-mutations":  true,
	"x-p2p-cookie-seq":        true,
	"x-p2p-client-decompress": true,
	"x-forwarded-for":         true,
	"x-forwarded-host":        true,
	"x-forwarded-proto":       true,
	"x-forwarded-port":        true,
	"x-forwarded-prefix":      true,
	"x-forwarded-ssl":         true,
	"front-end-https":         true,
	"x-real-ip":               true,
	"x-client-ip":             true,
	"cf-connecting-ip":        true,
	"true-client-ip":          true,
	"x-original-url":          true,
	"x-original-host":         true,
	"x-host":                  true,
	"x-rewrite-url":           true,
	"forwarded":               true,
	"x-p2p-dest-host":         true,
	"x-p2p-dest-scheme":       true,
	"x-p2p-upload-id":         true,
	"x-p2p-body-length":       true,
}

var methodOverrideHeaders = map[string]bool{
	"x-http-method-override": true,
	"x-method-override":      true,
	"x-http-method":          true,
}

var forbiddenResponseHeaders = map[string]bool{
	"connection":                true,
	"keep-alive":                true,
	"proxy-authenticate":        true,
	"proxy-authorization":       true,
	"te":                        true,
	"trailer":                   true,
	"transfer-encoding":         true,
	"upgrade":                   true,
	"strict-transport-security": true,
	"clear-site-data":           true,
	"service-worker-allowed":    true,
	"alt-svc":                   true,
	"nel":                       true,
	"report-to":                 true,
	"x-p2p-content-encoding":    true,
	"x-p2p-cookie-delta":        true,
}

func collectConnectionDropHeaders(fields []protocol.HeaderField) map[string]bool {
	connDrop := map[string]bool{}
	for _, f := range fields {
		if !strings.EqualFold(f.Name, "connection") {
			continue
		}
		for _, tok := range strings.Split(f.Value, ",") {
			if t := strings.ToLower(strings.TrimSpace(tok)); t != "" {
				connDrop[t] = true
			}
		}
	}
	return connDrop
}

func (p *DestinationPolicy) applySanitizedRequestHeader(
	out http.Header,
	f protocol.HeaderField,
	connDrop map[string]bool,
	sameOriginClient, allowWSUpgradeHeaders, readonly bool,
) {
	k := strings.ToLower(f.Name)
	if allowWSUpgradeHeaders && k == "sec-websocket-protocol" {
		out.Add(f.Name, f.Value)
		return
	}
	if strings.HasPrefix(k, "sec-websocket-") || forbiddenRequestHeaders[k] || connDrop[k] {
		return
	}
	if readonly && methodOverrideHeaders[k] {
		return
	}
	switch k {
	case "origin":
		trimmed := strings.TrimSpace(f.Value)
		// NEVER rewrite `Origin: null` or cross-site external Origin to EffectiveOrigin()!
		if strings.EqualFold(trimmed, "null") {
			out.Set("Origin", "null")
		} else if sameOriginClient {
			out.Set("Origin", p.EffectiveOrigin())
		} else if trimmed != "" {
			out.Set("Origin", trimmed)
		}
	case "referer":
		// Rewrite Referer ONLY for verified same-origin clients (never spoof cross-site Referer!).
		if sameOriginClient {
			if rewritten := p.sanitizeReferer(f.Value); rewritten != "" {
				out.Set("Referer", rewritten)
			}
		}
	case "destination":
		val := f.Value
		if sameOriginClient {
			val = p.rewriteVirtualDestinationHeader(val)
		}
		out.Add(f.Name, val)
	default:
		out.Add(f.Name, f.Value)
	}
}

// SanitizeRequestHeaders builds clean upstream HTTP/WS headers from V7 TLV fields using
// the authoritative V7 `fetchCtx` bitfield (Fail-Closed: unset `FetchCtxSameOriginClient`
// is ALWAYS treated as cross-site; `Origin: null` and external Origin/Referer are NEVER
// rewritten to EffectiveOrigin; `FetchCtxCredentialsOmit` suppresses Cookie injection;
// `readonly` strips method-override headers).
func (p *DestinationPolicy) SanitizeRequestHeaders(
	fields []protocol.HeaderField,
	fetchCtx uint8,
	method string,
	dest *ResolvedDestination,
	clientIP string,
	jar *ProxyCookieJar,
	allowWSUpgradeHeaders bool,
	readonly bool,
) http.Header {
	connDrop := collectConnectionDropHeaders(fields)
	cookieURL := p.CookieURL(dest.URL)
	sameOriginClient := (fetchCtx & protocol.FetchCtxSameOriginClient) != 0
	credentialsOmit := (fetchCtx & protocol.FetchCtxCredentialsOmit) != 0

	out := make(http.Header)
	for _, f := range fields {
		p.applySanitizedRequestHeader(out, f, connDrop, sameOriginClient, allowWSUpgradeHeaders, readonly)
	}

	if clientIP != "" {
		out.Set("X-Forwarded-For", clientIP)
		out.Set("X-Real-IP", clientIP)
	}
	out.Set("X-Forwarded-Proto", normalizeOriginScheme(dest.URL.Scheme))

	if jar != nil && !credentialsOmit {
		ctx := CookieRequestContext{
			Method:           method,
			SameOriginClient: sameOriginClient,
		}
		if cookieVal := jar.BuildCookieHeaderWithContext(cookieURL, ctx); cookieVal != "" {
			out.Set("Cookie", cookieVal)
		}
	}

	// Suppress Go net/http's default "Go-http-client/1.1" fallback if the client omitted User-Agent.
	if _, hasUA := out["User-Agent"]; !hasUA {
		out["User-Agent"] = []string{""}
	}

	return out
}

func (p *DestinationPolicy) sanitizeReferer(rawRef string) string {
	u, err := url.Parse(strings.TrimSpace(rawRef))
	if err != nil {
		return ""
	}
	sch := strings.ToLower(u.Scheme)
	if sch != "http" && sch != "https" {
		return ""
	}
	refPath := u.EscapedPath()
	if refPath == "" {
		refPath = "/"
	} else {
		refPath = "/" + strings.TrimLeft(refPath, "/")
	}
	out := p.EffectiveOrigin() + refPath
	if u.RawQuery != "" || u.ForceQuery {
		out += "?" + u.RawQuery
	}
	return out
}

// StripResponseHopByHop returns the lowercase set of response headers to strip,
// including any headers named inside the response's Connection header.
func StripResponseHopByHop(respHdr http.Header) map[string]bool {
	drop := make(map[string]bool, len(forbiddenResponseHeaders)+4)
	for k := range forbiddenResponseHeaders {
		drop[k] = true
	}
	for _, connVal := range respHdr.Values("Connection") {
		for _, tok := range strings.Split(connVal, ",") {
			if t := strings.ToLower(strings.TrimSpace(tok)); t != "" {
				drop[t] = true
			}
		}
	}
	return drop
}

func cookieEntriesToMutations(entries []protocol.CookieEntry) []ClientCookieMutation {
	if len(entries) == 0 {
		return nil
	}
	out := make([]ClientCookieMutation, 0, len(entries))
	for _, e := range entries {
		op := "set"
		if e.Op == protocol.CookieOpDel {
			op = "del"
		}
		out = append(out, ClientCookieMutation{
			Op:      op,
			Name:    e.Name,
			Value:   e.Value,
			Path:    e.Path,
			Expires: e.ExpiresMs,
			Secure:  e.Secure,
		})
	}
	return out
}

func cookieDeltasToEntries(deltas []CookieDelta) []protocol.CookieEntry {
	if len(deltas) == 0 {
		return nil
	}
	out := make([]protocol.CookieEntry, 0, len(deltas))
	for _, d := range deltas {
		op := protocol.CookieOpSet
		if d.Op == "del" {
			op = protocol.CookieOpDel
		}
		name := protocol.SanitizeHeaderValue(d.Name)
		if len(name) == 0 || len(name) > protocol.MaxCookieNameLen {
			continue
		}
		val := ""
		if !d.HttpOnly {
			val = protocol.SanitizeHeaderValue(d.Value)
		}
		out = append(out, protocol.CookieEntry{
			Op:        op,
			Secure:    d.Secure,
			HttpOnly:  d.HttpOnly,
			Name:      name,
			Value:     val,
			Path:      protocol.SanitizeHeaderValue(d.Path),
			ExpiresMs: d.Expires,
		})
	}
	return out
}
