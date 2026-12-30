package proxy

import (
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/net/publicsuffix"
)

type parsedSetCookie struct {
	name          string
	value         string
	domain        string
	hasDomainAttr bool
	path          string
	expires       time.Time
	maxAge        int
	secure        bool
	httpOnly      bool
	sameSite      http.SameSite
}

// parseSetCookieHeader implements a hybrid RFC 6265 §5.2 UA Set-Cookie parser (WC-06):
//   - Splits at the first ';' into name=value and optional raw attributes.
//   - Parses and validates name=value under RFC 6265 §5.2 rules, preserving valid UTF-8,
//     backslashes '\', and literal surrounding quotes while strictly rejecting CTLs (< 0x20, 0x7f),
//     ';', and invalid UTF-8.
//   - Delegates attribute parsing (Expires, Max-Age, Domain, Path, Secure, HttpOnly, SameSite)
//     to Go stdlib http.ParseSetCookie("a=b;" + rawAttrs).
//   - Records hasDomainAttr whenever ANY raw Domain attribute is present (including empty `Domain=`),
//     enabling Fail-Closed __Host- rejection even when http.ParseSetCookie yields Domain == "".
func parseSetCookieHeader(raw string) (*parsedSetCookie, bool) {
	if raw == "" {
		return nil, false
	}
	nameValue, rawAttrs, hasAttrs := strings.Cut(raw, ";")
	rawName, rawVal, hasEq := strings.Cut(nameValue, "=")
	if !hasEq {
		return nil, false
	}
	name := strings.Trim(rawName, " \t")
	val := strings.Trim(rawVal, " \t")
	if !isValidCookieName(name) || !isValidCookieValue(val) {
		return nil, false
	}
	if len(name)+len(val) > MaxCookieNameValueBytes {
		return nil, false
	}

	out := &parsedSetCookie{
		name:  name,
		value: val,
	}
	if !hasAttrs || strings.Trim(rawAttrs, " \t") == "" {
		return out, true
	}

	out.hasDomainAttr = hasRawDomainAttr(rawAttrs)
	attrCookie, err := http.ParseSetCookie("a=b;" + rawAttrs)
	if err != nil {
		return nil, false
	}
	out.domain = attrCookie.Domain
	out.path = attrCookie.Path
	out.expires = attrCookie.Expires
	out.maxAge = attrCookie.MaxAge
	out.secure = attrCookie.Secure
	out.httpOnly = attrCookie.HttpOnly
	out.sameSite = attrCookie.SameSite
	return out, true
}

func hasRawDomainAttr(rawAttrs string) bool {
	for _, part := range strings.Split(rawAttrs, ";") {
		p := strings.Trim(part, " \t")
		if p == "" {
			continue
		}
		attr, _, _ := strings.Cut(p, "=")
		if strings.EqualFold(strings.Trim(attr, " \t"), "domain") {
			return true
		}
	}
	return false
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

// isValidCookieValue enforces RFC 6265 §5.2 UA cookie value hygiene (matching TS
// parseDocumentCookieAssignment and Go TLV header validation): allows printable ASCII, spaces,
// commas, quotes, backslashes, JSON punctuation, and valid UTF-8 while strictly rejecting
// CTLs (< 0x20, 0x7F), ';', and invalid UTF-8 sequences.
func isValidCookieValue(v string) bool {
	if len(v) > MaxCookieNameValueBytes || !utf8.ValidString(v) {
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
