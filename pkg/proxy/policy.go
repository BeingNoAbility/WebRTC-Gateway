package proxy

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"webrtc-gateway/pkg/protocol"
)

const (
	// Forbidden cross-origin proxy prefix (single-target Agent rejects all cross-origin tunneling).
	forbiddenCrossOriginProxyPrefix = "/__p2p_proxy__/"
)

var (
	ErrInvalidTargetURL    = errors.New("proxy: target URL must use http:// or https:// with a non-empty host")
	ErrInvalidUpstreamHost = errors.New("proxy: invalid upstream host authority")
	ErrUnsafeDestination   = errors.New("proxy: unsafe or unauthorized destination")
)

// CapabilityScope restricts a share-link visitor session to a path prefix and optional read-only methods.
type CapabilityScope struct {
	PathPrefix string
	Readonly   bool
}

type staticPathPrefixCtxKey struct{}

// WithStaticPathPrefix attaches an active CapabilityScope.PathPrefix to ctx so StaticFSHandler
// can enforce prefix confinement even when -follow-symlinks is explicitly enabled.
func WithStaticPathPrefix(ctx context.Context, prefix string) context.Context {
	if prefix == "" || prefix == "/" {
		return ctx
	}
	return context.WithValue(ctx, staticPathPrefixCtxKey{}, path.Clean("/"+prefix))
}

// StaticPathPrefixFromContext returns the canonical CapabilityScope path prefix ("/docs") or "".
func StaticPathPrefixFromContext(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	v, _ := ctx.Value(staticPathPrefixCtxKey{}).(string)
	return v
}

// AllowsPath validates a resolved destination against the capability scope's PathPrefix using
// BOTH the canonical decoded path AND the wire-escaped path (eliminates %2F differential bypass,
// ..%2F traversal bypass, and TargetSubpath+PathPrefix mismatch bypasses).
func (c *CapabilityScope) AllowsPath(dest *ResolvedDestination) bool {
	if c == nil {
		return true
	}
	if dest == nil || dest.URL == nil {
		return false
	}
	if c.PathPrefix == "" || c.PathPrefix == "/" {
		return true
	}
	cleanPrefix := path.Clean("/" + c.PathPrefix)
	allowedPrefix := cleanPrefix
	if dest.TargetSubpath != "" &&
		cleanPrefix != dest.TargetSubpath &&
		!strings.HasPrefix(cleanPrefix, dest.TargetSubpath+"/") {
		allowedPrefix = path.Clean(dest.TargetSubpath + cleanPrefix)
	}
	canonReq := dest.CanonicalPath
	if canonReq == "" {
		canonReq = cleanPathPreserveSlash(dest.URL.Path)
	}
	if canonReq != allowedPrefix && !strings.HasPrefix(canonReq, allowedPrefix+"/") {
		return false
	}
	// H-7: Also require literal '/' boundary on the wire-escaped path so `/public%2Fsecret`
	// can NEVER bypass PathPrefix="/public", while still permitting valid percent-encoded
	// non-ASCII or space segments (e.g. PathPrefix="/shared docs" or "/文档").
	wirePath := dest.URL.EscapedPath()
	return isWireUnderPrefix(wirePath, allowedPrefix)
}

// AllowsDestination validates a request AFTER policy.Resolve() against both Readonly method rules
// and PathPrefix confinement (AllowsPath).
func (c *CapabilityScope) AllowsDestination(kind uint8, method string, dest *ResolvedDestination) bool {
	if c == nil {
		return true
	}
	if dest == nil || dest.URL == nil {
		return false
	}
	if c.Readonly {
		if kind == protocol.StreamKindWS {
			return false
		}
		switch strings.ToUpper(method) {
		case http.MethodGet, http.MethodHead, http.MethodOptions:
		default:
			return false
		}
	}
	return c.AllowsPath(dest)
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
func (p *DestinationPolicy) AllowsDestinationHeader(headers []protocol.HeaderField, fetchCtx uint8, capScope *CapabilityScope, allowRealTargetOrigin bool) bool {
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
		// Trim ONLY RFC 9110 §5.5 OWS (SP / HTAB), matching net/textproto.TrimString.
		// Using strings.TrimSpace would strip Unicode whitespace (\u00a0, \u3000) and ASCII
		// \v/\f/\r/\n before the CTL and prefix checks while net/http transmits them verbatim (P1-4).
		raw := strings.Trim(f.Value, " \t")
		if raw == "" || strings.ContainsRune(raw, '#') {
			return false
		}
		for i := 0; i < len(raw); i++ {
			if raw[i] < 0x20 || raw[i] == 0x7f {
				return false
			}
		}
		var rawPath string
		if strings.HasPrefix(raw, "/") {
			if strings.HasPrefix(raw, "//") {
				return false
			}
			rawPath = raw
		} else {
			sep := strings.Index(raw, "://")
			if sep <= 0 {
				return false
			}
			scheme := strings.ToLower(raw[:sep])
			if scheme != "http" && scheme != "https" {
				return false
			}
			restStart := sep + 3
			restIdx := -1
			for i := restStart; i < len(raw); i++ {
				if raw[i] == '/' || raw[i] == '?' {
					restIdx = i
					break
				}
			}
			var authority string
			if restIdx == -1 {
				authority = raw[restStart:]
			} else {
				authority = raw[restStart:restIdx]
			}
			if authority == "" || strings.HasSuffix(authority, ":") || strings.ContainsAny(authority, "@\\ \t%") {
				return false
			}
			u, err := url.Parse(raw)
			if err != nil || u.Opaque != "" || u.User != nil || u.Host == "" || u.Host != authority || u.Hostname() == "" || strings.ToLower(u.Scheme) != scheme {
				return false
			}
			port := u.Port()
			if port != "" {
				pNum, aerr := strconv.Atoi(port)
				if aerr != nil || pNum < 1 || pNum > 65535 || strconv.Itoa(pNum) != port {
					return false
				}
			} else {
				port = defaultSchemePort(scheme)
			}
			host := strings.ToLower(u.Hostname())
			originAllowed := (sameOriginClient && p.isVirtualOrigin(scheme, host, port)) ||
				(allowRealTargetOrigin && (p.IsExactTargetOrigin(scheme, host, port) || p.isEffectiveOrigin(scheme, host, port)))
			if !originAllowed {
				return false
			}
			// Extract the exact un-collapsed wire suffix directly from `raw` (matching
			// rewriteVirtualDestinationHeader) so Go's EscapedPath() never silently discards
			// u.RawPath on bytes like '|' or non-ASCII UTF-8 and turns `%2F` into '/' (P1-1).
			if restIdx == -1 {
				rawPath = "/"
			} else if raw[restIdx] == '/' {
				rawPath = raw[restIdx:]
			} else {
				rawPath = "/" + raw[restIdx:]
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
	}
	return true
}

// DestinationPolicy is the single authoritative routing & header-sanitization policy
// shared identically by HTTPProxy and WSProxy.
// Strict 1 Agent = 1 Target Origin (zero external/multi-domain proxying).
type DestinationPolicy struct {
	TargetBase           *url.URL
	TargetScheme         string // "http" or "https"
	TargetHost           string // lowercase hostname without port
	TargetPort           string // canonical port ("80", "443", or explicit)
	TargetHostPort       string // canonical host[:port]
	TargetSubpath        string // "" or "/subpath" (cleaned, no trailing slash)
	TargetSubpathEscaped string // "" or Go-valid escaped form of TargetSubpath (e.g. "/my%20app")

	// Optional -upstream-host override for virtual-host reverse proxies (Nginx/Caddy/Ingress).
	UpstreamHost     string // "" or canonical host[:port]
	UpstreamHostName string // "" or lowercase hostname without port
	UpstreamPort     string // "" or canonical port

	// Optional synthetic non-owner backend origin (e.g. "http://<nodeID>.internal") advertised to
	// public/capability visitors so same-origin WebDAV Destination headers translate to EffectiveOrigin()
	// without exposing internal hosts/ports to untrusted visitors.
	virtualOrigin atomic.Pointer[string]
}

// SetVirtualOrigin sets the synthetic non-owner origin (e.g. "http://<nodeID>.internal")
// used to translate SW-rewritten same-origin WebDAV Destination headers to EffectiveOrigin().
func (p *DestinationPolicy) SetVirtualOrigin(raw string) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		p.virtualOrigin.Store(nil)
		return
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.User != nil || u.Hostname() == "" || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return
	}
	sch := strings.ToLower(u.Scheme)
	if sch != "http" && sch != "https" {
		return
	}
	port := u.Port()
	if port == "" {
		port = defaultSchemePort(sch)
	}
	norm := sch + "://" + canonicalHostPort(sch, strings.ToLower(u.Hostname()), port)
	p.virtualOrigin.Store(&norm)
}

func (p *DestinationPolicy) rewriteVirtualDestinationHeader(raw string) string {
	vp := p.virtualOrigin.Load()
	if vp == nil || *vp == "" {
		return raw
	}
	virtualOrigin := *vp
	// Trim ONLY RFC 9110 §5.5 OWS (SP / HTAB) to stay consistent with net/http and AllowsDestinationHeader (P1-4).
	trimmed := strings.Trim(raw, " \t")
	if trimmed == "" {
		return raw
	}
	for i := 0; i < len(trimmed); i++ {
		if trimmed[i] < 0x20 || trimmed[i] == 0x7f {
			return raw
		}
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
	restIdx := -1
	for i := restStart; i < len(trimmed); i++ {
		if trimmed[i] == '/' || trimmed[i] == '?' || trimmed[i] == '#' {
			restIdx = i
			break
		}
	}
	var authority string
	if restIdx == -1 {
		authority = trimmed[restStart:]
	} else {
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

// NewDestinationPolicy validates targetRaw and an optional upstreamHostRaw override.
func NewDestinationPolicy(targetRaw string, upstreamHostRaw string) (*DestinationPolicy, error) {
	u, err := url.Parse(strings.TrimSpace(targetRaw))
	if err != nil {
		return nil, fmt.Errorf("%w: malformed URL", ErrInvalidTargetURL)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return nil, fmt.Errorf("%w: scheme must be http or https", ErrInvalidTargetURL)
	}
	if u.Hostname() == "" {
		return nil, fmt.Errorf("%w: host is required", ErrInvalidTargetURL)
	}
	if u.User != nil {
		return nil, fmt.Errorf("%w: embedded userinfo is not allowed", ErrInvalidTargetURL)
	}
	if u.RawQuery != "" {
		return nil, fmt.Errorf("%w: query string is not allowed", ErrInvalidTargetURL)
	}
	if u.Fragment != "" {
		return nil, fmt.Errorf("%w: fragment is not allowed", ErrInvalidTargetURL)
	}
	host := strings.ToLower(u.Hostname())
	port := u.Port()
	if port != "" {
		pNum, aerr := strconv.Atoi(port)
		if aerr != nil || pNum < 1 || pNum > 65535 {
			return nil, fmt.Errorf("%w: port must be between 1 and 65535", ErrInvalidTargetURL)
		}
	} else {
		port = defaultSchemePort(scheme)
	}
	sub := ""
	subEscaped := ""
	if u.Path != "" && u.Path != "/" {
		sub = strings.TrimRight(path.Clean("/"+u.Path), "/")
		if sub == "/" {
			sub = ""
		} else {
			subEscaped = (&url.URL{Path: sub}).EscapedPath()
		}
	}

	upCanon, upHost, upPort, err := NormalizeUpstreamHost(scheme, upstreamHostRaw)
	if err != nil {
		return nil, err
	}

	return &DestinationPolicy{
		TargetBase:           u,
		TargetScheme:         scheme,
		TargetHost:           host,
		TargetPort:           port,
		TargetHostPort:       canonicalHostPort(scheme, host, port),
		TargetSubpath:        sub,
		TargetSubpathEscaped: subEscaped,
		UpstreamHost:         upCanon,
		UpstreamHostName:     upHost,
		UpstreamPort:         upPort,
	}, nil
}

// NormalizeUpstreamHost validates an optional RFC 9110 host[:port] Host header override (Fail-Closed).
func NormalizeUpstreamHost(scheme, raw string) (canonHostPort, hostOnly, port string, err error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", "", "", nil
	}
	if strings.ContainsAny(s, "?#@\\/ \t\r\n") || strings.Contains(s, "://") {
		return "", "", "", fmt.Errorf("%w: illegal character in %q", ErrInvalidUpstreamHost, raw)
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return "", "", "", fmt.Errorf("%w: control char in %q", ErrInvalidUpstreamHost, raw)
		}
	}
	u, perr := url.Parse(scheme + "://" + s)
	if perr != nil || u.Hostname() == "" || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return "", "", "", fmt.Errorf("%w: malformed authority %q", ErrInvalidUpstreamHost, raw)
	}
	hostOnly = strings.ToLower(u.Hostname())
	port = u.Port()
	if port != "" {
		pNum, aerr := strconv.Atoi(port)
		if aerr != nil || pNum < 1 || pNum > 65535 {
			return "", "", "", fmt.Errorf("%w: invalid port in %q", ErrInvalidUpstreamHost, raw)
		}
	} else {
		port = defaultSchemePort(scheme)
	}
	canonHostPort = canonicalHostPort(scheme, hostOnly, port)
	return canonHostPort, hostOnly, port, nil
}

// EffectiveHost returns UpstreamHost if configured, otherwise TargetHostPort.
func (p *DestinationPolicy) EffectiveHost() string {
	if p.UpstreamHost != "" {
		return p.UpstreamHost
	}
	return p.TargetHostPort
}

// TargetOrigin returns the canonical scheme://host[:port] of -target.
func (p *DestinationPolicy) TargetOrigin() string {
	return p.TargetScheme + "://" + p.TargetHostPort
}

// EffectiveOrigin returns scheme://EffectiveHost() used for Origin/Referer/BackendMeta/Location matching.
func (p *DestinationPolicy) EffectiveOrigin() string {
	return p.TargetScheme + "://" + p.EffectiveHost()
}

// DefaultTLSServerName returns explicit SNI if set, or defaults to UpstreamHostName for HTTPS targets
// (so `-target https://192.0.2.10 -upstream-host app.example.com` automatically sends SNI app.example.com).
func (p *DestinationPolicy) DefaultTLSServerName(explicitSNI string) string {
	if explicitSNI != "" {
		return explicitSNI
	}
	if p.TargetScheme == "https" && p.UpstreamHostName != "" && net.ParseIP(p.UpstreamHostName) == nil {
		return p.UpstreamHostName
	}
	return ""
}

// EffectiveBaseURL returns a URL sharing TargetBase's scheme/path with Host set to EffectiveHost(),
// ensuring ProxyCookieJar domain checks match virtual-host cookies when -upstream-host is set.
func (p *DestinationPolicy) EffectiveBaseURL() *url.URL {
	cp := *p.TargetBase
	cp.Host = p.EffectiveHost()
	return &cp
}

// CookieURL maps a resolved target URL to the virtual-host authority for ProxyCookieJar operations.
func (p *DestinationPolicy) CookieURL(destURL *url.URL) *url.URL {
	if destURL == nil || p.UpstreamHost == "" {
		return destURL
	}
	cp := *destURL
	cp.Host = p.UpstreamHost
	return &cp
}

func (p *DestinationPolicy) IsExactTargetOrigin(scheme, host, port string) bool {
	s := normalizeOriginScheme(scheme)
	if port == "" {
		port = defaultSchemePort(s)
	}
	h := strings.ToLower(strings.Trim(host, "[]"))
	return s == p.TargetScheme && h == p.TargetHost && port == p.TargetPort
}

func (p *DestinationPolicy) isEffectiveOrigin(scheme, host, port string) bool {
	if p.UpstreamHost == "" {
		return false
	}
	s := normalizeOriginScheme(scheme)
	if port == "" {
		port = defaultSchemePort(s)
	}
	h := strings.ToLower(strings.Trim(host, "[]"))
	return s == p.TargetScheme && h == p.UpstreamHostName && port == p.UpstreamPort
}

func (p *DestinationPolicy) isVirtualOrigin(scheme, host, port string) bool {
	vp := p.virtualOrigin.Load()
	if vp == nil || *vp == "" {
		return false
	}
	s := normalizeOriginScheme(scheme)
	if port == "" {
		port = defaultSchemePort(s)
	}
	h := strings.ToLower(strings.Trim(host, "[]"))
	return s+"://"+canonicalHostPort(s, h, port) == *vp
}

func normalizeOriginScheme(scheme string) string {
	s := strings.ToLower(scheme)
	switch s {
	case "ws":
		return "http"
	case "wss":
		return "https"
	default:
		return s
	}
}

// ResolvedDestination is the validated upstream URL for HTTP or WS proxying together with
// its canonical decoded path (used strictly for security/confinement checks without mutating
// the upstream wire path).
type ResolvedDestination struct {
	URL           *url.URL
	CanonicalPath string
	TargetSubpath string
}

type parsedTargetPath struct {
	decodedPath   string
	canonicalPath string
	wirePath      string
	wireRawPath   string
	rawQuery      string
	forceQuery    bool
}

func isUnderSubpath(p, subpath string) bool {
	return p == subpath || strings.HasPrefix(p, subpath+"/")
}

func isUnreservedASCIIByte(b byte) bool {
	return (b >= 'a' && b <= 'z') ||
		(b >= 'A' && b <= 'Z') ||
		(b >= '0' && b <= '9') ||
		b == '-' || b == '_' || b == '.' || b == '~'
}

func isHexByte(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F')
}

func fromHexByte(b byte) byte {
	switch {
	case b >= '0' && b <= '9':
		return b - '0'
	case b >= 'a' && b <= 'f':
		return b - 'a' + 10
	case b >= 'A' && b <= 'F':
		return b - 'A' + 10
	default:
		return 0
	}
}

// isGoValidRawPathByte matches the exact byte set accepted unescaped by Go net/url.validEncoded(..., encodePath).
func isGoValidRawPathByte(c byte) bool {
	if isUnreservedASCIIByte(c) || c == '/' {
		return true
	}
	switch c {
	case '!', '$', '&', '\'', '(', ')', '*', '+', ',', ';', '=', ':', '@', '[', ']':
		return true
	}
	return false
}

// normalizeWireRawPath preserves every valid existing %XX triplet (including hex case and %2F)
// while percent-encoding any byte rejected by Go net/url.validEncoded (e.g. '|', space, non-ASCII)
// so URL.EscapedPath() never silently discards RawPath and rewrites %2F to '/'.
func normalizeWireRawPath(rawPath string) string {
	needsEscape := false
	for i := 0; i < len(rawPath); i++ {
		if rawPath[i] == '%' && i+2 < len(rawPath) && isHexByte(rawPath[i+1]) && isHexByte(rawPath[i+2]) {
			i += 2
			continue
		}
		if !isGoValidRawPathByte(rawPath[i]) {
			needsEscape = true
			break
		}
	}
	if !needsEscape {
		return rawPath
	}
	const hexDigits = "0123456789ABCDEF"
	var sb strings.Builder
	sb.Grow(len(rawPath) + 16)
	for i := 0; i < len(rawPath); i++ {
		c := rawPath[i]
		if c == '%' && i+2 < len(rawPath) && isHexByte(rawPath[i+1]) && isHexByte(rawPath[i+2]) {
			sb.WriteString(rawPath[i : i+3])
			i += 2
			continue
		}
		if isGoValidRawPathByte(c) {
			sb.WriteByte(c)
		} else {
			sb.WriteByte('%')
			sb.WriteByte(hexDigits[c>>4])
			sb.WriteByte(hexDigits[c&0x0f])
		}
	}
	return sb.String()
}

// isWireUnderPrefix checks that wirePath stays within canonicalPrefix along literal '/' segment
// boundaries (never treating %2F as a separator, never allowing leading '//', and never allowing
// needlessly percent-encoded ASCII unreserved bytes in the prefix span such as /%70ublic), while
// supporting spaces, non-ASCII UTF-8 (both upper and lower hex), and sub-delims in prefixes.
func isWireUnderPrefix(wirePath, canonicalPrefix string) bool {
	if canonicalPrefix == "" || canonicalPrefix == "/" {
		return strings.HasPrefix(wirePath, "/")
	}
	if !strings.HasPrefix(wirePath, "/") || strings.HasPrefix(wirePath, "//") {
		return false
	}
	prefixSegs := strings.Split(strings.TrimPrefix(canonicalPrefix, "/"), "/")
	wireSegs := strings.Split(strings.TrimPrefix(wirePath, "/"), "/")
	if len(wireSegs) < len(prefixSegs) {
		return false
	}
	for i, wantSeg := range prefixSegs {
		gotRaw := wireSegs[i]
		for j := 0; j < len(gotRaw); j++ {
			if gotRaw[j] == '%' {
				if j+2 >= len(gotRaw) || !isHexByte(gotRaw[j+1]) || !isHexByte(gotRaw[j+2]) {
					return false
				}
				decodedByte := (fromHexByte(gotRaw[j+1]) << 4) | fromHexByte(gotRaw[j+2])
				if decodedByte == '/' || isUnreservedASCIIByte(decodedByte) {
					return false
				}
				j += 2
			}
		}
		gotUnescaped, err := url.PathUnescape(gotRaw)
		if err != nil || gotUnescaped != wantSeg {
			return false
		}
	}
	return true
}

// hasRawDotSegment reports whether rawPath (split strictly on literal '/', never decoding %2F)
// contains any dot-segment (`.` / `..`, including percent-encoded `%2e` / `%2e%2e`).
func hasRawDotSegment(rawPath string) bool {
	for _, seg := range strings.Split(rawPath, "/") {
		if seg == "." || seg == ".." {
			return true
		}
		if strings.ContainsRune(seg, '%') {
			if u, err := url.PathUnescape(seg); err == nil && (u == "." || u == "..") {
				return true
			}
		}
	}
	return false
}

// Resolve translates an incoming request target strictly to the single configured -target origin
// (confined to TargetSubpath when configured). Cross-origin proxy prefixes are rejected Fail-Closed.
// Wire paths without literal dot-segments preserve `%2F`, consecutive slashes `//`, reserved
// characters, percent-hex case, and empty trailing `?` queries verbatim while confinement checks
// validate BOTH canonical decoded and wire forms.
func (p *DestinationPolicy) Resolve(rawTarget string, isWS bool) (*ResolvedDestination, error) {
	if rawTarget == "" || !strings.HasPrefix(rawTarget, "/") {
		return nil, fmt.Errorf("%w: target must start with /", ErrUnsafeDestination)
	}
	if strings.ContainsRune(rawTarget, '\\') {
		return nil, fmt.Errorf("%w: backslash forbidden in target", ErrUnsafeDestination)
	}
	if strings.HasPrefix(rawTarget, forbiddenCrossOriginProxyPrefix) {
		return nil, fmt.Errorf("%w: cross-origin proxying is not supported (configure a local reverse proxy behind -target)", ErrUnsafeDestination)
	}

	parsed, err := parseAndCleanPath(rawTarget)
	if err != nil {
		return nil, err
	}
	if strings.HasPrefix(parsed.canonicalPath, forbiddenCrossOriginProxyPrefix) ||
		strings.HasPrefix(parsed.decodedPath, forbiddenCrossOriginProxyPrefix) ||
		strings.HasPrefix(parsed.wireRawPath, forbiddenCrossOriginProxyPrefix) {
		return nil, fmt.Errorf("%w: cross-origin proxying is not supported (configure a local reverse proxy behind -target)", ErrUnsafeDestination)
	}

	// Subpath confinement: ensure `-target http://host/subpath` can NEVER be escaped in EITHER
	// wire or decoded canonical form — requests lacking the subpath prefix (e.g. `/api/health`,
	// `/../admin`, `/subpath%2Fsecret`) are strictly confined by auto-prefixing TargetSubpath,
	// while encoded traversals that would escape TargetSubpath (`/subpath/..%2fadmin`,
	// `/..%2f..%2fadmin`) fail closed.
	finalPath := parsed.wirePath
	finalRawPath := parsed.wireRawPath
	finalCanonical := parsed.canonicalPath
	if p.TargetSubpath != "" {
		rawCheck := parsed.wireRawPath
		if rawCheck == "" {
			rawCheck = (&url.URL{Path: parsed.wirePath}).EscapedPath()
		}
		rawUnder := isWireUnderPrefix(rawCheck, p.TargetSubpath)
		canonUnder := isUnderSubpath(parsed.canonicalPath, p.TargetSubpath)
		if rawUnder && !canonUnder {
			return nil, fmt.Errorf("%w: encoded path traversal escapes target subpath", ErrUnsafeDestination)
		}
		if !(rawUnder && canonUnder) {
			if rawCheck == "/" {
				finalPath = p.TargetSubpath + "/"
				if parsed.wireRawPath != "" {
					finalRawPath = p.TargetSubpathEscaped + "/"
				}
			} else {
				finalPath = p.TargetSubpath + parsed.wirePath
				if parsed.wireRawPath != "" {
					finalRawPath = p.TargetSubpathEscaped + parsed.wireRawPath
				}
			}
			finalCanonical = cleanPathPreserveSlash(finalPath)
			if !isUnderSubpath(finalCanonical, p.TargetSubpath) || !isUnderSubpath(finalPath, p.TargetSubpath) {
				return nil, fmt.Errorf("%w: path escapes target subpath", ErrUnsafeDestination)
			}
		}
	}

	u := &url.URL{
		Scheme:     wsOrHTTPScheme(p.TargetScheme, isWS),
		Host:       p.TargetHostPort,
		Path:       finalPath,
		RawPath:    finalRawPath,
		ForceQuery: parsed.forceQuery,
		RawQuery:   parsed.rawQuery,
	}
	return &ResolvedDestination{
		URL:           u,
		CanonicalPath: finalCanonical,
		TargetSubpath: p.TargetSubpath,
	}, nil
}

func parseAndCleanPath(rawPathAndQuery string) (parsedTargetPath, error) {
	reqPath, rawQuery, hasQuery := splitPathQuery(rawPathAndQuery)
	if reqPath == "" || !strings.HasPrefix(reqPath, "/") {
		return parsedTargetPath{}, fmt.Errorf("%w: path must start with /", ErrUnsafeDestination)
	}
	for i := 0; i < len(reqPath); i++ {
		if reqPath[i] < 0x20 || reqPath[i] == 0x7f {
			return parsedTargetPath{}, fmt.Errorf("%w: control character forbidden in path", ErrUnsafeDestination)
		}
	}
	if strings.ContainsRune(reqPath, '\\') || strings.Contains(strings.ToLower(reqPath), "%5c") {
		return parsedTargetPath{}, fmt.Errorf("%w: backslash forbidden in path", ErrUnsafeDestination)
	}
	decodedPath, uerr := url.PathUnescape(reqPath)
	if uerr != nil {
		return parsedTargetPath{}, fmt.Errorf("%w: invalid percent-encoding in path", ErrUnsafeDestination)
	}
	if strings.ContainsRune(decodedPath, '\\') || strings.ContainsRune(decodedPath, '\x00') {
		return parsedTargetPath{}, fmt.Errorf("%w: forbidden character in decoded path", ErrUnsafeDestination)
	}
	// Reject path parameter traversal (`..;` / `.;` used to bypass reverse proxies on Tomcat/Spring).
	for _, seg := range strings.Split(decodedPath, "/") {
		if strings.HasPrefix(seg, "..;") || strings.HasPrefix(seg, ".;") {
			return parsedTargetPath{}, fmt.Errorf("%w: path parameter traversal forbidden", ErrUnsafeDestination)
		}
	}
	canonPath := cleanPathPreserveSlash(decodedPath)

	// Collapse ONLY literal dot-segments (`/.`, `/..`, `/%2e%2e/`); preserve all other wire paths
	// verbatim (`%2F`, `..%2F`, `//`, RFC 3986 sub-delims, percent-hex case) so the proxy never
	// synthesizes a path-traversal differential or rewrites S3/GitLab keys.
	wirePath := decodedPath
	wireRawPath := normalizeWireRawPath(reqPath)
	if hasRawDotSegment(reqPath) {
		wirePath = canonPath
		wireRawPath = ""
	}
	return parsedTargetPath{
		decodedPath:   decodedPath,
		canonicalPath: canonPath,
		wirePath:      wirePath,
		wireRawPath:   wireRawPath,
		rawQuery:      rawQuery,
		forceQuery:    hasQuery && rawQuery == "",
	}, nil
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
	for i := 0; i < len(cleaned); i++ {
		if cleaned[i] < 0x20 || cleaned[i] == 0x7f {
			return "/"
		}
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

func newTargetDialContext() func(ctx context.Context, network, addr string) (net.Conn, error) {
	dialer := &net.Dialer{
		Timeout:   15 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	return dialer.DialContext
}

func defaultSchemePort(scheme string) string {
	if scheme == "https" || scheme == "wss" {
		return "443"
	}
	return "80"
}

func canonicalHostPort(scheme, host, port string) string {
	if port == "" || port == defaultSchemePort(scheme) {
		if strings.Contains(host, ":") {
			return "[" + host + "]"
		}
		return host
	}
	return net.JoinHostPort(host, port)
}

func wsOrHTTPScheme(httpScheme string, isWS bool) string {
	if !isWS {
		return httpScheme
	}
	if httpScheme == "https" {
		return "wss"
	}
	return "ws"
}

func splitPathQuery(raw string) (p, q string, hasQuery bool) {
	if idx := strings.IndexByte(raw, '?'); idx >= 0 {
		return raw[:idx], raw[idx+1:], true
	}
	return raw, "", false
}

func cleanPathPreserveSlash(rawPath string) string {
	if rawPath == "" {
		return "/"
	}
	trailing := strings.HasSuffix(rawPath, "/")
	cleaned := path.Clean("/" + rawPath)
	if trailing && cleaned != "/" && !strings.HasSuffix(cleaned, "/") {
		cleaned += "/"
	}
	return cleaned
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
	connDrop := map[string]bool{}
	for _, f := range fields {
		if strings.EqualFold(f.Name, "connection") {
			for _, tok := range strings.Split(f.Value, ",") {
				if t := strings.ToLower(strings.TrimSpace(tok)); t != "" {
					connDrop[t] = true
				}
			}
		}
	}

	cookieURL := p.CookieURL(dest.URL)
	sameOriginClient := (fetchCtx & protocol.FetchCtxSameOriginClient) != 0
	credentialsOmit := (fetchCtx & protocol.FetchCtxCredentialsOmit) != 0

	out := make(http.Header)
	for _, f := range fields {
		k := strings.ToLower(f.Name)
		if allowWSUpgradeHeaders && k == "sec-websocket-protocol" {
			out.Add(f.Name, f.Value)
			continue
		}
		if strings.HasPrefix(k, "sec-websocket-") {
			continue
		}
		if forbiddenRequestHeaders[k] || connDrop[k] {
			continue
		}
		if readonly && methodOverrideHeaders[k] {
			continue
		}
		if k == "origin" {
			trimmed := strings.TrimSpace(f.Value)
			// NEVER rewrite `Origin: null` or cross-site external Origin to EffectiveOrigin()!
			if strings.EqualFold(trimmed, "null") {
				out.Set("Origin", "null")
			} else if sameOriginClient {
				out.Set("Origin", p.EffectiveOrigin())
			} else if trimmed != "" {
				out.Set("Origin", trimmed)
			}
			continue
		}
		if k == "referer" {
			// Rewrite Referer ONLY for verified same-origin clients (never spoof cross-site Referer!).
			if sameOriginClient {
				if rewritten := p.sanitizeReferer(f.Value); rewritten != "" {
					out.Set("Referer", rewritten)
				}
			}
			continue
		}
		if k == "destination" {
			val := f.Value
			if sameOriginClient {
				val = p.rewriteVirtualDestinationHeader(val)
			}
			out.Add(f.Name, val)
			continue
		}
		out.Add(f.Name, f.Value)
	}

	if clientIP != "" {
		out.Set("X-Forwarded-For", clientIP)
		out.Set("X-Real-IP", clientIP)
	}
	proto := dest.URL.Scheme
	if proto == "ws" {
		proto = "http"
	} else if proto == "wss" {
		proto = "https"
	}
	out.Set("X-Forwarded-Proto", proto)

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
