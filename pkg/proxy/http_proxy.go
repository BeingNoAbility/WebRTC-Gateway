package proxy

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"webrtc-gateway/pkg/mux"
	"webrtc-gateway/pkg/protocol"
)

var proxyCopyBufPool = sync.Pool{
	New: func() any {
		buf := make([]byte, protocol.DefaultChunkSize) // 32760 B — exact P2PMux V8 DATA chunk alignment
		return &buf
	},
}

const (
	defaultTLSHandshakeTimeout   = 10 * time.Second
	defaultExpectContinueTimeout = 1 * time.Second
	defaultResponseHeaderTimeout = 120 * time.Second
)

// HTTPProxyOptions configures the single-target Pure Pipe HTTPProxy.
type HTTPProxyOptions struct {
	Policy             *DestinationPolicy
	InsecureSkipVerify bool
	SNI                string
	ProxyURL           *url.URL
	CustomTransport    http.RoundTripper // Optional in-process RoundTripper (used by os.Root static adapter)
	OnUpstreamError    func()            // Optional lock-free hook invoked on upstream transport/502 errors
}

// HTTPProxy reverse-proxies P2PMux V8 HTTP streams strictly to the Agent's single configured target.
type HTTPProxy struct {
	policy          *DestinationPolicy
	client          *http.Client
	errLogGate      errorLogGate
	onUpstreamError func()
}

func NewHTTPProxy(opts HTTPProxyOptions) (*HTTPProxy, error) {
	if opts.Policy == nil {
		return nil, errors.New("proxy: DestinationPolicy is required")
	}

	noRedirect := func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}

	var targetTr http.RoundTripper = opts.CustomTransport
	if targetTr == nil {
		targetTLS := &tls.Config{
			MinVersion:         tls.VersionTLS12,
			InsecureSkipVerify: opts.InsecureSkipVerify, // #nosec G402 -- Fail-Closed default false; explicitly opt-in via -insecure-target for self-signed intranet upstreams
		}
		if sni := opts.Policy.DefaultTLSServerName(opts.SNI); sni != "" {
			targetTLS.ServerName = sni
		}
		t := &http.Transport{
			DialContext:           newTargetDialContext(),
			TLSClientConfig:       targetTLS,
			TLSHandshakeTimeout:   defaultTLSHandshakeTimeout,
			ExpectContinueTimeout: defaultExpectContinueTimeout,
			ResponseHeaderTimeout: defaultResponseHeaderTimeout,
			IdleConnTimeout:       90 * time.Second,
			MaxIdleConns:          128,
			MaxIdleConnsPerHost:   32,
			DisableCompression:    true,
		}
		if opts.ProxyURL != nil {
			t.Proxy = http.ProxyURL(opts.ProxyURL)
		}
		targetTr = t
	}

	return &HTTPProxy{
		policy:          opts.Policy,
		client:          &http.Client{Transport: targetTr, CheckRedirect: noRedirect},
		onUpstreamError: opts.OnUpstreamError,
	}, nil
}

func (p *HTTPProxy) Policy() *DestinationPolicy { return p.policy }

type httpRequestMeta struct {
	clientAcceptsGzip  bool
	clientAcceptsSSE   bool
	hasRangeHeader     bool
	sawContentLen      bool
	declaredContentLen int64
}

func inspectHTTPRequestHeaders(headers []protocol.HeaderField, fetchCtx uint8) (httpRequestMeta, string) {
	meta := httpRequestMeta{
		clientAcceptsGzip:  (fetchCtx & protocol.FetchCtxClientDecompressGzip) != 0,
		declaredContentLen: -1,
	}
	for _, f := range headers {
		switch strings.ToLower(f.Name) {
		case "accept":
			if strings.Contains(strings.ToLower(f.Value), "text/event-stream") {
				meta.clientAcceptsSSE = true
			}
		case "range":
			if strings.TrimSpace(f.Value) != "" {
				meta.hasRangeHeader = true
			}
		case "content-length":
			n, perr := parseStrictContentLength(f.Value)
			if perr != nil {
				return meta, "invalid Content-Length header"
			}
			if meta.sawContentLen && n != meta.declaredContentLen {
				// Reject conflicting duplicate Content-Length (RFC 9112 §6.3 request smuggling defense).
				return meta, "conflicting Content-Length headers"
			}
			meta.sawContentLen = true
			meta.declaredContentLen = n
		}
	}
	return meta, ""
}

func (p *HTTPProxy) buildUpstreamHTTPRequest(
	stream *mux.Stream,
	method string,
	isHead bool,
	dest *ResolvedDestination,
	reqHdr *protocol.RequestHeaders,
	meta httpRequestMeta,
	clientIP string,
	jar *ProxyCookieJar,
	capScope *CapabilityScope,
	credentialsOmit bool,
) (*http.Request, []CookieDelta, string) {
	var rollbackDeltas []CookieDelta
	if jar != nil && !credentialsOmit && len(reqHdr.CookieMutations) > 0 {
		rollbackDeltas = jar.ApplyClientMutations(p.policy.CookieURL(dest.URL), cookieEntriesToMutations(reqHdr.CookieMutations))
	}
	readonly := capScope != nil && capScope.Readonly
	upstreamHeaders := p.policy.SanitizeRequestHeaders(
		reqHdr.Headers, reqHdr.FetchCtx, method, dest, clientIP, jar, false, readonly,
	)
	if meta.hasRangeHeader {
		// RFC 9110 §14.2/§14.4: force identity representation so byte ranges stay in
		// plaintext space instead of colliding with Content-Encoding decompression.
		upstreamHeaders.Set("Accept-Encoding", "identity")
	} else if meta.clientAcceptsGzip && !meta.clientAcceptsSSE && !isHead && upstreamHeaders.Get("Accept-Encoding") == "" {
		upstreamHeaders.Set("Accept-Encoding", "gzip")
	}

	// Step 3: Gate request body strictly on stream.HasRequestBody() (!headersHadFin).
	var bodyReader io.Reader
	if method == http.MethodGet || isHead {
		upstreamHeaders.Del("Content-Length")
	} else if meta.declaredContentLen == 0 {
		upstreamHeaders.Del("Content-Length")
	} else if stream.HasRequestBody() {
		upstreamHeaders.Del("Content-Length")
		bodyReader = io.NopCloser(stream)
	} else if meta.declaredContentLen > 0 {
		// M-15: Non-GET/HEAD with Content-Length > 0 and no request body is 400 Bad Request, not 502.
		return nil, rollbackDeltas, "missing request body for declared Content-Length"
	}

	reqCtx := stream.Context()
	if capScope != nil && capScope.PathPrefix != "" {
		reqCtx = WithStaticPathPrefix(reqCtx, capScope.PathPrefix)
	}
	httpReq, err := http.NewRequestWithContext(reqCtx, method, dest.URL.String(), bodyReader)
	if err != nil {
		return nil, rollbackDeltas, "invalid request"
	}
	httpReq.Header = upstreamHeaders
	httpReq.Host = p.policy.EffectiveHost()
	if method != http.MethodGet && !isHead && meta.sawContentLen {
		httpReq.ContentLength = meta.declaredContentLen
	}
	return httpReq, rollbackDeltas, ""
}

type responseEncodingPlan struct {
	bodySrc              io.Reader
	decompCloser         io.Closer
	decompEmpty          bool
	compressGzip         bool
	swDecompressGzip     bool
	agentDecompressed    bool
	decompressedPartial  bool
	stripContentEncoding bool
	stripContentLength   bool
}

func (p *HTTPProxy) planResponseEncoding(
	ctx context.Context,
	resp *http.Response,
	isNullBody, clientAcceptsGzip bool,
) (plan responseEncodingPlan, errMsg string, canceled bool) {
	ceTokens := parseContentEncodingTokens(resp.Header.Values("Content-Encoding"))
	isPartial := resp.StatusCode == http.StatusPartialContent || resp.Header.Get("Content-Range") != ""
	noTransform := hasNoTransformCacheControl(resp.Header.Values("Cache-Control"))

	// Native browser DecompressionStream('gzip') pipeline (zero double-transcoding, zero strong ETag loss!)
	// plus bounded Agent-side streaming decompression for non-negotiated or stacked Content-Encoding
	// (`br`, `deflate`, `zstd`, `gzip, gzip`, or `gzip`/`x-gzip` when the browser lacks DecompressionStream),
	// since synthetic Service Worker Responses are never auto-decoded by browsers per WHATWG Fetch.
	// For 206 Partial Content carrying Content-Encoding, only a single complete representation
	// (`Content-Range: bytes 0-(N-1)/N`) contains a complete compressed stream that can be
	// decoded without corrupting truncated byte-range slices (RFC 9110 §14.2 / §14.4).
	crVals := resp.Header.Values("Content-Range")
	canDecompressUpstream := !isNullBody && resp.ContentLength != 0 &&
		(!isPartial || (len(crVals) == 1 && contentRangeIsCompleteRepresentation(crVals[0])))

	passthroughGzip := canDecompressUpstream && clientAcceptsGzip &&
		len(ceTokens) == 1 && (ceTokens[0] == "gzip" || ceTokens[0] == "x-gzip")

	agentDecompressEncs, tooManyLayers := selectAgentDecompressEncodings(canDecompressUpstream, passthroughGzip, ceTokens)
	if tooManyLayers {
		return plan, "upstream response has too many Content-Encoding layers", false
	}

	plan.bodySrc = resp.Body
	if len(agentDecompressEncs) > 0 {
		plan.agentDecompressed = true
		decompReader, isEmpty, derr := NewUpstreamDecompressChain(resp.Body, agentDecompressEncs)
		if derr != nil {
			if ctx.Err() != nil {
				return plan, "", true
			}
			return plan, "upstream compressed response invalid", false
		}
		if isEmpty {
			plan.decompEmpty = true
		} else {
			plan.bodySrc = decompReader
			plan.decompCloser = decompReader
		}
	}

	// Compress ONLY if uncompressed (or decoded by Agent), non-empty, non-partial, no `Cache-Control: no-transform`, compressible MIME!
	if !isNullBody && !isPartial && !noTransform && clientAcceptsGzip && !plan.decompEmpty {
		if len(ceTokens) == 0 && resp.ContentLength != 0 && ShouldCompressContentType(resp.Header.Get("Content-Type"), resp.ContentLength) {
			plan.compressGzip = true
		} else if plan.agentDecompressed && ShouldCompressContentType(resp.Header.Get("Content-Type"), -1) {
			plan.compressGzip = true
		}
	}
	plan.swDecompressGzip = passthroughGzip || plan.compressGzip
	plan.decompressedPartial = isPartial && (passthroughGzip || plan.agentDecompressed)
	plan.stripContentEncoding = plan.swDecompressGzip || plan.agentDecompressed
	// Upstream Content-Length represents compressed bytes when upstream sent Content-Encoding
	// (passthroughGzip or agentDecompressEncs), so it MUST be stripped. When Agent applies
	// transparent tunnel gzip to an originally uncompressed response (compressGzip with
	// len(ceTokens) == 0), upstream's Content-Length IS the exact decompressed plaintext length
	// delivered by the Service Worker — preserve it so XHR.lengthComputable & download progress work.
	plan.stripContentLength = passthroughGzip || plan.agentDecompressed
	return plan, "", false
}

func selectAgentDecompressEncodings(canDecompressUpstream, passthroughGzip bool, ceTokens []string) ([]string, bool) {
	if !canDecompressUpstream || passthroughGzip || len(ceTokens) == 0 {
		return nil, false
	}
	for _, tok := range ceTokens {
		if !IsSupportedDecompressEncoding(tok) {
			return nil, false
		}
	}
	if len(ceTokens) > maxStackedContentEncodings {
		return nil, true
	}
	return ceTokens, false
}

func (p *HTTPProxy) buildResponseHeaderFields(
	resp *http.Response,
	dest *ResolvedDestination,
	plan responseEncodingPlan,
) []protocol.HeaderField {
	dropSet := StripResponseHopByHop(resp.Header)
	var outFields []protocol.HeaderField
	for k, vals := range resp.Header {
		lk := strings.ToLower(k)
		if dropSet[lk] || lk == "set-cookie" {
			continue
		}
		if plan.stripContentEncoding && lk == "content-encoding" {
			continue
		}
		if plan.stripContentLength && lk == "content-length" {
			continue
		}
		if plan.decompressedPartial && lk == "content-range" {
			// RFC 9110 §14.4: compressed-space Content-Range is invalid once decoded to plaintext.
			continue
		}
		for _, v := range vals {
			if lk == "location" {
				v = p.policy.RewriteLocationHeader(v, dest)
			} else if lk == "etag" && (plan.agentDecompressed || plan.decompressedPartial) {
				// RFC 9110 §8.8.3.3 / §13.1.5: weaken strong ETag when Agent permanently removes
				// non-negotiated Content-Encoding or normalizes a decompressed complete-range 206,
				// so If-None-Match 304 still works while preventing If-Range + 206 byte-range splicing
				// of compressed bytes onto decoded plaintext.
				trimmed := strings.TrimSpace(v)
				if strings.HasPrefix(trimmed, "\"") {
					v = "W/" + trimmed
				}
			}
			// Preserve strong ETag on transparent hop-by-hop tunnel gzip (`passthroughGzip` / `compressGzip`);
			// SW decompresses back to exact original representation bytes before returning to the app.
			outFields = append(outFields, protocol.HeaderField{
				Name:  lk,
				Value: protocol.SanitizeHeaderValue(v),
			})
		}
	}
	return outFields
}

func isNullHTTPResponseBody(method string, statusCode int) bool {
	return method == http.MethodHead ||
		statusCode == http.StatusNoContent ||
		statusCode == http.StatusResetContent ||
		statusCode == http.StatusNotModified ||
		(statusCode >= 100 && statusCode < 200)
}

func copyHTTPResponseBody(stream *mux.Stream, bodySrc io.Reader, compressGzip bool) {
	var dst io.Writer = stream
	var gzW *StreamingGzipWriter
	if compressGzip {
		gzW = NewStreamingGzipWriter(stream)
		dst = gzW
	}

	bufPtr := proxyCopyBufPool.Get().(*[]byte)
	_, copyErr := io.CopyBuffer(dst, bodySrc, *bufPtr)
	proxyCopyBufPool.Put(bufPtr)
	if copyErr != nil {
		if gzW != nil {
			gzW.Abort()
		}
		stream.Reset(protocol.ErrCodeInternalError)
		return
	}
	if gzW != nil {
		if err := gzW.Close(); err != nil {
			stream.Reset(protocol.ErrCodeInternalError)
			return
		}
	}
}

func responseHeaderLimitErrorMessage(err error) string {
	if errors.Is(err, protocol.ErrTLVTooLarge) {
		return "upstream response headers exceed gateway limit (64 KiB)"
	}
	if errors.Is(err, protocol.ErrTLVTooManyHeaders) {
		return "upstream response headers exceed gateway limit (1024 headers)"
	}
	return "upstream response headers exceed gateway limit"
}

// HandleStream processes a single HTTP stream whose RequestHeaders have already been decoded.
// allowRealTargetOrigin MUST be true ONLY for authenticated owner sessions (`sess.role == "owner"`),
// never derived from `capScope == nil` (public sessions also have nil capScope).
func (p *HTTPProxy) HandleStream(
	stream *mux.Stream,
	reqHdr *protocol.RequestHeaders,
	clientIP string,
	jar *ProxyCookieJar,
	capScope *CapabilityScope,
	allowRealTargetOrigin bool,
) {
	// Always Close() on return to flush FIN and unconditionally purge unread inbound bytes.
	defer func() {
		_ = stream.Close()
	}()

	method := strings.ToUpper(reqHdr.Method)
	isHead := method == http.MethodHead
	if method == http.MethodTrace || method == http.MethodConnect {
		p.writeSimpleError(stream, isHead, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	// Step 1: Resolve & canonicalize destination before capability validation.
	dest, err := p.policy.Resolve(reqHdr.Target, false)
	if err != nil {
		p.writeSimpleError(stream, isHead, http.StatusForbidden, "destination not allowed")
		return
	}

	// Step 2: Enforce capability token scope against canonical decoded destination + RawPath
	// and validate RFC 4918 WebDAV Destination header against TargetSubpath and PathPrefix (P1-4 / G2).
	if !capScope.AllowsDestination(protocol.StreamKindHTTP, method, dest) {
		p.writeSimpleError(stream, isHead, http.StatusForbidden, "forbidden by share capability scope")
		return
	}
	if !p.policy.AllowsDestinationHeader(reqHdr.Headers, reqHdr.FetchCtx, capScope, allowRealTargetOrigin) {
		msg := "destination not allowed"
		if capScope != nil {
			msg = "forbidden by share capability scope"
		}
		p.writeSimpleError(stream, isHead, http.StatusForbidden, msg)
		return
	}

	meta, metaErr := inspectHTTPRequestHeaders(reqHdr.Headers, reqHdr.FetchCtx)
	if metaErr != "" {
		p.writeSimpleError(stream, isHead, http.StatusBadRequest, metaErr)
		return
	}

	credentialsOmit := (reqHdr.FetchCtx & protocol.FetchCtxCredentialsOmit) != 0
	httpReq, rollbackDeltas, buildErr := p.buildUpstreamHTTPRequest(
		stream, method, isHead, dest, reqHdr, meta, clientIP, jar, capScope, credentialsOmit,
	)
	if buildErr != "" {
		p.writeSimpleErrorWithCookies(stream, isHead, http.StatusBadRequest, buildErr, rollbackDeltas)
		return
	}

	resp, err := p.client.Do(httpReq)
	if err != nil {
		if stream.Context().Err() != nil {
			return
		}
		if p.onUpstreamError != nil {
			p.onUpstreamError()
		}
		logUpstreamFailure(&p.errLogGate, "HTTPProxy", p.policy.TargetHostPort, err)
		p.writeSimpleErrorWithCookies(stream, isHead, http.StatusBadGateway, "upstream request failed", rollbackDeltas)
		return
	}
	stopCancelClose := context.AfterFunc(stream.Context(), func() {
		_ = resp.Body.Close()
	})
	defer func() {
		stopCancelClose()
		_ = resp.Body.Close()
	}()

	// Mark long-lived streaming responses (SSE, NDJSON, MJPEG/multipart) so idle reaper never kills them.
	respCT := strings.ToLower(strings.TrimSpace(strings.Split(resp.Header.Get("Content-Type"), ";")[0]))
	if isLongLivedStreamMIME(respCT) {
		stream.SetLongLived(true)
	}

	// Save Set-Cookie in authoritative ProxyCookieJar; emit visible deltas and value-less HttpOnly
	// guards for browser CookieMirror. Per Fetch standard, credentials: 'omit' must not store cookies.
	cookieDeltas := p.collectResponseCookieDeltas(dest, resp, jar, credentialsOmit, rollbackDeltas)

	isNullBody := isNullHTTPResponseBody(method, resp.StatusCode)
	plan, planErr, canceled := p.planResponseEncoding(stream.Context(), resp, isNullBody, meta.clientAcceptsGzip)
	if canceled {
		return
	}
	if planErr != "" {
		if p.onUpstreamError != nil {
			p.onUpstreamError()
		}
		p.writeSimpleErrorWithCookies(stream, isHead, http.StatusBadGateway, planErr, cookieDeltas)
		return
	}
	if plan.decompCloser != nil {
		defer func() {
			_ = plan.decompCloser.Close()
		}()
	}

	if resp.StatusCode < 100 || resp.StatusCode > 599 {
		if p.onUpstreamError != nil {
			p.onUpstreamError()
		}
		p.writeSimpleErrorWithCookies(stream, isHead, http.StatusBadGateway, "invalid upstream HTTP status", cookieDeltas)
		return
	}
	statusCode := uint16(resp.StatusCode)
	if plan.decompressedPartial && statusCode == http.StatusPartialContent {
		// RFC 9110 §14.4: a decompressed complete-range 206 no longer carries Content-Range;
		// normalize status to 200 OK so status, headers, and full plaintext body are consistent.
		statusCode = http.StatusOK
	}
	var respFlags uint8
	if plan.swDecompressGzip {
		respFlags |= protocol.RespFlagDecompressGzip
	}
	outFields := p.buildResponseHeaderFields(resp, dest, plan)
	respTLV, err := encodeBoundedResponseHeaders(statusCode, respFlags, outFields, prepareResponseCookieEntries(cookieDeltas))
	if err != nil {
		if p.onUpstreamError != nil {
			p.onUpstreamError()
		}
		p.writeSimpleErrorWithCookies(stream, isHead, http.StatusBadGateway, responseHeaderLimitErrorMessage(err), cookieDeltas)
		return
	}

	if isNullBody || plan.decompEmpty {
		_ = stream.WriteHeaders(respTLV, true)
		return
	}
	if err := stream.WriteHeaders(respTLV, false); err != nil {
		stream.Reset(protocol.ErrCodeInternalError)
		return
	}
	copyHTTPResponseBody(stream, plan.bodySrc, plan.compressGzip)
}

func (p *HTTPProxy) collectResponseCookieDeltas(
	dest *ResolvedDestination,
	resp *http.Response,
	jar *ProxyCookieJar,
	credentialsOmit bool,
	rollbackDeltas []CookieDelta,
) []CookieDelta {
	var cookieDeltas []CookieDelta
	if len(rollbackDeltas) > 0 {
		cookieDeltas = append(cookieDeltas, rollbackDeltas...)
	}
	if !credentialsOmit && jar != nil {
		if setCookies := resp.Header.Values("Set-Cookie"); len(setCookies) > 0 {
			cookieDeltas = append(cookieDeltas, jar.SaveResponseCookies(p.policy.CookieURL(dest.URL), setCookies)...)
		}
	}
	return cookieDeltas
}

func dedupCookieEntries(in []protocol.CookieEntry) []protocol.CookieEntry {
	if len(in) <= 1 {
		return in
	}
	type ck struct {
		name     string
		path     string
		httpOnly bool
	}
	idx := make(map[ck]int, len(in))
	out := make([]protocol.CookieEntry, 0, len(in))
	for _, e := range in {
		k := ck{name: e.Name, path: e.Path, httpOnly: e.HttpOnly}
		if pos, exists := idx[k]; exists {
			out[pos] = e
		} else {
			idx[k] = len(out)
			out = append(out, e)
		}
	}
	return out
}

// prepareResponseCookieEntries converts CookieDeltas to TLV entries, deduplicates BEFORE capping
// at MaxResponseCookieDeltas (256), and places compact HttpOnly guards & deletions ahead of normal
// visible sets so bounded 64 KiB binary-search trimming preserves security-critical guards first.
func prepareResponseCookieEntries(deltas []CookieDelta) []protocol.CookieEntry {
	deduped := dedupCookieEntries(cookieDeltasToEntries(deltas))
	if len(deduped) == 0 {
		return nil
	}
	priority := make([]protocol.CookieEntry, 0, len(deduped))
	normal := make([]protocol.CookieEntry, 0, len(deduped))
	for _, e := range deduped {
		if e.HttpOnly || e.Op == protocol.CookieOpDel {
			priority = append(priority, e)
		} else {
			normal = append(normal, e)
		}
	}
	ordered := append(priority, normal...)
	if len(ordered) > protocol.MaxResponseCookieDeltas {
		ordered = ordered[:protocol.MaxResponseCookieDeltas]
	}
	return ordered
}

func encodeBoundedResponseHeaders(status uint16, respFlags uint8, headers []protocol.HeaderField, deltas []protocol.CookieEntry) ([]byte, error) {
	raw, err := protocol.EncodeResponseHeaders(&protocol.ResponseHeaders{
		Status:       status,
		RespFlags:    respFlags,
		Headers:      headers,
		CookieDeltas: deltas,
	})
	if err == nil || len(deltas) == 0 {
		return raw, err
	}
	// Gracefully trim excess non-HttpOnly cookie deltas if header block exceeded 64 KiB (M-15).
	lo, hi := 0, len(deltas)
	var best []byte
	for lo <= hi {
		mid := (lo + hi) / 2
		cand, cerr := protocol.EncodeResponseHeaders(&protocol.ResponseHeaders{
			Status:       status,
			RespFlags:    respFlags,
			Headers:      headers,
			CookieDeltas: deltas[:mid],
		})
		if cerr == nil {
			best = cand
			lo = mid + 1
		} else {
			hi = mid - 1
		}
	}
	if best != nil {
		return best, nil
	}
	return nil, err
}

// WriteForbidden writes a bounded HTTP 403 Forbidden response on stream (used by Agent capability gates).
func (p *HTTPProxy) WriteForbidden(stream *mux.Stream, isHead bool, msg string) {
	p.writeSimpleError(stream, isHead, http.StatusForbidden, msg)
}

func (p *HTTPProxy) writeSimpleError(stream *mux.Stream, isHead bool, status uint16, msg string) {
	p.writeSimpleErrorWithCookies(stream, isHead, status, msg, nil)
}

func (p *HTTPProxy) writeSimpleErrorWithCookies(stream *mux.Stream, isHead bool, status uint16, msg string, deltas []CookieDelta) {
	body := []byte(msg + "\n")
	headers := []protocol.HeaderField{
		{Name: "content-type", Value: "text/plain; charset=utf-8"},
		{Name: "content-length", Value: fmt.Sprintf("%d", len(body))},
		{Name: "cache-control", Value: "no-store"},
	}
	cookieEntries := prepareResponseCookieEntries(deltas)
	respTLV, err := encodeBoundedResponseHeaders(status, 0, headers, cookieEntries)
	if err != nil && len(cookieEntries) > 0 {
		respTLV, err = protocol.EncodeResponseHeaders(&protocol.ResponseHeaders{
			Status:  status,
			Headers: headers,
		})
	}
	if err != nil {
		stream.Reset(protocol.ErrCodeInternalError)
		return
	}
	if isHead {
		_ = stream.WriteHeaders(respTLV, true)
		return
	}
	if err := stream.WriteHeaders(respTLV, false); err != nil {
		return
	}
	_, _ = stream.Write(body)
}

func parseStrictContentLength(raw string) (int64, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, errors.New("empty Content-Length")
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, errors.New("non-digit Content-Length")
		}
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n < 0 {
		return 0, errors.New("overflow Content-Length")
	}
	return n, nil
}

func parseContentEncodingTokens(vals []string) []string {
	var out []string
	for _, v := range vals {
		for _, tok := range strings.Split(v, ",") {
			if t := strings.ToLower(strings.TrimSpace(tok)); t != "" && t != "identity" {
				out = append(out, t)
			}
		}
	}
	return out
}

// contentRangeIsCompleteRepresentation reports whether a Content-Range header declares
// a valid RFC 9110 §14.4 complete byte range (`bytes 0-(N-1)/N` with N > 0).
// Truncated ranges (`bytes 0-3/10`, `bytes 0-53/*`, or non-zero offsets) return false so
// partial byte slices of compressed resources are never corrupted by decompression.
func contentRangeIsCompleteRepresentation(hdr string) bool {
	s := strings.TrimSpace(hdr)
	if len(s) < len("bytes 0-0/1") || !strings.EqualFold(s[:6], "bytes ") {
		return false
	}
	rest := strings.TrimSpace(s[6:])
	if !strings.HasPrefix(rest, "0-") {
		return false
	}
	slash := strings.IndexByte(rest, '/')
	if slash <= 2 || slash >= len(rest)-1 {
		return false
	}
	endVal, err := parseStrictContentLength(rest[2:slash])
	if err != nil {
		return false
	}
	totalVal, err := parseStrictContentLength(rest[slash+1:])
	if err != nil || totalVal <= 0 {
		return false
	}
	return endVal+1 == totalVal
}

func hasNoTransformCacheControl(vals []string) bool {
	for _, v := range vals {
		for _, dir := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(dir), "no-transform") {
				return true
			}
		}
	}
	return false
}

func isLongLivedStreamMIME(ct string) bool {
	switch ct {
	case "text/event-stream", "application/x-ndjson", "multipart/x-mixed-replace":
		return true
	default:
		return false
	}
}
