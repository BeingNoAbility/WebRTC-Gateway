package proxy

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/iotest"
	"time"

	"github.com/andybalholm/brotli"
	"github.com/coder/websocket"
	"github.com/klauspost/compress/zstd"

	"webrtc-gateway/pkg/mux"
	"webrtc-gateway/pkg/protocol"
)

func TestProxyV7_HTTPProxy_FastPostGzipAndStaticOSRootSecurity(t *testing.T) {
	// 1. Fast POST body preservation + spoofed internal header stripping + transparent gzip.
	var gotPostBody string
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/fast-post" {
			b, _ := io.ReadAll(r.Body)
			gotPostBody = string(b)
			w.Header().Set("X-P2P-Content-Encoding", "zstd") // Spoofed internal header must be stripped
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(200)
			_, _ = w.Write(bytes.Repeat([]byte(`{"ok":true}`), 200))
			return
		}
		w.WriteHeader(404)
	}))
	defer backend.Close()

	pol, _ := NewDestinationPolicy(backend.URL, "")
	hp, _ := NewHTTPProxy(HTTPProxyOptions{Policy: pol})
	cm, sm := newTestMuxPair(t)

	// Send fast POST before server calls AcceptStream.
	postTLV, _ := protocol.EncodeRequestHeaders(&protocol.RequestHeaders{
		Kind: protocol.StreamKindHTTP, FetchCtx: protocol.FetchCtxSameOriginClient | protocol.FetchCtxClientDecompressGzip,
		Method: "POST", Target: "/fast-post",
		Headers: []protocol.HeaderField{
			{Name: "content-type", Value: "application/json"},
			{Name: "content-length", Value: "15"},
		},
	})
	cs, err := cm.OpenStream(postTLV, true)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = cs.Write([]byte(`{"hello":"v7!"}`))
	_ = cs.CloseWrite()
	time.Sleep(30 * time.Millisecond)

	go func() {
		st, err := sm.AcceptStream(context.Background())
		if err != nil {
			return
		}
		rh, _ := protocol.DecodeRequestHeaders(st.HeadersRaw())
		hp.HandleStream(st, rh, "198.51.100.2", nil, nil, true)
	}()

	rb, err := cs.ReadResponseHeaders(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	resp, _ := protocol.DecodeResponseHeaders(rb)
	rawBody, _ := io.ReadAll(cs)
	_ = cs.Close()

	if gotPostBody != `{"hello":"v7!"}` {
		t.Fatalf("fast POST dropped body: got %q", gotPostBody)
	}
	if resp.RespFlags&protocol.RespFlagDecompressGzip == 0 {
		t.Fatalf("expected RespFlagDecompressGzip bit, got respFlags=%#x", resp.RespFlags)
	}
	gzr, err := gzip.NewReader(bytes.NewReader(rawBody))
	if err != nil {
		t.Fatalf("response was not valid gzip: %v", err)
	}
	plain, _ := io.ReadAll(gzr)
	_ = gzr.Close()
	if !strings.HasPrefix(string(plain), `{"ok":true}`) {
		t.Fatalf("unexpected decompressed body: %q", string(plain[:20]))
	}

	// 2. Backend raw TCP EOF -> 502 Bad Gateway.
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	polEOF, _ := NewDestinationPolicy("http://"+ln.Addr().String(), "")
	hpEOF, _ := NewHTTPProxy(HTTPProxyOptions{Policy: polEOF})
	go func() {
		st, err := sm.AcceptStream(context.Background())
		if err != nil {
			return
		}
		rh, _ := protocol.DecodeRequestHeaders(st.HeadersRaw())
		hpEOF.HandleStream(st, rh, "198.51.100.2", nil, nil, true)
	}()
	csEOF, _ := cm.OpenStream(mustReqTLV("GET", "/crash"), false)
	rbEOF, _ := csEOF.ReadResponseHeaders(context.Background())
	respEOF, _ := protocol.DecodeResponseHeaders(rbEOF)
	_ = csEOF.Close()
	if respEOF.Status != http.StatusBadGateway {
		t.Fatalf("expected 502 on backend EOF, got %d", respEOF.Status)
	}

	// 3. StaticFSHandler through HTTPProxy: extensionless HTML CSP sandbox, multi-hop symlink .env 404, allow-downloads on dir.
	tmpDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(tmpDir, "report_100%_final.txt"), []byte("percent-ok"), 0600)
	_ = os.WriteFile(filepath.Join(tmpDir, "payload"), []byte("<html><script>alert(1)</script></html>"), 0600)
	_ = os.WriteFile(filepath.Join(tmpDir, ".env"), []byte("TOP_SECRET=1"), 0600)
	_ = os.WriteFile(filepath.Join(tmpDir, "2026:11:26.log"), []byte("colon-ok"), 0600)
	_ = os.Symlink(".env", filepath.Join(tmpDir, "hop2"))
	_ = os.Symlink("hop2", filepath.Join(tmpDir, "hop1"))
	_ = os.Mkdir(filepath.Join(tmpDir, "sub"), 0700)
	_ = os.WriteFile(filepath.Join(tmpDir, "sub", "index.html"), []byte("<h1>Hi</h1>"), 0600)

	sh, err := NewStaticFSHandler(StaticFSOptions{RootDir: tmpDir, HideDotfiles: true, InlineActive: false})
	if err != nil {
		t.Fatal(err)
	}
	defer sh.Close()

	polFS, _ := NewDestinationPolicy("http://static.local", "")
	hpFS, _ := NewHTTPProxy(HTTPProxyOptions{Policy: polFS, CustomTransport: NewInProcessTransport(sh)})

	doStaticReq := func(target string, capScope *CapabilityScope) (uint16, []protocol.HeaderField, string) {
		cm2, sm2 := newTestMuxPair(t)
		go func() {
			st, err := sm2.AcceptStream(context.Background())
			if err != nil {
				return
			}
			rh, _ := protocol.DecodeRequestHeaders(st.HeadersRaw())
			hpFS.HandleStream(st, rh, "198.51.100.2", nil, capScope, capScope == nil)
		}()
		s, _ := cm2.OpenStream(mustReqTLV("GET", target), false)
		rb, err := s.ReadResponseHeaders(context.Background())
		if err != nil {
			t.Fatalf("req %s ReadResponseHeaders: %v", target, err)
		}
		r, _ := protocol.DecodeResponseHeaders(rb)
		body, _ := io.ReadAll(s)
		_ = s.Close()
		return r.Status, r.Headers, string(body)
	}

	// Extensionless HTML must carry Content-Security-Policy: sandbox.
	st, hdrs, _ := doStaticReq("/payload", nil)
	if st != 200 {
		t.Fatalf("expected 200 for /payload, got %d", st)
	}
	hasCSP := false
	for _, h := range hdrs {
		if h.Name == "content-security-policy" && strings.Contains(h.Value, "sandbox") {
			hasCSP = true
		}
	}
	if !hasCSP {
		t.Fatalf("extensionless HTML file served without CSP sandbox: %+v", hdrs)
	}

	// 2-hop symlink hop1 -> hop2 -> .env must return 404.
	st, _, body := doStaticReq("/hop1", nil)
	if st != 404 || strings.Contains(body, "TOP_SECRET") {
		t.Fatalf("2-hop symlink leaked .env: status=%d body=%q", st, body)
	}

	// `%` filename works.
	st, _, body = doStaticReq("/report_100%25_final.txt", nil)
	if st != 200 || body != "percent-ok" {
		t.Fatalf("%% filename failed: status=%d body=%q", st, body)
	}

	// Directory listing includes allow-downloads and `./` prefix for `:` filenames.
	st, hdrs, listHTML := doStaticReq("/", nil)
	if st != 200 || !strings.Contains(listHTML, `href="./2026:11:26.log"`) || strings.Contains(listHTML, ".env") {
		t.Fatalf("unexpected dir listing: %s", listHTML)
	}
	hasAllowDl := false
	for _, h := range hdrs {
		if h.Name == "content-security-policy" && strings.Contains(h.Value, "allow-downloads") {
			hasAllowDl = true
		}
	}
	if !hasAllowDl {
		t.Fatalf("directory listing missing allow-downloads in CSP: %+v", hdrs)
	}
}

func TestHTTPProxyMultiEncodingStrongETagAndContentLength(t *testing.T) {
	var sawGetCL string
	var sawZeroBodyLen int64 = -99
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/multi-enc":
			w.Header().Add("Content-Encoding", "x-custom-codec")
			w.Header().Add("Content-Encoding", "gzip")
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte("raw-multi-encoded"))
		case "/no-transform":
			w.Header().Set("Cache-Control", "public, no-transform")
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(bytes.Repeat([]byte(`{"a":1}`), 200))
		case "/strong-etag":
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("ETag", `"strong-v7-etag"`)
			_, _ = w.Write(bytes.Repeat([]byte(`{"k":"v"}`), 200))
		case "/empty-gzip":
			w.Header().Set("Content-Encoding", "gzip")
			w.Header().Set("Content-Length", "0")
			w.WriteHeader(200)
		case "/get-cl":
			sawGetCL = r.Header.Get("Content-Length")
			w.WriteHeader(200)
		case "/post-zero":
			sawZeroBodyLen = r.ContentLength
			b, _ := io.ReadAll(r.Body)
			w.Header().Set("X-Body-Len", fmt.Sprintf("%d", len(b)))
			w.WriteHeader(200)
		}
	}))
	defer backend.Close()

	pol, _ := NewDestinationPolicy(backend.URL, "")
	hp, _ := NewHTTPProxy(HTTPProxyOptions{Policy: pol})

	doReq := func(method, target string, hdrs []protocol.HeaderField, hasBody bool) (*protocol.ResponseHeaders, []byte) {
		cm, sm := newTestMuxPair(t)
		go func() {
			st, err := sm.AcceptStream(context.Background())
			if err != nil {
				return
			}
			rh, _ := protocol.DecodeRequestHeaders(st.HeadersRaw())
			hp.HandleStream(st, rh, "198.51.100.1", nil, nil, true)
		}()
		tlv, _ := protocol.EncodeRequestHeaders(&protocol.RequestHeaders{
			Kind:     protocol.StreamKindHTTP,
			FetchCtx: protocol.FetchCtxSameOriginClient | protocol.FetchCtxClientDecompressGzip,
			Method:   method,
			Target:   target,
			Headers:  hdrs,
		})
		s, err := cm.OpenStream(tlv, hasBody)
		if err != nil {
			t.Fatal(err)
		}
		if hasBody {
			_ = s.CloseWrite()
		}
		rb, err := s.ReadResponseHeaders(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		resp, _ := protocol.DecodeResponseHeaders(rb)
		body, _ := io.ReadAll(s)
		_ = s.Close()
		return resp, body
	}

	// 1. Unknown multi Content-Encoding (x-custom-codec + gzip) must not set RespFlagDecompressGzip.
	rMulti, bMulti := doReq("GET", "/multi-enc", nil, false)
	if rMulti.RespFlags&protocol.RespFlagDecompressGzip != 0 || string(bMulti) != "raw-multi-encoded" {
		t.Fatalf("multi Content-Encoding wrongly flagged for gzip decompress: flags=%#x body=%q", rMulti.RespFlags, string(bMulti))
	}

	// 2. Cache-Control: no-transform must not be gzipped.
	rNT, _ := doReq("GET", "/no-transform", nil, false)
	if rNT.RespFlags&protocol.RespFlagDecompressGzip != 0 {
		t.Fatalf("Cache-Control: no-transform was gzipped")
	}

	// 3. Strong ETag must be preserved intact when transparent gateway gzip is enabled.
	rETag, _ := doReq("GET", "/strong-etag", nil, false)
	if rETag.RespFlags&protocol.RespFlagDecompressGzip == 0 {
		t.Fatalf("expected transparent gzip on /strong-etag")
	}
	var gotETag string
	for _, h := range rETag.Headers {
		if h.Name == "etag" {
			gotETag = h.Value
		}
	}
	if gotETag != `"strong-v7-etag"` {
		t.Fatalf("strong ETag was weakened or altered: got %q", gotETag)
	}

	// 4. Empty 0B response with Content-Encoding: gzip must not set RespFlagDecompressGzip.
	rEmpty, _ := doReq("GET", "/empty-gzip", nil, false)
	if rEmpty.RespFlags&protocol.RespFlagDecompressGzip != 0 {
		t.Fatalf("0-byte gzip response must not flag SW decompression")
	}

	// 5. Conflicting duplicate Content-Length -> 400 Bad Request.
	rBadCL, _ := doReq("POST", "/post-zero", []protocol.HeaderField{
		{Name: "content-length", Value: "5"},
		{Name: "content-length", Value: "10"},
	}, false)
	if rBadCL.Status != http.StatusBadRequest {
		t.Fatalf("expected 400 for conflicting Content-Length, got %d", rBadCL.Status)
	}

	// 6. GET with Content-Length strips Content-Length cleanly.
	rGetCL, _ := doReq("GET", "/get-cl", []protocol.HeaderField{{Name: "content-length", Value: "5"}}, false)
	if rGetCL.Status != 200 || sawGetCL != "" {
		t.Fatalf("GET Content-Length was not stripped: status=%d sawCL=%q", rGetCL.Status, sawGetCL)
	}

	// 7. POST with Content-Length: 0 passes nil body cleanly.
	rPost0, _ := doReq("POST", "/post-zero", []protocol.HeaderField{{Name: "content-length", Value: "0"}}, true)
	if rPost0.Status != 200 || sawZeroBodyLen != 0 {
		t.Fatalf("POST Content-Length: 0 mismatch: status=%d cl=%d", rPost0.Status, sawZeroBodyLen)
	}
}

func TestHTTPProxyCredentialsOmitIgnoresMutationsAndSetCookie(t *testing.T) {
	var sawCookie string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawCookie = r.Header.Get("Cookie")
		w.Header().Add("Set-Cookie", "leaked=from-omit; Path=/")
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	pol, err := NewDestinationPolicy(srv.URL, "")
	if err != nil {
		t.Fatal(err)
	}
	hp, err := NewHTTPProxy(HTTPProxyOptions{Policy: pol})
	if err != nil {
		t.Fatal(err)
	}
	jar := NewProxyCookieJar()
	jar.SaveResponseCookies(pol.EffectiveBaseURL(), []string{"existing=secret; Path=/; HttpOnly"})

	cm, sm := newTestMuxPair(t)
	go func() {
		st, err := sm.AcceptStream(context.Background())
		if err != nil {
			return
		}
		rh, _ := protocol.DecodeRequestHeaders(st.HeadersRaw())
		hp.HandleStream(st, rh, "198.51.100.1", jar, nil, true)
	}()

	tlv, _ := protocol.EncodeRequestHeaders(&protocol.RequestHeaders{
		Kind:     protocol.StreamKindHTTP,
		FetchCtx: protocol.FetchCtxSameOriginClient | protocol.FetchCtxCredentialsOmit,
		Method:   "GET",
		Target:   "/omit-test",
		CookieMutations: []protocol.CookieEntry{
			{Op: protocol.CookieOpSet, Name: "jsmut", Value: "should-not-apply", Path: "/"},
		},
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
	_, _ = io.ReadAll(s)
	_ = s.Close()

	if sawCookie != "" {
		t.Fatalf("credentials:omit sent Cookie header: %q", sawCookie)
	}
	if len(resp.CookieDeltas) != 0 {
		t.Fatalf("credentials:omit emitted CookieDeltas: %+v", resp.CookieDeltas)
	}
	stored := jar.BuildCookieHeaderWithContext(pol.EffectiveBaseURL(), CookieRequestContext{Method: "GET", SameOriginClient: true})
	if strings.Contains(stored, "leaked=") || strings.Contains(stored, "jsmut=") {
		t.Fatalf("credentials:omit mutated jar: %q", stored)
	}
}

func TestHTTPProxyNonNegotiatedContentEncodingAndBombGuard(t *testing.T) {
	htmlPlain := "<!doctype html><html><head><title>precompressed</title></head><body><h1>OK</h1>" + strings.Repeat("A", 1400) + "</body></html>"
	jsPlain := "window.APP_OK = 'PRECOMPRESSED-JS-EXECUTED';\n"

	var brHTML bytes.Buffer
	bw := brotli.NewWriter(&brHTML)
	_, _ = bw.Write([]byte(htmlPlain))
	_ = bw.Close()

	var brJS bytes.Buffer
	bwJS := brotli.NewWriter(&brJS)
	_, _ = bwJS.Write([]byte(jsPlain))
	_ = bwJS.Close()

	var zlibHTML bytes.Buffer
	zw := zlib.NewWriter(&zlibHTML)
	_, _ = zw.Write([]byte(htmlPlain))
	_ = zw.Close()

	var rawDeflateHTML bytes.Buffer
	fw, _ := flate.NewWriter(&rawDeflateHTML, flate.DefaultCompression)
	_, _ = fw.Write([]byte(htmlPlain))
	_ = fw.Close()

	var gzPlain bytes.Buffer
	gw := gzip.NewWriter(&gzPlain)
	_, _ = gw.Write([]byte(htmlPlain))
	_ = gw.Close()

	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/br-notransform":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Content-Encoding", "br")
			w.Header().Set("Cache-Control", "no-transform")
			w.Header().Set("ETag", `"strong-br-etag"`)
			w.Header().Set("Content-Length", fmt.Sprintf("%d", brHTML.Len()))
			w.WriteHeader(200)
			_, _ = w.Write(brHTML.Bytes())
		case "/br-js":
			w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
			w.Header().Set("Content-Encoding", "br")
			w.Header().Set("Content-Length", fmt.Sprintf("%d", brJS.Len()))
			w.WriteHeader(200)
			_, _ = w.Write(brJS.Bytes())
		case "/deflate-zlib":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Content-Encoding", "deflate")
			w.Header().Set("Content-Length", fmt.Sprintf("%d", zlibHTML.Len()))
			w.WriteHeader(200)
			_, _ = w.Write(zlibHTML.Bytes())
		case "/deflate-raw":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Content-Encoding", "deflate")
			w.Header().Set("Cache-Control", "no-transform")
			w.Header().Set("Content-Length", fmt.Sprintf("%d", rawDeflateHTML.Len()))
			w.WriteHeader(200)
			_, _ = w.Write(rawDeflateHTML.Bytes())
		case "/x-gzip":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Content-Encoding", "x-gzip")
			w.Header().Set("Content-Length", fmt.Sprintf("%d", gzPlain.Len()))
			w.WriteHeader(200)
			_, _ = w.Write(gzPlain.Bytes())
		case "/corrupt-br":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Content-Encoding", "br")
			w.WriteHeader(200)
			_, _ = w.Write([]byte{0xff, 0xff, 0xff, 0xff, 0x00, 0x01})
		case "/corrupt-deflate":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Content-Encoding", "deflate")
			w.WriteHeader(200)
			_, _ = w.Write([]byte("definitely-not-deflate-bytes"))
		case "/empty-chunked-br":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Content-Encoding", "br")
			w.WriteHeader(200)
			// Chunked 0-byte body (no Content-Length)
		case "/partial-br":
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Header().Set("Content-Encoding", "br")
			w.Header().Set("Content-Range", "bytes 0-3/10")
			w.WriteHeader(http.StatusPartialContent)
			_, _ = w.Write([]byte{1, 2, 3, 4})
		}
	}))
	defer backend.Close()

	pol, err := NewDestinationPolicy(backend.URL, "")
	if err != nil {
		t.Fatal(err)
	}
	hp, err := NewHTTPProxy(HTTPProxyOptions{Policy: pol})
	if err != nil {
		t.Fatal(err)
	}

	doReq := func(target string, fetchCtx uint8) (*protocol.ResponseHeaders, []byte) {
		cm, sm := newTestMuxPair(t)
		go func() {
			st, aerr := sm.AcceptStream(context.Background())
			if aerr != nil {
				return
			}
			rh, _ := protocol.DecodeRequestHeaders(st.HeadersRaw())
			hp.HandleStream(st, rh, "198.51.100.2", nil, nil, true)
		}()
		tlv, _ := protocol.EncodeRequestHeaders(&protocol.RequestHeaders{
			Kind:     protocol.StreamKindHTTP,
			FetchCtx: fetchCtx,
			Method:   "GET",
			Target:   target,
		})
		s, oerr := cm.OpenStream(tlv, false)
		if oerr != nil {
			t.Fatal(oerr)
		}
		rb, rerr := s.ReadResponseHeaders(context.Background())
		if rerr != nil {
			t.Fatal(rerr)
		}
		resp, _ := protocol.DecodeResponseHeaders(rb)
		body, _ := io.ReadAll(s)
		_ = s.Close()
		return resp, body
	}

	hasHeader := func(hdrs []protocol.HeaderField, name string) (string, bool) {
		for _, h := range hdrs {
			if strings.EqualFold(h.Name, name) {
				return h.Value, true
			}
		}
		return "", false
	}
	gunzip := func(b []byte) string {
		gr, gerr := gzip.NewReader(bytes.NewReader(b))
		if gerr != nil {
			t.Fatalf("expected valid gzip payload: %v", gerr)
		}
		defer gr.Close()
		out, _ := io.ReadAll(gr)
		return string(out)
	}

	withGzip := protocol.FetchCtxSameOriginClient | protocol.FetchCtxClientDecompressGzip
	noGzip := protocol.FetchCtxSameOriginClient

	// 1. Non-negotiated br + Cache-Control: no-transform -> decoded to exact plaintext, no gzip re-wrap, Content-Encoding stripped.
	rBrNT, bBrNT := doReq("/br-notransform", withGzip)
	if rBrNT.Status != 200 || rBrNT.RespFlags&protocol.RespFlagDecompressGzip != 0 {
		t.Fatalf("br no-transform unexpected status=%d flags=%#x", rBrNT.Status, rBrNT.RespFlags)
	}
	if _, ok := hasHeader(rBrNT.Headers, "content-encoding"); ok {
		t.Fatalf("br no-transform must strip Content-Encoding header")
	}
	if etag, ok := hasHeader(rBrNT.Headers, "etag"); !ok || etag != `W/"strong-br-etag"` {
		t.Fatalf("Agent-decompressed br must weaken strong ETag to W/..., got %q (%v)", etag, ok)
	}
	if string(bBrNT) != htmlPlain {
		t.Fatalf("br no-transform body mismatch: got len=%d want len=%d", len(bBrNT), len(htmlPlain))
	}

	// 2. Non-negotiated br JS without no-transform -> decoded & tunnel-gzipped cleanly.
	rBrJS, bBrJS := doReq("/br-js", withGzip)
	if rBrJS.Status != 200 || rBrJS.RespFlags&protocol.RespFlagDecompressGzip == 0 {
		t.Fatalf("br-js expected tunnel gzip re-compression: status=%d flags=%#x", rBrJS.Status, rBrJS.RespFlags)
	}
	if got := gunzip(bBrJS); got != jsPlain {
		t.Fatalf("br-js decoded mismatch: got %q want %q", got, jsPlain)
	}

	// 3. Non-negotiated zlib deflate -> decoded & tunnel-gzipped cleanly.
	rDef, bDef := doReq("/deflate-zlib", withGzip)
	if rDef.Status != 200 || rDef.RespFlags&protocol.RespFlagDecompressGzip == 0 {
		t.Fatalf("deflate-zlib expected status=200 + tunnel gzip, got status=%d flags=%#x", rDef.Status, rDef.RespFlags)
	}
	if got := gunzip(bDef); got != htmlPlain {
		t.Fatalf("deflate-zlib mismatch: len=%d", len(got))
	}

	// 4. Non-standard raw RFC 1951 deflate fallback -> decoded cleanly to plaintext, including 1-byte chunked reads (P2-1)!
	rRaw, bRaw := doReq("/deflate-raw", withGzip)
	if rRaw.Status != 200 || string(bRaw) != htmlPlain {
		t.Fatalf("deflate-raw failed: status=%d len=%d", rRaw.Status, len(bRaw))
	}
	oneByteDec, isEmptyOne, errOne := NewUpstreamDecompressReader(iotest.OneByteReader(bytes.NewReader(rawDeflateHTML.Bytes())), "deflate")
	if errOne != nil || isEmptyOne {
		t.Fatalf("1-byte chunked raw deflate must succeed without dropping bytes: err=%v empty=%v", errOne, isEmptyOne)
	}
	oneByteOut, _ := io.ReadAll(oneByteDec)
	_ = oneByteDec.Close()
	if string(oneByteOut) != htmlPlain {
		t.Fatalf("1-byte chunked raw deflate payload mismatch: got len=%d want len=%d", len(oneByteOut), len(htmlPlain))
	}

	// 5. x-gzip alias -> direct passthrough when client supports gzip; Agent-side decode when client lacks DecompressionStream.
	rXGzPass, bXGzPass := doReq("/x-gzip", withGzip)
	if rXGzPass.Status != 200 || rXGzPass.RespFlags&protocol.RespFlagDecompressGzip == 0 {
		t.Fatalf("x-gzip passthrough failed: status=%d flags=%#x", rXGzPass.Status, rXGzPass.RespFlags)
	}
	if got := gunzip(bXGzPass); got != htmlPlain {
		t.Fatalf("x-gzip passthrough payload mismatch")
	}
	rXGzNoDS, bXGzNoDS := doReq("/x-gzip", noGzip)
	if rXGzNoDS.Status != 200 || rXGzNoDS.RespFlags&protocol.RespFlagDecompressGzip != 0 || string(bXGzNoDS) != htmlPlain {
		t.Fatalf("x-gzip without client DecompressionStream must decode on Agent: status=%d flags=%#x len=%d", rXGzNoDS.Status, rXGzNoDS.RespFlags, len(bXGzNoDS))
	}

	// 6. Negative tests: corrupt br/deflate -> 502 Bad Gateway (never truncated 200!); empty chunked br -> clean 200 empty; 206 partial -> untouched passthrough.
	rBadBr, _ := doReq("/corrupt-br", withGzip)
	if rBadBr.Status != http.StatusBadGateway {
		t.Fatalf("corrupt br must fail with 502, got %d", rBadBr.Status)
	}
	rBadDef, _ := doReq("/corrupt-deflate", withGzip)
	if rBadDef.Status != http.StatusBadGateway {
		t.Fatalf("corrupt deflate must fail with 502, got %d", rBadDef.Status)
	}
	rEmptyBr, bEmptyBr := doReq("/empty-chunked-br", withGzip)
	if rEmptyBr.Status != 200 || len(bEmptyBr) != 0 {
		t.Fatalf("empty chunked br must return clean empty 200, got status=%d len=%d", rEmptyBr.Status, len(bEmptyBr))
	}
	rPart, bPart := doReq("/partial-br", withGzip)
	if rPart.Status != http.StatusPartialContent || !bytes.Equal(bPart, []byte{1, 2, 3, 4}) {
		t.Fatalf("206 Partial Content with Content-Encoding: br must bypass Agent decode, got status=%d body=%v", rPart.Status, bPart)
	}
	if ce, ok := hasHeader(rPart.Headers, "content-encoding"); !ok || ce != "br" {
		t.Fatalf("206 Partial Content must preserve Content-Encoding header, got %q (%v)", ce, ok)
	}

	// 7. Negative test: >1024x brotli decompression bomb must abort with ErrDecompressionBomb in bounded O(1) memory!
	var bombBuf bytes.Buffer
	bombW := brotli.NewWriterLevel(&bombBuf, 4)
	zeroChunk := make([]byte, 64*1024)
	for i := 0; i < 320; i++ { // 20 MiB of zeros compresses to < 4 KiB (>5,000x ratio)
		_, _ = bombW.Write(zeroChunk)
	}
	_ = bombW.Close()
	if bombBuf.Len() >= 8192 {
		t.Fatalf("unexpectedly large brotli bomb sample: %d bytes", bombBuf.Len())
	}
	dec, isEmpty, err := NewUpstreamDecompressReader(bytes.NewReader(bombBuf.Bytes()), "br")
	if err != nil || isEmpty {
		t.Fatalf("failed to open brotli bomb reader: err=%v empty=%v", err, isEmpty)
	}
	defer dec.Close()
	_, readErr := io.Copy(io.Discard, dec)
	if !errors.Is(readErr, ErrDecompressionBomb) {
		t.Fatalf("expected ErrDecompressionBomb on >1024x brotli stream, got %v", readErr)
	}
}

func TestHTTPProxyPreservesExactRequestURIOnWire(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.RequestURI == "/admin/secret" {
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "ADMIN-SECRET")
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "URI:"+r.RequestURI)
	}))
	defer srv.Close()

	pol, err := NewDestinationPolicy(srv.URL, "")
	if err != nil {
		t.Fatal(err)
	}
	hp, err := NewHTTPProxy(HTTPProxyOptions{Policy: pol})
	if err != nil {
		t.Fatal(err)
	}

	doReq := func(target string, capScope *CapabilityScope) (uint16, string) {
		cm, sm := newTestMuxPair(t)
		done := make(chan struct{})
		go func() {
			defer close(done)
			st, aerr := sm.AcceptStream(context.Background())
			if aerr != nil {
				return
			}
			rh, _ := protocol.DecodeRequestHeaders(st.TakeHeadersRaw())
			hp.HandleStream(st, rh, "198.51.100.12", NewProxyCookieJar(), capScope, capScope == nil)
		}()
		reqTLV, _ := protocol.EncodeRequestHeaders(&protocol.RequestHeaders{
			Kind:     protocol.StreamKindHTTP,
			FetchCtx: protocol.FetchCtxSameOriginClient,
			Method:   http.MethodGet,
			Target:   target,
		})
		cs, oerr := cm.OpenStream(reqTLV, false)
		if oerr != nil {
			t.Fatal(oerr)
		}
		defer cs.Close()
		rb, rerr := cs.ReadResponseHeaders(context.Background())
		if rerr != nil {
			t.Fatal(rerr)
		}
		resp, _ := protocol.DecodeResponseHeaders(rb)
		body, _ := io.ReadAll(cs)
		<-done
		return resp.Status, string(body)
	}

	cases := []string{
		"/public/..%2f..%2fadmin/secret",
		"/bucket/a//b.txt",
		"/bucket/%2Fleading.txt",
		"/bucket/..%2F..%2Fescape.txt",
		"/echo?",
		"/echo/~user/!$&'()*+,;=:@[]",
		"/echo/a%0d%0aX-Injected:1",
		"/%2f%2fevil.example/x",
	}
	for _, tc := range cases {
		st, body := doReq(tc, nil)
		if st != http.StatusOK || body != "URI:"+tc {
			t.Fatalf("HTTPProxy altered wire RequestURI for %q: status=%d body=%q", tc, st, body)
		}
	}

	// Negative test: capability /public MUST still return 403 on /public/..%2f..%2fadmin/secret.
	stCap, _ := doReq("/public/..%2f..%2fadmin/secret", &CapabilityScope{PathPrefix: "/public", Readonly: true})
	if stCap != http.StatusForbidden {
		t.Fatalf("expected 403 for capability escape /public/..%%2f..%%2fadmin/secret, got %d", stCap)
	}
}

func TestHTTPProxy_StackedEncoding_Partial206Gzip_AndHeaderLimit502(t *testing.T) {
	plainHTML := []byte("<!DOCTYPE html><html><body><div id=m>DOUBLE-GZIP-OK</div></body></html>")
	gzipBytes := func(in []byte) []byte {
		var buf bytes.Buffer
		w := gzip.NewWriter(&buf)
		_, _ = w.Write(in)
		_ = w.Close()
		return buf.Bytes()
	}
	brotliBytes := func(in []byte) []byte {
		var buf bytes.Buffer
		w := brotli.NewWriter(&buf)
		_, _ = w.Write(in)
		_ = w.Close()
		return buf.Bytes()
	}
	doubleGz := gzipBytes(gzipBytes(plainHTML))
	brThenGz := gzipBytes(brotliBytes(plainHTML))
	payload4k := bytes.Repeat([]byte("0123456789"), 400)
	gz4k := gzipBytes(payload4k)

	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/double-gzip":
			w.Header().Set("Content-Type", "text/html")
			w.Header().Set("Content-Encoding", "gzip, gzip")
			w.Header().Set("ETag", `"strong-dg"`)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(doubleGz)
		case "/br-gzip":
			w.Header().Set("Content-Type", "text/html")
			w.Header().Set("Content-Encoding", "br, gzip")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(brThenGz)
		case "/five-gzip":
			w.Header().Set("Content-Type", "text/plain")
			w.Header().Set("Content-Encoding", "gzip, gzip, gzip, gzip, gzip")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(doubleGz)
		case "/r206-full":
			w.Header().Set("Content-Type", "text/plain")
			w.Header().Set("Content-Encoding", "gzip")
			w.Header().Set("ETag", `"strong-206"`)
			w.Header().Set("Content-Range", fmt.Sprintf("bytes 0-%d/%d", len(gz4k)-1, len(gz4k)))
			w.Header().Set("Content-Length", fmt.Sprintf("%d", len(gz4k)))
			w.WriteHeader(http.StatusPartialContent)
			_, _ = w.Write(gz4k)
		case "/r206-nonzero":
			slice := gz4k[10:25]
			w.Header().Set("Content-Type", "text/plain")
			w.Header().Set("Content-Encoding", "gzip")
			w.Header().Set("Content-Range", fmt.Sprintf("bytes 10-24/%d", len(gz4k)))
			w.Header().Set("Content-Length", fmt.Sprintf("%d", len(slice)))
			w.WriteHeader(http.StatusPartialContent)
			_, _ = w.Write(slice)
		case "/hdr-300":
			w.Header().Set("Content-Type", "text/plain")
			for i := 0; i < 300; i++ {
				w.Header().Set(fmt.Sprintf("X-H%d", i), "1")
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ok-300"))
		case "/hdr-1030":
			w.Header().Set("Content-Type", "text/plain")
			for i := 0; i < 1030; i++ {
				w.Header().Set(fmt.Sprintf("X-H%d", i), "1")
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ok-1030"))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer backend.Close()

	pol, err := NewDestinationPolicy(backend.URL, "")
	if err != nil {
		t.Fatal(err)
	}
	hp, err := NewHTTPProxy(HTTPProxyOptions{Policy: pol})
	if err != nil {
		t.Fatal(err)
	}
	cm, sm := newTestMuxPair(t)
	go func() {
		for {
			st, aerr := sm.AcceptStream(context.Background())
			if aerr != nil {
				return
			}
			go func() {
				reqHdr, derr := protocol.DecodeRequestHeaders(st.TakeHeadersRaw())
				if derr != nil {
					return
				}
				hp.HandleStream(st, reqHdr, "198.51.100.1", nil, nil, true)
			}()
		}
	}()

	doReq := func(target string, fetchCtx uint8) (*protocol.ResponseHeaders, []byte) {
		t.Helper()
		tlv, err := protocol.EncodeRequestHeaders(&protocol.RequestHeaders{
			Kind:     protocol.StreamKindHTTP,
			FetchCtx: fetchCtx,
			Method:   "GET",
			Target:   target,
		})
		if err != nil {
			t.Fatal(err)
		}
		st, err := cm.OpenStream(tlv, false)
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close()
		rawHdr, err := st.ReadResponseHeaders(context.Background())
		if err != nil {
			t.Fatalf("ReadResponseHeaders(%s) failed: %v", target, err)
		}
		hdr, err := protocol.DecodeResponseHeaders(rawHdr)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(st)
		if err != nil {
			t.Fatal(err)
		}
		if hdr.RespFlags&protocol.RespFlagDecompressGzip != 0 {
			gr, gerr := gzip.NewReader(bytes.NewReader(body))
			if gerr != nil {
				t.Fatalf("gzip decode(%s): %v", target, gerr)
			}
			dec, rerr := io.ReadAll(gr)
			_ = gr.Close()
			if rerr != nil {
				t.Fatalf("gzip read(%s): %v", target, rerr)
			}
			body = dec
		}
		return hdr, body
	}

	// 1. GW-12: stacked `gzip, gzip` and `br, gzip` decode cleanly to plaintext and weaken strong ETag.
	hdrDG, bodyDG := doReq("/double-gzip", protocol.FetchCtxSameOriginClient|protocol.FetchCtxClientDecompressGzip)
	if hdrDG.Status != 200 || !bytes.Equal(bodyDG, plainHTML) {
		t.Fatalf("GW-12 double-gzip failed: status=%d body=%q", hdrDG.Status, string(bodyDG))
	}
	foundWeakEtag := false
	for _, f := range hdrDG.Headers {
		if f.Name == "content-encoding" {
			t.Fatalf("GW-12: expected Content-Encoding stripped after stacked decompression, got %q", f.Value)
		}
		if f.Name == "etag" && f.Value == `W/"strong-dg"` {
			foundWeakEtag = true
		}
	}
	if !foundWeakEtag {
		t.Fatalf("GW-12: expected strong ETag weakened to W/\"strong-dg\", headers=%v", hdrDG.Headers)
	}
	hdrBG, bodyBG := doReq("/br-gzip", protocol.FetchCtxSameOriginClient)
	if hdrBG.Status != 200 || !bytes.Equal(bodyBG, plainHTML) {
		t.Fatalf("GW-12 br,gzip failed: status=%d body=%q", hdrBG.Status, string(bodyBG))
	}
	// Negative: >4 stacked encodings rejected cleanly with HTTP 502.
	hdr5, _ := doReq("/five-gzip", protocol.FetchCtxSameOriginClient)
	if hdr5.Status != http.StatusBadGateway {
		t.Fatalf("GW-12 negative: expected 502 for 5 stacked encodings, got %d", hdr5.Status)
	}
	// Negative: stacked decompression bomb (nested gzip) trips unified raw-wire 1024x bomb guard.
	zero17MiB := make([]byte, 17*1024*1024)
	bombGz := gzipBytes(gzipBytes(zero17MiB))
	bdr, _, berr := NewUpstreamDecompressChain(bytes.NewReader(bombGz), []string{"gzip", "gzip"})
	if berr == nil {
		_, rerr := io.ReadAll(bdr)
		_ = bdr.Close()
		if !errors.Is(rerr, ErrDecompressionBomb) {
			t.Fatalf("GW-12 bomb negative: expected ErrDecompressionBomb, got %v", rerr)
		}
	} else if !errors.Is(berr, ErrDecompressionBomb) {
		t.Fatalf("GW-12 bomb negative: unexpected init err %v", berr)
	}

	// P1-1 Adversarial negative: zero-output intermediate-layer bomb (3-layer `gzip, gzip, gzip`
	// packing ~17.2 MiB of repeated 20-byte empty gzip members into < 2 KiB wire bytes).
	// Final plaintext output is 0 bytes, so ONLY per-layer ratio guards catch this!
	emptyMember := gzipBytes(nil)
	zeroOutInner := bytes.Repeat(emptyMember, 860_000) // ~17.2 MiB of empty gzip members
	zeroOutBomb := gzipBytes(gzipBytes(zeroOutInner))
	if len(zeroOutBomb) >= 4096 {
		t.Fatalf("unexpectedly large zero-output bomb fixture: %d bytes", len(zeroOutBomb))
	}
	zdr, zEmpty, zerr := NewUpstreamDecompressChain(bytes.NewReader(zeroOutBomb), []string{"gzip", "gzip", "gzip"})
	if zdr != nil {
		_ = zdr.Close()
	}
	if !errors.Is(zerr, ErrDecompressionBomb) || zEmpty {
		t.Fatalf("P1-1 regression: intermediate zero-output stacked bomb bypassed guard: isEmpty=%v err=%v", zEmpty, zerr)
	}

	// 2. GW-07 / EXT-03: complete-range 206+gzip normalizes to RFC-compliant 200 OK
	// (stripped Content-Range/Content-Encoding/Content-Length, weakened strong ETag, exact plaintext);
	// non-zero-offset 206+gzip stays raw passthrough.
	assertNormalized206 := func(label string, hdr *protocol.ResponseHeaders, body []byte) {
		t.Helper()
		if hdr.Status != http.StatusOK || !bytes.Equal(body, payload4k) {
			t.Fatalf("%s failed: status=%d len=%d", label, hdr.Status, len(body))
		}
		var sawWeakETag bool
		for _, f := range hdr.Headers {
			switch f.Name {
			case "content-range", "content-encoding", "content-length":
				t.Fatalf("%s: expected %q stripped after complete-range 206 decode, got %q", label, f.Name, f.Value)
			case "etag":
				if f.Value == `W/"strong-206"` {
					sawWeakETag = true
				} else {
					t.Fatalf("%s: expected weakened ETag W/\"strong-206\", got %q", label, f.Value)
				}
			}
		}
		if !sawWeakETag {
			t.Fatalf("%s: missing weakened ETag in headers=%v", label, hdr.Headers)
		}
	}
	hdr206, body206 := doReq("/r206-full", protocol.FetchCtxSameOriginClient|protocol.FetchCtxClientDecompressGzip)
	assertNormalized206("GW-07 r206-full (sw-passthrough)", hdr206, body206)
	hdr206NoGzip, body206NoGzip := doReq("/r206-full", protocol.FetchCtxSameOriginClient)
	assertNormalized206("GW-07 r206-full (agent-side decode)", hdr206NoGzip, body206NoGzip)
	hdr206NZ, body206NZ := doReq("/r206-nonzero", protocol.FetchCtxSameOriginClient|protocol.FetchCtxClientDecompressGzip)
	if hdr206NZ.Status != http.StatusPartialContent || hdr206NZ.RespFlags != 0 || !bytes.Equal(body206NZ, gz4k[10:25]) {
		t.Fatalf("GW-07 non-zero-offset 206 should remain raw passthrough: status=%d flags=%d len=%d", hdr206NZ.Status, hdr206NZ.RespFlags, len(body206NZ))
	}

	// 3. GW-08: 300 response headers succeed (200); >1024 response headers return clean HTTP 502 (not stream reset 6).
	hdr300, body300 := doReq("/hdr-300", protocol.FetchCtxSameOriginClient)
	if hdr300.Status != http.StatusOK || string(body300) != "ok-300" {
		t.Fatalf("GW-08 300-header response failed: status=%d body=%q", hdr300.Status, string(body300))
	}
	hdr1030, body1030 := doReq("/hdr-1030", protocol.FetchCtxSameOriginClient)
	if hdr1030.Status != http.StatusBadGateway || !strings.Contains(string(body1030), "exceed gateway limit") {
		t.Fatalf("GW-08 >1024 headers expected clean HTTP 502, got status=%d body=%q", hdr1030.Status, string(body1030))
	}
}

func TestRound6_CookieDelta256DedupHttpOnlyRollbackAndHeaderLimit502(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/cookies-100":
			// 100 distinct cookies + 20 duplicate overwrites (120 Set-Cookie headers total).
			for i := 0; i < 100; i++ {
				w.Header().Add("Set-Cookie", fmt.Sprintf("c%03d=v%03d; Path=/", i, i))
			}
			for i := 0; i < 20; i++ {
				w.Header().Add("Set-Cookie", fmt.Sprintf("c%03d=v%03d_final; Path=/", i, i))
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("cookies-ok"))
		case "/set-ho":
			w.Header().Add("Set-Cookie", "sid=secret_ho; Path=/; HttpOnly")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ho-set"))
		case "/echo-cookie":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(r.Header.Get("Cookie")))
		case "/hdr-64k":
			val200 := strings.Repeat("v", 200)
			for i := 0; i < 400; i++ {
				w.Header().Add(fmt.Sprintf("X-Big-%03d", i), val200)
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("too-big"))
		case "/hdr-1030":
			for i := 0; i < 1030; i++ {
				w.Header().Add(fmt.Sprintf("X-Cnt-%04d", i), "1")
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("too-many"))
		}
	}))
	defer upstream.Close()

	policy, err := NewDestinationPolicy(upstream.URL, "")
	if err != nil {
		t.Fatal(err)
	}
	hp, err := NewHTTPProxy(HTTPProxyOptions{Policy: policy})
	if err != nil {
		t.Fatal(err)
	}
	jar := NewProxyCookieJar()
	cm, sm := newTestMuxPair(t)
	go func() {
		for {
			st, aerr := sm.AcceptStream(context.Background())
			if aerr != nil {
				return
			}
			go func() {
				reqHdr, derr := protocol.DecodeRequestHeaders(st.TakeHeadersRaw())
				if derr != nil {
					return
				}
				hp.HandleStream(st, reqHdr, "198.51.100.1", jar, nil, true)
			}()
		}
	}()

	doReq := func(target string, muts []protocol.CookieEntry) (*protocol.ResponseHeaders, []byte) {
		t.Helper()
		reqTLV, err := protocol.EncodeRequestHeaders(&protocol.RequestHeaders{
			Kind:            protocol.StreamKindHTTP,
			FetchCtx:        protocol.FetchCtxSameOriginClient,
			Method:          http.MethodGet,
			Target:          target,
			CookieMutations: muts,
		})
		if err != nil {
			t.Fatal(err)
		}
		st, err := cm.OpenStream(reqTLV, false)
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close()
		rawHdr, err := st.ReadResponseHeaders(context.Background())
		if err != nil {
			t.Fatalf("ReadResponseHeaders(%s): %v", target, err)
		}
		respHdr, err := protocol.DecodeResponseHeaders(rawHdr)
		if err != nil {
			t.Fatalf("DecodeResponseHeaders(%s): %v", target, err)
		}
		body, err := io.ReadAll(st)
		if err != nil {
			t.Fatalf("ReadAll(%s): %v", target, err)
		}
		return respHdr, body
	}

	// Ticket 2: 100 distinct cookies (after deduping 120 Set-Cookie headers) MUST all arrive intact!
	h100, _ := doReq("/cookies-100", nil)
	if h100.Status != http.StatusOK || len(h100.CookieDeltas) != 100 {
		t.Fatalf("Ticket 2: expected 100 deduplicated cookie deltas, got status=%d len=%d", h100.Status, len(h100.CookieDeltas))
	}
	seen := make(map[string]string, len(h100.CookieDeltas))
	for _, d := range h100.CookieDeltas {
		seen[d.Name] = d.Value
	}
	if seen["c000"] != "v000_final" || seen["c099"] != "v099" {
		t.Fatalf("Ticket 2: unexpected deduplicated values: c000=%q c099=%q", seen["c000"], seen["c099"])
	}

	// Ticket 5: HttpOnly set emits value-less guard; racing client mutation returns rollback delta + preserves HttpOnly.
	hHO, _ := doReq("/set-ho", nil)
	if len(hHO.CookieDeltas) != 1 || !hHO.CookieDeltas[0].HttpOnly || hHO.CookieDeltas[0].Name != "sid" || hHO.CookieDeltas[0].Value != "" {
		t.Fatalf("Ticket 5: expected value-less HttpOnly guard in response TLV, got %+v", hHO.CookieDeltas)
	}
	hEcho, bEcho := doReq("/echo-cookie", []protocol.CookieEntry{
		{Op: protocol.CookieOpSet, Name: "sid", Value: "phantom", Path: "/"},
	})
	if !strings.Contains(string(bEcho), "sid=secret_ho") || strings.Contains(string(bEcho), "phantom") {
		t.Fatalf("Ticket 5: upstream cookie header corrupted: %q", string(bEcho))
	}
	hasRollbackDel := false
	hasRollbackGuard := false
	for _, d := range hEcho.CookieDeltas {
		if d.Name == "sid" && d.Op == protocol.CookieOpDel && !d.HttpOnly {
			hasRollbackDel = true
		}
		if d.Name == "sid" && d.Op == protocol.CookieOpSet && d.HttpOnly && d.Value == "" {
			hasRollbackGuard = true
		}
	}
	if !hasRollbackDel || !hasRollbackGuard {
		t.Fatalf("Ticket 5: expected rollback del + HttpOnly guard in response TLV, got %+v", hEcho.CookieDeltas)
	}

	// Ticket 7: Differentiated 502 messages for 64 KiB total size vs 1024 header count.
	h64k, b64k := doReq("/hdr-64k", nil)
	if h64k.Status != http.StatusBadGateway || !strings.Contains(string(b64k), "(64 KiB)") {
		t.Fatalf("Ticket 7: expected 502 with '(64 KiB)', got status=%d body=%q", h64k.Status, string(b64k))
	}
	hCnt, bCnt := doReq("/hdr-1030", nil)
	if hCnt.Status != http.StatusBadGateway || !strings.Contains(string(bCnt), "(1024 headers)") {
		t.Fatalf("Ticket 7: expected 502 with '(1024 headers)', got status=%d body=%q", hCnt.Status, string(bCnt))
	}
}

func TestRound7_SuppressGoDefaultUserAgentHTTPAndWS(t *testing.T) {
	var mu sync.Mutex
	seenUA := map[string]string{}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seenUA[r.URL.Path] = r.Header.Get("User-Agent")
		mu.Unlock()
		if strings.HasPrefix(r.URL.Path, "/ws") {
			c, err := websocket.Accept(w, r, nil)
			if err != nil {
				return
			}
			_ = c.Close(websocket.StatusNormalClosure, "ok")
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(r.Header.Get("User-Agent")))
	}))
	defer upstream.Close()

	pol, err := NewDestinationPolicy(upstream.URL, "")
	if err != nil {
		t.Fatal(err)
	}
	hp, err := NewHTTPProxy(HTTPProxyOptions{Policy: pol})
	if err != nil {
		t.Fatal(err)
	}
	wp, err := NewWSProxy(WSProxyOptions{Policy: pol})
	if err != nil {
		t.Fatal(err)
	}

	cm, sm := newTestMuxPair(t)
	go func() {
		for {
			st, aerr := sm.AcceptStream(context.Background())
			if aerr != nil {
				return
			}
			go func() {
				rh, derr := protocol.DecodeRequestHeaders(st.TakeHeadersRaw())
				if derr != nil {
					return
				}
				if rh.Kind == protocol.StreamKindWS {
					wp.HandleStream(st, rh, "198.51.100.1", nil, nil)
				} else {
					hp.HandleStream(st, rh, "198.51.100.1", nil, nil, true)
				}
			}()
		}
	}()

	runHTTP := func(target string, hdrs []protocol.HeaderField) string {
		tlv, _ := protocol.EncodeRequestHeaders(&protocol.RequestHeaders{
			Kind: protocol.StreamKindHTTP, FetchCtx: protocol.FetchCtxSameOriginClient, Method: http.MethodGet, Target: target, Headers: hdrs,
		})
		st, err := cm.OpenStream(tlv, false)
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close()
		if _, err := st.ReadResponseHeaders(context.Background()); err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(st)
		return string(b)
	}
	runWS := func(target string, hdrs []protocol.HeaderField) {
		tlv, _ := protocol.EncodeRequestHeaders(&protocol.RequestHeaders{
			Kind: protocol.StreamKindWS, FetchCtx: protocol.FetchCtxSameOriginClient, Method: http.MethodGet, Target: target, Headers: hdrs,
		})
		st, err := cm.OpenStream(tlv, true)
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close()
		rawResp, err := st.ReadResponseHeaders(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		resp, _ := protocol.DecodeResponseHeaders(rawResp)
		if resp.Status != http.StatusSwitchingProtocols {
			t.Fatalf("expected 101 for %s, got %d", target, resp.Status)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		_, _ = st.ReadWSChunk(ctx)
		cancel()
	}

	if got := runHTTP("/http-explicit", []protocol.HeaderField{{Name: "user-agent", Value: "Mozilla/5.0 Gecko/20100101 Firefox/135.0"}}); got != "Mozilla/5.0 Gecko/20100101 Firefox/135.0" {
		t.Fatalf("BUG-02 HTTP explicit UA mismatch: %q", got)
	}
	if got := runHTTP("/http-absent", nil); got != "" {
		t.Fatalf("BUG-02 HTTP absent UA leaked %q (must NOT leak Go-http-client/1.1)", got)
	}
	runWS("/ws-explicit", []protocol.HeaderField{{Name: "user-agent", Value: "Mozilla/5.0 AppleWebKit/605.1.15 Safari/605.1.15"}})
	runWS("/ws-absent", nil)

	mu.Lock()
	defer mu.Unlock()
	if seenUA["/ws-explicit"] != "Mozilla/5.0 AppleWebKit/605.1.15 Safari/605.1.15" {
		t.Fatalf("BUG-02 WS explicit UA mismatch: %q", seenUA["/ws-explicit"])
	}
	if seenUA["/ws-absent"] != "" {
		t.Fatalf("BUG-02 WS absent UA leaked %q (must NOT leak Go-http-client/1.1)", seenUA["/ws-absent"])
	}
}

func TestHTTPProxy_TargetSubpathBlocksDestinationEscapeForOwnerAndRootCap(t *testing.T) {
	var upstreamHits int
	var lastDest string
	var mu sync.Mutex
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		upstreamHits++
		lastDest = r.Header.Get("Destination")
		mu.Unlock()
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte("moved"))
	}))
	defer upstream.Close()

	pol, err := NewDestinationPolicy(upstream.URL+"/dav", "")
	if err != nil {
		t.Fatal(err)
	}
	pol.SetVirtualOrigin("http://davnode.internal")
	hp, err := NewHTTPProxy(HTTPProxyOptions{Policy: pol})
	if err != nil {
		t.Fatal(err)
	}

	doMove := func(destHdr string, scope *CapabilityScope) (*protocol.ResponseHeaders, string) {
		t.Helper()
		cm, sm := newTestMuxPair(t)
		done := make(chan struct{})
		go func() {
			defer close(done)
			st, aerr := sm.AcceptStream(context.Background())
			if aerr != nil {
				return
			}
			rh, derr := protocol.DecodeRequestHeaders(st.TakeHeadersRaw())
			if derr != nil {
				return
			}
			hp.HandleStream(st, rh, "198.51.100.1", nil, scope, scope == nil)
		}()
		tlv, _ := protocol.EncodeRequestHeaders(&protocol.RequestHeaders{
			Kind:     protocol.StreamKindHTTP,
			FetchCtx: protocol.FetchCtxSameOriginClient,
			Method:   "MOVE",
			Target:   "/dav/src.txt",
			Headers:  []protocol.HeaderField{{Name: "destination", Value: destHdr}},
		})
		st, err := cm.OpenStream(tlv, false)
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close()
		rawHdr, err := st.ReadResponseHeaders(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		resp, _ := protocol.DecodeResponseHeaders(rawHdr)
		body, _ := io.ReadAll(st)
		<-done
		return resp, string(body)
	}

	// 1. Owner / Public (capScope == nil): escape outside /dav MUST return 403 and NEVER dial upstream!
	for _, bad := range []string{"http://davnode.internal/secret.txt", "/secret.txt", "/dav/..%2fsecret.txt"} {
		resp, body := doMove(bad, nil)
		if resp.Status != http.StatusForbidden || !strings.Contains(body, "destination not allowed") {
			t.Fatalf("nil capScope escape %q expected 403 'destination not allowed', got status=%d body=%q", bad, resp.Status, body)
		}
	}

	// 2. Root-path capability (PathPrefix == "/"): escape outside /dav MUST return 403 and NEVER dial upstream!
	rootCap := &CapabilityScope{PathPrefix: "/"}
	respRootCap, bodyRootCap := doMove("http://davnode.internal/secret.txt", rootCap)
	if respRootCap.Status != http.StatusForbidden || !strings.Contains(bodyRootCap, "forbidden by share capability scope") {
		t.Fatalf("root cap escape expected 403 'forbidden by share capability scope', got status=%d body=%q", respRootCap.Status, bodyRootCap)
	}

	mu.Lock()
	if upstreamHits != 0 {
		mu.Unlock()
		t.Fatalf("expected 0 upstream hits on blocked TargetSubpath Destination escapes, got %d", upstreamHits)
	}
	mu.Unlock()

	// 3. Valid in-subpath Destination succeeds with 201 and translates virtualOrigin to EffectiveOrigin().
	respOk, _ := doMove("http://davnode.internal/dav/dst.txt", nil)
	if respOk.Status != http.StatusCreated {
		t.Fatalf("valid in-subpath MOVE expected 201, got %d", respOk.Status)
	}
	mu.Lock()
	defer mu.Unlock()
	if upstreamHits != 1 || lastDest != upstream.URL+"/dav/dst.txt" {
		t.Fatalf("expected 1 upstream hit with Destination=%q, got hits=%d dest=%q", upstream.URL+"/dav/dst.txt", upstreamHits, lastDest)
	}
}

func TestRound8_ZstdDecompressionBombAndContentLengthPreservation(t *testing.T) {
	zenc, err := zstd.NewWriter(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer zenc.Close()

	plainZstd := []byte("<html><head><title>ZS</title></head><body>" + strings.Repeat("ZSTD-OK-", 200) + "</body></html>")
	zstdBytes := zenc.EncodeAll(plainZstd, nil)

	// Stacked `zstd, gzip`: inner zstd wrapped in outer gzip.
	var stackedBuf bytes.Buffer
	gzw := gzip.NewWriter(&stackedBuf)
	_, _ = gzw.Write(zstdBytes)
	_ = gzw.Close()

	// Zstd decompression bomb: 17 MiB of zeros compresses to ~2 KiB (>1024x expansion at >=16 MiB).
	bombRaw := make([]byte, 17*1024*1024)
	bombZstd := zenc.EncodeAll(bombRaw, nil)

	// Uncompressed >=1024 B text response (triggers Agent transparent tunnel gzip).
	plain2048 := bytes.Repeat([]byte("A"), 2048)

	// Upstream gzipped response (triggers passthroughGzip, MUST strip compressed Content-Length).
	var upGzBuf bytes.Buffer
	gzUp := gzip.NewWriter(&upGzBuf)
	_, _ = gzUp.Write(plain2048)
	_ = gzUp.Close()

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/zstd":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Content-Encoding", "zstd")
			w.Header().Set("ETag", `"zstd-strong"`)
			w.Header().Set("Content-Length", fmt.Sprintf("%d", len(zstdBytes)))
			_, _ = w.Write(zstdBytes)
		case "/zstd-gzip":
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.Header().Set("Content-Encoding", "zstd, gzip")
			_, _ = w.Write(stackedBuf.Bytes())
		case "/zstd-bomb":
			w.Header().Set("Content-Type", "text/plain")
			w.Header().Set("Content-Encoding", "zstd")
			_, _ = w.Write(bombZstd)
		case "/zstd-bad":
			w.Header().Set("Content-Type", "text/plain")
			w.Header().Set("Content-Encoding", "zstd")
			_, _ = w.Write([]byte("not-valid-zstd-frame"))
		case "/plain-2048":
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.Header().Set("Content-Length", fmt.Sprintf("%d", len(plain2048)))
			_, _ = w.Write(plain2048)
		case "/upstream-gzip":
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.Header().Set("Content-Encoding", "gzip")
			w.Header().Set("Content-Length", fmt.Sprintf("%d", upGzBuf.Len()))
			_, _ = w.Write(upGzBuf.Bytes())
		}
	}))
	defer upstream.Close()

	pol, err := NewDestinationPolicy(upstream.URL, "")
	if err != nil {
		t.Fatal(err)
	}
	hp, err := NewHTTPProxy(HTTPProxyOptions{Policy: pol})
	if err != nil {
		t.Fatal(err)
	}

	doReq := func(target string, fetchCtx uint8) (*protocol.ResponseHeaders, []byte, error) {
		cm, sm := newTestMuxPair(t)
		done := make(chan struct{})
		go func() {
			defer close(done)
			st, aerr := sm.AcceptStream(context.Background())
			if aerr != nil {
				return
			}
			rh, _ := protocol.DecodeRequestHeaders(st.HeadersRaw())
			hp.HandleStream(st, rh, "198.51.100.1", nil, nil, true)
		}()
		tlv, _ := protocol.EncodeRequestHeaders(&protocol.RequestHeaders{
			Kind:     protocol.StreamKindHTTP,
			FetchCtx: fetchCtx,
			Method:   "GET",
			Target:   target,
		})
		st, err := cm.OpenStream(tlv, false)
		if err != nil {
			return nil, nil, err
		}
		defer st.Close()
		rb, err := st.ReadResponseHeaders(context.Background())
		if err != nil {
			<-done
			return nil, nil, err
		}
		resp, _ := protocol.DecodeResponseHeaders(rb)
		body, rerr := io.ReadAll(st)
		<-done
		return resp, body, rerr
	}

	findHdr := func(resp *protocol.ResponseHeaders, name string) (string, bool) {
		for _, h := range resp.Headers {
			if h.Name == name {
				return h.Value, true
			}
		}
		return "", false
	}

	gunzip := func(raw []byte) []byte {
		gr, err := gzip.NewReader(bytes.NewReader(raw))
		if err != nil {
			t.Fatalf("gunzip init: %v", err)
		}
		defer gr.Close()
		out, err := io.ReadAll(gr)
		if err != nil {
			t.Fatalf("gunzip read: %v", err)
		}
		return out
	}

	// 1. Non-negotiated zstd decoded by Agent, re-gzipped for SW, strong ETag weakened, compressed Content-Length stripped.
	rZ, bZ, err := doReq("/zstd", protocol.FetchCtxSameOriginClient|protocol.FetchCtxClientDecompressGzip)
	if err != nil || rZ.Status != 200 {
		t.Fatalf("/zstd failed: status=%v err=%v", rZ, err)
	}
	if rZ.RespFlags&protocol.RespFlagDecompressGzip == 0 {
		t.Fatalf("expected RespFlagDecompressGzip for re-gzipped decoded zstd HTML")
	}
	if _, hasCE := findHdr(rZ, "content-encoding"); hasCE {
		t.Fatalf("content-encoding must be stripped after zstd decode")
	}
	if _, hasCL := findHdr(rZ, "content-length"); hasCL {
		t.Fatalf("upstream compressed content-length must be stripped after zstd decode")
	}
	if etag, _ := findHdr(rZ, "etag"); etag != `W/"zstd-strong"` {
		t.Fatalf("expected weakened ETag W/\"zstd-strong\", got %q", etag)
	}
	if !bytes.Equal(gunzip(bZ), plainZstd) {
		t.Fatalf("decoded /zstd plaintext mismatch")
	}

	// 2. Stacked zstd + gzip decoded cleanly.
	rStack, bStack, err := doReq("/zstd-gzip", protocol.FetchCtxSameOriginClient)
	if err != nil || rStack.Status != 200 || !bytes.Equal(bStack, plainZstd) {
		t.Fatalf("/zstd-gzip failed: status=%v len=%d err=%v", rStack, len(bStack), err)
	}

	// 3. Negative: invalid zstd body fails closed with 502.
	rBad, _, err := doReq("/zstd-bad", protocol.FetchCtxSameOriginClient)
	if err != nil || rBad.Status != http.StatusBadGateway {
		t.Fatalf("invalid zstd must return 502, got status=%v err=%v", rBad, err)
	}

	// 4. Negative: zstd decompression bomb triggers ErrDecompressionBomb and resets stream (never delivers 17 MiB).
	_, bBomb, bombErr := doReq("/zstd-bomb", protocol.FetchCtxSameOriginClient)
	if bombErr == nil && len(bBomb) >= 17*1024*1024 {
		t.Fatalf("zstd decompression bomb was not blocked (delivered %d bytes)", len(bBomb))
	}

	// 5. Uncompressed >=1024 B response compressed via transparent tunnel gzip MUST preserve exact plaintext Content-Length!
	rPlain, bPlain, err := doReq("/plain-2048", protocol.FetchCtxSameOriginClient|protocol.FetchCtxClientDecompressGzip)
	if err != nil || rPlain.Status != 200 {
		t.Fatalf("/plain-2048 failed: err=%v", err)
	}
	if rPlain.RespFlags&protocol.RespFlagDecompressGzip == 0 {
		t.Fatalf("expected transparent tunnel gzip on /plain-2048")
	}
	if cl, ok := findHdr(rPlain, "content-length"); !ok || cl != "2048" {
		t.Fatalf("A4 regression: uncompressed >=1024B tunnel-gzipped response must preserve Content-Length=2048, got ok=%v val=%q", ok, cl)
	}
	if !bytes.Equal(gunzip(bPlain), plain2048) {
		t.Fatalf("/plain-2048 decompressed payload mismatch")
	}

	// 6. Upstream already-gzipped response (passthroughGzip) MUST STILL strip compressed Content-Length!
	rUpGz, bUpGz, err := doReq("/upstream-gzip", protocol.FetchCtxSameOriginClient|protocol.FetchCtxClientDecompressGzip)
	if err != nil || rUpGz.Status != 200 {
		t.Fatalf("/upstream-gzip failed: err=%v", err)
	}
	if _, hasCL := findHdr(rUpGz, "content-length"); hasCL {
		t.Fatalf("passthroughGzip must strip upstream compressed Content-Length")
	}
	if !bytes.Equal(gunzip(bUpGz), plain2048) {
		t.Fatalf("/upstream-gzip decompressed payload mismatch")
	}
}

type frameRecordingPipe struct {
	*testPipe
	mu        sync.Mutex
	dataSizes []int
}

func (p *frameRecordingPipe) Send(data []byte) error {
	if f, err := protocol.Decode(data); err == nil && f.Type == protocol.TypeData && len(f.Payload) > 0 {
		p.mu.Lock()
		p.dataSizes = append(p.dataSizes, len(f.Payload))
		p.mu.Unlock()
	}
	return p.testPipe.Send(data)
}

func TestRound9_ProxyCopyBufChunkAlignment(t *testing.T) {
	// 1. Pool buffer size MUST align exactly with protocol.DefaultChunkSize (32760 B) to prevent 8 B tail micro-frames.
	bufPtr := proxyCopyBufPool.Get().(*[]byte)
	bufLen := len(*bufPtr)
	proxyCopyBufPool.Put(bufPtr)
	if bufLen != protocol.DefaultChunkSize {
		t.Fatalf("R-02 regression: proxyCopyBufPool len=%d, want protocol.DefaultChunkSize (%d)", bufLen, protocol.DefaultChunkSize)
	}

	// 2. End-to-end HTTPProxy -> P2PMux stream of 128 KiB incompressible binary body emits ZERO 8-byte split frames.
	payload := make([]byte, 128*1024)
	for i := range payload {
		payload[i] = byte((i*31 + 17) & 0xff)
	}
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Length", fmt.Sprintf("%d", len(payload)))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(payload)
	}))
	defer backend.Close()

	pol, err := NewDestinationPolicy(backend.URL, "")
	if err != nil {
		t.Fatal(err)
	}
	hp, err := NewHTTPProxy(HTTPProxyOptions{Policy: pol})
	if err != nil {
		t.Fatal(err)
	}

	cm := mux.New(mux.Config{PoolSize: 1})
	sm := mux.New(mux.Config{PoolSize: 1})
	t.Cleanup(func() {
		cm.Close()
		sm.Close()
	})
	cc, sc := newTestPipePair()
	cm.AttachControlDC(cc)
	sm.AttachControlDC(sc)
	cc.start(cm.HandleControlMessage)
	sc.start(sm.HandleControlMessage)

	cDC, sRawDC := newTestPipePair()
	sRecDC := &frameRecordingPipe{testPipe: sRawDC}
	cm.AttachLaneDC(0, cDC)
	sm.AttachLaneDC(0, sRecDC)
	cDC.start(func(b []byte) { cm.HandleLaneMessage(0, b) })
	sRawDC.start(func(b []byte) { sm.HandleLaneMessage(0, b) })

	go func() {
		st, aerr := sm.AcceptStream(context.Background())
		if aerr != nil {
			return
		}
		reqHdr, derr := protocol.DecodeRequestHeaders(st.TakeHeadersRaw())
		if derr != nil {
			return
		}
		hp.HandleStream(st, reqHdr, "198.51.100.2", nil, nil, true)
	}()

	tlv, err := protocol.EncodeRequestHeaders(&protocol.RequestHeaders{
		Kind:     protocol.StreamKindHTTP,
		FetchCtx: protocol.FetchCtxSameOriginClient,
		Method:   "GET",
		Target:   "/bin-128k",
	})
	if err != nil {
		t.Fatal(err)
	}
	st, err := cm.OpenStream(tlv, false)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if _, err := st.ReadResponseHeaders(context.Background()); err != nil {
		t.Fatal(err)
	}
	gotBody, err := io.ReadAll(st)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotBody, payload) {
		t.Fatalf("128 KiB payload mismatch: got %d bytes", len(gotBody))
	}

	sRecDC.mu.Lock()
	sizes := append([]int(nil), sRecDC.dataSizes...)
	sRecDC.mu.Unlock()
	if len(sizes) == 0 {
		t.Fatal("expected recorded TypeData frames")
	}
	for i, sz := range sizes {
		if sz == 8 {
			t.Fatalf("R-02 regression: observed 8-byte split micro-frame at index %d (all sizes=%v)", i, sizes)
		}
	}
}

func TestRangeRequestForcesIdentityAcceptEncoding(t *testing.T) {
	var seenAcceptEncoding string
	var seenRange string
	fullBody := []byte("0123456789abcdefghijklmnopqrstuvwxyz")
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenAcceptEncoding = r.Header.Get("Accept-Encoding")
		seenRange = r.Header.Get("Range")
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("ETag", `"plain-range"`)
		w.Header().Set("Content-Range", fmt.Sprintf("bytes 0-9/%d", len(fullBody)))
		w.Header().Set("Content-Length", "10")
		w.WriteHeader(http.StatusPartialContent)
		_, _ = w.Write(fullBody[:10])
	}))
	defer backend.Close()

	pol, err := NewDestinationPolicy(backend.URL, "")
	if err != nil {
		t.Fatal(err)
	}
	hp, err := NewHTTPProxy(HTTPProxyOptions{Policy: pol})
	if err != nil {
		t.Fatal(err)
	}
	cm, sm := newTestMuxPair(t)
	go func() {
		st, aerr := sm.AcceptStream(context.Background())
		if aerr != nil {
			return
		}
		reqHdr, derr := protocol.DecodeRequestHeaders(st.TakeHeadersRaw())
		if derr != nil {
			return
		}
		hp.HandleStream(st, reqHdr, "198.51.100.9", nil, nil, true)
	}()

	reqTLV, err := protocol.EncodeRequestHeaders(&protocol.RequestHeaders{
		Kind:     protocol.StreamKindHTTP,
		FetchCtx: protocol.FetchCtxSameOriginClient | protocol.FetchCtxClientDecompressGzip,
		Method:   http.MethodGet,
		Target:   "/media.bin",
		Headers: []protocol.HeaderField{
			{Name: "range", Value: "bytes=0-9"},
			{Name: "accept-encoding", Value: "gzip, deflate"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	st, err := cm.OpenStream(reqTLV, false)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	rawHdr, err := st.ReadResponseHeaders(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	hdr, err := protocol.DecodeResponseHeaders(rawHdr)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(st)
	if err != nil {
		t.Fatal(err)
	}

	if seenRange != "bytes=0-9" {
		t.Fatalf("expected Range forwarded to upstream, got %q", seenRange)
	}
	if seenAcceptEncoding != "identity" {
		t.Fatalf("EXT-03 regression: expected Range request to force upstream Accept-Encoding=identity, got %q", seenAcceptEncoding)
	}
	if hdr.Status != http.StatusPartialContent || hdr.RespFlags != 0 || string(body) != "0123456789" {
		t.Fatalf("expected native uncompressed 206 preserved, got status=%d flags=%d body=%q", hdr.Status, hdr.RespFlags, string(body))
	}
	var gotCR, gotETag string
	for _, f := range hdr.Headers {
		if f.Name == "content-range" {
			gotCR = f.Value
		}
		if f.Name == "etag" {
			gotETag = f.Value
		}
	}
	if gotCR != fmt.Sprintf("bytes 0-9/%d", len(fullBody)) {
		t.Fatalf("expected Content-Range preserved on native 206, got %q", gotCR)
	}
	if gotETag != `"plain-range"` {
		t.Fatalf("expected strong ETag preserved on native 206, got %q", gotETag)
	}
}

func TestSimpleErrorPreservesCookieRollbackDeltas(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/too-many-hdrs" {
			w.Header().Add("Set-Cookie", "srv_ok=1; Path=/")
			for i := 0; i < 1030; i++ {
				w.Header().Add(fmt.Sprintf("X-Overflow-%04d", i), "1")
			}
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	backendURL := backend.URL
	defer backend.Close()

	pol, err := NewDestinationPolicy(backendURL, "")
	if err != nil {
		t.Fatal(err)
	}
	hp, err := NewHTTPProxy(HTTPProxyOptions{Policy: pol})
	if err != nil {
		t.Fatal(err)
	}
	jar := NewProxyCookieJar()
	seedDest, err := pol.Resolve("/", false)
	if err != nil {
		t.Fatal(err)
	}
	jar.SaveResponseCookies(pol.CookieURL(seedDest.URL), []string{"sid=secret_ho; Path=/; HttpOnly"})

	cm, sm := newTestMuxPair(t)
	go func() {
		for {
			st, aerr := sm.AcceptStream(context.Background())
			if aerr != nil {
				return
			}
			go func() {
				reqHdr, derr := protocol.DecodeRequestHeaders(st.TakeHeadersRaw())
				if derr != nil {
					return
				}
				hp.HandleStream(st, reqHdr, "198.51.100.10", jar, nil, true)
			}()
		}
	}()

	runReq := func(method, target string, hdrs []protocol.HeaderField, muts []protocol.CookieEntry) *protocol.ResponseHeaders {
		t.Helper()
		reqTLV, err := protocol.EncodeRequestHeaders(&protocol.RequestHeaders{
			Kind:            protocol.StreamKindHTTP,
			FetchCtx:        protocol.FetchCtxSameOriginClient,
			Method:          method,
			Target:          target,
			Headers:         hdrs,
			CookieMutations: muts,
		})
		if err != nil {
			t.Fatal(err)
		}
		st, err := cm.OpenStream(reqTLV, false)
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close()
		rawHdr, err := st.ReadResponseHeaders(context.Background())
		if err != nil {
			t.Fatalf("ReadResponseHeaders(%s %s): %v", method, target, err)
		}
		respHdr, err := protocol.DecodeResponseHeaders(rawHdr)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.ReadAll(st)
		return respHdr
	}

	hasHttpOnlyGuard := func(deltas []protocol.CookieEntry, name string) bool {
		for _, d := range deltas {
			if d.Name == name && d.HttpOnly && d.Value == "" {
				return true
			}
		}
		return false
	}

	overwriteSid := []protocol.CookieEntry{
		{Op: protocol.CookieOpSet, Name: "sid", Value: "attacker", Path: "/"},
	}

	// 1. 400 Bad Request (missing request body for declared Content-Length) preserves rollbackDeltas.
	resp400 := runReq(http.MethodPost, "/missing-body", []protocol.HeaderField{
		{Name: "content-length", Value: "10"},
	}, overwriteSid)
	if resp400.Status != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", resp400.Status)
	}
	if !hasHttpOnlyGuard(resp400.CookieDeltas, "sid") {
		t.Fatalf("CA-05 regression: 400 error dropped HttpOnly rollback CookieDelta, got %+v", resp400.CookieDeltas)
	}

	// 2. 502 Bad Gateway after SaveResponseCookies (>1024 upstream headers) preserves both rollback and saved Set-Cookie.
	resp502Hdrs := runReq(http.MethodGet, "/too-many-hdrs", nil, overwriteSid)
	if resp502Hdrs.Status != http.StatusBadGateway {
		t.Fatalf("expected 502, got %d", resp502Hdrs.Status)
	}
	if !hasHttpOnlyGuard(resp502Hdrs.CookieDeltas, "sid") {
		t.Fatalf("CA-05 regression: 502 header-limit error dropped HttpOnly rollback CookieDelta, got %+v", resp502Hdrs.CookieDeltas)
	}
	sawSrvCookie := false
	for _, d := range resp502Hdrs.CookieDeltas {
		if d.Name == "srv_ok" && d.Value == "1" {
			sawSrvCookie = true
		}
	}
	if !sawSrvCookie {
		t.Fatalf("CA-05 regression: 502 header-limit error dropped upstream Set-Cookie delta, got %+v", resp502Hdrs.CookieDeltas)
	}

	// 3. 502 Bad Gateway (upstream unreachable) preserves rollbackDeltas.
	backend.Close()
	resp502Dial := runReq(http.MethodGet, "/unreachable", nil, overwriteSid)
	if resp502Dial.Status != http.StatusBadGateway {
		t.Fatalf("expected 502 on closed upstream, got %d", resp502Dial.Status)
	}
	if !hasHttpOnlyGuard(resp502Dial.CookieDeltas, "sid") {
		t.Fatalf("CA-05 regression: 502 dial-failure error dropped HttpOnly rollback CookieDelta, got %+v", resp502Dial.CookieDeltas)
	}
}

func TestHTTPProxy_F05_RootTargetBlocksCrossOriginDestinationWithZeroUpstreamDial(t *testing.T) {
	var upstreamHits atomic.Int32
	var lastDest atomic.Value
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits.Add(1)
		lastDest.Store(r.Header.Get("Destination"))
		w.WriteHeader(http.StatusNoContent)
	}))
	defer upstream.Close()

	pol, err := NewDestinationPolicy(upstream.URL, "")
	if err != nil {
		t.Fatal(err)
	}
	pol.SetVirtualOrigin("http://dufs-node.internal")
	hp, err := NewHTTPProxy(HTTPProxyOptions{Policy: pol})
	if err != nil {
		t.Fatal(err)
	}

	doCopy := func(fetchCtx uint8, destHdr string) (*protocol.ResponseHeaders, string) {
		t.Helper()
		cm, sm := newTestMuxPair(t)
		done := make(chan struct{})
		go func() {
			defer close(done)
			st, aerr := sm.AcceptStream(context.Background())
			if aerr != nil {
				return
			}
			rh, derr := protocol.DecodeRequestHeaders(st.TakeHeadersRaw())
			if derr != nil {
				return
			}
			hp.HandleStream(st, rh, "198.51.100.1", nil, nil, true)
		}()
		tlv, _ := protocol.EncodeRequestHeaders(&protocol.RequestHeaders{
			Kind:     protocol.StreamKindHTTP,
			FetchCtx: fetchCtx,
			Method:   "COPY",
			Target:   "/file.txt",
			Headers:  []protocol.HeaderField{{Name: "destination", Value: destHdr}},
		})
		st, err := cm.OpenStream(tlv, false)
		if err != nil {
			t.Fatal(err)
		}
		defer st.Close()
		rawHdr, err := st.ReadResponseHeaders(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		resp, _ := protocol.DecodeResponseHeaders(rawHdr)
		body, _ := io.ReadAll(st)
		<-done
		return resp, string(body)
	}

	// 1. Negative: cross-origin / SSRF / protocol-relative / cross-site virtualOrigin Destinations
	//    MUST fail closed with HTTP 403 and ZERO upstream dials!
	for _, tc := range []struct {
		fetchCtx uint8
		dest     string
	}{
		{protocol.FetchCtxSameOriginClient, "https://evil.example.org/pwn.txt"},
		{protocol.FetchCtxSameOriginClient, "http://169.254.169.254/latest/meta-data"},
		{protocol.FetchCtxSameOriginClient, "//evil.example.org/pwn.txt"},
		{0, "http://dufs-node.internal/cross-site.txt"},
	} {
		resp, body := doCopy(tc.fetchCtx, tc.dest)
		if resp.Status != http.StatusForbidden || !strings.Contains(body, "destination not allowed") {
			t.Fatalf("F-05 regression: fetchCtx=%d dest=%q expected 403, got status=%d body=%q", tc.fetchCtx, tc.dest, resp.Status, body)
		}
	}
	if got := upstreamHits.Load(); got != 0 {
		t.Fatalf("F-05 regression: blocked cross-origin Destinations dialed upstream %d times (want 0)", got)
	}

	// 2. Positive: same-origin virtualOrigin and exact TargetOrigin succeed (204) and rewrite virtualOrigin.
	respVirt, _ := doCopy(protocol.FetchCtxSameOriginClient, "http://dufs-node.internal/copied.txt")
	if respVirt.Status != http.StatusNoContent {
		t.Fatalf("valid virtualOrigin COPY expected 204, got %d", respVirt.Status)
	}
	if got, _ := lastDest.Load().(string); got != upstream.URL+"/copied.txt" {
		t.Fatalf("expected virtualOrigin rewritten to %q, got %q", upstream.URL+"/copied.txt", got)
	}
	respExact, _ := doCopy(protocol.FetchCtxSameOriginClient, upstream.URL+"/copied2.txt")
	if respExact.Status != http.StatusNoContent {
		t.Fatalf("valid exact-origin COPY expected 204, got %d", respExact.Status)
	}
	if got := upstreamHits.Load(); got != 2 {
		t.Fatalf("expected exactly 2 upstream hits for valid Destinations, got %d", got)
	}
}
