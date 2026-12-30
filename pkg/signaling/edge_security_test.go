package signaling

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/coder/websocket"
)

func boolPtr(v bool) *bool { return &v }

func TestNS05_NewSignalServerRejectsAnonymousWithForceRekey(t *testing.T) {
	// Contradictory: -allow-anonymous-agents + -allow-force-rekey=true MUST fail closed.
	if _, err := NewSignalServer(ServerOptions{
		Addr:                 "127.0.0.1:0",
		DevMode:              true,
		AllowAnonymousAgents: true,
		AllowForceRekey:      boolPtr(true),
		StaticFS:             testDistFS(),
	}); err == nil || !strings.Contains(err.Error(), "-allow-force-rekey") {
		t.Fatalf("NS-05 regression: expected anonymous + force-rekey=true to fail closed, got err=%v", err)
	}

	// Non-contradictory: explicit allow_force_rekey=false with anonymous agents is permitted.
	srvFalse, err := NewSignalServer(ServerOptions{
		Addr:                 "127.0.0.1:0",
		DevMode:              true,
		AllowAnonymousAgents: true,
		AllowForceRekey:      boolPtr(false),
		StaticFS:             testDistFS(),
	})
	if err != nil {
		t.Fatalf("expected anonymous + allow_force_rekey=false to succeed, got: %v", err)
	}
	if srvFalse.allowForceRekey {
		t.Fatal("expected allowForceRekey=false")
	}
	srvFalse.Shutdown()

	// Non-contradictory: unset AllowForceRekey (nil) with anonymous agents is permitted.
	srvNil, err := NewSignalServer(ServerOptions{
		Addr:                 "127.0.0.1:0",
		DevMode:              true,
		AllowAnonymousAgents: true,
		StaticFS:             testDistFS(),
	})
	if err != nil {
		t.Fatalf("expected anonymous + allow_force_rekey=nil to succeed, got: %v", err)
	}
	if srvNil.allowForceRekey {
		t.Fatal("expected allowForceRekey=false by default in anonymous mode")
	}
	srvNil.Shutdown()

	// Complementary TLS flag contradictions in NewSignalServer.
	if _, err := NewSignalServer(ServerOptions{
		Addr:         "127.0.0.1:0",
		DevMode:      true,
		SignalSecret: testStrongSecret,
		TLSCert:      "/nonexistent/cert.pem",
		StaticFS:     testDistFS(),
	}); err == nil || !strings.Contains(err.Error(), "-tls-cert and -tls-key") {
		t.Fatalf("expected single -tls-cert without -tls-key to fail closed, got: %v", err)
	}
	if _, err := NewSignalServer(ServerOptions{
		Addr:         "127.0.0.1:0",
		DevMode:      true,
		SignalSecret: testStrongSecret,
		TLSAuto:      true,
		TLSCert:      "/nonexistent/cert.pem",
		TLSKey:       "/nonexistent/key.pem",
		StaticFS:     testDistFS(),
	}); err == nil || !strings.Contains(err.Error(), "-tls-auto cannot be combined") {
		t.Fatalf("expected -tls-auto + -tls-cert/-tls-key to fail closed, got: %v", err)
	}
}

func TestNewHTTPServer_PlainTLSAutoAndCustomReloadingCert(t *testing.T) {
	// 1. Plain HTTP server (no TLS).
	plainSrv, err := NewSignalServer(ServerOptions{
		Addr:         "127.0.0.1:8888",
		DevMode:      true,
		SignalSecret: testStrongSecret,
		StaticFS:     testDistFS(),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer plainSrv.Shutdown()

	plainHTTP, err := plainSrv.NewHTTPServer()
	if err != nil {
		t.Fatalf("plain NewHTTPServer: %v", err)
	}
	if plainHTTP.TLSConfig != nil || plainHTTP.MaxHeaderBytes != maxHTTPHeaderBytes {
		t.Fatalf("unexpected plain http.Server config: tls=%v maxHeader=%d", plainHTTP.TLSConfig != nil, plainHTTP.MaxHeaderBytes)
	}

	// 2. TLSAuto with Tier 1 wildcard origins populates both portal and wildcard sandbox DNS SANs.
	autoWildcardSrv, err := NewSignalServer(ServerOptions{
		Addr:          "127.0.0.1:8443",
		PortalOrigin:  "https://portal.example.com",
		SandboxOrigin: "https://*.sandbox.example.net",
		TLSAuto:       true,
		SignalSecret:  testStrongSecret,
		StaticFS:      testDistFS(),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer autoWildcardSrv.Shutdown()

	autoWildcardHTTP, err := autoWildcardSrv.NewHTTPServer()
	if err != nil {
		t.Fatalf("TLSAuto wildcard NewHTTPServer: %v", err)
	}
	if autoWildcardHTTP.TLSConfig == nil || autoWildcardHTTP.TLSConfig.MinVersion != tls.VersionTLS12 || len(autoWildcardHTTP.TLSConfig.Certificates) != 1 {
		t.Fatalf("unexpected TLSAuto wildcard TLSConfig: %+v", autoWildcardHTTP.TLSConfig)
	}
	leaf, err := x509.ParseCertificate(autoWildcardHTTP.TLSConfig.Certificates[0].Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{"portal.example.com", "sbx-abc.sandbox.example.net"} {
		if err := leaf.VerifyHostname(host); err != nil {
			t.Fatalf("TLSAuto wildcard cert missing SAN for %q: %v", host, err)
		}
	}

	// 3. Custom TLSCert/TLSKey with Tier 1 wildcard and Tier 2 fixed sandbox host verification.
	dir := t.TempDir()
	now := time.Now()
	if err := os.MkdirAll(filepath.Join(dir, "wild"), 0o755); err != nil {
		t.Fatal(err)
	}
	wildCert, wildKey := writeTempCertWithParams(
		t,
		filepath.Join(dir, "wild"),
		"portal.example.com",
		[]string{"portal.example.com", "*.sandbox.example.net"},
		now.Add(-time.Hour),
		now.Add(time.Hour),
	)
	if err := os.MkdirAll(filepath.Join(dir, "fixed"), 0o755); err != nil {
		t.Fatal(err)
	}
	fixedCert, fixedKey := writeTempCertWithParams(
		t,
		filepath.Join(dir, "fixed"),
		"portal.example.com",
		[]string{"portal.example.com", "app.example.net"},
		now.Add(-time.Hour),
		now.Add(time.Hour),
	)

	customWildSrv, err := NewSignalServer(ServerOptions{
		Addr:          "127.0.0.1:8443",
		PortalOrigin:  "https://portal.example.com",
		SandboxOrigin: "https://*.sandbox.example.net",
		TLSCert:       wildCert,
		TLSKey:        wildKey,
		SignalSecret:  testStrongSecret,
		StaticFS:      testDistFS(),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer customWildSrv.Shutdown()
	customWildHTTP, err := customWildSrv.NewHTTPServer()
	if err != nil {
		t.Fatalf("custom wildcard NewHTTPServer: %v", err)
	}
	if customWildHTTP.TLSConfig == nil || customWildHTTP.TLSConfig.GetCertificate == nil {
		t.Fatal("expected ReloadingCertProvider GetCertificate hook")
	}

	// Fixed sandbox cert passes fixed mode, but MUST fail closed if used for wildcard sandbox mode.
	customFixedSrv, err := NewSignalServer(ServerOptions{
		Addr:          "127.0.0.1:8443",
		PortalOrigin:  "https://portal.example.com",
		SandboxOrigin: "https://app.example.net",
		TLSCert:       fixedCert,
		TLSKey:        fixedKey,
		SignalSecret:  testStrongSecret,
		StaticFS:      testDistFS(),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer customFixedSrv.Shutdown()
	if _, err := customFixedSrv.NewHTTPServer(); err != nil {
		t.Fatalf("custom fixed NewHTTPServer: %v", err)
	}

	mismatchSrv, err := NewSignalServer(ServerOptions{
		Addr:          "127.0.0.1:8443",
		PortalOrigin:  "https://portal.example.com",
		SandboxOrigin: "https://*.sandbox.example.net",
		TLSCert:       fixedCert,
		TLSKey:        fixedKey,
		SignalSecret:  testStrongSecret,
		StaticFS:      testDistFS(),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer mismatchSrv.Shutdown()
	if _, err := mismatchSrv.NewHTTPServer(); err == nil {
		t.Fatal("expected SAN mismatch for sbx-probe.sandbox.example.net to fail closed")
	}
}

func TestRunHealthCheck_SuccessAndFailClosedPaths(t *testing.T) {
	srv, err := NewSignalServer(ServerOptions{
		Addr:         "127.0.0.1:0",
		DevMode:      true,
		SignalSecret: testStrongSecret,
		StaticFS:     testDistFS(),
		Version:      "v5.1.0-test",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Shutdown()

	// 1. Local HTTP health check via listener addr + custom URL.
	httpTS := httptest.NewServer(srv.Handler())
	defer httpTS.Close()
	if err := RunHealthCheck(httpTS.Listener.Addr().String(), false, ""); err != nil {
		t.Fatalf("RunHealthCheck local HTTP failed: %v", err)
	}
	if err := RunHealthCheck("127.0.0.1:1", false, httpTS.URL+"/healthz"); err != nil {
		t.Fatalf("RunHealthCheck custom URL failed: %v", err)
	}

	// 2. Local HTTPS health check against loopback self-signed TLS server.
	httpsTS := httptest.NewTLSServer(srv.Handler())
	defer httpsTS.Close()
	if err := RunHealthCheck(httpsTS.Listener.Addr().String(), true, ""); err != nil {
		t.Fatalf("RunHealthCheck local HTTPS failed: %v", err)
	}

	// 3. ServeHealthz HEAD (200 empty body) and POST (405 + Allow).
	headReq := httptest.NewRequest(http.MethodHead, "http://127.0.0.1/healthz", nil)
	headRec := httptest.NewRecorder()
	srv.ServeHealthz(headRec, headReq)
	if headRec.Code != http.StatusOK || headRec.Body.Len() != 0 {
		t.Fatalf("HEAD /healthz got status=%d body=%q", headRec.Code, headRec.Body.String())
	}
	postReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/healthz", nil)
	postRec := httptest.NewRecorder()
	srv.ServeHealthz(postRec, postReq)
	if postRec.Code != http.StatusMethodNotAllowed || postRec.Header().Get("Allow") != "GET, HEAD" {
		t.Fatalf("POST /healthz got status=%d Allow=%q", postRec.Code, postRec.Header().Get("Allow"))
	}

	// 4. Negative paths: non-200, redirect (must not follow), bad JSON, non-ok status, bad URL.
	negCases := []struct {
		name    string
		handler http.HandlerFunc
		wantSub string
	}{
		{
			name: "http_503",
			handler: func(w http.ResponseWriter, r *http.Request) {
				http.Error(w, "unavailable", http.StatusServiceUnavailable)
			},
			wantSub: "HTTP 503",
		},
		{
			name: "redirect_302_not_followed",
			handler: func(w http.ResponseWriter, r *http.Request) {
				http.Redirect(w, r, "/other", http.StatusFound)
			},
			wantSub: "HTTP 302",
		},
		{
			name: "invalid_json_body",
			handler: func(w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write([]byte("not-json"))
			},
			wantSub: "unexpected health check payload",
		},
		{
			name: "non_ok_status_field",
			handler: func(w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write([]byte(`{"status":"degraded"}`))
			},
			wantSub: "unexpected health check payload",
		},
	}
	for _, tc := range negCases {
		t.Run(tc.name, func(t *testing.T) {
			ts := httptest.NewServer(tc.handler)
			defer ts.Close()
			err := RunHealthCheck("", false, ts.URL)
			if err == nil || !strings.Contains(err.Error(), tc.wantSub) {
				t.Fatalf("expected error containing %q, got: %v", tc.wantSub, err)
			}
		})
	}
	if err := RunHealthCheck("", false, "://bad-url"); err == nil {
		t.Fatal("expected invalid custom URL to fail")
	}
}

func writeCompleteStaticBundle(t *testing.T, dir string, manifestJSON string, extraFiles map[string]string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(dir, "__p2p_gw__", "assets"), 0o755); err != nil {
		t.Fatal(err)
	}
	baseFiles := map[string]string{
		"index.html":                            "<!doctype html><html><head><title>P</title></head><body></body></html>",
		"favicon.svg":                           "<svg xmlns='http://www.w3.org/2000/svg'/>",
		"__p2p_gw__/portal.js":                  "// portal",
		"__p2p_gw__/portal.css":                 "body{}",
		"__p2p_gw__/bridge.html":                "<!doctype html><html><head></head><body></body></html>",
		"__p2p_gw__/sw.js":                      "// sw",
		"__p2p_gw__/assets/bridge.js":           "// bridge",
		"__p2p_gw__/assets/patch.js":            "// patch",
		"__p2p_gw__/assets/worker_esm_patch.js": "// worker",
	}
	for rel, content := range baseFiles {
		if err := os.WriteFile(filepath.Join(dir, filepath.FromSlash(rel)), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if manifestJSON != "" {
		if err := os.WriteFile(filepath.Join(dir, "__p2p_gw__", "manifest.json"), []byte(manifestJSON), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for rel, content := range extraFiles {
		full := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestAssets_LoadManifestOverridesAndEdgeResponses(t *testing.T) {
	dir := t.TempDir()

	// 1. StaticDir pointing to a regular file fails closed.
	regularFile := filepath.Join(dir, "not-a-dir")
	if err := os.WriteFile(regularFile, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewSignalServer(ServerOptions{
		Addr:         "127.0.0.1:0",
		DevMode:      true,
		SignalSecret: testStrongSecret,
		StaticDir:    regularFile,
	}); err == nil || !strings.Contains(err.Error(), "not a directory") {
		t.Fatalf("expected non-dir StaticDir to fail closed, got: %v", err)
	}

	// 2. Corrupt JSON and invalid manifest paths fail closed across every manifest field.
	badManifests := []string{
		`{not-json`,
		`{"portal_js":"/__p2p_gw__/../evil.js"}`,
		`{"portal_css":"/outside.css"}`,
		`{"bridge_js":"/__p2p_gw__/not-assets.js"}`,
		`{"patch_js":"/__p2p_gw__/assets/sub/dir.js"}`,
		`{"worker_esm_patch_js":"/__p2p_gw__/wrong.js"}`,
		`{"sw_js":"/sw.js"}`,
	}
	for i, badJSON := range badManifests {
		subDir := filepath.Join(dir, "bad-manifest", string(rune('a'+i)))
		writeCompleteStaticBundle(t, subDir, badJSON, nil)
		if _, err := NewSignalServer(ServerOptions{
			Addr:         "127.0.0.1:0",
			DevMode:      true,
			SignalSecret: testStrongSecret,
			StaticDir:    subDir,
		}); err == nil {
			t.Fatalf("expected bad manifest %s to fail closed", badJSON)
		}
	}

	// 3. Valid content-hashed manifest override + fixed sandbox host + ETag 304 + HEAD + COI + favicon.
	hashedDir := filepath.Join(dir, "hashed")
	manifest := `{
		"portal_js":"/__p2p_gw__/portal.deadbeef01.js",
		"portal_css":"/__p2p_gw__/portal.deadbeef02.css",
		"bridge_js":"/__p2p_gw__/assets/bridge.deadbeef03.js",
		"patch_js":"/__p2p_gw__/assets/patch.deadbeef04.js",
		"worker_esm_patch_js":"/__p2p_gw__/assets/worker_esm_patch.deadbeef05.js",
		"sw_js":"/__p2p_gw__/sw.js"
	}`
	writeCompleteStaticBundle(t, hashedDir, manifest, map[string]string{
		"__p2p_gw__/portal.deadbeef01.js":                  "// hashed portal",
		"__p2p_gw__/portal.deadbeef02.css":                 "body{color:red}",
		"__p2p_gw__/assets/bridge.deadbeef03.js":           "// hashed bridge",
		"__p2p_gw__/assets/patch.deadbeef04.js":            "// hashed patch",
		"__p2p_gw__/assets/worker_esm_patch.deadbeef05.js": "// hashed worker",
	})
	srv, err := NewSignalServer(ServerOptions{
		Addr:          "127.0.0.1:8443",
		PortalOrigin:  "https://portal.example.com",
		SandboxOrigin: "https://app.example.net",
		SignalSecret:  testStrongSecret,
		StaticDir:     hashedDir,
	})
	if err != nil {
		t.Fatalf("hashed manifest server failed: %v", err)
	}
	defer srv.Shutdown()

	// Portal index with ?coi=1 carries COEP and fixed sandboxHost JSON config.
	req := httptest.NewRequest(http.MethodGet, "https://portal.example.com/?coi=1", nil)
	req.Host = "portal.example.com"
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Header().Get("Cross-Origin-Embedder-Policy") != "require-corp" {
		t.Fatalf("portal ?coi=1 status=%d coep=%q", rec.Code, rec.Header().Get("Cross-Origin-Embedder-Policy"))
	}
	if !strings.Contains(rec.Body.String(), "sandboxHost") || !strings.Contains(rec.Body.String(), "app.example.net") {
		t.Fatalf("expected fixed sandboxHost in portal meta config, got: %s", rec.Body.String())
	}

	// Hashed portal.js returns immutable Cache-Control, strong ETag, 304 on weak/exact/wildcard If-None-Match, and HEAD 200 empty body.
	jsReq := httptest.NewRequest(http.MethodGet, "https://portal.example.com/__p2p_gw__/portal.deadbeef01.js", nil)
	jsReq.Host = "portal.example.com"
	jsRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(jsRec, jsReq)
	etag := jsRec.Header().Get("ETag")
	if jsRec.Code != http.StatusOK || !strings.Contains(jsRec.Header().Get("Cache-Control"), "immutable") || etag == "" {
		t.Fatalf("hashed portal.js status=%d cc=%q etag=%q", jsRec.Code, jsRec.Header().Get("Cache-Control"), etag)
	}
	for _, inm := range []string{etag, "W/" + etag, "*"} {
		cReq := httptest.NewRequest(http.MethodGet, "https://portal.example.com/__p2p_gw__/portal.deadbeef01.js", nil)
		cReq.Host = "portal.example.com"
		cReq.Header.Set("If-None-Match", inm)
		cRec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(cRec, cReq)
		if cRec.Code != http.StatusNotModified {
			t.Fatalf("If-None-Match %q expected 304, got %d", inm, cRec.Code)
		}
	}
	headJS := httptest.NewRequest(http.MethodHead, "https://portal.example.com/__p2p_gw__/portal.deadbeef01.js", nil)
	headJS.Host = "portal.example.com"
	headJSRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(headJSRec, headJS)
	if headJSRec.Code != http.StatusOK || headJSRec.Body.Len() != 0 {
		t.Fatalf("HEAD portal.js status=%d len=%d", headJSRec.Code, headJSRec.Body.Len())
	}

	// Portal favicon.svg & sandbox bridge.html?coi=1.
	favReq := httptest.NewRequest(http.MethodGet, "https://portal.example.com/favicon.svg", nil)
	favReq.Host = "portal.example.com"
	favRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(favRec, favReq)
	if favRec.Code != http.StatusOK || favRec.Header().Get("X-Frame-Options") != "DENY" {
		t.Fatalf("favicon.svg status=%d xfo=%q", favRec.Code, favRec.Header().Get("X-Frame-Options"))
	}
	brReq := httptest.NewRequest(http.MethodGet, "https://app.example.net/__p2p_gw__/bridge.html?coi=1", nil)
	brReq.Host = "app.example.net"
	brRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(brRec, brReq)
	if brRec.Code != http.StatusOK || brRec.Header().Get("Cross-Origin-Embedder-Policy") != "require-corp" || brRec.Header().Get("Cross-Origin-Resource-Policy") != "cross-origin" {
		t.Fatalf("bridge ?coi=1 status=%d coep=%q corp=%q", brRec.Code, brRec.Header().Get("Cross-Origin-Embedder-Policy"), brRec.Header().Get("Cross-Origin-Resource-Policy"))
	}

	// 4. Empty embedded StaticFS logs warning without failing startup and serves 404 for missing assets.
	emptySrv, err := NewSignalServer(ServerOptions{
		Addr:         "127.0.0.1:0",
		DevMode:      true,
		SignalSecret: testStrongSecret,
		StaticFS:     fstest.MapFS{},
	})
	if err != nil {
		t.Fatalf("empty StaticFS should not error: %v", err)
	}
	defer emptySrv.Shutdown()
	for _, tc := range []struct {
		host string
		path string
		sw   bool
	}{
		{"localhost:8888", "/", false},
		{"sbx-a.localhost:8888", "/__p2p_gw__/bridge.html", false},
		{"sbx-a.localhost:8888", "/__p2p_gw__/sw.js", true},
	} {
		r := httptest.NewRequest(http.MethodGet, "http://"+tc.host+tc.path, nil)
		r.Host = tc.host
		if tc.sw {
			r.Header.Set("Service-Worker", "script")
		}
		w := httptest.NewRecorder()
		emptySrv.Handler().ServeHTTP(w, r)
		if w.Code != http.StatusNotFound {
			t.Fatalf("empty StaticFS %s%s expected 404, got %d", tc.host, tc.path, w.Code)
		}
	}

	// 5. injectHeadMeta fallback when <head> is absent + indexASCIILower edge cases.
	if got := injectHeadMeta("<body>hi</body>", `<meta name="x">`); !strings.HasPrefix(got, `<meta name="x">`) {
		t.Fatalf("injectHeadMeta without <head> = %q", got)
	}
	if idx := indexASCIILower("<HEAD></HEAD>", "<head>"); idx != 0 {
		t.Fatalf("indexASCIILower uppercase = %d, want 0", idx)
	}
	if idx := indexASCIILower("ab", ""); idx != -1 {
		t.Fatalf("indexASCIILower empty needle = %d, want -1", idx)
	}
	if idx := indexASCIILower("ab", "abcd"); idx != -1 {
		t.Fatalf("indexASCIILower long needle = %d, want -1", idx)
	}
}

func TestBroker_ReadOnlyBoundKeysAndGetClientForNode(t *testing.T) {
	dir := t.TempDir()

	// validateBoundKeysPathReadOnly direct checks.
	if err := validateBoundKeysPathReadOnly(dir + "/"); err == nil {
		t.Fatal("expected trailing slash path to fail closed")
	}
	if err := validateBoundKeysPathReadOnly(dir); err == nil {
		t.Fatal("expected existing directory path to fail closed")
	}
	blockingFile := filepath.Join(dir, "blocker")
	if err := os.WriteFile(blockingFile, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := validateBoundKeysPathReadOnly(filepath.Join(blockingFile, "nested", "bk.json")); err == nil {
		t.Fatal("expected non-directory ancestor to fail closed")
	}
	absentPath := filepath.Join(dir, "never", "created", "bk.json")
	if err := validateBoundKeysPathReadOnly(absentPath); err != nil {
		t.Fatalf("expected nonexistent nested path under valid dir to pass read-only check, got: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "never")); !os.IsNotExist(err) {
		t.Fatal("read-only check must never create parent directories")
	}

	// ReadOnly NewSignalServer with existing valid bound keys file.
	existingBK := filepath.Join(dir, "valid-bk.json")
	if err := os.WriteFile(existingBK, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	roSrv, err := NewSignalServer(ServerOptions{
		Addr:          "127.0.0.1:0",
		DevMode:       true,
		SignalSecret:  testStrongSecret,
		BoundKeysFile: existingBK,
		ReadOnly:      true,
		StaticFS:      testDistFS(),
	})
	if err != nil {
		t.Fatalf("ReadOnly NewSignalServer failed: %v", err)
	}
	roSrv.Shutdown()

	// GetClientForNode enforces strict node scoping (no cross-node hijacking).
	b := NewSignalBroker()
	defer b.CloseAll()
	cl := &Session{ID: "sess-1", Role: RoleClient, NodeID: "node-a", ClientIP: "192.0.2.10"}
	if _, _, _, err := b.JoinClient(cl); err != nil {
		t.Fatal(err)
	}
	if got := b.GetClientForNode("node-a", "sess-1"); got != cl {
		t.Fatalf("GetClientForNode(node-a, sess-1) = %v, want %v", got, cl)
	}
	if got := b.GetClientForNode("node-b", "sess-1"); got != nil {
		t.Fatalf("cross-node GetClientForNode must return nil, got %v", got)
	}
	if got := b.GetClientForNode("node-a", "unknown"); got != nil {
		t.Fatalf("unknown session GetClientForNode must return nil, got %v", got)
	}
}

func TestTLS_ValidationAndReloadEdgeCases(t *testing.T) {
	// validateLeafCertificate error paths.
	if _, err := validateLeafCertificate(nil, nil, time.Now()); err == nil {
		t.Fatal("expected nil cert to fail")
	}
	if _, err := validateLeafCertificate(&tls.Certificate{}, nil, time.Now()); err == nil {
		t.Fatal("expected empty cert chain to fail")
	}
	if _, err := validateLeafCertificate(&tls.Certificate{Certificate: [][]byte{[]byte("bad-der")}}, nil, time.Now()); err == nil {
		t.Fatal("expected corrupt DER to fail")
	}

	// GetCertificate: unchanged file refreshes lastCheck; missing file keeps active cert.
	dir := t.TempDir()
	certPath, keyPath := writeTempSelfSignedCert(t, dir, "stable.example.com")
	prov, err := NewReloadingCertProvider(certPath, keyPath, " ", "stable.example.com")
	if err != nil {
		t.Fatalf("NewReloadingCertProvider: %v", err)
	}

	// Unchanged file after staleness window keeps active cert and refreshes lastCheck.
	prov.mu.Lock()
	prov.lastCheck = time.Time{}
	prov.mu.Unlock()
	c1, err := prov.GetCertificate(nil)
	if err != nil || c1 == nil || c1.Leaf.Subject.CommonName != "stable.example.com" {
		t.Fatalf("unchanged GetCertificate failed: cert=%v err=%v", c1, err)
	}

	// Missing cert file on stat error preserves active cert instead of dropping TLS traffic.
	if err := os.Remove(certPath); err != nil {
		t.Fatal(err)
	}
	prov.mu.Lock()
	prov.lastCheck = time.Time{}
	prov.mu.Unlock()
	c2, err := prov.GetCertificate(nil)
	if err != nil || c2 != c1 {
		t.Fatalf("missing file GetCertificate should keep active cert, got cert=%v err=%v", c2, err)
	}
}

func TestDTO_SessionDescriptorValidationAndLenPrefix(t *testing.T) {
	validOffer := func() *SessionDescriptor { return sampleOfferDescriptor() }
	validAnswer := func() *SessionDescriptor { return sampleAnswerDescriptor() }

	cases := []struct {
		name    string
		isOffer bool
		mutate  func() *SessionDescriptor
	}{
		{"nil_desc", true, func() *SessionDescriptor { return nil }},
		{"bad_fp", true, func() *SessionDescriptor { d := validOffer(); d.FP = "not-hex"; return d }},
		{"bad_ufrag", true, func() *SessionDescriptor { d := validOffer(); d.IceUfrag = "x"; return d }},
		{"bad_pwd", true, func() *SessionDescriptor { d := validOffer(); d.IcePwd = "short"; return d }},
		{"bad_offer_setup", true, func() *SessionDescriptor { d := validOffer(); d.Setup = "holdconn"; return d }},
		{"bad_answer_setup_actpass", false, func() *SessionDescriptor { d := validAnswer(); d.Setup = "actpass"; return d }},
		{"bad_mid", true, func() *SessionDescriptor { d := validOffer(); d.Mid = "bad mid!"; return d }},
		{"bad_sctp_port_zero", true, func() *SessionDescriptor { d := validOffer(); d.SCTPPort = 0; return d }},
		{"bad_sctp_port_high", true, func() *SessionDescriptor { d := validOffer(); d.SCTPPort = 70000; return d }},
		{"bad_max_msg_low", true, func() *SessionDescriptor { d := validOffer(); d.MaxMsgSize = 512; return d }},
		{"bad_max_msg_high", true, func() *SessionDescriptor { d := validOffer(); d.MaxMsgSize = 1<<30 + 1; return d }},
		{"bad_sdp_ver_low", true, func() *SessionDescriptor { d := validOffer(); d.SDPVer = 1; return d }},
		{"bad_sdp_ver_high", true, func() *SessionDescriptor { d := validOffer(); d.SDPVer = (1 << 50) + 1; return d }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.mutate().Validate(tc.isOffer); err == nil {
				t.Fatalf("expected %s to fail Validate(isOffer=%v)", tc.name, tc.isOffer)
			}
		})
	}

	// Length-prefixed transcript rejects fields > 65535 bytes Fail-Closed.
	huge := strings.Repeat("a", 65536)
	if _, err := AppendLenPrefixed(nil, huge); !errors.Is(err, ErrTranscriptFieldTooLong) {
		t.Fatalf("expected ErrTranscriptFieldTooLong, got: %v", err)
	}
	if payload := RegisterSignPayload("node", huge); payload != nil {
		t.Fatalf("expected RegisterSignPayload overflow to return nil, got len=%d", len(payload))
	}
}

func readJSONFrame(t *testing.T, ctx context.Context, conn *websocket.Conn) map[string]any {
	t.Helper()
	_, raw, err := conn.Read(ctx)
	if err != nil {
		t.Fatalf("ws read failed: %v", err)
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("unmarshal frame %q: %v", string(raw), err)
	}
	return out
}

func TestWS_AgentAndClientErrorAndRelayPaths(t *testing.T) {
	srv, err := NewSignalServer(ServerOptions{
		Addr:          "127.0.0.1:0",
		DevMode:       true,
		SignalSecret:  testStrongSecret,
		StaticFS:      testDistFS(),
		MaxIPMessages: 1000,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Shutdown()

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	wsBase := "ws" + strings.TrimPrefix(ts.URL, "http")

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	authHdr := http.Header{"Authorization": []string{"Bearer " + testStrongSecret}}

	// 1. Agent invalid register frame -> INVALID_REGISTER.
	badRegConn, _, err := websocket.Dial(ctx, wsBase+"/ws/agent/edge-node", &websocket.DialOptions{HTTPHeader: authHdr})
	if err != nil {
		t.Fatal(err)
	}
	_ = readJSONFrame(t, ctx, badRegConn) // challenge
	_ = badRegConn.Write(ctx, websocket.MessageText, []byte(`{"type":"ping"}`))
	errF := readJSONFrame(t, ctx, badRegConn)
	if errF["code"] != "INVALID_REGISTER" {
		t.Fatalf("expected INVALID_REGISTER, got %v", errF)
	}
	_ = badRegConn.CloseNow()

	// 2. Agent bad Ed25519 signature -> INVALID_SIGNATURE.
	badSigConn, _, err := websocket.Dial(ctx, wsBase+"/ws/agent/edge-node", &websocket.DialOptions{HTTPHeader: authHdr})
	if err != nil {
		t.Fatal(err)
	}
	_ = readJSONFrame(t, ctx, badSigConn) // challenge
	pubBad, _, _ := ed25519.GenerateKey(rand.Reader)
	badSigPayload, _ := json.Marshal(map[string]any{
		"type": TypeRegister,
		"pk":   base64.RawURLEncoding.EncodeToString(pubBad),
		"sig":  base64.RawURLEncoding.EncodeToString(make([]byte, ed25519.SignatureSize)),
	})
	_ = badSigConn.Write(ctx, websocket.MessageText, badSigPayload)
	errF = readJSONFrame(t, ctx, badSigConn)
	if errF["code"] != "INVALID_SIGNATURE" {
		t.Fatalf("expected INVALID_SIGNATURE, got %v", errF)
	}
	_ = badSigConn.CloseNow()

	// 3. Connect visitor client while agent is offline to test offline offer rollback & pre-offer candidate.
	clConn, _, err := websocket.Dial(ctx, wsBase+"/ws/client/edge-node", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer clConn.CloseNow()
	joined := readJSONFrame(t, ctx, clConn)
	clientSessionID, _ := joined["session_id"].(string)
	if joined["type"] != TypeJoined || clientSessionID == "" {
		t.Fatalf("unexpected joined frame: %v", joined)
	}

	// Client ping -> pong, unsupported type -> UNSUPPORTED_TYPE, invalid offer -> INVALID_OFFER, offline offer -> PEER_OFFLINE.
	_ = clConn.Write(ctx, websocket.MessageText, []byte(`{"type":"ping"}`))
	if f := readJSONFrame(t, ctx, clConn); f["type"] != TypePong {
		t.Fatalf("expected client pong, got %v", f)
	}
	_ = clConn.Write(ctx, websocket.MessageText, []byte(`{"type":"bogus"}`))
	if f := readJSONFrame(t, ctx, clConn); f["code"] != "UNSUPPORTED_TYPE" {
		t.Fatalf("expected client UNSUPPORTED_TYPE, got %v", f)
	}
	_ = clConn.Write(ctx, websocket.MessageText, []byte(`{"type":"offer","nonce":"short"}`))
	if f := readJSONFrame(t, ctx, clConn); f["code"] != "INVALID_OFFER" {
		t.Fatalf("expected INVALID_OFFER, got %v", f)
	}
	validOfferBytes, _ := json.Marshal(map[string]any{
		"type":  TypeOffer,
		"desc":  sampleOfferDescriptor(),
		"nonce": "nonce-0123456789abcdef",
	})
	_ = clConn.Write(ctx, websocket.MessageText, validOfferBytes)
	if f := readJSONFrame(t, ctx, clConn); f["code"] != "PEER_OFFLINE" {
		t.Fatalf("expected PEER_OFFLINE, got %v", f)
	}
	// Candidate before successful offer MUST be rejected as PRE_OFFER_CANDIDATE; invalid mline -> CANDIDATE_TOO_LARGE.
	_ = clConn.Write(ctx, websocket.MessageText, []byte(`{"type":"candidate","candidate":"cand","sdp_mid":"0","sdp_mline_index":-1}`))
	if f := readJSONFrame(t, ctx, clConn); f["code"] != "CANDIDATE_TOO_LARGE" {
		t.Fatalf("expected CANDIDATE_TOO_LARGE for negative mline, got %v", f)
	}
	_ = clConn.Write(ctx, websocket.MessageText, []byte(`{"type":"candidate","candidate":"cand","sdp_mid":"0","sdp_mline_index":0}`))
	if f := readJSONFrame(t, ctx, clConn); f["code"] != "PRE_OFFER_CANDIDATE" {
		t.Fatalf("expected PRE_OFFER_CANDIDATE, got %v", f)
	}

	// 4. Register legitimate agent -> client receives PeerStatus online.
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	agConn := registerTestAgent(t, wsBase+"/ws/agent/edge-node", testStrongSecret, pub, priv, "edge-node", true)
	defer agConn.CloseNow()
	if f := readJSONFrame(t, ctx, clConn); f["type"] != TypePeerStatus || f["online"] != true {
		t.Fatalf("expected peer_status online, got %v", f)
	}

	// 5. Client sends valid offer + candidate -> Agent receives both.
	_ = clConn.Write(ctx, websocket.MessageText, validOfferBytes)
	if f := readJSONFrame(t, ctx, agConn); f["type"] != TypeOffer || f["session_id"] != clientSessionID {
		t.Fatalf("expected relayed offer to agent, got %v", f)
	}
	_ = clConn.Write(ctx, websocket.MessageText, []byte(`{"type":"candidate","candidate":"a=cand:1","sdp_mid":"0","sdp_mline_index":0}`))
	if f := readJSONFrame(t, ctx, agConn); f["type"] != TypeCandidate || f["candidate"] != "a=cand:1" {
		t.Fatalf("expected relayed candidate to agent, got %v", f)
	}

	// 6. Agent ping, unsupported, invalid answer, PK mismatch, valid answer, candidate, truncated error.
	_ = agConn.Write(ctx, websocket.MessageText, []byte(`{"type":"ping"}`))
	if f := readJSONFrame(t, ctx, agConn); f["type"] != TypePong {
		t.Fatalf("expected agent pong, got %v", f)
	}
	_ = agConn.Write(ctx, websocket.MessageText, []byte(`{"type":"bogus"}`))
	if f := readJSONFrame(t, ctx, agConn); f["code"] != "UNSUPPORTED_TYPE" {
		t.Fatalf("expected agent UNSUPPORTED_TYPE, got %v", f)
	}
	_ = agConn.Write(ctx, websocket.MessageText, []byte(`{"type":"answer","session_id":"`+clientSessionID+`"}`))
	if f := readJSONFrame(t, ctx, agConn); f["code"] != "INVALID_ANSWER" {
		t.Fatalf("expected INVALID_ANSWER, got %v", f)
	}
	wrongPKAns, _ := json.Marshal(map[string]any{
		"type":       TypeAnswer,
		"session_id": clientSessionID,
		"desc":       sampleAnswerDescriptor(),
		"pk":         base64.RawURLEncoding.EncodeToString(pubBad),
		"sig":        "sig-placeholder",
	})
	_ = agConn.Write(ctx, websocket.MessageText, wrongPKAns)
	if f := readJSONFrame(t, ctx, agConn); f["code"] != "PK_MISMATCH" {
		t.Fatalf("expected PK_MISMATCH, got %v", f)
	}

	goodAns, _ := json.Marshal(map[string]any{
		"type":       TypeAnswer,
		"session_id": clientSessionID,
		"desc":       sampleAnswerDescriptor(),
		"pk":         base64.RawURLEncoding.EncodeToString(pub),
		"sig":        "sig-placeholder",
	})
	_ = agConn.Write(ctx, websocket.MessageText, goodAns)
	if f := readJSONFrame(t, ctx, clConn); f["type"] != TypeAnswer || f["session_id"] != clientSessionID {
		t.Fatalf("expected relayed answer to client, got %v", f)
	}

	// Agent candidate (invalid ignored, valid relayed) + error truncation with multi-byte UTF-8.
	_ = agConn.Write(ctx, websocket.MessageText, []byte(`{"type":"candidate","session_id":"`+clientSessionID+`","candidate":"bad","sdp_mline_index":-1}`))
	_ = agConn.Write(ctx, websocket.MessageText, []byte(`{"type":"candidate","session_id":"`+clientSessionID+`","candidate":"ag-cand","sdp_mid":"0","sdp_mline_index":0}`))
	if f := readJSONFrame(t, ctx, clConn); f["type"] != TypeCandidate || f["candidate"] != "ag-cand" {
		t.Fatalf("expected relayed agent candidate, got %v", f)
	}
	longErrFrame, _ := json.Marshal(map[string]any{
		"type":       TypeError,
		"session_id": clientSessionID,
		"code":       strings.Repeat("E", maxErrorCodeLen+20),
		"error":      strings.Repeat("中", maxErrorMsgLen),
	})
	_ = agConn.Write(ctx, websocket.MessageText, longErrFrame)
	relErr := readJSONFrame(t, ctx, clConn)
	codeStr, _ := relErr["code"].(string)
	errStr, _ := relErr["error"].(string)
	if relErr["type"] != TypeError || len(codeStr) > maxErrorCodeLen || len(errStr) > maxErrorMsgLen {
		t.Fatalf("expected truncated relayed error, got codeLen=%d errLen=%d", len(codeStr), len(errStr))
	}

	// 7. Client offer rate limit: 1 offline offer + 1 online offer already consumed 2/6 slots in the 60s window;
	// 4 more valid offers saturate MaxOffersPerWindow=6, and the 7th receives OFFER_RATE_LIMITED.
	for i := 0; i < MaxOffersPerWindow-2; i++ {
		_ = clConn.Write(ctx, websocket.MessageText, validOfferBytes)
		_ = readJSONFrame(t, ctx, agConn)
	}
	_ = clConn.Write(ctx, websocket.MessageText, validOfferBytes)
	if f := readJSONFrame(t, ctx, clConn); f["code"] != "OFFER_RATE_LIMITED" {
		t.Fatalf("expected OFFER_RATE_LIMITED on 7th offer, got %v", f)
	}

	// 8. Malformed JSON on both client and agent yields INVALID_JSON and closes socket.
	_ = clConn.Write(ctx, websocket.MessageText, []byte("{bad-json"))
	if f := readJSONFrame(t, ctx, clConn); f["code"] != "INVALID_JSON" {
		t.Fatalf("expected client INVALID_JSON, got %v", f)
	}
	_ = agConn.Write(ctx, websocket.MessageText, []byte("{bad-json"))
	if f := readJSONFrame(t, ctx, agConn); f["code"] != "INVALID_JSON" {
		t.Fatalf("expected agent INVALID_JSON, got %v", f)
	}

	// 9. After Shutdown(), new WS upgrades fail closed with 503 Service Unavailable.
	srv.Shutdown()
	for _, path := range []string{"/ws/client/edge-node", "/ws/agent/edge-node"} {
		_, resp, err := websocket.Dial(ctx, wsBase+path, &websocket.DialOptions{HTTPHeader: authHdr})
		if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
		if err == nil || resp == nil || resp.StatusCode != http.StatusServiceUnavailable {
			t.Fatalf("expected 503 on %s after Shutdown, got resp=%v err=%v", path, resp, err)
		}
	}
}

func TestServer_PrintStartupSummaryModes(t *testing.T) {
	origLogger := slog.Default()
	defer slog.SetDefault(origLogger)

	var buf bytes.Buffer
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelInfo})))

	cases := []ServerOptions{
		{
			Addr:                 "0.0.0.0:8443",
			PortalOrigin:         "https://portal.example.com",
			SandboxOrigin:        "https://app.example.net",
			AllowAnonymousAgents: true,
			AllowAllOrigins:      true,
			ClientIPHeader:       "CF-Connecting-IP",
			StaticFS:             testDistFS(),
		},
		{
			Addr:                 "127.0.0.1:8443",
			PortalOrigin:         "https://portal.example.com",
			SandboxOrigin:        "https://*.sbx.example.com",
			AllowSameSiteSandbox: true,
			SignalSecret:         testStrongSecret,
			NodeSecrets:          map[string]string{"nas": "per-node-secret-0123456789"},
			StaticFS:             testDistFS(),
		},
		{
			Addr:          "127.0.0.1:8443",
			PortalOrigin:  "https://portal.example.com",
			SandboxOrigin: "https://*.sandbox.example.net",
			NodeSecrets:   map[string]string{"nas": "per-node-secret-0123456789"},
			StaticFS:      testDistFS(),
		},
	}
	for _, opts := range cases {
		srv, err := NewSignalServer(opts)
		if err != nil {
			t.Fatalf("NewSignalServer(%+v): %v", opts, err)
		}
		srv.PrintStartupSummary()
		srv.Shutdown()
	}

	out := buf.String()
	for _, want := range []string{
		"tier2-restricted-fixed-sandbox",
		"tier2-same-site-wildcard",
		"tier1-cross-site-wildcard",
		"-allow-anonymous-agents is enabled on non-loopback address",
		"-allow-all-origins is enabled on non-loopback address",
		"Cf-Connecting-Ip",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("PrintStartupSummary output missing %q:\n%s", want, out)
		}
	}

	// Ensure io import is exercised via ServeHealthz body verification on an arbitrary server.
	r := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/healthz", nil)
	w := httptest.NewRecorder()
	srv, err := NewSignalServer(ServerOptions{Addr: "127.0.0.1:0", DevMode: true, SignalSecret: testStrongSecret, StaticFS: testDistFS()})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Shutdown()
	srv.ServeHealthz(w, r)
	body, _ := io.ReadAll(w.Result().Body)
	if !strings.Contains(string(body), `"status":"ok"`) {
		t.Fatalf("unexpected healthz body: %s", string(body))
	}
}
