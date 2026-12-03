package proxy

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestStaticFSStepwiseRootAndWindowsSymlink(t *testing.T) {
	dir := t.TempDir()
	outside := t.TempDir()

	if err := os.MkdirAll(filepath.Join(dir, "sub", "nested"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "sub", "nested", "ok.txt"), []byte("hello-stepwise"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".secret"), []byte("top-secret"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outside, "escape.txt"), []byte("escaped"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Create symlinks covering: valid dir symlink, escaping symlink, dotfile symlink, Windows backslash & drive targets.
	if err := os.Symlink("sub", filepath.Join(dir, "linkdir")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outside, "escape.txt"), filepath.Join(dir, "escape_link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(".secret", filepath.Join(dir, "dot_link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(`..\secret`, filepath.Join(dir, "win_backslash")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(`C:secret.txt`, filepath.Join(dir, "win_drive")); err != nil {
		t.Fatal(err)
	}

	// Default Fail-Closed mode (FollowSymlinks: false) MUST reject ALL symlinks (including in-root linkdir).
	hDefault, err := NewStaticFSHandler(StaticFSOptions{
		RootDir:      dir,
		HideDotfiles: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer hDefault.Close()
	recDef := httptest.NewRecorder()
	hDefault.ServeHTTP(recDef, httptest.NewRequest("GET", "/linkdir/nested/ok.txt", nil))
	if recDef.Code == http.StatusOK {
		t.Fatalf("default Fail-Closed O_NOFOLLOW mode must reject symlinks, got 200")
	}

	// Opt-in FollowSymlinks: true tests stepwise symlink validation + escaping/dotfile/Windows rejection.
	h, err := NewStaticFSHandler(StaticFSOptions{
		RootDir:        dir,
		HideDotfiles:   true,
		FollowSymlinks: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()

	// 1. Deep stepwise OpenRoot path succeeds.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/sub/nested/ok.txt", nil))
	if rec.Code != http.StatusOK || rec.Body.String() != "hello-stepwise" {
		t.Fatalf("expected 200 hello-stepwise, got %d %q", rec.Code, rec.Body.String())
	}

	// 2. Windows backslash / drive-letter / escaping / dotfile symlinks MUST all fail closed!
	for _, p := range []string{"/win_backslash", "/win_drive", "/escape_link", "/dot_link", "/.secret"} {
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("GET", p, nil))
		if rec.Code == http.StatusOK {
			t.Fatalf("expected forbidden/404 for %s, got 200", p)
		}
	}

	// 3. Directory listing MUST hide escaping, dotfile, and Windows symlinks, and append '/' to dir symlink!
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on dir listing, got %d", rec.Code)
	}
	body := rec.Body.String()
	for _, forbidden := range []string{"escape_link", "dot_link", "win_backslash", "win_drive", ".secret"} {
		if strings.Contains(body, forbidden) {
			t.Fatalf("dir listing leaked disallowed entry %q: %s", forbidden, body)
		}
	}
	if !strings.Contains(body, `href="./linkdir/"`) {
		t.Fatalf("dir listing did not mark valid directory symlink with trailing slash: %s", body)
	}

	// 4. 405 Method Not Allowed MUST include Allow: GET, HEAD.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("POST", "/", nil))
	if rec.Code != http.StatusMethodNotAllowed || rec.Header().Get("Allow") != "GET, HEAD" {
		t.Fatalf("expected 405 with Allow: GET, HEAD, got %d Allow=%q", rec.Code, rec.Header().Get("Allow"))
	}

	// 5. Single-file mode: allows explicit dotfile AND serves ONLY '/' or '/<basename>'.
	dotPath := filepath.Join(dir, ".explicit.txt")
	if err := os.WriteFile(dotPath, []byte("explicit-dot"), 0o644); err != nil {
		t.Fatal(err)
	}
	sf, err := NewStaticFSHandler(StaticFSOptions{
		SingleFile:   dotPath,
		HideDotfiles: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer sf.Close()

	for _, p := range []string{"/", "/.explicit.txt"} {
		rec = httptest.NewRecorder()
		sf.ServeHTTP(rec, httptest.NewRequest("GET", p, nil))
		if rec.Code != http.StatusOK || rec.Body.String() != "explicit-dot" {
			t.Fatalf("single-file %s failed: %d %q", p, rec.Code, rec.Body.String())
		}
	}
	rec = httptest.NewRecorder()
	sf.ServeHTTP(rec, httptest.NewRequest("GET", "/other.txt", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("single-file unmatched path /other.txt must return 404, got %d", rec.Code)
	}

	// 6. P2-20: Directory symlink redirect uses virtual request path (never leaks resolved target),
	//    and trailing slash on regular file returns 404 (not 200).
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/linkdir?q=1", nil))
	if rec.Code != http.StatusMovedPermanently || rec.Header().Get("Location") != "/linkdir/?q=1" {
		t.Fatalf("P2-20 regression: symlink dir redirect leaked target or wrong location: code=%d loc=%q", rec.Code, rec.Header().Get("Location"))
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/sub/nested/ok.txt/", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("P2-20 regression: trailing slash on regular file must return 404, got %d", rec.Code)
	}

	// 7. GW-03: `?download=1` serves RFC 6266 / RFC 5987 Content-Disposition: attachment while
	//    strictly preserving default script-free `CSP: sandbox`, and directory listings include `[download]` links.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/sub/nested/ok.txt?download=1", nil))
	if rec.Code != http.StatusOK || rec.Body.String() != "hello-stepwise" {
		t.Fatalf("GW-03 ?download=1 failed: %d %q", rec.Code, rec.Body.String())
	}
	cd := rec.Header().Get("Content-Disposition")
	if !strings.HasPrefix(cd, `attachment; filename="ok.txt"; filename*=UTF-8''ok.txt`) {
		t.Fatalf("GW-03 unexpected Content-Disposition: %q", cd)
	}
	csp := rec.Header().Get("Content-Security-Policy")
	if !strings.Contains(csp, "sandbox") || strings.Contains(csp, "allow-scripts") {
		t.Fatalf("GW-03 must keep script-free sandbox CSP on ?download=1, got %q", csp)
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/sub/nested/", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `href="./ok.txt?download=1">[download]</a>`) {
		t.Fatalf("GW-03 directory listing missing script-free [download] link: %q", rec.Body.String())
	}

	// Single-file default `/` sets `inline; filename=...` (preserving filename for binary downloads),
	// while `?download=true` sets `attachment; filename=...`.
	rec = httptest.NewRecorder()
	sf.ServeHTTP(rec, httptest.NewRequest("GET", "/", nil))
	if rec.Code != http.StatusOK || !strings.HasPrefix(rec.Header().Get("Content-Disposition"), `inline; filename=".explicit.txt"`) {
		t.Fatalf("GW-14 single-file inline disposition failed: code=%d cd=%q", rec.Code, rec.Header().Get("Content-Disposition"))
	}
	rec = httptest.NewRecorder()
	sf.ServeHTTP(rec, httptest.NewRequest("GET", "/?download=true", nil))
	if rec.Code != http.StatusOK || !strings.HasPrefix(rec.Header().Get("Content-Disposition"), "attachment;") {
		t.Fatalf("GW-03 single-file ?download=true failed: code=%d cd=%q", rec.Code, rec.Header().Get("Content-Disposition"))
	}

	// P3-5: Pure non-ASCII stem with ASCII extension ("中文.pdf") must use "download.pdf" (not hidden dotfile ".pdf").
	rec = httptest.NewRecorder()
	setStaticAttachmentDisposition(rec, "中文.pdf")
	if got := rec.Header().Get("Content-Disposition"); got != `attachment; filename="download.pdf"; filename*=UTF-8''%E4%B8%AD%E6%96%87.pdf` {
		t.Fatalf("P3-5 unexpected Content-Disposition for non-ASCII stem: %q", got)
	}
}

func TestRound6_InProcessTransport_ShortReadTruncationAndNullBodies(t *testing.T) {
	// 1. Negative (Ticket 3): handler declares Content-Length: 100 but writes only 40 bytes -> io.ErrUnexpectedEOF.
	shortHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/short":
			w.Header().Set("Content-Length", "100")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(bytes.Repeat([]byte("A"), 40))
		case "/head":
			w.Header().Set("Content-Length", "100")
			w.WriteHeader(http.StatusOK)
		case "/204":
			w.Header().Set("Content-Length", "100")
			w.WriteHeader(http.StatusNoContent)
		case "/304":
			w.Header().Set("Content-Length", "100")
			w.WriteHeader(http.StatusNotModified)
		case "/empty":
			w.Header().Set("Content-Length", "0")
			w.WriteHeader(http.StatusOK)
		case "/over":
			w.Header().Set("Content-Length", "10")
			w.WriteHeader(http.StatusOK)
			if _, err := w.Write(bytes.Repeat([]byte("B"), 20)); !errors.Is(err, http.ErrContentLength) {
				t.Errorf("expected http.ErrContentLength on over-write, got %v", err)
			}
		}
	})
	rt := NewInProcessTransport(shortHandler)

	resp, err := rt.RoundTrip(httptest.NewRequest(http.MethodGet, "http://static.internal/short", nil))
	if err != nil {
		t.Fatalf("RoundTrip /short failed: %v", err)
	}
	body, rerr := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if !errors.Is(rerr, io.ErrUnexpectedEOF) {
		t.Fatalf("Ticket 3 negative: expected io.ErrUnexpectedEOF on short-write, got err=%v len=%d", rerr, len(body))
	}

	// Positive edge cases: HEAD, 204, 304, empty 200 MUST succeed without false ErrUnexpectedEOF.
	for _, tc := range []struct {
		method string
		path   string
		status int
	}{
		{http.MethodHead, "/head", http.StatusOK},
		{http.MethodGet, "/204", http.StatusNoContent},
		{http.MethodGet, "/304", http.StatusNotModified},
		{http.MethodGet, "/empty", http.StatusOK},
	} {
		r, err := rt.RoundTrip(httptest.NewRequest(tc.method, "http://static.internal"+tc.path, nil))
		if err != nil {
			t.Fatalf("%s %s RoundTrip failed: %v", tc.method, tc.path, err)
		}
		got, err := io.ReadAll(r.Body)
		_ = r.Body.Close()
		if err != nil || r.StatusCode != tc.status || len(got) != 0 {
			t.Fatalf("%s %s unexpected result: status=%d len=%d err=%v", tc.method, tc.path, r.StatusCode, len(got), err)
		}
	}

	// Over-write negative check.
	overResp, err := rt.RoundTrip(httptest.NewRequest(http.MethodGet, "http://static.internal/over", nil))
	if err != nil {
		t.Fatalf("RoundTrip /over failed: %v", err)
	}
	_, overErr := io.ReadAll(overResp.Body)
	_ = overResp.Body.Close()
	if !errors.Is(overErr, http.ErrContentLength) {
		t.Fatalf("expected http.ErrContentLength after over-write abort, got %v", overErr)
	}

	// 2. Real -file mid-transfer os.Truncate through NewStaticFSHandler + NewInProcessTransport!
	dir := t.TempDir()
	fpath := filepath.Join(dir, "blob.bin")
	fullSize := 2 * 1024 * 1024 // 2 MiB
	if err := os.WriteFile(fpath, bytes.Repeat([]byte("X"), fullSize), 0o644); err != nil {
		t.Fatal(err)
	}
	sf, err := NewStaticFSHandler(StaticFSOptions{SingleFile: fpath})
	if err != nil {
		t.Fatal(err)
	}
	defer sf.Close()
	sfRT := NewInProcessTransport(sf)

	// Full 206 read succeeds cleanly.
	req206 := httptest.NewRequest(http.MethodGet, "http://static.internal/", nil)
	req206.Header.Set("Range", "bytes=0-1023")
	resp206, err := sfRT.RoundTrip(req206)
	if err != nil {
		t.Fatalf("RoundTrip 206 failed: %v", err)
	}
	got206, err := io.ReadAll(resp206.Body)
	_ = resp206.Body.Close()
	if err != nil || resp206.StatusCode != http.StatusPartialContent || len(got206) != 1024 {
		t.Fatalf("complete 206 failed: status=%d len=%d err=%v", resp206.StatusCode, len(got206), err)
	}

	// Mid-transfer truncate: read first chunk, truncate backing file to 64 KiB, read remainder -> ErrUnexpectedEOF.
	reqTrunc := httptest.NewRequest(http.MethodGet, "http://static.internal/", nil)
	reqTrunc.Header.Set("Range", "bytes=0-2097151")
	respTrunc, err := sfRT.RoundTrip(reqTrunc)
	if err != nil {
		t.Fatalf("RoundTrip trunc failed: %v", err)
	}
	firstBuf := make([]byte, 16384)
	if _, err := io.ReadFull(respTrunc.Body, firstBuf); err != nil {
		_ = respTrunc.Body.Close()
		t.Fatalf("initial read before truncate failed: %v", err)
	}
	if err := os.Truncate(fpath, 65536); err != nil {
		_ = respTrunc.Body.Close()
		t.Fatal(err)
	}
	_, truncErr := io.ReadAll(respTrunc.Body)
	_ = respTrunc.Body.Close()
	if !errors.Is(truncErr, io.ErrUnexpectedEOF) {
		t.Fatalf("Ticket 3 real -file truncate MUST fail with io.ErrUnexpectedEOF, got %v", truncErr)
	}
}
