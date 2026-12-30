package proxy

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
)

const (
	maxStaticDirEntries   = 10000
	maxStaticDirScanned   = 20000
	maxDirListingSymlinks = 512
	dirReadBatchSize      = 512
	maxSymlinkHops        = 16

	// Applied to ALL served files and error/redirect responses when !inlineActive:
	// blocks scripts/forms/popups/plugins/top-navigation while preserving the sandbox origin
	// (`allow-same-origin` WITHOUT `allow-scripts`) so SW clientId binding stays unified with `-target` mode.
	staticFileSandboxCSP = "sandbox allow-same-origin allow-downloads; default-src 'none'; script-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; media-src 'self' data: blob:; font-src 'self'"
	// Applied to generated directory listings (strictly script-free, preserves sandbox origin & file downloads).
	staticDirSandboxCSP = "sandbox allow-same-origin allow-downloads; default-src 'none'; script-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'; style-src 'unsafe-inline'"
)

// StaticFSOptions configures the minimal Go 1.24+ os.Root read-only static handler.
type StaticFSOptions struct {
	RootDir        string // Directory to serve (mutually exclusive with SingleFile)
	SingleFile     string // Optional single file path to serve at /
	HideDotfiles   bool   // Default true: blocks dotfiles (and symlinks targeting dotfiles)
	InlineActive   bool   // Default false: applies CSP: sandbox to ALL served files
	FollowSymlinks bool   // Default false (Fail-Closed O_NOFOLLOW): reject symlinks unless explicitly opted in
}

// StaticFSHandler is a minimal read-only http.Handler backed by Go 1.24+ os.Root
// plugged directly into HTTPProxy via NewInProcessTransport.
type StaticFSHandler struct {
	root           *os.Root
	singleName     string
	hideDotfiles   bool
	inlineActive   bool
	followSymlinks bool
	closeOnce      sync.Once
}

func NewStaticFSHandler(opts StaticFSOptions) (*StaticFSHandler, error) {
	dir := opts.RootDir
	singleName := ""
	if opts.SingleFile != "" {
		abs, err := filepath.Abs(opts.SingleFile)
		if err != nil {
			return nil, err
		}
		dir = filepath.Dir(abs)
		singleName = filepath.Base(abs)
	}
	if dir == "" {
		return nil, errors.New("proxy/static: RootDir or SingleFile is required")
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("proxy/static: open os.Root %q: %w", dir, err)
	}
	h := &StaticFSHandler{
		root:           root,
		singleName:     singleName,
		hideDotfiles:   opts.HideDotfiles,
		inlineActive:   opts.InlineActive,
		followSymlinks: opts.FollowSymlinks,
	}
	// Fail-Closed at startup: verify SingleFile exists and is a regular file (L-9).
	if singleName != "" {
		f, _, oerr := h.openSafeRootPath(singleName, "", true)
		if oerr != nil {
			_ = root.Close()
			return nil, fmt.Errorf("proxy/static: invalid SingleFile %q: %w", opts.SingleFile, oerr)
		}
		fi, serr := f.Stat()
		_ = f.Close()
		if serr != nil || !fi.Mode().IsRegular() {
			_ = root.Close()
			return nil, fmt.Errorf("proxy/static: SingleFile %q is not a regular file", opts.SingleFile)
		}
	}
	return h, nil
}

func (h *StaticFSHandler) Close() error {
	var err error
	h.closeOnce.Do(func() {
		err = h.root.Close()
	})
	return err
}

func (h *StaticFSHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// Always apply Fail-Closed baseline headers before any error/redirect/content write (M-17).
	h.applyFileSecurityHeaders(w)

	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}

	cleanReqPath := cleanPathPreserveSlash(r.URL.Path)

	if h.singleName != "" {
		if cleanReqPath != "/" && cleanReqPath != "/"+h.singleName {
			http.NotFound(w, r)
			return
		}
		h.serveSingleFile(w, r, h.singleName)
		return
	}

	rel := strings.TrimPrefix(cleanReqPath, "/")
	if rel == "" {
		rel = "."
	} else {
		rel = strings.TrimSuffix(rel, "/")
	}

	// Enforce CapabilityScope.PathPrefix confinement even across symlink hops (H-8).
	scopePrefix := strings.TrimPrefix(StaticPathPrefixFromContext(r.Context()), "/")

	f, resolvedRel, err := h.openSafeRootPath(rel, scopePrefix, false)
	if err != nil {
		if os.IsNotExist(err) || errors.Is(err, os.ErrPermission) {
			http.NotFound(w, r)
		} else {
			http.Error(w, "Forbidden", http.StatusForbidden)
		}
		return
	}
	defer closeQuietly(f)

	fi, err := f.Stat()
	if err != nil {
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}

	if fi.IsDir() {
		if !strings.HasSuffix(cleanReqPath, "/") {
			targetPath := "/"
			if cleanVirtual := strings.Trim(cleanReqPath, "/"); cleanVirtual != "" {
				targetPath = "/" + cleanVirtual + "/"
			}
			redir := (&url.URL{Path: targetPath}).EscapedPath()
			if !strings.HasPrefix(redir, "/") || strings.HasPrefix(redir, "//") {
				http.Error(w, "Bad Request", http.StatusBadRequest)
				return
			}
			if r.URL.RawQuery != "" || r.URL.ForceQuery {
				redir += "?" + r.URL.RawQuery
			}
			http.Redirect(w, r, redir, http.StatusMovedPermanently) // #nosec G710 -- root-relative path built from cleaned virtual request path with // prefix rejected
			return
		}
		idxRel := "index.html"
		if resolvedRel != "." {
			idxRel = resolvedRel + "/index.html"
		}
		if idxFile, _, ierr := h.openSafeRootPath(idxRel, scopePrefix, false); ierr == nil {
			if idxInfo, serr := idxFile.Stat(); serr == nil && idxInfo.Mode().IsRegular() {
				defer closeQuietly(idxFile)
				http.ServeContent(w, r, "index.html", idxInfo.ModTime(), idxFile)
				return
			}
			_ = idxFile.Close()
		}
		h.serveDirListing(w, r, f, resolvedRel, cleanReqPath, scopePrefix)
		return
	}

	if strings.HasSuffix(cleanReqPath, "/") {
		http.NotFound(w, r)
		return
	}
	if !fi.Mode().IsRegular() {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}
	if wantsStaticDownload(r) {
		setStaticAttachmentDisposition(w, fi.Name())
	}

	http.ServeContent(w, r, fi.Name(), fi.ModTime(), f)
}

func (h *StaticFSHandler) serveSingleFile(w http.ResponseWriter, r *http.Request, name string) {
	f, _, err := h.openSafeRootPath(name, "", true)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer closeQuietly(f)
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}
	// Always advertise the real basename in RFC 6266/5987 Content-Disposition so `GET /` on
	// `-file` preserves the real filename when browsers trigger a download for binary files
	// (while keeping `inline` unless `?download=1` is requested).
	setStaticContentDisposition(w, fi.Name(), wantsStaticDownload(r))
	http.ServeContent(w, r, fi.Name(), fi.ModTime(), f)
}

func wantsStaticDownload(r *http.Request) bool {
	if r == nil || r.URL == nil {
		return false
	}
	v := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("download")))
	return v == "1" || v == "true"
}

func encodeRFC5987Value(s string) string {
	const hexDigits = "0123456789ABCDEF"
	var sb strings.Builder
	sb.Grow(len(s) * 2)
	for i := 0; i < len(s); i++ {
		c := s[i]
		isAttrChar := (c >= 'A' && c <= 'Z') ||
			(c >= 'a' && c <= 'z') ||
			(c >= '0' && c <= '9') ||
			c == '!' || c == '#' || c == '$' || c == '&' || c == '+' ||
			c == '-' || c == '.' || c == '^' || c == '_' || c == '`' || c == '|' || c == '~'
		if isAttrChar {
			sb.WriteByte(c)
		} else {
			sb.WriteByte('%')
			sb.WriteByte(hexDigits[c>>4])
			sb.WriteByte(hexDigits[c&0x0f])
		}
	}
	return sb.String()
}

func setStaticAttachmentDisposition(w http.ResponseWriter, rawName string) {
	setStaticContentDisposition(w, rawName, true)
}

func setStaticContentDisposition(w http.ResponseWriter, rawName string, attachment bool) {
	clean := strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || r == '/' || r == '\\' || r == '"' || r == ';' {
			return '_'
		}
		return r
	}, strings.TrimSpace(rawName))
	if clean == "" || clean == "." || clean == ".." {
		clean = "download"
	}
	var asciiBuf strings.Builder
	for i := 0; i < len(clean); i++ {
		c := clean[i]
		if c >= 0x20 && c <= 0x7e && c != '"' && c != '\\' && c != ';' {
			asciiBuf.WriteByte(c)
		} else {
			asciiBuf.WriteByte('_')
		}
	}
	asciiFallback := strings.Trim(asciiBuf.String(), " _")
	if asciiFallback == "" || (strings.HasPrefix(asciiFallback, ".") && !strings.HasPrefix(clean, ".")) {
		if strings.HasPrefix(asciiFallback, ".") && len(asciiFallback) > 1 {
			asciiFallback = "download" + asciiFallback
		} else {
			asciiFallback = "download"
		}
	}
	encoded := encodeRFC5987Value(clean)
	dispType := "inline"
	if attachment {
		dispType = "attachment"
	}
	w.Header().Set("Content-Disposition", fmt.Sprintf(`%s; filename="%s"; filename*=UTF-8''%s`, dispType, asciiFallback, encoded))
}

func isWithinScopePrefix(relPath, scopePrefix string) bool {
	if scopePrefix == "" || scopePrefix == "." {
		return true
	}
	clean := path.Clean(relPath)
	return clean == scopePrefix || strings.HasPrefix(clean, scopePrefix+"/")
}

func validateSymlinkTarget(target string) error {
	if target == "" {
		return os.ErrPermission
	}
	if strings.ContainsRune(target, '\x00') || strings.ContainsRune(target, '\\') {
		return os.ErrPermission
	}
	if path.IsAbs(target) || filepath.IsAbs(target) || filepath.VolumeName(target) != "" {
		return os.ErrPermission
	}
	if len(target) >= 2 && target[1] == ':' && ((target[0] >= 'a' && target[0] <= 'z') || (target[0] >= 'A' && target[0] <= 'Z')) {
		return os.ErrPermission
	}
	return nil
}

func closeQuietly(c io.Closer) {
	_ = c.Close()
}

func hasDotfileSegment(p string) bool {
	for _, seg := range strings.Split(p, "/") {
		if seg != "" && seg != "." && strings.HasPrefix(seg, ".") {
			return true
		}
	}
	return false
}

func (h *StaticFSHandler) openRootDir() (*os.File, string, error) {
	f, err := openRootNoFollowNoBlock(h.root, ".")
	if err != nil {
		return nil, "", err
	}
	fi, serr := f.Stat()
	if serr != nil || !fi.IsDir() {
		_ = f.Close()
		return nil, "", os.ErrPermission
	}
	return f, ".", nil
}

func (h *StaticFSHandler) resolveSymlinkStep(
	curRoot *os.Root,
	seg, prefix string,
	rest []string,
	scopePrefix string,
) (string, error) {
	target, rerr := curRoot.Readlink(seg)
	if rerr != nil || validateSymlinkTarget(target) != nil {
		return "", os.ErrPermission
	}
	parent := path.Dir(prefix)
	resolved := path.Clean(target)
	if parent != "." {
		resolved = path.Clean(parent + "/" + target)
	}
	if resolved == ".." || strings.HasPrefix(resolved, "../") || strings.HasPrefix(resolved, "/") {
		return "", os.ErrPermission
	}
	if h.hideDotfiles && hasDotfileSegment(resolved) {
		return "", os.ErrPermission
	}
	nextPath := resolved
	if len(rest) > 0 {
		if resolved == "." {
			nextPath = path.Clean(strings.Join(rest, "/"))
		} else {
			nextPath = path.Clean(resolved + "/" + strings.Join(rest, "/"))
		}
	}
	if !isWithinScopePrefix(nextPath, scopePrefix) {
		return "", os.ErrPermission
	}
	return nextPath, nil
}

func openNextRootDir(curRoot *os.Root, seg string, li os.FileInfo) (*os.Root, error) {
	if !li.IsDir() {
		return nil, os.ErrNotExist
	}
	nextRoot, oerr := curRoot.OpenRoot(seg)
	if oerr != nil {
		return nil, oerr
	}
	nextFi, serr := nextRoot.Stat(".")
	if serr != nil || !nextFi.IsDir() || !os.SameFile(li, nextFi) {
		_ = nextRoot.Close()
		return nil, os.ErrPermission
	}
	return nextRoot, nil
}

func openFinalRootEntry(curRoot *os.Root, seg string, li os.FileInfo) (*os.File, error) {
	if !li.Mode().IsRegular() && !li.IsDir() {
		return nil, os.ErrPermission
	}
	f, oerr := openRootNoFollowNoBlock(curRoot, seg)
	if oerr != nil {
		return nil, oerr
	}
	fi, serr := f.Stat()
	if serr != nil || (!fi.Mode().IsRegular() && !fi.IsDir()) || !os.SameFile(li, fi) {
		_ = f.Close()
		return nil, os.ErrPermission
	}
	return f, nil
}

func (h *StaticFSHandler) walkRootPath(
	curPath, scopePrefix string,
	allowSingleDotfile bool,
	hops *int,
) (f *os.File, resolvedRel string, nextPath string, restarted bool, err error) {
	parts := strings.Split(curPath, "/")
	curRoot := h.root
	defer func() {
		if curRoot != h.root {
			_ = curRoot.Close()
		}
	}()

	prefix := ""
	for i, seg := range parts {
		if seg == "" || seg == "." {
			continue
		}
		if seg == ".." || strings.ContainsRune(seg, '\\') || strings.ContainsRune(seg, '\x00') {
			return nil, "", "", false, os.ErrPermission
		}
		allowDot := allowSingleDotfile && *hops == 0 && len(parts) == 1 && seg == h.singleName
		if h.hideDotfiles && strings.HasPrefix(seg, ".") && !allowDot {
			return nil, "", "", false, os.ErrPermission
		}
		if prefix == "" {
			prefix = seg
		} else {
			prefix = prefix + "/" + seg
		}

		li, lerr := curRoot.Lstat(seg)
		if lerr != nil {
			return nil, "", "", false, lerr
		}
		if li.Mode()&os.ModeSymlink != 0 {
			if !h.followSymlinks {
				return nil, "", "", false, os.ErrPermission
			}
			*hops++
			if *hops > maxSymlinkHops {
				return nil, "", "", false, os.ErrPermission
			}
			resolved, serr := h.resolveSymlinkStep(curRoot, seg, prefix, parts[i+1:], scopePrefix)
			if serr != nil {
				return nil, "", "", false, serr
			}
			return nil, "", resolved, true, nil
		}

		if i < len(parts)-1 {
			nextRoot, oerr := openNextRootDir(curRoot, seg, li)
			if oerr != nil {
				return nil, "", "", false, oerr
			}
			if curRoot != h.root {
				_ = curRoot.Close()
			}
			curRoot = nextRoot
			continue
		}

		opened, oerr := openFinalRootEntry(curRoot, seg, li)
		if oerr != nil {
			return nil, "", "", false, oerr
		}
		return opened, prefix, "", false, nil
	}
	return nil, "", "", false, os.ErrPermission
}

// openSafeRootPath descends stepwise via os.Root.OpenRoot(seg) with SameFile verification and
// O_NOFOLLOW|O_NONBLOCK. When followSymlinks is false (default Fail-Closed), ALL symlinks are
// rejected immediately. When followSymlinks is true, multi-hop symlinks are resolved strictly
// within BOTH os.Root AND scopePrefix (eliminating H-8 CapabilityScope symlink escapes).
func (h *StaticFSHandler) openSafeRootPath(rel, scopePrefix string, allowSingleDotfile bool) (*os.File, string, error) {
	curPath := path.Clean(rel)
	if !isWithinScopePrefix(curPath, scopePrefix) {
		return nil, "", os.ErrPermission
	}
	if curPath == "." || curPath == "" {
		return h.openRootDir()
	}
	if strings.HasPrefix(curPath, "/") || curPath == ".." || strings.HasPrefix(curPath, "../") {
		return nil, "", os.ErrPermission
	}

	hops := 0
	for {
		f, resolvedRel, nextPath, restarted, err := h.walkRootPath(curPath, scopePrefix, allowSingleDotfile, &hops)
		if err != nil {
			return nil, "", err
		}
		if !restarted {
			return f, resolvedRel, nil
		}
		if nextPath == "." {
			return h.openRootDir()
		}
		curPath = nextPath
	}
}

func (h *StaticFSHandler) applyFileSecurityHeaders(w http.ResponseWriter) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if !h.inlineActive {
		w.Header().Set("Content-Security-Policy", staticFileSandboxCSP)
	}
}

type staticDirItem struct {
	name  string
	isDir bool
}

func (h *StaticFSHandler) resolveDirListingSymlink(name, resolvedRel, scopePrefix string) (isDir, ok bool) {
	childRel := name
	if resolvedRel != "." {
		childRel = resolvedRel + "/" + name
	}
	cf, _, cerr := h.openSafeRootPath(childRel, scopePrefix, false)
	if cerr != nil {
		return false, false
	}
	cfi, serr := cf.Stat()
	_ = cf.Close()
	if serr != nil || (!cfi.Mode().IsRegular() && !cfi.IsDir()) {
		return false, false
	}
	return cfi.IsDir(), true
}

func (h *StaticFSHandler) classifyDirEntry(
	de os.DirEntry,
	resolvedRel, scopePrefix string,
	symlinksResolved *int,
) (staticDirItem, bool) {
	name := de.Name()
	if h.hideDotfiles && strings.HasPrefix(name, ".") {
		return staticDirItem{}, false
	}
	typ := de.Type()
	// Note: in Go io/fs.FileMode, 0 denotes a regular file (NOT DT_UNKNOWN); os.ReadDir
	// already falls back to lstatat internally for DT_UNKNOWN / os.Root entries.
	if typ&os.ModeSymlink != 0 {
		if !h.followSymlinks || *symlinksResolved >= maxDirListingSymlinks {
			return staticDirItem{}, false
		}
		*symlinksResolved++
		isDir, ok := h.resolveDirListingSymlink(name, resolvedRel, scopePrefix)
		if !ok {
			return staticDirItem{}, false
		}
		return staticDirItem{name: name, isDir: isDir}, true
	}
	if typ.IsDir() {
		return staticDirItem{name: name, isDir: true}, true
	}
	if !typ.IsRegular() {
		return staticDirItem{}, false
	}
	return staticDirItem{name: name, isDir: false}, true
}

func (h *StaticFSHandler) collectDirEntries(
	ctx context.Context,
	dir *os.File,
	resolvedRel, scopePrefix string,
) (items []staticDirItem, truncated bool, err error) {
	scanned := 0
	symlinksResolved := 0

	for len(items) < maxStaticDirEntries && scanned < maxStaticDirScanned {
		if ctx.Err() != nil {
			return nil, false, ctx.Err()
		}
		batch, rerr := dir.ReadDir(dirReadBatchSize)
		for _, de := range batch {
			scanned++
			if scanned > maxStaticDirScanned {
				truncated = true
				break
			}
			it, ok := h.classifyDirEntry(de, resolvedRel, scopePrefix, &symlinksResolved)
			if !ok {
				continue
			}
			items = append(items, it)
			if len(items) >= maxStaticDirEntries {
				truncated = true
				break
			}
		}
		if errors.Is(rerr, io.EOF) || truncated {
			break
		}
		if rerr != nil {
			return nil, false, rerr
		}
	}

	sort.Slice(items, func(i, j int) bool {
		if items[i].isDir != items[j].isDir {
			return items[i].isDir
		}
		return strings.ToLower(items[i].name) < strings.ToLower(items[j].name)
	})
	return items, truncated, nil
}

func renderDirListingHTML(displayPath string, items []staticDirItem, truncated bool) []byte {
	var buf bytes.Buffer
	buf.WriteString("<!doctype html><html><head><meta charset=\"utf-8\"><title>Index of ")
	buf.WriteString(html.EscapeString(displayPath))
	buf.WriteString("</title></head><body><h1>Index of ")
	buf.WriteString(html.EscapeString(displayPath))
	buf.WriteString("</h1>")
	if truncated {
		buf.WriteString("<p><em>Directory listing truncated (limit reached).</em></p>")
	}
	buf.WriteString("<ul>")
	if displayPath != "/" {
		buf.WriteString(`<li><a href="../">../</a></li>`)
	}
	for _, it := range items {
		label := it.name
		if it.isDir {
			label += "/"
		}
		href := "./" + (&url.URL{Path: it.name}).EscapedPath()
		if it.isDir {
			href += "/"
		}
		buf.WriteString(`<li><a href="`)
		buf.WriteString(html.EscapeString(href))
		buf.WriteString(`">`)
		buf.WriteString(html.EscapeString(label))
		buf.WriteString("</a>")
		if !it.isDir {
			buf.WriteString(` <a href="`)
			buf.WriteString(html.EscapeString(href + "?download=1"))
			buf.WriteString(`">[download]</a>`)
		}
		buf.WriteString("</li>")
	}
	buf.WriteString("</ul></body></html>\n")
	return buf.Bytes()
}

func (h *StaticFSHandler) serveDirListing(
	w http.ResponseWriter,
	r *http.Request,
	dir *os.File,
	resolvedRel, displayPath, scopePrefix string,
) {
	items, truncated, err := h.collectDirEntries(r.Context(), dir, resolvedRel, scopePrefix)
	if err != nil {
		if r.Context().Err() != nil {
			return
		}
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}

	body := renderDirListingHTML(displayPath, items, truncated)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.Header().Set("Content-Security-Policy", staticDirSandboxCSP)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		_, _ = w.Write(body)
	}
}

// NewInProcessTransport adapts any standard http.Handler into a race-free http.RoundTripper
// with atomic header snapshots, HEAD body suppression, accurate ContentLength, cancellation, and panic recovery.
func NewInProcessTransport(handler http.Handler) http.RoundTripper {
	return roundTripperFunc(func(req *http.Request) (*http.Response, error) {
		pr, pw := io.Pipe()
		rw := newPipeResponseWriter(pw, req.Method == http.MethodHead)
		go func() {
			defer func() {
				if rec := recover(); rec != nil {
					if !rw.wroteHeader {
						rw.header.Set("Content-Type", "text/plain; charset=utf-8")
						rw.WriteHeader(http.StatusInternalServerError)
					}
					_ = pw.CloseWithError(fmt.Errorf("static handler panic: %v", rec))
					return
				}
				rw.finish()
			}()
			handler.ServeHTTP(rw, req)
		}()

		select {
		case <-rw.hdrReady:
		case <-req.Context().Done():
			_ = pr.Close()
			return nil, req.Context().Err()
		}

		hdr := rw.snapshotHeader
		var contentLen int64 = -1
		if cl := hdr.Get("Content-Length"); cl != "" {
			if n, err := strconv.ParseInt(strings.TrimSpace(cl), 10, 64); err == nil && n >= 0 {
				contentLen = n
			}
		}
		return &http.Response{
			StatusCode:    rw.status,
			Status:        fmt.Sprintf("%d %s", rw.status, http.StatusText(rw.status)),
			Proto:         "HTTP/1.1",
			ProtoMajor:    1,
			ProtoMinor:    1,
			Header:        hdr,
			Body:          pr,
			ContentLength: contentLen,
			Request:       req,
		}, nil
	})
}

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

type pipeResponseWriter struct {
	header         http.Header
	snapshotHeader http.Header
	pw             *io.PipeWriter
	isHead         bool
	status         int
	wroteHeader    bool
	declaredCL     int64
	written        int64
	hdrReady       chan struct{}
	once           sync.Once
}

func newPipeResponseWriter(pw *io.PipeWriter, isHead bool) *pipeResponseWriter {
	return &pipeResponseWriter{
		header:     make(http.Header),
		pw:         pw,
		isHead:     isHead,
		status:     http.StatusOK,
		declaredCL: -1,
		hdrReady:   make(chan struct{}),
	}
}

func statusAllowsResponseBody(code int) bool {
	if code >= 100 && code < 200 {
		return false
	}
	return code != http.StatusNoContent && code != http.StatusResetContent && code != http.StatusNotModified
}

func (w *pipeResponseWriter) Header() http.Header { return w.header }

func (w *pipeResponseWriter) WriteHeader(code int) {
	if w.wroteHeader || (code >= 100 && code < 200) {
		return
	}
	w.wroteHeader = true
	w.status = code
	w.snapshotHeader = w.header.Clone()
	if cl := strings.TrimSpace(w.snapshotHeader.Get("Content-Length")); cl != "" {
		if n, err := strconv.ParseInt(cl, 10, 64); err == nil && n >= 0 {
			w.declaredCL = n
		}
	}
	w.once.Do(func() { close(w.hdrReady) })
}

func (w *pipeResponseWriter) Write(p []byte) (int, error) {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	if w.isHead || !statusAllowsResponseBody(w.status) {
		return len(p), nil
	}
	if w.declaredCL >= 0 && int64(len(p)) > w.declaredCL-w.written {
		_ = w.pw.CloseWithError(http.ErrContentLength)
		return 0, http.ErrContentLength
	}
	n, err := w.pw.Write(p)
	w.written += int64(n)
	return n, err
}

func (w *pipeResponseWriter) finish() {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	if !w.isHead && statusAllowsResponseBody(w.status) && w.declaredCL >= 0 && w.written != w.declaredCL {
		_ = w.pw.CloseWithError(io.ErrUnexpectedEOF)
		return
	}
	_ = w.pw.Close()
}
