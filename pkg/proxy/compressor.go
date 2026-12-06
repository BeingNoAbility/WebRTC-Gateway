package proxy

import (
	"bufio"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"errors"
	"io"
	"strings"
	"sync"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"
)

const (
	// Keep Agent-side decompression bomb guard aligned with browser SW decompress_pipeline.ts.
	maxDecompressionRatio      int64 = 1024
	ratioCheckMinOutputBytes   int64 = 16 * 1024 * 1024 // 16 MiB
	decompressProbeBytes             = 4096
	maxStackedContentEncodings       = 4
)

var (
	ErrDecompressionBomb     = errors.New("proxy: decompression bomb detected (expansion ratio exceeded)")
	ErrTooManyEncodingLayers = errors.New("proxy: excessive stacked Content-Encoding layers")
)

// IsSupportedDecompressEncoding reports whether enc is handled by Agent streaming decompression.
func IsSupportedDecompressEncoding(enc string) bool {
	switch strings.ToLower(strings.TrimSpace(enc)) {
	case "gzip", "x-gzip", "deflate", "br", "zstd":
		return true
	default:
		return false
	}
}

type zstdCloser struct {
	d *zstd.Decoder
}

func (c zstdCloser) Close() error {
	if c.d != nil {
		c.d.Close()
	}
	return nil
}

type countingReader struct {
	r io.Reader
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

// boundedDecompressReader streams decompressed upstream bytes while enforcing the same
// expansion-ratio bomb guard as the browser Service Worker decompression pipeline across
// one or more stacked encodings (comparing total decoded output against raw wire input bytes).
type boundedDecompressReader struct {
	dec        io.Reader
	decClosers []io.Closer
	cr         *countingReader
	firstChunk []byte
	firstEOF   bool
	totalOut   int64
}

func (b *boundedDecompressReader) Read(p []byte) (int, error) {
	if len(b.firstChunk) > 0 {
		n := copy(p, b.firstChunk)
		b.firstChunk = b.firstChunk[n:]
		if len(b.firstChunk) == 0 && b.firstEOF {
			return n, io.EOF
		}
		return n, nil
	}
	if b.firstEOF {
		return 0, io.EOF
	}
	n, err := b.dec.Read(p)
	if n > 0 {
		b.totalOut += int64(n)
		if b.totalOut >= ratioCheckMinOutputBytes && b.totalOut/maxDecompressionRatio > b.cr.n {
			return 0, ErrDecompressionBomb
		}
	}
	return n, err
}

func (b *boundedDecompressReader) Close() error {
	var firstErr error
	// Close innermost to outermost so nested readers release resources cleanly.
	for i := len(b.decClosers) - 1; i >= 0; i-- {
		if c := b.decClosers[i]; c != nil {
			if err := c.Close(); err != nil && firstErr == nil {
				firstErr = err
			}
		}
	}
	b.decClosers = nil
	return firstErr
}

func wrapSingleDecompressLayer(src io.Reader, encoding string) (io.Reader, io.Closer, bool, error) {
	br := bufio.NewReaderSize(src, decompressProbeBytes)
	hdr, peekErr := br.Peek(2)
	if len(hdr) == 0 {
		if peekErr == io.EOF {
			return nil, nil, true, nil
		}
		if peekErr != nil {
			return nil, nil, false, peekErr
		}
	} else if peekErr != nil && peekErr != io.EOF {
		return nil, nil, false, peekErr
	}

	enc := strings.ToLower(strings.TrimSpace(encoding))
	switch enc {
	case "gzip", "x-gzip":
		gr, err := gzip.NewReader(br)
		if err != nil {
			return nil, nil, false, err
		}
		return gr, gr, false, nil
	case "deflate":
		// RFC 1950 §2.2 zlib header check (CM=8, CINFO<=7, FCHECK mod 31 == 0, FDICT=0):
		// avoids zlib.NewReader wrapping a second disposable bufio.Reader that could consume
		// up to 4 KiB on 1-byte chunks before falling back to raw RFC 1951 deflate.
		isZlibHeader := len(hdr) >= 2 &&
			(hdr[0]&0x0f) == 8 &&
			(hdr[0]>>4) <= 7 &&
			(uint16(hdr[0])<<8|uint16(hdr[1]))%31 == 0 &&
			(hdr[1]&0x20) == 0
		if isZlibHeader {
			zr, err := zlib.NewReader(br)
			if err != nil {
				return nil, nil, false, err
			}
			return zr, zr, false, nil
		}
		fr := flate.NewReader(br)
		return fr, fr, false, nil
	case "br":
		return brotli.NewReader(br), nil, false, nil
	case "zstd":
		zr, err := zstd.NewReader(br,
			zstd.WithDecoderConcurrency(1),
			zstd.WithDecoderLowmem(true),
			zstd.WithDecoderMaxWindow(8<<20),
		)
		if err != nil {
			return nil, nil, false, err
		}
		return zr, zstdCloser{d: zr}, false, nil
	default:
		return nil, nil, false, errors.New("proxy: unsupported upstream content-encoding")
	}
}

// layerRatioGuardReader bounds the expanded output of each intermediate decompression layer
// against the raw wire bytes read from the upstream body so stacked encodings (e.g. gzip, gzip
// packing millions of empty inner gzip members) can never amplify CPU or memory without firing
// ErrDecompressionBomb.
type layerRatioGuardReader struct {
	r        io.Reader
	wire     *countingReader
	layerOut int64
}

func (g *layerRatioGuardReader) Read(p []byte) (int, error) {
	n, err := g.r.Read(p)
	if n > 0 {
		g.layerOut += int64(n)
		if g.layerOut >= ratioCheckMinOutputBytes {
			wireIn := g.wire.n
			if wireIn <= 0 || g.layerOut/maxDecompressionRatio > wireIn {
				return 0, ErrDecompressionBomb
			}
		}
	}
	return n, err
}

// NewUpstreamDecompressChain wraps a single- or multi-layer (up to 4 layers) non-negotiated
// compressed upstream response body (`br`, `deflate`, `zstd`, `gzip`, `x-gzip`) in reverse RFC 9110 §8.4
// order, enforcing a unified raw-wire 1024x decompression-bomb guard across every layer.
// Ownership of closing `body` remains with the caller.
func NewUpstreamDecompressChain(body io.Reader, encodings []string) (io.ReadCloser, bool, error) {
	if len(encodings) == 0 {
		return nil, false, errors.New("proxy: empty upstream content-encoding list")
	}
	if len(encodings) > maxStackedContentEncodings {
		return nil, false, ErrTooManyEncodingLayers
	}

	cr := &countingReader{r: body}
	var cur io.Reader = cr
	var closers []io.Closer
	closeAll := func() {
		for i := len(closers) - 1; i >= 0; i-- {
			if closers[i] != nil {
				_ = closers[i].Close()
			}
		}
	}

	// RFC 9110 §8.4: encodings are listed in the order applied; decode outermost-first (reverse order).
	for i := len(encodings) - 1; i >= 0; i-- {
		next, cl, empty, err := wrapSingleDecompressLayer(cur, encodings[i])
		if err != nil {
			closeAll()
			return nil, false, err
		}
		if empty {
			closeAll()
			return nil, true, nil
		}
		if cl != nil {
			closers = append(closers, cl)
		}
		if i > 0 {
			next = &layerRatioGuardReader{r: next, wire: cr}
		}
		cur = next
	}

	probeOut := make([]byte, decompressProbeBytes)
	var outN int
	var outErr error
	for {
		outN, outErr = cur.Read(probeOut)
		if outN > 0 {
			break
		}
		if outErr == io.EOF {
			closeAll()
			return nil, true, nil
		}
		if outErr != nil {
			closeAll()
			return nil, false, outErr
		}
	}

	bdr := &boundedDecompressReader{
		dec:        cur,
		decClosers: closers,
		cr:         cr,
		firstChunk: probeOut[:outN],
		firstEOF:   outErr == io.EOF,
		totalOut:   int64(outN),
	}
	if bdr.totalOut >= ratioCheckMinOutputBytes && bdr.totalOut/maxDecompressionRatio > cr.n {
		_ = bdr.Close()
		return nil, false, ErrDecompressionBomb
	}
	if outErr != nil && outErr != io.EOF {
		_ = bdr.Close()
		return nil, false, outErr
	}
	return bdr, false, nil
}

// NewUpstreamDecompressReader wraps a single-layer non-negotiated compressed upstream response body.
func NewUpstreamDecompressReader(body io.Reader, encoding string) (io.ReadCloser, bool, error) {
	return NewUpstreamDecompressChain(body, []string{encoding})
}

var gzipWriterPool = sync.Pool{
	New: func() any {
		w, _ := gzip.NewWriterLevel(io.Discard, gzip.BestSpeed)
		return w
	},
}

// ShouldCompressContentType determines whether an uncompressed response MIME type benefits from
// streaming gzip paired with native browser DecompressionStream('gzip').
func ShouldCompressContentType(ct string, contentLen int64) bool {
	if contentLen >= 0 && contentLen < 1024 {
		return false
	}
	mime := strings.ToLower(strings.TrimSpace(strings.Split(ct, ";")[0]))
	if mime == "" {
		return false
	}
	if mime == "text/event-stream" {
		return false // Never buffer SSE streams!
	}
	if strings.HasPrefix(mime, "text/") {
		return true
	}
	switch mime {
	case "application/json", "application/javascript", "application/ecmascript",
		"application/xml", "application/xhtml+xml", "application/wasm",
		"image/svg+xml", "application/manifest+json":
		return true
	default:
		return strings.HasSuffix(mime, "+json") || strings.HasSuffix(mime, "+xml")
	}
}

// StreamingGzipWriter wraps a destination io.Writer with pooled gzip.BestSpeed compression
// and flushes after every Write so NDJSON, streaming logs, and chunked APIs never stall!
type StreamingGzipWriter struct {
	gz     *gzip.Writer
	closed bool
}

func NewStreamingGzipWriter(dst io.Writer) *StreamingGzipWriter {
	gz := gzipWriterPool.Get().(*gzip.Writer)
	gz.Reset(dst)
	return &StreamingGzipWriter{gz: gz}
}

func (w *StreamingGzipWriter) Write(p []byte) (int, error) {
	if w.closed {
		return 0, io.ErrClosedPipe
	}
	n, err := w.gz.Write(p)
	if err != nil {
		return n, err
	}
	if ferr := w.gz.Flush(); ferr != nil {
		return n, ferr
	}
	return n, nil
}

func (w *StreamingGzipWriter) Close() error {
	if w.closed {
		return nil
	}
	w.closed = true
	err := w.gz.Close()
	w.gz.Reset(io.Discard)
	gzipWriterPool.Put(w.gz)
	w.gz = nil
	return err
}

func (w *StreamingGzipWriter) Abort() {
	if w.closed {
		return
	}
	w.closed = true
	w.gz.Reset(io.Discard)
	gzipWriterPool.Put(w.gz)
	w.gz = nil
}
