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
)

const (
	// Keep Agent-side decompression bomb guard aligned with browser SW decompress_pipeline.ts.
	maxDecompressionRatio    int64 = 1024
	ratioCheckMinOutputBytes int64 = 16 * 1024 * 1024 // 16 MiB
	decompressProbeBytes           = 4096
)

var ErrDecompressionBomb = errors.New("proxy: decompression bomb detected (expansion ratio exceeded)")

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
// expansion-ratio bomb guard as the browser Service Worker decompression pipeline.
type boundedDecompressReader struct {
	dec        io.Reader
	decCloser  io.Closer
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
	if b.decCloser != nil {
		err := b.decCloser.Close()
		b.decCloser = nil
		return err
	}
	return nil
}

// NewUpstreamDecompressReader wraps a non-negotiated compressed upstream response body
// (`br`, `deflate` [zlib RFC 1950 with raw RFC 1951 fallback], or `gzip`/`x-gzip`) with a
// bounded streaming decompressor. It uses a single reusable bufio.Reader to peek the header
// (never discarding bytes on 1-byte chunks or raw-deflate fallback) and decodes the first
// chunk before headers are sent so empty chunked bodies close cleanly (`isEmpty=true`) and
// malformed compression headers fail early with 502 instead of truncating a 200 response.
// Ownership of closing `body` remains with the caller.
func NewUpstreamDecompressReader(body io.Reader, encoding string) (io.ReadCloser, bool, error) {
	br := bufio.NewReaderSize(body, decompressProbeBytes)
	hdr, peekErr := br.Peek(2)
	if len(hdr) == 0 {
		if peekErr == io.EOF {
			return nil, true, nil
		}
		if peekErr != nil {
			return nil, false, peekErr
		}
	} else if peekErr != nil && peekErr != io.EOF {
		return nil, false, peekErr
	}

	enc := strings.ToLower(strings.TrimSpace(encoding))
	cr := &countingReader{r: br}
	var dec io.Reader
	var decCloser io.Closer

	switch enc {
	case "gzip", "x-gzip":
		gr, err := gzip.NewReader(cr)
		if err != nil {
			return nil, false, err
		}
		dec = gr
		decCloser = gr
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
			zr, err := zlib.NewReader(cr)
			if err != nil {
				return nil, false, err
			}
			dec = zr
			decCloser = zr
		} else {
			fr := flate.NewReader(cr)
			dec = fr
			decCloser = fr
		}
	case "br":
		dec = brotli.NewReader(cr)
	default:
		return nil, false, errors.New("proxy: unsupported upstream content-encoding")
	}

	probeOut := make([]byte, decompressProbeBytes)
	var outN int
	var outErr error
	for {
		outN, outErr = dec.Read(probeOut)
		if outN > 0 {
			break
		}
		if outErr == io.EOF {
			if decCloser != nil {
				_ = decCloser.Close()
			}
			return nil, true, nil
		}
		if outErr != nil {
			if decCloser != nil {
				_ = decCloser.Close()
			}
			return nil, false, outErr
		}
	}

	bdr := &boundedDecompressReader{
		dec:        dec,
		decCloser:  decCloser,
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
