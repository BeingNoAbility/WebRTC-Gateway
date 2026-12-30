package proxy

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"log/slog"
	"net"
	"net/url"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

const proxyErrorLogInterval = 5 * time.Second

// Monotonic epoch immune to wall-clock NTP backward jumps (REVIEW_GUIDELINES §4.4).
var proxyLogGateEpoch = time.Now()

// errorLogGate is a lock-free, zero-allocation rate limiter for operational error logs.
type errorLogGate struct {
	lastMonoNano atomic.Int64
	suppressed   atomic.Int64
}

func (g *errorLogGate) allow(interval time.Duration) (bool, int64) {
	now := time.Since(proxyLogGateEpoch).Nanoseconds() + 1
	return g.allowAt(now, interval)
}

func (g *errorLogGate) allowAt(nowNano int64, interval time.Duration) (bool, int64) {
	for {
		prev := g.lastMonoNano.Load()
		if prev != 0 && nowNano >= prev && nowNano-prev < interval.Nanoseconds() {
			g.suppressed.Add(1)
			return false, 0
		}
		if g.lastMonoNano.CompareAndSwap(prev, nowNano) {
			return true, g.suppressed.Swap(0)
		}
	}
}

func sanitizeProxyLogText(s string, maxLen int) string {
	if maxLen <= 0 || s == "" {
		return ""
	}
	grow := len(s)
	if grow > maxLen {
		grow = maxLen
	}
	var b strings.Builder
	b.Grow(grow)
	for _, r := range s {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) {
			r = ' '
		}
		rl := utf8.RuneLen(r)
		if rl < 0 {
			rl = utf8.RuneLen(utf8.RuneError)
			r = utf8.RuneError
		}
		if b.Len()+rl > maxLen {
			break
		}
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
}

// summarizeUpstreamError classifies upstream transport failures safely without echoing URLs,
// query strings, credentials, or raw headers.
func summarizeUpstreamError(err error) string {
	if err == nil {
		return "unknown error"
	}
	var unknownAuth x509.UnknownAuthorityError
	var certInvalid x509.CertificateInvalidError
	var hostErr x509.HostnameError
	var tlsRecErr tls.RecordHeaderError
	if errors.As(err, &unknownAuth) || errors.As(err, &certInvalid) || errors.As(err, &hostErr) {
		return "TLS certificate verification failed (hint: set -insecure-target for self-signed LAN HTTPS)"
	}
	if errors.As(err, &tlsRecErr) {
		return "TLS handshake failed (target may be plain HTTP rather than HTTPS)"
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "upstream request timed out"
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return "upstream connection timed out"
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return "upstream DNS lookup failed: " + sanitizeProxyLogText(dnsErr.Err, 80)
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) {
		cause := ""
		if opErr.Err != nil {
			cause = sanitizeProxyLogText(opErr.Err.Error(), 80)
		}
		if cause != "" {
			return "upstream " + sanitizeProxyLogText(opErr.Op, 24) + " error: " + cause
		}
		return "upstream " + sanitizeProxyLogText(opErr.Op, 24) + " error"
	}
	// Unwrap nested *url.Error wrappers so query strings or userinfo are never logged.
	cur := err
	for range 8 {
		var urlErr *url.Error
		if !errors.As(cur, &urlErr) || urlErr.Err == nil || errors.Is(urlErr.Err, cur) {
			break
		}
		cur = urlErr.Err
	}
	return sanitizeProxyLogText(cur.Error(), 120)
}

func logUpstreamFailure(gate *errorLogGate, component, targetHostPort string, err error) {
	if gate == nil {
		return
	}
	ok, sup := gate.allow(proxyErrorLogInterval)
	if !ok {
		return
	}
	summary := summarizeUpstreamError(err)
	target := sanitizeProxyLogText(targetHostPort, 128)
	if sup > 0 {
		slog.Warn("Upstream request failed", "component", component, "target", target, "reason", summary, "suppressed", sup)
		return
	}
	slog.Warn("Upstream request failed", "component", component, "target", target, "reason", summary)
}
