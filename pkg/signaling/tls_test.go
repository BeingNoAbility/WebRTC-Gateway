package signaling

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"log/slog"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeTempSelfSignedCert(t *testing.T, dir, cn string) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{cn},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}

	certPath := filepath.Join(dir, "cert.pem")
	keyPath := filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	return certPath, keyPath
}

func TestGenerateSelfSignedCert_NoPrivateLANIPLeak(t *testing.T) {
	cert, err := GenerateSelfSignedCert("portal.example.com", "*.sandbox.example.net")
	if err != nil {
		t.Fatalf("GenerateSelfSignedCert: %v", err)
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	// Must contain ONLY loopback IPs (127.0.0.1, ::1) — NEVER leak host LAN/Docker/VPN IPs!
	for _, ip := range leaf.IPAddresses {
		if !ip.IsLoopback() {
			t.Fatalf("privacy leak: non-loopback IP %s found in self-signed SAN", ip)
		}
	}
	hasPortal := false
	for _, dns := range leaf.DNSNames {
		if dns == "portal.example.com" {
			hasPortal = true
		}
	}
	if !hasPortal {
		t.Fatalf("expected portal.example.com in DNSNames, got %v", leaf.DNSNames)
	}
}

func TestReloadingCertProvider_HotReload(t *testing.T) {
	dir := t.TempDir()
	certPath, keyPath := writeTempSelfSignedCert(t, dir, "first.example.com")

	prov, err := NewReloadingCertProvider(certPath, keyPath)
	if err != nil {
		t.Fatalf("NewReloadingCertProvider: %v", err)
	}
	c1, err := prov.GetCertificate(nil)
	if err != nil {
		t.Fatal(err)
	}
	leaf1, _ := x509.ParseCertificate(c1.Certificate[0])
	if leaf1.Subject.CommonName != "first.example.com" {
		t.Fatalf("got CN %q, want first.example.com", leaf1.Subject.CommonName)
	}

	// Overwrite cert with newer mtime & force reload check window.
	writeTempSelfSignedCert(t, dir, "rotated.example.com")
	future := time.Now().Add(5 * time.Second)
	_ = os.Chtimes(certPath, future, future)
	_ = os.Chtimes(keyPath, future, future)

	prov.mu.Lock()
	prov.lastCheck = time.Time{}
	prov.mu.Unlock()

	c2, err := prov.GetCertificate(nil)
	if err != nil {
		t.Fatal(err)
	}
	leaf2, _ := x509.ParseCertificate(c2.Certificate[0])
	if leaf2.Subject.CommonName != "rotated.example.com" {
		t.Fatalf("expected hot-reloaded CN rotated.example.com, got %q", leaf2.Subject.CommonName)
	}

	// P2-9: Atomic symlink/rename replacement within the exact same mtime & equal CN length
	// (different inode) MUST STILL trigger hot-reload via os.SameFile!
	origInfo, err := os.Stat(certPath)
	if err != nil {
		t.Fatal(err)
	}
	origMtime := origInfo.ModTime()
	tmpDir := t.TempDir()
	tmpCert, tmpKey := writeTempSelfSignedCert(t, tmpDir, "atomic2.example.com")
	_ = os.Chtimes(tmpCert, origMtime, origMtime)
	_ = os.Chtimes(tmpKey, origMtime, origMtime)
	if err := os.Rename(tmpCert, certPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmpKey, keyPath); err != nil {
		t.Fatal(err)
	}
	_ = os.Chtimes(certPath, origMtime, origMtime)
	_ = os.Chtimes(keyPath, origMtime, origMtime)

	prov.mu.Lock()
	prov.lastCheck = time.Time{}
	prov.mu.Unlock()

	c3, err := prov.GetCertificate(nil)
	if err != nil {
		t.Fatal(err)
	}
	leaf3, _ := x509.ParseCertificate(c3.Certificate[0])
	if leaf3.Subject.CommonName != "atomic2.example.com" {
		t.Fatalf("P2-9 regression: same-mtime atomic inode replacement did not hot-reload, got CN %q", leaf3.Subject.CommonName)
	}
}

func writeTempCertWithParams(t *testing.T, dir, cn string, dnsNames []string, notBefore, notAfter time.Time) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     dnsNames,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPath := filepath.Join(dir, "cert.pem")
	keyPath := filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	return certPath, keyPath
}

func TestRound8_CertValidationAndHotReloadRejectsInvalid(t *testing.T) {
	now := time.Now()

	// 1. Expired leaf cert MUST fail closed on initial load.
	expDir := t.TempDir()
	expCert, expKey := writeTempCertWithParams(t, expDir, "expired.example.com", []string{"portal.example.com"}, now.Add(-2*time.Hour), now.Add(-time.Hour))
	if _, err := NewReloadingCertProvider(expCert, expKey, "portal.example.com"); err == nil {
		t.Fatal("A9 regression: expired certificate must be rejected on startup/-check")
	}

	// 2. Not-yet-valid leaf cert MUST fail closed on initial load.
	futureDir := t.TempDir()
	futCert, futKey := writeTempCertWithParams(t, futureDir, "future.example.com", []string{"portal.example.com"}, now.Add(time.Hour), now.Add(2*time.Hour))
	if _, err := NewReloadingCertProvider(futCert, futKey, "portal.example.com"); err == nil {
		t.Fatal("A9 regression: not-yet-valid certificate must be rejected on startup/-check")
	}

	// 3. SAN mismatch MUST fail closed when expectedHosts are supplied.
	sanDir := t.TempDir()
	sanCert, sanKey := writeTempCertWithParams(t, sanDir, "wrong.example.com", []string{"wrong.example.com"}, now.Add(-time.Hour), now.Add(time.Hour))
	if _, err := NewReloadingCertProvider(sanCert, sanKey, "portal.example.com", "sbx-probe.sandbox.example.net"); err == nil {
		t.Fatal("A9 regression: SAN-mismatched certificate must be rejected")
	}

	// 4. Valid portal + wildcard sandbox SAN passes, and hot-reloading an expired replacement keeps the active cert intact!
	okDir := t.TempDir()
	okCert, okKey := writeTempCertWithParams(
		t,
		okDir,
		"portal.example.com",
		[]string{"portal.example.com", "*.sandbox.example.net"},
		now.Add(-time.Hour),
		now.Add(2*time.Hour),
	)
	prov, err := NewReloadingCertProvider(okCert, okKey, "portal.example.com", "sbx-probe.sandbox.example.net")
	if err != nil {
		t.Fatalf("expected valid multi-SAN cert to pass, got: %v", err)
	}

	// Overwrite with an expired cert and force reload check; active cert MUST remain portal.example.com.
	writeTempCertWithParams(
		t,
		okDir,
		"bad-rotated.example.com",
		[]string{"portal.example.com", "*.sandbox.example.net"},
		now.Add(-3*time.Hour),
		now.Add(-time.Hour),
	)
	futureMtime := now.Add(10 * time.Second)
	_ = os.Chtimes(okCert, futureMtime, futureMtime)
	_ = os.Chtimes(okKey, futureMtime, futureMtime)
	prov.mu.Lock()
	prov.lastCheck = time.Time{}
	prov.mu.Unlock()

	active, err := prov.GetCertificate(nil)
	if err != nil {
		t.Fatalf("GetCertificate should continue serving previous valid cert: %v", err)
	}
	if active.Leaf == nil || active.Leaf.Subject.CommonName != "portal.example.com" {
		t.Fatalf("A9 regression: hot-reload must reject expired replacement and preserve active cert, got leaf=%v", active.Leaf)
	}
}

func TestBB002_HotReloadEmitsInfoLogWithoutKeyLeak(t *testing.T) {
	var logBuf bytes.Buffer
	prevLogger := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelInfo})))
	t.Cleanup(func() { slog.SetDefault(prevLogger) })

	now := time.Now().UTC().Truncate(time.Second)
	dir := t.TempDir()
	certPath, keyPath := writeTempCertWithParams(
		t,
		dir,
		"initial.example.com",
		[]string{"portal.example.com"},
		now.Add(-time.Hour),
		now.Add(2*time.Hour),
	)

	prov, err := NewReloadingCertProvider(certPath, keyPath, "portal.example.com")
	if err != nil {
		t.Fatalf("NewReloadingCertProvider: %v", err)
	}
	// Initial load must NOT emit a hot-reload log.
	if strings.Contains(logBuf.String(), "TLS cert hot-reloaded") {
		t.Fatalf("initial startup load must not log hot-reloaded, got: %s", logBuf.String())
	}

	// Rotate to a new valid certificate and force reload check.
	rotatedNotAfter := now.Add(48 * time.Hour)
	writeTempCertWithParams(
		t,
		dir,
		"rotated.example.com",
		[]string{"portal.example.com"},
		now.Add(-time.Hour),
		rotatedNotAfter,
	)
	futureMtime := now.Add(10 * time.Second)
	_ = os.Chtimes(certPath, futureMtime, futureMtime)
	_ = os.Chtimes(keyPath, futureMtime, futureMtime)
	prov.mu.Lock()
	prov.lastCheck = time.Time{}
	prov.mu.Unlock()

	cur, err := prov.GetCertificate(nil)
	if err != nil {
		t.Fatalf("GetCertificate after rotation: %v", err)
	}
	if cur == nil || cur.Leaf == nil {
		t.Fatal("expected reloaded certificate with parsed Leaf")
	}

	gotLog := logBuf.String()
	wantSerial := "serial=" + cur.Leaf.SerialNumber.Text(16)
	wantNotAfter := "not_after=" + rotatedNotAfter.UTC().Format(time.RFC3339)
	for _, want := range []string{
		"level=INFO",
		`msg="TLS cert hot-reloaded"`,
		"component=signal",
		wantSerial,
		wantNotAfter,
	} {
		if !strings.Contains(gotLog, want) {
			t.Fatalf("BB-002 regression: hot-reload log missing %q, got:\n%s", want, gotLog)
		}
	}

	// Negative security check: ZERO private key or raw PEM leakage in logs.
	rawKey, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"PRIVATE KEY", "BEGIN CERTIFICATE", string(rawKey)} {
		if strings.Contains(gotLog, forbidden) {
			t.Fatalf("BB-002 security regression: log leaked PEM/key material (%q)", forbidden)
		}
	}

	// Negative check: failed hot-reload (expired replacement) emits WARN and MUST NOT emit a second INFO hot-reloaded line.
	logBuf.Reset()
	writeTempCertWithParams(
		t,
		dir,
		"expired-rotated.example.com",
		[]string{"portal.example.com"},
		now.Add(-3*time.Hour),
		now.Add(-time.Hour),
	)
	futureMtime2 := now.Add(20 * time.Second)
	_ = os.Chtimes(certPath, futureMtime2, futureMtime2)
	_ = os.Chtimes(keyPath, futureMtime2, futureMtime2)
	prov.mu.Lock()
	prov.lastCheck = time.Time{}
	prov.mu.Unlock()

	if _, err := prov.GetCertificate(nil); err != nil {
		t.Fatalf("GetCertificate on expired replacement: %v", err)
	}
	failedLog := logBuf.String()
	if !strings.Contains(failedLog, "level=WARN") || !strings.Contains(failedLog, "TLS cert hot-reload failed") {
		t.Fatalf("expected WARN log on failed hot-reload, got:\n%s", failedLog)
	}
	if strings.Contains(failedLog, "TLS cert hot-reloaded") {
		t.Fatalf("failed hot-reload must not emit INFO hot-reloaded log, got:\n%s", failedLog)
	}
}
