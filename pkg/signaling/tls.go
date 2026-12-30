package signaling

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"os"
	"strings"
	"sync"
	"time"
)

// GenerateSelfSignedCert generates an in-memory ECDSA P-256 certificate strictly scoped to
// loopback + explicitly supplied DNS SANs (never leaking LAN/Docker/VPN interface IPs).
func GenerateSelfSignedCert(extraDNSNames ...string) (tls.Certificate, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("generate private key: %w", err)
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("generate serial: %w", err)
	}

	dnsNames := []string{"localhost", "*.localhost"}
	seen := map[string]bool{"localhost": true, "*.localhost": true}
	for _, name := range extraDNSNames {
		if name != "" && !seen[name] {
			seen[name] = true
			dnsNames = append(dnsNames, name)
		}
	}

	template := x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			Organization: []string{"WebRTC Gateway"},
			CommonName:   "localhost",
		},
		NotBefore:             time.Now().Add(-1 * time.Hour),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              dnsNames,
		IPAddresses: []net.IP{
			net.ParseIP("127.0.0.1"),
			net.ParseIP("::1"),
		},
	}

	derBytes, err := x509.CreateCertificate(rand.Reader, &template, &template, &priv.PublicKey, priv)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("create certificate: %w", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: derBytes})
	privBytes, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("marshal ec private key: %w", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: privBytes})
	return tls.X509KeyPair(certPEM, keyPEM)
}

// ReloadingCertProvider hot-reloads custom TLS cert/key files when inode, mtime, or size changes,
// serializing reload probes to prevent concurrent handshake stampedes.
type ReloadingCertProvider struct {
	certPath      string
	keyPath       string
	expectedHosts []string

	reloadMu  sync.Mutex
	mu        sync.RWMutex
	cert      *tls.Certificate
	certInfo  os.FileInfo
	keyInfo   os.FileInfo
	lastCheck time.Time
}

func validateLeafCertificate(cert *tls.Certificate, expectedHosts []string, now time.Time) (*x509.Certificate, error) {
	if cert == nil || len(cert.Certificate) == 0 {
		return nil, fmt.Errorf("TLS certificate chain is empty")
	}
	leaf := cert.Leaf
	if leaf == nil {
		var err error
		leaf, err = x509.ParseCertificate(cert.Certificate[0])
		if err != nil {
			return nil, fmt.Errorf("parse TLS leaf certificate: %w", err)
		}
	}
	if now.Before(leaf.NotBefore) {
		return nil, fmt.Errorf("TLS certificate is not yet valid (NotBefore=%s)", leaf.NotBefore.UTC().Format(time.RFC3339))
	}
	if now.After(leaf.NotAfter) {
		return nil, fmt.Errorf("TLS certificate has expired (NotAfter=%s)", leaf.NotAfter.UTC().Format(time.RFC3339))
	}
	for _, host := range expectedHosts {
		h := strings.TrimSpace(host)
		if h == "" {
			continue
		}
		if err := leaf.VerifyHostname(h); err != nil {
			return nil, fmt.Errorf("TLS certificate SAN/hostname mismatch for %q: %w", h, err)
		}
	}
	return leaf, nil
}

func NewReloadingCertProvider(certPath, keyPath string, expectedHosts ...string) (*ReloadingCertProvider, error) {
	hosts := append([]string(nil), expectedHosts...)
	p := &ReloadingCertProvider{
		certPath:      certPath,
		keyPath:       keyPath,
		expectedHosts: hosts,
	}
	if err := p.reload(); err != nil {
		return nil, err
	}
	return p, nil
}

func readFileWithStat(path string) (_ []byte, _ os.FileInfo, retErr error) {
	f, err := os.Open(path) // #nosec G304 -- operator-configured TLS cert/key path
	if err != nil {
		return nil, nil, err
	}
	defer func() {
		if cerr := f.Close(); cerr != nil && retErr == nil {
			retErr = cerr
		}
	}()
	fi, err := f.Stat()
	if err != nil {
		return nil, nil, err
	}
	raw, err := io.ReadAll(f)
	if err != nil {
		return nil, nil, err
	}
	return raw, fi, nil
}

func (p *ReloadingCertProvider) reload() error {
	certPEM, cs, err := readFileWithStat(p.certPath)
	if err != nil {
		return err
	}
	keyPEM, ks, err := readFileWithStat(p.keyPath)
	if err != nil {
		return err
	}
	loaded, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return err
	}
	leaf, err := validateLeafCertificate(&loaded, p.expectedHosts, time.Now())
	if err != nil {
		return err
	}
	loaded.Leaf = leaf
	p.mu.Lock()
	p.cert = &loaded
	p.certInfo = cs
	p.keyInfo = ks
	p.lastCheck = time.Now()
	p.mu.Unlock()
	return nil
}

func certFileChanged(prev, cur os.FileInfo) bool {
	if prev == nil || cur == nil {
		return true
	}
	return !os.SameFile(prev, cur) || !cur.ModTime().Equal(prev.ModTime()) || cur.Size() != prev.Size()
}

func (p *ReloadingCertProvider) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	p.mu.RLock()
	cur := p.cert
	stale := time.Since(p.lastCheck) > 30*time.Second
	p.mu.RUnlock()

	if !stale {
		return cur, nil
	}

	p.reloadMu.Lock()
	defer p.reloadMu.Unlock()

	p.mu.RLock()
	cur = p.cert
	stale = time.Since(p.lastCheck) > 30*time.Second
	ci, ki := p.certInfo, p.keyInfo
	p.mu.RUnlock()
	if !stale {
		return cur, nil
	}

	cs, cerr := os.Stat(p.certPath)
	ks, kerr := os.Stat(p.keyPath)
	if cerr != nil || kerr != nil {
		slog.Warn("TLS cert stat failed (keeping active cert)", "component", "signal", "cert_err", cerr, "key_err", kerr)
		p.mu.Lock()
		p.lastCheck = time.Now()
		p.mu.Unlock()
		return cur, nil
	}
	if certFileChanged(ci, cs) || certFileChanged(ki, ks) {
		if err := p.reload(); err != nil {
			slog.Warn("TLS cert hot-reload failed (keeping active cert)", "component", "signal", "err", err)
			p.mu.Lock()
			p.lastCheck = time.Now()
			p.mu.Unlock()
			return cur, nil
		}
		p.mu.RLock()
		cur = p.cert
		p.mu.RUnlock()
		if cur != nil && cur.Leaf != nil {
			serial := ""
			if cur.Leaf.SerialNumber != nil {
				serial = cur.Leaf.SerialNumber.Text(16)
			}
			slog.Info("TLS cert hot-reloaded",
				"component", "signal",
				"serial", serial,
				"not_after", cur.Leaf.NotAfter.UTC().Format(time.RFC3339),
			)
		}
		return cur, nil
	}

	p.mu.Lock()
	p.lastCheck = time.Now()
	p.mu.Unlock()
	return cur, nil
}
