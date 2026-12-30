package agent

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"webrtc-gateway/pkg/signaling"
	"webrtc-gateway/pkg/state"
)

func decodeStrictBase64URL(s string) ([]byte, error) {
	return signaling.DecodeStrictBase64URL(s)
}

const (
	// PKHashChars is the 22-char base64url prefix of SHA-256(pk) (132 bits).
	PKHashChars = 22
	// CapabilityVersion is the current V7 Ed25519 capability token version.
	CapabilityVersion = 7
)

// Identity holds an Agent's persistent Ed25519 keypair used for signaling node ownership,
// anti-MITM structured SDP transcript signatures, and capability tokens.
type Identity struct {
	PublicKey  ed25519.PublicKey
	PrivateKey ed25519.PrivateKey
	KeyPath    string // non-empty for persistent identities (used to derive sibling state file)
}

// GenerateEphemeralIdentity creates a fresh in-memory Ed25519 keypair.
func GenerateEphemeralIdentity() (*Identity, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return &Identity{PublicKey: pub, PrivateKey: priv}, nil
}

func loadIdentityFromFile(cleanPath, origPath string) (*Identity, error) {
	f, err := os.Open(cleanPath) // #nosec G304 -- operator-configured persistent Ed25519 identity key path
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	if runtime.GOOS != "windows" {
		if fi, serr := f.Stat(); serr == nil && fi.Mode().Perm()&0077 != 0 {
			slog.Warn("Identity key has overly broad permissions; recommend chmod 0600",
				"component", "agent", "path", origPath, "mode", fmt.Sprintf("%04o", fi.Mode().Perm()))
		}
	}
	raw, err := io.ReadAll(f)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		return nil, fmt.Errorf("invalid PEM in identity key %q", origPath)
	}
	parsed, perr := x509.ParsePKCS8PrivateKey(block.Bytes)
	if perr != nil {
		return nil, fmt.Errorf("parse PKCS8 key %q: %w", origPath, perr)
	}
	priv, ok := parsed.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("identity key %q is not Ed25519", origPath)
	}
	pub := priv.Public().(ed25519.PublicKey)
	return &Identity{PublicKey: pub, PrivateKey: priv, KeyPath: origPath}, nil
}

// LoadIdentityIfExists reads and validates an existing Ed25519 PKCS#8 PEM private key without
// creating or modifying any files on disk. Returns (nil, false, nil) when keyPath does not exist.
func LoadIdentityIfExists(keyPath string) (*Identity, bool, error) {
	cleanPath := filepath.Clean(keyPath)
	id, err := loadIdentityFromFile(cleanPath, keyPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, false, nil
		}
		return nil, false, err
	}
	return id, true, nil
}

// LoadOrCreateIdentity loads an Ed25519 PKCS#8 PEM private key from keyPath, or atomically
// creates and fsyncs a new one under a sibling file lock if the file does not exist.
func LoadOrCreateIdentity(keyPath string) (*Identity, error) {
	cleanPath := filepath.Clean(keyPath)
	if id, err := loadIdentityFromFile(cleanPath, keyPath); err == nil {
		return id, nil
	} else if !os.IsNotExist(err) {
		return nil, err
	}

	var result *Identity
	err := state.WithFileLock(cleanPath+".lock", func() error {
		// Re-check under file lock in case a concurrent process created the identity first.
		if id, lerr := loadIdentityFromFile(cleanPath, keyPath); lerr == nil {
			result = id
			return nil
		} else if !os.IsNotExist(lerr) {
			return lerr
		}

		id, gerr := GenerateEphemeralIdentity()
		if gerr != nil {
			return gerr
		}
		der, merr := x509.MarshalPKCS8PrivateKey(id.PrivateKey)
		if merr != nil {
			return merr
		}
		pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
		if werr := state.WriteAtomic(cleanPath, pemBytes, 0600); werr != nil {
			return werr
		}
		id.KeyPath = keyPath
		result = id
		return nil
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

// PublicKeyBase64 returns the raw 32-byte Ed25519 public key encoded as base64url (no padding).
func (id *Identity) PublicKeyBase64() string {
	return base64.RawURLEncoding.EncodeToString(id.PublicKey)
}

// PKHash returns the 22-char base64url SHA-256 fingerprint pinned in URLs (#node?pk=<hash>).
func (id *Identity) PKHash() string {
	return PKHashFromPublicKey(id.PublicKey)
}

func PKHashFromPublicKey(pk ed25519.PublicKey) string {
	sum := sha256.Sum256(pk)
	return base64.RawURLEncoding.EncodeToString(sum[:])[:PKHashChars]
}

// SignAnswerTranscript signs the length-prefixed structured Offer/Answer transcript with Pure Ed25519.
func (id *Identity) SignAnswerTranscript(nodeID, visitorNonce string, offer, answer *signaling.SessionDescriptor) (string, error) {
	transcript, err := EncodeAnswerTranscript(nodeID, visitorNonce, offer, answer)
	if err != nil {
		return "", err
	}
	sig := ed25519.Sign(id.PrivateKey, transcript)
	return base64.RawURLEncoding.EncodeToString(sig), nil
}

// VerifyAnswerTranscript verifies an Agent's Pure Ed25519 structured Offer/Answer transcript signature.
func VerifyAnswerTranscript(pkB64, nodeID, visitorNonce string, offer, answer *signaling.SessionDescriptor, sigB64 string) (ed25519.PublicKey, error) {
	pkBytes, err := decodeStrictBase64URL(pkB64)
	if err != nil || len(pkBytes) != ed25519.PublicKeySize || signaling.IsSmallOrderEd25519PublicKey(pkBytes) {
		return nil, errors.New("invalid Ed25519 public key")
	}
	sigBytes, err := decodeStrictBase64URL(sigB64)
	if err != nil || len(sigBytes) != ed25519.SignatureSize {
		return nil, errors.New("invalid Ed25519 signature")
	}
	transcript, err := EncodeAnswerTranscript(nodeID, visitorNonce, offer, answer)
	if err != nil {
		return nil, err
	}
	pk := ed25519.PublicKey(pkBytes)
	if !ed25519.Verify(pk, transcript, sigBytes) {
		return nil, errors.New("answer transcript signature invalid")
	}
	return pk, nil
}

// CapabilityPayload defines a revocable, path-scoped, optionally read-only share token.
type CapabilityPayload struct {
	V          int    `json:"v"`
	JTI        string `json:"jti"`
	Node       string `json:"node"`
	Exp        int64  `json:"exp"`
	PathPrefix string `json:"path_prefix,omitempty"`
	Readonly   bool   `json:"readonly,omitempty"`
	MaxConns   int    `json:"max_conns,omitempty"`
}

// NormalizeAndValidateCapPathPrefix canonicalizes and strictly validates a capability token
// path prefix (Fail-Closed). It rejects dot-segments (`.` / `..` / `.;` / `..;` including
// percent-encoded forms), duplicate slashes (`//`), backslashes, query/fragment delimiters,
// and control characters so a minted prefix can never silently widen scope during runtime
// path normalization.
func NormalizeAndValidateCapPathPrefix(raw string) (string, error) {
	if len(raw) > 512 {
		return "", errors.New("capability path_prefix exceeds 512 bytes")
	}
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c < 0x20 || c == 0x7f {
			return "", errors.New("capability path_prefix contains forbidden control character")
		}
	}
	p := strings.Trim(raw, " ")
	if p == "" {
		return "", nil
	}
	if strings.ContainsAny(p, "\\?#") {
		return "", errors.New("capability path_prefix contains forbidden character (\\, ?, or #)")
	}
	if strings.Contains(p, "//") {
		return "", errors.New("capability path_prefix must not contain empty path segments (//)")
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	if len(p) > 512 {
		return "", errors.New("capability path_prefix exceeds 512 bytes")
	}
	if len(p) > 1 && strings.HasSuffix(p, "/") {
		p = strings.TrimSuffix(p, "/")
	}
	if p == "/" {
		return "/", nil
	}
	for _, seg := range strings.Split(strings.TrimPrefix(p, "/"), "/") {
		if seg == "" || seg == "." || seg == ".." || strings.HasPrefix(seg, ".;") || strings.HasPrefix(seg, "..;") {
			return "", fmt.Errorf("capability path_prefix contains forbidden path segment %q", seg)
		}
		if strings.ContainsRune(seg, '%') {
			unesc := decodeKnownPercentHex(seg)
			if unesc == "." || unesc == ".." || strings.HasPrefix(unesc, ".;") || strings.HasPrefix(unesc, "..;") ||
				strings.ContainsAny(unesc, "/\\?#") {
				return "", fmt.Errorf("capability path_prefix contains forbidden percent-encoded segment %q", seg)
			}
			for i := 0; i < len(unesc); i++ {
				if unesc[i] < 0x20 || unesc[i] == 0x7f {
					return "", fmt.Errorf("capability path_prefix contains forbidden percent-encoded control character in %q", seg)
				}
			}
		}
	}
	if path.Clean(p) != p {
		return "", fmt.Errorf("capability path_prefix %q is not canonical", raw)
	}
	return p, nil
}

// decodeKnownPercentHex decodes every valid %XX hex pair while leaving bare/malformed `%`
// (such as literal `/100%`) untouched, preventing mixed malformed escapes like `/%2e%2e%ZZ`
// from bypassing percent-decoded segment validation.
func decodeKnownPercentHex(s string) string {
	var sb strings.Builder
	sb.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			hi, ok1 := fromHexNibble(s[i+1])
			lo, ok2 := fromHexNibble(s[i+2])
			if ok1 && ok2 {
				sb.WriteByte((hi << 4) | lo)
				i += 2
				continue
			}
		}
		sb.WriteByte(s[i])
	}
	return sb.String()
}

func fromHexNibble(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	default:
		return 0, false
	}
}

// MintCapability signs a CapabilityPayload with Agent's Pure Ed25519 private key.
func (id *Identity) MintCapability(p CapabilityPayload) (string, error) {
	if p.V == 0 {
		p.V = CapabilityVersion
	}
	if p.JTI == "" || p.Node == "" || p.Exp <= 0 {
		return "", errors.New("capability requires jti, node, and exp")
	}
	if len(p.JTI) > maxCapabilityJTILen {
		return "", errors.New("capability jti exceeds maximum length")
	}
	if p.MaxConns < 0 {
		return "", errors.New("capability max_conns cannot be negative")
	}
	if strings.ContainsAny(p.JTI, "\x00\r\n\\") {
		return "", errors.New("capability jti contains forbidden control or backslash characters")
	}
	normPrefix, err := NormalizeAndValidateCapPathPrefix(p.PathPrefix)
	if err != nil {
		return "", err
	}
	p.PathPrefix = normPrefix
	rawJSON, err := json.Marshal(p)
	if err != nil {
		return "", err
	}
	if len(rawJSON) > 4096 {
		return "", errors.New("capability payload exceeds 4096 byte limit")
	}
	msg, err := signaling.AppendLenPrefixed([]byte("p2pgw-v7:cap-v2:"), string(rawJSON))
	if err != nil {
		return "", err
	}
	sig := ed25519.Sign(id.PrivateKey, msg)
	return base64.RawURLEncoding.EncodeToString(rawJSON) + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

// VerifyCapability verifies an Ed25519 capability token against this Agent's public key.
func (id *Identity) VerifyCapability(token, expectedNode string, now time.Time) (*CapabilityPayload, error) {
	if len(id.PublicKey) != ed25519.PublicKeySize || signaling.IsSmallOrderEd25519PublicKey(id.PublicKey) {
		return nil, errors.New("invalid Ed25519 public key")
	}
	parts := strings.Split(token, ".")
	if len(parts) != 2 {
		return nil, errors.New("malformed capability token")
	}
	rawJSON, err := decodeStrictBase64URL(parts[0])
	if err != nil || len(rawJSON) == 0 || len(rawJSON) > 4096 {
		return nil, errors.New("invalid capability payload encoding")
	}
	sig, err := decodeStrictBase64URL(parts[1])
	if err != nil || len(sig) != ed25519.SignatureSize {
		return nil, errors.New("invalid capability signature encoding")
	}
	msg, err := signaling.AppendLenPrefixed([]byte("p2pgw-v7:cap-v2:"), string(rawJSON))
	if err != nil {
		return nil, err
	}
	if !ed25519.Verify(id.PublicKey, msg, sig) {
		return nil, errors.New("capability signature verification failed")
	}
	var p CapabilityPayload
	if err := json.Unmarshal(rawJSON, &p); err != nil {
		return nil, errors.New("invalid capability JSON")
	}
	if p.V != CapabilityVersion || p.JTI == "" || p.Node != expectedNode {
		return nil, errors.New("capability version or node mismatch")
	}
	if p.PathPrefix != "" {
		normPrefix, perr := NormalizeAndValidateCapPathPrefix(p.PathPrefix)
		// Accept already-signed legacy tokens carrying a single trailing slash (e.g. "/docs/")
		// while still failing closed on traversal, double slashes, or non-canonical prefixes.
		trimmedLegacy := p.PathPrefix
		if len(trimmedLegacy) > 1 {
			trimmedLegacy = strings.TrimSuffix(trimmedLegacy, "/")
		}
		if perr != nil || normPrefix != trimmedLegacy {
			return nil, errors.New("capability path_prefix is invalid or non-canonical")
		}
		p.PathPrefix = normPrefix
	}
	if now.Unix() >= p.Exp {
		return nil, errors.New("capability token expired")
	}
	return &p, nil
}
