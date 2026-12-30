package main

import (
	"bytes"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"webrtc-gateway/pkg/agent"
)

func TestBB005_RunMintLinkPrintsPureURLToStdoutAndSanitizedJTIToStderr(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "node.ed25519.key")
	statePath := filepath.Join(dir, "node.state.json")

	id, err := agent.LoadOrCreateIdentity(keyPath)
	if err != nil {
		t.Fatalf("LoadOrCreateIdentity: %v", err)
	}

	cases := []struct {
		name     string
		mintPath string
		wantPath string
		readonly bool
	}{
		{
			name:     "scoped_readonly",
			mintPath: "/public",
			wantPath: "/public",
			readonly: true,
		},
		{
			name:     "root_default_readwrite",
			mintPath: "",
			wantPath: "/",
			readonly: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &agentConfig{
				portalURL: "https://portal.example.com",
				stateFile: statePath,
				mintRO:    tc.readonly,
				mintMax:   3,
			}
			var stdout, stderr bytes.Buffer
			if err := runMintLinkWithIO(cfg, "team-files", id, 2*time.Hour, tc.mintPath, &stdout, &stderr); err != nil {
				t.Fatalf("runMintLinkWithIO: %v", err)
			}

			// 1. stdout MUST be a single pure URL line (zero metadata prefix or extra lines).
			rawOut := stdout.String()
			outLines := strings.Split(strings.TrimSuffix(rawOut, "\n"), "\n")
			if len(outLines) != 1 {
				t.Fatalf("BB-005 regression: stdout must be exactly 1 line, got %d (%q)", len(outLines), rawOut)
			}
			shareLink := outLines[0]
			if !strings.HasPrefix(shareLink, "https://portal.example.com/#team-files?") {
				t.Fatalf("unexpected shareLink on stdout: %q", shareLink)
			}
			fragIdx := strings.Index(shareLink, "?")
			if fragIdx < 0 {
				t.Fatalf("missing query params in shareLink fragment: %q", shareLink)
			}
			q, err := url.ParseQuery(shareLink[fragIdx+1:])
			if err != nil {
				t.Fatalf("ParseQuery(%q): %v", shareLink, err)
			}
			rawCap := q.Get("cap")
			if rawCap == "" {
				t.Fatalf("missing cap= parameter in shareLink: %q", shareLink)
			}
			verified, err := id.VerifyCapability(rawCap, "team-files", time.Now())
			if err != nil {
				t.Fatalf("VerifyCapability failed: %v", err)
			}

			// 2. stderr MUST emit the sanitized machine-readable line containing exact jti, expires, readonly, path.
			errText := stderr.String()
			wantExpires := time.Unix(verified.Exp, 0).UTC().Format(time.RFC3339)
			wantRO := "readonly=false"
			if tc.readonly {
				wantRO = "readonly=true"
			}
			wantLine := "[Agent] minted capability jti=" + verified.JTI + " expires=" + wantExpires + " " + wantRO + " path=" + tc.wantPath
			if !strings.Contains(errText, wantLine) {
				t.Fatalf("BB-005 regression: stderr missing expected line %q, got %q", wantLine, errText)
			}

			// 3. Negative security check: stderr MUST NEVER leak raw signature or cap= token.
			if strings.Contains(errText, "cap=") || strings.Contains(errText, rawCap) {
				t.Fatalf("BB-005 security regression: stderr leaked raw capability token: %q", errText)
			}
			if parts := strings.Split(rawCap, "."); len(parts) == 2 && strings.Contains(errText, parts[1]) {
				t.Fatalf("BB-005 security regression: stderr leaked raw Ed25519 signature: %q", errText)
			}

			// 4. Verify the JTI printed on stderr can be passed directly to runRevokeCap without warnings.
			var revOut, revErr bytes.Buffer
			if err := runRevokeCap(statePath, verified.JTI, &revOut, &revErr); err != nil {
				t.Fatalf("runRevokeCap(%s): %v", verified.JTI, err)
			}
			if revErr.Len() != 0 {
				t.Fatalf("expected zero stderr warnings when revoking minted JTI %s, got %q", verified.JTI, revErr.String())
			}
		})
	}
}
