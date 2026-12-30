package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"webrtc-gateway/pkg/agent"
)

var errAgentHealthNoEndpoint = errors.New("requires -metrics-addr / METRICS_ADDR or -health-url / HEALTH_URL")

func resolveAgentHealthURL(healthURL, metricsAddr string) (string, error) {
	probeURL := strings.TrimSpace(healthURL)
	if probeURL != "" {
		return probeURL, nil
	}
	rawAddr := strings.TrimSpace(metricsAddr)
	if rawAddr == "" {
		return "", errAgentHealthNoEndpoint
	}
	host, port, err := net.SplitHostPort(rawAddr)
	if err != nil {
		return "", fmt.Errorf("invalid -metrics-addr %q: %w", rawAddr, err)
	}
	switch host {
	case "", "0.0.0.0":
		host = "127.0.0.1"
	case "::":
		host = "::1"
	}
	return "http://" + net.JoinHostPort(host, port) + "/healthz", nil
}

func runAgentHealthCheck(probeURL string) error {
	client := &http.Client{
		Timeout:   5 * time.Second,
		Transport: &http.Transport{Proxy: nil},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, probeURL, nil) // #nosec G704 -- operator-configured local health probe URL
	if err != nil {
		return err
	}
	resp, err := client.Do(req) // #nosec G704 -- operator-configured local health probe URL with redirects disabled
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	rawBody, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if err != nil {
		return fmt.Errorf("read health response: %w", err)
	}
	var payload struct {
		Status string `json:"status"`
	}
	if err := json.Unmarshal(rawBody, &payload); err != nil || payload.Status != "ok" {
		return errors.New("unexpected health payload (expected JSON status=\"ok\")")
	}
	return nil
}

func normalizeMintPath(raw string) (string, error) {
	return agent.NormalizeAndValidateCapPathPrefix(raw)
}

// formatShareLink constructs a capability share URL, appending &path= for non-root path prefixes (P1-5 / G11).
func formatShareLink(portalURL, nodeID, pkHash, tok, pathPrefix string) (link string, usedPlaceholder bool) {
	base := strings.TrimRight(strings.TrimSpace(portalURL), "/")
	if base == "" {
		base = "https://portal.example.com"
		usedPlaceholder = true
	}
	link = fmt.Sprintf("%s/#%s?pk=%s&cap=%s", base, url.PathEscape(nodeID), url.QueryEscape(pkHash), url.QueryEscape(tok))
	if pathPrefix != "" && pathPrefix != "/" {
		link += "&path=" + url.QueryEscape(pathPrefix)
	}
	return link, usedPlaceholder
}

func runMintLink(cfg *agentConfig, normNodeID string, identity *agent.Identity, mintDur time.Duration, normMintPath string) error {
	return runMintLinkWithIO(cfg, normNodeID, identity, mintDur, normMintPath, os.Stdout, os.Stderr)
}

func runMintLinkWithIO(cfg *agentConfig, normNodeID string, identity *agent.Identity, mintDur time.Duration, normMintPath string, stdout, stderr io.Writer) error {
	var jtiBuf [12]byte
	if _, err := rand.Read(jtiBuf[:]); err != nil {
		return fmt.Errorf("CSPRNG failure generating capability JTI: %w", err)
	}
	jti := "cap-" + base64.RawURLEncoding.EncodeToString(jtiBuf[:])
	payload := agent.CapabilityPayload{
		V:          agent.CapabilityVersion,
		JTI:        jti,
		Node:       normNodeID,
		Exp:        time.Now().Add(mintDur).Unix(),
		PathPrefix: normMintPath,
		Readonly:   cfg.mintRO,
		MaxConns:   cfg.mintMax,
	}
	tok, err := identity.MintCapability(payload)
	if err != nil {
		return fmt.Errorf("mint capability failed: %w", err)
	}
	statePath := strings.TrimSpace(cfg.stateFile)
	if statePath == "" && identity.KeyPath != "" {
		statePath = identity.KeyPath + ".state.json"
	}
	if statePath != "" {
		capStore, serr := agent.NewCapabilityStoreWithFile(statePath)
		if serr != nil {
			return fmt.Errorf("load capability state %q failed: %w", statePath, serr)
		}
		if terr := capStore.Track(payload); terr != nil {
			return fmt.Errorf("persist minted capability to %q failed: %w", statePath, terr)
		}
	}
	shareLink, usedPlaceholder := formatShareLink(cfg.portalURL, normNodeID, identity.PKHash(), tok, payload.PathPrefix)
	if usedPlaceholder {
		_, _ = fmt.Fprintln(stderr, "[Agent] WARNING: -portal-url is not set; using placeholder https://portal.example.com (pass -portal-url with your Portal origin)")
	}
	pathDisplay := payload.PathPrefix
	if pathDisplay == "" {
		pathDisplay = "/"
	}
	_, _ = fmt.Fprintf(stderr, "[Agent] minted capability jti=%s expires=%s readonly=%t path=%s\n",
		payload.JTI,
		time.Unix(payload.Exp, 0).UTC().Format(time.RFC3339),
		payload.Readonly,
		pathDisplay,
	)
	_, _ = fmt.Fprintln(stdout, shareLink)
	return nil
}

func runRevokeCap(statePath, jti string, stdout, stderr io.Writer) error {
	_, statErr := os.Stat(filepath.Clean(statePath)) // #nosec G703 -- operator-configured capability state file path
	stateExisted := statErr == nil
	capStore, serr := agent.NewCapabilityStoreWithFile(statePath)
	if serr != nil {
		return fmt.Errorf("load capability state %q failed: %w", statePath, serr)
	}
	knownRecord := capStore.HasRecord(jti)
	alreadyRevoked := capStore.IsRevoked(jti)
	if rerr := capStore.Revoke(jti); rerr != nil {
		return fmt.Errorf("revoke capability %q failed: %w", jti, rerr)
	}
	if !stateExisted {
		_, _ = fmt.Fprintf(stderr, "[Agent] WARNING: capability state file %q did not exist and was newly created; verify -id / -identity-key / -state-file matches the running Agent\n", statePath)
	} else if !knownRecord && !alreadyRevoked {
		_, _ = fmt.Fprintf(stderr, "[Agent] WARNING: capability %q was not found in %q (offline revocation tombstone recorded; verify JTI and -id / -state-file)\n", jti, statePath)
	}
	_, _ = fmt.Fprintf(stdout, "revoked %s (state: %s)\n", jti, statePath)
	return nil
}
