package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNS01_STUNAndTURNConfigValidationVectors(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "test", "fixtures", "config_validation_vectors.json"))
	if err != nil {
		t.Fatalf("read config_validation_vectors.json: %v", err)
	}
	var vec struct {
		StunURL struct {
			Valid   []string `json:"valid"`
			Invalid []string `json:"invalid"`
		} `json:"stun_url"`
		TurnURL struct {
			Valid   []string `json:"valid"`
			Invalid []string `json:"invalid"`
		} `json:"turn_url"`
	}
	if err := json.Unmarshal(raw, &vec); err != nil {
		t.Fatalf("unmarshal config_validation_vectors.json: %v", err)
	}
	if len(vec.StunURL.Valid) == 0 || len(vec.StunURL.Invalid) == 0 {
		t.Fatal("stun_url golden vectors must be non-empty")
	}
	if len(vec.TurnURL.Valid) == 0 || len(vec.TurnURL.Invalid) == 0 {
		t.Fatal("turn_url golden vectors must be non-empty")
	}

	for _, okStun := range vec.StunURL.Valid {
		got, err := parseSTUNServers(okStun)
		if err != nil {
			t.Fatalf("stun_url.valid %q rejected by parseSTUNServers: %v", okStun, err)
		}
		want := strings.ToLower(strings.TrimSpace(okStun))
		if len(got) != 1 || got[0] != want {
			t.Fatalf("stun_url.valid %q normalized to %v, want [%q]", okStun, got, want)
		}
	}
	for _, badStun := range vec.StunURL.Invalid {
		if got, err := parseSTUNServers(badStun); err == nil {
			t.Fatalf("stun_url.invalid %q accepted by parseSTUNServers (got=%v)", badStun, got)
		}
	}

	for _, okTurn := range vec.TurnURL.Valid {
		norm, err := validateTURNConfig(okTurn, "relay-user", "relay-pass-123456")
		if err != nil {
			t.Fatalf("turn_url.valid %q rejected by validateTURNConfig: %v", okTurn, err)
		}
		want := strings.ToLower(strings.TrimSpace(okTurn))
		if norm != want {
			t.Fatalf("turn_url.valid %q normalized to %q, want %q", okTurn, norm, want)
		}
	}
	for _, badTurn := range vec.TurnURL.Invalid {
		if norm, err := validateTURNConfig(badTurn, "relay-user", "relay-pass-123456"); err == nil {
			t.Fatalf("turn_url.invalid %q accepted by validateTURNConfig (norm=%q)", badTurn, norm)
		}
	}
}

func TestNS05_ForceRekeyRejectedWithoutSignalSecret(t *testing.T) {
	t.Setenv("SIGNAL_SECRET", "")
	t.Setenv("SIGNAL_SECRET_FILE", "")
	t.Setenv("ACCESS_SECRET", "")
	t.Setenv("ACCESS_SECRET_FILE", "")
	t.Setenv("FORCE_REKEY", "")

	dir := t.TempDir()
	var logBuf bytes.Buffer
	err := runAgentWithIO([]string{
		"-id", "rekey-node",
		"-signal", "ws://127.0.0.1:8888/ws",
		"-dir", dir,
		"-ephemeral-identity",
		"-allow-public",
		"-force-rekey",
		"-check",
	}, strings.NewReader(""), &logBuf)
	if err == nil || !strings.Contains(err.Error(), "-force-rekey requires SIGNAL_SECRET") {
		t.Fatalf("NS-05 regression: expected -force-rekey without SIGNAL_SECRET to fail closed, got err=%v", err)
	}

	// Same via FORCE_REKEY=true env var without SIGNAL_SECRET.
	t.Setenv("FORCE_REKEY", "true")
	err = runAgentWithIO([]string{
		"-id", "rekey-node",
		"-signal", "ws://127.0.0.1:8888/ws",
		"-dir", dir,
		"-ephemeral-identity",
		"-allow-public",
		"-check",
	}, strings.NewReader(""), &logBuf)
	if err == nil || !strings.Contains(err.Error(), "-force-rekey requires SIGNAL_SECRET") {
		t.Fatalf("NS-05 regression: expected FORCE_REKEY=true without SIGNAL_SECRET to fail closed, got err=%v", err)
	}

	// Positive control: providing valid SIGNAL_SECRET allows -force-rekey -check.
	t.Setenv("SIGNAL_SECRET", "0123456789abcdef-rekey-ok")
	if err := runAgentWithIO([]string{
		"-id", "rekey-node",
		"-signal", "ws://127.0.0.1:8888/ws",
		"-dir", dir,
		"-ephemeral-identity",
		"-allow-public",
		"-force-rekey",
		"-check",
	}, strings.NewReader(""), &logBuf); err != nil {
		t.Fatalf("expected -force-rekey with valid SIGNAL_SECRET to succeed, got %v", err)
	}
}

func TestNS05_SignalURLRejectsEmptyHostAndUserinfo(t *testing.T) {
	t.Setenv("SIGNAL_SECRET", "")
	t.Setenv("SIGNAL_SECRET_FILE", "")
	dir := t.TempDir()
	var logBuf bytes.Buffer

	for _, badSignal := range []string{
		"ws://:8888",
		"ws://:8888/ws",
		"wss://user:pass@portal.example.com/ws",
		"wss://user@portal.example.com/ws",
	} {
		err := runAgentWithIO([]string{
			"-id", "sig-url-node",
			"-signal", badSignal,
			"-dir", dir,
			"-ephemeral-identity",
			"-allow-public",
			"-check",
		}, strings.NewReader(""), &logBuf)
		if err == nil {
			t.Fatalf("NS-05 regression: expected -signal %q to fail closed", badSignal)
		}
	}
}
