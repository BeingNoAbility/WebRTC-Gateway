package main

import (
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
