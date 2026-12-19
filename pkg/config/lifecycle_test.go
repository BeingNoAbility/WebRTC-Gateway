package config

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestWithGracefulShutdown_StdinEOF(t *testing.T) {
	pr, pw := io.Pipe()
	defer pr.Close()
	defer pw.Close()

	ctx, stop := WithGracefulShutdown(context.Background(), true, pr)
	defer stop()

	// Writing bytes to stdin must NOT cancel the context (bytes are discarded safely).
	if _, err := pw.Write([]byte("keepalive-noise\n")); err != nil {
		t.Fatalf("write stdin pipe: %v", err)
	}
	select {
	case <-ctx.Done():
		t.Fatal("context cancelled prematurely while stdin was still open")
	case <-time.After(30 * time.Millisecond):
	}

	// Closing stdin (EOF) must cancel the shutdown context cleanly.
	if err := pw.Close(); err != nil {
		t.Fatalf("close stdin pipe writer: %v", err)
	}
	select {
	case <-ctx.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for stdin EOF to cancel shutdown context")
	}
}

func TestWithGracefulShutdown_DisabledIgnoresStdinClose(t *testing.T) {
	pr, pw := io.Pipe()
	defer pr.Close()

	ctx, stop := WithGracefulShutdown(context.Background(), false, pr)
	defer stop()

	if err := pw.Close(); err != nil {
		t.Fatalf("close stdin pipe writer: %v", err)
	}
	select {
	case <-ctx.Done():
		t.Fatal("context should NOT cancel on stdin EOF when exitOnStdinEOF is false")
	case <-time.After(50 * time.Millisecond):
	}
}

func TestWriteAndRemoveReadyFile(t *testing.T) {
	dir := t.TempDir()

	// Reject trailing path separator, existing directory, nonexistent dot segments, and NUL bytes Fail-Closed.
	for _, bad := range []string{
		dir + "/",
		dir,
		".",
		"..",
		filepath.Join(dir, "nonexistent") + "/.",
		filepath.Join(dir, "nonexistent") + "/..",
		filepath.Join(dir, "bad\x00ready.json"),
	} {
		if err := WriteReadyFile(bad, map[string]string{"ok": "1"}); err == nil {
			t.Fatalf("expected invalid ready-file path %q to fail closed", bad)
		}
	}

	readyPath := filepath.Join(dir, "nested", "ready.json")
	payload := struct {
		Component string `json:"component"`
		PID       int    `json:"pid"`
		Addr      string `json:"addr"`
	}{
		Component: "signal",
		PID:       4242,
		Addr:      "127.0.0.1:8888",
	}
	if err := WriteReadyFile(readyPath, payload); err != nil {
		t.Fatalf("WriteReadyFile failed: %v", err)
	}

	raw, err := os.ReadFile(readyPath)
	if err != nil {
		t.Fatalf("read ready file: %v", err)
	}
	if !bytes.HasSuffix(raw, []byte("\n")) {
		t.Fatalf("expected trailing newline, got %q", string(raw))
	}
	trimmed := bytes.TrimSuffix(raw, []byte("\n"))
	if bytes.Contains(trimmed, []byte("\n")) {
		t.Fatalf("expected compact single-line JSON, got %q", string(raw))
	}
	var decoded map[string]any
	if err := json.Unmarshal(trimmed, &decoded); err != nil {
		t.Fatalf("invalid JSON in ready file: %v (%q)", err, string(raw))
	}
	if decoded["component"] != "signal" || decoded["addr"] != "127.0.0.1:8888" {
		t.Fatalf("unexpected decoded ready file: %+v", decoded)
	}
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(readyPath)
		if err != nil {
			t.Fatalf("stat ready file: %v", err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("ready file perm = %04o, want 0600", fi.Mode().Perm())
		}
	}

	RemoveReadyFile(readyPath)
	if _, err := os.Stat(readyPath); !os.IsNotExist(err) {
		t.Fatalf("expected ready file to be removed, stat err = %v", err)
	}

	// Empty path is a safe no-op.
	if err := WriteReadyFile("", payload); err != nil {
		t.Fatalf("WriteReadyFile empty path should be no-op, got: %v", err)
	}
	RemoveReadyFile("")
	if err := ValidateReadyFilePath(dir + string(os.PathSeparator)); err == nil || !strings.Contains(err.Error(), "directory") {
		t.Fatalf("expected trailing path separator validation error, got: %v", err)
	}
}
