package config

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"webrtc-gateway/pkg/state"
)

// WithGracefulShutdown returns a context cancelled on SIGINT/SIGTERM and—when exitOnStdinEOF
// is true—when stdin reaches EOF or errors. Reading discards bytes into a small fixed buffer
// so supervisor pipes can never grow process memory.
func WithGracefulShutdown(parent context.Context, exitOnStdinEOF bool, stdin io.Reader) (context.Context, context.CancelFunc) {
	if parent == nil {
		parent = context.Background()
	}
	sigCtx, sigStop := signal.NotifyContext(parent, syscall.SIGINT, syscall.SIGTERM)
	ctx, cancel := context.WithCancel(sigCtx)
	cleanup := func() {
		cancel()
		sigStop()
	}
	if exitOnStdinEOF {
		if stdin == nil {
			stdin = os.Stdin
		}
		go func(r io.Reader) {
			var buf [256]byte
			for {
				_, err := r.Read(buf[:])
				if err != nil {
					cancel()
					return
				}
				if ctx.Err() != nil {
					return
				}
			}
		}(stdin)
	}
	return ctx, cleanup
}

// ValidateReadyFilePath rejects NUL bytes, trailing path separators, directory-dot segments,
// and existing directories Fail-Closed.
func ValidateReadyFilePath(path string) error {
	if path == "" {
		return nil
	}
	if strings.ContainsRune(path, 0) {
		return fmt.Errorf("invalid -ready-file %q: contains NUL byte", path)
	}
	if strings.HasSuffix(path, "/") || strings.HasSuffix(path, string(os.PathSeparator)) {
		return fmt.Errorf("invalid -ready-file %q: must be a file path, not a directory", path)
	}
	if base := filepath.Base(path); base == "." || base == ".." {
		return fmt.Errorf("invalid -ready-file %q: must be a file path, not a directory", path)
	}
	if fi, err := os.Stat(path); err == nil && fi.IsDir() {
		return fmt.Errorf("invalid -ready-file %q: path is a directory", path)
	}
	return nil
}

// WriteReadyFile marshals payload as compact JSON with a trailing newline and atomically
// persists it with 0600 permissions via state.WriteAtomic.
func WriteReadyFile(path string, payload any) error {
	if path == "" {
		return nil
	}
	if err := ValidateReadyFilePath(path); err != nil {
		return err
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("marshal ready file %q: %w", path, err)
	}
	raw = append(raw, '\n')
	if err := state.WriteAtomic(path, raw, 0o600); err != nil {
		return fmt.Errorf("write ready file %q: %w", path, err)
	}
	return nil
}

// RemoveReadyFile performs best-effort cleanup of a ready file during shutdown.
func RemoveReadyFile(path string) {
	if path == "" {
		return
	}
	_ = os.Remove(path)
}
