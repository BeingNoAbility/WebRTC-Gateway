package state

import (
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
)

func TestLatestFileWriterConcurrentNoLoss(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	writer := NewLatestFileWriter(path)
	if err := writer.CheckWritable(); err != nil {
		t.Fatalf("CheckWritable failed on writable dir: %v", err)
	}

	const workers = 32
	var ver atomic.Uint64
	var wg sync.WaitGroup
	errCh := make(chan error, workers)

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			v := ver.Add(1)
			data := []byte(fmt.Sprintf(`{"ver":%d}`, v))
			if err := writer.Save(v, data); err != nil {
				errCh <- err
			}
		}()
	}
	wg.Wait()
	close(errCh)

	for err := range errCh {
		t.Fatalf("concurrent LatestFileWriter.Save failed: %v", err)
	}

	finalVer := ver.Add(1)
	finalPayload := []byte(fmt.Sprintf(`{"ver":%d,"revoked":true}`, finalVer))
	if err := writer.Save(finalVer, finalPayload); err != nil {
		t.Fatalf("final save failed: %v", err)
	}
	if err := writer.Save(finalVer-1, []byte(`{"ver":0,"revoked":false}`)); err != nil {
		t.Fatalf("stale save should cleanly no-op, got: %v", err)
	}

	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read final state: %v", err)
	}
	if string(got) != string(finalPayload) {
		t.Fatalf("stale snapshot overwrote newer state: got %s, want %s", string(got), string(finalPayload))
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "state.json" {
		t.Fatalf("expected only state.json in dir, got %d entries", len(entries))
	}
}

// Regression test for H-1: after a transient write error on a newer version (v6), a late stale
// version (v3) MUST NOT roll back disk to v3 and MUST NOT cause Save(v5) to falsely succeed with v3 on disk.
func TestLatestFileWriterNoRollbackAfterTransientError(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	writer := NewLatestFileWriter(path)

	// Force transient failure by placing a directory at target path so Rename fails.
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	if err := writer.Save(6, []byte(`{"v":6}`)); err == nil {
		t.Fatal("expected Save(6) to fail when target path is a directory")
	}

	// Recover disk.
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}

	// Late stale v3 arrives: must retry latest v6 rather than writing stale v3!
	if err := writer.Save(3, []byte(`{"v":3}`)); err != nil {
		t.Fatalf("Save(3) after recovery failed: %v", err)
	}
	if err := writer.Save(5, []byte(`{"v":5}`)); err != nil {
		t.Fatalf("Save(5) after v6 durable failed: %v", err)
	}

	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != `{"v":6}` {
		t.Fatalf("disk rolled back to stale version: got %s, want {\"v\":6}", string(got))
	}
}

func TestCheckWritableFailsClosed(t *testing.T) {
	if err := CheckWritable(""); err != nil {
		t.Fatalf("empty CheckWritable should succeed, got %v", err)
	}
	dir := t.TempDir()
	if err := CheckWritable(dir + string(os.PathSeparator)); err == nil {
		t.Fatal("expected CheckWritable to reject trailing path separator")
	}
	if err := CheckWritable(dir); err == nil {
		t.Fatal("expected CheckWritable to reject existing directory path")
	}
	blocker := filepath.Join(dir, "not-a-dir")
	if err := os.WriteFile(blocker, []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := CheckWritable(filepath.Join(blocker, "state.json")); err == nil {
		t.Fatal("expected CheckWritable to fail closed when parent path is not a directory")
	}
	if os.Geteuid() != 0 {
		roDir := filepath.Join(dir, "readonly")
		if err := os.Mkdir(roDir, 0500); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(roDir, 0700) })
		if err := CheckWritable(filepath.Join(roDir, "state.json")); err == nil {
			t.Fatal("expected CheckWritable to reject read-only directory")
		}
	}
}

func TestWriteAtomicAndLatestFileWriterEdgeCases(t *testing.T) {
	// Empty path is a clean no-op.
	if err := WriteAtomic("", []byte("ignored"), 0); err != nil {
		t.Fatalf("WriteAtomic empty path failed: %v", err)
	}

	// Nil receiver safety on LatestFileWriter.
	var nilWriter *LatestFileWriter
	if nilWriter.Path() != "" {
		t.Fatalf("nilWriter.Path() = %q", nilWriter.Path())
	}
	if err := nilWriter.CheckWritable(); err != nil {
		t.Fatalf("nilWriter.CheckWritable() = %v", err)
	}
	if err := nilWriter.Save(1, []byte("x")); err != nil {
		t.Fatalf("nilWriter.Save() = %v", err)
	}

	dir := t.TempDir()
	// perm == 0 defaults to 0600.
	pDefault := filepath.Join(dir, "nested", "default.json")
	if err := WriteAtomic(pDefault, []byte(`{"ok":true}`), 0); err != nil {
		t.Fatalf("WriteAtomic default perm failed: %v", err)
	}
	fi, err := os.Stat(pDefault)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0600 {
		t.Fatalf("expected 0600 mode, got %04o", fi.Mode().Perm())
	}

	// Unversioned Save(0, ...) and Path().
	unverPath := filepath.Join(dir, "unversioned.json")
	w := NewLatestFileWriter(unverPath)
	if w.Path() != unverPath {
		t.Fatalf("Path() = %q, want %q", w.Path(), unverPath)
	}
	if err := w.Save(0, []byte(`{"mode":"unversioned"}`)); err != nil {
		t.Fatalf("unversioned Save(0) failed: %v", err)
	}
	got, err := os.ReadFile(unverPath)
	if err != nil || string(got) != `{"mode":"unversioned"}` {
		t.Fatalf("unexpected unversioned payload: %q err=%v", string(got), err)
	}

	// Failed Rename cleans up its temp file without leaking artifacts.
	renameFailDir := filepath.Join(dir, "rename-fail")
	targetDir := filepath.Join(renameFailDir, "occupied")
	if err := os.MkdirAll(filepath.Join(targetDir, "child"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := WriteAtomic(targetDir, []byte("fail"), 0600); err == nil {
		t.Fatal("expected WriteAtomic to fail when target is a non-empty directory")
	}
	entries, err := os.ReadDir(renameFailDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "occupied" {
		t.Fatalf("WriteAtomic leaked temp file after rename failure: %v", entries)
	}

	// Parent path blocked by regular file fails MkdirAll.
	blocker := filepath.Join(dir, "file-blocker")
	if err := os.WriteFile(blocker, []byte("b"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := WriteAtomic(filepath.Join(blocker, "child.json"), []byte("x"), 0600); err == nil {
		t.Fatal("expected WriteAtomic to fail when parent is a regular file")
	}
}

func TestWithFileLockSerializesCallersAndErrors(t *testing.T) {
	// Empty lockPath runs fn directly and returns fn error.
	sentinel := fmt.Errorf("direct-fn-err")
	if err := WithFileLock("", func() error { return sentinel }); err != sentinel {
		t.Fatalf("empty lockPath: got %v, want %v", err, sentinel)
	}

	dir := t.TempDir()
	lockPath := filepath.Join(dir, "state.lock")
	var counter int
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := WithFileLock(lockPath, func() error {
				counter++
				return nil
			}); err != nil {
				t.Errorf("WithFileLock failed: %v", err)
			}
		}()
	}
	wg.Wait()
	if counter != 8 {
		t.Fatalf("expected 8 serialized executions, got %d", counter)
	}

	// Lock path is a directory -> OpenFile fails closed.
	dirAsLock := filepath.Join(dir, "lock-dir")
	if err := os.Mkdir(dirAsLock, 0700); err != nil {
		t.Fatal(err)
	}
	if err := WithFileLock(dirAsLock, func() error { return nil }); err == nil {
		t.Fatal("expected WithFileLock to reject directory as lock path")
	}

	// Parent of lock path is a regular file -> MkdirAll fails closed.
	blocker := filepath.Join(dir, "not-dir")
	if err := os.WriteFile(blocker, []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := WithFileLock(filepath.Join(blocker, "s.lock"), func() error { return nil }); err == nil {
		t.Fatal("expected WithFileLock to fail when parent is a regular file")
	}
}
