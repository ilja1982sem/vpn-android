//go:build windows

package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// Runs only as a disposable child. Explicitly hold the executable open
// without FILE_SHARE_DELETE so the Windows rename limitation is reproducible.
func TestUpdateProcessFixture(t *testing.T) {
	dir := os.Getenv("ROUGE_TEST_LOCKED_IMAGE")
	if dir == "" {
		return
	}
	image, err := os.Executable()
	if err != nil { t.Fatal(err) }
	name, err := syscall.UTF16PtrFromString(image)
	if err != nil { t.Fatal(err) }
	h, err := syscall.CreateFile(name, syscall.GENERIC_READ, syscall.FILE_SHARE_READ,
		nil, syscall.OPEN_EXISTING, syscall.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil { t.Fatal(err) }
	defer syscall.CloseHandle(h)
	if err := os.WriteFile(filepath.Join(dir, "ready"), []byte("ready"), 0600); err != nil { t.Fatal(err) }
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(filepath.Join(dir, "exit")); err == nil { return }
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatal("fixture timed out")
}

func TestUpdateWaitsForLockedExecutableAndKeepsOldFileOnTimeout(t *testing.T) {
	dir := t.TempDir()
	exe, err := os.Executable()
	if err != nil { t.Fatal(err) }
	original, err := os.ReadFile(exe)
	if err != nil { t.Fatal(err) }
	target := filepath.Join(dir, "RougeVPN.exe")
	if err := os.WriteFile(target, original, 0700); err != nil { t.Fatal(err) }
	child := exec.Command(target, "-test.run=^TestUpdateProcessFixture$")
	child.Env = append(os.Environ(), "ROUGE_TEST_LOCKED_IMAGE="+dir)
	if err := child.Start(); err != nil { t.Fatal(err) }
	done := make(chan error, 1)
	go func() { done <- child.Wait() }()
	waited := false
	defer func() {
		if !waited {
			_ = child.Process.Kill()
			<-done
		}
	}()
	deadline := time.Now().Add(10 * time.Second)
	for {
		if _, err := os.Stat(filepath.Join(dir, "ready")); err == nil { break }
		if time.Now().After(deadline) { t.Fatal("child did not lock executable") }
		time.Sleep(25 * time.Millisecond)
	}

	// The same application-mutex/Windows-image lifetime gap that affected
	// old clients is simulated by a running process with no Rouge mutex.
	replacement := payload
	if len(replacement) == 0 || bytes.Equal(original, replacement) { t.Fatal("invalid replacement fixture") }
	if err := writeWithTimeout(target, replacement, 350*time.Millisecond); err == nil || !retryableReplace(err) {
		t.Fatalf("locked executable must cause a real retryable Windows failure: %v", err)
	}
	// A timed-out update must not delete or truncate the installed program.
	// The child holds read sharing, so reading its original executable is safe.
	got, err := os.ReadFile(target)
	if err != nil || !bytes.Equal(got, original) { t.Fatal("failed update damaged old executable", err) }
	if matches, _ := filepath.Glob(filepath.Join(dir, ".rouge-install-*.tmp")); len(matches) != 0 {
		t.Fatal("failed update left a staging file")
	}
	// Start rewriting while the old process still owns the file. It exits
	// asynchronously; the installer must retry rather than fail immediately.
	release := make(chan error, 1)
	go func() {
		time.Sleep(1200 * time.Millisecond)
		release <- os.WriteFile(filepath.Join(dir, "exit"), []byte("exit"), 0600)
	}()
	start := time.Now()
	err = writeWithTimeout(target, replacement, 10*time.Second)
	if releaseErr := <-release; releaseErr != nil { t.Fatal(releaseErr) }
	select {
	case err := <-done:
		waited = true
		if err != nil { t.Fatal("old process did not exit", err) }
	case <-time.After(5*time.Second):
		t.Fatal("old process still running")
	}
	if err != nil || time.Since(start) < time.Second { t.Fatal("installer did not wait for old image", err) }
	got, err = os.ReadFile(target)
	if err != nil || !bytes.Equal(got, replacement) { t.Fatal("new executable not fully installed", err) }
	if matches, _ := filepath.Glob(filepath.Join(dir, ".rouge-install-*.tmp")); len(matches) != 0 {
		t.Fatal("successful update left a staging file")
	}
	t.Log("real locked Windows executable: timeout preserves old file, delayed exit allows replacement")
}
