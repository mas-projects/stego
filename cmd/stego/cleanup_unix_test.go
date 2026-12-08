//go:build !windows

package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/mas-projects/stego/internal/testutil"
	"github.com/mas-projects/stego/internal/vault"
)

// TestInterruptRemovesPlaintextTemp runs the real binary, interrupts unlock
// while the plaintext temp file exists and checks that nothing is left.
func TestInterruptRemovesPlaintextTemp(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the binary and decrypts a large file")
	}
	bin := filepath.Join(t.TempDir(), "stego")
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}

	id, pub := testutil.TestKeys(t)
	key := testutil.WriteTestKey(t, id, "test passphrase")
	pf := testutil.WritePassFile(t, "test passphrase\n")
	dir := t.TempDir()
	big := filepath.Join(dir, "big.bin")
	f, err := os.Create(big)
	if err != nil {
		t.Fatal(err)
	}
	f.Truncate(512 << 20) // sparse: fast to create, slow enough to decrypt
	f.Close()
	if err := cmdLock([]string{"-k", pub, dir}); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		sig  syscall.Signal
		code int
	}{{syscall.SIGINT, 130}, {syscall.SIGTERM, 143}} {
		t.Run(tc.sig.String(), func(t *testing.T) {
			out := t.TempDir()
			cmd := exec.Command(bin, "unlock", "-k", key, "-passphrase-file", pf, "-o", out, dir)
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			if !waitForTemp(out, 10*time.Second) {
				cmd.Process.Kill()
				cmd.Wait()
				t.Fatal("temp file never appeared")
			}
			cmd.Process.Signal(tc.sig)
			err := cmd.Wait()
			var ee *exec.ExitError
			if !errors.As(err, &ee) || ee.ExitCode() != tc.code {
				t.Errorf("exit: %v, want code %d", err, tc.code)
			}
			testutil.AssertEmpty(t, out)
		})
	}
}

func waitForTemp(dir string, timeout time.Duration) bool {
	for end := time.Now().Add(timeout); time.Now().Before(end); time.Sleep(time.Millisecond) {
		if m, _ := filepath.Glob(filepath.Join(dir, vault.TmpPrefix+"*")); len(m) > 0 {
			return true
		}
	}
	return false
}
