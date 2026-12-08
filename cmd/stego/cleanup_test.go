package main

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mas-projects/stego/internal/testutil"
	"github.com/mas-projects/stego/internal/vault"
)

func TestLeftoverTempWarning(t *testing.T) {
	id, pub := testutil.TestKeys(t)
	dir := t.TempDir()
	left := filepath.Join(dir, vault.TmpPrefix+"abc")
	testutil.WriteFile(t, left, []byte("plaintext"), 0o600, time.Now())
	testutil.WriteFile(t, filepath.Join(dir, "a.txt"), []byte("ciao"), 0o600, time.Now())

	out := testutil.CaptureOutput(t, func() {
		if err := cmdLock([]string{"-k", pub, dir}); err != nil {
			t.Errorf("lock: %v", err)
		}
	})
	if !strings.Contains(out, "may contain plaintext") {
		t.Errorf("lock did not warn about the leftover temp file:\n%s", out)
	}
	if got := string(testutil.MustRead(t, left)); got != "plaintext" {
		t.Error("leftover temp file changed or encrypted")
	}

	key := testutil.WriteTestKey(t, id, "test passphrase")
	pf := testutil.WritePassFile(t, "test passphrase\n")
	for _, cmd := range []func([]string) error{cmdLs, cmdUnlock} {
		out := testutil.CaptureOutput(t, func() {
			if err := cmd([]string{"-k", key, "-passphrase-file", pf, dir}); err != nil {
				t.Errorf("%v", err)
			}
		})
		if !strings.Contains(out, "may contain plaintext") {
			t.Errorf("no leftover warning:\n%s", out)
		}
	}
}
