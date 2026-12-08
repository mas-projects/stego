package main

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/mas-projects/stego/internal/keys"
	"github.com/mas-projects/stego/internal/testutil"
)

func TestLoadIdentitiesWarnsOnSharedKey(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no unix permissions")
	}
	id, _ := testutil.TestKeys(t)
	key := testutil.WriteTestKey(t, id, "test passphrase")
	pf := testutil.WritePassFile(t, "test passphrase")
	for mode, warn := range map[os.FileMode]bool{0o600: false, 0o400: false, 0o640: true, 0o644: true, 0o606: true} {
		os.Chmod(key, mode)
		out := testutil.CaptureOutput(t, func() {
			if _, err := keys.LoadIdentities(key, pf); err != nil {
				t.Fatal(err)
			}
		})
		if got := strings.Contains(out, "accessible by other users"); got != warn {
			t.Errorf("mode %v: warning %v, want %v\n%s", mode, got, warn, out)
		}
	}
}

func TestWarnKeyNextToEncryptedFiles(t *testing.T) {
	id, pub := testutil.TestKeys(t)
	pf := testutil.WritePassFile(t, "test passphrase")
	dir := t.TempDir()
	testutil.WriteFile(t, filepath.Join(dir, "a.txt"), []byte("ciao"), 0o600, time.Now())
	testutil.CaptureOutput(t, func() { cmdLock([]string{"-k", pub, dir}) })

	elsewhere := testutil.WriteTestKey(t, id, "test passphrase")
	next := filepath.Join(dir, keys.KeyName)
	testutil.WriteFile(t, next, testutil.MustRead(t, elsewhere), 0o600, time.Now())

	for _, key := range []string{elsewhere, next} {
		out := testutil.CaptureOutput(t, func() {
			if err := cmdLs([]string{"-k", key, "-passphrase-file", pf, dir}); err != nil {
				t.Error(err)
			}
		})
		if !strings.Contains(out, "stored next to the encrypted files") {
			t.Errorf("-k %s: no warning\n%s", key, out)
		}
	}
	os.Remove(next)
	out := testutil.CaptureOutput(t, func() { cmdUnlock([]string{"-k", elsewhere, "-passphrase-file", pf, dir}) })
	if strings.Contains(out, "stored next to") {
		t.Errorf("warning without a key in the folder:\n%s", out)
	}
}
