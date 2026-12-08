package main

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestLoadIdentitiesWarnsOnSharedKey(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no unix permissions")
	}
	id, _ := testKeys(t)
	key := writeTestKey(t, id, "test passphrase")
	pf := writePassFile(t, "test passphrase")
	for mode, warn := range map[os.FileMode]bool{0o600: false, 0o400: false, 0o640: true, 0o644: true, 0o606: true} {
		os.Chmod(key, mode)
		out := captureOutput(t, func() {
			if _, err := LoadIdentities(key, pf); err != nil {
				t.Fatal(err)
			}
		})
		if got := strings.Contains(out, "accessible by other users"); got != warn {
			t.Errorf("mode %v: warning %v, want %v\n%s", mode, got, warn, out)
		}
	}
}

func TestWarnKeyNextToEncryptedFiles(t *testing.T) {
	id, pub := testKeys(t)
	pf := writePassFile(t, "test passphrase")
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "a.txt"), []byte("ciao"), 0o600, time.Now())
	captureOutput(t, func() { cmdLock([]string{"-k", pub, dir}) })

	elsewhere := writeTestKey(t, id, "test passphrase")
	next := filepath.Join(dir, KeyName)
	writeFile(t, next, mustRead(t, elsewhere), 0o600, time.Now())

	for _, key := range []string{elsewhere, next} {
		out := captureOutput(t, func() {
			if err := cmdLs([]string{"-k", key, "-passphrase-file", pf, dir}); err != nil {
				t.Error(err)
			}
		})
		if !strings.Contains(out, "stored next to the encrypted files") {
			t.Errorf("-k %s: no warning\n%s", key, out)
		}
	}
	os.Remove(next)
	out := captureOutput(t, func() { cmdUnlock([]string{"-k", elsewhere, "-passphrase-file", pf, dir}) })
	if strings.Contains(out, "stored next to") {
		t.Errorf("warning without a key in the folder:\n%s", out)
	}
}
