package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"filippo.io/age"
)

func TestRemoveTemps(t *testing.T) {
	dir := t.TempDir()
	mk := func(name string) (string, func()) {
		p := filepath.Join(dir, name)
		f, err := os.Create(p)
		if err != nil {
			t.Fatal(err)
		}
		return p, func() { f.Close(); os.Remove(p) }
	}
	live, rmLive := mk(TmpPrefix + "live")
	done, rmDone := mk(TmpPrefix + "done")
	trackTemp(rmLive)
	untrack := trackTemp(rmDone)
	untrack() // e.g. already renamed: must not be touched

	n := RemoveTemps()
	temps.Unlock() // removeTemps keeps the lock: the process exits right after
	if n != 1 {
		t.Errorf("removed %d, want 1", n)
	}
	if _, err := os.Stat(live); err == nil {
		t.Error("tracked temp file not removed")
	}
	if _, err := os.Stat(done); err != nil {
		t.Error("untracked file removed")
	}
	if len(temps.rm) != 0 {
		t.Errorf("%d cleanups still registered", len(temps.rm))
	}
}

func TestTempTrackedOnlyWhileLive(t *testing.T) {
	id, pub := testKeys(t)
	src := lockOne(t, pub, []byte("ciao"))
	if _, err := UnlockFile(src, t.TempDir(), nil, false); err == nil {
		t.Fatal("unlock without identities succeeded")
	}
	if _, err := UnlockFile(src, t.TempDir(), []age.Identity{id}, false); err != nil {
		t.Fatal(err)
	}
	if n := len(temps.rm); n != 0 {
		t.Errorf("%d temp cleanups still registered after lock/unlock", n)
	}
}

func TestLeftoverTempWarning(t *testing.T) {
	id, pub := testKeys(t)
	dir := t.TempDir()
	left := filepath.Join(dir, TmpPrefix+"abc")
	writeFile(t, left, []byte("plaintext"), 0o600, time.Now())
	writeFile(t, filepath.Join(dir, "a.txt"), []byte("ciao"), 0o600, time.Now())

	out := captureOutput(t, func() {
		if err := cmdLock([]string{"-k", pub, dir}); err != nil {
			t.Errorf("lock: %v", err)
		}
	})
	if !strings.Contains(out, "may contain plaintext") {
		t.Errorf("lock did not warn about the leftover temp file:\n%s", out)
	}
	if got := string(mustRead(t, left)); got != "plaintext" {
		t.Error("leftover temp file changed or encrypted")
	}

	key := writeTestKey(t, id, "test passphrase")
	pf := writePassFile(t, "test passphrase\n")
	for _, cmd := range []func([]string) error{cmdLs, cmdUnlock} {
		out := captureOutput(t, func() {
			if err := cmd([]string{"-k", key, "-passphrase-file", pf, dir}); err != nil {
				t.Errorf("%v", err)
			}
		})
		if !strings.Contains(out, "may contain plaintext") {
			t.Errorf("no leftover warning:\n%s", out)
		}
	}
}
