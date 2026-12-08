package main

import (
	"archive/tar"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"filippo.io/age"
)

func TestKeygenCreatesPostQuantumKeys(t *testing.T) {
	dir := t.TempDir()
	pf := writePassFile(t, "a long enough passphrase")
	captureOutput(t, func() {
		if err := cmdKeygen([]string{"-dir", dir, "-passphrase-file", pf}); err != nil {
			t.Fatal(err)
		}
	})
	pub := strings.TrimSpace(string(mustRead(t, filepath.Join(dir, PubName))))
	if !strings.HasPrefix(pub, "age1pq1") {
		t.Errorf("public key is not post-quantum: %.20s…", pub)
	}
	ids, err := LoadIdentities(filepath.Join(dir, KeyName), pf)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := ids[0].(*age.HybridIdentity); !ok || len(ids) != 1 {
		t.Errorf("private key is %T, want *age.HybridIdentity", ids[0])
	}
}

func TestLockRefusesClassicKey(t *testing.T) {
	old, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	pub := filepath.Join(t.TempDir(), PubName)
	writeFile(t, pub, []byte(old.Recipient().String()+"\n"), 0o644, time.Now())
	dir := t.TempDir()
	p := filepath.Join(dir, "a.txt")
	writeFile(t, p, []byte("ciao"), 0o600, time.Now())

	var lockErr error
	captureOutput(t, func() { lockErr = cmdLock([]string{"-k", pub, dir}) })
	if lockErr == nil || !strings.Contains(lockErr.Error(), "not post-quantum") {
		t.Fatalf("lock with an X25519 key: %v", lockErr)
	}
	if got := string(mustRead(t, p)); got != "ciao" {
		t.Error("original touched")
	}
	if n := len(ageFiles(t, dir)); n != 0 {
		t.Errorf("%d files encrypted with a classic key", n)
	}
}

// Files locked before 0.2.0 (X25519 keys) must still decrypt.
func TestUnlockReadsClassicFiles(t *testing.T) {
	old, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	craftAge(t, dir, old.Recipient(),
		tarEntry{tar.Header{Typeflag: tar.TypeReg, Name: "old.txt"}, []byte("vecchio")})
	key := writeTestKey(t, old, "test passphrase")
	pf := writePassFile(t, "test passphrase")

	out := captureOutput(t, func() {
		if err := cmdUnlock([]string{"-k", key, "-passphrase-file", pf, dir}); err != nil {
			t.Error(err)
		}
	})
	if got := string(mustRead(t, filepath.Join(dir, "old.txt"))); got != "vecchio" {
		t.Errorf("got %q", got)
	}
	if !strings.Contains(out, "not post-quantum") {
		t.Errorf("no warning about the old key:\n%s", out)
	}
	if _, err := os.Stat(filepath.Join(dir, "old.txt")); err != nil {
		t.Error(err)
	}
}

func TestLockedFileIsPostQuantum(t *testing.T) {
	id, pub := testKeys(t)
	src := lockOne(t, pub, []byte("ciao"))
	// The age header names the recipient type: mlkem768x25519 for hybrid keys.
	head := string(mustRead(t, src)[:200])
	if !strings.Contains(head, "mlkem768x25519") || strings.Contains(head, "-> X25519") {
		t.Errorf("not a post-quantum age file:\n%s", head)
	}
	if _, err := UnlockFile(src, t.TempDir(), []age.Identity{id}, false); err != nil {
		t.Fatal(err)
	}
}
