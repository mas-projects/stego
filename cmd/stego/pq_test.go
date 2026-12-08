package main

import (
	"archive/tar"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"filippo.io/age"
	"github.com/mas-projects/stego/internal/keys"
	"github.com/mas-projects/stego/internal/testutil"
	"github.com/mas-projects/stego/internal/vault"
)

func TestKeygenCreatesPostQuantumKeys(t *testing.T) {
	dir := t.TempDir()
	pf := testutil.WritePassFile(t, "a long enough passphrase")
	testutil.CaptureOutput(t, func() {
		if err := cmdKeygen([]string{"-dir", dir, "-passphrase-file", pf}); err != nil {
			t.Fatal(err)
		}
	})
	pub := strings.TrimSpace(string(testutil.MustRead(t, filepath.Join(dir, keys.PubName))))
	if !strings.HasPrefix(pub, "age1pq1") {
		t.Errorf("public key is not post-quantum: %.20s…", pub)
	}
	ids, err := keys.LoadIdentities(filepath.Join(dir, keys.KeyName), pf)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := ids[0].(*age.HybridIdentity); !ok || len(ids) != 1 {
		t.Errorf("private key is %T, want *age.HybridIdentity", ids[0])
	}
}

func TestLockRefusesClassicKey(t *testing.T) {
	//lint:ignore SA1019 an old X25519 key is exactly what this test needs
	old, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	pub := filepath.Join(t.TempDir(), keys.PubName)
	testutil.WriteFile(t, pub, []byte(old.Recipient().String()+"\n"), 0o644, time.Now())
	dir := t.TempDir()
	p := filepath.Join(dir, "a.txt")
	testutil.WriteFile(t, p, []byte("ciao"), 0o600, time.Now())

	var lockErr error
	testutil.CaptureOutput(t, func() { lockErr = cmdLock([]string{"-k", pub, dir}) })
	if lockErr == nil || !strings.Contains(lockErr.Error(), "not post-quantum") {
		t.Fatalf("lock with an X25519 key: %v", lockErr)
	}
	if got := string(testutil.MustRead(t, p)); got != "ciao" {
		t.Error("original touched")
	}
	if n := len(testutil.AgeFiles(t, dir)); n != 0 {
		t.Errorf("%d files encrypted with a classic key", n)
	}
}

// Files locked before 0.2.0 (X25519 keys) must still decrypt.
func TestUnlockReadsClassicFiles(t *testing.T) {
	//lint:ignore SA1019 an old X25519 key is exactly what this test needs
	old, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	testutil.CraftAge(t, dir, old.Recipient(),
		testutil.TarEntry{Hdr: tar.Header{Typeflag: tar.TypeReg, Name: "old.txt"}, Body: []byte("vecchio")})
	key := testutil.WriteTestKey(t, old, "test passphrase")
	pf := testutil.WritePassFile(t, "test passphrase")

	out := testutil.CaptureOutput(t, func() {
		if err := cmdUnlock([]string{"-k", key, "-passphrase-file", pf, dir}); err != nil {
			t.Error(err)
		}
	})
	if got := string(testutil.MustRead(t, filepath.Join(dir, "old.txt"))); got != "vecchio" {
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
	id, pub := testutil.TestKeys(t)
	src := lockOne(t, pub, []byte("ciao"))
	// The age header names the recipient type: mlkem768x25519 for hybrid keys.
	head := string(testutil.MustRead(t, src)[:200])
	if !strings.Contains(head, "mlkem768x25519") || strings.Contains(head, "-> X25519") {
		t.Errorf("not a post-quantum age file:\n%s", head)
	}
	if _, err := vault.UnlockFile(src, t.TempDir(), []age.Identity{id}, false); err != nil {
		t.Fatal(err)
	}
}
