package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func hardlink(t *testing.T, oldname, newname string) {
	t.Helper()
	if err := os.Link(oldname, newname); err != nil {
		t.Skipf("hard links not available: %v", err)
	}
}

func TestLockSkipsHardLinkedFiles(t *testing.T) {
	_, pub := testKeys(t)
	dir := t.TempDir()
	p := filepath.Join(dir, "a.txt")
	writeFile(t, p, []byte("ciao"), 0o600, time.Now())
	other := filepath.Join(t.TempDir(), "other-name")
	hardlink(t, p, other)

	var err error
	out := captureOutput(t, func() { err = cmdLock([]string{"-k", pub, dir}) })
	if err == nil || !strings.Contains(out, "hard links") {
		t.Fatalf("hard-linked file not refused: %v\n%s", err, out)
	}
	if _, err := os.Stat(p); err != nil {
		t.Error("original deleted")
	}
	if n := len(ageFiles(t, dir)); n != 0 {
		t.Errorf("%d .age files, want 0", n)
	}

	// -keep deletes nothing, so it may encrypt the file.
	captureOutput(t, func() { err = cmdLock([]string{"-k", pub, "-keep", dir}) })
	if err != nil {
		t.Fatal(err)
	}
	if n := len(ageFiles(t, dir)); n != 1 {
		t.Errorf("-keep: %d .age files, want 1", n)
	}
}

// A hard link created while encrypting stops the deletion.
func TestLockKeepsOriginalLinkedDuringEncryption(t *testing.T) {
	_, pub := testKeys(t)
	rcpt, err := loadRecipient(pub)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	p := filepath.Join(dir, "a.txt")
	writeFile(t, p, []byte("ciao"), 0o600, time.Now())
	testHookBeforeRemove = func(path string) { hardlink(t, path, filepath.Join(t.TempDir(), "late-link")) }
	defer func() { testHookBeforeRemove = func(string) {} }()

	_, err = lockFile(lockJob{src: p, dir: dir, rel: "a.txt"}, rcpt, lockOpts{})
	if err == nil || !strings.Contains(err.Error(), "NOT deleted") {
		t.Fatalf("original deleted: %v", err)
	}
	if _, err := os.Stat(p); err != nil {
		t.Error("original deleted")
	}
}
