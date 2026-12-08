package vault

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mas-projects/stego/internal/keys"
	"github.com/mas-projects/stego/internal/testutil"
)

// A hard link created while encrypting stops the deletion.
func TestLockKeepsOriginalLinkedDuringEncryption(t *testing.T) {
	_, pub := testutil.TestKeys(t)
	rcpt, err := keys.LoadRecipient(pub)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	p := filepath.Join(dir, "a.txt")
	testutil.WriteFile(t, p, []byte("ciao"), 0o600, time.Now())
	testHookBeforeRemove = func(path string) { testutil.Hardlink(t, path, filepath.Join(t.TempDir(), "late-link")) }
	defer func() { testHookBeforeRemove = func(string) {} }()

	_, err = LockFile(Job{Src: p, Dir: dir, Rel: "a.txt"}, rcpt, LockOpts{})
	if err == nil || !strings.Contains(err.Error(), "NOT deleted") {
		t.Fatalf("original deleted: %v", err)
	}
	if _, err := os.Stat(p); err != nil {
		t.Error("original deleted")
	}
}
