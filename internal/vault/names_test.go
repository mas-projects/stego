package vault

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"filippo.io/age"
	"github.com/mas-projects/stego/internal/keys"
	"github.com/mas-projects/stego/internal/testutil"
)

func lockNamed(t *testing.T, pub, dir, name string) (string, error) {
	t.Helper()
	rcpt, err := keys.LoadRecipient(pub)
	if err != nil {
		t.Fatal(err)
	}
	return LockFile(Job{Src: filepath.Join(dir, name), Dir: dir, Rel: name}, rcpt, LockOpts{Names: true})
}

func TestLockNamesKeepsName(t *testing.T) {
	id, pub := testutil.TestKeys(t)
	dir := t.TempDir()
	testutil.WriteFile(t, filepath.Join(dir, "contratto.pdf"), []byte("ciao"), 0o600, time.Now())

	out, err := lockNamed(t, pub, dir, "contratto.pdf")
	if err != nil {
		t.Fatal(err)
	}
	if want := filepath.Join(dir, "contratto.pdf.age"); out != want {
		t.Errorf("output %q, want %q", out, want)
	}
	testutil.AssertNoTemp(t, dir)
	dst := t.TempDir()
	if _, err := UnlockFile(out, dst, []age.Identity{id}, false); err != nil {
		t.Fatal(err)
	}
	if got := string(testutil.MustRead(t, filepath.Join(dst, "contratto.pdf"))); got != "ciao" {
		t.Errorf("got %q", got)
	}
}

// An existing .age file with the same name is never replaced (mutation
// check: open the placeholder with O_TRUNC instead of O_EXCL).
func TestLockNamesRefusesExisting(t *testing.T) {
	dir := t.TempDir()
	testutil.WriteFile(t, filepath.Join(dir, "a.txt"), []byte("new"), 0o600, time.Now())
	testutil.WriteFile(t, filepath.Join(dir, "a.txt.age"), []byte("old"), 0o600, time.Now())

	_, pub := testutil.TestKeys(t)
	if _, err := lockNamed(t, pub, dir, "a.txt"); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("existing file not refused: %v", err)
	}
	if got := string(testutil.MustRead(t, filepath.Join(dir, "a.txt.age"))); got != "old" {
		t.Errorf("existing .age overwritten: %q", got)
	}
	if got := string(testutil.MustRead(t, filepath.Join(dir, "a.txt"))); got != "new" {
		t.Errorf("original changed: %q", got)
	}
	testutil.AssertNoTemp(t, dir)
}

// On a case-insensitive filesystem (macOS, Windows default) a name that
// differs only in case is the same file and is refused too.
func TestLockNamesRefusesCaseVariant(t *testing.T) {
	dir := t.TempDir()
	testutil.WriteFile(t, filepath.Join(dir, "A.TXT.age"), []byte("old"), 0o600, time.Now())
	if _, err := os.Stat(filepath.Join(dir, "a.txt.age")); err != nil {
		t.Skip("case-sensitive filesystem")
	}
	testutil.WriteFile(t, filepath.Join(dir, "a.txt"), []byte("new"), 0o600, time.Now())

	_, pub := testutil.TestKeys(t)
	if _, err := lockNamed(t, pub, dir, "a.txt"); err == nil {
		t.Fatal("case variant not refused")
	}
	if got := string(testutil.MustRead(t, filepath.Join(dir, "A.TXT.age"))); got != "old" {
		t.Errorf("existing .age overwritten: %q", got)
	}
}
