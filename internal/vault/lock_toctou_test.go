package vault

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

// A path swapped for a symlink after collection is not followed.
func TestLockFileRefusesSymlinkSwap(t *testing.T) {
	_, pub := testutil.TestKeys(t)
	rcpt, err := keys.LoadRecipient(pub)
	if err != nil {
		t.Fatal(err)
	}
	base := t.TempDir()
	secret := filepath.Join(base, "secret")
	testutil.WriteFile(t, secret, []byte("not yours"), 0o600, time.Now())
	dir := filepath.Join(base, "dir")
	os.Mkdir(dir, 0o700)
	link := filepath.Join(dir, "a.txt")
	testutil.Symlink(t, secret, link)

	if _, err := LockFile(Job{Src: link, Dir: dir, Rel: "a.txt"}, rcpt, LockOpts{}); err == nil {
		t.Fatal("symlink followed")
	}
	if n := len(testutil.AgeFiles(t, dir)); n != 0 {
		t.Errorf("%d files encrypted through the symlink", n)
	}
	if _, err := os.Lstat(link); err != nil {
		t.Error("symlink removed")
	}
	if got := string(testutil.MustRead(t, secret)); got != "not yours" {
		t.Error("symlink target changed")
	}
}

// The path is swapped for a symlink between the Lstat check and Open.
func TestLockFileRefusesSymlinkSwapBeforeOpen(t *testing.T) {
	_, pub := testutil.TestKeys(t)
	rcpt, err := keys.LoadRecipient(pub)
	if err != nil {
		t.Fatal(err)
	}
	base := t.TempDir()
	secret := filepath.Join(base, "secret")
	testutil.WriteFile(t, secret, []byte("not yours"), 0o600, time.Now())
	dir := filepath.Join(base, "dir")
	os.Mkdir(dir, 0o700)
	p := filepath.Join(dir, "a.txt")
	testutil.WriteFile(t, p, []byte("ciao"), 0o600, time.Now())

	testHookBeforeOpen = func(path string) {
		os.Remove(path)
		testutil.Symlink(t, secret, path)
	}
	defer func() { testHookBeforeOpen = func(string) {} }()

	if _, err := LockFile(Job{Src: p, Dir: dir, Rel: "a.txt"}, rcpt, LockOpts{}); err == nil {
		t.Fatal("symlink swapped in before open was followed")
	}
	if n := len(testutil.AgeFiles(t, dir)); n != 0 {
		t.Errorf("%d files encrypted through the symlink", n)
	}
	if got := string(testutil.MustRead(t, secret)); got != "not yours" {
		t.Error("symlink target changed")
	}
}

func TestLockKeepsOriginalReplacedDuringEncryption(t *testing.T) {
	_, pub := testutil.TestKeys(t)
	rcpt, err := keys.LoadRecipient(pub)
	if err != nil {
		t.Fatal(err)
	}
	mtime := time.Date(2024, 1, 2, 3, 4, 5, 0, time.UTC)
	swaps := map[string]func(t *testing.T, path string){
		// Same size and mtime: only SameFile can tell.
		"other file, same size and mtime": func(t *testing.T, path string) {
			other := path + ".new"
			testutil.WriteFile(t, other, []byte("XXXX"), 0o600, mtime)
			if err := os.Rename(other, path); err != nil {
				if runtime.GOOS == "windows" {
					// Windows refuses to replace a file that is open (lock
					// holds it), so this swap cannot happen there.
					t.Skipf("cannot replace an open file on Windows: %v", err)
				}
				t.Fatal(err)
			}
		},
		"symlink": func(t *testing.T, path string) {
			os.Remove(path)
			testutil.Symlink(t, filepath.Join(filepath.Dir(path), "elsewhere"), path)
		},
	}
	for name, swap := range swaps {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			p := filepath.Join(dir, "a.txt")
			testutil.WriteFile(t, p, []byte("ciao"), 0o600, mtime)
			testHookBeforeRemove = func(path string) { swap(t, path) }
			defer func() { testHookBeforeRemove = func(string) {} }()

			_, err := LockFile(Job{Src: p, Dir: dir, Rel: "a.txt"}, rcpt, LockOpts{})
			if err == nil || !strings.Contains(err.Error(), "NOT deleted") {
				t.Fatalf("replaced path deleted: %v", err)
			}
			if _, err := os.Lstat(p); err != nil {
				t.Error("replacement removed")
			}
			if n := len(testutil.AgeFiles(t, dir)); n != 1 {
				t.Errorf("encrypted copy missing: %d .age files", n)
			}
		})
	}
}
