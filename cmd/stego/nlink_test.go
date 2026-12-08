package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mas-projects/stego/internal/testutil"
)

func TestLockSkipsHardLinkedFiles(t *testing.T) {
	_, pub := testutil.TestKeys(t)
	dir := t.TempDir()
	p := filepath.Join(dir, "a.txt")
	testutil.WriteFile(t, p, []byte("ciao"), 0o600, time.Now())
	other := filepath.Join(t.TempDir(), "other-name")
	testutil.Hardlink(t, p, other)

	var err error
	out := testutil.CaptureOutput(t, func() { err = cmdLock([]string{"-k", pub, dir}) })
	if err == nil || !strings.Contains(out, "hard links") {
		t.Fatalf("hard-linked file not refused: %v\n%s", err, out)
	}
	if _, err := os.Stat(p); err != nil {
		t.Error("original deleted")
	}
	if n := len(testutil.AgeFiles(t, dir)); n != 0 {
		t.Errorf("%d .age files, want 0", n)
	}

	// -keep deletes nothing, so it may encrypt the file.
	testutil.CaptureOutput(t, func() { err = cmdLock([]string{"-k", pub, "-keep", dir}) })
	if err != nil {
		t.Fatal(err)
	}
	if n := len(testutil.AgeFiles(t, dir)); n != 1 {
		t.Errorf("-keep: %d .age files, want 1", n)
	}
}
