package main

import (
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mas-projects/stego/internal/testutil"
)

func TestParseArgs(t *testing.T) {
	cases := []struct {
		args      []string
		paths     string
		k         string
		keep, dry bool
	}{
		{[]string{"-k", "K", "-keep", "a", "b"}, "a,b", "K", true, false},
		{[]string{"a", "-k", "K", "b", "-n"}, "a,b", "K", false, true},
		{[]string{"a", "b", "-keep"}, "a,b", "", true, false},
		{[]string{"-n", "--", "-weird", "-keep"}, "-weird,-keep", "", false, true},
		{[]string{"a", "--", "-x"}, "a,-x", "", false, false},
		{[]string{"-keep"}, "", "", true, false},
		{nil, "", "", false, false},
	}
	for _, c := range cases {
		f := flag.NewFlagSet("t", flag.ContinueOnError)
		k := f.String("k", "", "")
		keep := f.Bool("keep", false, "")
		dry := f.Bool("n", false, "")
		paths := parseArgs(f, c.args)
		if got := strings.Join(paths, ","); got != c.paths || *k != c.k || *keep != c.keep || *dry != c.dry {
			t.Errorf("%q: paths %q k %q keep %v n %v, want %q %q %v %v",
				c.args, got, *k, *keep, *dry, c.paths, c.k, c.keep, c.dry)
		}
	}
}

func TestFlagsAfterPaths(t *testing.T) {
	_, pub := testutil.TestKeys(t)
	dir := t.TempDir()
	p := filepath.Join(dir, "a.txt")
	testutil.WriteFile(t, p, []byte("ciao"), 0o600, time.Now())

	// Dry run given after the path: nothing may be encrypted.
	testutil.CaptureOutput(t, func() {
		if err := cmdLock([]string{dir, "-k", pub, "-n"}); err != nil {
			t.Fatal(err)
		}
	})
	if n := len(testutil.AgeFiles(t, dir)); n != 0 {
		t.Fatalf("-n after the path ignored: %d files encrypted", n)
	}
	testutil.CaptureOutput(t, func() {
		if err := cmdLock([]string{dir, "-keep", "-k", pub}); err != nil {
			t.Fatal(err)
		}
	})
	if _, err := os.Stat(p); err != nil {
		t.Error("-keep after the path ignored: original deleted")
	}
	if n := len(testutil.AgeFiles(t, dir)); n != 1 {
		t.Errorf("%d .age files, want 1", n)
	}
}

func TestKeygenRejectsPaths(t *testing.T) {
	var err error
	testutil.CaptureOutput(t, func() { err = cmdKeygen([]string{"-dir", t.TempDir(), "stray"}) })
	if err == nil || !strings.Contains(err.Error(), "unexpected argument") {
		t.Errorf("stray argument accepted: %v", err)
	}
}
