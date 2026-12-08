package main

import (
	"archive/tar"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mas-projects/stego/internal/testutil"
)

func TestVerify(t *testing.T) {
	id, pub := testutil.TestKeys(t)
	key := testutil.WriteTestKey(t, id, "test passphrase")
	pf := testutil.WritePassFile(t, "test passphrase")
	dir := t.TempDir()
	testutil.WriteFile(t, filepath.Join(dir, "a.txt"), []byte("ciao"), 0o600, time.Now())
	testutil.WriteFile(t, filepath.Join(dir, "sub", "b.bin"), testutil.RandomBytes(t, 200*1024), 0o600, time.Now())
	testutil.CaptureOutput(t, func() { cmdLock([]string{"-k", pub, dir}) })
	before := testutil.ListDir(t, dir)

	var err error
	out := testutil.CaptureOutput(t, func() { err = cmdVerify([]string{"-k", key, "-passphrase-file", pf, dir}) })
	if err != nil {
		t.Fatalf("verify of good files: %v\n%s", err, out)
	}
	if !strings.Contains(out, "2 file(s) verified") || !strings.Contains(out, "sub/b.bin") {
		t.Errorf("unexpected output:\n%s", out)
	}
	if got := testutil.ListDir(t, dir); strings.Join(got, ",") != strings.Join(before, ",") {
		t.Errorf("verify changed the folder: %v -> %v", before, got)
	}

	// Damage the last chunk of the big file (only a full read notices), add
	// a file with an unsafe name and one with an extra entry (only the final
	// checks notice): all three fail, the small good file passes.
	var big string
	var bigSize int64
	for _, f := range testutil.AgeFiles(t, dir) {
		if fi, _ := os.Stat(f); fi.Size() > bigSize {
			big, bigSize = f, fi.Size()
		}
	}
	data := testutil.MustRead(t, big)
	data[len(data)-100] ^= 1
	os.WriteFile(big, data, 0o600)
	testutil.CraftAge(t, dir, id.Recipient(), testutil.TarEntry{Hdr: tar.Header{Typeflag: tar.TypeReg, Name: "../x"}, Body: []byte("x")})
	reg := func(name string) testutil.TarEntry {
		return testutil.TarEntry{Hdr: tar.Header{Typeflag: tar.TypeReg, Name: name}, Body: []byte("x")}
	}
	testutil.CraftAge(t, dir, id.Recipient(), reg("one.txt"), reg("two.txt"))
	before = testutil.ListDir(t, dir)

	out = testutil.CaptureOutput(t, func() { err = cmdVerify([]string{"-k", key, "-passphrase-file", pf, dir}) })
	var r reported
	if !asReported(err, &r) || r.n != 3 {
		t.Fatalf("want 3 failures, got %v\n%s", err, out)
	}
	if !strings.Contains(out, "1 file(s) verified") {
		t.Errorf("good file not verified:\n%s", out)
	}
	if got := testutil.ListDir(t, dir); strings.Join(got, ",") != strings.Join(before, ",") {
		t.Errorf("verify changed the folder: %v -> %v", before, got)
	}
}

func asReported(err error, r *reported) bool {
	v, ok := err.(reported)
	if ok {
		*r = v
	}
	return ok
}
