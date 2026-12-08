package main

import (
	"archive/tar"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"
)

func listDir(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	sort.Strings(names)
	return names
}

func TestVerify(t *testing.T) {
	id, pub := testKeys(t)
	key := writeTestKey(t, id, "test passphrase")
	pf := writePassFile(t, "test passphrase")
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "a.txt"), []byte("ciao"), 0o600, time.Now())
	writeFile(t, filepath.Join(dir, "sub", "b.bin"), randomBytes(t, 200*1024), 0o600, time.Now())
	captureOutput(t, func() { cmdLock([]string{"-k", pub, dir}) })
	before := listDir(t, dir)

	var err error
	out := captureOutput(t, func() { err = cmdVerify([]string{"-k", key, "-passphrase-file", pf, dir}) })
	if err != nil {
		t.Fatalf("verify of good files: %v\n%s", err, out)
	}
	if !strings.Contains(out, "2 file(s) verified") || !strings.Contains(out, "sub/b.bin") {
		t.Errorf("unexpected output:\n%s", out)
	}
	if got := listDir(t, dir); strings.Join(got, ",") != strings.Join(before, ",") {
		t.Errorf("verify changed the folder: %v -> %v", before, got)
	}

	// Damage the last chunk of the big file (only a full read notices), add
	// a file with an unsafe name and one with an extra entry (only the final
	// checks notice): all three fail, the small good file passes.
	var big string
	var bigSize int64
	for _, f := range ageFiles(t, dir) {
		if fi, _ := os.Stat(f); fi.Size() > bigSize {
			big, bigSize = f, fi.Size()
		}
	}
	data := mustRead(t, big)
	data[len(data)-100] ^= 1
	os.WriteFile(big, data, 0o600)
	craftAge(t, dir, id.Recipient(), tarEntry{tar.Header{Typeflag: tar.TypeReg, Name: "../x"}, []byte("x")})
	reg := func(name string) tarEntry {
		return tarEntry{tar.Header{Typeflag: tar.TypeReg, Name: name}, []byte("x")}
	}
	craftAge(t, dir, id.Recipient(), reg("one.txt"), reg("two.txt"))
	before = listDir(t, dir)

	out = captureOutput(t, func() { err = cmdVerify([]string{"-k", key, "-passphrase-file", pf, dir}) })
	var r reported
	if !asReported(err, &r) || r.n != 3 {
		t.Fatalf("want 3 failures, got %v\n%s", err, out)
	}
	if !strings.Contains(out, "1 file(s) verified") {
		t.Errorf("good file not verified:\n%s", out)
	}
	if got := listDir(t, dir); strings.Join(got, ",") != strings.Join(before, ",") {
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
