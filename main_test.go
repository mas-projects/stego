package main

import (
	"archive/tar"
	"bytes"
	"crypto/rand"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"filippo.io/age"
)

// testKeys returns an in-memory key pair and the path of a stego.pub file
// written outside the folders under test.
func testKeys(t *testing.T) (*age.X25519Identity, string) {
	t.Helper()
	id, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	pub := filepath.Join(t.TempDir(), pubName)
	if err := os.WriteFile(pub, []byte(id.Recipient().String()+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return id, pub
}

func writeFile(t *testing.T, path string, data []byte, perm fs.FileMode, mtime time.Time) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, perm); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, perm); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(path, mtime, mtime); err != nil {
		t.Fatal(err)
	}
}

func randomBytes(t *testing.T, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}

// ageFiles returns the .age files directly inside dir.
func ageFiles(t *testing.T, dir string) []string {
	t.Helper()
	m, err := filepath.Glob(filepath.Join(dir, "*"+ext))
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// assertNoTemp fails if any stego temp file is left under root.
func assertNoTemp(t *testing.T, root string) {
	t.Helper()
	filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err == nil && strings.HasPrefix(d.Name(), tmpPrefix) {
			t.Errorf("temp file left behind: %s", p)
		}
		return nil
	})
}

// assertEmpty fails if root contains anything.
func assertEmpty(t *testing.T, root string) {
	t.Helper()
	entries, err := os.ReadDir(root)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		t.Errorf("unexpected entry in %s: %s", root, e.Name())
	}
}

type tarEntry struct {
	hdr  tar.Header
	body []byte
}

// craftAge writes a .age file with arbitrary tar entries, as anyone holding
// only the public key could.
func craftAge(t *testing.T, dir string, rcpt age.Recipient, entries ...tarEntry) string {
	t.Helper()
	var buf bytes.Buffer
	w, err := age.Encrypt(&buf, rcpt)
	if err != nil {
		t.Fatal(err)
	}
	tw := tar.NewWriter(w)
	for _, e := range entries {
		h := e.hdr
		if h.Typeflag == tar.TypeReg {
			h.Size = int64(len(e.body))
		}
		if h.Mode == 0 {
			h.Mode = 0o600
		}
		h.Format = tar.FormatPAX
		if err := tw.WriteHeader(&h); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(e.body); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	name, err := randomName()
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestRoundTrip(t *testing.T) {
	id, pub := testKeys(t)
	dir := t.TempDir()
	mtime := time.Date(2024, 5, 17, 10, 30, 0, 0, time.UTC)
	want := map[string][]byte{
		"a.txt":           []byte("ciao\n"),
		"empty":           {},
		"sub/deep/b.bin":  randomBytes(t, 200*1024), // several 64 KiB age chunks
		"spazio è ok.pdf": randomBytes(t, 1000),
	}
	for rel, data := range want {
		writeFile(t, filepath.Join(dir, filepath.FromSlash(rel)), data, 0o640, mtime)
	}

	if err := cmdLock([]string{"-k", pub, dir}); err != nil {
		t.Fatalf("lock: %v", err)
	}
	locked := ageFiles(t, dir)
	if len(locked) != len(want) {
		t.Fatalf("got %d .age files, want %d", len(locked), len(want))
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != len(want) {
		t.Errorf("originals or sub-folders left after lock: %v", entries)
	}
	assertNoTemp(t, dir)

	files, err := collectAgeFiles([]string{dir})
	if err != nil {
		t.Fatal(err)
	}
	for _, src := range files {
		if _, err := unlockFile(src, dir, []age.Identity{id}, false); err != nil {
			t.Fatalf("unlock %s: %v", src, err)
		}
	}
	for rel, data := range want {
		p := filepath.Join(dir, filepath.FromSlash(rel))
		got, err := os.ReadFile(p)
		if err != nil {
			t.Errorf("%s: %v", rel, err)
			continue
		}
		if !bytes.Equal(got, data) {
			t.Errorf("%s: content differs", rel)
		}
		fi, _ := os.Stat(p)
		if fi.Mode().Perm() != 0o640 {
			t.Errorf("%s: mode %v, want 0640", rel, fi.Mode().Perm())
		}
		if !fi.ModTime().Equal(mtime) {
			t.Errorf("%s: mtime %v, want %v", rel, fi.ModTime(), mtime)
		}
	}
	assertNoTemp(t, dir)
}

func TestLockKeep(t *testing.T) {
	_, pub := testKeys(t)
	dir := t.TempDir()
	p := filepath.Join(dir, "a.txt")
	writeFile(t, p, []byte("ciao"), 0o600, time.Now())

	if err := cmdLock([]string{"-k", pub, "-keep", dir}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(p); err != nil {
		t.Errorf("original removed with -keep: %v", err)
	}
	if n := len(ageFiles(t, dir)); n != 1 {
		t.Errorf("got %d .age files, want 1", n)
	}
}

func TestLockDryRun(t *testing.T) {
	_, pub := testKeys(t)
	dir := t.TempDir()
	p := filepath.Join(dir, "a.txt")
	writeFile(t, p, []byte("ciao"), 0o600, time.Now())

	if err := cmdLock([]string{"-k", pub, "-n", dir}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(p); err != nil {
		t.Errorf("original touched by dry run: %v", err)
	}
	if n := len(ageFiles(t, dir)); n != 0 {
		t.Errorf("dry run wrote %d .age files", n)
	}
}

func TestLockSkipsKeyFiles(t *testing.T) {
	_, pub := testKeys(t)
	dir := t.TempDir()
	for _, name := range []string{keyName, pubName} {
		writeFile(t, filepath.Join(dir, name), []byte("key"), 0o600, time.Now())
	}
	// Key folder inside the target: the files next to -k are protected too.
	keyDir := filepath.Join(dir, "keys")
	writeFile(t, filepath.Join(keyDir, "my.pub"), mustRead(t, pub), 0o644, time.Now())
	writeFile(t, filepath.Join(keyDir, keyName), []byte("key"), 0o600, time.Now())

	if err := cmdLock([]string{"-k", filepath.Join(keyDir, "my.pub"), dir}); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{
		filepath.Join(dir, keyName),
		filepath.Join(dir, pubName),
		filepath.Join(keyDir, "my.pub"),
		filepath.Join(keyDir, keyName),
	} {
		if _, err := os.Stat(p); err != nil {
			t.Errorf("key file encrypted or removed: %s", p)
		}
	}
	if n := len(ageFiles(t, dir)); n != 0 {
		t.Errorf("got %d .age files, want 0", n)
	}
}

func mustRead(t *testing.T, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// lockOne encrypts a single file with -keep and returns the .age path.
func lockOne(t *testing.T, pub string, data []byte) string {
	t.Helper()
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "a.bin"), data, 0o600, time.Now())
	if err := cmdLock([]string{"-k", pub, "-keep", dir}); err != nil {
		t.Fatal(err)
	}
	files := ageFiles(t, dir)
	if len(files) != 1 {
		t.Fatalf("got %d .age files, want 1", len(files))
	}
	return files[0]
}

func TestUnlockRejectsDamagedFiles(t *testing.T) {
	id, pub := testKeys(t)
	src := lockOne(t, pub, randomBytes(t, 200*1024))
	orig := mustRead(t, src)

	cases := map[string][]byte{
		"flipped byte in last chunk": func() []byte {
			b := bytes.Clone(orig)
			b[len(b)-100] ^= 1
			return b
		}(),
		"flipped byte in first chunk": func() []byte {
			b := bytes.Clone(orig)
			b[400] ^= 1
			return b
		}(),
		"truncated by 1 byte":   orig[:len(orig)-1],
		"truncated by 17 bytes": orig[:len(orig)-17],
		"truncated by half":     orig[:len(orig)/2],
		"bytes appended":        append(bytes.Clone(orig), "junk"...),
	}
	for name, data := range cases {
		t.Run(name, func(t *testing.T) {
			in := filepath.Join(t.TempDir(), "x"+ext)
			if err := os.WriteFile(in, data, 0o600); err != nil {
				t.Fatal(err)
			}
			out := t.TempDir()
			if _, err := unlockFile(in, out, []age.Identity{id}, false); err == nil {
				t.Fatal("damaged file decrypted without error")
			}
			assertEmpty(t, out)
		})
	}
}

func TestUnlockWrongKey(t *testing.T) {
	_, pub := testKeys(t)
	other, _ := testKeys(t)
	src := lockOne(t, pub, []byte("ciao"))
	out := t.TempDir()
	if _, err := unlockFile(src, out, []age.Identity{other}, false); err == nil {
		t.Fatal("decrypted with the wrong key")
	}
	assertEmpty(t, out)
}

func TestUnlockRejectsMaliciousContent(t *testing.T) {
	id, _ := testKeys(t)
	rcpt := id.Recipient()
	reg := func(name string) tarEntry {
		return tarEntry{tar.Header{Typeflag: tar.TypeReg, Name: name}, []byte("pwned")}
	}
	cases := map[string][]tarEntry{
		"parent dir":        {reg("../x")},
		"nested parent dir": {reg("a/../../x")},
		"absolute path":     {reg("/tmp/x")},
		"empty name":        {reg("")},
		"symlink entry":     {{tar.Header{Typeflag: tar.TypeSymlink, Name: "x", Linkname: "/etc/passwd"}, nil}},
		"dir entry":         {{tar.Header{Typeflag: tar.TypeDir, Name: "x/"}, nil}},
		"hard link entry":   {{tar.Header{Typeflag: tar.TypeLink, Name: "x", Linkname: "y"}, nil}},
		"extra entry":       {reg("a.txt"), reg("b.txt")},
		"no entry":          {},
	}
	for name, entries := range cases {
		t.Run(name, func(t *testing.T) {
			// out sits two levels below base so escapes land inside base.
			base := t.TempDir()
			out := filepath.Join(base, "o", "out")
			if err := os.MkdirAll(out, 0o700); err != nil {
				t.Fatal(err)
			}
			src := craftAge(t, t.TempDir(), rcpt, entries...)
			if _, err := unlockFile(src, out, []age.Identity{id}, false); err == nil {
				t.Fatal("malicious content accepted")
			}
			assertEmpty(t, out)
			if _, err := os.Stat(filepath.Join(base, "o", "x")); err == nil {
				t.Error("file written outside the output folder")
			}
			if _, err := os.Stat(filepath.Join(base, "x")); err == nil {
				t.Error("file written outside the output folder")
			}
		})
	}
}

func TestUnlockRefusesOverwrite(t *testing.T) {
	id, pub := testKeys(t)
	src := lockOne(t, pub, []byte("new"))
	out := t.TempDir()
	dest := filepath.Join(out, "a.bin")
	writeFile(t, dest, []byte("old"), 0o600, time.Now())

	if _, err := unlockFile(src, out, []age.Identity{id}, false); err == nil {
		t.Fatal("existing file overwritten without -force")
	}
	if got := string(mustRead(t, dest)); got != "old" {
		t.Errorf("existing file changed: %q", got)
	}
	if _, err := unlockFile(src, out, []age.Identity{id}, true); err != nil {
		t.Fatalf("-force: %v", err)
	}
	if got := string(mustRead(t, dest)); got != "new" {
		t.Errorf("-force did not overwrite: %q", got)
	}
	assertNoTemp(t, out)
}

func TestReadHeader(t *testing.T) {
	id, pub := testKeys(t)
	src := lockOne(t, pub, []byte("ciao"))
	hdr, err := readHeader(src, []age.Identity{id})
	if err != nil {
		t.Fatal(err)
	}
	if hdr.Name != "a.bin" || hdr.Size != 4 {
		t.Errorf("got %q size %d, want a.bin size 4", hdr.Name, hdr.Size)
	}
}
