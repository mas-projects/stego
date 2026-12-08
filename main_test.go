package main

import (
	"archive/tar"
	"bytes"
	"crypto/rand"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"filippo.io/age"
	"filippo.io/age/armor"
)

// testKeys returns an in-memory key pair and the path of a stego.pub file
// written outside the folders under test.
func testKeys(t *testing.T) (*age.HybridIdentity, string) {
	t.Helper()
	id, err := age.GenerateHybridIdentity()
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
		"parent dir":         {reg("../x")},
		"nested parent dir":  {reg("a/../../x")},
		"absolute path":      {reg("/tmp/x")},
		"empty name":         {reg("")},
		"OSC 52 in name":     {reg("\x1b]52;c;cHduZWQ=\x07x")},
		"newline in name":    {reg("a\nb")},
		"bidi override":      {reg("invoice\u202Efdp.exe")},
		"invalid UTF-8":      {reg("bad\xffname")},
		".age name":          {reg("k43chqa7fsyp3oitp5wm5y2uku.age")},
		".AGE in sub-folder": {reg("sub/X.AGE")},
		"temp file name":     {reg(tmpPrefix + "abc")},
		"temp in sub-folder": {reg("sub/" + tmpPrefix + "abc")},
		"symlink entry":      {{tar.Header{Typeflag: tar.TypeSymlink, Name: "x", Linkname: "/etc/passwd"}, nil}},
		"dir entry":          {{tar.Header{Typeflag: tar.TypeDir, Name: "x/"}, nil}},
		"hard link entry":    {{tar.Header{Typeflag: tar.TypeLink, Name: "x", Linkname: "y"}, nil}},
		"extra entry":        {reg("a.txt"), reg("b.txt")},
		"no entry":           {},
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

func symlink(t *testing.T, target, link string) {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlinks not available: %v", err)
	}
}

func TestUnlockRefusesSymlinkEscape(t *testing.T) {
	id, _ := testKeys(t)
	rcpt := id.Recipient()
	reg := func(name string) tarEntry {
		return tarEntry{tar.Header{Typeflag: tar.TypeReg, Name: name}, []byte("pwned")}
	}
	cases := map[string]func(out, outside string){
		"absolute link": func(out, outside string) { symlink(t, outside, filepath.Join(out, "sub")) },
		"relative link": func(out, outside string) { symlink(t, "..", filepath.Join(out, "sub")) },
		"link in nested dir": func(out, outside string) {
			os.Mkdir(filepath.Join(out, "a"), 0o700)
			symlink(t, outside, filepath.Join(out, "a", "sub"))
		},
	}
	names := map[string]string{
		"absolute link":      "sub/x",
		"relative link":      "sub/x",
		"link in nested dir": "a/sub/x",
	}
	for name, setup := range cases {
		for _, defaultOut := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/default out %v", name, defaultOut), func(t *testing.T) {
				base := t.TempDir()
				out := filepath.Join(base, "out")
				outside := filepath.Join(base, "outside")
				for _, d := range []string{out, outside} {
					if err := os.Mkdir(d, 0o700); err != nil {
						t.Fatal(err)
					}
				}
				setup(out, outside)
				// Default output folder: the crafted file sits in the
				// folder it is decrypted into (e.g. a synced folder).
				srcDir := t.TempDir()
				if defaultOut {
					srcDir = out
				}
				src := craftAge(t, srcDir, rcpt, reg(names[name]))
				if _, err := unlockFile(src, out, []age.Identity{id}, true); err == nil {
					t.Fatal("write through an escaping symlink accepted")
				}
				assertEmpty(t, outside)
				if _, err := os.Stat(filepath.Join(base, "x")); err == nil {
					t.Error("file written outside the output folder")
				}
				assertNoTemp(t, base)
			})
		}
	}
}

func TestUnlockForceReplacesSymlinkNotTarget(t *testing.T) {
	id, _ := testKeys(t)
	base := t.TempDir()
	out := filepath.Join(base, "out")
	os.Mkdir(out, 0o700)
	target := filepath.Join(base, "target")
	writeFile(t, target, []byte("orig"), 0o600, time.Now())
	symlink(t, target, filepath.Join(out, "x"))
	src := craftAge(t, t.TempDir(), id.Recipient(),
		tarEntry{tar.Header{Typeflag: tar.TypeReg, Name: "x"}, []byte("new")})

	if _, err := unlockFile(src, out, []age.Identity{id}, false); err == nil {
		t.Fatal("existing symlink overwritten without -force")
	}
	if _, err := unlockFile(src, out, []age.Identity{id}, true); err != nil {
		t.Fatalf("-force: %v", err)
	}
	if got := string(mustRead(t, target)); got != "orig" {
		t.Errorf("symlink target changed: %q", got)
	}
	fi, err := os.Lstat(filepath.Join(out, "x"))
	if err != nil || !fi.Mode().IsRegular() {
		t.Fatalf("symlink not replaced by a regular file: %v %v", fi, err)
	}
	if got := string(mustRead(t, filepath.Join(out, "x"))); got != "new" {
		t.Errorf("got %q, want new", got)
	}
}

func TestUnlockAllowsSymlinkInsideOutput(t *testing.T) {
	id, _ := testKeys(t)
	out := t.TempDir()
	os.Mkdir(filepath.Join(out, "real"), 0o700)
	symlink(t, "real", filepath.Join(out, "alias"))
	src := craftAge(t, t.TempDir(), id.Recipient(),
		tarEntry{tar.Header{Typeflag: tar.TypeReg, Name: "alias/x"}, []byte("ok")})

	if _, err := unlockFile(src, out, []age.Identity{id}, false); err != nil {
		t.Fatalf("symlink inside the output folder refused: %v", err)
	}
	if got := string(mustRead(t, filepath.Join(out, "real", "x"))); got != "ok" {
		t.Errorf("got %q, want ok", got)
	}
}

func TestUnlockCreatesOutputFolder(t *testing.T) {
	id, pub := testKeys(t)
	src := lockOne(t, pub, []byte("ciao"))
	out := filepath.Join(t.TempDir(), "new", "out")
	if _, err := unlockFile(src, out, []age.Identity{id}, false); err != nil {
		t.Fatal(err)
	}
	if got := string(mustRead(t, filepath.Join(out, "a.bin"))); got != "ciao" {
		t.Errorf("got %q", got)
	}
}

// writeTestKey writes id as a passphrase-protected key file, as keygen does.
func writeTestKey(t *testing.T, id fmt.Stringer, pass string) string {
	t.Helper()
	sr, err := age.NewScryptRecipient(pass)
	if err != nil {
		t.Fatal(err)
	}
	sr.SetWorkFactor(10) // fast tests
	var buf bytes.Buffer
	aw := armor.NewWriter(&buf)
	ew, err := age.Encrypt(aw, sr)
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprintln(ew, id.String())
	if err := ew.Close(); err != nil {
		t.Fatal(err)
	}
	if err := aw.Close(); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), keyName)
	if err := os.WriteFile(p, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLsSanitisesNames(t *testing.T) {
	id, _ := testKeys(t)
	key := writeTestKey(t, id, "test passphrase")
	pf := writePassFile(t, "test passphrase\n")
	dir := t.TempDir()
	craftAge(t, dir, id.Recipient(),
		tarEntry{tar.Header{Typeflag: tar.TypeReg, Name: evilName}, []byte("x")})

	var err error
	out := captureOutput(t, func() { err = cmdLs([]string{"-k", key, "-passphrase-file", pf, dir}) })
	if err != nil {
		t.Fatalf("ls: %v\n%s", err, out)
	}
	assertNoEscapes(t, out)
	if !strings.Contains(out, `\x1b]52`) {
		t.Errorf("escaped name not listed: %q", out)
	}
}

func TestUnlockFailureSanitised(t *testing.T) {
	id, _ := testKeys(t)
	src := craftAge(t, t.TempDir(), id.Recipient(),
		tarEntry{tar.Header{Typeflag: tar.TypeReg, Name: evilName}, []byte("x")})
	_, err := unlockFile(src, t.TempDir(), []age.Identity{id}, false)
	if err == nil {
		t.Fatal("name with control characters accepted")
	}
	assertNoEscapes(t, captureOutput(t, func() { failLine("x", err) }))
}

// A crafted name equal to another .age file must not replace it (with
// unlock -force -rm the victim would be lost before being decrypted).
func TestUnlockForceKeepsOtherAgeFiles(t *testing.T) {
	id, _ := testKeys(t)
	dir := t.TempDir()
	victim := craftAge(t, dir, id.Recipient(),
		tarEntry{tar.Header{Typeflag: tar.TypeReg, Name: "doc.txt"}, []byte("important")})
	before := mustRead(t, victim)
	junk := craftAge(t, dir, id.Recipient(),
		tarEntry{tar.Header{Typeflag: tar.TypeReg, Name: filepath.Base(victim)}, []byte("junk")})

	if _, err := unlockFile(junk, dir, []age.Identity{id}, true); err == nil {
		t.Error("name of another .age file accepted")
	}
	if !bytes.Equal(mustRead(t, victim), before) {
		t.Fatal("other .age file replaced")
	}
}

func TestRestoredPerm(t *testing.T) {
	cases := map[int64]fs.FileMode{
		0o640:  0o640,
		0o600:  0o600,
		0o755:  0o755,
		0o777:  0o755,
		0o666:  0o644,
		0o4777: 0o755, // setuid
		0o2775: 0o755, // setgid
		0o1777: 0o755, // sticky
		0:      0o600,
		0o044:  0o644,
		0o400:  0o400,
	}
	for in, want := range cases {
		if got := restoredPerm(in); got != want {
			t.Errorf("restoredPerm(%#o) = %#o, want %#o", in, got, want)
		}
	}
}

func TestUnlockMasksCraftedMode(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no unix permissions")
	}
	id, _ := testKeys(t)
	out := t.TempDir()
	src := craftAge(t, t.TempDir(), id.Recipient(),
		tarEntry{tar.Header{Typeflag: tar.TypeReg, Name: "x", Mode: 0o6777}, []byte("x")})
	if _, err := unlockFile(src, out, []age.Identity{id}, false); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(filepath.Join(out, "x"))
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode() != 0o755 {
		t.Errorf("mode %v, want -rwxr-xr-x", fi.Mode())
	}
}
