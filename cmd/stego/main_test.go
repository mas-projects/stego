package main

import (
	"archive/tar"
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"filippo.io/age"
	"github.com/mas-projects/stego/internal/keys"
	"github.com/mas-projects/stego/internal/testutil"
	"github.com/mas-projects/stego/internal/ui"
	"github.com/mas-projects/stego/internal/vault"
)

func TestRoundTrip(t *testing.T) {
	id, pub := testutil.TestKeys(t)
	dir := t.TempDir()
	mtime := time.Date(2024, 5, 17, 10, 30, 0, 0, time.UTC)
	want := map[string][]byte{
		"a.txt":           []byte("ciao\n"),
		"empty":           {},
		"sub/deep/b.bin":  testutil.RandomBytes(t, 200*1024), // several 64 KiB age chunks
		"spazio è ok.pdf": testutil.RandomBytes(t, 1000),
	}
	for rel, data := range want {
		testutil.WriteFile(t, filepath.Join(dir, filepath.FromSlash(rel)), data, 0o640, mtime)
	}

	if err := cmdLock([]string{"-k", pub, dir}); err != nil {
		t.Fatalf("lock: %v", err)
	}
	locked := testutil.AgeFiles(t, dir)
	if len(locked) != len(want) {
		t.Fatalf("got %d .age files, want %d", len(locked), len(want))
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != len(want) {
		t.Errorf("originals or sub-folders left after lock: %v", entries)
	}
	testutil.AssertNoTemp(t, dir)

	files, err := vault.CollectAgeFiles([]string{dir})
	if err != nil {
		t.Fatal(err)
	}
	for _, src := range files {
		if _, err := vault.UnlockFile(src, dir, []age.Identity{id}, false); err != nil {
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
		if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o640 { // no unix modes on Windows
			t.Errorf("%s: mode %v, want 0640", rel, fi.Mode().Perm())
		}
		if !fi.ModTime().Equal(mtime) {
			t.Errorf("%s: mtime %v, want %v", rel, fi.ModTime(), mtime)
		}
	}
	testutil.AssertNoTemp(t, dir)
}

func TestLockKeep(t *testing.T) {
	_, pub := testutil.TestKeys(t)
	dir := t.TempDir()
	p := filepath.Join(dir, "a.txt")
	testutil.WriteFile(t, p, []byte("ciao"), 0o600, time.Now())

	if err := cmdLock([]string{"-k", pub, "-keep", dir}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(p); err != nil {
		t.Errorf("original removed with -keep: %v", err)
	}
	if n := len(testutil.AgeFiles(t, dir)); n != 1 {
		t.Errorf("got %d .age files, want 1", n)
	}
}

func TestLockDryRun(t *testing.T) {
	_, pub := testutil.TestKeys(t)
	dir := t.TempDir()
	p := filepath.Join(dir, "a.txt")
	testutil.WriteFile(t, p, []byte("ciao"), 0o600, time.Now())

	if err := cmdLock([]string{"-k", pub, "-n", dir}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(p); err != nil {
		t.Errorf("original touched by dry run: %v", err)
	}
	if n := len(testutil.AgeFiles(t, dir)); n != 0 {
		t.Errorf("dry run wrote %d .age files", n)
	}
}

func TestLockSkipsKeyFiles(t *testing.T) {
	_, pub := testutil.TestKeys(t)
	dir := t.TempDir()
	for _, name := range []string{keys.KeyName, keys.PubName} {
		testutil.WriteFile(t, filepath.Join(dir, name), []byte("key"), 0o600, time.Now())
	}
	// Key folder inside the target: the files next to -k are protected too.
	keyDir := filepath.Join(dir, "keys")
	testutil.WriteFile(t, filepath.Join(keyDir, "my.pub"), testutil.MustRead(t, pub), 0o644, time.Now())
	testutil.WriteFile(t, filepath.Join(keyDir, keys.KeyName), []byte("key"), 0o600, time.Now())

	if err := cmdLock([]string{"-k", filepath.Join(keyDir, "my.pub"), dir}); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{
		filepath.Join(dir, keys.KeyName),
		filepath.Join(dir, keys.PubName),
		filepath.Join(keyDir, "my.pub"),
		filepath.Join(keyDir, keys.KeyName),
	} {
		if _, err := os.Stat(p); err != nil {
			t.Errorf("key file encrypted or removed: %s", p)
		}
	}
	if n := len(testutil.AgeFiles(t, dir)); n != 0 {
		t.Errorf("got %d .age files, want 0", n)
	}
}

// lockOne encrypts a single file with -keep and returns the .age path.
func lockOne(t *testing.T, pub string, data []byte) string {
	t.Helper()
	dir := t.TempDir()
	testutil.WriteFile(t, filepath.Join(dir, "a.bin"), data, 0o600, time.Now())
	if err := cmdLock([]string{"-k", pub, "-keep", dir}); err != nil {
		t.Fatal(err)
	}
	files := testutil.AgeFiles(t, dir)
	if len(files) != 1 {
		t.Fatalf("got %d .age files, want 1", len(files))
	}
	return files[0]
}

func TestUnlockRejectsDamagedFiles(t *testing.T) {
	id, pub := testutil.TestKeys(t)
	src := lockOne(t, pub, testutil.RandomBytes(t, 200*1024))
	orig := testutil.MustRead(t, src)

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
			in := filepath.Join(t.TempDir(), "x"+vault.Ext)
			if err := os.WriteFile(in, data, 0o600); err != nil {
				t.Fatal(err)
			}
			out := t.TempDir()
			if _, err := vault.UnlockFile(in, out, []age.Identity{id}, false); err == nil {
				t.Fatal("damaged file decrypted without error")
			}
			testutil.AssertEmpty(t, out)
		})
	}
}

func TestUnlockWrongKey(t *testing.T) {
	_, pub := testutil.TestKeys(t)
	other, _ := testutil.TestKeys(t)
	src := lockOne(t, pub, []byte("ciao"))
	out := t.TempDir()
	if _, err := vault.UnlockFile(src, out, []age.Identity{other}, false); err == nil {
		t.Fatal("decrypted with the wrong key")
	}
	testutil.AssertEmpty(t, out)
}

func TestUnlockRejectsMaliciousContent(t *testing.T) {
	id, _ := testutil.TestKeys(t)
	rcpt := id.Recipient()
	reg := func(name string) testutil.TarEntry {
		return testutil.TarEntry{Hdr: tar.Header{Typeflag: tar.TypeReg, Name: name}, Body: []byte("pwned")}
	}
	cases := map[string][]testutil.TarEntry{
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
		"temp file name":     {reg(vault.TmpPrefix + "abc")},
		"temp in sub-folder": {reg("sub/" + vault.TmpPrefix + "abc")},
		"symlink entry":      {{Hdr: tar.Header{Typeflag: tar.TypeSymlink, Name: "x", Linkname: "/etc/passwd"}, Body: nil}},
		"dir entry":          {{Hdr: tar.Header{Typeflag: tar.TypeDir, Name: "x/"}, Body: nil}},
		"hard link entry":    {{Hdr: tar.Header{Typeflag: tar.TypeLink, Name: "x", Linkname: "y"}, Body: nil}},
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
			src := testutil.CraftAge(t, t.TempDir(), rcpt, entries...)
			if _, err := vault.UnlockFile(src, out, []age.Identity{id}, false); err == nil {
				t.Fatal("malicious content accepted")
			}
			testutil.AssertEmpty(t, out)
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
	id, pub := testutil.TestKeys(t)
	src := lockOne(t, pub, []byte("new"))
	out := t.TempDir()
	dest := filepath.Join(out, "a.bin")
	testutil.WriteFile(t, dest, []byte("old"), 0o600, time.Now())

	if _, err := vault.UnlockFile(src, out, []age.Identity{id}, false); err == nil {
		t.Fatal("existing file overwritten without -force")
	}
	if got := string(testutil.MustRead(t, dest)); got != "old" {
		t.Errorf("existing file changed: %q", got)
	}
	if _, err := vault.UnlockFile(src, out, []age.Identity{id}, true); err != nil {
		t.Fatalf("-force: %v", err)
	}
	if got := string(testutil.MustRead(t, dest)); got != "new" {
		t.Errorf("-force did not overwrite: %q", got)
	}
	testutil.AssertNoTemp(t, out)
}

func TestReadHeader(t *testing.T) {
	id, pub := testutil.TestKeys(t)
	src := lockOne(t, pub, []byte("ciao"))
	hdr, err := vault.ReadHeader(src, []age.Identity{id})
	if err != nil {
		t.Fatal(err)
	}
	if hdr.Name != "a.bin" || hdr.Size != 4 {
		t.Errorf("got %q size %d, want a.bin size 4", hdr.Name, hdr.Size)
	}
}

func TestUnlockRefusesSymlinkEscape(t *testing.T) {
	id, _ := testutil.TestKeys(t)
	rcpt := id.Recipient()
	reg := func(name string) testutil.TarEntry {
		return testutil.TarEntry{Hdr: tar.Header{Typeflag: tar.TypeReg, Name: name}, Body: []byte("pwned")}
	}
	cases := map[string]func(out, outside string){
		"absolute link": func(out, outside string) { testutil.Symlink(t, outside, filepath.Join(out, "sub")) },
		"relative link": func(out, outside string) { testutil.Symlink(t, "..", filepath.Join(out, "sub")) },
		"link in nested dir": func(out, outside string) {
			os.Mkdir(filepath.Join(out, "a"), 0o700)
			testutil.Symlink(t, outside, filepath.Join(out, "a", "sub"))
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
				src := testutil.CraftAge(t, srcDir, rcpt, reg(names[name]))
				if _, err := vault.UnlockFile(src, out, []age.Identity{id}, true); err == nil {
					t.Fatal("write through an escaping symlink accepted")
				}
				testutil.AssertEmpty(t, outside)
				if _, err := os.Stat(filepath.Join(base, "x")); err == nil {
					t.Error("file written outside the output folder")
				}
				testutil.AssertNoTemp(t, base)
			})
		}
	}
}

func TestUnlockForceReplacesSymlinkNotTarget(t *testing.T) {
	id, _ := testutil.TestKeys(t)
	base := t.TempDir()
	out := filepath.Join(base, "out")
	os.Mkdir(out, 0o700)
	target := filepath.Join(base, "target")
	testutil.WriteFile(t, target, []byte("orig"), 0o600, time.Now())
	testutil.Symlink(t, target, filepath.Join(out, "x"))
	src := testutil.CraftAge(t, t.TempDir(), id.Recipient(),
		testutil.TarEntry{Hdr: tar.Header{Typeflag: tar.TypeReg, Name: "x"}, Body: []byte("new")})

	if _, err := vault.UnlockFile(src, out, []age.Identity{id}, false); err == nil {
		t.Fatal("existing symlink overwritten without -force")
	}
	if _, err := vault.UnlockFile(src, out, []age.Identity{id}, true); err != nil {
		t.Fatalf("-force: %v", err)
	}
	if got := string(testutil.MustRead(t, target)); got != "orig" {
		t.Errorf("symlink target changed: %q", got)
	}
	fi, err := os.Lstat(filepath.Join(out, "x"))
	if err != nil || !fi.Mode().IsRegular() {
		t.Fatalf("symlink not replaced by a regular file: %v %v", fi, err)
	}
	if got := string(testutil.MustRead(t, filepath.Join(out, "x"))); got != "new" {
		t.Errorf("got %q, want new", got)
	}
}

func TestUnlockAllowsSymlinkInsideOutput(t *testing.T) {
	id, _ := testutil.TestKeys(t)
	out := t.TempDir()
	os.Mkdir(filepath.Join(out, "real"), 0o700)
	testutil.Symlink(t, "real", filepath.Join(out, "alias"))
	src := testutil.CraftAge(t, t.TempDir(), id.Recipient(),
		testutil.TarEntry{Hdr: tar.Header{Typeflag: tar.TypeReg, Name: "alias/x"}, Body: []byte("ok")})

	if _, err := vault.UnlockFile(src, out, []age.Identity{id}, false); err != nil {
		t.Fatalf("symlink inside the output folder refused: %v", err)
	}
	if got := string(testutil.MustRead(t, filepath.Join(out, "real", "x"))); got != "ok" {
		t.Errorf("got %q, want ok", got)
	}
}

func TestUnlockCreatesOutputFolder(t *testing.T) {
	id, pub := testutil.TestKeys(t)
	src := lockOne(t, pub, []byte("ciao"))
	out := filepath.Join(t.TempDir(), "new", "out")
	if _, err := vault.UnlockFile(src, out, []age.Identity{id}, false); err != nil {
		t.Fatal(err)
	}
	if got := string(testutil.MustRead(t, filepath.Join(out, "a.bin"))); got != "ciao" {
		t.Errorf("got %q", got)
	}
}

func TestLsSanitisesNames(t *testing.T) {
	id, _ := testutil.TestKeys(t)
	key := testutil.WriteTestKey(t, id, "test passphrase")
	pf := testutil.WritePassFile(t, "test passphrase\n")
	dir := t.TempDir()
	testutil.CraftAge(t, dir, id.Recipient(),
		testutil.TarEntry{Hdr: tar.Header{Typeflag: tar.TypeReg, Name: testutil.EvilName}, Body: []byte("x")})

	var err error
	out := testutil.CaptureOutput(t, func() { err = cmdLs([]string{"-k", key, "-passphrase-file", pf, dir}) })
	if err != nil {
		t.Fatalf("ls: %v\n%s", err, out)
	}
	testutil.AssertNoEscapes(t, out)
	if !strings.Contains(out, `\x1b]52`) {
		t.Errorf("escaped name not listed: %q", out)
	}
}

func TestUnlockFailureSanitised(t *testing.T) {
	id, _ := testutil.TestKeys(t)
	src := testutil.CraftAge(t, t.TempDir(), id.Recipient(),
		testutil.TarEntry{Hdr: tar.Header{Typeflag: tar.TypeReg, Name: testutil.EvilName}, Body: []byte("x")})
	_, err := vault.UnlockFile(src, t.TempDir(), []age.Identity{id}, false)
	if err == nil {
		t.Fatal("name with control characters accepted")
	}
	testutil.AssertNoEscapes(t, testutil.CaptureOutput(t, func() { ui.FailLine("x", err) }))
}

// A crafted name equal to another .age file must not replace it (with
// unlock -force -rm the victim would be lost before being decrypted).
func TestUnlockForceKeepsOtherAgeFiles(t *testing.T) {
	id, _ := testutil.TestKeys(t)
	dir := t.TempDir()
	victim := testutil.CraftAge(t, dir, id.Recipient(),
		testutil.TarEntry{Hdr: tar.Header{Typeflag: tar.TypeReg, Name: "doc.txt"}, Body: []byte("important")})
	before := testutil.MustRead(t, victim)
	junk := testutil.CraftAge(t, dir, id.Recipient(),
		testutil.TarEntry{Hdr: tar.Header{Typeflag: tar.TypeReg, Name: filepath.Base(victim)}, Body: []byte("junk")})

	if _, err := vault.UnlockFile(junk, dir, []age.Identity{id}, true); err == nil {
		t.Error("name of another .age file accepted")
	}
	if !bytes.Equal(testutil.MustRead(t, victim), before) {
		t.Fatal("other .age file replaced")
	}
}

func TestUnlockMasksCraftedMode(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no unix permissions")
	}
	id, _ := testutil.TestKeys(t)
	out := t.TempDir()
	src := testutil.CraftAge(t, t.TempDir(), id.Recipient(),
		testutil.TarEntry{Hdr: tar.Header{Typeflag: tar.TypeReg, Name: "x", Mode: 0o6777}, Body: []byte("x")})
	if _, err := vault.UnlockFile(src, out, []age.Identity{id}, false); err != nil {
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

// The key line and the closing line are each set apart by a blank line, and
// the closing line carries no glyph (issue #5).
func TestOutputLayout(t *testing.T) {
	id, pub := testutil.TestKeys(t)
	key := testutil.WriteTestKey(t, id, "test passphrase")
	pf := testutil.WritePassFile(t, "test passphrase\n")
	dir := t.TempDir()
	testutil.WriteFile(t, filepath.Join(dir, "a.txt"), []byte("ciao"), 0o644, time.Now())

	run := map[string]func() error{
		"lock":   func() error { return cmdLock([]string{"-k", pub, dir}) },
		"ls":     func() error { return cmdLs([]string{"-k", key, "-passphrase-file", pf, dir}) },
		"verify": func() error { return cmdVerify([]string{"-k", key, "-passphrase-file", pf, dir}) },
		"unlock": func() error { return cmdUnlock([]string{"-k", key, "-passphrase-file", pf, "-rm", dir}) },
	}
	for _, name := range []string{"lock", "ls", "verify", "unlock"} {
		var err error
		out := testutil.CaptureOutput(t, func() { err = run[name]() })
		if err != nil {
			t.Fatalf("%s: %v\n%s", name, err, out)
		}
		lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
		n := len(lines)
		for i, l := range lines {
			if strings.Contains(l, " key ") && (i+1 >= n || lines[i+1] != "") {
				t.Errorf("%s: no blank line after the key line:\n%s", name, out)
			}
		}
		if n < 2 || lines[n-2] != "" {
			t.Errorf("%s: no blank line before the closing line:\n%s", name, out)
		}
		if last := lines[n-1]; !strings.HasPrefix(last, "1 file(s)") {
			t.Errorf("%s: closing line %q does not start with the count", name, last)
		}
	}
}

// lock -names keeps names and the folder layout; unlock restores every file
// in place. Without -names the output names stay random (issue #7).
func TestLockNames(t *testing.T) {
	id, pub := testutil.TestKeys(t)
	key := testutil.WriteTestKey(t, id, "test passphrase")
	pf := testutil.WritePassFile(t, "test passphrase\n")
	dir := t.TempDir()
	files := map[string]string{"a.txt": "root", "sub/a.txt": "same name", "sub/b.txt": "other"}
	for rel, body := range files {
		p := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		testutil.WriteFile(t, p, []byte(body), 0o600, time.Now())
	}

	var err error
	out := testutil.CaptureOutput(t, func() { err = cmdLock([]string{"-k", pub, "-names", dir}) })
	if err != nil {
		t.Fatalf("lock: %v\n%s", err, out)
	}
	for rel := range files {
		p := filepath.Join(dir, filepath.FromSlash(rel))
		if _, err := os.Stat(p + ".age"); err != nil {
			t.Errorf("%s.age missing", rel)
		}
		if _, err := os.Stat(p); err == nil {
			t.Errorf("%s not deleted", rel)
		}
	}

	out = testutil.CaptureOutput(t, func() { err = cmdUnlock([]string{"-k", key, "-passphrase-file", pf, "-rm", dir}) })
	if err != nil {
		t.Fatalf("unlock: %v\n%s", err, out)
	}
	for rel, body := range files {
		if got := string(testutil.MustRead(t, filepath.Join(dir, filepath.FromSlash(rel)))); got != body {
			t.Errorf("%s: got %q, want %q", rel, got, body)
		}
	}

	testutil.CaptureOutput(t, func() { err = cmdLock([]string{"-k", pub, filepath.Join(dir, "a.txt")}) })
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "a.txt.age")); err == nil {
		t.Error("name kept without -names")
	}
}
