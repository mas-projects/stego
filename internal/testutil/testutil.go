// Package testutil holds test helpers shared by stego's packages. It must
// not import them (their internal tests import it).
package testutil

import (
	"archive/tar"
	"bytes"
	"crypto/rand"
	"encoding/base32"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"filippo.io/age"
	"filippo.io/age/armor"
)

// testKeys returns an in-memory key pair and the path of a stego.pub file
// written outside the folders under test.
// Mirrors of vault.Ext, vault.TmpPrefix, keys.KeyName and keys.PubName:
// importing those packages here would create an import cycle.
const (
	Ext       = ".age"
	TmpPrefix = ".stego-tmp-"
	KeyName   = "stego.key"
	PubName   = "stego.pub"
)

func TestKeys(t *testing.T) (*age.HybridIdentity, string) {
	t.Helper()
	id, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	pub := filepath.Join(t.TempDir(), PubName)
	if err := os.WriteFile(pub, []byte(id.Recipient().String()+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return id, pub
}

func WriteFile(t *testing.T, path string, data []byte, perm fs.FileMode, mtime time.Time) {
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

func RandomBytes(t *testing.T, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}

// ageFiles returns the .age files directly inside dir.
func AgeFiles(t *testing.T, dir string) []string {
	t.Helper()
	m, err := filepath.Glob(filepath.Join(dir, "*"+Ext))
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// assertNoTemp fails if any stego temp file is left under root.
func AssertNoTemp(t *testing.T, root string) {
	t.Helper()
	filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err == nil && strings.HasPrefix(d.Name(), TmpPrefix) {
			t.Errorf("temp file left behind: %s", p)
		}
		return nil
	})
}

// assertEmpty fails if root contains anything.
func AssertEmpty(t *testing.T, root string) {
	t.Helper()
	entries, err := os.ReadDir(root)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		t.Errorf("unexpected entry in %s: %s", root, e.Name())
	}
}

type TarEntry struct {
	Hdr  tar.Header
	Body []byte
}

// craftAge writes a .age file with arbitrary tar entries, as anyone holding
// only the public key could.
func CraftAge(t *testing.T, dir string, rcpt age.Recipient, entries ...TarEntry) string {
	t.Helper()
	var buf bytes.Buffer
	w, err := age.Encrypt(&buf, rcpt)
	if err != nil {
		t.Fatal(err)
	}
	tw := tar.NewWriter(w)
	for _, e := range entries {
		h := e.Hdr
		if h.Typeflag == tar.TypeReg {
			h.Size = int64(len(e.Body))
		}
		if h.Mode == 0 {
			h.Mode = 0o600
		}
		h.Format = tar.FormatPAX
		if err := tw.WriteHeader(&h); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(e.Body); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	name := strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(RandomBytes(t, 16))) + Ext
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func MustRead(t *testing.T, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func Symlink(t *testing.T, target, link string) {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlinks not available: %v", err)
	}
}

// writeTestKey writes id as a passphrase-protected key file, as keygen does.
func WriteTestKey(t *testing.T, id fmt.Stringer, pass string) string {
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
	p := filepath.Join(t.TempDir(), KeyName)
	if err := os.WriteFile(p, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func Hardlink(t *testing.T, oldname, newname string) {
	t.Helper()
	if err := os.Link(oldname, newname); err != nil {
		t.Skipf("hard links not available: %v", err)
	}
}

func WritePassFile(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "pass")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// withStdin runs f with os.Stdin reading content.
func WithStdin(t *testing.T, content string, f func()) {
	t.Helper()
	p := WritePassFile(t, content)
	in, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	old := os.Stdin
	os.Stdin = in
	defer func() { os.Stdin = old }()
	f()
}

// captureOutput runs f with stdout and stderr redirected and returns both.
func CaptureOutput(t *testing.T, f func()) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	oldOut, oldErr := os.Stdout, os.Stderr
	os.Stdout, os.Stderr = w, w
	done := make(chan string)
	go func() {
		b, _ := io.ReadAll(r)
		done <- string(b)
	}()
	defer func() { os.Stdout, os.Stderr = oldOut, oldErr }()
	f()
	w.Close()
	os.Stdout, os.Stderr = oldOut, oldErr
	return <-done
}

// evilName contains OSC 52 (clipboard write), a screen clear and a bidi override.
const EvilName = "\x1b]52;c;cHduZWQ=\x07\x1b[2J\u202Eevil"

func AssertNoEscapes(t *testing.T, out string) {
	t.Helper()
	if strings.ContainsAny(out, "\x1b\x07\u202E") {
		t.Errorf("raw control sequence reached the terminal: %q", out)
	}
}

func ListDir(t *testing.T, dir string) []string {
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
