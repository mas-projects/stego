package main

import (
	"bufio"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"filippo.io/age"
)

func TestPadme(t *testing.T) {
	cases := map[int64]int64{
		0: 0, 1: 1, 2: 2, 3: 3, 9: 10, 100: 104, 513: 544, 1000: 1024,
		1024: 1024, 65537: 67584, 1 << 30: 1 << 30, 1<<30 + 1: 1<<30 + 1<<25,
	}
	for in, want := range cases {
		if got := padme(in); got != want {
			t.Errorf("padme(%d) = %d, want %d", in, got, want)
		}
	}
	for l := int64(1); l < 1<<22; l = l*3/2 + 7 {
		p := padme(l)
		if p < l || float64(p-l) > 0.12*float64(l)+1 {
			t.Errorf("padme(%d) = %d: overhead out of bounds", l, p)
		}
		if ps := paddedSize(l); ps%512 != 0 || ps < p || ps-p >= 512 {
			t.Errorf("paddedSize(%d) = %d", l, ps)
		}
	}
}

// decryptedLen returns the plaintext length of an .age file (tar + padding).
func decryptedLen(t *testing.T, id age.Identity, path string) int64 {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	r, err := age.Decrypt(bufio.NewReader(f), id)
	if err != nil {
		t.Fatal(err)
	}
	n, err := io.Copy(io.Discard, r)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func lockSize(t *testing.T, pub string, size int, extra ...string) string {
	t.Helper()
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "a.bin"), randomBytes(t, size), 0o600, time.Now())
	captureOutput(t, func() {
		if err := cmdLock(append(append([]string{"-k", pub, "-keep"}, extra...), dir)); err != nil {
			t.Fatal(err)
		}
	})
	return ageFiles(t, dir)[0]
}

func TestLockPadsBySize(t *testing.T) {
	id, pub := testKeys(t)
	size := func(p string) int64 { fi, _ := os.Stat(p); return fi.Size() }

	// Close sizes become indistinguishable; without padding they are not.
	a, b := lockSize(t, pub, 100_000), lockSize(t, pub, 100_900)
	if size(a) != size(b) {
		t.Errorf("padded sizes differ: %d vs %d", size(a), size(b))
	}
	na, nb := lockSize(t, pub, 100_000, "-no-pad"), lockSize(t, pub, 100_900, "-no-pad")
	if size(na) == size(nb) {
		t.Error("-no-pad: sizes equal, padding still applied")
	}
	if size(na) >= size(a) {
		t.Errorf("-no-pad file (%d) not smaller than padded (%d)", size(na), size(a))
	}

	// The plaintext is a whole Padmé length and still decrypts to the file.
	if n := decryptedLen(t, id, a); n != paddedSize(n) || n%512 != 0 {
		t.Errorf("payload %d is not a padded size", n)
	}
	out := t.TempDir()
	if _, err := UnlockFile(a, out, []age.Identity{id}, false); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(filepath.Join(out, "a.bin")); fi.Size() != 100_000 {
		t.Errorf("decrypted size %d, want 100000", fi.Size())
	}
	if _, err := VerifyFile(a, []age.Identity{id}); err != nil {
		t.Errorf("verify of a padded file: %v", err)
	}
}
