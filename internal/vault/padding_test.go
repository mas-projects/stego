package vault

import (
	"bufio"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"filippo.io/age"
	"github.com/mas-projects/stego/internal/keys"
	"github.com/mas-projects/stego/internal/testutil"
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

// lockSize encrypts a random file of size bytes (keeping it) and returns
// the .age path.
func lockSize(t *testing.T, pub string, size int, opts LockOpts) string {
	t.Helper()
	rcpt, err := keys.LoadRecipient(pub)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	src := filepath.Join(dir, "a.bin")
	testutil.WriteFile(t, src, testutil.RandomBytes(t, size), 0o600, time.Now())
	opts.Keep = true
	out, err := LockFile(Job{Src: src, Dir: dir, Rel: "a.bin"}, rcpt, opts)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestLockPadsBySize(t *testing.T) {
	id, pub := testutil.TestKeys(t)
	size := func(p string) int64 { fi, _ := os.Stat(p); return fi.Size() }

	// Close sizes become indistinguishable; without padding they are not.
	a, b := lockSize(t, pub, 100_000, LockOpts{}), lockSize(t, pub, 100_900, LockOpts{})
	if size(a) != size(b) {
		t.Errorf("padded sizes differ: %d vs %d", size(a), size(b))
	}
	na, nb := lockSize(t, pub, 100_000, LockOpts{NoPad: true}), lockSize(t, pub, 100_900, LockOpts{NoPad: true})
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
