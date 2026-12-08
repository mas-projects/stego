package vault

import (
	"archive/tar"
	"os"
	"path/filepath"
	"testing"

	"filippo.io/age"
	"github.com/mas-projects/stego/internal/testutil"
)

// FuzzUnlockFile feeds arbitrary bytes to UnlockFile as a .age file. It must
// never panic, and on failure must leave nothing behind; it may never write
// outside the output folder.
func FuzzUnlockFile(f *testing.F) {
	id, err := age.GenerateHybridIdentity()
	if err != nil {
		f.Fatal(err)
	}
	seedDir := f.TempDir()
	for _, name := range []string{"a.txt", "sub/b.txt", "../x", "x.age"} {
		src := testutil.CraftAge(&testing.T{}, seedDir, id.Recipient(),
			testutil.TarEntry{Hdr: tar.Header{Typeflag: tar.TypeReg, Name: name}, Body: []byte("seed")})
		b, err := os.ReadFile(src)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(b)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		base := t.TempDir()
		src := filepath.Join(base, "in.age")
		if err := os.WriteFile(src, data, 0o600); err != nil {
			t.Fatal(err)
		}
		out := filepath.Join(base, "out")
		if err := os.Mkdir(out, 0o700); err != nil {
			t.Fatal(err)
		}
		_, err := UnlockFile(src, out, []age.Identity{id}, false)
		if err != nil {
			testutil.AssertEmpty(t, out)
		}
		testutil.AssertNoTemp(t, out)
		entries, _ := os.ReadDir(base)
		if len(entries) != 2 {
			t.Errorf("unexpected files next to the output folder: %v", entries)
		}
	})
}
