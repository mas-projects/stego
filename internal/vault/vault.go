// Package vault encrypts files in place (lock) and decrypts them (unlock,
// verify, ls). Every .age file and every name stored in it is untrusted:
// anyone with the public key can create one.
package vault

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

const Ext = ".age"

const TmpPrefix = ".stego-tmp-"

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// hasAgeExt reports a .age name, in any case.
func hasAgeExt(name string) bool {
	return strings.HasSuffix(strings.ToLower(name), Ext)
}

func randomName() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return strings.ToLower(b32.EncodeToString(b)) + Ext, nil
}

// randomTmpName returns a fresh temp file name, for places where
// os.CreateTemp is not available (os.Root).
func randomTmpName() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return TmpPrefix + strings.ToLower(b32.EncodeToString(b)), nil
}

func verifyHash(path string, want []byte) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return err
	}
	if !bytes.Equal(h.Sum(nil), want) {
		return errors.New("verification failed: encrypted file on disk differs from what was written")
	}
	return nil
}

func syncDir(dir string) {
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync() // not supported on every OS/filesystem; best effort
		_ = d.Close()
	}
}

// RemoveEmptyDirs removes the sub-folders lock emptied, deepest first. Best
// effort: unreadable folders are skipped and non-empty ones fail to remove;
// symlinks are never followed (WalkDir reports them as non-directories).
func RemoveEmptyDirs(root string) {
	var dirs []string
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err == nil && d.IsDir() && p != root {
			dirs = append(dirs, p)
		}
		return nil
	})
	sort.Slice(dirs, func(i, k int) bool { return len(dirs[i]) > len(dirs[k]) })
	for _, d := range dirs {
		_ = os.Remove(d) // fails harmlessly if not empty
	}
}
