package vault

import (
	"archive/tar"
	"bufio"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"

	"filippo.io/age"
	"github.com/mas-projects/stego/internal/keys"
	"github.com/mas-projects/stego/internal/ui"
)

// storedFile is a .age file being decrypted: its single tar entry, already
// checked, and the content still to read.
type storedFile struct {
	f     *os.File
	r     io.Reader // decrypted stream
	tr    *tar.Reader
	hdr   *tar.Header
	local string // checked stored name, as a local path
}

// openStored decrypts src and checks its tar entry: exactly one regular
// file with a safe name. Read the content from s.tr, then call Finish.
func openStored(src string, ids []age.Identity) (*storedFile, error) {
	s, err := openEntry(src, ids)
	if err != nil {
		return nil, err
	}
	if s.local, err = checkStoredName(s.hdr.Name); err != nil {
		_ = s.Close()
		return nil, err
	}
	return s, nil
}

// openEntry decrypts src up to its first tar entry, which must be a regular
// file. The stored name is not checked.
func openEntry(src string, ids []age.Identity) (*storedFile, error) {
	f, err := os.Open(src)
	if err != nil {
		return nil, err
	}
	s := &storedFile{f: f}
	if err := s.readEntry(ids); err != nil {
		_ = f.Close()
		return nil, err
	}
	return s, nil
}

func (s *storedFile) readEntry(ids []age.Identity) error {
	var err error
	if s.r, err = age.Decrypt(bufio.NewReader(s.f), ids...); err != nil {
		return fmt.Errorf("decrypt: %w", err)
	}
	s.tr = tar.NewReader(s.r)
	if s.hdr, err = s.tr.Next(); err != nil {
		return fmt.Errorf("bad content: %w", err)
	}
	if s.hdr.Typeflag != tar.TypeReg {
		return errors.New("bad content: not a regular file entry")
	}
	return nil
}

// Finish checks there is nothing after the entry and reads to the very end,
// so age authenticates the final chunk (truncation, trailing data).
func (s *storedFile) Finish() error {
	if _, err := s.tr.Next(); err != io.EOF {
		return errors.New("bad content: unexpected extra entries")
	}
	if _, err := io.Copy(io.Discard, s.r); err != nil {
		return fmt.Errorf("decrypt: %w", err)
	}
	return nil
}

func (s *storedFile) Close() error { return s.f.Close() }

func UnlockFile(src, outDir string, ids []age.Identity, force bool) (string, error) {
	s, err := openStored(src, ids)
	if err != nil {
		return "", err
	}
	defer s.Close()
	hdr, local := s.hdr, s.local
	dest := filepath.Join(outDir, local)

	// Every write goes through an os.Root: symlinks or ".." that would lead
	// outside outDir are refused by the OS, not just checked lexically.
	// The .age files (and the folder they sit in) may come from anyone
	// holding the public key.
	if err := os.MkdirAll(outDir, 0o700); err != nil {
		return "", err
	}
	root, err := os.OpenRoot(outDir)
	if err != nil {
		return "", err
	}
	defer root.Close()
	if !force {
		if _, err := root.Lstat(local); err == nil {
			return "", fmt.Errorf("%s already exists (use -force to overwrite)", dest)
		}
	}
	if err := root.MkdirAll(filepath.Dir(local), 0o700); err != nil {
		return "", err
	}

	tmpName, err := randomTmpName()
	if err != nil {
		return "", err
	}
	tmpPath := filepath.Join(filepath.Dir(local), tmpName)
	f, err := root.OpenFile(tmpPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", err
	}
	tmp := newTempFile(f, tmpPath, root.Remove)
	defer tmp.Done()

	if _, err := io.Copy(tmp, s.tr); err != nil {
		return "", fmt.Errorf("decrypt: %w", err)
	}
	if err := s.Finish(); err != nil {
		return "", err
	}
	if err := tmp.Sync(); err != nil {
		return "", err
	}
	if err := tmp.Close(); err != nil {
		return "", err
	}
	perm := restoredPerm(hdr.Mode)
	if err := root.Chmod(tmpPath, perm); err != nil {
		ui.WarnLine("%s: cannot set permissions: %v", dest, err)
	}
	if err := root.Rename(tmpPath, local); err != nil {
		return "", err
	}
	tmp.Keep()
	if err := root.Chtimes(local, hdr.ModTime, hdr.ModTime); err != nil {
		ui.WarnLine("%s: cannot set modification time: %v", dest, err)
	}
	return dest, nil
}

// restoredPerm returns the permissions to give a decrypted file. The mode
// comes from the .age file, which anyone with the public key can craft:
// setuid/setgid/sticky are dropped and group/others never get write access.
func restoredPerm(mode int64) fs.FileMode {
	// #nosec G115 -- truncating a crafted mode is harmless: only the
	// permission bits are kept, then masked.
	perm := fs.FileMode(mode).Perm() & 0o755
	if perm&0o600 == 0 {
		perm |= 0o600 // the owner must be able to read and write it
	}
	return perm
}

// checkStoredName validates the name stored in a .age file, which anyone
// holding the public key can choose, and returns it as a local path.
func checkStoredName(name string) (string, error) {
	if ui.HasUnsafeChars(name) {
		return "", fmt.Errorf("refusing name with control characters %q", name)
	}
	if isWindows {
		if err := windowsNameProblem(name); err != nil {
			return "", err
		}
	}
	local := filepath.FromSlash(name)
	if !filepath.IsLocal(local) {
		return "", fmt.Errorf("refusing unsafe path %q", name)
	}
	// A name stego itself would treat as encrypted or temporary could
	// replace another .age file (unlock -force -rm) or hide as a temp file.
	base := filepath.Base(local)
	if hasAgeExt(base) || isTemp(base) {
		return "", fmt.Errorf("refusing reserved name %q", name)
	}
	return local, nil
}

func VerifyFile(src string, ids []age.Identity) (string, error) {
	s, err := openStored(src, ids)
	if err != nil {
		return "", err
	}
	defer s.Close()
	n, err := io.Copy(io.Discard, s.tr)
	if err != nil {
		return "", fmt.Errorf("decrypt: %w", err)
	}
	if n != s.hdr.Size {
		return "", fmt.Errorf("bad content: %d bytes, header says %d", n, s.hdr.Size)
	}
	if err := s.Finish(); err != nil {
		return "", err
	}
	return s.hdr.Name, nil
}

// ReadHeader returns the tar header of src without checking the stored
// name: ls lists suspicious names too (sanitised) instead of hiding them.
func ReadHeader(src string, ids []age.Identity) (*tar.Header, error) {
	s, err := openEntry(src, ids)
	if err != nil {
		return nil, err
	}
	defer s.Close()
	return s.hdr, nil
}

func CollectAgeFiles(targets []string) ([]string, error) {
	var out []string
	isAge := func(p string) bool {
		b := filepath.Base(p)
		return hasAgeExt(b) && !isTemp(b)
	}
	for _, t := range targets {
		fi, err := os.Stat(t)
		if err != nil {
			return nil, err
		}
		if !fi.IsDir() {
			if !isAge(t) {
				return nil, fmt.Errorf("%s is not a %s file", t, Ext)
			}
			out = append(out, t)
			continue
		}
		err = filepath.WalkDir(t, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			switch {
			case !d.Type().IsRegular():
			case isTemp(p):
				warnLeftover(p)
			case isAge(p):
				out = append(out, p)
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}

// WarnKeyNextToFiles warns when a private key sits in a folder that holds
// .age files: whoever copies the folder gets the key too, and only the
// passphrase is left.
func WarnKeyNextToFiles(files []string) {
	seen := map[string]bool{}
	for _, src := range files {
		dir := filepath.Dir(src)
		if seen[dir] {
			continue
		}
		seen[dir] = true
		if _, err := os.Lstat(filepath.Join(dir, keys.KeyName)); err == nil {
			ui.WarnLine("%s is stored next to the encrypted files: keep it elsewhere (offline)", filepath.Join(dir, keys.KeyName))
		}
	}
}
