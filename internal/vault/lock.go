package vault

import (
	"archive/tar"
	"crypto/sha256"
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

type Job struct {
	Src string // path of the plaintext file
	Dir string // folder where the .age file is written
	Rel string // name stored inside the encrypted file (slash-separated)
}

func skipForLock(path string, protected map[string]bool) (bool, string) {
	base := filepath.Base(path)
	switch {
	case hasAgeExt(base):
		return true, ""
	case isTemp(base):
		return true, "temporary file"
	case base == keys.KeyName || base == keys.PubName:
		return true, "key file"
	}
	if abs, err := filepath.Abs(path); err == nil && protected[abs] {
		return true, "key file"
	}
	return false, ""
}

// CollectLockJobs lists the files to encrypt under target. With names, each
// .age file goes next to its original; otherwise all go flat into target.
func CollectLockJobs(target string, protected map[string]bool, names bool) ([]Job, bool, error) {
	fi, err := os.Lstat(target)
	if err != nil {
		return nil, false, err
	}
	if fi.Mode().IsRegular() {
		if skip, why := skipForLock(target, protected); skip {
			if why == "" {
				why = "already encrypted"
			}
			return nil, false, fmt.Errorf("skipped (%s)", why)
		}
		return []Job{{Src: target, Dir: filepath.Dir(target), Rel: filepath.Base(target)}}, false, nil
	}
	if !fi.IsDir() {
		return nil, false, errors.New("not a regular file or folder")
	}

	var jobs []Job
	err = filepath.WalkDir(target, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		if !d.Type().IsRegular() {
			ui.SkipLine(p, "symlink or special file")
			return nil
		}
		if isTemp(p) {
			warnLeftover(p)
			return nil
		}
		if skip, why := skipForLock(p, protected); skip {
			if why != "" {
				ui.SkipLine(p, why)
			}
			return nil
		}
		rel, err := filepath.Rel(target, p)
		if err != nil {
			return err
		}
		if names {
			// Names are visible anyway: keep the folder layout, so equal
			// names in different sub-folders do not collide.
			jobs = append(jobs, Job{Src: p, Dir: filepath.Dir(p), Rel: filepath.Base(p)})
			return nil
		}
		// All .age files go flat into the root folder: sub-folder names
		// would otherwise leak; the original path is stored encrypted.
		jobs = append(jobs, Job{Src: p, Dir: target, Rel: filepath.ToSlash(rel)})
		return nil
	})
	return jobs, true, err
}

// checkSingleLink refuses files with more than one hard link: deleting one
// name would leave the plaintext readable through the others.
func checkSingleLink(f *os.File) error {
	n, err := linkCount(f)
	if err != nil {
		return fmt.Errorf("cannot count hard links: %w", err)
	}
	if n > 1 {
		return fmt.Errorf("file has %d hard links: deleting it would leave the data readable through the others (remove the other links, or use -keep)", n)
	}
	return nil
}

// Test hooks: run between the checks lock does and the action they guard.
var (
	testHookBeforeOpen   = func(path string) {}
	testHookBeforeRemove = func(path string) {}
)

type LockOpts struct {
	Keep  bool // keep the original
	NoPad bool // no Padmé padding
	Names bool // name the .age file after the original instead of at random
}

func LockFile(j Job, rcpt age.Recipient, opts LockOpts) (string, error) {
	// The path may have changed since it was collected: Lstat it, open it
	// and check both are the same regular file, so a path swapped for a
	// symlink is never followed (os.Open would).
	lfi, err := os.Lstat(j.Src)
	if err != nil {
		return "", err
	}
	if !lfi.Mode().IsRegular() {
		return "", errors.New("not a regular file (symlink or special file)")
	}
	testHookBeforeOpen(j.Src)
	in, err := os.Open(j.Src)
	if err != nil {
		return "", err
	}
	defer in.Close()
	fi, err := in.Stat()
	if err != nil {
		return "", err
	}
	if !fi.Mode().IsRegular() || !os.SameFile(lfi, fi) {
		return "", errors.New("file replaced while opening it: skipped")
	}
	if !opts.Keep {
		if err := checkSingleLink(in); err != nil {
			return "", err
		}
	}

	name := filepath.Base(j.Src) + Ext
	if !opts.Names {
		if name, err = randomName(); err != nil {
			return "", err
		}
	}
	final := filepath.Join(j.Dir, name)
	// Reserve the output name: O_EXCL never replaces an existing file, nor
	// one whose name differs only in case on a case-insensitive filesystem.
	// The encrypted temp file is later renamed over this empty placeholder.
	pf, err := os.OpenFile(final, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, fs.ErrExist) {
		return "", fmt.Errorf("%s already exists: not overwritten", name)
	}
	if err != nil {
		return "", err
	}
	slot := newTempFile(pf, final, os.Remove)
	defer slot.Done()
	if err := slot.Close(); err != nil {
		return "", err
	}

	f, err := os.CreateTemp(j.Dir, TmpPrefix+"*")
	if err != nil {
		return "", err
	}
	tmp := newTempFile(f, f.Name(), os.Remove)
	defer tmp.Done()

	// Hash the ciphertext as it is written, to verify it on disk afterwards.
	h := sha256.New()
	ew, err := age.Encrypt(io.MultiWriter(tmp, h), rcpt)
	if err != nil {
		return "", err
	}
	cw := &countWriter{w: ew}
	tw := tar.NewWriter(cw)
	hdr := &tar.Header{
		Typeflag: tar.TypeReg,
		Name:     j.Rel,
		Size:     fi.Size(),
		Mode:     int64(fi.Mode().Perm()),
		ModTime:  fi.ModTime(),
		Format:   tar.FormatPAX,
	}
	if err := tw.WriteHeader(hdr); err != nil {
		return "", err
	}
	if _, err := io.CopyN(tw, in, fi.Size()); err != nil {
		return "", fmt.Errorf("read failed (file changed while encrypting?): %w", err)
	}
	// One more byte means the file grew; a read error means the same as EOF
	// here (nothing more could be encrypted), and the size/mtime/SameFile
	// checks before deleting still apply.
	var probe [1]byte
	if n, _ := in.Read(probe[:]); n != 0 {
		return "", errors.New("file grew while encrypting")
	}
	if err := tw.Close(); err != nil {
		return "", err
	}
	if !opts.NoPad {
		if err := writeZeros(cw, paddedSize(cw.n)-cw.n); err != nil {
			return "", err
		}
	}
	if err := ew.Close(); err != nil {
		return "", err
	}
	if err := tmp.Sync(); err != nil {
		return "", err
	}
	if err := tmp.Close(); err != nil {
		return "", err
	}

	if err := verifyHash(tmp.path, h.Sum(nil)); err != nil {
		return "", err
	}
	if err := os.Rename(tmp.path, final); err != nil {
		return "", err
	}
	tmp.Keep()
	slot.Keep()
	syncDir(j.Dir)

	if opts.Keep {
		return final, nil
	}
	testHookBeforeRemove(j.Src)
	// Delete only the very file that was encrypted: same file (not a
	// replacement or a symlink put in its place), same size and mtime.
	// A swap between this check and Remove is still possible; it would need
	// unlinkat on a directory handle, which Go does not offer portably.
	fi2, err := os.Lstat(j.Src)
	if err != nil {
		return final, err
	}
	if !os.SameFile(fi, fi2) {
		return final, errors.New("original replaced during encryption: encrypted copy kept, path NOT deleted")
	}
	if fi2.Size() != fi.Size() || !fi2.ModTime().Equal(fi.ModTime()) {
		return final, errors.New("original changed during encryption: encrypted copy kept, original NOT deleted")
	}
	if err := checkSingleLink(in); err != nil {
		return final, fmt.Errorf("encrypted copy kept, original NOT deleted: %w", err)
	}
	_ = in.Close() // required on Windows before deleting; read-only, nothing to flush
	if err := os.Remove(j.Src); err != nil {
		return final, fmt.Errorf("encrypted, but could not delete original: %w", err)
	}
	return final, nil
}
