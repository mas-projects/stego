// stego encrypts files in place with age, using post-quantum hybrid keys
// (ML-KEM-768 + X25519) and ChaCha20-Poly1305,
// leaving only opaque .age files that can be moved anywhere (Drive, USB, ...).
//
// Each .age file is a standard age file containing a one-entry tar archive,
// so it can always be recovered without stego:
//
//	age -d -i stego.key FILE.age | tar -x
package main

import (
	"archive/tar"
	"bufio"
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"filippo.io/age"
	"filippo.io/age/armor"
	"golang.org/x/term"
)

const (
	version   = "0.1.0"
	ext       = ".age"
	tmpPrefix = ".stego-tmp-"
	keyName   = "stego.key"
	pubName   = "stego.pub"
	// legacyEnvPass was removed (#6): it is only detected to warn.
	legacyEnvPass = "STEGO_PASSPHRASE"
)

func main() {
	initUI()
	handleSignals()
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "keygen":
		err = cmdKeygen(os.Args[2:])
	case "lock":
		err = cmdLock(os.Args[2:])
	case "unlock":
		err = cmdUnlock(os.Args[2:])
	case "ls":
		err = cmdLs(os.Args[2:])
	case "verify":
		err = cmdVerify(os.Args[2:])
	case "version":
		fmt.Printf("%s stego %s\n", g.dino, version)
	case "help", "-h", "--help":
		usage()
	default:
		usage()
		os.Exit(2)
	}
	if err != nil {
		var r reported
		if !errors.As(err, &r) {
			fmt.Fprintf(os.Stderr, "%s %s\n", g.fail, red(safe(err.Error())))
		}
		os.Exit(1)
	}
}

// reported signals failures already shown line by line (exit code 1, no extra message).
type reported struct{ n int }

func (r reported) Error() string { return fmt.Sprintf("%d file(s) failed", r.n) }

func usage() {
	fmt.Fprintf(os.Stderr, `%s %s - encrypt files in place with age

Usage (flags go BEFORE the paths):
  stego keygen [-dir DIR] [-passphrase-file F]  create key pair
  stego lock   [-k PUB] [-keep] [-n] [-no-pad] [-expect FP] PATH...
                                                encrypt files, delete originals
  stego unlock [-k KEY] [-o DIR] [-rm] [-force] [-passphrase-file F] PATH...
                                                decrypt .age files
  stego ls     [-k KEY] [-passphrase-file F] PATH...
                                                list original names
  stego verify [-k KEY] [-passphrase-file F] PATH...
                                                fully decrypt and check, write nothing
  stego version

PATH can be a file or a folder (processed recursively).
Keys folder: %s
Output: STEGO_PLAIN=1 plain text, STEGO_FANCY=1 force emoji, NO_COLOR=1 no colours.
Recovery without stego:  age -d -i stego.key FILE.age | tar -x
`, g.dino, bold("stego "+version), defaultKeyDir())
}

func defaultKeyDir() string {
	if d, err := os.UserConfigDir(); err == nil {
		return filepath.Join(d, "stego")
	}
	return "."
}

// ---------------------------------------------------------------- keygen

func cmdKeygen(args []string) error {
	f := flag.NewFlagSet("keygen", flag.ExitOnError)
	dir := f.String("dir", defaultKeyDir(), "folder for "+keyName+" and "+pubName)
	passFile := f.String("passphrase-file", "", "read the new passphrase from FILE (- for stdin)")
	f.Parse(args)
	banner("keygen")

	keyPath := filepath.Join(*dir, keyName)
	pubPath := filepath.Join(*dir, pubName)
	for _, p := range []string{keyPath, pubPath} {
		if _, err := os.Lstat(p); err == nil {
			return fmt.Errorf("%s already exists: refusing to overwrite", p)
		}
	}
	if err := os.MkdirAll(*dir, 0o700); err != nil {
		return err
	}

	pass, err := readPassphrase("New passphrase: ", *passFile, true)
	if err != nil {
		return err
	}

	id, err := age.GenerateHybridIdentity()
	if err != nil {
		return err
	}
	pub := id.Recipient().String()

	// The private key is stored as a standard passphrase-encrypted (scrypt)
	// age file, which the age CLI also understands: age -d -i stego.key
	sr, err := age.NewScryptRecipient(pass)
	if err != nil {
		return err
	}
	sr.SetWorkFactor(scryptWorkFactor)
	var buf bytes.Buffer
	aw := armor.NewWriter(&buf)
	ew, err := age.Encrypt(aw, sr)
	if err != nil {
		return err
	}
	fp := fingerprint(id.Recipient())
	fmt.Fprintf(ew, "# created: %s\n# public key: %s\n# fingerprint: %s\n%s\n",
		time.Now().Format(time.RFC3339), pub, fp, id.String())
	if err := ew.Close(); err != nil {
		return err
	}
	if err := aw.Close(); err != nil {
		return err
	}

	if err := writeNewFile(keyPath, buf.Bytes(), 0o600); err != nil {
		return err
	}
	if err := writeNewFile(pubPath, []byte(pub+"\n"), 0o644); err != nil {
		return err
	}

	fmt.Printf("%s private key  %s %s\n", g.key, bold(safe(keyPath)), dim("(protected by your passphrase)"))
	fmt.Printf("%s public key   %s\n", g.key, bold(safe(pubPath)))
	fmt.Printf("   %s\n", cyan(pub))
	fmt.Printf("%s fingerprint  %s\n\n", g.key, cyan(fp))
	warnLine("Back up %s and remember the passphrase.", keyName)
	warnLine("Without both, nobody can ever recover your files.")
	fmt.Println(dim("   Encrypting needs only " + pubName + "; decrypting needs " + keyName + "."))
	fmt.Println(dim("   Note the fingerprint: lock shows it, and -expect / " + envExpect + " make lock refuse any other key."))
	return nil
}

// ---------------------------------------------------------------- lock

type lockJob struct {
	src string // path of the plaintext file
	dir string // folder where the .age file is written
	rel string // name stored inside the encrypted file (slash-separated)
}

func cmdLock(args []string) error {
	f := flag.NewFlagSet("lock", flag.ExitOnError)
	pubPath := f.String("k", filepath.Join(defaultKeyDir(), pubName), "public key file")
	keep := f.Bool("keep", false, "keep the original files (do not delete)")
	dry := f.Bool("n", false, "dry run: only list what would be encrypted")
	noPad := f.Bool("no-pad", false, "no padding: the .age size reveals the exact file size")
	expect := f.String("expect", "", "refuse to encrypt unless the public key has this fingerprint (default $"+envExpect+")")
	f.Parse(args)
	if f.NArg() == 0 {
		return errors.New("no path given (usage: stego lock [-k PUB] [-keep] [-n] [-no-pad] [-expect FP] PATH...)")
	}
	if *dry {
		banner("lock (dry run)")
	} else {
		banner("lock")
	}

	rcpt, err := loadRecipient(*pubPath)
	if err != nil {
		return err
	}
	pin := expectedFingerprint(*expect)
	if err := checkExpected(rcpt, pin); err != nil {
		return err
	}
	note := "not pinned: use -expect or " + envExpect
	if pin != "" {
		note = "matches the expected fingerprint"
	}
	keyLine(fingerprint(rcpt), note)
	protected := map[string]bool{}
	if abs, err := filepath.Abs(*pubPath); err == nil {
		protected[abs] = true
		protected[filepath.Join(filepath.Dir(abs), keyName)] = true
	}

	failed, done := 0, 0
	for _, target := range f.Args() {
		jobs, isDir, err := collectLockJobs(target, protected)
		if err != nil {
			failLine(target, err)
			failed++
			continue
		}
		for _, j := range jobs {
			if *dry {
				fmt.Printf("%s %s\n", g.dry, safe(j.rel))
				continue
			}
			out, err := lockFile(j, rcpt, lockOpts{keep: *keep, noPad: *noPad})
			if err != nil {
				failLine(j.rel, err)
				failed++
				continue
			}
			done++
			okLine(g.lock, j.rel, filepath.Base(out))
		}
		if isDir && !*dry && !*keep {
			removeEmptyDirs(target)
		}
	}
	if !*dry {
		summary("encrypted", done, failed)
	}
	if failed > 0 {
		return reported{failed}
	}
	return nil
}

func skipForLock(path string, protected map[string]bool) (bool, string) {
	base := filepath.Base(path)
	switch {
	case hasAgeExt(base):
		return true, ""
	case isTemp(base):
		return true, "temporary file"
	case base == keyName || base == pubName:
		return true, "key file"
	}
	if abs, err := filepath.Abs(path); err == nil && protected[abs] {
		return true, "key file"
	}
	return false, ""
}

func collectLockJobs(target string, protected map[string]bool) ([]lockJob, bool, error) {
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
		return []lockJob{{src: target, dir: filepath.Dir(target), rel: filepath.Base(target)}}, false, nil
	}
	if !fi.IsDir() {
		return nil, false, errors.New("not a regular file or folder")
	}

	var jobs []lockJob
	err = filepath.WalkDir(target, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		if !d.Type().IsRegular() {
			skipLine(p, "symlink or special file")
			return nil
		}
		if isTemp(p) {
			warnLeftover(p)
			return nil
		}
		if skip, why := skipForLock(p, protected); skip {
			if why != "" {
				skipLine(p, why)
			}
			return nil
		}
		rel, err := filepath.Rel(target, p)
		if err != nil {
			return err
		}
		// All .age files go flat into the root folder: sub-folder names
		// would otherwise leak; the original path is stored encrypted.
		jobs = append(jobs, lockJob{src: p, dir: target, rel: filepath.ToSlash(rel)})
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

type lockOpts struct {
	keep  bool // keep the original
	noPad bool // no Padmé padding
}

func lockFile(j lockJob, rcpt age.Recipient, opts lockOpts) (string, error) {
	// The path may have changed since it was collected: Lstat it, open it
	// and check both are the same regular file, so a path swapped for a
	// symlink is never followed (os.Open would).
	lfi, err := os.Lstat(j.src)
	if err != nil {
		return "", err
	}
	if !lfi.Mode().IsRegular() {
		return "", errors.New("not a regular file (symlink or special file)")
	}
	testHookBeforeOpen(j.src)
	in, err := os.Open(j.src)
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
	if !opts.keep {
		if err := checkSingleLink(in); err != nil {
			return "", err
		}
	}

	name, err := randomName()
	if err != nil {
		return "", err
	}
	final := filepath.Join(j.dir, name)

	f, err := os.CreateTemp(j.dir, tmpPrefix+"*")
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
		Name:     j.rel,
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
	if !opts.noPad {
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
	if _, err := os.Lstat(final); err == nil {
		return "", errors.New("output name collision, retry")
	}
	if err := os.Rename(tmp.path, final); err != nil {
		return "", err
	}
	tmp.Keep()
	syncDir(j.dir)

	if opts.keep {
		return final, nil
	}
	testHookBeforeRemove(j.src)
	// Delete only the very file that was encrypted: same file (not a
	// replacement or a symlink put in its place), same size and mtime.
	// A swap between this check and Remove is still possible; it would need
	// unlinkat on a directory handle, which Go does not offer portably.
	fi2, err := os.Lstat(j.src)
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
	in.Close() // required on Windows before deleting
	if err := os.Remove(j.src); err != nil {
		return final, fmt.Errorf("encrypted, but could not delete original: %w", err)
	}
	return final, nil
}

// ---------------------------------------------------------------- unlock / ls

func cmdUnlock(args []string) error {
	f := flag.NewFlagSet("unlock", flag.ExitOnError)
	keyPath := f.String("k", filepath.Join(defaultKeyDir(), keyName), "private key file")
	outDir := f.String("o", "", "output folder (default: next to each .age file)")
	rm := f.Bool("rm", false, "delete each .age file after successful decryption")
	force := f.Bool("force", false, "overwrite existing files")
	passFile := f.String("passphrase-file", "", "read the passphrase from FILE (- for stdin)")
	f.Parse(args)
	if f.NArg() == 0 {
		return errors.New("no path given (usage: stego unlock [-k KEY] [-o DIR] [-rm] [-force] [-passphrase-file FILE] PATH...)")
	}
	banner("unlock")

	files, err := collectAgeFiles(f.Args())
	if err != nil {
		return err
	}
	warnKeyNextToFiles(files)
	if len(files) == 0 {
		return errors.New("no .age files found")
	}
	ids, err := loadIdentities(*keyPath, *passFile)
	if err != nil {
		return err
	}
	showIdentities(ids)

	failed, done := 0, 0
	for _, src := range files {
		dst := *outDir
		if dst == "" {
			dst = filepath.Dir(src)
		}
		out, err := unlockFile(src, dst, ids, *force)
		if err != nil {
			failLine(filepath.Base(src), err)
			failed++
			continue
		}
		if *rm {
			if err := os.Remove(src); err != nil {
				warnLine("%s: decrypted but not removed: %v", filepath.Base(src), err)
			}
		}
		done++
		okLine(g.unlock, filepath.Base(src), out)
	}
	summary("decrypted", done, failed)
	if failed > 0 {
		return reported{failed}
	}
	return nil
}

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
		s.Close()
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
		f.Close()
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

func unlockFile(src, outDir string, ids []age.Identity, force bool) (string, error) {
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
		warnLine("%s: cannot set permissions: %v", dest, err)
	}
	if err := root.Rename(tmpPath, local); err != nil {
		return "", err
	}
	tmp.Keep()
	if err := root.Chtimes(local, hdr.ModTime, hdr.ModTime); err != nil {
		warnLine("%s: cannot set modification time: %v", dest, err)
	}
	return dest, nil
}

// restoredPerm returns the permissions to give a decrypted file. The mode
// comes from the .age file, which anyone with the public key can craft:
// setuid/setgid/sticky are dropped and group/others never get write access.
func restoredPerm(mode int64) fs.FileMode {
	perm := fs.FileMode(mode).Perm() & 0o755
	if perm&0o600 == 0 {
		perm |= 0o600 // the owner must be able to read and write it
	}
	return perm
}

// checkStoredName validates the name stored in a .age file, which anyone
// holding the public key can choose, and returns it as a local path.
func checkStoredName(name string) (string, error) {
	if hasUnsafeChars(name) {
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

// cmdVerify fully decrypts and checks every .age file without writing
// anything: use it on a copy (Drive, USB) before trusting it as a backup.
func cmdVerify(args []string) error {
	f := flag.NewFlagSet("verify", flag.ExitOnError)
	keyPath := f.String("k", filepath.Join(defaultKeyDir(), keyName), "private key file")
	passFile := f.String("passphrase-file", "", "read the passphrase from FILE (- for stdin)")
	f.Parse(args)
	if f.NArg() == 0 {
		return errors.New("no path given (usage: stego verify [-k KEY] [-passphrase-file FILE] PATH...)")
	}
	banner("verify")
	files, err := collectAgeFiles(f.Args())
	if err != nil {
		return err
	}
	if len(files) == 0 {
		return errors.New("no .age files found")
	}
	warnKeyNextToFiles(files)
	ids, err := loadIdentities(*keyPath, *passFile)
	if err != nil {
		return err
	}
	showIdentities(ids)

	failed, done := 0, 0
	for _, src := range files {
		name, err := verifyFile(src, ids)
		if err != nil {
			failLine(filepath.Base(src), err)
			failed++
			continue
		}
		done++
		okLine(g.ok, filepath.Base(src), name)
	}
	summary("verified", done, failed)
	if failed > 0 {
		return reported{failed}
	}
	return nil
}

func verifyFile(src string, ids []age.Identity) (string, error) {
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

func cmdLs(args []string) error {
	f := flag.NewFlagSet("ls", flag.ExitOnError)
	keyPath := f.String("k", filepath.Join(defaultKeyDir(), keyName), "private key file")
	passFile := f.String("passphrase-file", "", "read the passphrase from FILE (- for stdin)")
	f.Parse(args)
	if f.NArg() == 0 {
		return errors.New("no path given (usage: stego ls [-k KEY] [-passphrase-file FILE] PATH...)")
	}
	banner("ls")
	files, err := collectAgeFiles(f.Args())
	if err != nil {
		return err
	}
	warnKeyNextToFiles(files)
	ids, err := loadIdentities(*keyPath, *passFile)
	if err != nil {
		return err
	}
	showIdentities(ids)
	type entry struct {
		src string
		hdr *tar.Header
	}
	var entries []entry
	failed := 0
	var total int64
	for _, src := range files {
		hdr, err := readHeader(src, ids)
		if err != nil {
			failLine(filepath.Base(src), err)
			failed++
			continue
		}
		total += hdr.Size
		entries = append(entries, entry{src, hdr})
	}
	sort.Slice(entries, func(i, k int) bool { return entries[i].hdr.Name < entries[k].hdr.Name })
	for _, e := range entries {
		fmt.Printf("%s %10s  %s  %s  %s %s\n", g.file, humanSize(e.hdr.Size),
			dim(e.hdr.ModTime.Format("2006-01-02 15:04")), bold(safe(e.hdr.Name)),
			dim(g.back), dim(safe(filepath.Base(e.src))))
	}
	fmt.Printf("%s %s\n", g.dino, dim(fmt.Sprintf("%d file(s), %s", len(entries), humanSize(total))))
	if failed > 0 {
		return reported{failed}
	}
	return nil
}

// readHeader returns the tar header of src without checking the stored
// name: ls lists suspicious names too (sanitised) instead of hiding them.
func readHeader(src string, ids []age.Identity) (*tar.Header, error) {
	s, err := openEntry(src, ids)
	if err != nil {
		return nil, err
	}
	defer s.Close()
	return s.hdr, nil
}

func collectAgeFiles(targets []string) ([]string, error) {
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
				return nil, fmt.Errorf("%s is not a %s file", t, ext)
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

// ---------------------------------------------------------------- keys

// scryptWorkFactor is log2 of the scrypt cost for the private key file:
// 2^20 needs ~1 GiB and ~3 s to open the key (age's default is 18), which
// makes guessing the passphrase of a stolen stego.key 4 times slower. The
// key is only opened where files are decrypted. A variable so tests can
// lower it.
const defaultScryptWorkFactor = 20

var scryptWorkFactor = defaultScryptWorkFactor

const (
	minPassLen  = 12
	maxPassFile = 4096
)

// readPassphrase returns the passphrase from passFile ("-" = stdin) or, when
// passFile is empty, from the terminal. With newKey the passphrase is
// validated (whatever its source) and, on the terminal, asked twice.
func readPassphrase(prompt, passFile string, newKey bool) (string, error) {
	if os.Getenv(legacyEnvPass) != "" {
		warnLine("%s is no longer supported and is ignored: use -passphrase-file", legacyEnvPass)
	}
	var p string
	var err error
	if passFile != "" {
		p, err = readPassFile(passFile)
	} else {
		p, err = readPassTerminal(prompt, newKey)
	}
	if err != nil {
		return "", err
	}
	if p == "" {
		return "", errors.New("empty passphrase")
	}
	if newKey {
		if err := validatePassphrase(p); err != nil {
			return "", err
		}
	}
	return p, nil
}

func validatePassphrase(p string) error {
	if len([]rune(p)) < minPassLen {
		return fmt.Errorf("passphrase too short: use at least %d characters (better: 5-6 random words)", minPassLen)
	}
	return nil
}

// readPassFile reads a passphrase from a file or, for "-", from stdin. Only
// the final line ending is removed.
func readPassFile(path string) (string, error) {
	in := os.Stdin
	if path != "-" {
		f, err := os.Open(path)
		if err != nil {
			return "", fmt.Errorf("cannot read passphrase file: %w", err)
		}
		defer f.Close()
		warnIfShared(f, path)
		in = f
	}
	b, err := io.ReadAll(io.LimitReader(in, maxPassFile+1))
	if err != nil {
		return "", fmt.Errorf("cannot read passphrase: %w", err)
	}
	if len(b) > maxPassFile {
		return "", fmt.Errorf("passphrase file larger than %d bytes", maxPassFile)
	}
	s := string(b)
	s = strings.TrimSuffix(s, "\n")
	s = strings.TrimSuffix(s, "\r")
	return s, nil
}

func readPassTerminal(prompt string, confirm bool) (string, error) {
	fd := int(os.Stdin.Fd())
	if !term.IsTerminal(fd) {
		return "", errors.New("no terminal to read the passphrase from (use -passphrase-file)")
	}
	fmt.Fprintf(os.Stderr, "%s %s", g.pass, safe(prompt))
	b, err := term.ReadPassword(fd)
	fmt.Fprintln(os.Stderr)
	if err != nil {
		return "", err
	}
	p := string(b)
	if !confirm {
		return p, nil
	}
	// Validate before asking again, so a short one is refused right away.
	if err := validatePassphrase(p); err != nil {
		return "", err
	}
	fmt.Fprintf(os.Stderr, "%s %s", g.pass, "Repeat passphrase: ")
	b2, err := term.ReadPassword(fd)
	fmt.Fprintln(os.Stderr)
	if err != nil {
		return "", err
	}
	if string(b2) != p {
		return "", errors.New("passphrases do not match")
	}
	return p, nil
}

func loadRecipient(path string) (age.Recipient, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("cannot read public key: %w (run: stego keygen)", err)
	}
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		// Only post-quantum keys: files stored today must stay safe from a
		// future quantum computer ("harvest now, decrypt later").
		if _, err := age.ParseX25519Recipient(line); err == nil {
			return nil, fmt.Errorf("%s: old X25519 key, not post-quantum: create new keys with stego keygen", path)
		}
		r, err := age.ParseHybridRecipient(line)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		return r, nil
	}
	return nil, fmt.Errorf("%s: no public key found", path)
}

// warnIfShared warns when a secret file (private key, passphrase file) can be
// read or written by other users. Windows permissions are ACLs: not checked.
func warnIfShared(f *os.File, path string) {
	if runtime.GOOS == "windows" {
		return
	}
	if fi, err := f.Stat(); err == nil && fi.Mode().Perm()&0o077 != 0 {
		warnLine("%s is accessible by other users (chmod 600 %s)", path, path)
	}
}

// warnKeyNextToFiles warns when a private key sits in a folder that holds
// .age files: whoever copies the folder gets the key too, and only the
// passphrase is left.
func warnKeyNextToFiles(files []string) {
	seen := map[string]bool{}
	for _, src := range files {
		dir := filepath.Dir(src)
		if seen[dir] {
			continue
		}
		seen[dir] = true
		if _, err := os.Lstat(filepath.Join(dir, keyName)); err == nil {
			warnLine("%s is stored next to the encrypted files: keep it elsewhere (offline)", filepath.Join(dir, keyName))
		}
	}
}

func loadIdentities(path, passFile string) ([]age.Identity, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("cannot read private key: %w", err)
	}
	defer f.Close()
	warnIfShared(f, path)
	pass, err := readPassphrase("Passphrase for "+path+": ", passFile, false)
	if err != nil {
		return nil, err
	}
	si, err := age.NewScryptIdentity(pass)
	if err != nil {
		return nil, err
	}
	r, err := age.Decrypt(armor.NewReader(bufio.NewReader(f)), si)
	if err != nil {
		return nil, fmt.Errorf("cannot open private key (wrong passphrase?): %w", err)
	}
	ids, err := age.ParseIdentities(r)
	if err != nil {
		return nil, fmt.Errorf("bad private key file: %w", err)
	}
	return ids, nil
}

// ---------------------------------------------------------------- helpers

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// hasAgeExt reports a .age name, in any case.
func hasAgeExt(name string) bool {
	return strings.HasSuffix(strings.ToLower(name), ext)
}

func randomName() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return strings.ToLower(b32.EncodeToString(b)) + ext, nil
}

// randomTmpName returns a fresh temp file name, for places where
// os.CreateTemp is not available (os.Root).
func randomTmpName() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return tmpPrefix + strings.ToLower(b32.EncodeToString(b)), nil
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

func writeNewFile(path string, data []byte, perm fs.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func syncDir(dir string) {
	if d, err := os.Open(dir); err == nil {
		d.Sync() // not supported on every OS/filesystem; best effort
		d.Close()
	}
}

// removeEmptyDirs removes the sub-folders lock emptied, deepest first. Best
// effort: unreadable folders are skipped and non-empty ones fail to remove;
// symlinks are never followed (WalkDir reports them as non-directories).
func removeEmptyDirs(root string) {
	var dirs []string
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err == nil && d.IsDir() && p != root {
			dirs = append(dirs, p)
		}
		return nil
	})
	sort.Slice(dirs, func(i, k int) bool { return len(dirs[i]) > len(dirs[k]) })
	for _, d := range dirs {
		os.Remove(d) // fails harmlessly if not empty
	}
}
