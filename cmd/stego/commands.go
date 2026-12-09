package main

import (
	"archive/tar"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"

	"filippo.io/age"
	"github.com/mas-projects/stego/internal/keys"
	"github.com/mas-projects/stego/internal/ui"
	"github.com/mas-projects/stego/internal/vault"
)

// parseArgs parses f's flags anywhere among args and returns the paths, in
// order. Everything after "--" is a path, even if it starts with "-".
func parseArgs(f *flag.FlagSet, args []string) []string {
	var paths []string
	for {
		_ = f.Parse(args) // flag.ExitOnError: exits on a bad flag, never returns one
		rest := f.Args()
		if len(rest) == 0 {
			return paths
		}
		if consumed := len(args) - len(rest); consumed > 0 && args[consumed-1] == "--" {
			return append(paths, rest...)
		}
		paths = append(paths, rest[0])
		args = rest[1:]
	}
}

func cmdKeygen(args []string) error {
	f := flag.NewFlagSet("keygen", flag.ExitOnError)
	dir := f.String("dir", keys.DefaultDir(), "folder for "+keys.KeyName+" and "+keys.PubName)
	passFile := f.String("passphrase-file", "", "read the new passphrase from FILE (- for stdin)")
	if extra := parseArgs(f, args); len(extra) > 0 {
		return fmt.Errorf("unexpected argument %q (keygen takes no paths)", extra[0])
	}
	ui.Banner("keygen")

	k, err := keys.Generate(*dir, func() (string, error) {
		return keys.ReadPassphrase("New passphrase: ", *passFile, true)
	})
	if err != nil {
		return err
	}
	keyPath, pubPath, pub, fp := k.KeyPath, k.PubPath, k.Pub, k.FP

	fmt.Printf("%s private key  %s %s\n", ui.G.Key, ui.Bold(ui.Safe(keyPath)), ui.Dim("(protected by your passphrase)"))
	fmt.Printf("%s public key   %s\n", ui.G.Key, ui.Bold(ui.Safe(pubPath)))
	fmt.Printf("   %s\n", ui.Cyan(pub))
	fmt.Printf("%s fingerprint  %s\n\n", ui.G.Key, ui.Cyan(fp))
	ui.WarnLine("Back up %s and remember the passphrase.", keys.KeyName)
	ui.WarnLine("Without both, nobody can ever recover your files.")
	fmt.Println(ui.Dim("   Encrypting needs only " + keys.PubName + "; decrypting needs " + keys.KeyName + "."))
	fmt.Println(ui.Dim("   Note the fingerprint: lock shows it, and -expect / " + envExpect + " make lock refuse any other key."))
	return nil
}

func cmdLock(args []string) error {
	f := flag.NewFlagSet("lock", flag.ExitOnError)
	pubPath := f.String("k", filepath.Join(keys.DefaultDir(), keys.PubName), "public key file")
	keep := f.Bool("keep", false, "keep the original files (do not delete)")
	dry := f.Bool("n", false, "dry run: only list what would be encrypted")
	noPad := f.Bool("no-pad", false, "no padding: the .age size reveals the exact file size")
	names := f.Bool("names", false, "keep the original name (contratto.pdf.age): names become visible")
	expect := f.String("expect", "", "refuse to encrypt unless the public key has this fingerprint (default $"+envExpect+")")
	paths := parseArgs(f, args)
	if len(paths) == 0 {
		return errors.New("no path given (usage: stego lock [-k PUB] [-keep] [-n] [-no-pad] [-names] [-expect FP] PATH...)")
	}
	if *dry {
		ui.Banner("lock (dry run)")
	} else {
		ui.Banner("lock")
	}

	rcpt, err := keys.LoadRecipient(*pubPath)
	if err != nil {
		return err
	}
	pin := expectedFingerprint(*expect)
	if err := keys.CheckExpected(rcpt, pin); err != nil {
		return err
	}
	note := "not pinned: use -expect or " + envExpect
	if pin != "" {
		note = "matches the expected fingerprint"
	}
	keyLine(keys.Fingerprint(rcpt), note)
	fmt.Println()
	protected := map[string]bool{}
	if abs, err := filepath.Abs(*pubPath); err == nil {
		protected[abs] = true
		protected[filepath.Join(filepath.Dir(abs), keys.KeyName)] = true
	}

	failed, done := 0, 0
	for _, target := range paths {
		jobs, isDir, err := vault.CollectLockJobs(target, protected, *names)
		if err != nil {
			ui.FailLine(target, err)
			failed++
			continue
		}
		for _, j := range jobs {
			shown := j.Rel // with -names, Rel is only the base name
			if r, err := filepath.Rel(target, j.Src); err == nil && isDir {
				shown = filepath.ToSlash(r)
			}
			if *dry {
				fmt.Printf("%s %s\n", ui.G.Dry, ui.Safe(shown))
				continue
			}
			out, err := vault.LockFile(j, rcpt, vault.LockOpts{Keep: *keep, NoPad: *noPad, Names: *names})
			if err != nil {
				ui.FailLine(shown, err)
				failed++
				continue
			}
			done++
			ui.OKLine(ui.G.Lock, shown, filepath.Base(out))
		}
		if isDir && !*dry && !*keep {
			vault.RemoveEmptyDirs(target)
		}
	}
	if !*dry {
		ui.Summary("encrypted", done, failed)
	}
	if failed > 0 {
		return reported{failed}
	}
	return nil
}

func cmdUnlock(args []string) error {
	f := flag.NewFlagSet("unlock", flag.ExitOnError)
	keyPath := f.String("k", filepath.Join(keys.DefaultDir(), keys.KeyName), "private key file")
	outDir := f.String("o", "", "output folder (default: next to each .age file)")
	rm := f.Bool("rm", false, "delete each .age file after successful decryption")
	force := f.Bool("force", false, "overwrite existing files")
	passFile := f.String("passphrase-file", "", "read the passphrase from FILE (- for stdin)")
	paths := parseArgs(f, args)
	if len(paths) == 0 {
		return errors.New("no path given (usage: stego unlock [-k KEY] [-o DIR] [-rm] [-force] [-passphrase-file FILE] PATH...)")
	}
	ui.Banner("unlock")

	files, err := vault.CollectAgeFiles(paths)
	if err != nil {
		return err
	}
	vault.WarnKeyNextToFiles(files)
	if len(files) == 0 {
		return errors.New("no .age files found")
	}
	ids, err := keys.LoadIdentities(*keyPath, *passFile)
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
		out, err := vault.UnlockFile(src, dst, ids, *force)
		if err != nil {
			ui.FailLine(filepath.Base(src), err)
			failed++
			continue
		}
		if *rm {
			if err := os.Remove(src); err != nil {
				ui.WarnLine("%s: decrypted but not removed: %v", filepath.Base(src), err)
			}
		}
		done++
		ui.OKLine(ui.G.Unlock, filepath.Base(src), out)
	}
	ui.Summary("decrypted", done, failed)
	if failed > 0 {
		return reported{failed}
	}
	return nil
}

// cmdVerify fully decrypts and checks every .age file without writing
// anything: use it on a copy (Drive, USB) before trusting it as a backup.
func cmdVerify(args []string) error {
	f := flag.NewFlagSet("verify", flag.ExitOnError)
	keyPath := f.String("k", filepath.Join(keys.DefaultDir(), keys.KeyName), "private key file")
	passFile := f.String("passphrase-file", "", "read the passphrase from FILE (- for stdin)")
	paths := parseArgs(f, args)
	if len(paths) == 0 {
		return errors.New("no path given (usage: stego verify [-k KEY] [-passphrase-file FILE] PATH...)")
	}
	ui.Banner("verify")
	files, err := vault.CollectAgeFiles(paths)
	if err != nil {
		return err
	}
	if len(files) == 0 {
		return errors.New("no .age files found")
	}
	vault.WarnKeyNextToFiles(files)
	ids, err := keys.LoadIdentities(*keyPath, *passFile)
	if err != nil {
		return err
	}
	showIdentities(ids)

	failed, done := 0, 0
	for _, src := range files {
		name, err := vault.VerifyFile(src, ids)
		if err != nil {
			ui.FailLine(filepath.Base(src), err)
			failed++
			continue
		}
		done++
		ui.OKLine(ui.G.OK, filepath.Base(src), name)
	}
	ui.Summary("verified", done, failed)
	if failed > 0 {
		return reported{failed}
	}
	return nil
}

func cmdLs(args []string) error {
	f := flag.NewFlagSet("ls", flag.ExitOnError)
	keyPath := f.String("k", filepath.Join(keys.DefaultDir(), keys.KeyName), "private key file")
	passFile := f.String("passphrase-file", "", "read the passphrase from FILE (- for stdin)")
	paths := parseArgs(f, args)
	if len(paths) == 0 {
		return errors.New("no path given (usage: stego ls [-k KEY] [-passphrase-file FILE] PATH...)")
	}
	ui.Banner("ls")
	files, err := vault.CollectAgeFiles(paths)
	if err != nil {
		return err
	}
	vault.WarnKeyNextToFiles(files)
	ids, err := keys.LoadIdentities(*keyPath, *passFile)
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
		hdr, err := vault.ReadHeader(src, ids)
		if err != nil {
			ui.FailLine(filepath.Base(src), err)
			failed++
			continue
		}
		total += hdr.Size
		entries = append(entries, entry{src, hdr})
	}
	sort.Slice(entries, func(i, k int) bool { return entries[i].hdr.Name < entries[k].hdr.Name })
	for _, e := range entries {
		fmt.Printf("%s %10s  %s  %s  %s %s\n", ui.G.File, ui.HumanSize(e.hdr.Size),
			ui.Dim(e.hdr.ModTime.Format("2006-01-02 15:04")), ui.Bold(ui.Safe(e.hdr.Name)),
			ui.Dim(ui.G.Back), ui.Dim(ui.Safe(filepath.Base(e.src))))
	}
	fmt.Printf("\n%s\n", ui.Dim(fmt.Sprintf("%d file(s), %s", len(entries), ui.HumanSize(total))))
	if failed > 0 {
		return reported{failed}
	}
	return nil
}

const envExpect = "STEGO_EXPECT"

// showIdentities prints the fingerprint of each private key in use.
func showIdentities(ids []age.Identity) {
	for _, k := range keys.Describe(ids) {
		note := ""
		if k.Classic {
			note = "old X25519 key, not post-quantum: use it only to read old files"
		}
		keyLine(k.FP, note)
	}
	fmt.Println()
}

func expectedFingerprint(flagValue string) string {
	if flagValue != "" {
		return flagValue
	}
	return os.Getenv(envExpect)
}

func keyLine(fp, note string) {
	if note != "" {
		note = " " + ui.Dim("("+note+")")
	}
	fmt.Printf("%s key %s%s\n", ui.G.Key, ui.Cyan(fp), note)
}
