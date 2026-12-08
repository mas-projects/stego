// Package keys creates and loads stego key pairs: post-quantum hybrid age
// keys, the private key protected by a passphrase (scrypt).
package keys

import (
	"bufio"
	"bytes"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"filippo.io/age"
	"filippo.io/age/armor"
	"github.com/mas-projects/stego/internal/ui"
)

const KeyName = "stego.key"

const PubName = "stego.pub"

func DefaultDir() string {
	if d, err := os.UserConfigDir(); err == nil {
		return filepath.Join(d, "stego")
	}
	return "."
}

// scryptWorkFactor is log2 of the scrypt cost for the private key file:
// 2^20 needs ~1 GiB and ~3 s to open the key (age's default is 18), which
// makes guessing the passphrase of a stolen stego.key 4 times slower. The
// key is only opened where files are decrypted. A variable so tests can
// lower it.
const DefaultScryptWorkFactor = 20

var ScryptWorkFactor = DefaultScryptWorkFactor

func LoadRecipient(path string) (age.Recipient, error) {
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
		//lint:ignore SA1019 parsed only to recognise and refuse old keys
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
		ui.WarnLine("%s is accessible by other users (chmod 600 %s)", path, path)
	}
}

func LoadIdentities(path, passFile string) ([]age.Identity, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("cannot read private key: %w", err)
	}
	defer f.Close()
	warnIfShared(f, path)
	pass, err := ReadPassphrase("Passphrase for "+path+": ", passFile, false)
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

// writeNewFile creates path (never overwriting) with data. On failure the
// partial file is removed, so a later keygen is not blocked by it.
func writeNewFile(path string, data []byte, perm fs.FileMode) (err error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = f.Close()
			_ = os.Remove(path)
		}
	}()
	if _, err = f.Write(data); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	return f.Close()
}

// Generated describes a key pair written by Generate.
type Generated struct {
	KeyPath, PubPath string
	Pub              string // public key (age1pq1...)
	FP               string // fingerprint
}

// Generate creates a hybrid key pair in dir: KeyName, protected by the
// passphrase returned by pass, and PubName. Existing files are never
// overwritten; pass is called only once dir is known to be usable.
func Generate(dir string, pass func() (string, error)) (Generated, error) {
	k := Generated{KeyPath: filepath.Join(dir, KeyName), PubPath: filepath.Join(dir, PubName)}
	for _, p := range []string{k.KeyPath, k.PubPath} {
		if _, err := os.Lstat(p); err == nil {
			return k, fmt.Errorf("%s already exists: refusing to overwrite", p)
		}
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return k, err
	}
	passphrase, err := pass()
	if err != nil {
		return k, err
	}

	id, err := age.GenerateHybridIdentity()
	if err != nil {
		return k, err
	}
	k.Pub = id.Recipient().String()
	k.FP = Fingerprint(id.Recipient())

	// The private key is stored as a standard passphrase-encrypted (scrypt)
	// age file, which the age CLI also understands: age -d -i stego.key
	sr, err := age.NewScryptRecipient(passphrase)
	if err != nil {
		return k, err
	}
	sr.SetWorkFactor(ScryptWorkFactor)
	var buf bytes.Buffer
	aw := armor.NewWriter(&buf)
	ew, err := age.Encrypt(aw, sr)
	if err != nil {
		return k, err
	}
	fmt.Fprintf(ew, "# created: %s\n# public key: %s\n# fingerprint: %s\n%s\n",
		time.Now().Format(time.RFC3339), k.Pub, k.FP, id.String())
	if err := ew.Close(); err != nil {
		return k, err
	}
	if err := aw.Close(); err != nil {
		return k, err
	}

	if err := writeNewFile(k.KeyPath, buf.Bytes(), 0o600); err != nil {
		return k, err
	}
	if err := writeNewFile(k.PubPath, []byte(k.Pub+"\n"), 0o644); err != nil {
		return k, err
	}
	return k, nil
}
