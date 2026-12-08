package main

import (
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"filippo.io/age"
	"filippo.io/age/armor"
)

func writePassFile(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "pass")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// withStdin runs f with os.Stdin reading content.
func withStdin(t *testing.T, content string, f func()) {
	t.Helper()
	p := writePassFile(t, content)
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

func TestKeygenRefusesShortPassphrase(t *testing.T) {
	short := "too short"
	sources := map[string]func(dir string) error{
		"file": func(dir string) error {
			return cmdKeygen([]string{"-dir", dir, "-passphrase-file", writePassFile(t, short+"\n")})
		},
		"stdin": func(dir string) (err error) {
			withStdin(t, short, func() {
				err = cmdKeygen([]string{"-dir", dir, "-passphrase-file", "-"})
			})
			return err
		},
		// The removed env variable must not be a way around the check.
		"legacy env": func(dir string) error {
			t.Setenv(legacyEnvPass, short)
			return cmdKeygen([]string{"-dir", dir})
		},
	}
	for name, run := range sources {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			var err error
			captureOutput(t, func() { err = run(dir) })
			if err == nil {
				t.Fatal("key created with a short passphrase")
			}
			assertEmpty(t, dir)
		})
	}
}

func TestLegacyEnvIgnored(t *testing.T) {
	t.Setenv(legacyEnvPass, "a long enough passphrase")
	var err error
	out := captureOutput(t, func() { _, err = readPassphrase("x", "", false) })
	if err == nil {
		t.Fatal("passphrase taken from the removed env variable")
	}
	if !strings.Contains(out, "no longer supported") {
		t.Errorf("no warning about %s: %q", legacyEnvPass, out)
	}
}

func TestPassphraseFileRoundTrip(t *testing.T) {
	dir := t.TempDir()
	pass := "correct horse battery staple"
	for _, content := range []string{pass, pass + "\n", pass + "\r\n"} {
		dir = t.TempDir()
		pf := writePassFile(t, content)
		captureOutput(t, func() {
			if err := cmdKeygen([]string{"-dir", dir, "-passphrase-file", pf}); err != nil {
				t.Fatalf("keygen: %v", err)
			}
		})
		ids, err := loadIdentities(filepath.Join(dir, keyName), pf)
		if err != nil {
			t.Fatalf("%q: %v", content, err)
		}
		rcpt, err := loadRecipient(filepath.Join(dir, pubName))
		if err != nil {
			t.Fatal(err)
		}
		if ids[0].(*age.HybridIdentity).Recipient().String() != rcpt.(*age.HybridRecipient).String() {
			t.Error("private and public key do not match")
		}
	}

	// Stdin, and a wrong passphrase.
	withStdin(t, pass+"\n", func() {
		if _, err := loadIdentities(filepath.Join(dir, keyName), "-"); err != nil {
			t.Errorf("stdin: %v", err)
		}
	})
	if _, err := loadIdentities(filepath.Join(dir, keyName), writePassFile(t, pass+" ")); err == nil {
		t.Error("wrong passphrase accepted")
	}
}

func TestPassphraseFileLimits(t *testing.T) {
	cases := map[string]string{
		"empty":   "",
		"newline": "\n",
		"too big": strings.Repeat("x", maxPassFile+1),
	}
	for name, content := range cases {
		if _, err := readPassphrase("x", writePassFile(t, content), false); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := readPassphrase("x", filepath.Join(t.TempDir(), "missing"), false); err == nil {
		t.Error("missing file accepted")
	}
}

func TestPassphraseFilePermissionWarning(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no unix permissions")
	}
	pf := writePassFile(t, "a long enough passphrase")
	os.Chmod(pf, 0o644)
	out := captureOutput(t, func() { readPassphrase("x", pf, false) })
	if !strings.Contains(out, "accessible by other users") {
		t.Errorf("no permission warning: %q", out)
	}
	os.Chmod(pf, 0o600)
	if out := captureOutput(t, func() { readPassphrase("x", pf, false) }); out != "" {
		t.Errorf("unexpected warning: %q", out)
	}
}

func TestMain(m *testing.M) {
	scryptWorkFactor = 10 // keygen in tests: milliseconds instead of seconds
	os.Exit(m.Run())
}

func TestScryptWorkFactor(t *testing.T) {
	if defaultScryptWorkFactor != 20 {
		t.Errorf("default work factor %d, want 20 (decided in #8)", defaultScryptWorkFactor)
	}
	// keygen writes the configured factor in the key file header.
	dir := t.TempDir()
	pf := writePassFile(t, "a long enough passphrase")
	captureOutput(t, func() {
		if err := cmdKeygen([]string{"-dir", dir, "-passphrase-file", pf}); err != nil {
			t.Fatal(err)
		}
	})
	f, err := os.Open(filepath.Join(dir, keyName))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	head := make([]byte, 80)
	n, _ := io.ReadFull(armor.NewReader(f), head)
	fields := strings.Fields(strings.Split(string(head[:n]), "\n")[1])
	if len(fields) != 4 || fields[1] != "scrypt" || fields[3] != strconv.Itoa(scryptWorkFactor) {
		t.Errorf("key file stanza %q, want scrypt with work factor %d", fields, scryptWorkFactor)
	}
}
