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
	"github.com/mas-projects/stego/internal/keys"
	"github.com/mas-projects/stego/internal/testutil"
)

func TestKeygenRefusesShortPassphrase(t *testing.T) {
	short := "too short"
	sources := map[string]func(dir string) error{
		"file": func(dir string) error {
			return cmdKeygen([]string{"-dir", dir, "-passphrase-file", testutil.WritePassFile(t, short+"\n")})
		},
		"stdin": func(dir string) (err error) {
			testutil.WithStdin(t, short, func() {
				err = cmdKeygen([]string{"-dir", dir, "-passphrase-file", "-"})
			})
			return err
		},
		// The removed env variable must not be a way around the check.
		"legacy env": func(dir string) error {
			t.Setenv(keys.LegacyEnvPass, short)
			return cmdKeygen([]string{"-dir", dir})
		},
	}
	for name, run := range sources {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			var err error
			testutil.CaptureOutput(t, func() { err = run(dir) })
			if err == nil {
				t.Fatal("key created with a short passphrase")
			}
			testutil.AssertEmpty(t, dir)
		})
	}
}

func TestLegacyEnvIgnored(t *testing.T) {
	t.Setenv(keys.LegacyEnvPass, "a long enough passphrase")
	var err error
	out := testutil.CaptureOutput(t, func() { _, err = keys.ReadPassphrase("x", "", false) })
	if err == nil {
		t.Fatal("passphrase taken from the removed env variable")
	}
	if !strings.Contains(out, "no longer supported") {
		t.Errorf("no warning about %s: %q", keys.LegacyEnvPass, out)
	}
}

func TestPassphraseFileRoundTrip(t *testing.T) {
	dir := t.TempDir()
	pass := "correct horse battery staple"
	for _, content := range []string{pass, pass + "\n", pass + "\r\n"} {
		dir = t.TempDir()
		pf := testutil.WritePassFile(t, content)
		testutil.CaptureOutput(t, func() {
			if err := cmdKeygen([]string{"-dir", dir, "-passphrase-file", pf}); err != nil {
				t.Fatalf("keygen: %v", err)
			}
		})
		ids, err := keys.LoadIdentities(filepath.Join(dir, keys.KeyName), pf)
		if err != nil {
			t.Fatalf("%q: %v", content, err)
		}
		rcpt, err := keys.LoadRecipient(filepath.Join(dir, keys.PubName))
		if err != nil {
			t.Fatal(err)
		}
		if ids[0].(*age.HybridIdentity).Recipient().String() != rcpt.(*age.HybridRecipient).String() {
			t.Error("private and public key do not match")
		}
	}

	// Stdin, and a wrong passphrase.
	testutil.WithStdin(t, pass+"\n", func() {
		if _, err := keys.LoadIdentities(filepath.Join(dir, keys.KeyName), "-"); err != nil {
			t.Errorf("stdin: %v", err)
		}
	})
	if _, err := keys.LoadIdentities(filepath.Join(dir, keys.KeyName), testutil.WritePassFile(t, pass+" ")); err == nil {
		t.Error("wrong passphrase accepted")
	}
}

func TestPassphraseFileLimits(t *testing.T) {
	cases := map[string]string{
		"empty":   "",
		"newline": "\n",
		"too big": strings.Repeat("x", keys.MaxPassFile+1),
	}
	for name, content := range cases {
		if _, err := keys.ReadPassphrase("x", testutil.WritePassFile(t, content), false); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := keys.ReadPassphrase("x", filepath.Join(t.TempDir(), "missing"), false); err == nil {
		t.Error("missing file accepted")
	}
}

func TestPassphraseFilePermissionWarning(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no unix permissions")
	}
	pf := testutil.WritePassFile(t, "a long enough passphrase")
	os.Chmod(pf, 0o644)
	out := testutil.CaptureOutput(t, func() { keys.ReadPassphrase("x", pf, false) })
	if !strings.Contains(out, "accessible by other users") {
		t.Errorf("no permission warning: %q", out)
	}
	os.Chmod(pf, 0o600)
	if out := testutil.CaptureOutput(t, func() { keys.ReadPassphrase("x", pf, false) }); out != "" {
		t.Errorf("unexpected warning: %q", out)
	}
}

func TestMain(m *testing.M) {
	keys.ScryptWorkFactor = 10 // keygen in tests: milliseconds instead of seconds
	os.Exit(m.Run())
}

func TestScryptWorkFactor(t *testing.T) {
	if keys.DefaultScryptWorkFactor != 20 {
		t.Errorf("default work factor %d, want 20 (decided in stego-dev#8)", keys.DefaultScryptWorkFactor)
	}
	// keygen writes the configured factor in the key file header.
	dir := t.TempDir()
	pf := testutil.WritePassFile(t, "a long enough passphrase")
	testutil.CaptureOutput(t, func() {
		if err := cmdKeygen([]string{"-dir", dir, "-passphrase-file", pf}); err != nil {
			t.Fatal(err)
		}
	})
	f, err := os.Open(filepath.Join(dir, keys.KeyName))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	head := make([]byte, 80)
	n, _ := io.ReadFull(armor.NewReader(f), head)
	fields := strings.Fields(strings.Split(string(head[:n]), "\n")[1])
	if len(fields) != 4 || fields[1] != "scrypt" || fields[3] != strconv.Itoa(keys.ScryptWorkFactor) {
		t.Errorf("key file stanza %q, want scrypt with work factor %d", fields, keys.ScryptWorkFactor)
	}
}
