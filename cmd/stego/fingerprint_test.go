package main

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"filippo.io/age"
	"github.com/mas-projects/stego/internal/keys"
	"github.com/mas-projects/stego/internal/testutil"
)

var fpFormat = regexp.MustCompile(`^[0-9a-f]{4}(-[0-9a-f]{4}){4}$`)

func TestFingerprint(t *testing.T) {
	a, _ := testutil.TestKeys(t)
	b, _ := testutil.TestKeys(t)
	fa := keys.Fingerprint(a.Recipient())
	if !fpFormat.MatchString(fa) {
		t.Errorf("bad format %q", fa)
	}
	if fa != keys.Fingerprint(a.Recipient()) {
		t.Error("not deterministic")
	}
	if fa == keys.Fingerprint(b.Recipient()) {
		t.Error("two keys share a fingerprint")
	}
	if got := keys.Describe([]age.Identity{a}); len(got) != 1 || got[0].FP != fa || got[0].Classic {
		t.Errorf("identity fingerprint %v, want %s", got, fa)
	}
}

func TestCheckExpected(t *testing.T) {
	id, _ := testutil.TestKeys(t)
	r := id.Recipient()
	fp := keys.Fingerprint(r)
	for _, ok := range []string{"", fp, strings.ToUpper(fp), strings.ReplaceAll(fp, "-", ""),
		strings.ReplaceAll(fp, "-", " "), strings.ReplaceAll(fp, "-", ":")} {
		if err := keys.CheckExpected(r, ok); err != nil {
			t.Errorf("%q: %v", ok, err)
		}
	}
	other, _ := testutil.TestKeys(t)
	for _, bad := range []string{keys.Fingerprint(other.Recipient()), fp[:len(fp)-1], fp + "0", "zzzz", "age1xyz"} {
		if err := keys.CheckExpected(r, bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestLockRefusesReplacedKey(t *testing.T) {
	mine, _ := testutil.TestKeys(t)
	_, attackerPub := testutil.TestKeys(t)
	expect := keys.Fingerprint(mine.Recipient())

	for name, args := range map[string][]string{
		"flag": {"-expect", expect},
		"env":  nil,
	} {
		t.Run(name, func(t *testing.T) {
			if args == nil {
				t.Setenv(envExpect, expect)
			}
			dir := t.TempDir()
			p := filepath.Join(dir, "a.txt")
			testutil.WriteFile(t, p, []byte("ciao"), 0o600, time.Now())
			var err error
			testutil.CaptureOutput(t, func() {
				err = cmdLock(append(append([]string{"-k", attackerPub}, args...), dir))
			})
			if err == nil || !strings.Contains(err.Error(), "does not match") {
				t.Fatalf("lock with a replaced key: %v", err)
			}
			if got := string(testutil.MustRead(t, p)); got != "ciao" {
				t.Error("original touched")
			}
			if n := len(testutil.AgeFiles(t, dir)); n != 0 {
				t.Errorf("%d files encrypted to the wrong key", n)
			}
		})
	}
}

func TestLockShowsFingerprint(t *testing.T) {
	id, pub := testutil.TestKeys(t)
	fp := keys.Fingerprint(id.Recipient())
	dir := t.TempDir()
	testutil.WriteFile(t, filepath.Join(dir, "a.txt"), []byte("ciao"), 0o600, time.Now())
	out := testutil.CaptureOutput(t, func() {
		if err := cmdLock([]string{"-k", pub, "-keep", "-expect", fp, dir}); err != nil {
			t.Error(err)
		}
	})
	if !strings.Contains(out, fp) || !strings.Contains(out, "matches") {
		t.Errorf("fingerprint not shown as pinned:\n%s", out)
	}
	out = testutil.CaptureOutput(t, func() { cmdLock([]string{"-k", pub, "-keep", "-n", dir}) })
	if !strings.Contains(out, fp) || !strings.Contains(out, "not pinned") {
		t.Errorf("fingerprint not shown as unpinned:\n%s", out)
	}
}

func TestKeygenAndUnlockShowFingerprint(t *testing.T) {
	dir := t.TempDir()
	pf := testutil.WritePassFile(t, "a long enough passphrase")
	out := testutil.CaptureOutput(t, func() {
		if err := cmdKeygen([]string{"-dir", dir, "-passphrase-file", pf}); err != nil {
			t.Fatal(err)
		}
	})
	rcpt, err := keys.LoadRecipient(filepath.Join(dir, keys.PubName))
	if err != nil {
		t.Fatal(err)
	}
	fp := keys.Fingerprint(rcpt)
	if !strings.Contains(out, fp) {
		t.Errorf("keygen did not print the fingerprint:\n%s", out)
	}
	ids, err := keys.LoadIdentities(filepath.Join(dir, keys.KeyName), pf)
	if err != nil {
		t.Fatal(err)
	}
	if got := keys.Describe(ids); len(got) != 1 || got[0].FP != fp || got[0].Classic {
		t.Errorf("private key fingerprint %v, want %s", got, fp)
	}

	data := filepath.Join(t.TempDir(), "data")
	testutil.WriteFile(t, filepath.Join(data, "a.txt"), []byte("ciao"), 0o600, time.Now())
	testutil.CaptureOutput(t, func() { cmdLock([]string{"-k", filepath.Join(dir, keys.PubName), data}) })
	for _, cmd := range []func([]string) error{cmdLs, cmdUnlock} {
		out := testutil.CaptureOutput(t, func() {
			if err := cmd([]string{"-k", filepath.Join(dir, keys.KeyName), "-passphrase-file", pf, data}); err != nil {
				t.Error(err)
			}
		})
		if !strings.Contains(out, fp) {
			t.Errorf("fingerprint not shown:\n%s", out)
		}
	}
	if _, err := os.Stat(filepath.Join(data, "a.txt")); err != nil {
		t.Error(err)
	}
}
