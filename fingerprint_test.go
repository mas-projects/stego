package main

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"filippo.io/age"
)

var fpFormat = regexp.MustCompile(`^[0-9a-f]{4}(-[0-9a-f]{4}){4}$`)

func TestFingerprint(t *testing.T) {
	a, _ := testKeys(t)
	b, _ := testKeys(t)
	fa := fingerprint(a.Recipient())
	if !fpFormat.MatchString(fa) {
		t.Errorf("bad format %q", fa)
	}
	if fa != fingerprint(a.Recipient()) {
		t.Error("not deterministic")
	}
	if fa == fingerprint(b.Recipient()) {
		t.Error("two keys share a fingerprint")
	}
	if got := identityFingerprints([]age.Identity{a}); len(got) != 1 || got[0].fp != fa || got[0].classic {
		t.Errorf("identity fingerprint %v, want %s", got, fa)
	}
}

func TestCheckExpected(t *testing.T) {
	id, _ := testKeys(t)
	r := id.Recipient()
	fp := fingerprint(r)
	for _, ok := range []string{"", fp, strings.ToUpper(fp), strings.ReplaceAll(fp, "-", ""),
		strings.ReplaceAll(fp, "-", " "), strings.ReplaceAll(fp, "-", ":")} {
		if err := checkExpected(r, ok); err != nil {
			t.Errorf("%q: %v", ok, err)
		}
	}
	other, _ := testKeys(t)
	for _, bad := range []string{fingerprint(other.Recipient()), fp[:len(fp)-1], fp + "0", "zzzz", "age1xyz"} {
		if err := checkExpected(r, bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestLockRefusesReplacedKey(t *testing.T) {
	mine, _ := testKeys(t)
	_, attackerPub := testKeys(t)
	expect := fingerprint(mine.Recipient())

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
			writeFile(t, p, []byte("ciao"), 0o600, time.Now())
			var err error
			captureOutput(t, func() {
				err = cmdLock(append(append([]string{"-k", attackerPub}, args...), dir))
			})
			if err == nil || !strings.Contains(err.Error(), "does not match") {
				t.Fatalf("lock with a replaced key: %v", err)
			}
			if got := string(mustRead(t, p)); got != "ciao" {
				t.Error("original touched")
			}
			if n := len(ageFiles(t, dir)); n != 0 {
				t.Errorf("%d files encrypted to the wrong key", n)
			}
		})
	}
}

func TestLockShowsFingerprint(t *testing.T) {
	id, pub := testKeys(t)
	fp := fingerprint(id.Recipient())
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "a.txt"), []byte("ciao"), 0o600, time.Now())
	out := captureOutput(t, func() {
		if err := cmdLock([]string{"-k", pub, "-keep", "-expect", fp, dir}); err != nil {
			t.Error(err)
		}
	})
	if !strings.Contains(out, fp) || !strings.Contains(out, "matches") {
		t.Errorf("fingerprint not shown as pinned:\n%s", out)
	}
	out = captureOutput(t, func() { cmdLock([]string{"-k", pub, "-keep", "-n", dir}) })
	if !strings.Contains(out, fp) || !strings.Contains(out, "not pinned") {
		t.Errorf("fingerprint not shown as unpinned:\n%s", out)
	}
}

func TestKeygenAndUnlockShowFingerprint(t *testing.T) {
	dir := t.TempDir()
	pf := writePassFile(t, "a long enough passphrase")
	out := captureOutput(t, func() {
		if err := cmdKeygen([]string{"-dir", dir, "-passphrase-file", pf}); err != nil {
			t.Fatal(err)
		}
	})
	rcpt, err := loadRecipient(filepath.Join(dir, pubName))
	if err != nil {
		t.Fatal(err)
	}
	fp := fingerprint(rcpt)
	if !strings.Contains(out, fp) {
		t.Errorf("keygen did not print the fingerprint:\n%s", out)
	}
	ids, err := loadIdentities(filepath.Join(dir, keyName), pf)
	if err != nil {
		t.Fatal(err)
	}
	if got := identityFingerprints(ids); len(got) != 1 || got[0].fp != fp || got[0].classic {
		t.Errorf("private key fingerprint %v, want %s", got, fp)
	}

	data := filepath.Join(t.TempDir(), "data")
	writeFile(t, filepath.Join(data, "a.txt"), []byte("ciao"), 0o600, time.Now())
	captureOutput(t, func() { cmdLock([]string{"-k", filepath.Join(dir, pubName), data}) })
	for _, cmd := range []func([]string) error{cmdLs, cmdUnlock} {
		out := captureOutput(t, func() {
			if err := cmd([]string{"-k", filepath.Join(dir, keyName), "-passphrase-file", pf, data}); err != nil {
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
