package main

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"

	"filippo.io/age"
)

// A fingerprint identifies a key pair in a form short enough to compare by
// eye: 80 bits of SHA-256 over the public key, e.g. 3f2a-91c0-77de-0b5e-a1c4.
// 80 bits keep forging a matching key out of reach.
//
// lock prints it so a replaced stego.pub is noticed, and refuses to run when
// it differs from the expected one (-expect or STEGO_EXPECT).

const (
	fpBytes   = 10
	envExpect = "STEGO_EXPECT"
)

func Fingerprint(r age.Recipient) string {
	s, ok := r.(fmt.Stringer)
	if !ok {
		return "unknown"
	}
	sum := sha256.Sum256([]byte("stego fingerprint v1\n" + s.String()))
	h := hex.EncodeToString(sum[:fpBytes])
	var groups []string
	for i := 0; i < len(h); i += 4 {
		groups = append(groups, h[i:i+4])
	}
	return strings.Join(groups, "-")
}

type IDInfo struct {
	FP      string
	Classic bool // X25519 only: not post-quantum
}

// Describe describes the key pairs in ids. Old X25519 keys are
// still accepted for decryption, so files locked before 0.2.0 can be read.
func Describe(ids []age.Identity) []IDInfo {
	var out []IDInfo
	for _, id := range ids {
		switch k := id.(type) {
		case *age.HybridIdentity:
			out = append(out, IDInfo{Fingerprint(k.Recipient()), false})
		case *age.X25519Identity:
			out = append(out, IDInfo{Fingerprint(k.Recipient()), true})
		}
	}
	return out
}

// showIdentities prints the fingerprint of each private key in use.
func showIdentities(ids []age.Identity) {
	for _, k := range Describe(ids) {
		note := ""
		if k.Classic {
			note = "old X25519 key, not post-quantum: use it only to read old files"
		}
		keyLine(k.FP, note)
	}
}

// normalizeFingerprint accepts any case and "-", ":" or spaces as separators.
func normalizeFingerprint(s string) (string, error) {
	s = strings.ToLower(strings.NewReplacer("-", "", ":", "", " ", "").Replace(s))
	if b, err := hex.DecodeString(s); err != nil || len(b) != fpBytes {
		return "", fmt.Errorf("invalid fingerprint %q: want %d hex digits like 3f2a-91c0-77de-0b5e-a1c4", s, 2*fpBytes)
	}
	return s, nil
}

// CheckExpected compares the public key with the expected fingerprint, if
// any. An empty expect means no pin.
func CheckExpected(r age.Recipient, expect string) error {
	if expect == "" {
		return nil
	}
	want, err := normalizeFingerprint(expect)
	if err != nil {
		return err
	}
	got, _ := normalizeFingerprint(Fingerprint(r))
	if got != want {
		return errors.New("public key fingerprint " + Fingerprint(r) +
			" does not match the expected one: stego.pub may have been replaced, nothing encrypted")
	}
	return nil
}

func expectedFingerprint(flagValue string) string {
	if flagValue != "" {
		return flagValue
	}
	return os.Getenv(envExpect)
}

func keyLine(fp, note string) {
	if note != "" {
		note = " " + Dim("("+note+")")
	}
	fmt.Printf("%s key %s%s\n", G.Key, Cyan(fp), note)
}
