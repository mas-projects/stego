package keys

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/mas-projects/stego/internal/ui"
	"golang.org/x/term"
)

// LegacyEnvPass was removed (stego-dev#6): it is only detected to warn.
const LegacyEnvPass = "STEGO_PASSPHRASE" // #nosec G101 -- a variable name, not a credential

const (
	MinPassLen  = 12
	MaxPassFile = 4096
)

// ReadPassphrase returns the passphrase from passFile ("-" = stdin) or, when
// passFile is empty, from the terminal. With newKey the passphrase is
// validated (whatever its source) and, on the terminal, asked twice.
func ReadPassphrase(prompt, passFile string, newKey bool) (string, error) {
	if os.Getenv(LegacyEnvPass) != "" {
		ui.WarnLine("%s is no longer supported and is ignored: use -passphrase-file", LegacyEnvPass)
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
	if len([]rune(p)) < MinPassLen {
		return fmt.Errorf("passphrase too short: use at least %d characters (better: 5-6 random words)", MinPassLen)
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
	b, err := io.ReadAll(io.LimitReader(in, MaxPassFile+1))
	if err != nil {
		return "", fmt.Errorf("cannot read passphrase: %w", err)
	}
	if len(b) > MaxPassFile {
		return "", fmt.Errorf("passphrase file larger than %d bytes", MaxPassFile)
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
	fmt.Fprintf(os.Stderr, "%s %s", ui.G.Pass, ui.Safe(prompt))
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
	fmt.Fprintf(os.Stderr, "%s %s", ui.G.Pass, "Repeat passphrase: ")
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
