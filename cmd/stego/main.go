// Command stego encrypts files in place with age, using post-quantum hybrid
// keys (ML-KEM-768 + X25519) and ChaCha20-Poly1305, leaving only opaque .age
// files that can be moved anywhere (Drive, USB, ...).
//
// Each .age file is a standard age file containing a one-entry tar archive,
// so it can always be recovered without stego:
//
//	age -d -i stego.key FILE.age | tar -x
package main

import (
	"errors"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/mas-projects/stego/internal/keys"
	"github.com/mas-projects/stego/internal/ui"
	"github.com/mas-projects/stego/internal/vault"
)

// version is the last milestone completed on main; release builds set it
// from the git tag (-ldflags "-X main.version=...").
var version = "0.4.0"

func main() {
	ui.Init()
	ui.Version = version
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
		fmt.Printf("%s stego %s\n", ui.G.Dino, version)
	case "help", "-h", "--help":
		usage()
	default:
		usage()
		os.Exit(2)
	}
	if err != nil {
		var r reported
		if !errors.As(err, &r) {
			fmt.Fprintf(os.Stderr, "%s %s\n", ui.G.Fail, ui.Red(ui.Safe(err.Error())))
		}
		os.Exit(1)
	}
}

// reported signals failures already shown line by line (exit code 1, no extra message).
type reported struct{ n int }

func (r reported) Error() string { return fmt.Sprintf("%d file(s) failed", r.n) }

func usage() {
	fmt.Fprintf(os.Stderr, `%s %s - encrypt files in place with age

Usage (flags before or after the paths; -- before a path that starts with -):
  stego keygen [-dir DIR] [-passphrase-file F]  create key pair
  stego lock   [-k PUB] [-keep] [-n] [-no-pad] [-names] [-expect FP] PATH...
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
`, ui.G.Dino, ui.Bold("stego "+version), keys.DefaultDir())
}

// handleSignals removes temp files on SIGINT/SIGTERM and exits 130/143.
func handleSignals() {
	c := make(chan os.Signal, 1)
	signal.Notify(c, os.Interrupt, syscall.SIGTERM)
	go func() {
		sig := <-c
		if n := vault.RemoveTemps(); n > 0 {
			ui.WarnLine("interrupted: %d temporary file(s) removed", n)
		} else {
			ui.WarnLine("interrupted")
		}
		if sig == syscall.SIGTERM {
			os.Exit(143)
		}
		os.Exit(130)
	}()
}
