package main

import (
	"fmt"
	"os"
	"runtime"

	"golang.org/x/term"
)

// Terminal output: emoji + colours when the terminal can show them,
// plain ASCII otherwise (pipes, old Windows consoles, TERM=linux/dumb).
//
//	STEGO_PLAIN=1  force plain output
//	STEGO_FANCY=1  force emoji + colours
//	NO_COLOR=1     disable colours (https://no-color.org)

type glyphSet struct {
	dino, lock, unlock, fail, skip, warn, key, dry, file, party, oops, pass, arrow, back, dot string
}

var fancyGlyphs = glyphSet{
	dino: "🦕", lock: "🔒", unlock: "🔓", fail: "❌", skip: "⏩", warn: "🚧",
	key: "🔑", dry: "👀", file: "📄", party: "🎉", oops: "😬", pass: "🔐",
	arrow: "→", back: "←", dot: "·",
}

var plainGlyphs = glyphSet{
	dino: "==", lock: "[lock]", unlock: "[open]", fail: "[FAIL]", skip: "[skip]", warn: "[warn]",
	key: "[key]", dry: "[dry]", file: "[file]", party: "[done]", oops: "[done]", pass: "[pass]",
	arrow: "->", back: "<-", dot: "-",
}

var (
	g        = plainGlyphs
	useColor = false
)

func initUI() {
	tty := term.IsTerminal(int(os.Stdout.Fd()))
	vt := enableVT()
	fancy := tty && emojiCapable()

	switch {
	case os.Getenv("STEGO_PLAIN") != "":
		fancy = false
	case os.Getenv("STEGO_FANCY") != "":
		fancy, tty, vt = true, true, true
	}
	if fancy {
		g = fancyGlyphs
	}
	useColor = tty && vt && os.Getenv("NO_COLOR") == "" && os.Getenv("STEGO_PLAIN") == ""
}

func emojiCapable() bool {
	if runtime.GOOS == "windows" {
		// Windows Terminal, VS Code and ConEmu render emoji; legacy conhost does not.
		return os.Getenv("WT_SESSION") != "" || os.Getenv("TERM_PROGRAM") == "vscode" ||
			os.Getenv("ConEmuANSI") == "ON"
	}
	switch os.Getenv("TERM") {
	case "linux", "dumb", "vt100", "vt220":
		return false
	}
	return true
}

func paint(code, s string) string {
	if !useColor {
		return s
	}
	return "\x1b[" + code + "m" + s + "\x1b[0m"
}

func green(s string) string  { return paint("32", s) }
func red(s string) string    { return paint("31", s) }
func yellow(s string) string { return paint("33", s) }
func cyan(s string) string   { return paint("36", s) }
func dim(s string) string    { return paint("2", s) }
func bold(s string) string   { return paint("1", s) }

func banner(cmd string) {
	fmt.Printf("%s %s %s %s\n", g.dino, bold("stego "+version), dim(g.dot), cyan(cmd))
}

func okLine(icon, left, right string) {
	fmt.Printf("%s %s  %s %s\n", icon, left, dim(g.arrow), dim(right))
}

func failLine(name string, err error) {
	fmt.Fprintf(os.Stderr, "%s %s: %s\n", g.fail, name, red(err.Error()))
}

func skipLine(name, why string) {
	fmt.Fprintf(os.Stderr, "%s %s %s\n", g.skip, name, dim("("+why+")"))
}

func warnLine(format string, a ...any) {
	fmt.Fprintf(os.Stderr, "%s %s\n", g.warn, yellow(fmt.Sprintf(format, a...)))
}

func summary(verb string, done, failed int) {
	if failed == 0 {
		fmt.Printf("%s %s\n", g.party, green(fmt.Sprintf("%d file(s) %s", done, verb)))
		return
	}
	fmt.Printf("%s %s %s %s\n", g.oops, fmt.Sprintf("%d file(s) %s", done, verb), dim(g.dot),
		red(fmt.Sprintf("%d failed", failed)))
}

func humanSize(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for m := n / unit; m >= unit; m /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}
