package main

import (
	"fmt"
	"os"
	"runtime"
	"strings"
	"unicode"
	"unicode/utf8"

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

// unsafeRune reports runes that can drive or mislead a terminal:
// control characters (C0, DEL, C1 such as CSI), bidi overrides and
// isolates, and line/paragraph separators.
func unsafeRune(r rune) bool {
	switch {
	case unicode.IsControl(r):
		return true
	case r == 0x200E || r == 0x200F, // LRM, RLM
		r >= 0x202A && r <= 0x202E, // LRE..RLO
		r >= 0x2066 && r <= 0x2069, // LRI..PDI
		r == 0x2028 || r == 0x2029: // line/paragraph separator
		return true
	}
	return false
}

// hasUnsafeChars reports invalid UTF-8 or any unsafeRune.
func hasUnsafeChars(s string) bool {
	if !utf8.ValidString(s) {
		return true
	}
	return strings.IndexFunc(s, unsafeRune) >= 0
}

// safe makes untrusted text (file names, errors that embed them) printable:
// unsafe runes and invalid UTF-8 bytes become visible escapes like \x1b or
// \u202e. Everything else, emoji and accents included, is kept.
func safe(s string) string {
	if !hasUnsafeChars(s) {
		return s
	}
	var b strings.Builder
	for len(s) > 0 {
		r, size := utf8.DecodeRuneInString(s)
		switch {
		case r == utf8.RuneError && size == 1:
			fmt.Fprintf(&b, "\\x%02x", s[0])
		case unsafeRune(r) && r < 0x100:
			fmt.Fprintf(&b, "\\x%02x", r)
		case unsafeRune(r):
			fmt.Fprintf(&b, "\\u%04x", r)
		default:
			b.WriteString(s[:size])
		}
		s = s[size:]
	}
	return b.String()
}

// The line helpers below sanitise every argument: callers pass names and
// errors as they are.

func okLine(icon, left, right string) {
	fmt.Printf("%s %s  %s %s\n", icon, safe(left), dim(g.arrow), dim(safe(right)))
}

func failLine(name string, err error) {
	fmt.Fprintf(os.Stderr, "%s %s: %s\n", g.fail, safe(name), red(safe(err.Error())))
}

func skipLine(name, why string) {
	fmt.Fprintf(os.Stderr, "%s %s %s\n", g.skip, safe(name), dim("("+safe(why)+")"))
}

func warnLine(format string, a ...any) {
	fmt.Fprintf(os.Stderr, "%s %s\n", g.warn, yellow(safe(fmt.Sprintf(format, a...))))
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
