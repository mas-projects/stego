package main

import (
	"errors"
	"io"
	"os"
	"strings"
	"testing"
)

func TestSafe(t *testing.T) {
	cases := map[string]string{
		"plain.txt":               "plain.txt",
		"spazio è ok 🦕.pdf":       "spazio è ok 🦕.pdf",
		"\x1b]52;c;cHduZWQ=\x07x": `\x1b]52;c;cHduZWQ=\x07x`,
		"\x1b[2Jclear":            `\x1b[2Jclear`,
		"a\nb\rc\td":              `a\x0ab\x0dc\x09d`,
		"del\x7f":                 `del\x7f`,
		"csi\u009b31m":            `csi\x9b31m`,
		"invoice\u202Efdp.exe":    "invoice\\u202efdp.exe",
		"\u2066iso\u2069":         "\\u2066iso\\u2069",
		"bad\xffutf8":             `bad\xffutf8`,
		"line\u2028sep":           "line\\u2028sep",
		"real � replacement ok":   "real � replacement ok",
	}
	for in, want := range cases {
		if got := safe(in); got != want {
			t.Errorf("safe(%q) = %q, want %q", in, got, want)
		}
		if got := hasUnsafeChars(in); got != (in != want) {
			t.Errorf("hasUnsafeChars(%q) = %v", in, got)
		}
	}
}

// captureOutput runs f with stdout and stderr redirected and returns both.
func captureOutput(t *testing.T, f func()) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	oldOut, oldErr := os.Stdout, os.Stderr
	os.Stdout, os.Stderr = w, w
	done := make(chan string)
	go func() {
		b, _ := io.ReadAll(r)
		done <- string(b)
	}()
	defer func() { os.Stdout, os.Stderr = oldOut, oldErr }()
	f()
	w.Close()
	os.Stdout, os.Stderr = oldOut, oldErr
	return <-done
}

// evilName contains OSC 52 (clipboard write), a screen clear and a bidi override.
const evilName = "\x1b]52;c;cHduZWQ=\x07\x1b[2J\u202Eevil"

func assertNoEscapes(t *testing.T, out string) {
	t.Helper()
	if strings.ContainsAny(out, "\x1b\x07\u202E") {
		t.Errorf("raw control sequence reached the terminal: %q", out)
	}
}

func TestOutputHelpersSanitise(t *testing.T) {
	out := captureOutput(t, func() {
		okLine(g.lock, evilName, evilName)
		failLine(evilName, errors.New(evilName))
		skipLine(evilName, evilName)
		warnLine("%s: %v", evilName, errors.New(evilName))
	})
	assertNoEscapes(t, out)
	if !strings.Contains(out, `\x1b]52`) {
		t.Errorf("escaped name not shown: %q", out)
	}
}

func TestSummaryLine(t *testing.T) {
	for _, glyphs := range []glyphSet{fancyGlyphs, plainGlyphs} {
		g = glyphs
		cases := map[string]func(){
			"\n2 file(s) encrypted\n":                        func() { summary("encrypted", 2, 0) },
			"\n1 file(s) decrypted " + g.dot + " 3 failed\n": func() { summary("decrypted", 1, 3) },
		}
		for want, f := range cases {
			if got := captureOutput(t, f); got != want {
				t.Errorf("got %q, want %q", got, want)
			}
		}
	}
	g = plainGlyphs
}
