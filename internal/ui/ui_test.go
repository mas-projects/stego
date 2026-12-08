package ui

import (
	"errors"
	"strings"
	"testing"

	"github.com/mas-projects/stego/internal/testutil"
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
		if got := Safe(in); got != want {
			t.Errorf("safe(%q) = %q, want %q", in, got, want)
		}
		if got := HasUnsafeChars(in); got != (in != want) {
			t.Errorf("hasUnsafeChars(%q) = %v", in, got)
		}
	}
}

func TestOutputHelpersSanitise(t *testing.T) {
	out := testutil.CaptureOutput(t, func() {
		OKLine(G.Lock, testutil.EvilName, testutil.EvilName)
		FailLine(testutil.EvilName, errors.New(testutil.EvilName))
		SkipLine(testutil.EvilName, testutil.EvilName)
		WarnLine("%s: %v", testutil.EvilName, errors.New(testutil.EvilName))
	})
	testutil.AssertNoEscapes(t, out)
	if !strings.Contains(out, `\x1b]52`) {
		t.Errorf("escaped name not shown: %q", out)
	}
}

func TestSummaryLine(t *testing.T) {
	for _, glyphs := range []GlyphSet{FancyGlyphs, PlainGlyphs} {
		G = glyphs
		cases := map[string]func(){
			"\n2 file(s) encrypted\n":                        func() { Summary("encrypted", 2, 0) },
			"\n1 file(s) decrypted " + G.Dot + " 3 failed\n": func() { Summary("decrypted", 1, 3) },
		}
		for want, f := range cases {
			if got := testutil.CaptureOutput(t, f); got != want {
				t.Errorf("got %q, want %q", got, want)
			}
		}
	}
	G = PlainGlyphs
}
