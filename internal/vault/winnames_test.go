package vault

import (
	"runtime"
	"testing"
)

func TestWindowsNameProblem(t *testing.T) {
	bad := []string{
		"file.txt:stream", "a:b/c", "C:x", "sub/x:$DATA",
		"CON", "con.txt", "sub/Nul", "aux.tar.gz", "COM1", "lpt9.log", "COM¹", "CONIN$", "nul .txt",
		"trailing.", "sub./x", "space ", "x/y ",
		`back\slash`, "a<b", "a>b", `a"b`, "a|b", "a?b", "a*b",
	}
	for _, n := range bad {
		if windowsNameProblem(n) == nil {
			t.Errorf("%q accepted", n)
		}
	}
	good := []string{
		"file.txt", "sub/deep/IMG_0001.jpg", "console.txt", "nullify", "com10", "lpt", "a.b.c",
		"spazio è ok.pdf", ".hidden", "CONx.txt",
	}
	for _, n := range good {
		if err := windowsNameProblem(n); err != nil {
			t.Errorf("%q refused: %v", n, err)
		}
	}
}

func TestStoredNameWindowsRulesOnlyOnWindows(t *testing.T) {
	old := isWindows
	defer func() { isWindows = old }()

	// On real Windows filepath.IsLocal refuses "a:b" by itself.
	if runtime.GOOS != "windows" {
		isWindows = false
		if _, err := checkStoredName("notes:2024.txt"); err != nil {
			t.Errorf("colon refused off Windows: %v", err)
		}
	}
	isWindows = true
	for _, n := range []string{"notes:2024.txt", "sub/NUL.txt", "x."} {
		if _, err := checkStoredName(n); err == nil {
			t.Errorf("%q accepted on Windows", n)
		}
	}
}
