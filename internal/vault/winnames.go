package vault

import (
	"fmt"
	"runtime"
	"strings"
)

// isWindows is a variable so tests can check the Windows rules anywhere.
var isWindows = runtime.GOOS == "windows"

// Device names Windows opens instead of a file, with or without extension.
var winReserved = map[string]bool{
	"CON": true, "PRN": true, "AUX": true, "NUL": true, "CONIN$": true, "CONOUT$": true,
}

func init() {
	for _, d := range []string{"COM", "LPT"} {
		for _, n := range []string{"0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "¹", "²", "³"} {
			winReserved[d+n] = true
		}
	}
}

// windowsNameProblem reports why a slash-separated stored name is unsafe on
// Windows: ":" opens an alternate data stream, reserved names open devices,
// trailing dots and spaces are silently stripped (two names, one file).
func windowsNameProblem(name string) error {
	for _, part := range strings.Split(name, "/") {
		if i := strings.IndexAny(part, `<>:"|?*\`); i >= 0 {
			return fmt.Errorf("refusing name with %q, not allowed on Windows: %q", part[i], name)
		}
		if strings.HasSuffix(part, ".") || strings.HasSuffix(part, " ") {
			return fmt.Errorf("refusing name ending in a dot or space on Windows: %q", name)
		}
		stem, _, _ := strings.Cut(part, ".")
		if winReserved[strings.ToUpper(strings.TrimRight(stem, " "))] {
			return fmt.Errorf("refusing reserved Windows device name %q", name)
		}
	}
	return nil
}
