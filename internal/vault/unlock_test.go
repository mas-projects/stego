package vault

import (
	"io/fs"
	"testing"
)

func TestRestoredPerm(t *testing.T) {
	cases := map[int64]fs.FileMode{
		0o640:  0o640,
		0o600:  0o600,
		0o755:  0o755,
		0o777:  0o755,
		0o666:  0o644,
		0o4777: 0o755, // setuid
		0o2775: 0o755, // setgid
		0o1777: 0o755, // sticky
		0:      0o600,
		0o044:  0o644,
		0o400:  0o400,
	}
	for in, want := range cases {
		if got := restoredPerm(in); got != want {
			t.Errorf("restoredPerm(%#o) = %#o, want %#o", in, got, want)
		}
	}
}
