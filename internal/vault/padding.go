package vault

import (
	"io"
	"math/bits"
)

// Padding hides the exact size of the original file. After the tar archive
// lock appends zeros up to the Padmé size (Nikitin et al., "Reducing
// Metadata Leakage from Encrypted Files and Communication with PURBs",
// 2019): at most ~12% larger, and the size leaks only O(log log L) bits
// instead of O(log L). Readers stop at the tar end-of-archive blocks, so
// "age -d | tar -x" ignores the zeros.

// padme returns the Padmé length for l.
func padme(l int64) int64 {
	if l < 2 {
		return l
	}
	// #nosec G115 -- l >= 2 and e >= 1 here: both conversions are exact.
	e := int64(bits.Len64(uint64(l))) - 1 // floor(log2 l)
	// #nosec G115 -- see above.
	s := int64(bits.Len64(uint64(e))) // floor(log2 e) + 1
	mask := int64(1)<<(e-s) - 1
	return (l + mask) &^ mask
}

// paddedSize is the Padmé length rounded up to whole 512-byte tar blocks.
func paddedSize(l int64) int64 {
	p := padme(l)
	return (p + 511) &^ 511
}

type countWriter struct {
	w io.Writer
	n int64
}

func (c *countWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

var zeros [32 << 10]byte

func writeZeros(w io.Writer, n int64) error {
	for n > 0 {
		k := min(n, int64(len(zeros)))
		if _, err := w.Write(zeros[:k]); err != nil {
			return err
		}
		n -= k
	}
	return nil
}
