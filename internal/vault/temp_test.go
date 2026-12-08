package vault

import (
	"os"
	"path/filepath"
	"testing"

	"filippo.io/age"
	"github.com/mas-projects/stego/internal/testutil"
)

func TestRemoveTemps(t *testing.T) {
	dir := t.TempDir()
	mk := func(name string) (string, func()) {
		p := filepath.Join(dir, name)
		f, err := os.Create(p)
		if err != nil {
			t.Fatal(err)
		}
		return p, func() { f.Close(); os.Remove(p) }
	}
	live, rmLive := mk(TmpPrefix + "live")
	done, rmDone := mk(TmpPrefix + "done")
	trackTemp(rmLive)
	untrack := trackTemp(rmDone)
	untrack() // e.g. already renamed: must not be touched

	n := RemoveTemps()
	temps.Unlock() // removeTemps keeps the lock: the process exits right after
	if n != 1 {
		t.Errorf("removed %d, want 1", n)
	}
	if _, err := os.Stat(live); err == nil {
		t.Error("tracked temp file not removed")
	}
	if _, err := os.Stat(done); err != nil {
		t.Error("untracked file removed")
	}
	if len(temps.rm) != 0 {
		t.Errorf("%d cleanups still registered", len(temps.rm))
	}
}

func TestTempTrackedOnlyWhileLive(t *testing.T) {
	id, pub := testutil.TestKeys(t)
	src := lockSize(t, pub, 4, LockOpts{})
	if _, err := UnlockFile(src, t.TempDir(), nil, false); err == nil {
		t.Fatal("unlock without identities succeeded")
	}
	if _, err := UnlockFile(src, t.TempDir(), []age.Identity{id}, false); err != nil {
		t.Fatal(err)
	}
	if n := len(temps.rm); n != 0 {
		t.Errorf("%d temp cleanups still registered after lock/unlock", n)
	}
}
