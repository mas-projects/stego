package main

import (
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
)

// Temp files are removed by defers on normal exit, but defers do not run on
// Ctrl-C or SIGTERM. unlock temp files hold plaintext, so every live temp
// file is tracked here and removed by the signal handler.

var temps = struct {
	sync.Mutex
	next int
	rm   map[int]func()
}{rm: map[int]func(){}}

// trackTemp registers rm (close + remove a temp file) to run on interrupt.
// The returned func unregisters it; call it once the file is renamed or
// removed.
func trackTemp(rm func()) (untrack func()) {
	temps.Lock()
	defer temps.Unlock()
	id := temps.next
	temps.next++
	temps.rm[id] = rm
	return func() {
		temps.Lock()
		delete(temps.rm, id)
		temps.Unlock()
	}
}

// RemoveTemps runs every registered cleanup and returns how many ran. The
// lock is kept so no new temp file is registered afterwards.
func RemoveTemps() int {
	temps.Lock()
	n := len(temps.rm)
	for id, rm := range temps.rm {
		rm()
		delete(temps.rm, id)
	}
	return n
}

// handleSignals removes temp files on SIGINT/SIGTERM and exits 130/143.
func handleSignals() {
	c := make(chan os.Signal, 1)
	signal.Notify(c, os.Interrupt, syscall.SIGTERM)
	go func() {
		sig := <-c
		if n := RemoveTemps(); n > 0 {
			WarnLine("interrupted: %d temporary file(s) removed", n)
		} else {
			WarnLine("interrupted")
		}
		if sig == syscall.SIGTERM {
			os.Exit(143)
		}
		os.Exit(130)
	}()
}

func isTemp(path string) bool {
	return strings.HasPrefix(filepath.Base(path), TmpPrefix)
}

// warnLeftover reports a temp file left by an interrupted or crashed run
// (SIGKILL, power loss): it may hold plaintext.
func warnLeftover(path string) {
	WarnLine("%s: left by an interrupted run, may contain plaintext: check it and delete it", path)
}

// tempFile is a temp file registered for cleanup on interrupt. Defer Done
// right after creating it; call Keep once it has been renamed into place.
type tempFile struct {
	*os.File
	path    string
	remove  func(string) error
	untrack func()
	kept    bool
}

func newTempFile(f *os.File, path string, remove func(string) error) *tempFile {
	t := &tempFile{File: f, path: path, remove: remove}
	t.untrack = trackTemp(t.discard)
	return t
}

func (t *tempFile) discard() {
	t.File.Close() // may already be closed
	t.remove(t.path)
}

// Keep marks the file as renamed: Done leaves it alone.
func (t *tempFile) Keep() { t.kept = true }

// Done unregisters the file and removes it unless it was kept.
func (t *tempFile) Done() {
	t.untrack()
	if !t.kept {
		t.discard()
	}
}
