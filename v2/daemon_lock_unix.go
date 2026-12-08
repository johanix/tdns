//go:build unix && !aix && (!solaris || illumos)

/*
 * Copyright (c) Johan Stenstam, johani@johani.org
 */
package tdns

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"
)

// lifecycleLocks are the lifecycle locks this process holds, by path: open
// and never closed, so that each is held until the process ends.
var lifecycleLocks struct {
	sync.Mutex
	held map[string]*os.File
}

// holdLifecycleLock takes the lifecycle lock of the admin socket sock
// (ApiSocketLockPath), writes this process's pid and app name in it, and
// holds it until the process ends. One this process holds already is left
// as it is. One another process holds is waited for, up to
// lifecycleLockWait: a daemon on the same socket that is still winding
// down lets go of it when it exits, and a CLI that looks at it at once.
// The error says why it could not be taken. A lock that is held but whose
// contents could not be written is kept, and the error says so.
func holdLifecycleLock(sock, app string) error {
	path := ApiSocketLockPath(sock)
	lifecycleLocks.Lock()
	defer lifecycleLocks.Unlock()
	if _, ok := lifecycleLocks.held[path]; ok {
		return nil
	}
	// Not through a symlink, and only a plain file with no other name: the
	// daemon (root, often) truncates and writes it, and a directory it
	// does not own (lifecycleLockDir) must not get it to write elsewhere.
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		var pe *os.PathError
		if errors.As(err, &pe) {
			err = pe.Err
		}
		// No file to remove: the directory does not let this process
		// make one (a 0755 one owned by another user, say).
		if _, lerr := os.Lstat(path); errors.Is(lerr, fs.ErrNotExist) {
			return fmt.Errorf("cannot create it in %s (%v)", filepath.Dir(path), err)
		}
		return fmt.Errorf("cannot open it (%v); if no %s runs on this config, remove it", err, app)
	}
	if !plainFile(f) {
		f.Close()
		return fmt.Errorf("it is not a plain file with one name; if no %s runs on this config, remove it", app)
	}
	if err := lockExclusive(f, path, app); err != nil {
		f.Close()
		return err
	}
	if lifecycleLocks.held == nil {
		lifecycleLocks.held = map[string]*os.File{}
	}
	lifecycleLocks.held[path] = f
	if err := f.Truncate(0); err != nil {
		return fmt.Errorf("held, but its contents not written: %w", err)
	}
	if _, err := f.WriteAt([]byte(lockContents(os.Getpid(), app)), 0); err != nil {
		return fmt.Errorf("held, but its contents not written: %w", err)
	}
	return nil
}

// plainFile says whether f is a regular file with no other name (one
// link): not a device or a fifo, nor a hard link to a file elsewhere.
func plainFile(f *os.File) bool {
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		return false
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && st.Nlink == 1
}

// lockExclusive takes an exclusive flock(2) on f, the lifecycle lock at
// path, for app. While another process holds it, it tries again every
// lifecycleLockPoll, up to lifecycleLockWait, and then gives up, naming
// the holder.
func lockExclusive(f *os.File, path, app string) error {
	wait := lifecycleLockWait()
	deadline := time.Now().Add(wait)
	logged := false
	for {
		err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		switch {
		case err == nil:
			return nil
		case !errors.Is(err, syscall.EWOULDBLOCK):
			return fmt.Errorf("cannot lock it: %v", err)
		}
		holder := "another process"
		if st, pid, other := probeLifecycleLock(path); st == lockHeld && other != "" {
			holder = procName(other, pid)
		}
		if !time.Now().Before(deadline) {
			return fmt.Errorf("%s still holds it after %s: another %s runs on this config", holder, seconds(wait), app)
		}
		if !logged {
			lgApi.Info("lifecycle lock: held by another process; waiting for it to exit",
				"lock", path, "holder", holder, "wait", wait)
			logged = true
		}
		time.Sleep(lifecycleLockPoll)
	}
}

// probeLifecycleLock is what the lifecycle lock at path says: free, held
// (with the pid and app name its holder wrote), or unknown when there is no
// such file or it cannot be locked for a look. The look is a shared lock,
// tried without blocking and let go at once.
func probeLifecycleLock(path string) (st lockState, pid int, app string) {
	f, err := os.Open(path)
	if err != nil {
		return lockUnknown, 0, ""
	}
	defer f.Close()
	switch err := syscall.Flock(int(f.Fd()), syscall.LOCK_SH|syscall.LOCK_NB); {
	case err == nil:
		return lockFree, 0, ""
	case !errors.Is(err, syscall.EWOULDBLOCK):
		return lockUnknown, 0, ""
	}
	buf := make([]byte, 128)
	n, _ := f.ReadAt(buf, 0)
	pid, app = parseLockContents(string(buf[:n]))
	return lockHeld, pid, app
}
