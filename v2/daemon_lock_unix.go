//go:build unix

/*
 * Copyright (c) Johan Stenstam, johani@johani.org
 */
package tdns

import (
	"errors"
	"fmt"
	"os"
	"sync"
	"syscall"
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
// as it is. A lock that is held but whose contents could not be written is
// kept, and the error says so.
func holdLifecycleLock(sock, app string) error {
	path := ApiSocketLockPath(sock)
	lifecycleLocks.Lock()
	defer lifecycleLocks.Unlock()
	if _, ok := lifecycleLocks.held[path]; ok {
		return nil
	}
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			_, pid, other := probeLifecycleLock(path)
			if other == "" {
				other = "another process"
			}
			return fmt.Errorf("%s holds it", procName(other, pid))
		}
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
