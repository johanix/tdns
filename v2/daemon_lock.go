/*
 * Copyright (c) Johan Stenstam, johani@johani.org
 *
 * The daemon's lifecycle lock: how daemon stop, start and restart tell a
 * daemon that has exited from one that is still shutting down, once its
 * admin socket is gone.
 */
package tdns

import (
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// ApiSocketLockPath is the lifecycle lock of the daemon whose local admin
// socket is sock. The daemon takes an flock(2) on it as soon as it has read
// its config (takeLifecycleLock), long before it serves the socket, and
// holds it until its process ends, however it ends: the kernel lets go
// then. The socket says no such thing: the daemon closes it as soon as it
// has acknowledged a stop, and then winds down for up to stopDrainLimit. A
// daemon that cannot take the lock does not start. The file holds the
// daemon's pid and name. It is left in place when the daemon is gone;
// removing it would race the next daemon.
func ApiSocketLockPath(sock string) string { return sock + ".lock" }

// lifecycleLockWait is how long a daemon waits for a lifecycle lock that
// another process holds before it gives up: a daemon on the same socket
// that is still winding down lets go of it when it exits, within
// stopDrainLimit, and a CLI that looks at it lets go at once. A variable
// for the tests.
var lifecycleLockWait = func() time.Duration { return stopDrainLimit + 5*time.Second }

// lifecycleLockPoll is how often a daemon tries a lifecycle lock that
// another process holds.
var lifecycleLockPoll = 100 * time.Millisecond

// takeLifecycleLock takes the daemon's lifecycle lock (ApiSocketLockPath of
// its admin socket), in MainInit, as soon as the config says where that
// socket is, before any engine starts. From then until the process ends,
// daemon stop, start and restart see a daemon there: starting, running or
// winding down. The error is why it could not be taken, and the daemon
// does not start then: one that ran without the lock would look exited to
// them once its socket was gone, and a second daemon could be started
// beside it. One held by another process is waited for (holdLifecycleLock).
// No socket (socket: none), no lock. Where the lock may be taken when the
// socket cannot be served there, and where not, is lifecycleLockDir's
// call; a place it refuses is said in the log, at WARN, once (MainInit
// runs once). A CLI takes none.
func (conf *Config) takeLifecycleLock() error {
	sock := conf.ApiServer.Socket
	if sock == "" || Globals.App.Type == AppTypeCli {
		return nil
	}
	lock, why := lifecycleLockDir(sock)
	if !lock {
		if why != "" {
			lgApi.Warn("no lifecycle lock: daemon stop, start and restart cannot tell when this daemon has exited",
				"lock", ApiSocketLockPath(sock), "reason", why)
		}
		return nil
	}
	if err := holdLifecycleLock(sock, Globals.App.Name); err != nil {
		return fmt.Errorf("lifecycle lock %s: %w", ApiSocketLockPath(sock), err)
	}
	return nil
}

// lifecycleLockDir says whether a daemon takes the lifecycle lock of its
// admin socket sock: when sock's directory is fit for the socket
// (prepareApiSocketDir, which makes it, 0700, when it is missing), and
// also when it is not, as long as it is a real directory that group and
// others cannot write (a 0755 one, say). The socket is not served there
// (APIdispatcher says so, and the daemon runs on), but a CLI that finds
// no socket reads the lock, and a stale one would tell it that this
// daemon had exited. why is, when it takes none, the reason for the log:
// a directory that is not a real one (a symlink is refused, as for the
// socket), or one that group or others can write, where any of them
// could plant or hold the file. It is "" where no CLI looks for a lock: a
// path no client takes for a socket (CheckApiSocketPath), or a directory
// that is not there.
func lifecycleLockDir(sock string) (lock bool, why string) {
	if prepareApiSocketDir(sock) == nil {
		return true, ""
	}
	if CheckApiSocketPath(sock) != nil {
		return false, ""
	}
	why, err := unsafeLockDir(filepath.Dir(sock))
	switch {
	case os.IsNotExist(err):
		return false, ""
	case err != nil:
		return false, err.Error()
	}
	return why == "", why
}

// unsafeLockDir is why dir, the directory of an admin socket, is no place
// for its lifecycle lock: it is not a real directory (a symlink is
// refused, as for the socket), or group or others can write it, and any
// of them could plant or hold the file. "" when it is fit. err is from
// the look at dir, which is not made when it is missing.
func unsafeLockDir(dir string) (why string, err error) {
	fi, err := os.Lstat(dir)
	switch {
	case err != nil:
		return "", err
	case !fi.IsDir():
		return fmt.Sprintf("%s is not a directory (a symlink is refused too)", dir), nil
	case fi.Mode().Perm()&0o022 != 0:
		return fmt.Sprintf("%s is writable by group or others (mode %04o)", dir, fi.Mode().Perm()), nil
	}
	return "", nil
}

// freeLockMeansExited says whether a free lifecycle lock of the admin
// socket sock shows that its daemon has exited. Only where every daemon on
// sock takes the lock or does not start, which is where lifecycleLockDir
// has it take one, told here without making the directory as
// prepareApiSocketDir does. Elsewhere (a directory that is not a real one
// or that group or others can write, or a path no daemon takes for a
// socket) no daemon takes it: a lock file there is stale or planted, and
// a free one says nothing.
func freeLockMeansExited(sock string) bool {
	if CheckApiSocketPath(sock) != nil {
		return false
	}
	why, err := unsafeLockDir(filepath.Dir(sock))
	return err == nil && why == ""
}

// lockState is what a lifecycle lock says about its daemon.
type lockState int

const (
	// lockUnknown: no lock file (an older daemon, or none has run here
	// with one), or one that cannot be looked at: nothing can be told.
	lockUnknown lockState = iota
	// lockFree: no process holds it; the daemon that took it has exited.
	// The CLI trusts that only where a daemon takes the lock
	// (freeLockMeansExited); elsewhere it reads as lockUnknown.
	lockFree
	// lockHeld: a process holds it: the daemon, starting, running or
	// shutting down.
	lockHeld
)

// lockContents is what a daemon writes in its lifecycle lock.
func lockContents(pid int, app string) string {
	return fmt.Sprintf("%d %s\n", pid, app)
}

// parseLockContents is the pid and app name in a lifecycle lock's
// contents s; 0 and "" for what is not there.
func parseLockContents(s string) (pid int, app string) {
	fmt.Sscanf(s, "%d %s", &pid, &app)
	return pid, app
}

// waitForLockFree looks every poll whether the lifecycle lock at path is
// still held, until no process holds it or wait has passed. It says whether
// it is free. A lock that cannot be looked at any more is not free.
func waitForLockFree(path string, wait, poll time.Duration) bool {
	deadline := time.Now().Add(wait)
	for {
		if st, _, _ := probeLifecycleLock(path); st == lockFree {
			return true
		}
		if !time.Now().Before(deadline) {
			return false
		}
		time.Sleep(poll)
	}
}
