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
// No socket (socket: none), no lock; nor for a socket directory that
// cannot be used, where no socket is served either (APIdispatcher reports
// that). A CLI takes none.
func (conf *Config) takeLifecycleLock() error {
	sock := conf.ApiServer.Socket
	if sock == "" || Globals.App.Type == AppTypeCli {
		return nil
	}
	if err := prepareApiSocketDir(sock); err != nil {
		return nil
	}
	if err := holdLifecycleLock(sock, Globals.App.Name); err != nil {
		return fmt.Errorf("lifecycle lock %s: %w", ApiSocketLockPath(sock), err)
	}
	return nil
}

// lockState is what a lifecycle lock says about its daemon.
type lockState int

const (
	// lockUnknown: no lock file (an older daemon, or none has run here
	// with one), or one that cannot be looked at: nothing can be told.
	lockUnknown lockState = iota
	// lockFree: no process holds it; the daemon that took it has exited.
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
