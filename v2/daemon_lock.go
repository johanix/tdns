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
// socket is sock. The daemon takes an flock(2) on it before it serves the
// socket and holds it until its process ends, however it ends: the kernel
// lets go then. The socket says no such thing: the daemon closes it as soon
// as it has acknowledged a stop, and then winds down for up to
// stopDrainLimit. The file holds the daemon's pid and name. It is left in
// place when the daemon is gone; removing it would race the next daemon.
func ApiSocketLockPath(sock string) string { return sock + ".lock" }

// lockState is what a lifecycle lock says about its daemon.
type lockState int

const (
	// lockUnknown: no lock file (an older daemon, or none has run here
	// with one), or one that cannot be looked at: nothing can be told.
	lockUnknown lockState = iota
	// lockFree: no process holds it; the daemon that took it has exited.
	lockFree
	// lockHeld: a process holds it: the daemon, starting or shutting down.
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
