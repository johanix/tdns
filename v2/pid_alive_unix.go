//go:build unix

/*
 * Copyright (c) Johan Stenstam, johani@johani.org
 */
package tdns

import (
	"errors"
	"syscall"
)

// pidObservable says that pidAlive can tell whether a process is there. A
// variable for the tests.
var pidObservable = true

// pidAlive says whether process pid is there. Signal 0 only checks: ESRCH
// is no such process, and EPERM one that is not ours to signal (a daemon
// running as another user), which is there.
func pidAlive(pid int) bool {
	err := syscall.Kill(pid, 0)
	return err == nil || errors.Is(err, syscall.EPERM)
}
