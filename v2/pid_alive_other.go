//go:build !unix

/*
 * Copyright (c) Johan Stenstam, johani@johani.org
 */
package tdns

// pidObservable: no way to tell here whether a process is there, so stop
// does not wait for the pid in the stop reply, and its exit is not known
// (restart waits its fixed time). A variable for the tests.
var pidObservable = false

// pidAlive: no way to tell on this platform (pidObservable).
func pidAlive(int) bool { return false }
