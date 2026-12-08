//go:build !unix || aix || (solaris && !illumos)

/*
 * Copyright (c) Johan Stenstam, johani@johani.org
 */
package tdns

// holdLifecycleLock: no flock(2) on this platform, so no lock is held.
func holdLifecycleLock(sock, app string) error { return nil }

// probeLifecycleLock: nothing can be told on this platform.
func probeLifecycleLock(path string) (lockState, int, string) { return lockUnknown, 0, "" }
