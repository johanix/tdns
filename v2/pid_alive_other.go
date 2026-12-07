//go:build !unix

/*
 * Copyright (c) Johan Stenstam, johani@johani.org
 */
package tdns

// pidAlive: no way to tell on this platform, so stop does not wait.
func pidAlive(int) bool { return false }
