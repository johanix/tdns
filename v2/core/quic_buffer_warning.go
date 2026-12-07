/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package core

import (
	"os"
	"runtime"
)

// quicBufferWarningEnv is quic-go's switch for its UDP buffer warning.
const quicBufferWarningEnv = "QUIC_GO_DISABLE_RECEIVE_BUFFER_WARNING"

// quicCanInspectBuffers lists the platforms where quic-go reads a socket's
// buffer size back after raising it (sys_conn_oob.go and sys_conn_windows.go
// in quic-go). Everywhere else, NetBSD and OpenBSD among them, the read is a
// stub that returns 0, so quic-go reports "failed to increase receive buffer
// size (wanted: 7168 kiB, got 0 kiB)" on every QUIC socket, whatever the
// buffer really is. The line goes to stderr, once per process: in dog that is
// every DoQ query.
//
// The keys are runtime.GOOS values, not build tags: android matches the linux
// build tag and ios the darwin one, so quic-go builds its real check there too.
var quicCanInspectBuffers = map[string]bool{
	"darwin":  true,
	"ios":     true,
	"linux":   true,
	"android": true,
	"freebsd": true,
	"windows": true,
}

// quietQuicBufferWarning turns the warning off where quic-go cannot check the
// buffer and so cannot know whether it is too small. Where it can check, the
// warning is real (the kernel limit is too low) and stays. An operator who has
// set the variable either way keeps their setting.
func quietQuicBufferWarning(goos string, lookup func(string) (string, bool), set func(string, string) error) {
	if quicCanInspectBuffers[goos] {
		return
	}
	if _, isSet := lookup(quicBufferWarningEnv); isSet {
		return
	}
	_ = set(quicBufferWarningEnv, "true")
}

func init() {
	quietQuicBufferWarning(runtime.GOOS, os.LookupEnv, os.Setenv)
}
