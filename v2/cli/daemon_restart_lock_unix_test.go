//go:build unix

/*
 * Copyright (c) Johan Stenstam, johani@johani.org
 */
package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	tdns "github.com/johanix/tdns/v2"
)

// holdDaemonLock holds the lifecycle lock at path as a daemon does, with
// pid and app in it, until the returned release (also run at cleanup).
// This test process holds it; the lifecycle commands run in a child.
func holdDaemonLock(t *testing.T, path string, pid int, app string) (release func()) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	fmt.Fprintf(f, "%d %s\n", pid, app)
	var once sync.Once
	release = func() { once.Do(func() { f.Close() }) }
	t.Cleanup(release)
	return release
}

// A restart that gave up on a daemon still shutting down, run again: the
// daemon has closed its socket but has not exited (it holds its lifecycle
// lock). Neither restart nor start may start a second daemon then; stop
// waits for it too. Once it has exited, stop says it is not running.
func TestRestartAgainWhileTheOldDaemonWindsDown(t *testing.T) {
	dir := shortSockDir(t)
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	// The binary would leave a mark if it were ever run.
	mark := filepath.Join(dir, "started")
	bin := filepath.Join(dir, "bin", "tdns-auth")
	executable(t, bin, 0o755)
	if err := os.WriteFile(bin, []byte("#!/bin/sh\ntouch "+mark+"\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(dir, "d.sock")
	proc, _ := sleeperProc(t)
	pid := strconv.Itoa(proc.Process.Pid)
	release := holdDaemonLock(t, tdns.ApiSocketLockPath(sock), proc.Process.Pid, "tdns-auth")
	d := &stoppableDaemon{pid: proc.Process.Pid, closeOnStop: true}
	d.serve(t, sock)
	env := []string{"TDNS_LIFECYCLE_SOCK=" + sock, "TDNS_LIFECYCLE_COMMAND=" + bin,
		"TDNS_LIFECYCLE_STOPWAIT=500", "TDNS_LIFECYCLE_OLDWAIT=100"}

	out, rc := runLifecycle(t, "restart", env...)
	if rc != 1 || !strings.Contains(out, "tdns-auth (pid "+pid+") is still shutting down after 0.5 s\n") {
		t.Fatalf("first restart: exit %d, output:\n%s\nwant exit 1, still shutting down", rc, out)
	}
	deadline := time.Now().Add(2 * time.Second)
	for _, err := os.Lstat(sock); err == nil && time.Now().Before(deadline); _, err = os.Lstat(sock) {
		time.Sleep(10 * time.Millisecond)
	}
	if _, err := os.Lstat(sock); err == nil {
		t.Fatal("the fake daemon's socket is still there")
	}

	holder := "The daemon does not answer, but has not exited yet:\ntdns-auth (pid " + pid + ") holds its lock\n"
	for _, tc := range []struct{ args, want string }{
		{"restart", "tdns-auth (pid " + pid + ") is still shutting down after 0.5 s\nNot starting another tdns-auth while pid " + pid + " runs.\n"},
		{"start", "Not starting another. Try again once it has exited.\n"},
		{"stop", "tdns-auth (pid " + pid + ") is still shutting down after 0.5 s\n"},
	} {
		t.Run(tc.args, func(t *testing.T) {
			out, rc := runLifecycle(t, tc.args, env...)
			if rc != 1 || !strings.Contains(out, holder) || !strings.Contains(out, tc.want) {
				t.Errorf("exit %d, output:\n%s\nwant exit 1, %q and %q", rc, out, holder, tc.want)
			}
			if strings.Contains(out, "Starting new daemon") {
				t.Errorf("output:\n%s\nwant no start", out)
			}
			if _, err := os.Stat(mark); err == nil {
				t.Fatal("a second daemon was started while the old one ran")
			}
			checkWidth(t, out)
		})
	}

	release() // the old daemon has exited
	out, rc = runLifecycle(t, "stop", env...)
	if rc != 0 || !strings.Contains(out, "Daemon is not running.\n") {
		t.Errorf("stop once it has exited: exit %d, output:\n%s\nwant exit 0, not running", rc, out)
	}
}
