//go:build unix && !aix && (!solaris || illumos)

/*
 * Copyright (c) Johan Stenstam, johani@johani.org
 */
package cli

import (
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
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
		{"restart", "tdns-auth (pid " + pid + ") has still not exited after 0.5 s\nNot starting another tdns-auth while pid " + pid + " runs.\n"},
		{"start", "Not starting another: it is starting or stopping.\nTry again in a few seconds.\n"},
		{"stop", "tdns-auth (pid " + pid + ") has still not exited after 0.5 s\n"},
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

// TestLifecycleTCPChild is the child of the lifecycle tests for the entry
// config add writes for a running daemon with a TCP address: an https
// baseurl, pins and config-file:. Its daemon's socket is gone, so the
// entry's client is over TCP (no Socket). The parent passes the address,
// the daemon config, the client pair and the command.
func TestLifecycleTCPChild(t *testing.T) {
	args := os.Getenv("TDNS_LIFECYCLE_TCP_CHILD")
	if args == "" {
		t.Skip("run by the lifecycle tests, in a child process")
	}
	tdns.StopWait, tdns.StopPoll = 500*time.Millisecond, 20*time.Millisecond
	restartOldDaemonWait = 100 * time.Millisecond
	cc := CliClientConf{Cert: os.Getenv("TDNS_LIFECYCLE_CERT"), Key: os.Getenv("TDNS_LIFECYCLE_KEY")}
	e := ApiDetails{Name: "auth", Role: "auth", BaseURL: os.Getenv("TDNS_LIFECYCLE_URL"),
		Pins: []string{pinOf("daemon")}, ConfigFile: os.Getenv("TDNS_LIFECYCLE_CFG"),
		Command: os.Getenv("TDNS_LIFECYCLE_COMMAND")}
	apiConfig = &CliConf{ApiServers: []ApiDetails{e}}
	c, _, err := newApiClientFor(e, cc)
	if err != nil {
		t.Fatal(err)
	}
	if c.Socket != "" {
		t.Fatalf("the entry's client is the socket %s; want TCP", c.Socket)
	}
	tdns.Globals.ApiClients = map[string]*tdns.ApiClient{"auth": c}
	cmd := NewDaemonCmd("auth")
	cmd.SetArgs(strings.Fields(args))
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
}

// The same over TCP, with the entry config add writes (https baseurl, pins,
// config-file:): the old daemon has closed its socket and its TCP
// listener, so nothing answers, but it holds its lifecycle lock. Its
// daemon config says where the socket, and so the lock, is. restart and
// start refuse, and never run the binary; stop waits. Once the lock is
// free, stop says it is not running.
func TestRestartAgainOverTCPWhileTheOldDaemonWindsDown(t *testing.T) {
	dir := shortSockDir(t)
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	mark := filepath.Join(dir, "started")
	bin := filepath.Join(dir, "bin", "tdns-auth")
	executable(t, bin, 0o755)
	if err := os.WriteFile(bin, []byte("#!/bin/sh\ntouch "+mark+"\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(dir, "d.sock")
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close() // the old daemon closed its TCP listener on the stop
	cfg := filepath.Join(dir, "tdns-auth.yaml")
	writeFile(t, cfg, "apiserver:\n   addresses: [ "+addr+" ]\n   socket: "+sock+"\n")
	proc, _ := sleeperProc(t)
	pid := strconv.Itoa(proc.Process.Pid)
	release := holdDaemonLock(t, tdns.ApiSocketLockPath(sock), proc.Process.Pid, "tdns-auth")
	cc := testClientPair(t)
	run := func(args string) (string, int) {
		t.Helper()
		cmd := exec.Command(os.Args[0], "-test.run=^TestLifecycleTCPChild$")
		cmd.Env = append(os.Environ(), "TDNS_LIFECYCLE_TCP_CHILD="+args,
			"TDNS_LIFECYCLE_CERT="+cc.Cert, "TDNS_LIFECYCLE_KEY="+cc.Key,
			"TDNS_LIFECYCLE_URL=https://"+addr+"/api/v1", "TDNS_LIFECYCLE_CFG="+cfg,
			"TDNS_LIFECYCLE_COMMAND="+bin)
		out, err := cmd.CombinedOutput()
		var ee *exec.ExitError
		switch {
		case err == nil:
			return string(out), 0
		case errors.As(err, &ee):
			return string(out), ee.ExitCode()
		}
		t.Fatalf("%s: %v", args, err)
		return "", 0
	}

	holder := "The daemon does not answer, but has not exited yet:\ntdns-auth (pid " + pid + ") holds its lock\n   " + tdns.ApiSocketLockPath(sock) + "\n"
	for _, tc := range []struct{ args, want string }{
		{"restart", "tdns-auth (pid " + pid + ") has still not exited after 0.5 s\nNot starting another tdns-auth while pid " + pid + " runs.\n"},
		{"start", "Not starting another: it is starting or stopping.\nTry again in a few seconds.\n"},
		{"stop", "tdns-auth (pid " + pid + ") has still not exited after 0.5 s\n"},
	} {
		t.Run(tc.args, func(t *testing.T) {
			out, rc := run(tc.args)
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
	out, rc := run("stop")
	if rc != 0 || !strings.Contains(out, "Daemon is not running.\n") {
		t.Errorf("stop once it has exited: exit %d, output:\n%s\nwant exit 0, not running", rc, out)
	}
}
