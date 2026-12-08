/*
 * Copyright (c) Johan Stenstam, johani@johani.org
 */
package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	tdns "github.com/johanix/tdns/v2"
)

// The lifecycle tests run "daemon start", "stop" and "restart" in a child
// process (this test binary, running TestLifecycleChild), since the
// commands exit. The daemon is a fake one on a unix socket in a temporary
// directory, which records what it is sent. No daemon binary is ever run:
// where a start must run one, a shell script stands in and leaves a mark.

const lifecycleChildEnv = "TDNS_LIFECYCLE_CHILD"

// TestLifecycleChild is the child: it runs "daemon <args>" for the entry
// auth, whose client is the fake daemon's socket and whose command: is
// TDNS_LIFECYCLE_COMMAND.
func TestLifecycleChild(t *testing.T) {
	args := os.Getenv(lifecycleChildEnv)
	if args == "" {
		t.Skip("run by the lifecycle tests, in a child process")
	}
	if ms, err := strconv.Atoi(os.Getenv("TDNS_LIFECYCLE_STOPWAIT")); err == nil {
		tdns.StopWait, tdns.StopPoll = time.Duration(ms)*time.Millisecond, 20*time.Millisecond
	}
	if ms, err := strconv.Atoi(os.Getenv("TDNS_LIFECYCLE_OLDWAIT")); err == nil {
		restartOldDaemonWait = time.Duration(ms) * time.Millisecond
	}
	sock := os.Getenv("TDNS_LIFECYCLE_SOCK")
	apiConfig = &CliConf{ApiServers: []ApiDetails{{Name: "auth", Role: "auth", BaseURL: "unix://" + sock,
		Command: os.Getenv("TDNS_LIFECYCLE_COMMAND"), ConfigFile: filepath.Join(filepath.Dir(sock), "tdns-auth.yaml")}}}
	tdns.Globals.ApiClients = map[string]*tdns.ApiClient{
		"auth": tdns.NewClientWithOptions("auth", "unix://"+sock, tdns.ClientOptions{})}
	c := NewDaemonCmd("auth")
	c.SetArgs(strings.Fields(args))
	if err := c.Execute(); err != nil {
		t.Fatal(err)
	}
}

// stoppableDaemon answers status with ok and stop with stopping, and the pid it
// is given (0: none, as an older daemon). With closeOnStop it then closes its
// socket, as a daemon does while it goes on winding down.
type stoppableDaemon struct {
	pid         int
	onStop      func()
	closeOnStop bool

	mu   sync.Mutex
	cmds []string
	at   []time.Time
}

func (d *stoppableDaemon) serve(t *testing.T, sock string) {
	t.Helper()
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{}
	srv.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var cp tdns.CommandPost
		json.NewDecoder(r.Body).Decode(&cp)
		d.mu.Lock()
		d.cmds, d.at = append(d.cmds, cp.Command), append(d.at, time.Now())
		d.mu.Unlock()
		resp := tdns.CommandResponse{AppName: "tdns-auth", Status: "ok"}
		if cp.Command == "stop" {
			resp.Status, resp.Pid = "stopping", d.pid
			if d.onStop != nil {
				go d.onStop()
			}
			if d.closeOnStop {
				go func() { time.Sleep(50 * time.Millisecond); srv.Close() }()
			}
		}
		json.NewEncoder(w).Encode(resp)
	})
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
}

func (d *stoppableDaemon) sent() ([]string, []time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]string(nil), d.cmds...), append([]time.Time(nil), d.at...)
}

// runLifecycle runs "daemon <args>" in a child process, with env added.
// It returns the output and the exit status.
func runLifecycle(t *testing.T, args string, env ...string) (string, int) {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestLifecycleChild$")
	cmd.Env = append(append(os.Environ(), lifecycleChildEnv+"="+args), env...)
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

// executable writes an executable file at path (never run).
func executable(t *testing.T, path string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("#!/bin/sh\nexit 1\n"), mode); err != nil {
		t.Fatal(err)
	}
}

// checkWidth fails on an output line wider than 72 columns, but for the
// test framework's own and an indented path.
func checkWidth(t *testing.T, out string) {
	t.Helper()
	for _, l := range strings.Split(out, "\n") {
		if len(l) > 72 && !strings.HasPrefix(l, "   /") && !strings.HasPrefix(l, "---") {
			t.Errorf("line wider than 72 columns (%d):\n%s", len(l), l)
		}
	}
}

// A restart that could not start the daemon again refuses before it sends
// stop: no command (as config add writes the entry), a binary that does not
// exist or is not executable, and with --update a new binary that is not
// there. The running daemon is left alone.
func TestRestartRefusesBeforeTheStop(t *testing.T) {
	dir := shortSockDir(t)
	good := filepath.Join(dir, "bin", "tdns-auth")
	executable(t, good, 0o755)
	plain := filepath.Join(dir, "plain", "tdns-auth")
	executable(t, plain, 0o644)
	emptyTmp := filepath.Join(dir, "tmp")
	os.MkdirAll(emptyTmp, 0o755)

	for _, tc := range []struct {
		name, args, command, want string
		env                       []string
	}{
		{"no command", "restart", "", "it has no\ncommand: and there is no common.command", nil},
		{"missing binary", "restart", filepath.Join(dir, "nosuch", "tdns-auth"), "(from its command:) does not exist.", nil},
		{"not executable", "restart", plain, "(from its command:) is not an executable file.", nil},
		{"directory", "restart", filepath.Join(dir, "bin"), "is not an executable file.", nil},
		{"update, no new binary", "restart --update", good, "--update: the new binary\n   " + filepath.Join(emptyTmp, "tdns-auth") + "\ndoes not exist.", []string{"TMPDIR=" + emptyTmp}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sock := filepath.Join(dir, "d.sock")
			os.Remove(sock)
			d := &stoppableDaemon{}
			d.serve(t, sock)
			out, rc := runLifecycle(t, tc.args, append(tc.env, "TDNS_LIFECYCLE_SOCK="+sock, "TDNS_LIFECYCLE_COMMAND="+tc.command)...)
			if cmds, _ := d.sent(); len(cmds) != 0 {
				t.Errorf("the daemon was sent %v; want nothing (refused before the stop)", cmds)
			}
			if rc != 1 || !strings.Contains(out, tc.want) || !strings.Contains(out, "Nothing was stopped.") {
				t.Errorf("exit %d, output:\n%s\nwant exit 1 and %q", rc, out, tc.want)
			}
			if tc.name != "update, no new binary" && !strings.Contains(out, "Fix: set command: <path to the binary> in the entry, or set\ncommon.command.") {
				t.Errorf("output:\n%s\nwant the fix", out)
			}
			checkWidth(t, out)
		})
	}
}

// start refuses an entry that cannot start its daemon before it says it
// starts one.
func TestStartRefusesUpFront(t *testing.T) {
	dir := shortSockDir(t)
	plain := filepath.Join(dir, "plain", "tdns-auth")
	executable(t, plain, 0o644)
	sock := filepath.Join(dir, "d.sock") // no daemon there: start would start it

	for _, tc := range []struct{ name, command, want string }{
		{"no command", "", "it has no\ncommand: and there is no common.command"},
		{"missing binary", filepath.Join(dir, "nosuch", "tdns-auth"), "does not exist."},
		{"not executable", plain, "is not an executable file."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, rc := runLifecycle(t, "start", "TDNS_LIFECYCLE_SOCK="+sock, "TDNS_LIFECYCLE_COMMAND="+tc.command)
			if rc != 1 || !strings.Contains(out, tc.want) || strings.Contains(out, "Starting new daemon") {
				t.Errorf("exit %d, output:\n%s\nwant exit 1 and %q, before \"Starting new daemon\"", rc, out, tc.want)
			}
			checkWidth(t, out)
		})
	}
}

// A running daemon is left alone by start, as its help says, whatever its
// entry says about the binary: that is checked only for a start that will
// start a process.
func TestStartLeavesARunningDaemonAlone(t *testing.T) {
	dir := shortSockDir(t)
	for _, tc := range []struct{ name, command string }{
		{"no command", ""},
		{"missing binary", filepath.Join(dir, "nosuch", "tdns-auth")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sock := filepath.Join(dir, "d.sock")
			os.Remove(sock)
			d := &stoppableDaemon{}
			d.serve(t, sock)
			out, rc := runLifecycle(t, "start", "TDNS_LIFECYCLE_SOCK="+sock, "TDNS_LIFECYCLE_COMMAND="+tc.command)
			if rc != 0 || !strings.Contains(out, "Daemon is already running. No change needed.") ||
				strings.Contains(out, "cannot start") || strings.Contains(out, "Starting new daemon") {
				t.Errorf("exit %d, output:\n%s\nwant exit 0 and that the daemon is already running", rc, out)
			}
			cmds, _ := d.sent()
			for _, c := range cmds {
				if c != "status" {
					t.Errorf("the daemon was sent %v; want status only", cmds)
					break
				}
			}
		})
	}
}

// start checks the binary only when nothing runs there. A daemon that is
// there but cannot be asked (it closes the connection at once, say) is not
// one a binary would fix: StartDaemon says so, not the binary check.
func TestStartChecksTheBinaryOnlyWhenNothingRuns(t *testing.T) {
	sock := filepath.Join(shortSockDir(t), "d.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	out, rc := runLifecycle(t, "start", "TDNS_LIFECYCLE_SOCK="+sock, "TDNS_LIFECYCLE_COMMAND=")
	if rc != 1 || !strings.Contains(out, "there is some other problem") || strings.Contains(out, "cannot start its daemon") {
		t.Errorf("exit %d, output:\n%s\nwant exit 1, \"some other problem\", no binary error", rc, out)
	}
}

// sleeperProc is a process standing in for the daemon that winds down; it
// runs until the test ends it, and is waited for (a zombie would still
// answer signal 0).
func sleeperProc(t *testing.T) (*exec.Cmd, <-chan struct{}) {
	t.Helper()
	cmd := exec.Command("sleep", "30")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { cmd.Wait(); close(done) }()
	t.Cleanup(func() { cmd.Process.Kill(); <-done })
	return cmd, done
}

// restart waits for the pid in the stop reply to exit, and only then
// starts: not after a fixed 4 s.
func TestRestartWaitsForThePid(t *testing.T) {
	dir := shortSockDir(t)
	good := filepath.Join(dir, "bin", "tdns-auth")
	executable(t, good, 0o755)
	sock := filepath.Join(dir, "d.sock")
	proc, done := sleeperProc(t)
	var mu sync.Mutex
	var killedAt time.Time
	d := &stoppableDaemon{pid: proc.Process.Pid, onStop: func() {
		time.Sleep(400 * time.Millisecond)
		mu.Lock()
		killedAt = time.Now()
		mu.Unlock()
		proc.Process.Kill()
		<-done
	}}
	d.serve(t, sock)

	out, rc := runLifecycle(t, "restart", "TDNS_LIFECYCLE_SOCK="+sock, "TDNS_LIFECYCLE_COMMAND="+good, "TDNS_LIFECYCLE_STOPWAIT=3000")
	cmds, at := d.sent()
	if rc != 0 || len(cmds) != 2 || cmds[0] != "stop" || cmds[1] != "status" {
		t.Fatalf("exit %d, the daemon was sent %v; output:\n%s\nwant exit 0, stop and then status", rc, cmds, out)
	}
	mu.Lock()
	defer mu.Unlock()
	if !at[1].After(killedAt) {
		t.Errorf("start asked for status %v before the old daemon exited", killedAt.Sub(at[1]))
	}
	if gap := at[1].Sub(at[0]); gap > 2500*time.Millisecond {
		t.Errorf("start came %v after the stop; want right after the pid exited (400 ms)", gap)
	}
	if want := "tdns-auth (pid " + strconv.Itoa(proc.Process.Pid) + ") has exited."; !strings.Contains(out, want) {
		t.Errorf("output:\n%s\nwant %q", out, want)
	}
}

// A daemon still shutting down after the wait: restart does not start a
// second one, and fails; so does stop.
func TestRestartNeverStartsASecondDaemon(t *testing.T) {
	dir := shortSockDir(t)
	good := filepath.Join(dir, "bin", "tdns-auth")
	executable(t, good, 0o755)
	proc, _ := sleeperProc(t)
	pid := strconv.Itoa(proc.Process.Pid)

	for _, args := range []string{"restart", "stop"} {
		t.Run(args, func(t *testing.T) {
			sock := filepath.Join(dir, "d.sock")
			os.Remove(sock)
			d := &stoppableDaemon{pid: proc.Process.Pid}
			d.serve(t, sock)
			out, rc := runLifecycle(t, args, "TDNS_LIFECYCLE_SOCK="+sock, "TDNS_LIFECYCLE_COMMAND="+good, "TDNS_LIFECYCLE_STOPWAIT=500")
			if cmds, _ := d.sent(); len(cmds) != 1 || cmds[0] != "stop" {
				t.Errorf("the daemon was sent %v; want only stop", cmds)
			}
			if rc != 1 || !strings.Contains(out, "tdns-auth (pid "+pid+") is still shutting down after 0.5 s\n") {
				t.Errorf("exit %d, output:\n%s\nwant exit 1 and that the daemon is still shutting down", rc, out)
			}
			if args == "restart" && !strings.Contains(out, "Not starting another tdns-auth while pid "+pid+" runs.") {
				t.Errorf("output:\n%s\nwant the refusal to start another", out)
			}
			checkWidth(t, out)
		})
	}
}

// A daemon that sends no pid (an older one): restart waits as before, and
// then starts.
func TestRestartWithoutAPidWaitsAsBefore(t *testing.T) {
	dir := shortSockDir(t)
	good := filepath.Join(dir, "bin", "tdns-auth")
	executable(t, good, 0o755)
	sock := filepath.Join(dir, "d.sock")
	d := &stoppableDaemon{}
	d.serve(t, sock)

	out, rc := runLifecycle(t, "restart", "TDNS_LIFECYCLE_SOCK="+sock, "TDNS_LIFECYCLE_COMMAND="+good, "TDNS_LIFECYCLE_OLDWAIT=600")
	cmds, at := d.sent()
	if rc != 0 || len(cmds) != 2 || cmds[0] != "stop" || cmds[1] != "status" {
		t.Fatalf("exit %d, the daemon was sent %v; output:\n%s\nwant exit 0, stop and then status", rc, cmds, out)
	}
	if gap := at[1].Sub(at[0]); gap < 600*time.Millisecond {
		t.Errorf("start came %v after the stop; want the old wait (600 ms)", gap)
	}
}

// A restart that gave up on a daemon still winding down, run again: the old
// daemon closed its socket on the first stop, so the second finds none. That
// does not show that it has exited. restart says the daemon does not seem to
// run, waits as for an older daemon (restartOldDaemonWait), and only then
// starts the binary; it never says that the daemon has exited.
func TestRestartAgainWhileTheOldDaemonWindsDown(t *testing.T) {
	dir := shortSockDir(t)
	// The binary stands in for the new daemon, and leaves a mark.
	mark := filepath.Join(dir, "started")
	bin := filepath.Join(dir, "bin", "tdns-auth")
	executable(t, bin, 0o755)
	if err := os.WriteFile(bin, []byte("#!/bin/sh\ntouch "+mark+"\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(dir, "d.sock")
	proc, _ := sleeperProc(t)
	d := &stoppableDaemon{pid: proc.Process.Pid, closeOnStop: true}
	d.serve(t, sock)

	out, rc := runLifecycle(t, "restart", "TDNS_LIFECYCLE_SOCK="+sock, "TDNS_LIFECYCLE_COMMAND="+bin, "TDNS_LIFECYCLE_STOPWAIT=300")
	if rc != 1 || !strings.Contains(out, "is still shutting down after 0.3 s") {
		t.Fatalf("first restart: exit %d, output:\n%s\nwant exit 1, still shutting down", rc, out)
	}
	if _, err := os.Stat(mark); err == nil {
		t.Fatalf("the first restart ran the binary; output:\n%s", out)
	}
	for i := 0; i < 100; i++ {
		if _, err := os.Stat(sock); err != nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if _, err := os.Stat(sock); err == nil {
		t.Fatal("the old daemon's socket is still there")
	}

	const oldWait = 800 * time.Millisecond
	cmd := exec.Command(os.Args[0], "-test.run=^TestLifecycleChild$")
	cmd.Env = append(os.Environ(), lifecycleChildEnv+"=restart", "TDNS_LIFECYCLE_SOCK="+sock,
		"TDNS_LIFECYCLE_COMMAND="+bin, "TDNS_LIFECYCLE_OLDWAIT="+strconv.Itoa(int(oldWait/time.Millisecond)))
	var buf bytes.Buffer
	cmd.Stdout, cmd.Stderr = &buf, &buf
	begin := time.Now()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	t.Cleanup(func() { cmd.Process.Kill() })

	// Once the binary has run, the new daemon's socket answers.
	var started time.Time
	for started.IsZero() {
		select {
		case err := <-done:
			t.Fatalf("second restart ended (%v) before it ran the binary; output:\n%s", err, buf.String())
		case <-time.After(10 * time.Millisecond):
			if _, err := os.Stat(mark); err == nil {
				started = time.Now()
			}
		}
	}
	(&stoppableDaemon{}).serve(t, sock)
	var err error
	select {
	case err = <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("second restart did not end")
	}

	out = buf.String()
	if err != nil || !strings.Contains(out, "Daemon seems to not be running.\n") || strings.Contains(out, "has exited") {
		t.Errorf("second restart: %v, output:\n%s\nwant exit 0, the exit not known", err, out)
	}
	if gap := started.Sub(begin); gap < oldWait {
		t.Errorf("the binary ran %v after the second restart began; want the old wait (%v) first", gap, oldWait)
	}
	// The start's own lines carry paths (the binary, --config).
	stop, _, _ := strings.Cut(out, "Daemon not responding.")
	checkWidth(t, stop)
}

// The refusals name the entry, or that there is none, and say how to fix
// it, in lines of at most 72 columns.
func TestDaemonBinaryProblemWording(t *testing.T) {
	missing := filepath.Join(shortSockDir(t), "tdns-auth")
	ad := &ApiDetails{Name: "auth2"}
	for _, tc := range []struct {
		ad        *ApiDetails
		from, bin string
		want      string
	}{
		{ad, "its command:", "", "entry \"auth2\" cannot start its daemon: it has no\ncommand:"},
		{ad, "common.command", missing, "\n(from common.command) does not exist.\nFix: set command:"},
		{nil, "common.command", "", "cannot start the daemon of \"auth2\": there is no such\nentry and no common.command.\nFix: add the entry"},
		{nil, "common.command", missing, "cannot start the daemon of \"auth2\": the binary\n"},
	} {
		err := daemonBinaryProblem("auth2", tc.ad, tc.from, tc.bin)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%+v: %v\nwant %q", tc, err, tc.want)
			continue
		}
		checkWidth(t, "Error: "+err.Error())
	}
	if err := daemonBinaryProblem("auth2", ad, "its command:", "/bin/sh"); err != nil {
		t.Errorf("an executable binary refused: %v", err)
	}
}
