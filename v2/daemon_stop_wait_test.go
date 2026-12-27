/*
 * Copyright (c) Johan Stenstam, johani@johani.org
 */
package tdns

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/gorilla/mux"
)

// stoppingDaemon is a daemon that acknowledges stop with pid in its reply
// (0: none, as an older daemon).
func stoppingDaemon(t *testing.T, pid int) *ApiClient {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(CommandResponse{AppName: "tdns-auth", Status: "stopping", Pid: pid})
	}))
	t.Cleanup(srv.Close)
	return &ApiClient{BaseUrl: srv.URL, Client: srv.Client()}
}

// sleeper is a process that runs until the test ends it: the daemon that
// is winding down. Waited for, so that it does not linger as a zombie,
// which signal 0 still finds.
func sleeper(t *testing.T) (*exec.Cmd, <-chan struct{}) {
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

func withStopWait(t *testing.T, wait, poll time.Duration) {
	t.Helper()
	savedWait, savedPoll := StopWait, StopPoll
	t.Cleanup(func() { StopWait, StopPoll = savedWait, savedPoll })
	StopWait, StopPoll = wait, poll
}

// A daemon that sends its pid is waited for: StopDaemon returns once that
// process has exited, not at once.
func TestStopDaemonWaitsForThePid(t *testing.T) {
	withStopWait(t, 3*time.Second, 20*time.Millisecond)
	proc, done := sleeper(t)
	api := stoppingDaemon(t, proc.Process.Pid)

	const exitAfter = 300 * time.Millisecond
	go func() { time.Sleep(exitAfter); proc.Process.Kill() }()
	start := time.Now()
	gone, err := api.StopDaemonWait()
	took := time.Since(start)
	if err != nil || !gone {
		t.Fatalf("StopDaemonWait = %v, %v; want gone, nil", gone, err)
	}
	// gone means the pid was not there when StopDaemonWait returned: check
	// that at once, before anything below waits. Waiting on done would accept
	// a return that came before the kill, as long as the kill follows within
	// the wait.
	if pidObservable && pidAlive(proc.Process.Pid) {
		t.Error("StopDaemonWait returned while the process was still there")
	}
	if took < exitAfter || took > 2*time.Second {
		t.Errorf("StopDaemonWait returned after %v; want after the process exited (%v), well before %v", took, exitAfter, StopWait)
	}
	// The process is reaped in a goroutine: Wait has returned, so the pid is
	// gone, before that goroutine closes done. Wait for the close instead of
	// looking at once.
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Error("the reaping goroutine did not close done after the process exited")
	}
}

// A daemon still there after StopWait: DaemonStillRunning, which says so,
// and StopDaemon (daemon stop) fails.
func TestStopDaemonGivesUpAfterTheWait(t *testing.T) {
	withStopWait(t, 400*time.Millisecond, 20*time.Millisecond)
	proc, _ := sleeper(t)
	api := stoppingDaemon(t, proc.Process.Pid)

	start := time.Now()
	gone, err := api.StopDaemonWait()
	var still DaemonStillRunning
	if gone || !errors.As(err, &still) || still.Pid != proc.Process.Pid {
		t.Fatalf("StopDaemonWait = %v, %v; want DaemonStillRunning for pid %d", gone, err, proc.Process.Pid)
	}
	if took := time.Since(start); took < StopWait {
		t.Errorf("gave up after %v, before the wait (%v)", took, StopWait)
	}
	want := "tdns-auth (pid " + strconv.Itoa(proc.Process.Pid) + ") is still shutting down after 0.4 s"
	if err.Error() != want {
		t.Errorf("error = %q, want %q", err, want)
	}
	if err := api.StopDaemon(); err == nil {
		t.Error("StopDaemon returned nil for a daemon still running")
	}
	if got := (DaemonStillRunning{App: "tdns-auth", Pid: 7, After: 3 * time.Second}).Error(); got != "tdns-auth (pid 7) is still shutting down after 3 s" {
		t.Errorf("the 3 s message = %q", got)
	}
}

// A daemon that sends no pid (an older one) is not waited for, and is not
// known to be gone; restart then waits as before. So with one that does
// not answer, over TCP or through a socket that is not there: a daemon
// closes both as soon as it has acknowledged a stop, and then winds down.
func TestStopDaemonWithoutAPid(t *testing.T) {
	withStopWait(t, 3*time.Second, 20*time.Millisecond)
	start := time.Now()
	gone, err := stoppingDaemon(t, 0).StopDaemonWait()
	if err != nil || gone {
		t.Errorf("no pid: StopDaemonWait = %v, %v; want not gone, nil", gone, err)
	}
	if took := time.Since(start); took > time.Second {
		t.Errorf("no pid: waited %v", took)
	}

	srv := httptest.NewServer(http.NotFoundHandler())
	url := srv.URL
	srv.Close()
	if gone, err := (&ApiClient{BaseUrl: url, Client: &http.Client{}}).StopDaemonWait(); err != nil || gone {
		t.Errorf("no answer over TCP: StopDaemonWait = %v, %v; want not gone (not known), nil", gone, err)
	}

	dir, err := os.MkdirTemp("/tmp", "tdnssock") // short: a socket path has a limit
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	sc := NewClientWithOptions("auth", "unix://"+filepath.Join(dir, "d.sock"), ClientOptions{})
	if gone, err := sc.StopDaemonWait(); err != nil || gone {
		t.Errorf("no socket: StopDaemonWait = %v, %v; want not gone (not known), nil", gone, err)
	}
}

// Where no process can be looked at (pidObservable false: not unix), the
// pid in the stop reply says nothing about the exit: not known to be gone,
// so restart waits as before, and nothing says that the daemon has exited.
func TestStopDaemonPidNotObservable(t *testing.T) {
	withStopWait(t, 3*time.Second, 20*time.Millisecond)
	saved := pidObservable
	t.Cleanup(func() { pidObservable = saved })
	pidObservable = false

	proc, done := sleeper(t)
	proc.Process.Kill()
	<-done // the pid is gone, as pidAlive on such a platform says of any
	gone, err := stoppingDaemon(t, proc.Process.Pid).StopDaemonWait()
	if err != nil || gone {
		t.Errorf("StopDaemonWait = %v, %v; want not gone (not known), nil", gone, err)
	}
}

// The daemon puts its pid in its reply to stop, and only there.
func TestStopReplyCarriesThePid(t *testing.T) {
	conf := &Config{}
	conf.Internal.APIStopCh = make(chan struct{})
	h := APIcommand(conf, mux.NewRouter())

	post := func(command string) CommandResponse {
		body, _ := json.Marshal(CommandPost{Command: command})
		rec := httptest.NewRecorder()
		h(rec, httptest.NewRequest(http.MethodPost, "/api/v1/command", bytes.NewReader(body)))
		var cr CommandResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &cr); err != nil {
			t.Fatalf("%s: %v", command, err)
		}
		return cr
	}
	if cr := post("status"); cr.Pid != 0 {
		t.Errorf("status reply has pid %d", cr.Pid)
	}
	if cr := post("stop"); cr.Status != "stopping" || cr.Pid != os.Getpid() {
		t.Errorf("stop reply: status %q, pid %d; want stopping, %d", cr.Status, cr.Pid, os.Getpid())
	}
	select {
	case <-conf.Internal.APIStopCh:
	case <-time.After(2 * time.Second):
		t.Error("stop did not close the stop channel")
	}
}
