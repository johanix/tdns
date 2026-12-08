//go:build unix && !aix && (!solaris || illumos)

/*
 * Copyright (c) Johan Stenstam, johani@johani.org
 */
package tdns

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// holdLock holds the lifecycle lock at path, with contents, as a daemon
// does, until the returned release (also run at cleanup). The probe opens
// the file anew, and flock(2) locks of two opens conflict, in one process
// too.
func holdLock(t *testing.T, path, contents string) (release func()) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(contents); err != nil {
		t.Fatal(err)
	}
	var once sync.Once
	release = func() { once.Do(func() { f.Close() }) }
	t.Cleanup(release)
	return release
}

// The daemon takes its lifecycle lock when it serves the admin socket, with
// its pid and name in it, and holds it when the socket is gone.
func TestServedSocketHoldsTheLifecycleLock(t *testing.T) {
	saved := Globals.App.Name
	t.Cleanup(func() { Globals.App.Name = saved })
	Globals.App.Name = "tdns-auth"

	conf := &Config{}
	rtr, err := conf.SetupSimpleAPIRouter(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(shortTempDir(t), "admin.sock")
	done := make(chan struct{})
	if err := serveApiSocket(sock, rtr, done, nil); err != nil {
		t.Fatal(err)
	}
	lock := ApiSocketLockPath(sock)
	if st, pid, app := probeLifecycleLock(lock); st != lockHeld || pid != os.Getpid() || app != "tdns-auth" {
		t.Fatalf("lock while serving: state %d, pid %d, app %q; want held by %d, tdns-auth", st, pid, app, os.Getpid())
	}
	if fi, err := os.Stat(lock); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("lock file: %v, mode %v", err, fi.Mode().Perm())
	}

	close(done) // the stop: the socket goes away
	deadline := time.Now().Add(2 * time.Second)
	for _, err := os.Lstat(sock); err == nil && time.Now().Before(deadline); _, err = os.Lstat(sock) {
		time.Sleep(10 * time.Millisecond)
	}
	if _, err := os.Lstat(sock); err == nil {
		t.Fatal("the socket is still there after the stop")
	}
	if st, _, _ := probeLifecycleLock(lock); st != lockHeld {
		t.Errorf("lock after the socket is gone: state %d; want still held until the process ends", st)
	}
	// Serving the path again in this process (a test does) keeps the lock.
	if err := holdLifecycleLock(sock, "tdns-auth"); err != nil {
		t.Errorf("taking a lock this process holds: %v", err)
	}
}

// withLockWait shortens how long holdLifecycleLock waits for a lock
// another process holds, for one test.
func withLockWait(t *testing.T, wait time.Duration) {
	t.Helper()
	savedWait, savedPoll := lifecycleLockWait, lifecycleLockPoll
	t.Cleanup(func() { lifecycleLockWait, lifecycleLockPoll = savedWait, savedPoll })
	lifecycleLockWait = func() time.Duration { return wait }
	lifecycleLockPoll = 20 * time.Millisecond
}

// The wait for a lock another process holds outlasts a daemon's drain.
func TestLifecycleLockWaitOutlastsTheDrain(t *testing.T) {
	if w := lifecycleLockWait(); w <= stopDrainLimit {
		t.Errorf("lifecycleLockWait = %v; want more than stopDrainLimit (%v)", w, stopDrainLimit)
	}
}

// Another process's lock is not taken: it is waited for, and when it is
// still held after the wait, the error names its holder.
func TestHoldLifecycleLockHeldElsewhere(t *testing.T) {
	withLockWait(t, 300*time.Millisecond)
	sock := filepath.Join(shortTempDir(t), "admin.sock")
	holdLock(t, ApiSocketLockPath(sock), lockContents(4242, "tdns-auth"))
	start := time.Now()
	err := holdLifecycleLock(sock, "tdns-auth")
	want := "tdns-auth (pid 4242) still holds it after 0.3 s: another tdns-auth runs on this config"
	if err == nil || err.Error() != want {
		t.Errorf("err = %v; want %q", err, want)
	}
	if took := time.Since(start); took < 300*time.Millisecond {
		t.Errorf("gave up after %v, before the wait", took)
	}
}

// A lock held by another process is waited for: a daemon on the same
// socket still winding down, which lets go when it exits, or a CLI that
// looks at it (a shared lock, for a moment) just as the daemon starts.
// Either way the daemon then holds it, with its own pid in it.
func TestHoldLifecycleLockWaitsForTheHolder(t *testing.T) {
	withLockWait(t, 3*time.Second)
	for _, tc := range []struct {
		name string
		how  int
	}{
		{"a daemon winding down", syscall.LOCK_EX},
		{"a CLI looking", syscall.LOCK_SH},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sock := filepath.Join(shortTempDir(t), "admin.sock")
			lock := ApiSocketLockPath(sock)
			f, err := os.OpenFile(lock, os.O_RDWR|os.O_CREATE, 0o600)
			if err != nil {
				t.Fatal(err)
			}
			if err := syscall.Flock(int(f.Fd()), tc.how|syscall.LOCK_NB); err != nil {
				t.Fatal(err)
			}
			f.WriteString(lockContents(4242, "tdns-auth"))
			const exitAfter = 300 * time.Millisecond
			go func() { time.Sleep(exitAfter); f.Close() }()
			start := time.Now()
			if err := holdLifecycleLock(sock, "tdns-auth"); err != nil {
				t.Fatalf("holdLifecycleLock: %v; want it taken once the other let go", err)
			}
			if took := time.Since(start); took < exitAfter {
				t.Errorf("taken after %v, while the other still held it (%v)", took, exitAfter)
			}
			if st, pid, app := probeLifecycleLock(lock); st != lockHeld || pid != os.Getpid() || app != "tdns-auth" {
				t.Errorf("lock: state %d, pid %d, app %q; want held by %d, tdns-auth", st, pid, app, os.Getpid())
			}
		})
	}
}

// A stale lock file the daemon cannot open (left by a run as another user)
// is not a lock it holds. Such a daemon does not start, and does not serve
// its socket: once that socket was gone the CLI would read the stale lock
// as free, and take the daemon for exited while it still ran. A daemon
// that never started has exited, so the CLI reading it so is right.
func TestUnwritableStaleLockRefusesToStart(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root opens a file whatever its mode")
	}
	saved, savedType := Globals.App.Name, Globals.App.Type
	t.Cleanup(func() { Globals.App.Name, Globals.App.Type = saved, savedType })
	Globals.App.Name, Globals.App.Type = "tdns-auth", AppTypeAuth
	withLockWait(t, 100*time.Millisecond)

	sock := filepath.Join(shortTempDir(t), "admin.sock")
	lock := ApiSocketLockPath(sock)
	if err := os.WriteFile(lock, []byte(lockContents(4242, "tdns-auth")), 0o400); err != nil {
		t.Fatal(err)
	}
	if st, _, _ := probeLifecycleLock(lock); st != lockFree {
		t.Fatalf("the stale lock: state %d; want free, as the CLI reads it", st)
	}

	conf := &Config{}
	conf.ApiServer.Socket = sock
	err := conf.takeLifecycleLock()
	want := "lifecycle lock " + lock + ": cannot open it (permission denied); if no tdns-auth runs on this config, remove it"
	if err == nil || err.Error() != want {
		t.Errorf("takeLifecycleLock: %v\nwant %q", err, want)
	}

	rtr, rerr := conf.SetupSimpleAPIRouter(context.Background())
	if rerr != nil {
		t.Fatal(rerr)
	}
	done := make(chan struct{})
	defer close(done)
	if err := serveApiSocket(sock, rtr, done, nil); err == nil || !strings.Contains(err.Error(), "not served without its lifecycle lock") {
		t.Errorf("serveApiSocket: %v; want it not served without the lock", err)
	}
	if _, err := os.Lstat(sock); err == nil {
		t.Error("the socket is served without the lifecycle lock")
	}
}

// MainInit takes the lifecycle lock as soon as the config says where the
// socket is: the socket's directory is made for it (0700) when missing, and
// the lock is held with the daemon's pid and name. No socket, no lock; a
// CLI takes none.
func TestTakeLifecycleLock(t *testing.T) {
	saved, savedType := Globals.App.Name, Globals.App.Type
	t.Cleanup(func() { Globals.App.Name, Globals.App.Type = saved, savedType })
	Globals.App.Name, Globals.App.Type = "tdns-imr", AppTypeImr

	dir := filepath.Join(shortTempDir(t), "run")
	conf := &Config{}
	conf.ApiServer.Socket = filepath.Join(dir, "imr.sock")
	if err := conf.takeLifecycleLock(); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(dir); err != nil || fi.Mode().Perm() != 0o700 {
		t.Errorf("socket directory: %v, mode %v; want made, 0700", err, fi.Mode().Perm())
	}
	lock := ApiSocketLockPath(conf.ApiServer.Socket)
	if st, pid, app := probeLifecycleLock(lock); st != lockHeld || pid != os.Getpid() || app != "tdns-imr" {
		t.Errorf("lock: state %d, pid %d, app %q; want held by %d, tdns-imr", st, pid, app, os.Getpid())
	}
	if _, err := os.Lstat(conf.ApiServer.Socket); err == nil {
		t.Error("a socket is there before the API serves it")
	}

	if err := (&Config{}).takeLifecycleLock(); err != nil {
		t.Errorf("no socket: %v; want no lock and no error", err)
	}
	Globals.App.Type = AppTypeCli
	cli := &Config{}
	cli.ApiServer.Socket = filepath.Join(shortTempDir(t), "cli.sock")
	if err := cli.takeLifecycleLock(); err != nil {
		t.Errorf("CLI: %v", err)
	}
	if _, err := os.Stat(ApiSocketLockPath(cli.ApiServer.Socket)); err == nil {
		t.Error("a CLI took a lifecycle lock")
	}
}

// A daemon that does not answer has not shown that it has exited. Its
// lifecycle lock says: held, it is still there and is waited for; free, it
// has exited. No lock, or a client over TCP: not known, not gone.
func TestStopDaemonNotAnswering(t *testing.T) {
	dir := shortTempDir(t)
	sock := filepath.Join(dir, "admin.sock") // never served: no answer
	lock := ApiSocketLockPath(sock)
	api := NewClientWithOptions("auth", "unix://"+sock, ClientOptions{})

	t.Run("no lock", func(t *testing.T) {
		if gone, err := api.StopDaemonWait(); gone || err != nil {
			t.Errorf("StopDaemonWait = %v, %v; want not gone (not known), nil", gone, err)
		}
	})

	t.Run("held, then free", func(t *testing.T) {
		withStopWait(t, 3*time.Second, 20*time.Millisecond)
		release := holdLock(t, lock, lockContents(4242, "tdns-auth"))
		const exitAfter = 300 * time.Millisecond
		go func() { time.Sleep(exitAfter); release() }()
		start := time.Now()
		gone, err := api.StopDaemonWait()
		took := time.Since(start)
		if !gone || err != nil {
			t.Fatalf("StopDaemonWait = %v, %v; want gone, nil", gone, err)
		}
		if took < exitAfter || took > 2*time.Second {
			t.Errorf("returned after %v; want once the lock was free (%v)", took, exitAfter)
		}
	})

	t.Run("free", func(t *testing.T) {
		if _, err := os.Stat(lock); err != nil {
			t.Fatal(err) // left by the subtest before, as a daemon leaves it
		}
		if gone, err := api.StopDaemonWait(); !gone || err != nil {
			t.Errorf("StopDaemonWait = %v, %v; want gone, nil", gone, err)
		}
	})

	t.Run("held throughout", func(t *testing.T) {
		withStopWait(t, 400*time.Millisecond, 20*time.Millisecond)
		holdLock(t, lock, lockContents(4242, "tdns-auth"))
		start := time.Now()
		gone, err := api.StopDaemonWait()
		var still DaemonStillRunning
		if gone || !errors.As(err, &still) || still.Pid != 4242 || still.App != "tdns-auth" {
			t.Fatalf("StopDaemonWait = %v, %v; want DaemonStillRunning for tdns-auth, pid 4242", gone, err)
		}
		if took := time.Since(start); took < StopWait {
			t.Errorf("gave up after %v, before the wait (%v)", took, StopWait)
		}
		if want := "tdns-auth (pid " + strconv.Itoa(4242) + ") has still not exited after 0.4 s"; err.Error() != want {
			t.Errorf("error = %q, want %q", err, want)
		}
	})

	t.Run("held, no contents", func(t *testing.T) {
		withStopWait(t, 100*time.Millisecond, 20*time.Millisecond)
		holdLock(t, ApiSocketLockPath(sock+"2"), "")
		api2 := NewClientWithOptions("auth", "unix://"+sock+"2", ClientOptions{})
		_, err := api2.StopDaemonWait()
		if err == nil || err.Error() != "the daemon has still not exited after 0.1 s" {
			t.Errorf("err = %v; want that the daemon has still not exited", err)
		}
	})

	// A client over TCP to this host's daemon (the entry config add
	// writes): the daemon has closed its TCP listeners too, and the lock
	// next to the socket DaemonSocket names is what tells.
	t.Run("over TCP, this host's daemon", func(t *testing.T) {
		withStopWait(t, 100*time.Millisecond, 20*time.Millisecond)
		srv := httptest.NewServer(http.NotFoundHandler())
		url := srv.URL
		srv.Close() // the TCP listener is gone: connection refused
		tcp := &ApiClient{BaseUrl: url, Client: &http.Client{}, DaemonSocket: sock + "3"}
		release := holdLock(t, ApiSocketLockPath(sock+"3"), lockContents(4242, "tdns-auth"))
		var still DaemonStillRunning
		if gone, err := tcp.StopDaemonWait(); gone || !errors.As(err, &still) || still.Pid != 4242 {
			t.Errorf("held: StopDaemonWait = %v, %v; want DaemonStillRunning for pid 4242", gone, err)
		}
		release()
		if gone, err := tcp.StopDaemonWait(); !gone || err != nil {
			t.Errorf("free: StopDaemonWait = %v, %v; want gone, nil", gone, err)
		}
	})
}

func TestLockContentsRoundTrip(t *testing.T) {
	if pid, app := parseLockContents(lockContents(17, "tdns-imr")); pid != 17 || app != "tdns-imr" {
		t.Errorf("parsed %d, %q", pid, app)
	}
	if pid, app := parseLockContents("garbage"); pid != 0 || app != "" {
		t.Errorf("garbage parsed as %d, %q", pid, app)
	}
}
