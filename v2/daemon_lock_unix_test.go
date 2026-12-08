//go:build unix

/*
 * Copyright (c) Johan Stenstam, johani@johani.org
 */
package tdns

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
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

// Another process's lock is not taken, and the error names its holder.
func TestHoldLifecycleLockHeldElsewhere(t *testing.T) {
	sock := filepath.Join(shortTempDir(t), "admin.sock")
	holdLock(t, ApiSocketLockPath(sock), lockContents(4242, "tdns-auth"))
	err := holdLifecycleLock(sock, "tdns-auth")
	if err == nil || err.Error() != "tdns-auth (pid 4242) holds it" {
		t.Errorf("err = %v; want that tdns-auth (pid 4242) holds it", err)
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
		if want := "tdns-auth (pid " + strconv.Itoa(4242) + ") is still shutting down after 0.4 s"; err.Error() != want {
			t.Errorf("error = %q, want %q", err, want)
		}
	})

	t.Run("held, no contents", func(t *testing.T) {
		withStopWait(t, 100*time.Millisecond, 20*time.Millisecond)
		holdLock(t, ApiSocketLockPath(sock+"2"), "")
		api2 := NewClientWithOptions("auth", "unix://"+sock+"2", ClientOptions{})
		_, err := api2.StopDaemonWait()
		if err == nil || err.Error() != "the daemon is still shutting down after 0.1 s" {
			t.Errorf("err = %v; want that the daemon is still shutting down", err)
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
