//go:build unix && !aix && (!solaris || illumos)

/*
 * Copyright (c) Johan Stenstam, johani@johani.org
 */
package tdns

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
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

// lockDir is a socket directory of mode perm (shortTempDir makes it 0700),
// for the tests of where the lifecycle lock is taken.
func lockDir(t *testing.T, perm os.FileMode) string {
	t.Helper()
	dir := shortTempDir(t)
	if err := os.Chmod(dir, perm); err != nil {
		t.Fatal(err)
	}
	return dir
}

// A socket directory the socket may not be served from (0755: not 0700)
// that only its owner can write still holds the lifecycle lock. The daemon
// runs there without its socket (APIdispatcher says so), and a stale lock
// a CLI can read must not tell it the daemon has exited.
func TestStaleLockIn0755DirIsNotFree(t *testing.T) {
	saved, savedType := Globals.App.Name, Globals.App.Type
	t.Cleanup(func() { Globals.App.Name, Globals.App.Type = saved, savedType })
	Globals.App.Name, Globals.App.Type = "tdns-auth", AppTypeAuth

	sock := filepath.Join(lockDir(t, 0o755), "admin.sock")
	if err := prepareApiSocketDir(sock); err == nil {
		t.Fatal("a 0755 socket directory passes the socket's check")
	}
	lock := ApiSocketLockPath(sock)
	if err := os.WriteFile(lock, []byte(lockContents(4242, "tdns-auth")), 0o644); err != nil {
		t.Fatal(err)
	}
	if st, _, _ := probeLifecycleLock(lock); st != lockFree {
		t.Fatalf("the stale lock: state %d; want free, as the CLI reads it", st)
	}

	conf := &Config{}
	conf.ApiServer.Socket = sock
	if err := conf.takeLifecycleLock(); err != nil {
		t.Fatalf("takeLifecycleLock: %v", err)
	}
	if st, pid, app := probeLifecycleLock(lock); st != lockHeld || pid != os.Getpid() || app != "tdns-auth" {
		t.Fatalf("lock while the daemon runs: state %d, pid %d, app %q; want held by %d, tdns-auth",
			st, pid, app, os.Getpid())
	}

	// What stop then finds: no socket, and a lock still held.
	withStopWait(t, 100*time.Millisecond, 20*time.Millisecond)
	api := NewClientWithOptions("auth", "unix://"+sock, ClientOptions{})
	var still DaemonStillRunning
	if gone, err := api.StopDaemonWait(); gone || !errors.As(err, &still) || still.Pid != os.Getpid() {
		t.Errorf("StopDaemonWait = %v, %v; want DaemonStillRunning for pid %d", gone, err, os.Getpid())
	}
}

// In a 0755 socket directory too, a stale lock the daemon cannot open
// keeps it from starting: it would run without the lock.
func TestUnopenableStaleLockIn0755DirRefusesToStart(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root opens a file whatever its mode")
	}
	saved, savedType := Globals.App.Name, Globals.App.Type
	t.Cleanup(func() { Globals.App.Name, Globals.App.Type = saved, savedType })
	Globals.App.Name, Globals.App.Type = "tdns-auth", AppTypeAuth

	sock := filepath.Join(lockDir(t, 0o755), "admin.sock")
	lock := ApiSocketLockPath(sock)
	if err := os.WriteFile(lock, []byte(lockContents(4242, "tdns-auth")), 0o400); err != nil {
		t.Fatal(err)
	}
	conf := &Config{}
	conf.ApiServer.Socket = sock
	err := conf.takeLifecycleLock()
	want := "lifecycle lock " + lock + ": cannot open it (permission denied); if no tdns-auth runs on this config, remove it"
	if err == nil || err.Error() != want {
		t.Errorf("takeLifecycleLock: %v\nwant %q", err, want)
	}
}

// A socket directory that group or others can write, or one that is not a
// real directory, gets no lifecycle lock: the daemon starts without one,
// and says so in its log, at WARN.
func TestNoLifecycleLockInAnUnsafeDir(t *testing.T) {
	saved, savedType, savedLg := Globals.App.Name, Globals.App.Type, lgApi
	t.Cleanup(func() { Globals.App.Name, Globals.App.Type, lgApi = saved, savedType, savedLg })
	Globals.App.Name, Globals.App.Type = "tdns-auth", AppTypeAuth

	link := filepath.Join(shortTempDir(t), "run")
	if err := os.Symlink(shortTempDir(t), link); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, dir, reason string
	}{
		{"group-writable", lockDir(t, 0o775), "is writable by group or others (mode 0775)"},
		{"others-writable", lockDir(t, 0o757), "is writable by group or others (mode 0757)"},
		{"a symlink", link, "is not a directory (a symlink is refused too)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			lgApi = slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
			sock := filepath.Join(tc.dir, "admin.sock")
			conf := &Config{}
			conf.ApiServer.Socket = sock
			if err := conf.takeLifecycleLock(); err != nil {
				t.Fatalf("takeLifecycleLock: %v; want no lock and no error", err)
			}
			if _, err := os.Lstat(ApiSocketLockPath(sock)); err == nil {
				t.Error("a lifecycle lock was made there")
			}
			logs := buf.String()
			if strings.Count(logs, "level=WARN") != 1 || !strings.Contains(logs, "no lifecycle lock") ||
				!strings.Contains(logs, tc.reason) {
				t.Errorf("log:\n%s\nwant one WARN: no lifecycle lock, %q", logs, tc.reason)
			}
		})
	}
}

// unsafeLockDirs are socket directories where no daemon takes the
// lifecycle lock (TestNoLifecycleLockInAnUnsafeDir): one that group can
// write, one that others can write, and a symlink to a 0700 one.
func unsafeLockDirs(t *testing.T) []struct{ name, dir string } {
	t.Helper()
	link := filepath.Join(shortTempDir(t), "run")
	if err := os.Symlink(shortTempDir(t), link); err != nil {
		t.Fatal(err)
	}
	return []struct{ name, dir string }{
		{"group-writable", lockDir(t, 0o775)},
		{"others-writable", lockDir(t, 0o757)},
		{"a symlink", link},
	}
}

// Where no daemon takes the lifecycle lock, a free one says nothing: a
// stale or planted file there would tell stop that a daemon running
// without its lock (and without its socket) had exited, and restart would
// start another at once. Not known: not gone, so restart waits as for an
// older daemon. A held one there is still held, and waited for; one whose
// holder lets go is not known to have exited either.
func TestFreeLockInAnUnsafeDirSaysNothing(t *testing.T) {
	for _, tc := range unsafeLockDirs(t) {
		t.Run(tc.name, func(t *testing.T) {
			sock := filepath.Join(tc.dir, "admin.sock") // never served: no answer
			lock := ApiSocketLockPath(sock)
			if err := os.WriteFile(lock, []byte(lockContents(4242, "tdns-auth")), 0o644); err != nil {
				t.Fatal(err)
			}
			if st, _, _ := probeLifecycleLock(lock); st != lockFree {
				t.Fatalf("the stale lock: state %d; want free, as flock(2) says", st)
			}
			api := NewClientWithOptions("auth", "unix://"+sock, ClientOptions{})
			if st, _, _ := api.lifecycleLock(); st != lockUnknown {
				t.Errorf("lifecycleLock: state %d; want unknown (%d)", st, lockUnknown)
			}
			if gone, err := api.StopDaemonWait(); gone || err != nil {
				t.Errorf("stale: StopDaemonWait = %v, %v; want not gone (not known), nil", gone, err)
			}

			withStopWait(t, 100*time.Millisecond, 20*time.Millisecond)
			release := holdLock(t, lock, lockContents(4242, "tdns-auth"))
			var still DaemonStillRunning
			if gone, err := api.StopDaemonWait(); gone || !errors.As(err, &still) || still.Pid != 4242 {
				t.Errorf("held: StopDaemonWait = %v, %v; want DaemonStillRunning for pid 4242", gone, err)
			}

			withStopWait(t, 3*time.Second, 20*time.Millisecond)
			go func() { time.Sleep(200 * time.Millisecond); release() }()
			if gone, err := api.StopDaemonWait(); gone || err != nil {
				t.Errorf("held, then let go: StopDaemonWait = %v, %v; want not gone (not known), nil", gone, err)
			}
		})
	}
}

// A free lock next to a socket path that is too long for one
// (CheckApiSocketPath) says nothing either, even in a 0700 directory: a
// client can still dial a path a few bytes longer, but no daemon serves
// or locks it, so a lock file there is stale or planted.
func TestFreeLockOnAnUnservedSocketPathSaysNothing(t *testing.T) {
	dir := lockDir(t, 0o700)
	pad := maxApiSocketPathLen + 1 - len(dir+"/.sock")
	if pad < 1 {
		t.Fatalf("%s is too long for this test", dir)
	}
	sock := filepath.Join(dir, strings.Repeat("a", pad)+".sock")
	if CheckApiSocketPath(sock) == nil {
		t.Fatalf("%s (%d bytes): want a path CheckApiSocketPath refuses", sock, len(sock))
	}
	if err := os.WriteFile(ApiSocketLockPath(sock), []byte(lockContents(4242, "tdns-auth")), 0o644); err != nil {
		t.Fatal(err)
	}
	api := NewClientWithOptions("auth", "unix://"+sock, ClientOptions{})
	if st, _, _ := api.lifecycleLock(); st != lockUnknown {
		t.Errorf("lifecycleLock: state %d; want unknown (%d)", st, lockUnknown)
	}
	if gone, err := api.StopDaemonWait(); gone || err != nil {
		t.Errorf("StopDaemonWait = %v, %v; want not gone (not known), nil", gone, err)
	}
}

// The same free lock in a 0700 or 0755 socket directory, where every
// daemon takes the lock or does not start, says that the daemon exited.
func TestFreeLockInASafeDirMeansExited(t *testing.T) {
	for _, perm := range []os.FileMode{0o700, 0o755} {
		sock := filepath.Join(lockDir(t, perm), "admin.sock")
		if err := os.WriteFile(ApiSocketLockPath(sock), []byte(lockContents(4242, "tdns-auth")), 0o644); err != nil {
			t.Fatal(err)
		}
		api := NewClientWithOptions("auth", "unix://"+sock, ClientOptions{})
		if gone, err := api.StopDaemonWait(); !gone || err != nil {
			t.Errorf("%04o: StopDaemonWait = %v, %v; want gone, nil", perm, gone, err)
		}
	}
}

// A socket directory that holds the lifecycle lock but where the daemon
// cannot make the file (0555 here; a 0755 one another user owns, say)
// keeps it from starting, and the error says that it could not be made
// there, not that a file there should be removed.
func TestCannotCreateLockRefusesToStart(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root makes a file whatever the directory's mode")
	}
	saved, savedType := Globals.App.Name, Globals.App.Type
	t.Cleanup(func() { Globals.App.Name, Globals.App.Type = saved, savedType })
	Globals.App.Name, Globals.App.Type = "tdns-auth", AppTypeAuth

	dir := lockDir(t, 0o555)
	t.Cleanup(func() { os.Chmod(dir, 0o700) })
	sock := filepath.Join(dir, "admin.sock")
	if lock, why := lifecycleLockDir(sock); !lock {
		t.Fatalf("lifecycleLockDir: no lock (%s); want one in a 0555 directory", why)
	}
	conf := &Config{}
	conf.ApiServer.Socket = sock
	err := conf.takeLifecycleLock()
	want := "lifecycle lock " + ApiSocketLockPath(sock) + ": cannot create it in " + dir + " (permission denied)"
	if err == nil || err.Error() != want {
		t.Errorf("takeLifecycleLock: %v\nwant %q", err, want)
	}
}

// The daemon writes its lifecycle lock, so it does not take one that is a
// symlink or a hard link: that would get it to write the file it names.
func TestLifecycleLockRefusesALinkedFile(t *testing.T) {
	withLockWait(t, 100*time.Millisecond)
	for _, tc := range []struct {
		name string
		link func(target, lock string) error
	}{
		{"a symlink", os.Symlink},
		{"a hard link", os.Link},
	} {
		t.Run(tc.name, func(t *testing.T) {
			target := filepath.Join(shortTempDir(t), "precious")
			const contents = "not a lock\n"
			if err := os.WriteFile(target, []byte(contents), 0o600); err != nil {
				t.Fatal(err)
			}
			sock := filepath.Join(shortTempDir(t), "admin.sock")
			if err := tc.link(target, ApiSocketLockPath(sock)); err != nil {
				t.Fatal(err)
			}
			err := holdLifecycleLock(sock, "tdns-auth")
			if err == nil || !strings.HasSuffix(err.Error(), "; if no tdns-auth runs on this config, remove it") {
				t.Errorf("holdLifecycleLock: %v; want it refused", err)
			}
			if b, _ := os.ReadFile(target); string(b) != contents {
				t.Errorf("the file the link names now holds %q", b)
			}
		})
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
		// Left behind, as a daemon that has exited leaves it; written
		// here, so that this subtest runs alone too.
		if err := os.WriteFile(lock, []byte(lockContents(4242, "tdns-auth")), 0o644); err != nil {
			t.Fatal(err)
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
		if want := "It still holds its lock after 0.4 s, and does not answer."; err.Error() != want {
			t.Errorf("error = %q, want %q", err, want)
		}
	})

	t.Run("held, no contents", func(t *testing.T) {
		withStopWait(t, 100*time.Millisecond, 20*time.Millisecond)
		holdLock(t, ApiSocketLockPath(sock+"2"), "")
		api2 := NewClientWithOptions("auth", "unix://"+sock+"2", ClientOptions{})
		_, err := api2.StopDaemonWait()
		var still DaemonStillRunning
		if !errors.As(err, &still) || still.App != "the daemon" || still.Pid != 0 ||
			err.Error() != "It still holds its lock after 0.1 s, and does not answer." {
			t.Errorf("err = %v (%+v); want that the daemon still holds its lock", err, still)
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
