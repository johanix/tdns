/*
 * Copyright (c) Johan Stenstam, johani@johani.org
 */

package tdns

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/viper"
)

// daemonNotRunning says whether err, from a request to the daemon, means that
// nothing is running there: the connection was refused (TCP, or a stale
// socket), or the local admin socket does not exist. A socket that is there
// but not ours to open (EACCES) is not this.
func daemonNotRunning(err error) bool {
	return err != nil && (strings.Contains(strings.ToLower(err.Error()), "connection refused") ||
		errors.Is(err, syscall.ENOENT))
}

// DaemonNotRunning is daemonNotRunning, for the CLI's daemon commands.
func DaemonNotRunning(err error) bool { return daemonNotRunning(err) }

// StopWait is how long daemon stop and restart wait for a daemon that sent
// its pid in the stop reply to exit, and StopPoll how often they look.
// Variables, so that the tests can shorten them.
var (
	StopWait = 3 * time.Second
	StopPoll = 100 * time.Millisecond
)

// DaemonStillRunning is the error of a stop the daemon acknowledged, when
// its process Pid was still there after StopWait; or, with NotAnswering, of
// a stop that could not be sent while the daemon held its lifecycle lock
// throughout StopWait: shutting down, starting, or running without its
// socket (in a 0755 socket directory). Which is not known; its log says.
type DaemonStillRunning struct {
	App          string
	Pid          int
	After        time.Duration
	NotAnswering bool
}

func (e DaemonStillRunning) Error() string {
	if e.NotAnswering {
		// Said after printLockHolder, which names the holder; so not
		// here, which keeps the line short whatever its name and pid.
		return fmt.Sprintf("It still holds its lock after %s, and does not answer.", seconds(e.After))
	}
	return fmt.Sprintf("%s is still shutting down after %s", procName(e.App, e.Pid), seconds(e.After))
}

// procName is "app (pid N)", as the CLI names a daemon process, or app
// alone when its pid is not known (0).
func procName(app string, pid int) string {
	if pid <= 0 {
		return app
	}
	return fmt.Sprintf("%s (pid %d)", app, pid)
}

// seconds is d as the CLI prints a wait: "3 s", "0.5 s".
func seconds(d time.Duration) string {
	if d%time.Second == 0 {
		return fmt.Sprintf("%d s", d/time.Second)
	}
	return fmt.Sprintf("%.1f s", d.Seconds())
}

// StopDaemon asks the daemon to stop. It returns nil when the daemon is
// winding down or was not running (stop is then a no-op), and an error when
// the daemon is running and did not agree to stop, for instance a 403
// because stop needs admin. The outcome is printed here, once; callers only
// decide on the exit status.
//
// A daemon that sends its pid in the reply is waited for: StopDaemon
// returns when that process has exited, or DaemonStillRunning when it is
// still there after StopWait. Stop is admin, which only the daemon's local
// socket gives, so the pid is one on this host. A daemon that sends no pid
// (an older one) is not waited for. One that does not answer but holds its
// lifecycle lock is still shutting down, and is waited for in the same way.
func (api *ApiClient) StopDaemon() error {
	_, err := api.StopDaemonWait()
	return err
}

// StopDaemonWait is StopDaemon, also saying whether the daemon is known to
// be gone: it sent its pid and that process has exited, or it does not
// answer and its lifecycle lock says it has exited (notAnswering). gone is
// false with a nil error when that is not known: a daemon that sent no pid
// is winding down, and one that does not answer may be.
func (api *ApiClient) StopDaemonWait() (gone bool, err error) {
	_, resp, err := api.UpdateDaemon(CommandPost{Command: "stop"}, false)
	if err != nil {
		if daemonNotRunning(err) {
			return api.notAnswering()
		}
		fmt.Printf("Stop failed: %v\n", err)
		return false, err
	}
	// We got a response, so the daemon appears to be running.
	if resp.Status != "stopping" {
		fmt.Printf("Daemon is running, but status is strange. Status: %v. Message: %v\n",
			resp.Status, resp.Msg)
		return false, fmt.Errorf("daemon did not acknowledge stop (status %q)", resp.Status)
	}
	fmt.Printf("Daemon acknowledged stop command and is winding down.\n")
	if resp.Pid <= 0 {
		return false, nil
	}
	app := resp.AppName
	if app == "" {
		app = "the daemon"
	}
	if !waitForExit(resp.Pid, StopWait, StopPoll) {
		e := DaemonStillRunning{App: app, Pid: resp.Pid, After: StopWait}
		fmt.Printf("%v\n", e)
		return false, e
	}
	fmt.Printf("%s (pid %d) has exited.\n", app, resp.Pid)
	return true, nil
}

// notAnswering is StopDaemonWait for a daemon that does not answer. That
// alone does not show that it has exited: a daemon closes its admin socket
// as soon as it has acknowledged a stop, and then winds down for up to
// stopDrainLimit, so a stop or restart run again after one that gave up
// finds no socket while the old daemon is still there. Its lifecycle lock
// says: free, it has exited; held, it is still there, and is waited for as
// a pid in the stop reply is. With no lock to look at (an older daemon, or
// a client over TCP to a daemon not known to be this host's), or one in a
// directory where no daemon takes it (lifecycleLock), it is not known:
// not gone. So with a holder there that lets go: it need not have been
// the daemon.
func (api *ApiClient) notAnswering() (bool, error) {
	st, pid, app := api.lifecycleLock()
	switch st {
	case lockFree:
		fmt.Printf("Daemon is not running.\n")
		return true, nil
	case lockUnknown:
		fmt.Printf("Daemon seems to not be running.\n")
		return false, nil
	}
	lock := api.lifecycleLockPath()
	printLockHolder(app, pid, lock)
	if !waitForLockFree(lock, StopWait, StopPoll) {
		e := DaemonStillRunning{App: app, Pid: pid, After: StopWait, NotAnswering: true}
		fmt.Printf("%v\n", e)
		return false, e
	}
	if !freeLockMeansExited(api.lifecycleSocket()) {
		fmt.Printf("%s has let go of its lock.\n", procName(app, pid))
		return false, nil
	}
	fmt.Printf("%s has exited.\n", procName(app, pid))
	return true, nil
}

// lifecycleSocket is the admin socket whose lifecycle lock tells about
// api's daemon: the socket api reaches it on, or, for a client over TCP,
// the socket DaemonSocket names; "" when there is none.
func (api *ApiClient) lifecycleSocket() string {
	if api.Socket != "" {
		return api.Socket
	}
	return api.DaemonSocket
}

// lifecycleLockPath is the lifecycle lock of api's daemon, next to its
// lifecycleSocket; "" when there is none to look at.
func (api *ApiClient) lifecycleLockPath() string {
	if sock := api.lifecycleSocket(); sock != "" {
		return ApiSocketLockPath(sock)
	}
	return ""
}

// lifecycleLock is what the lifecycle lock of api's daemon says, with the
// pid and name of a holder ("the daemon" when it wrote none). With none to
// look at (lifecycleLockPath): lockUnknown. So with a free one where no
// daemon takes the lock (freeLockMeansExited: a symlinked directory, or
// one that group or others can write): a stale or planted file there must
// not tell that a daemon has exited. A held one is held whatever the
// directory: never two daemons at once.
func (api *ApiClient) lifecycleLock() (lockState, int, string) {
	sock := api.lifecycleSocket()
	if sock == "" {
		return lockUnknown, 0, ""
	}
	st, pid, app := probeLifecycleLock(ApiSocketLockPath(sock))
	if st == lockFree && !freeLockMeansExited(sock) {
		st = lockUnknown
	}
	if app == "" {
		app = "the daemon"
	}
	return st, pid, app
}

// printLockHolder says that the daemon does not answer but app (pid)
// holds its lifecycle lock at lock.
func printLockHolder(app string, pid int, lock string) {
	fmt.Printf("The daemon does not answer, but has not exited yet:\n"+
		"%s holds its lock\n   %s\n", procName(app, pid), lock)
}

// waitForExit looks every poll whether process pid is still there, until it
// is not or wait has passed. It says whether the process has exited.
func waitForExit(pid int, wait, poll time.Duration) bool {
	deadline := time.Now().Add(wait)
	for pidAlive(pid) {
		if !time.Now().Before(deadline) {
			return false
		}
		time.Sleep(poll)
	}
	return true
}

// slurp means that we'll connect to stdout and stderr on the underlying
// daemon to check for possible error messages (if it dies somehow). The
// problem is that connecting to stdout doesn't work well, it kills the
// daemon after a while. So we only want to slurp when explicitly checking
// for errors.
// command is an optional parameter specifying the daemon binary path.
// If empty, it falls back to viper.GetString("common.command") for backward compatibility.
// daemonFlags are additional command-line flags to pass to the daemon (e.g., --config, --debug, -v)
func (api *ApiClient) StartDaemon(maxwait int, slurp bool, command string, daemonFlags []string) {
	if maxwait == 0 {
		maxwait = 5
	}

	if Globals.Debug {
		fmt.Printf("StartDaemon: maxwait: %d, slurp: %t, command: %q, flags: %v\n", maxwait, slurp, command, daemonFlags)
	}

	_, resp, err := api.UpdateDaemon(CommandPost{Command: "status"}, false) // don't die
	if err != nil {
		if daemonNotRunning(err) {
			// No answer is not no daemon: one still shutting down, or
			// starting (from just after it has read its config), holds
			// its lifecycle lock; so does one that runs for good without
			// its socket (a 0755 socket directory). Never two at once.
			// Which it is is not known: the first two answer, or let go,
			// within seconds; the last says why in its log.
			if st, pid, app := api.lifecycleLock(); st == lockHeld {
				printLockHolder(app, pid, api.lifecycleLockPath())
				fmt.Printf("Not starting another while it holds its lock.\n" +
					"If it does not answer in a few seconds, its log says why.\n")
				os.Exit(1)
			}
			fmt.Printf("Daemon not responding. Starting new daemon (timeout: %d seconds)\n", maxwait)

			daemonbinary := command
			if daemonbinary == "" {
				daemonbinary = viper.GetString("common.command")
			}
			daemonname := api.Name
			if daemonname == "" {
				fmt.Printf("Name of server process not set (see api name in apiservers block in tdns-cli.yaml)\n")
				daemonname = "undefined-server"
			}
			if daemonbinary == "" {
				fmt.Printf("Error: no daemon binary to start: give the entry command: <path to the binary> (or set common.command)\n")
				os.Exit(1)
			}
			fi, err := os.Stat(daemonbinary)
			if err != nil {
				fmt.Printf("Daemon binary %q does not exist. Exit.\n", daemonbinary)
				os.Exit(1)
			}

			var stderr, stdout io.Reader
			age := time.Since(fi.ModTime()).Round(time.Second)
			fmt.Printf("Daemon binary %q found (%v old)\n", daemonbinary, age)

			// Build command with flags
			if len(daemonFlags) > 0 {
				fmt.Printf("Passing flags to daemon: %v\n", daemonFlags)
			}
			cmd := exec.Command(daemonbinary, daemonFlags...)

			if slurp {
				stderr, err = cmd.StderrPipe()
				if err != nil {
					Fatal("error from cmd.StderrPipe()", "err", err)
				}

				stdout, err = cmd.StdoutPipe()
				if err != nil {
					Fatal("error from cmd.StdoutPipe()", "err", err)
				}
			}

			err2 := cmd.Start()
			if err2 != nil {
				Fatal("error from cmd.Start()", "err", err2)
			}

			to_ticker := time.NewTicker(time.Duration(maxwait) * time.Second)
			check_ticker := time.NewTicker(time.Duration(1) * time.Second)
			for {
				select {
				case <-to_ticker.C:
					// timeout, give up
					fmt.Printf("Timeout (%d seconds) starting daemon. Giving up.\n",
						maxwait)

					if slurp {
						slurperr, _ := io.ReadAll(stderr)
						slurpout, _ := io.ReadAll(stdout)
						fmt.Printf("*** StartDaemon: Error from Daemon status update: %v\n", err)
						fmt.Printf("*** Here is stderr from %s:\n----------\n%s",
							daemonname, slurperr)
						fmt.Printf("---------\n")
						fmt.Printf("*** And here is stdout from %s:\n----------\n%s",
							daemonname, slurpout)
						fmt.Printf("---------\n*** Perhaps this provides some clue to why it isn't starting properly?\n")
					} else {
						fmt.Printf(
							`*** StartDaemon: daemon failed to start.
*** Note that starting the daemon takes a long time. Just wait a little and then ping it.
*** Otherwise, try slurping stderr and stdout with the '--slurp' flag.
`)
					}
					os.Exit(1)

				case <-check_ticker.C:
					// check status

					_, r, err := api.UpdateDaemon(CommandPost{Command: "status"},
						false)
					if err == nil {
						// All ok, daemon started, no error
						fmt.Printf("Daemon started. Status: %s. Message: %s\n",
							r.Status, r.Msg)
						os.Exit(0)
					} else {
						// Until the daemon has created its socket, the
						// socket file is missing: not up yet, keep waiting.
						if daemonNotRunning(err) {
							if Globals.Verbose {
								fmt.Printf("Status: not answering yet (%v), but not yet giving up\n", err)
							}
							continue // with the for loop
						} else {
							fmt.Printf("*** StartDaemon: Error: %v\n", err)
						}

						if slurp {
							slurperr, _ := io.ReadAll(stderr)
							slurpout, _ := io.ReadAll(stdout)
							fmt.Printf("*** StartDaemon: Error from Daemon status update: %v\n", err)
							fmt.Printf("*** Here is stderr from %s:\n----------\n%s",
								daemonname, slurperr)
							fmt.Printf("---------\n")
							fmt.Printf("*** And here is stdout from %s:\n----------\n%s",
								daemonname, slurpout)
							fmt.Printf("---------\n*** Perhaps this provides some clue to why it isn't starting properly?\n")
						} else {
							fmt.Printf(
								`*** StartDaemon: Error from status command: %v.
*** Perhaps the daemon failed to start.
*** Try slurping stderr and stdout with the '--slurp' flag.
`, err)
						}
						os.Exit(1)
					}
				}
			}

		} else {
			// Something answers, or fails, that is not "nothing running":
			// a socket that is not ours to open, say. No daemon was started,
			// so this is a failure.
			fmt.Printf("StartDaemon: Error: there is some other problem: %v\n", err)
			os.Exit(1)
		}
	} else { // we got a response, so daemon appears to be running
		if resp.Status == "ok" {
			fmt.Printf("Daemon is already running. No change needed.\n")
		} else {
			fmt.Printf("Daemon already running, but status is strange. Status: %v. Message: %v\n",
				resp.Status, resp.Msg)
		}
	}
}

func (api *ApiClient) UpdateDaemon(data CommandPost, dieOnError bool) (int, CommandResponse, error) {
	var cr CommandResponse
	status, buf, err := api.RequestNG(http.MethodPost, "/command", data, dieOnError)
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "connection refused") {
			return 501, cr, errors.New("connection refused")
		} else {
			return 501, cr, err
		}
	}

	err = json.Unmarshal(buf, &cr)
	if err != nil {
		lgConfig.Error("error parsing JSON for CommandResponse", "raw", string(buf))
		Fatal("error from unmarshal CommandResponse", "err", err)
	}
	return status, cr, err
}

func (api *ApiClient) SendPing(pingcount int, dieOnError bool) (PingResponse, error) {
	data := PingPost{
		Msg:   "One ping to rule them all and in the darkness bing them.",
		Pings: pingcount,
	}

	_, buf, err := api.RequestNG(http.MethodPost, "/ping", data, dieOnError)
	if err != nil {
		return PingResponse{}, err
	}

	var pr PingResponse
	err = json.Unmarshal(buf, &pr)
	if err != nil {
		lgConfig.Error("error parsing JSON for PingResponse", "raw", string(buf))
		Fatal("error from json.Unmarshal PingResponse", "err", err)
	}
	return pr, nil
}

func SendUnixPing(target string, dieOnError bool) (bool, error) {
	cmdline := []string{"/sbin/ping", "-o", "-q", "-Q", "-c", "2", target}

	cmd := exec.Command(cmdline[0], cmdline[1:]...)
	out, err := cmd.CombinedOutput()
	if len(out) > 1 {
		out = out[:len(out)-1] // chop of trailing newline
	}

	if err != nil {
		return false, err
	}
	if Globals.Debug {
		fmt.Printf("ShellExec output: '%s'\n", string(out))
	}
	return true, nil
}

// func (api *ApiClient) SendCommand(data GroupCmdPost) (GroupCmdResponse, error) {

//	_, buf, err := api.RequestNG(http.MethodPost, "/command", data, false) // dieOnError=false

//	if err != nil {
//		return GroupCmdResponse{}, err
//	}

//	var cr GroupCmdResponse
//	err = json.Unmarshal(buf, &cr)
//	if err != nil {
//		log.Printf("Error parsing JSON for GroupCmdResponse: %s", string(buf))
//		log.Fatalf("Error from unmarshal of GroupCmdResponse: %v\n", err)
//	}

//	if cr.Error {
//		fmt.Printf("Error from remote end: %s\n", cr.ErrorMsg)
//	}
// fmt.Printf("%s\n", cr.Msg)
//	return cr, nil
//}

type ShowAPIresponse struct {
	Status int
	Msg    string
	Data   []string
}

func (api *ApiClient) ShowApi() {
	//	_, buf, _ := api.RequestNG(http.MethodGet, "/show/api", nil, true)

	//	var sar ShowAPIresponse
	var cr CommandResponse
	status, buf, err := api.RequestNG(http.MethodPost, "/command", CommandPost{Command: "api"}, true)
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "connection refused") {
			fmt.Printf("Connection refused\n")
		} else {
			fmt.Printf("Error: %v\n", err)
		}
	}

	if status != 200 {
		fmt.Printf("Error: %v\n", status)
	}

	err = json.Unmarshal(buf, &cr)
	if err != nil {
		lgConfig.Error("error parsing JSON for CommandResponse", "raw", string(buf))
		Fatal("error from unmarshal CommandResponse", "err", err)
	}

	for _, ep := range cr.ApiEndpoints {
		fmt.Printf("%s\n", ep)
	}
}

var ServerName string = "PLACEHOLDER"

func CopyFile(src, dst string) (int64, error) {
	sourceFileStat, err := os.Stat(src)
	if err != nil {
		return 0, err
	}

	if !sourceFileStat.Mode().IsRegular() {
		return 0, fmt.Errorf("%s is not a regular file", src)
	}

	source, err := os.Open(src)
	if err != nil {
		return 0, err
	}
	defer source.Close()

	dstdir := filepath.Dir(dst)
	if err := os.MkdirAll(dstdir, os.ModePerm); err != nil {
		return 0, err
	}

	tmpdst, err := os.Create(dst + ".tmp")
	if err != nil {
		return 0, err
	}

	defer tmpdst.Close()
	nBytes, err := io.Copy(tmpdst, source)
	if err != nil {
		return 0, err
	}

	err = tmpdst.Close()
	if err != nil {
		return 0, err
	}

	err = os.Rename(dst+".tmp", dst)
	if err != nil {
		return 0, err
	}

	// Preserve the source file's permissions (especially execute bit for binaries)
	if err := os.Chmod(dst, sourceFileStat.Mode()); err != nil {
		return nBytes, fmt.Errorf("copied file but failed to set permissions: %w", err)
	}

	return nBytes, err
}
