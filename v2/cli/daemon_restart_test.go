/*
 * Copyright (c) Johan Stenstam, johani@johani.org
 */
package cli

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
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

// The restart tests run "daemon start", "stop" and "restart" in a child
// process (this test binary, running TestRestartChild), since the
// commands exit. The daemon is a fake one on a unix socket in a temporary
// directory, which records what it is sent. No daemon binary is ever run:
// where a start must run one, a shell script stands in and leaves a mark.

const restartChildEnv = "TDNS_RESTART_CHILD"

// TestRestartChild is the child: it runs "daemon <args>" for the entry
// auth, whose client is the fake daemon's socket and whose command: is
// TDNS_LIFECYCLE_COMMAND (none when it is empty: an incomplete entry). Its
// config file is TDNS_LIFECYCLE_CONFIG (tdns-auth.yaml when it is empty),
// next to the socket. Restart waits TDNS_LIFECYCLE_MAXWAIT seconds for the
// daemon it starts, when set.
func TestRestartChild(t *testing.T) {
	args := os.Getenv(restartChildEnv)
	if args == "" {
		t.Skip("run by the restart tests, in a child process")
	}
	if ms, err := strconv.Atoi(os.Getenv("TDNS_LIFECYCLE_STOPWAIT")); err == nil {
		tdns.StopWait, tdns.StopPoll = time.Duration(ms)*time.Millisecond, 20*time.Millisecond
	}
	if ms, err := strconv.Atoi(os.Getenv("TDNS_LIFECYCLE_OLDWAIT")); err == nil {
		restartOldDaemonWait = time.Duration(ms) * time.Millisecond
	}
	sock := os.Getenv("TDNS_LIFECYCLE_SOCK")
	cfg := os.Getenv("TDNS_LIFECYCLE_CONFIG")
	if cfg == "" {
		cfg = "tdns-auth.yaml"
	}
	apiConfig = &CliConf{ApiServers: []ApiDetails{{Name: "auth", Role: "auth", BaseURL: "unix://" + sock,
		Command: os.Getenv("TDNS_LIFECYCLE_COMMAND"), ConfigFile: filepath.Join(filepath.Dir(sock), cfg)}}}
	tdns.Globals.ApiClients = map[string]*tdns.ApiClient{
		"auth": tdns.NewClientWithOptions("auth", "unix://"+sock, tdns.ClientOptions{})}
	c := NewDaemonCmd("auth")
	// How long restart waits for the daemon it started (start's -W).
	if s, err := strconv.Atoi(os.Getenv("TDNS_LIFECYCLE_MAXWAIT")); err == nil {
		MaxWait = s
	}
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

// runRestart runs "daemon <args>" in a child process, with env added.
// It returns the output and the exit status.
func runRestart(t *testing.T, args string, env ...string) (string, int) {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestRestartChild$")
	cmd.Env = append(append(os.Environ(), restartChildEnv+"="+args), env...)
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

// checkWidthWith is checkWidth of out with each of long, a path of the
// test's own, as a short one: the test's temporary paths are longer than
// an operator's.
func checkWidthWith(t *testing.T, out string, long ...string) {
	t.Helper()
	for _, l := range long {
		out = strings.ReplaceAll(out, l, "/x")
	}
	checkWidth(t, out)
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

// The refusals' fixes: of a command: whose program cannot run, of a config
// file that is gone, and of an include: of it that is.
const (
	fixCommand = commandProgramFix
	fixConfig  = "Fix: put the file back, or correct config-file: (or the --config of\ncommand:) in the entry."
	fixInclude = "Fix: put the included file back, or correct the include: in the config\nfile."
)

// logBlock is the top-level log: block a daemon config needs: the daemon
// sets up its logging from it before it reads anything else, and start
// and restart refuse a config without one (tdns.CheckLogConf).
const logBlock = "log:\n   file: /var/log/tdns/tdns-auth.log\n"

// programLead is the start of the refusal of an entry whose command:'s
// program cannot run, printed after "Error: ".
func programLead(entry string) string {
	return textAfter("Error: ", fmt.Sprintf("entry %q cannot start its daemon: the program of its command:", entry))
}

// A restart that could not start the daemon again refuses before it sends
// stop: a command: whose program does not exist or is not executable, a
// config file that is gone or does not load, and with --update a new
// binary that is not there. The running daemon is left alone. Only the
// entry's command: is run (Johan, 2026-12-17): no other program stands in
// for it, nor is one picked by the name of the config file.
func TestRestartRefusesBeforeTheStop(t *testing.T) {
	dir := shortSockDir(t)
	good := filepath.Join(dir, "bin", "tdns-auth")
	executable(t, good, 0o755)
	plain := filepath.Join(dir, "plain", "tdns-auth")
	executable(t, plain, 0o644)
	missing := filepath.Join(dir, "nosuch", "tdns-auth")
	emptyTmp := filepath.Join(dir, "tmp")
	os.MkdirAll(emptyTmp, 0o755)
	signer := filepath.Join(dir, "both", "tdns-signer")
	executable(t, signer, 0o755)
	// The configs the daemons start on; tdns-auth2.yaml is not there.
	writeFile(t, filepath.Join(dir, "tdns-auth.yaml"), logBlock+"service:\n   name: TDNS-AUTH\n")
	writeFile(t, filepath.Join(dir, "tdns-signer.yaml"), logBlock+"service:\n   name: TDNS-SIGNER\n")
	// A config that is there, but does not load as the daemon loads it:
	// an include: of it is gone.
	writeFile(t, filepath.Join(dir, "tdns-auth3.yaml"), "include:\n   - nosuch-inc.yaml\nservice:\n   name: TDNS-AUTH\n")
	// One that loads, but whose log: block is in its include: only: the
	// daemon sets up its logging from the main file's own, first.
	writeFile(t, filepath.Join(dir, "log-inc.yaml"), logBlock)
	writeFile(t, filepath.Join(dir, "tdns-auth4.yaml"), "include:\n   - log-inc.yaml\nservice:\n   name: TDNS-AUTH\n")

	for _, tc := range []struct {
		name, args, command, want, fix string
		env                            []string
	}{
		{"missing binary", "restart", missing, programLead("auth") + "\n   " + missing + "\ndoes not exist.", fixCommand, nil},
		{"not executable", "restart", plain, "\n   " + plain + "\nis not an executable file.", fixCommand, nil},
		{"directory", "restart", filepath.Join(dir, "bin"), "is not an executable file.", fixCommand, nil},
		{"update, no new binary", "restart --update", good, "--update: the new binary\n   " + filepath.Join(emptyTmp, "tdns-auth") + "\ndoes not exist.", "", []string{"TMPDIR=" + emptyTmp}},
		// The program of command:, whatever the config is named.
		{"update of tdns-signer, no new binary", "restart --update", signer, "--update: the new binary\n   " + filepath.Join(emptyTmp, "tdns-signer") + "\ndoes not exist.", "",
			[]string{"TMPDIR=" + emptyTmp, "TDNS_LIFECYCLE_CONFIG=tdns-signer.yaml"}},
		// The config is gone, though the program is there: the new
		// daemon could not load it.
		{"config file gone", "restart", good, "its config file\n   " + filepath.Join(dir, "tdns-auth2.yaml") + "\ndoes not exist.", fixConfig,
			[]string{"TDNS_LIFECYCLE_CONFIG=tdns-auth2.yaml"}},
		// The config is there, but an include: of it is gone: the new
		// daemon could not load it either.
		{"an include gone", "restart", good, "its config file\n   " + filepath.Join(dir, "tdns-auth3.yaml") + "\nincludes\n   " +
			filepath.Join(dir, "nosuch-inc.yaml") + "\nwhich does not exist.", fixInclude,
			[]string{"TDNS_LIFECYCLE_CONFIG=tdns-auth3.yaml"}},
		{"the log: block in an include only", "restart", good, "its config file\n   " + filepath.Join(dir, "tdns-auth4.yaml") +
			"\ndoes not set up the daemon's logging (from its own top-level log: block,\nread before any include: file):\nno log: section found",
			"Fix: correct the config file.", []string{"TDNS_LIFECYCLE_CONFIG=tdns-auth4.yaml"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sock := filepath.Join(dir, "d.sock")
			os.Remove(sock)
			d := &stoppableDaemon{}
			d.serve(t, sock)
			out, rc := runRestart(t, tc.args, append(tc.env, "TDNS_LIFECYCLE_SOCK="+sock, "TDNS_LIFECYCLE_COMMAND="+tc.command)...)
			if cmds, _ := d.sent(); len(cmds) != 0 {
				t.Errorf("the daemon was sent %v; want nothing (refused before the stop)", cmds)
			}
			if rc != 1 || !strings.Contains(out, tc.want) || !strings.Contains(out, "Nothing was stopped.") {
				t.Errorf("exit %d, output:\n%s\nwant exit 1 and %q", rc, out, tc.want)
			}
			if tc.fix != "" && !strings.Contains(out, tc.fix) {
				t.Errorf("output:\n%s\nwant the fix %q", out, tc.fix)
			}
			checkWidth(t, out)
		})
	}
}

// start and restart refuse an entry with no command:, an incomplete one,
// before the daemon is asked anything, running or not: nothing is
// stopped, nothing started, and no other program stands in for the
// missing command: (Johan, 2026-12-17). The refusal is the one every
// command gives an incomplete entry: here, add its command: in place,
// which keeps the entry's name and pins (CodeRabbit on #1363).
func TestStartAndRestartRefuseAnEntryWithoutCommand(t *testing.T) {
	dir := shortSockDir(t)
	writeFile(t, filepath.Join(dir, "tdns-auth.yaml"), logBlock+"service:\n   name: TDNS-AUTH\n")
	want := "Error: entry \"auth\" is incomplete: it has no command:. Add its command:\n" +
		"to it in the CLI config, the program that runs its daemon; the entry\n" +
		"keeps its name and pins:\n" +
		"   command: <path to the binary>\n"
	for _, args := range []string{"start -W 1", "restart"} {
		for _, running := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s, running %v", args, running), func(t *testing.T) {
				sock := filepath.Join(dir, "d.sock")
				os.Remove(sock)
				d := &stoppableDaemon{}
				if running {
					d.serve(t, sock)
				}
				out, rc := runRestart(t, args, "TDNS_LIFECYCLE_SOCK="+sock, "TDNS_LIFECYCLE_COMMAND=")
				if rc != 1 || out != want {
					t.Errorf("exit %d, output:\n%s\nwant exit 1 and only:\n%s", rc, out, want)
				}
				if cmds, _ := d.sent(); len(cmds) != 0 {
					t.Errorf("the daemon was sent %v; want nothing", cmds)
				}
				checkWidth(t, out)
			})
		}
	}
}

// configFileProblem loads the config as the daemon does, include: files
// and all, and refuses one that would not load: an include: that is gone
// (or one it includes), or YAML that does not parse. One that loads is
// no problem.
func TestConfigFileProblemLoadsAsTheDaemonDoes(t *testing.T) {
	dir := shortSockDir(t)
	cfg := func(name, body string) []string {
		writeFile(t, filepath.Join(dir, name), body)
		return []string{"--config", filepath.Join(dir, name)}
	}
	writeFile(t, filepath.Join(dir, "inc.yaml"), "include:\n   - deeper.yaml\n")
	lead := func(name string) string {
		return "entry \"auth\" cannot start its daemon: its config file\n   " + filepath.Join(dir, name) + "\n"
	}
	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{"an include gone", cfg("a.yaml", "include:\n   - nosuch.yaml\n"),
			lead("a.yaml") + "includes\n   " + filepath.Join(dir, "nosuch.yaml") + "\nwhich does not exist.\n" + fixInclude},
		{"an include's include gone", cfg("b.yaml", "include:\n   - inc.yaml\n"),
			lead("b.yaml") + "includes\n   " + filepath.Join(dir, "deeper.yaml") + "\nwhich does not exist.\n" + fixInclude},
		{"bad YAML", cfg("c.yaml", "service: [\n"), lead("c.yaml") + "does not load as the daemon loads it:\n"},
		// A key the daemon refuses as moved: refused before the stop,
		// in the daemon's words.
		{"a moved key", cfg("m.yaml", logBlock+"service:\n   name: TDNS-AUTH\ndnsengine:\n   addresses: [ 127.0.0.1:53 ]\n"),
			lead("m.yaml") + "does not load as the daemon loads it:\n"},
	} {
		err := configFileProblem("auth", tc.args)
		var u unreadConfig
		if err == nil || !errors.As(err, &u) || !strings.HasPrefix(err.Error(), tc.want) {
			t.Errorf("%s: %v\nwant:\n%s", tc.name, err, tc.want)
			continue
		}
		checkWidth(t, err.Error())
	}
	if err := configFileProblem("auth", cfg("d.yaml", "include:\n   - e.yaml\n"+logBlock+"service:\n   name: TDNS-AUTH\n")); err == nil {
		t.Error("d.yaml before its include is there: no problem, want the refusal")
	}
	writeFile(t, filepath.Join(dir, "e.yaml"), "apiserver:\n   addresses: [ 127.0.0.1:8990 ]\n")
	if err := configFileProblem("auth", []string{"--config", filepath.Join(dir, "d.yaml")}); err != nil {
		t.Errorf("a config that loads: %v, want none", err)
	}

	// The log: block only in an include: the merged config has one, but
	// the daemon reads the main file's own before any include, and
	// refuses to start.
	writeFile(t, filepath.Join(dir, "log-inc.yaml"), logBlock)
	want := lead("f.yaml") + "does not set up the daemon's logging (from its own top-level log: block,\n" +
		"read before any include: file):\nno log: section found"
	err := configFileProblem("auth", cfg("f.yaml", "include:\n   - log-inc.yaml\nservice:\n   name: TDNS-AUTH\n"))
	var u unreadConfig
	if err == nil || !errors.As(err, &u) || !strings.HasPrefix(err.Error(), want) || !strings.HasSuffix(err.Error(), "\nFix: correct the config file.") {
		t.Errorf("log: block only in an include: %v\nwant:\n%s", err, want)
	} else {
		checkWidth(t, err.Error())
	}
	if err := configFileProblem("auth", cfg("g.yaml", "include:\n   - log-inc.yaml\n"+logBlock+"service:\n   name: TDNS-AUTH\n")); err != nil {
		t.Errorf("a top-level log: block and an include: %v, want none", err)
	}
	if err := configFileProblem("auth", cfg("h.yaml", "log:\n   file: ../x.log\nservice:\n   name: TDNS-AUTH\n")); err == nil ||
		!strings.Contains(err.Error(), "log file path must not contain directory traversal") {
		t.Errorf("a log file with ..: %v, want the daemon's refusal", err)
	}

	// The path as the daemon gets it: through a symlinked directory and
	// "..", which the kernel resolves to the symlink target's parent, not
	// to the cleaned path's file next to the symlink.
	if err := os.MkdirAll(filepath.Join(dir, "real", "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(dir, "real", "sub"), filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(dir, "s.yaml"), logBlock+"service:\n   name: TDNS-AUTH\n")
	writeFile(t, filepath.Join(dir, "real", "s.yaml"), "service: [\n")
	viaLink := filepath.Join(dir, "link") + "/../s.yaml"
	want = "entry \"auth\" cannot start its daemon: its config file\n   " + viaLink + "\ndoes not load as the daemon loads it:\n"
	if err := configFileProblem("auth", []string{"--config", viaLink}); err == nil || !strings.HasPrefix(err.Error(), want) {
		t.Errorf("through a symlinked directory: %v\nwant:\n%s", err, want)
	}
}

// restart starts the daemon again with the entry's command:, on its
// config-file:, and nothing else: a path with blanks in it is one word
// (shell-quoted, as config add writes it). The fake daemon goes away
// after its stop reply, so restart starts the daemon again: a script in
// the program's place records how it was run.
func TestRestartRunsTheEntrysCommand(t *testing.T) {
	dir := shortSockDir(t)
	marker := filepath.Join(dir, "started")
	good := filepath.Join(dir, "bin", "tdns-auth")
	recordingScript(t, good, marker)
	blanks := filepath.Join(dir, "TDNS Suite", "tdns-auth")
	recordingScript(t, blanks, marker)
	cfg := filepath.Join(dir, "tdns-auth.yaml")
	writeFile(t, cfg, logBlock+"service:\n   name: TDNS-AUTH\n")
	for _, tc := range []struct{ name, command, want string }{
		{"command:", good, good},
		{"blanks in its path", shellQuote(blanks), blanks},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sock := filepath.Join(dir, "d.sock")
			os.Remove(sock)
			os.Remove(marker)
			d := &stoppableDaemon{closeOnStop: true}
			d.serve(t, sock)
			// The old daemon is gone 50 ms after its stop reply, well
			// within the 300 ms restart gives one that sent no pid.
			out, _ := runRestart(t, "restart", "TDNS_LIFECYCLE_SOCK="+sock,
				"TDNS_LIFECYCLE_COMMAND="+tc.command, "TDNS_LIFECYCLE_OLDWAIT=300", "TDNS_LIFECYCLE_MAXWAIT=1")
			if cmds, _ := d.sent(); len(cmds) != 1 || cmds[0] != "stop" {
				t.Errorf("the daemon was sent %v; output:\n%s\nwant the stop only", cmds, out)
			}
			got, err := os.ReadFile(marker)
			if want := tc.want + " --config " + cfg; err != nil || strings.TrimSpace(string(got)) != want {
				t.Errorf("started %q (%v), want %q; output:\n%s", got, err, want, out)
			}
		})
	}
}

// recordingScript writes an executable script at path that records how it
// was run in marker, and exits.
func recordingScript(t *testing.T, path, marker string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("#!/bin/sh\necho \"$0 $*\" > "+marker+"\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
}

// start runs the entry's command: with its config file, and nothing else:
// a config named tdns-signer.yaml is started by the program command:
// names (tdns-auth), not by the tdns-signer next to it.
func TestStartRunsTheEntrysCommand(t *testing.T) {
	dir := shortSockDir(t)
	marker := filepath.Join(dir, "started")
	auth := filepath.Join(dir, "bin", "tdns-auth")
	recordingScript(t, auth, marker)
	recordingScript(t, filepath.Join(dir, "bin", "tdns-signer"), marker)
	sock := filepath.Join(dir, "d.sock") // no daemon there: start starts it
	for _, cfg := range []string{"tdns-auth.yaml", "tdns-signer.yaml"} {
		os.Remove(marker)
		writeFile(t, filepath.Join(dir, cfg), logBlock+"service:\n   name: TDNS-AUTH\n")
		out, _ := runRestart(t, "start -W 1", "TDNS_LIFECYCLE_SOCK="+sock, "TDNS_LIFECYCLE_COMMAND="+auth, "TDNS_LIFECYCLE_CONFIG="+cfg)
		got, err := os.ReadFile(marker)
		want := auth + " --config " + filepath.Join(dir, cfg)
		if err != nil || strings.TrimSpace(string(got)) != want {
			t.Errorf("%s: started %q (%v), want %q; output:\n%s", cfg, got, err, want, out)
		}
	}
}

// RoleDaemon.Binary is ignored: tdns's roles register none, and one a
// downstream tool still sets (tdns-mp's mpDaemonRecord) is registered,
// unchecked, and never run.
func TestRolesHaveNoBinary(t *testing.T) {
	for role, d := range roleDaemons {
		if d.Binary != "" {
			t.Errorf("role %s: binary %q, want none", role, d.Binary)
		}
	}
	withCleanRoleDaemons(t)
	RegisterRoleDaemon("relbin", RoleDaemon{DefaultConfig: "/etc/tdns/tdns-relbin.yaml", Binary: "libexec/tdns-relbin"})
}

// start refuses an entry that cannot start its daemon before it says it
// starts one.
func TestStartRefusesUpFront(t *testing.T) {
	dir := shortSockDir(t)
	plain := filepath.Join(dir, "plain", "tdns-auth")
	executable(t, plain, 0o644)
	good := filepath.Join(dir, "bin", "tdns-auth")
	executable(t, good, 0o755)
	sock := filepath.Join(dir, "d.sock") // no daemon there: start would start it

	for _, tc := range []struct {
		name, command, want string
	}{
		{"missing binary", filepath.Join(dir, "nosuch", "tdns-auth"), "does not exist.\n" + fixCommand},
		{"not executable", plain, "is not an executable file.\n" + fixCommand},
		{"blanks only", "   ", daemonBinaryProblem("auth", "").Error()},
		// tdns-auth.yaml, the entry's config, is not there.
		{"config file gone", good, "its config file\n   " + filepath.Join(dir, "tdns-auth.yaml") + "\ndoes not exist.\n" + fixConfig},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, rc := runRestart(t, "start", "TDNS_LIFECYCLE_SOCK="+sock, "TDNS_LIFECYCLE_COMMAND="+tc.command)
			if rc != 1 || !strings.Contains(out, tc.want) || strings.Contains(out, "Starting new daemon") {
				t.Errorf("exit %d, output:\n%s\nwant exit 1 and %q, before \"Starting new daemon\"", rc, out, tc.want)
			}
			checkWidth(t, out)
		})
	}
}

// A running daemon is left alone by start, as its help says, whatever its
// entry's command: says about the program or its config file
// (tdns-auth.yaml, not there): they are checked only for a start that
// will start a process.
func TestStartLeavesARunningDaemonAlone(t *testing.T) {
	dir := shortSockDir(t)
	good := filepath.Join(dir, "bin", "tdns-auth")
	executable(t, good, 0o755)
	for _, tc := range []struct{ name, command string }{
		{"missing binary", filepath.Join(dir, "nosuch", "tdns-auth")},
		{"config file gone", good},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sock := filepath.Join(dir, "d.sock")
			os.Remove(sock)
			d := &stoppableDaemon{}
			d.serve(t, sock)
			out, rc := runRestart(t, "start", "TDNS_LIFECYCLE_SOCK="+sock, "TDNS_LIFECYCLE_COMMAND="+tc.command)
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
	out, rc := runRestart(t, "start", "TDNS_LIFECYCLE_SOCK="+sock, "TDNS_LIFECYCLE_COMMAND=/nonexistent/tdns-auth")
	if rc != 1 || !strings.Contains(out, "there is some other problem") || strings.Contains(out, "cannot start its daemon") {
		t.Errorf("exit %d, output:\n%s\nwant exit 1, \"some other problem\", no binary error", rc, out)
	}
}

// A daemon that exits right after start's status ask, which skipped the
// binary and config checks since something was there, never gets an
// unchecked process started in its place: the config file (tdns-auth.yaml)
// is not there, and the binary, which leaves a mark, is never run. start
// says what its one ask found: a daemon running, or some other problem.
func TestStartNeverStartsUncheckedAfterAStatusRace(t *testing.T) {
	for _, tc := range []struct {
		name, want string
		rc         int
		answer     bool
	}{
		{"answers, then exits", "Daemon is already running. No change needed.", 0, true},
		{"cannot be asked, then exits", "there is some other problem", 1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := shortSockDir(t)
			mark := filepath.Join(dir, "started")
			bin := filepath.Join(dir, "bin", "tdns-auth")
			executable(t, bin, 0o755)
			if err := os.WriteFile(bin, []byte("#!/bin/sh\ntouch "+mark+"\nexit 0\n"), 0o755); err != nil {
				t.Fatal(err)
			}
			sock := filepath.Join(dir, "d.sock")
			ln, err := net.Listen("unix", sock)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { ln.Close() })
			var asks int
			var mu sync.Mutex
			go func() {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				defer c.Close()
				// Gone (its socket too) before the reply reaches start.
				ln.Close()
				if !tc.answer {
					return
				}
				req, err := http.ReadRequest(bufio.NewReader(c))
				if err != nil {
					return
				}
				mu.Lock()
				asks++
				mu.Unlock()
				body, _ := json.Marshal(tdns.CommandResponse{AppName: "tdns-auth", Status: "ok"})
				resp := &http.Response{StatusCode: 200, ProtoMajor: 1, ProtoMinor: 1, Request: req, Close: true,
					Header:        http.Header{"Content-Type": {"application/json"}},
					ContentLength: int64(len(body)), Body: io.NopCloser(bytes.NewReader(body))}
				resp.Write(c)
			}()

			out, rc := runRestart(t, "start -W 1", "TDNS_LIFECYCLE_SOCK="+sock, "TDNS_LIFECYCLE_COMMAND="+bin)
			if _, err := os.Stat(mark); err == nil {
				t.Errorf("start ran the binary unchecked; output:\n%s", out)
			}
			if rc != tc.rc || !strings.Contains(out, tc.want) || strings.Contains(out, "Starting new daemon") {
				t.Errorf("exit %d, output:\n%s\nwant exit %d and %q", rc, out, tc.rc, tc.want)
			}
			mu.Lock()
			defer mu.Unlock()
			if tc.answer && asks != 1 {
				t.Errorf("the daemon answered %d status asks; want 1", asks)
			}
		})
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
	writeFile(t, filepath.Join(dir, "tdns-auth.yaml"), logBlock+"service:\n   name: TDNS-AUTH\n")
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

	out, rc := runRestart(t, "restart", "TDNS_LIFECYCLE_SOCK="+sock, "TDNS_LIFECYCLE_COMMAND="+good, "TDNS_LIFECYCLE_STOPWAIT=3000")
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
	writeFile(t, filepath.Join(dir, "tdns-auth.yaml"), logBlock+"service:\n   name: TDNS-AUTH\n")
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
			out, rc := runRestart(t, args, "TDNS_LIFECYCLE_SOCK="+sock, "TDNS_LIFECYCLE_COMMAND="+good, "TDNS_LIFECYCLE_STOPWAIT=500")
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
	writeFile(t, filepath.Join(dir, "tdns-auth.yaml"), logBlock+"service:\n   name: TDNS-AUTH\n")
	good := filepath.Join(dir, "bin", "tdns-auth")
	executable(t, good, 0o755)
	sock := filepath.Join(dir, "d.sock")
	d := &stoppableDaemon{}
	d.serve(t, sock)

	out, rc := runRestart(t, "restart", "TDNS_LIFECYCLE_SOCK="+sock, "TDNS_LIFECYCLE_COMMAND="+good, "TDNS_LIFECYCLE_OLDWAIT=600")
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
	writeFile(t, filepath.Join(dir, "tdns-auth.yaml"), logBlock+"service:\n   name: TDNS-AUTH\n")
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

	out, rc := runRestart(t, "restart", "TDNS_LIFECYCLE_SOCK="+sock, "TDNS_LIFECYCLE_COMMAND="+bin, "TDNS_LIFECYCLE_STOPWAIT=300")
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
	cmd := exec.Command(os.Args[0], "-test.run=^TestRestartChild$")
	cmd.Env = append(os.Environ(), restartChildEnv+"=restart", "TDNS_LIFECYCLE_SOCK="+sock,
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

// The refusal of a command: whose program cannot run names the entry and
// the program, and says how to fix it, in lines of at most 72 columns.
func TestDaemonBinaryProblemWording(t *testing.T) {
	missing := filepath.Join(shortSockDir(t), "tdns-auth")
	for _, tc := range []struct{ bin, want string }{
		{"", "entry \"auth2\" cannot start its daemon: its command: names no\nprogram.\n" + fixCommand},
		{missing, programLead("auth2") + "\n   " + missing + "\ndoes not exist.\n" + fixCommand},
	} {
		err := daemonBinaryProblem("auth2", tc.bin)
		if err == nil || err.Error() != tc.want {
			t.Errorf("%q: %v\nwant:\n%s", tc.bin, err, tc.want)
			continue
		}
		checkWidth(t, "Error: "+err.Error())
	}
	if err := daemonBinaryProblem("auth2", "/bin/sh"); err != nil {
		t.Errorf("an executable binary refused: %v", err)
	}
}
