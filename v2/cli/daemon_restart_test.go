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
	"io/fs"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	tdns "github.com/johanix/tdns/v2"
	"github.com/spf13/viper"
)

// The restart tests run "daemon start", "stop" and "restart" in a child
// process (this test binary, running TestRestartChild), since the
// commands exit. The daemon is a fake one on a unix socket in a temporary
// directory, which records what it is sent. No daemon binary is ever run:
// where a start must run one, a shell script stands in and leaves a mark.

const restartChildEnv = "TDNS_RESTART_CHILD"

// TestRestartChild is the child: it runs "daemon <args>" for the entry
// auth, whose client is the fake daemon's socket and whose command: is
// TDNS_LIFECYCLE_COMMAND. The auth role's binary is TDNS_LIFECYCLE_DEFAULT
// (none when it is empty, as TestMain leaves it), and common.command
// TDNS_LIFECYCLE_COMMON. Its config file is TDNS_LIFECYCLE_CONFIG
// (tdns-auth.yaml when it is empty), next to the socket. Restart waits
// TDNS_LIFECYCLE_MAXWAIT seconds for the daemon it starts, when set.
func TestRestartChild(t *testing.T) {
	args := os.Getenv(restartChildEnv)
	if args == "" {
		t.Skip("run by the restart tests, in a child process")
	}
	d := roleDaemons["auth"]
	d.Binary = os.Getenv("TDNS_LIFECYCLE_DEFAULT")
	roleDaemons["auth"] = d
	viper.Set("common.command", os.Getenv("TDNS_LIFECYCLE_COMMON"))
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

// The refusal's fix: command: in the entry, or for the role's default
// binary, the daemon installed there.
const (
	fixCommand = "Fix: set command: <path to the binary> in the entry."
	fixDefault = "Fix: install the daemon there, or set command: <path to the\nbinary> in the entry."
	fixConfig  = "Fix: put the file back, or correct config-file: (or the --config of\ncommand:) in the entry."
	fixInclude = "Fix: put the included file back, or correct the include: in the config\nfile."
)

// logBlock is the top-level log: block a daemon config needs: the daemon
// sets up its logging from it before it reads anything else, and start
// and restart refuse a config without one (tdns.CheckLogConf).
const logBlock = "log:\n   file: /var/log/tdns/tdns-auth.log\n"

// A restart that could not start the daemon again refuses before it sends
// stop: no command: and neither a role's binary nor common.command, a
// binary that does not exist or is not executable (the role's default
// too, as config add writes the entry, with no command:), and with
// --update a new binary that is not there. The running daemon is left
// alone. command: comes before the role's binary, which comes before
// common.command.
func TestRestartRefusesBeforeTheStop(t *testing.T) {
	dir := shortSockDir(t)
	good := filepath.Join(dir, "bin", "tdns-auth")
	executable(t, good, 0o755)
	plain := filepath.Join(dir, "plain", "tdns-auth")
	executable(t, plain, 0o644)
	missing := filepath.Join(dir, "nosuch", "tdns-auth")
	emptyTmp := filepath.Join(dir, "tmp")
	os.MkdirAll(emptyTmp, 0o755)
	// The signer's binary next to the auth role's, for --update.
	withSigner := filepath.Join(dir, "both", "tdns-auth")
	executable(t, withSigner, 0o755)
	executable(t, filepath.Join(dir, "both", "tdns-signer"), 0o755)
	// A signer config whose name names no program, but its service.name.
	writeFile(t, filepath.Join(dir, "signer.yaml"), "service:\n   name: TDNS-SIGNER\n")
	// The configs the daemons start on; tdns-signer2.yaml is not there.
	writeFile(t, filepath.Join(dir, "tdns-auth.yaml"), logBlock+"service:\n   name: TDNS-AUTH\n")
	writeFile(t, filepath.Join(dir, "tdns-signer.yaml"), logBlock+"service:\n   name: TDNS-SIGNER\n")
	// A config that is there and named for the binary, but does not load
	// as the daemon loads it: an include: of it is gone.
	writeFile(t, filepath.Join(dir, "tdns-auth3.yaml"), "include:\n   - nosuch-inc.yaml\nservice:\n   name: TDNS-AUTH\n")
	// One that loads, but whose log: block is in its include: only: the
	// daemon sets up its logging from the main file's own, first.
	writeFile(t, filepath.Join(dir, "log-inc.yaml"), logBlock)
	writeFile(t, filepath.Join(dir, "tdns-auth4.yaml"), "include:\n   - log-inc.yaml\nservice:\n   name: TDNS-AUTH\n")

	for _, tc := range []struct {
		name, args, command, want, fix string
		env                            []string
	}{
		{"no command", "restart", "", "it has no\ncommand:, and neither its role nor common.command names a\nbinary.", fixCommand, nil},
		{"missing binary", "restart", missing, "(from its command:) does not exist.", fixCommand, nil},
		{"not executable", "restart", plain, "(from its command:) is not an executable file.", fixCommand, nil},
		{"directory", "restart", filepath.Join(dir, "bin"), "is not an executable file.", fixCommand, nil},
		{"role's binary missing", "restart", "", "the binary\n   " + missing + "\n(from the auth role's default) does not exist.", fixDefault,
			[]string{"TDNS_LIFECYCLE_DEFAULT=" + missing}},
		{"role's binary before common.command", "restart", "", "(from the auth role's default) is not an executable file.", fixDefault,
			[]string{"TDNS_LIFECYCLE_DEFAULT=" + plain, "TDNS_LIFECYCLE_COMMON=" + good}},
		{"common.command missing", "restart", "", "(from common.command) does not exist.", fixCommand,
			[]string{"TDNS_LIFECYCLE_COMMON=" + missing}},
		{"update, no new binary", "restart --update", good, "--update: the new binary\n   " + filepath.Join(emptyTmp, "tdns-auth") + "\ndoes not exist.", "", []string{"TMPDIR=" + emptyTmp}},
		{"update of the role's binary, no new binary", "restart --update", "", "--update: the new binary\n   " + filepath.Join(emptyTmp, "tdns-auth") + "\ndoes not exist.", "",
			[]string{"TMPDIR=" + emptyTmp, "TDNS_LIFECYCLE_DEFAULT=" + good}},
		// The signer's config: its program, never the auth role's binary
		// (which is there).
		{"the config's program missing", "restart", "", "the binary\n   " + filepath.Join(dir, "bin", "tdns-signer") + "\n(from the name of its config file) does not exist.", fixDefault,
			[]string{"TDNS_LIFECYCLE_DEFAULT=" + good, "TDNS_LIFECYCLE_CONFIG=tdns-signer.yaml"}},
		{"update of the config's program, no new binary", "restart --update", "", "--update: the new binary\n   " + filepath.Join(emptyTmp, "tdns-signer") + "\ndoes not exist.", "",
			[]string{"TMPDIR=" + emptyTmp, "TDNS_LIFECYCLE_DEFAULT=" + withSigner, "TDNS_LIFECYCLE_CONFIG=tdns-signer.yaml"}},
		{"another program's service.name", "restart", "", "has service.name TDNS-SIGNER: it is tdns-signer's config, and the auth\nrole's binary is tdns-auth.", "Fix: set command: <path to tdns-signer> in the entry.",
			[]string{"TDNS_LIFECYCLE_DEFAULT=" + good, "TDNS_LIFECYCLE_CONFIG=signer.yaml"}},
		// The config is gone, though its name picks a binary that is
		// there: the new daemon could not load it.
		{"config file gone", "restart", "", "its config file\n   " + filepath.Join(dir, "tdns-signer2.yaml") + "\ndoes not exist.", fixConfig,
			[]string{"TDNS_LIFECYCLE_DEFAULT=" + withSigner, "TDNS_LIFECYCLE_CONFIG=tdns-signer2.yaml"}},
		{"config file gone, command:", "restart", good, "its config file\n   " + filepath.Join(dir, "tdns-auth2.yaml") + "\ndoes not exist.", fixConfig,
			[]string{"TDNS_LIFECYCLE_CONFIG=tdns-auth2.yaml"}},
		// The config is there, but an include: of it is gone: the new
		// daemon could not load it either, though nothing reads it to
		// pick the binary (its name does).
		{"an include gone", "restart", "", "its config file\n   " + filepath.Join(dir, "tdns-auth3.yaml") + "\nincludes\n   " +
			filepath.Join(dir, "nosuch-inc.yaml") + "\nwhich does not exist.", fixInclude,
			[]string{"TDNS_LIFECYCLE_DEFAULT=" + good, "TDNS_LIFECYCLE_CONFIG=tdns-auth3.yaml"}},
		{"the log: block in an include only", "restart", "", "its config file\n   " + filepath.Join(dir, "tdns-auth4.yaml") +
			"\ndoes not set up the daemon's logging (from its own top-level log: block,\nread before any include: file):\nno log: section found",
			"Fix: correct the config file.", []string{"TDNS_LIFECYCLE_DEFAULT=" + good, "TDNS_LIFECYCLE_CONFIG=tdns-auth4.yaml"}},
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

// An entry with no command:, as config add writes it, restarts its daemon
// with the role's binary; command: names another, and comes first. So
// does common.command, for a role with no binary. The fake daemon goes
// away after its stop reply, so restart starts the daemon again: a
// script in each binary's place records how it was run.
func TestRestartUsesTheRolesBinary(t *testing.T) {
	dir := shortSockDir(t)
	marker := filepath.Join(dir, "started")
	recorder := func(path string) {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("#!/bin/sh\necho \"$0 $*\" > "+marker+"\nexit 1\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	good := filepath.Join(dir, "bin", "tdns-auth")
	recorder(good)
	blanks := filepath.Join(dir, "TDNS Suite", "tdns-auth")
	recorder(blanks)
	missing := filepath.Join(dir, "nosuch", "tdns-auth")
	cfg := filepath.Join(dir, "tdns-auth.yaml")
	writeFile(t, cfg, logBlock+"service:\n   name: TDNS-AUTH\n")
	for _, tc := range []struct {
		name, command, want string
		env                 []string
	}{
		{"role's binary", "", good, []string{"TDNS_LIFECYCLE_DEFAULT=" + good}},
		{"role's binary, blanks in its path", "", blanks, []string{"TDNS_LIFECYCLE_DEFAULT=" + blanks}},
		{"command: first", good, good, []string{"TDNS_LIFECYCLE_DEFAULT=" + missing}},
		{"common.command, no role's binary", "", good, []string{"TDNS_LIFECYCLE_COMMON=" + good}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sock := filepath.Join(dir, "d.sock")
			os.Remove(sock)
			os.Remove(marker)
			d := &stoppableDaemon{closeOnStop: true}
			d.serve(t, sock)
			// The old daemon is gone 50 ms after its stop reply, well
			// within the 300 ms restart gives one that sent no pid.
			out, _ := runRestart(t, "restart", append(tc.env, "TDNS_LIFECYCLE_SOCK="+sock,
				"TDNS_LIFECYCLE_COMMAND="+tc.command, "TDNS_LIFECYCLE_OLDWAIT=300", "TDNS_LIFECYCLE_MAXWAIT=1")...)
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

// start and restart say, first thing, that common.command no longer
// starts the entry, whose role's binary comes before it, and what to do
// about it; config check gives the same warning. Not when common.command
// is unset. The fake daemon is up, so neither runs a binary.
func TestStartAndRestartWarnThatCommonCommandIsUnused(t *testing.T) {
	dir := shortSockDir(t)
	good := filepath.Join(dir, "bin", "tdns-auth")
	executable(t, good, 0o755)
	launcher := filepath.Join(dir, "launcher", "run-tdns")
	executable(t, launcher, 0o755)
	writeFile(t, filepath.Join(dir, "tdns-auth.yaml"), logBlock+"service:\n   name: TDNS-AUTH\n")
	common := launcher + " --debug"
	want := "Warning: " + commonCommandUnused(&ApiDetails{Name: "auth", Role: "auth"}, common, good, "the auth role's default").Error() + "\n"
	for _, s := range []string{`Warning: entry "auth" does not start with common.command;`, "\n   " + good + "\n",
		"If this entry needs what\ncommon.command ran, move it, arguments and all, to its command:;\notherwise remove common.command.\n"} {
		if !strings.Contains(want, s) {
			t.Fatalf("the warning:\n%s\nwant %q in it", want, s)
		}
	}
	checkWidth(t, want)
	for _, args := range []string{"start -W 1", "restart"} {
		for _, set := range []string{common, ""} {
			t.Run(fmt.Sprintf("%s, common.command %q", args, set), func(t *testing.T) {
				sock := filepath.Join(dir, "d.sock")
				os.Remove(sock)
				d := &stoppableDaemon{}
				d.serve(t, sock)
				out, rc := runRestart(t, args, "TDNS_LIFECYCLE_SOCK="+sock, "TDNS_LIFECYCLE_COMMAND=",
					"TDNS_LIFECYCLE_DEFAULT="+good, "TDNS_LIFECYCLE_COMMON="+set, "TDNS_LIFECYCLE_OLDWAIT=10")
				if rc != 0 {
					t.Fatalf("exit %d, output:\n%s", rc, out)
				}
				switch {
				case set != "" && !strings.HasPrefix(out, want):
					t.Errorf("output:\n%s\nwant it to start with:\n%s", out, want)
				case set == "" && strings.Contains(out, "common.command"):
					t.Errorf("no common.command, output:\n%s\nwant no word of it", out)
				}
			})
		}
	}
}

// start runs the role's binary for an entry with no command:, with the
// entry's config file.
func TestStartRunsTheRolesBinary(t *testing.T) {
	dir := shortSockDir(t)
	marker := filepath.Join(dir, "started")
	bin := filepath.Join(dir, "bin", "tdns-auth")
	if err := os.MkdirAll(filepath.Dir(bin), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bin, []byte("#!/bin/sh\necho \"$0 $*\" > "+marker+"\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(dir, "d.sock") // no daemon there: start starts it
	writeFile(t, filepath.Join(dir, "tdns-auth.yaml"), logBlock+"service:\n   name: TDNS-AUTH\n")
	out, _ := runRestart(t, "start -W 1", "TDNS_LIFECYCLE_SOCK="+sock, "TDNS_LIFECYCLE_COMMAND=", "TDNS_LIFECYCLE_DEFAULT="+bin)
	got, err := os.ReadFile(marker)
	want := bin + " --config " + filepath.Join(dir, "tdns-auth.yaml")
	if err != nil || strings.TrimSpace(string(got)) != want {
		t.Errorf("started %q (%v), want %q; output:\n%s", got, err, want, out)
	}
}

// start runs the program the entry's config file is named for, from the
// role binary's directory: tdns-signer for tdns-signer.yaml, not the auth
// role's tdns-auth (which is there too). An unusable one is refused
// before anything is started, tdns-auth not run in its place. A name of
// no program the tool knows (tdns-west.yaml) runs tdns-auth, and a
// config whose service.name names tdns-signer (signer.yaml) is refused
// before anything is started.
func TestStartRunsTheConfigsProgram(t *testing.T) {
	dir := shortSockDir(t)
	marker := filepath.Join(dir, "started")
	auth := filepath.Join(dir, "bin", "tdns-auth")
	signer := filepath.Join(dir, "bin", "tdns-signer")
	if err := os.MkdirAll(filepath.Dir(auth), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, bin := range []string{auth, signer} {
		if err := os.WriteFile(bin, []byte("#!/bin/sh\necho \"$0 $*\" > "+marker+"\nexit 1\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	sock := filepath.Join(dir, "d.sock") // no daemon there: start starts it
	writeFile(t, filepath.Join(dir, "tdns-signer.yaml"), logBlock+"service:\n   name: TDNS-SIGNER\n")
	env := []string{"TDNS_LIFECYCLE_SOCK=" + sock, "TDNS_LIFECYCLE_COMMAND=", "TDNS_LIFECYCLE_DEFAULT=" + auth, "TDNS_LIFECYCLE_CONFIG=tdns-signer.yaml"}
	out, _ := runRestart(t, "start -W 1", env...)
	got, err := os.ReadFile(marker)
	want := signer + " --config " + filepath.Join(dir, "tdns-signer.yaml")
	if err != nil || strings.TrimSpace(string(got)) != want {
		t.Errorf("started %q (%v), want %q; output:\n%s", got, err, want, out)
	}

	os.Remove(marker)
	if err := os.Chmod(signer, 0o644); err != nil {
		t.Fatal(err)
	}
	out, rc := runRestart(t, "start -W 1", env...)
	if rc != 1 || !strings.Contains(out, "(from the name of its config file) is not an executable file.") {
		t.Errorf("exit %d, output:\n%s\nwant exit 1 and the refusal", rc, out)
	}
	if got, err := os.ReadFile(marker); err == nil {
		t.Errorf("started %q in its place", got)
	}
	checkWidth(t, out)

	// tdns-west.yaml, as config add --role auth names its entry west: no
	// program's name, so the auth role's tdns-auth.
	writeFile(t, filepath.Join(dir, "tdns-west.yaml"), logBlock+"service:\n   name: TDNS-AUTH\n")
	out, _ = runRestart(t, "start -W 1", "TDNS_LIFECYCLE_SOCK="+sock, "TDNS_LIFECYCLE_COMMAND=", "TDNS_LIFECYCLE_DEFAULT="+auth, "TDNS_LIFECYCLE_CONFIG=tdns-west.yaml")
	got, err = os.ReadFile(marker)
	want = auth + " --config " + filepath.Join(dir, "tdns-west.yaml")
	if err != nil || strings.TrimSpace(string(got)) != want {
		t.Errorf("tdns-west.yaml: started %q (%v), want %q; output:\n%s", got, err, want, out)
	}

	os.Remove(marker)
	writeFile(t, filepath.Join(dir, "signer.yaml"), "service:\n   name: TDNS-SIGNER\n")
	out, rc = runRestart(t, "start -W 1", "TDNS_LIFECYCLE_SOCK="+sock, "TDNS_LIFECYCLE_COMMAND=", "TDNS_LIFECYCLE_DEFAULT="+auth, "TDNS_LIFECYCLE_CONFIG=signer.yaml")
	if rc != 1 || !strings.Contains(out, "has service.name TDNS-SIGNER: it is tdns-signer's config") || strings.Contains(out, "Starting new daemon") {
		t.Errorf("signer.yaml: exit %d, output:\n%s\nwant exit 1 and the refusal, before anything starts", rc, out)
	}
	if got, err := os.ReadFile(marker); err == nil {
		t.Errorf("signer.yaml: started %q", got)
	}
	checkWidth(t, out)
}

// A role's binary whose path has blanks in it is one word of the launch
// command: daemonCommandLine checks and runs that path, not its first
// part. So is the role's other program next to it.
func TestRoleBinaryWithBlanks(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "TDNS Suite", "tdns-auth")
	withRoleBinaries(t, map[string]string{"auth": bin})
	for _, tc := range []struct {
		ad   ApiDetails
		want string
	}{
		{ApiDetails{Name: "auth", Role: "auth"}, bin},
		{ApiDetails{Name: "signer", Role: "auth", ConfigFile: filepath.Join(dir, "tdns-signer.yaml")}, filepath.Join(dir, "TDNS Suite", "tdns-signer")},
	} {
		command, _, err := launchCommandWith(&tc.ad, "")
		if err != nil {
			t.Fatalf("%s: %v", tc.ad.Name, err)
		}
		got, args, err := daemonCommandLine(command, []string{"--config", "x.yaml"})
		if err != nil || got != tc.want || strings.Join(args, " ") != "--config x.yaml" {
			t.Errorf("%s: %q %q (%v), want %q --config x.yaml", tc.ad.Name, got, args, err, tc.want)
		}
	}
}

// The order of launchCommandWith: the entry's command:, its role's binary
// (an instance's role is its role:), common.command.
func TestLaunchCommandOrder(t *testing.T) {
	saved := roleDaemons["auth"]
	t.Cleanup(func() { roleDaemons["auth"] = saved })
	d := saved
	d.Binary = "/opt/x/libexec/tdns-auth"
	roleDaemons["auth"] = d

	for _, tc := range []struct {
		name                string
		ad                  *ApiDetails
		common, want, wFrom string
	}{
		{"command:", &ApiDetails{Name: "auth", Command: "/c/tdns-auth --debug"}, "/common", "/c/tdns-auth --debug", "its command:"},
		{"role's binary", &ApiDetails{Name: "auth"}, "/common", "/opt/x/libexec/tdns-auth", "the auth role's default"},
		{"an instance's role", &ApiDetails{Name: "auth2", Role: "auth"}, "", "/opt/x/libexec/tdns-auth", "the auth role's default"},
		{"a role with no binary", &ApiDetails{Name: "imr"}, "/common", "/common", "common.command"},
		{"no role", &ApiDetails{Name: "other"}, "/common", "/common", "common.command"},
		{"no entry", nil, "/common", "/common", "common.command"},
	} {
		got, from, err := launchCommandWith(tc.ad, tc.common)
		if got != tc.want || from != tc.wFrom || err != nil {
			t.Errorf("%s: %q from %q (%v), want %q from %q", tc.name, got, from, err, tc.want, tc.wFrom)
		}
	}
}

// An entry whose config file is another program's does not run its
// role's binary: an auth instance on tdns-signer.yaml, as config add
// --role auth writes the signer's entry (guide/app-tdns-signer.md), runs
// tdns-signer, one of the auth role's AltBinaries, from the role binary's
// directory, never tdns-auth. Only the programs the tool knows count: any
// other name, tdns-west.yaml as much as west.yaml, is the role's own, as
// config add names instances. A config named for another role's program,
// or whose service.name names one, is refused: the entry is filed under
// the wrong role. So is a config of no program's name whose service.name
// names one of the role's AltBinaries, since a service.name is not proof
// enough to pick a binary by, one whose name has such a program only at
// its end, and one that cannot be read. command: comes first.
func TestLaunchCommandOfAnotherProgramsConfig(t *testing.T) {
	withRoleBinaries(t, map[string]string{"auth": "/opt/x/libexec/tdns-auth", "agent": "/opt/x/libexec/tdns-agent",
		"imr": "/opt/x/bin/tdns-imr", "scanner": "/opt/x/libexec/tdns-scanner"})
	dir := t.TempDir()
	cfg := func(name, service string) string {
		path := filepath.Join(dir, name)
		body := "apiserver:\n   addresses: [ 127.0.0.1:8990 ]\n"
		if service != "" {
			body = "service:\n   name: " + service + "\n" + body
		}
		writeFile(t, path, body)
		return path
	}
	// withInclude is a config file name whose service.name is in the
	// include: file inc, as the daemon reads it.
	withInclude := func(name, inc, service string) string {
		writeFile(t, filepath.Join(dir, inc), "service:\n   name: "+service+"\n")
		path := filepath.Join(dir, name)
		writeFile(t, path, "include:\n   - "+inc+"\napiserver:\n   addresses: [ 127.0.0.1:8990 ]\n")
		return path
	}
	signer := cfg("tdns-signer.yaml", "TDNS-SIGNER")
	// tdns-imr's shape (an imrengine: block, no service: block), named
	// for auth's program.
	imrShaped := filepath.Join(dir, "west-tdns-auth.yaml")
	writeFile(t, imrShaped, "imrengine:\n   active: true\napiserver:\n   addresses: [ 127.0.0.1:8990 ]\n")
	const authBin, signerBin, fromRole = "/opt/x/libexec/tdns-auth", "/opt/x/libexec/tdns-signer", "the auth role's default"
	for _, tc := range []struct {
		name        string
		ad          ApiDetails
		want, wFrom string
	}{
		{"tdns-signer.yaml", ApiDetails{Name: "signer", Role: "auth", ConfigFile: signer}, signerBin, fromConfigName},
		{"tdns-signer2.yaml", ApiDetails{Name: "signer2", Role: "auth", ConfigFile: cfg("tdns-signer2.yaml", "TDNS-AUTH")}, signerBin, fromConfigName},
		{"not read: the name decides", ApiDetails{Name: "signer", Role: "auth", ConfigFile: filepath.Join(dir, "nosuch", "tdns-signer.yaml")}, signerBin, fromConfigName},
		{"command: first", ApiDetails{Name: "signer", Role: "auth", ConfigFile: signer, Command: "/opt/y/tdns-signer"}, "/opt/y/tdns-signer", "its command:"},
		{"tdns-auth2.yaml", ApiDetails{Name: "auth2", Role: "auth", ConfigFile: cfg("tdns-auth2.yaml", "TDNS-SIGNER")}, authBin, fromRole},
		{"sec-tdns-auth.yaml", ApiDetails{Name: "sec", Role: "auth", ConfigFile: cfg("sec-tdns-auth.yaml", "TDNS-AUTH2")}, authBin, fromRole},
		{"another service.name form", ApiDetails{Name: "west", Role: "auth", ConfigFile: cfg("west.yaml", "TDNS-MP-AUTH")}, authBin, fromRole},
		{"the canonical entry", ApiDetails{Name: "auth", Role: "auth", ConfigFile: cfg("tdns-auth.yaml", "TDNS-AUTH")}, authBin, fromRole},
		// Names of no program the tool knows: config add --role auth
		// /etc/tdns/tdns-west.yaml writes an entry west.
		{"tdns-west.yaml", ApiDetails{Name: "west", Role: "auth", ConfigFile: cfg("tdns-west.yaml", "TDNS-AUTH")}, authBin, fromRole},
		{"tdns-ns2.yaml", ApiDetails{Name: "ns2", Role: "auth", ConfigFile: cfg("tdns-ns2.yaml", "TDNS-AUTH")}, authBin, fromRole},
		{"tdns-west.yaml, no service:", ApiDetails{Name: "west", Role: "auth", ConfigFile: cfg("tdns-west2.yaml", "")}, authBin, fromRole},
		{"a service.name of no program", ApiDetails{Name: "west", Role: "auth", ConfigFile: cfg("west3.yaml", "TDNS-WEST")}, authBin, fromRole},
		// An instance's suffix on the role's own program.
		{"service.name TDNS-AUTH-WEST", ApiDetails{Name: "west", Role: "auth", ConfigFile: cfg("west11.yaml", "TDNS-AUTH-WEST")}, authBin, fromRole},
		{"not one: TDNS-SIGNERX-WEST", ApiDetails{Name: "west", Role: "auth", ConfigFile: cfg("west12.yaml", "TDNS-SIGNERX-WEST")}, authBin, fromRole},
		{"not one: mytdns-signer.yaml", ApiDetails{Name: "my", Role: "auth", ConfigFile: cfg("mytdns-signer.yaml", "TDNS-AUTH")}, authBin, fromRole},
		// A letter right before a program's name in a service.name: not
		// that program (programInServiceName).
		{"not one: XTDNS-SIGNER-WEST", ApiDetails{Name: "west", Role: "auth", ConfigFile: cfg("west16.yaml", "XTDNS-SIGNER-WEST")}, authBin, fromRole},
		{"not one: MYTDNS-IMR", ApiDetails{Name: "west", Role: "auth", ConfigFile: cfg("west17.yaml", "MYTDNS-IMR")}, authBin, fromRole},
		// Read as YAML whatever the extension, as the daemons read it.
		{"auth.conf", ApiDetails{Name: "west", Role: "auth", ConfigFile: cfg("auth.conf", "TDNS-AUTH")}, authBin, fromRole},
		// Another role's own.
		{"imr's own", ApiDetails{Name: "imr", Role: "imr", ConfigFile: cfg("tdns-imr.yaml", "TDNS-IMR")}, "/opt/x/bin/tdns-imr", "the imr role's default"},
		// Named for another role's program, but its service.name names
		// the entry's role: config add files it under auth on that
		// (detectDaemonRole), and start runs auth's binary.
		{"another role's program at the end, auth's service.name", ApiDetails{Name: "east", Role: "auth", ConfigFile: cfg("east-tdns-agent.yaml", "TDNS-AUTH")}, authBin, fromRole},
		{"another role's program, auth's service.name", ApiDetails{Name: "agent", Role: "auth", ConfigFile: cfg("tdns-agent.yaml", "TDNS-AUTH2")}, authBin, fromRole},
		// Named for auth's program, but of tdns-imr's shape: config add
		// files it under imr on that, and start runs imr's binary.
		{"auth's program at the end, tdns-imr's shape", ApiDetails{Name: "west", Role: "imr", ConfigFile: imrShaped}, "/opt/x/bin/tdns-imr", "the imr role's default"},
	} {
		got, from, err := launchCommandWith(&tc.ad, "/common")
		if err != nil || got != tc.want || from != tc.wFrom {
			t.Errorf("%s: %q from %q (%v), want %q from %q", tc.name, got, from, err, tc.want, tc.wFrom)
		}
		if strings.HasSuffix(got, "/tdns-auth") && tc.ad.ConfigFile == signer {
			t.Errorf("%s: the signer's config runs tdns-auth", tc.name)
		}
	}

	refusal := func(name, file, why, fix string) string {
		return "entry \"" + name + "\" cannot start its daemon: its config file\n   " + file + "\n" + why + "\n" + fix
	}
	const otherFix = "Fix: set role: %s in the entry, or command: <path to the binary>."
	const signerFix = "Fix: set command: <path to tdns-signer> in the entry."
	for _, tc := range []struct {
		name string
		ad   ApiDetails
		want string
	}{
		{"service.name of the role's other program", ApiDetails{Name: "signer", Role: "auth", ConfigFile: cfg("signer.yaml", "TDNS-SIGNER")},
			"has service.name TDNS-SIGNER: it is tdns-signer's config, and the auth\nrole's binary is tdns-auth.\n" + signerFix},
		{"signer.yaml.bak", ApiDetails{Name: "signer", Role: "auth", ConfigFile: cfg("signer.yaml.bak", "TDNS-SIGNER")},
			"has service.name TDNS-SIGNER: it is tdns-signer's config, and the auth\nrole's binary is tdns-auth.\n" + signerFix},
		{"no extension", ApiDetails{Name: "signer", Role: "auth", ConfigFile: cfg("signer", "TDNS-SIGNER")},
			"has service.name TDNS-SIGNER: it is tdns-signer's config, and the auth\nrole's binary is tdns-auth.\n" + signerFix},
		{"west-tdns-signer.yaml", ApiDetails{Name: "west", Role: "auth", ConfigFile: cfg("west-tdns-signer.yaml", "")},
			"has tdns-signer in its name, but only a config named tdns-signer.yaml\n(or tdns-signer2.yaml) picks that program; the auth role's binary is\ntdns-auth.\n" + signerFix},
		{"another role's program", ApiDetails{Name: "west", Role: "auth", ConfigFile: cfg("tdns-imr.yaml", "TDNS-IMR")},
			"is named for tdns-imr, a daemon of the imr role, but the entry's role is\nauth.\n" + fmt.Sprintf(otherFix, "imr")},
		{"another role's program, under imr", ApiDetails{Name: "auth", Role: "imr", ConfigFile: cfg("tdns-auth.yaml", "TDNS-AUTH")},
			"is named for tdns-auth, a daemon of the auth role, but the entry's role\nis imr.\n" + fmt.Sprintf(otherFix, "auth")},
		{"another role's other program", ApiDetails{Name: "signer", Role: "agent", ConfigFile: signer},
			"is named for tdns-signer, a daemon of the auth role, but the entry's\nrole is agent.\n" + fmt.Sprintf(otherFix, "auth")},
		{"another role's program at the end", ApiDetails{Name: "west", Role: "auth", ConfigFile: cfg("west-tdns-agent.yaml", "")},
			"is named for tdns-agent, a daemon of the agent role, but the entry's\nrole is auth.\n" + fmt.Sprintf(otherFix, "agent")},
		// An instance's suffix after the program in a service.name: still
		// that program's config.
		{"service.name with an instance's suffix", ApiDetails{Name: "west", Role: "auth", ConfigFile: cfg("west.yaml", "TDNS-SIGNER-WEST")},
			"has service.name TDNS-SIGNER-WEST: it is tdns-signer's config, and the\nauth role's binary is tdns-auth.\n" + signerFix},
		{"service.name with digits and a suffix", ApiDetails{Name: "west", Role: "auth", ConfigFile: cfg("west13.yaml", "TDNS-SIGNER2-WEST")},
			"has service.name TDNS-SIGNER2-WEST: it is tdns-signer's config, and the\nauth role's binary is tdns-auth.\n" + signerFix},
		{"service.name with a suffix on both sides", ApiDetails{Name: "west", Role: "auth", ConfigFile: cfg("west14.yaml", "WEST-TDNS-SIGNER-2")},
			"has service.name WEST-TDNS-SIGNER-2: it is tdns-signer's config, and the\nauth role's binary is tdns-auth.\n" + signerFix},
		{"another role's service.name with a suffix", ApiDetails{Name: "west", Role: "auth", ConfigFile: cfg("west15.yaml", "TDNS-IMR-WEST")},
			"has service.name TDNS-IMR-WEST: it is tdns-imr's config, a daemon of the\nimr role, but the entry's role is auth.\n" + fmt.Sprintf(otherFix, "imr")},
		{"another role's service.name", ApiDetails{Name: "west", Role: "auth", ConfigFile: cfg("west4.yaml", "TDNS-SCANNER")},
			"has service.name TDNS-SCANNER: it is tdns-scanner's config, a daemon of\nthe scanner role, but the entry's role is auth.\n" + fmt.Sprintf(otherFix, "scanner")},
		{"not there", ApiDetails{Name: "west", Role: "auth", ConfigFile: filepath.Join(dir, "west5.yaml")},
			"cannot be read (it does not exist), and with no program in its name,\nonly its service.name could tell which binary runs it.\nFix: correct config-file:, or set command: <path to the binary> in the\nentry."},
		// The service.name the daemon reads from an include: file.
		{"service.name from an include", ApiDetails{Name: "west", Role: "auth", ConfigFile: withInclude("west7.yaml", "west7-svc.yaml", "TDNS-SIGNER")},
			"has service.name TDNS-SIGNER: it is tdns-signer's config, and the auth\nrole's binary is tdns-auth.\n" + signerFix},
		{"another role's service.name from an include", ApiDetails{Name: "west", Role: "auth", ConfigFile: withInclude("west8.yaml", "west8-svc.yaml", "TDNS-IMR")},
			"has service.name TDNS-IMR: it is tdns-imr's config, a daemon of the imr\nrole, but the entry's role is auth.\n" + fmt.Sprintf(otherFix, "imr")},
	} {
		got, _, err := launchCommandWith(&tc.ad, "/common")
		want := refusal(tc.ad.Name, tc.ad.ConfigFile, tc.want[:strings.LastIndex(tc.want, "Fix:")-1], tc.want[strings.LastIndex(tc.want, "Fix:"):])
		if err == nil || err.Error() != want || got != "" {
			t.Errorf("%s: %q, %v\nwant the refusal:\n%s", tc.name, got, err, want)
		} else {
			checkWidth(t, "Warning: "+err.Error())
		}
	}

	// A file this user may not read is refused too, the cause kept for
	// config check (which notes it, not warns).
	if os.Geteuid() != 0 {
		unread := cfg("west6.yaml", "TDNS-AUTH")
		if err := os.Chmod(unread, 0); err != nil {
			t.Fatal(err)
		}
		_, _, err := launchCommandWith(&ApiDetails{Name: "west", Role: "auth", ConfigFile: unread}, "/common")
		var u unreadConfig
		if !errors.As(err, &u) || !errors.Is(err, fs.ErrPermission) || !strings.Contains(err.Error(), "cannot be read (permission denied)") {
			t.Errorf("unreadable config: %v", err)
		}
		// An include: this user may not read is the same: the daemon
		// reads it.
		inc := withInclude("west9.yaml", "west9-svc.yaml", "TDNS-AUTH")
		if err := os.Chmod(filepath.Join(dir, "west9-svc.yaml"), 0); err != nil {
			t.Fatal(err)
		}
		_, _, err = launchCommandWith(&ApiDetails{Name: "west", Role: "auth", ConfigFile: inc}, "/common")
		if !errors.As(err, &u) || !errors.Is(err, fs.ErrPermission) {
			t.Errorf("unreadable include: %v, want the refusal with its cause", err)
		}
	}
	// A missing include: is refused, as the daemon would refuse it.
	gone := filepath.Join(dir, "west10.yaml")
	writeFile(t, gone, "include:\n   - nosuch.yaml\n")
	if _, _, err := launchCommandWith(&ApiDetails{Name: "west", Role: "auth", ConfigFile: gone}, "/common"); err == nil || !strings.Contains(err.Error(), "cannot be read (it does not exist)") {
		t.Errorf("missing include: %v, want the refusal", err)
	}

	// config add and start agree on a config named for another role's
	// program whose service.name names auth: config add files it under
	// auth, with a warning, and start runs auth's binary.
	east := filepath.Join(dir, "east-tdns-agent.yaml")
	if da, err := ReadDaemonApi(east, ""); err != nil || da.Role != "auth" {
		t.Errorf("config add of %s: %+v, %v; want role auth", east, da, err)
	}
	// So on one of tdns-imr's shape named for auth's program: imr.
	if da, err := ReadDaemonApi(imrShaped, ""); err != nil || da.Role != "imr" {
		t.Errorf("config add of %s: %+v, %v; want role imr", imrShaped, da, err)
	}
}

// The program decision reads the config file as the daemon gets it, as
// the preflight's load and log check do (configFileProblem): through a
// symlinked directory and "..", the file the kernel opens, not the
// cleaned path's file next to the symlink. A signer's config there runs
// no tdns-auth, whatever the cleaned path's file says; an auth config
// named for another role's program runs auth's binary, and the
// preflight passes on that same file.
func TestLaunchCommandReadsTheConfigAsTheDaemonGetsIt(t *testing.T) {
	withRoleBinaries(t, map[string]string{"auth": "/opt/x/libexec/tdns-auth", "agent": "/opt/x/libexec/tdns-agent"})
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "real", "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(dir, "real", "sub"), filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	const api = "apiserver:\n   addresses: [ 127.0.0.1:8990 ]\n"
	// both writes name's two files: opened, the one the daemon opens
	// (real/name), and cleaned, the one next to the symlink; it returns
	// the path through the symlink.
	both := func(name, opened, cleaned string) string {
		writeFile(t, filepath.Join(dir, "real", name), opened)
		writeFile(t, filepath.Join(dir, name), cleaned)
		return filepath.Join(dir, "link") + "/../" + name
	}

	signer := both("west.yaml", logBlock+"service:\n   name: TDNS-SIGNER\n"+api, logBlock+"service:\n   name: TDNS-AUTH\n"+api)
	want := "entry \"west\" cannot start its daemon: its config file\n   " + signer +
		"\nhas service.name TDNS-SIGNER: it is tdns-signer's config, and the auth\nrole's binary is tdns-auth.\n" +
		"Fix: set command: <path to tdns-signer> in the entry."
	if got, _, err := launchCommandWith(&ApiDetails{Name: "west", Role: "auth", ConfigFile: signer}, "/common"); err == nil || err.Error() != want || got != "" {
		t.Errorf("a signer's config through a symlinked directory: %q, %v\nwant the refusal:\n%s", got, err, want)
	}

	auth := both("tdns-agent.yaml", logBlock+"service:\n   name: TDNS-AUTH\n"+api, "service:\n   name: TDNS-AGENT\n"+api)
	ad := &ApiDetails{Name: "agent", Role: "auth", ConfigFile: auth}
	got, from, err := launchCommandWith(ad, "/common")
	if err != nil || got != "/opt/x/libexec/tdns-auth" || from != "the auth role's default" {
		t.Errorf("an auth config named for tdns-agent through a symlinked directory: %q from %q (%v), want tdns-auth", got, from, err)
	}
	// The --config the daemon gets (daemonStartFlags).
	if err := configFileProblem(ad.Name, []string{"--config", auth}); err != nil {
		t.Errorf("the preflight on %s: %v, want none", auth, err)
	}
}

// A downstream tool's roles know only the programs of the roles it
// drives: tdns-mpcli's signer (Binary tdns-mpsigner) runs tdns-mpsigner
// on tdns-signer.yaml, which is no program of its, and its agent, which
// replaced tdns's, on tdns-agent.yaml; never tdns's tdns-signer or
// tdns-agent. A config named for another of its roles' programs is
// refused.
func TestLaunchCommandInADownstreamTool(t *testing.T) {
	asDownstreamTool(t)
	for _, r := range mpRoles {
		d := roleDaemons[r]
		d.Binary = "/usr/local/libexec/tdns-mp" + r
		roleDaemons[r] = d
	}
	withRoleBinaries(t, map[string]string{"auth": "/usr/local/libexec/tdns-auth"})
	dir := t.TempDir()
	cfg := func(name, service string) string {
		path := filepath.Join(dir, name)
		writeFile(t, path, "service:\n   name: "+service+"\n")
		return path
	}
	for _, tc := range []struct {
		name string
		ad   ApiDetails
		want string
	}{
		{"its own", ApiDetails{Name: "signer", Role: "signer", ConfigFile: cfg("tdns-mpsigner.yaml", "TDNS-MPSIGNER")}, "/usr/local/libexec/tdns-mpsigner"},
		{"its own, an instance", ApiDetails{Name: "mpsigner2", Role: "signer", ConfigFile: cfg("tdns-mpsigner2.yaml", "TDNS-MPSIGNER")}, "/usr/local/libexec/tdns-mpsigner"},
		{"tdns's signer name", ApiDetails{Name: "signer", Role: "signer", ConfigFile: cfg("tdns-signer.yaml", "TDNS-MPSIGNER")}, "/usr/local/libexec/tdns-mpsigner"},
		{"tdns's agent name", ApiDetails{Name: "agent", Role: "agent", ConfigFile: cfg("tdns-agent.yaml", "TDNS-AGENT")}, "/usr/local/libexec/tdns-mpagent"},
	} {
		got, _, err := launchCommandWith(&tc.ad, "")
		if err != nil || got != tc.want {
			t.Errorf("%s: %q (%v), want %q", tc.name, got, err, tc.want)
		}
	}
	_, _, err := launchCommandWith(&ApiDetails{Name: "signer", Role: "signer", ConfigFile: cfg("tdns-mpcombiner.yaml", "TDNS-MPCOMBINER")}, "")
	if err == nil || !strings.Contains(err.Error(), "is named for tdns-mpcombiner, a daemon of the combiner role") {
		t.Errorf("tdns-mpcombiner.yaml under signer: %v, want the refusal", err)
	}
}

// tdns's roles run their binaries where make install and the packages put
// them (as init registered them; TestMain clears them for the other tests).
func TestRolesBinaries(t *testing.T) {
	for role, want := range map[string]string{
		"auth":    "/usr/local/libexec/tdns-auth",
		"agent":   "/usr/local/libexec/tdns-agent",
		"imr":     "/usr/local/bin/tdns-imr",
		"scanner": "/usr/local/libexec/tdns-scanner",
	} {
		if got := initBinaries[role]; got != want {
			t.Errorf("role %s: binary %q, want %q", role, got, want)
		}
	}
	// tdns-signer is tdns-auth's other binary; no other role has one.
	for role, d := range roleDaemons {
		want := []string(nil)
		if role == "auth" {
			want = []string{"tdns-signer"}
		}
		if !slices.Equal(d.AltBinaries, want) {
			t.Errorf("role %s: other binaries %q, want %q", role, d.AltBinaries, want)
		}
	}
	for _, tc := range []struct {
		name string
		d    RoleDaemon
	}{
		{"a path", RoleDaemon{DefaultConfig: "/etc/tdns/tdns-x.yaml", Binary: "/usr/local/libexec/tdns-x", AltBinaries: []string{"libexec/tdns-y"}}},
		{"empty", RoleDaemon{DefaultConfig: "/etc/tdns/tdns-x.yaml", Binary: "/usr/local/libexec/tdns-x", AltBinaries: []string{""}}},
		{"no binary", RoleDaemon{DefaultConfig: "/etc/tdns/tdns-x.yaml", AltBinaries: []string{"tdns-y"}}},
	} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("other binaries, %s: registered", tc.name)
				}
			}()
			RegisterRoleDaemon("altbin", tc.d)
		}()
	}
	defer func() {
		if recover() == nil {
			t.Error("a relative binary was registered")
		}
	}()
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
		env                 []string
	}{
		{"no command", "", "it has no\ncommand:, and neither its role nor common.command names a\nbinary.", nil},
		{"missing binary", filepath.Join(dir, "nosuch", "tdns-auth"), "does not exist.", nil},
		{"not executable", plain, "is not an executable file.", nil},
		// tdns-auth.yaml, the entry's config, is not there.
		{"config file gone", good, "its config file\n   " + filepath.Join(dir, "tdns-auth.yaml") + "\ndoes not exist.\n" + fixConfig, nil},
		// west.yaml, named for no program, is not there: which program
		// runs it cannot be told (roleLaunch).
		{"unread config named for no program", "", "its config file\n   " + filepath.Join(dir, "west.yaml") + "\ncannot be read (it does not exist)",
			[]string{"TDNS_LIFECYCLE_DEFAULT=" + good, "TDNS_LIFECYCLE_CONFIG=west.yaml"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, rc := runRestart(t, "start", append(tc.env, "TDNS_LIFECYCLE_SOCK="+sock, "TDNS_LIFECYCLE_COMMAND="+tc.command)...)
			if rc != 1 || !strings.Contains(out, tc.want) || strings.Contains(out, "Starting new daemon") {
				t.Errorf("exit %d, output:\n%s\nwant exit 1 and %q, before \"Starting new daemon\"", rc, out, tc.want)
			}
			checkWidth(t, out)
		})
	}
}

// A running daemon is left alone by start, as its help says, whatever its
// entry says about the binary or its config file (tdns-auth.yaml, not
// there): they are checked only for a start that will start a process.
// So is the program that runs it: west.yaml, named for no program and
// not there, would be refused (roleLaunch), but nothing is started.
func TestStartLeavesARunningDaemonAlone(t *testing.T) {
	dir := shortSockDir(t)
	good := filepath.Join(dir, "bin", "tdns-auth")
	executable(t, good, 0o755)
	for _, tc := range []struct {
		name, command string
		env           []string
	}{
		{"no command", "", nil},
		{"missing binary", filepath.Join(dir, "nosuch", "tdns-auth"), nil},
		{"config file gone", good, nil},
		{"unread config named for no program", "", []string{"TDNS_LIFECYCLE_DEFAULT=" + good, "TDNS_LIFECYCLE_CONFIG=west.yaml"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sock := filepath.Join(dir, "d.sock")
			os.Remove(sock)
			d := &stoppableDaemon{}
			d.serve(t, sock)
			out, rc := runRestart(t, "start", append(tc.env, "TDNS_LIFECYCLE_SOCK="+sock, "TDNS_LIFECYCLE_COMMAND="+tc.command)...)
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

// When which program runs the config cannot be told (west.yaml, named for
// no program and not there), a status ask that fails for another reason
// than nothing running there (HTTP 403) is said, as when the program is
// known, not hidden behind the launch refusal. Nothing is started.
func TestStartSaysAFailedStatusAskWhenTheProgramIsUnknown(t *testing.T) {
	dir := shortSockDir(t)
	good := filepath.Join(dir, "bin", "tdns-auth")
	executable(t, good, 0o755)
	sock := filepath.Join(dir, "d.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "forbidden", http.StatusForbidden)
	})}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	out, rc := runRestart(t, "start", "TDNS_LIFECYCLE_SOCK="+sock, "TDNS_LIFECYCLE_COMMAND=",
		"TDNS_LIFECYCLE_DEFAULT="+good, "TDNS_LIFECYCLE_CONFIG=west.yaml")
	if rc != 1 || !strings.Contains(out, "there is some other problem") || !strings.Contains(out, "returned HTTP 403: forbidden") ||
		strings.Contains(out, "Starting new daemon") {
		t.Errorf("exit %d, output:\n%s\nwant exit 1 and the HTTP 403 of the status ask", rc, out)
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
	out, rc := runRestart(t, "start", "TDNS_LIFECYCLE_SOCK="+sock, "TDNS_LIFECYCLE_COMMAND=")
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
		{ad, "the auth role's default", missing, "\n(from the auth role's default) does not exist.\n" + fixDefault},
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
