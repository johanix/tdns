/*
 * Copyright (c) Johan Stenstam, johani@johani.org
 */

package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/spf13/cobra"

	tdns "github.com/johanix/tdns/v2"
)

// daemon start, stop and restart, and the client commands, act on the
// role's entry and nothing else. With no entry they refuse with
// GetApiClient's refusal, as every command that talks to the role's daemon
// does, before any daemon is asked anything: no entry, no communication
// (Johan, 2026-12-07). Before, a role with no entry fell back to the local
// admin socket of the role's default daemon config, and start and restart
// took the auth entry for a role with no client key. The client commands
// still reach a daemon the CLI config has no entry for when --daemon-config
// names its config: that is the explicit way.
//
// The commands exit, so they run in a child process (TestLifecycleChild).
// Every daemon record points into a temporary directory, and the daemons
// there are fakes on local sockets: nothing can reach a daemon of this host.

const (
	lifecycleChildEnv = "TDNS_CLI_LIFECYCLE_CHILD" // the child's setup
	lifecycleDirEnv   = "TDNS_CLI_LIFECYCLE_DIR"   // its daemon configs
	lifecycleArgsEnv  = "TDNS_CLI_LIFECYCLE_ARGS"  // its command line
)

// lifecycleRun is what one command printed, and its exit status.
type lifecycleRun struct {
	stdout, stderr string
	code           int
}

// runLifecycle runs the command args (auth daemon stop, auth client list) in
// a child process,
// with the CLI config entries of setup (TestLifecycleChild) and the daemon
// configs in dir.
func runLifecycle(t *testing.T, dir, setup string, args ...string) lifecycleRun {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestLifecycleChild$")
	cmd.Env = append(os.Environ(), lifecycleChildEnv+"="+setup, lifecycleDirEnv+"="+dir,
		lifecycleArgsEnv+"="+strings.Join(args, " "))
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	r := lifecycleRun{}
	if err := cmd.Run(); err != nil {
		var ee *exec.ExitError
		if !errors.As(err, &ee) {
			t.Fatalf("%s: %v", strings.Join(args, " "), err)
		}
		r.code = ee.ExitCode()
	}
	r.stdout, r.stderr = out.String(), errOut.String()
	return r
}

// TestLifecycleChild is the child process of the lifecycle and client
// command tests. Without lifecycleChildEnv it does nothing. With it, it
// points every daemon record into the directory lifecycleDirEnv names,
// builds the CLI config's entries for the setup, runs the command and
// exits. auth has its daemon and client commands, watcher (a role
// registered nowhere) its daemon commands, and scanner is tdns-cli's own
// scanner tree, with the client commands added, which tdns-cli does not
// wire. The setups:
//
//	none              no entries at all
//	old-name          an entry tdns-auth, the auth entry's old name
//	auth              an auth entry, with config-file: and command:
//	instance          the instance auth2, with config-file: and command:,
//	                  and no baseurl
//	instance-gone     auth2 has its command tree, but the CLI config the
//	                  clients are built from has no entry for it
//	scanner           a scanner entry, with config-file: and no baseurl
//	scanner-old-name  an entry tdns-scanner, the scanner entry's old name
func TestLifecycleChild(t *testing.T) {
	setup := os.Getenv(lifecycleChildEnv)
	if setup == "" {
		return
	}
	dir := os.Getenv(lifecycleDirEnv)
	if dir == "" {
		t.Fatal("no directory for the daemon configs")
	}
	for _, r := range slices.Clone(roleDaemonOrder) {
		RegisterRoleDaemon(r, RoleDaemon{DefaultConfig: filepath.Join(dir, "tdns-"+r+".yaml")})
	}
	daemon := filepath.Join(dir, "daemon.sh")
	auth2 := ApiDetails{Name: "auth2", Role: "auth", ConfigFile: filepath.Join(dir, "tdns-auth2.yaml"), Command: daemon}
	var wired, entries []ApiDetails
	switch setup {
	case "none":
	case "old-name":
		entries = []ApiDetails{{Name: "tdns-auth", ConfigFile: filepath.Join(dir, "tdns-auth.yaml"), Command: daemon}}
	case "auth":
		entries = []ApiDetails{{Name: "auth", ConfigFile: filepath.Join(dir, "tdns-auth.yaml"), Command: daemon}}
	case "instance":
		wired, entries = []ApiDetails{auth2}, []ApiDetails{auth2}
	case "instance-gone":
		wired = []ApiDetails{auth2}
	case "scanner":
		entries = []ApiDetails{{Name: "scanner", Role: "scanner", ConfigFile: filepath.Join(dir, "tdns-scanner.yaml")}}
	case "scanner-old-name":
		entries = []ApiDetails{{Name: "tdns-scanner", ConfigFile: filepath.Join(dir, "tdns-scanner.yaml")}}
	default:
		t.Fatalf("no setup %q", setup)
	}

	root := &cobra.Command{Use: ToolName, SilenceUsage: true, SilenceErrors: true}
	root.InitDefaultHelpCmd()
	root.InitDefaultCompletionCmd()
	for _, role := range []string{"auth", "watcher"} { // watcher: no RegisterRole anywhere
		c := TagRole(&cobra.Command{Use: role}, role)
		c.AddCommand(NewDaemonCmd(role))
		if role == "auth" {
			c.AddCommand(NewClientCmd(role))
		}
		root.AddCommand(c)
	}
	ScannerCmd.AddCommand(NewClientCmd("scanner"))
	root.AddCommand(ScannerCmd)
	if w := WireInstanceTrees(root, wired); len(w) > 0 {
		t.Fatalf("wiring: %v", w)
	}
	if err := InitApiClients(&CliConf{File: DefaultCliConfigFile, ApiServers: entries}); err != nil {
		t.Fatal(err)
	}
	root.SetArgs(strings.Fields(os.Getenv(lifecycleArgsEnv)))
	if err := root.Execute(); err != nil {
		os.Stderr.WriteString("cobra: " + err.Error() + "\n")
		os.Exit(2)
	}
	os.Exit(0)
}

// lifecycleDaemon is a fake daemon on a local admin socket. It records every
// request. Asked which config it runs, it does not say, so no entry takes
// it for its client, unless it was told what it is (runAs); it takes status
// ("ok") and stop ("stopping"), ping, and /access: every change is added to
// its access file, as the daemon writes its own (setAccess), and the answer
// is its verdict.
type lifecycleDaemon struct {
	mu     sync.Mutex
	seen   []string // per request: path, body and the config it named
	access string   // its access file, or "" for none
	name   string   // the daemon it says it is in a ping (runAs)
	runs   string   // the config it says it runs (runAs), or "" for none
}

// runAs makes the daemon say it is name (tdns-scanner), running the config
// cfg: an entry whose config-file: is cfg then takes its socket.
func (d *lifecycleDaemon) runAs(name, cfg string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.name, d.runs = name, cfg
}

// setAccess makes path the daemon's access file.
func (d *lifecycleDaemon) setAccess(path string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.access = path
}

func newLifecycleDaemon(t *testing.T, sock string) *lifecycleDaemon {
	t.Helper()
	d := &lifecycleDaemon{}
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{ReadHeaderTimeout: 10 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		d.mu.Lock()
		d.seen = append(d.seen, r.URL.Path+" "+string(bytes.TrimSpace(body))+" "+r.Header.Get(tdns.ExpectConfigFileHeader))
		access, name, runs := d.access, d.name, d.runs
		d.mu.Unlock()
		if r.URL.Path == "/api/v1/access" {
			var ap tdns.AccessPost
			json.Unmarshal(body, &ap)
			if ap.Command != "list" && access != "" {
				if f, err := os.OpenFile(access, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600); err == nil {
					f.Write(append(body, '\n'))
					f.Close()
				}
			}
			json.NewEncoder(w).Encode(tdns.AccessResponse{Msg: "The daemon did " + ap.Command + "."})
			return
		}
		if r.URL.Path == "/api/v1/config" {
			if runs != "" {
				json.NewEncoder(w).Encode(tdns.ConfigResponse{ConfigFile: runs})
				return
			}
			json.NewEncoder(w).Encode(tdns.ConfigResponse{Error: true, ErrorMsg: "not saying"})
			return
		}
		if r.URL.Path == "/api/v1/ping" {
			json.NewEncoder(w).Encode(tdns.PingResponse{Msg: "pong", Daemon: name, ServerHost: "testhost",
				Pings: 1, Pongs: 1, Time: time.Now(), BootTime: time.Now()})
			return
		}
		var cp tdns.CommandPost
		json.Unmarshal(body, &cp)
		status := "ok"
		if cp.Command == "stop" {
			status = "stopping"
		}
		json.NewEncoder(w).Encode(tdns.CommandResponse{Status: status})
	})}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	return d
}

// take returns the requests since the last call, and forgets them.
func (d *lifecycleDaemon) take() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	s := d.seen
	d.seen = nil
	return s
}

// lifecycleDir is a directory with the daemon configs of auth (the auth
// record's default, after TestLifecycleChild) and auth2, each with its
// socket there, and daemon.sh, a stand-in daemon that writes its arguments
// to "started" and exits.
func lifecycleDir(t *testing.T) (dir, authSock, auth2Sock string) {
	t.Helper()
	dir = shortSockDir(t)
	authSock, auth2Sock = filepath.Join(dir, "a.sock"), filepath.Join(dir, "a2.sock")
	writeFile(t, filepath.Join(dir, "tdns-auth.yaml"), daemonYAML("TDNS-AUTH", "127.0.0.1:8989", "   socket: "+authSock+"\n"+logBlock))
	writeFile(t, filepath.Join(dir, "tdns-auth2.yaml"), daemonYAML("TDNS-AUTH", "127.0.0.1:8995", "   socket: "+auth2Sock+"\n"+logBlock))
	script := "#!/bin/sh\necho \"$@\" > " + filepath.Join(dir, "started") + "\n"
	if err := os.WriteFile(filepath.Join(dir, "daemon.sh"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	return dir, authSock, auth2Sock
}

// refused checks that r is a refusal: exit 1, nothing on stdout, stderr
// holding each of want (its words, across line breaks), and no line of
// stderr over 72 columns.
func refused(t *testing.T, what string, r lifecycleRun, want ...string) {
	t.Helper()
	if r.code != 1 || r.stdout != "" {
		t.Errorf("%s: exit %d, stdout %q, stderr %q; want exit 1 and nothing on stdout", what, r.code, r.stdout, r.stderr)
	}
	// The words, whatever the line breaks: a message is wrapped at 72.
	said := strings.Join(strings.Fields(r.stderr), " ")
	for _, w := range want {
		if !strings.Contains(said, w) {
			t.Errorf("%s: stderr does not say %q:\n%s", what, w, r.stderr)
		}
	}
	for _, line := range strings.Split(r.stderr, "\n") {
		if len(line) > 72 {
			t.Errorf("%s: line of %d columns: %q", what, len(line), line)
		}
	}
}

// noEntryRefusal is the whole refusal for auth with no entry, as the child
// prints it for every command that talks to auth's daemon (GetApiClient's
// missing entry): the config add names no file, not even the auth record's
// default config in dir, but the placeholder (Johan, 2026-12-17: no
// guessing of paths).
func noEntryRefusal(string) string {
	return "Error: not connecting to auth: the CLI config " + DefaultCliConfigFile + "\n" +
		"has no entry named \"auth\".\nFix:\n   " + ToolName + " config add " +
		daemonConfigPlaceholder + "\n"
}

// No entry for the role: start, stop and restart refuse as every command
// that talks to the role's daemon does (GetApiClient's missing entry, with
// the config add that makes it), and the daemon on the socket of the role's
// default config gets no request. Before, it got the stop.
func TestLifecycleWithNoEntryRefuses(t *testing.T) {
	dir, authSock, _ := lifecycleDir(t)
	d := newLifecycleDaemon(t, authSock)
	want := noEntryRefusal(dir)
	for _, sub := range []string{"start", "stop", "restart"} {
		r := runLifecycle(t, dir, "none", "auth", "daemon", sub)
		refused(t, "auth daemon "+sub, r)
		if r.stderr != want {
			t.Errorf("auth daemon %s, no entry:\n%s\nwant:\n%s", sub, r.stderr, want)
		}
		if seen := d.take(); len(seen) > 0 {
			t.Errorf("auth daemon %s with no entry asked the daemon: %q", sub, seen)
		}
		t.Logf("auth daemon %s, no auth entry (exit %d):\n%s", sub, r.code, r.stderr)
	}
	if _, err := os.Stat(filepath.Join(dir, "started")); err == nil {
		t.Error("a daemon was started")
	}
}

// An entry under the auth entry's old name is no entry: the refusal says to
// rename it, and its daemon gets no request.
func TestLifecycleWithAnOldNamedEntrySaysRename(t *testing.T) {
	dir, authSock, _ := lifecycleDir(t)
	d := newLifecycleDaemon(t, authSock)
	for _, sub := range []string{"start", "stop", "restart"} {
		r := runLifecycle(t, dir, "old-name", "auth", "daemon", sub)
		refused(t, "auth daemon "+sub, r, `names it "tdns-auth"`, "Fix:", ToolName+" config update tdns-auth --rename auth")
		if seen := d.take(); len(seen) > 0 {
			t.Errorf("auth daemon %s with an old-named entry asked the daemon: %q", sub, seen)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "started")); err == nil {
		t.Error("a daemon was started")
	}
}

// A role with no client key (watcher, registered nowhere) is the
// unknown-role error GetApiClient gives. Before, start and restart took the
// auth entry: its command:, its config-file: and its daemon's socket.
func TestLifecycleOfAnUnknownRoleIsAnError(t *testing.T) {
	dir, authSock, _ := lifecycleDir(t)
	d := newLifecycleDaemon(t, authSock)
	for _, sub := range []string{"start", "stop", "restart"} {
		r := runLifecycle(t, dir, "auth", "watcher", "daemon", sub)
		refused(t, "watcher daemon "+sub, r)
		if r.stderr != "Error: unknown role: watcher\n" {
			t.Errorf("watcher daemon %s: stderr %q", sub, r.stderr)
		}
		if seen := d.take(); len(seen) > 0 {
			t.Errorf("watcher daemon %s asked the auth daemon: %q", sub, seen)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "started")); err == nil {
		t.Error("the auth entry's command was started")
	}
}

// An instance whose entry the CLI config the clients come from does not
// have gets GetApiClient's refusal too, and its daemon no request. This
// one passes on the code before the change as well (the instance has no
// daemon record, so its socket could not be found): it guards against a
// regression.
func TestLifecycleOfAnInstanceWithNoEntryRefuses(t *testing.T) {
	dir, authSock, auth2Sock := lifecycleDir(t)
	d, d2 := newLifecycleDaemon(t, authSock), newLifecycleDaemon(t, auth2Sock)
	for _, sub := range []string{"start", "stop", "restart"} {
		r := runLifecycle(t, dir, "instance-gone", "auth2", "daemon", sub)
		refused(t, "auth2 daemon "+sub, r, `has no entry`, `named "auth2"`)
		if seen := append(d.take(), d2.take()...); len(seen) > 0 {
			t.Errorf("auth2 daemon %s with no entry asked a daemon: %q", sub, seen)
		}
		t.Logf("auth2 daemon %s, no auth2 entry (exit %d):\n%s", sub, r.code, r.stderr)
	}
	if _, err := os.Stat(filepath.Join(dir, "started")); err == nil {
		t.Error("a daemon was started")
	}
}

// An entry whose API client cannot be built (no baseurl, and its daemon's
// socket not usable as its client) still reaches its daemon's local admin
// socket: there is an entry. stop gets to the daemon, naming the entry's
// config; start, with no daemon running, starts the entry's command: on its
// config-file:.
func TestLifecycleOfAnEntryWithNoClientUsesItsSocket(t *testing.T) {
	dir, _, auth2Sock := lifecycleDir(t)
	auth2Cfg := filepath.Join(dir, "tdns-auth2.yaml")
	d2 := newLifecycleDaemon(t, auth2Sock)
	r := runLifecycle(t, dir, "instance", "auth2", "daemon", "stop")
	if r.code != 0 || !strings.Contains(r.stdout, "acknowledged stop") {
		t.Errorf("auth2 daemon stop: exit %d, stdout %q, stderr %q", r.code, r.stdout, r.stderr)
	}
	seen := d2.take()
	if len(seen) == 0 || !strings.HasPrefix(seen[len(seen)-1], "/api/v1/command ") ||
		!strings.Contains(seen[len(seen)-1], `"stop"`) || !strings.HasSuffix(seen[len(seen)-1], " "+auth2Cfg) {
		t.Errorf("auth2's daemon got %q, want the stop naming %s", seen, auth2Cfg)
	}

	// No daemon running (Johan's case of 2026-11-27): start starts it.
	dir, _, _ = lifecycleDir(t)
	auth2Cfg = filepath.Join(dir, "tdns-auth2.yaml")
	r = runLifecycle(t, dir, "instance", "auth2", "daemon", "start", "-W", "1")
	if !strings.Contains(r.stdout, "Starting new daemon") {
		t.Errorf("auth2 daemon start: exit %d, stdout %q, stderr %q", r.code, r.stdout, r.stderr)
	}
	started, err := os.ReadFile(filepath.Join(dir, "started"))
	if err != nil || strings.TrimSpace(string(started)) != "--config "+auth2Cfg {
		t.Errorf("the daemon was started with %q (%v), want --config %s", started, err, auth2Cfg)
	}
}

// clientCommands are the client commands, each with the arguments it needs
// to get as far as the daemon.
var clientCommands = [][]string{
	{"add", "anna", "--pin", pinOf("anna"), "--role", "read-write"},
	{"disable", "anna"},
	{"enable", "anna"},
	{"set-role", "anna", "read-only"},
	{"list"},
}

// No entry for auth and no --daemon-config: every client command refuses
// with GetApiClient's refusal, exit 1, the same text as daemon stop and
// every command that talks to auth's daemon. The daemon of the auth
// record's default config gets no request, and its access file is not
// created. Before, each command went to that daemon over its socket.
func TestClientCommandsWithNoEntryRefuse(t *testing.T) {
	dir, authSock, _ := lifecycleDir(t)
	d := newLifecycleDaemon(t, authSock)
	access := tdns.ApiAccessFilePath("", filepath.Join(dir, "tdns-auth.yaml"))
	d.setAccess(access)
	want := noEntryRefusal(dir)
	for _, args := range clientCommands {
		what := "auth client " + strings.Join(args, " ")
		r := runLifecycle(t, dir, "none", append([]string{"auth", "client"}, args...)...)
		refused(t, what, r)
		if r.stderr != want {
			t.Errorf("%s, no entry:\n%s\nwant:\n%s", what, r.stderr, want)
		}
		if seen := d.take(); len(seen) > 0 {
			t.Errorf("%s with no entry asked the daemon: %q", what, seen)
		}
		t.Logf("%s, no auth entry (exit %d):\n%s", what, r.code, r.stderr)
	}
	if _, err := os.Stat(access); err == nil {
		t.Errorf("the access file %s was created", access)
	}
}

// An entry under auth's old name is no entry: every client command says to
// rename it, and its daemon gets no request.
func TestClientCommandsWithAnOldNamedEntrySayRename(t *testing.T) {
	dir, authSock, _ := lifecycleDir(t)
	d := newLifecycleDaemon(t, authSock)
	access := tdns.ApiAccessFilePath("", filepath.Join(dir, "tdns-auth.yaml"))
	d.setAccess(access)
	for _, args := range clientCommands {
		what := "auth client " + strings.Join(args, " ")
		r := runLifecycle(t, dir, "old-name", append([]string{"auth", "client"}, args...)...)
		refused(t, what, r, `names it "tdns-auth"`, "Fix:", ToolName+" config update tdns-auth --rename auth")
		if seen := d.take(); len(seen) > 0 {
			t.Errorf("%s with an old-named entry asked the daemon: %q", what, seen)
		}
	}
	if _, err := os.Stat(access); err == nil {
		t.Errorf("the access file %s was created", access)
	}
}

// --daemon-config names the daemon, entry or not: with no entry, each
// client command reaches the daemon of that config, naming it, as before.
// With the auth entry and no --daemon-config, the entry's config-file:
// names it, as before.
func TestClientCommandsReachTheDaemonTheyAreGiven(t *testing.T) {
	dir, authSock, _ := lifecycleDir(t)
	authCfg := filepath.Join(dir, "tdns-auth.yaml")
	d := newLifecycleDaemon(t, authSock)
	for _, tc := range []struct {
		setup string
		extra []string
	}{
		{"none", []string{"--daemon-config", authCfg}},
		{"auth", nil},
	} {
		for _, args := range clientCommands {
			args = append(append([]string{"auth", "client"}, args...), tc.extra...)
			what := strings.Join(args, " ") + " (" + tc.setup + ")"
			r := runLifecycle(t, dir, tc.setup, args...)
			if r.code != 0 || !strings.HasPrefix(r.stdout, "The daemon did "+args[2]+".") {
				t.Errorf("%s: exit %d, stdout %q, stderr %q", what, r.code, r.stdout, r.stderr)
			}
			seen := d.take()
			if len(seen) != 1 || !strings.HasPrefix(seen[0], "/api/v1/access ") || !strings.HasSuffix(seen[0], " "+authCfg) {
				t.Errorf("%s: the daemon got %q, want one /access naming %s", what, seen, authCfg)
			}
		}
	}
}
