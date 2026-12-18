/*
 * Copyright (c) Johan Stenstam, johani@johani.org
 */
package cli

import (
	"crypto/tls"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	tdns "github.com/johanix/tdns/v2"
)

// testDaemonCommand is the command: of a complete local entry in a test
// that is not about its command: a local entry needs one (entryIncomplete),
// and config check fails one whose program is not an executable file
// (commandProblem). It names a program every test host has; nothing runs it.
const testDaemonCommand = "/bin/sh"

// withCliConfig makes a CLI config of its own the default, so that the
// printed commands carry no --config and what is read of it is the test's.
func withCliConfig(t *testing.T, body string) string {
	t.Helper()
	cfg := filepath.Join(t.TempDir(), "tdns-cli.yaml")
	writeFile(t, cfg, body)
	saved := DefaultCliConfigFile
	t.Cleanup(func() { DefaultCliConfigFile = saved })
	DefaultCliConfigFile = cfg
	return cfg
}

// pingServer is a daemon that answers ping over TLS, and its pin.
func pingServer(t *testing.T) (string, string) {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(tdns.PingResponse{Msg: "pong", Version: "v-test", BootTime: time.Now().Add(-time.Hour), Pings: 1, Pongs: 1})
	}))
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv.URL + "/api/v1", tdns.SPKISHA256(srv.Certificate())
}

// within72 fails the test for each line of out wider than 72 columns.
func within72(t *testing.T, what, out string) {
	t.Helper()
	for _, l := range strings.Split(out, "\n") {
		if len(l) > 72 {
			t.Errorf("%s: %d columns: %q", what, len(l), l)
		}
	}
}

// config list: the verdict on the CLI config first, then a line per entry
// with its verdict; under one that can be used its API and daemon config,
// under one that cannot the config check --name that says why. At most 72
// columns (Johan, 2026-12-16).
func TestConfigListLayout(t *testing.T) {
	withCleanRoleRegistry(t)
	cfg := withCliConfig(t, "")
	url, pin := pingServer(t)
	entries := []ApiDetails{
		{Name: "imr", Role: "imr", ConfigFile: "/etc/tdns/tdns-imr.yaml", Command: testDaemonCommand},
		{Name: "up", BaseURL: url, Pins: []string{pin}, ConfigFile: "/nonexistent/tdns-up.yaml", Command: testDaemonCommand},
		{Name: "tdns-reporter", BaseURL: "https://127.0.0.1:8992/api/v1"},
	}
	vs := entryVerdicts(toolTree(), cfg, entries)
	var sb strings.Builder
	printEntryList(&sb, cfg, vs, true)
	out := sb.String()
	want := "CLI config " + cfg + ": 3 entries, 1 failure.\n\n" +
		"NAME           KIND   VERDICT\n" +
		"imr            imr    ok\n" +
		"   local socket  /etc/tdns/tdns-imr.yaml\n" +
		"up             other  ok\n" +
		"   " + url + "  /nonexistent/tdns-up.yaml\n" +
		"tdns-reporter  other  fail, for details:\n" +
		"   " + ToolName + " config check --name tdns-reporter\n"
	if out != want {
		t.Errorf("config list:\n%s\nwant:\n%s", out, want)
	}
	within72(t, "config list", strings.ReplaceAll(out, cfg, "/etc/tdns/tdns-cli.yaml"))

	// Without --verbose: one line per entry, so the columns line up, and
	// the config check --name for an entry that is not ok once, at the
	// end (Johan, 2026-12-17).
	sb.Reset()
	printEntryList(&sb, cfg, vs, false)
	out = sb.String()
	want = "CLI config " + cfg + ": 3 entries, 1 failure.\n\n" +
		"NAME           KIND   VERDICT\n" +
		"imr            imr    ok\n" +
		"up             other  ok\n" +
		"tdns-reporter  other  fail\n" +
		"\nWhy an entry is not ok, and how to fix it:\n" +
		"   " + cliFor(cfg) + " config check --name <entry>\n"
	if out != want {
		t.Errorf("config list without --verbose:\n%s\nwant:\n%s", out, want)
	}
	within72(t, "config list without --verbose", strings.ReplaceAll(out, cfg, "/etc/tdns/tdns-cli.yaml"))

	// All ok: no closing line.
	sb.Reset()
	printEntryList(&sb, cfg, vs[:2], false)
	if out := sb.String(); strings.Contains(out, "config check --name") || !strings.HasSuffix(out, "up    other  ok\n") {
		t.Errorf("config list, all ok, without --verbose:\n%s", out)
	}

	// With --check: the daemons are asked, and one that does not answer
	// fails too.
	entries = append(entries, ApiDetails{Name: "down", BaseURL: "https://127.0.0.1:1/api/v1", Pins: []string{pin}, ConfigFile: "/nonexistent/tdns-down.yaml", Command: testDaemonCommand})
	vs = entryVerdicts(toolTree(), cfg, entries)
	askDaemons(cfg, vs, entries, testClientPair(t), 5*time.Second)
	sb.Reset()
	printEntryList(&sb, cfg, vs, true)
	if out := sb.String(); !strings.Contains(out, "up             other  ok\n") ||
		!strings.Contains(out, "down           other  fail, for details:\n   "+ToolName+" config check --name down\n") {
		t.Errorf("config list --check:\n%s", out)
	}
}

// config check --name says, verdict first, what config list's verdict on
// the entry is and why, with the command that fixes a failure; one check,
// so the two agree on every entry.
func TestConfigCheckName(t *testing.T) {
	withCleanRoleRegistry(t)
	cfg := withCliConfig(t, "")
	url, pin := pingServer(t)
	entries := []ApiDetails{
		{Name: "up", BaseURL: url, Pins: []string{pin}, ConfigFile: "/nonexistent/tdns-up.yaml", Command: testDaemonCommand},
		{Name: "down", BaseURL: "https://127.0.0.1:1/api/v1", Pins: []string{pin}, ConfigFile: "/nonexistent/tdns-down.yaml", Command: testDaemonCommand},
		{Name: "tdns-kdc", BaseURL: "https://127.0.0.1:8990/api/v1"},
		{Name: "wrongpin", BaseURL: url, Pins: []string{pinOf("other")}, ConfigFile: "/nonexistent/tdns-wrongpin.yaml", Command: testDaemonCommand},
	}
	cc := testClientPair(t)
	check := func(name string) (string, bool) {
		t.Helper()
		var sb strings.Builder
		failed, err := CheckCliEntry(&sb, toolTree(), cfg, entries, name, cc, 5*time.Second)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		within72(t, "config check --name "+name, sb.String())
		return sb.String(), failed
	}

	out, failed := check("up")
	if failed || !strings.HasPrefix(out, "up: ok (TLS") || !strings.Contains(out, "v-test.\n") ||
		!strings.Contains(out, "\nAPI:            "+url+"\n") ||
		!strings.Contains(out, "\nPins:           1, the daemon's certificate matches\n") {
		t.Errorf("up (failed %v):\n%s", failed, out)
	}

	out, failed = check("tdns-kdc")
	// No config-file:, so incomplete, whatever else it lacks: removed
	// and added again, no daemon config guessed (Johan, 2026-12-16).
	want := "tdns-kdc: FAILURE: the entry is incomplete: it has no config-file:; it\n" +
		"was not asked.\n\n" +
		"API:            https://127.0.0.1:8990/api/v1\n" +
		"Daemon config:  none\n" +
		"Pins:           0\n\n" +
		"Remove it from the CLI config, then add it again on the daemon's host:\n" +
		"   " + ToolName + " config add <daemon-config.yaml>\n"
	if !failed || out != want {
		t.Errorf("tdns-kdc (failed %v):\n%s\nwant:\n%s", failed, out, want)
	}

	if out, failed = check("down"); !failed || !strings.HasPrefix(out, "down: FAILURE: connection refused; is the daemon running?\n") {
		t.Errorf("down (failed %v):\n%s", failed, out)
	}
	if out, failed = check("wrongpin"); !failed || !strings.Contains(unwrapCommands(out), "As root on the daemon's host:\n   "+ToolName+" config update wrongpin --repin") {
		t.Errorf("wrongpin (failed %v):\n%s", failed, out)
	}

	var sb strings.Builder
	if _, err := CheckCliEntry(&sb, toolTree(), cfg, entries, "nosuch", cc, time.Second); err == nil ||
		!strings.Contains(err.Error(), `no entry named "nosuch"`) || !strings.Contains(err.Error(), ToolName+" config list") {
		t.Errorf("nosuch: %v", err)
	}

	// config list --check and config check --name agree on every entry.
	vs := entryVerdicts(toolTree(), cfg, entries)
	askDaemons(cfg, vs, entries, cc, 5*time.Second)
	for _, v := range vs {
		out, failed := check(v.Name)
		if failed != v.failed() || !strings.HasPrefix(out, v.Name+": "+v.Verdict) {
			t.Errorf("%s: config list says %s, config check --name:\n%s", v.Name, v.Verdict, out)
		}
	}
}

// shortSocket is a path for a local admin socket in a directory of the
// test's own, short enough for a socket path, with nothing on it.
func shortSocket(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "cli")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return filepath.Join(dir, "d.sock")
}

// Two entries with one name: config list shows the second as a failure
// and points at config check --name, which says so, verdict first, with
// the details of each, and fails.
func TestConfigCheckNameDuplicate(t *testing.T) {
	withCleanRoleRegistry(t)
	cfg := withCliConfig(t, "")
	url, pin := pingServer(t)
	entries := []ApiDetails{
		{Name: "up", BaseURL: url, Pins: []string{pin}, ConfigFile: "/nonexistent/tdns-up.yaml", Command: testDaemonCommand},
		{Name: "up", BaseURL: "https://127.0.0.1:1/api/v1", Pins: []string{pin}, ConfigFile: "/nonexistent/tdns-up2.yaml", Command: testDaemonCommand},
	}
	var sb strings.Builder
	failed, err := CheckCliEntry(&sb, toolTree(), cfg, entries, "up", testClientPair(t), 5*time.Second)
	out := sb.String()
	if err != nil || !failed || !strings.HasPrefix(out, "up: FAILURE: 2 entries have this name; the CLI uses the first and\nignores the others.\n\nup: ok (TLS") ||
		!strings.Contains(out, "\nup: FAILURE: an earlier apiservers entry has the same name") {
		t.Errorf("failed %v, err %v:\n%s", failed, err, out)
	}
	within72(t, "config check --name up", out)
}

// An entry with no config-file: is incomplete (Johan, 2026-12-16): a
// local one with a baseurl:, a bare one and one for another host alike.
// config list fails it and config check --name says so, verdict first,
// with the one fix: remove it and add it again. Its daemon is not asked,
// and no daemon config is guessed for it.
func TestConfigCheckIncompleteEntry(t *testing.T) {
	withCleanRoleRegistry(t)
	cfg := withCliConfig(t, "")
	url, pin := pingServer(t)
	for _, e := range []ApiDetails{
		{Name: "auth", BaseURL: url, Pins: []string{pin}},
		{Name: "auth"},
		{Name: "auth3", Role: "auth", BaseURL: "https://192.0.2.1:8989/api/v1", Pins: []string{pin}},
	} {
		entries := []ApiDetails{e}
		var sb strings.Builder
		printEntryList(&sb, cfg, entryVerdicts(toolTree(), cfg, entries), true)
		if out := sb.String(); !strings.Contains(out, "  fail, for details:\n   "+ToolName+" config check --name "+e.Name+"\n") {
			t.Errorf("%+v: config list:\n%s", e, out)
		}
		sb.Reset()
		failed, err := CheckCliEntry(&sb, toolTree(), cfg, entries, e.Name, testClientPair(t), time.Second)
		out := sb.String()
		first, _, _ := strings.Cut(out, "\n\n")
		if err != nil || !failed || oneLine(first) != e.Name+": FAILURE: the entry is incomplete: it has no config-file:; it was not asked." ||
			!strings.Contains(out, "\nDaemon config:  none\n") ||
			!strings.Contains(out, "\nRemove it from the CLI config, then add it again on the daemon's host:\n   "+ToolName+" config add <daemon-config.yaml>\n") ||
			strings.Contains(out, "--daemon-config") || strings.Contains(out, "/etc/tdns/tdns-auth") {
			t.Errorf("%+v: failed %v, err %v:\n%s", e, failed, err, out)
		}
		within72(t, "config check --name "+e.Name, out)
	}
}

// A local entry needs an explicit command: (Johan, 2026-12-17): one with
// config-file: and pins but no command: is incomplete, removed and added
// again; one whose command: names a program that is not there fails, as
// daemon start could not run it. With a program that is there it is ok.
func TestEntryVerdictsLocalCommand(t *testing.T) {
	withCleanRoleRegistry(t)
	e := ApiDetails{Name: "auth", Role: "auth", BaseURL: "https://127.0.0.1:8989/api/v1", Pins: []string{pinOf("d")},
		ConfigFile: "/nonexistent/tdns-auth.yaml", Command: testDaemonCommand}
	verdict := func(e ApiDetails) entryVerdict {
		t.Helper()
		vs := entryVerdicts(toolTree(), "", []ApiDetails{e})
		if len(vs) != 1 {
			t.Fatalf("%d verdicts", len(vs))
		}
		return vs[0]
	}
	if v := verdict(e); v.Verdict != verdictOK {
		t.Errorf("with command: %s: %+v, want ok", e.Command, v)
	}

	none := e
	none.Command = ""
	if v := verdict(none); v.Verdict != verdictFailure || v.Why != "the entry is incomplete: it has no command:" ||
		v.Fix != "command: "+binaryPlaceholder {
		t.Errorf("no command: %+v, want incomplete, and its command: to add", v)
	}

	gone := e
	gone.Command = filepath.Join(t.TempDir(), "tdns-auth") + " --debug"
	if v := verdict(gone); v.Verdict != verdictFailure || !strings.HasPrefix(v.Why, "its command: ") ||
		!strings.Contains(v.Why, "does not exist") {
		t.Errorf("command: %s: %+v, want its program does not exist", gone.Command, v)
	}

	blanks := e
	blanks.Command = "   "
	if v := verdict(blanks); v.Verdict != verdictFailure || v.Why != "its command: names no program" {
		t.Errorf("command: of blanks: %+v, want it names no program", v)
	}
}

// An entry reached over its daemon's local admin socket alone, with
// nothing listening there (a stopped daemon, as config add leaves it):
// the fix is to start it, not config update, which needs it running.
func TestConfigCheckNameStoppedSocketDaemon(t *testing.T) {
	withCleanRoleRegistry(t)
	cfg := withCliConfig(t, "")
	daemonCfg := filepath.Join(t.TempDir(), "tdns-auth.yaml")
	writeFile(t, daemonCfg, daemonYAML("TDNS-AUTH", "127.0.0.1:8989", "   socket: "+shortSocket(t)+"\n"))
	entries := []ApiDetails{{Name: "auth", Role: "auth", ConfigFile: daemonCfg, Command: testDaemonCommand}}
	var sb strings.Builder
	failed, err := CheckCliEntry(&sb, toolTree(), cfg, entries, "auth", testClientPair(t), 5*time.Second)
	out := sb.String()
	if err != nil || !failed || !strings.HasPrefix(out, "auth: FAILURE: nothing listens on its local admin socket; is the daemon\nrunning?\n") ||
		!strings.Contains(out, "\nTo start it, on the daemon's host:\n   "+ToolName+" auth daemon start\n") || strings.Contains(out, "config update") {
		t.Errorf("failed %v, err %v:\n%s", failed, err, out)
	}
}

// config check --name of a CLI config that is not the default: every
// command it prints names that config, the ones client construction
// gives as well, and each fix is printed once.
func TestConfigCheckNameAdviceNamesCheckedConfig(t *testing.T) {
	withCleanRoleRegistry(t)
	withCliConfig(t, "")
	lab := filepath.Join(t.TempDir(), "lab.yaml")
	writeFile(t, lab, "")
	url, pin := pingServer(t)
	entries := []ApiDetails{
		{Name: "wrongpin", BaseURL: url, Pins: []string{pinOf("other")}, ConfigFile: "/nonexistent/tdns-wrongpin.yaml", Command: testDaemonCommand},
		{Name: "nocert", BaseURL: url, Pins: []string{pin}, ConfigFile: "/nonexistent/tdns-nocert.yaml", Command: testDaemonCommand},
	}
	check := func(name string, cc CliClientConf) string {
		t.Helper()
		var sb strings.Builder
		if failed, err := CheckCliEntry(&sb, toolTree(), lab, entries, name, cc, 5*time.Second); err != nil || !failed {
			t.Errorf("%s: failed %v, err %v", name, failed, err)
		}
		return strings.Join(strings.Fields(unwrapCommands(sb.String())), " ")
	}
	in := cliFor(lab)
	if out := check("wrongpin", testClientPair(t)); strings.Count(out, "config update wrongpin") != 1 || !strings.Contains(out, in+" config update wrongpin --repin") {
		t.Errorf("wrongpin:\n%s", out)
	}
	none := CliClientConf{Cert: "/nonexistent/c.crt", Key: "/nonexistent/c.key"}
	if out := check("nocert", none); !strings.Contains(out, "fix: "+in+" client init") {
		t.Errorf("nocert:\n%s", out)
	}
}

// --timeout covers the whole ask: a local admin socket that takes the
// question of which daemon it is and never answers is given up on in
// time, not after the socket probe's own wait.
func TestAskEntryTimeoutCoversSocket(t *testing.T) {
	sock := shortSocket(t)
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var held []net.Conn
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			held = append(held, c) // read nothing, answer nothing
			mu.Unlock()
		}
	}()
	t.Cleanup(func() {
		ln.Close()
		mu.Lock()
		for _, c := range held {
			c.Close()
		}
		mu.Unlock()
		time.Sleep(100 * time.Millisecond) // the abandoned ask sees the close
	})
	daemonCfg := filepath.Join(t.TempDir(), "tdns-imr.yaml")
	writeFile(t, daemonCfg, daemonYAML("", "127.0.0.1:8085", "   socket: "+sock+"\n"))
	start := time.Now()
	r := askEntry("", ApiDetails{Name: "imr", ConfigFile: daemonCfg}, CliClientConf{}, 200*time.Millisecond)
	if took := time.Since(start); took > 2*time.Second || r.err != "no answer within 200ms" {
		t.Errorf("took %s: %+v", took, r)
	}
}

// A daemon that answers ping with something that is not a ping response
// fails the entry, with the reason; the check goes on to say so.
func TestConfigCheckNameBadPingReply(t *testing.T) {
	withCleanRoleRegistry(t)
	cfg := withCliConfig(t, "")
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("hello"))
	}))
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	entries := []ApiDetails{{Name: "odd", BaseURL: srv.URL + "/api/v1", Pins: []string{tdns.SPKISHA256(srv.Certificate())}, ConfigFile: "/nonexistent/tdns-odd.yaml", Command: testDaemonCommand}}
	var sb strings.Builder
	failed, err := CheckCliEntry(&sb, toolTree(), cfg, entries, "odd", testClientPair(t), 5*time.Second)
	if out := sb.String(); err != nil || !failed || !strings.HasPrefix(out, "odd: FAILURE: the reply to ping is not a ping response") {
		t.Errorf("failed %v, err %v:\n%s", failed, err, out)
	}
}

// A pinned https entry whose daemon answers on its local admin socket:
// ok, and how, but no word of its certificate, which the socket does not
// show. Over TLS it is checked (TestConfigCheckName's up).
func TestConfigCheckNameSocketShowsNoCertificate(t *testing.T) {
	withCleanRoleRegistry(t)
	cfg := withCliConfig(t, "")
	sock := shortSocket(t)
	daemonCfg := filepath.Join(t.TempDir(), "tdns-imr.yaml")
	writeFile(t, daemonCfg, daemonYAML("", "127.0.0.1:8085", "   socket: "+sock+"\n"))
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/ping") {
			json.NewEncoder(w).Encode(tdns.PingResponse{Msg: "pong", Version: "v-test", BootTime: time.Now().Add(-time.Hour), Pings: 1, Pongs: 1})
			return
		}
		json.NewEncoder(w).Encode(tdns.ConfigResponse{ConfigFile: daemonCfg})
	})}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	entries := []ApiDetails{{Name: "imr", Role: "imr", BaseURL: "https://127.0.0.1:8085/api/v1", Pins: []string{pinOf("x")}, ConfigFile: daemonCfg, Command: testDaemonCommand}}
	var sb strings.Builder
	failed, err := CheckCliEntry(&sb, toolTree(), cfg, entries, "imr", testClientPair(t), 5*time.Second)
	if out := sb.String(); err != nil || failed || !strings.HasPrefix(out, "imr: ok ("+sock+")") ||
		!strings.Contains(out, "\nPins:           1\n") {
		t.Errorf("failed %v, err %v:\n%s", failed, err, out)
	}
}

// A command: whose --config names another file than the entry's
// config-file: fails the verdict, as start refuses it; one that names the
// same file, or none, passes (CodeRabbit on #1363).
func TestCommandProblemTakesTheConfigFile(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "tdns-auth")
	executable(t, bin, 0o755)
	main := filepath.Join(dir, "main.yaml")
	for _, tc := range []struct {
		command string
		bad     bool
	}{
		{bin + " --config " + filepath.Join(dir, "other.yaml"), true},
		{bin + " --config " + main, false},
		{bin, false},
		{"tdns-auth", true},
	} {
		p := commandProblem(ApiDetails{Name: "auth", ConfigFile: main, Command: tc.command})
		if (p != "") != tc.bad {
			t.Errorf("command: %s: %q; want a problem %v", tc.command, p, tc.bad)
		}
	}
}

// Two checks at once, of two CLI configs: each daemon's verdict names the
// CLI config its own check read, though the other check runs while that
// daemon's client is built. The checked config is passed to client
// construction; no global is swapped for it (CodeRabbit on #1363).
func TestConcurrentChecksNameTheirOwnConfig(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "cli") // short: a socket path has a limit
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	savedDir, savedTCP := tdns.DefaultApiSocketDir, ForceTCP
	t.Cleanup(func() { tdns.DefaultApiSocketDir, ForceTCP = savedDir, savedTCP })
	tdns.DefaultApiSocketDir, ForceTCP = dir, false

	// Each check's daemon holds the question of which config it runs
	// until the test lets it answer: another daemon's. The entry is then
	// built for TCP, where it has no pin: the refusal names the fix, a
	// config update in the checked CLI config.
	type check struct {
		cli              string
		e                ApiDetails
		v                []entryVerdict
		arrived, release chan struct{}
		done             chan struct{}
	}
	mk := func(name, port string) *check {
		c := &check{
			cli:     filepath.Join(dir, name+"-cli.yaml"),
			v:       []entryVerdict{{Verdict: verdictOK}},
			arrived: make(chan struct{}),
			release: make(chan struct{}),
			done:    make(chan struct{}),
		}
		daemon := filepath.Join(dir, name+".yaml")
		writeFile(t, daemon, daemonYAML("", "127.0.0.1:"+port, ""))
		c.e = ApiDetails{Name: "imr", BaseURL: "https://127.0.0.1:" + port + "/api/v1", ConfigFile: daemon}
		ln, err := net.Listen("unix", tdns.ApiSocketPath("", daemon))
		if err != nil {
			t.Fatal(err)
		}
		var once sync.Once
		srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			once.Do(func() {
				c.arrived <- struct{}{}
				<-c.release
			})
			json.NewEncoder(w).Encode(tdns.ConfigResponse{ConfigFile: "/etc/tdns/other.yaml"})
		})}
		go srv.Serve(ln)
		t.Cleanup(func() { srv.Close() })
		return c
	}
	run := func(c *check) {
		go func() {
			askDaemons(c.cli, c.v, []ApiDetails{c.e}, CliClientConf{}, 10*time.Second)
			close(c.done)
		}()
	}
	wait := func(ch chan struct{}, what string) {
		t.Helper()
		select {
		case <-ch:
		case <-time.After(10 * time.Second):
			t.Fatalf("no %s within 10s", what)
		}
	}
	a, b := mk("a", "8085"), mk("b", "8086")
	run(a)
	wait(a.arrived, "question from a's check")
	run(b)
	wait(b.arrived, "question from b's check")
	// a's client is built while b's check runs.
	close(a.release)
	wait(a.done, "end of a's check")
	close(b.release)
	wait(b.done, "end of b's check")
	for _, c := range []*check{a, b} {
		if got := c.v[0].Why; !strings.Contains(got, cliFor(c.cli)+" config update imr --cert") {
			t.Errorf("check of %s: %q; want the fix in that CLI config", c.cli, got)
		}
	}
}

// A local entry whose command: is all it lacks is told to add it in
// place, from its daemon config's service.binary, not to be removed and
// added again (CodeRabbit on #1363).
func TestIncompleteRefusalAddsTheCommandInPlace(t *testing.T) {
	cfg := filepath.Join(t.TempDir(), "tdns-auth.yaml")
	writeFile(t, cfg, "service:\n   binary: /usr/local/libexec/tdns-auth\napiserver:\n   addresses: [ 127.0.0.1:1 ]\n")
	e := ApiDetails{Name: "auth", Role: "auth", ConfigFile: cfg}
	err := incompleteRefusal("", e, entryIncomplete(e))
	if s := err.Error(); !strings.Contains(s, "command: /usr/local/libexec/tdns-auth") || strings.Contains(s, "Remove it") {
		t.Errorf("got:\n%s\nwant the command: line to add, and no removal", s)
	}
	writeFile(t, cfg, "apiserver:\n   addresses: [ 127.0.0.1:1 ]\n")
	if s := incompleteRefusal("", e, entryIncomplete(e)).Error(); !strings.Contains(s, "command: "+binaryPlaceholder) {
		t.Errorf("no service.binary:\n%s\nwant the placeholder", s)
	}
}

// CodeRabbit on #1361: an entry that names its daemon's socket in its
// baseurl (unix://), with nothing there (a stopped daemon leaves no
// socket): the fix is to start it, as for an entry with no baseurl.
func TestConfigCheckNameStoppedUnixURL(t *testing.T) {
	withCleanRoleRegistry(t)
	cfg := withCliConfig(t, "")
	sock := shortSocket(t)
	daemonCfg := filepath.Join(t.TempDir(), "tdns-auth.yaml")
	writeFile(t, daemonCfg, daemonYAML("TDNS-AUTH", "127.0.0.1:8989", "   socket: "+sock+"\n"))
	entries := []ApiDetails{{Name: "auth", Role: "auth", BaseURL: "unix://" + sock, ConfigFile: daemonCfg, Command: testDaemonCommand}}
	var sb strings.Builder
	failed, err := CheckCliEntry(&sb, toolTree(), cfg, entries, "auth", testClientPair(t), 5*time.Second)
	out := sb.String()
	if err != nil || !failed || !strings.Contains(out, "is the daemon\nrunning?") ||
		!strings.Contains(out, "\nTo start it, on the daemon's host:\n   "+ToolName+" auth daemon start\n") {
		t.Errorf("failed %v, err %v:\n%s", failed, err, out)
	}
}

// CodeRabbit on #1361: an entry refused at an address its daemon config
// no longer lists: the daemon may well run, on the address its config
// lists, so the fix is the entry's (--repin, as ping says), not a start.
func TestConfigCheckNameStaleAddressRefused(t *testing.T) {
	withCleanRoleRegistry(t)
	cfg := withCliConfig(t, "")
	daemonCfg := filepath.Join(t.TempDir(), "tdns-auth.yaml")
	writeFile(t, daemonCfg, daemonYAML("TDNS-AUTH", "127.0.0.1:8989", "   socket: "+shortSocket(t)+"\n"))
	entries := []ApiDetails{{Name: "auth", Role: "auth", BaseURL: "https://127.0.0.1:1/api/v1", Pins: []string{pinOf("auth")}, ConfigFile: daemonCfg, Command: testDaemonCommand}}
	var sb strings.Builder
	failed, err := CheckCliEntry(&sb, toolTree(), cfg, entries, "auth", testClientPair(t), 5*time.Second)
	out := sb.String()
	if err != nil || !failed || !strings.Contains(out, "127.0.0.1:1") || !strings.Contains(out, "127.0.0.1:8989") ||
		!strings.Contains(out, "config update auth --repin") || strings.Contains(out, "daemon start") {
		t.Errorf("failed %v, err %v:\n%s", failed, err, out)
	}
}

// CodeRabbit on #1361: a warning that carries the command that fixes it
// (a stale address, client construction's) keeps the command as
// commandLines laid it out: not flattened and rewrapped as prose.
func TestEntryDetailsWarningKeepsItsCommand(t *testing.T) {
	fix := commandLines(ToolName+" --config '/tmp/lab  config.yaml' config update auth --repin", 3)
	warn := strings.Join(wrapText("auth: its address 127.0.0.1:1 is not one /etc/tdns/tdns-auth.yaml lists (127.0.0.1:8989), so the local admin socket is used. This fixes the entry:", 63), "\n") + "\n" + fix
	var sb strings.Builder
	printEntryDetails(&sb, entryVerdict{Name: "auth", Verdict: verdictOK, Asked: true, Why: "(local socket)", Warning: warn}, nil)
	out := sb.String()
	if !strings.Contains(out, "\nWarning: auth: its address") || !strings.Contains(out, "\n"+fix+"\n") {
		t.Errorf("want the fix as laid out:\n%s\ngot:\n%s", fix, out)
	}
	within72(t, "config check --name", out)
}
