package cli

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"
)

// ------------------------------------------------------------------ prep

// config remote prep makes the remote-op pair next to the operator's own
// pair (in ~/.config/tdns/certs for anyone but root), and no other file;
// run again it keeps the pair and prints the same pin. Both times it
// prints the config remote create for the daemon's host, with the
// placeholder for the daemon config, as the design shows it.
func TestRemotePrepMakesThePairOnce(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("as root the pair goes to /etc/tdns/certs")
	}
	// Short, so that the paths fit in 72 columns as printed.
	home, err := os.MkdirTemp("/tmp", "h")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(home) })
	t.Setenv("HOME", home)
	dir := filepath.Join(home, ".config", "tdns", "certs")
	cert, key := remoteOpPaths()
	if cert != filepath.Join(dir, "remote-op.crt") || key != filepath.Join(dir, "remote-op.key") {
		t.Fatalf("remoteOpPaths = %s, %s; want them in %s", cert, key, dir)
	}
	prep := func() string {
		c := newRemotePrepCmd()
		return captureStdout(t, func() { c.Run(c, nil) })
	}
	first := prep()
	data, err := os.ReadFile(cert)
	if err != nil {
		t.Fatalf("no pair after prep: %v\n%s", err, first)
	}
	pin, err := pemCertPin(data)
	if err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(key); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("key %s: %v, %v; want mode 0600", key, fi, err)
	}
	if ents, _ := os.ReadDir(dir); len(ents) != 2 {
		t.Errorf("prep wrote %d files to %s, want the pair alone", len(ents), dir)
	}
	if !strings.HasPrefix(first, "Created your remote client certificate:") {
		t.Errorf("first prep:\n%s", first)
	}
	second := prep()
	if again, _ := os.ReadFile(cert); string(again) != string(data) {
		t.Error("the second prep replaced the pair")
	}
	lead := "Your remote client certificate: "
	if len(lead)+len(cert) > 72 {
		lead = "Your remote client certificate:\n   "
	}
	want := lead + cert + "\nPin: " + pin + "\n\nOn the daemon's host, as root, run:\n   " +
		ToolName + " config remote create " + daemonConfigPlaceholder + " \\\n      --pin " + pin + "\n"
	if second != want {
		t.Errorf("second prep:\n%s\nwant\n%s", second, want)
	}
	for _, out := range []string{first, second} {
		within72(t, "prep", out)
		if !strings.Contains(out, "Pin: "+pin+"\n") {
			t.Errorf("prep does not print the pin %s:\n%s", pin, out)
		}
		cmds := commandsIn(out)
		if len(cmds) != 1 {
			t.Fatalf("commands in prep's output: %q", cmds)
		}
		checkPrintedCommand(t, strings.Replace(cmds[0], daemonConfigPlaceholder, "/etc/tdns/tdns-auth.yaml", 1))
	}
}

// ---------------------------------------------------------------- create

// remoteDaemon is a running addDaemon whose config listens on addrs (as
// in apiserver.addresses), which config remote create reads: the TCP
// listener is not asked.
func remoteDaemon(t *testing.T, addrs string) *addDaemon {
	t.Helper()
	d := newAddDaemon(t, true)
	d.listen(t, addrs)
	return d
}

// listen rewrites d's daemon config to listen on addrs.
func (d *addDaemon) listen(t *testing.T, addrs string) {
	t.Helper()
	writeFile(t, d.cfg, "service:\n   name: TDNS-AUTH\napiserver:\n   addresses: [ "+addrs+" ]\n   socket: "+d.sock+"\n")
}

func (d *addDaemon) create(mod func(*RemoteCreateOptions)) (*RemoteCreateResult, error) {
	o := RemoteCreateOptions{CliConfig: d.cli, DaemonConfig: d.cfg, Pin: pinOf("remote")}
	if mod != nil {
		mod(&o)
	}
	return CreateRemoteClient(o)
}

// checkCommandsIn checks every command a refusal prints, placeholders
// filled in, and its prose for 72 columns: a command is printed whole,
// for copy and paste, and commandLines breaks it only between flags (the
// tests' CLI config is not the default, so their commands have --config
// and a long path).
func checkCommandsIn(t *testing.T, what, s string) {
	t.Helper()
	var prose []string
	for _, l := range strings.Split(s, "\n") {
		if tl := strings.TrimSpace(l); !strings.HasPrefix(tl, ToolName+" ") && !strings.HasPrefix(tl, "--") {
			prose = append(prose, l)
		}
	}
	within72(t, what, strings.Join(prose, "\n"))
	fill := strings.NewReplacer(daemonConfigPlaceholder, "/etc/tdns/tdns-auth.yaml", hostPlaceholder, "192.0.2.10", "<pin>", pinOf("x"), "<name>", "west")
	for _, c := range commandsIn(s) {
		checkPrintedCommand(t, fill.Replace(c))
	}
}

// The daemon listens on one address outside loopback (and on loopback):
// create has the daemon enrol the pin as remote-op, read-write, over its
// local admin socket, and prints the config remote add for the CLI host,
// with that address, the daemon's role and its server pins, as the
// design shows it.
func TestRemoteCreateEnrolsAndPrintsTheAdd(t *testing.T) {
	asToolRun(t)
	d := remoteDaemon(t, "192.0.2.10:8989, 127.0.0.1:8989")
	res, err := d.create(nil)
	if err != nil {
		t.Fatal(err)
	}
	if clients, posts := d.state(); clients[remoteOpName] != pinOf("remote") || len(posts) != 2 ||
		posts[1].Role != "read-write" || !strings.Contains(posts[1].Comment, "config remote create") {
		t.Errorf("enrolled %v, asked %+v; want remote-op read-write", clients, posts)
	}
	var b strings.Builder
	printRemoteCreate(&b, res)
	want := "Added remote-op (read-write) to /etc/tdns/tdns-auth-access.yaml.\n\nOn the CLI host, run:\n   " +
		ToolName + " config remote add --role auth \\\n      --baseurl https://192.0.2.10:8989/api/v1 \\\n      --pin " + d.srvPin + "\n"
	if b.String() != want {
		t.Errorf("printed:\n%s\nwant\n%s", b.String(), want)
	}
	checkCommandsIn(t, "create", b.String())

	// --user names the client.
	d.listen(t, "192.0.2.10:8989")
	if res, err := d.create(func(o *RemoteCreateOptions) { o.Pin, o.User = pinOf("r2"), "ops-laptop" }); err != nil || res.User != "ops-laptop" {
		t.Errorf("--user: %+v, %v", res, err)
	}
}

// A pin that is enrolled already, under any name, is used as it is: the
// daemon is asked nothing more, and the add is printed. Disabled, it is
// refused, with the command that enables it.
func TestRemoteCreateReusesAnEnrolledPin(t *testing.T) {
	asToolRun(t)
	d := remoteDaemon(t, "192.0.2.10:8989")
	d.clients["laptop"] = pinOf("remote")
	res, err := d.create(nil)
	if err != nil || !res.Reused || res.User != "laptop" || d.commands() != "list" {
		t.Fatalf("reuse: %+v, %v; asked %q", res, err, d.commands())
	}
	var b strings.Builder
	printRemoteCreate(&b, res)
	if !strings.HasPrefix(b.String(), "The pin is enrolled already, as laptop") || !strings.Contains(unwrapCommands(b.String()), "config remote add --role auth") {
		t.Errorf("printed:\n%s", b.String())
	}
	checkCommandsIn(t, "reuse", b.String())

	d.disabled = map[string]bool{"laptop": true}
	_, err = d.create(nil)
	if err == nil || !strings.Contains(unwrapCommands(err.Error()), "auth client enable laptop --daemon-config") {
		t.Fatalf("disabled: %v", err)
	}
	checkCommandsIn(t, "disabled", err.Error())
}

// The client's name held by another pin is refused as config add refuses
// it (nameTaken), nothing changed, with the first free remote-op-<n> in a
// complete command.
func TestRemoteCreateNameTaken(t *testing.T) {
	asToolRun(t)
	d := remoteDaemon(t, "192.0.2.10:8989")
	d.clients[remoteOpName] = pinOf("other")
	_, err := d.create(nil)
	if err == nil || !strings.Contains(err.Error(), `user "remote-op", but`) {
		t.Fatalf("name taken: %v", err)
	}
	cmds := commandsIn(err.Error())
	if len(cmds) != 2 || !strings.HasSuffix(cmds[1], " --user remote-op-2") || strings.Contains(cmds[0], "--user") {
		t.Errorf("commands %q: want the retry, then --user remote-op-2", cmds)
	}
	checkCommandsIn(t, "name taken", err.Error())
	if clients, _ := d.state(); len(clients) != 1 || d.commands() != "list" {
		t.Errorf("the daemon was changed: %v, %q", clients, d.commands())
	}
	t.Logf("Error: %v", err)

	d.clients["remote-op-2"] = pinOf("third")
	if _, err := d.create(nil); err == nil || !strings.Contains(err.Error(), "--user remote-op-3") {
		t.Errorf("remote-op-2 taken too: %v", err)
	}
}

// Everything that can refuse does before the daemon is asked to change
// anything, each with the command to run again.
func TestRemoteCreateRefusals(t *testing.T) {
	asToolRun(t)
	for _, tc := range []struct {
		name, addrs string
		running     bool
		mod         func(*RemoteCreateOptions)
		daemon      func(*addDaemon)
		want        string
	}{
		{"no pin", "192.0.2.10:8989", true, func(o *RemoteCreateOptions) { o.Pin = "" }, nil, "--pin: missing"},
		{"bad pin", "192.0.2.10:8989", true, func(o *RemoteCreateOptions) { o.Pin = "abc" }, nil, "--pin: abc is not a pin"},
		{"bad user", "192.0.2.10:8989", true, func(o *RemoteCreateOptions) { o.User = "Bad User" }, nil, "--user:"},
		{"unknown role", "192.0.2.10:8989", true, func(o *RemoteCreateOptions) { o.Role = "nosuch" }, nil, "--role: nosuch is none of"},
		{"not running", "192.0.2.10:8989", false, nil, nil, "is not running"},
		{"loopback only", `127.0.0.1:8989, "[::1]:8989"`, true, nil, nil, "listens only on loopback"},
		{"wildcard", "0.0.0.0:8989", true, nil, nil, "with --host"},
		{"two addresses", "192.0.2.10:8989, 198.51.100.7:8989", true, nil, nil, "with --host"},
		{"loopback --host", "0.0.0.0:8989", true, func(o *RemoteCreateOptions) { o.Host = "localhost" }, nil, "--host localhost is loopback"},
		{"--host not listened on", "192.0.2.10:8989, 198.51.100.7:8989", true, func(o *RemoteCreateOptions) { o.Host = "203.0.113.1" }, nil, "--host 203.0.113.1 is not an address"},
		{"IPv6 --host, IPv4 wildcard", "0.0.0.0:8989", true, func(o *RemoteCreateOptions) { o.Host = "2001:db8::1" }, nil, "is not an address"},
		{"no access file", "192.0.2.10:8989", true, nil, func(d *addDaemon) { d.noAccessFile = true }, "touch"},
		{"cannot write", "192.0.2.10:8989", true, nil, func(d *addDaemon) { d.writeProblem = "read-only file system" }, "read-only file system"},
		// Read from its main file alone, the daemon's access file and
		// socket may not be the ones it uses: nothing is enrolled.
		{"include does not read", "192.0.2.10:8989", true, nil, brokenInclude, "does not read with its include: files"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := newAddDaemon(t, tc.running)
			d.listen(t, tc.addrs)
			if tc.daemon != nil {
				tc.daemon(d)
			}
			_, err := d.create(tc.mod)
			if err == nil || !strings.Contains(words(err.Error()), tc.want) {
				t.Fatalf("got %v, want %q", err, tc.want)
			}
			if _, posts := d.state(); len(posts) > 1 || len(posts) == 1 && posts[0].Command != "list" {
				t.Errorf("the daemon was asked %q", d.commands())
			}
			if !strings.HasPrefix(tc.want, "--user") && !strings.HasPrefix(tc.want, "--role") && len(commandsIn(err.Error())) == 0 {
				t.Errorf("no command to run again:\n%s", err)
			}
			checkCommandsIn(t, tc.name, err.Error())
			t.Logf("Error: %v", err)
		})
	}
}

// brokenInclude gives d's daemon config an include: file that does not
// read: what it holds is not known.
func brokenInclude(d *addDaemon) {
	os.WriteFile(filepath.Join(filepath.Dir(d.cfg), "svc.yaml"), []byte("service:\n   binary: [ /elsewhere\n"), 0o644)
	data, _ := os.ReadFile(d.cfg)
	os.WriteFile(d.cfg, append(data, "include:\n   - svc.yaml\n"...), 0o644)
}

// The address the CLI host reaches the daemon by: the one outside
// loopback, or --host, which a specific address must be, or a wildcard of
// its family cover.
func TestRemoteCreateAddress(t *testing.T) {
	for _, tc := range []struct{ addrs, host, want string }{
		{"192.0.2.10:8989, 127.0.0.1:8989", "", "https://192.0.2.10:8989/api/v1"},
		{"192.0.2.10:8989", "192.0.2.10", "https://192.0.2.10:8989/api/v1"},
		{"0.0.0.0:8989", "192.0.2.10", "https://192.0.2.10:8989/api/v1"},
		{"0.0.0.0:8989", "ns.example", "https://ns.example:8989/api/v1"},
		{"[::]:8989", "2001:db8::1", "https://[2001:db8::1]:8989/api/v1"},
		{"[::]:8989", "[2001:db8::1]", "https://[2001:db8::1]:8989/api/v1"},
		{"192.0.2.10:8989, 198.51.100.7:8990", "198.51.100.7", "https://198.51.100.7:8990/api/v1"},
		{"127.0.0.1:8989, 192.0.2.10:8990", "192.0.2.10", "https://192.0.2.10:8990/api/v1"},
	} {
		info := &DaemonApi{ConfigFile: "/etc/tdns/tdns-auth.yaml", Addresses: strings.Split(tc.addrs, ", ")}
		got, err := remoteAddress(info, RemoteCreateOptions{DaemonConfig: info.ConfigFile, Pin: pinOf("x"), Host: tc.host})
		if err != nil || got != tc.want {
			t.Errorf("%s, --host %q: %q, %v; want %q", tc.addrs, tc.host, got, err, tc.want)
		}
	}
}

// ------------------------------------------------------------------- add

// remoteAdd is a config remote add for d, whose TCP listener is on
// loopback, which stands for a remote one here (loopbackIsRemote); with
// d's server pin and the remote pair pair.
func (d *addDaemon) remoteAdd(t *testing.T, pair CliClientConf, mod func(*RemoteAddOptions)) (*AddResult, error) {
	t.Helper()
	o := RemoteAddOptions{CliConfig: d.cli, Role: "auth", BaseURL: d.url, Pins: []string{d.srvPin},
		Cert: pair.Cert, Key: pair.Key, AskName: answerDefault}
	if mod != nil {
		mod(&o)
	}
	return AddRemoteEntry(o)
}

// remotePairFor makes a remote-op pair and enrols it with d as remote-op
// (enrol), and returns it.
func remotePairFor(t *testing.T, d *addDaemon, enrol bool) CliClientConf {
	t.Helper()
	dir := t.TempDir()
	cc := CliClientConf{Cert: filepath.Join(dir, "remote-op.crt"), Key: filepath.Join(dir, "remote-op.key")}
	pin, _, err := ensureClientCert(cc.Cert, cc.Key, remoteOpName, defaultClientCertAlg)
	if err != nil {
		t.Fatal(err)
	}
	if enrol {
		d.mu.Lock()
		d.clients[remoteOpName] = pin
		d.mu.Unlock()
	}
	return cc
}

func withLoopbackAsRemote(t *testing.T) {
	t.Helper()
	loopbackIsRemote = true
	t.Cleanup(func() { loopbackIsRemote = false })
}

// A remote add whose one request over TLS works writes the complete
// remote entry, as the design shows it, through config add's writer; the
// client then reaches the daemon with the entry's own pair, not the CLI
// config's client: pair. Run again, the entry is left alone.
func TestRemoteAddWritesACompleteEntry(t *testing.T) {
	asToolRun(t)
	withLoopbackAsRemote(t)
	d := newAddDaemon(t, false)
	pair := remotePairFor(t, d, true)
	// The CLI config's own pair, enrolled as the operator: the entry
	// must not present it.
	opPin, _, err := ensureClientCert(d.certPath, strings.TrimSuffix(d.certPath, ".crt")+".key", "operator", defaultClientCertAlg)
	if err != nil {
		t.Fatal(err)
	}
	d.clients["operator"] = opPin
	res, err := d.remoteAdd(t, pair, nil)
	if err != nil {
		t.Fatal(err)
	}
	want := ApiDetails{Name: "auth", Role: "auth", Remote: true, BaseURL: d.url, Pins: []string{d.srvPin}, Client: pair}
	if !res.Wrote || !reflect.DeepEqual(res.Entry, want) {
		t.Errorf("result %+v, want the entry %+v written", res, want)
	}
	if got := mustEntries(t, d.cli); len(got) != 1 || !reflect.DeepEqual(got[0], want) {
		t.Errorf("entries %+v, want %+v", got, want)
	}
	// As config add lays out an entry, with the client: block nested,
	// three in, its values in the column of the others.
	text, _ := os.ReadFile(d.cli)
	layout := `(?m)^     role: +auth\n     remote: +true\n     baseurl: +\S+\n     pins: +\[ "\S+" \]\n` +
		`     client:\n        cert: +` + regexp.QuoteMeta(pair.Cert) + `\n        key: +` + regexp.QuoteMeta(pair.Key) + `\n`
	if !regexp.MustCompile(layout).Match(text) {
		t.Errorf("the CLI config:\n%s\nwant the remote entry's lines", text)
	}
	col := regexp.MustCompile(`(?m)^( +- name: +)\S`).FindSubmatch(text)
	certCol := regexp.MustCompile(`(?m)^( +cert: +)/`).FindAllSubmatch(text, -1)
	if col == nil || len(certCol) != 2 || len(certCol[1][1]) != len(col[1]) {
		t.Errorf("the client: block's values are not in the column of the others:\n%s", text)
	}
	if strings.Contains(string(text), "config-file:") || strings.Contains(string(text), "command:") {
		t.Errorf("a remote entry with config-file: or command::\n%s", text)
	}
	if err := entryIncomplete(want); err != nil {
		t.Errorf("the written entry is incomplete: %v", err)
	}
	var b strings.Builder
	printRemoteAdd(&b, res, RemoteAddOptions{CliConfig: d.cli})
	if !strings.HasPrefix(b.String(), `Added the new entry "auth" to `) {
		t.Errorf("printed:\n%s", b.String())
	}

	// The client of the entry presents its own pair.
	api, _, err := newApiClientFor("", want, CliClientConf{Cert: d.certPath, Key: strings.TrimSuffix(d.certPath, ".crt") + ".key"})
	if err != nil {
		t.Fatal(err)
	}
	if pr, err := api.SendPing(1, false); err != nil || pr.Identity != remoteOpName {
		t.Errorf("ping through the entry: %+v, %v; want it as remote-op", pr, err)
	}

	again, err := d.remoteAdd(t, pair, nil)
	if err != nil || again.AlreadyKnown != "auth" || again.Wrote {
		t.Errorf("second add: %+v, %v; want the entry left alone", again, err)
	}

	// Other pins for the address an entry reaches are checked first: a
	// wrong one is refused, not offered as a replacement of the entry's.
	wrong := "iBCtWB5Z8rw5KLJhcHpxMI9+E56wSCA2bcTVwY2YAiU="
	_, err = d.remoteAdd(t, pair, func(o *RemoteAddOptions) { o.Pins = []string{wrong} })
	if err == nil || !strings.Contains(strings.Join(strings.Fields(err.Error()), " "), "none of the --pin given") {
		t.Errorf("add with a wrong pin for a known address: %v; want the pin refusal", err)
	}
}

// The CLI config is created when it is not there, mode 0600, as config add
// creates it.
func TestRemoteAddCreatesTheCliConfig(t *testing.T) {
	asToolRun(t)
	withLoopbackAsRemote(t)
	d := newAddDaemon(t, false)
	pair := remotePairFor(t, d, true)
	cli := filepath.Join(t.TempDir(), "tdns-cli.yaml")
	res, err := d.remoteAdd(t, pair, func(o *RemoteAddOptions) { o.CliConfig = cli })
	if err != nil || !res.Created {
		t.Fatalf("%+v, %v", res, err)
	}
	if fi, err := os.Stat(cli); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("%s: %v, %v", cli, fi, err)
	}
	if got := mustEntries(t, cli); len(got) != 1 || !got[0].Remote {
		t.Errorf("entries %+v", got)
	}
}

// When the request over TLS fails, nothing is written, and the refusal
// says why: no connection, a pin that does not match, or a client the
// daemon does not know, with what to do.
func TestRemoteAddWritesNothingOnFailure(t *testing.T) {
	asToolRun(t)
	withLoopbackAsRemote(t)
	for _, tc := range []struct {
		name   string
		enrol  bool
		mod    func(*RemoteAddOptions)
		want   string
		create bool // the refusal prints config remote create
	}{
		{"not enrolled", false, nil, "does not take this host's remote client certificate", true},
		{"pin mismatch", true, func(o *RemoteAddOptions) { o.Pins = []string{pinOf("old")} }, "which is none of the --pin given", true},
		{"no connection", true, func(o *RemoteAddOptions) { o.BaseURL = "https://127.0.0.1:1/api/v1" }, "no connection to 127.0.0.1:1", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := newAddDaemon(t, false)
			pair := remotePairFor(t, d, tc.enrol)
			before, _ := os.ReadFile(d.cli)
			_, err := d.remoteAdd(t, pair, tc.mod)
			if err == nil || !strings.Contains(words(err.Error()), tc.want) || !strings.Contains(words(err.Error()), "Nothing was written") {
				t.Fatalf("got %v, want %q", err, tc.want)
			}
			d.unchanged(t, string(before))
			if got := strings.Contains(words(err.Error()), "config remote create "+daemonConfigPlaceholder+" --pin "); got != tc.create {
				t.Errorf("config remote create printed: %v, want %v:\n%s", got, tc.create, err)
			}
			checkCommandsIn(t, tc.name, err.Error())
			t.Logf("Error: %v", err)
		})
	}
}

// The flags are checked first, every problem in one refusal; a missing
// pair is refused with config remote prep. Nothing is written.
func TestRemoteAddChecksItsFlags(t *testing.T) {
	asToolRun(t)
	d := newAddDaemon(t, false)
	pair := remotePairFor(t, d, true)
	before, _ := os.ReadFile(d.cli)
	_, err := d.remoteAdd(t, pair, func(o *RemoteAddOptions) {
		o.Role, o.BaseURL, o.Pins = "", "http://192.0.2.10:8989/api/v1", []string{"abc"}
	})
	for _, w := range []string{"--role: missing", "--baseurl: http://192.0.2.10:8989/api/v1 is not https", "--pin: abc is not a pin"} {
		if err == nil || !strings.Contains(err.Error(), w) {
			t.Errorf("refusal %v lacks %q", err, w)
		}
	}
	for _, tc := range []struct {
		mod  func(*RemoteAddOptions)
		want string
	}{
		{func(o *RemoteAddOptions) { o.Role = "nosuch" }, "--role: nosuch is none of"},
		{func(o *RemoteAddOptions) { o.BaseURL = d.url }, "is loopback"},
		{func(o *RemoteAddOptions) { o.BaseURL = "https://localhost:8989/api/v1" }, "is loopback"},
		{func(o *RemoteAddOptions) { o.Pins = nil }, "--pin: missing"},
		{func(o *RemoteAddOptions) {
			o.BaseURL = "https://192.0.2.10:8989/api/v1"
			o.Cert = filepath.Join(t.TempDir(), "remote-op.crt")
		}, "config remote prep"},
	} {
		_, err := d.remoteAdd(t, pair, tc.mod)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("got %v, want %q", err, tc.want)
		}
	}
	d.unchanged(t, string(before))
}

// Without --name the name is asked for, at a terminal, with the role as
// the default when it is free; without a terminal (no AskName) that is a
// refusal printing the command with --name. A name another entry holds
// is refused.
func TestRemoteAddName(t *testing.T) {
	asToolRun(t)
	withLoopbackAsRemote(t)
	d := newAddDaemon(t, false)
	pair := remotePairFor(t, d, true)
	_, err := d.remoteAdd(t, pair, func(o *RemoteAddOptions) { o.AskName = nil })
	if err == nil || !strings.Contains(unwrapCommands(err.Error()), " --name auth") {
		t.Fatalf("no terminal: %v", err)
	}
	checkCommandsIn(t, "no terminal", err.Error())

	d.writeCli(t, "apiservers:\n   - name: auth\n     baseurl: https://127.0.0.1:1/api/v1\n     config-file: /etc/tdns/tdns-auth.yaml\n")
	_, err = d.remoteAdd(t, pair, func(o *RemoteAddOptions) { o.AskName = nil })
	if err == nil || !strings.Contains(unwrapCommands(err.Error()), " --name <name>") {
		t.Fatalf("no terminal, auth taken: %v", err)
	}
	if _, err := d.remoteAdd(t, pair, func(o *RemoteAddOptions) { o.Name = "auth" }); err == nil {
		t.Error("--name auth, which an entry holds: no refusal")
	}
	asked := ""
	res, err := d.remoteAdd(t, pair, func(o *RemoteAddOptions) {
		o.AskName = func(def string, ok func(string) error) (string, error) { asked = def; return "west", ok("west") }
	})
	if err != nil || asked != "" || res.Entry.Name != "west" || res.Entry.Role != "auth" {
		t.Errorf("asked with default %q: %+v, %v; want west, of role auth", asked, res, err)
	}
}

// --------------------------------------------------------- completeness

// A remote entry is complete under its own rule, never for want of a
// config-file:. A mixed one is incomplete, and so is a remote one whose
// pair is not there; each with its kind's fix.
func TestRemoteEntryCompleteness(t *testing.T) {
	asToolRun(t)
	pair := testClientPair(t)
	remote := ApiDetails{Name: "auth", Role: "auth", Remote: true, BaseURL: "https://192.0.2.10:8989/api/v1", Pins: []string{pinOf("s")}, Client: pair}
	if err := entryIncomplete(remote); err != nil {
		t.Errorf("complete remote entry: %v", err)
	}
	// Not under /etc/tdns: a daemon config there with a service.binary
	// would change the advice (CodeRabbit on #1363).
	local := ApiDetails{Name: "auth", BaseURL: "https://127.0.0.1:8989/api/v1", ConfigFile: filepath.Join(t.TempDir(), "tdns-auth.yaml"), Pins: []string{pinOf("s")}, Command: testDaemonCommand}
	if err := entryIncomplete(local); err != nil {
		t.Errorf("complete local entry: %v", err)
	}
	for _, tc := range []struct {
		name string
		mod  func(*ApiDetails)
		base ApiDetails
		want string
	}{
		{"remote with config-file:", func(e *ApiDetails) { e.ConfigFile = "/etc/tdns/tdns-auth.yaml" }, remote, "has a config-file:"},
		{"remote with command:", func(e *ApiDetails) { e.Command = "/usr/local/libexec/tdns-auth" }, remote, "has a command:"},
		{"remote with no role:", func(e *ApiDetails) { e.Role = "" }, remote, "has no role:"},
		{"remote over http", func(e *ApiDetails) { e.BaseURL = "http://192.0.2.10:8989/api/v1" }, remote, "is not https"},
		{"remote on loopback", func(e *ApiDetails) { e.BaseURL = "https://[::1]:8989/api/v1" }, remote, "is loopback"},
		{"remote with no pins:", func(e *ApiDetails) { e.Pins = nil }, remote, "has no pins:"},
		{"remote with no key:", func(e *ApiDetails) { e.Client.Key = "" }, remote, "does not name both cert: and key:"},
		{"remote without its pair", func(e *ApiDetails) { e.Client.Cert = "/nonexistent/remote-op.crt" }, remote, "its client pair is not there"},
		{"local with client:", func(e *ApiDetails) { e.Client = pair }, local, "has a client: block"},
		{"local with no config-file:", func(e *ApiDetails) { e.ConfigFile = "" }, local, "it has no config-file:"},
		{"local with no command:", func(e *ApiDetails) { e.Command = "" }, local, "it has no command:"},
	} {
		e := tc.base
		e.Pins = append([]string(nil), tc.base.Pins...)
		tc.mod(&e)
		err := entryIncomplete(e)
		if err == nil || !strings.Contains(err.Error(), tc.want) || !errors.Is(err, errIncomplete) {
			t.Errorf("%s: %v, want %q", tc.name, err, tc.want)
			continue
		}
		how, fix := incompleteAdvice("/etc/tdns/tdns-cli.yaml", e)
		wantFix := ToolName + " config add " + daemonConfigPlaceholder
		switch {
		case e.Remote:
			wantFix = ToolName + " config remote prep"
		case e.ConfigFile != "" && e.Command == "" && e.Client == (CliClientConf{}):
			// Its command: is all it lacks: added in place.
			wantFix = "command: " + binaryPlaceholder
		}
		if !strings.HasSuffix(fix, wantFix) || how == "" {
			t.Errorf("%s: advice %q, %q; want %q", tc.name, how, fix, wantFix)
		}
	}
}

// config check and config list: a complete remote entry is ok, shown with
// its address and "remote" where a local one shows its daemon config, and
// no fix of config add; an incomplete one is a FAILURE with its kind's
// fix. config check --name pings it with the entry's own pair.
func TestRemoteEntryVerdicts(t *testing.T) {
	withLoopbackAsRemote(t)
	d := newAddDaemon(t, false)
	pair := remotePairFor(t, d, true)
	cfg := withCliConfig(t, "apiservers:\n"+
		"   - name: auth\n     role: auth\n     remote: true\n     baseurl: "+d.url+"\n     pins: [ \""+d.srvPin+"\" ]\n"+
		"     client:\n        cert: "+pair.Cert+"\n        key: "+pair.Key+"\n"+
		"   - name: imr\n     role: imr\n     remote: true\n     baseurl: https://192.0.2.10:8990/api/v1\n     pins: [ \""+pinOf("i")+"\" ]\n"+
		"     client:\n        cert: /nonexistent/remote-op.crt\n        key: /nonexistent/remote-op.key\n"+
		"   - name: agent\n     role: agent\n     remote: true\n     baseurl: https://192.0.2.10:8991/api/v1\n     config-file: /etc/tdns/tdns-agent.yaml\n"+
		"     pins: [ \""+pinOf("a")+"\" ]\n     client:\n        cert: "+pair.Cert+"\n        key: "+pair.Key+"\n")
	entries := mustEntries(t, cfg)
	root := toolTree()

	var b strings.Builder
	CheckCliConfig(&b, root, cfg, entries, nil)
	out := b.String()
	// The header names the test's long CLI config path.
	within72(t, "config check", strings.ReplaceAll(out, cfg, "/etc/tdns/tdns-cli.yaml"))
	if !strings.HasPrefix(out, "CLI config "+cfg+": 2 problems.") || strings.Contains(out, "\nauth:") {
		t.Errorf("config check:\n%s\nwant imr and agent, not auth", out)
	}
	if strings.Contains(out, "config add") || strings.Count(unwrapCommands(out), ToolName+" config remote prep") != 2 {
		t.Errorf("config check: want config remote prep for both, never config add:\n%s", out)
	}

	b.Reset()
	vs := entryVerdicts(root, cfg, entries)
	printEntryList(&b, cfg, vs, true)
	if !strings.Contains(b.String(), "   "+d.url+"  remote\n") {
		t.Errorf("config list: no remote row for auth:\n%s", b.String())
	}
	within72(t, "config list", strings.ReplaceAll(b.String(), cfg, "/etc/tdns/tdns-cli.yaml"))

	b.Reset()
	failed, err := CheckCliEntry(&b, root, cfg, entries, "auth", CliClientConf{Cert: d.certPath, Key: d.certPath + ".key"}, 5*time.Second)
	if err != nil || failed || !strings.Contains(b.String(), "remote-op") {
		t.Errorf("config check --name auth: %v, %v:\n%s\nwant ok, pinged as remote-op", failed, err, b.String())
	}
	t.Logf("config check --name auth:\n%s", b.String())
}

// ---------------------------------------------------------------- update

// config update renames a remote entry, and changes nothing else of it;
// --cert, --repin and --daemon-config are not for one, and their refusal
// does not call it broken.
func TestUpdateRemoteEntry(t *testing.T) {
	asToolRun(t)
	d := newAddDaemon(t, false)
	pair := remotePairFor(t, d, false)
	body := "apiservers:\n   - name:     auth2\n     role:     auth\n     remote:   true\n     baseurl:  https://192.0.2.10:8989/api/v1\n" +
		"     pins:     [ \"" + pinOf("s") + "\" ]\n     client:\n        cert:  " + pair.Cert + "\n        key:   " + pair.Key + "\n"
	before := d.writeCli(t, body)
	for _, mod := range []func(*UpdateOptions){
		withCert, withRepin,
		func(o *UpdateOptions) { o.DaemonConfig, o.Repin = d.cfg, true },
		func(o *UpdateOptions) { o.Rename, o.Cert = "west", true },
	} {
		_, err := d.update(t, func(o *UpdateOptions) { o.Entry = "auth2"; mod(o) })
		if err == nil || !strings.Contains(err.Error(), "is remote: config update takes only --rename") ||
			strings.Contains(err.Error(), "incomplete") || strings.Contains(err.Error(), "broken") {
			t.Errorf("refusal: %v", err)
		}
		within72(t, "refusal", "Error: "+errString(err))
		d.unchanged(t, before)
	}
	if d.commands() != "" {
		t.Errorf("the daemon was asked %q", d.commands())
	}
	if _, err := d.update(t, func(o *UpdateOptions) { o.Entry, o.Rename = "auth2", "west" }); err != nil {
		t.Fatal(err)
	}
	after, _ := os.ReadFile(d.cli)
	if want := strings.Replace(before, "name:     auth2", "name:     west", 1); string(after) != want {
		t.Errorf("after --rename:\n%s\nwant\n%s", after, want)
	}
	if state, fix, err := entryFix(d.cli, ApiDetails{Name: "west", Role: "auth", Remote: true, BaseURL: "https://192.0.2.10:8989/api/v1",
		Pins: []string{pinOf("s")}, Client: pair}); state != "remote" || fix != "" || err != nil {
		t.Errorf("entryFix: %q, %q, %v", state, fix, err)
	}
}

// words is s with its line breaks and runs of spaces made single spaces:
// prose wrapped at 72, and commands broken between flags, read as one line.
func words(s string) string {
	return strings.Join(strings.Fields(strings.ReplaceAll(s, " \\\n", " ")), " ")
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// --------------------------------------------------- commands refused

// The commands that need the daemon's host refuse a remote entry by name,
// through the one helper; its daemon's socket is not tried.
func TestRemoteEntryNeedsTheDaemonsHost(t *testing.T) {
	asToolRun(t)
	remote := ApiDetails{Name: "auth", Role: "auth", Remote: true, BaseURL: "https://192.0.2.10:8989/api/v1"}
	err := needDaemonHost(&remote)
	if err == nil || err.Error() != "auth is remote; run this on the daemon's host" {
		t.Errorf("needDaemonHost: %v", err)
	}
	if needDaemonHost(&ApiDetails{Name: "auth", ConfigFile: "/etc/tdns/tdns-auth.yaml"}) != nil || needDaemonHost(nil) != nil {
		t.Error("a local entry, or none, refused")
	}
	saved, savedConf := allEntries, apiConfig
	t.Cleanup(func() { allEntries, apiConfig = saved, savedConf })
	allEntries, apiConfig = []ApiDetails{remote}, &CliConf{File: DefaultCliConfigFile, ApiServers: []ApiDetails{remote}}
	if _, err := daemonSocketClient("auth", ""); err == nil || !strings.Contains(err.Error(), "auth is remote") {
		t.Errorf("client commands: %v", err)
	}
	want := errors.New("no client")
	if _, err := lifecycleSocketClient("auth", &remote, want); err != want {
		t.Errorf("lifecycle socket fallback: %v, want the client's error alone", err)
	}
}

// ---------------------------------------------------------- commandLines

// The first flag stays with the program; with a command and its argument
// before it, only when the two fit on one line (design 2026-12-16, 3.1).
func TestCommandLinesFirstFlag(t *testing.T) {
	pin := pinOf("p")
	got := commandLines("tdns-cli config remote create <daemon-config.yaml> --pin "+pin, 3)
	if want := "   tdns-cli config remote create <daemon-config.yaml> \\\n      --pin " + pin; got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
	got = commandLines("tdns-cli --config /etc/tdns/some/long/path/to/the/cli/config/tdns-cli.yaml config update auth --cert", 3)
	if !strings.HasPrefix(got, "   tdns-cli --config /etc/") {
		t.Errorf("the program alone on a line:\n%s", got)
	}
	if got := commandLines("tdns-cli config add --name imr2 /etc/tdns/tdns-imr2.yaml", 3); got != "   tdns-cli config add --name imr2 /etc/tdns/tdns-imr2.yaml" {
		t.Errorf("short: %q", got)
	}
}

// --host 0.0.0.0 or :: is every address of the daemon's host, not one
// the CLI host reaches: refused before anything is enrolled (CodeRabbit on
// #1363).
func TestRemoteCreateRefusesAnUnspecifiedHost(t *testing.T) {
	for _, tc := range []struct{ addrs, host string }{
		{"0.0.0.0:8989", "0.0.0.0"},
		{"[::]:8989", "::"},
		{"[::]:8989", "[::]"},
	} {
		info := &DaemonApi{ConfigFile: "/etc/tdns/tdns-auth.yaml", Addresses: []string{tc.addrs}}
		got, err := remoteAddress(info, RemoteCreateOptions{DaemonConfig: info.ConfigFile, Pin: pinOf("x"), Host: tc.host})
		if err == nil || !strings.Contains(err.Error(), "is every address of this host") {
			t.Errorf("%s, --host %q: %q, %v; want it refused", tc.addrs, tc.host, got, err)
		}
	}
}

// A remote baseurl takes no query, no fragment and no unspecified host:
// the requests append their path to it, and 0.0.0.0 reaches no daemon
// (CodeRabbit on #1363).
func TestRemoteURLProblemRefusesQueryFragmentAndNoHost(t *testing.T) {
	for _, u := range []string{
		"https://daemon.example:8989/api/v1/ping?ignored=",
		"https://daemon.example:8989/api/v1?",
		"https://daemon.example:8989/api/v1#x",
		"https://0.0.0.0:8989/api/v1",
		"https://[::]:8989/api/v1",
		"https://:8989/api/v1", // no host: dialled, it is this one
	} {
		if remoteURLProblem(u) == "" {
			t.Errorf("%s: no problem; want one", u)
		}
	}
	if p := remoteURLProblem("https://daemon.example:8989/api/v1"); p != "" {
		t.Errorf("a plain baseurl: %q", p)
	}
}

// A remote entry whose pair does not load is told to mend that pair, or
// make the entry again; client init, which makes the CLI config's own
// pair, would leave it as it is (CodeRabbit on #1363).
func TestRemotePairThatDoesNotLoad(t *testing.T) {
	dir := t.TempDir()
	a := CliClientConf{Cert: filepath.Join(dir, "a.crt"), Key: filepath.Join(dir, "a.key")}
	b := CliClientConf{Cert: filepath.Join(dir, "b.crt"), Key: filepath.Join(dir, "b.key")}
	for _, cc := range []CliClientConf{a, b} {
		if _, _, err := ensureClientCert(cc.Cert, cc.Key, remoteOpName, defaultClientCertAlg); err != nil {
			t.Fatal(err)
		}
	}
	e := ApiDetails{Name: "west", Role: "auth", Remote: true, BaseURL: "https://192.0.2.10:8989/api/v1",
		Pins: []string{pinOf("s")}, Client: CliClientConf{Cert: a.Cert, Key: b.Key}}
	_, _, err := buildApiClient("", e, CliClientConf{}, "", "")
	if err == nil || !strings.Contains(err.Error(), remotePrepCmd()) || strings.Contains(err.Error(), "client init") {
		t.Errorf("got %v; want the remote pair's fix", err)
	}
}

// config remote's help shows the three steps as commands to paste, so
// they start with toolCmd, $0 quoted when a shell would not take it as it
// stands, not ToolName bare.
func TestRemoteHelpQuotesTheTool(t *testing.T) {
	saved := ToolName
	t.Cleanup(func() { ToolName = saved })
	ToolName = "/opt/my tools/tdns-cli"
	long := newConfigRemoteCmd().Long
	for _, step := range []string{"prep", "create", "add"} {
		if want := "'/opt/my tools/tdns-cli' config remote " + step; !strings.Contains(long, want) {
			t.Errorf("config remote's help does not show %q:\n%s", want, long)
		}
	}
}
