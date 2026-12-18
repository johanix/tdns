/*
 * Copyright (c) Johan Stenstam, johani@johani.org
 *
 * The top-level `config mwe --role R [--dir D]`.
 */
package cli

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"

	tdns "github.com/johanix/tdns/v2"
)

// mweFixture is a CLI config with its own client pair, a directory for
// MWEs, and an admin socket directory of the test's own.
type mweFixture struct {
	base, dir, cli, certPath, keyPath string
	root                              *cobra.Command
	// bins are the programs config mwe gets as --command, per role:
	// executables of the test's own that do nothing.
	bins map[string]string
}

func newMweFixture(t *testing.T) *mweFixture {
	t.Helper()
	withCleanRoleRegistry(t)
	for _, k := range []string{"CLIENT.CERT", "CLIENT.KEY", "CLI.LOCALCONFIG"} {
		t.Setenv(k, "")
	}
	base := t.TempDir()
	// config add needs the daemon's local admin socket path, and asks it:
	// nothing answers, so the daemon is stopped.
	sockDir, err := os.MkdirTemp("/tmp", "mwe")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(sockDir) })
	saved := tdns.DefaultApiSocketDir
	tdns.DefaultApiSocketDir = sockDir
	t.Cleanup(func() { tdns.DefaultApiSocketDir = saved })

	f := &mweFixture{base: base, dir: filepath.Join(base, "etc"), cli: filepath.Join(base, "cli.yaml"),
		certPath: filepath.Join(base, "me", "client.crt"), keyPath: filepath.Join(base, "me", "client.key")}
	// The operator's pair goes where the CLI config says, never into the
	// home directory of whoever runs the tests.
	writeFile(t, f.cli, "client:\n   cert: "+f.certPath+"\n   key: "+f.keyPath+"\n")
	// The programs the MWEs name as service.binary, and their entries as
	// command:.
	f.bins = map[string]string{}
	for _, role := range []string{"auth", "agent", "imr"} {
		f.bins[role] = filepath.Join(base, "libexec", "tdns-"+role)
		executable(t, f.bins[role], 0o755)
	}
	f.root = &cobra.Command{Use: ToolName}
	f.root.AddCommand(NewCliConfigCmd(tdnsMweGenerators()...), &cobra.Command{Use: "cert"}, &cobra.Command{Use: "client"})
	return f
}

func tdnsMweGenerators() []MweGenerator {
	return []MweGenerator{AuthMweGenerator(), AgentMweGenerator(), ImrMweGenerator()}
}

func (f *mweFixture) opts(role string, mod func(*mweOptions)) mweOptions {
	o := mweOptions{CliConfig: f.cli, Role: role, Dir: f.dir, Gens: tdnsMweGenerators(), Command: f.bins[role]}
	o.CommandWordTaken, o.CommandExists = treeLookups(f.root)
	if mod != nil {
		mod(&o)
	}
	return o
}

func (f *mweFixture) run(t *testing.T, role string, mod func(*mweOptions)) *mweResult {
	t.Helper()
	r, err := RunConfigMwe(f.opts(role, mod))
	if err != nil {
		t.Fatalf("config mwe --role %s: %v", role, err)
	}
	if r.AddErr != nil {
		t.Fatalf("config mwe --role %s: the entry was not added: %v", role, r.AddErr)
	}
	return r
}

// mweEntry is the complete entry config mwe writes for the MWE at path of
// role, with its API on port: the pin read from the certificate it made,
// and as command: the MWE's service.binary, config mwe's --command.
func (f *mweFixture) mweEntry(t *testing.T, role, path string, port int) ApiDetails {
	t.Helper()
	cert, err := os.ReadFile(MweFilesFor(path).CertFile)
	if err != nil {
		t.Fatal(err)
	}
	pin, err := pemCertPin(cert)
	if err != nil {
		t.Fatal(err)
	}
	return ApiDetails{Name: role, Role: role, BaseURL: "https://127.0.0.1:" + strconv.Itoa(port) + "/api/v1",
		Pins: []string{pin}, ConfigFile: path, Command: shellQuote(f.bins[role])}
}

// snapshot is every file under the fixture with its content: what a
// refused run must leave as it was.
func (f *mweFixture) snapshot(t *testing.T) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.WalkDir(f.base, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			out[p+"/"] = ""
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		out[p] = string(b)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// mweConfigFiles are the files the daemon config at path names: its
// certificate and key, database, log and zone files.
func mweConfigFiles(t *testing.T, path string) []string {
	t.Helper()
	v, err := loadConfigViper(path, nil)
	if err != nil {
		t.Fatalf("load %s: %v", path, err)
	}
	var cfg tdns.Config
	if err := v.Unmarshal(&cfg); err != nil {
		t.Fatalf("unmarshal %s: %v", path, err)
	}
	files := []string{cfg.ApiServer.CertFile, cfg.ApiServer.KeyFile, cfg.Log.File}
	if cfg.Db.File != "" {
		files = append(files, cfg.Db.File)
	}
	for _, z := range cfg.Zones {
		files = append(files, z.Zonefile)
	}
	return files
}

// The file is tdns-<role>.yaml, and the entry is complete although the
// daemon does not run: named after the role, with its role, its config,
// the command daemon start runs, its address, and the pin of the
// certificate the MWE made for it. Every file an MWE writes or names is
// named after its stem, so the MWEs of two roles in one directory share
// none.
func TestConfigMwePathsAndEntries(t *testing.T) {
	f := newMweFixture(t)
	auth := f.run(t, "auth", func(o *mweOptions) { o.ApiPort, o.DnsPort = 8990, 5355 })
	imr := f.run(t, "imr", nil)
	agent := f.run(t, "agent", nil)

	want := []ApiDetails{
		f.mweEntry(t, "auth", filepath.Join(f.dir, "tdns-auth.yaml"), 8990),
		f.mweEntry(t, "imr", filepath.Join(f.dir, "tdns-imr.yaml"), ImrMweGenerator().Ports.API),
		f.mweEntry(t, "agent", filepath.Join(f.dir, "tdns-agent.yaml"), AgentMweGenerator().Ports.API),
	}
	got := mustEntries(t, f.cli)
	if !reflect.DeepEqual(got, want) {
		t.Errorf("entries:\n got %+v\nwant %+v", got, want)
	}
	for i, r := range []*mweResult{auth, imr, agent} {
		if r.Path != want[i].ConfigFile || r.Name != want[i].Name {
			t.Errorf("result %d: path %s, name %s; want %s, %s", i, r.Path, r.Name, want[i].ConfigFile, want[i].Name)
		}
		// The daemon config names the program the entry runs.
		if sb, err := configServiceBinary(r.Path); err != nil || sb != f.bins[r.Role] || r.Binary != sb {
			t.Errorf("%s: service.binary %q (%v), result %q; want %q", r.Name, sb, err, r.Binary, f.bins[r.Role])
		}
	}

	owner := map[string]string{}
	for _, r := range []*mweResult{auth, imr, agent} {
		stem := strings.TrimSuffix(filepath.Base(r.Path), ".yaml")
		files := []string{r.Access}
		for _, mf := range r.Files {
			files = append(files, mf.Path)
		}
		files = append(files, mweConfigFiles(t, r.Path)...)
		for _, p := range files {
			if !strings.Contains(p, stem) {
				t.Errorf("%s: %s is not named after the stem %s", r.Path, p, stem)
			}
			if o, ok := owner[p]; ok && o != r.Path {
				t.Errorf("%s and %s share %s", o, r.Path, p)
			}
			owner[p] = r.Path
		}
	}
	// The ports given are the ports written; else the role's.
	if got, err := daemonPorts(auth.Path); err != nil || got[8990] != "apiserver.addresses" || got[5355] != "listeners.addresses" {
		t.Errorf("tdns-auth.yaml ports: %v, %v", got, err)
	}
	ip := ImrMweGenerator().Ports
	if got, err := daemonPorts(imr.Path); err != nil || got[ip.API] == "" || got[ip.DNS] == "" {
		t.Errorf("tdns-imr.yaml default ports: %v, %v", got, err)
	}
	for _, p := range []string{"zones/tdns-auth/signed.example.zone", "certs/tdns-auth.crt", "certs/tdns-imr.key"} {
		if _, err := os.Stat(filepath.Join(f.dir, p)); err != nil {
			t.Errorf("%s: %v", p, err)
		}
	}
}

// Every check runs before anything is written: a refusal leaves every file
// as it was, the CLI config included.
func TestConfigMweRefusesBeforeWriting(t *testing.T) {
	f := newMweFixture(t)
	f.run(t, "auth", nil)                                                      // ports 8989/5354
	f.run(t, "imr", func(o *mweOptions) { o.ApiPort, o.DnsPort = 8081, 5357 }) // ports 8081/5357
	writeFile(t, filepath.Join(f.dir, "tdns-agent-lost.yaml"), "apiserver:\n   addresses: [ 127.0.0.1:9100 ]\n")
	os.MkdirAll(filepath.Join(f.dir, "certs"), 0o755)
	writeFile(t, filepath.Join(f.dir, "certs", "tdns-agent.crt"), "x")
	plain := filepath.Join(f.base, "plain", "tdns-agent")
	executable(t, plain, 0o644)

	for _, tc := range []struct {
		what, role string
		mod        func(*mweOptions)
		want       string
	}{
		{"no role", "", nil, "--role is required"},
		// --command is required, and must run: no path is guessed for
		// the program that runs the MWE (Johan, 2026-12-17).
		{"no --command", "agent", func(o *mweOptions) { o.Command = "" },
			"--command is required: the path of the binary that runs the agent daemon. Nothing was written. Run it with --command: " +
				cliFor(f.cli) + " config mwe --role agent --dir " + f.dir + " --command <path to the binary>"},
		{"a relative --command", "agent", func(o *mweOptions) { o.Command = "libexec/tdns-agent" }, "--command libexec/tdns-agent is not an absolute path"},
		{"a --command that is not there", "agent", func(o *mweOptions) { o.Command = "/nonexistent/tdns-agent" },
			"--command /nonexistent/tdns-agent does not exist: give the path of the binary that runs the agent daemon"},
		{"a --command that is not executable", "agent", func(o *mweOptions) { o.Command = plain },
			"--command " + plain + " is not an executable file"},
		{"an unknown role", "nosuch", nil, "nosuch is not a role"},
		{"the scanner, which has no generator", "scanner", nil, "no MWE for role scanner; it makes one for auth, agent or imr"},
		{"an existing daemon config", "auth", nil, "exists"},
		{"a port another entry's daemon uses", "agent", func(o *mweOptions) { o.ApiPort = 8989 }, "port 8989 is taken"},
		{"a port of a daemon config in the directory", "agent", func(o *mweOptions) { o.ApiPort = 9100 }, "tdns-agent-lost.yaml uses it"},
		{"a port of another entry's daemon, given", "agent", func(o *mweOptions) { o.ApiPort = 8081 }, "port 8081 is taken"},
		{"one port for both", "agent", func(o *mweOptions) { o.ApiPort, o.DnsPort = 9200, 9200 }, "both 9200"},
		{"a port out of range", "agent", func(o *mweOptions) { o.DnsPort = 70000 }, "is not a port"},
		{"half a certificate pair", "agent", func(o *mweOptions) { o.ApiPort, o.DnsPort = 9300, 9301 }, "half there"},
	} {
		t.Run(tc.what, func(t *testing.T) {
			before := f.snapshot(t)
			r, err := RunConfigMwe(f.opts(tc.role, tc.mod))
			if err == nil || !strings.Contains(flat(err.Error()), tc.want) {
				t.Fatalf("got %+v, %v; want an error with %q", r, err, tc.want)
			}
			if strings.Contains(tc.what, "--command") {
				checkWidthWith(t, "Error: "+err.Error(), f.base)
			}
			if after := f.snapshot(t); !reflect.DeepEqual(before, after) {
				t.Errorf("a refused run changed files")
			}
		})
	}

	// An entry with an address and no config-file: holds its port too.
	writeFile(t, f.cli, "client:\n   cert: "+f.certPath+"\n   key: "+f.keyPath+
		"\napiservers:\n   - name: far\n     role: agent\n     baseurl: https://127.0.0.1:9400/api/v1\n")
	if _, err := RunConfigMwe(f.opts("agent", func(o *mweOptions) { o.ApiPort = 9400 })); err == nil || !strings.Contains(flat(err.Error()), `entry "far"`) {
		t.Errorf("an entry's loopback address: %v", err)
	}
}

// The entry is named after the role, and config mwe never picks another
// name (Johan, 2026-12-15): a CLI config that has the role's entry is
// refused, saying which, and so is an existing tdns-<role>.yaml.
func TestConfigMweRoleNameTaken(t *testing.T) {
	f := newMweFixture(t)
	// An auth entry for a daemon elsewhere: tdns-auth.yaml in the MWE
	// directory is free, the name auth is not.
	other := filepath.Join(f.base, "elsewhere", "tdns-auth.yaml")
	os.MkdirAll(filepath.Dir(other), 0o755)
	writeFile(t, other, "service:\n   name: TDNS-AUTH\n   binary: "+f.bins["auth"]+"\napiserver:\n   addresses: [ 127.0.0.1:7000 ]\n")
	writeFile(t, f.cli, "client:\n   cert: "+f.certPath+"\n   key: "+f.keyPath+
		"\napiservers:\n   - name: auth\n     role: auth\n     config-file: "+other+"\n")
	before := f.snapshot(t)
	_, err := RunConfigMwe(f.opts("auth", nil))
	if err == nil || !strings.Contains(flat(err.Error()), "already has an entry named auth (its config is "+other+")") {
		t.Fatalf("got %v; want the refusal naming the auth entry", err)
	}
	if !reflect.DeepEqual(before, f.snapshot(t)) {
		t.Error("the refused run changed files")
	}

	// The role's own file exists: refused.
	g := newMweFixture(t)
	g.run(t, "imr", nil)
	_, err = RunConfigMwe(g.opts("imr", nil))
	if err == nil || !strings.Contains(flat(err.Error()), "tdns-imr.yaml exists") || !strings.Contains(flat(err.Error()), "choose another --dir") {
		t.Errorf("existing tdns-imr.yaml: %v", err)
	}
}

// config add for a stopped daemon reads the pin from its certificate
// file: apiserver.certfile, or the default pair a daemon with none writes
// when it first starts. With neither there is no pin yet: refused, and
// nothing is written.
func TestAddStoppedDaemonPin(t *testing.T) {
	f := newMweFixture(t)
	cfg := filepath.Join(f.base, "tdns-auth.yaml")
	writeFile(t, cfg, "service:\n   name: TDNS-AUTH\n   binary: "+f.bins["auth"]+"\napiserver:\n   addresses: [ 127.0.0.1:7000 ]\n")
	before := f.snapshot(t)
	_, err := AddDaemonConfig(AddOptions{CliConfig: f.cli, DaemonConfig: cfg, Name: "auth"})
	if err == nil || !strings.Contains(err.Error(), "has no API certificate yet") {
		t.Errorf("got %v; want the refusal for the missing certificate", err)
	}
	if !reflect.DeepEqual(before, f.snapshot(t)) {
		t.Error("the refused add changed files")
	}

	// The default pair, as the daemon writes it when it first starts.
	certFile, keyFile := tdns.ApiCertPaths(cfg)
	if err := os.MkdirAll(filepath.Dir(certFile), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := ensureSelfSignedCert(certFile, keyFile); err != nil {
		t.Fatal(err)
	}
	cert, _ := os.ReadFile(certFile)
	pin, err := pemCertPin(cert)
	if err != nil {
		t.Fatal(err)
	}
	res, err := AddDaemonConfig(AddOptions{CliConfig: f.cli, DaemonConfig: cfg, Name: "auth"})
	if err != nil {
		t.Fatal(err)
	}
	want := ApiDetails{Name: "auth", Role: "auth", BaseURL: "https://127.0.0.1:7000/api/v1", Pins: []string{pin},
		ConfigFile: cfg, Command: shellQuote(f.bins["auth"])}
	if got := mustEntries(t, f.cli); !reflect.DeepEqual(got, []ApiDetails{want}) {
		t.Errorf("entries:\n got %+v\nwant %+v", got, []ApiDetails{want})
	}
	if res.Update == "" {
		t.Error("no config update --cert to enrol once the daemon runs")
	}

	// apiserver.certfile: its pin, not the default pair's, which is there
	// too (cubic on #1358).
	ocert, okey := filepath.Join(f.base, "own", "api.crt"), filepath.Join(f.base, "own", "api.key")
	if err := os.MkdirAll(filepath.Dir(ocert), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := ensureSelfSignedCert(ocert, okey); err != nil {
		t.Fatal(err)
	}
	cfg2 := filepath.Join(f.base, "tdns-auth2.yaml")
	writeFile(t, cfg2, "service:\n   name: TDNS-AUTH\n   binary: "+f.bins["auth"]+"\napiserver:\n   addresses: [ 127.0.0.1:7001 ]\n   certfile: "+ocert+"\n   keyfile: "+okey+"\n")
	withApiCert(t, cfg2)
	odata, _ := os.ReadFile(ocert)
	opin, err := pemCertPin(odata)
	if err != nil {
		t.Fatal(err)
	}
	if opin == apiCertPinOf(t, cfg2) {
		t.Fatal("the two certificates have one pin")
	}
	if _, err := AddDaemonConfig(AddOptions{CliConfig: f.cli, DaemonConfig: cfg2, Name: "auth2"}); err != nil {
		t.Fatal(err)
	}
	if got := mustEntries(t, f.cli); len(got) != 2 || got[1].Name != "auth2" || !reflect.DeepEqual(got[1].Pins, []string{opin}) {
		t.Errorf("entries %+v; want auth2 pinned to its certfile's %s", got, opin)
	}
}

// flat is s with commands unwrapped and every run of white space one
// space: refusals are wrapped at 72.
func flat(s string) string {
	return strings.Join(strings.Fields(unwrapCommands(s)), " ")
}

// uncommentClient is the access file with the operator's entry
// uncommented.
func uncommentClient(s string) string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		if strings.HasPrefix(l, "#   - ") || strings.HasPrefix(l, "#     ") {
			l = strings.TrimPrefix(l, "#")
		}
		out = append(out, l)
	}
	return strings.Join(out, "\n")
}

// The access file loads as the daemon loads it, with no client, and with
// the operator's entry uncommented it has that one client: named operator
// (Q6), with the pin of the client certificate, made when there was none.
func TestConfigMweAccessFile(t *testing.T) {
	f := newMweFixture(t)
	r := f.run(t, "auth", nil)
	if !r.ClientMade || r.ClientCert != f.certPath {
		t.Fatalf("client certificate: made %v, %s; want %s made", r.ClientMade, r.ClientCert, f.certPath)
	}
	if want := filepath.Join(f.dir, "tdns-auth-access.yaml"); r.Access != want {
		t.Errorf("access file %s, want %s", r.Access, want)
	}
	data, err := os.ReadFile(r.Access)
	if err != nil {
		t.Fatal(err)
	}
	if err := tdns.CheckAccessFileMode(r.Access); err != nil {
		t.Errorf("the daemon would refuse the access file: %v", err)
	}
	af, err := tdns.ParseAccessFile(data)
	if err == nil {
		err = tdns.ValidateAccessFile(af)
	}
	if err != nil || len(af.Clients) != 0 {
		t.Fatalf("as written: %+v, %v; want no client", af, err)
	}
	cert, _ := os.ReadFile(f.certPath)
	pin, err := pemCertPin(cert)
	if err != nil {
		t.Fatal(err)
	}
	af, err = tdns.ParseAccessFile([]byte(uncommentClient(string(data))))
	if err == nil {
		err = tdns.ValidateAccessFile(af)
	}
	want := []tdns.AccessClient{{Name: "operator", Pin: pin, Role: "read-write"}}
	if err != nil || !reflect.DeepEqual(af.Clients, want) {
		t.Errorf("uncommented: %+v, %v; want %+v\n%s", af, err, want, data)
	}

	// A second MWE reuses the pair: same pin, nothing made.
	r2 := f.run(t, "agent", nil)
	data2, _ := os.ReadFile(r2.Access)
	if r2.ClientMade || !strings.Contains(string(data2), "#     pin:   "+pin+"\n") {
		t.Errorf("second MWE: made %v, access file:\n%s", r2.ClientMade, data2)
	}
}

// A CLI config that cannot be written (here: its lock is held) leaves the
// files, and prints the config add command that adds the entry. A later
// MWE in the directory still sees that daemon's ports.
func TestConfigMweCliConfigNotWritten(t *testing.T) {
	f := newMweFixture(t)
	unlock, err := lockCliConfigs(context.Background(), f.cli)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	r, err := RunConfigMwe(f.opts("auth", func(o *mweOptions) { o.Ctx = ctx }))
	unlock()
	if err != nil {
		t.Fatal(err)
	}
	if r.AddErr == nil || r.Added != nil {
		t.Fatalf("added %+v, %v; want the add to fail", r.Added, r.AddErr)
	}
	if got := mustEntries(t, f.cli); len(got) != 0 {
		t.Errorf("entries %+v", got)
	}
	for _, p := range []string{r.Path, r.Access, filepath.Join(f.dir, "certs", "tdns-auth.crt")} {
		if _, err := os.Stat(p); err != nil {
			t.Errorf("%s: %v", p, err)
		}
	}
	var sb strings.Builder
	printMweResult(&sb, r)
	out := unwrapCommands(sb.String())
	add := cliFor(f.cli) + " config add --name auth " + r.Path
	if !strings.Contains(out, "The entry was not added") || !strings.Contains(out, "\n   "+add+"\n") {
		t.Errorf("printed:\n%s", sb.String())
	}

	if _, err := RunConfigMwe(f.opts("agent", func(o *mweOptions) { o.ApiPort = 8989 })); err == nil || !strings.Contains(flat(err.Error()), "tdns-auth.yaml uses it") {
		t.Errorf("the directory's MWE without an entry: %v", err)
	}
	// The printed command completes the setup.
	res, err := AddDaemonConfig(AddOptions{CliConfig: f.cli, DaemonConfig: r.Path, Name: "auth"})
	if err != nil || res.Entry.Name != "auth" {
		t.Errorf("config add --name auth: %+v, %v", res, err)
	}
}

// A CLI config this user may not read: the MWE is generated, the name is
// checked against it when config add runs, and the command is printed.
func TestConfigMweCliConfigUnreadable(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads every file")
	}
	f := newMweFixture(t)
	// The user's own pair is the default one: in a home of the test's.
	t.Setenv("HOME", filepath.Join(f.base, "home"))
	if err := os.Chmod(f.cli, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(f.cli, 0o600) })
	r, err := RunConfigMwe(f.opts("imr", nil))
	if err != nil {
		t.Fatal(err)
	}
	if r.AddErr == nil || len(r.Notes) != 1 || !strings.Contains(r.Notes[0], "cannot read the CLI config") {
		t.Errorf("add error %v, notes %q", r.AddErr, r.Notes)
	}
	if want := filepath.Join(f.base, "home", ".config", "tdns", "certs", "client.crt"); r.ClientCert != want || !r.ClientMade {
		t.Errorf("client certificate %s (made %v), want %s made", r.ClientCert, r.ClientMade, want)
	}
	var sb strings.Builder
	printMweResult(&sb, r)
	if out := unwrapCommands(sb.String()); !strings.Contains(out, cliFor(f.cli)+" config add --name imr "+r.Path+"\n") {
		t.Errorf("printed:\n%s", sb.String())
	}
}

// No CLI config yet, and a cli.localconfig from the environment with its
// own client: block: the pair made, and the pin in the access file, are the
// local config's, the pair the CLI uses once config add has made the CLI
// config (CodeRabbit on #1357).
func TestConfigMweUsesTheLocalConfigsPair(t *testing.T) {
	t.Run("local config", func(t *testing.T) {
		f := newMweFixture(t)
		os.Remove(f.cli)
		// The default pair, were it used, goes into a home of the test's.
		t.Setenv("HOME", filepath.Join(f.base, "home"))
		local := filepath.Join(f.base, "local.yaml")
		lcert, lkey := filepath.Join(f.base, "local", "client.crt"), filepath.Join(f.base, "local", "client.key")
		writeFile(t, local, "client:\n   cert: "+lcert+"\n   key: "+lkey+"\n")
		t.Setenv("CLI.LOCALCONFIG", local)
		r := f.run(t, "auth", nil)
		if r.ClientCert != lcert || !r.ClientMade {
			t.Fatalf("client certificate %s (made %v), want the local config's %s made", r.ClientCert, r.ClientMade, lcert)
		}
		if cc := ReadCliClientConf(f.cli); cc.Cert != lcert {
			t.Fatalf("the CLI config made loads client %+v, want the local config's %s", cc, lcert)
		}
		cert, err := os.ReadFile(lcert)
		if err != nil {
			t.Fatal(err)
		}
		pin, err := pemCertPin(cert)
		if err != nil {
			t.Fatal(err)
		}
		if data, _ := os.ReadFile(r.Access); !strings.Contains(string(data), "#     pin:   "+pin+"\n") {
			t.Errorf("the access file lacks the local pair's pin %s:\n%s", pin, data)
		}
	})

	// With no cli.localconfig, the default pair: under HOME, but for
	// root, whose default pair is in /etc/tdns/certs, which a test does
	// not write (CodeRabbit on #1357).
	t.Run("default pair", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root's default pair is in /etc/tdns/certs")
		}
		f := newMweFixture(t)
		os.Remove(f.cli)
		t.Setenv("HOME", filepath.Join(f.base, "home"))
		r := f.run(t, "auth", nil)
		if want := filepath.Join(f.base, "home", ".config", "tdns", "certs", "client.crt"); r.ClientCert != want || !r.ClientMade {
			t.Errorf("no override: client certificate %s (made %v), want %s made", r.ClientCert, r.ClientMade, want)
		}
	})
}

// What config mwe prints: what it generated, the entry, and the next
// steps: start, config update --cert, config check.
func TestConfigMweOutput(t *testing.T) {
	f := newMweFixture(t)
	r := f.run(t, "auth", nil)
	var sb strings.Builder
	printMweResult(&sb, r)
	out := unwrapCommands(sb.String())
	tool := cliFor(f.cli)
	for _, want := range []string{
		"Generated a tdns-auth MWE for the entry \"auth\":\n   config       " + r.Path + "\n",
		"   ports        API 8989, DNS 5354\n",
		"   access file  " + r.Access + "\n",
		"Made your client certificate " + f.certPath,
		`Added the new entry "auth" to ` + f.cli + `.`,
		"Start the daemon:\n   " + f.bins["auth"] + " --config " + r.Path + "\n",
		"enrol your client certificate with it:\n   " + tool + " config update auth --cert\n",
		"\n   " + tool + " auth config check\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, sb.String())
		}
	}
	for _, l := range strings.Split(sb.String(), "\n") {
		if len(l) > 72 && !strings.Contains(l, f.base) {
			t.Errorf("line over 72: %q", l)
		}
	}
	// The config names the command that generated it, and its entry's check.
	cfg, _ := os.ReadFile(r.Path)
	for _, want := range []string{"Generated by `" + mweGeneratedBy("auth", f.bins["auth"]) + "`", " --command ", ToolName + " auth config check --serverconfig"} {
		if !strings.Contains(string(cfg), want) {
			t.Errorf("the config lacks %q", want)
		}
	}
}

// A tool that passes no generator has no config mwe: tdns-mp's call,
// NewCliConfigCmd(), is unchanged.
func TestConfigMweOnlyWithGenerators(t *testing.T) {
	if findChild(NewCliConfigCmd(), "mwe") != nil {
		t.Error("NewCliConfigCmd() has config mwe")
	}
	c := findChild(NewCliConfigCmd(AuthMweGenerator()), "mwe")
	if c == nil {
		t.Fatal("NewCliConfigCmd(AuthMweGenerator()) has no config mwe")
	}
	for _, flag := range []string{"role", "dir", "api-port", "dns-port"} {
		if c.Flags().Lookup(flag) == nil {
			t.Errorf("no --%s", flag)
		}
	}
	// The entry is named after the role (Johan, 2026-12-15).
	if c.Flags().Lookup("name") != nil {
		t.Error("config mwe has --name")
	}
	// A role the tool's generators do not cover is refused, naming the
	// ones they do.
	_, err := RunConfigMwe(mweOptions{Role: "imr", Gens: []MweGenerator{AuthMweGenerator()}})
	if err == nil || !strings.Contains(err.Error(), "it makes one for auth") {
		t.Errorf("imr with only auth's generator: %v", err)
	}
}

// mwePath is tdns-<role>.yaml.
func TestMwePath(t *testing.T) {
	if a := mwePath("/d", "imr"); a != "/d/tdns-imr.yaml" {
		t.Errorf("mwePath: %s", a)
	}
}

// A relative --config is written into the access file by its absolute
// path: the command there is run from wherever the operator is. The
// printed command keeps it as typed.
func TestConfigMweRelativeCliConfig(t *testing.T) {
	f := newMweFixture(t)
	t.Chdir(f.base)
	rel := filepath.Base(f.cli)
	r := f.run(t, "auth", func(o *mweOptions) { o.CliConfig = rel })
	data, err := os.ReadFile(r.Access)
	if err != nil {
		t.Fatal(err)
	}
	if want := cliFor(f.cli) + " config update auth --cert"; !strings.Contains(string(data), want) {
		t.Errorf("the access file lacks %q:\n%s", want, data)
	}
	if want := cliFor(rel) + " config add"; !strings.HasPrefix(r.AddCmd, want) {
		t.Errorf("printed add command %q; want it to start %q", r.AddCmd, want)
	}
}

// A relative --dir is made absolute before the daemon config names its
// files with it: the daemon starts from another directory.
func TestConfigMweRelativeDirIsAbsolute(t *testing.T) {
	f := newMweFixture(t)
	t.Chdir(f.base)
	r := f.run(t, "auth", func(o *mweOptions) { o.Dir = filepath.Base(f.dir) })
	if want := filepath.Join(f.dir, "tdns-auth.yaml"); r.Path != want {
		t.Errorf("config at %s, want %s", r.Path, want)
	}
	data, err := os.ReadFile(r.Path)
	if err != nil {
		t.Fatal(err)
	}
	mf := MweFilesFor(r.Path)
	for _, p := range []string{mf.CertFile, mf.KeyFile, mf.DBFile} {
		if !strings.Contains(string(data), p) {
			t.Errorf("the config does not name %s:\n%s", p, data)
		}
	}
}

// The port check reads the daemon configs in a directory whose name holds
// brackets, which a glob would take for a pattern (CodeRabbit on #1357).
func TestConfigMwePortsInABracketedDir(t *testing.T) {
	f := newMweFixture(t)
	f.dir = filepath.Join(f.base, "dns[1]")
	os.MkdirAll(f.dir, 0o755)
	writeFile(t, filepath.Join(f.dir, "tdns-agent-lost.yaml"), "apiserver:\n   addresses: [ 127.0.0.1:9100 ]\n")
	_, err := RunConfigMwe(f.opts("agent", func(o *mweOptions) { o.ApiPort = 9100 }))
	if err == nil || !strings.Contains(flat(err.Error()), "tdns-agent-lost.yaml uses it") {
		t.Errorf("got %v; want the port refused", err)
	}
}

// A daemon config beside it that reads but does not decode (here its
// service.binary is a list) has ports no one knows: refused, not taken
// for one with none (CodeRabbit on #1363).
func TestConfigMweRefusesADaemonConfigThatDoesNotDecode(t *testing.T) {
	f := newMweFixture(t)
	os.MkdirAll(f.dir, 0o755)
	writeFile(t, filepath.Join(f.dir, "tdns-auth-typo.yaml"),
		"service:\n   binary: [ /usr/local/libexec/tdns-auth ]\nlisteners:\n   addresses: [ 127.0.0.1:5353 ]\n")
	before := f.snapshot(t)
	_, err := RunConfigMwe(f.opts("agent", nil))
	if err == nil || !strings.Contains(flat(err.Error()), "tdns-auth-typo.yaml does not read") {
		t.Errorf("got %v; want the undecodable config refused", err)
	}
	if !reflect.DeepEqual(before, f.snapshot(t)) {
		t.Error("the refused run changed files")
	}
}

// A daemon certificate and key that are both there but not one pair are
// refused before anything is written: the entry would pin a certificate
// the daemon cannot serve. A real pair is kept (CodeRabbit on #1357).
func TestConfigMweRefusesAMismatchedDaemonPair(t *testing.T) {
	f := newMweFixture(t)
	other := filepath.Join(f.base, "other")
	os.MkdirAll(other, 0o755)
	if _, err := ensureSelfSignedCert(filepath.Join(other, "a.crt"), filepath.Join(other, "a.key")); err != nil {
		t.Fatal(err)
	}
	if _, err := ensureSelfSignedCert(filepath.Join(other, "b.crt"), filepath.Join(other, "b.key")); err != nil {
		t.Fatal(err)
	}
	mf := MweFilesFor(mwePath(f.dir, "agent"))
	os.MkdirAll(filepath.Dir(mf.CertFile), 0o755)
	copyFile := func(from, to string) {
		data, err := os.ReadFile(from)
		if err != nil {
			t.Fatal(err)
		}
		writeFile(t, to, string(data))
	}
	copyFile(filepath.Join(other, "a.crt"), mf.CertFile)
	copyFile(filepath.Join(other, "b.key"), mf.KeyFile)
	before := f.snapshot(t)
	if _, err := RunConfigMwe(f.opts("agent", nil)); err == nil || !strings.Contains(flat(err.Error()), "is not a usable pair") {
		t.Errorf("mismatched pair: %v", err)
	}
	if !reflect.DeepEqual(before, f.snapshot(t)) {
		t.Error("the refused run changed files")
	}
	copyFile(filepath.Join(other, "a.key"), mf.KeyFile)
	r := f.run(t, "agent", nil)
	if got := mustEntries(t, f.cli); len(got) != 1 || got[0].Pins[0] != apiCertPinOfFile(t, filepath.Join(other, "a.crt")) {
		t.Errorf("the kept pair's pin: %+v (%s)", got, r.Path)
	}
}

// apiCertPin takes the first certificate in the file, also after a key
// block, as the daemon loads it (CodeRabbit on #1357).
func TestApiCertPinSkipsAKeyBlock(t *testing.T) {
	dir := t.TempDir()
	cert, key := filepath.Join(dir, "a.crt"), filepath.Join(dir, "a.key")
	if _, err := ensureSelfSignedCert(cert, key); err != nil {
		t.Fatal(err)
	}
	k, _ := os.ReadFile(key)
	c, _ := os.ReadFile(cert)
	both := filepath.Join(dir, "both.pem")
	writeFile(t, both, string(k)+string(c))
	pin, err := apiCertPin(&DaemonApi{ConfigFile: filepath.Join(dir, "tdns-auth.yaml"), CertFile: both})
	if err != nil || pin != apiCertPinOfFile(t, cert) {
		t.Errorf("got %q, %v; want the certificate's pin", pin, err)
	}
	writeFile(t, both, string(k))
	if _, err := apiCertPin(&DaemonApi{ConfigFile: filepath.Join(dir, "tdns-auth.yaml"), CertFile: both}); err == nil {
		t.Error("a file with no certificate was accepted")
	}
}

// apiCertPinOfFile is the pin of the PEM certificate in file.
func apiCertPinOfFile(t *testing.T, file string) string {
	t.Helper()
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	pin, err := pemCertPin(data)
	if err != nil {
		t.Fatal(err)
	}
	return pin
}

// A daemon config this user may not read, or a directory of them, does
// not stop config mwe: its ports are not known, and a Note says which
// were not checked (Johan, 2026-12-17, on cubic's finding on #1357). One
// that reads but does not decode is still refused (above).
func TestConfigMweNotesTheConfigsItCannotRead(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads every file")
	}
	t.Run("file", func(t *testing.T) {
		f := newMweFixture(t)
		os.MkdirAll(f.dir, 0o755)
		locked := filepath.Join(f.dir, "tdns-auth-locked.yaml")
		writeFile(t, locked, "apiserver:\n   addresses: [ 127.0.0.1:8990 ]\n")
		if err := os.Chmod(locked, 0); err != nil {
			t.Fatal(err)
		}
		r, err := RunConfigMwe(f.opts("agent", nil))
		if err != nil {
			t.Fatal(err)
		}
		if !hasNote(r.Notes, "cannot read the daemon config "+locked+" (permission denied)") {
			t.Errorf("notes %q; want one naming %s", r.Notes, locked)
		}
	})
	t.Run("include", func(t *testing.T) {
		f := newMweFixture(t)
		os.MkdirAll(f.dir, 0o755)
		inc := filepath.Join(f.dir, "locked-inc.yaml")
		writeFile(t, inc, "listeners:\n   addresses: [ 127.0.0.1:5356 ]\n")
		if err := os.Chmod(inc, 0); err != nil {
			t.Fatal(err)
		}
		main := filepath.Join(f.dir, "tdns-auth-inc.yaml")
		writeFile(t, main, "include:\n   - locked-inc.yaml\napiserver:\n   addresses: [ 127.0.0.1:8990 ]\n")
		// The main file's ports are still checked.
		if _, err := RunConfigMwe(f.opts("agent", func(o *mweOptions) { o.ApiPort = 8990 })); err == nil || !strings.Contains(flat(err.Error()), "port 8990 is taken") {
			t.Errorf("got %v; want the main file's port taken", err)
		}
		r, err := RunConfigMwe(f.opts("agent", nil))
		if err != nil {
			t.Fatal(err)
		}
		if !hasNote(r.Notes, "cannot read "+inc+", an include: of the daemon config "+main+" (permission denied)") {
			t.Errorf("notes %q; want one naming %s", r.Notes, inc)
		}
	})
	t.Run("directory", func(t *testing.T) {
		f := newMweFixture(t)
		os.MkdirAll(f.dir, 0o755)
		// Written to, but not listed: its daemon configs are not known.
		if err := os.Chmod(f.dir, 0o300); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.Chmod(f.dir, 0o755) })
		r, err := RunConfigMwe(f.opts("agent", nil))
		if err != nil {
			t.Fatal(err)
		}
		if !hasNote(r.Notes, "cannot read the directory "+f.dir+" (permission denied)") {
			t.Errorf("notes %q; want one naming %s", r.Notes, f.dir)
		}
	})
}

// hasNote says whether one of notes starts with lead.
func hasNote(notes []string, lead string) bool {
	for _, n := range notes {
		if strings.HasPrefix(n, lead) {
			return true
		}
	}
	return false
}

// A client pair this user may not read is refused before anything is
// written: it is not taken for a pair that is not there yet, which config
// mwe would make once the MWE's files are written (cubic on #1357).
func TestConfigMweRefusesAnUnreadableClientPair(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads any file")
	}
	f := newMweFixture(t)
	me := filepath.Dir(f.certPath)
	if err := os.MkdirAll(me, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(me, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(me, 0o700) })
	_, err := RunConfigMwe(f.opts("auth", nil))
	if err == nil || !strings.Contains(flat(err.Error()), f.certPath) || !strings.Contains(flat(err.Error()), "nothing was written") {
		t.Fatalf("an unreadable client pair: %v, want a refusal naming %s, with nothing written", err, f.certPath)
	}
	if _, serr := os.Lstat(mwePath(f.dir, "auth")); !errors.Is(serr, fs.ErrNotExist) {
		t.Errorf("the daemon config was written (%v)", serr)
	}
}

// A failure once the MWE's files are written says how to finish: config
// mwe does not write over the files it wrote, so running it again is
// refused, and the config add it would have run comes next (cubic on
// #1357). Here the client certificate cannot be written.
func TestConfigMweSaysHowToGoOnAfterItsFilesAreWritten(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes into any directory")
	}
	f := newMweFixture(t)
	me := filepath.Dir(f.certPath)
	if err := os.MkdirAll(me, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(me, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(me, 0o700) })
	path := mwePath(f.dir, "auth")
	_, err := RunConfigMwe(f.opts("auth", nil))
	if err == nil || !strings.Contains(flat(err.Error()), " config add --name auth "+path) {
		t.Fatalf("the client certificate cannot be written: %v, want the config add that finishes", err)
	}
	if _, serr := os.Lstat(path); serr != nil {
		t.Errorf("the daemon config is not there (%v): the failure is meant to come after it is written", serr)
	}
}

// One file of the default API pair is refused, as the daemon refuses it:
// a key without its certificate is not a daemon that has not started yet,
// and a certificate without its key is not one it serves (cubic on #1358).
// Nothing is written.
func TestAddStoppedDaemonHalfDefaultPair(t *testing.T) {
	for _, keep := range []string{"cert", "key"} {
		t.Run(keep, func(t *testing.T) {
			f := newMweFixture(t)
			cfg := filepath.Join(f.base, "tdns-auth.yaml")
			writeFile(t, cfg, "service:\n   name: TDNS-AUTH\n   binary: "+f.bins["auth"]+"\napiserver:\n   addresses: [ 127.0.0.1:7000 ]\n")
			withApiCert(t, cfg)
			cert, key := tdns.ApiCertPaths(cfg)
			gone := key
			if keep == "key" {
				gone = cert
			}
			if err := os.Remove(gone); err != nil {
				t.Fatal(err)
			}
			before := f.snapshot(t)
			_, err := AddDaemonConfig(AddOptions{CliConfig: f.cli, DaemonConfig: cfg, Name: "auth"})
			if want := tdns.HalfApiCertPairError(cert, key, keep == "cert").Error(); err == nil || !strings.Contains(err.Error(), want) {
				t.Errorf("only the %s of the default pair: %v, want %q", keep, err, want)
			}
			if !reflect.DeepEqual(before, f.snapshot(t)) {
				t.Error("the refused add changed files")
			}
		})
	}
}

// TestDaemonPortsIncludes: an include: that is not there is told as one
// that cannot be read is (the main file's ports, and an unreadPorts error
// naming it), but one that reads and does not decode is an error, as the
// main file's own is: its daemon may run on any port.
func TestDaemonPortsIncludes(t *testing.T) {
	dir := t.TempDir()
	main := filepath.Join(dir, "tdns-auth.yaml")
	t.Run("missing", func(t *testing.T) {
		writeFile(t, main, "include:\n   - gone.yaml\napiserver:\n   addresses: [ 127.0.0.1:8990 ]\n")
		ports, err := daemonPorts(main)
		var u unreadPorts
		if !errors.As(err, &u) || !u.include || ports[8990] == "" {
			t.Fatalf("an include: that is not there: ports %v, err %v; want the main file's ports and an unreadPorts naming the include", ports, err)
		}
		if n := u.note(main); !strings.Contains(n, filepath.Join(dir, "gone.yaml")) {
			t.Errorf("note %q does not name the include", n)
		}
	})
	t.Run("does not decode", func(t *testing.T) {
		writeFile(t, filepath.Join(dir, "bad.yaml"), "apiserver: [\n")
		writeFile(t, main, "include:\n   - bad.yaml\napiserver:\n   addresses: [ 127.0.0.1:8990 ]\n")
		ports, err := daemonPorts(main)
		var u unreadPorts
		if err == nil || errors.As(err, &u) {
			t.Fatalf("an include: that does not decode: ports %v, err %v; want an error, not a note", ports, err)
		}
	})
}
