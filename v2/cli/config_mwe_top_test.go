/*
 * Copyright (c) Johan Stenstam, johani@johani.org
 *
 * The top-level `config mwe --role R [--name N]`.
 */
package cli

import (
	"context"
	"crypto/tls"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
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
}

func newMweFixture(t *testing.T) *mweFixture {
	t.Helper()
	withCleanRoleRegistry(t)
	withMweTopRoles(t)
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
	// The system's daemon configs are not the test's.
	savedSys := mweSystemConfigDir
	mweSystemConfigDir = filepath.Join(base, "system")
	t.Cleanup(func() { mweSystemConfigDir = savedSys })

	f := &mweFixture{base: base, dir: filepath.Join(base, "etc"), cli: filepath.Join(base, "cli.yaml"),
		certPath: filepath.Join(base, "me", "client.crt"), keyPath: filepath.Join(base, "me", "client.key")}
	// The operator's pair goes where the CLI config says, never into the
	// home directory of whoever runs the tests.
	writeFile(t, f.cli, "client:\n   cert: "+f.certPath+"\n   key: "+f.keyPath+"\n")
	f.root = &cobra.Command{Use: ToolName}
	f.root.AddCommand(NewCliConfigCmd(tdnsMweGenerators()...), &cobra.Command{Use: "cert"}, &cobra.Command{Use: "client"})
	return f
}

// withMweTopRoles restores, when the test ends, the roles NewCliConfigCmd
// recorded (and the help texts that name them).
func withMweTopRoles(t *testing.T) {
	t.Helper()
	saved := mweTopRoles
	t.Cleanup(func() { setMweTopRoles(saved) })
}

func tdnsMweGenerators() []MweGenerator {
	return []MweGenerator{AuthMweGenerator(), AgentMweGenerator(), ImrMweGenerator()}
}

func (f *mweFixture) opts(role, name string, mod func(*mweOptions)) mweOptions {
	o := mweOptions{CliConfig: f.cli, Role: role, Name: name, Dir: f.dir, Gens: tdnsMweGenerators()}
	o.CommandWordTaken, o.CommandExists = treeLookups(f.root)
	if mod != nil {
		mod(&o)
	}
	return o
}

func (f *mweFixture) run(t *testing.T, role, name string, mod func(*mweOptions)) *mweResult {
	t.Helper()
	r, err := RunConfigMwe(f.opts(role, name, mod))
	if err != nil {
		t.Fatalf("config mwe --role %s --name %q: %v", role, name, err)
	}
	if r.AddErr != nil {
		t.Fatalf("config mwe --role %s --name %q: the entry was not added: %v", role, name, r.AddErr)
	}
	return r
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
		if d.Type()&fs.ModeSymlink != 0 {
			to, err := os.Readlink(p)
			out[p+" ->"] = to
			return err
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

// The file is tdns-<role>-<name>.yaml with --name, else tdns-<role>.yaml,
// and the entry is the name, else the role: config-file: only, as config
// add writes a stopped daemon's. Every file an MWE writes or names is
// named after its stem, so two in one directory share none.
func TestConfigMwePathsAndEntries(t *testing.T) {
	f := newMweFixture(t)
	auth := f.run(t, "auth", "", nil)
	test := f.run(t, "auth", "test", func(o *mweOptions) { o.ApiPort, o.DnsPort = 8990, 5355 })
	imr := f.run(t, "imr", "", nil)
	agent := f.run(t, "agent", "sec", nil)

	want := []ApiDetails{
		{Name: "auth", Role: "auth", ConfigFile: filepath.Join(f.dir, "tdns-auth.yaml")},
		{Name: "test", Role: "auth", ConfigFile: filepath.Join(f.dir, "tdns-auth-test.yaml")},
		{Name: "imr", Role: "imr", ConfigFile: filepath.Join(f.dir, "tdns-imr.yaml")},
		{Name: "sec", Role: "agent", ConfigFile: filepath.Join(f.dir, "tdns-agent-sec.yaml")},
	}
	if got := mustEntries(t, f.cli); !reflect.DeepEqual(got, want) {
		t.Errorf("entries:\n got %+v\nwant %+v", got, want)
	}
	for i, r := range []*mweResult{auth, test, imr, agent} {
		if r.Path != want[i].ConfigFile || r.Name != want[i].Name {
			t.Errorf("result %d: path %s, name %s; want %s, %s", i, r.Path, r.Name, want[i].ConfigFile, want[i].Name)
		}
	}

	owner := map[string]string{}
	for _, r := range []*mweResult{auth, test, imr, agent} {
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
	// The ports given are the ports written.
	if got, _ := daemonPorts(test.Path); got[8990] != "apiserver.addresses" || got[5355] != "listeners.addresses" {
		t.Errorf("tdns-auth-test.yaml ports: %v", got)
	}
	if got, _ := daemonPorts(auth.Path); got[8989] == "" || got[5354] == "" {
		t.Errorf("tdns-auth.yaml default ports: %v", got)
	}
	for _, p := range []string{"zones/tdns-auth-test/signed.example.zone", "certs/tdns-auth-test.crt", "certs/tdns-imr.key"} {
		if _, err := os.Stat(filepath.Join(f.dir, p)); err != nil {
			t.Errorf("%s: %v", p, err)
		}
	}
}

// Every check runs before anything is written: a refusal leaves every file
// as it was, the CLI config included.
func TestConfigMweRefusesBeforeWriting(t *testing.T) {
	f := newMweFixture(t)
	f.run(t, "auth", "", nil)                                                         // auth, ports 8989/5354
	f.run(t, "imr", "res", func(o *mweOptions) { o.ApiPort, o.DnsPort = 8081, 5357 }) // res
	writeFile(t, filepath.Join(f.dir, "tdns-agent-lost.yaml"), "apiserver:\n   addresses: [ 127.0.0.1:9100 ]\n")
	os.MkdirAll(filepath.Join(f.dir, "certs"), 0o755)
	writeFile(t, filepath.Join(f.dir, "certs", "tdns-auth-half.crt"), "x")

	for _, tc := range []struct {
		what, role, name string
		mod              func(*mweOptions)
		want             string
	}{
		{"no role", "", "", nil, "--role is required"},
		{"an unknown role", "nosuch", "x", nil, "nosuch is not a role of tdns-cli; config mwe makes an MWE for auth, agent or imr. Its other role, scanner, has no MWE."},
		{"the scanner, which has no generator", "scanner", "x", nil, "no MWE for role scanner; it makes one for auth, agent or imr"},
		{"an existing daemon config", "auth", "", nil, "exists"},
		{"an invalid name", "auth", "Bad_Name", nil, "is not usable"},
		{"a name an entry holds", "agent", "res", nil, `the name res is taken by the entry "res"`},
		{"a reserved word", "agent", "config", nil, "the name config is taken by a role or a command"},
		{"another role's word", "agent", "imr", nil, "the name imr is taken by"},
		{"help", "agent", "help", nil, "the name help is taken by"},
		{"a port another entry's daemon uses", "auth", "two", nil, "port 8989 is taken"},
		{"a port of a daemon config in the directory", "agent", "x", func(o *mweOptions) { o.ApiPort = 9100 }, "tdns-agent-lost.yaml uses it"},
		{"a port of another entry's daemon, given", "agent", "y", func(o *mweOptions) { o.ApiPort = 8081 }, "port 8081 is taken"},
		{"one port for both", "agent", "z", func(o *mweOptions) { o.ApiPort, o.DnsPort = 9200, 9200 }, "both 9200"},
		{"a port out of range", "agent", "z", func(o *mweOptions) { o.DnsPort = 70000 }, "is not a port"},
		{"half a certificate pair", "auth", "half", func(o *mweOptions) { o.ApiPort, o.DnsPort = 9300, 9301 }, "half there"},
	} {
		t.Run(tc.what, func(t *testing.T) {
			before := f.snapshot(t)
			r, err := RunConfigMwe(f.opts(tc.role, tc.name, tc.mod))
			if err == nil || !strings.Contains(flat(err.Error()), tc.want) {
				t.Fatalf("got %+v, %v; want an error with %q", r, err, tc.want)
			}
			if after := f.snapshot(t); !reflect.DeepEqual(before, after) {
				t.Errorf("a refused run changed files")
			}
		})
	}

	// An entry with an address and no config-file: holds its port too.
	writeFile(t, f.cli, "client:\n   cert: "+f.certPath+"\n   key: "+f.keyPath+
		"\napiservers:\n   - name: far\n     role: agent\n     baseurl: https://127.0.0.1:9400/api/v1\n")
	if _, err := RunConfigMwe(f.opts("agent", "w", func(o *mweOptions) { o.ApiPort = 9400 })); err == nil || !strings.Contains(flat(err.Error()), `entry "far"`) {
		t.Errorf("an entry's loopback address: %v", err)
	}
}

// offered is the config mwe command that the refusal err offers, as the
// options that run it.
func (f *mweFixture) offered(t *testing.T, err error) mweOptions {
	t.Helper()
	s := flat(err.Error())
	i := strings.LastIndex(s, " config mwe ")
	start := -1
	if i >= 0 {
		start = strings.LastIndex(s[:i], ToolName+" ")
	}
	if start < 0 {
		t.Fatalf("no config mwe command offered: %v", err)
	}
	// The CLI config it runs with is the one it names, else the system's:
	// never the fixture's unless it says so.
	o := f.opts("", "", func(o *mweOptions) { o.Dir, o.CliConfig = "", DefaultCliConfigFile })
	global := strings.Fields(s[start+len(ToolName) : i])
	for j := 0; j < len(global); j += 2 {
		if global[j] != "--config" || j+1 == len(global) {
			t.Fatalf("offered command has %q before config mwe: %v", global[j:], err)
		}
		o.CliConfig = global[j+1]
	}
	if o.CliConfig != f.cli {
		t.Fatalf("offered command runs with the CLI config %s, not %s: %v", o.CliConfig, f.cli, err)
	}
	words := strings.Fields(s[i+len(" config mwe "):])
	for j := 0; j+1 < len(words); j += 2 {
		port := func() int {
			n, err := strconv.Atoi(words[j+1])
			if err != nil {
				t.Fatalf("offered %s %q: %v", words[j], words[j+1], err)
			}
			return n
		}
		switch words[j] {
		case "--role":
			o.Role = words[j+1]
		case "--name":
			o.Name = words[j+1]
		case "--dir":
			o.Dir = words[j+1]
		case "--api-port":
			o.ApiPort = port()
		case "--dns-port":
			o.DnsPort = port()
		default:
			t.Fatalf("offered command has %q: %v", words[j], err)
		}
	}
	return o
}

// state is what RunConfigMwe finds for o before its checks: the CLI
// config's entries and the ports in use in the fixture's directory.
func (f *mweFixture) state(t *testing.T, o mweOptions) *mweState {
	t.Helper()
	existing, _, err := cliEntries(o.CliConfig)
	if err != nil {
		t.Fatal(err)
	}
	g := mweGenerator(o.Gens, o.Role)
	if g == nil {
		t.Fatalf("no generator for %s", o.Role)
	}
	used, _, _ := mweUsedPorts(o, existing, []string{f.dir})
	return &mweState{o: o, g: g, dir: f.dir, ports: g.Ports, existing: existing, used: used}
}

// runOffered runs the command the refusal err offers; it must work.
func (f *mweFixture) runOffered(t *testing.T, err error) *mweResult {
	t.Helper()
	o := f.offered(t, err)
	r, rerr := RunConfigMwe(o)
	if rerr != nil {
		t.Fatalf("the offered command (%+v) is refused: %v\noffered by: %v", o, rerr, err)
	}
	if r.AddErr != nil {
		t.Fatalf("the offered command (%+v): the entry was not added: %v", o, r.AddErr)
	}
	return r
}

// Without --name, a role's name that an entry holds is refused, with the
// command that takes a free name (Q1, proposed): the name is never chosen
// silently. An existing tdns-<role>.yaml is refused the same way. The
// command offered works as printed: its ports are free too.
func TestConfigMweRoleNameTaken(t *testing.T) {
	f := newMweFixture(t)
	// An auth entry for a daemon elsewhere, on the role's default ports:
	// tdns-auth.yaml in the MWE directory is free, the name auth is not.
	other := filepath.Join(f.base, "elsewhere", "tdns-auth.yaml")
	os.MkdirAll(filepath.Dir(other), 0o755)
	writeFile(t, other, "service:\n   name: TDNS-AUTH\napiserver:\n   addresses: [ 127.0.0.1:8989 ]\n"+
		"listeners:\n   addresses: [ 127.0.0.1:5354 ]\n")
	writeFile(t, f.cli, "client:\n   cert: "+f.certPath+"\n   key: "+f.keyPath+
		"\napiservers:\n   - name: auth\n     role: auth\n     config-file: "+other+"\n")
	before := f.snapshot(t)
	_, err := RunConfigMwe(f.opts("auth", "", nil))
	if err == nil || !strings.Contains(flat(err.Error()), mweCommand(cliFor(f.cli), "auth", "auth2")+" --dir "+f.dir+" --api-port 8990") {
		t.Fatalf("got %v; want the refusal with --name auth2 and a free API port", err)
	}
	if !strings.Contains(flat(err.Error()), `the entry "auth" (config-file: `+other+`)`) {
		t.Errorf("the refusal does not name the entry and its config-file: %v", err)
	}
	if !reflect.DeepEqual(before, f.snapshot(t)) {
		t.Error("the refused run changed files")
	}

	// The command offered works, and the next offer skips what is taken:
	// the name, and the ports of both daemons.
	f.runOffered(t, err)
	_, err = RunConfigMwe(f.opts("auth", "", nil))
	if err == nil || !strings.Contains(flat(err.Error()), "--name auth3") {
		t.Fatalf("second refusal: %v", err)
	}
	r := f.runOffered(t, err)
	if r.Name != "auth3" {
		t.Errorf("second offer took %q", r.Name)
	}

	// The role's own file exists, run twice on the defaults: refused, with
	// a name and ports that work, and the config add of the existing file
	// when no entry names it.
	g := newMweFixture(t)
	g.run(t, "imr", "", nil)
	_, err = RunConfigMwe(g.opts("imr", "", nil))
	if err == nil || !strings.Contains(flat(err.Error()), "tdns-imr.yaml exists") || !strings.Contains(flat(err.Error()), "--name imr2") {
		t.Fatalf("existing tdns-imr.yaml: %v", err)
	}
	if strings.Contains(err.Error(), "Error:") {
		t.Errorf("the refusal repeats Error: %q", err)
	}
	if strings.Contains(err.Error(), "No entry names it") {
		t.Errorf("an entry names it, but config add is offered: %v", err)
	}
	g.runOffered(t, err)

	h := newMweFixture(t)
	os.MkdirAll(h.dir, 0o755)
	writeFile(t, filepath.Join(h.dir, "tdns-auth.yaml"), "apiserver:\n   addresses: [ 127.0.0.1:7000 ]\n")
	_, err = RunConfigMwe(h.opts("auth", "", nil))
	if err == nil || !strings.Contains(flat(err.Error()), cliFor(h.cli)+" config add "+filepath.Join(h.dir, "tdns-auth.yaml")) ||
		!strings.Contains(flat(err.Error()), "--name auth2") {
		t.Errorf("tdns-auth.yaml with no entry: %v", err)
	}
}

// Both ports taken are named in one refusal, with a command whose ports
// are free.
func TestConfigMwePortsTaken(t *testing.T) {
	f := newMweFixture(t)
	f.run(t, "auth", "", nil)
	_, err := RunConfigMwe(f.opts("auth", "two", nil))
	msg := flat(err.Error())
	if err == nil || !strings.Contains(msg, "port 8989 is taken") || !strings.Contains(msg, "port 5354 is taken") ||
		!strings.Contains(msg, "--api-port and --dns-port") {
		t.Fatalf("both ports taken: %v", err)
	}
	if r := f.runOffered(t, err); r.Name != "two" || r.Ports != (MwePorts{API: 8990, DNS: 5355}) {
		t.Errorf("offered: name %q, ports %+v", r.Name, r.Ports)
	}
}

// A port taken moves up to the next free one, or, with none free above
// it, down to the next free one below: the offered command's ports are
// free.
func TestMweOfferPorts(t *testing.T) {
	used := map[int]portUser{8989: {}, 8990: {}, 5354: {}, 65535: {}, 65534: {}}
	if got := mweOfferPorts(MwePorts{API: 8989, DNS: 8991}, used); got != (MwePorts{API: 8992, DNS: 8991}) {
		t.Errorf("got %+v", got)
	}
	if got := mweOfferPorts(MwePorts{API: 65535, DNS: 65533}, used); got != (MwePorts{API: 65532, DNS: 65533}) {
		t.Errorf("got %+v", got)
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
// the operator's entry uncommented it has that one client: named
// operator (Johan's ruling on Q6), with the pin of the client
// certificate, made when there was none.
func TestConfigMweAccessFile(t *testing.T) {
	f := newMweFixture(t)
	r := f.run(t, "auth", "", nil)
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
	// The certificate made is named as config add names you: only the
	// access file's entry is operator.
	if c, err := tls.LoadX509KeyPair(f.certPath, f.keyPath); err != nil || c.Leaf == nil || c.Leaf.Subject.CommonName != defaultClientName() {
		t.Errorf("client certificate: %v; want the common name %s", err, defaultClientName())
	}

	// A second MWE reuses the pair: same pin, nothing made.
	r2 := f.run(t, "agent", "", nil)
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
	r, err := RunConfigMwe(f.opts("auth", "test", func(o *mweOptions) { o.Ctx = ctx }))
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
	for _, p := range []string{r.Path, r.Access, filepath.Join(f.dir, "certs", "tdns-auth-test.crt")} {
		if _, err := os.Stat(p); err != nil {
			t.Errorf("%s: %v", p, err)
		}
	}
	var sb strings.Builder
	printMweResult(&sb, r)
	out := unwrapCommands(sb.String())
	add := cliFor(f.cli) + " config add --name test " + r.Path
	if !strings.Contains(out, "The entry was not added: the CLI config is locked by another edit.") ||
		!strings.Contains(out, "retry the add") || !strings.Contains(out, "\n   "+add+"\n") {
		t.Errorf("printed:\n%s", sb.String())
	}
	if strings.Contains(out, "as root") {
		t.Errorf("a held lock is not a matter of root:\n%s", sb.String())
	}

	if _, err := RunConfigMwe(f.opts("auth", "more", nil)); err == nil || !strings.Contains(flat(err.Error()), "tdns-auth-test.yaml uses it") {
		t.Errorf("the directory's MWE without an entry: %v", err)
	}
	// The printed command completes the setup.
	res, err := AddDaemonConfig(AddOptions{CliConfig: f.cli, DaemonConfig: r.Path, Name: "test"})
	if err != nil || res.Entry.Name != "test" || res.Entry.Role != "auth" {
		t.Errorf("config add --name test: %+v, %v", res, err)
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
	r, err := RunConfigMwe(f.opts("imr", "", nil))
	if err != nil {
		t.Fatal(err)
	}
	if r.AddErr == nil || len(r.Notes) != 1 || !strings.Contains(r.Notes[0], "cannot read the CLI config") ||
		!strings.Contains(r.Notes[0], "nor the ports against their daemons") {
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

// What config mwe prints: what it generated, the entry, and the next
// steps: start, config update --cert, config check.
func TestConfigMweOutput(t *testing.T) {
	f := newMweFixture(t)
	r := f.run(t, "auth", "test", nil)
	var sb strings.Builder
	printMweResult(&sb, r)
	out := unwrapCommands(sb.String())
	tool := cliFor(f.cli)
	for _, want := range []string{
		"Generated a tdns-auth MWE for the entry \"test\":\n   config       " + r.Path + "\n",
		"   ports        API 8989, DNS 5354\n",
		"   access file  " + r.Access + "\n",
		"Made your client certificate " + f.certPath,
		`Added the new entry "test" to ` + f.cli + `.`,
		"Start the daemon:\n   tdns-auth --config " + r.Path + "\n",
		"\n   " + tool + " config update test --cert\n",
		"\n   " + tool + " test config check\n",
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
	// The config names the command that generated it, and its entry's
	// check, each with the run's CLI config.
	cfg, _ := os.ReadFile(r.Path)
	for _, want := range []string{
		"Generated by `" + tool + " config mwe --role auth --name test --dir " + f.dir + "`",
		"#   " + tool + " test config check --serverconfig <this file>\n",
	} {
		if !strings.Contains(string(cfg), want) {
			t.Errorf("the config lacks %q:\n%s", want, cfg)
		}
	}
	// With the default CLI config, the commands are the tool's alone.
	if got := newMweTemplate(MweParams{Role: "imr", Name: "x", Path: "/d/tdns-imr-x.yaml"}); got.generated != ToolName+" config mwe --role imr --name x" ||
		got.check != ToolName+" x config check --serverconfig <this file>" {
		t.Errorf("default CLI config: %q, %q", got.generated, got.check)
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
	for _, flag := range []string{"role", "name", "dir", "api-port", "dns-port"} {
		if c.Flags().Lookup(flag) == nil {
			t.Errorf("no --%s", flag)
		}
	}
	// A role the tool's generators do not cover is refused, naming the
	// ones they do.
	_, err := RunConfigMwe(mweOptions{Role: "imr", Gens: []MweGenerator{AuthMweGenerator()}})
	if err == nil || !strings.Contains(err.Error(), "it makes one for auth") {
		t.Errorf("imr with only auth's generator: %v", err)
	}
}

// mwePath is tdns-<role>-<name>.yaml with a name, else tdns-<role>.yaml.
func TestMwePath(t *testing.T) {
	if a, b := mwePath("/d", "imr", ""), mwePath("/d", "imr", "x"); a != "/d/tdns-imr.yaml" || b != "/d/tdns-imr-x.yaml" {
		t.Errorf("mwePath: %s, %s", a, b)
	}
}

// A CLI config this user may not read: the ports are still checked
// against the daemon configs in its directory and in the system's (here,
// the MWE directory stands in for /etc/tdns).
func TestConfigMweCliConfigUnreadablePorts(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads every file")
	}
	f := newMweFixture(t)
	t.Setenv("HOME", filepath.Join(f.base, "home"))
	f.run(t, "auth", "", nil)
	// A daemon config beside the CLI config.
	writeFile(t, filepath.Join(f.base, "tdns-agent.yaml"), "apiserver:\n   addresses: [ 127.0.0.1:8987 ]\n")
	if err := os.Chmod(f.cli, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(f.cli, 0o600) })
	mweSystemConfigDir = f.dir
	user := filepath.Join(f.base, "user")

	_, err := RunConfigMwe(f.opts("auth", "mine", func(o *mweOptions) { o.Dir = user }))
	if err == nil || !strings.Contains(flat(err.Error()), "port 8989 is taken: "+filepath.Join(f.dir, "tdns-auth.yaml")) {
		t.Errorf("a port of a daemon in the system's directory: %v", err)
	}
	_, err = RunConfigMwe(f.opts("agent", "mine", func(o *mweOptions) { o.Dir = user }))
	if err == nil || !strings.Contains(flat(err.Error()), filepath.Join(f.base, "tdns-agent.yaml")+" uses it") {
		t.Errorf("a port of a daemon beside the CLI config: %v", err)
	}
	if _, err := os.Stat(user); err == nil {
		t.Errorf("a refused run wrote %s", user)
	}

	// A daemon config this user may not read is named in a note.
	locked := filepath.Join(f.dir, "tdns-imr-locked.yaml")
	writeFile(t, locked, "apiserver:\n   addresses: [ 127.0.0.1:9999 ]\n")
	os.Chmod(locked, 0)
	t.Cleanup(func() { os.Chmod(locked, 0o600) })
	r, err := RunConfigMwe(f.opts("imr", "mine", func(o *mweOptions) { o.Dir = user }))
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, n := range r.Notes {
		found = found || strings.Contains(n, "cannot read the daemon config "+locked)
	}
	if !found {
		t.Errorf("notes %q lack %s", r.Notes, locked)
	}
}

// The operator's client pair is refused before anything is written when
// ensureClientCert would refuse it: a key without its certificate, a
// certificate that does not parse, a certificate and key that are no pair.
func TestCheckClientPair(t *testing.T) {
	d := t.TempDir()
	certA, keyA := filepath.Join(d, "a.crt"), filepath.Join(d, "a.key")
	certB, keyB := filepath.Join(d, "b.crt"), filepath.Join(d, "b.key")
	for _, p := range [][2]string{{certA, keyA}, {certB, keyB}} {
		if _, err := ensureSelfSignedCert(p[0], p[1]); err != nil {
			t.Fatal(err)
		}
	}
	junk := filepath.Join(d, "junk.crt")
	writeFile(t, junk, "not a certificate")
	for _, tc := range []struct {
		what, cert, key, want string
	}{
		{"none", filepath.Join(d, "none.crt"), filepath.Join(d, "none.key"), ""},
		{"a pair", certA, keyA, ""},
		{"a key alone", filepath.Join(d, "none.crt"), keyA, "exists without its certificate"},
		{"junk", junk, keyA, "exists but"},
		{"no pair", certA, keyB, "are not a usable pair"},
	} {
		err := checkClientPair(tc.cert, tc.key)
		if (tc.want == "") != (err == nil) || (err != nil && !strings.Contains(err.Error(), tc.want)) {
			t.Errorf("%s: %v, want %q", tc.what, err, tc.want)
		}
	}
}

// textAfter leaves out the lead when a long first word leaves it alone on
// the first line.
func TestTextAfterLongFirstWord(t *testing.T) {
	long := "/" + strings.Repeat("x", 80) + "/tdns-auth.yaml"
	got := textAfter("Error: ", long+" exists.")
	if strings.HasPrefix(got, "Error:") || !strings.HasPrefix(got, long) {
		t.Errorf("got %q", got)
	}
	if got := textAfter("Error: ", "short"); got != "short" {
		t.Errorf("got %q", got)
	}
}

// A name whose file another file's name would read as something else is
// refused before anything is written: one ending in -access names the
// access file of another daemon config, one ending in cli a CLI config,
// which the scan for the ports in use skips. Each would make two MWEs
// share a file, or a later MWE miss the ports of this one.
func TestConfigMweNameReadsAsOtherFile(t *testing.T) {
	f := newMweFixture(t)
	f.run(t, "auth", "", nil)
	for _, tc := range []struct{ name, want string }{
		{"access", "tdns-imr-access.yaml, would read as an access file"},
		{"x-access", "tdns-imr-x-access.yaml, would read as an access file"},
		{"cli", "tdns-imr-cli.yaml, would read as a CLI config"},
		{"ncli", "tdns-imr-ncli.yaml, would read as a CLI config"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := f.snapshot(t)
			_, err := RunConfigMwe(f.opts("imr", tc.name, func(o *mweOptions) { o.ApiPort, o.DnsPort = 9500, 9501 }))
			if err == nil || !strings.Contains(flat(err.Error()), tc.want) {
				t.Fatalf("got %v; want a refusal with %q", err, tc.want)
			}
			if !reflect.DeepEqual(before, f.snapshot(t)) {
				t.Error("a refused run changed files")
			}
		})
	}
	// Names that only contain the words are daemon configs.
	for _, n := range []string{"xaccess", "access-x", "clix", "client"} {
		if as := mweNameReadsAs(n); as != "" {
			t.Errorf("%s reads as %s", n, as)
		}
	}
	// A free name offered is never one of those.
	for _, n := range []string{"ncli", "x-access"} {
		if got, _ := f.state(t, f.opts("auth", n, nil)).mweFreeName(); got == "" || mweNameReadsAs(got) != "" {
			t.Errorf("offered %q", got)
		}
	}
}

// A --name of the wrong shape (not valid, or one whose file would read as
// an access file or a CLI config) is refused as a held one is: with the
// same command and a free --name (design section 10), which works.
func TestConfigMweBadNameOffersFreeName(t *testing.T) {
	f := newMweFixture(t)
	f.run(t, "auth", "", nil)
	for _, bad := range []string{"Bad_Name", "x-access", "ncli"} {
		_, err := RunConfigMwe(f.opts("auth", bad, nil))
		if err == nil || !strings.Contains(flat(err.Error()), "is not usable") {
			t.Fatalf("--name %s: got %v; want a refusal", bad, err)
		}
		if o := f.offered(t, err); o.Name == "" || o.Name == bad {
			t.Fatalf("--name %s: offered --name %q", bad, o.Name)
		}
		r := f.runOffered(t, err)
		if !validInstanceName(r.Name) || mweNameReadsAs(r.Name) != "" {
			t.Errorf("--name %s: the offered command made the entry %q", bad, r.Name)
		}
	}
}

// A relative --config and --dir are written into the files as absolute
// paths, so that the commands there run from any directory: the daemon
// config's header and config check, and the access file's config update.
func TestConfigMweRelativePathsWrittenAbsolute(t *testing.T) {
	f := newMweFixture(t)
	t.Chdir(f.base)
	r := f.run(t, "auth", "rel", func(o *mweOptions) { o.CliConfig, o.Dir = "cli.yaml", "etc" })
	tool := cliFor(f.cli)
	cfg, err := os.ReadFile(r.Path)
	if err != nil {
		t.Fatal(err)
	}
	access, err := os.ReadFile(r.Access)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ file, content, want string }{
		{r.Path, string(cfg), "Generated by `" + tool + " config mwe --role auth --name rel --dir " + f.dir + "`"},
		{r.Path, string(cfg), "#   " + tool + " rel config check --serverconfig <this file>\n"},
		{r.Access, string(access), "#    " + tool + " config update rel --cert\n"},
	} {
		if !strings.Contains(c.content, c.want) {
			t.Errorf("%s lacks %q:\n%s", c.file, c.want, c.content)
		}
	}
	for _, c := range []struct{ file, content string }{{r.Path, string(cfg)}, {r.Access, string(access)}} {
		if strings.Contains(c.content, "--config cli.yaml") || strings.Contains(c.content, "--dir etc") {
			t.Errorf("%s names a relative path:\n%s", c.file, c.content)
		}
	}
	for _, p := range mweConfigFiles(t, r.Path) {
		if !filepath.IsAbs(p) {
			t.Errorf("the config names %s, a relative path", p)
		}
	}
}

// An access file that is there before its daemon config is kept only when
// it loads as the daemon loads it, with a note on what it grants; one that
// does not load (here: another daemon's config) is refused before
// anything is written.
func TestConfigMweExistingAccessFile(t *testing.T) {
	f := newMweFixture(t)
	os.MkdirAll(f.dir, 0o755)
	access := filepath.Join(f.dir, "tdns-auth-access.yaml")
	writeFile(t, access, "service:\n   name: TDNS-AUTH\napiserver:\n   addresses: [ 127.0.0.1:7000 ]\n")
	os.Chmod(access, 0o644)
	before := f.snapshot(t)
	_, err := RunConfigMwe(f.opts("auth", "", nil))
	if err == nil || !strings.Contains(flat(err.Error()), "exists but does not load as an access file") {
		t.Fatalf("an access file that is a daemon config: %v", err)
	}
	if !reflect.DeepEqual(before, f.snapshot(t)) {
		t.Error("the refused run changed files")
	}

	// An access file left with one client is kept, and the note says that
	// the client reaches the daemon at once.
	cert := filepath.Join(f.base, "other.crt")
	if _, err := ensureSelfSignedCert(cert, filepath.Join(f.base, "other.key")); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(cert)
	pin, err := pemCertPin(data)
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, access, "clients:\n   - name: left\n     pin: "+pin+"\n     role: read-only\n")
	os.Chmod(access, 0o644)
	r := f.run(t, "auth", "", nil)
	if !r.AccessKept {
		t.Fatal("the access file was not kept")
	}
	if got, _ := os.ReadFile(access); !strings.Contains(string(got), "name: left") {
		t.Errorf("the kept access file changed:\n%s", got)
	}
	var sb strings.Builder
	printMweResult(&sb, r)
	out := flat(sb.String())
	if !strings.Contains(out, "Its one client reaches the daemon as soon as it runs") || strings.Contains(out, "commented out") {
		t.Errorf("printed:\n%s", sb.String())
	}

	// One with no client: the note names the command that enrols you.
	access = filepath.Join(f.dir, "tdns-auth-none-access.yaml")
	writeFile(t, access, "clients: []\n")
	os.Chmod(access, 0o644)
	r = f.run(t, "auth", "none", func(o *mweOptions) { o.ApiPort, o.DnsPort = 9600, 9601 })
	want := "Once the daemon runs, " + cliFor(f.cli) + " config update none --cert enrols you."
	if len(r.Notes) != 1 || !strings.Contains(r.Notes[0], want) {
		t.Errorf("notes %q; want %q", r.Notes, want)
	}
}

// A --name that is held is refused as the role's name is (Johan's ruling
// on Q1): with the same command and a free --name, run with the CLI config
// of the run. The command works as printed.
func TestConfigMweNameHeldOffersFreeName(t *testing.T) {
	f := newMweFixture(t)
	f.run(t, "imr", "res", func(o *mweOptions) { o.ApiPort, o.DnsPort = 8081, 5357 })
	for _, tc := range []struct{ name, want string }{
		{"res", `the name res is taken by the entry "res" (config-file: ` + filepath.Join(f.dir, "tdns-imr-res.yaml") + `)`},
		{"config", "the name config is taken by a role or a command"},
		{"imr", "the name imr is taken by"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := f.snapshot(t)
			_, err := RunConfigMwe(f.opts("agent", tc.name, nil))
			if err == nil || !strings.Contains(flat(err.Error()), tc.want) ||
				!strings.Contains(flat(err.Error()), mweCommand(cliFor(f.cli), "agent", "agent2")+" --dir "+f.dir) {
				t.Fatalf("got %v; want %q and the command with --name agent2", err, tc.want)
			}
			if !reflect.DeepEqual(before, f.snapshot(t)) {
				t.Error("the refused run changed files")
			}
		})
	}
	// The command offered works; the next offer for the held name is the
	// next free one.
	_, err := RunConfigMwe(f.opts("agent", "res", nil))
	if r := f.runOffered(t, err); r.Name != "agent2" {
		t.Errorf("the offer took %q", r.Name)
	}
	_, err = RunConfigMwe(f.opts("agent", "res", nil))
	if err == nil || !strings.Contains(flat(err.Error()), "--name agent3") {
		t.Errorf("second refusal: %v", err)
	}
}

// The texts that name the top-level config mwe name it only for a role the
// tool has a generator for, and with the role, never an instance's name:
// the per-entry config mwe's help (also of a tree built before
// NewCliConfigCmd), and config check's fix for half a certificate pair. A
// per-entry run's config names the command that ran.
func TestMweTextsNameOnlyTheToolsCommands(t *testing.T) {
	withCleanRoleRegistry(t)
	withMweTopRoles(t)
	savedTool, savedCfg := ToolName, apiConfig
	t.Cleanup(func() { ToolName, apiConfig = savedTool, savedCfg })
	mweLong := func(tree *cobra.Command) string {
		t.Helper()
		c, _, err := tree.Find([]string{"config", "mwe"})
		if err != nil || c.Name() != "mwe" {
			t.Fatalf("%s has no config mwe: %v", tree.Name(), err)
		}
		return c.Long
	}
	trees := func() map[string]*cobra.Command {
		return map[string]*cobra.Command{
			"auth":   NewAuthTree("auth", "auth"),
			"signer": NewAuthTree("signer", "signer"), // an instance of auth
			"agent":  NewAgentTree("agent", "agent"),
			"imr":    NewImrTree("imr", "imr"),
		}
	}

	// tdns-mpcli: its call passes no generators.
	ToolName = "tdns-mpcli"
	NewCliConfigCmd()
	for word, tree := range trees() {
		if l := mweLong(tree); strings.Contains(l, "config mwe --role") {
			t.Errorf("no generators: %s config mwe --help names a command the tool lacks:\n%s", word, l)
		}
	}
	if fix := certPairFix("auth"); strings.Contains(fix, "config mwe") {
		t.Errorf("no generators: config check's fix %q", fix)
	}

	// tdns-cli: the trees built before NewCliConfigCmd get the text too.
	ToolName = "tdns-cli"
	setMweTopRoles(nil)
	built := trees()
	NewCliConfigCmd(tdnsMweGenerators()...)
	for word, tree := range built {
		want := map[string]string{"auth": "auth", "signer": "auth", "agent": "agent", "imr": "imr"}[word]
		l := flat(mweLong(tree))
		if !strings.Contains(l, `"tdns-cli config mwe --role `+want+` [--name N]" does this too`) {
			t.Errorf("%s config mwe --help does not name the role %s's config mwe:\n%s", word, want, l)
		}
		if strings.Contains(l, "--role signer") {
			t.Errorf("signer is an instance, not a role:\n%s", l)
		}
	}
	apiConfig = &CliConf{File: "/x/cli.yaml"}
	if fix := certPairFix("auth"); !strings.Contains(fix, "`tdns-cli --config /x/cli.yaml config mwe --role auth`") {
		t.Errorf("config check's fix %q", fix)
	}
	if fix := certPairFix("scanner"); strings.Contains(fix, "config mwe") {
		t.Errorf("config check's fix for a role with no generator: %q", fix)
	}

	// A per-entry run, as the tool without generators runs it: the config
	// names the command that ran, with the CLI config it read.
	ToolName = "tdns-mpcli"
	NewCliConfigCmd()
	for _, word := range []string{"agent", "imr"} {
		dir := t.TempDir()
		root := &cobra.Command{Use: ToolName}
		root.AddCommand(trees()[word])
		root.SetArgs([]string{word, "config", "mwe", "--dir", dir})
		out := unwrapCommands(captureStdout(t, func() {
			if err := root.Execute(); err != nil {
				t.Errorf("%s config mwe: %v", word, err)
			}
		}))
		// The next steps run with the CLI config this run read.
		for _, want := range []string{
			"tdns-mpcli --config /x/cli.yaml config add",
			"tdns-mpcli --config /x/cli.yaml " + word + " config check --serverconfig",
		} {
			if !strings.Contains(out, want) {
				t.Errorf("%s config mwe: the output lacks %q:\n%s", word, want, out)
			}
		}
		cfg, err := os.ReadFile(filepath.Join(dir, "tdns-"+word+".yaml"))
		if err != nil {
			t.Fatal(err)
		}
		for _, want := range []string{
			"Generated by `tdns-mpcli --config /x/cli.yaml " + word + " config mwe --dir " + dir + "`",
			"#   tdns-mpcli --config /x/cli.yaml " + word + " config check --serverconfig <this file>\n",
		} {
			if !strings.Contains(string(cfg), want) {
				t.Errorf("%s config mwe: the config lacks %q:\n%s", word, want, cfg)
			}
		}
		if strings.Contains(string(cfg), "config mwe --role") {
			t.Errorf("%s config mwe: the config names a command the tool lacks:\n%s", word, cfg)
		}
	}

	// A relative CLI config and --dir are absolute in the config: its
	// header, its config check, and the files it names.
	base := t.TempDir()
	t.Chdir(base)
	apiConfig = &CliConf{File: "cli.yaml"}
	root := &cobra.Command{Use: ToolName}
	root.AddCommand(trees()["agent"])
	root.SetArgs([]string{"agent", "config", "mwe", "--dir", "d"})
	captureStdout(t, func() {
		if err := root.Execute(); err != nil {
			t.Errorf("agent config mwe --dir d: %v", err)
		}
	})
	path := filepath.Join(base, "d", "tdns-agent.yaml")
	cfg, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	tool := "tdns-mpcli --config " + filepath.Join(base, "cli.yaml")
	for _, want := range []string{
		"Generated by `" + tool + " agent config mwe --dir " + filepath.Join(base, "d") + "`",
		"#   " + tool + " agent config check --serverconfig <this file>\n",
	} {
		if !strings.Contains(string(cfg), want) {
			t.Errorf("relative --config and --dir: the config lacks %q:\n%s", want, cfg)
		}
	}
	for _, p := range mweConfigFiles(t, path) {
		if !filepath.IsAbs(p) {
			t.Errorf("relative --dir: the config names %s", p)
		}
	}
}

// The directories of the client certificate and of the MWE can be made: a
// bad HOME, or --dir, is refused before anything is written.
func TestConfigMweDirsNotCreatable(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes every directory")
	}
	f := newMweFixture(t)
	ro := filepath.Join(f.base, "ro")
	if err := os.MkdirAll(ro, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(ro, 0o755) })
	writeFile(t, f.cli, "client:\n   cert: "+filepath.Join(ro, "home", "client.crt")+"\n   key: "+filepath.Join(ro, "home", "client.key")+"\n")
	before := f.snapshot(t)
	_, err := RunConfigMwe(f.opts("auth", "", nil))
	if err == nil || !strings.Contains(flat(err.Error()), "the directory of your client certificate, "+filepath.Join(ro, "home")+", cannot be made in "+ro) {
		t.Fatalf("got %v; want the client certificate's directory refused", err)
	}
	if !reflect.DeepEqual(before, f.snapshot(t)) {
		t.Error("the refused run changed files")
	}

	writeFile(t, f.cli, "client:\n   cert: "+f.certPath+"\n   key: "+f.keyPath+"\n")
	before = f.snapshot(t)
	_, err = RunConfigMwe(f.opts("auth", "", func(o *mweOptions) { o.Dir = filepath.Join(ro, "etc") }))
	if err == nil || !strings.Contains(flat(err.Error()), "the MWE's directory, "+filepath.Join(ro, "etc")+", cannot be made") {
		t.Fatalf("got %v; want --dir refused", err)
	}
	if !reflect.DeepEqual(before, f.snapshot(t)) {
		t.Error("the refused run changed files")
	}
}

// The generators create the daemon config exclusively: one that is there
// (another run's, written since the checks) is not written over.
func TestMweGeneratorsCreateConfigExclusively(t *testing.T) {
	for _, g := range tdnsMweGenerators() {
		dir := t.TempDir()
		path := filepath.Join(dir, "tdns-"+g.Role+".yaml")
		writeFile(t, path, "# another run's\n")
		if _, err := g.Generate(MweParams{Role: g.Role, Path: path, Ports: g.Ports}); err == nil || !strings.Contains(err.Error(), "exists") {
			t.Errorf("%s: %v; want the existing config refused", g.Role, err)
		}
		if b, _ := os.ReadFile(path); string(b) != "# another run's\n" {
			t.Errorf("%s: the existing config was written over:\n%s", g.Role, b)
		}
	}
}

// What config add would refuse for a cause root has too is refused before
// anything is written: an apiservers: list in flow style, a CLI config in
// a directory that does not exist (its lock goes beside it), and a link to
// nothing.
func TestConfigMweRefusesWhatConfigAddWould(t *testing.T) {
	f := newMweFixture(t)
	for _, tc := range []struct {
		what string
		set  func() string // the CLI config to use
		want string
	}{
		{"flow style", func() string {
			writeFile(t, f.cli, "client:\n   cert: "+f.certPath+"\n   key: "+f.keyPath+"\napiservers: []\n")
			return f.cli
		}, "apiservers: is written inline (flow style)"},
		{"no directory", func() string {
			return filepath.Join(f.base, "missing", "cli.yaml")
		}, "the directory of the CLI config " + filepath.Join(f.base, "missing", "cli.yaml") + ", " + filepath.Join(f.base, "missing") + ", does not exist"},
		{"a link to nothing", func() string {
			l := filepath.Join(f.base, "link.yaml")
			if err := os.Symlink(filepath.Join(f.base, "gone.yaml"), l); err != nil {
				t.Fatal(err)
			}
			return l
		}, "is a symbolic link to a file that does not exist"},
	} {
		t.Run(tc.what, func(t *testing.T) {
			cli := tc.set()
			before := f.snapshot(t)
			_, err := RunConfigMwe(f.opts("agent", "", func(o *mweOptions) { o.CliConfig = cli }))
			if err == nil || !strings.Contains(flat(err.Error()), tc.want) || !strings.Contains(flat(err.Error()), "nothing was written") {
				t.Fatalf("got %v; want %q, nothing written", err, tc.want)
			}
			if !reflect.DeepEqual(before, f.snapshot(t)) {
				t.Error("the refused run changed files")
			}
		})
	}
}

// When the entry is not added, the output says to run config add as root
// only for a permission root has and this run lacks; otherwise it names
// the cause and the config add to run once it is fixed. An interrupted
// run says so.
func TestPrintMweResultAddFallback(t *testing.T) {
	perm := &fs.PathError{Op: "open", Path: "/x/.cli.yaml.lock", Err: fs.ErrPermission}
	r := func(err error, asRoot bool) string {
		var sb strings.Builder
		printMweResult(&sb, &mweResult{Role: "agent", Name: "agent", Path: "/x/tdns-agent.yaml",
			AddErr: err, AddAsRoot: asRoot, AddCmd: "tdns-cli config add --name agent /x/tdns-agent.yaml"})
		return sb.String()
	}
	if out := r(perm, true); !strings.Contains(out, "To add the entry, run as root:\n   tdns-cli config add") {
		t.Errorf("permission, not root:\n%s", out)
	}
	for what, err := range map[string]error{
		"a permission, as root": perm,
		"another cause":         errors.New("open /x/missing/.cli.yaml.lock: no such file or directory"),
	} {
		out := r(err, false)
		if strings.Contains(out, "as root") || !strings.Contains(out, "config add said:\n   "+err.Error()) ||
			!strings.Contains(out, "Once that is fixed, add the entry:\n   tdns-cli config add") {
			t.Errorf("%s:\n%s", what, out)
		}
	}
	out := r(context.Canceled, false)
	if strings.Contains(out, "as root") || !strings.Contains(out, "the run was interrupted") {
		t.Errorf("interrupted:\n%s", out)
	}
}

// AddAsRoot is set for a permission error only, and not when the run is
// root already.
func TestConfigMweAddAsRoot(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads every file")
	}
	for _, euid := range []int{1000, 0} {
		f := newMweFixture(t)
		t.Setenv("HOME", filepath.Join(f.base, "home"))
		saved := mweGeteuid
		mweGeteuid = func() int { return euid }
		t.Cleanup(func() { mweGeteuid = saved })
		if err := os.Chmod(f.cli, 0); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.Chmod(f.cli, 0o600) })
		r, err := RunConfigMwe(f.opts("imr", "", nil))
		if err != nil {
			t.Fatal(err)
		}
		if !errors.Is(r.AddErr, fs.ErrPermission) || r.AddAsRoot != (euid != 0) {
			t.Errorf("euid %d: add error %v, as root %v", euid, r.AddErr, r.AddAsRoot)
		}
	}
}

// --name <role> with an entry under the role's old name gets config add's
// refusal, which says to rename that entry, as the run without --name
// does: the role's name is not held by a word, only by an entry.
func TestConfigMweRoleNameWithOldEntry(t *testing.T) {
	f := newMweFixture(t)
	writeFile(t, f.cli, "client:\n   cert: "+f.certPath+"\n   key: "+f.keyPath+
		"\napiservers:\n   - name: tdns-auth\n     role: auth\n     config-file: /nowhere/tdns-auth.yaml\n")
	for _, name := range []string{"", "auth"} {
		_, err := RunConfigMwe(f.opts("auth", name, nil))
		if err == nil || !strings.Contains(flat(err.Error()), `the old name "tdns-auth"`) || strings.Contains(err.Error(), "is taken by") {
			t.Errorf("--name %q: %v; want the rename refusal", name, err)
		}
	}
}

// The MWE's certificate directory can be made: <dir>/certs that is a file
// is refused before anything is written.
func TestConfigMweCertsDirNotCreatable(t *testing.T) {
	f := newMweFixture(t)
	os.MkdirAll(f.dir, 0o755)
	writeFile(t, filepath.Join(f.dir, "certs"), "not a directory\n")
	before := f.snapshot(t)
	_, err := RunConfigMwe(f.opts("auth", "", nil))
	if err == nil || !strings.Contains(flat(err.Error()), "the MWE's certificate directory, "+filepath.Join(f.dir, "certs")+", cannot be made") {
		t.Fatalf("got %v; want the certificate directory refused", err)
	}
	if !reflect.DeepEqual(before, f.snapshot(t)) {
		t.Error("the refused run changed files")
	}
}

// ensureSelfSignedCert makes a pair, and leaves no half of one: a
// certificate that cannot be created takes the key with it.
func TestEnsureSelfSignedCertExclusive(t *testing.T) {
	dir := t.TempDir()
	cert, key := filepath.Join(dir, "a.crt"), filepath.Join(dir, "a.key")
	if made, err := ensureSelfSignedCert(cert, key); err != nil || !made {
		t.Fatalf("made %v, %v", made, err)
	}
	if _, err := tls.LoadX509KeyPair(cert, key); err != nil {
		t.Errorf("not a pair: %v", err)
	}
	// The certificate cannot be created: the key this run made is removed.
	cert2, key2 := filepath.Join(dir, "nodir", "b.crt"), filepath.Join(dir, "b.key")
	if _, err := ensureSelfSignedCert(cert2, key2); err == nil {
		t.Fatal("no error for a certificate that cannot be created")
	}
	if _, err := os.Lstat(key2); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the key stays: %v", err)
	}
}

// A CLI config whose apiservers: list is in cli.localconfig, or in an
// include: file: the entry goes into that file, found before anything is
// written, and the config add printed when it cannot be added names it
// with --file. A list the entry cannot go into is refused before
// anything is written.
func TestConfigMweListInAnotherFile(t *testing.T) {
	client := func(f *mweFixture) string {
		return "client:\n   cert: " + f.certPath + "\n   key: " + f.keyPath + "\n"
	}
	other := "apiservers:\n   - name:  other\n     baseurl:  https://192.0.2.1:8000/api/v1\n"
	for _, tc := range []struct {
		what string
		set  func(f *mweFixture) string // writes the CLI config; the file that holds the list
	}{
		{"cli.localconfig", func(f *mweFixture) string {
			local := filepath.Join(f.base, "local.yaml")
			writeFile(t, f.cli, client(f)+"cli:\n   localconfig: "+local+"\napiservers:\n")
			writeFile(t, local, other)
			return local
		}},
		{"include", func(f *mweFixture) string {
			inc := filepath.Join(f.base, "servers.yaml")
			writeFile(t, f.cli, client(f)+"include:\n   - servers.yaml\n")
			writeFile(t, inc, other)
			return inc
		}},
	} {
		t.Run(tc.what, func(t *testing.T) {
			f := newMweFixture(t)
			list := tc.set(f)
			cliBefore, _ := os.ReadFile(f.cli)
			r := f.run(t, "agent", "", nil)
			if r.Added == nil || r.Added.File != list {
				t.Fatalf("added %+v; want the entry in %s", r.Added, list)
			}
			if got := mustEntries(t, f.cli); len(got) != 2 || got[1].Name != "agent" {
				t.Errorf("entries %+v", got)
			}
			if after, _ := os.ReadFile(f.cli); string(after) != string(cliBefore) {
				t.Errorf("the CLI config itself was edited:\n%s", after)
			}

			// With the lock held, the command printed names the file.
			unlock, err := lockCliConfigs(context.Background(), f.cli)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
			defer cancel()
			r, err = RunConfigMwe(f.opts("auth", "", func(o *mweOptions) { o.Ctx = ctx }))
			unlock()
			if err != nil || r.AddErr == nil {
				t.Fatalf("%+v, %v; want the add to fail", r, err)
			}
			want := cliFor(f.cli) + " config add --name auth --file " + list + " " + r.Path
			if r.AddCmd != want {
				t.Errorf("printed %q, want %q", r.AddCmd, want)
			}
			// It works as printed.
			res, err := AddDaemonConfig(AddOptions{CliConfig: f.cli, DaemonConfig: r.Path, Name: "auth", TargetFile: list})
			if err != nil || res.Entry.Name != "auth" {
				t.Errorf("%s: %+v, %v", want, res, err)
			}
		})
	}

	// The list is inline in cli.localconfig: no file takes the entry.
	f := newMweFixture(t)
	local := filepath.Join(f.base, "local.yaml")
	writeFile(t, f.cli, client(f)+"cli:\n   localconfig: "+local+"\n")
	writeFile(t, local, "apiservers: []\n")
	before := f.snapshot(t)
	_, err := RunConfigMwe(f.opts("agent", "", nil))
	if err == nil || !strings.Contains(flat(err.Error()), local+": apiservers: is written inline (flow style)") ||
		!strings.Contains(flat(err.Error()), "nothing was written") {
		t.Fatalf("got %v; want the refusal, nothing written", err)
	}
	if !reflect.DeepEqual(before, f.snapshot(t)) {
		t.Error("the refused run changed files")
	}
}

// A --name whose MWE exists, as when one command is run twice, is refused
// with the command that takes a free --name (Johan's ruling on Q1).
func TestConfigMweNameFileExistsOffersFreeName(t *testing.T) {
	f := newMweFixture(t)
	f.run(t, "auth", "auth2", nil)
	_, err := RunConfigMwe(f.opts("auth", "auth2", nil))
	if err == nil || !strings.Contains(flat(err.Error()), "tdns-auth-auth2.yaml exists") {
		t.Fatalf("got %v; want the file's refusal", err)
	}
	if r := f.runOffered(t, err); r.Name != "auth3" {
		t.Errorf("the offer took %q, want auth3", r.Name)
	}
}

// A database of the stem that is there already is noted: the daemon
// starts with what it holds.
func TestConfigMweNotesLeftoverDatabase(t *testing.T) {
	f := newMweFixture(t)
	os.MkdirAll(f.dir, 0o755)
	db := filepath.Join(f.dir, "tdns-agent.db")
	writeFile(t, db, "old")
	r := f.run(t, "agent", "", nil)
	if len(r.Notes) != 1 || !strings.Contains(r.Notes[0], "the database "+db+" was there already") {
		t.Errorf("notes %q", r.Notes)
	}
	if r = f.run(t, "imr", "", nil); len(r.Notes) != 0 {
		t.Errorf("imr names no database: notes %q", r.Notes)
	}
}

// A directory that can be stat'ed but not listed is not counted as looked
// in for the ports.
func TestMweUsedPortsUnlistableDir(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root lists every directory")
	}
	f := newMweFixture(t)
	d := filepath.Join(f.base, "closed")
	os.MkdirAll(d, 0o755)
	if err := os.Chmod(d, 0o300); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(d, 0o755) })
	if _, _, scanned := mweUsedPorts(f.opts("auth", "", nil), nil, []string{d, f.base}); !reflect.DeepEqual(scanned, []string{f.base}) {
		t.Errorf("scanned %q, want only %s", scanned, f.base)
	}
}

// The per-entry config mwe puts back the earlier .mwe when its generator
// fails, and replaces it when it does not.
func TestPerEntryMweKeepsOldMweOnFailure(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "tdns-auth.yaml.mwe")
	writeFile(t, path, "earlier")
	restore, drop, err := setAsideOldMwe(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(path); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("not set aside: %v", err)
	}
	restore()
	drop()
	if b, _ := os.ReadFile(path); string(b) != "earlier" {
		t.Errorf("restored %q", b)
	}
	restore, drop, _ = setAsideOldMwe(path)
	writeFile(t, path, "new")
	drop()
	restore = nil
	if b, _ := os.ReadFile(path); string(b) != "new" {
		t.Errorf("after drop %q", b)
	}
	if _, err := os.Lstat(path + ".old"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the earlier one stays: %v", err)
	}
	if r, d, err := setAsideOldMwe(filepath.Join(dir, "none.mwe")); err != nil || r == nil || d == nil {
		t.Errorf("none there: %v", err)
	}
}

// On an instance's tree, the per-entry config mwe's help names the
// flavour's daemon, and the command is refused with the one to use.
func TestPerEntryMweHelpOnInstanceTree(t *testing.T) {
	withCleanRoleRegistry(t)
	withMweTopRoles(t)
	c, _, err := NewAuthTree("signer", "signer").Find([]string{"config", "mwe"})
	if err != nil {
		t.Fatal(err)
	}
	l := flat(c.Long)
	if strings.Contains(l, "tdns-signer") || !strings.Contains(l, "<dir>/tdns-auth.yaml") ||
		!strings.Contains(l, `signer is an instance of auth: config mwe is not run under it. Use "`+ToolName+` auth config mwe".`) {
		t.Errorf("help:\n%s", c.Long)
	}
	// The refusal: the sentence wrapped at 72, the command on its own
	// line, with --dir as typed when it was given.
	if run := mweInstanceRun(c, "auth", "rel/etc"); strings.Contains(run, "--dir") {
		t.Errorf("--dir not given, but named: %q", run)
	}
	if err := c.Flags().Set("dir", "rel/etc"); err != nil {
		t.Fatal(err)
	}
	run := mweInstanceRun(c, "auth", "rel/etc")
	if !strings.HasSuffix(run, " auth config mwe --dir rel/etc") {
		t.Errorf("run %q", run)
	}
	msg := mweInstanceRefusal("signer", "auth", run)
	if !strings.HasSuffix(msg, "\n"+commandLines(run, 3)) || strings.Contains(msg, `"`) ||
		!strings.Contains(flat(msg), "signer is an instance of auth: config mwe is not run under it. Use:") {
		t.Errorf("refusal:\n%s", msg)
	}
	for i, l := range strings.Split("Error: "+msg, "\n") {
		if len(l) > 72 {
			t.Errorf("line %d over 72: %q", i, l)
		}
	}
	c, _, _ = NewAgentTree("frob", "frob").Find([]string{"config", "mwe"})
	if l := flat(c.Long); strings.Contains(l, "primary zones") || !strings.Contains(l, "tdns-agent is secondary-only") {
		t.Errorf("agent instance help:\n%s", c.Long)
	}
}

// mweClient is the fixture's client: block, to start a CLI config with.
func (f *mweFixture) mweClient() string {
	return "client:\n   cert: " + f.certPath + "\n   key: " + f.keyPath + "\n"
}

// The free --name offered is never one whose config an entry names,
// though the file does not exist: that command would be refused ("entry
// foo already names ..."). So for the offers of a name of the wrong shape,
// a held name and a name whose file exists alike; the command offered
// works as printed.
func TestConfigMweOfferSkipsConfigAnEntryNames(t *testing.T) {
	for _, tc := range []struct {
		what, name string
		set        func(f *mweFixture)
	}{
		{"a name of the wrong shape", "Bad_Name", nil},
		{"a held name", "config", nil},
		{"a name whose file exists", "x", func(f *mweFixture) {
			writeFile(t, filepath.Join(f.dir, "tdns-auth-x.yaml"), "apiserver:\n   addresses: [ 127.0.0.1:7000 ]\n")
		}},
	} {
		t.Run(tc.what, func(t *testing.T) {
			f := newMweFixture(t)
			os.MkdirAll(f.dir, 0o755)
			writeFile(t, f.cli, f.mweClient()+"apiservers:\n   - name: foo\n     role: auth\n     config-file: "+
				filepath.Join(f.dir, "tdns-auth-auth2.yaml")+"\n")
			if tc.set != nil {
				tc.set(f)
			}
			if _, err := RunConfigMwe(f.opts("auth", "auth2", nil)); err == nil || !strings.Contains(flat(err.Error()), `entry "foo" already names`) {
				t.Fatalf("--name auth2: %v; want it refused", err)
			}
			_, err := RunConfigMwe(f.opts("auth", tc.name, nil))
			if err == nil {
				t.Fatal("not refused")
			}
			if o := f.offered(t, err); o.Name != "auth3" {
				t.Errorf("offered --name %q, want auth3: %v", o.Name, err)
			}
			if r := f.runOffered(t, err); r.Name != "auth3" {
				t.Errorf("the offered command made %q", r.Name)
			}
		})
	}
}

// The free --name offered is never one whose files, named after its
// config's stem, a run with it would refuse: half a certificate pair, an
// access file that does not load, a zone directory that is a file. The
// command offered works as printed.
func TestConfigMweOfferSkipsStemLeftovers(t *testing.T) {
	for _, tc := range []struct {
		what string
		set  func(f *mweFixture)
	}{
		{"half a certificate pair", func(f *mweFixture) {
			os.MkdirAll(filepath.Join(f.dir, "certs"), 0o755)
			writeFile(t, filepath.Join(f.dir, "certs", "tdns-auth-auth2.crt"), "x")
		}},
		{"an access file that does not load", func(f *mweFixture) {
			access := filepath.Join(f.dir, "tdns-auth-auth2-access.yaml")
			writeFile(t, access, "service:\n   name: TDNS-AUTH\n")
			os.Chmod(access, 0o644)
		}},
		{"a zone directory that is a file", func(f *mweFixture) {
			os.MkdirAll(filepath.Join(f.dir, "zones"), 0o755)
			writeFile(t, filepath.Join(f.dir, "zones", "tdns-auth-auth2"), "x")
		}},
	} {
		t.Run(tc.what, func(t *testing.T) {
			f := newMweFixture(t)
			os.MkdirAll(f.dir, 0o755)
			tc.set(f)
			if _, err := RunConfigMwe(f.opts("auth", "auth2", nil)); err == nil {
				t.Fatal("--name auth2 is not refused")
			}
			_, err := RunConfigMwe(f.opts("auth", "Bad_Name", nil))
			if err == nil {
				t.Fatal("not refused")
			}
			if o := f.offered(t, err); o.Name != "auth3" {
				t.Errorf("offered --name %q, want auth3: %v", o.Name, err)
			}
			if r := f.runOffered(t, err); r.Name != "auth3" {
				t.Errorf("the offered command made %q", r.Name)
			}
		})
	}
}

// What every --name meets is refused before a refusal that would offer a
// command with another name, which would meet it too: a client pair that
// is not one, a client certificate directory or --dir that cannot be
// made, an apiservers: list in flow style.
func TestConfigMweRefusesForAnyNameBeforeOffering(t *testing.T) {
	for _, tc := range []struct {
		what string
		set  func(f *mweFixture) func(*mweOptions)
		want string
	}{
		{"a client key without its certificate", func(f *mweFixture) func(*mweOptions) {
			os.MkdirAll(filepath.Dir(f.keyPath), 0o755)
			writeFile(t, f.keyPath, "x")
			return nil
		}, "exists without its certificate"},
		{"a client certificate directory that cannot be made", func(f *mweFixture) func(*mweOptions) {
			file := filepath.Join(f.base, "afile")
			writeFile(t, file, "x")
			writeFile(t, f.cli, "client:\n   cert: "+filepath.Join(file, "client.crt")+"\n   key: "+filepath.Join(file, "client.key")+"\n")
			return nil
		}, "the directory of your client certificate, " + "BASE/afile, cannot be made"},
		{"a --dir that cannot be made", func(f *mweFixture) func(*mweOptions) {
			file := filepath.Join(f.base, "afile")
			writeFile(t, file, "x")
			return func(o *mweOptions) { o.Dir = file }
		}, "the MWE's directory, BASE/afile, cannot be made"},
		{"a list in flow style", func(f *mweFixture) func(*mweOptions) {
			writeFile(t, f.cli, f.mweClient()+"apiservers: []\n")
			return nil
		}, "apiservers: is written inline (flow style)"},
	} {
		t.Run(tc.what, func(t *testing.T) {
			f := newMweFixture(t)
			mod := tc.set(f)
			want := strings.ReplaceAll(tc.want, "BASE", f.base)
			for _, name := range []string{"Bad_Name", "config"} {
				before := f.snapshot(t)
				_, err := RunConfigMwe(f.opts("auth", name, mod))
				if err == nil || !strings.Contains(flat(err.Error()), want) || strings.Contains(err.Error(), " config mwe ") {
					t.Errorf("--name %s: %v; want %q and no command offered", name, err, want)
				}
				if !reflect.DeepEqual(before, f.snapshot(t)) {
					t.Errorf("--name %s: the refused run changed files", name)
				}
			}
		})
	}
}

// A refusal offers no command when no name is free, and says why when no
// name would change that. Here the certificate directory, which every
// name's certificate goes to, is not writable.
func TestConfigMweNoFreeNameNoOffer(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes every directory")
	}
	f := newMweFixture(t)
	certs := filepath.Join(f.dir, "certs")
	if err := os.MkdirAll(certs, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(certs, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(certs, 0o755) })
	_, err := RunConfigMwe(f.opts("auth", "Bad_Name", nil))
	if err == nil || !strings.Contains(flat(err.Error()), "is not usable") || strings.Contains(err.Error(), " config mwe ") ||
		!strings.Contains(flat(err.Error()), "No other --name would do: cannot write in the MWEs' certificate directory, "+certs) ||
		strings.Contains(err.Error(), "Choose another") {
		t.Fatalf("got %v; want the refusal with no command, and why", err)
	}
	if _, err := RunConfigMwe(f.opts("auth", "", nil)); err == nil || !strings.Contains(flat(err.Error()), "the MWE's certificate directory") {
		t.Errorf("without --name: %v; want the certificate directory refused", err)
	}
}

// The ports refusal keeps --name, and comes after every other check: a
// name whose certificate pair is half there is refused for that, not
// offered with other ports. A port with none free above it is offered
// one below, and the command works.
func TestConfigMwePortsOfferWorks(t *testing.T) {
	f := newMweFixture(t)
	f.run(t, "auth", "", nil) // 8989/5354
	os.MkdirAll(filepath.Join(f.dir, "certs"), 0o755)
	writeFile(t, filepath.Join(f.dir, "certs", "tdns-auth-half.crt"), "x")
	if _, err := RunConfigMwe(f.opts("auth", "half", nil)); err == nil || !strings.Contains(flat(err.Error()), "half there") ||
		strings.Contains(err.Error(), " config mwe ") {
		t.Errorf("half a pair and ports taken: %v; want the pair refused", err)
	}

	g := newMweFixture(t)
	writeFile(t, g.cli, g.mweClient()+"apiservers:\n   - name: top\n     role: agent\n     baseurl: https://127.0.0.1:65535/api/v1\n")
	_, err := RunConfigMwe(g.opts("agent", "", func(o *mweOptions) { o.ApiPort = 65535 }))
	if err == nil || !strings.Contains(flat(err.Error()), "--api-port 65534") {
		t.Fatalf("got %v; want --api-port 65534 offered", err)
	}
	if r := g.runOffered(t, err); r.Ports.API != 65534 {
		t.Errorf("the offered command took %+v", r.Ports)
	}
}

// resolvedPath resolves the symbolic links above a path whose directories
// do not exist yet, through its nearest existing ancestor: two aliases of
// a directory give one name however deep below it the file is.
func TestResolvedPathMissingBelowSymlink(t *testing.T) {
	base := t.TempDir()
	real := filepath.Join(base, "etc")
	if err := os.MkdirAll(real, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("etc", filepath.Join(base, "link")); err != nil {
		t.Fatal(err)
	}
	for _, rest := range []string{"x.yaml", "new/x.yaml", "new/deeper/x.yaml"} {
		viaLink := resolvedPath(filepath.Join(base, "link", rest))
		if direct := resolvedPath(filepath.Join(real, rest)); viaLink != direct {
			t.Errorf("%s: through the link %s, directly %s", rest, viaLink, direct)
		}
	}
	if got := resolvedPath(filepath.Join(base, "link", "new", "..", "x.yaml")); got != resolvedPath(filepath.Join(real, "x.yaml")) {
		t.Errorf("with ..: %s", got)
	}
}

// The free --name offered is never one whose config an entry names
// through a symbolic link above a directory that does not exist yet: run
// as printed, the entry would not be added, and the other entry would
// silently name the new config. A --name typed is refused the same way.
func TestConfigMweOfferSkipsConfigNamedThroughSymlink(t *testing.T) {
	f := newMweFixture(t)
	os.MkdirAll(f.dir, 0o755)
	if err := os.Symlink("etc", filepath.Join(f.base, "link")); err != nil {
		t.Fatal(err)
	}
	foo := filepath.Join(f.dir, "new", "tdns-auth-auth2.yaml")
	writeFile(t, f.cli, f.mweClient()+"apiservers:\n   - name: foo\n     role: auth\n     config-file: "+foo+"\n")
	t.Chdir(f.base)
	viaLink := func(o *mweOptions) { o.Dir = "link/new" }
	if _, err := RunConfigMwe(f.opts("auth", "auth2", viaLink)); err == nil || !strings.Contains(flat(err.Error()), `entry "foo" already names`) {
		t.Fatalf("--name auth2: %v; want it refused", err)
	}
	_, err := RunConfigMwe(f.opts("auth", "config", viaLink))
	if err == nil {
		t.Fatal("--name config is not refused")
	}
	if o := f.offered(t, err); o.Name != "auth3" || o.Dir != "link/new" {
		t.Fatalf("offered --name %q --dir %q, want auth3 and link/new: %v", o.Name, o.Dir, err)
	}
	r := f.runOffered(t, err)
	if r.Added == nil || r.Added.AlreadyKnown != "" || r.Added.Entry.Name != "auth3" {
		t.Fatalf("the offered command added %+v", r.Added)
	}
	existing, _, err := cliEntries(f.cli)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range existing {
		if e.Name == "foo" && e.ConfigFile != foo {
			t.Errorf("foo names %s now", e.ConfigFile)
		}
	}
	if !slices.ContainsFunc(existing, func(e ApiDetails) bool { return e.Name == "auth3" }) {
		t.Errorf("no entry auth3: %+v", existing)
	}
}

// offeredAdd is the config add command that the refusal err offers, as
// the options that run it, nil when it offers none.
func (f *mweFixture) offeredAdd(t *testing.T, err error) *AddOptions {
	t.Helper()
	for _, l := range strings.Split(unwrapCommands(err.Error()), "\n") {
		lead := "   " + cliFor(f.cli) + " config add "
		if !strings.HasPrefix(l, lead) {
			continue
		}
		i := len(lead) - len(" config add ")
		o := &AddOptions{CliConfig: f.cli}
		o.CommandWordTaken, o.CommandExists = treeLookups(f.root)
		words := strings.Fields(l[i+len(" config add "):])
		for len(words) > 1 {
			switch words[0] {
			case "--file":
				o.TargetFile = words[1]
			case "--name":
				o.Name = words[1]
			default:
				t.Fatalf("config add offered with %q: %v", words, err)
			}
			words = words[2:]
		}
		if len(words) != 1 {
			t.Fatalf("config add offered with no daemon config: %v", err)
		}
		o.DaemonConfig = words[0]
		return o
	}
	return nil
}

// The refusal of a daemon config that exists offers the config add of it
// only when config add takes it, and the command offered works as
// printed. One config add would refuse is said so, with its reason: a
// file that is not YAML, an API address that an entry uses.
func TestConfigMweExistsOffersOnlyAWorkingConfigAdd(t *testing.T) {
	for _, tc := range []struct {
		what string
		set  func(f *mweFixture)
		want string // in the refusal; "" when config add is offered
	}{
		{"a daemon config of its own", func(f *mweFixture) {
			os.MkdirAll(f.dir, 0o755)
			writeFile(t, filepath.Join(f.dir, "tdns-auth.yaml"), "service:\n   name: TDNS-AUTH\napiserver:\n   addresses: [ 127.0.0.1:7000 ]\n")
		}, ""},
		{"an API address an entry uses", func(f *mweFixture) {
			f.run(t, "auth", "", nil) // the earlier run, whose entry is gone
			writeFile(t, f.cli, f.mweClient()+"apiservers:\n   - name: x\n     role: agent\n     config-file: "+
				filepath.Join(f.base, "other", "tdns-agent.yaml")+"\n     baseurl: https://127.0.0.1:8989/api/v1\n")
		}, "two daemons cannot listen on one address"},
		{"a file that is not YAML", func(f *mweFixture) {
			os.MkdirAll(f.dir, 0o755)
			writeFile(t, filepath.Join(f.dir, "tdns-auth.yaml"), "service: [\n")
		}, "yaml"},
	} {
		t.Run(tc.what, func(t *testing.T) {
			f := newMweFixture(t)
			tc.set(f)
			before := f.snapshot(t)
			_, err := RunConfigMwe(f.opts("auth", "", nil))
			if err == nil || !strings.Contains(flat(err.Error()), "tdns-auth.yaml exists") {
				t.Fatalf("got %v; want the file refused", err)
			}
			if !reflect.DeepEqual(before, f.snapshot(t)) {
				t.Error("the refused run changed files")
			}
			add := f.offeredAdd(t, err)
			if tc.want != "" {
				if add != nil || !strings.Contains(flat(err.Error()), "config add would not add it") || !strings.Contains(flat(err.Error()), tc.want) {
					t.Errorf("got %v; want no config add, and its reason %q", err, tc.want)
				}
			} else {
				if add == nil {
					t.Fatalf("no config add offered: %v", err)
				}
				if res, aerr := AddDaemonConfig(*add); aerr != nil || !res.Wrote {
					t.Errorf("the config add offered (%+v): %+v, %v", add, res, aerr)
				}
			}
			// The offered config mwe works too, in a state of its own.
			g := newMweFixture(t)
			tc.set(g)
			_, err = RunConfigMwe(g.opts("auth", "", nil))
			if r := g.runOffered(t, err); r.Name != "auth2" {
				t.Errorf("the offered config mwe made %q", r.Name)
			}
		})
	}
}

// The free --name offered has no leftover of its stem when such a name is
// free, and never an access file kept that lets clients in: the CLI, not
// the operator, would have chosen to let them reach the new daemon.
func TestConfigMweOfferPrefersCleanName(t *testing.T) {
	f := newMweFixture(t)
	os.MkdirAll(f.dir, 0o755)
	pin, _, err := ensureClientCert(filepath.Join(f.base, "o", "o.crt"), filepath.Join(f.base, "o", "o.key"), "other")
	if err != nil {
		t.Fatal(err)
	}
	access := filepath.Join(f.dir, "tdns-auth-auth2-access.yaml")
	writeFile(t, access, "clients:\n   - name: other\n     pin: "+pin+"\n     role: read-write\n")
	os.Chmod(access, 0o644)
	writeFile(t, filepath.Join(f.dir, "tdns-auth-auth3.db"), "old")
	s := f.state(t, f.opts("auth", "Bad_Name", nil))
	if clean, lets := s.leftovers(mwePath(f.dir, "auth", "auth2")); clean || !lets {
		t.Errorf("auth2: clean %v, lets %v", clean, lets)
	}
	if clean, lets := s.leftovers(mwePath(f.dir, "auth", "auth3")); clean || lets {
		t.Errorf("auth3: clean %v, lets %v", clean, lets)
	}
	_, err = RunConfigMwe(f.opts("auth", "Bad_Name", nil))
	if err == nil {
		t.Fatal("not refused")
	}
	if o := f.offered(t, err); o.Name != "auth4" {
		t.Errorf("offered --name %q, want auth4: %v", o.Name, err)
	}
	if r := f.runOffered(t, err); len(r.Notes) != 0 {
		t.Errorf("the offered command has notes %q", r.Notes)
	}
}

// When the directory of every new name's zone directory cannot be made, no
// name is offered, and the refusal says why rather than to choose another.
func TestConfigMweNoFreeNameZonesAFile(t *testing.T) {
	f := newMweFixture(t)
	os.MkdirAll(f.dir, 0o755)
	zones := filepath.Join(f.dir, "zones")
	writeFile(t, zones, "x")
	_, err := RunConfigMwe(f.opts("auth", "config", nil))
	if err == nil || strings.Contains(err.Error(), " config mwe ") || strings.Contains(err.Error(), "Choose another") ||
		!strings.Contains(flat(err.Error()), "No other --name would do: the directory of the MWEs' zone directories, "+zones+", cannot be made") {
		t.Fatalf("got %v; want why no name is free", err)
	}
	// imr has no zones: the same directory keeps no name from it.
	if _, err := RunConfigMwe(f.opts("imr", "config", nil)); err == nil || !strings.Contains(flat(err.Error()), "--name imr2") {
		t.Errorf("imr: %v; want --name imr2 offered", err)
	}
}

// The per-entry config mwe takes an empty --dir as the current directory,
// and writes it into its files as an absolute path, as it does a relative
// --dir: the paths the config names, and the command in its header.
func TestPerEntryMweEmptyDirIsAbsolute(t *testing.T) {
	withCleanRoleRegistry(t)
	withMweTopRoles(t)
	savedCfg := apiConfig
	t.Cleanup(func() { apiConfig = savedCfg })
	for _, word := range []string{"auth", "imr"} {
		t.Run(word, func(t *testing.T) {
			base := t.TempDir()
			t.Chdir(base)
			apiConfig = &CliConf{File: "cli.yaml"}
			trees := map[string]*cobra.Command{"auth": NewAuthTree("auth", "auth"), "imr": NewImrTree("imr", "imr")}
			root := &cobra.Command{Use: ToolName}
			root.AddCommand(trees[word])
			root.SetArgs([]string{word, "config", "mwe", "--dir", ""})
			captureStdout(t, func() {
				if err := root.Execute(); err != nil {
					t.Errorf("%s config mwe --dir '': %v", word, err)
				}
			})
			path := filepath.Join(base, "tdns-"+word+".yaml")
			cfg, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if want := " " + word + " config mwe --dir " + base + "`"; !strings.Contains(string(cfg), want) {
				t.Errorf("the header lacks %q:\n%s", want, cfg)
			}
			for _, p := range mweConfigFiles(t, path) {
				if !filepath.IsAbs(p) || !strings.HasPrefix(p, base+"/") {
					t.Errorf("the config names %s, not an absolute path in %s", p, base)
				}
			}
		})
	}
	t.Chdir(t.TempDir())
	cwd, _ := os.Getwd()
	if got, err := imrMwePath("imr", "", true); err != nil || got != filepath.Join(cwd, "tdns-imr.yaml") {
		t.Errorf("imrMwePath(imr, '', true) = %q, %v", got, err)
	}
}

// Paths that YAML would misread plain (": " makes a mapping, " #" a
// comment) are quoted in the daemon config: it loads, names its files in
// full, and config add takes it.
func TestConfigMweQuotesPathsYamlWouldMisread(t *testing.T) {
	for _, d := range []string{"a: b", "x #y"} {
		t.Run(d, func(t *testing.T) {
			f := newMweFixture(t)
			dir := filepath.Join(f.base, d, "etc")
			for _, role := range []string{"auth", "agent", "imr"} {
				r := f.run(t, role, "", func(o *mweOptions) { o.Dir = dir })
				if r.Added == nil {
					t.Fatalf("%s: not added", role)
				}
				for _, p := range mweConfigFiles(t, r.Path) {
					if !strings.HasPrefix(p, dir+"/") {
						t.Errorf("%s: the config names %q, not a file in %s", role, p, dir)
					}
				}
			}
		})
	}
}

// The exists refusal's config add of the file says to run it as root when
// this user may read the CLI config but not write it (the usual root-owned
// CLI config): config add's dry run neither locks nor writes, so it
// passes. Run as printed by this user, it is refused; run once the CLI
// config may be written (as root may), it works.
func TestConfigMweExistsAddAsRoot(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes every file")
	}
	f := newMweFixture(t)
	ro := filepath.Join(f.base, "ro")
	if err := os.MkdirAll(ro, 0o755); err != nil {
		t.Fatal(err)
	}
	f.cli = filepath.Join(ro, "cli.yaml")
	writeFile(t, f.cli, f.mweClient())
	os.MkdirAll(f.dir, 0o755)
	writeFile(t, filepath.Join(f.dir, "tdns-auth.yaml"), "service:\n   name: TDNS-AUTH\napiserver:\n   addresses: [ 127.0.0.1:7000 ]\n")
	writable := func(yes bool) {
		fm, dm := os.FileMode(0o444), os.FileMode(0o555)
		if yes {
			fm, dm = 0o644, 0o755
		}
		if err := os.Chmod(f.cli, fm); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(ro, dm); err != nil {
			t.Fatal(err)
		}
	}
	writable(false)
	t.Cleanup(func() { writable(true) })

	_, err := RunConfigMwe(f.opts("auth", "", nil))
	if err == nil || !strings.Contains(flat(err.Error()), "add its entry, as root:") {
		t.Fatalf("got %v; want config add offered as root", err)
	}
	add := f.offeredAdd(t, err)
	if add == nil {
		t.Fatalf("no config add offered: %v", err)
	}
	if _, aerr := AddDaemonConfig(*add); !errors.Is(aerr, fs.ErrPermission) {
		t.Fatalf("the config add offered, run by this user: %v; want a permission error", aerr)
	}
	writable(true)
	if res, aerr := AddDaemonConfig(*add); aerr != nil || !res.Wrote {
		t.Errorf("the config add offered, run as root would: %+v, %v", res, aerr)
	}

	// Writable, it is offered plain.
	g := newMweFixture(t)
	os.MkdirAll(g.dir, 0o755)
	writeFile(t, filepath.Join(g.dir, "tdns-auth.yaml"), "service:\n   name: TDNS-AUTH\napiserver:\n   addresses: [ 127.0.0.1:7000 ]\n")
	if _, err := RunConfigMwe(g.opts("auth", "", nil)); err == nil || strings.Contains(err.Error(), "as root") || g.offeredAdd(t, err) == nil {
		t.Errorf("writable CLI config: %v; want config add offered, not as root", err)
	}
}

// The exists refusal's two commands work as printed, in either order:
// config add of the file takes the name it would (auth2, the role's being
// held), and the config mwe offered beside it another (auth3).
func TestConfigMweExistsOffersTwoCommandsThatDoNotClash(t *testing.T) {
	for _, order := range []string{"config add first", "config mwe first"} {
		t.Run(order, func(t *testing.T) {
			f := newMweFixture(t)
			os.MkdirAll(f.dir, 0o755)
			writeFile(t, f.cli, f.mweClient()+"apiservers:\n   - name: auth\n     role: auth\n     config-file: "+
				filepath.Join(f.base, "d2", "tdns-auth.yaml")+"\n")
			writeFile(t, filepath.Join(f.dir, "tdns-auth.yaml"), "service:\n   name: TDNS-AUTH\napiserver:\n   addresses: [ 127.0.0.1:7000 ]\n")
			_, err := RunConfigMwe(f.opts("auth", "", nil))
			if err == nil {
				t.Fatal("not refused")
			}
			add := f.offeredAdd(t, err)
			if add == nil {
				t.Fatalf("no config add offered: %v", err)
			}
			if o := f.offered(t, err); o.Name == "auth2" {
				t.Fatalf("config mwe offered --name auth2, which config add takes: %v", err)
			}
			runAdd := func() {
				res, aerr := AddDaemonConfig(*add)
				if aerr != nil || !res.Wrote || res.Entry.Name != "auth2" {
					t.Errorf("the config add offered: %+v, %v", res, aerr)
				}
			}
			if order == "config add first" {
				runAdd()
			}
			if r := f.runOffered(t, err); r.Name != "auth3" {
				t.Errorf("the offered config mwe made %q", r.Name)
			}
			if order == "config mwe first" {
				runAdd()
			}
		})
	}
}

// When an entry reaches the daemon of the file that exists by its
// address, not by config-file:, the exists refusal names it.
func TestConfigMweExistsNamesTheEntryThatReachesIt(t *testing.T) {
	f := newMweFixture(t)
	os.MkdirAll(f.dir, 0o755)
	writeFile(t, filepath.Join(f.dir, "tdns-auth.yaml"), "service:\n   name: TDNS-AUTH\napiserver:\n   addresses: [ 127.0.0.1:7000 ]\n")
	writeFile(t, f.cli, f.mweClient()+"apiservers:\n   - name: old\n     role: auth\n     baseurl: https://127.0.0.1:7000/api/v1\n")
	_, err := RunConfigMwe(f.opts("auth", "", nil))
	if err == nil || !strings.Contains(flat(err.Error()), `the entry "old" reaches its daemon already`) || f.offeredAdd(t, err) != nil {
		t.Errorf("got %v; want the entry old named, and no config add", err)
	}
}

// resolvedPath follows a symbolic link to nothing yet, of the file or of
// a directory above it: once the file is made, the link reaches it.
func TestResolvedPathDanglingLink(t *testing.T) {
	base := t.TempDir()
	if err := os.Symlink("x.yaml", filepath.Join(base, "cur.yaml")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("new", filepath.Join(base, "sub")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("loop", filepath.Join(base, "loop")); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ link, file string }{
		{"cur.yaml", "x.yaml"},
		{"sub/x.yaml", "new/x.yaml"},
		{"sub/deeper/x.yaml", "new/deeper/x.yaml"},
	} {
		if got, want := resolvedPath(filepath.Join(base, c.link)), resolvedPath(filepath.Join(base, c.file)); got != want {
			t.Errorf("%s: %s, want %s", c.link, got, want)
		}
	}
	if got := resolvedPath(filepath.Join(base, "loop", "x")); !strings.HasSuffix(got, "/loop/x") {
		t.Errorf("a loop of links: %s", got)
	}
}

// The free --name offered is never one whose config an entry names
// through a symbolic link to nothing yet, of the file or of the directory
// above it: run as printed, the entry would not be added (config add
// finds the other one once the file is written). A --name typed is
// refused the same way. The command offered works as printed.
func TestConfigMweOfferSkipsConfigNamedThroughDanglingLink(t *testing.T) {
	for _, tc := range []struct {
		what string
		// set makes the link, and is the entry's config-file: and --dir.
		set func(f *mweFixture) (cf, dir string)
	}{
		{"a link to the file", func(f *mweFixture) (string, string) {
			os.MkdirAll(f.dir, 0o755)
			link := filepath.Join(f.dir, "current.yaml")
			if err := os.Symlink("tdns-auth-auth2.yaml", link); err != nil {
				t.Fatal(err)
			}
			return link, f.dir
		}},
		{"a link to the directory", func(f *mweFixture) (string, string) {
			os.MkdirAll(f.dir, 0o755)
			if err := os.Symlink("new", filepath.Join(f.dir, "sub")); err != nil {
				t.Fatal(err)
			}
			return filepath.Join(f.dir, "sub", "tdns-auth-auth2.yaml"), filepath.Join(f.dir, "new")
		}},
	} {
		t.Run(tc.what, func(t *testing.T) {
			f := newMweFixture(t)
			cf, dir := tc.set(f)
			writeFile(t, f.cli, f.mweClient()+"apiservers:\n   - name: foo\n     role: auth\n     config-file: "+cf+"\n")
			inDir := func(o *mweOptions) { o.Dir = dir }
			if _, err := RunConfigMwe(f.opts("auth", "auth2", inDir)); err == nil || !strings.Contains(flat(err.Error()), `entry "foo" already names`) {
				t.Fatalf("--name auth2: %v; want it refused", err)
			}
			_, err := RunConfigMwe(f.opts("auth", "Bad", inDir))
			if err == nil {
				t.Fatal("--name Bad is not refused")
			}
			if o := f.offered(t, err); o.Name != "auth3" || o.Dir != dir {
				t.Fatalf("offered --name %q --dir %q, want auth3 and %s: %v", o.Name, o.Dir, dir, err)
			}
			r := f.runOffered(t, err)
			if r.Added == nil || r.Added.AlreadyKnown != "" || r.Added.Entry.Name != "auth3" {
				t.Fatalf("the offered command added %+v", r.Added)
			}
		})
	}
}

// A directory of the MWE's files that is a symbolic link to nothing is
// refused before anything is written: MkdirAll would fail on it, after
// other files are. With a --name of the wrong shape, no other name is
// offered, since every name's certificate goes into it.
func TestConfigMweDanglingDirLink(t *testing.T) {
	t.Run("the MWEs' certificate directory", func(t *testing.T) {
		f := newMweFixture(t)
		os.MkdirAll(f.dir, 0o755)
		certs := filepath.Join(f.dir, "certs")
		if err := os.Symlink("nowhere", certs); err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{"", "Bad"} {
			before := f.snapshot(t)
			_, err := RunConfigMwe(f.opts("auth", name, nil))
			if err == nil || !strings.Contains(flat(err.Error()), certs+" is a symbolic link to nothing") {
				t.Errorf("--name %q: %v; want the link refused", name, err)
			} else if strings.Contains(err.Error(), " config mwe ") {
				t.Errorf("--name %q: a command is offered: %v", name, err)
			}
			if !reflect.DeepEqual(before, f.snapshot(t)) {
				t.Errorf("--name %q: the refused run changed files", name)
			}
		}
	})
	t.Run("the directory of your client certificate", func(t *testing.T) {
		f := newMweFixture(t)
		me := filepath.Dir(f.certPath)
		if err := os.Symlink("nowhere", me); err != nil {
			t.Fatal(err)
		}
		before := f.snapshot(t)
		_, err := RunConfigMwe(f.opts("auth", "", nil))
		if err == nil || !strings.Contains(flat(err.Error()), me+" is a symbolic link to nothing") {
			t.Errorf("got %v; want the link refused", err)
		}
		if !reflect.DeepEqual(before, f.snapshot(t)) {
			t.Error("the refused run changed files")
		}
	})
}

// The per-entry imr2 config mwe writes absolute paths when the entry's
// config-file: is relative: the config names its files with it.
func TestImrMwePathRelativeConfigFile(t *testing.T) {
	savedCfg := apiConfig
	t.Cleanup(func() { apiConfig = savedCfg })
	base := t.TempDir()
	t.Chdir(base)
	cwd, _ := os.Getwd()
	apiConfig = &CliConf{ApiServers: []ApiDetails{{Name: "imr2", Role: "imr", ConfigFile: "rel/tdns-imr-imr2.yaml"}}}
	path, err := imrMwePath("imr2", "/etc/tdns", false)
	if want := filepath.Join(cwd, "rel", "tdns-imr-imr2.yaml"); err != nil || path != want {
		t.Fatalf("imrMwePath = %q, %v; want %s", path, err, want)
	}
	os.MkdirAll(filepath.Dir(path), 0o755)
	captureStdout(t, func() { runImrConfigMwe("imr2", path, ToolName+" imr2 config mwe") })
	for _, p := range mweConfigFiles(t, path) {
		if !filepath.IsAbs(p) {
			t.Errorf("the config names %s, a relative path", p)
		}
	}
}

// The templates' placeholders are substituted in one pass: a path with a
// placeholder's text in it is written as it is.
func TestMweRenderOnePass(t *testing.T) {
	f := newMweFixture(t)
	dir := filepath.Join(f.base, "p{{ROLE}}q")
	r := f.run(t, "auth", "", func(o *mweOptions) { o.Dir = dir })
	for _, p := range mweConfigFiles(t, r.Path) {
		if !strings.HasPrefix(p, dir+"/") {
			t.Errorf("the config names %q, not a file in %s", p, dir)
		}
	}
}

// A CLI config that is not there yet, at the path of the MWE's daemon
// config or of its access file, is refused before anything is written:
// config mwe would write the daemon's file there, and config add then add
// the entry to it. The free --name offered is never one whose file is the
// CLI config; the command offered works as printed, and the entry it adds
// names the daemon config it wrote, which is not the CLI config. The
// printed config check is run as printed in cmdv2/cli
// (TestConfigMweCliConfigClashRunsAsPrinted).
func TestConfigMweCliConfigIsItsFile(t *testing.T) {
	for _, tc := range []struct {
		what, cli, name string
		// before makes what is there before the run, with the fixture's
		// own CLI config.
		before    func(t *testing.T, f *mweFixture)
		want, got string // in the refusal; the name offered
	}{
		{what: "the daemon config", cli: "tdns-auth.yaml",
			want: "tdns-auth.yaml, the daemon config of the MWE, is the CLI config", got: "auth2"},
		{what: "the access file", cli: "tdns-auth-access.yaml",
			want: "tdns-auth-access.yaml, the access file of the MWE, is the CLI config", got: "auth2"},
		{what: "the daemon config, with --name", cli: "tdns-auth-x.yaml", name: "x",
			want: "tdns-auth-x.yaml, the daemon config of the MWE, is the CLI config", got: "auth2"},
		{what: "the offered name's daemon config", cli: "tdns-auth-auth2.yaml",
			before: func(t *testing.T, f *mweFixture) { f.run(t, "auth", "", nil) },
			want:   "tdns-auth.yaml exists", got: "auth3"},
		{what: "the offered name's access file", cli: "tdns-auth-auth2-access.yaml",
			before: func(t *testing.T, f *mweFixture) { f.run(t, "auth", "", nil) },
			want:   "tdns-auth.yaml exists", got: "auth3"},
	} {
		t.Run(tc.what, func(t *testing.T) {
			f := newMweFixture(t)
			t.Setenv("HOME", filepath.Join(f.base, "home"))
			os.MkdirAll(f.dir, 0o755)
			if tc.before != nil {
				tc.before(t, f)
			}
			f.cli = filepath.Join(f.dir, tc.cli)
			before := f.snapshot(t)
			_, err := RunConfigMwe(f.opts("auth", tc.name, nil))
			if err == nil || !strings.Contains(flat(err.Error()), tc.want) {
				t.Fatalf("got %v; want an error with %q", err, tc.want)
			}
			if !reflect.DeepEqual(before, f.snapshot(t)) {
				t.Fatal("the refused run changed files")
			}
			if o := f.offered(t, err); o.Name != tc.got {
				t.Fatalf("offered --name %q, want %s: %v", o.Name, tc.got, err)
			}
			r := f.runOffered(t, err)
			if samePath(r.Path, f.cli) || samePath(r.Access, f.cli) {
				t.Fatalf("the offered command wrote %s or %s, the CLI config", r.Path, r.Access)
			}
			want := []ApiDetails{{Name: tc.got, Role: "auth", ConfigFile: r.Path}}
			if got := mustEntries(t, f.cli); !reflect.DeepEqual(got, want) {
				t.Errorf("entries %+v, want %+v", got, want)
			}
		})
	}
}

// A file of the MWE that is a symbolic link to nothing is refused before
// anything is written: a certificate or key, yours or the daemon's, would
// fail its exclusive create after the daemon config is written, and a
// zone file be written through the link, or fail to be.
func TestConfigMweFileLinkToNothing(t *testing.T) {
	for _, tc := range []struct {
		what string
		link func(f *mweFixture) string // the link's path
	}{
		{"your client certificate", func(f *mweFixture) string { return f.certPath }},
		{"your client key", func(f *mweFixture) string { return f.keyPath }},
		{"the daemon's certificate", func(f *mweFixture) string { return filepath.Join(f.dir, "certs", "tdns-auth.crt") }},
		{"the daemon's key", func(f *mweFixture) string { return filepath.Join(f.dir, "certs", "tdns-auth.key") }},
		{"a zone file", func(f *mweFixture) string {
			return filepath.Join(f.dir, "zones", "tdns-auth", "signed.example.zone")
		}},
	} {
		t.Run(tc.what, func(t *testing.T) {
			f := newMweFixture(t)
			link := tc.link(f)
			os.MkdirAll(filepath.Dir(link), 0o755)
			if err := os.Symlink(filepath.Join(f.base, "nowhere", "x"), link); err != nil {
				t.Fatal(err)
			}
			before := f.snapshot(t)
			_, err := RunConfigMwe(f.opts("auth", "", nil))
			if err == nil || !strings.Contains(flat(err.Error()), link+" is a symbolic link to nothing") {
				t.Errorf("got %v; want the link refused", err)
			}
			if !reflect.DeepEqual(before, f.snapshot(t)) {
				t.Error("the refused run changed files")
			}
		})
	}
}

// A daemon config, or an access file, that is a symbolic link to nothing
// is said to be one, not to exist. No config add is offered for the
// daemon config: there is no daemon to add. The free name offered works.
func TestConfigMweConfigLinkToNothing(t *testing.T) {
	f := newMweFixture(t)
	os.MkdirAll(f.dir, 0o755)
	cfg := filepath.Join(f.dir, "tdns-auth.yaml")
	if err := os.Symlink("gone.yaml", cfg); err != nil {
		t.Fatal(err)
	}
	access := filepath.Join(f.dir, "tdns-auth-x-access.yaml")
	if err := os.Symlink("gone-access.yaml", access); err != nil {
		t.Fatal(err)
	}
	before := f.snapshot(t)
	_, err := RunConfigMwe(f.opts("auth", "x", nil))
	if err == nil || !strings.Contains(flat(err.Error()), access+", the access file of") ||
		!strings.Contains(flat(err.Error()), "is a symbolic link to nothing") {
		t.Errorf("--name x: %v; want its access file named a link to nothing", err)
	}
	_, err = RunConfigMwe(f.opts("auth", "", nil))
	switch s := flat(err.Error()); {
	case !strings.Contains(s, cfg+" is a symbolic link to nothing"):
		t.Errorf("got %v; want the link named one", err)
	case strings.Contains(s, " exists"), strings.Contains(s, "config add"):
		t.Errorf("got %v; want no \"exists\" and no config add", err)
	}
	if !reflect.DeepEqual(before, f.snapshot(t)) {
		t.Fatal("a refused run changed files")
	}
	if r := f.runOffered(t, err); r.Name != "auth2" {
		t.Errorf("the offered command made %s", r.Name)
	}
}

// Where the file system ignores case (the macOS default), a path that
// differs from another only in case names the same file: an entry naming
// TDNS-AUTH-AUTH2.yaml, which is not there, holds --name auth2, and the
// free name offered skips it; a CLI config TDNS-AUTH.yaml, there or not,
// is the daemon config tdns-auth.yaml.
func TestConfigMweCaseInsensitivePaths(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("case is ignored by default on darwin")
	}
	probe := t.TempDir()
	writeFile(t, filepath.Join(probe, "probe"), "")
	if _, err := os.Stat(filepath.Join(probe, "PROBE")); err != nil {
		t.Skip("this file system does not ignore case")
	}

	t.Run("an entry's config-file", func(t *testing.T) {
		f := newMweFixture(t)
		os.MkdirAll(f.dir, 0o755)
		writeFile(t, f.cli, f.mweClient()+"apiservers:\n   - name: foo\n     role: auth\n     config-file: "+
			filepath.Join(f.dir, "TDNS-AUTH-AUTH2.yaml")+"\n")
		if _, err := RunConfigMwe(f.opts("auth", "auth2", nil)); err == nil || !strings.Contains(flat(err.Error()), `entry "foo" already names`) {
			t.Fatalf("--name auth2: %v; want it refused", err)
		}
		_, err := RunConfigMwe(f.opts("auth", "Bad", nil))
		if err == nil {
			t.Fatal("--name Bad is not refused")
		}
		if r := f.runOffered(t, err); r.Name != "auth3" {
			t.Errorf("the offered command made %s, want auth3", r.Name)
		}
	})
	for _, there := range []bool{false, true} {
		t.Run("the CLI config, there "+strconv.FormatBool(there), func(t *testing.T) {
			f := newMweFixture(t)
			t.Setenv("HOME", filepath.Join(f.base, "home"))
			os.MkdirAll(f.dir, 0o755)
			f.cli = filepath.Join(f.dir, "TDNS-AUTH.yaml")
			if there {
				writeFile(t, f.cli, f.mweClient())
			}
			before := f.snapshot(t)
			_, err := RunConfigMwe(f.opts("auth", "", nil))
			if err == nil || !strings.Contains(flat(err.Error()), "the daemon config of the MWE, is the CLI config") {
				t.Fatalf("got %v; want the clash refused", err)
			}
			if !reflect.DeepEqual(before, f.snapshot(t)) {
				t.Fatal("the refused run changed files")
			}
			if r := f.runOffered(t, err); r.Name != "auth2" {
				t.Errorf("the offered command made %s, want auth2", r.Name)
			}
		})
	}
}
