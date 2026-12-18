package cli

import (
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	tdns "github.com/johanix/tdns/v2"
)

func (d *addDaemon) update(t *testing.T, mod func(*UpdateOptions)) (*UpdateResult, error) {
	t.Helper()
	o := UpdateOptions{CliConfig: d.cli, Entry: "auth", ClientName: "tester"}
	if mod != nil {
		mod(&o)
	}
	res, err := UpdateEntry(o)
	d.checkHook(t)
	return res, err
}

// cliText is d's CLI config: the client: block, then body, with @U@ the
// daemon's URL, @D@ its config and @P@ its pin. writeCli writes it.
func (d *addDaemon) cliText(body string) string {
	return "client:\n   cert: " + d.certPath + "\n   key: " + strings.TrimSuffix(d.certPath, ".crt") + ".key\n" +
		strings.NewReplacer("@U@", d.url, "@D@", d.cfg, "@P@", d.srvPin).Replace(body)
}

func (d *addDaemon) writeCli(t *testing.T, body string) string {
	t.Helper()
	s := d.cliText(body)
	writeFile(t, d.cli, s)
	return s
}

func withCert(o *UpdateOptions)  { o.Cert = true }
func withRepin(o *UpdateOptions) { o.Repin = true }

const keyEntries = `# The daemons.
apiservers:
   - name:        auth   # the first
     baseurl:     @U@
     command:     ` + testDaemonCommand + `
     apikey:      k
     authmethod:  X-API-Key   # the key, for now
     rootca:      insecure
     # kept as it is
     config-file: @D@

   - name:        other
     role:        auth
     baseurl:     https://127.0.0.1:1/api/v1
     apikey:      x
     authmethod:  X-API-Key
     tlsauth:     pin
     pins:        [ "p" ]
# after the list
`

// --cert on an entry of the API key era: the pin enrolled and checked over
// TCP, then the entry rewritten in place, its apikey:, authmethod: and
// rootca: lines gone, the daemon's pins set. Every other line, comments
// included, and the other entry stay as they were. Run again it enrols and
// writes the same; --repin finds the pins current.
func TestUpdateCertSwitchesAKeyEntry(t *testing.T) {
	d := newAddDaemon(t, true)
	d.writeCli(t, keyEntries)
	res, err := d.update(t, withCert)
	if err != nil || !res.Wrote {
		t.Fatalf("%+v, %v", res, err)
	}
	want := d.cliText(strings.Replace(keyEntries, `     apikey:      k
     authmethod:  X-API-Key   # the key, for now
     rootca:      insecure
     # kept as it is
     config-file: @D@
`, `     # kept as it is
     config-file: @D@
     pins:        [ "@P@" ]
`, 1))
	if got, _ := os.ReadFile(d.cli); string(got) != want {
		t.Errorf("the CLI config is\n%s\nwant\n%s", got, want)
	}
	pin, _, err := ensureClientCert(d.certPath, strings.TrimSuffix(d.certPath, ".crt")+".key", "x", defaultClientCertAlg)
	if clients, _ := d.state(); err != nil || clients["tester"] != pin || d.commands() != "list add" {
		t.Errorf("the daemon was asked %q, enrolled %v (pin %s, %v)", d.commands(), clients, pin, err)
	}
	var sb strings.Builder
	printUpdateResult(&sb, res, UpdateOptions{Cert: true, CliConfig: d.cli})
	out := sb.String()
	if !strings.HasPrefix(out, `"auth" now uses your client certificate, in `+d.cli+".") ||
		!strings.Contains(out, "Verify with:  "+cliFor(d.cli)+" auth ping") || strings.Contains(out, "TCP check") {
		t.Errorf("printed:\n%s", out)
	}

	if res, err := d.update(t, withCert); err != nil || !res.Wrote || !strings.Contains(strings.Join(res.Steps, "\n"), "enrolled already, as tester") {
		t.Errorf("--cert again: %+v, %v; want the enrolled certificate reused and the entry written", res, err)
	}
	d.unchanged(t, want)
	res, err = d.update(t, withRepin)
	if err != nil || !res.Current || res.Wrote || d.commands() != "list add list list" {
		t.Errorf("--repin: %+v, %v, asked %q", res, err, d.commands())
	}
	d.unchanged(t, want)
}

// --rename gives an entry its new name where its name: stands, and needs no
// daemon. An old name (tdns-auth) becomes the role's; with --cert it is
// renamed and switched in one go.
func TestUpdateRename(t *testing.T) {
	d := newAddDaemon(t, true)
	old := strings.Replace(keyEntries, "- name:        auth   # the first", "- name:        tdns"+"-auth   # the first", 1)
	d.writeCli(t, old)
	res, err := d.update(t, func(o *UpdateOptions) { o.Entry, o.Rename = "tdns-auth", "auth" })
	if err != nil || !res.Wrote || d.commands() != "" {
		t.Fatalf("rename: %+v, %v, asked %q", res, err, d.commands())
	}
	got := mustEntries(t, d.cli)
	if len(got) != 2 || got[0].Name != "auth" || got[0].Role != "auth" || got[1].Name != "other" {
		t.Errorf("entries after the rename: %+v", got)
	}
	raw, _ := os.ReadFile(d.cli)
	if !strings.Contains(string(raw), "- name:        auth   # the first\n") || strings.Contains(string(raw), "apikey:      k") {
		t.Errorf("the CLI config after the rename:\n%s", raw)
	}
	var sb strings.Builder
	printUpdateResult(&sb, res, UpdateOptions{Rename: "auth", CliConfig: d.cli})
	if !strings.HasPrefix(sb.String(), `Renamed "tdns-auth" to "auth" in `) {
		t.Errorf("printed:\n%s", sb.String())
	}

	d.writeCli(t, old)
	if res, err := d.update(t, func(o *UpdateOptions) { o.Entry, o.Rename, o.Cert = "tdns-auth", "auth", true }); err != nil || !res.Wrote {
		t.Fatalf("rename with --cert: %+v, %v", res, err)
	}
	if got := mustEntries(t, d.cli); got[0].Name != "auth" || !reflect.DeepEqual(got[0].Pins, []string{d.srvPin}) {
		t.Errorf("after rename with --cert: %+v", got[0])
	}

	// Refused, nothing written: a name in use, an old name, another role's
	// name, a name that is no command word.
	body := d.writeCli(t, old)
	for _, tc := range []struct{ entry, name, want string }{
		{"tdns-auth", "other", "an entry has that name already"},
		{"other", "tdns-imr", "an old name"},
		{"other", "imr", "the imr entry's name"},
		{"other", "Not A Name", "not usable"},
	} {
		if _, err := d.update(t, func(o *UpdateOptions) { o.Entry, o.Rename = tc.entry, tc.name }); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("rename %s to %q: %v, want %q", tc.entry, tc.name, err, tc.want)
		}
	}
	d.unchanged(t, body)
}

// An entry with config-file: and command: only, as config add wrote for a
// stopped daemon before it wrote complete entries: --cert is refused until
// the daemon runs, and then gives the entry its address, the certificate
// and the pins: what config add gives a running daemon.
func TestUpdateCertCompletesAConfigFileOnlyEntry(t *testing.T) {
	d := newAddDaemon(t, false)
	d.writeCli(t, "apiservers:\n   - name: auth\n     role: auth\n     config-file: "+d.cfg+"\n     command: "+testDaemonCommand+"\n")
	before, _ := os.ReadFile(d.cli)
	if _, err := d.update(t, withCert); err == nil || !strings.Contains(err.Error(), "is not running") || !strings.Contains(err.Error(), "nothing was written") {
		t.Errorf("stopped: %v", err)
	}
	d.unchanged(t, string(before))

	d.start(t)
	if _, err := d.update(t, withCert); err != nil {
		t.Fatal(err)
	}
	want := ApiDetails{Name: "auth", Role: "auth", BaseURL: d.url, Pins: []string{d.srvPin}, ConfigFile: d.cfg, Command: testDaemonCommand}
	if got := mustEntries(t, d.cli); len(got) != 1 || !reflect.DeepEqual(got[0], want) {
		t.Errorf("entries = %+v\nwant      [%+v]", got, want)
	}
	// The new lines are added at the end; the ones before stay.
	if after, _ := os.ReadFile(d.cli); !strings.HasPrefix(string(after), string(before)) {
		t.Errorf("lines before the new ones changed:\n%s", after)
	}
}

// An entry without config-file: is incomplete: refused, the daemon not
// asked, with the config add that adds it again and no daemon config
// guessed (Johan, 2026-12-16). With --daemon-config the line is written.
// One that disagrees with the entry's config-file: is refused.
func TestUpdateNeedsTheDaemonConfig(t *testing.T) {
	d := newAddDaemon(t, true)
	body := d.writeCli(t, "apiservers:\n   - name: auth\n     baseurl: @U@\n     command: "+testDaemonCommand+"\n     apikey: k\n     authmethod: X-API-Key\n")
	if _, err := d.update(t, withCert); err == nil || !strings.HasPrefix(err.Error(), `entry "auth" is incomplete: it has no config-file:;`) ||
		!strings.Contains(err.Error(), "\n   "+cliFor(d.cli)+" config add "+daemonConfigPlaceholder) ||
		strings.Contains(err.Error(), "--daemon-config") || strings.Contains(err.Error(), tdns.DefaultAuthCfgFile) || d.commands() != "" {
		t.Errorf("no config-file: %v, asked %q", err, d.commands())
	}
	d.unchanged(t, body)

	if _, err := d.update(t, func(o *UpdateOptions) { o.Cert, o.DaemonConfig = true, d.cfg }); err != nil {
		t.Fatal(err)
	}
	got := mustEntries(t, d.cli)
	if raw, _ := os.ReadFile(d.cli); len(got) != 1 || got[0].ConfigFile != d.cfg || len(got[0].Pins) != 1 || strings.Contains(string(raw), "apikey") {
		t.Errorf("entries = %+v\n%s", got, raw)
	}
	after, _ := os.ReadFile(d.cli)
	if _, err := d.update(t, func(o *UpdateOptions) { o.Repin, o.DaemonConfig = true, d.cfg+".other" }); err == nil || !strings.Contains(err.Error(), "(--daemon-config)") {
		t.Errorf("another --daemon-config: %v", err)
	}
	d.unchanged(t, string(after))
}

// --cert: a client pair changed while the pin was enrolled is not the one
// enrolled, and nothing is written.
func TestUpdateCertClientPairChanged(t *testing.T) {
	d := newAddDaemon(t, true)
	d.writeCli(t, keyEntries)
	changed := strings.Replace(d.cliText(keyEntries), d.certPath, d.certPath+".new", 1)
	d.onAdd = func() error { return os.WriteFile(d.cli, []byte(changed), 0o600) }
	if _, err := d.update(t, withCert); err == nil || !strings.Contains(err.Error(), "changed while config update") || !strings.Contains(err.Error(), "enrolled as tester") || !strings.Contains(unwrapCommands(err.Error()), "\n   "+cliFor(d.cli)+" config update auth --cert --client-name tester\nor run that with another --client-name") {
		t.Errorf("client pair changed: %v", err)
	}
	d.unchanged(t, changed)
}

// --cert stops before anything is written: no access file (the touch line
// and the command to run again, and no client pair made), a refused
// enrolment, a failed TCP request (the pin stays enrolled).
func TestUpdateCertStopsWhenTheDaemonRefuses(t *testing.T) {
	d := newAddDaemon(t, true)
	body := d.writeCli(t, keyEntries)
	d.noAccessFile = true
	if _, err := d.update(t, withCert); err == nil || !strings.Contains(err.Error(), "touch /etc/tdns/tdns-auth-access.yaml") ||
		!strings.Contains(unwrapCommands(err.Error()), "then run this again:\n   "+cliFor(d.cli)+" config update auth --cert --client-name tester") {
		t.Errorf("no access file: %v", err)
	}
	if _, err := os.Stat(d.certPath); err == nil || d.commands() != "list" {
		t.Errorf("no access file: asked %q, client pair made: %v", d.commands(), err == nil)
	}
	d.unchanged(t, body)

	d.mu.Lock()
	d.noAccessFile, d.refuseAdd = false, `"tester" is already there with another pin`
	d.mu.Unlock()
	if _, err := d.update(t, withCert); err == nil || !strings.Contains(err.Error(), d.refuseAdd) {
		t.Errorf("refused add: %v", err)
	}
	d.unchanged(t, body)

	d.mu.Lock()
	d.refuseAdd, d.refusePing = "", true
	d.mu.Unlock()
	if _, err := d.update(t, withCert); err == nil || !strings.Contains(err.Error(), "HTTP 403") || !strings.Contains(unwrapCommands(err.Error()), "reuses it:\n   "+cliFor(d.cli)+" config update auth --cert --client-name tester") {
		t.Errorf("TCP check fails: %v", err)
	}
	d.unchanged(t, body)
}

// --repin replaces the pins (a block list, its lines going with it) after
// one request over TCP with the new ones and the client certificate. The
// same pins again: nothing written. A failed request: nothing written.
func TestUpdateRepin(t *testing.T) {
	d := newAddDaemon(t, true)
	d.mu.Lock()
	d.clients["tester"] = "" // enrolled below, with the pair config update uses
	d.mu.Unlock()
	pin, _, err := ensureClientCert(d.certPath, strings.TrimSuffix(d.certPath, ".crt")+".key", "tester", defaultClientCertAlg)
	if err != nil {
		t.Fatal(err)
	}
	d.mu.Lock()
	d.clients["tester"] = pin
	d.mu.Unlock()
	old := `apiservers:
   - name: auth
     baseurl: @U@
     pins:              # the old certificate, and the one before
        - "b2xk"
        - "b2xkZXI="
     config-file: @D@
     command: ` + testDaemonCommand + `
`
	d.writeCli(t, old)
	res, err := d.update(t, withRepin)
	if err != nil || !res.Wrote || d.commands() != "list" {
		t.Fatalf("%+v, %v, asked %q", res, err, d.commands())
	}
	want := d.cliText(strings.Replace(old, "     pins:              # the old certificate, and the one before\n        - \"b2xk\"\n        - \"b2xkZXI=\"\n",
		"     pins: [ \"@P@\" ]              # the old certificate, and the one before\n", 1))
	if got, _ := os.ReadFile(d.cli); string(got) != want {
		t.Errorf("the CLI config is\n%s\nwant\n%s", got, want)
	}
	if !strings.Contains(strings.Join(res.Steps, "\n"), "TCP check: ok (TLS, read-write, certificate tester)") {
		t.Errorf("steps = %q", res.Steps)
	}

	res, err = d.update(t, withRepin)
	var sb strings.Builder
	printUpdateResult(&sb, res, UpdateOptions{Repin: true})
	if err != nil || !res.Current || !strings.HasPrefix(sb.String(), `The pins of "auth" are already current; nothing written.`) {
		t.Errorf("again: %+v, %v\n%s", res, err, sb.String())
	}
	d.unchanged(t, want)

	// Current pins but no config-file:: --daemon-config writes the line.
	noCfg := "apiservers:\n   - name: auth\n     baseurl: @U@\n     command: " + testDaemonCommand + "\n     pins: [ \"@P@\" ]\n"
	d.writeCli(t, noCfg)
	res, err = d.update(t, func(o *UpdateOptions) { o.Repin, o.DaemonConfig = true, d.cfg })
	if err != nil || !res.Wrote || res.Current || res.Entry.ConfigFile != d.cfg {
		t.Errorf("current pins, no config-file: %+v, %v", res, err)
	}
	if got := mustEntries(t, d.cli); len(got) != 1 || got[0].ConfigFile != d.cfg {
		t.Errorf("current pins, no config-file: entries %+v", got)
	}

	// A stale address (another port): --repin takes the daemon's own.
	d.writeCli(t, strings.Replace(old, "baseurl: @U@", "baseurl: https://127.0.0.1:1/api/v1", 1))
	res, err = d.update(t, withRepin)
	if err != nil || !res.Wrote || res.Entry.BaseURL != d.url {
		t.Errorf("stale address: %+v, %v", res.Entry, err)
	}

	// A wildcard listener takes connections on any address on its port:
	// the entry's address stays, though it is not the one apiBaseURL makes
	// of the listen address. A stale port is still replaced.
	hostport := strings.TrimSuffix(strings.TrimPrefix(d.url, "https://"), "/api/v1")
	_, port, _ := strings.Cut(hostport, ":")
	daemonCfg, _ := os.ReadFile(d.cfg)
	writeFile(t, d.cfg, strings.Replace(string(daemonCfg), hostport, "0.0.0.0:"+port, 1))
	viaName := "https://localhost:" + port + "/api/v1"
	d.writeCli(t, strings.Replace(old, "baseurl: @U@", "baseurl: "+viaName, 1))
	if res, err := d.update(t, withRepin); err != nil || !res.Wrote || res.Entry.BaseURL != viaName {
		t.Errorf("wildcard listener: %+v, %v", res, err)
	}
	d.writeCli(t, strings.Replace(old, "baseurl: @U@", "baseurl: https://localhost:1/api/v1", 1))
	if res, err := d.update(t, withRepin); err != nil || !res.Wrote || res.Entry.BaseURL != d.url {
		t.Errorf("wildcard listener, stale port: %+v, %v", res, err)
	}
	writeFile(t, d.cfg, string(daemonCfg))

	// --repin enrols nothing: a daemon that does not know the client
	// certificate has still shown its pins, and the entry is written.
	d.writeCli(t, old)
	d.refusePing = true
	res, err = d.update(t, withRepin)
	if err != nil || !res.Wrote || !strings.Contains(strings.Join(res.Steps, "\n"), "does not\nknow your client certificate") {
		t.Errorf("a daemon that does not know the client: %+v, %v", res, err)
	}
	d.refusePing = false

	// A certificate without the pins the daemon gives: nothing written.
	body := d.writeCli(t, old)
	d.mu.Lock()
	d.srvPin = "d3Jvbmc="
	d.mu.Unlock()
	if _, err := d.update(t, withRepin); err == nil || !strings.Contains(err.Error(), "with the daemon's\npins failed") {
		t.Errorf("TCP check fails: %v", err)
	}
	d.unchanged(t, body)
}

// Refused, nothing asked or written: no such entry, both flags, none, or
// not one entry. Each such refusal lists the entries with the command for
// each, as one line when it fits. A dry run asks what the daemon serves,
// shows the entry as it would be, and enrols, makes and writes nothing.
func TestUpdateRefusalsAndDryRun(t *testing.T) {
	d := newAddDaemon(t, true)
	body := d.writeCli(t, keyEntries)
	for _, tc := range []struct {
		want string
		mod  func(*UpdateOptions)
	}{
		{`no entry named "nope"`, func(o *UpdateOptions) { o.Cert, o.Entry = true, "nope" }},
		{"takes --cert or --repin, not both", func(o *UpdateOptions) { o.Cert, o.Repin = true, true }},
		{"needs an entry and --cert, --repin or\n--rename.", nil},
		{"needs an entry and --cert, --repin or\n--rename.", func(o *UpdateOptions) { o.Cert, o.Args = true, []string{} }},
	} {
		_, err := d.update(t, tc.mod)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v", tc.want, err)
			continue
		}
		msg := unwrapCommands(err.Error())
		for _, want := range []string{"Your entries in " + d.cli + ":", cliFor(d.cli) + " config update auth --cert", "other: " + errIncomplete.Error()} {
			if !strings.Contains(msg, want) {
				t.Errorf("%s: the refusal lacks %q:\n%s", tc.want, want, err)
			}
		}
	}
	d.unchanged(t, body)
	body2 := d.writeCli(t, strings.Replace(keyEntries, "https://127.0.0.1:1/api/v1\n", "http://127.0.0.1:1/api/v1\n     config-file: /nonexistent/tdns-other.yaml\n     command: "+testDaemonCommand+"\n", 1))
	if _, err := d.update(t, func(o *UpdateOptions) { o.Repin, o.Entry = true, "other" }); err == nil || !strings.Contains(err.Error(), "no https address") {
		t.Errorf("--repin, http: %v", err)
	}
	// Its retry with --cert is a dry run when this was one.
	if _, err := d.update(t, func(o *UpdateOptions) { o.Repin, o.Entry, o.DryRun = true, "other", true }); err == nil || !strings.Contains(unwrapCommands(err.Error()), "--cert --dry-run") {
		t.Errorf("--repin --dry-run, http: %v", err)
	}
	d.unchanged(t, body2)
	d.writeCli(t, keyEntries)
	if d.commands() != "" {
		t.Errorf("the daemon was asked %q", d.commands())
	}

	res, err := d.update(t, func(o *UpdateOptions) { o.Cert, o.DryRun = true, true })
	if err != nil || res.Wrote || len(res.Steps) != 3 || len(res.Entry.Pins) != 1 {
		t.Fatalf("dry run: %+v, %v", res, err)
	}
	if _, err := os.Stat(d.certPath); err == nil || d.commands() != "list" {
		t.Errorf("dry run: asked %q, client pair made: %v", d.commands(), err == nil)
	}
	d.unchanged(t, body)
	var sb strings.Builder
	printUpdateResult(&sb, res, UpdateOptions{Cert: true, DryRun: true})
	if out := sb.String(); !strings.HasPrefix(out, `Would change "auth" in `) || !strings.Contains(out, "First it would:\n - make your client certificate") {
		t.Errorf("dry run printed:\n%s", out)
	}
}

// The listing in a refusal: one aligned line per entry when every line fits
// in 72 columns, the command for each; an old name gets --rename.
func TestUpdateUsageListsTheEntries(t *testing.T) {
	asToolRun(t)
	err := updateUsage(tdns.DefaultCliCfgFile, []ApiDetails{
		{Name: "auth", BaseURL: "https://127.0.0.1:8989/api/v1", Pins: []string{pinOf("a")}, ConfigFile: "/etc/tdns/tdns-auth.yaml", Command: testDaemonCommand},
		{Name: "auth2", Role: "auth", BaseURL: "https://127.0.0.1:8990/api/v1", ConfigFile: "/etc/tdns/tdns-auth2.yaml", Command: testDaemonCommand},
		{Name: "tdns-imr", ConfigFile: "/etc/tdns/tdns-imr.yaml", Command: testDaemonCommand},
	}, "config update needs an entry and --cert, --repin or\n--rename.")
	want := `config update needs an entry and --cert, --repin or
--rename.
Your entries in ` + tdns.DefaultCliCfgFile + `:
   auth      pinned    ` + ToolName + ` config update auth --repin
   auth2     no pins   ` + ToolName + ` config update auth2 --cert
   tdns-imr  old name  ` + ToolName + ` config update tdns-imr --rename imr`
	if err == nil || err.Error() != want {
		t.Errorf("refusal:\n%v\nwant\n%s", err, want)
	}
	for _, l := range strings.Split(err.Error(), "\n") {
		if len("Error: "+l) > 72 && !strings.HasPrefix(l, "   ") {
			t.Errorf("line over 72: %q", l)
		}
		if strings.HasPrefix(l, "   ") && len(l) > 72 {
			t.Errorf("entry line over 72: %q", l)
		}
	}
}

// A run with --config (#1205): the stale-pin fix names the file this run
// read, which is not the tool's default, and that command, run as printed,
// re-pins the entry there and leaves the file's other sections alone.
func TestPinRefusalWorksForATdnsCliConfig(t *testing.T) {
	d := newAddDaemon(t, true)
	// As tdns-cli has it: its own sections, a key entry, a stale pin.
	cfg := filepath.Join(filepath.Dir(d.cli), "tdns-cli.yaml")
	// The client pair the CLI config names, enrolled with the daemon.
	pin, _, err := ensureClientCert(d.certPath, strings.TrimSuffix(d.certPath, ".crt")+".key", "tester", defaultClientCertAlg)
	if err != nil {
		t.Fatal(err)
	}
	d.mu.Lock()
	d.clients["tester"] = pin
	d.mu.Unlock()
	writeFile(t, cfg, strings.NewReplacer("@U@", d.url, "@D@", d.cfg, "@C@", d.certPath, "@K@", strings.TrimSuffix(d.certPath, ".crt")+".key").Replace(`algorithms:
   costsfile: /etc/tdns/algorithm-costs.yaml
client:
   cert: @C@
   key: @K@
apiservers:
   - name:              auth
     baseurl:           @U@
     pins:              [ "b2xk" ]
     config-file:       @D@
     command:           `+testDaemonCommand+`
`))
	savedCfg, savedDef := apiConfig, DefaultCliConfigFile
	t.Cleanup(func() { apiConfig, DefaultCliConfigFile = savedCfg, savedDef })
	DefaultCliConfigFile = tdns.DefaultCliCfgFile // as tdns-cli runs

	e := mustEntries(t, cfg)[0]
	apiConfig = nil // the file not known: the default, so no --config
	if fix, err := updateFix(runCliConfig(), e, "--repin"); err != nil || fix != ToolName+" config update auth --repin" {
		t.Errorf("no file known: fix = %q, %v", fix, err)
	}
	apiConfig = &CliConf{File: cfg} // as tdns-cli's root sets it
	fix, err := updateFix(runCliConfig(), e, "--repin")
	if want := ToolName + " --config " + cfg + " config update auth --repin"; err != nil || fix != want {
		t.Fatalf("fix = %q, want %q", fix, want)
	}

	// Run as printed: the root flag --config, then config update.
	words := strings.Fields(fix) // cfg is one shell word (a temp dir)
	root := &cobra.Command{Use: words[0]}
	root.PersistentFlags().String("config", "", "")
	config := &cobra.Command{Use: "config"}
	config.AddCommand(newConfigUpdateCmd())
	root.AddCommand(config)
	root.SetArgs(words[1:])
	if err := root.Execute(); err != nil {
		t.Fatal(err)
	}
	if got := mustEntries(t, cfg); len(got) != 1 || !reflect.DeepEqual(got[0].Pins, []string{d.srvPin}) {
		t.Errorf("after the fix: %+v, want the daemon's pin", got)
	}
	if raw, _ := os.ReadFile(cfg); !strings.HasPrefix(string(raw), "algorithms:\n   costsfile: /etc/tdns/algorithm-costs.yaml\nclient:\n") {
		t.Errorf("tdns-cli's own section changed:\n%s", raw)
	}
}

// --cert with no --client-name enrols as operator. An "operator" with
// another pin in the access file is refused before the daemon is asked to
// add anything, naming the access file and both ways out: the same run
// again (once that entry is deleted), and the run with a free
// --client-name (operator-2 is taken, so operator-3). Nothing is written.
// A --client-name given is kept in both commands; a dry run says it would
// stop.
func TestUpdateCertNameTaken(t *testing.T) {
	d := newAddDaemon(t, true)
	body := d.writeCli(t, keyEntries)
	d.mu.Lock()
	d.clients["operator"], d.clients["operator-2"] = "old", "other"
	d.mu.Unlock()
	cli := cliFor(d.cli)
	noName := func(o *UpdateOptions) { o.Cert, o.ClientName = true, "" }
	if _, err := d.update(t, noName); err == nil || !strings.Contains(strings.Join(strings.Fields(err.Error()), " "),
		`tried to add a client entry for user "operator", but that name is already configured with another pin. The CLI config was not written.`) {
		t.Errorf("first run (a pair made): %v", err)
	}
	d.unchanged(t, body)

	// The pair is there now: the whole refusal.
	d.mu.Lock()
	d.posts = nil
	d.mu.Unlock()
	_, err := d.update(t, noName)
	want := `tried to add a client entry for user "operator", but that name is
already configured with another pin. Nothing was written.
Either delete the entry for "operator" in
   /etc/tdns/tdns-auth-access.yaml
and run this again:
   ` + cli + ` config update auth --cert
or add a client entry with a different name:
   ` + cli + ` config update auth --cert --client-name operator-3`
	if err == nil || unwrapCommands(err.Error()) != want {
		t.Errorf("refusal:\n%v\nwant:\n%s", err, want)
	}
	for i, l := range strings.Split(err.Error(), "\n") {
		if max := 72 - 7*b2i(i == 0); len(l) > max { // the first line follows "Error: "
			t.Errorf("line %d is %d columns: %q", i+1, len(l), l)
		}
	}
	if d.commands() != "list" {
		t.Errorf("the daemon was asked %q; want only list", d.commands())
	}
	d.unchanged(t, body)

	given := func(o *UpdateOptions) { o.Cert, o.ClientName = true, "operator-2" }
	if _, err := d.update(t, given); err == nil || !strings.Contains(unwrapCommands(err.Error()), "run this again:\n   "+cli+" config update auth --cert --client-name operator-2\nor") ||
		!strings.Contains(unwrapCommands(err.Error()), "name:\n   "+cli+" config update auth --cert --client-name operator-2-2") {
		t.Errorf("--client-name operator-2: %v", err)
	}
	if res, err := d.update(t, func(o *UpdateOptions) { noName(o); o.DryRun = true }); err != nil || !slices.Contains(res.Steps, "stop: operator is in the access file with another pin") {
		t.Errorf("dry run: %+v, %v", res, err)
	}
	d.unchanged(t, body)

	// Not taken: enrolled as operator.
	d.mu.Lock()
	delete(d.clients, "operator")
	d.posts = nil
	d.mu.Unlock()
	if _, err := d.update(t, noName); err != nil {
		t.Fatal(err)
	}
	if clients, posts := d.state(); clients["operator"] == "" || posts[1].Name != "operator" {
		t.Errorf("enrolled %v; posts %+v", clients, posts)
	}
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

// An entry that is incomplete for what config update does not give it (a
// local entry's command:) is refused before the daemon is asked or the
// CLI config written, with the fix every command gives it: a broken entry
// is never written (cubic on #1363). --cert, --repin and --rename alike.
func TestUpdateRefusesAnIncompleteEntry(t *testing.T) {
	d := newAddDaemon(t, true)
	want := d.writeCli(t, `apiservers:
   - name:        auth
     baseurl:     @U@
     pins:        [ "@P@" ]
     config-file: @D@
`)
	for _, tc := range []struct {
		name string
		mod  func(*UpdateOptions)
	}{
		{"--cert", withCert},
		{"--repin", withRepin},
		{"--rename", func(o *UpdateOptions) { o.Rename = "auth2" }},
	} {
		res, err := d.update(t, tc.mod)
		if err == nil || !strings.Contains(flat(err.Error()), `entry "auth" is incomplete: it has no command:`) ||
			!strings.Contains(err.Error(), "\n   command: "+yamlScalar(testEntryCommand())+"\n") || !strings.Contains(err.Error(), "Nothing was written.") {
			t.Errorf("%s: %+v, %v; want the incomplete entry refused, with its fix", tc.name, res, err)
		}
		if c := d.commands(); c != "" {
			t.Errorf("%s: the daemon was asked %q", tc.name, c)
		}
		d.unchanged(t, want)
	}
}

// CodeRabbit on #1363: --rename alone of a local entry with no
// config-file: is refused too: renamed, it would still be incomplete,
// and a broken entry is never written.
func TestUpdateRenameRefusesNoConfigFile(t *testing.T) {
	d := newAddDaemon(t, true)
	want := d.writeCli(t, `apiservers:
   - name:        auth
     baseurl:     @U@
     pins:        [ "@P@" ]
     command:     `+testDaemonCommand+`
`)
	for _, dc := range []string{"", d.cfg} {
		res, err := d.update(t, func(o *UpdateOptions) { o.Rename, o.DaemonConfig = "auth2", dc })
		if err == nil || !strings.Contains(flat(err.Error()), "it has no config-file:") || !strings.Contains(strings.ToLower(flat(err.Error())), "nothing was written") {
			t.Errorf("--daemon-config %q: %+v, %v; want the entry with no config-file: refused", dc, res, err)
		}
		d.unchanged(t, want)
	}
}
