/*
 * Copyright (c) Johan Stenstam, johani@johani.org
 */

package cli

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	tdns "github.com/johanix/tdns/v2"
)

// tdns-cli drives tdns-scanner, the scanner daemon built in tdns-apps, as
// it drives its own daemons: the role scanner, its daemon record
// (/etc/tdns/tdns-scanner.yaml, service.name TDNS-SCANNER) and the old
// entry name tdns-scanner. "tdns-cli config add /etc/tdns/tdns-scanner.yaml"
// works as it does for auth, agent and imr (Johan, 2026-12-07). The
// scanner's code and its command tree stay in tdns.
//
// The commands that exit run in a child process (TestLifecycleChild), with
// every daemon record pointing into a temporary directory and fake daemons
// on local sockets there: nothing can reach a daemon of this host.

// config add takes a scanner's daemon config, found by its service.name,
// by its file name, or by --role scanner, and makes it the scanner entry:
// a running daemon's with the pins it serves, a stopped one's with the
// pin of its certificate file.
func TestConfigAddMakesTheScannerEntry(t *testing.T) {
	for _, tc := range []struct {
		name, service, file, role string
		running                   bool
	}{
		{"by service.name, running", "TDNS-SCANNER", "west.yaml", "", true},
		{"by the file name, stopped", "", "tdns-scanner.yaml", "", false},
		{"by --role scanner, stopped", "", "probe.yaml", "scanner", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := newAddDaemon(t, false)
			// A scanner's config in place of the fixture's tdns-auth.yaml,
			// with the same TCP address and socket, before the daemon
			// serves its socket.
			d.cfg = filepath.Join(filepath.Dir(d.cfg), tc.file)
			writeFile(t, d.cfg, daemonYAML(tc.service, hostPort(d.url), "   socket: "+d.sock+"\n"))
			withApiCert(t, d.cfg)
			if tc.running {
				d.start(t)
			}
			res, err := d.add(t, func(o *AddOptions) { o.Role = tc.role })
			if err != nil {
				t.Fatal(err)
			}
			want := ApiDetails{Name: "scanner", Role: "scanner", BaseURL: d.url, ConfigFile: d.cfg,
				Pins: []string{apiCertPinOf(t, d.cfg)}, Command: testEntryCommand()}
			if tc.running {
				want.Pins = []string{d.srvPin}
			}
			if got := mustEntries(t, d.cli); len(got) != 1 || !reflect.DeepEqual(got[0], want) || !res.Canonical {
				t.Errorf("entries = %+v, canonical %v\nwant      [%+v]", got, res.Canonical, want)
			}
			if tc.running && d.commands() != "list add" {
				t.Errorf("the daemon was asked %q, want list add", d.commands())
			}
			for _, n := range res.Notes {
				if strings.Contains(n, "suggests") {
					t.Errorf("a note: %s", n)
				}
			}
			var sb strings.Builder
			printAddResult(&sb, res, false, d.cli)
			out := sb.String()
			// The words, whatever the line breaks: a long command is
			// broken between its flags.
			words := strings.Join(strings.Fields(strings.ReplaceAll(out, "\\\n", " ")), " ")
			if !strings.HasPrefix(out, "Added the new entry \"scanner\" to "+d.cli+".") {
				t.Errorf("printed:\n%s", out)
			}
			if tc.running && !strings.Contains(words, "Verify with: "+cliFor(d.cli)+" scanner ping") {
				t.Errorf("printed:\n%s\nwant the scanner ping to verify with", out)
			}
			if !tc.running && !strings.Contains(words, cliFor(d.cli)+" config update scanner --cert") {
				t.Errorf("printed:\n%s\nwant the config update for once it is up", out)
			}
			t.Logf("config add %s (%s):\n%s", d.cfg, tc.name, out)
		})
	}
}

// The scanner has no instance trees, so a second scanner's config is
// refused while the scanner entry is there, in lines that fit after
// "Error: ", and nothing is written.
func TestConfigAddRefusesASecondScanner(t *testing.T) {
	d := newAddDaemon(t, false)
	d.cfg = filepath.Join(filepath.Dir(d.cfg), "tdns-scanner2.yaml")
	writeFile(t, d.cfg, daemonYAML("TDNS-SCANNER", hostPort(d.url), "   socket: "+d.sock+"\n"))
	writeFile(t, d.cli, "apiservers:\n   - name: scanner\n     role: scanner\n     config-file: /etc/tdns/tdns-scanner.yaml\n")
	before, _ := os.ReadFile(d.cli)
	_, err := d.add(t, nil)
	want := "a scanner entry already exists, and " + ToolName + " has no command tree for a second scanner instance yet"
	if err == nil || !strings.Contains(strings.Join(strings.Fields(err.Error()), " "), want) {
		t.Fatalf("config add of a second scanner: %v, want %q", err, want)
	}
	for _, l := range strings.Split("Error: "+err.Error(), "\n") {
		if len(l) > 72 {
			t.Errorf("a line of %d columns: %q", len(l), l)
		}
	}
	d.unchanged(t, string(before))
	t.Logf("config add of a second scanner:\nError: %v", err)
}

// With no scanner entry yet, a --name other than scanner is refused for
// what it is: the scanner's one entry is named scanner, and takes no
// other name. No entry exists to say one does. Nothing is written, and
// --name scanner adds it.
func TestConfigAddRefusesANamedScanner(t *testing.T) {
	d := newAddDaemon(t, false)
	d.cfg = filepath.Join(filepath.Dir(d.cfg), "tdns-scanner.yaml")
	writeFile(t, d.cfg, daemonYAML("TDNS-SCANNER", hostPort(d.url), "   socket: "+d.sock+"\n"))
	withApiCert(t, d.cfg)
	before, _ := os.ReadFile(d.cli)
	_, err := d.add(t, func(o *AddOptions) { o.Name = "west" })
	words := ""
	if err != nil {
		words = strings.Join(strings.Fields(err.Error()), " ")
	}
	want := "--name west: the scanner's one entry is named scanner and takes no other name"
	if err == nil || !strings.Contains(words, want) || !strings.Contains(words, "Drop --name, or use --name scanner.") ||
		strings.Contains(words, "already exists") {
		t.Fatalf("config add --name west of the first scanner: %v, want %q", err, want)
	}
	for _, l := range strings.Split("Error: "+err.Error(), "\n") {
		if len(l) > 72 {
			t.Errorf("a line of %d columns: %q", len(l), l)
		}
	}
	d.unchanged(t, string(before))
	t.Logf("config add --name west of the first scanner:\nError: %v", err)

	if _, err := d.add(t, func(o *AddOptions) { o.Name = "scanner" }); err != nil {
		t.Fatalf("config add --name scanner: %v", err)
	}
	if got := mustEntries(t, d.cli); len(got) != 1 || got[0].Name != "scanner" || got[0].Role != "scanner" {
		t.Errorf("entries = %+v, want the one scanner entry", got)
	}

	// With the scanner's entry under its old name, tdns-scanner, --name
	// west gets what --name scanner and no --name get: rename it first.
	// --name scanner would not do either.
	writeFile(t, d.cli, "apiservers:\n   - name: tdns-scanner\n     config-file: "+tdns.DefaultScannerCfgFile+"\n")
	before, _ = os.ReadFile(d.cli)
	rename := cliFor(d.cli) + " config update tdns-scanner --rename scanner"
	for _, name := range []string{"west", "scanner", ""} {
		_, err := d.add(t, func(o *AddOptions) { o.Name = name })
		words := ""
		if err != nil {
			words = strings.Join(strings.Fields(strings.ReplaceAll(err.Error(), "\\\n", " ")), " ")
		}
		if err == nil || !strings.Contains(words, `the old name "tdns-scanner": rename it first`) ||
			!strings.Contains(words, rename) || strings.Contains(words, "Drop --name") {
			t.Errorf("config add --name %q under the old name: %v, want the rename first: %s", name, err, rename)
		}
		d.unchanged(t, string(before))
	}
}

// With no CLI config, a scanner command's advice is config add with the
// placeholder for the daemon config, not the scanner's default config
// (Johan, 2026-12-17: no guessing of paths); with no scanner entry, so is
// GetApiClient's refusal.
func TestScannerAdviceNamesNoPath(t *testing.T) {
	saved, savedEntries := apiConfig, allEntries
	t.Cleanup(func() { apiConfig, allEntries = saved, savedEntries })
	apiConfig, allEntries = nil, nil
	var r clientRefusal
	if !errors.As(missingEntry("scanner", "scanner"), &r) ||
		r.fix != ToolName+" config add "+daemonConfigPlaceholder ||
		r.why != "the CLI config "+DefaultCliConfigFile+" has no entry\nnamed \"scanner\"" {
		t.Errorf("missingEntry(scanner) = %#v", r)
	}

	root := &cobra.Command{Use: ToolName}
	scanner := TagRole(&cobra.Command{Use: "scanner"}, "scanner")
	ping := &cobra.Command{Use: "ping", Run: func(*cobra.Command, []string) {}}
	scanner.AddCommand(ping)
	root.AddCommand(scanner)
	want := "no CLI config " + DefaultCliConfigFile + ". Create it with:\n   " +
		ToolName + " config add " + daemonConfigPlaceholder
	if got := MissingCliConfig(ping, DefaultCliConfigFile); got != want {
		t.Errorf("MissingCliConfig(scanner ping) =\n%s\nwant\n%s", got, want)
	}
}

// scannerLifecycleDir is lifecycleDir with a scanner's daemon config,
// tdns-scanner.yaml (the scanner record's default after
// TestLifecycleChild), its socket in dir too.
func scannerLifecycleDir(t *testing.T) (dir, authSock, scannerSock string) {
	t.Helper()
	dir, authSock, _ = lifecycleDir(t)
	scannerSock = filepath.Join(dir, "s.sock")
	writeFile(t, filepath.Join(dir, "tdns-scanner.yaml"),
		daemonYAML("TDNS-SCANNER", "127.0.0.1:8082", "   socket: "+scannerSock+"\n"))
	return dir, authSock, scannerSock
}

// scannerCommands are the commands of tdns-cli's scanner tree that talk to
// the scanner daemon, each with the arguments it needs to get that far,
// then the client commands (clientCommands), which the child adds.
func scannerCommands() [][]string {
	cmds := [][]string{
		{"ping"},
		{"daemon", "start"}, {"daemon", "stop"}, {"daemon", "restart"},
		{"daemon", "status"}, {"daemon", "reload"},
		{"scan", "cds", "example.com."}, {"status"}, {"results", "j1"}, {"delete", "j1"},
	}
	for _, c := range clientCommands {
		cmds = append(cmds, append([]string{"client"}, c...))
	}
	return cmds
}

// scannerNoEntryRefusal is the whole refusal for the scanner with no entry,
// as the child prints it: the config add names the placeholder, not the
// scanner record's default config (TestScannerAdviceNamesNoPath).
func scannerNoEntryRefusal(string) string {
	return "Error: not connecting to scanner: the CLI config " + DefaultCliConfigFile + "\n" +
		"has no entry named \"scanner\".\nFix:\n   " + ToolName + " config add " +
		daemonConfigPlaceholder + "\n"
}

// No scanner entry: every command of the scanner tree that talks to the
// scanner daemon, daemon start, stop and restart and the client commands
// among them, refuses with GetApiClient's missing entry, exit 1: the config
// add of the scanner's config. Neither the scanner daemon, which says it
// runs that config, nor the auth daemon gets a request, also when there is
// an auth entry, and nothing is started. Before, every one of them was
// "unknown role: scanner".
func TestScannerCommandsWithNoEntryRefuse(t *testing.T) {
	dir, authSock, scannerSock := scannerLifecycleDir(t)
	d, ds := newLifecycleDaemon(t, authSock), newLifecycleDaemon(t, scannerSock)
	ds.runAs("tdns-scanner", filepath.Join(dir, "tdns-scanner.yaml"))
	want := scannerNoEntryRefusal(dir)
	for _, setup := range []string{"none", "auth"} {
		for _, args := range scannerCommands() {
			what := "scanner " + strings.Join(args, " ") + " (" + setup + ")"
			r := runLifecycle(t, dir, setup, append([]string{"scanner"}, args...)...)
			refused(t, what, r)
			if r.stderr != want {
				t.Errorf("%s, no scanner entry:\n%s\nwant:\n%s", what, r.stderr, want)
			}
			if seen := append(d.take(), ds.take()...); len(seen) > 0 {
				t.Errorf("%s with no scanner entry asked a daemon: %q", what, seen)
			}
			if setup == "none" && args[0] == "daemon" && args[1] == "stop" {
				t.Logf("%s (exit %d):\n%s", what, r.code, r.stderr)
			}
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "started")); err == nil {
		t.Error("a daemon was started")
	}
}

// An entry under the scanner entry's old name, tdns-scanner, is no entry:
// the scanner commands, config check and the wiring say to rename it, and
// config update takes the rename. Its daemon gets no request.
func TestScannerOldNamedEntrySaysRename(t *testing.T) {
	dir, _, scannerSock := scannerLifecycleDir(t)
	ds := newLifecycleDaemon(t, scannerSock)
	ds.runAs("tdns-scanner", filepath.Join(dir, "tdns-scanner.yaml"))
	fix := ToolName + " config update tdns-scanner --rename scanner"
	for _, args := range [][]string{{"daemon", "stop"}, {"ping"}, {"client", "list"}} {
		what := "scanner " + strings.Join(args, " ")
		r := runLifecycle(t, dir, "scanner-old-name", append([]string{"scanner"}, args...)...)
		refused(t, what, r, `names it "tdns-scanner"`, "Fix:", fix)
		if seen := ds.take(); len(seen) > 0 {
			t.Errorf("%s with an old-named entry asked the daemon: %q", what, seen)
		}
		if args[0] == "ping" {
			t.Logf("%s, entry tdns-scanner (exit %d):\n%s", what, r.code, r.stderr)
		}
	}

	old := ApiDetails{Name: "tdns-scanner", ConfigFile: tdns.DefaultScannerCfgFile, Command: testDaemonCommand}
	root := &cobra.Command{Use: ToolName}
	root.AddCommand(TagRole(&cobra.Command{Use: "scanner"}, "scanner"))
	var sb strings.Builder
	if n := CheckCliConfig(&sb, root, DefaultCliConfigFile, []ApiDetails{old}, nil); n != 1 ||
		!strings.Contains(sb.String(), "\ntdns-scanner: the old name of the scanner entry;") ||
		!strings.Contains(sb.String(), "\n   "+fix) {
		t.Errorf("config check: %d problems:\n%s", n, sb.String())
	}

	withCleanRoleRegistry(t)
	w := WireInstanceTrees(&cobra.Command{Use: ToolName}, []ApiDetails{old})
	want := `apiservers entry "tdns-scanner" is the old name of the scanner entry, and is ignored. Rename it: ` + fix
	if len(w) != 1 || strings.Join(strings.Fields(w[0]), " ") != want {
		t.Fatalf("wiring warnings %q, want (words) %q", w, want)
	}
	// Printed after the tool's name and ": ", at most 72 columns but for
	// the command, which is printed whole.
	for _, l := range strings.Split(ToolName+": "+w[0], "\n") {
		if len(l) > 72 && !strings.HasPrefix(l, "   "+ToolName+" ") {
			t.Errorf("a line of %d columns: %q", len(l), l)
		}
	}
	t.Logf("the wiring's warning:\n%s: %s", ToolName, w[0])
	if err := checkRename(UpdateOptions{Rename: "scanner"}, []ApiDetails{old}, old); err != nil {
		t.Errorf("--rename scanner: %v", err)
	}
}

// With the scanner entry, scanner ping reaches the scanner daemon over its
// local admin socket, through the entry's config-file:, and the request
// names that config. The auth daemon gets nothing.
func TestScannerPingReachesItsDaemon(t *testing.T) {
	dir, authSock, scannerSock := scannerLifecycleDir(t)
	cfg := filepath.Join(dir, "tdns-scanner.yaml")
	d, ds := newLifecycleDaemon(t, authSock), newLifecycleDaemon(t, scannerSock)
	ds.runAs("tdns-scanner", cfg)
	r := runLifecycle(t, dir, "scanner", "scanner", "ping")
	if r.code != 0 || !strings.HasPrefix(r.stdout, "pong ("+scannerSock+") from tdns-scanner @ testhost: pings: 1, pongs: 1,") {
		t.Errorf("scanner ping: exit %d, stdout %q, stderr %q", r.code, r.stdout, r.stderr)
	}
	seen := ds.take()
	if len(seen) == 0 || !strings.HasPrefix(seen[len(seen)-1], "/api/v1/ping ") || !strings.HasSuffix(seen[len(seen)-1], " "+cfg) {
		t.Errorf("the scanner daemon got %q, want the ping naming %s", seen, cfg)
	}
	if s := d.take(); len(s) > 0 {
		t.Errorf("the auth daemon got %q", s)
	}
	t.Logf("scanner ping, with the scanner entry:\n%s", r.stdout)
}

// config list shows the scanner entry as the scanner's, reached as
// "scanner"; with no config-file: it is incomplete, and no default config
// stands in (Johan, 2026-12-16). config check takes one that names it.
func TestScannerEntryInConfigListAndCheck(t *testing.T) {
	root := &cobra.Command{Use: ToolName}
	for _, r := range []string{"auth", "scanner"} {
		root.AddCommand(TagRole(&cobra.Command{Use: r}, r))
	}
	vs := entryVerdicts(root, DefaultCliConfigFile, []ApiDetails{{Name: "scanner"}})
	if len(vs) != 1 || vs[0].Command != "scanner" || vs[0].Kind != "scanner" || vs[0].API != "local socket" ||
		vs[0].DaemonConfig != "" || !vs[0].failed() || vs[0].Why != errIncomplete.Error() {
		t.Errorf("config list verdicts %+v", vs)
	}
	var sb strings.Builder
	printEntryList(&sb, DefaultCliConfigFile, vs, true)
	t.Logf("config list:\n%s", sb.String())

	sb.Reset()
	entry := ApiDetails{Name: "scanner", Role: "scanner", ConfigFile: tdns.DefaultScannerCfgFile, Command: testDaemonCommand}
	if n := CheckCliConfig(&sb, root, DefaultCliConfigFile, []ApiDetails{entry}, nil); n != 0 ||
		sb.String() != "CLI config "+DefaultCliConfigFile+": ok, 1 entry.\n" {
		t.Errorf("config check: %d problems:\n%s", n, sb.String())
	}
}

// The scanner has no instance trees: config update --rename of its entry
// to any name but scanner is refused, nothing written. The renamed entry
// (role: scanner, another name) would be no command's, and the scanner
// commands would find no entry. Renaming its old name to scanner is
// taken, and an auth entry may still become an instance.
func TestScannerEntryKeepsItsName(t *testing.T) {
	withCleanRoleRegistry(t)
	cfg := filepath.Join(t.TempDir(), "tdns-cli.yaml")
	body := "apiservers:\n   - name: scanner\n     role: scanner\n     config-file: " + tdns.DefaultScannerCfgFile + "\n     command: " + testDaemonCommand + "\n"
	writeFile(t, cfg, body)
	_, err := UpdateEntry(UpdateOptions{CliConfig: cfg, Entry: "scanner", Rename: "west"})
	want := `--rename "west": ` + ToolName + ` has no command tree for a scanner entry of another name (it has one for: ` + knownRoleList() + `), so no command would reach it. The scanner entry keeps its name, scanner; nothing was written`
	if err == nil || strings.Join(strings.Fields(err.Error()), " ") != want {
		t.Errorf("--rename west: %v\nwant (words): %s", err, want)
	} else {
		checkWidth(t, "Error: "+err.Error())
		t.Logf("config update scanner --rename west:\nError: %s", err)
	}
	if raw, _ := os.ReadFile(cfg); string(raw) != body {
		t.Errorf("the CLI config was written:\n%s", raw)
	}
	for _, tc := range []struct {
		e    ApiDetails
		name string
	}{
		{ApiDetails{Name: "tdns-scanner", ConfigFile: tdns.DefaultScannerCfgFile}, "scanner"},
		{ApiDetails{Name: "tdns-scanner", Role: "scanner"}, "scanner"},
		{ApiDetails{Name: "auth", Role: "auth"}, "west"},
	} {
		if err := checkRename(UpdateOptions{Rename: tc.name}, []ApiDetails{tc.e}, tc.e); err != nil {
			t.Errorf("%s --rename %s: %v", tc.e.Name, tc.name, err)
		}
	}
}
