package cli

import (
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	tdns "github.com/johanix/tdns/v2"
)

// cfgFileForRole is defaultCfgFileForRole, failing the test on an error.
func cfgFileForRole(t *testing.T, role string) string {
	t.Helper()
	p, err := defaultCfgFileForRole(role)
	if err != nil {
		t.Fatalf("defaultCfgFileForRole(%q): %v", role, err)
	}
	return p
}

// withCleanRoleDaemons restores the daemon records, ToolRoles and the old
// entry names after the test, as withCleanRoleRegistry does the roles.
func withCleanRoleDaemons(t *testing.T) {
	t.Helper()
	saved, savedOrder := maps.Clone(roleDaemons), slices.Clone(roleDaemonOrder)
	savedTool, savedOld := slices.Clone(ToolRoles), maps.Clone(oldEntryNames)
	savedReplaced, savedImr := maps.Clone(replacedWords), imrReplaced
	t.Cleanup(func() {
		roleDaemons, roleDaemonOrder = saved, savedOrder
		ToolRoles, oldEntryNames = savedTool, savedOld
		replacedWords, imrReplaced = savedReplaced, savedImr
	})
}

// mpRoles are a downstream CLI's roles, as tdns-mpcli's.
var mpRoles = []string{"signer", "combiner", "agent", "auditor"}

// asDownstreamTool sets the test up as a downstream CLI does from its
// init(): tdns-mpcli with its four roles, each with an entry named after
// it, a daemon record (tdns-mp<role>.yaml, word mp<role>), instance trees
// for signer and agent, and ToolRoles. Its agent replaces tdns's.
func asDownstreamTool(t *testing.T) {
	t.Helper()
	withCleanRoleRegistry(t)
	withCleanRoleDaemons(t)
	withToolName(t, "tdns-mpcli")
	savedCfg := DefaultCliConfigFile
	t.Cleanup(func() { DefaultCliConfigFile = savedCfg })
	DefaultCliConfigFile = "/etc/tdns/tdns-mpcli.yaml"
	for _, r := range mpRoles {
		RegisterRole(r, r)
		RegisterRoleDaemon(r, RoleDaemon{DefaultConfig: "/etc/tdns/tdns-mp" + r + ".yaml", Words: []string{"mp" + r}})
	}
	RegisterInstanceRole("signer", (&downstreamFactory{}).newTree)
	RegisterInstanceRole("agent", (&downstreamFactory{}).newTree)
	RegisterOldEntryName("tdns-mpsigner", "signer")
	ToolRoles = slices.Clone(mpRoles)
}

// tdns registers a daemon record for each of its roles, with today's
// default files, in the order its advice names them. The scanner, whose
// daemon is built in tdns-apps, comes last, so advice still names auth.
func TestTdnsRoleDaemons(t *testing.T) {
	if got := toolRoles(); !slices.Equal(got, []string{"auth", "agent", "imr", "scanner"}) {
		t.Errorf("toolRoles() = %v, want auth, agent, imr, scanner", got)
	}
	for role, want := range map[string]string{
		"auth": tdns.DefaultAuthCfgFile, "agent": tdns.DefaultAgentCfgFile, "imr": tdns.DefaultImrCfgFile,
		"scanner": tdns.DefaultScannerCfgFile,
	} {
		if got, err := defaultDaemonConfig(role); err != nil || got != want {
			t.Errorf("defaultDaemonConfig(%q) = %q, %v; want %q", role, got, err, want)
		}
		if !drives(role) {
			t.Errorf("tdns-cli does not drive %s", role)
		}
	}
}

// A role registered without a daemon record (watcher, which no tool
// has) is an error wherever its daemon is needed, naming the role and the
// tool: nothing falls back to another daemon's config, and no fix with a
// guessed file is printed.
func TestRoleWithoutRecordIsAHardError(t *testing.T) {
	asDownstreamTool(t)
	RegisterRole("watcher", "watcher")
	RegisterInstanceRole("watcher", (&downstreamFactory{}).newTree)
	ToolRoles = append(ToolRoles, "watcher")
	isRecordError := func(what string, err error) {
		t.Helper()
		if err == nil || !strings.Contains(err.Error(), `role "watcher"`) || !strings.Contains(err.Error(), "tdns-mpcli") {
			t.Errorf("%s: err = %v, want the record error naming watcher and tdns-mpcli", what, err)
		}
		if err != nil && strings.Contains(err.Error(), "tdns-auth") {
			t.Errorf("%s names tdns-auth: %v", what, err)
		}
	}

	_, err := defaultCfgFileForRole("watcher")
	isRecordError("defaultCfgFileForRole", err)
	// With no entry, the client commands' socket is GetApiClient's refusal
	// (no entry, no communication), which here is the record error; with
	// an entry that has no config-file:, the default config is needed.
	saved := apiConfig
	t.Cleanup(func() { apiConfig = saved })
	apiConfig = &CliConf{}
	_, err = daemonSocketClient("watcher", "")
	isRecordError("daemonSocketClient (no entry)", err)
	if err == nil || !strings.Contains(err.Error(), `no entry`) {
		t.Errorf("daemonSocketClient (no entry): %v, want the missing entry", err)
	}
	apiConfig = &CliConf{ApiServers: []ApiDetails{{Name: "watcher"}}}
	_, err = daemonSocketClient("watcher", "")
	isRecordError("daemonSocketClient (entry)", err)
	apiConfig = saved
	isRecordError("missingEntry", missingEntry("watcher", "watcher"))
	// An entry with the old name gets the record error too, not the
	// --rename: no repair of the CLI config mends a missing record.
	RegisterOldEntryName("tdns-watcher", "watcher")
	savedEntries := allEntries
	t.Cleanup(func() { allEntries = savedEntries })
	allEntries = []ApiDetails{{Name: "tdns-watcher", BaseURL: "https://127.0.0.1:8999/api/v1", Pins: []string{"b2xk"}}}
	err = missingEntry("watcher", "watcher")
	isRecordError("missingEntry (old name)", err)
	if err != nil && strings.Contains(err.Error(), "--rename") {
		t.Errorf("missingEntry (old name) offers the rename: %v", err)
	}
	allEntries = savedEntries
	_, err = AddDaemonConfig(AddOptions{Role: "watcher", DaemonConfig: "/nonexistent/tdns-watcher.yaml", CliConfig: t.TempDir() + "/cli.yaml"})
	isRecordError("config add --role watcher", err)
	_, _, err = detectDaemonRole("TDNS-MPSIGNER", true, false, "/etc/tdns/tdns-mpsigner.yaml")
	isRecordError("detection", err)

	root := &cobra.Command{Use: "tdns-mpcli"}
	watcher := TagRole(&cobra.Command{Use: "watcher"}, "watcher")
	ping := &cobra.Command{Use: "ping", Run: func(*cobra.Command, []string) {}}
	watcher.AddCommand(ping)
	root.AddCommand(watcher)
	if msg := MissingCliConfig(ping, DefaultCliConfigFile); !strings.Contains(msg, `role "watcher"`) || strings.Contains(msg, "config add") {
		t.Errorf("MissingCliConfig(watcher ping) = %q, want the record error and no config add", msg)
	}
	vs := entryVerdicts(root, DefaultCliConfigFile, []ApiDetails{{Name: "watcher"}})
	if !vs[0].failed() || !strings.Contains(vs[0].Why, `role "watcher"`) || strings.Contains(vs[0].DaemonConfig, "tdns-auth") {
		t.Errorf("config list verdict = %+v, want the record error", vs[0])
	}
	_, err = likelyDaemonConfig(ApiDetails{Name: "watcher"})
	isRecordError("likelyDaemonConfig(watcher)", err)
	_, err = likelyDaemonConfig(ApiDetails{Name: "watcher2", Role: "watcher"})
	isRecordError("likelyDaemonConfig(watcher2)", err)

	// The fixes printed for an entry with no config-file: give way to the
	// record error.
	pinned := ApiDetails{Name: "watcher", BaseURL: "https://127.0.0.1:8999/api/v1", Pins: []string{"b2xk"}}
	r := pinRefusal(ApiDetails{Name: "watcher"}, "its entry has no pin")
	isRecordError("pinRefusal", r)
	if r.fix != "" || strings.Contains(r.Error(), "config update") {
		t.Errorf("pinRefusal = %+v, want no fix", r)
	}
	_, _, err = buildApiClient(pinned, CliClientConf{}, "", "")
	isRecordError("buildApiClient (pinned)", err)
	_, _, err = buildApiClient(ApiDetails{Name: "watcher", BaseURL: "http://127.0.0.1:8999/api/v1"}, CliClientConf{}, "", "")
	isRecordError("buildApiClient (http)", err)
	_, _, err = entryFix(DefaultCliConfigFile, pinned)
	isRecordError("entryFix", err)
	err = updateUsage(DefaultCliConfigFile, []ApiDetails{pinned}, "lead")
	isRecordError("updateUsage", err)
	if err != nil && strings.Contains(err.Error(), "config update") {
		t.Errorf("updateUsage prints a fix: %v", err)
	}
	var sb strings.Builder
	if n := CheckCliConfig(&sb, root, DefaultCliConfigFile, []ApiDetails{pinned}, nil); n != 1 ||
		!strings.Contains(sb.String(), `watcher: tdns-mpcli has no daemon record for role "watcher"`) {
		t.Errorf("config check: %d problems:\n%s", n, sb.String())
	}

	// With the record the role works.
	RegisterRoleDaemon("watcher", RoleDaemon{DefaultConfig: "/etc/tdns/tdns-watcher.yaml"})
	if got := cfgFileForRole(t, "watcher"); got != "/etc/tdns/tdns-watcher.yaml" {
		t.Errorf("watcher's config = %q", got)
	}
}

// A downstream record for an existing role replaces tdns's: the agent of
// tdns-mpcli is tdns-mpagent, found by its own words and default file, and
// a tdns-agent is not filed under it. Roles the tool does not drive (tdns's
// auth and imr) are refused by name; the mp daemons it drives are not
// refused by the static tdns-mp list.
func TestDownstreamRecordReplacesAgent(t *testing.T) {
	asDownstreamTool(t)
	if got := cfgFileForRole(t, "agent"); got != "/etc/tdns/tdns-mpagent.yaml" {
		t.Errorf("agent's config = %q, want tdns-mpagent.yaml", got)
	}
	if i := slices.Index(roleDaemonOrder, "agent"); i != 1 {
		t.Errorf("the replaced agent moved to %d in %v", i, roleDaemonOrder)
	}
	for _, tc := range []struct {
		name, service string
		hasService    bool
		hasImr        bool
		path          string
		want, errIn   string
	}{
		{name: "mpagent by service.name", service: "TDNS-MPAGENT", hasService: true, path: "/etc/tdns/tdns-mpagent.yaml", want: "agent"},
		{name: "mpsigner by file name", path: "/etc/tdns/tdns-mpsigner2.yaml", want: "signer"},
		{name: "tdns-agent refused by name", service: "TDNS-AGENT", hasService: true, path: "/etc/tdns/x.yaml", errIn: "names tdns-agent, which tdns-mpcli does not drive\n(its agent is tdns-mpagent)"},
		{name: "tdns-agent file refused by name", path: "/etc/tdns/tdns-agent2.yaml", errIn: "names tdns-agent, which tdns-mpcli does not drive"},
		{name: "tdns-auth refused by name", service: "TDNS-AUTH", hasService: true, path: "/etc/tdns/tdns-auth.yaml", errIn: "names the auth daemon, which tdns-mpcli does not drive\n(it drives signer, combiner, agent, auditor)"},
		{name: "tdns-auth file refused by name", path: "/etc/tdns/tdns-auth2.yaml", errIn: "names the auth daemon, which tdns-mpcli does not drive"},
		{name: "tdns-scanner refused by name", service: "TDNS-SCANNER", hasService: true, path: "/etc/tdns/tdns-scanner.yaml", errIn: "names the scanner daemon, which tdns-mpcli does not drive"},
		{name: "tdns-imr refused", hasImr: true, path: "/etc/tdns/x.yaml", errIn: "tdns-imr config (an imrengine: block,\nno service: block), which tdns-mpcli does not drive"},
		{name: "two mp roles", service: "MPSIGNER-MPCOMBINER", hasService: true, path: "/etc/tdns/x.yaml", errIn: "more than one daemon type (signer, combiner)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, _, err := detectDaemonRole(tc.service, tc.hasService, tc.hasImr, tc.path)
			if tc.errIn != "" {
				if err == nil || !strings.Contains(err.Error(), tc.errIn) {
					t.Fatalf("role %q, err = %v; want one with %q", got, err, tc.errIn)
				}
				if strings.Contains(err.Error(), "--role") && strings.Contains(err.Error(), "agent") && strings.Contains(tc.name, "tdns-agent") {
					t.Errorf("a tdns-agent is offered --role: %v", err)
				}
				// Past the line that names the file, at most 72 columns.
				for _, l := range strings.Split(err.Error(), "\n")[1:] {
					if len(l) > 72 {
						t.Errorf("a line of %d columns: %q", len(l), l)
					}
				}
				return
			}
			if err != nil || got != tc.want {
				t.Errorf("role = %q, err = %v; want %q", got, err, tc.want)
			}
		})
	}
}

// tdns-cli, which drives no tdns-mp daemon, still refuses one by name, and
// the refusal lists the roles it drives. The path has a line of its own,
// and the lines after it fit 72 columns whatever word the refusal quotes.
func TestToolCliStillRefusesMpDaemons(t *testing.T) {
	for _, tc := range []struct{ service, path string }{
		{"TDNS-MPSIGNER", "/etc/tdns/tdns-mpsigner.yaml"},
		{"", "/etc/tdns/tdns-mpsigner.yaml"},
		{"TDNS-MP-AGENT", "/etc/tdns/x.yaml"},
		{"", "/etc/tdns/tdns-mp-combiner2.yaml"},
		{"TDNS-MP-COMBINER2", "/etc/tdns/x.yaml"},
	} {
		_, _, err := detectDaemonRole(tc.service, tc.service != "", false, tc.path)
		if err == nil || !strings.Contains(err.Error(), "looks like a tdns-mp daemon") ||
			!strings.Contains(err.Error(), ToolName+" drives auth, agent, imr, scanner only") {
			t.Errorf("%s %s: err = %v, want the tdns-mp refusal listing auth, agent, imr, scanner", tc.service, tc.path, err)
			continue
		}
		lines := strings.Split(err.Error(), "\n")
		if lines[0] != tc.path {
			t.Errorf("%s %s: first line %q, want the path alone", tc.service, tc.path, lines[0])
		}
		for _, l := range lines[1:] {
			if len(l) > 72 {
				t.Errorf("%s %s: a line of %d columns: %q", tc.service, tc.path, len(l), l)
			}
		}
	}
}

// ToolRoles filters what config add takes, the entry checks and the role
// lists in refusals; the API clients are built for every entry as before.
func TestToolRolesFilter(t *testing.T) {
	asDownstreamTool(t)
	if _, err := AddDaemonConfig(AddOptions{Role: "imr", DaemonConfig: "/nonexistent.yaml"}); err == nil ||
		!strings.Contains(err.Error(), "--role must be one of signer, combiner, agent, auditor") {
		t.Errorf("config add --role imr: %v", err)
	}
	if got := knownRoleList(); got != "agent, signer" {
		t.Errorf("knownRoleList() = %q, want the driven roles with instance trees", got)
	}

	root := &cobra.Command{Use: "tdns-mpcli"}
	for _, r := range mpRoles {
		root.AddCommand(TagRole(&cobra.Command{Use: r}, r))
	}
	entries := []ApiDetails{
		{Name: "auth", BaseURL: "http://127.0.0.1:8989/api/v1"}, // tdns's role: not this tool's
		{Name: "tdns-auth"}, // its old name: not this tool's either
		{Name: "imr2", Role: "imr", ConfigFile: "/etc/tdns/tdns-imr2.yaml"},
		{Name: "signer", ConfigFile: "/etc/tdns/tdns-mpsigner.yaml"},
		{Name: "signer2", Role: "signer", ConfigFile: "/etc/tdns/tdns-mpsigner2.yaml"},
		{Name: "tdns-mpsigner"},
	}
	v := checkInstanceEntries(root, entries, builtinRoles())
	if v[0].NotDriven != "auth" || v[0].RoleEntry != "" || !v[0].Canonical {
		t.Errorf("auth: %+v, want an entry of a role not driven", v[0])
	}
	if v[1].NotDriven != "auth" || v[1].Rename != "" {
		t.Errorf("tdns-auth: %+v, want an entry of a role not driven, not a rename", v[1])
	}
	if v[2].Wire || v[2].NotDriven != "imr" || v[2].Why != "" {
		t.Errorf("imr2: %+v, want an instance of a role not driven, with no warning", v[2])
	}
	if v[3].RoleEntry != "signer" || !v[4].Wire || v[5].Rename != "signer" {
		t.Errorf("signer, signer2, tdns-mpsigner: %+v %+v %+v", v[3], v[4], v[5])
	}

	vs := entryVerdicts(root, DefaultCliConfigFile, entries)
	if vs[0].Verdict != verdictIgnored || vs[0].Why != "tdns-mpcli does not drive auth" || vs[0].Command != "" {
		t.Errorf("config list auth verdict = %+v", vs[0])
	}
	if vs[2].Verdict != verdictIgnored || vs[2].Why != "tdns-mpcli does not drive imr" || vs[2].Kind != "instance of imr" {
		t.Errorf("config list imr2 verdict = %+v", vs[2])
	}
	if vs[3].Verdict != verdictOK || vs[3].DaemonConfig != "/etc/tdns/tdns-mpsigner.yaml" {
		t.Errorf("config list signer verdict = %+v", vs[3])
	}
	if got := entryVerdicts(root, DefaultCliConfigFile, []ApiDetails{{Name: "combiner"}}); got[0].DaemonConfig != "/etc/tdns/tdns-mpcombiner.yaml" || !got[0].DefaultConfig {
		t.Errorf("combiner's default = %q, want its record's", got[0].DaemonConfig)
	}

	var sb strings.Builder
	n := CheckCliConfig(&sb, root, "/etc/tdns/tdns-mpcli.yaml", entries, nil)
	out := sb.String()
	// The old signer name is a problem; auth and imr2 are notes, as
	// another tool's entries, and auth's plain http is not this tool's to
	// judge.
	if n != 1 || strings.Contains(out, "plain http") ||
		!strings.Contains(out, "auth is an entry for auth, which tdns-mpcli does not drive") ||
		!strings.Contains(out, "imr2 is an entry for imr, which tdns-mpcli does not drive") {
		t.Errorf("config check: %d problems:\n%s", n, out)
	}
	// The wiring warns about neither.
	if w := WireInstanceTrees(root, entries[2:3]); len(w) != 0 {
		t.Errorf("wiring imr2 warns: %v", w)
	}

	// config update refuses another tool's entry, before asking any
	// daemon, and its entry list offers no fix for it.
	cfgFile := t.TempDir() + "/tdns-mpcli.yaml"
	writeFile(t, cfgFile, "apiservers:\n   - name: auth\n     baseurl: http://127.0.0.1:8989/api/v1\n")
	_, err := UpdateEntry(UpdateOptions{CliConfig: cfgFile, Entry: "auth", Cert: true})
	if err == nil || !strings.Contains(err.Error(), "entry \"auth\" is for auth, which tdns-mpcli does not drive\n(it drives signer") {
		t.Errorf("config update auth --cert: %v", err)
	}
	if state, fix, err := entryFix(cfgFile, entries[0]); err != nil || fix != "" || state != "tdns-mpcli does not drive auth" {
		t.Errorf("entryFix(auth) = %q, %q, %v", state, fix, err)
	}

	// Clients are not filtered: the auth entry still gets one.
	var names []string
	for _, e := range clientEntries(entries) {
		names = append(names, e.Name)
	}
	if !slices.Contains(names, "auth") {
		t.Errorf("client entries %v lack auth", names)
	}

	// A missing entry of a role not driven is not one to config add.
	savedEntries := allEntries
	t.Cleanup(func() { allEntries = savedEntries })
	allEntries = nil
	if err := missingEntry("auth", "auth"); err == nil || !strings.Contains(err.Error(), "tdns-mpcli does not drive auth\n(it drives signer") {
		t.Errorf("missingEntry(auth) = %v", err)
	}
}

// config add makes a downstream daemon's config the role's own entry when
// its derived name is one of the role's words or it is the role's default
// config, not an instance named after the file (mpsigner), which left the
// role with no entry and its advice in a loop.
func TestRolesFileBecomesTheRolesEntry(t *testing.T) {
	asDownstreamTool(t)
	for _, tc := range []struct {
		name, file string
		existing   []ApiDetails
		want       string
		canonical  bool
	}{
		{"by its word", "/etc/tdns/tdns-mpsigner.yaml", nil, "signer", true},
		{"elsewhere, by its word", "/srv/x/tdns-mpsigner.yaml", nil, "signer", true},
		// A lone mp reads glued to the daemon word after it, as in
		// detection (daemonWords): tdns-mp-signer.yaml is tdns-mpsigner.yaml.
		{"by its word, hyphenated", "/etc/tdns/tdns-mp-signer.yaml", nil, "signer", true},
		{"a second one, hyphenated", "/etc/tdns/tdns-mp-signer2.yaml", []ApiDetails{{Name: "signer", ConfigFile: "/etc/tdns/tdns-mpsigner.yaml"}}, "mp-signer2", false},
		{"more than the word", "/etc/tdns/west-mp-signer.yaml", nil, "west-mp-signer", false},
		{"split otherwise", "/etc/tdns/tdns-m-p-signer.yaml", nil, "m-p-signer", false},
		{"a second one", "/etc/tdns/tdns-mpsigner2.yaml", []ApiDetails{{Name: "signer", ConfigFile: "/etc/tdns/tdns-mpsigner.yaml"}}, "mpsigner2", false},
		{"the role's file again, entry taken", "/srv/x/tdns-mpsigner.yaml", []ApiDetails{{Name: "signer", ConfigFile: "/etc/tdns/tdns-mpsigner.yaml"}}, "signer2", false},
		{"another file first", "/etc/tdns/west.yaml", nil, "west", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var entry ApiDetails
			var res AddResult
			if err := chooseEntryName(&entry, &res, "signer", tc.existing, AddOptions{DaemonConfig: tc.file}); err != nil {
				t.Fatal(err)
			}
			if entry.Name != tc.want || entry.Role != "signer" || res.Canonical != tc.canonical {
				t.Errorf("entry %+v, canonical %v; want %q, canonical %v", entry, res.Canonical, tc.want, tc.canonical)
			}
		})
	}

	// The role's default config, whatever it is called. With an instance
	// tree, so that the default, not the lack of a tree, decides.
	RegisterRoleDaemon("combiner", RoleDaemon{DefaultConfig: "/etc/tdns/mp/combiner-main.yaml", Words: []string{"mpcombiner"}})
	RegisterInstanceRole("combiner", (&downstreamFactory{}).newTree)
	var entry ApiDetails
	var res AddResult
	if err := chooseEntryName(&entry, &res, "combiner", nil, AddOptions{DaemonConfig: "/etc/tdns/mp/combiner-main.yaml"}); err != nil || entry.Name != "combiner" || !res.Canonical {
		t.Errorf("default config: entry %+v, err %v; want the combiner entry", entry, err)
	}

	// tdns-cli as before: tdns-auth.yaml is auth, tdns-auth2.yaml auth2.
	withCleanRoleDaemons(t)
	roleDaemons, roleDaemonOrder, ToolRoles = map[string]RoleDaemon{}, nil, nil
	RegisterRoleDaemon("auth", RoleDaemon{DefaultConfig: tdns.DefaultAuthCfgFile, Words: []string{"auth"}})
	RegisterRole("auth", "auth")
	for file, want := range map[string]string{"/etc/tdns/tdns-auth.yaml": "auth", "/etc/tdns/tdns-auth2.yaml": "auth2"} {
		var entry ApiDetails
		var res AddResult
		if err := chooseEntryName(&entry, &res, "auth", nil, AddOptions{DaemonConfig: file}); err != nil || entry.Name != want {
			t.Errorf("%s: entry %+v, err %v; want %q", file, entry, err, want)
		}
	}
}

// The advice for a missing CLI config names the tool's first role, never a
// hard-coded auth, or the placeholder when the tool drives no role.
func TestAdviceNamesTheToolsFirstRole(t *testing.T) {
	asDownstreamTool(t)
	root := &cobra.Command{Use: "tdns-mpcli"}
	cfgCmd := NewCliConfigCmd()
	root.AddCommand(cfgCmd)
	if got := MissingCliConfig(cfgCmd, DefaultCliConfigFile); !strings.HasSuffix(got, "tdns-mpcli config add /etc/tdns/tdns-mpsigner.yaml") {
		t.Errorf("MissingCliConfig = %q, want config add of the first role's default", got)
	}
	cfg := t.TempDir() + "/none.yaml"
	_, err := UpdateEntry(UpdateOptions{CliConfig: cfg, Entry: "signer", Cert: true})
	if err == nil || !strings.Contains(err.Error(), "config add /etc/tdns/tdns-mpsigner.yaml") || strings.Contains(err.Error(), "tdns-auth") {
		t.Errorf("config update with no CLI config: %v", err)
	}
	if got := updateUsage(cfg, nil, "x"); !strings.Contains(got.Error(), "config add /etc/tdns/tdns-mpsigner.yaml") {
		t.Errorf("updateUsage: %v", got)
	}

	// A tool that registers no role at all: the placeholder.
	roleDaemons, roleDaemonOrder, ToolRoles = map[string]RoleDaemon{}, nil, nil
	roleToClientKey, knownInstanceRoles = map[string]string{}, map[string]func(use, role string) *cobra.Command{}
	if got, err := adviceDaemonConfig(""); err != nil || got != daemonConfigPlaceholder {
		t.Errorf("adviceDaemonConfig with no roles = %q, %v; want the placeholder", got, err)
	}
	if got := MissingCliConfig(cfgCmd, DefaultCliConfigFile); !strings.HasSuffix(got, "config add "+daemonConfigPlaceholder) {
		t.Errorf("MissingCliConfig with no roles = %q, want the placeholder unquoted", got)
	}
	if got, err := likelyDaemonConfig(ApiDetails{Name: "west"}); err != nil || got != daemonConfigPlaceholder {
		t.Errorf("likelyDaemonConfig(west) with no roles = %q, %v; want the placeholder", got, err)
	}
}

// Unset, ToolRoles is every registered role: those with a daemon record
// first, then those with only an entry or an instance tree. Such a role
// with no record is a hard error in config add and detection too, not a
// role the tool silently skips.
func TestUnsetToolRolesIsEveryRegisteredRole(t *testing.T) {
	withCleanRoleRegistry(t)
	withCleanRoleDaemons(t)
	RegisterRole("watcher", "watcher")
	RegisterInstanceRole("keeper", (&downstreamFactory{}).newTree)
	if got := toolRoles(); !slices.Equal(got, []string{"auth", "agent", "imr", "scanner", "keeper", "watcher"}) {
		t.Errorf("toolRoles() = %v", got)
	}
	if !drives("watcher") || notDriven("watcher") || notDriven("nosuchrole") {
		t.Errorf("drives(watcher) %v, notDriven(watcher) %v, notDriven(nosuchrole) %v",
			drives("watcher"), notDriven("watcher"), notDriven("nosuchrole"))
	}
	_, err := AddDaemonConfig(AddOptions{Role: "watcher", DaemonConfig: "/nonexistent/x.yaml", CliConfig: t.TempDir() + "/cli.yaml"})
	if err == nil || !strings.Contains(err.Error(), `tdns-cli has no daemon record for role "watcher"`) {
		t.Errorf("config add --role watcher: %v", err)
	}
	if _, _, err := detectDaemonRole("TDNS-AUTH", true, false, "/etc/tdns/tdns-auth.yaml"); err == nil ||
		!strings.Contains(err.Error(), `role "keeper"`) {
		t.Errorf("detection: %v, want the record error", err)
	}
}

// A fix for an entry with no config-file: guesses its daemon config from
// its role's default, as config add would name the file's entry.
func TestLikelyDaemonConfig(t *testing.T) {
	for _, tc := range []struct {
		e    ApiDetails
		want string
	}{
		{ApiDetails{Name: "auth"}, tdns.DefaultAuthCfgFile},
		{ApiDetails{Name: "auth2", Role: "auth"}, "/etc/tdns/tdns-auth2.yaml"},
		{ApiDetails{Name: "west"}, "/etc/tdns/tdns-west.yaml"},
		{ApiDetails{Name: "tdns-imr"}, tdns.DefaultImrCfgFile},
		// A daemon this CLI has no tree for, named after its binary: its
		// name already holds the tdns- (was /etc/tdns/tdns-tdns-kdc.yaml).
		{ApiDetails{Name: "tdns-kdc"}, "/etc/tdns/tdns-kdc.yaml"},
		{ApiDetails{Name: "tdns-reporter"}, "/etc/tdns/tdns-reporter.yaml"},
	} {
		if got, err := likelyDaemonConfig(tc.e); err != nil || got != tc.want {
			t.Errorf("tdns-cli: likelyDaemonConfig(%+v) = %q, %v; want %q", tc.e, got, err, tc.want)
		}
	}
	asDownstreamTool(t)
	for _, tc := range []struct {
		e    ApiDetails
		want string
	}{
		{ApiDetails{Name: "signer"}, "/etc/tdns/tdns-mpsigner.yaml"},
		{ApiDetails{Name: "mpsigner2", Role: "signer"}, "/etc/tdns/tdns-mpsigner2.yaml"},
		{ApiDetails{Name: "signer2", Role: "signer"}, "/etc/tdns/tdns-mpsigner2.yaml"},
		{ApiDetails{Name: "west", Role: "agent"}, "/etc/tdns/tdns-west.yaml"},
		{ApiDetails{Name: "west"}, "/etc/tdns/tdns-west.yaml"},
		{ApiDetails{Name: "tdns-kdc"}, "/etc/tdns/tdns-kdc.yaml"},
	} {
		if got, err := likelyDaemonConfig(tc.e); err != nil || got != tc.want {
			t.Errorf("tdns-mpcli: likelyDaemonConfig(%+v) = %q, %v; want %q", tc.e, got, err, tc.want)
		}
	}
}

// The help of the CLI-file commands is built from ToolName and ToolRoles
// when the command is built, so a downstream CLI that sets them in its
// init() gets its own: no tdns daemon in it, no tdns-cli.
func TestHelpFollowsToolRoles(t *testing.T) {
	asDownstreamTool(t)
	cfg := NewCliConfigCmd()
	var add, update, check *cobra.Command
	for _, c := range cfg.Commands() {
		switch c.Name() {
		case "add":
			add = c
		case "update":
			update = c
		case "check":
			check = c
		}
	}
	for _, want := range []string{
		"daemon tdns-mpcli drives (signer, combiner, agent or auditor)",
		"tdns-mpcli config add --name mpsigner2 /etc/tdns/tdns-mpsigner2.yaml",
		`("signer", "combiner", "agent", "auditor": tdns-mpcli signer ...)`,
		`--name mpsigner2 is reached as "tdns-mpcli mpsigner2 ..."`,
	} {
		if !strings.Contains(strings.Join(strings.Fields(add.Long), " "), want) {
			t.Errorf("config add help lacks %q:\n%s", want, add.Long)
		}
	}
	if u := add.Flags().Lookup("role").Usage; !strings.Contains(u, "signer, combiner, agent or auditor") {
		t.Errorf("--role usage = %q", u)
	}
	for _, want := range []string{
		"tdns-mpcli config update signer --cert",
		"tdns-mpcli config update mpsigner2 --repin",
		"tdns-mpcli config update tdns-mpsigner --rename signer",
		"an old name (tdns-mpsigner",
	} {
		if !strings.Contains(strings.Join(strings.Fields(update.Long), " "), want) {
			t.Errorf("config update help lacks %q:\n%s", want, update.Long)
		}
	}
	if !strings.Contains(check.Long, "such as tdns-mpsigner") {
		t.Errorf("config check help:\n%s", check.Long)
	}
	for _, c := range []*cobra.Command{add, update, check} {
		for _, bad := range []string{"tdns-auth", "tdns-imr", "tdns-cli", "imrengine"} {
			if strings.Contains(c.Long, bad) {
				t.Errorf("config %s help names %s:\n%s", c.Name(), bad, c.Long)
			}
		}
	}
	// The text built here keeps to 72 columns.
	for _, text := range []string{configAddIntro(), configUpdateIntro(), configUpdateRename(), configCheckLong()} {
		for _, l := range strings.Split(text, "\n") {
			if len(l) > 72 {
				t.Errorf("help: a line of %d columns: %q", len(l), l)
			}
		}
	}
}

// tdns-cli's own help still names its daemons and its examples.
func TestHelpOfTdnsCli(t *testing.T) {
	add := newConfigAddCmd()
	for _, want := range []string{"(auth, agent, imr or scanner)", "config add --name auth2 /etc/tdns/tdns-auth2.yaml", "imrengine:", `--name auth2 is reached as "tdns-cli auth2 ..."`} {
		if !strings.Contains(strings.Join(strings.Fields(add.Long), " "), want) {
			t.Errorf("config add help lacks %q:\n%s", want, add.Long)
		}
	}
	// No name is made from the file any more (Johan, 2026-12-15): config
	// add asks for it, or refuses without a terminal.
	if strings.Contains(strings.Join(strings.Fields(add.Long), " "), "named after the file") {
		t.Errorf("config add help still names entries after the file:\n%s", add.Long)
	}
	update := newConfigUpdateCmd()
	if !strings.Contains(update.Long, ToolName+" config update tdns-auth --rename auth") {
		t.Errorf("config update help:\n%s", update.Long)
	}
}

// The wiring's warning for an entry under an old name, and the missing
// entry's error for an instance wired with no entry whose name has no
// daemon record, fit in 72 columns as printed: the warning after the
// tool's name and ": " (both roots print it so), the error after "Error: "
// (dieOn), for a long tool name and long role and instance names. Before,
// both broke at a fixed place: "tdns-mpcli: " and the warning for
// tdns-mpcombiner made 78 columns, and the error's second line for
// p2-signer was 75.
func TestOldNameWarningAndRecordErrorFit72(t *testing.T) {
	asDownstreamTool(t)
	const long = "configurationauditor" // a long role
	RegisterRole(long, long)
	RegisterRoleDaemon(long, RoleDaemon{DefaultConfig: "/etc/tdns/tdns-mp" + long + ".yaml", Words: []string{"mp" + long}})
	ToolRoles = append(ToolRoles, long)
	fits := func(what, lead, text string) {
		t.Helper()
		for _, l := range strings.Split(lead+text, "\n") {
			// A command is printed whole, for copy and paste: commandLines
			// breaks it only between flags.
			if strings.HasPrefix(l, "   "+ToolName+" ") {
				continue
			}
			if len(l) > 72 {
				t.Errorf("%s: a line of %d columns: %q", what, len(l), l)
			}
		}
	}

	for _, r := range append(slices.Clone(mpRoles), long) {
		old := "tdns-mp" + r
		RegisterOldEntryName(old, r)
		warnings := WireInstanceTrees(&cobra.Command{Use: ToolName}, []ApiDetails{{Name: old, BaseURL: "https://127.0.0.1:8999/api/v1"}})
		if len(warnings) != 1 {
			t.Fatalf("%s: warnings %q, want the old name's", old, warnings)
		}
		want := fmt.Sprintf("apiservers entry %q is the old name of the %s entry, and is ignored. Rename it: %s config update %s --rename %s",
			old, r, ToolName, old, r)
		if got := strings.Join(strings.Fields(warnings[0]), " "); got != want {
			t.Errorf("%s: warning\n%s\nwant (words)\n%s", old, warnings[0], want)
		}
		fits(old, ToolName+": ", warnings[0])
	}

	saved, savedEntries := apiConfig, allEntries
	t.Cleanup(func() { apiConfig, allEntries = saved, savedEntries })
	for _, name := range []string{"p2-signer", "p2-signer-in-the-second-provider"} {
		if w := WireInstanceTrees(&cobra.Command{Use: ToolName}, []ApiDetails{{Name: name, Role: "signer", BaseURL: "https://127.0.0.1:8999/api/v1"}}); len(w) != 0 {
			t.Fatalf("%s: wiring warnings %q", name, w)
		}
		// The CLI config read later has no entry for the instance.
		apiConfig, allEntries = &CliConf{}, nil
		err := missingEntry(name, name)
		if err == nil {
			t.Fatalf("missingEntry(%q): no error", name)
		}
		want := fmt.Sprintf("the CLI config %s has no entry named %q, and %s has no daemon record for role %q",
			DefaultCliConfigFile, name, ToolName, name)
		if got := strings.Join(strings.Fields(err.Error()), " "); got != want {
			t.Errorf("missingEntry(%q):\n%s\nwant (words)\n%s", name, err, want)
		}
		fits("missingEntry("+name+")", "Error: ", err.Error())
	}
}

// A record with no role, no default config or an unusable word is a
// programming error, caught at init.
func TestRegisterRoleDaemonPanics(t *testing.T) {
	withCleanRoleDaemons(t)
	for _, tc := range []struct {
		name string
		role string
		d    RoleDaemon
	}{
		{"no role", "", RoleDaemon{DefaultConfig: "/x.yaml"}},
		{"no default config", "x", RoleDaemon{}},
		{"upper case", "x", RoleDaemon{DefaultConfig: "/x.yaml", Words: []string{"MPX"}}},
		{"hyphen", "x", RoleDaemon{DefaultConfig: "/x.yaml", Words: []string{"mp-x"}}},
		{"trailing digit", "x", RoleDaemon{DefaultConfig: "/x.yaml", Words: []string{"x2"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			defer func() {
				if recover() == nil {
					t.Errorf("RegisterRoleDaemon(%q, %+v) did not panic", tc.role, tc.d)
				}
			}()
			RegisterRoleDaemon(tc.role, tc.d)
		})
	}
	RegisterRoleDaemon("x", RoleDaemon{DefaultConfig: "/x.yaml"})
	if d := roleDaemons["x"]; !slices.Equal(d.Words, []string{"x"}) {
		t.Errorf("no words: %v, want the role's name", d.Words)
	}
}

// A name that names two daemons is no evidence for either, also when the
// tool drives only one of them: the undriven daemon's word is not dropped
// before the check. One driven word still decides, and service.name still
// outranks the file name.
func TestNameOfADrivenAndAnUndrivenDaemonIsAmbiguous(t *testing.T) {
	withCleanRoleDaemons(t)
	for _, tc := range []struct {
		tool          []string
		service, path string
		errIn         string
	}{
		{[]string{"agent"}, "AGENT-AUTH", "/etc/tdns/x.yaml", `service.name "AGENT-AUTH" names more than one daemon type (agent, auth)`},
		{[]string{"auth"}, "TDNS-AUTH-AGENT", "/etc/tdns/x.yaml", "names more than one daemon type (auth, agent)"},
		{[]string{"agent"}, "", "/etc/tdns/tdns-agent-auth.yaml", `the file name "tdns-agent-auth.yaml" names more than one daemon type (agent, auth)`},
	} {
		ToolRoles = tc.tool
		role, _, err := detectDaemonRole(tc.service, tc.service != "", false, tc.path)
		if err == nil || !strings.Contains(err.Error(), tc.errIn) {
			t.Errorf("ToolRoles %v, %q %s: role %q, err = %v; want %q", tc.tool, tc.service, tc.path, role, err, tc.errIn)
		}
	}
	ToolRoles = []string{"agent"}
	if role, _, err := detectDaemonRole("TDNS-AGENT", true, false, "/etc/tdns/tdns-agent-auth.yaml"); err != nil || role != "agent" {
		t.Errorf("service.name TDNS-AGENT: role %q, err = %v; want agent", role, err)
	}
	if role, _, err := detectDaemonRole("", false, false, "/etc/tdns/tdns-agent2.yaml"); err != nil || role != "agent" {
		t.Errorf("tdns-agent2.yaml: role %q, err = %v; want agent", role, err)
	}
}

// Once a downstream record replaces imr's, the shape of a tdns-imr config
// (an imrengine: block, no service: block) no longer makes it the imr
// role's: tdns-imr is refused by name, naming the replacement, and the
// replacement's own config is still found by its words.
func TestReplacedImrIsNotFoundByItsShape(t *testing.T) {
	withCleanRoleDaemons(t)
	if !strings.Contains(configAddIntro(), "imrengine") {
		t.Fatalf("config add help with tdns-imr lacks its shape:\n%s", configAddIntro())
	}
	RegisterRoleDaemon("imr", RoleDaemon{DefaultConfig: "/etc/tdns/newresolver.yaml", Words: []string{"newresolver"}})
	for _, tc := range []struct {
		name, service, path string
		want, errIn         string
	}{
		{name: "shape only", path: "/etc/tdns/x.yaml", errIn: "x.yaml is a tdns-imr config (an imrengine: block,\nno service: block), which " + ToolName + " does not drive\n(its imr is newresolver)"},
		{name: "tdns-imr file", path: "/etc/tdns/tdns-imr.yaml", errIn: "names tdns-imr, which " + ToolName + " does not drive\n(its imr is newresolver)"},
		{name: "replacement's file", path: "/etc/tdns/newresolver2.yaml", want: "imr"},
		{name: "replacement's service.name", service: "NEWRESOLVER", path: "/etc/tdns/x.yaml", want: "imr"},
		// Another role's file name, or its default config, is not
		// evidence against the shape: it is still tdns-imr.
		{name: "auth's default config", path: "/etc/tdns/tdns-auth.yaml", errIn: "tdns-auth.yaml is a tdns-imr config (an imrengine: block,\nno service: block), which " + ToolName + " does not drive\n(its imr is newresolver)"},
		{name: "auth's file name", path: "/srv/x/tdns-auth2.yaml", errIn: "tdns-auth2.yaml is a tdns-imr config"},
	} {
		role, _, err := detectDaemonRole(tc.service, tc.service != "", true, tc.path)
		if tc.errIn != "" {
			if err == nil || !strings.Contains(err.Error(), tc.errIn) {
				t.Errorf("%s: role %q, err = %v; want one with %q", tc.name, role, err, tc.errIn)
			}
			continue
		}
		if err != nil || role != tc.want {
			t.Errorf("%s: role %q, err = %v; want %q", tc.name, role, err, tc.want)
		}
	}
	if strings.Contains(configAddIntro(), "imrengine") {
		t.Errorf("config add help names tdns-imr's shape for a replaced imr:\n%s", configAddIntro())
	}
}

// The advice for a role the tool does not drive prints no repair that
// config update would refuse: not the --rename of an old-named entry, and
// not the --cert or --repin of an entry (with or without config-file:).
// The stale-address warning keeps its lead without the fix.
func TestNoRepairForARoleNotDriven(t *testing.T) {
	asDownstreamTool(t)
	savedEntries, savedConf := allEntries, apiConfig
	t.Cleanup(func() { allEntries, apiConfig = savedEntries, savedConf })
	apiConfig = nil
	allEntries = []ApiDetails{{Name: "tdns-auth", BaseURL: "https://127.0.0.1:8989/api/v1"}}
	if err := missingEntry("auth", "auth"); err == nil || strings.Contains(err.Error(), "--rename") ||
		!strings.Contains(err.Error(), "tdns-mpcli does not drive auth") {
		t.Errorf("missingEntry(auth) with tdns-auth = %v, want the not-driven error and no --rename", err)
	}
	for _, e := range []ApiDetails{
		{Name: "auth", ConfigFile: "/etc/tdns/tdns-auth.yaml"},
		{Name: "auth"},
		{Name: "imr2", Role: "imr", ConfigFile: "/etc/tdns/tdns-imr2.yaml"},
	} {
		if fix, err := updateFix(e, "--repin"); err == nil || fix != "" {
			t.Errorf("updateFix(%+v) = %q, %v; want no fix", e, fix, err)
		}
		r := pinRefusal(e, "its entry has no pin")
		if r.fix != "" || strings.Contains(r.Error(), "config update") || !strings.Contains(r.Error(), "tdns-mpcli does not drive") {
			t.Errorf("pinRefusal(%+v) = %+v, want no fix and the reason", e, r)
		}
	}
	// A driven entry keeps its fix.
	if r := pinRefusal(ApiDetails{Name: "signer", ConfigFile: "/etc/tdns/tdns-mpsigner.yaml"}, "x"); r.fix != "tdns-mpcli config update signer --cert" {
		t.Errorf("pinRefusal(signer) = %+v", r)
	}
}

// An entry of a role the tool does not drive gets its API client, also
// when that role has no daemon record and the entry no config-file: (the
// fix for a changed pin would need the record); a driven role with no
// record is still refused (TestRoleWithoutRecordIsAHardError).
func TestUndrivenEntryGetsAClientWithoutARecord(t *testing.T) {
	asDownstreamTool(t)
	RegisterRole("watcher", "watcher") // registered, no record, not driven
	if _, err := roleDaemon("watcher"); err == nil || !notDriven("watcher") {
		t.Fatalf("watcher: record error %v, not driven %v; want both", err, notDriven("watcher"))
	}
	cc := testClientPair(t)
	for _, e := range []ApiDetails{
		{Name: "watcher", BaseURL: "https://127.0.0.1:8999/api/v1", Pins: []string{pinOf("s")}},
		{Name: "auth", BaseURL: "https://127.0.0.1:8989/api/v1", Pins: []string{pinOf("a")}},
	} {
		ac, _, err := buildApiClient(e, cc, "", "")
		if err != nil || ac == nil || ac.BaseUrl != e.BaseURL {
			t.Errorf("buildApiClient(%s) = %+v, %v; want its client", e.Name, ac, err)
		}
	}
}

// An instance of a role the tool does not drive gets no command tree but
// its API client (building clients is not filtered by ToolRoles), with the
// checks a wired instance's name gets: not a built-in role's client, not a
// role-less entry's, not an instance's accepted before it.
func TestUndrivenInstanceGetsAClient(t *testing.T) {
	asDownstreamTool(t)
	savedClients, savedApi, savedConf, savedEntries := tdns.Globals.ApiClients, tdns.Globals.Api, apiConfig, allEntries
	t.Cleanup(func() {
		tdns.Globals.ApiClients, tdns.Globals.Api, apiConfig, allEntries = savedClients, savedApi, savedConf, savedEntries
	})
	tdns.Globals.ApiClients = map[string]*tdns.ApiClient{}
	url := func(port int) string { return fmt.Sprintf("https://127.0.0.1:%d/api/v1", port) }
	p := []string{pinOf("d")}
	c := &CliConf{Client: testClientPair(t), ApiServers: []ApiDetails{
		{Name: "imr2", Role: "imr", BaseURL: url(8075), Pins: p},
		{Name: "signer", BaseURL: url(8070), Pins: p},
		{Name: "signer", Role: "imr", BaseURL: url(8076), Pins: p}, // a built-in role's client
		{Name: "west", BaseURL: url(8071), Pins: p},
		{Name: "west", Role: "imr", BaseURL: url(8077), Pins: p}, // a role-less entry's
		{Name: "imr3", Role: "imr", BaseURL: url(8078), Pins: p},
		{Name: "imr3", Role: "imr", BaseURL: url(8079), Pins: p}, // the first wins
		{Name: "x", Role: "imr", BaseURL: url(8080), Pins: p},
		{Name: "x", Role: "signer", BaseURL: url(8081), Pins: p}, // taken by the instance before
	}}
	root := &cobra.Command{Use: "tdns-mpcli"}
	for _, r := range mpRoles {
		root.AddCommand(TagRole(&cobra.Command{Use: r}, r))
	}
	w := WireInstanceTrees(root, c.ApiServers)
	if len(w) != 1 || !strings.Contains(w[0], `"x": name collides with an earlier apiservers entry`) {
		t.Errorf("warnings %q, want the one for the second x", w)
	}
	for _, n := range []string{"imr2", "imr3", "x"} {
		if findChild(root, n) != nil || roleToClientKey[n] != "" {
			t.Errorf("an instance of imr got a command tree or a role: %s", n)
		}
	}
	if err := InitApiClients(c); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{"imr2": url(8075), "signer": url(8070), "west": url(8071), "imr3": url(8078), "x": url(8080)} {
		if ac := ApiClientByName(name); ac == nil || ac.BaseUrl != want {
			t.Errorf("client %s = %+v, want %s", name, ac, want)
		}
	}
}

// The shape of a tdns-imr config stays off once the imr record is
// replaced, also when the replacement keeps the word imr, and when a
// later role claims that word: the shape is tdns-imr's, not the
// replacement's. The replacement is still found by name. A record that
// names tdns-imr again, at another default path, replaces nothing: the
// shape still decides imr.
func TestImrShapeStaysOffAfterReplacement(t *testing.T) {
	t.Run("same daemon, another path", func(t *testing.T) {
		withCleanRoleDaemons(t)
		RegisterRoleDaemon("imr", RoleDaemon{DefaultConfig: "/usr/local/etc/tdns/tdns-imr.yaml", Words: []string{"imr"}})
		if role, _, err := detectDaemonRole("", false, true, "/etc/tdns/resolver.yaml"); err != nil || role != "imr" {
			t.Errorf("shape only: role %q, err = %v; want imr", role, err)
		}
		if !strings.Contains(configAddIntro(), "imrengine") {
			t.Errorf("config add help lost tdns-imr's shape:\n%s", configAddIntro())
		}
	})
	for _, tc := range []struct {
		name     string
		register func()
	}{
		{"replacement keeps imr", func() {
			RegisterRoleDaemon("imr", RoleDaemon{DefaultConfig: "/etc/tdns/newresolver.yaml", Words: []string{"imr", "newresolver"}})
		}},
		{"another role claims imr", func() {
			RegisterRoleDaemon("imr", RoleDaemon{DefaultConfig: "/etc/tdns/newresolver.yaml", Words: []string{"newresolver"}})
			RegisterRoleDaemon("keeper", RoleDaemon{DefaultConfig: "/etc/tdns/keeper.yaml", Words: []string{"imr"}})
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			withCleanRoleDaemons(t)
			tc.register()
			role, _, err := detectDaemonRole("", false, true, "/etc/tdns/x.yaml")
			if err == nil || !strings.Contains(err.Error(), "x.yaml is a tdns-imr config") ||
				!strings.Contains(err.Error(), "(its imr is newresolver)") {
				t.Errorf("shape only: role %q, err = %v; want the tdns-imr refusal", role, err)
			}
			if role, _, err := detectDaemonRole("NEWRESOLVER", true, true, "/etc/tdns/x.yaml"); err != nil || role != "imr" {
				t.Errorf("replacement's service.name: role %q, err = %v; want imr", role, err)
			}
			if strings.Contains(configAddIntro(), "imrengine") {
				t.Errorf("config add help names tdns-imr's shape for a replaced imr:\n%s", configAddIntro())
			}
		})
	}
}

// A tool that drives one tdns-mp daemon next to tdns's agent still refuses
// the tdns-mp daemons it does not drive by the static list: TDNS-MP-AGENT
// is not its agent. The mp daemon it drives is found by its record, glued
// or not (TDNS-MP-SIGNER), and a name that names it and the agent both is
// ambiguous, glued or not. tdns-mpcli, which drives them all, refuses none
// of its own, and tdns-cli, which drives none, refuses them all.
func TestMpCheckSparesOnlyTheDrivenMpDaemons(t *testing.T) {
	const mpRefusal = "looks like a tdns-mp daemon"
	type detectCase struct{ service, path, want, errIn string }
	check := func(t *testing.T, cases []detectCase) {
		t.Helper()
		for _, tc := range cases {
			got, warn, err := detectDaemonRole(tc.service, tc.service != "", false, tc.path)
			if tc.errIn != "" {
				if err == nil || !strings.Contains(err.Error(), tc.errIn) {
					t.Errorf("%s %s: role %q, err = %v; want %q", tc.service, tc.path, got, err, tc.errIn)
				}
				continue
			}
			if err != nil || got != tc.want || strings.Contains(warn, "tdns-mp daemon") {
				t.Errorf("%s %s: role %q, warning %q, err = %v; want %q", tc.service, tc.path, got, warn, err, tc.want)
			}
		}
	}
	t.Run("signer next to tdns's agent", func(t *testing.T) {
		withCleanRoleRegistry(t)
		withCleanRoleDaemons(t)
		RegisterRole("signer", "signer")
		RegisterRoleDaemon("signer", RoleDaemon{DefaultConfig: "/etc/tdns/tdns-mpsigner.yaml", Words: []string{"mpsigner"}})
		ToolRoles = []string{"agent", "signer"}
		check(t, []detectCase{
			{service: "TDNS-MP-AGENT", path: "/etc/tdns/x.yaml", errIn: `tdns-mp daemon ("mpagent")`},
			{service: "TDNS-MPAGENT", path: "/etc/tdns/x.yaml", errIn: mpRefusal},
			{path: "/etc/tdns/tdns-mp-agent.yaml", errIn: mpRefusal},
			{path: "/etc/tdns/tdns-mpagent2.yaml", errIn: mpRefusal},
			{service: "TDNS-MPSIGNER", path: "/etc/tdns/x.yaml", want: "signer"},
			{service: "TDNS-MP-SIGNER", path: "/etc/tdns/x.yaml", want: "signer"},
			{path: "/etc/tdns/tdns-mpsigner2.yaml", want: "signer"},
			{path: "/etc/tdns/tdns-mp-signer2.yaml", want: "signer"},
			{service: "TDNS-AGENT", path: "/etc/tdns/x.yaml", want: "agent"},
			{service: "TDNS-MP-SIGNER-AGENT", path: "/etc/tdns/x.yaml",
				errIn: `service.name "TDNS-MP-SIGNER-AGENT" names more than one daemon type (signer, agent)`},
			{service: "TDNS-AGENT-MP-SIGNER", path: "/etc/tdns/x.yaml",
				errIn: "names more than one daemon type (agent, signer)"},
			{path: "/etc/tdns/tdns-mp-signer-agent.yaml",
				errIn: `the file name "tdns-mp-signer-agent.yaml" names more than one daemon type (signer, agent)`},
			{service: "TDNS-MP-WEST-AGENT", path: "/etc/tdns/x.yaml", errIn: mpRefusal},
			{path: "/etc/tdns/tdns-mp-west-agent.yaml", errIn: mpRefusal},
		})
	})
	t.Run("tdns-mpcli", func(t *testing.T) {
		asDownstreamTool(t)
		check(t, []detectCase{
			{service: "TDNS-MP-SIGNER", path: "/etc/tdns/x.yaml", want: "signer"},
			{service: "TDNS-MPSIGNER", path: "/etc/tdns/tdns-mp-signer.yaml", want: "signer"},
			{service: "TDNS-MP-AGENT", path: "/etc/tdns/x.yaml", want: "agent"},
			{path: "/etc/tdns/tdns-mp-combiner2.yaml", want: "combiner"},
			{service: "TDNS-MP", path: "/etc/tdns/x.yaml", errIn: "cannot tell which daemon"},
		})
	})
	t.Run("tdns-cli", func(t *testing.T) {
		check(t, []detectCase{
			{service: "TDNS-MP-AGENT", path: "/etc/tdns/x.yaml", errIn: mpRefusal},
			{service: "TDNS-MP-SIGNER", path: "/etc/tdns/x.yaml", errIn: mpRefusal},
			{service: "TDNS-MP-SIGNER-AGENT", path: "/etc/tdns/x.yaml", errIn: mpRefusal},
			{path: "/etc/tdns/tdns-mp-agent.yaml", errIn: mpRefusal},
			{service: "TDNS-AGENT", path: "/etc/tdns/x.yaml", want: "agent"},
		})
	})
}

// config add (detectDaemonRole) and daemon start (roleLaunch) take a
// config's service.name one way: serviceNameRole decides for both. In
// each tool, a service.name that decides gives detectDaemonRole that
// role; one that does not (a tdns-mp daemon the tool does not drive, two
// daemon types, a replaced daemon, an undriven one, no daemon at all)
// leaves it with no role from a file name that names none.
func TestServiceNameDecidesOneWay(t *testing.T) {
	type nameCase struct{ service, want string }
	check := func(t *testing.T, cases []nameCase) {
		t.Helper()
		for _, tc := range cases {
			if got := serviceNameRole(tc.service); got != tc.want {
				t.Errorf("serviceNameRole(%q) = %q, want %q", tc.service, got, tc.want)
			}
			got, _, err := detectDaemonRole(tc.service, true, false, "/etc/tdns/x.yaml")
			switch {
			case tc.want != "" && (err != nil || got != tc.want):
				t.Errorf("detectDaemonRole(%q): role %q, err = %v; want %q", tc.service, got, err, tc.want)
			case tc.want == "" && err == nil:
				t.Errorf("detectDaemonRole(%q): role %q; want a refusal", tc.service, got)
			}
		}
	}
	t.Run("tdns-cli", func(t *testing.T) {
		check(t, []nameCase{
			{"TDNS-AUTH", "auth"},
			{"TDNS-AUTH2", "auth"},
			{"tdns-agent", "agent"},
			{"TDNS-IMR", "imr"},
			{"TDNS-MP-AGENT", ""},        // tdns-mp
			{"TDNS-MPSIGNER", ""},        // tdns-mp
			{"TDNS-AGENT-AUTH", ""},      // ambiguous
			{"TDNS-MP-SIGNER-AGENT", ""}, // tdns-mp
			{"TDNS-SIGNER", ""},          // no role's word
			{"WEST", ""},
			{"", ""},
		})
	})
	t.Run("signer next to tdns's agent", func(t *testing.T) {
		withCleanRoleRegistry(t)
		withCleanRoleDaemons(t)
		RegisterRole("signer", "signer")
		RegisterRoleDaemon("signer", RoleDaemon{DefaultConfig: "/etc/tdns/tdns-mpsigner.yaml", Words: []string{"mpsigner"}})
		ToolRoles = []string{"agent", "signer"}
		check(t, []nameCase{
			{"TDNS-MP-SIGNER", "signer"},
			{"TDNS-AGENT", "agent"},
			{"TDNS-MP-WEST-AGENT", ""},   // tdns-mp
			{"TDNS-MP-SIGNER-AGENT", ""}, // ambiguous
			{"TDNS-AUTH", ""},            // not driven
		})
	})
	t.Run("tdns-mpcli", func(t *testing.T) {
		asDownstreamTool(t)
		check(t, []nameCase{
			{"TDNS-MP-SIGNER", "signer"},
			{"TDNS-MP-AGENT", "agent"},
			{"TDNS-AGENT", ""},           // replaced
			{"TDNS-MP-SIGNER-AGENT", ""}, // driven and replaced
			{"TDNS-MP", ""},
			{"TDNS-AUTH", ""}, // not driven
		})
	})
}

// In tdns-mpcli, whose agent replaced tdns's, a bare "agent" names
// tdns-agent. A name that names a driven role and tdns-agent both names
// more than one daemon type, one of them not driven: it is refused, glued
// or not, in service.name or in a deciding file name, never filed under
// the driven role. Where service.name decides, a file name that names
// tdns-agent gets the service.name-versus-file-name warning.
func TestNameOfADrivenAndAReplacedDaemonIsRefused(t *testing.T) {
	asDownstreamTool(t)
	const two = "names more than one daemon type (signer, tdns-agent),\nand tdns-mpcli does not drive tdns-agent\n(its agent is tdns-mpagent)"
	for _, tc := range []struct{ service, path, what string }{
		{"TDNS-MP-SIGNER-AGENT", "/etc/tdns/x.yaml", `service.name "TDNS-MP-SIGNER-AGENT"`},
		{"TDNS-AGENT-MP-SIGNER", "/etc/tdns/x.yaml", `service.name "TDNS-AGENT-MP-SIGNER"`},
		{"TDNS-MPSIGNER-AGENT", "/etc/tdns/x.yaml", `service.name "TDNS-MPSIGNER-AGENT"`},
		{"TDNS-MPSIGNER-AGENT", "/etc/tdns/tdns-mpsigner.yaml", `service.name "TDNS-MPSIGNER-AGENT"`},
		{"", "/etc/tdns/tdns-mp-signer-agent.yaml", `the file name "tdns-mp-signer-agent.yaml"`},
		{"", "/etc/tdns/tdns-agent-mp-signer.yaml", `the file name "tdns-agent-mp-signer.yaml"`},
		{"", "/etc/tdns/tdns-mpsigner-agent.yaml", `the file name "tdns-mpsigner-agent.yaml"`},
		{"WEST", "/etc/tdns/tdns-mpsigner-agent2.yaml", `the file name "tdns-mpsigner-agent2.yaml"`},
	} {
		got, _, err := detectDaemonRole(tc.service, tc.service != "", false, tc.path)
		if want := tc.path + ": " + tc.what + "\n" + two; err == nil || err.Error() != want {
			t.Errorf("%s %s: role %q, err = %v; want\n%s", tc.service, tc.path, got, err, want)
			continue
		}
		for _, l := range strings.Split(err.Error(), "\n")[1:] {
			if len(l) > 72 {
				t.Errorf("%s %s: a line of %d columns: %q", tc.service, tc.path, len(l), l)
			}
		}
	}

	for _, tc := range []struct{ service, path, warn string }{
		{"TDNS-MP-SIGNER", "/etc/tdns/tdns-agent.yaml",
			"service.name says signer but the file name suggests tdns-agent; using signer"},
		{"TDNS-MPSIGNER", "/etc/tdns/tdns-mpsigner-agent.yaml",
			"service.name says signer but the file name suggests signer or tdns-agent; using signer"},
		{"TDNS-MPSIGNER", "/etc/tdns/tdns-mpcombiner-agent.yaml",
			"service.name says signer but the file name suggests combiner or tdns-agent; using signer"},
		{"TDNS-MP-SIGNER", "/etc/tdns/tdns-mp-signer.yaml", ""},
	} {
		got, warn, err := detectDaemonRole(tc.service, true, false, tc.path)
		if err != nil || got != "signer" || warn != tc.warn {
			t.Errorf("%s %s: role %q, warning %q, err = %v; want signer, warning %q", tc.service, tc.path, got, warn, err, tc.warn)
		}
	}
}

// The config add that the advice for a missing entry names reaches the
// role's entry also when the role's default config has none of its words
// in its file name: detection takes a driven role's default config as
// that role's, as config add then names its entry. Another file of the
// same kind still needs --role.
func TestAdviceForAnUnnamedDefaultDetects(t *testing.T) {
	asDownstreamTool(t)
	def := filepath.Join(t.TempDir(), "mp", "combiner-main.yaml")
	if err := os.MkdirAll(filepath.Dir(def), 0o755); err != nil {
		t.Fatal(err)
	}
	writeFile(t, def, daemonYAML("WEST", "127.0.0.1:8999", ""))
	RegisterRoleDaemon("combiner", RoleDaemon{DefaultConfig: def, Words: []string{"mpcombiner"}})
	savedEntries, savedConf := allEntries, apiConfig
	t.Cleanup(func() { allEntries, apiConfig = savedEntries, savedConf })
	allEntries, apiConfig = nil, nil

	var r clientRefusal
	if err := missingEntry("combiner", "combiner"); !errors.As(err, &r) || !strings.HasSuffix(r.fix, " config add "+shellQuote(def)) {
		t.Fatalf("missingEntry(combiner) = %v, want config add of %s", err, def)
	}
	f := strings.Fields(r.fix)
	if got, err := ReadDaemonApi(f[len(f)-1], ""); err != nil || got.Role != "combiner" {
		t.Errorf("detection of the advice's file: %+v, %v; want combiner", got, err)
	}
	other := filepath.Join(filepath.Dir(def), "combiner-west.yaml")
	writeFile(t, other, daemonYAML("WEST", "127.0.0.1:8999", ""))
	if _, err := ReadDaemonApi(other, ""); err == nil || !strings.Contains(err.Error(), "cannot tell which daemon") {
		t.Errorf("another file: %v, want the request for --role", err)
	}
}

// A second entry of a role the tool does not drive is not this tool's
// either: a note in config check, as the first, and no warning when the
// trees are wired. A driven role's second entry is still refused.
func TestDuplicateUndrivenEntryIsANote(t *testing.T) {
	withCleanRoleRegistry(t)
	withCleanRoleDaemons(t)
	ToolRoles = []string{"auth"}
	root := &cobra.Command{Use: "tdns-cli"}
	root.AddCommand(TagRole(&cobra.Command{Use: "auth"}, "auth"))
	entries := []ApiDetails{{Name: "imr"}, {Name: "imr"}}

	v := checkInstanceEntries(root, entries, builtinRoles())
	if v[1].NotDriven != "imr" || v[1].Why != "" {
		t.Errorf("second imr: %+v, want an entry of a role not driven, with no warning", v[1])
	}
	var sb strings.Builder
	if n := CheckCliConfig(&sb, root, DefaultCliConfigFile, entries, nil); n != 0 ||
		strings.Count(sb.String(), "imr is an entry for imr, which "+ToolName+" does not drive") != 2 {
		t.Errorf("config check: %d problems:\n%s", n, sb.String())
	}
	if w := WireInstanceTrees(root, entries); len(w) != 0 {
		t.Errorf("wiring warns: %v", w)
	}
	if v := checkInstanceEntries(root, []ApiDetails{{Name: "auth"}, {Name: "auth"}}, builtinRoles()); !strings.Contains(v[1].Why, "same name") {
		t.Errorf("second auth: %+v, want the duplicate warning", v[1])
	}
}
