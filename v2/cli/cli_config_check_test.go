/*
 * Copyright (c) Johan Stenstam, johani@johani.org
 */
package cli

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"
)

// withRoleBinaries sets the roles' binaries (RoleDaemon.Binary) for the
// test, and puts them back after it.
func withRoleBinaries(t *testing.T, bins map[string]string) {
	t.Helper()
	for role, bin := range bins {
		saved := roleDaemons[role]
		t.Cleanup(func() { roleDaemons[role] = saved })
		d := saved
		d.Binary = bin
		roleDaemons[role] = d
	}
}

// configCheckRoot is a tool tree with a command for each of tdns's roles.
func configCheckRoot() *cobra.Command {
	root := &cobra.Command{Use: ToolName}
	for _, r := range []string{"auth", "agent", "imr", "scanner"} {
		root.AddCommand(TagRole(&cobra.Command{Use: r}, r))
	}
	return root
}

// listenUnix puts a unix socket at path for the test.
func listenUnix(t *testing.T, path string) {
	t.Helper()
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
}

// config check warns about an entry whose daemon is on this host when
// daemon start could not start it: its launch binary (command:, else the
// role's binary, else common.command) is missing, not an executable file,
// or not there at all, or command: is refused. An entry of another host
// is not judged, nor one whose binary is there.
func TestConfigCheckWarnsAboutLaunchBinaries(t *testing.T) {
	withCleanRoleRegistry(t)
	dir := shortSockDir(t)
	good := filepath.Join(dir, "bin", "tdns-agent")
	executable(t, good, 0o755)
	missing := filepath.Join(dir, "nosuch", "tdns-auth")
	withRoleBinaries(t, map[string]string{"auth": missing, "agent": good, "imr": "", "scanner": missing})
	// The daemons over a socket are on this host: their configs are, or
	// their sockets.
	for _, f := range []string{"tdns-auth.yaml", "tdns-auth2.yaml", "tdns-auth3.yaml", "tdns-signer.yaml"} {
		writeFile(t, filepath.Join(dir, f), logBlock+"service:\n   name: TDNS-AUTH\n")
	}
	listenUnix(t, filepath.Join(dir, "imr.sock"))

	root := configCheckRoot()
	entries := []ApiDetails{
		// The role's binary, missing: over its socket, and on this host.
		{Name: "auth", Role: "auth", ConfigFile: filepath.Join(dir, "tdns-auth.yaml")},
		// The role's binary, there.
		{Name: "agent", Role: "agent", BaseURL: "https://127.0.0.1:8987/api/v1", Pins: []string{pinOf("a")}},
		// command: comes first.
		{Name: "auth2", Role: "auth", ConfigFile: filepath.Join(dir, "tdns-auth2.yaml"), Command: good},
		// A one-dash -config, which start refuses.
		{Name: "auth3", Role: "auth", ConfigFile: filepath.Join(dir, "tdns-auth3.yaml"), Command: good + " -config x"},
		// No command:, a role with no binary.
		{Name: "imr", Role: "imr", BaseURL: "unix://" + filepath.Join(dir, "imr.sock")},
		// Another host's daemon: its binary is there, not here.
		{Name: "scanner", Role: "scanner", BaseURL: "https://192.0.2.1:8082/api/v1", Pins: []string{pinOf("s")}},
	}
	lv := launchWarnings(root, entries, "")
	got := lv.warnings
	want := []string{
		"entry \"auth\" cannot start its daemon: the binary\n   " + missing + "\n(from the auth role's default) does not exist.\n" + fixDefault,
		"entry \"auth3\" cannot start its daemon: command: has -config\nwith one dash; the daemons take --config (two dashes)",
		"entry \"imr\" cannot start its daemon: it has no\ncommand:, and neither its role nor common.command names a\nbinary.\n" + fixCommand,
	}
	if strings.Join(got, "\n--\n") != strings.Join(want, "\n--\n") {
		t.Errorf("warnings:\n%s\nwant:\n%s", strings.Join(got, "\n--\n"), strings.Join(want, "\n--\n"))
	}
	for _, w := range got {
		checkWidth(t, "Warning: "+w)
	}
	// auth2 was judged, and its command: (there) won over the role's
	// binary (missing): no warning, and not another host's.
	if len(lv.elsewhere) != 0 {
		t.Errorf("not judged as another host's: %q, want none", lv.elsewhere)
	}

	// common.command, for the role with no binary: there, no warning.
	if got := launchWarnings(root, entries[4:5], good).warnings; len(got) != 0 {
		t.Errorf("imr with common.command %s: %q", good, got)
	}

	// The signer's entry, as config add --role auth writes it: its
	// program, tdns-signer, next to the auth role's binary, is what start
	// would run, and is missing; tdns-auth would not do. A signer config
	// named for no program, whose service.name names tdns-signer, is
	// refused as start refuses it.
	writeFile(t, filepath.Join(dir, "signer.yaml"), "service:\n   name: TDNS-SIGNER\n")
	signers := []ApiDetails{
		{Name: "signer", Role: "auth", ConfigFile: filepath.Join(dir, "tdns-signer.yaml")},
		{Name: "signer2", Role: "auth", ConfigFile: filepath.Join(dir, "signer.yaml")},
	}
	got = launchWarnings(root, signers, "").warnings
	want = []string{
		"entry \"signer\" cannot start its daemon: the binary\n   " + filepath.Join(dir, "nosuch", "tdns-signer") + "\n(from the name of its config file) does not exist.\n" + fixDefault,
		"entry \"signer2\" cannot start its daemon: its config file\n   " + filepath.Join(dir, "signer.yaml") +
			"\nhas service.name TDNS-SIGNER: it is tdns-signer's config, and the auth\nrole's binary is tdns-auth.\nFix: set command: <path to tdns-signer> in the entry.",
	}
	if strings.Join(got, "\n--\n") != strings.Join(want, "\n--\n") {
		t.Errorf("signer warnings:\n%s\nwant:\n%s", strings.Join(got, "\n--\n"), strings.Join(want, "\n--\n"))
	}
	for _, w := range got {
		checkWidth(t, "Warning: "+w)
	}
}

// config check judges an entry reached over a local socket only when its
// daemon plausibly runs on this host: its daemon config (config-file:,
// else its role's default) or its socket is here. A CLI config may list
// entries of daemons on other hosts, whose binaries are there: those get
// a note, not a warning. Nor is an entry judged whose config this user
// may not read, when start would have to read it: a note says to run
// config check as root.
func TestConfigCheckJudgesOnlyDaemonsOnThisHost(t *testing.T) {
	withCleanRoleRegistry(t)
	withCleanRoleDaemons(t)
	dir := shortSockDir(t)
	missing := filepath.Join(dir, "nosuch", "tdns-auth")
	withRoleBinaries(t, map[string]string{"auth": missing, "agent": filepath.Join(dir, "nosuch", "tdns-agent"), "imr": "", "scanner": ""})
	agentDefault := filepath.Join(dir, "etc", "tdns-agent.yaml")
	d := roleDaemons["agent"]
	d.DefaultConfig = agentDefault
	roleDaemons["agent"] = d
	here := filepath.Join(dir, "tdns-auth.yaml")
	writeFile(t, here, "service:\n   name: TDNS-AUTH\n")
	listenUnix(t, filepath.Join(dir, "auth3.sock"))
	gone := filepath.Join(dir, "elsewhere")

	root := configCheckRoot()
	entries := []ApiDetails{
		// Its config is here: judged, and warned about.
		{Name: "auth", Role: "auth", ConfigFile: here},
		// Its config is not here: another host's daemon.
		{Name: "auth2", Role: "auth", ConfigFile: filepath.Join(gone, "tdns-auth2.yaml")},
		// Its socket is here, though its config is not.
		{Name: "auth3", Role: "auth", BaseURL: "unix://" + filepath.Join(dir, "auth3.sock"), ConfigFile: filepath.Join(gone, "tdns-auth3.yaml")},
		// Neither its socket nor its config is here.
		{Name: "auth4", Role: "auth", BaseURL: "unix://" + filepath.Join(dir, "auth4.sock"), ConfigFile: filepath.Join(gone, "tdns-auth4.yaml")},
		// No config-file:: its role's default, not here.
		{Name: "agent", Role: "agent"},
	}
	lv := launchWarnings(root, entries, "")
	var warned []string
	for _, w := range lv.warnings {
		warned = append(warned, strings.Fields(w)[1])
	}
	if got := strings.Join(warned, " "); got != `"auth" "auth3"` {
		t.Errorf("warned about %s, want auth and auth3:\n%s", got, strings.Join(lv.warnings, "\n--\n"))
	}
	if got := strings.Join(lv.elsewhere, " "); got != "auth2 auth4 agent" {
		t.Errorf("not on this host: %q, want auth2 auth4 agent", got)
	}
	notes := lv.notes()
	want := "not on this host, so whether daemon start can start them is not judged: auth2, auth4, agent."
	if len(notes) != 1 || notes[0] != want {
		t.Errorf("notes %q, want %q", notes, want)
	}

	// The agent's default config, once here, makes it this host's.
	if err := os.MkdirAll(filepath.Dir(agentDefault), 0o755); err != nil {
		t.Fatal(err)
	}
	writeFile(t, agentDefault, "service:\n   name: TDNS-AGENT\n")
	lv = launchWarnings(root, entries[4:], "")
	if len(lv.warnings) != 1 || !strings.Contains(lv.warnings[0], "(from the agent role's default) does not exist.") || len(lv.elsewhere) != 0 {
		t.Errorf("agent with its default config here: %+v, want the warning", lv)
	}

	for _, n := range notes {
		// As config check prints it.
		checkWidth(t, "Note: "+strings.Join(wrapText(n, 66), "\n      "))
	}

	// A config start would read (named for no program) that this user may
	// not: a note, not a warning. Root reads it anyway.
	if os.Geteuid() != 0 {
		unread := filepath.Join(dir, "west.yaml")
		writeFile(t, unread, "service:\n   name: TDNS-SIGNER\n")
		if err := os.Chmod(unread, 0); err != nil {
			t.Fatal(err)
		}
		lv = launchWarnings(root, []ApiDetails{{Name: "west", Role: "auth", ConfigFile: unread}}, "")
		want := "config not readable, daemon start not judged (run as root): west."
		if notes := lv.notes(); len(lv.warnings) != 0 || len(notes) != 1 || notes[0] != want {
			t.Errorf("unreadable config: %+v, notes %q; want no warning and the note %q", lv, notes, want)
		}
	}
}

// config check judges daemon start only for an entry a command tree
// reaches: a role-less entry that none does (CheckCliConfig notes it)
// gets no launch warning, as command: would not give it a tree.
func TestConfigCheckSkipsEntriesWithNoCommandTree(t *testing.T) {
	withCleanRoleRegistry(t)
	root := configCheckRoot()
	entries := []ApiDetails{
		{Name: "external", BaseURL: "https://127.0.0.1:8999/api/v1", Pins: []string{pinOf("e")}},
	}
	if lv := launchWarnings(root, entries, ""); len(lv.warnings) != 0 || len(lv.elsewhere) != 0 {
		t.Errorf("an entry no tree reaches: %+v, want nothing", lv)
	}
}

// An instance with no config-file: gets the refusal daemon start gives
// it (daemonStartFlags) before its binary is looked at: it would start
// on the canonical daemon's config. A role's own entry needs none.
func TestConfigCheckRefusesAnInstanceWithoutConfigFile(t *testing.T) {
	withCleanRoleRegistry(t)
	dir := shortSockDir(t)
	good := filepath.Join(dir, "bin", "tdns-auth")
	executable(t, good, 0o755)
	withRoleBinaries(t, map[string]string{"auth": good})
	root := configCheckRoot()
	entries := []ApiDetails{
		{Name: "auth", Role: "auth", BaseURL: "https://127.0.0.1:8989/api/v1", Pins: []string{pinOf("a")}},
		{Name: "auth2", Role: "auth", BaseURL: "https://127.0.0.1:8990/api/v1", Pins: []string{pinOf("b")}, Command: good},
	}
	lv := launchWarnings(root, entries, "")
	if len(lv.warnings) != 1 || !strings.Contains(lv.warnings[0], `"auth2" has no config-file:`) {
		t.Fatalf("warnings %q, want the one refusal of auth2", lv.warnings)
	}
	checkWidth(t, "Warning: "+lv.warnings[0])
}

// An entry whose TCP address is a name, not an address, is this host's
// when its daemon config here lists that address, as daemon start, stop
// and restart take it (lifecycleSocketClient): judged. One its config
// does not list is not.
func TestConfigCheckJudgesANamedAddressItsConfigLists(t *testing.T) {
	withCleanRoleRegistry(t)
	dir := shortSockDir(t)
	missing := filepath.Join(dir, "nosuch", "tdns-auth")
	withRoleBinaries(t, map[string]string{"auth": missing})
	cfg := filepath.Join(dir, "tdns-auth.yaml")
	// A socket of its own: TestMain leaves no default one.
	writeFile(t, cfg, "service:\n   name: TDNS-AUTH\napiserver:\n   socket: "+filepath.Join(dir, "auth.sock")+
		"\n   addresses: [ ns1.example.net:8989 ]\n")
	root := configCheckRoot()
	entries := []ApiDetails{
		{Name: "auth", Role: "auth", BaseURL: "https://ns1.example.net:8989/api/v1", Pins: []string{pinOf("a")}, ConfigFile: cfg},
	}
	lv := launchWarnings(root, entries, "")
	if len(lv.warnings) != 1 || !strings.Contains(lv.warnings[0], "(from the auth role's default) does not exist.") {
		t.Errorf("listed name: warnings %q, want the missing binary", lv.warnings)
	}
	entries[0].BaseURL = "https://ns2.example.net:8989/api/v1"
	if lv := launchWarnings(root, entries, ""); len(lv.warnings) != 0 {
		t.Errorf("a name its config does not list: warnings %q, want none", lv.warnings)
	}
}

// config check names each entry that common.command no longer starts:
// one with no command: whose role's binary comes first, when the two
// differ. Not one with command:, nor one whose role has no binary (it
// still runs common.command), nor one whose role's binary is
// common.command itself.
func TestConfigCheckNamesEntriesCommonCommandNoLongerStarts(t *testing.T) {
	withCleanRoleRegistry(t)
	dir := shortSockDir(t)
	good := filepath.Join(dir, "bin", "tdns-auth")
	executable(t, good, 0o755)
	launcher := filepath.Join(dir, "launcher", "run-tdns")
	executable(t, launcher, 0o755)
	withRoleBinaries(t, map[string]string{"auth": good, "imr": ""})
	for _, f := range []string{"tdns-auth.yaml", "tdns-auth2.yaml"} {
		writeFile(t, filepath.Join(dir, f), logBlock+"service:\n   name: TDNS-AUTH\n")
	}
	listenUnix(t, filepath.Join(dir, "imr.sock"))
	root := configCheckRoot()
	entries := []ApiDetails{
		{Name: "auth", Role: "auth", ConfigFile: filepath.Join(dir, "tdns-auth.yaml")},
		{Name: "auth2", Role: "auth", ConfigFile: filepath.Join(dir, "tdns-auth2.yaml"), Command: good},
		{Name: "imr", Role: "imr", BaseURL: "unix://" + filepath.Join(dir, "imr.sock")},
	}
	common := launcher + " --debug"
	lv := launchWarnings(root, entries, common)
	want := "entry \"auth\" does not start with common.command; daemon start\nand restart run\n   " + good +
		"\n(from the auth role's default), which comes before the deprecated\ncommon.command, one command for every role. If this entry needs what\n" +
		"common.command ran, move it, arguments and all, to its command:;\notherwise remove common.command."
	if len(lv.warnings) != 1 || lv.warnings[0] != want {
		t.Errorf("warnings:\n%s\nwant:\n%s", strings.Join(lv.warnings, "\n--\n"), want)
	}
	for _, w := range lv.warnings {
		checkWidth(t, "Warning: "+w)
	}
	if lv := launchWarnings(root, entries[:1], good); len(lv.warnings) != 0 {
		t.Errorf("common.command is the role's binary: warnings %q, want none", lv.warnings)
	}
}

// The common.command warning is for every entry, on this host or
// another: one CLI config, and its common.command, may serve several
// hosts, and an entry of another host changes there as one here does.
// Its other launch warnings stay this host's: the missing role's binary
// is another host's business. An entry of another host whose binary its
// config's service.name picks, when that config does not read here, gets
// a note: config check on its own host judges it. An instance start
// refuses (no config-file:) gets no common.command warning, here or not:
// the refusal comes first, and the config-file: that fixes it may pick
// another binary.
func TestConfigCheckNamesCommonCommandEntriesOfOtherHosts(t *testing.T) {
	withCleanRoleRegistry(t)
	withCleanRoleDaemons(t)
	dir := shortSockDir(t)
	missing := filepath.Join(dir, "nosuch", "tdns-auth")
	launcher := filepath.Join(dir, "launcher", "run-tdns")
	executable(t, launcher, 0o755)
	withRoleBinaries(t, map[string]string{"auth": missing})
	d := roleDaemons["auth"]
	d.DefaultConfig = filepath.Join(dir, "etc", "tdns-auth.yaml") // not here
	roleDaemons["auth"] = d
	gone := filepath.Join(dir, "elsewhere")

	root := configCheckRoot()
	entries := []ApiDetails{
		// Another host's, by its TCP address, its config named for the
		// role's program: its binary is the role's, wherever it is.
		{Name: "auth", Role: "auth", BaseURL: "https://192.0.2.1:8989/api/v1", Pins: []string{pinOf("a")},
			ConfigFile: filepath.Join(gone, "tdns-auth.yaml")},
		// Over a local socket, neither it nor its config here.
		{Name: "auth2", Role: "auth", BaseURL: "unix://" + filepath.Join(gone, "auth2.sock"),
			ConfigFile: filepath.Join(gone, "tdns-auth2.yaml")},
		// A config named for no program: its service.name picks the
		// binary, and it is not here.
		{Name: "west", Role: "auth", BaseURL: "https://192.0.2.1:8990/api/v1", Pins: []string{pinOf("w")},
			ConfigFile: filepath.Join(gone, "west.yaml")},
		// Instances with no config-file:, of another host and of this one.
		{Name: "auth3", Role: "auth", BaseURL: "https://192.0.2.1:8991/api/v1", Pins: []string{pinOf("b")}},
		{Name: "auth4", Role: "auth", BaseURL: "https://127.0.0.1:8992/api/v1", Pins: []string{pinOf("c")}},
		// A command: of its own: nothing to say.
		{Name: "auth5", Role: "auth", BaseURL: "https://192.0.2.1:8993/api/v1", Pins: []string{pinOf("d")},
			ConfigFile: filepath.Join(gone, "tdns-auth5.yaml"), Command: launcher},
	}
	lv := launchWarnings(root, entries, launcher+" --debug")
	var warned []string
	for _, w := range lv.warnings {
		// The entry's name, the first quoted word.
		warned = append(warned, `"`+strings.Split(w, `"`)[1]+`"`)
		checkWidth(t, "Warning: "+w)
	}
	if got := strings.Join(warned, " "); got != `"auth" "auth2" "auth4"` {
		t.Errorf("warned about %s, want auth, auth2 and auth4:\n%s", got, strings.Join(lv.warnings, "\n--\n"))
	}
	for i, n := range []string{"auth", "auth2"} {
		if i >= len(lv.warnings) || !strings.HasPrefix(lv.warnings[i], `entry "`+n+`" does not start with common.command;`) ||
			!strings.Contains(lv.warnings[i], "\n   "+missing+"\n") {
			t.Errorf("%s: warnings\n%s\nwant the common.command warning naming %s", n, strings.Join(lv.warnings, "\n--\n"), missing)
		}
	}
	if len(lv.warnings) == 3 && !strings.Contains(lv.warnings[2], `"auth4" has no config-file:`) {
		t.Errorf("auth4: %q, want the refusal of an instance with no config-file:", lv.warnings[2])
	}
	want := []string{
		"not on this host, so whether daemon start can start them is not judged: auth2.",
		"not on this host, and the config that picks the binary does not read here, so the common.command change is not judged (run config check on their hosts): west.",
	}
	notes := lv.notes()
	if strings.Join(notes, "\n") != strings.Join(want, "\n") {
		t.Errorf("notes:\n%s\nwant:\n%s", strings.Join(notes, "\n"), strings.Join(want, "\n"))
	}
	for _, n := range notes {
		// As config check prints it.
		checkWidth(t, "Note: "+strings.Join(wrapText(n, 66), "\n      "))
	}

	// With no common.command there is nothing to judge for it: only the
	// refusal of the instance here, and the note of the socket elsewhere.
	lv = launchWarnings(root, entries, "")
	if len(lv.warnings) != 1 || !strings.Contains(lv.warnings[0], `"auth4" has no config-file:`) ||
		strings.Join(lv.notes(), "\n") != want[0] {
		t.Errorf("no common.command: warnings %q, notes %q; want the auth4 refusal and the note %q", lv.warnings, lv.notes(), want[0])
	}
}

// config check warns, as start and restart refuse, about an entry of
// this host whose config file is not there, though its name picks a
// binary that is (configFileProblem): the new daemon could not load it.
// So with an include: of it that is gone. One this user may not read,
// or whose include: he may not, gets the note to run config check as
// root.
func TestConfigCheckWarnsAboutAMissingConfigFile(t *testing.T) {
	withCleanRoleRegistry(t)
	dir := shortSockDir(t)
	good := filepath.Join(dir, "bin", "tdns-auth")
	executable(t, good, 0o755)
	withRoleBinaries(t, map[string]string{"auth": good})
	cfg := filepath.Join(dir, "tdns-auth2.yaml")
	root := configCheckRoot()
	entries := []ApiDetails{
		// On this host by its address; its config's name picks tdns-auth.
		{Name: "auth2", Role: "auth", BaseURL: "https://127.0.0.1:8990/api/v1", Pins: []string{pinOf("a")}, ConfigFile: cfg},
	}
	lv := launchWarnings(root, entries, "")
	want := "entry \"auth2\" cannot start its daemon: its config file\n   " + cfg + "\ndoes not exist.\n" + fixConfig
	if len(lv.warnings) != 1 || lv.warnings[0] != want || len(lv.notes()) != 0 {
		t.Errorf("missing config: warnings\n%s\nnotes %q\nwant:\n%s", strings.Join(lv.warnings, "\n--\n"), lv.notes(), want)
	}
	for _, w := range lv.warnings {
		checkWidth(t, "Warning: "+w)
	}

	writeFile(t, cfg, logBlock+"service:\n   name: TDNS-AUTH\n")
	if lv := launchWarnings(root, entries, ""); len(lv.warnings) != 0 || len(lv.notes()) != 0 {
		t.Errorf("config there: %+v, want nothing", lv)
	}
	// An include: of it that is gone: the daemon loads that too.
	inc := filepath.Join(dir, "auth2-inc.yaml")
	writeFile(t, cfg, "include:\n   - auth2-inc.yaml\n"+logBlock)
	lv = launchWarnings(root, entries, "")
	want = "entry \"auth2\" cannot start its daemon: its config file\n   " + cfg + "\nincludes\n   " + inc + "\nwhich does not exist.\n" + fixInclude
	if len(lv.warnings) != 1 || lv.warnings[0] != want || len(lv.notes()) != 0 {
		t.Errorf("missing include: warnings\n%s\nnotes %q\nwant:\n%s", strings.Join(lv.warnings, "\n--\n"), lv.notes(), want)
	}
	for _, w := range lv.warnings {
		checkWidth(t, "Warning: "+w)
	}
	writeFile(t, inc, "service:\n   name: TDNS-AUTH\n")
	if lv := launchWarnings(root, entries, ""); len(lv.warnings) != 0 || len(lv.notes()) != 0 {
		t.Errorf("include there: %+v, want nothing", lv)
	}
	// Root reads it anyway.
	if os.Geteuid() == 0 {
		return
	}
	// An include: this user may not read: the note, as for the file.
	if err := os.Chmod(inc, 0); err != nil {
		t.Fatal(err)
	}
	lv = launchWarnings(root, entries, "")
	if notes := lv.notes(); len(lv.warnings) != 0 || len(notes) != 1 || notes[0] != "config not readable, daemon start not judged (run as root): auth2." {
		t.Errorf("unreadable include: warnings %q, notes %q; want no warning and the note", lv.warnings, notes)
	}
	if err := os.Chmod(inc, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(cfg, 0); err != nil {
		t.Fatal(err)
	}
	lv = launchWarnings(root, entries, "")
	note := "config not readable, daemon start not judged (run as root): auth2."
	if notes := lv.notes(); len(lv.warnings) != 0 || len(notes) != 1 || notes[0] != note {
		t.Errorf("unreadable config: warnings %q, notes %q; want no warning and the note %q", lv.warnings, notes, note)
	}
}
