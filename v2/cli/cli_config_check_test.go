/*
 * Copyright (c) Johan Stenstam, johani@johani.org
 */
package cli

import (
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/spf13/cobra"
)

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

// config check judges only complete local entries whose commands can run:
// one with no command: (incomplete) or whose command:'s program is
// missing fails its verdict, with its fix, and gets no launch warning or
// note on top of that.
func TestConfigCheckSkipsEntriesItsVerdictFails(t *testing.T) {
	withCleanRoleRegistry(t)
	dir := shortSockDir(t)
	cfg := filepath.Join(dir, "tdns-auth.yaml")
	writeFile(t, cfg, logBlock+"service:\n   name: TDNS-AUTH\n")
	root := configCheckRoot()
	entries := []ApiDetails{
		{Name: "auth", Role: "auth", ConfigFile: cfg},
		{Name: "auth2", Role: "auth", ConfigFile: cfg, Command: filepath.Join(dir, "nosuch", "tdns-auth")},
	}
	if lv := launchWarnings(root, entries); len(lv.warnings) != 0 || len(lv.allNotes()) != 0 {
		t.Errorf("entries the verdict fails: warnings %q, notes %q; want none", lv.warnings, lv.allNotes())
	}
}

// config check judges an entry reached over a local socket only when its
// daemon plausibly runs on this host: its daemon config or its socket is
// here. A CLI config may list entries of daemons on other hosts: those get
// a note, not a warning. Nor is an entry judged whose config this user
// may not read: a note says to run config check as root.
func TestConfigCheckJudgesOnlyDaemonsOnThisHost(t *testing.T) {
	withCleanRoleRegistry(t)
	dir := shortSockDir(t)
	good := filepath.Join(dir, "bin", "tdns-auth")
	executable(t, good, 0o755)
	here := filepath.Join(dir, "tdns-auth.yaml")
	// No log: block: start would refuse it.
	writeFile(t, here, "service:\n   name: TDNS-AUTH\n")
	listenUnix(t, filepath.Join(dir, "auth3.sock"))
	gone := filepath.Join(dir, "elsewhere")

	root := configCheckRoot()
	entries := []ApiDetails{
		// Its config is here: judged, and warned about.
		{Name: "auth", Role: "auth", ConfigFile: here, Command: good},
		// Its config is not here: another host's daemon.
		{Name: "auth2", Role: "auth", ConfigFile: filepath.Join(gone, "tdns-auth2.yaml"), Command: good},
		// Its socket is here, though its config is not.
		{Name: "auth3", Role: "auth", BaseURL: "unix://" + filepath.Join(dir, "auth3.sock"), ConfigFile: filepath.Join(gone, "tdns-auth3.yaml"), Command: good},
		// Neither its socket nor its config is here.
		{Name: "auth4", Role: "auth", BaseURL: "unix://" + filepath.Join(dir, "auth4.sock"), ConfigFile: filepath.Join(gone, "tdns-auth4.yaml"), Command: good},
	}
	lv := launchWarnings(root, entries)
	var warned []string
	for _, w := range lv.warnings {
		warned = append(warned, strings.Fields(w)[1])
		checkWidth(t, "Warning: "+w)
	}
	if got := strings.Join(warned, " "); got != `"auth" "auth3"` {
		t.Errorf("warned about %s, want auth and auth3:\n%s", got, strings.Join(lv.warnings, "\n--\n"))
	}
	if got := strings.Join(lv.elsewhere, " "); got != "auth2 auth4" {
		t.Errorf("not on this host: %q, want auth2 auth4", got)
	}
	notes := lv.allNotes()
	want := "not on this host, so whether daemon start can start them is not judged: auth2, auth4."
	if len(notes) != 1 || notes[0] != want {
		t.Errorf("notes %q, want %q", notes, want)
	}
	for _, n := range notes {
		// As config check prints it.
		checkWidth(t, "Note: "+strings.Join(wrapText(n, 66), "\n      "))
	}

	// A config start would read that this user may not: a note, not a
	// warning. Root reads it anyway.
	if os.Geteuid() != 0 {
		unread := filepath.Join(dir, "west.yaml")
		writeFile(t, unread, "service:\n   name: TDNS-AUTH\n")
		if err := os.Chmod(unread, 0); err != nil {
			t.Fatal(err)
		}
		lv = launchWarnings(root, []ApiDetails{{Name: "west", Role: "auth", ConfigFile: unread, Command: good}})
		want := "config not readable, daemon start not judged (run as root): west."
		if notes := lv.allNotes(); len(lv.warnings) != 0 || len(notes) != 1 || notes[0] != want {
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
	if lv := launchWarnings(root, entries); len(lv.warnings) != 0 || len(lv.elsewhere) != 0 {
		t.Errorf("an entry no tree reaches: %+v, want nothing", lv)
	}
}

// An entry whose TCP address is a name, not an address, is this host's
// when its daemon config here lists that address, as daemon start, stop
// and restart take it (lifecycleSocketClient): judged. One its config
// does not list is not.
func TestConfigCheckJudgesANamedAddressItsConfigLists(t *testing.T) {
	withCleanRoleRegistry(t)
	dir := shortSockDir(t)
	good := filepath.Join(dir, "bin", "tdns-auth")
	executable(t, good, 0o755)
	cfg := filepath.Join(dir, "tdns-auth.yaml")
	// A socket of its own: TestMain leaves no default one. No log: block:
	// start would refuse it.
	writeFile(t, cfg, "service:\n   name: TDNS-AUTH\napiserver:\n   socket: "+filepath.Join(dir, "auth.sock")+
		"\n   addresses: [ ns1.example.net:8989 ]\n")
	root := configCheckRoot()
	entries := []ApiDetails{
		{Name: "auth", Role: "auth", BaseURL: "https://ns1.example.net:8989/api/v1", Pins: []string{pinOf("a")}, ConfigFile: cfg, Command: good},
	}
	lv := launchWarnings(root, entries)
	if len(lv.warnings) != 1 || !strings.Contains(lv.warnings[0], "does not set up the daemon's logging") {
		t.Errorf("listed name: warnings %q, want the config start would refuse", lv.warnings)
	}
	entries[0].BaseURL = "https://ns2.example.net:8989/api/v1"
	if lv := launchWarnings(root, entries); len(lv.warnings) != 0 || len(lv.allNotes()) != 0 {
		t.Errorf("a name its config does not list: %+v, want nothing", lv)
	}
}

// config check says what the daemon config of a complete local entry on
// this host says of the program that runs it (Johan, 2026-12-17): a note
// with the line to add when it has no service.binary; a warning naming
// both when service.binary is another program than the entry's command:,
// or is not an absolute path; nothing when the two are one program,
// through a symlink too, and the command: has arguments.
func TestConfigCheckJudgesServiceBinary(t *testing.T) {
	withCleanRoleRegistry(t)
	dir := shortSockDir(t)
	good := filepath.Join(dir, "libexec", "tdns-auth")
	executable(t, good, 0o755)
	other := filepath.Join(dir, "sbin", "tdns-auth")
	executable(t, other, 0o755)
	link := filepath.Join(dir, "bin", "tdns-auth")
	if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(good, link); err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(dir, "tdns-auth.yaml")
	root := configCheckRoot()
	entries := []ApiDetails{{Name: "auth", Role: "auth", ConfigFile: cfg, Command: good + " --debug"}}
	for _, tc := range []struct {
		name, binary  string
		warning, note string
	}{
		{"none", "", "", cfg + " (entry auth) has no service.binary; add binary: " + good + " under service:"},
		{"the same", good, "", ""},
		{"through a symlink", link, "", ""},
		{"another program", other, textAfter("Warning: ", "entry auth and its daemon config "+cfg+" name two programs:") +
			"\n   command:         " + good + "\n   service.binary:  " + other +
			"\nFix: correct the one that is wrong. daemon start runs the entry's\ncommand:; the daemon warns at start when service.binary is not the\nprogram running.", ""},
		{"relative", "libexec/tdns-auth", textAfter("Warning: ", "service.binary in "+cfg+" (entry auth) is not an absolute path:") +
			"\n   libexec/tdns-auth\nFix: make it the absolute path of the program that runs the daemon.", ""},
	} {
		body := logBlock + "service:\n   name: TDNS-AUTH\n"
		if tc.binary != "" {
			body += "   binary: " + tc.binary + "\n"
		}
		writeFile(t, cfg, body)
		lv := launchWarnings(root, entries)
		var wantW, wantN []string
		if tc.warning != "" {
			wantW = []string{tc.warning}
		}
		if tc.note != "" {
			wantN = []string{tc.note}
		}
		if !slices.Equal(lv.warnings, wantW) || !slices.Equal(lv.allNotes(), wantN) {
			t.Errorf("%s: warnings %q, notes %q\nwant %q, %q", tc.name, lv.warnings, lv.allNotes(), wantW, wantN)
		}
		for _, w := range lv.warnings {
			checkWidth(t, "Warning: "+w)
		}
		for _, n := range lv.allNotes() {
			checkWidth(t, "Note: "+strings.Join(wrapText(n, 66), "\n      "))
		}
	}
}

// A CLI config that still sets common.command gets a note that the CLI
// ignores it, and nothing more; one without it gets none.
func TestConfigCheckNotesThatCommonCommandIsIgnored(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "tdns-cli.yaml")
	writeFile(t, cfg, "common:\n   command: /usr/local/libexec/tdns-auth\n")
	want := "the CLI config has common.command, which the CLI ignores: daemon start and restart run only each entry's command:. Remove it."
	if got := commonCommandNote(cfg); got != want {
		t.Errorf("note %q, want %q", got, want)
	}
	checkWidth(t, "Note: "+strings.Join(wrapText(want, 66), "\n      "))
	writeFile(t, cfg, "apiservers: []\n")
	if got := commonCommandNote(cfg); got != "" {
		t.Errorf("no common.command: note %q, want none", got)
	}
}

// config check warns, as start and restart refuse, about an entry of
// this host whose config file is not there (configFileProblem): the new
// daemon could not load it. So with an include: of it that is gone. One
// this user may not read, or whose include: he may not, gets the note to
// run config check as root.
func TestConfigCheckWarnsAboutAMissingConfigFile(t *testing.T) {
	withCleanRoleRegistry(t)
	dir := shortSockDir(t)
	good := filepath.Join(dir, "bin", "tdns-auth")
	executable(t, good, 0o755)
	cfg := filepath.Join(dir, "tdns-auth2.yaml")
	root := configCheckRoot()
	entries := []ApiDetails{
		// On this host by its address.
		{Name: "auth2", Role: "auth", BaseURL: "https://127.0.0.1:8990/api/v1", Pins: []string{pinOf("a")}, ConfigFile: cfg, Command: good},
	}
	lv := launchWarnings(root, entries)
	want := "entry \"auth2\" cannot start its daemon: its config file\n   " + cfg + "\ndoes not exist.\n" + fixConfig
	if len(lv.warnings) != 1 || lv.warnings[0] != want || len(lv.allNotes()) != 0 {
		t.Errorf("missing config: warnings\n%s\nnotes %q\nwant:\n%s", strings.Join(lv.warnings, "\n--\n"), lv.allNotes(), want)
	}
	for _, w := range lv.warnings {
		checkWidth(t, "Warning: "+w)
	}

	service := "service:\n   name: TDNS-AUTH\n   binary: " + good + "\n"
	writeFile(t, cfg, logBlock+service)
	if lv := launchWarnings(root, entries); len(lv.warnings) != 0 || len(lv.allNotes()) != 0 {
		t.Errorf("config there: %+v, want nothing", lv)
	}
	// An include: of it that is gone: the daemon loads that too.
	inc := filepath.Join(dir, "auth2-inc.yaml")
	writeFile(t, cfg, "include:\n   - auth2-inc.yaml\n"+logBlock)
	lv = launchWarnings(root, entries)
	want = "entry \"auth2\" cannot start its daemon: its config file\n   " + cfg + "\nincludes\n   " + inc + "\nwhich does not exist.\n" + fixInclude
	if len(lv.warnings) != 1 || lv.warnings[0] != want || len(lv.allNotes()) != 0 {
		t.Errorf("missing include: warnings\n%s\nnotes %q\nwant:\n%s", strings.Join(lv.warnings, "\n--\n"), lv.allNotes(), want)
	}
	for _, w := range lv.warnings {
		checkWidth(t, "Warning: "+w)
	}
	// service.binary in the include: counts, as the daemon reads it.
	writeFile(t, inc, service)
	if lv := launchWarnings(root, entries); len(lv.warnings) != 0 || len(lv.allNotes()) != 0 {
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
	lv = launchWarnings(root, entries)
	note := "config not readable, daemon start not judged (run as root): auth2."
	if notes := lv.allNotes(); len(lv.warnings) != 0 || len(notes) != 1 || notes[0] != note {
		t.Errorf("unreadable include: warnings %q, notes %q; want no warning and the note", lv.warnings, notes)
	}
	if err := os.Chmod(inc, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(cfg, 0); err != nil {
		t.Fatal(err)
	}
	lv = launchWarnings(root, entries)
	if notes := lv.allNotes(); len(lv.warnings) != 0 || len(notes) != 1 || notes[0] != note {
		t.Errorf("unreadable config: warnings %q, notes %q; want no warning and the note %q", lv.warnings, notes, note)
	}
}
