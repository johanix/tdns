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
	for _, f := range []string{"tdns-auth.yaml", "tdns-auth3.yaml", "tdns-signer.yaml"} {
		writeFile(t, filepath.Join(dir, f), "service:\n   name: TDNS-AUTH\n")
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
	want := "not on this host, so daemon start is not judged: auth2, auth4, agent."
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
