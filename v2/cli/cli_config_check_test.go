/*
 * Copyright (c) Johan Stenstam, johani@johani.org
 */
package cli

import (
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

	root := &cobra.Command{Use: ToolName}
	for _, r := range []string{"auth", "agent", "imr", "scanner"} {
		root.AddCommand(TagRole(&cobra.Command{Use: r}, r))
	}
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
	got := launchWarnings(root, entries, "")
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
	if got := launchWarnings(root, entries[4:5], good); len(got) != 0 {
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
	got = launchWarnings(root, signers, "")
	want = []string{
		"entry \"signer\" cannot start its daemon: the binary\n   " + filepath.Join(dir, "nosuch", "tdns-signer") + "\n(from the name of its config file) does not exist.\n" + fixDefault,
		"entry \"signer2\" cannot start its daemon: its config file\n   " + filepath.Join(dir, "signer.yaml") +
			"\nhas service.name TDNS-SIGNER: it is tdns-signer's config, and\nthe auth role's binary is tdns-auth.\nFix: set command: <path to tdns-signer> in the entry.",
	}
	if strings.Join(got, "\n--\n") != strings.Join(want, "\n--\n") {
		t.Errorf("signer warnings:\n%s\nwant:\n%s", strings.Join(got, "\n--\n"), strings.Join(want, "\n--\n"))
	}
	for _, w := range got {
		checkWidth(t, "Warning: "+w)
	}
}
