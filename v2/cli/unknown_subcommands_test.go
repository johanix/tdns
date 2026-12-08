/*
 * Copyright (c) Johan Stenstam, johani@johani.org
 */
package cli

import (
	"bytes"
	"strings"
	"testing"

	"github.com/spf13/cobra"
)

// unknownTree is a small tool: auth, a parent with no Run, with ping and
// zone (a parent with no Run, with list); runs, a parent with a Run of its
// own, with sub; and a PersistentPreRun that records that it ran (in the
// tool it loads the CLI config).
func unknownTree(ran *[]string) *cobra.Command {
	rec := func(name string) func(*cobra.Command, []string) {
		return func(_ *cobra.Command, args []string) { *ran = append(*ran, name+" "+strings.Join(args, " ")) }
	}
	// SilenceErrors as tdns-cli's root has it (cobra.CheckErr prints the
	// error), and no SilenceUsage, which tdns-cli's root does not have:
	// the refusal itself keeps the usage screen out.
	root := &cobra.Command{Use: "tool", SilenceErrors: true,
		PersistentPreRun: rec("prerun"), Run: func(cmd *cobra.Command, _ []string) { _ = cmd.Help() }}
	auth := &cobra.Command{Use: "auth", Short: "the auth daemon"}
	zone := &cobra.Command{Use: "zone", Short: "zones"}
	zone.AddCommand(&cobra.Command{Use: "list", Short: "list them", Long: "Lists the zones.", Run: rec("list")})
	auth.AddCommand(&cobra.Command{Use: "ping", Short: "ping it", Run: rec("ping")}, zone)
	runs := &cobra.Command{Use: "runs", Short: "has a Run", Run: rec("runs")}
	runs.AddCommand(&cobra.Command{Use: "sub", Run: rec("sub")})
	root.AddCommand(auth, runs)
	return root
}

// An unknown subcommand under a parent with no Run is an error, with
// cobra's suggestions and no usage screen, before any PersistentPreRun (no
// CLI config needed); the parent alone, or with "help", prints its help, no
// error, and "help" with a subcommand that subcommand's. A parent with a
// Run of its own takes its arguments, and the root refuses an unknown
// command as cobra does.
func TestRejectUnknownSubcommands(t *testing.T) {
	// Words only that command's help has.
	const authHelp, zoneHelp, listHelp = "ping it", "list them", "Lists the zones."
	for _, tc := range []struct {
		args    []string
		err     string // "" for none
		help    string // the help printed: one of authHelp, zoneHelp, listHelp
		ran     string
		suggest string
	}{
		{args: []string{"auth", "nosuch"}, err: `unknown command "nosuch" for "tool auth"`},
		{args: []string{"auth", "zone", "lst"}, err: `unknown command "lst" for "tool auth zone"`, suggest: "\n\nDid you mean this?\n\tlist"},
		{args: []string{"auth", "png", "x"}, err: `unknown command "png" for "tool auth"`, suggest: "\n\nDid you mean this?\n\tping"},
		{args: []string{"auth"}, help: authHelp},
		{args: []string{"auth", "zone"}, help: zoneHelp},
		{args: []string{"auth", "help"}, help: authHelp},
		{args: []string{"auth", "help", "zone"}, help: zoneHelp},
		{args: []string{"auth", "help", "zone", "list"}, help: listHelp},
		{args: []string{"auth", "help", "zone", "nosuch"}, help: zoneHelp},
		{args: []string{"auth", "help", "nosuch"}, help: authHelp},
		{args: []string{"auth", "zone", "help", "list"}, help: listHelp},
		{args: []string{"auth", "ping"}, ran: "prerun |ping "},
		{args: []string{"auth", "zone", "list", "a"}, ran: "prerun a|list a"},
		{args: []string{"runs", "other"}, ran: "prerun other|runs other"},
		{args: []string{"nosuch"}, err: `unknown command "nosuch" for "tool"`},
	} {
		var ran []string
		root := unknownTree(&ran)
		RejectUnknownSubcommands(root)
		RejectUnknownSubcommands(root) // twice is harmless
		var out bytes.Buffer
		root.SetOut(&out)
		root.SetErr(&out)
		root.SetArgs(tc.args)
		err := root.Execute()
		what := strings.Join(tc.args, " ")
		switch {
		case tc.err != "":
			if err == nil || !strings.HasPrefix(err.Error(), tc.err) || !strings.HasSuffix(err.Error(), tc.err+tc.suggest) {
				t.Errorf("%s: error %v, want %q%q", what, err, tc.err, tc.suggest)
			}
			if len(ran) > 0 {
				t.Errorf("%s: ran %q before the refusal", what, ran)
			}
			if strings.Contains(out.String(), "Usage:") {
				t.Errorf("%s: printed the usage with the refusal:\n%s", what, out.String())
			}
		case tc.help != "":
			others := 0
			for _, h := range []string{authHelp, zoneHelp, listHelp} {
				if h != tc.help && strings.Contains(out.String(), h) {
					others++
				}
			}
			if err != nil || !strings.Contains(out.String(), tc.help) || others > 0 || len(ran) > 0 {
				t.Errorf("%s: error %v, ran %q, output:\n%s\nwant the help with %q and nothing run", what, err, ran, out.String(), tc.help)
			}
			// cmd's help is its own again: the parent alone, after it.
			if len(tc.args) > 2 && tc.args[1] == "help" {
				out.Reset()
				root.SetArgs(tc.args[:1])
				if err := root.Execute(); err != nil || !strings.Contains(out.String(), authHelp) || strings.Contains(out.String(), zoneHelp) {
					t.Errorf("%s, then %s: error %v, output:\n%s\nwant its own help", what, tc.args[0], err, out.String())
				}
			}
		default:
			if err != nil || strings.Join(ran, "|") != tc.ran {
				t.Errorf("%s: error %v, ran %q, want %q", what, err, strings.Join(ran, "|"), tc.ran)
			}
		}
	}
}
