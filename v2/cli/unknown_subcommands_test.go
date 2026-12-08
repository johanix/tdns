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
	root := &cobra.Command{Use: "tool", SilenceErrors: true, SilenceUsage: true,
		PersistentPreRun: rec("prerun"), Run: func(cmd *cobra.Command, _ []string) { _ = cmd.Help() }}
	auth := &cobra.Command{Use: "auth", Short: "the auth daemon"}
	zone := &cobra.Command{Use: "zone", Short: "zones"}
	zone.AddCommand(&cobra.Command{Use: "list", Short: "list them", Run: rec("list")})
	auth.AddCommand(&cobra.Command{Use: "ping", Short: "ping it", Run: rec("ping")}, zone)
	runs := &cobra.Command{Use: "runs", Short: "has a Run", Run: rec("runs")}
	runs.AddCommand(&cobra.Command{Use: "sub", Run: rec("sub")})
	root.AddCommand(auth, runs)
	return root
}

// An unknown subcommand under a parent with no Run is an error, with
// cobra's suggestions, before any PersistentPreRun (no CLI config needed);
// the parent alone, or with "help", prints its help, no error. A parent
// with a Run of its own takes its arguments, and the root refuses an
// unknown command as cobra does.
func TestRejectUnknownSubcommands(t *testing.T) {
	for _, tc := range []struct {
		args    []string
		err     string // "" for none
		help    bool
		ran     string
		suggest string
	}{
		{args: []string{"auth", "nosuch"}, err: `unknown command "nosuch" for "tool auth"`},
		{args: []string{"auth", "zone", "lst"}, err: `unknown command "lst" for "tool auth zone"`, suggest: "\n\nDid you mean this?\n\tlist"},
		{args: []string{"auth", "png", "x"}, err: `unknown command "png" for "tool auth"`, suggest: "\n\nDid you mean this?\n\tping"},
		{args: []string{"auth"}, help: true},
		{args: []string{"auth", "zone"}, help: true},
		{args: []string{"auth", "help"}, help: true},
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
		case tc.help:
			if err != nil || !strings.Contains(out.String(), "Available Commands:") || len(ran) > 0 {
				t.Errorf("%s: error %v, ran %q, output:\n%s\nwant the help and nothing run", what, err, ran, out.String())
			}
		default:
			if err != nil || strings.Join(ran, "|") != tc.ran {
				t.Errorf("%s: error %v, ran %q, want %q", what, err, strings.Join(ran, "|"), tc.ran)
			}
		}
	}
}
