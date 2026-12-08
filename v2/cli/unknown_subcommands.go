/*
 * Copyright (c) Johan Stenstam, johani@johani.org
 *
 * An unknown subcommand is an error, not a help screen.
 */
package cli

import (
	"fmt"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

// RejectUnknownSubcommands makes every command under root that has
// subcommands and no Run of its own refuse an unknown subcommand: "tdns-cli
// auth nosuch" exits 1 with "unknown command "nosuch" for "tdns-cli auth"",
// and cobra's suggestions if it has any. The parent alone ("tdns-cli auth"),
// or with "help", still prints its help and exits 0; "help" and a
// subcommand ("tdns-cli auth help zone") print the subcommand's help, as
// "tdns-cli help auth zone" does. Commands with a Run of
// their own are left alone: they take their arguments. So is root, where
// cobra itself refuses an unknown command.
//
// cobra answers a parent with no Run by printing its help, an unknown word
// after it included, and the exit status is 0: a script or an operator
// cannot tell a typo from a command that worked. cobra decides that before
// it validates the arguments, so such a parent gets an argument check that
// refuses any word, and a RunE so that the check is reached. Both run before
// any PersistentPreRun: neither the refusal nor the help needs a CLI config.
//
// Call it once the tree is complete (instance trees, show-cmds), from the
// binary's Execute path. Calling it again is harmless.
func RejectUnknownSubcommands(root *cobra.Command) {
	for _, c := range root.Commands() {
		rejectUnknownSubcommands(c)
	}
}

func rejectUnknownSubcommands(c *cobra.Command) {
	if !c.HasSubCommands() {
		return
	}
	if c.Run == nil && c.RunE == nil {
		c.Args = unknownSubcommand
		// Never reached with a word (the check refuses it) or without one
		// (the check asks for the help): it makes c runnable, which is what
		// gets the check run.
		c.RunE = func(cmd *cobra.Command, args []string) error { return pflag.ErrHelp }
	}
	for _, sub := range c.Commands() {
		rejectUnknownSubcommands(sub)
	}
}

// unknownSubcommand is the argument check of a parent with no Run of its
// own: no word, or "help", is its help (pflag.ErrHelp, which cobra answers
// with the help and exit 0), and "help" followed by the words of a
// subcommand is that subcommand's (helpOf); a word that names none after
// "help" is the parent's. Any other word is an unknown subcommand.
func unknownSubcommand(cmd *cobra.Command, args []string) error {
	if len(args) == 0 {
		return pflag.ErrHelp
	}
	if args[0] == "help" {
		if target, _, err := cmd.Find(args[1:]); err == nil && target != cmd {
			helpOf(cmd, target)
		}
		return pflag.ErrHelp
	}
	// The error says it all: no usage screen after it.
	cmd.SilenceUsage = true
	return fmt.Errorf("unknown command %q for %q%s", args[0], cmd.CommandPath(), suggestionsFor(cmd, args[0]))
}

// helpOf makes the help cobra prints for cmd, once its argument check has
// returned pflag.ErrHelp, target's help: cobra prints the help of the
// command it ran, and the check has no other way to name another. Once:
// cmd's help is its own again after it.
func helpOf(cmd, target *cobra.Command) {
	help := cmd.HelpFunc()
	cmd.SetHelpFunc(func(_ *cobra.Command, args []string) {
		cmd.SetHelpFunc(help)
		help(target, args)
	})
}

// suggestionsFor is cobra's "Did you mean this?" for typed, as cobra gives
// it for an unknown command at the root: "" when there is none.
func suggestionsFor(cmd *cobra.Command, typed string) string {
	if cmd.DisableSuggestions {
		return ""
	}
	if cmd.SuggestionsMinimumDistance <= 0 {
		cmd.SuggestionsMinimumDistance = 2
	}
	s := cmd.SuggestionsFor(typed)
	if len(s) == 0 {
		return ""
	}
	return "\n\nDid you mean this?\n\t" + strings.Join(s, "\n\t")
}
