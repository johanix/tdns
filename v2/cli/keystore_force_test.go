/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 *
 * --force of the single-key add/import is read from the command that runs
 * and does not outlive the run.
 */

package cli

import (
	"testing"

	"github.com/spf13/cobra"
)

func TestTakeSingleKeyForceReadsOwnFlagAndClearsIt(t *testing.T) {
	newCmd := func() *cobra.Command {
		c := &cobra.Command{Use: "add"}
		c.Flags().Bool("force", false, singleKeyForceHelp)
		return c
	}
	a, b := newCmd(), newCmd()
	if err := a.Flags().Set("force", "true"); err != nil {
		t.Fatal(err)
	}
	if takeSingleKeyForce(b) {
		t.Error("a command without --force read another command's --force")
	}
	if !takeSingleKeyForce(a) {
		t.Error("--force on the running command was not read")
	}
	if takeSingleKeyForce(a) {
		t.Error("--force was still set when the same command ran again")
	}
}
