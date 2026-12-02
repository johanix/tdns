/*
 * Copyright (c) 2024 Johan Stenstam, johani@johani.org
 */
package cli

import (
	"github.com/spf13/cobra"
)

// AuthCmd is the parent command for all auth-related commands
var AuthCmd = &cobra.Command{
	Use:   "auth",
	Short: "Interact with tdns-auth (authoritative) via API",
}

func init() {

	// Add ping and daemon commands to AuthCmd (NewPingCmd/DaemonCmd are defined elsewhere)
	AuthCmd.AddCommand(NewPingCmd("auth"))
	AuthCmd.AddCommand(NewDaemonCmd("auth"))
	AuthCmd.AddCommand(NewZoneCmd("auth"))
	// The DSYNC API scheme is a parent-side facility, so it hangs off auth
	// only. Unlike the keystore commands it embeds no algorithm list in its
	// help, so it needs no deferral until algorithms are registered.
	AuthCmd.AddCommand(NewDsyncApiCmd("auth"))
	// The controls of tdns-auth's built-in scanner: polling on and off.
	AuthCmd.AddCommand(NewAuthScannerCmd())
	// The query counters (tdns#1228).
	AuthCmd.AddCommand(NewAuthStatsCmd("auth"))

	// Keystore and truststore are wired by the binary's own init()
	// after the binary has registered its DNSSEC algorithms — the
	// keystore commands' --help text embeds the supported-algorithm
	// list at command-construction time, so deferring lets PQ
	// algorithms appear in --help. See cmdv2/cliv2/shared_cmds.go.
}
