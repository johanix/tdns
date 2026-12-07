/*
 * Copyright (c) Johan Stenstam, johani@johani.org
 */
package main

import (
	cli "github.com/johanix/tdns/v2/cli"
)

// NOTE: this file is deliberately a near-copy of cmdv2/oldcli/shared_cmds.go.
// The parallel-binary strategy accepts the duplication (see
// docs/2026-09-07-cli-multi-instance-design.md); what it does NOT accept is
// silent drift. A command added to one and not the other reaches `auth` on one
// binary and not the other, with no compile error.
//
// TestInstanceTreeMatchesCanonicalAuthTree (cmdv2/cli) catches the case that
// matters -- a command on the canonical tree but on no instance tree. Adding a
// command here means adding it there too.
//
// One difference is deliberate: tdns-oldcli has 'auth stop', tdns-cli does
// not (see the note in init() below).

func init() {
	// From ../../v2/cli/db_cmds.go: per-daemon factory; both auth and agent
	// have their own SQLite DB so each gets its own 'db init' command.
	cli.AuthCmd.AddCommand(cli.NewDbCmd("auth"))
	cli.AgentCmd.AddCommand(cli.NewDbCmd("agent"))

	// Note: 'auth ping' is already wired in v2/cli/auth_cmds.go init().

	// From ../../v2/cli/report.go: 'auth report' — reports are an
	// auth-daemon concern (CDS/CSYNC/error reports about a zone).
	cli.AuthCmd.AddCommand(cli.ReportCmd)

	// Note: 'auth daemon' is already wired in v2/cli/auth_cmds.go init().
	cli.AgentCmd.AddCommand(cli.NewDaemonCmd("agent"))

	// From ../../v2/cli/ddns_cmds.go: 'auth ddns' and 'auth del' —
	// DDNS update protocol + delegation-sync are auth-daemon concerns.
	cli.AuthCmd.AddCommand(cli.DdnsCmd, cli.DelCmd)

	// From ../../v2/cli/debug_cmds.go:
	cli.AuthCmd.AddCommand(cli.NewDebugCmd("auth"))
	cli.AgentCmd.AddCommand(cli.NewDebugCmd("agent"))

	// Keystore and truststore are wired here (not in v2/cli's
	// auth_cmds.go init) so the algorithm list embedded in their
	// --help text reflects the PQ algorithms this binary registered
	// in its own init() above.
	cli.AuthCmd.AddCommand(cli.NewKeystoreCmd("auth"))
	cli.AuthCmd.AddCommand(cli.NewTruststoreCmd("auth"))
	cli.AgentCmd.AddCommand(cli.NewKeystoreCmd("agent"))
	cli.AgentCmd.AddCommand(cli.NewTruststoreCmd("agent"))

	// From ../../v2/cli/dsync_cmds.go: 'imr dsync-query' — DSYNC discovery
	// resolves via the IMR resolver, so it sits under the imr daemon parent.
	cli.ImrCmd.AddCommand(cli.DsyncDiscoveryCmd)

	// From ../../v2/cli/config_cmds.go:
	cli.AuthCmd.AddCommand(cli.NewConfigCmd("auth"))
	cli.AgentCmd.AddCommand(cli.NewConfigCmd("agent"))

	// From ../../v2/cli/generate_cmds.go: daemon-agnostic record syntax helpers
	cli.UtilCmd.AddCommand(cli.GenerateCmd)

	// Offline PKI provisioning for XoT/TLS (docs/2026-07-21-pkix-cert-
	// tooling-design.md). Top-level: it is daemon-agnostic and needs no
	// config or API (root.go skips init for the cert subtree).
	rootCmd.AddCommand(cli.CertCmd)

	// From ../../v2/cli/notify_cmds.go: 'auth notify' — sends NOTIFY
	// (CDS/CSYNC/DNSKEY) toward the parent or signer, an auth-daemon op.
	cli.AuthCmd.AddCommand(cli.NotifyCmd)

	// No 'auth stop' here, unlike tdns-oldcli: 'auth daemon stop' (from
	// NewDaemonCmd) sends the same stop command, says when the daemon is not
	// running, and uses the daemon's local admin socket when the entry has no
	// usable client. Every daemon tree in tdns-cli stops with 'daemon stop'
	// alone (TestNoTopLevelStop).

	// From ../../v2/cli/combiner_cmds.go:
	//	rootCmd.AddCommand(cli.CombinerCmd)

	// From ../../v2/cli/agent_cmds.go:
	rootCmd.AddCommand(cli.AgentCmd)

	// JOSE/JWT keys CLI moved to tdns-mp/v2/cli and tdns-mp/cmd/mpcli;
	// plain tdns-cli no longer carries those commands. See tdns-mp PR #27.

	// ZoneCmd is now under AuthCmd (wired in cli/auth_cmds.go init).
	// Agent uses cli.NewAgentZoneCmd (wired in cli/agent_zone_cmds.go init, and
	// once more per agent instance by cli.NewAgentTree).
	// Combiner uses combinerZoneCmd (wired in cli/legacy_combiner_edits_cmds.go).

	// From ../../v2/cli/base32_cmds.go: daemon-agnostic encode/decode helper
	cli.UtilCmd.AddCommand(cli.Base32Cmd)

	// From ../../v2/cli/scanner_cmds.go:
	rootCmd.AddCommand(cli.ScannerCmd)

	// From ../../v2/cli/imr_cmds.go:
	rootCmd.AddCommand(cli.ImrCmd)

	// From ../../v2/cli/auth_cmds.go:
	rootCmd.AddCommand(cli.AuthCmd)

	// Synthetic 'util' parent itself (must be added once, after children).
	rootCmd.AddCommand(cli.UtilCmd)

	// distrib_cmds.go and transaction_cmds.go live in tdns-mp/v2/cli;
	// their endpoints are only served by mp daemons, so they are wired
	// in from mpcli, not here.

	rootCmd.AddCommand(cli.VersionCmd)
}
