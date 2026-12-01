/*
 * Copyright (c) Johan Stenstam, johani@johani.org
 */
package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	tdns "github.com/johanix/tdns/v2"
	"github.com/miekg/dns"
	"github.com/ryanuber/columnize"
	"github.com/spf13/cobra"
)

// peerConfAddrsString joins the .Addr value of each PeerConf with commas,
// for compact display of notify peers in the zone listing.
func peerConfAddrsString(peers []tdns.PeerConf) string {
	addrs := make([]string, 0, len(peers))
	for _, p := range peers {
		addrs = append(addrs, p.Addr)
	}
	return strings.Join(addrs, ",")
}

// NewZoneCmd returns a fresh "zone" command tree bound to the given
// role. Additional subcommands may be attached via extras — used by
// tdns-mp to inject signer-specific mplist under the signer's tree.
// NewZoneProxyKeyCmd returns a FRESH "proxy-key" command bound to one role.
//
// A constructor rather than a shared package-level command: one *cobra.Command
// attached to two parents reports the wrong command path under one of them, so
// every attachment point needs its own instance.
//
// Exported because the agent's zone subtree is built by hand in
// agent_zone_cmds.go and has to attach this too. parentsync-proxy is valid
// ONLY on a tdns-agent secondary, so the agent is the role the command exists
// for -- and it was reachable only through "auth", while the operator guide
// tells the reader to run it against the agent.
//
// Hidden and deprecated (#790): "zone parentsync status" prints the same report
// for a parentsync-proxy zone, beside the state of every other scheme. It stays
// so that anything already running it keeps working; the deprecation notice
// goes to stderr, so its output is unchanged.
func NewZoneProxyKeyCmd(role string) *cobra.Command {
	c := &cobra.Command{
		Use:        "proxy-key",
		Short:      "Show the parentsync-proxy UPDATE state and the KEY to publish at the primary",
		Hidden:     true,
		Deprecated: `use "zone parentsync status", which prints this report for a parentsync-proxy zone`,
		Long: `For a zone with the parentsync-proxy option (a tdns-agent acting as a
secondary for a DSYNC-unaware primary), report whether the agent can proxy
DNS UPDATEs to the parent, and print the exact records to serve at the primary
apex: the agent's KEY RR, an HSYNCPARAM pubkey flag, and, until the records
are served, the HSYNCPARAM again in RFC 3597 form for a primary that cannot
parse the private type.

The KEY and HSYNCPARAM are printed in every state, so that what the agent
holds can be compared against what the primary actually serves — including in
ready, where the two are supposed to agree and the RFC 3597 form is left out.
In foreign-key the KEY found at the apex is listed alongside them.
States: update-unsupported / ready / foreign-key / waiting-for-key.

It changes nothing on the zone, with one exception: in waiting-for-key, if the
agent holds no SIG(0) key for the zone, it generates one -- as the agent's next
sync would -- so that there are records to print.

Deprecated: "zone parentsync status" prints this report, together with the
state of every other configured scheme.`,
		Run: func(cmd *cobra.Command, args []string) {
			RunZoneProxyKey(role)
		},
	}
	c.Flags().StringVarP(&tdns.Globals.Zonename, "zone", "z", "", "Zone to report proxy-key state for")
	c.MarkFlagRequired("zone")
	return c
}

func NewZoneCmd(role string, extras ...*cobra.Command) *cobra.Command {
	c := &cobra.Command{
		Use:   "zone",
		Short: "Prefix command, not usable by itself",
	}
	c.PersistentFlags().BoolVarP(&force, "force", "F", false, "force operation")

	list := &cobra.Command{
		Use:   "list",
		Short: "List configured zones",
		Run:   func(cmd *cobra.Command, args []string) { RunZoneList(role, args) },
	}
	list.Flags().BoolVarP(&showfile, "file", "f", false, "Show zone input file")
	list.Flags().BoolVarP(&shownotify, "notify", "N", false, "Show zone downstream notify addresses")
	list.Flags().BoolVarP(&showprimary, "primary", "P", false, "Show zone primary nameserver")

	desc := &cobra.Command{
		Use:   "desc",
		Short: "Describe a single zone in full, including DNSSEC applied-policy state and policy detail",
		Long: `Print a detailed, multi-line record for one zone: everything "zone list -v"
shows (type, store, options, primaries, notify, error/warning state, effective
DNSSEC policy and override info) plus two DNSSEC sections not otherwise visible
from the CLI:

  1. the last-applied policy record recorded in the keystore (applied policy
     name, source config|command, and when it was applied); and
  2. the currently-bound policy's detail — mode, KSK/ZSK (or CSK) algorithms,
     key lifetimes and RRSIG validity.

An unsigned zone or an unresolvable policy degrades gracefully rather than
failing. Does not change anything; read-only.`,
		Run: func(cmd *cobra.Command, args []string) { RunZoneDesc(role, args) },
	}
	desc.Flags().StringVarP(&tdns.Globals.Zonename, "zone", "z", "", "Zone to describe")
	desc.MarkFlagRequired("zone")

	reload := &cobra.Command{
		Use:   "reload",
		Short: "Request re-loading a zone",
		Run:   func(cmd *cobra.Command, args []string) { RunZoneReload(role, args) },
	}
	reload.Flags().BoolVarP(&showError, "error", "e", false, "wait for reload to complete and report any parse errors")
	reload.Flags().StringVar(&errorTimeout, "timeout", "10s", "how long to wait for reload when --error is set (e.g. 10s, 2m)")

	sign := &cobra.Command{
		Use:   "sign",
		Short: "Request signing of a zone (additive: cover gaps with active keys)",
		Run: func(cmd *cobra.Command, args []string) {
			runZoneSimpleCmd(role, "sign-zone")
		},
	}

	resign := &cobra.Command{
		Use:   "resign",
		Short: "Re-sign zone from scratch with currently-active keys (drops all existing RRSIGs)",
		Run: func(cmd *cobra.Command, args []string) {
			runZoneSimpleCmd(role, "resign-zone")
		},
	}

	write := &cobra.Command{
		Use:   "write",
		Short: "Write a zone to disk",
		Run:   func(cmd *cobra.Command, args []string) { RunZoneWrite(role, args) },
	}

	// "sync" is the name an operator coming from bind9 reaches for (rndc sync).
	// The server already treats it as an alias for write-zone; this exposes it,
	// which the CLI had never done -- so the documented command did not exist.
	sync := &cobra.Command{
		Use:   "sync",
		Short: "Spool the zone out to disk (alias for write, no freeze/thaw)",
		Long: `Write the zone's current content to its file, without freezing it.

Identical to "zone write". Both fold any persisted change deltas into the file
and drop them, so the file becomes the whole truth again.

Use "zone freeze" instead when you want the file to be authoritative and
updates refused until you thaw.`,
		Run: func(cmd *cobra.Command, args []string) { RunZoneSync(role, args) },
	}

	freeze := &cobra.Command{
		Use:   "freeze",
		Short: "Freeze a zone (i.e. stop accepting DDNS updates to the zone data)",
		Run: func(cmd *cobra.Command, args []string) {
			runZoneSimpleCmd(role, "freeze")
		},
	}

	thaw := &cobra.Command{
		Use:   "thaw",
		Short: "Thaw a zone (i.e. accept DDNS updates to the zone data again)",
		Run: func(cmd *cobra.Command, args []string) {
			runZoneSimpleCmd(role, "thaw")
		},
	}

	bump := &cobra.Command{
		Use:   "bump",
		Short: "Bump SOA serial and epoch (if any) in the daemon's version of the zone",
		Run:   func(cmd *cobra.Command, args []string) { RunZoneBump(role, args) },
	}

	var setPolicyName string
	setPolicy := &cobra.Command{
		Use:   "policy-set",
		Short: "Set a zone's DNSSEC policy at runtime (persists as an override, not in YAML)",
		Long: `Apply a DNSSEC policy to a zone in the running server. The change is stored
as a per-zone override in the keystore and survives restart, but does NOT
update the zone's dnssecpolicy in the YAML config — update that separately
to make the new policy the permanent base. If the new policy uses different
key algorithms, the old keys are retired (their signatures kept until the
KeyStateWorker removes them) and new keys take over; the zone stays signed
throughout.`,
		Run: func(cmd *cobra.Command, args []string) {
			RunZoneSetPolicy(role, setPolicyName)
		},
	}
	setPolicy.Flags().StringVarP(&tdns.Globals.Zonename, "zone", "z", "", "Zone to set the DNSSEC policy for")
	setPolicy.Flags().StringVarP(&setPolicyName, "policy", "p", "", "DNSSEC policy name to apply")
	setPolicy.MarkFlagRequired("zone")
	setPolicy.MarkFlagRequired("policy")

	var policyResetConfirm bool
	policyReset := &cobra.Command{
		Use:   "policy-reset",
		Short: "Reset a zone's DNSSEC keys to its config policy, per role (dry-run without --confirm)",
		Long: `Force a zone onto its config dnssecpolicy: for each key role whose algorithm no
longer matches config, drop and regenerate that role's keys and re-sign; any
role whose algorithm is already correct is kept. It also clears the runtime
override and records the config policy as applied.

This is a break-glass tool for test/lab zones. It exists because an abrupt
policy switch that changes a KSK/ZSK algorithm is otherwise refused (that needs
a key rollover that is not built). If the KSK algorithm changes it BREAKS THE
CHAIN OF TRUST: the parent DS will not match the new KSK until you re-publish it
(a ZSK-only change keeps the KSK and the DS). NOT for production.

Run WITHOUT --confirm for a DRY RUN that previews what it would do (which roles
would roll, whether the parent DS would break) and changes nothing; add
--confirm to apply. A single --zone only (no wildcards, no bulk).`,
		Run: func(cmd *cobra.Command, args []string) {
			RunZoneResetPolicy(role, policyResetConfirm)
		},
	}
	policyReset.Flags().StringVarP(&tdns.Globals.Zonename, "zone", "z", "", "Zone to reset the DNSSEC policy for")
	policyReset.Flags().BoolVar(&policyResetConfirm, "confirm", false, "Apply the reset; without it the command is a dry-run that only previews what would happen")
	policyReset.MarkFlagRequired("zone")

	proxyKey := NewZoneProxyKeyCmd(role)

	nsec := &cobra.Command{
		Use:   "nsec",
		Short: "Prefix command, not usable by itself",
	}
	nsecShow := &cobra.Command{
		Use:   "show",
		Short: "Show the NSEC chain for a zone",
		Run: func(cmd *cobra.Command, args []string) {
			runZoneShowNsec(role)
		},
	}
	nsec.AddCommand(nsecShow)

	// `zone dnssec`: every DNSSEC operation for a zone — signing, policy, and
	// automated rollover. auto-rollover + policy-change moved here from
	// `keystore dnssec` (they act on a zone's signing state, not on key
	// material); policy-set/sign/resign/nsec moved down from the top-level
	// `zone` tree so all DNSSEC verbs live together.
	dnssecCmd := &cobra.Command{
		Use:   "dnssec",
		Short: "Zone DNSSEC operations: signing, policy, and automated rollover",
	}
	dnssecCmd.AddCommand(setPolicy, policyReset, newAutoRolloverPolicyChangeCmd(), newAutoRolloverCmd(role),
		sign, resign, nsec)

	c.AddCommand(list, desc, dnssecCmd, reload, bump, write, sync, freeze, thaw, proxyKey)
	c.AddCommand(newZoneDynamicCmds(role)...)
	// Role-independent extras attached to every zone tree. Each is built
	// fresh so the command pointer is unique per NewZoneCmd invocation.
	dsyncCmd := newZoneDsyncCmd(role)
	dsyncCmd.Hidden = true
	c.AddCommand(newZoneReadFakeCmd(), newZoneUpdateCmd(role), dsyncCmd, newZoneParentSyncCmd(role), newZoneChildSyncCmd(role))
	// The delta journal's operator surface. Under "zone", not under
	// "zone update": it inspects and manages what is stored about the zone,
	// which is not a way of changing the zone's content.
	AttachZoneJournalCmds(c, role)
	// Likewise for ZONEMD: it inspects and verifies what the zone asserts
	// about itself, rather than changing the zone.
	AttachZoneZonemdCmds(c, role)
	// The read half of "zone update": what the parent holds for a child.
	AttachZoneDelegationCmds(c, role)
	// ...and for an ordinary name in the zone.
	AttachZoneNameCmds(c, role)
	for _, e := range extras {
		c.AddCommand(e)
	}
	return c
}

// newZoneDynamicCmds returns FRESH add, delete, modify and list-dynamic
// commands bound to one role: the runtime management of dynamic
// (API-managed) zones.
//
// A constructor of its own because the agent's zone subtree is built by hand
// in agent_zone_cmds.go and attaches these too. The daemon serves the verbs
// on /zone for every app type, and the dynamiczones config decides which
// zone types a daemon accepts, so they always worked against tdns-agent --
// there was just no command for it. A new set per call: a *cobra.Command
// records its parent and cannot have two, and each set has its own flag
// variables.
func newZoneDynamicCmds(role string) []*cobra.Command {
	// Dynamic-zones management (add/delete/modify/list-dynamic). No --store
	// flag: dynamic zones are map-only. The --tsig-* flags are accepted now but
	// inert in Improvement 1 (a non-NOKEY key is rejected server-side).
	var dzPrimaryKey, dzTsigName, dzTsigSecret, dzTsigSecretFile, dzTsigAlgo string
	var dzTransferSrc []string
	var dzZoneType, dzTemplate string
	var dzClearTemplate, dzKeepKeys bool
	var dzPrimaries, dzOptions []string

	add := &cobra.Command{
		Use:   "add",
		Short: "Add a dynamic zone at runtime: secondary, or template-constrained primary (persists across restart)",
		Run: func(cmd *cobra.Command, args []string) {
			// --primaries is required for secondaries (the pre-primary
			// MarkFlagRequired behavior) and refused server-side for
			// primaries. A primary needs a template, but the server may have
			// a default one (dynamiczones.dynamic.default-template), so that
			// check is the server's.
			switch strings.ToLower(dzZoneType) {
			case "", "secondary":
				if len(dzPrimaries) == 0 {
					fmt.Println("Error: a secondary zone requires --primaries")
					os.Exit(1)
				}
			}
			RunZoneAdd(role, dzZoneType, dzTemplate, dzPrimaries, dzPrimaryKey, dzOptions, dzTsigName, dzTsigSecret, dzTsigSecretFile, dzTsigAlgo, dzTransferSrc)
		},
	}
	add.Flags().StringVarP(&tdns.Globals.Zonename, "zone", "z", "", "Zone to add")
	add.Flags().StringVar(&dzZoneType, "type", "secondary", "Zone type: secondary (default) or primary (needs a template: --template, or the server's default-template for primaries)")
	add.Flags().StringVar(&dzTemplate, "template", "", "Config template (must carry dynamiczones: true): a primary's whole config, a secondary's outbound settings (downstreams, notify). Default: the server's default-template for the zone type")
	add.Flags().StringSliceVar(&dzPrimaries, "primaries", nil, "Primary (upstream) addresses [host:port], comma-separated (secondary zones)")
	add.Flags().StringVar(&dzPrimaryKey, "primary-key", tdns.NOKEY, "Primary TSIG key name applied to all primaries (NOKEY for none)")
	add.Flags().StringSliceVar(&dzOptions, "options", nil, "Zone options (comma-separated; secondary zones — primaries take options from the template)")
	add.Flags().StringVar(&dzTsigName, "tsig-name", "", "Inline TSIG key name; created in keystore if absent and applied to keyless primaries (secondary) or keyless downstreams (primary)")
	add.Flags().StringVar(&dzTsigSecretFile, "tsig-secret-file", "", "File containing the inline TSIG secret (base64); preferred over --tsig-secret")
	add.Flags().StringVar(&dzTsigSecret, "tsig-secret", "", "Inline TSIG secret (base64). WARNING: visible in shell history / process list; prefer --tsig-secret-file")
	add.Flags().StringVar(&dzTsigAlgo, "tsig-algo", "", "Inline TSIG algorithm (default hmac-sha256)")
	add.Flags().StringSliceVar(&dzTransferSrc, "transfer-src", nil,
		"Source address(es) to bind for this zone's outbound transfers (IP only, one per family)")
	add.MarkFlagRequired("zone")

	del := &cobra.Command{
		Use:   "delete",
		Short: "Delete a dynamic (API-managed) zone, with its DNSSEC and SIG(0) keys",
		Run: func(cmd *cobra.Command, args []string) {
			RunZoneDelete(role, dzKeepKeys)
		},
	}
	del.Flags().StringVarP(&tdns.Globals.Zonename, "zone", "z", "", "Zone to delete")
	del.Flags().BoolVar(&dzKeepKeys, "keep-keys", false, "Keep the zone's DNSSEC and SIG(0) keys in the keystore, for a re-add of the zone to take back (default: delete them with the zone)")
	del.MarkFlagRequired("zone")

	modify := &cobra.Command{
		Use:   "modify",
		Short: "Modify a dynamic (API-managed) zone's primary, options or template",
		Run: func(cmd *cobra.Command, args []string) {
			if dzClearTemplate && dzTemplate != "" {
				fmt.Println("Error: use --template or --clear-template, not both")
				os.Exit(1)
			}
			RunZoneModify(role, dzPrimaries, dzPrimaryKey, dzOptions, dzTsigName, dzTsigSecret, dzTsigSecretFile, dzTsigAlgo, dzTransferSrc, dzTemplate, dzClearTemplate)
		},
	}
	modify.Flags().StringVarP(&tdns.Globals.Zonename, "zone", "z", "", "Zone to modify")
	modify.Flags().StringSliceVar(&dzPrimaries, "primaries", nil, "New primary (upstream) addresses [host:port], comma-separated")
	modify.Flags().StringVar(&dzPrimaryKey, "primary-key", tdns.NOKEY, "New primary TSIG key name applied to all primaries (NOKEY for none)")
	modify.Flags().StringSliceVar(&dzOptions, "options", nil, "Zone options (comma-separated)")
	modify.Flags().StringVar(&dzTsigName, "tsig-name", "", "Inline TSIG key name; created in keystore if absent (existing keys cannot be rotated here)")
	modify.Flags().StringVar(&dzTsigSecretFile, "tsig-secret-file", "", "File containing the inline TSIG secret (base64); preferred over --tsig-secret")
	modify.Flags().StringVar(&dzTsigSecret, "tsig-secret", "", "Inline TSIG secret (base64). WARNING: visible in shell history / process list; prefer --tsig-secret-file")
	modify.Flags().StringVar(&dzTsigAlgo, "tsig-algo", "", "Inline TSIG algorithm (default hmac-sha256)")
	// Unset leaves the zone's current value alone; --transfer-src="" clears it.
	modify.Flags().StringSliceVar(&dzTransferSrc, "transfer-src", nil,
		"Replace the zone's outbound-transfer source address(es); omit to leave unchanged")
	modify.Flags().StringVar(&dzTemplate, "template", "", "Set or replace the zone's template (outbound settings: downstreams, notify); omit to keep it")
	modify.Flags().BoolVar(&dzClearTemplate, "clear-template", false, "Remove the zone's template, and the outbound settings it gave the zone")
	modify.MarkFlagRequired("zone")

	listDynamic := &cobra.Command{
		Use:   "list-dynamic",
		Short: "List dynamic zones (catalog members + API-managed) and their provisioning state",
		Run: func(cmd *cobra.Command, args []string) {
			RunZoneListDynamic(role)
		},
	}

	setOwner := &cobra.Command{
		Use:   "setowner <zone> <api-owner>",
		Short: "Set the API owner of a zone created over the API (admin)",
		Long: `Hand a zone created over the API (zone add, catalog create) to a
certificate client of the access file, or back to the operators:

  zone setowner example.com. cert:provisioner
  zone setowner example.com. api

A zone in the config file has its API owner set with api-owner: in
its config, and a catalog member has its catalog zone's. Admin only:
run it over the daemon's local socket.`,
		Args: cobra.ExactArgs(2),
		Run: func(cmd *cobra.Command, args []string) {
			RunZoneSetOwner(role, args[0], args[1])
		},
	}

	return []*cobra.Command{add, del, modify, listDynamic, setOwner}
}

// runZoneSimpleCmd runs a ZonePost command after PrepArgs("childzone")
// and only reports resp.Msg on success. Used by sign, freeze and thaw.
func runZoneSimpleCmd(role, command string) {
	PrepArgs("childzone")

	api, err := GetApiClient(role, true)
	if err != nil {
		log.Fatalf("Error getting API client for %s: %v", role, err)
	}

	cr, err := SendZoneCommand(api, tdns.ZonePost{
		Command: command,
		Zone:    tdns.Globals.Zonename,
		Force:   force,
	})
	if err != nil {
		printDaemonError(api.Name, err)
		os.Exit(1)
	}

	if cr.Msg != "" {
		fmt.Printf("%s\n", cr.Msg)
	}
}

func runZoneShowNsec(role string) {
	PrepArgs("childzone")

	api, err := GetApiClient(role, true)
	if err != nil {
		log.Fatalf("Error getting API client for %s: %v", role, err)
	}

	cr, err := SendZoneCommand(api, tdns.ZonePost{
		Command: "show-nsec-chain",
		Zone:    tdns.Globals.Zonename,
		Force:   force,
	})
	if err != nil {
		printDaemonError(api.Name, err)
		os.Exit(1)
	}

	if cr.Msg != "" {
		fmt.Printf("%s\n", cr.Msg)
	}
	fmt.Printf("NSEC chain for zone \"%s\":\n", cr.Zone)
	for _, name := range cr.Names {
		fmt.Printf("%s\n", name)
	}
}

func RunZoneReload(parent string, args []string) {
	if tdns.Globals.Zonename == "" {
		fmt.Printf("Error: zone name not specified. Terminating.\n")
		os.Exit(1)
	}

	api, err := GetApiClient(parent, true)
	if err != nil {
		log.Fatalf("Error getting API client for %s: %v", parent, err)
	}

	resp, err := SendZoneCommand(api, tdns.ZonePost{
		Command: "reload",
		Zone:    dns.Fqdn(tdns.Globals.Zonename),
		Force:   force,
		Wait:    showError,
		Timeout: errorTimeout,
	})

	if err != nil {
		printDaemonError(api.Name, err)
		os.Exit(1)
	}

	if resp.Msg != "" {
		fmt.Printf("%s\n", resp.Msg)
	}
}

func RunZoneWrite(parent string, args []string) {
	PrepArgs("childzone")

	api, err := GetApiClient(parent, true)
	if err != nil {
		log.Fatalf("Error getting API client for %s: %v", parent, err)
	}

	cr, err := SendZoneCommand(api, tdns.ZonePost{
		Command: "write-zone",
		Zone:    tdns.Globals.Zonename,
		Force:   force,
	})
	if err != nil {
		printDaemonError(api.Name, err)
		os.Exit(1)
	}

	if cr.Msg != "" {
		fmt.Printf("%s\n", cr.Msg)
	}
}

func RunZoneSetPolicy(parent, policy string) {
	if tdns.Globals.Zonename == "" {
		fmt.Println("Error: zone name not specified")
		os.Exit(1)
	}
	api, err := GetApiClient(parent, true)
	if err != nil {
		log.Fatalf("Error getting API client for %s: %v", parent, err)
	}

	cr, err := SendZoneCommand(api, tdns.ZonePost{
		Command: "policy-set",
		Zone:    dns.Fqdn(tdns.Globals.Zonename),
		Policy:  policy,
	})
	if err != nil {
		printDaemonError(api.Name, err)
		os.Exit(1)
	}

	if cr.Msg != "" {
		fmt.Printf("%s\n", cr.Msg)
	}
}

// RunZoneResetPolicy drives the `zone dnssec policy-reset` command: it forwards
// --confirm as ZonePost.Force. Without --confirm the server returns a DRY-RUN
// preview (what the reset would do) instead of applying it, so we always send
// the request rather than refusing client-side.
func RunZoneResetPolicy(parent string, confirm bool) {
	if tdns.Globals.Zonename == "" {
		fmt.Println("Error: zone name not specified")
		os.Exit(1)
	}
	api, err := GetApiClient(parent, true)
	if err != nil {
		log.Fatalf("Error getting API client for %s: %v", parent, err)
	}

	cr, err := SendZoneCommand(api, tdns.ZonePost{
		Command: "policy-reset",
		Zone:    dns.Fqdn(tdns.Globals.Zonename),
		Force:   confirm,
	})
	if err != nil {
		printDaemonError(api.Name, err)
		os.Exit(1)
	}

	if cr.Msg != "" {
		fmt.Printf("%s\n", cr.Msg)
	}
}

func RunZoneProxyKey(parent string) {
	if tdns.Globals.Zonename == "" {
		fmt.Println("Error: zone name not specified")
		os.Exit(1)
	}
	api, err := GetApiClient(parent, true)
	if err != nil {
		log.Fatalf("Error getting API client for %s: %v", parent, err)
	}

	cr, err := SendZoneCommand(api, tdns.ZonePost{
		Command: "proxy-key",
		Zone:    dns.Fqdn(tdns.Globals.Zonename),
	})
	if err != nil {
		printDaemonError(api.Name, err)
		os.Exit(1)
	}
	if cr.Error {
		fmt.Printf("Error: %s\n", cr.ErrorMsg)
		os.Exit(1)
	}
	if cr.Msg != "" {
		fmt.Printf("%s\n", cr.Msg)
	}
}

func RunZoneList(parent string, args []string) {
	api, err := GetApiClient(parent, true)
	if err != nil {
		log.Fatalf("Error getting API client for %s: %v", parent, err)
	}

	cr, err := SendZoneCommand(api, tdns.ZonePost{
		Command: "list-zones",
	})
	if err != nil {
		printDaemonError(api.Name, err)
		os.Exit(1)
	}

	if cr.Msg != "" {
		fmt.Printf("%s\n", cr.Msg)
	}

	switch tdns.Globals.Verbose {
	case true:
		VerboseListZone(cr)
	case false:
		ListZones(cr)
	}
}

// RunZoneDesc drives `zone desc`: it asks the server for the single named zone
// (list-zones scoped to that zone, which also populates the extra DNSSEC detail
// fields) and prints the full describe block. Requires a zone.
func RunZoneDesc(parent string, args []string) {
	if tdns.Globals.Zonename == "" {
		fmt.Println("Error: zone name not specified")
		os.Exit(1)
	}
	zone := dns.Fqdn(tdns.Globals.Zonename)

	api, err := GetApiClient(parent, true)
	if err != nil {
		log.Fatalf("Error getting API client for %s: %v", parent, err)
	}

	cr, err := SendZoneCommand(api, tdns.ZonePost{
		Command: "list-zones",
		Zone:    zone,
	})
	if err != nil {
		printDaemonError(api.Name, err)
		os.Exit(1)
	}
	if cr.Msg != "" {
		fmt.Printf("%s\n", cr.Msg)
	}

	zconf, ok := cr.Zones[zone]
	if !ok {
		fmt.Printf("Error: server returned no data for zone %s\n", zone)
		os.Exit(1)
	}
	fmt.Print(DescribeZone(zconf))
}

func RunZoneBump(parent string, args []string) {
	PrepArgs("childzone")

	api, err := GetApiClient(parent, true)
	if err != nil {
		log.Fatalf("Error getting API client for %s: %v", parent, err)
	}

	resp, err := SendZoneCommand(api, tdns.ZonePost{
		Command: "bump",
		Zone:    tdns.Globals.Zonename,
	})

	if err != nil {
		printDaemonError(api.Name, err)
		os.Exit(1)
	}

	if resp.Msg != "" {
		fmt.Printf("%s\n", resp.Msg)
	}
}

// peerConfsFromAddrs builds a []PeerConf from comma-listed addresses, applying
// the single CLI key to each. Per-primary keys remain expressible via the
// structured YAML/API paths.
func peerConfsFromAddrs(addrs []string, key string) []tdns.PeerConf {
	out := make([]tdns.PeerConf, 0, len(addrs))
	for _, a := range addrs {
		a = strings.TrimSpace(a)
		if a == "" {
			continue
		}
		out = append(out, tdns.PeerConf{Addr: a, Key: key})
	}
	return out
}

// resolveTsigSecret returns the inline TSIG secret from --tsig-secret-file
// (preferred — not exposed in shell history or process listings) or the literal
// --tsig-secret flag. Setting both is an error.
func resolveTsigSecret(literal, file string) (string, error) {
	if file == "" {
		return literal, nil
	}
	if literal != "" {
		return "", fmt.Errorf("set only one of --tsig-secret or --tsig-secret-file")
	}
	b, err := os.ReadFile(file)
	if err != nil {
		return "", fmt.Errorf("reading --tsig-secret-file %q: %w", file, err)
	}
	return strings.TrimSpace(string(b)), nil
}

func RunZoneAdd(role, zoneType, template string, primaries []string, primaryKey string, options []string, tsigName, tsigSecret, tsigSecretFile, tsigAlgo string, transferSrc []string) {
	if tdns.Globals.Zonename == "" {
		fmt.Println("Error: zone name not specified")
		os.Exit(1)
	}
	secret, err := resolveTsigSecret(tsigSecret, tsigSecretFile)
	if err != nil {
		fmt.Printf("Error: %s\n", err.Error())
		os.Exit(1)
	}
	api, err := GetApiClient(role, true)
	if err != nil {
		log.Fatalf("Error getting API client for %s: %v", role, err)
	}
	cr, err := SendZoneCommand(api, tdns.ZonePost{
		Command:     "add",
		Zone:        dns.Fqdn(tdns.Globals.Zonename),
		ZoneType:    zoneType,
		Template:    template,
		Primaries:   peerConfsFromAddrs(primaries, primaryKey),
		Options:     options,
		TsigName:    tsigName,
		TsigSecret:  secret,
		TsigAlgo:    tsigAlgo,
		TransferSrc: transferSrc,
	})
	if err != nil {
		printDaemonError(api.Name, err)
		os.Exit(1)
	}
	printZoneWarnings(cr.Warnings)
	if cr.Msg != "" {
		fmt.Printf("%s\n", cr.Msg)
	}
}

// printZoneWarnings prints the warnings of an accepted zone add or modify
// first, before the message, as daemon status does.
func printZoneWarnings(warnings []string) {
	for _, w := range warnings {
		fmt.Printf("WARNING: %s\n", w)
	}
}

func RunZoneDelete(role string, keepKeys bool) {
	if tdns.Globals.Zonename == "" {
		fmt.Println("Error: zone name not specified")
		os.Exit(1)
	}
	api, err := GetApiClient(role, true)
	if err != nil {
		log.Fatalf("Error getting API client for %s: %v", role, err)
	}
	cr, err := SendZoneCommand(api, tdns.ZonePost{
		Command:  "delete",
		Zone:     dns.Fqdn(tdns.Globals.Zonename),
		KeepKeys: keepKeys,
	})
	// A delete whose keys could not follow the zone is an error with a
	// report: the zone is gone, and the report says how to finish.
	if err != nil && cr.Removal == nil {
		printDaemonError(api.Name, err)
		os.Exit(1)
	}
	for _, line := range zoneDeleteLines(cr) {
		fmt.Println(line)
	}
	if err != nil {
		os.Exit(1)
	}
}

// zoneDeleteLineWidth is the widest line zoneDeleteLines wraps to. A
// command to copy is never wrapped, so a long zone name can pass it.
const zoneDeleteLineWidth = 72

// zoneDeleteLines is a zone delete's outcome as printed: the server's
// message, verdict first, then its warnings.
func zoneDeleteLines(cr tdns.ZoneResponse) []string {
	var out []string
	for _, line := range strings.Split(cr.Msg, "\n") {
		switch {
		case line == "":
		// An indented line is a command to copy (Msg indents only those): a
		// wrapped one would run without the rest of its arguments.
		case strings.HasPrefix(line, "  "):
			out = append(out, line)
		default:
			out = append(out, wrapIndented(line, zoneDeleteLineWidth)...)
		}
	}
	for _, w := range cr.Warnings {
		out = append(out, wrapIndented("WARNING: "+w, zoneDeleteLineWidth)...)
	}
	return out
}

// wrapIndented word-wraps s to width, keeping its leading indent and
// indenting the continuation lines two more spaces, so that a wrapped
// sentence reads as one.
func wrapIndented(s string, width int) []string {
	text := strings.TrimLeft(s, " ")
	indent := s[:len(s)-len(text)]
	lines := wrapText(text, width-len(indent))
	if len(lines) == 0 {
		return nil
	}
	out := []string{indent + lines[0]}
	for _, l := range wrapText(strings.Join(lines[1:], " "), width-len(indent)-2) {
		out = append(out, indent+"  "+l)
	}
	return out
}

func RunZoneModify(role string, primaries []string, primaryKey string, options []string, tsigName, tsigSecret, tsigSecretFile, tsigAlgo string, transferSrc []string, template string, clearTemplate bool) {
	if tdns.Globals.Zonename == "" {
		fmt.Println("Error: zone name not specified")
		os.Exit(1)
	}
	secret, err := resolveTsigSecret(tsigSecret, tsigSecretFile)
	if err != nil {
		fmt.Printf("Error: %s\n", err.Error())
		os.Exit(1)
	}
	api, err := GetApiClient(role, true)
	if err != nil {
		log.Fatalf("Error getting API client for %s: %v", role, err)
	}
	post := tdns.ZonePost{
		Command:       "modify",
		Zone:          dns.Fqdn(tdns.Globals.Zonename),
		Options:       options,
		TsigName:      tsigName,
		TsigSecret:    secret,
		TsigAlgo:      tsigAlgo,
		TransferSrc:   transferSrc,
		Template:      template,
		ClearTemplate: clearTemplate,
	}
	if peers := peerConfsFromAddrs(primaries, primaryKey); len(peers) > 0 {
		post.Primaries = peers
	}
	cr, err := SendZoneCommand(api, post)
	if err != nil {
		printDaemonError(api.Name, err)
		os.Exit(1)
	}
	printZoneWarnings(cr.Warnings)
	if cr.Msg != "" {
		fmt.Printf("%s\n", cr.Msg)
	}
}

func RunZoneListDynamic(role string) {
	api, err := GetApiClient(role, true)
	if err != nil {
		log.Fatalf("Error getting API client for %s: %v", role, err)
	}
	cr, err := SendZoneCommand(api, tdns.ZonePost{Command: "list-dynamic"})
	if err != nil {
		printDaemonError(api.Name, err)
		os.Exit(1)
	}
	if len(cr.Zones) == 0 {
		fmt.Println("No dynamic zones.")
		return
	}
	fmt.Print(formatZoneListDynamic(cr.Zones))
}

// formatZoneListDynamic renders `zone list-dynamic`: a row per zone, with
// the columns that keep it within 72 characters for usual names, and under
// it, indented, what the row has no room for: the catalog a member came
// from (a zone without one was added over the API), the template, and the
// zone's error. The NOTIFY targets are in `zone list -N`.
func formatZoneListDynamic(zones map[string]tdns.ZoneConf) string {
	names := make([]string, 0, len(zones))
	for name := range zones {
		names = append(names, name)
	}
	sort.Strings(names)
	rows := [][]string{{"Zone", "Type", "State", "API owner", "Primary"}}
	details := make([][]string, len(names))
	catalogZone := tdns.ZoneOptionToString[tdns.OptCatalogZone]
	for i, name := range names {
		zc := zones[name]
		rows = append(rows, []string{name, zc.Type, zoneStateOrUnknown(zc),
			dashIfEmpty(zc.ApiOwner), dashIfEmpty(peerConfAddrsString(zc.Primaries))})
		var notes []string
		switch {
		case zc.SourceCatalog != "":
			notes = append(notes, "from catalog "+zc.SourceCatalog)
		case slices.Contains(zc.OptionsStrs, catalogZone):
			notes = append(notes, "catalog zone")
		}
		if zc.Template != "" {
			notes = append(notes, "template "+zc.Template)
		}
		if len(notes) > 0 {
			details[i] = append(details[i], strings.Join(notes, ", "))
		}
		if zc.Error {
			details[i] = append(details[i], fmt.Sprintf("%s: %s", tdns.ErrorTypeToString[zc.ErrorType], zc.ErrorMsg))
		}
	}
	table := strings.Split(strings.TrimRight(formatCells(rows), "\n"), "\n")
	var b strings.Builder
	b.WriteString(table[0] + "\n")
	for i := range names {
		b.WriteString(table[i+1] + "\n")
		// A detail (a zone's error, say) wraps within 72 characters; its
		// continuation lines are indented two more.
		for _, d := range details[i] {
			for j, l := range wrapText(d, 72-4-2) {
				if j > 0 {
					l = "  " + l
				}
				b.WriteString("    " + l + "\n")
			}
		}
	}
	return b.String()
}

func dashIfEmpty(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// RunZoneSetOwner hands a zone created over the API to a certificate
// client, or back to the operators ("api"): the verdict, then any warning.
func RunZoneSetOwner(role, zone, owner string) {
	api, err := GetApiClient(role, true)
	if err != nil {
		log.Fatalf("Error getting API client for %s: %v", role, err)
	}
	cr, err := SendZoneCommand(api, tdns.ZonePost{
		Command:  "setowner",
		Zone:     dns.Fqdn(zone),
		ApiOwner: owner,
	})
	if err != nil {
		printDaemonError(api.Name, err)
		os.Exit(1)
	}
	fmt.Print(formatZoneSetOwner(cr))
}

func formatZoneSetOwner(cr tdns.ZoneResponse) string {
	var b strings.Builder
	b.WriteString(cr.Msg + "\n")
	for _, w := range cr.Warnings {
		b.WriteString("warning: " + w + "\n")
	}
	return b.String()
}

func SendZoneCommand(api *tdns.ApiClient, data tdns.ZonePost) (tdns.ZoneResponse, error) {
	var cr tdns.ZoneResponse
	bytebuf := new(bytes.Buffer)
	json.NewEncoder(bytebuf).Encode(data)

	status, buf, err := api.Post("/zone", bytebuf.Bytes())
	if err != nil {
		if rerr, ok := refusalError(err); ok {
			cr.AppName = api.Name
			return cr, rerr
		}
		// Not logged: the caller prints it (printDaemonError), once.
		return cr, fmt.Errorf("error from api post: %v", err)
	}
	if tdns.Globals.Verbose {
		fmt.Printf("Status: %d\n", status)
	}

	err = json.Unmarshal(buf, &cr)
	if err != nil {
		// A field of the wrong type leaves the rest decoded, so a removal
		// report can be there in part. That is no report: without it
		// RunZoneDelete prints this error rather than what decoded.
		cr.Removal = nil
		return cr, fmt.Errorf("error from json.Unmarshal: %v json: %q", err, string(buf))
	}

	if cr.Error {
		return cr, &daemonError{msg: cr.ErrorMsg}
	}

	return cr, nil
}

// zoneStateOrUnknown is the State cell. Every production path populates
// ZoneConf.Provisioning -- buildListZoneConf does it for both the bulk listing
// and `zone desc`, and the list-dynamic handler does its own -- but a
// ZoneConf that arrives without it must not render as a blank cell in a column
// whose whole purpose is to be scanned. "unknown" is the zero value's own name
// and says what is true: the state was not reported.
// zoneOptionStrings is a zone's options as the zone listings print them,
// sorted. A server-wide add-transport-signal is not one of the zone's own
// options, so the server never sends it in Options; it is added here, marked
// "(global)", or the listing would show the option off on a zone that has it.
func zoneOptionStrings(zconf tdns.ZoneConf) []string {
	opts := []string{}
	for _, opt := range zconf.Options {
		opts = append(opts, tdns.ZoneOptionToString[opt])
	}
	if zconf.AddTransportSignalSource == "global" {
		opts = append(opts, tdns.ZoneOptionToString[tdns.OptAddTransportSignal]+"(global)")
	}
	sort.Strings(opts)
	return opts
}

func zoneStateOrUnknown(zconf tdns.ZoneConf) string {
	if zconf.Provisioning == "" {
		return tdns.ZoneStatusToString[tdns.ZoneStatusUnknown]
	}
	return zconf.Provisioning
}

func ListZones(cr tdns.ZoneResponse) {
	// State, not Store. "which of my zones are not OK" is asked of this
	// listing, and Store could not answer it: the enum is down to two values
	// in practice (slice is deprecated and folds into map, and anything unset
	// or unrecognised defaults to map), so the column was a constant. State
	// carries the lifecycle the server already computes, so a zone that has
	// never loaded is visible as such from the moment it is registered rather
	// than only once a probe has timed out and left an annotation behind.
	// Store is still printed by `zone desc` in its detail line.
	hdr := "Zone|Type|State|"
	if showprimary {
		hdr += "Primary|"
	}
	if shownotify {
		hdr += "Notify|"
	}
	if showfile {
		hdr += "Zonefile|"
	}
	hdr += "Frozen|Dirty|Options"
	out := []string{}
	if tdns.Globals.ShowHeaders {
		out = append(out, hdr)
	}
	zoneLines := []string{}
	for zname, zconf := range cr.Zones {
		// Every zone renders as the same shape of row. A service-impacting
		// error used to collapse into `<zone>|ERROR||||Error[...]`, putting
		// the word ERROR in the TYPE column and blanking the rest -- a
		// masquerade that existed because there was nowhere else to say the
		// zone was broken. The State column is that place, so the row keeps
		// its real type and says `error` where the state goes.
		//
		// Uniform rows also fix an alignment bug that came with the collapse:
		// it emitted a fixed six fields and skipped the optional Primary /
		// Notify / Zonefile columns, so under -p, -n or -f the ERROR row's
		// remaining cells landed under the wrong headers.
		opts := zoneOptionStrings(zconf)
		line := fmt.Sprintf("%s|%s|%s|", zname, zconf.Type, zoneStateOrUnknown(zconf))
		if showprimary {
			line += fmt.Sprintf("%s|", peerConfAddrsString(zconf.Primaries))
		}
		if shownotify {
			line += fmt.Sprintf("%s|", peerConfAddrsString(zconf.Notify))
		}
		if showfile {
			line += fmt.Sprintf("%s|", zconf.Zonefile)
		}
		line += fmt.Sprintf("%t|%t|%v", zconf.Frozen, zconf.Dirty, opts)
		// One annotation shape for both severities. The `Error[` prefix the
		// collapsed row used is gone: the State column now says which of the
		// two this is, so repeating it here was noise in the widest field.
		if zconf.Error {
			line += fmt.Sprintf(" [%s: %s]", tdns.ErrorTypeToString[zconf.ErrorType], zconf.ErrorMsg)
		}
		zoneLines = append(zoneLines, line)
	}
	sort.Slice(zoneLines, func(i, j int) bool {
		return zoneLines[i] < zoneLines[j]
	})
	out = append(out, zoneLines...)
	fmt.Printf("%s\n", columnize.SimpleFormat(out))
}

// VerboseListZone renders `zone list -v`: a detail block per zone, from the
// same zoneBaseDetail that `zone desc` uses. It builds no column table -- the
// header this function used to compute was assembled, never printed, and
// silently disagreed with the columns ListZones actually renders.
func VerboseListZone(cr tdns.ZoneResponse) {
	zoneLines := []string{}
	for zname, zconf := range cr.Zones {
		zoneLines = append(zoneLines, zoneBaseDetail(zname, zconf))
	}

	sort.Slice(zoneLines, func(i, j int) bool {
		return zoneLines[i] < zoneLines[j]
	})
	// A block is one cell: a "|" in it (an API owner may hold one) must not
	// split it.
	blocks := make([][]string, len(zoneLines))
	for i, l := range zoneLines {
		blocks[i] = []string{l}
	}
	fmt.Printf("%s\n", formatCells(blocks))
}

// zoneBaseDetail renders the per-zone detail block shared by VerboseListZone
// (`zone list -v`) and DescribeZone (`zone desc`): the zone header, error/warning
// state, type/store/options, effective DNSSEC policy + override, primaries/
// notify/file, and the frozen/dirty/config-source line. It returns the multi-line
// block (each line ending in a newline). Both renderers call it so they cannot
// drift; the caller passes the display name (VerboseListZone uses the map key,
// DescribeZone uses zconf.Name — equal in practice). `zone list -v` output must
// stay byte-identical — see TestVerboseListZone_GoldenParity.
func zoneBaseDetail(name string, zconf tdns.ZoneConf) string {
	var b strings.Builder
	fmt.Fprintf(&b, "zone: %s\n", name)
	// State is unconditional, and is the lifecycle the server computes rather
	// than a word picked from whether an error happens to be registered.
	//
	// It used to live entirely inside `if zconf.Error`, so a healthy zone
	// printed no State at all and the only two values were ERROR and a
	// hardcoded "serving" -- which is how a secondary that had never loaded,
	// held no data and answered SERVFAIL to every query came to describe
	// itself as `State: serving`.
	//
	// Same annotation shape as ListZones, for the same reason: the state word
	// already says which severity this is.
	fmt.Fprintf(&b, "\tState: %s", zoneStateOrUnknown(zconf))
	if zconf.Error {
		fmt.Fprintf(&b, " [%s: %s]", tdns.ErrorTypeToString[zconf.ErrorType], zconf.ErrorMsg)
	}
	fmt.Fprintf(&b, "\n")
	opts := zoneOptionStrings(zconf)
	fmt.Fprintf(&b, "\tType: %s\tStore: %s\tOptions: %v\n", zconf.Type, zconf.Store, opts)

	// Serial visibility (design doc §7). Emitted only when there is something
	// to show, which also keeps the `zone list -v` golden (a fixture with zero
	// serials) byte-identical — see TestVerboseListZone_GoldenParity.
	//
	// Outbound is what we advertise to our downstreams, inbound what we last
	// received from upstream. On a correct secondary they are equal; a gap is
	// exactly the drift the MUST-NOT-MODIFY work exists to prevent.
	if zconf.CurrentSerial != 0 || zconf.IncomingSerial != 0 {
		fmt.Fprintf(&b, "\tSerial: outbound %d\tinbound %d\n", zconf.CurrentSerial, zconf.IncomingSerial)
	}
	if zconf.EffectiveOutboundSoaSerial != "" {
		src := zconf.OutboundSoaSerialSource
		if src == "" {
			src = "unknown"
		}
		fmt.Fprintf(&b, "\tOutbound serial mode: %s (from: %s)\n", zconf.EffectiveOutboundSoaSerial, src)
	}

	if zconf.EffectiveDnssecPolicy != "" {
		pol := zconf.EffectiveDnssecPolicy
		if zconf.DnssecPolicyOverridden {
			if zconf.DnssecPolicyConfigBase != "" {
				pol += fmt.Sprintf(" (override from config: %s)", zconf.DnssecPolicyConfigBase)
			} else {
				pol += " (override; set live, not in config)"
			}
		}
		fmt.Fprintf(&b, "\tDNSSEC policy: %s\n", pol)
	}

	fmt.Fprintf(&b, "\tPrimary: %s\tNotify: %s\tFile: %s\n", peerConfAddrsString(zconf.Primaries), peerConfAddrsString(zconf.Notify), zconf.Zonefile)

	// Check for catalog zone flags
	isCatalogZone := false
	isAutoConfigured := false
	for _, opt := range zconf.Options {
		if opt == tdns.OptCatalogZone {
			isCatalogZone = true
		}
		if opt == tdns.OptAutomaticZone {
			isAutoConfigured = true
		}
	}

	configInfo := ""
	if isCatalogZone {
		configInfo = "Catalog Zone"
	} else if isAutoConfigured {
		if zconf.SourceCatalog != "" {
			configInfo = fmt.Sprintf("Config: auto (from catalog %s)", zconf.SourceCatalog)
		} else {
			configInfo = "Config: auto"
		}
	} else {
		configInfo = "Config: manual"
	}

	fmt.Fprintf(&b, "\tFrozen: %t\tDirty: %t\t%s\n", zconf.Frozen, zconf.Dirty, configInfo)
	// Who may manage the zone over the management API. Every listing the
	// daemon sends carries it; a ZoneConf without it prints nothing, as the
	// serials above.
	if zconf.ApiOwner != "" {
		fmt.Fprintf(&b, "\tAPI owner: %s\n", zconf.ApiOwner)
	}
	return b.String()
}

// DescribeZone renders the full single-zone detail block for `zone desc`:
// everything VerboseListZone shows for a zone (state, type/store/options,
// effective DNSSEC policy + override, primaries/notify/file, frozen/dirty/config
// source) plus two sections that are only available via `zone desc` — the
// last-applied DNSSEC-policy record and the bound policy's algorithm/lifetime/
// sig-validity detail. It returns the text (trailing newline included) so it is
// straightforward to unit test; RunZoneDesc prints the result.
func DescribeZone(zconf tdns.ZoneConf) string {
	var b strings.Builder
	// Shared base block (identical to what `zone list -v` renders for the zone).
	b.WriteString(zoneBaseDetail(zconf.Name, zconf))

	// Section 1: last-applied DNSSEC policy record (from the keystore). A backend
	// read failure is surfaced distinctly from a genuinely absent record so an
	// operator diagnosing DNSSEC state isn't misled by "(not recorded)".
	switch {
	case zconf.AppliedError != "":
		fmt.Fprintf(&b, "\tApplied policy: (lookup failed: %s)\n", zconf.AppliedError)
	case zconf.AppliedPolicy != "":
		src := zconf.AppliedSource
		if src == "" {
			src = "(unknown)"
		}
		at := zconf.AppliedAt
		if at == "" {
			at = "(unknown)"
		}
		fmt.Fprintf(&b, "\tApplied policy: %s\tSource: %s\tApplied at: %s\n", zconf.AppliedPolicy, src, at)
	default:
		b.WriteString("\tApplied policy: (not recorded)\n")
	}

	// Section 2: bound-policy algorithm / lifetime / sig-validity detail.
	b.WriteString(describePolicyDetail(zconf))

	// Section 3: live per-primary SOA serials (design doc §7). `zone desc` only
	// — one query per primary. Showing them individually is the point: two
	// masters serving the same zone at different serials is the split-brain
	// that motivated the MUST-NOT-MODIFY work, and it was previously invisible
	// from tdns. A primary that could not be probed is listed with its error
	// rather than omitted — an unreachable master is itself diagnostic.
	if len(zconf.UpstreamSerials) > 0 {
		b.WriteString("\tUpstream serials:\n")
		for _, us := range zconf.UpstreamSerials {
			if us.Err != "" {
				fmt.Fprintf(&b, "\t\t%s: (probe failed: %s)\n", us.Addr, us.Err)
			} else {
				marker := ""
				if zconf.IncomingSerial != 0 && us.Serial != zconf.IncomingSerial {
					marker = "\t<-- differs from our inbound serial"
				}
				fmt.Fprintf(&b, "\t\t%s: %d%s\n", us.Addr, us.Serial, marker)
			}
			// A dane primary whose TLSA record was not DNSSEC-validated (lab
			// mode): the transfer is accepted, but the certificate check
			// proves nothing, so say so on the primary's own line.
			if us.Warning != "" {
				fmt.Fprintf(&b, "\t\t\tWARNING: %s\n", us.Warning)
			}
		}
	}

	// Section 4: per-target NOTIFY delivery (#528). The state the log used to
	// carry as one line per failed attempt, kept here instead: one line per
	// target, saying whether it answers, and what happened last.
	if len(zconf.DownstreamNotifies) > 0 {
		b.WriteString("\tDownstream notifies:\n")
		for _, dn := range zconf.DownstreamNotifies {
			b.WriteString(describeNotifyTarget(dn, time.Now()))
		}
	}

	return b.String()
}

// describeNotifyTarget renders one target's NOTIFY state for `zone desc`.
func describeNotifyTarget(dn tdns.NotifyTargetStatus, now time.Time) string {
	label := dn.Target
	if dn.RRtype != "" && dn.RRtype != "SOA" {
		label = fmt.Sprintf("NOTIFY(%s) %s", dn.RRtype, dn.Target)
	}
	ago := func(t time.Time) string {
		if t.IsZero() {
			return "never"
		}
		return now.Sub(t).Round(time.Second).String() + " ago"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "\t\t%s: %s", label, dn.State)
	switch dn.State {
	case "retrying":
		fmt.Fprintf(&b, " (attempt %d, next in %s)", dn.Attempts, dn.NextAttempt.Sub(now).Round(time.Second))
	case "given up":
		fmt.Fprintf(&b, " after %d attempts", dn.Attempts)
	}
	fmt.Fprintf(&b, "; last answer %s", ago(dn.LastSuccess))
	if dn.Failures > 0 {
		fmt.Fprintf(&b, "; %d unanswered in a row", dn.Failures)
	}
	if dn.LastError != "" {
		fmt.Fprintf(&b, "; last error: %s", dn.LastError)
	}
	b.WriteString("\n")
	return b.String()
}

// describePolicyDetail renders the bound-policy DNSSEC detail block for
// `zone desc`. It degrades gracefully: a zone with no bound policy prints
// "not signed"; a bound policy name that the server could not resolve in the
// running config prints "policy unavailable". Otherwise it renders mode, the
// role algorithms (KSK/ZSK, or CSK in csk mode), key lifetimes, RRSIG
// validity and the standby counts, and surfaces the policy's parse Error
// when set.
func describePolicyDetail(zconf tdns.ZoneConf) string {
	pd := zconf.PolicyDetail
	if pd == nil {
		if zconf.EffectiveDnssecPolicy == "" {
			return "\tDNSSEC detail: not signed\n"
		}
		return fmt.Sprintf("\tDNSSEC detail: policy unavailable (%s)\n", zconf.EffectiveDnssecPolicy)
	}

	var b strings.Builder
	mode := pd.Mode
	if mode == "" {
		mode = "(unset)"
	}
	fmt.Fprintf(&b, "\tDNSSEC detail: Mode: %s\n", mode)
	if pd.Error != "" {
		fmt.Fprintf(&b, "\t\tError: %s\n", pd.Error)
	}
	if pd.Mode == tdns.DnssecPolicyModeCSK {
		fmt.Fprintf(&b, "\t\tCSK algorithm: %s\n", algName(pd.Algorithm))
		fmt.Fprintf(&b, "\t\tCSK lifetime: %s\n", secsToDuration(pd.CSKLifetime))
	} else {
		fmt.Fprintf(&b, "\t\tKSK algorithm: %s\tZSK algorithm: %s\n", algName(pd.KSKAlgorithm), algName(pd.ZSKAlgorithm))
		fmt.Fprintf(&b, "\t\tKSK lifetime: %s\tZSK lifetime: %s\n", secsToDuration(pd.KSKLifetime), secsToDuration(pd.ZSKLifetime))
	}
	fmt.Fprintf(&b, "\t\tSigValidity: default=%s DNSKEY=%s DS=%s\n",
		secsToDuration(pd.SigValidityDefault), secsToDuration(pd.SigValidityDNSKEY), secsToDuration(pd.SigValidityDS))
	fmt.Fprintf(&b, "\t\tStandby keys: ZSKs=%s KSKs=%s\n", standbyCountCell(pd.StandbyZSKs), standbyCountCell(pd.StandbyKSKs))
	return b.String()
}

// algName renders a DNSSEC algorithm number as its mnemonic, falling back to the
// decimal number for algorithms miekg/dns does not name (matching how dns prints
// an unknown algorithm).
func algName(alg uint8) string {
	if name := dns.AlgorithmToString[alg]; name != "" {
		return name
	}
	return strconv.Itoa(int(alg))
}

// secsToDuration renders a seconds count as a human duration (e.g. "720h0m0s");
// 0 renders as "0s".
func secsToDuration(secs uint32) string {
	return (time.Duration(secs) * time.Second).String()
}

// RunZoneSync sends the "sync" command. Same server-side implementation as
// write-zone -- one code path, two names, so they cannot drift.
func RunZoneSync(parent string, args []string) {
	PrepArgs("childzone")

	api, err := GetApiClient(parent, true)
	if err != nil {
		log.Fatalf("Error getting API client for %s: %v", parent, err)
	}

	cr, err := SendZoneCommand(api, tdns.ZonePost{
		Command: "sync",
		Zone:    tdns.Globals.Zonename,
		Force:   force,
	})
	if err != nil {
		printDaemonError(api.Name, err)
		os.Exit(1)
	}
	if cr.Msg != "" {
		fmt.Printf("%s\n", cr.Msg)
	}
}
