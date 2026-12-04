/*
 * Copyright (c) 2026 Johan Stenstam, johani@johani.org
 *
 * Option normalization for the MUST-NOT-MODIFY invariant.
 * See docs/2026-07-25-secondary-zones-immutable.md §3 (Fix B) and §4.
 */
package tdns

import (
	"fmt"
	"sort"
	"strings"
)

// originationOptions are the zone options that let a zone ORIGINATE content —
// publish something of its own into the zone. None of them is legitimate on a
// tdns-auth secondary that is not inline-signing, because whatever they publish
// did not come from upstream. See §4 of the design doc for the per-option
// reasoning; briefly:
//
//   - allow-updates / allow-child-updates: DDNS and child-delegation writes.
//   - add-transport-signal: synthesizes SVCB/TSYNC signal records into the zone.
//   - childsync: publishes the _dsync DSYNC RRset and the receiver SIG(0) key it
//     advertises (and, as an intended consequence, gates KeyState EDNS(0)
//     processing — a secondary can never hold that receiver key, so leaving it on
//     would emit UNSIGNED KeyState responses, worse than not answering).
//   - parentsync: publishes the zone's own apex SIG(0) KEY (Sig0KeyPreparation
//     via DelegationSyncSetup) and then tells the parent what this zone's
//     delegation should be. Added 2026-09-07 with #538. It was excluded before,
//     justified by "its publishing paths are allow-updates-gated and Fix D
//     backstops them" — and the first half of that stopped being true when #538
//     removed that gate as the wrong question. The deeper reason is the same as
//     childsync's: a tdns-auth secondary doing child-side delegation sync is
//     incoherent. Its delegation data came from upstream, a locally minted SIG(0)
//     key is not in what it serves and cannot be, and telling the parent to change
//     a delegation it does not own is not a secondary's business.
//   - online-signing: on tdns-auth the only keys available are LOCAL ones, and
//     signing upstream content with local keys is unsafe and plain wrong — it
//     unlocks whole-zone re-signing via the ResignQ path, standby-key minting,
//     per-refresh DNSKEY injection, and BOGUS ephemeral signing of denial NSECs.
//     (Signing at the edge with DISTRIBUTED keys is legitimate, but that is the
//     tdns-nm/tdns-es project — most likely a separate app, which the app-scope
//     in §1.1 accommodates untouched.)
//
// Deliberately NOT here: inline-signing (the sanctioned exception), the catalog
// options (consumption provisions OTHER zones and is the whole point of RFC 9432),
// parentsync-proxy (an AGENT secondary's whole job, and off tdns-auth this
// function is a no-op anyway), and every serving-behaviour option.
var originationOptions = []ZoneOption{
	OptAllowUpdates,
	OptAllowChildUpdates,
	// allow-api-updates is origination by definition: it admits operator RR
	// changes over the management API. A tdns-auth secondary that may not
	// originate content must not accept them either, or the API becomes a way
	// around the MUST-NOT-MODIFY invariant that allow-updates already enforces
	// for the DDNS channel.
	OptAllowApiUpdates,
	// allow-tsig-updates admits TSIG-authorized DDNS, the same channel as
	// allow-updates with another credential, and is origination for the same
	// reason.
	OptAllowTsigUpdates,
	// add-transport-signal is NOT here (Amendment 1 of this design, 2026-10-04):
	// on a secondary that may not originate content it means "serve a signal
	// for this zone's NS names", never "store one". The storing is gated in
	// the signal pass itself (createTransportSignalSVCB, zoneMayOriginateContent),
	// and what such a secondary keeps is an unsigned fallback beside its
	// snapshot, injected only, never content, never transferred.
	OptChildSync,
	OptParentSync,
	OptOnlineSigning,
	// publish-zonemd writes a locally computed record into the zone. On a
	// secondary that mirrors upstream content that record is ours, not
	// upstream's, and publishing it means the zone this server serves is no
	// longer the zone it received. An inline-signing secondary is exempt for
	// the usual reason -- it re-signs what it receives and therefore already
	// originates, and any ZONEMD from upstream is invalid for what it serves.
	OptPublishZonemd,
	// on-conflict-zonefile-wins says who wins when a replaced zone file contests
	// the delta journal, and the journal holds the changes THIS server made. A
	// secondary that may not originate content makes none, so the choice has
	// nothing to decide there. Naming it is a config mistake worth a warning.
	//
	// on-conflict-db-wins is NOT here, on purpose: it is the default the parser
	// materialises (activateUpdatePolicy), and a dynamic zone persists the
	// as-configured set, so a config file written before this rule carries it for
	// secondaries as though the operator had written it. Suppressing it here would
	// warn about an option nobody wrote on every reload, and asConfiguredOptions
	// would write it straight back. activateUpdatePolicy drops it quietly instead.
	OptOnConflictZonefileWins,
}

// optionsMayOriginate is the origination rule on loose values: a zone may
// originate content when it is a primary, or an inline-signing secondary, or
// when the app is not one the rule applies to.
//
// It is the one place the rule is spelled out for code that runs during config
// parsing, before a ZoneData necessarily exists: normalizeOptionsForRole and
// activateUpdatePolicy both ask it, so the options a secondary is stripped of
// and the options it is never given cannot drift apart. It mirrors
// zoneMayOriginateContent, for tdns-auth alone, deliberately: see
// RegisterOriginationRuleAppType.
func optionsMayOriginate(appType AppType, ztype ZoneType, opts map[ZoneOption]bool) bool {
	return appType != AppTypeAuth || ztype == Primary || opts[OptInlineSigning]
}

// optionsChangeTheZone says whether the zone can have changes of its own, which
// is what the conflict policy exists to arbitrate: a contest between the zone
// file and the journal of THIS server's changes. It is the question
// activateUpdatePolicy asks, and it is NOT optionsMayOriginate, for one reason:
// the origination rule is tdns-auth's, but a plain mirror is not.
//
//   - tdns-auth: the origination rule, as optionsMayOriginate has it.
//   - tdns-agent: every zone MAY originate content there (zoneMayOriginateContent
//     is true for it, by design), so what a secondary does is the options it has.
//     It changes its copy when it is multi-provider or carries an origination
//     option (allow-updates, childsync, parentsync, ...). One without any is a
//     mirror, and so is a proxy: parentsync-proxy and childsync-proxy publish
//     nothing into the agent's own copy, they act towards the parent. An
//     explicit on-conflict-zonefile-wins counts too, because it is the operator
//     asking for a policy and tdns-agent has no normalizer to strip it.
//   - every other app: true. A derived app may mutate a zone while holding the
//     Secondary role (tdns-mpcombiner does, as its whole job), and the options say
//     nothing about it.
func optionsChangeTheZone(appType AppType, ztype ZoneType, opts map[ZoneOption]bool) bool {
	if !optionsMayOriginate(appType, ztype, opts) {
		return false
	}
	if appType != AppTypeAgent || ztype != Secondary || opts[OptMultiProvider] {
		return true
	}
	for _, opt := range originationOptions {
		if opts[opt] {
			return true
		}
	}
	return false
}

// normalizeOptionsForRole strips origination settings a zone may not act on,
// and reports what it stripped so the caller can tell the operator.
//
// It returns the EFFECTIVE options, the EFFECTIVE outbound serial mode, the set
// of options that were suppressed (nil if none), and a human-readable message
// (empty if nothing was suppressed).
//
// It is a no-op unless the zone is a tdns-auth secondary that may not originate
// content, so off tdns-auth this changes nothing at all and the derived apps
// keep their own rules (§1.1). That includes a derived app that registered for
// the origination rule (RegisterOriginationRuleAppType): the other gates engage
// for its zones, this one does not, because such an app may switch
// inline-signing on after the configuration is parsed.
//
// The caller owns the maps it passes in; this function does not mutate them.
//
// NOTE the outbound serial mode is handled here too even though it is a string
// rather than a ZoneOption: `persist`/`unixtime` on a mirroring secondary is the
// same class of misconfiguration (it would rewrite a serial that belongs to
// upstream), and the operator deserves one consistent message for all of it.
func normalizeOptionsForRole(appType AppType, ztype ZoneType, opts map[ZoneOption]bool, serialMode string) (
	effective map[ZoneOption]bool, effectiveSerialMode string, suppressed map[ZoneOption]bool, msg string) {

	if optionsMayOriginate(appType, ztype, opts) {
		return opts, serialMode, nil, ""
	}

	effective = opts
	effectiveSerialMode = serialMode
	var stripped []string

	for _, opt := range originationOptions {
		if !opts[opt] {
			continue
		}
		if suppressed == nil {
			suppressed = map[ZoneOption]bool{}
			// Copy-on-first-write: never mutate the caller's map, which may be
			// shared with a live ZoneData or a config struct.
			effective = make(map[ZoneOption]bool, len(opts))
			for k, v := range opts {
				effective[k] = v
			}
		}
		suppressed[opt] = true
		delete(effective, opt)
		stripped = append(stripped, ZoneOptionToString[opt])
	}

	// persist/unixtime would rewrite a serial that is upstream's property.
	// Empty ("inherit the global") is fine — the global is suppressed per-zone
	// at the point of use, and warning about a server-wide default on every
	// secondary would be noise. Only an EXPLICIT per-zone value is flagged.
	serialStripped := false
	if serialMode == OutboundSoaSerialPersist || serialMode == OutboundSoaSerialUnixtime {
		effectiveSerialMode = ""
		serialStripped = true
	}

	if len(stripped) == 0 && !serialStripped {
		return effective, effectiveSerialMode, nil, ""
	}

	sort.Strings(stripped)
	var b strings.Builder
	b.WriteString("secondary zone may not originate content; ignoring ")
	switch {
	case len(stripped) > 0 && serialStripped:
		fmt.Fprintf(&b, "option(s) %s and outbound-soa-serial=%s", strings.Join(stripped, ", "), serialMode)
	case len(stripped) > 0:
		fmt.Fprintf(&b, "option(s) %s", strings.Join(stripped, ", "))
	default:
		fmt.Fprintf(&b, "outbound-soa-serial=%s", serialMode)
	}
	// The likeliest operator intent behind online-signing on a secondary is the
	// sanctioned signing-secondary setup, which is a different option.
	if suppressed[OptOnlineSigning] {
		b.WriteString(" (for a signing secondary use inline-signing instead)")
	}
	return effective, effectiveSerialMode, suppressed, b.String()
}

// applyOptionNormalization runs normalizeOptionsForRole for a zone and records
// the outcome on the ZoneData: the effective options and serial mode are
// installed, the suppressed set is remembered so the AS-CONFIGURED view can be
// reconstructed when the config is re-serialized, and the operator gets a
// ConfigWarning.
//
// ConfigWarning, NOT ConfigError, is deliberate: ConfigError is in
// serviceImpactingErrors ("a NOTIFY/UPDATE/query handler should refuse with
// SERVFAIL"), so using it would eventually take a merely-misconfigured
// secondary out of service — and would park it permanently in the error column
// of `zone list`. The zone here is serving correctly; only some of its config
// is being ignored.
//
// Recomputed on every parse, so fixing the YAML clears the warning on reload.
// ztype is passed explicitly rather than read from zd.ZoneType because the
// static-config path normalizes before the parsed type has been assigned to the
// ZoneData.
// The caller MUST already hold zd.mu: this records the outcome on the
// ZoneData, and two of the four call sites run inside the refresh engine's
// per-zone critical section. Holding it at the other two costs nothing and
// makes the contract uniform, which is what keeps this from silently becoming
// a data race the next time a call site is added.
func (zd *ZoneData) applyOptionNormalization(ztype ZoneType, opts map[ZoneOption]bool, serialMode string) (map[ZoneOption]bool, string) {
	effective, effSerial, suppressed, msg := normalizeOptionsForRole(
		Globals.App.Type, ztype, opts, serialMode)

	zd.SuppressedOptions = suppressed
	// The *Locked variants, because the CALLER MUST ALREADY HOLD zd.mu (see the
	// doc comment above). ClearError and SetError take zd.mu themselves, so
	// calling them from here deadlocked the zone against itself: RefreshEngine
	// holds the lock across this call, the first zone never finished loading,
	// and the refresh engine never reached the second. Every zone after it sat
	// with no published snapshot, answering SERVFAIL.
	if msg == "" {
		zd.clearErrorLocked(ConfigWarning)
		return effective, effSerial
	}
	lg.Warn("zone option normalization", "zone", zd.ZoneName, "detail", msg)
	zd.setErrorLocked(ConfigWarning, "%s", msg)
	return effective, effSerial
}

// asConfiguredOptions reconstructs the options the OPERATOR wrote, by unioning
// the effective set with whatever normalization suppressed.
//
// This exists because the dynamic config file is REGENERATED from live state on
// every successful refresh of a persistable dynamic zone. Serializing the
// effective set would permanently delete the operator's `allow-updates` from
// their own config file — after which the warning would clear and the
// misconfiguration would become invisible, having been silently "fixed" by
// deleting the evidence. YAML is the source of truth for static zones; for
// dynamic zones the file is written from state, so state has to remember what
// was asked for.
func (zd *ZoneData) asConfiguredOptions() map[ZoneOption]bool {
	// A copy, as OptionsSnapshot's answer is, whether or not anything was
	// suppressed: the caller's to write to.
	out := zd.OptionsSnapshot()
	if len(zd.SuppressedOptions) == 0 {
		return out
	}
	if out == nil {
		out = make(map[ZoneOption]bool, len(zd.SuppressedOptions))
	}
	for k := range zd.SuppressedOptions {
		out[k] = true
	}
	return out
}
