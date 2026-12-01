/*
 * Copyright (c) 2024 Johan Stenstam, johani@johani.org
 */
package tdns

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	core "github.com/johanix/tdns/v2/core"
	"github.com/johanix/tdns/v2/edns0"
	"github.com/miekg/dns"
)

func APIzone(app *AppDetails, refreshq chan ZoneRefresher, kdb *KeyDB) func(w http.ResponseWriter, r *http.Request) {
	return func(w http.ResponseWriter, r *http.Request) {

		decoder := json.NewDecoder(r.Body)
		var zp ZonePost
		err := decoder.Decode(&zp)
		if err != nil {
			lgApi.Warn("error decoding request", "handler", "zone", "err", err)
			http.Error(w, fmt.Sprintf("bad request: %v", err), http.StatusBadRequest)
			return
		}

		lgApi.Debug("received /zone request", "cmd", zp.Command, "from", r.RemoteAddr)

		resp := ZoneResponse{
			Time:    time.Now(),
			AppName: app.Name,
		}

		// The dynamic-zones management commands handle zone existence
		// themselves in their cores (add requires absence; delete/modify/
		// list-dynamic resolve internally), so they bypass this pre-check.
		zoneLookupExempt := map[string]bool{
			"list-zones":   true,
			"add":          true,
			"delete":       true,
			"modify":       true,
			"list-dynamic": true,
			"setowner":     true,
		}
		zd, exist := Zones.Get(zp.Zone)
		app := AppClientOf(r.Context())

		defer func() {
			// An application client's answer, checked again once the
			// command has read what it reads (appAnswerRefusal).
			selfChecked := zoneLookupExempt[zp.Command] || appHeldZoneCommand(zp) || zp.Command == "update"
			if err := appAnswerRefusal(app, zp.Zone, zd, selfChecked); err != nil {
				resp = ZoneResponse{Time: resp.Time, AppName: resp.AppName, Error: true, ErrorMsg: err.Error()}
			}
			w.Header().Set("Content-Type", "application/json")
			err := json.NewEncoder(w).Encode(resp)
			if err != nil {
				lgApi.Error("json encode failed", "handler", "zone", "err", err)
			}
		}()

		// An application client acts only on its own zones (api_app.go),
		// checked on the zone just resolved, the one the command acts on.
		// Before the existence check: a zone that is not there and one
		// that is not the caller's get the same answer.
		if !zoneLookupExempt[zp.Command] {
			if err := appZoneRefusal(app, zp.Zone, zd); err != nil {
				resp.Error = true
				resp.ErrorMsg = err.Error()
				return
			}
		}
		if !exist && !zoneLookupExempt[zp.Command] {
			resp.Error = true
			resp.ErrorMsg = fmt.Sprintf("Zone %s is unknown", zp.Zone)
			return
		}
		if zd == nil && !zoneLookupExempt[zp.Command] {
			resp.Error = true
			resp.ErrorMsg = fmt.Sprintf("Zone %s: zone data is nil", zp.Zone)
			return
		}

		// Origination gate (Fix C): refuse the actions that would write into
		// the zone or advance its serial on a tdns-auth secondary. One check
		// ahead of the switch rather than a line per case, so a command added
		// to originationAPICommands is gated automatically.
		if originationAPICommands[zp.Command] {
			if msg := zoneOriginationRefusal(zd, zp.Command); msg != "" {
				resp.Error = true
				resp.ErrorMsg = msg
				return
			}
		}

		// An application client's ownership of a zone that the command
		// changes, checked again under templateApplyMu and held until the
		// command is done (appHeldZoneCommand): a zone setowner, or a modify
		// that replaces the zone, cannot come between the check and the
		// change. Operators take nothing here.
		if appHeldZoneCommand(zp) {
			unlock, err := appZoneHold(app, zp.Zone, zd)
			if err != nil {
				resp.Error = true
				resp.ErrorMsg = err.Error()
				return
			}
			defer unlock()
		}

		switch zp.Command {
		case "bump":
			// resp.Msg, err = BumpSerial(conf, cp.Zone)

			br, err := zd.BumpSerial()
			if err != nil {
				resp.Error = true
				resp.ErrorMsg = err.Error()
				return
			}
			if br.Msg != "" {
				resp.Msg = br.Msg
			} else {
				resp.Msg = fmt.Sprintf("Zone %s: bumped SOA serial from %d to %d", zp.Zone, br.OldSerial, br.NewSerial)
			}

		// "sync" is an alias for "write-zone": spool the current zone content
		// out to disk, without the freeze/thaw ritual around it. Named for
		// rndc sync, which is what an operator coming from bind9 will reach
		// for. One implementation, two names -- not two code paths that can
		// drift.
		case "write-zone", "sync":
			msg, err := zd.WriteZone(false, zp.Force)
			resp.Msg = msg
			if err != nil {
				resp.Error = true
				resp.ErrorMsg = err.Error()
			}

		case "update":
			msg, err := zd.ApiZoneUpdate(r.Context(), zp)
			resp.Msg = msg
			if err != nil {
				resp.Error = true
				resp.ErrorMsg = err.Error()
			}

		// The read half of "update" for ordinary names in the zone, as
		// get-delegation below is for a delegated child: a client that
		// provisions records here has to be able to tell "already correct"
		// from "not there yet". Without it, it either republishes on every
		// pass -- which on a signed zone re-signs and bumps the serial forever
		// -- or keeps a private copy of what it believes it wrote, which
		// drifts the moment anyone edits the zone by hand.
		//
		// Not in originationAPICommands: it changes nothing, and a secondary
		// being asked what it holds at a name is a fair question.
		case "get-name":
			nr, err := zd.ApiZoneGetName(zp)
			if err != nil {
				resp.Error = true
				resp.ErrorMsg = err.Error()
			} else {
				resp.Name = nr
				resp.Msg = fmt.Sprintf("%s: %d RRset(s) at %s",
					zd.ZoneName, len(nr.RRsets), nr.Name)
			}

		// The read half of "update" for a delegated child. Without it a client
		// can write a delegation and then has no way to confirm what the
		// server actually holds except by querying the public DNS -- a
		// different channel, with different authentication and caching, and
		// blind to anything accepted but not yet published.
		//
		// That matters most for a client that keeps delegation data in its own
		// store and has to reconcile it against the server. Read-after-write
		// over ONE authenticated channel is what makes such a reconciliation
		// trustworthy; inferring server state from the public view is not the
		// same thing.
		case "get-delegation":
			dd, err := zd.ApiZoneGetDelegation(zp)
			if err != nil {
				resp.Error = true
				resp.ErrorMsg = err.Error()
			} else {
				resp.Delegation = dd
				// The two response shapes count different things: a listing
				// counts child zones, a per-child report counts the owner
				// names its records sit at. One message for both named a
				// child that is not there and called children owner names.
				if dd.Child == "" {
					resp.Msg = fmt.Sprintf("%s: %d child zone(s) with delegation data",
						zd.ZoneName, len(dd.RRsets))
				} else {
					resp.Msg = fmt.Sprintf("%s: %d owner name(s) of delegation data for %s",
						zd.ZoneName, len(dd.RRsets), dd.Child)
				}
			}

		// The delta journal's operator surface. Not in
		// originationAPICommands: none of these change zone content, they
		// change what is stored about it, and a secondary that somehow
		// acquired a journal is exactly a zone whose journal wants inspecting.
		case "journal":
			jr, err := zd.ApiZoneJournal(zp)
			if err != nil {
				resp.Error = true
				resp.ErrorMsg = err.Error()
				return
			}
			resp.Msg = jr.Msg
			resp.Journal = jr.Journal
			resp.Instructions = jr.Instructions
			// Artefact too. Without it every purge looks to the client like one
			// whose content could not be saved -- which is the branch that
			// prints the instructions as the last remaining copy.
			resp.Artefact = jr.Artefact

		case "sign-zone":
			newrrsigs, err := zd.SignZone(r.Context(), kdb, zp.Force)
			if err != nil {
				resp.Error = true
				resp.ErrorMsg = err.Error()
			}
			resp.Msg = fmt.Sprintf("Zone %s: signed with %d new RRSIGs", zd.ZoneName, newrrsigs)

		case "resign-zone":
			newrrsigs, err := zd.ResignZone(r.Context(), kdb)
			if err != nil {
				resp.Error = true
				resp.ErrorMsg = err.Error()
			}
			resp.Msg = fmt.Sprintf("Zone %s: resigned, %d RRSIGs written by currently-active keys", zd.ZoneName, newrrsigs)

		case "policy-set":
			resp.Msg, err = setZonePolicy(r.Context(), zd, kdb, zp.Policy)
			if err != nil {
				resp.Error = true
				resp.ErrorMsg = err.Error()
			}

		case "change-policy":
			resp.Msg, err = changeZonePolicy(r.Context(), zd, kdb, zp.Policy)
			if err != nil {
				resp.Error = true
				resp.ErrorMsg = err.Error()
			}

		case "policy-reset":
			resp.Msg, err = resetZonePolicy(r.Context(), zd, kdb, zp.Force)
			if err != nil {
				resp.Error = true
				resp.ErrorMsg = err.Error()
			}

		case "proxy-key":
			resp.Msg, err = zd.ProxyKeyStatus(context.Background(), kdb, Globals.ImrEngine)
			if err != nil {
				resp.Error = true
				resp.ErrorMsg = err.Error()
			}

		case "zonemd":
			// status and verify are one command with a subcommand, not two
			// commands, because they answer the same question -- the only
			// difference is whether the server pays to recompute the digest.
			verify := zp.SubCommand == "verify"
			st, err := zd.ZonemdStatusReport(verify, VerifyZonemdOpts{
				IgnoreSerial: zp.IgnoreSerial,
			})
			if err != nil {
				resp.Error = true
				resp.ErrorMsg = err.Error()
				break
			}
			resp.Zonemd = st

		case "show-nsec-chain":
			resp.Names, err = zd.ShowNsecChain()
			if err != nil {
				resp.Error = true
				resp.ErrorMsg = err.Error()
			}

		case "freeze":
			// Role check FIRST (Fix C). OptFrozen gates DDNS and nothing else
			// (see updateresponder.go) — it does not pause refresh — so on a
			// secondary, where allow-updates is always normalized off, it is
			// functionally inert. Refusing it costs nothing real.
			//
			// Order matters: the allow-updates precondition below would
			// otherwise fire first and tell the operator to enable an option
			// the normalizer immediately strips again. Name the true reason.
			if msg := zoneOriginationRefusal(zd, "freeze"); msg != "" {
				resp.Error = true
				resp.ErrorMsg = msg
				return
			}
			// If a zone has modifications, freezing implies that the updated
			// zone data should be written out to disk.
			if !zd.Options[OptAllowUpdates] && !zd.Options[OptAllowChildUpdates] {
				resp.Error = true
				resp.ErrorMsg = fmt.Sprintf("FreezeZone: zone %s does not allow updates. Freeze would be a no-op", zd.ZoneName)
				return
			}

			if zd.Options[OptFrozen] {
				resp.Error = true
				resp.ErrorMsg = fmt.Sprintf("FreezeZone: zone %s is already frozen", zd.ZoneName)
				return
			}

			// zd.mu.Lock()
			zd.SetOption(OptFrozen, true)
			//zd.mu.Unlock()
			if zd.Options[OptDirty] {
				tosource := true
				zd.WriteZone(tosource, false)
				resp.Msg = fmt.Sprintf("Zone %s is now frozen, modifications will be written to disk", zd.ZoneName)
			} else {
				resp.Msg = fmt.Sprintf("Zone %s is now frozen", zd.ZoneName)
			}

		case "thaw":
			// Role check first, same reasoning as freeze above.
			if msg := zoneOriginationRefusal(zd, "thaw"); msg != "" {
				resp.Error = true
				resp.ErrorMsg = msg
				return
			}
			if !zd.Options[OptAllowUpdates] && !zd.Options[OptAllowChildUpdates] {
				resp.Error = true
				resp.ErrorMsg = fmt.Sprintf("ThawZone: zone %s does not allow updates. Thaw would be a no-op", zd.ZoneName)
				return
			}
			if !zd.Options[OptFrozen] {
				resp.Error = true
				resp.ErrorMsg = fmt.Sprintf("ThawZone: zone %s is not frozen", zd.ZoneName)
				return
			}
			zd.SetOption(OptFrozen, false)
			resp.Msg = fmt.Sprintf("Zone %s is now thawed", zd.ZoneName)

		case "reload":
			// XXX: Note: if the zone allows updates and is dirty, then reloading should be denied
			lgApi.Info("reloading zone, will check for delegation data changes")
			// resp.Msg, err = ReloadZone(cp.Zone, cp.Force)
			// An application client's reload is queued under appZoneHold,
			// and its answer awaited with the hold released: the refresh
			// engine does the reload, by the zone's name, and must not be
			// waited for under templateApplyMu (reloadZone).
			var hold func() (func(), error)
			if app != "" {
				hold = func() (func(), error) { return appZoneHold(app, zp.Zone, zd) }
			}
			resp.Msg, err = zd.reloadZone(refreshq, zp.Force, zp.Wait, zp.Timeout, hold)
			if err != nil {
				resp.Error = true
				resp.ErrorMsg = err.Error()
			}

		case "list-zones":
			zones := map[string]ZoneConf{}
			// Single-zone describe path (`zone desc`): scope the response to the
			// named zone and populate the extra detail fields (last-applied policy
			// record + bound-policy algorithm/lifetime detail). The bulk path below
			// is left byte-identical so `zone list` (plain and -v) is unchanged.
			if zp.Zone != "" {
				zname := dns.Fqdn(zp.Zone)
				zd, ok := Zones.Get(zname)
				if err := appZoneRefusal(app, zname, zd); err != nil {
					resp.Error = true
					resp.ErrorMsg = err.Error()
					return
				}
				if !ok || zd == nil {
					resp.Error = true
					resp.ErrorMsg = fmt.Sprintf("Zone %s is unknown", zname)
					return
				}
				zconf := buildListZoneConf(zd, zname, kdb)
				populateZoneDescDetail(r.Context(), &zconf, zd, zname, kdb)
				if testHookZoneDescRead != nil {
					testHookZoneDescRead()
				}
				// The policy records and the NOTIFY state are read by
				// the zone's name, after an upstream probe that may take
				// a while: for an application client the zone must still
				// be the one it was checked on, and still its own.
				if err := appZoneRecheck(app, zname, zd, "it was described"); err != nil {
					resp.Error = true
					resp.ErrorMsg = err.Error()
					return
				}
				zones[zname] = zconf
				resp.Zones = zones
				return
			}
			lgApi.Debug("listing zones", "count", len(Zones.Keys()))
			for item := range Zones.IterBuffered() {
				// An application client sees its own zones only. A catalog
				// zone of its own is listed, and so are its members, whose
				// API owner is that zone's.
				if !appOwnsZone(app, item.Val) {
					continue
				}
				zc := buildListZoneConf(item.Val, item.Key, kdb)
				// The row reads policy records by the zone's name: for an
				// application client, the zone must still be the one it
				// was chosen as, and its own, as in zone desc.
				if !appRowKept(app, item.Key, item.Val) {
					continue
				}
				zones[item.Key] = zc
			}
			resp.Zones = zones

		case "add":
			zoneType := Secondary
			switch strings.ToLower(zp.ZoneType) {
			case "", "secondary":
				// default
			case "primary":
				zoneType = Primary
			default:
				resp.Error = true
				resp.ErrorMsg = fmt.Sprintf("unknown zone type %q (valid: primary, secondary)", zp.ZoneType)
				return
			}
			msg, err := Conf.ProvisionDynamicZone(r.Context(), DynamicZoneInput{
				Name:        zp.Zone,
				Type:        zoneType,
				Template:    zp.Template,
				Primaries:   zp.Primaries,
				Options:     zoneOptionsFromStrings(zp.Options),
				TsigName:    zp.TsigName,
				TsigSecret:  zp.TsigSecret,
				TsigAlgo:    zp.TsigAlgo,
				TransferSrc: zp.TransferSrc,
				ApiOwner:    CallerApiOwner(r.Context()),
				AppClient:   app,
			}, true)
			if err != nil {
				resp.Error = true
				resp.ErrorMsg = err.Error()
				return
			}
			resp.Status = "accepted"
			resp.Zone = dns.Fqdn(zp.Zone)
			resp.Msg = msg
			resp.Warnings = Conf.zoneDaneWarnings(lgApi, zp.Zone)

		case "delete":
			removal, err := Conf.RemoveDynamicZoneFor(app, zp.Zone, zp.KeepKeys)
			if err != nil {
				resp.Error = true
				resp.ErrorMsg = err.Error()
				return
			}
			resp.Zone = removal.Zone
			resp.Removal = removal.forClient()
			resp.Msg = removal.Msg()
			resp.Warnings = removal.Warnings()
			// The zone is gone, but keys left behind are a delete that did
			// not finish: a client that reads only Error must not take it
			// for a success.
			// So is a removal a crash could still undo.
			if (removal.KeysError != "" && !removal.KeepKeys) || removal.NotSynced != "" {
				resp.Error = true
				resp.ErrorMsg = resp.Msg
			}

		case "modify":
			msg, err := Conf.ModifyDynamicZone(r.Context(), DynamicZoneInput{
				Name:          zp.Zone,
				Type:          Secondary,
				Template:      zp.Template,
				ClearTemplate: zp.ClearTemplate,
				Primaries:     zp.Primaries,
				Options:       zoneOptionsFromStrings(zp.Options),
				TsigName:      zp.TsigName,
				TsigSecret:    zp.TsigSecret,
				TsigAlgo:      zp.TsigAlgo,
				TransferSrc:   zp.TransferSrc,
				ApiOwner:      CallerApiOwner(r.Context()),
				AppClient:     app,
			})
			if err != nil {
				resp.Error = true
				resp.ErrorMsg = err.Error()
				return
			}
			resp.Status = "accepted"
			resp.Msg = msg
			resp.Warnings = Conf.zoneDaneWarnings(lgApi, zp.Zone)

		// Admin only (api_roles.go): handing a zone to an application, or
		// taking it back, is the operator's decision (design 4.8).
		case "setowner":
			msg, warnings, err := Conf.SetZoneApiOwner(zp.Zone, zp.ApiOwner)
			if err != nil {
				resp.Error = true
				resp.ErrorMsg = err.Error()
				return
			}
			resp.Zone = dns.Fqdn(zp.Zone)
			resp.Msg = msg
			resp.Warnings = warnings

		case "list-dynamic":
			// The persistable dynamic subset (catalog members + API-managed),
			// per ShouldPersistZone — not all zones. Catalog members are listed
			// (read-only here) but only OptApiManagedZone zones are mutable via
			// delete/modify.
			//
			// Each row is made from the one ZoneData it was chosen and, for an
			// application client, checked on: a zone that replaces it under
			// the same name meanwhile adds nothing to the row, which is
			// left out then (appRowKept, below).
			zones := map[string]ZoneConf{}
			for item := range Zones.IterBuffered() {
				zd := item.Val
				if zd == nil || !Conf.ShouldPersistZone(zd) || !appOwnsZone(app, zd) {
					continue
				}
				zc := zoneDataToZoneConf(zd, Conf.DynamicZones.ZoneDirectory)
				zc.Provisioning = zoneProvisioning(zd)
				zc.ApiManaged = zd.Options[OptApiManagedZone]
				// The effective owner, where the persisted form has the
				// recorded one (none for a catalog member).
				zc.ApiOwner = zd.EffectiveApiOwner()
				// Surface the zone's error/warning state (e.g. ConfigWarning
				// for a partially-resolved primary set) — zoneDataToZoneConf
				// deliberately omits runtime error fields.
				zc.Error = zd.Error
				zc.ErrorType = zd.ErrorType
				zc.ErrorMsg = zd.ErrorMsg
				// The live outbound settings: for a template-driven zone
				// they are not in the persisted form, being the template's.
				zd.mu.Lock()
				zc.Notify = append([]PeerConf(nil), zd.Notify...)
				zc.AllowNotify = append([]AclEntry(nil), zd.AllowNotify...)
				zc.Downstreams = append([]AclEntry(nil), zd.Downstreams...)
				zc.DownstreamAuth = append([]string(nil), zd.DownstreamAuth...)
				zd.mu.Unlock()
				// A setowner keeps the ZoneData: for an application
				// client, the row is its own still, owner field included.
				if !appRowKept(app, item.Key, zd) {
					continue
				}
				zones[zc.Name] = zc
			}
			resp.Zones = zones

		default:
			resp.ErrorMsg = fmt.Sprintf("Unknown zone command: %s", zp.Command)
			resp.Error = true
		}
	}
}

// zoneProvisioning derives the display-only lifecycle string from ZoneStatus
// and the error registry.
//
// Reads as: refusing queries -> error; nothing to serve and something is
// wrong -> error; otherwise the lifecycle.
//
// Collapsing EVERY error to "error", as this did, is the mirror image of the
// bug it is part of fixing: a zone that holds data and answers queries but
// carries a non-service-impacting warning -- a secondary serving from a subset
// of its primaries, a refresh that has gone stale -- was labelled "error"
// while a secondary that had never loaded at all rendered as an ordinary
// healthy row. Over-reporting one and under-reporting the other. The severity
// split already exists in the error registry; this uses it rather than
// inventing a second one.
//
// Display derivation only. No classification changes: HasServiceImpactingError
// and Ready are read, nothing is written.
//
// Lock discipline: this takes zd.mu itself, once, and must therefore be called
// with the lock NOT held -- zd.mu is not reentrant. Both call sites satisfy
// that; buildListZoneConf releases it (taken only to snapshot Notify) well
// before it gets here, and TestZoneProvisioningTakesTheLockItself pins the
// requirement.
//
// One lock, not three. The pieces are read together because the answer is a
// single decision over all of them: taking the lock once per piece -- as this
// did, via HasServiceImpactingError() and GetStatus(), with Error and Ready
// read outside it altogether -- lets a concurrent refresh land between the
// reads and produce a state that was never true of the zone at any instant.
// Every writer of Errors, Error, Ready and Status holds zd.mu, so the unlocked
// reads were races besides.
func zoneProvisioning(zd *ZoneData) string {
	zd.mu.Lock()
	defer zd.mu.Unlock()

	if zd.hasServiceImpactingErrorLocked() {
		return "error" // refusing queries
	}
	if zd.Error && !zd.Ready {
		return "error" // never loaded, and something is wrong
	}
	return ZoneStatusToString[zd.Status]
}

// buildListZoneConf builds the display ZoneConf for one zone exactly as the bulk
// `list-zones` path renders it (type/store/options/primaries/notify/error state
// plus effective-policy and override info). It is shared by the bulk listing and
// the single-zone `zone desc` path so both show identical base fields; `zone
// desc` additionally fills the detail fields via populateZoneDescDetail.
func buildListZoneConf(zd *ZoneData, zname string, kdb *KeyDB) ZoneConf {
	options := []ZoneOption{}
	for opt, val := range zd.Options {
		if val {
			options = append(options, opt)
		}
	}

	// For secondary zones, list as-written primaries from runtime state.
	primaries := clonePeerConfs(zd.PrimariesConf)

	// Value and source together, from one resolver, so the displayed source
	// always matches the displayed value.
	outboundMode, outboundSource := zd.EffectiveOutboundSoaSerialWithSource()

	// Snapshot the notify slice under the lock — the catalog notify add/remove
	// handlers mutate zd.Notify under zd.mu, so an unsynchronized read here would
	// race the slice header.
	zd.mu.Lock()
	notifySnapshot := append([]PeerConf(nil), zd.Notify...)
	zd.mu.Unlock()

	// Effective DNSSEC policy (the one bound to the running zone) and, when it
	// came from a dynamic set-policy override, the config-base policy it overrides
	// (for display). A lookup error degrades that one zone's override flag to
	// false (the listing still succeeds); log it rather than silently swallow.
	_, overridden, ovErr := GetZonePolicyOverride(kdb, zname)
	if ovErr != nil {
		lgApi.Warn("list-zones: failed to read DNSSEC policy override", "zone", zname, "err", ovErr)
	}
	configPolicy := ""
	if overridden {
		// Conf.Zones is replaced wholesale by a config reload; guard the scan with
		// confMu (read lock).
		confMu.RLock()
		for i := range Conf.Zones {
			// ZoneConf.Name keeps the case the operator wrote in the config;
			// zname is the folded registry key. Comparing them as bytes stopped
			// working the moment zd.ZoneName started being folded (#417), so a
			// zone declared Example.COM. could no longer find its own config
			// entry and lost its policy name here.
			if core.EqualNames(dns.Fqdn(Conf.Zones[i].Name), zname) {
				configPolicy = Conf.Zones[i].DnssecPolicy
				break
			}
		}
		confMu.RUnlock()
	}

	return ZoneConf{
		Name:                   zname,
		Type:                   ZoneTypeToString[zd.ZoneType],
		Store:                  ZoneStoreToString[zd.ZoneStore],
		Dirty:                  zd.Options[OptDirty],
		Frozen:                 zd.Options[OptFrozen],
		Options:                options,
		Error:                  zd.Error,
		ErrorType:              zd.ErrorType,
		ErrorMsg:               zd.ErrorMsg,
		RefreshCount:           zd.RefreshCount,
		SourceCatalog:          zd.SourceCatalog,
		ApiManaged:             zd.Options[OptApiManagedZone],
		ApiOwner:               zd.EffectiveApiOwner(),
		Provisioning:           zoneProvisioning(zd),
		Zonefile:               zd.Zonefile,
		Primaries:              primaries,
		Notify:                 notifySnapshot, // Notify addresses (displayed by CLI)
		EffectiveDnssecPolicy:  zd.DnssecPolicyName,
		DnssecPolicyOverridden: overridden,
		DnssecPolicyConfigBase: configPolicy,

		// Serial visibility (§7). Free — both are already on ZoneData, no
		// network — so the bulk listing carries them and `zone list -v` can
		// show outbound vs inbound side by side. The live per-primary probe
		// is single-zone only; see populateZoneDescDetail.
		CurrentSerial:              zd.CurrentSerial,
		IncomingSerial:             zd.IncomingSerial,
		EffectiveOutboundSoaSerial: outboundMode,
		OutboundSoaSerialSource:    outboundSource,
		AddTransportSignalSource:   zd.transportSignalSource(),
	}
}

// testHookZoneDescRead, when set, runs in `zone desc` once the description
// is read, before it is sent. Tests only.
var testHookZoneDescRead func()

// populateZoneDescDetail fills the `zone desc`-only detail fields on zconf: the
// zone's last-applied DNSSEC-policy record (from the keystore) and a display
// projection of the policy currently bound to the running zone. Both degrade
// gracefully — an absent applied record leaves AppliedPolicy empty; an unsigned
// zone (no bound policy) or a bound-policy name that is not resolvable in the
// live config snapshot leaves PolicyDetail nil — so the describe listing always
// succeeds. The bound policy is read from the immutable runtime-config snapshot
// (ConfLive), which is lock-free: a concurrent reload publishes a fresh snapshot
// rather than mutating in place, so pol is a stable value copy.
func populateZoneDescDetail(ctx context.Context, zconf *ZoneConf, zd *ZoneData, zname string, kdb *KeyDB) {
	// Live per-primary SOA probe (§7). Single-zone only — one query per
	// configured primary — and read-only. Per-primary rather than one value is
	// the point: two masters disagreeing about a zone's serial is the failure
	// that motivated the MUST-NOT-MODIFY work, and there was previously no way
	// to see it from tdns.
	if len(zd.Upstreams) > 0 {
		zconf.UpstreamSerials = zd.ProbeUpstreamSerials(ctx, &Conf)
	}
	// Per-target NOTIFY delivery (#528): a read of the Notifier's state, no
	// network I/O.
	if t := Conf.Internal.NotifyTracker; t != nil {
		zconf.DownstreamNotifies = t.Status(zname)
	}

	name, source, appliedAt, ok, err := GetZoneAppliedPolicyDetail(kdb, zname)
	if err != nil {
		// Surface the failure distinctly (not as an absent record) so the CLI can
		// tell a backend error apart from "nothing was ever applied"; also log it.
		lgApi.Warn("zone desc: failed to read applied policy", "zone", zname, "err", err)
		zconf.AppliedError = err.Error()
	} else if ok {
		zconf.AppliedPolicy = name
		zconf.AppliedSource = source
		zconf.AppliedAt = appliedAt
	}

	polName := zd.DnssecPolicyName
	if polName == "" {
		return // unsigned zone: no bound policy → PolicyDetail stays nil ("not signed")
	}
	pol, polOK := ConfLive().DnssecPolicies[polName]
	if !polOK {
		return // bound policy not in the live snapshot → PolicyDetail stays nil ("policy unavailable")
	}
	zconf.PolicyDetail = &DnssecPolicyView{
		Name:               polName,
		Error:              pol.Error,
		Mode:               pol.Mode,
		Algorithm:          pol.Algorithm,
		KSKAlgorithm:       pol.KSKAlgorithm,
		ZSKAlgorithm:       pol.ZSKAlgorithm,
		KSKLifetime:        pol.KSK.Lifetime,
		ZSKLifetime:        pol.ZSK.Lifetime,
		CSKLifetime:        pol.CSK.Lifetime,
		SigValidityDefault: pol.SigValidity.Default,
		SigValidityDNSKEY:  pol.SigValidity.DNSKEY,
		SigValidityDS:      pol.SigValidity.DS,
		StandbyZSKs:        pol.StandbyZSKs,
		StandbyKSKs:        pol.StandbyKSKs,
	}
}

// zoneOptionsFromStrings converts ZoneOption name strings (from the API) into
// the option map the cores expect. Unknown names are ignored.
func zoneOptionsFromStrings(strs []string) map[ZoneOption]bool {
	if len(strs) == 0 {
		return nil
	}
	opts := map[ZoneOption]bool{}
	for _, s := range strs {
		if opt, ok := StringToZoneOption[s]; ok {
			opts[opt] = true
		}
	}
	return opts
}

// setZonePolicy binds a zone to a named (config-defined) DNSSEC policy at
// runtime, persisting it as a per-zone override (so the change survives restart
// without rewriting the operator's YAML) and re-signing under it. It is the
// everyday "rebind this zone's policy" command; its intended use is switching to
// a differently-named but SAME-algorithm policy (a change of sig-validity, TTLs
// or key lifetimes).
//
// An abrupt ALGORITHM change is not applied here: the reconcile backstop in
// SignZone refuses a KSK algorithm change (always) and a ZSK algorithm change in
// strict mode, and the transactional core then reverts, persisting nothing. So
// set-policy either applies a same-algorithm change immediately or refuses; it
// never performs the legacy synchronous key-swap. (Route a gradual ZSK algorithm
// roll via change-policy; force an abrupt switch via policy-reset.)
func setZonePolicy(ctx context.Context, zd *ZoneData, kdb *KeyDB, policyName string) (string, error) {
	policyName = strings.TrimSpace(policyName)
	if policyName == "" {
		return "", fmt.Errorf("policy-set: no policy specified")
	}
	// Read the resolved policy from the immutable runtime-config snapshot: a
	// concurrent config reload publishes a new snapshot rather than mutating in
	// place, so this is lock-free and pol is a stable value copy.
	pol, ok := ConfLive().DnssecPolicies[policyName]
	if !ok {
		return "", fmt.Errorf("policy-set: DNSSEC policy %q does not exist", policyName)
	}
	if pol.Error != "" {
		return "", fmt.Errorf("policy-set: DNSSEC policy %q is broken: %s", policyName, pol.Error)
	}
	if !zd.Options[OptOnlineSigning] && !zd.Options[OptInlineSigning] {
		return "", fmt.Errorf("policy-set: zone %s is not signed (neither online-signing nor inline-signing)", zd.ZoneName)
	}
	// On an owned zone the algorithms, lifetimes, standby counts and the
	// rollover method are the owner's (design Q1); a policy that keeps them
	// and changes only the mechanism fields may still be set.
	if zoneOwned(zd) && ownerPolicyFieldsDiffer(zd.DnssecPolicy, &pol) {
		return "", ownedRefusal(zd, "policy-set")
	}

	// Capture the current policy name + algorithms for the operator message
	// (transition wording + whether the change transiently double-signs). This
	// is for REPORTING ONLY — the transactional core snapshots its own state for
	// revert-on-failure and must never be handed the in-memory binding to
	// classify against (design lock ①).
	zd.mu.Lock()
	oldName := zd.DnssecPolicyName
	var oldKSKAlg, oldZSKAlg uint8
	if zd.DnssecPolicy != nil {
		oldKSKAlg, oldZSKAlg = zd.DnssecPolicy.KSKAlgorithm, zd.DnssecPolicy.ZSKAlgorithm
	}
	zd.mu.Unlock()
	// A different algorithm in either role means new keys are introduced
	// alongside the retired old ones — the zone is transiently double-signed.
	algChanged := oldKSKAlg != pol.KSKAlgorithm || oldZSKAlg != pol.ZSKAlgorithm

	// Rebind → re-sign → persist applied + CLI override, transactionally: on a
	// sign failure the shared core reverts the in-memory binding and persists
	// nothing, so the zone is never left bound to a policy it was not signed
	// under. The additive sign reconciles (retire wrong-alg, generate new) and
	// adds new-key RRSIGs, leaving retired keys' RRSIGs in place for a graceful
	// transition.
	newrrsigs, err := applyZonePolicyTransactional(ctx, zd, kdb, &pol, policyName, PolicyApplySourceCommand)
	if err != nil {
		return "", fmt.Errorf("policy-set: %w", err)
	}

	// Build an explicit, multi-line message: a live DNSSEC policy change is
	// intrusive (transient double-signing + divergence from the YAML config),
	// so spell out what happened and what the operator should do.
	var b strings.Builder
	if oldName != "" && oldName != policyName {
		fmt.Fprintf(&b, "Zone %s: DNSSEC policy changed from %q to %q (%d new RRSIGs).\n",
			zd.ZoneName, oldName, policyName, newrrsigs)
	} else {
		fmt.Fprintf(&b, "Zone %s: DNSSEC policy set to %q (%d new RRSIGs).\n",
			zd.ZoneName, policyName, newrrsigs)
	}
	b.WriteString("WARNING: the policy change is stored in the keystore, not the zone config.\n")
	if algChanged {
		b.WriteString("WARNING: this change has caused multiple signatures on RRsets (new keys+sigs added alongside the old).\n")
	}
	fmt.Fprintf(&b, "NOTE #1: update the zone's dnssecpolicy in YAML to make %q the permanent policy.", policyName)
	if algChanged {
		fmt.Fprintf(&b, "\nNOTE #2: to clean up keys and signatures from the previous policy use \"... keystore dnssec policy-cleanup -z %s\" (note that this may break DNSSEC validation).", zd.ZoneName)
	}
	return b.String(), nil
}

// changeZonePolicy binds a zone toward a new DNSSEC policy for a gradual,
// relaxed-mode ZSK ALGORITHM rollover. Unlike set-policy (which refuses an
// abrupt algorithm change: the reconcile backstop rejects the synchronous swap),
// change-policy only sets the algorithm of FUTURE-generated keys: it writes the
// ZonePolicyOverride target + rebinds zd.DnssecPolicy, then the existing FIFO
// ZSK pipeline drains in order. `auto-rollover asap -z <zone> --zsk` is the
// throttle. The relaxed reconcile (sign.go) no-ops the synchronous retire, so
// reusing set-policy's path is safe (D3).
//
// Entry-layer safety gates, all validated BEFORE any override write or rebind
// so the zone is never left half-changed:
//   - CSK target: refused (a CSK alg change is parent-coordinated engine work,
//     not built; the reconcile early-returns on CSK and never sees it).
//   - both-role target (KSK alg AND ZSK alg differ): refused — roll one role at
//     a time (§4.1).
//   - re-entrancy: a ZSK alg roll already in flight (fuller drain-window
//     predicate): refused.
//   - KSK alg target while a KSK rollover, or a DS push to a parent that
//     holds DS for the zone, is in flight: refused, naming what the engine
//     waits for. The engine's first DS publication to a parent with no DS
//     does not block (firstDSPublicationWithoutParentDS).
//   - KSK-only alg target / strict mode: deferred to the reconcile, which
//     refuses (defensive backstop) — but we surface a clean error here too.
func changeZonePolicy(ctx context.Context, zd *ZoneData, kdb *KeyDB, policyName string) (string, error) {
	if zoneOwned(zd) {
		return "", ownedRefusal(zd, "policy-change")
	}
	policyName = strings.TrimSpace(policyName)
	if policyName == "" {
		return "", fmt.Errorf("change-policy: no policy specified")
	}
	pol, ok := ConfLive().DnssecPolicies[policyName]
	if !ok {
		return "", fmt.Errorf("change-policy: DNSSEC policy %q does not exist", policyName)
	}
	if pol.Error != "" {
		return "", fmt.Errorf("change-policy: DNSSEC policy %q is broken: %s", policyName, pol.Error)
	}
	if !zd.Options[OptOnlineSigning] && !zd.Options[OptInlineSigning] {
		return "", fmt.Errorf("change-policy: zone %s is not signed (neither online-signing nor inline-signing)", zd.ZoneName)
	}

	// The gates below read the current binding and the rollover engines'
	// state, and the bind changes what those engines act on. Hold the
	// per-zone rollover lock -- the one the KSK and ZSK rollover ticks
	// take -- from reading the binding to the end of the bind, so that
	// neither a tick nor a second change-policy can move the zone out of
	// the state a gate admitted it in before the bind lands.
	rolloverLock := AcquireRolloverLock(zd.ZoneName)
	rolloverLock.Lock()
	rolloverLocked := true
	unlockRollover := func() {
		if rolloverLocked {
			rolloverLocked = false
			rolloverLock.Unlock()
		}
	}
	defer unlockRollover()

	// Capture the current (source) policy algorithms/mode.
	zd.mu.Lock()
	cur := zd.DnssecPolicy
	zd.mu.Unlock()
	var curKSKAlg, curZSKAlg uint8
	if cur != nil {
		curKSKAlg, curZSKAlg = cur.KSKAlgorithm, cur.ZSKAlgorithm
	}

	// --- Entry guards (before any override write / rebind) ---

	// CSK target (or current zone in CSK mode): an algorithm change to/within a
	// CSK is parent-coordinated and not built. The reconcile early-returns on
	// CSK, so this MUST be caught here.
	if pol.Mode == DnssecPolicyModeCSK || (cur != nil && cur.Mode == DnssecPolicyModeCSK) {
		return "", fmt.Errorf("change-policy: CSK algorithm rollover not implemented for zone %s (a CSK is SEP-flagged with a parent DS — route via the engine, not yet built)", zd.ZoneName)
	}

	kskChanged := curKSKAlg != pol.KSKAlgorithm
	zskChanged := curZSKAlg != pol.ZSKAlgorithm

	// Both-role target: roll one role at a time (§4.1).
	if kskChanged && zskChanged {
		return "", fmt.Errorf("change-policy: policy %q changes BOTH the KSK (%s→%s) and ZSK (%s→%s) algorithm for zone %s; roll one role at a time (issue two policy changes in sequence)",
			policyName,
			dns.AlgorithmToString[curKSKAlg], dns.AlgorithmToString[pol.KSKAlgorithm],
			dns.AlgorithmToString[curZSKAlg], dns.AlgorithmToString[pol.ZSKAlgorithm], zd.ZoneName)
	}

	// KSK-only algorithm change: bound here, carried by the auto-rollover
	// engine (double-signature ordering, whatever rollover.method says).
	// This command binds and gates; the engine's next tick spawns the roll.
	// Gates, in order: an engine must exist; no KSK rollover of any kind
	// may be in flight (K-3, both the DS dance and the drain); no ZSK
	// algorithm roll may be draining (D-11, the shared check below); and
	// the zone must not carry an engine-blocking error.
	//
	// The engine's first DS publication to a parent that holds no DS is
	// not "in flight" in that sense (firstDSPublicationWithoutParentDS):
	// it never ends on its own, and nothing at the parent depends on it,
	// so it does not block. The roll it gives way to is recorded as
	// insecure (kskAlgRollStartsInsecure).
	var parentNoDS *RolloverZoneRow
	if kskChanged {
		if pol.Rollover.Method == RolloverMethodNone {
			return "", fmt.Errorf("change-policy: policy %q has no auto-rollover engine (rollover.method: none); a KSK algorithm change for zone %s (%s→%s) is parent-coordinated and needs rollover.method multi-ds or double-signature",
				policyName, zd.ZoneName, dns.AlgorithmToString[curKSKAlg], dns.AlgorithmToString[pol.KSKAlgorithm])
		}
		row, err := LoadRolloverZoneRow(kdb, zd.ZoneName)
		if err != nil {
			return "", fmt.Errorf("change-policy: reading rollover state for zone %s: %w", zd.ZoneName, err)
		}
		if block := kskRolloverPolicyChangeBlock(zd.ZoneName, row); block != "" {
			return "", fmt.Errorf("change-policy: cannot change the KSK algorithm yet: %s", block)
		}
		if kskAlgRollStartsInsecure(row) {
			parentNoDS = row
		}
		if st, err := kskAlgRollInFlight(kdb, zd.ZoneName, curKSKAlg); err != nil {
			return "", fmt.Errorf("change-policy: checking in-flight KSK algorithm roll for zone %s: %w", zd.ZoneName, err)
		} else if st.InFlight {
			return "", fmt.Errorf("change-policy: a KSK algorithm rollover is already in progress for zone %s (%s→%s); let it finish and then change policy again, or cancel it before the parent has confirmed the DS with \"auto-rollover cancel -z %s --ksk --alg-roll\"",
				zd.ZoneName, dns.AlgorithmToString[st.FromAlg()], dns.AlgorithmToString[st.ToAlg], zd.ZoneName)
		}
		if zd.HasAutoRolloverImpactingError() {
			errs, _ := collectRolloverGatingErrorMessages(zd.ZoneName)
			return "", fmt.Errorf("change-policy: the auto-rollover engine is blocked for zone %s and cannot carry a KSK algorithm change: %s",
				zd.ZoneName, strings.Join(errs, "; "))
		}
	}

	// Re-entrancy: refuse if a ZSK alg roll is already in flight. "In flight" is
	// measured against the zone's CURRENTLY-BOUND ZSK algorithm (curZSKAlg), NOT
	// the incoming target: before any roll, every ZSK is on the bound algorithm,
	// so there is nothing in flight and this first change-policy proceeds. A
	// genuine mid-roll has ZSKs of an algorithm other than the bound policy's
	// (standby/active/retired) — that is what we refuse a second change-policy
	// on. This also catches the back-to-original sub-case: mid fastroll→mayo1
	// (bound=mayo1) the still-draining old ED25519 ZSKs are ≠ the bound MAYO1, so
	// a change-policy back to ED25519 is correctly refused while they drain.
	if inflight, err := zskAlgRollInFlight(kdb, zd.ZoneName, curZSKAlg); err != nil {
		return "", fmt.Errorf("change-policy: checking in-flight roll for zone %s: %w", zd.ZoneName, err)
	} else if inflight.InFlight {
		return "", fmt.Errorf("change-policy: a ZSK algorithm rollover is already in progress for zone %s (%s→%s); wait for it to complete, or cancel it with \"auto-rollover cancel -z %s --zsk\" before changing course",
			zd.ZoneName, dns.AlgorithmToString[inflight.FromAlg], dns.AlgorithmToString[inflight.ToAlg], zd.ZoneName)
	}

	// One role at a time, the other way round (D-11): a ZSK algorithm change
	// while a KSK algorithm rollover is draining is refused.
	if zskChanged {
		if st, err := kskAlgRollInFlight(kdb, zd.ZoneName, curKSKAlg); err != nil {
			return "", fmt.Errorf("change-policy: checking in-flight KSK algorithm roll for zone %s: %w", zd.ZoneName, err)
		} else if st.InFlight {
			return "", fmt.Errorf("change-policy: a KSK algorithm rollover is in progress for zone %s (%s→%s); roll one role at a time -- wait for it to complete before changing the ZSK algorithm",
				zd.ZoneName, dns.AlgorithmToString[st.FromAlg()], dns.AlgorithmToString[st.ToAlg])
		}
	}

	// Strict mode: a ZSK alg change is not implemented (the reconcile refuses).
	// Surface it here cleanly before touching anything. A same-algorithm /
	// timing-only change is always allowed (no roll happens).
	if zskChanged && Conf.Internal.Completeness != CompletenessRelaxed {
		return "", fmt.Errorf("change-policy: strict-mode ZSK algorithm rollover not implemented for zone %s (%s→%s); set dnssec.completeness: relaxed to roll the ZSK algorithm gradually",
			zd.ZoneName, dns.AlgorithmToString[curZSKAlg], dns.AlgorithmToString[pol.ZSKAlgorithm])
	}

	// --- Bind the target via the shared transactional core (rebind → re-sign →
	// persist applied + CLI override, revert on failure). In relaxed mode the
	// reconcile no-ops the synchronous swap, so SignZone here only adds RRSIGs by
	// the (unchanged) active keys + re-stages the pipeline; no old-alg active ZSK
	// is retired. ---
	zd.mu.Lock()
	oldName := zd.DnssecPolicyName
	zd.mu.Unlock()

	if _, err := applyZonePolicyTransactional(ctx, zd, kdb, &pol, policyName, PolicyApplySourceCommand); err != nil {
		return "", fmt.Errorf("change-policy: %w", err)
	}
	// The bind is in; the parent lookup below need not hold up the engine.
	unlockRollover()

	var b strings.Builder
	if oldName != "" && oldName != policyName {
		fmt.Fprintf(&b, "Zone %s: DNSSEC policy bound from %q to %q.\n", zd.ZoneName, oldName, policyName)
	} else {
		fmt.Fprintf(&b, "Zone %s: DNSSEC policy bound to %q.\n", zd.ZoneName, policyName)
	}
	switch {
	case kskChanged:
		fmt.Fprintf(&b, "KSK algorithm will roll %s → %s via DOUBLE-SIGNATURE: the rollover engine mints a %s KSK straight into active, double-signs the DNSKEY RRset with both keys, waits propagation-delay plus the served DNSKEY TTL, replaces the DS at the parent with the %s DS (RFC 6781 §4.1.4), and removes the %s KSK once the parent has confirmed the swap and the drain window (parent DS TTL included) has elapsed.\n",
			dns.AlgorithmToString[curKSKAlg], dns.AlgorithmToString[pol.KSKAlgorithm],
			dns.AlgorithmToString[pol.KSKAlgorithm], dns.AlgorithmToString[pol.KSKAlgorithm], dns.AlgorithmToString[curKSKAlg])
		if parentNoDS != nil {
			fmt.Fprintf(&b, "The parent held no DS for zone %s at the engine's last poll (%s), so the roll will not wait for the parent: the new KSK's DS is still requested, a poll that still shows no DS ends the parent step, and the %s KSK is removed after propagation-delay plus the DNSKEY/RRSIG TTL drain. Should the parent be seen holding a DS meanwhile, the roll continues as an ordinary one. Afterwards the first DS publication resumes for the %s KSK.\n",
				zd.ZoneName, strings.TrimSpace(parentNoDS.LastDsObservedAt.String),
				dns.AlgorithmToString[curKSKAlg], dns.AlgorithmToString[pol.KSKAlgorithm])
		}
		fmt.Fprintf(&b, "This command does NOT perform the roll; the engine starts it on its next tick. Watch it with \"auto-rollover status -z %s --ksk\".\n", zd.ZoneName)
		if warn := kskAlgRollBindWarning(ctx, zd, &pol); warn != "" {
			fmt.Fprintf(&b, "WARNING: %s\n", warn)
		}
	case zskChanged:
		fmt.Fprintf(&b, "ZSK algorithm will roll %s → %s GRADUALLY: future-generated ZSKs carry the new algorithm and the existing keys drain in FIFO order.\n",
			dns.AlgorithmToString[curZSKAlg], dns.AlgorithmToString[pol.ZSKAlgorithm])
		fmt.Fprintf(&b, "This command does NOT perform the roll. It advances on the normal ZSK cadence, or run \"auto-rollover asap -z %s --zsk\" to promote the next standby now; run it again after each promotion to drain faster. A repeat while a request is pending changes nothing.\n", zd.ZoneName)
	default:
		b.WriteString("Algorithms unchanged; new policy timings take effect. No algorithm roll is triggered.\n")
	}
	b.WriteString("WARNING: the policy change is stored in the keystore, not the zone config.\n")
	fmt.Fprintf(&b, "NOTE: update the zone's dnssecpolicy in YAML to make %q the permanent policy.", policyName)
	return b.String(), nil
}

// kskAlgRollBindWarning is the bind-time heads-up for a KSK algorithm
// change: if the parent advertises no usable DSYNC scheme, the roll will
// double-sign and then sit in parent-push-softfail until the parent does
// (safe, but invisible unless someone reads status). Best-effort and
// bounded: no IMR, a lookup failure or a slow parent produce a hedged line
// or nothing, never a refusal.
func kskAlgRollBindWarning(ctx context.Context, zd *ZoneData, pol *DnssecPolicy) string {
	imr := Conf.Internal.ImrEngine
	if imr == nil || pol == nil {
		return ""
	}
	lctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	// The same plan and the same choice the DS delivery makes (delsync_ds.go),
	// built in report mode so nothing on the zone changes.
	plan, err := zd.buildParentSyncPlan(lctx, zd.KeyDB, imr, SyncRoleChild, true)
	if err != nil {
		return fmt.Sprintf("could not check the parent's DSYNC advertisement (%v); if the parent advertises no usable scheme the roll will wait in parent-push-softfail until it does", err)
	}
	choices, _, _, err := rolloverSchemeChoices(plan, pol)
	if err != nil || len(choices) == 0 {
		reason := plan.Summary()
		if err != nil {
			reason = err.Error()
		}
		// The same three readings the DS delivery gives: the config names
		// no scheme, a local error of the config (an invalid preference, a
		// credential missing for the one scheme on offer), or a parent that
		// advertises nothing the policy accepts. Only the last is the
		// parent's.
		switch {
		case plan.noSchemesConfigured():
			return fmt.Sprintf("no scheme is configured in parentsync.schemes, so no DS can reach the parent (%s); the roll will double-sign and then wait in parent-push-softfail until one is", reason)
		case err != nil && !errors.Is(err, errNoUsableScheme):
			return fmt.Sprintf("the DS delivery has a local configuration error (%s); the roll will double-sign and then wait in parent-push-softfail until it is fixed", reason)
		}
		return fmt.Sprintf("the parent advertises no DSYNC scheme the policy can use (%s); the roll will double-sign and then wait in parent-push-softfail until the parent advertises one", reason)
	}
	return ""
}

// resetZonePolicy is the `zone dnssec policy-reset` escape hatch (test/lab). An
// abrupt policy switch that changes a zone's KSK/ZSK ALGORITHM has gradual,
// safe paths — policy-change rolls a ZSK algorithm in relaxed completeness
// mode and hands a KSK algorithm change to the auto-rollover engine — but
// those take a drain window, which blocks iteration on test zones.
// policy-reset is the destructive shortcut: it forces the zone's
// active key set to match the config policy's algorithms per role, then re-signs
// under config, records applied=config, and clears the CLI override.
//
// It is SURGICAL: only the role(s) whose algorithm actually changed are dropped
// and regenerated; a key whose algorithm is already correct is kept. So a
// ZSK-only change keeps the KSK and the parent DS INTACT (no warning); only a KSK
// algorithm change (or a CSK alg / mode change) breaks the chain of trust — the
// parent DS no longer matches the new KSK and validators go BOGUS until the
// operator re-publishes the DS. Because it pre-aligns the keys before re-signing,
// it works even in strict completeness mode (reconcile has nothing to refuse).
//
// Without --confirm it is a DRY RUN: it reports what it WOULD do (which roles
// would roll, and whether the parent DS would break) and changes nothing.
// --confirm performs the reset. The only gates are --confirm and a single zone.

// boundPolicyMode returns the zone's currently-bound DNSSEC policy Mode
// ("ksk-zsk" | "csk"), or "" when unbound. Read under zd.mu.
func boundPolicyMode(zd *ZoneData) string {
	zd.mu.Lock()
	defer zd.mu.Unlock()
	if zd.DnssecPolicy == nil {
		return ""
	}
	return zd.DnssecPolicy.Mode
}

func resetZonePolicy(ctx context.Context, zd *ZoneData, kdb *KeyDB, confirm bool) (string, error) {
	if zoneOwned(zd) {
		return "", ownedRefusal(zd, "policy-reset")
	}
	// Resolve the zone's CONFIG-base policy (its YAML dnssecpolicy) — what the
	// zone falls back to once the override + applied records are cleared. Read
	// the name from Conf.Zones (as the list-zones handler does) and the struct
	// from the ConfLive() snapshot (lock-free). These guards run for the dry-run
	// too, so a preview also surfaces a missing/broken config policy.
	// Conf.Zones is replaced wholesale by a config reload; guard the scan with
	// confMu (read lock), matching the list-zones handler above.
	var configName string
	confMu.RLock()
	for i := range Conf.Zones {
		// Same pair as in the list-zones handler above: config-case name
		// against the folded zone name. A miss here is not cosmetic -- it is
		// the difference between resetting to the configured policy and
		// refusing because the zone appears to have none.
		if core.EqualNames(dns.Fqdn(Conf.Zones[i].Name), zd.ZoneName) {
			configName = strings.TrimSpace(Conf.Zones[i].DnssecPolicy)
			break
		}
	}
	confMu.RUnlock()
	if configName == "" {
		return "", fmt.Errorf("policy-reset: zone %s has no config-base dnssecpolicy to reset to (dynamic/API-managed zones are not supported)", zd.ZoneName)
	}
	pol, ok := ConfLive().DnssecPolicies[configName]
	if !ok {
		return "", fmt.Errorf("policy-reset: config dnssecpolicy %q for zone %s does not exist", configName, zd.ZoneName)
	}
	if pol.Error != "" {
		return "", fmt.Errorf("policy-reset: config dnssecpolicy %q for zone %s is broken: %s", configName, zd.ZoneName, pol.Error)
	}
	if !zd.Options[OptOnlineSigning] && !zd.Options[OptInlineSigning] {
		return "", fmt.Errorf("policy-reset: zone %s is not signed (neither online-signing nor inline-signing)", zd.ZoneName)
	}

	// DRY RUN (no --confirm): compute the per-role decision READ-ONLY and report
	// what WOULD happen — no key drop, no re-sign, no DB write. This is the
	// preview an operator gets before committing; the destructive run needs
	// --confirm. currentMode is the zone's currently-bound policy Mode, so a
	// genuine split↔CSK mode change is detected from that reliable field.
	if !confirm {
		kskChanged, zskChanged, err := zoneActiveKeyRoleChanges(kdb, zd.ZoneName, &pol, boundPolicyMode(zd))
		if err != nil {
			return "", fmt.Errorf("policy-reset: inspecting active keys for zone %s: %w", zd.ZoneName, err)
		}
		return policyResetDryRunReport(zd.ZoneName, configName, pol.Mode, kskChanged, zskChanged), nil
	}

	// Serialize the WHOLE reset (per-role decision → drop/regen the changed
	// role(s) → re-sign → clear override) against concurrent policy applies on
	// this zone. We hold policyApplyMu ourselves and call the *Locked apply
	// variant below to avoid a double-lock.
	zd.policyApplyMu.Lock()
	defer zd.policyApplyMu.Unlock()

	// Recompute the per-role decision UNDER policyApplyMu so the decision and the
	// key mutation are atomic w.r.t. other applies (the dry-run's read above was
	// advisory). currentMode is read (before the rebind) from the reliable Mode
	// field, not inferred from key shape. kskChanged ⇒ the parent DS breaks.
	kskChanged, zskChanged, err := zoneActiveKeyRoleChanges(kdb, zd.ZoneName, &pol, boundPolicyMode(zd))
	if err != nil {
		return "", fmt.Errorf("policy-reset: inspecting active keys for zone %s: %w", zd.ZoneName, err)
	}

	switch {
	case kskChanged:
		lgApi.Warn("policy-reset: KSK algorithm changing — DROPPING the KSK and BREAKING the chain of trust until the parent DS is re-published",
			"zone", zd.ZoneName, "config_policy", configName, "zsk_changed", zskChanged)
	case zskChanged:
		lgApi.Info("policy-reset: rolling the ZSK algorithm only (KSK and parent DS unchanged)",
			"zone", zd.ZoneName, "config_policy", configName)
	default:
		lgApi.Info("policy-reset: active keys already match config — no key roll, re-signing only",
			"zone", zd.ZoneName, "config_policy", configName)
	}

	// 1) Rebind to the config policy BEFORE mutating keys, so regeneration and the
	// re-sign use the CONFIG algorithms. Snapshot the old binding to restore it if
	// the key mutation fails (its tx rolls back, leaving the original keys intact).
	zd.mu.Lock()
	oldPol := zd.DnssecPolicy
	oldName := zd.DnssecPolicyName
	zd.DnssecPolicy = &pol
	zd.DnssecPolicyName = configName
	zd.mu.Unlock()

	// 2) Surgically drop+regenerate only the changed role(s), keeping any key
	// whose algorithm is already correct — so a ZSK-only change leaves the KSK
	// (and the parent DS) untouched. Skipped entirely when nothing changed. The
	// keystore mutation is atomic: on failure the tx rolled back (original keys
	// intact) → restore the binding and tell the operator to retry.
	if kskChanged || zskChanged {
		surviving, ferr := kdb.forceZoneKeysToPolicyRoles(zd, &pol, kskChanged, zskChanged)
		if ferr != nil {
			zd.mu.Lock()
			zd.DnssecPolicy = oldPol
			zd.DnssecPolicyName = oldName
			zd.mu.Unlock()
			return "", fmt.Errorf("policy-reset: dropping/regenerating the changed key role(s) for zone %s FAILED — no persisted records were changed and the original keys are intact; re-run `zone dnssec policy-reset --confirm`: %w", zd.ZoneName, ferr)
		}

		// The new key set is now COMMITTED. Every failure from here means "run
		// resign" — NOT re-run policy-reset.
		//
		// 2a) Force a fresh active-key read: the regen invalidated the cache, and a
		// stale read would make the re-sign refuse on an algorithm mismatch.
		if _, err := zd.refreshActiveDnssecKeys(kdb, "policy-reset: after key regen"); err != nil {
			return "", fmt.Errorf("policy-reset: re-reading regenerated keys for zone %s FAILED — the new config-policy keys are already in the keystore but the zone is not yet re-signed; run `zone dnssec resign -z %s` to converge: %w", zd.ZoneName, zd.ZoneName, err)
		}
		// 2b) Strip the now-stale served signatures (orphans + every DNSKEY RRSIG)
		// AFTER the keystore commit and BEFORE the re-sign regenerates fresh ones.
		// Doing this post-commit is what makes the whole reset transactionally safe:
		// a keystore commit failure can never leave the served zone unsigned.
		if _, err := stripStaleRRSIGsForKeySet(ctx, zd, surviving); err != nil {
			return "", fmt.Errorf("policy-reset: stripping stale signatures for zone %s FAILED — the new config-policy keys are already in the keystore but the zone is not yet re-signed; run `zone dnssec resign -z %s` to converge: %w", zd.ZoneName, zd.ZoneName, err)
		}
	}

	// 3) Re-sign under the config policy and record applied=config through the
	// shared core (source config → no CLI override written). We already hold
	// policyApplyMu, so call the *Locked variant.
	newrrsigs, err := applyZonePolicyTransactionalLocked(ctx, zd, kdb, &pol, configName, PolicyApplySourceConfig)
	if err != nil {
		return "", fmt.Errorf("policy-reset: re-signing zone %s under config policy %q FAILED — the config-policy keys are already in the keystore, so run `zone dnssec resign -z %s` to converge (do NOT re-run policy-reset): %w", zd.ZoneName, configName, zd.ZoneName, err)
	}
	// Signed under the config policy: rows written under the old policy's DS
	// model carry its ds; re-resolve them if the model changed.
	reconcileDsAfterBind(kdb, zd, oldPol)

	// 4) Only now that the zone is signed under config and applied=config is
	// recorded, clear any stale CLI override so intent matches reality. Done LAST
	// so a failure here cannot strand an unsigned zone; it clears only the
	// override (applied_* is preserved).
	if err := ClearZonePolicyOverride(kdb, zd.ZoneName); err != nil {
		return "", fmt.Errorf("policy-reset: zone %s is signed under config policy %q and applied=config recorded, but clearing the stale CLI override FAILED — the override still points at the old policy and a later reload may refuse it; bind the config policy explicitly with `zone dnssec policy-set -z %s -p %s`: %w", zd.ZoneName, configName, zd.ZoneName, configName, err)
	}

	return policyResetReport(zd.ZoneName, configName, pol.Mode, kskChanged, zskChanged, newrrsigs), nil
}

// validRollKeyActions is the set RolloverSig0KeyWithParent understands. It is
// enforced at the API boundary: the CLI's --rollaction flag defaults to
// "complete", but the endpoint takes whatever JSON it is handed.
var validRollKeyActions = map[string]bool{
	"complete":     true,
	"add":          true,
	"remove":       true,
	"update-local": true,
}

// APIzoneParentSync is APIzoneParentSyncWith without the delegation syncher, so
// the status report says the parent-vs-zone comparison is not available. Kept
// for callers built against this signature (tdns-mp registers it).
func APIzoneParentSync(ctx context.Context, app *AppDetails, refreshq chan ZoneRefresher, kdb *KeyDB) func(w http.ResponseWriter, r *http.Request) {
	return APIzoneParentSyncWith(ctx, app, refreshq, kdb, nil)
}

// APIzoneParentSyncWith serves /zone/parentsync. delsyncq is the delegation
// syncher's queue; "status" sends it the same DELEGATION-STATUS request that
// /delegation does for "parentsync delta".
func APIzoneParentSyncWith(ctx context.Context, app *AppDetails, refreshq chan ZoneRefresher, kdb *KeyDB,
	delsyncq chan DelegationSyncRequest) func(w http.ResponseWriter, r *http.Request) {
	return func(w http.ResponseWriter, r *http.Request) {
		decoder := json.NewDecoder(r.Body)
		var req ZoneParentSyncPost
		if err := decoder.Decode(&req); err != nil {
			lgApi.Warn("error decoding request", "handler", "zoneParentSync", "err", err)
			http.Error(w, fmt.Sprintf("bad request: %v", err), http.StatusBadRequest)
			return
		}

		lgApi.Debug("received /zone/parentsync request", "cmd", req.Command, "from", r.RemoteAddr)

		resp := ZoneParentSyncResponse{
			AppName:   app.Name,
			Time:      time.Now(),
			Zone:      req.Zone,
			Functions: map[string]string{},
		}

		zd, exist := Zones.Get(req.Zone)
		defer func() {
			// inquire and status read the zone's keys and key states by
			// its name (appAnswerRefusal); bootstrap and roll-key are
			// checked under appZoneHold and again right before each send
			// to the parent (parentExchangeGate).
			selfChecked := req.Command == "bootstrap" || req.Command == "roll-key"
			if err := appAnswerRefusal(AppClientOf(r.Context()), req.Zone, zd, selfChecked); err != nil {
				resp = ZoneParentSyncResponse{AppName: resp.AppName, Time: resp.Time, Zone: resp.Zone,
					Functions: map[string]string{}, Error: true, ErrorMsg: err.Error()}
			}
			w.Header().Set("Content-Type", "application/json")
			if err := json.NewEncoder(w).Encode(resp); err != nil {
				lgApi.Error("json encode failed", "handler", "zoneParentSync", "err", err)
			}
		}()

		if err := appZoneRefusal(AppClientOf(r.Context()), req.Zone, zd); err != nil {
			resp.Error = true
			resp.ErrorMsg = err.Error()
			return
		}
		if !exist {
			resp.Error = true
			resp.ErrorMsg = fmt.Sprintf("Zone %q is unknown", req.Zone)
			return
		}

		// Gate: zone must have exactly one of parentsync or parentsync-proxy.
		hasParentSync := zd.Options[OptParentSync]
		hasProxy := zd.Options[OptParentSyncProxy]
		if !hasParentSync && !hasProxy {
			resp.Error = true
			resp.ErrorMsg = fmt.Sprintf("Zone %q does not have parentsync or parentsync-proxy option", zd.ZoneName)
			return
		}
		if hasParentSync && hasProxy {
			resp.Error = true
			resp.ErrorMsg = fmt.Sprintf("Zone %q has both parentsync and parentsync-proxy set (mutually exclusive)", zd.ZoneName)
			return
		}

		// Every command but status needs the parent up front. Status reports
		// an unresolvable parent itself -- no IMR, or a discovery that failed
		// -- and that is the answer an operator asking why a zone cannot sync
		// came for. A bare handler error in its place told them nothing.
		var err error
		if req.Command != "status" {
			if _, err = zd.ResolveParent(); err != nil {
				resp.Error = true
				resp.ErrorMsg = fmt.Sprintf("Zone %q: %v", zd.ZoneName, err)
				return
			}
		}

		// bootstrap and roll-key change the zone's SIG(0) keys, here and
		// at the parent: for an application client, its ownership is
		// checked again under templateApplyMu (appZoneHold), held through
		// the SIG(0) claim and the key, given back before the parent is
		// looked up, and checked again right before each send to the
		// parent (parentExchangeGate). Operators get a nil gate.
		var gate *parentExchangeGate
		if req.Command == "bootstrap" || req.Command == "roll-key" {
			gate, err = appParentExchangeGate(AppClientOf(r.Context()), req.Zone, zd)
			if err != nil {
				resp.Error = true
				resp.ErrorMsg = err.Error()
				return
			}
			defer gate.release()
		}

		switch req.Command {
		case "status":
			// The whole answer is in Report (#790). Functions stays empty: a
			// map cannot carry the order the schemes are tried in, and the
			// three lines it used to carry beyond the KEY check were
			// hard-coded -- a sync time from 2024 and an unconditional "in
			// sync" for every zone.
			resp.Msg = fmt.Sprintf("Zone %s: delegation sync status", zd.ZoneName)
			resp.Report, resp.Todo = zd.ParentSyncStatus(r.Context(), kdb, Globals.ImrEngine, delsyncq)

		case "bootstrap":
			switch req.Scheme {
			case "update":
				resp.Msg, resp.UpdateResult, err = zd.bootstrapSig0KeyWithParentGated(ctx, req.Algorithm,
					zd.zoneChildBootstrapMethods(), true, gate)
				if err != nil {
					resp.Error = true
					resp.ErrorMsg = err.Error()
					return
				}
			case "notify", "api":
				// Not implemented. These used to return a sentence describing
				// what the scheme WOULD do, with Error unset -- so the CLI
				// printed it and exited 0, and an operator had no way to tell
				// a bootstrap that ran from one that did nothing at all.
				// Refusing is the honest answer until they are built.
				resp.Error = true
				resp.ErrorMsg = fmt.Sprintf("Zone %s: bootstrap scheme %q is not implemented; use \"update\" (which negotiates the actual method with the parent from the advertised and willing lists)", zd.ZoneName, req.Scheme)
				return
			default:
				resp.Error = true
				resp.ErrorMsg = fmt.Sprintf("unknown bootstrap scheme %q (valid: update, notify, api)", req.Scheme)
			}

		case "roll-key":
			// Validated here because this is an operator API that accepts
			// arbitrary JSON, not only the CLI (which defaults to "complete").
			// RolloverSig0KeyWithParent does not check the action itself.
			if !validRollKeyActions[req.Action] {
				resp.Error = true
				resp.ErrorMsg = fmt.Sprintf("unknown roll-key action %q (valid: complete, add, remove, update-local)", req.Action)
				return
			}
			resp.Msg, resp.OldKeyID, resp.NewKeyID, resp.UpdateResult, err = zd.rolloverSig0KeyWithParent(ctx, req.Algorithm, req.Action, gate)
			if err != nil {
				resp.Error = true
				resp.ErrorMsg = err.Error()
				return
			}

		case "inquire":
			sak, err := kdb.GetSig0Keys(zd.ZoneName, Sig0StateActive)
			if err != nil || sak == nil || len(sak.Keys) == 0 {
				resp.Error = true
				resp.ErrorMsg = fmt.Sprintf("Zone %q: no active SIG(0) key found", zd.ZoneName)
				return
			}
			key := sak.Keys[0]
			keyid := key.KeyId
			ks, authenticated, err := QueryParentKeyState(ctx, kdb, Globals.ImrEngine, zd.ZoneName, keyid)
			if err != nil {
				resp.Error = true
				resp.ErrorMsg = fmt.Sprintf("KeyState inquiry failed: %v", err)
				return
			}
			resp.KeyID = keyid
			resp.KeyState = ks.KeyState
			resp.StateName = edns0.KeyStateToString(ks.KeyState)
			resp.Authenticated = authenticated
			resp.Msg = fmt.Sprintf("Zone %s: KeyID=%d state=%s (code %d) authenticated=%v",
				zd.ZoneName, keyid, resp.StateName, resp.KeyState, authenticated)

		default:
			resp.Error = true
			resp.ErrorMsg = fmt.Sprintf("unknown parentsync command: %s", req.Command)
		}
	}
}

func APIzoneChildSync(ctx context.Context, app *AppDetails) func(w http.ResponseWriter, r *http.Request) {
	return func(w http.ResponseWriter, r *http.Request) {
		decoder := json.NewDecoder(r.Body)
		var req ZoneChildSyncPost
		if err := decoder.Decode(&req); err != nil {
			lgApi.Warn("error decoding request", "handler", "zoneChildSync", "err", err)
			http.Error(w, fmt.Sprintf("bad request: %v", err), http.StatusBadRequest)
			return
		}

		lgApi.Debug("received /zone/childsync request", "cmd", req.Command, "from", r.RemoteAddr)

		resp := ZoneChildSyncResponse{
			AppName: app.Name,
			Time:    time.Now(),
		}

		zd, exist := Zones.Get(req.Zone)
		defer func() {
			// proxy-status and advert report (appAnswerRefusal); publish,
			// unpublish and reconcile are checked under appZoneHold.
			selfChecked := req.Command == "publish" || req.Command == "unpublish" || req.Command == "reconcile"
			if err := appAnswerRefusal(AppClientOf(r.Context()), req.Zone, zd, selfChecked); err != nil {
				resp = ZoneChildSyncResponse{AppName: resp.AppName, Time: resp.Time, Error: true, ErrorMsg: err.Error()}
			}
			w.Header().Set("Content-Type", "application/json")
			if err := json.NewEncoder(w).Encode(resp); err != nil {
				lgApi.Error("json encode failed", "handler", "zoneChildSync", "err", err)
			}
		}()

		if err := appZoneRefusal(AppClientOf(r.Context()), req.Zone, zd); err != nil {
			resp.Error = true
			resp.ErrorMsg = err.Error()
			return
		}
		if !exist {
			resp.Error = true
			resp.ErrorMsg = fmt.Sprintf("Zone %q is unknown", req.Zone)
			return
		}

		// Gate: zone must have childsync option.
		if !zd.Options[OptChildSync] {
			resp.Error = true
			resp.ErrorMsg = fmt.Sprintf("Zone %q does not have the childsync option", zd.ZoneName)
			return
		}

		// A childsync-proxy publishes nothing into its own copy of the zone
		// (SetupZoneSync, design §3.1): the next transfer replaces that copy,
		// and the origination gate below lets a tdns-agent through, so the
		// update would be applied, reported as done, and lost. Its
		// advertisement reaches the parent primary through the reconciler.
		if zd.Options[OptChildSyncProxy] && (req.Command == "publish" || req.Command == "unpublish") {
			resp.Error = true
			resp.ErrorMsg = fmt.Sprintf("Zone %q is a childsync-proxy: %q refused. It publishes nothing into its own copy, "+
				"which the next transfer replaces; its advertisement goes to the parent primary "+
				"(see \"zone childsync advert\" and \"zone childsync reconcile\")", zd.ZoneName, req.Command)
			return
		}

		// Origination gate: publish/unpublish write into the zone.
		if originationAPICommands[req.Command] {
			if msg := zoneOriginationRefusal(zd, req.Command); msg != "" {
				resp.Error = true
				resp.ErrorMsg = msg
				return
			}
		}

		// publish, unpublish and reconcile change the zone or what it
		// pushes to its parent: for an application client, its ownership
		// is checked again under templateApplyMu and held until the update
		// or the push is queued (appZoneHold). The zone updater and the
		// push engine, which take it from there, take no templateApplyMu.
		if req.Command == "publish" || req.Command == "unpublish" || req.Command == "reconcile" {
			unlock, err := appZoneHold(AppClientOf(r.Context()), req.Zone, zd)
			if err != nil {
				resp.Error = true
				resp.ErrorMsg = err.Error()
				return
			}
			defer unlock()
		}

		var err error
		switch req.Command {
		case "publish":
			resp.Msg = fmt.Sprintf("Zone %s: publishing DSYNC RRset", zd.ZoneName)
			err = zd.PublishDsyncRRs(ctx)
			if err != nil {
				resp.Error = true
				resp.ErrorMsg = err.Error()
				return
			}

		case "unpublish":
			resp.Msg = fmt.Sprintf("Zone %s: unpublishing DSYNC RRset", zd.ZoneName)
			err = zd.UnpublishDsyncRRs(ctx)
			if err != nil {
				resp.Error = true
				resp.ErrorMsg = err.Error()
				return
			}

		// The childsync-proxy's operator surface. None of these write into
		// the zone: proxy-status reports, advert computes and renders,
		// reconcile runs the refresh hook's body -- in-memory work and an
		// enqueue to the push engine.
		case "proxy-status", "advert", "reconcile":
			if !zd.Options[OptChildSyncProxy] {
				resp.Error = true
				resp.ErrorMsg = fmt.Sprintf("Zone %q is not a childsync-proxy", zd.ZoneName)
				return
			}
			switch req.Command {
			case "reconcile":
				zd.ChildSyncProxyPostRefresh()
				resp.Msg = fmt.Sprintf("Zone %s: advertisement and known children reconciled", zd.ZoneName)
			case "advert":
				actions, keyState, aerr := zd.advertisementDelta()
				if aerr != nil {
					resp.Error = true
					resp.ErrorMsg = aerr.Error()
					return
				}
				if len(actions) == 0 {
					resp.Msg = fmt.Sprintf("Zone %s: the served zone carries the whole advertisement", zd.ZoneName)
				} else {
					resp.Advert = RenderNsupdateBlock(zd.ZoneName, zd.upstreamAddrs(), "", actions)
					resp.Msg = fmt.Sprintf("Zone %s: %d record(s) missing from the served zone", zd.ZoneName, len(actions))
				}
				if keyState == receiverKeyForeign {
					resp.Msg += "; a KEY this agent does not hold is published at the UPDATE target"
				}
			default:
				resp.Msg = fmt.Sprintf("Zone %s: childsync-proxy status", zd.ZoneName)
			}
			ps := zd.ChildSyncProxyStatus()
			resp.ProxyStatus = &ps
			pu := zd.ParentPushStatus()
			resp.PushStatus = &pu

		default:
			resp.Error = true
			resp.ErrorMsg = fmt.Sprintf("unknown childsync command: %s", req.Command)
		}
	}
}
