/*
 * Copyright (c) 2024 Johan Stenstam, johani@johani.org
 */
package tdns

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"math/rand"
	"sync"
	"time"

	core "github.com/johanix/tdns/v2/core"
)

// zoneStillLive reports whether zd is still the live, unchanged entry for its
// zone — used as the pre-persist guard (B5b) that closes the resurrection race.
// A persist must be dropped if, since the refresh was dispatched, the zone was
// removed (!live), replaced by a new ZoneData (cur != zd — e.g. ModifyDynamicZone),
// or its generation was bumped (delete/modify/config-reload). For call sites with
// no dispatch-time snapshot, pass zd.generation.Load() and the check reduces to
// the liveness+identity test.
func zoneStillLive(zd *ZoneData, gen uint64) bool {
	cur, live := Zones.Get(zd.ZoneName)
	return live && cur == zd && zd.generation.Load() == gen
}

// refreshWritesZoneToSourceFile reports whether a successful refresh should
// write the zone out to zd.Zonefile.
//
// Never for a Primary. Its zone file is its SOURCE, and the refresh has just
// read it: writing it back rewrites the operator's file behind their back,
// losing ordering and comments -- and does it at the worst possible moment,
// because a zone that merged its journal over an edited file comes out of the
// refresh DIRTY, so this is reached exactly when the operator has just edited
// that file. The reconciliation design is explicit that the file is written
// when asked and not otherwise: write / sync / freeze.
//
// This branch is for zones whose content came from somewhere else -- typically
// a secondary persisting what it transferred. Dynamic zones (catalog, catalog
// member, API-managed) are handled ahead of it by ShouldPersistZone, which
// writes to the dynamic-zone directory rather than to a configured source file.
func refreshWritesZoneToSourceFile(zd *ZoneData) bool {
	return zd != nil && zd.Zonefile != "" && zd.ZoneType != Primary
}

// runTransportSignalPass derives a zone's transport signal (its _dns.<ns>
// RRsets). It runs once per zone, when that zone's first load has bound its
// DNSSEC policy: in completeFirstZonePolicyAndLoad, or in
// finishFirstLoadPolicy when the bind is retried (#1058).
//
// Not before the bind. The pass signs what it stores, and a signing zone with
// no keys yet gets them from EnsureActiveDnssecKeys, which needs the policy:
// on a first start the pass failed with ErrDnssecPolicyNotBound and nothing
// ran it again, so the zone had no signal until a restart. On a restart the
// keys exist, but a signature made with no policy bound gets the five-minute
// no-policy lifetime (sigLifetime).
//
// Not at an all-zones barrier either, which is where it used to run: when the
// last configured zone finished its first load, which is before that zone's
// policy binds. The pass reads no other zone's content. Its one cross-zone
// question, whether the zone of an out-of-bailiwick identity NS is co-hosted,
// is asked of Zones, where ParseZones registers every configured zone before
// the first load. A zone registered later is found at query time as well
// (lookupSignalRRsets), and its signal is preferred to a fallback.
func runTransportSignalPass(zd *ZoneData, conf *Config) {
	if zd == nil || !zd.addsTransportSignal() {
		return
	}
	// The configuration as last accepted, not conf, which a reload decodes
	// in place (transportSignalConfig).
	if err := zd.CreateTransportSignalRRs(conf.transportSignalConfig()); err != nil {
		lgEngine.Error("transport signal pass failed", "zone", zd.ZoneName, "error", err)
	}
}

type RefreshCounter struct {
	Name       string
	SOARefresh uint32
	// SOARetry is what a FAILED refresh waits before trying again -- the
	// zone's own SOA RETRY, which is what RFC 1034 says a secondary uses and
	// what the engine never consulted. A failure used to reschedule at the full
	// SOA REFRESH, so a zone whose primary was briefly unreachable waited an
	// hour to find out it had come back.
	SOARetry       uint32
	CurRefresh     uint32
	IncomingSerial uint32
	Zonefile       string
}

// noteRefreshFailure records a failed refresh, EXCEPT when the failure is the
// context being cancelled.
//
// A cancelled refresh is a shutdown, not a sick zone: flagging it RefreshError
// leaves a perfectly healthy zone marked failed. That is invisible at process
// death, and wrong the moment ctx is used to bound a single refresh rather than
// the process. Reports whether it was a real failure, so callers can keep their
// existing control flow.
//
// One helper rather than an errors.Is at each of the five call sites: they all
// want the same rule, and the next one added should get it for free.
//
// It logs the ONE ERROR of a failed refresh: the lines below it in the call
// are DEBUG, and its fields carry what they said (refreshFailureAttrs).
func noteRefreshFailure(zd *ZoneData, zone string, err error, msg string) bool {
	if errors.Is(err, context.Canceled) {
		lgEngine.Info("zone refresh cancelled", "zone", zone)
		return false
	}
	if refreshDeferred(err) {
		// Not a failure of the zone: a local writer holds it, for its limit at
		// most, or a change of its own waits for the pass that can publish
		// it. The next attempt comes soon (nextRefreshAfterFailure). Counted,
		// so that one that does not end reaches ERROR.
		noteRefreshDeferral(zd, zone, err)
		return false
	}
	endRefreshDeferral(zd, zone)
	attempts, since := zd.refreshRun.noteFailed(time.Now())
	lgEngine.Error(msg, refreshFailureAttrs(zone, err, attempts, since)...)
	zd.SetError(RefreshError, "refresh error: %v", err)
	zd.LatestError = time.Now()
	return true
}

// initialLoadZone handles the first load of a zone: refresh, counter setup,
// post-init hooks, OnFirstLoad callbacks, and downstream notification.
// Called for both newly-created zones and pre-registered zone stubs.
func initialLoadZone(ctx context.Context, zd *ZoneData, zone string, zr ZoneRefresher, conf *Config,
	refreshCounters *core.NameMap[*RefreshCounter]) (bool, error) {

	// A config-bearing refresher is the config as it stands, so the policy name
	// the first bind goes by is its, not what an earlier attempt stored: a zone
	// whose first load is still pending when a reload reaches it keeps the merge
	// of the first refresher (the merge runs only while ZoneType is 0), and the
	// name a reload has dropped or changed would be looked up in the reload's
	// policies, where it is not. Stored, so that the ticker's retries, which
	// carry no refresher, go on with the name the config has now.
	if zr.ConfigUpdate {
		zd.mu.Lock()
		zd.DnssecPolicyName = zr.DnssecPolicy
		zd.mu.Unlock()
	}

	seen := zd.refreshRun.confirmations.Load()
	updated, err := zd.Refresh(ctx, Globals.Verbose, Globals.Debug, zr.Force, conf)
	if err != nil {
		// A failed refresh no longer implies an empty zone. A secondary that
		// adopted its persisted copy at first bind (adoptPersistedCopyAtFirstBind)
		// holds data even though the transfer failed -- and FirstZoneLoad is
		// already spent, so returning here without finishing the first bind
		// hands the zone to the EXISTING ZONE branch on the next tick and it
		// never gets policy-bound, replayed or drained for the life of the
		// process. It would serve, which is the point of Stage 2, but as a
		// zone that never finished loading.
		//
		// Completed here rather than at the call sites because all three of
		// them reach this one return. The caller still gets the error: the
		// refresh DID fail, the ticker must retry, and RefreshError must be
		// recorded.
		if zd.publishedSnapshot() != nil {
			// The refresh that failed may have taken long, and the policy this
			// would bind is the config of the parse that built zr: a newer reload
			// has the refresher that binds the zone's, as for a first load that
			// succeeded (judgeFirstBind).
			switch zd.judgeFirstBind(zr) {
			case firstBindLeft:
				lgEngine.Info("first load overtaken by a newer reload of the zone; its policy is left to that reload's refresher",
					"zone", zone)
			case firstBindGone:
				lgEngine.Info("first load of a zone that is no longer registered; no policy bound", "zone", zone)
			default:
				if cerr := completeFirstZonePolicyAndLoadIn(ctx, zd, conf, zd.DnssecPolicyName, zr.DnssecPolicies); cerr != nil {
					lgEngine.Error("policy sync after adopting a persisted copy failed",
						"zone", zone, "error", cerr)
					zd.SetError(DnssecPolicyWarning, "DNSSEC policy sync failed: %v", cerr)
					zd.LatestError = time.Now()
				}
			}
			// And install the real refresh interval, for the same reason. The
			// success path below does this; a zone that adopted a copy has an
			// SOA to read it from, and first-load is already spent, so nothing
			// will come back for it later. Without this the caller's
			// "no counter yet" fallback pins the zone at a 300s probe for the
			// life of the process instead of its own SOA REFRESH.
			if refresh, ferr := FindSoaRefresh(zd); ferr != nil {
				lgEngine.Warn("FindSoaRefresh failed for an adopted copy", "zone", zone, "error", ferr)
			} else {
				// SOARetry too, and this path especially: it runs after a FAILED
				// first transfer that nevertheless adopted a persisted copy, so
				// the very next thing this zone does is retry. Without it, the
				// zones that most need a retry interval are the ones left on the
				// fallback.
				retry, _ := FindSoaRetry(zd)
				refreshCounters.Set(zone, &RefreshCounter{
					Name:       zone,
					SOARefresh: refresh,
					SOARetry:   retry,
					CurRefresh: refresh,
				})
			}
		}
		return false, err
	}
	noteRefreshSuccess(zd, zone, refreshConfirmed(zd, seen))

	refresh, err := FindSoaRefresh(zd)
	if err != nil {
		lgEngine.Error("FindSoaRefresh failed", "zone", zone, "error", err)
	}
	retry, rerr := FindSoaRetry(zd)
	if rerr != nil {
		lgEngine.Error("FindSoaRetry failed", "zone", zone, "error", rerr)
	}
	refreshCounters.Set(zone, &RefreshCounter{
		Name:       zone,
		SOARefresh: refresh,
		SOARetry:   retry,
		// Jittered, once, here. Zones that share a SOA REFRESH -- the normal
		// case for template-provisioned zones -- otherwise all come due on the
		// same tick forever, and every refresh cycle arrives as a herd.
		//
		// At load and not at every reset: re-jittering each cycle makes the
		// effective interval drift and bug reports irreproducible. After a
		// successful refresh the counter goes back to the zone's real interval.
		CurRefresh: jitteredFirstRefresh(refresh),
	})

	// Check if this is a catalog zone and parse it
	if zd.Option(OptCatalogZone) {
		// A catalog this server originates: its member list is rebuilt from
		// what it was loaded with (rebuildCatalogMembership), and again once
		// the journal has been replayed (completeFirstZonePolicyAndLoad).
		// This first one keeps the list from being empty if the load stops
		// before the replay.
		if _, err := rebuildCatalogMembership(zd); err != nil {
			lgEngine.Error("failed to rebuild the catalog's member list", "zone", zone, "error", err)
		}
		lgEngine.Info("parsing catalog zone member zones", "zone", zone)
		catalogUpdate, err := ParseCatalogZone(zd)
		if err != nil {
			lgEngine.Error("failed to parse catalog zone", "zone", zone, "error", err)
		} else {
			lgEngine.Info("parsed catalog zone", "zone", zone, "members", len(catalogUpdate.MemberZones), "serial", catalogUpdate.Serial)

			// Notify all registered callbacks
			if err := NotifyCatalogZoneUpdate(catalogUpdate); err != nil {
				lgEngine.Error("failed to notify catalog zone callbacks", "error", err)
			} else {
				lgEngine.Debug("notified catalog zone callbacks")
			}

			// Auto-configure zones if enabled (in goroutine to avoid blocking on RefreshZoneCh send)
			go func(update *CatalogZoneUpdate, c *Config, refreshCtx context.Context) {
				defer func() {
					if r := recover(); r != nil {
						lgEngine.Error("panic in catalog auto-configure goroutine", "panic", r)
					}
				}()
				if err := AutoConfigureZonesFromCatalog(refreshCtx, update, c); err != nil {
					lgEngine.Error("failed to auto-configure zones from catalog", "error", err)
				}
			}(catalogUpdate, conf, ctx)
		}
	}

	// Note: the transport signal pass is NOT run here either. It signs, and
	// the policy that gives it keys and a signature lifetime is bound later,
	// in completeFirstZonePolicyAndLoad, which runs it (runTransportSignalPass).
	//
	// Note: the OnFirstLoad callbacks and SetupZoneSync are NOT run here.
	// Those callbacks (registration for periodic re-signing, from ParseZones) are
	// drained by completeFirstZonePolicyAndLoad AFTER InstallInitialSnapshot
	// and syncZoneDnssecPolicyFromConfig so the served-SOA-RRSIG backfill GATE
	// and first-sign see a Ready zone with the correct binding (#286 deferral
	// preserved; order moved post-Ready for PR-2).

	if updated {
		// LatestRefresh is NOT set here. It means "a usable SOA was last seen
		// at", which is a fact about the primary, and noteSuccessfulRefresh
		// owns it -- it is the only writer that also persists the value, so
		// stamping it here would leave memory and database disagreeing and
		// the disagreement would survive a restart as a silently restarted
		// expire budget. `updated` is about our own copy changing, which is
		// not the same question.
		zd.RefreshCount++
		// Successful refresh clears RefreshError specifically — other
		// error categories (rollover policy, parent DSYNC blockers,
		// config errors) are independent and must survive.
		zd.ClearError(RefreshError)
		// Apply outbound-soa-serial mode for the serial we'll advertise
		// to secondaries.
		// MUST-NOT-MODIFY: neither outbound mode may rewrite the serial of a
		// tdns-auth secondary that did not originate this content. Clear any
		// serial persisted before the zone became a mirror, so the inflated
		// legacy value cannot be resurrected by a later change here. The
		// relayed zone of a registered derived app keeps its row: the publish
		// of this load has just set it to the serial the zone serves
		// (relayedZoneRecordsItsSerial).
		if zd.KeyDB != nil && !zoneMayOriginateContent(zd) {
			if !relayedZoneRecordsItsSerial() {
				if err := zd.KeyDB.DeleteOutgoingSerial(zone); err != nil {
					lgEngine.Warn("failed to clear persisted outgoing serial for mirroring secondary",
						"zone", zone, "err", err)
				}
			}
		} else if zd.KeyDB != nil && !zd.servesSignedElsewhereSOA() {
			// Not for a zone signed elsewhere, which serves the signer's
			// serial (#1006): neither mode may move it.
			serialChanged := false
			switch zd.EffectiveOutboundSoaSerial() {
			case OutboundSoaSerialUnixtime:
				// Forward only, as nextOutboundSerial is. The first load may
				// have lifted the serial past what this zone published before
				// the restart, and a clock stepped back, or a burst of
				// publishes that ran ahead of it, would otherwise undo that
				// (#655).
				if now := uint32(time.Now().Unix()); serialNewer(now, zd.CurrentSerial) {
					zd.CurrentSerial = now
					lgEngine.Info("zone loaded; outbound-soa-serial=unixtime",
						"zone", zone, "serial", zd.CurrentSerial)
					serialChanged = true
				}
			case OutboundSoaSerialPersist:
				// Only restore the persisted serial when it is *ahead* of
				// the freshly loaded inbound serial. If upstream advanced
				// while we were down, the inbound serial is the one to
				// honour — moving zd.CurrentSerial backwards would break
				// secondaries.
				saved, err := zd.KeyDB.LoadOutgoingSerial(zone)
				if err != nil && !errors.Is(err, sql.ErrNoRows) {
					lgEngine.Warn("reading the persisted outgoing serial failed", "zone", zone, "err", err)
				}
				if err == nil && serialNewer(saved, zd.CurrentSerial) {
					lgEngine.Info("zone loaded; outbound-soa-serial=persist (restored saved serial)",
						"zone", zone, "incoming", zd.CurrentSerial, "persisted", saved)
					zd.CurrentSerial = saved
					serialChanged = true
				}
			}
			if serialChanged {
				zd.mu.Lock()
				zd.ensureWorkingSet()
				zd.publishWorkingSetLocked(zd.generation.Load(), false)
				zd.mu.Unlock()
			}
		}
	}

	return updated, nil
}

// drainAndRunOnFirstLoad clears zd.OnFirstLoad and runs the callbacks. Called
// AFTER InstallInitialSnapshot + syncZoneDnssecPolicyFromConfig on first-bind
// paths so the callbacks registered by ParseZones see a Ready zone with the
// correct policy binding. Preserves the #286 one-shot deferral: callbacks
// still run once, just post-Ready rather than mid-load.
//
// A withheld zone keeps them, as it keeps the zone off the air: its release
// drains them (ReleaseWithheld).
func drainAndRunOnFirstLoad(zd *ZoneData) {
	zd.mu.Lock()
	if zd.withheld {
		zd.mu.Unlock()
		return
	}
	callbacks := zd.OnFirstLoad
	zd.OnFirstLoad = nil
	zd.mu.Unlock()
	for i, cb := range callbacks {
		lgEngine.Info("executing OnFirstLoad callback", "zone", zd.ZoneName, "callback", i+1, "total", len(callbacks))
		cb(zd)
	}
}

// hasPendingOnFirstLoad reports whether OnFirstLoad callbacks are still waiting
// to run (e.g. after a first-load policy sync failure). Reads under zd.mu. A
// withheld zone's are not waiting for a retry: the ticker's retry would take the
// place of the zone's refreshes for as long as it is withheld.
func hasPendingOnFirstLoad(zd *ZoneData) bool {
	if zd == nil {
		return false
	}
	zd.mu.Lock()
	defer zd.mu.Unlock()
	return len(zd.OnFirstLoad) > 0 && !zd.withheld
}

// finishFirstLoadPolicy is the post-Ready tail of first-bind completion: sync
// DNSSEC policy then drain OnFirstLoad. Assumes the zone is already Ready —
// does not call InstallInitialSnapshot (ticker completion retries must not
// rebuild the snapshot from zd.Data).
// On sync failure OnFirstLoad is retained for a later retry.
// firstLoadPolicyName is the DNSSEC policy a first load binds: the
// refresher's, when it names one (the config-driven refreshers do), else the
// name the zone recorded from its config when it was registered.
//
// A NOTIFY, a `zone reload` and the ticker build refreshers that name only
// the zone. A pre-registered secondary whose primary was unreachable when
// the engine first tried it is first loaded by exactly such a refresher --
// the primary comes up, NOTIFYs, and the transfer succeeds -- and binding
// the refresher's empty name is read as "no DNSSEC policy configured": no
// policy is bound, no key is minted, nothing is signed, and a zone that
// signs its own content never becomes Ready. Seen on a signer whose zones
// were published after it started.
func firstLoadPolicyName(zd *ZoneData, zr ZoneRefresher) string {
	if zr.DnssecPolicy != "" {
		return zr.DnssecPolicy
	}
	return zd.DnssecPolicyName
}

// overtaken reports whether a newer parse of the config than the one that built
// zr has produced a refresher for zd. Only a refresher that names its registration
// (ParseZones') has a parse to be overtaken in; the zone's own latestParseSeq is
// what a newer parse took (ZoneData.latestParseSeq).
func (zr ZoneRefresher) overtaken(zd *ZoneData) bool {
	return zr.Registered != nil && zr.ParseSeq < zd.latestParseSeq.Load()
}

// registrationGone reports whether zd is no longer the zone registered under its
// name: a reload removed it, or another registration took the name.
func (zd *ZoneData) registrationGone() bool {
	cur, ok := Zones.Get(zd.ZoneName)
	return !ok || cur != zd
}

// firstBindProbe is nil, and is set by a test that has to hold the engine at the
// point a first load has its data in and has not yet committed a policy, or land
// something there. It is called with the zone and the refresher, just before
// judgeFirstBind decides.
var firstBindProbe func(zd *ZoneData, zr ZoneRefresher)

// firstBindVerdict is what a first load is told once its data is in and before it
// commits a DNSSEC policy.
type firstBindVerdict int

const (
	// firstBindGo: the load binds the policy it holds.
	firstBindGo firstBindVerdict = iota
	// firstBindLeft: a refresher with the config that is current is owed, and the
	// load binds nothing. The completion is owed to it (ZoneData.firstBindOwed).
	firstBindLeft
	// firstBindGone: the zone is no longer the registered one, and the load binds,
	// signs and records nothing.
	firstBindGone
)

// judgeFirstBind is asked by a first load after its data is in and before it
// commits a DNSSEC policy, which takes the load's time to reach: a transfer can
// take minutes, and what was true when the refresher was admitted may not be.
//
// The registration it was loading may have gone (a reload removed the zone, or
// another registration took its name). Binding, signing and recording the
// policy of a zone that is not held would write keys and a last-applied policy
// under a name that a later registration of the zone then finds and is bound by.
//
// A reload that parsed meanwhile has queued, or is about to queue, a refresher
// with the newest config's. The policy a refresher from a parse holds is its own
// parse's, and one that carries none (a `zone reload`, a NOTIFY, the ticker's retry)
// binds the name the zone stored, which is the previous config's until that
// refresher is applied (firstLoadWaitsForRefresher). Either way the load leaves the
// bind to it, and has recorded that the completion is owed (ZoneData.firstBindOwed)
// for the refresher that is next in the queue for the zone to finish.
//
// The dequeue checks the same before the load starts, and a refresher it drops
// there is the zone's first bind for the newest one. This is that check for the
// time the load took. What stays open is a reload that parses, or a removal, after
// this has asked, in the instructions before the bind: the load then ends as one
// that finished before it would have, and the newest config's change of algorithm
// is the change it is.
func (zd *ZoneData) judgeFirstBind(zr ZoneRefresher) firstBindVerdict {
	if firstBindProbe != nil {
		firstBindProbe(zd, zr)
	}
	if zd.registrationGone() {
		return firstBindGone
	}
	if zr.overtaken(zd) || zd.firstLoadWaitsForRefresher(zr) {
		zd.firstBindOwed.Store(true)
		return firstBindLeft
	}
	return firstBindGo
}

// firstLoadWaitsForRefresher reports whether a refresher for a zone that is
// waiting for its first load has to wait for the one the engine is owed, which
// does the first load with the config that is current.
//
// A refresher that carries no config and names no policy (a `zone reload`, a
// NOTIFY) binds the policy name the zone has stored (firstLoadPolicyName), which is
// the previous config's until the owed refresher is applied. A reload publishes its
// snapshot before it queues its refreshers, and a name the reload removed is not in
// it: resolved there, it quarantines the zone, and the engine skips the config
// refresher for a zone in that state. The ticker's retries of a first load wait
// for the same reason (refresherOwed). A refresher with a config, or a name, binds
// its own.
func (zd *ZoneData) firstLoadWaitsForRefresher(zr ZoneRefresher) bool {
	return !zr.ConfigUpdate && zr.DnssecPolicy == "" && zd.refresherOwed()
}

func finishFirstLoadPolicy(ctx context.Context, zd *ZoneData, conf *Config, configPolicyName string) error {
	if err := syncZoneDnssecPolicyFromConfig(ctx, zd, conf.Internal.KeyDB, conf, configPolicyName); err != nil {
		lgEngine.Warn("DNSSEC policy sync after first load failed", "zone", zd.ZoneName, "err", err)
		return err
	}
	// Before the drain. OnFirstLoad is RETAINED on a failure here, exactly as
	// it is for a failed policy sync above, so a later tick retries instead of
	// the zone being left unsigned with its callbacks already spent.
	if err := signOnceAfterPolicyBind(ctx, zd); err != nil {
		return err
	}
	// The transport signal, which completeFirstZonePolicyAndLoad would have
	// derived had its policy sync not failed. Here, as there, after the bind.
	runTransportSignalPass(zd, conf)
	// The post-refresh callbacks the first load deferred, now that the sign
	// has made the zone Ready. There is no journal replay on this retry-only
	// path, so the drain follows the sign directly. Ready-guarded inside: a
	// zone the sign left not Ready keeps them owed.
	zd.runOwedPostRefreshCallbacks()
	drainAndRunOnFirstLoad(zd)
	return nil
}

// signOnceAfterPolicyBind signs a zone now that its DNSSEC policy is bound,
// and reports whether that succeeded.
//
// First load publishes BEFORE the policy binds -- binding is post-Ready by
// design -- so that publish cannot sign, and does not try: signing under a nil
// policy yields sigValiditySeconds() == 0, which sigLifetime turns into a
// five-minute signature lifetime. A whole zone of those, and nothing on the
// normal path renews them.
//
// This is the step that has to exist for the deferral to be safe. The policy
// apply covers it when it runs -- Branch 0 ends in SignZone -- but Branch 1, an
// applied row that already matches intent, which is every ordinary restart,
// rebinds and returns without signing. The zone would then serve exactly what
// the unsigned first publish left it.
//
// force=false: sign what is unsigned. After a first load that is everything;
// after a restart from a file that already carries good signatures it is a walk
// that writes nothing. SignZone publishes, which is what flips the zone Ready
// through the servable gate and emits its one NOTIFY.
//
// The error is RETURNED, not merely logged. A signing zone that could not be
// signed is not servable: it stays not-Ready. Both callers used to carry on
// regardless -- replaying deltas and draining OnFirstLoad -- so the load
// reported success while the zone sat unsigned and unanswerable, and nothing
// retried it, because the callbacks a retry needs had already been spent.
func signOnceAfterPolicyBind(ctx context.Context, zd *ZoneData) error {
	if !zd.signsItsOwnContent() || zd.DnssecPolicy == nil || zd.KeyDB == nil {
		return nil
	}
	// Already properly signed -- by the publish path, or by a previous run whose
	// signatures came in with the file. Signing again would republish and bump
	// the serial for nothing, and finishFirstLoadPolicy is explicitly a
	// retry-only path that must not re-publish.
	if snapshotApexIsSigned(zd.snapshot.Load()) {
		return nil
	}
	newrrsigs, err := zd.SignZone(ctx, zd.KeyDB, false)
	if err != nil {
		lgEngine.Error("signing after the DNSSEC policy bound failed",
			"zone", zd.ZoneName, "err", err)
		return fmt.Errorf("signing %s after its DNSSEC policy bound: %w", zd.ZoneName, err)
	}
	lgEngine.Info("zone signed after its DNSSEC policy bound",
		"zone", zd.ZoneName, "new_rrsigs", newrrsigs)
	return nil
}

// completeFirstZonePolicyAndLoad finishes a first-bind after initialLoadZone:
// publish the snapshot (Ready), bind the DNSSEC policy, replay persisted
// deltas, then drain OnFirstLoad.
//
// The ORDER of the middle two matters and is not the obvious one. Replay
// re-signs the RRsets it touches, and the signature lifetime comes from
// zd.DnssecPolicy via sigValiditySeconds -- which returns 0 for a nil policy,
// which sigLifetime turns into FIVE MINUTES. Replaying before the policy is
// bound therefore hands a signed zone a set of RRSIGs that expire five minutes
// after every restart, and nothing on the normal path re-signs them: the policy
// sync does not trigger a resign, and the resigner's periodic mode is off by
// default. The zone would go bogus shortly after each boot that had deltas to
// replay.
//
// OnFirstLoad still runs last, after replay, so its callbacks (DSYNC
// publication, delegation-sync setup) see the zone's actual content rather than
// the pre-replay file.
func completeFirstZonePolicyAndLoad(ctx context.Context, zd *ZoneData, conf *Config, configPolicyName string) error {
	return completeFirstZonePolicyAndLoadIn(ctx, zd, conf, configPolicyName, nil)
}

// completeFirstZonePolicyAndLoadIn is completeFirstZonePolicyAndLoad resolving
// the zone's policy against pols, the policies of the config being applied, for
// a first load that has the refresher the config produced
// (ZoneRefresher.DnssecPolicies). The runtime snapshot is published after a
// reload has queued its refreshers, so a zone the reload adds, and the policy
// the same reload defines for it, can reach the engine while the snapshot has
// neither, and the zone would be quarantined for a policy that does not exist.
// Nil: the snapshot, as for a retry that has no refresher.
func completeFirstZonePolicyAndLoadIn(ctx context.Context, zd *ZoneData, conf *Config, configPolicyName string, pols map[string]DnssecPolicy) error {
	zd.InstallInitialSnapshot()

	// Bind the policy BEFORE replay signs anything. On failure OnFirstLoad is
	// retained for a later retry, exactly as finishFirstLoadPolicy does -- and
	// the deltas are left unreplayed rather than replayed with a nil policy.
	if err := syncZoneDnssecPolicyFromConfigIn(ctx, zd, conf.Internal.KeyDB, conf, configPolicyName, pols); err != nil {
		lgEngine.Warn("DNSSEC policy sync after first load failed", "zone", zd.ZoneName, "err", err)
		return err
	}

	// The policy is bound now, so the zone can finally be signed properly.
	//
	// Before the replay, and before the drain. Replay re-signs what it touches
	// and would inherit the same failure; draining OnFirstLoad would spend the
	// callbacks that are what a retry has left to work with.
	if err := signOnceAfterPolicyBind(ctx, zd); err != nil {
		return err
	}

	// Phase 2: the file is the source of truth but lags behind it -- it holds
	// the zone as of the last write-zone/sync/freeze, while the persisted
	// deltas hold everything that has happened since. Serving the file alone
	// would silently roll the zone back to that point.
	replayZoneDeltasOnLoad(zd)

	// A catalog this server originates: its member list again, now from the
	// replayed content. The rebuild at the start of the load read the file
	// alone, and a member added since the last write of the file is only in
	// the journal; left out of the list, the next catalog edit would drop it.
	if zd.Option(OptCatalogZone) {
		if _, err := rebuildCatalogMembership(zd); err != nil {
			lgEngine.Error("failed to rebuild the catalog's member list after the journal replay", "zone", zd.ZoneName, "error", err)
		}
	}

	// The transport signal. After the bind, so that it is signed with the
	// policy's keys and lifetime; after the replay, so that it is derived from
	// the NS RRset the zone serves, not the one in the file; before the
	// callbacks, which then see the zone with its signal, as they do after any
	// later refresh, which carries the signal over.
	runTransportSignalPass(zd, conf)

	// The post-refresh callbacks the first load deferred (see
	// runPostRefreshCallbacks). After the replay, so that they see the zone's
	// actual content, as a later refresh's callbacks do; before OnFirstLoad,
	// which is the order a later refresh keeps as well. Ready-guarded inside:
	// for a signing zone Ready came with the sign above, for any other zone
	// with InstallInitialSnapshot, and a zone that is still not Ready keeps
	// them owed for the ticker's retry.
	zd.runOwedPostRefreshCallbacks()

	drainAndRunOnFirstLoad(zd)
	return nil
}

// replayZoneDeltasOnLoad reconciles a freshly loaded zone with its journal:
// the FIRST-load entry point into reconcileZoneFileWithJournal.
//
// The reload entry point is FetchFromFile, which has already asked the same
// question by the time it publishes the new file. Both end in the same
// function, which is the point -- see the note on reconcileZoneFileWithJournal.
func replayZoneDeltasOnLoad(zd *ZoneData) {
	if zd == nil || zd.KeyDB == nil {
		return
	}

	// Did the zone file change since we last read or wrote it? Asked BEFORE the
	// replay, because it is the question that decides what the replay means.
	//
	// A serial comparison calls a reformatted, re-commented or reordered file
	// "changed" -- none of which change the zone -- and calls a regenerated
	// file that reused its serial "unchanged", which is the dangerous
	// direction. The digest is wrong in neither.
	verdict, prev, verr := zd.CompareZoneFileState()

	zd.reconcileZoneFileWithJournal(verdict, prev, verr)
}

// reconcileZoneFileWithJournal is what a zone does with its delta journal once
// a zone file has been read: report what the file did, record its identity,
// and then either MERGE the journal over it (the file changed) or REPLAY the
// journal onto it (it did not).
//
// One function, reached from both entry points, because startup and an
// explicit reload are the same situation: a zone file has just been read and
// the journal has to be reconciled with it. The digest says whether the file
// changed regardless of who asked, and two behaviours for one situation is how
// this class of bug returns -- which it did (#362): reload went through the
// serial-gated refresh instead, so an edit that left the SOA serial where tdns
// last read it was never loaded at all, and one that jumped past it left the
// journal anchored to a serial the served zone had not followed.
//
// It logs rather than fails. A zone that cannot reconcile is a zone whose
// served content silently differs from what the operator last saw -- but
// refusing to load it entirely would take a working zone off the air over lost
// recent changes, which is worse. Load it, serve the file, and say plainly
// what is missing.
//
// The caller passes the verdict rather than having it recomputed here: the
// reload path must ask before it adopts the file, when the fresh digest is
// still on a scratch ZoneData and the live zone carries the previous file's.
func (zd *ZoneData) reconcileZoneFileWithJournal(verdict ZoneFileVerdict, prev *ZoneFileIdentity, verr error) {
	if zd == nil || zd.KeyDB == nil {
		return
	}
	// The zone's content has just been read afresh, and this settles it with
	// the journal, so whatever a publish that panicked left between the two is
	// gone (PublishError). Unless the journal could not be brought in: a merge
	// or a replay that failed leaves the zone serving its file without the
	// journal's changes, and says so in a ConfigWarning of its own. The zone
	// then still disagrees with its journal, and PublishError stays.
	reconciled := true
	defer func() {
		if reconciled && zd.HasError(PublishError) {
			zd.ClearError(PublishError)
		}
	}()

	// An overlay zone's journal is not reconciled with a file. The replacement
	// that loaded the zone has applied it already, whether the content came by
	// transfer or from a persisted copy at first bind (journal_overlay.go).
	// The replay would refuse it as soon as the upstream had moved on, and
	// report the zone file as edited.
	if zd.isOverlayZone() {
		lg.Debug("journal overlay: the journal was applied with the zone's content; not replaying it",
			"zone", zd.ZoneName)
		return
	}

	// One locked read for the log lines below. zd.fileSerial is written by the
	// parse paths under zd.mu, so reading it bare here is a race -- and a
	// pointless one, since every use is a log field.
	zd.mu.Lock()
	loggedFileSerial := zd.fileSerial
	zd.mu.Unlock()

	switch {
	case verr != nil:
		lg.Warn("could not compare the zone file against its recorded identity",
			"zone", zd.ZoneName, "error", verr)
	case verdict == ZoneFileChanged:
		lg.Warn("the zone file has CHANGED since tdns last read or wrote it"+
			" (its content digest differs, so this is not merely reformatting);"+
			" any persisted deltas were computed against the previous file",
			"zone", zd.ZoneName, "recorded_serial", prev.Serial,
			"file_serial", loggedFileSerial)
	case verdict == ZoneFileUnchanged:
		lg.Debug("zone file unchanged since tdns last read or wrote it",
			"zone", zd.ZoneName, "serial", loggedFileSerial)
	default:
		lg.Debug("no recorded identity for this zone file; nothing to compare against",
			"zone", zd.ZoneName, "serial", loggedFileSerial)
	}

	// The recorded identity is what gives the NEXT load's verdict its meaning,
	// so it must not be updated until this load has actually dealt with the
	// file in hand.
	//
	// Recording it up front and then failing is silently destructive: the
	// identity ends up naming a file whose deltas were never applied, the next
	// load compares equal and calls the file unchanged, and the unchanged
	// verdict takes the replay path -- which refuses, because the journal is
	// still anchored to the PREVIOUS file. The merge is never retried and the
	// journalled changes are stranded behind a file that looks settled.
	//
	// So record on success only. A failure leaves the old identity in place,
	// the next load sees CHANGED again, and the merge is retried. Repeating
	// the report until it succeeds is the point, not a cost.
	//
	// The cached zone file stat has to follow the identity, for the same
	// reason. That stat is what decides whether the next refresh READS the
	// file at all, so leaving it in place after a failed reconciliation would
	// suppress exactly the retry the unrecorded identity is there to provoke:
	// nothing has touched the file, the refresh skips it, and the merge is not
	// attempted again until the process restarts. The two are therefore set
	// together and dropped together -- a cached stat is only ever trusted
	// while a recorded identity describes the file it names.
	zd.mu.Lock()
	digest, serial := zd.fileDigest, zd.fileSerial
	zd.mu.Unlock()
	dealtWith := false
	defer func() {
		if !dealtWith {
			zd.forgetZoneFileStat()
		}
	}()
	recordFileIdentity := func() {
		if digest == "" {
			return
		}
		if err := zd.RecordZoneFileState(serial, digest); err != nil {
			lg.Warn("could not record the zone file identity", "zone", zd.ZoneName, "error", err)
			return
		}
		dealtWith = true
	}

	// A CHANGED file takes the merge path, not the replay path. Replay asserts
	// the chain starts at this file and refuses otherwise -- correct when the
	// file is the one the journal was computed against, and destructive when it
	// is not, because refusing discards every journalled change.
	if verdict == ZoneFileChanged {
		res, merr := zd.MergeJournalOverNewFile(zd.KeyDB)
		if merr != nil && res == nil {
			lg.Error("could not merge the persisted deltas with the replaced zone file;"+
				" the zone is serving its file alone and recent changes are NOT present",
				"zone", zd.ZoneName, "error", merr)
			zd.SetError(ConfigWarning,
				"zone file changed and its deltas could not be merged: %v", merr)
			reconciled = false
			return
		}
		if merr != nil {
			// A result WITH an error means the merge was applied and published
			// and only the journal re-anchor failed. Reporting "changes are NOT
			// present" here would be exactly backwards, and would invite a
			// restore or a replay on top of a zone that already holds them.
			lg.Error("the persisted deltas were merged over the replaced zone file and the zone"+
				" IS serving them, but the journal could not be re-anchored afterwards;"+
				" the next load will merge again",
				"zone", zd.ZoneName, "conflicts", len(res.Conflicts), "error", merr)
			zd.SetError(ConfigWarning,
				"zone file changed; its deltas were merged and ARE being served, but the journal"+
					" could not be re-anchored: %v", merr)
			return
		}
		recordFileIdentity()

		// One locked read for the four log lines below. CurrentSerial is
		// written under zd.mu by the publish paths, so reading it bare four
		// times is a race -- and a pointless one, since every use is a log
		// field describing the serial this merge just produced.
		zd.mu.Lock()
		mergedSerial := zd.CurrentSerial
		zd.mu.Unlock()

		switch {
		case len(res.Instructions) == 0:
			lg.Info("the zone file changed; no persisted deltas to reconcile with it",
				"zone", zd.ZoneName, "serial", mergedSerial)
		case len(res.Conflicts) == 0:
			lg.Info("the zone file changed; merged the persisted deltas over it with no conflicts",
				"zone", zd.ZoneName, "records", len(res.Instructions), "serial", mergedSerial)
		case res.Policy == ConflictZonefileWins:
			// Under zonefile-wins it is the journal's deletes that are dropped
			// and the file's records that survive, and the artefact holds those
			// dropped INSTRUCTIONS. Reporting it the other way round would send
			// the operator to a file containing the opposite of what they were
			// told was in it.
			lg.Warn("the zone file changed; merged the persisted deltas over it, and changes"+
				" from the JOURNAL lost where the two disagreed",
				"zone", zd.ZoneName, "records", len(res.Instructions),
				"conflicts", len(res.Conflicts), "policy", res.Policy.String(),
				"rejected", res.Artefact, "serial", mergedSerial)
			zd.SetError(ConfigWarning,
				"zone file changed; %d journalled change(s) lost the merge, see %s",
				len(res.Conflicts), res.Artefact)
		default:
			lg.Warn("the zone file changed; merged the persisted deltas over it, and records"+
				" from the FILE lost where the two disagreed",
				"zone", zd.ZoneName, "records", len(res.Instructions),
				"conflicts", len(res.Conflicts), "policy", res.Policy.String(),
				"rejected", res.Artefact, "serial", mergedSerial)
			zd.SetError(ConfigWarning,
				"zone file changed; %d record(s) from the file lost the merge, see %s",
				len(res.Conflicts), res.Artefact)
		}
		return
	}

	n, err := zd.ReplayPersistedDeltas(zd.KeyDB)
	if err != nil {
		lg.Error("could not replay persisted deltas; the zone is serving its file alone"+
			" and recent changes are NOT present",
			"zone", zd.ZoneName, "error", err)
		zd.SetError(ConfigWarning,
			"persisted zone deltas could not be replayed; serving the zone file alone: %v", err)
		reconciled = false
		return
	}
	recordFileIdentity()
	if n > 0 {
		zd.mu.Lock()
		replayedSerial := zd.CurrentSerial
		zd.mu.Unlock()
		lg.Info("replayed persisted zone deltas over the zone file",
			"zone", zd.ZoneName, "deltas", n, "serial", replayedSerial)
	}
}

func RefreshEngine(ctx context.Context, conf *Config) {

	var zonerefch = conf.Internal.RefreshZoneCh
	var bumpch = conf.Internal.BumpZoneCh

	// Keyed by the folded zone name, like Zones and inflight: a counter per
	// spelling would be a counter per refresh schedule for one zone (#1005).
	var refreshCounters = core.NewNameMap[*RefreshCounter]()

	// Every steady-state refresh runs here, not on this goroutine. Shutdown is
	// deferred so it covers all three ways out of the loop below; it closes the
	// job channel, lets each worker finish what it holds, and waits -- so no
	// file write outlives the engine.
	pool := newRefreshPool(ctx, refreshWorkers(), 0, transferConcurrency(), conf)
	defer pool.Shutdown()

	// Owned by this goroutine alone, and keyed by the folded zone name. See
	// dispatchRefresh.
	inflight := core.NewNameMap[struct{}]()

	ticker := time.NewTicker(1 * time.Second)
	lgEngine.Info("refresh engine starting")

	var zone string

	for {
		select {
		case <-ctx.Done():
			lgEngine.Info("refresh engine terminating", "reason", "context cancelled")
			ticker.Stop()
			return
		case zr, ok := <-zonerefch:
			if !ok {
				lgEngine.Info("refresh engine terminating", "reason", "zonerefch closed")
				ticker.Stop()
				return
			}
			// log.Printf("***** RefreshEngine: zonerefch: zone %s", zr.Name)
			zone = zr.Name
			// Handled from here, whatever becomes of it. The ticker's retries of a
			// first load run on this goroutine, so none runs while the refresher is
			// applied; what they have to wait for is one that is still queued
			// (refresherOwed, the ticker below).
			if zr.Registered != nil {
				zr.Registered.noteRefresherHandled(zr.ParseSeq)
			}
			resp := RefresherResponse{
				Zone: zr.Name,
			}
			// THE ORDERING INVARIANT between a queued refresher and the zone it meets.
			//
			// A refresher is one zone's config as one parse of the config produced
			// it, and it waits in a buffered queue: queueing does not wait for the
			// engine, so by the time it is dequeued later reloads may have removed
			// the zone, or registered it again. What it may assume depends on who
			// queued it.
			//
			// A refresher that names the registration it was queued for
			// (ZoneRefresher.Registered: ParseZones, which registers the zone and
			// names that ZoneData) is for that registration only:
			//
			//	Zones holds ...           the refresher is ...
			//	no zone                   dropped, no zone created: a later reload
			//	                          removed it
			//	the same ZoneData         applied, unless a newer parse of the config
			//	                          has produced a refresher for it (its
			//	                          ParseSeq is below the zone's
			//	                          latestParseSeq, set when that parse
			//	                          succeeded, before it queues anything, and
			//	                          given back if its refreshers are not
			//	                          delivered):
			//	                          then dropped, and the newest config is
			//	                          the one that lands, once, as the zone's
			//	                          first bind if it has none yet. One that
			//	                          was applied before the newer parse (the
			//	                          zone has keys under its algorithm) leaves
			//	                          the newest config's algorithm change as
			//	                          the algorithm change it is: refused
			//	                          without a rollover engine, as for any
			//	                          signed zone. A first load that a newer
			//	                          parse overtakes while it loads is asked
			//	                          again once its data is in
			//	                          (judgeFirstBind): it
			//	                          binds nothing, and the newer refresher
			//	                          completes it (ZoneData.firstBindOwed)
			//	another ZoneData          dropped: a later reload removed the zone
			//	                          and registered it again, and that
			//	                          registration's own refresher, queued after
			//	                          this one, applies the config that
			//	                          registered it. Applying this one would bind
			//	                          an older reload's config, its policies
			//	                          among it, to the newer zone
			//
			// A refresher that names none (a dynamic zone, a catalog member, a
			// NOTIFY, the CLI, the ticker) has no registration to compare against:
			//
			//	no zone                   config-bearing with a zone type: creates
			//	                          the zone, which is its first appearance;
			//	                          any other: dropped (#970)
			//	a zone                    applied
			//
			// The identity is the *ZoneData. ParseZones reads it from Zones as it
			// registers or finds the zone and carries it by value, and it is
			// compared here with what Zones.Get returns when the refresher is
			// dequeued. Nothing writes it after the refresher exists, so the compare
			// takes no lock. A removal that follows the compare is the case of a
			// captured ZoneData, which the generation taken at dispatch covers (B5b).
			//
			// The same removal can come while the engine, or anything else, holds
			// the zone: it was dequeued, and the first load, the merge, the policy
			// sync or a refresh is in the middle of it. A removal bumps the zone's
			// generation (the reload's, an API delete's, a replacement's), and what
			// can write the zone afterwards does this to it:
			//
			//	the engine's merge, sync, first    go on, on the zone they hold. It is
			//	load and refresh                   detached; nothing they write registers
			//	                                   it, and the persist steps stop at the
			//	                                   generation (B5b). A first load stops
			//	                                   short of the bind, the signing and the
			//	                                   record of its policy, which are the
			//	                                   keystore's and are under the zone's
			//	                                   name for a later registration to find
			//	                                   (judgeFirstBind)
			//	SetError, ClearError, SetStatus    write the zone's own state and nothing
			//	and the *Locked forms              in Zones: they used to end with a
			//	                                   Zones.Set, which put a removed zone
			//	                                   back, or put a stale pointer over the
			//	                                   registration that replaced it
			//	recordPolicyOfNonSigningZone       writes no registry entry
			//	the resigner                       walks the live registry: a removed zone
			//	                                   is not renewed
			//	a refresher queued before the      creates no zone, or is dropped (above)
			//	removal
			//
			// A zone is put into Zones where it is created, by an explicit Zones.Set
			// (ParseZones, the engine's creation of a dynamic zone, the dynamic and
			// catalog paths), and nowhere else on these paths. What is in the keystore
			// under the zone's name (its keys, its last-applied policy) is not the
			// registration's, and outlives it.
			if zone != "" {
				if zd, exist := Zones.Get(zone); exist {
					if zr.Registered != nil && zr.Registered != zd {
						lgEngine.Info("refresher of a registration a later reload replaced; dropped", "zone", zone)
						if zr.Response != nil {
							resp.Error = true
							resp.ErrorMsg = fmt.Sprintf("refresher for zone %s superseded: the zone was registered again after it was queued", zone)
							zr.Response <- resp
						}
						continue
					}
					if zr.overtaken(zd) {
						lgEngine.Info("refresher overtaken by a newer reload of the zone; dropped", "zone", zone)
						if zr.Response != nil {
							resp.Error = true
							resp.ErrorMsg = fmt.Sprintf("refresher for zone %s superseded: a newer reload of the zone is queued behind it", zone)
							zr.Response <- resp
						}
						continue
					}
					if zd.FirstZoneLoad {
						// PRE-REGISTERED STUB: zone was pre-registered with
						// OnFirstLoad callbacks but not yet loaded. Merge config
						// from ZoneRefresher, do initial load, run callbacks.
						//
						// Not for a refresher that carries no config and names no
						// policy while a reload's config refresher is owed: the policy it
						// would bind is the previous config's (firstLoadWaitsForRefresher).
						// The ticker's retries wait for the same refresher.
						if zd.firstLoadWaitsForRefresher(zr) {
							lgEngine.Info("a config refresher for the zone is queued; its first load waits for it", "zone", zone)
							if zr.Response != nil {
								resp.Msg = fmt.Sprintf("RefreshEngine: zone %s is waiting for its first load, which the config reload that is queued for it does", zone)
								zr.Response <- resp
							}
							continue
						}
						lgEngine.Info("loading pre-registered zone", "zone", zone)

						// Only merge config from ZoneRefresher if the zd has not
						// been configured yet (ZoneType still 0). The first
						// ZoneRefresher from ParseZones has all fields set. On
						// retry (CLI reload, ticker), the zd already has config
						// from the first attempt — must not overwrite with zeros.
						if zd.ZoneType == 0 {
							// Effective policy name is resolved later by
							// syncZoneDnssecPolicyFromConfig (post-Ready). Do NOT
							// bind intent here — on restart that pre-bind hides
							// applied≠intent (blocking ①). Quarantine for an
							// unresolvable intent happens inside the sync helper.
							msc := ConfLive().MultiSigner[zr.MultiSigner]

							zd.mu.Lock()
							zd.ZoneStore = zr.ZoneStore
							if len(zr.PrimariesConf) > 0 {
								zd.PrimariesConf = clonePeerConfs(zr.PrimariesConf)
								zd.Upstreams = clonePeerConfs(zr.Primaries)
							}
							zd.Notify = normalizePeerAddrs(zr.Notify)
							zd.AllowNotify = zr.AllowNotify
							zd.Downstreams = zr.Downstreams
							zd.DownstreamAuth = zr.DownstreamAuth
							zd.Zonefile = zr.Zonefile
							zd.Template = zr.Template
							if zr.PublishCadence != 0 {
								zd.publishCadence = zr.PublishCadence
							}
							// Only a config-bearing refresher carries them; a
							// stub that came with its own (an API-provisioned
							// primary) keeps those.
							if zr.ConfigUpdate {
								zd.notifyRetries, zd.notifyRetryInterval = zr.NotifyRetries, zr.NotifyRetryInterval
							}
							zd.ZoneType = zr.ZoneType
							// Normalize AFTER ZoneType is assigned — the
							// predicate depends on it (Fix B chokepoint).
							normOpts, normSerial := zd.applyOptionNormalization(zr.ZoneType, zr.Options, zr.OutboundSoaSerial)
							zd.setOptionsLocked(normOpts)
							zd.OutboundSoaSerial = normSerial
							zd.TransferSrc = zr.TransferSrc
							zd.UpdatePolicy = zr.UpdatePolicy
							if zr.DelegationPolicy != nil {
								zd.DelegationPolicy = zr.DelegationPolicy
							}
							// Record the config-base policy name only (no struct bind).
							// syncZoneDnssecPolicyFromConfig binds post-Ready; this
							// name survives a failed first load so ticker retry can
							// still resolve intent.
							zd.DnssecPolicyName = zr.DnssecPolicy
							zd.MultiSigner = &msc
							zd.DelegationSyncQ = conf.Internal.DelegationSyncQ
							zd.KeyDB = conf.Internal.KeyDB
							zd.Data = core.NewNameMap[OwnerData]()
							zd.mu.Unlock()
						}

						if _, err := initialLoadZone(ctx, zd, zone, zr, conf, refreshCounters); err != nil {
							noteRefreshFailure(zd, zone, err, "zone refresh failed")

							// Set a refresh counter so the ticker can retry.
							if _, exists := refreshCounters.Get(zone); !exists {
								refreshCounters.Set(zone, &RefreshCounter{
									Name:       zone,
									SOARefresh: 300,                   // 5 min fallback
									SOARetry:   300,                   // no SOA to read a real RETRY from
									CurRefresh: firstLoadRetrySeconds, // retry sooner on initial failure
								})
							}

							// Send response if someone is waiting (e.g. CLI reload)
							if zr.Response != nil {
								resp.Error = true
								resp.ErrorMsg = err.Error()
								zr.Response <- resp
							}
							continue
						}
						// The data is in, and the load may have taken a long time. The
						// zone may be gone, and a newer reload that parsed meanwhile
						// has the config the zone is to be bound by, and its refresher
						// is next for this zone (judgeFirstBind).
						switch zd.judgeFirstBind(zr) {
						case firstBindLeft:
							lgEngine.Info("first load overtaken by a newer reload of the zone; its policy is left to that reload's refresher", "zone", zone)
							if zr.Response != nil {
								resp.Msg = fmt.Sprintf("RefreshEngine: zone %s is loaded; the config reload that is queued for it binds its DNSSEC policy", zone)
								zr.Response <- resp
							}
							continue
						case firstBindGone:
							lgEngine.Info("first load of a zone that is no longer registered; no policy bound", "zone", zone)
							if zr.Response != nil {
								resp.Error = true
								resp.ErrorMsg = fmt.Sprintf("zone %s is not a zone this server holds", zone)
								zr.Response <- resp
							}
							continue
						}
						if err := completeFirstZonePolicyAndLoadIn(ctx, zd, conf, firstLoadPolicyName(zd, zr), zr.DnssecPolicies); err != nil {
							lgEngine.Error("zone policy sync after first load failed", "zone", zone, "error", err)
							zd.SetError(DnssecPolicyWarning, "DNSSEC policy sync failed: %v", err)
							zd.LatestError = time.Now()
							if _, exists := refreshCounters.Get(zone); !exists {
								refreshCounters.Set(zone, &RefreshCounter{
									Name:       zone,
									SOARefresh: 300,
									SOARetry:   300,
									CurRefresh: 30,
								})
							}
							if zr.Response != nil {
								resp.Error = true
								resp.ErrorMsg = err.Error()
								zr.Response <- resp
							}
							continue
						}
					} else {
						// EXISTING ZONE: already loaded, normal refresh path.
						//
						// Not while a first load's completion is owed to a config
						// refresher that has not been applied (firstBindOwed), and this
						// one cannot do it: it carries no config and names no policy (a
						// `zone reload`, a NOTIFY). The refresh it would dispatch
						// publishes the replacement and runs the post-refresh callbacks
						// as the refresh of a zone that is complete, which this one is
						// not: before its policy is bound and signed, before its journal
						// is replayed and before its OnFirstLoad callbacks. The bind comes
						// first, then the publish, then the callbacks; the refresher that
						// is owed completes the load (below) and then refreshes. One that
						// carries a config does the completion itself, and so does one
						// that arrives when none is owed any more.
						if zd.firstBindOwed.Load() && zd.firstLoadWaitsForRefresher(zr) {
							lgEngine.Info("a first load's completion is owed to a config refresher that is queued; this refresh waits for it", "zone", zone)
							if zr.Response != nil {
								resp.Msg = fmt.Sprintf("RefreshEngine: zone %s is loaded, and the config reload that is queued for it completes its first load; reload again after it", zone)
								zr.Response <- resp
							}
							continue
						}
						if zd.HasServiceImpactingError() {
							lgEngine.Warn("zone in error state", "zone", zone, "errortype", ErrorTypeToString[zd.ErrorType], "error", zd.ErrorMsg)
							resp.Msg = fmt.Sprintf("RefreshEngine: Zone %s is in %s error state: %s", zone, ErrorTypeToString[zd.ErrorType], zd.ErrorMsg)
							if zr.Response != nil {
								zr.Response <- resp
							}
							continue
						}
						if zd.ZoneType == Primary && reloadWouldLoseChanges(zd) {
							resp.Msg = fmt.Sprintf("RefreshEngine: Zone %s has changes that only memory holds"+
								" (the delta journal is not recording them), reload not possible", zone)
							lgEngine.Warn("zone has unjournalled modifications, reload not possible", "zone", zone)
							// The content is what the refusal protects. The policy a
							// zone that does not sign records changes none of it, and
							// without the record a reload that gave the zone its first
							// policy leaves it naming none, so that it cannot start
							// signing until a reload is accepted or the daemon
							// restarts (#1000). A zone that signs is not handled by
							// this call, and its policy waits with its content.
							if zr.ConfigUpdate {
								zd.recordPolicyOfNonSigningZone(zr.DnssecPolicy, zr.DnssecPolicies)
							}
							if zr.Response != nil {
								zr.Response <- resp
							}
							continue
						}
						lgEngine.Debug("scheduling immediate refresh for known zone", "zone", zone)
						// Update configuration fields from ZoneRefresher for existing zones
						// This ensures that config reload (reload-zones, zone reload) picks up changes to:
						// notify addresses, upstream, zonefile, zone store, options, update policy, DNSSEC policy, etc.
						// Only update fields that are actually set in ZoneRefresher (non-zero/non-empty values)
						zd.mu.Lock()
						// Before the options and the type change: a tdns-agent zone
						// whose origination this update ends must not keep serving
						// what it wrote itself (markRelayCopyIfOriginationEnded). A
						// config reload has swapped the options already, in
						// ParseZones, and marked the copy there.
						wasOriginating := zoneMayOriginateContent(zd)
						// Notify + ACLs. For a config-bearing refresher (reload),
						// assign even when nil/empty so a config that REMOVES a notify
						// list or an ACL actually clears it (empty downstreams => deny,
						// empty allow-notify => fall back to primaries) instead of
						// leaving stale permissions. A NOTIFY/refresh-only trigger
						// (ConfigUpdate=false) carries none of these and must not touch
						// them.
						if zr.ConfigUpdate {
							zd.Notify = normalizePeerAddrs(zr.Notify)
							zd.AllowNotify = zr.AllowNotify
							zd.Downstreams = zr.Downstreams
							zd.DownstreamAuth = zr.DownstreamAuth
							zd.notifyRetries, zd.notifyRetryInterval = zr.NotifyRetries, zr.NotifyRetryInterval
						} else if zr.Notify != nil {
							zd.Notify = normalizePeerAddrs(zr.Notify)
						}
						// Update primaries only if provided (config-bearing refresher).
						if len(zr.PrimariesConf) > 0 {
							zd.PrimariesConf = clonePeerConfs(zr.PrimariesConf)
							zd.Upstreams = clonePeerConfs(zr.Primaries)
						}
						// Update zonefile only if provided
						if zr.Zonefile != "" {
							zd.Zonefile = zr.Zonefile
						}
						// Update ZoneStore only if provided (non-zero value)
						if zr.ZoneStore != 0 {
							zd.ZoneStore = zr.ZoneStore
						}
						// Options and the outbound serial mode are normalized
						// TOGETHER (the normalizer covers both), so they are
						// merged in one place — assigning either separately
						// afterwards would overwrite a normalized value with
						// the raw one.
						//
						// Their update rules differ, though:
						//   - Options replace only if provided (don't merge),
						//     matching config-reload behaviour.
						//   - The serial mode is gated on ConfigUpdate, NOT on
						//     non-emptiness: empty is MEANINGFUL there
						//     ("inherit the global"), so a config edit that
						//     removes a per-zone mode must clear it, while a
						//     bare NOTIFY/refresh-only refresher (carrying no
						//     config) must not wipe a configured one.
						if zr.Options != nil || zr.ConfigUpdate {
							// Normalize against the zone's EFFECTIVE type: the
							// ZoneType assignment below is conditional, so
							// prefer the incoming type when the refresher
							// carries one — otherwise a reload that flips
							// Primary->Secondary would normalize against the
							// stale role.
							ztype := zd.ZoneType
							if zr.ZoneType != 0 {
								ztype = zr.ZoneType
							}
							newOpts := zd.OptionsSnapshot()
							if zr.Options != nil {
								// The configured options, with the ones the
								// daemon set by itself laid over them: those
								// are in no configuration, and a reload must
								// not take them away (SetRuntimeOption).
								newOpts = zd.withRuntimeOptionsLocked(zr.Options)
								if !zr.ConfigUpdate {
									// The zone's own record of itself (frozen,
									// dirty) is newer than a request that was
									// built before it and repeats the options
									// the zone was given.
									newOpts = zd.withStateOptionsLocked(newOpts)
								}
							}
							newSerial := zd.OutboundSoaSerial
							if zr.ConfigUpdate {
								newSerial = zr.OutboundSoaSerial
							}
							normOpts, normSerial := zd.applyOptionNormalization(ztype, newOpts, newSerial)
							zd.setOptionsLocked(normOpts)
							zd.OutboundSoaSerial = normSerial
							// Same rule as newSerial above: a config update
							// replaces the source, anything else keeps it.
							if zr.ConfigUpdate {
								zd.TransferSrc = zr.TransferSrc
							}
						}
						if refresherReplacesUpdatePolicy(zr) {
							zd.UpdatePolicy = zr.UpdatePolicy
						}
						if zr.DelegationPolicy != nil {
							zd.DelegationPolicy = zr.DelegationPolicy
						}
						// Update ZoneType only if provided (non-zero value)
						if zr.ZoneType != 0 {
							if zd.ZoneType != zr.ZoneType {
								lgEngine.Info("zone type changed", "zone", zone, "from", ZoneTypeToString[zd.ZoneType], "to", ZoneTypeToString[zr.ZoneType])
							}
							zd.ZoneType = zr.ZoneType
						}
						// Lookup MultiSigner from config. DNSSEC policy sync runs
						// AFTER unlock via syncZoneDnssecPolicyFromConfig (applied
						// vs intent; replaces applyReloadedPolicyLocked).
						//
						// By name, in the live snapshot, which is not what the
						// policies do: those travel on the refresher
						// (ZoneRefresher.DnssecPolicies). ParseZones names no
						// multi-signer on its refreshers, so for a zone of the config
						// file this block does not run, and the stub merge above and
						// the creation of a dynamic zone below look up the empty name.
						// A producer that sets ZoneRefresher.MultiSigner reads the map
						// of whatever reload published last, which may be a later one
						// than its own: it has to carry the map as ParseZones carries
						// the policies.
						if zr.MultiSigner != "" {
							if msc, exists := ConfLive().MultiSigner[zr.MultiSigner]; exists {
								zd.MultiSigner = &msc
							} else {
								lgEngine.Warn("MultiSigner config not found, keeping existing", "multisigner", zr.MultiSigner, "zone", zone)
							}
						}
						zd.markRelayCopyIfOriginationEnded(wasOriginating)
						zd.mu.Unlock()

						// Policy sync only on config-bearing refreshers (same gate
						// as notify/ACL). NOTIFY/CLI refreshes must not re-run
						// resolve→backfill→classify→apply. First-load OnFirstLoad
						// completion retries on the ticker (hasPendingOnFirstLoad),
						// not here.
						//
						// A zone that does not sign has no sync to run, but its
						// reload still records the policy the config now names
						// (added, changed or removed) for a signing role learned
						// later (#1000).
						//
						// Except for a zone whose first load got its data in and left
						// its completion to the refresher of a newer reload
						// (firstBindOwed): this is that refresher, and the completion is
						// the first bind, with its policy. The refresher that is owed
						// does it; one that carries no config does it only once none is
						// owed (a reload that was never delivered, or one that has been
						// handled). The zone merged this refresher's config above, as it
						// does for any refresher of a loaded zone.
						if zd.firstBindOwed.Load() && (zr.ConfigUpdate || !zd.refresherOwed()) && zd.firstBindOwed.CompareAndSwap(true, false) {
							if zr.ConfigUpdate {
								// Stored as a first load stores it (initialLoadZone), so that
								// a retry from the ticker, which carries no refresher, goes on
								// with the name the config has now.
								zd.mu.Lock()
								zd.DnssecPolicyName = zr.DnssecPolicy
								zd.mu.Unlock()
								// A zone that does not sign records the policy and nothing
								// more; the completion below does the rest for either kind.
								zd.recordPolicyOfNonSigningZone(zr.DnssecPolicy, zr.DnssecPolicies)
							}
							if err := completeFirstZonePolicyAndLoadIn(ctx, zd, conf, firstLoadPolicyName(zd, zr), zr.DnssecPolicies); err != nil {
								lgEngine.Error("zone policy sync after first load failed", "zone", zone, "error", err)
								zd.SetError(DnssecPolicyWarning, "DNSSEC policy sync failed: %v", err)
								zd.LatestError = time.Now()
								if zr.Response != nil {
									resp.Error = true
									resp.ErrorMsg = err.Error()
									zr.Response <- resp
								}
								continue
							}
						} else if zr.ConfigUpdate && !zd.recordPolicyOfNonSigningZone(zr.DnssecPolicy, zr.DnssecPolicies) {
							if err := syncZoneDnssecPolicyFromConfigIn(ctx, zd, conf.Internal.KeyDB, conf, zr.DnssecPolicy, zr.DnssecPolicies); err != nil {
								lgEngine.Warn("DNSSEC policy sync on reload failed", "zone", zone, "err", err)
								if zr.Response != nil {
									resp.Error = true
									resp.ErrorMsg = fmt.Sprintf("DNSSEC policy sync failed: %v", err)
									zr.Response <- resp
								}
								continue
							}
						}
						lgEngine.Debug("updated configuration for zone", "zone", zone, "notify", zd.Notify, "primaries", zd.PrimariesConf, "upstreams", zd.Upstreams, "zonefile", zd.Zonefile, "store", ZoneStoreToString[zd.ZoneStore])

						// Update or create refreshCounter with current config values
						var refresh uint32 = 300 // 5 minutes, must have something even if we don't get SOA
						soa, err := zd.GetSOA()
						if err != nil {
							lgEngine.Error("GetSOA failed", "zone", zone, "error", err)
							zd.SetError(RefreshError, "get soa error: %v", err)
							zd.LatestError = time.Now()
						} else if soa != nil {
							// FindSoaRefresh, not the raw SOA field: it applies
							// the configured floor and ceiling and the primary
							// special case. A zone whose SOA says 0 would
							// otherwise put 0 in SOARefresh, which pool.Done()
							// copies back into CurRefresh after every refresh --
							// permanently due, and permanently at the value the
							// decrement above must not be allowed to wrap.
							if r, ferr := FindSoaRefresh(zd); ferr != nil {
								lgEngine.Warn("FindSoaRefresh failed; keeping the previous interval",
									"zone", zone, "error", ferr)
							} else {
								refresh = r
							}
						}
						if rc, haveParams := refreshCounters.Get(zone); haveParams {
							// Update existing refreshCounter with new config values
							rc.Zonefile = zr.Zonefile
							rc.SOARefresh = refresh
							if retry, rerr := FindSoaRetry(zd); rerr == nil {
								rc.SOARetry = retry
							}
							rc.CurRefresh = refresh // immediate refresh handled by goroutine below
						} else {
							// Create new refreshCounter
							retry, _ := FindSoaRetry(zd)
							refreshCounters.Set(zone, &RefreshCounter{
								Name:       zone,
								SOARefresh: refresh,
								SOARetry:   retry,
								CurRefresh: refresh, // immediate refresh handled by goroutine below
								Zonefile:   zr.Zonefile,
							})
						}
						// The refresher is this iteration's value and the
						// goroutine outlives the iteration, so it travels by copy.
						zrCopy := zr
						// Snapshot the generation at dispatch, and hand the whole
						// refresh to runZoneRefresh. The snapshot is what lets the
						// persist steps drop a zone that was deleted or replaced
						// while the refresh was in flight (B5b).
						dispatchRefresh(pool, inflight, refreshJob{
							zd:    zd,
							zone:  zone,
							gen:   zd.generation.Load(),
							force: zr.Force,
							zr:    &zrCopy,
						})
					}
				} else if !zr.ConfigUpdate || zr.ZoneType == 0 || zr.Registered != nil {
					// A refresh of a name Zones does not hold, with nothing to
					// build a zone from: a NOTIFY or a reload that raced the
					// zone's removal, or a caller asking for a zone this server
					// does not have. Building one here made a zone of type 0
					// that could never load, retried by the ticker every minute
					// and answering queries from no data (#970). Only a
					// config-bearing refresher with a zone type (the dynamic
					// zones LoadDynamicZoneFiles enqueues) creates a zone here.
					//
					// Not one that ParseZones queued: it registers every zone it
					// queues a refresher for, so a zone it finds missing was
					// removed by a later reload while the refresher waited, and
					// building it from that refresher would register the removed
					// zone again, with the config and the policies of a reload
					// that has been superseded.
					if zr.Registered != nil {
						lgEngine.Info("refresh of a zone a later reload removed; no zone created", "zone", zone)
					} else if zr.ConfigUpdate {
						lgEngine.Error("config-bearing refresh without a zone type; no zone created", "zone", zone)
					} else {
						lgEngine.Debug("refresh of a zone this server does not hold; no zone created", "zone", zone)
					}
					if zr.Response != nil {
						resp.Error = true
						resp.ErrorMsg = fmt.Sprintf("zone %s is not a zone this server holds", zone)
						zr.Response <- resp
					}
					continue
				} else {
					// DYNAMIC ZONE: not from config (catalog member, API-created).
					// Config-defined zones are always pre-registered by ParseZones.
					lgEngine.Info("adding dynamic zone (not pre-registered)", "zone", zone)
					// Do not bind DNSSEC policy pre-load (blocking ①); sync runs
					// post-Ready via completeFirstZonePolicyAndLoad.
					msc := ConfLive().MultiSigner[zr.MultiSigner]
					// Resolution happens at every ingress path (parse/load/add/
					// modify/catalog), so a config-bearing refresher always carries
					// the resolved Primaries alongside the as-written PrimariesConf.
					primariesConf := clonePeerConfs(zr.PrimariesConf)
					upstreams := clonePeerConfs(zr.Primaries)
					zd := &ZoneData{
						ZoneName:          core.CanonicalizeName(zone),
						ZoneStore:         zr.ZoneStore,
						Logger:            log.Default(),
						PrimariesConf:     primariesConf,
						Upstreams:         upstreams,
						Notify:            normalizePeerAddrs(zr.Notify),
						AllowNotify:       zr.AllowNotify,
						Downstreams:       zr.Downstreams,
						DownstreamAuth:    zr.DownstreamAuth,
						Zonefile:          zr.Zonefile,
						Template:          zr.Template,
						InlineTsigKey:     zr.InlineTsigKey,
						SourceCatalog:     zr.SourceCatalog,
						ZoneType:          zr.ZoneType,
						Options:           zr.Options,
						OutboundSoaSerial: zr.OutboundSoaSerial,
						TransferSrc:       zr.TransferSrc,
						UpdatePolicy:      zr.UpdatePolicy,
						DelegationPolicy:  zr.DelegationPolicy,
						DnssecPolicyName:  zr.DnssecPolicy, // config-base hint; struct bound post-Ready
						MultiSigner:       &msc,
						DelegationSyncQ:   conf.Internal.DelegationSyncQ,
						Data:              core.NewNameMap[OwnerData](),
						KeyDB:             conf.Internal.KeyDB,
						FirstZoneLoad:     true,
						Status:            ZoneStatusPending, // registered + enqueued, no data yet (B6)
						publishCadence:    zr.PublishCadence,

						notifyRetries:       zr.NotifyRetries,
						notifyRetryInterval: zr.NotifyRetryInterval,
					}
					if zr.ApiOwner != "" {
						zd.setApiOwner(zr.ApiOwner)
					}

					// Strip origination settings this zone may not act on. The
					// ZoneData is fully constructed at this point, so the
					// normalizer sees the final role (Fix B chokepoint).
					//
					// Under zd.mu: applyOptionNormalization records the outcome
					// on the ZoneData and requires the lock. Nothing else holds
					// it here, so this cannot deadlock.
					zd.mu.Lock()
					normOpts, normSerial := zd.applyOptionNormalization(zd.ZoneType, zd.OptionsSnapshot(), zd.OutboundSoaSerial)
					zd.setOptionsLocked(normOpts)
					zd.OutboundSoaSerial = normSerial
					zd.mu.Unlock()

					// Register the OnFirstLoad callbacks BEFORE the initial load:
					// on a first-load failure the ticker retry path re-runs
					// initialLoadZone + completeFirstZonePolicyAndLoad against
					// the SAME ZoneData, and only drains callbacks that are
					// already registered — registering after a successful load
					// (the historical order) meant a failed-then-retried dynamic
					// zone never got signing/sync set up. Registration is inert
					// until drainAndRunOnFirstLoad, so the success path is
					// unchanged.
					//
					// Dynamic zones historically signed inline here
					// (not via OnFirstLoad). Register it on OnFirstLoad so a
					// sync failure is retryable by the ticker completion path
					// (hasPendingOnFirstLoad → finishFirstLoadPolicy) the same
					// way as config zones. Agent: empty marker so policy sync
					// still retries without signing.
					zd.mu.Lock()
					if Globals.App.Type != AppTypeAgent {
						zd.OnFirstLoad = append(zd.OnFirstLoad, (*ZoneData).registerForPeriodicResign)
					} else if len(zd.OnFirstLoad) == 0 {
						zd.OnFirstLoad = append(zd.OnFirstLoad, func(*ZoneData) {})
					}
					// Delegation sync on first load, as ParseZones does for a
					// static zone: for every zone whose options ask for it.
					// This used to require a template and childsync or
					// parentsync, so a zone added through the API without a
					// template, or with parentsync-proxy, lost its setup at
					// every restart (#1151).
					zd.registerZoneSyncSetup(conf.Internal.DelegationSyncQ)
					zd.mu.Unlock()

					// Same entitlement as a config-defined zone: this branch
					// builds the ZoneData for everything ParseZones did not
					// pre-register -- catalog members and the dynamic zones
					// LoadDynamicZoneFiles enqueues at boot -- so it owes them
					// the standard hooks too (#500). Before Zones.Set, while
					// the zone is still private to this goroutine.
					zd.registerStandardRefreshHooks(conf.Internal.DelegationSyncQ)

					Zones.Set(zone, zd)

					// A persisted template-driven zone whose template did not
					// expand at boot: loaded without the template's outbound
					// settings, and says why. After Zones.Set, because
					// SetError republishes the zone.
					if zr.TemplateWarning != "" {
						zd.SetError(TemplateWarning, "%s", zr.TemplateWarning)
					}

					if _, err := initialLoadZone(ctx, zd, zone, zr, conf, refreshCounters); err != nil {
						noteRefreshFailure(zd, zone, err, "zone refresh failed")
						continue
					}
					// The registration this loaded may be gone by now (judgeFirstBind).
					if zd.judgeFirstBind(zr) != firstBindGo {
						lgEngine.Info("first load of a dynamic zone that is no longer registered; no policy bound", "zone", zone)
						continue
					}

					// completeFirstZonePolicyAndLoad, not the three steps by
					// hand. This path used to install the snapshot, replay, and
					// only then bind the policy -- so replay re-signed with a nil
					// zd.DnssecPolicy, sigValiditySeconds returned 0, and
					// sigLifetime turned that into FIVE-MINUTE RRSIGs that nothing
					// on the normal path renews. That is the exact ordering bug
					// the helper was extracted to prevent on the static-zone path;
					// the dynamic path kept its own copy and kept the bug.
					if err := completeFirstZonePolicyAndLoadIn(ctx, zd, conf, firstLoadPolicyName(zd, zr), zr.DnssecPolicies); err != nil {
						lgEngine.Warn("DNSSEC policy sync for dynamic zone failed", "zone", zone, "err", err)
						zd.SetError(DnssecPolicyWarning, "DNSSEC policy sync failed: %v", err)
						zd.LatestError = time.Now()
						// OnFirstLoad retained — ticker completion retry will finish.
						if _, exists := refreshCounters.Get(zone); !exists {
							refreshCounters.Set(zone, &RefreshCounter{
								Name:       zone,
								SOARefresh: 300,
								SOARetry:   300,
								CurRefresh: 30,
							})
						}
						if zr.Response != nil {
							resp.Error = true
							resp.ErrorMsg = err.Error()
							zr.Response <- resp
						}
						continue
					}
				}
			}
			if zr.Response != nil && !zr.Wait {
				// Only send immediate "refreshing..." when NOT in error-reporting mode.
				// When Wait is set, the goroutine sends the actual result.
				zd, _ := Zones.Get(zr.Name)
				resp.Msg = fmt.Sprintf("RefreshEngine: %s zone %s refreshing (force=%v)",
					ZoneTypeToString[zd.ZoneType], zr.Name,
					zr.Force)
				zr.Response <- resp
			}

		case <-ticker.C:
			// IterCb holds each shard's read lock while the callback runs, so
			// the callback does nothing but decrement and collect. Every
			// decision, and every map mutation, happens AFTER the walk.
			//
			// Remove takes the same shard's write lock -- that much was already
			// handled here. So does Set, and initialLoadZone calls Set for the
			// very zone being iterated (both on the adopted-copy path and on
			// success). Taking a shard's write lock while holding its read lock
			// in the same goroutine deadlocks permanently, and a blocked engine
			// stops reading zonerefch and bumpch: the whole-engine stall this
			// branch exists to remove, reached by another road.
			//
			// Collecting counters rather than names because the counter carries
			// its own Name, and because the map entry may be replaced by the
			// work below -- the pointer stays valid either way.
			var due []*RefreshCounter
			refreshCounters.IterCb(func(zone string, rc *RefreshCounter) {
				if refreshCounterTick(rc) {
					due = append(due, rc)
				}
			})

			var orphaned []string
			for _, rc := range due {
				zone := rc.Name
				lgEngine.Debug("refreshing zone due to refresh counter", "zone", zone)
				// log.Printf("Len(Zones) = %d", len(Zones))
				zd, ok := Zones.Get(zone)
				if !ok || zd == nil {
					// Zone was deleted (RemoveDynamicZone / config reload)
					// after its counter was created. Drop the orphaned counter
					// so we never dereference a missing entry on the next tick.
					lgEngine.Debug("ticker: zone gone, dropping stale refresh counter", "zone", zone)
					orphaned = append(orphaned, zone)
					continue
				}
				if zd.HasServiceImpactingError() {
					lgEngine.Warn("zone in error state, not refreshing", "zone", zone, "errortype", ErrorTypeToString[zd.ErrorType], "error", zd.ErrorMsg)
					// Reschedule on the retry interval rather than leaving the
					// counter at zero. At zero this zone is due again on every
					// tick, so a zone in a persistent error state is walked and
					// logged once a second until it clears.
					rc.CurRefresh = refreshCounterRetry(rc)
					continue
				}

				// A first load, or the policy sync that completes it, resolves the
				// policy name the zone has stored, and a ticker retry carries no
				// refresher to say otherwise. A reload publishes its snapshot before
				// the engine dequeues its refreshers, and a name the reload replaced
				// is not in that snapshot: resolved there, it quarantines the zone
				// (DnssecError) for a policy that the queued refresher is about to
				// replace, and the engine then skips that refresher, as it does for
				// any zone in that state. The refresher does the first load itself,
				// with its own name and policies, so the retry leaves it to it. The
				// counter is not touched: the zone is due again on the next tick.
				// Nor is a zone refreshed whose first load left its completion to
				// that refresher (firstBindOwed): the bind comes before the publish.
				if (zd.FirstZoneLoad || zd.firstBindOwed.Load() || hasPendingOnFirstLoad(zd)) && zd.refresherOwed() {
					lgEngine.Debug("ticker: a config refresher for the zone is queued, its first-load retry waits for it", "zone", zone)
					continue
				}

				// If zone never completed initial load, retry via initialLoadZone
				// to get the full treatment (callbacks, signing, sync setup).
				if zd.FirstZoneLoad {
					lgEngine.Info("retrying initial load for zone", "zone", zone)
					// Clear RefreshError to allow the retry. Other categories
					// (rollover-policy, config) are independent and survive.
					zd.ClearError(RefreshError)
					retry := ZoneRefresher{Name: zone, Force: true}
					if _, err := initialLoadZone(ctx, zd, zone, retry, conf,
						refreshCounters); err != nil {
						noteRefreshFailure(zd, zone, err, "initial load retry failed")
					} else if verdict := zd.judgeFirstBind(retry); verdict != firstBindGo {
						// The load took long enough for the zone to go, or for a
						// reload to publish a config that the stored name is not in:
						// the retry carries no refresher of its own, and the one that
						// is owed completes the first load.
						lgEngine.Info("initial load retry: policy bind left alone",
							"zone", zone, "zone_gone", verdict == firstBindGone)
					} else {
						if err := completeFirstZonePolicyAndLoad(ctx, zd, conf, zd.DnssecPolicyName); err != nil {
							lgEngine.Error("initial load retry: policy sync failed", "zone", zone, "error", err)
							zd.SetError(DnssecPolicyWarning, "DNSSEC policy sync failed: %v", err)
							zd.LatestError = time.Now()
							// The LIVE counter, not the one collected by the
							// walk. A successful initialLoadZone Sets a NEW
							// RefreshCounter for this zone, so rc is by now
							// detached from the map and writing 30 to it went
							// nowhere: the zone waited out a full jittered SOA
							// REFRESH before retrying a policy sync that had
							// just failed.
							setRefreshRetry(refreshCounters, zone, rc, 30)
							continue
						}
					}
					setRefreshRetry(refreshCounters, zone, rc, 0) // 0 == use the live SOARefresh
					continue
				}

				// Data loaded + Ready, but first-load policy sync/drain did
				// not finish (OnFirstLoad retained). Retry only that — no
				// re-Refresh, no re-InstallInitialSnapshot.
				if hasPendingOnFirstLoad(zd) {
					if err := finishFirstLoadPolicy(ctx, zd, conf, zd.DnssecPolicyName); err != nil {
						lgEngine.Warn("first-load policy completion retry failed", "zone", zone, "err", err)
						zd.SetError(DnssecPolicyWarning, "DNSSEC policy sync failed: %v", err)
						zd.LatestError = time.Now()
						rc.CurRefresh = 30
						continue
					}
					rc.CurRefresh = rc.SOARefresh
					continue
				}

				// Dispatched, not run: this goroutine has three other
				// channels to read. The counter is deliberately NOT reset
				// here -- it is reset when the outcome comes back, so a
				// refresh that outlives its own interval does not silently
				// get a second one queued behind it, and a zone the pool
				// could not take stays due for the next tick.
				dispatchRefresh(pool, inflight, refreshJob{
					zd:   zd,
					zone: zone,
					gen:  zd.generation.Load(),
				})
			}
			for _, zone := range orphaned {
				refreshCounters.Remove(zone)
			}

		case out := <-pool.Done():
			inflight.Remove(out.Zone)
			if rc, ok := refreshCounters.Get(out.Zone); ok {
				// Reset at COMPLETION, not at dispatch. Reset-at-dispatch would
				// double the effective interval for exactly the slow zones that
				// can least afford it: skipped while in flight, then made to
				// wait a full interval again.
				if out.Err != nil {
					rc.CurRefresh = nextRefreshAfterFailure(rc, out.Err)
				} else {
					rc.CurRefresh = rc.SOARefresh
				}
			}

		case bd, ok := <-bumpch:
			if !ok {
				lgEngine.Info("refresh engine terminating", "reason", "bumpch closed")
				ticker.Stop()
				return
			}
			zone = bd.Zone
			resp := BumperResponse{}
			var err error
			if zone != "" {
				if zd, exist := Zones.Get(zone); exist {
					if zd.blocksSerialBump() {
						lgEngine.Warn("zone in error state, not bumping serial", "zone", zone, "error", zd.ErrorMsg)
						resp.Error = true
						resp.ErrorMsg = fmt.Sprintf("Zone %s is in error state: %s. Not bumping serial.", zone, zd.ErrorMsg)
						lgEngine.Warn(resp.ErrorMsg)
						// do not bump serial when in error state
						if bd.Result != nil {
							select {
							case bd.Result <- resp:
							case <-ctx.Done():
							}
						}
						continue
					}
					resp, err = zd.BumpSerial()
					if err != nil {
						resp.Error = true
						resp.ErrorMsg = fmt.Sprintf("Error bumping SOA serial for zone '%s': %v", zone, err)
						lgEngine.Error("failed to bump SOA serial", "zone", zone, "error", err)
					}
					lgEngine.Debug("bumping SOA serial", "zone", zone)
				} else {
					resp.Error = true
					resp.ErrorMsg = fmt.Sprintf("Request to bump serial for unknown zone '%s'", zone)
					lgEngine.Warn("request to bump serial for unknown zone", "zone", zone)
				}
			}
			if bd.Result != nil {
				select {
				case bd.Result <- resp:
				case <-ctx.Done():
				}
			}
		}
	}
}

// refreshJitter is the engine's source of scheduling jitter, replaceable so the
// jitter test is deterministic rather than flaky. Guarded because rand.Rand is
// not safe for concurrent use, and cheap enough not to care.
var (
	refreshJitterMu sync.Mutex
	refreshJitter   = rand.New(rand.NewSource(time.Now().UnixNano()))
)

// jitteredFirstRefresh spreads a zone's FIRST refresh over [1, refresh].
//
// Only the first: this is what stops zones that share a SOA REFRESH coming due
// together, and applying it on every reset instead would make each zone's
// effective interval drift downward and make timing bugs irreproducible.
//
// Never applied to a zone that has not loaded yet. Those retry on a short
// fallback because they are waiting for a first successful transfer, and pushing
// one out by up to a full refresh interval is the opposite of what it needs.
func jitteredFirstRefresh(refresh uint32) uint32 {
	if refresh <= 1 {
		return refresh
	}
	refreshJitterMu.Lock()
	defer refreshJitterMu.Unlock()
	return 1 + uint32(refreshJitter.Int63n(int64(refresh)))
}

// refreshCounterRetry is a counter's retry interval, falling back to its refresh
// interval when there is no retry value -- a counter created before this field
// existed, or one whose zone had no readable SOA. Falling back to REFRESH keeps
// the old behaviour rather than retrying immediately in a tight loop.
// refreshHeldRetrySeconds is how soon a refresh refused by an open
// transaction is tried again: well inside the hold's limit, where the SOA
// retry would be minutes.
var refreshHeldRetrySeconds uint32 = 5

// nextRefreshAfterFailure is when the next attempt comes after a refresh
// that failed: the SOA retry, or soon after a hold refused it.
func nextRefreshAfterFailure(rc *RefreshCounter, err error) uint32 {
	if refreshDeferred(err) {
		return refreshHeldRetrySeconds
	}
	return refreshCounterRetry(rc)
}

// firstLoadRetrySeconds is how soon the ticker retries a pre-registered zone
// whose first load failed. A variable only so that a test does not have to
// wait thirty seconds.
var firstLoadRetrySeconds uint32 = 30

func refreshCounterRetry(rc *RefreshCounter) uint32 {
	if rc.SOARetry > 0 {
		return rc.SOARetry
	}
	return rc.SOARefresh
}

// Compile-time bounds applied when service.minrefresh / service.maxrefresh
// are not configured. They protect against pathological SOA Refresh values
// (e.g. a 1-second refresh from a misconfigured upstream, or a 30-day SOA
// that effectively disables secondary refreshes).
const (
	defaultMinRefresh uint32 = 60       // 1 minute
	defaultMaxRefresh uint32 = 8 * 3600 // 8 hours
)

// FindSoaRetry returns how long to wait before retrying a FAILED refresh.
//
// Not FindSoaRefresh with one field swapped. The primary case is the reason:
// FindSoaRefresh returns a flat 86400 for a Primary before it looks at the SOA
// at all, because a primary re-stats a file rather than probing a peer -- and
// the SOA's RETRY field describes a secondary's behaviour toward its primary,
// so it is meaningless for a zone's own file. Same flat value here, for the same
// reason.
//
// Clamped like REFRESH: a pathological RETRY should not be able to spin the
// engine, and after the worker pool lands it should not be able to pin a worker
// either (a dead zone costs probe-timeout / retry-interval of one).
func FindSoaRetry(zd *ZoneData) (uint32, error) {
	soa, err := zd.GetSOA()

	if zd.ZoneType == Primary {
		return 86400, nil
	}

	// An unreadable SOA is an error, not a zero. It used to be discarded, and
	// the zero then clamped up to the minimum interval and came back as a
	// valid-looking answer -- so the reload path, which deliberately keeps the
	// existing retry when this fails, never saw it fail and replaced a good
	// interval with the floor. Returning 0 also serves the callers that store
	// the result directly: refreshCounterRetry reads a zero SOARetry as "fall
	// back to SOA REFRESH".
	if err != nil || soa == nil {
		if err == nil {
			err = fmt.Errorf("no SOA at the apex")
		}
		return 0, fmt.Errorf("FindSoaRetry: zone %s: %w", zd.ZoneName, err)
	}
	retry := soa.Retry

	maxrefresh := defaultMaxRefresh
	if cfg := ConfLive().MaxRefresh; cfg > 0 {
		maxrefresh = uint32(cfg)
	}
	if maxrefresh < retry {
		retry = maxrefresh
	}

	minrefresh := defaultMinRefresh
	if cfg := ConfLive().MinRefresh; cfg > 0 {
		minrefresh = uint32(cfg)
	}
	if minrefresh > retry {
		retry = minrefresh
	}
	return retry, nil
}

func FindSoaRefresh(zd *ZoneData) (uint32, error) {
	var refresh uint32
	soa, _ := zd.GetSOA()
	if soa != nil {
		refresh = soa.Refresh
	}

	// Primaries reload from file on SIGHUP; refresh just controls how
	// often we re-stat. 24h is plenty.
	if zd.ZoneType == Primary {
		return 86400, nil
	}

	// Use signed-int reads + a positive-value gate so a negative
	// value in the config falls back to the default rather than
	// wrapping to ~4 billion seconds via the uint32 cast.
	maxrefresh := defaultMaxRefresh
	if cfg := ConfLive().MaxRefresh; cfg > 0 {
		maxrefresh = uint32(cfg)
	}
	if maxrefresh < refresh {
		refresh = maxrefresh
	}

	minrefresh := defaultMinRefresh
	if cfg := ConfLive().MinRefresh; cfg > 0 {
		minrefresh = uint32(cfg)
	}
	if minrefresh > refresh {
		refresh = minrefresh
	}
	return refresh, nil
}

// refreshCounterTick performs the ticker's guarded decrement and reports
// whether the zone is now due.
//
// Extracted so the ticker and the test that pins this cannot drift apart. The
// test used to carry its own copy of the guard, which meant an unguarded
// decrement in the ticker passed every test in the package.
//
// Zero IS due, and the counter is unsigned. Decrementing it at zero wraps to
// 4294967295, and the zone then stops being due for the life of the process --
// the opposite of what every caller that leaves it at zero intends.
//
// It is left at zero on purpose in several places: a zone dispatched and still
// in flight (the reset happens when the outcome returns), a job the pool
// refused as busy or saturated, and a zone skipped for a service-impacting
// error. Each of those says "still due, try again next tick", and the wrap
// turned every one of them into "never again".
func refreshCounterTick(rc *RefreshCounter) bool {
	if rc.CurRefresh > 0 {
		rc.CurRefresh--
	}
	return rc.CurRefresh == 0
}

// setRefreshRetry writes the next interval onto the counter the MAP currently
// holds for zone, falling back to the one the caller collected.
//
// The ticker collects counters and then does work that can replace them:
// initialLoadZone Sets a brand-new RefreshCounter on success, so a pointer
// taken before that call no longer reaches the map, and an interval written
// through it is silently discarded. secs of 0 means "whatever the live counter
// says its SOA REFRESH is", which is the normal reset.
func setRefreshRetry(refreshCounters *core.NameMap[*RefreshCounter], zone string, rc *RefreshCounter, secs uint32) {
	live := rc
	if cur, ok := refreshCounters.Get(zone); ok && cur != nil {
		live = cur
	}
	if secs == 0 {
		live.CurRefresh = live.SOARefresh
		return
	}
	live.CurRefresh = secs
}

// refresherReplacesUpdatePolicy decides whether a refresher's UpdatePolicy
// replaces the zone's.
//
// A refresher that carries the zone's activated policy (UpdatePolicySet: a
// reload, a persisted dynamic primary) always does, so a policy that is now
// empty is what the config says. Without that, a reload that removed a zone's
// last TSIG grants -- a zone with no SIG(0) type, which is a configuration
// TSIG grants make ordinary -- left every field below empty, and the removed
// grants stayed in effect.
//
// ConfigUpdate is not the marker: a config-bearing refresher can carry no
// policy at all (LoadDynamicZoneFiles' secondary refresher), and must not wipe
// the zone's. Neither may any other refresher with nothing set.
func refresherReplacesUpdatePolicy(zr ZoneRefresher) bool {
	if zr.UpdatePolicySet {
		return true
	}
	p := zr.UpdatePolicy
	return p.Child.Type != "" || p.Zone.Type != "" || p.Validate || len(p.TsigGrants) > 0
}
