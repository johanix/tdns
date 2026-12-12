/*
 * Copyright (c) Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */
package tdns

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/miekg/dns"
)

var lgDSEngine = Logger("dsengine")

// DSModel is how a zone's DS RRset at its parent is meant to change as its KSKs
// change.
//
// The DS engine asks the model which DS the parent should hold now. It cannot be
// a "make sure key K has a CDS" service: under multi-DS a key's DS goes to the
// parent before its DNSKEY is published, under double-signature only after the
// new key has signed alongside the old one, and a multi-provider zone's DS set
// includes keys this signer never held.
type DSModel uint8

const (
	// DSModelNone is a zone without automated KSK rollover. The parent's DS
	// follows the keystore's DS-bearing keys (DSIntentForZone).
	DSModelNone DSModel = iota
	// DSModelMultiDS keeps a pipeline of pre-published DS at the parent. The
	// target is the rollover engine's (loadTargetKSKsForRollover).
	DSModelMultiDS
	// DSModelDoubleSignature publishes the new DNSKEY and signs with both keys
	// before the DS is swapped. The policy parser accepts it; the rollover engine
	// does not implement it.
	DSModelDoubleSignature
)

func (m DSModel) String() string {
	switch m {
	case DSModelNone:
		return "none"
	case DSModelMultiDS:
		return "multi-ds"
	case DSModelDoubleSignature:
		return "double-signature"
	}
	return fmt.Sprintf("unknown(%d)", int(m))
}

// dsModelForZone reports a zone's DS model: the one its policy's rollover
// method implies. A multi-provider zone has no model of its own here: its DS
// set is its owner's (key lifecycle ownership design §4), and every caller
// asks about ownership (zoneOwned, ownedZoneSignedHere) before the model.
func dsModelForZone(zd *ZoneData) DSModel {
	return dsModelOfPolicy(zd.DnssecPolicy)
}

var (
	// errDSEngineNotRunning: nothing is serving KeyDB.DSEngineQ.
	errDSEngineNotRunning = errors.New("the DS engine is not running")
	// errDSModelNotImplemented: the zone's DS model has no implementation here.
	errDSModelNotImplemented = errors.New("DS model not implemented")
)

const (
	dsEngineEnqueueTimeout = 5 * time.Second
	// dsEngineReplyTimeout bounds the wait for an answer. The engine serves one
	// request at a time and each may wait UpdateApplyTimeout on the zone updater,
	// so this leaves room for a couple queued ahead.
	dsEngineReplyTimeout = 3 * UpdateApplyTimeout
)

type dsEngineCmd uint8

const (
	// dsCmdPublishRolloverCDS: the NOTIFY path of the rollover's DS delivery
	// (delsync_ds.go).
	dsCmdPublishRolloverCDS dsEngineCmd = iota + 1
	// dsCmdReleaseRolloverCDS: the rollover engine's cleanup triggers.
	dsCmdReleaseRolloverCDS
	// dsCmdEnsureCDS: delegation sync, before a NOTIFY(CDS).
	dsCmdEnsureCDS
)

// DSEngineRequest is one request to the DS engine. Requests are built inside
// tdns only; the type is exported because KeyDB.DSEngineQ is.
type DSEngineRequest struct {
	cmd      dsEngineCmd
	zd       *ZoneData
	snapshot *RolloverTargetKeySnapshot
	resp     chan dsEngineResult
	// ctx is cancelled when the requester stops waiting. The engine skips a
	// request whose requester has already given up; once it has started on one
	// it finishes under its own context, so a CDS publish is never separated from
	// the claim recorded with it by a requester that left in between.
	ctx context.Context
}

type dsEngineResult struct {
	// cds is the CDS RRset the zone now serves.
	cds []dns.RR
	// low, high and rangeKnown are the rollover index range recorded as the
	// rollover engine's claim on cds, when one was.
	low, high  int
	rangeKnown bool
	// deferred, when set, says why nothing was published although nothing
	// failed: the DS belongs to someone other than the requester.
	deferred string
	err      error
}

// DSEngine is the child side's single owner of what a zone asks its parent to
// hold as DS (docs/2026-09-13-ds-engine-design.md).
//
// In this first step it owns the CDS RRset. The KSK rollover engine asks it to
// publish and to release the rollover target's CDS; delegation sync asks it for
// the CDS a NOTIFY(CDS) points at. Zones whose keys may have changed are marked
// -- by PublishDnskeyRRs, by every keystore change (republishSigningKeysForZone),
// by triggerResign, and by the key state worker's backstop every tick -- and the
// engine brings their CDS in step with the keys (followKeysWithCDS).
//
// One goroutine serves every zone, one request at a time. That is the point:
// what this replaces is two writers each replacing the whole CDS RRset from their
// own view. A request may wait up to UpdateApplyTimeout on the zone updater.
func (kdb *KeyDB) DSEngine(ctx context.Context) error {
	lgDSEngine.Info("DSEngine: starting")
	wake := kdb.dsWake()
	for {
		select {
		case <-ctx.Done():
			lgDSEngine.Info("DSEngine: terminating")
			return nil
		case <-wake:
			for _, zd := range kdb.takeDSDirty() {
				kdb.followKeysWithCDS(ctx, zd)
			}
		case req, ok := <-kdb.DSEngineQ:
			if !ok {
				lgDSEngine.Info("DSEngine: queue closed, terminating")
				return nil
			}
			if req.ctx != nil && req.ctx.Err() != nil {
				// Nobody is waiting for the answer any more, and the requester has
				// already reported the attempt as failed: publishing or withdrawing
				// a CDS now would be work its owner does not know happened.
				lgDSEngine.Debug("skipping a request whose requester stopped waiting",
					"cmd", int(req.cmd), "zone", dsRequestZone(req))
				continue
			}
			res := kdb.serveDSEngineRequest(ctx, req)
			if req.resp != nil {
				// resp has room for exactly this answer, so this never waits on a
				// requester that has given up.
				select {
				case req.resp <- res:
				default:
				}
			}
		}
	}
}

func dsRequestZone(req DSEngineRequest) string {
	if req.zd == nil {
		return ""
	}
	return req.zd.ZoneName
}

// askDSEngine hands req to the DS engine and waits for its answer.
//
// Bounded at both ends: an engine that is missing or wedged must fail the
// requester -- a rollover tick, or the delegation syncher, each serving every
// zone -- rather than stall it. The request is cancelled when this returns, so
// one still queued is skipped instead of served for nobody.
func (kdb *KeyDB) askDSEngine(ctx context.Context, req DSEngineRequest) dsEngineResult {
	if kdb == nil || kdb.DSEngineQ == nil {
		return dsEngineResult{err: errDSEngineNotRunning}
	}
	reqCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	req.ctx = reqCtx
	req.resp = make(chan dsEngineResult, 1)
	select {
	case kdb.DSEngineQ <- req:
	case <-reqCtx.Done():
		return dsEngineResult{err: fmt.Errorf("handing a request to the DS engine: %w", reqCtx.Err())}
	case <-time.After(dsEngineEnqueueTimeout):
		return dsEngineResult{err: fmt.Errorf("%w: its queue took nothing for %s",
			errDSEngineNotRunning, dsEngineEnqueueTimeout)}
	}
	select {
	case res := <-req.resp:
		return res
	case <-reqCtx.Done():
		return dsEngineResult{err: fmt.Errorf("waiting for the DS engine: %w", reqCtx.Err())}
	case <-time.After(dsEngineReplyTimeout):
		return dsEngineResult{err: fmt.Errorf("the DS engine did not answer within %s", dsEngineReplyTimeout)}
	}
}

// KeysChanged tells the DS engine a zone's key rows changed in a way the
// served DNSKEY RRset may not show: a key's ds column, which decides the
// zone's DS intent. republishSigningKeysForZone and triggerResign call it
// after every keystore change and key state transition, and an owner may
// call it after a write of its own; the DNSKEY publish path does the same
// for a SEP change. It never blocks.
func (kdb *KeyDB) KeysChanged(zd *ZoneData) { kdb.dsEngineKeysChanged(zd) }

// dsEngineKeysChanged records that zd's KSK set changed, for the DS engine to
// bring its CDS back in step.
//
// Called from the signing path with zd.mu held, so it must not block, and it must
// not lose the change either: a CDS left out of step with the keys is the case
// this exists for. So it marks the zone rather than queueing a request. A zone is
// marked once however many times it changes before the engine looks, and the
// wake-up signal has room for one, so neither can fill up.
func (kdb *KeyDB) dsEngineKeysChanged(zd *ZoneData) {
	if kdb == nil || kdb.DSEngineQ == nil || zd == nil {
		return
	}
	kdb.dsDirtyMu.Lock()
	if kdb.dsDirty == nil {
		kdb.dsDirty = make(map[string]*ZoneData)
	}
	kdb.dsDirty[zd.ZoneName] = zd
	wake := kdb.dsWakeLocked()
	kdb.dsDirtyMu.Unlock()
	select {
	case wake <- struct{}{}:
	default: // already signalled; the engine will find this zone marked
	}
}

func (kdb *KeyDB) dsWake() chan struct{} {
	kdb.dsDirtyMu.Lock()
	defer kdb.dsDirtyMu.Unlock()
	return kdb.dsWakeLocked()
}

func (kdb *KeyDB) dsWakeLocked() chan struct{} {
	if kdb.dsWakeCh == nil {
		kdb.dsWakeCh = make(chan struct{}, 1)
	}
	return kdb.dsWakeCh
}

// takeDSDirty returns the zones marked by dsEngineKeysChanged, in name order, and
// clears the marks.
func (kdb *KeyDB) takeDSDirty() []*ZoneData {
	kdb.dsDirtyMu.Lock()
	defer kdb.dsDirtyMu.Unlock()
	out := make([]*ZoneData, 0, len(kdb.dsDirty))
	for _, zd := range kdb.dsDirty {
		out = append(out, zd)
	}
	kdb.dsDirty = nil
	sort.Slice(out, func(i, j int) bool { return out[i].ZoneName < out[j].ZoneName })
	return out
}

func (kdb *KeyDB) serveDSEngineRequest(ctx context.Context, req DSEngineRequest) dsEngineResult {
	if req.zd == nil {
		return dsEngineResult{err: errors.New("DS engine request without a zone")}
	}
	switch req.cmd {
	case dsCmdPublishRolloverCDS:
		return kdb.publishRolloverCDS(ctx, req.zd, req.snapshot, false)
	case dsCmdReleaseRolloverCDS:
		return dsEngineResult{err: currentKeyLifecycle().ReleaseCDS(ctx, req.zd, kdb)}
	case dsCmdEnsureCDS:
		return kdb.ensureCDS(ctx, req.zd)
	}
	return dsEngineResult{err: fmt.Errorf("unknown DS engine command %d", req.cmd)}
}

// publishRolloverCDS publishes the CDS for the multi-DS rollover target, waits
// until the zone serves it, and records the target's index range as the
// rollover engine's claim on it, which its cleanup triggers compare against.
//
// snap is the rollover's own snapshot of its target keys, so that a NOTIFY push
// describes the same set as the UPDATE push running beside it; nil recomputes it.
//
// requireRange refuses a target with keys that have no rollover index. The
// rollover itself publishes such a target anyway and records no claim, as it
// always has; published on delegation sync's behalf it would be a CDS nothing
// ever removes.
func (kdb *KeyDB) publishRolloverCDS(ctx context.Context, zd *ZoneData, snap *RolloverTargetKeySnapshot, requireRange bool) dsEngineResult {
	child := dns.Fqdn(zd.ZoneName)
	var (
		cds       []dns.RR
		low, high int
		idxOK     bool
		err       error
	)
	if snap != nil {
		cds, low, high, idxOK, err = cdsSetFromSnapshot(snap, child)
	} else {
		cds, low, high, idxOK, err = ComputeTargetCDSSetForZone(kdb, child)
	}
	if err != nil {
		return dsEngineResult{err: err}
	}
	if len(cds) == 0 {
		return dsEngineResult{err: fmt.Errorf("no CDS records to publish for zone %s", child)}
	}
	if requireRange && !idxOK {
		return dsEngineResult{err: fmt.Errorf("zone %s: the rollover target has keys without a rollover index,"+
			" so the rollover engine could never clean up a CDS published for it", child)}
	}
	if err := zd.publishCDSAndWait(ctx, kdb, cds); err != nil {
		return dsEngineResult{err: err}
	}
	// The claim is recorded after the publish and before anyone is told to fetch
	// the CDS. Not before the publish: a publish that then failed would leave the
	// previous CDS served under a claim that no longer describes it, and nothing
	// would ever remove it. A CDS whose claim cannot be recorded is taken back
	// down instead, for the same reason.
	if idxOK {
		if err := currentKeyLifecycle().CDSPublished(kdb, child, low, high, true); err != nil {
			return dsEngineResult{err: zd.withdrawUnclaimedCDS(ctx, kdb, fmt.Errorf("persist CDS range: %w", err))}
		}
	} else if err := currentKeyLifecycle().CDSPublished(kdb, child, 0, 0, false); err != nil {
		return dsEngineResult{err: fmt.Errorf("clear CDS range: %w", err)}
	}
	lgDSEngine.Debug("published the rollover target's CDS", "zone", child, "keyids", cdsKeyids(cds),
		"index_low", low, "index_high", high, "index_known", idxOK)
	return dsEngineResult{cds: cds, low: low, high: high, rangeKnown: idxOK}
}

// cleanupCdsAfterConfirm releases the rollover engine's CDS-RRset
// ownership on the child zone, with compare-on-cleanup to avoid
// unpublishing CDS that another caller (general delegation-sync) has
// taken over. Called from three trigger sites:
//
//  1. confirmed observation in pending-parent-observe — primary path
//     for steady-state NOTIFY-pushed rollovers (publish, observe,
//     confirm, clean up).
//  2. start of any push attempt that won't republish CDS — handles
//     parent-side scheme transitions mid-rollover (NOTIFY→UPDATE-only
//     flips, DSYNC withdrawn, ...) so CDS doesn't sit orphaned for
//     the duration of an outage.
//  3. terminal hardfail — to be wired when the rollover state machine
//     adds a terminal-hardfail site. Today the post-overhaul model is
//     indefinite softfail; no such site exists yet.
//
// The DS engine owns the CDS RRset, so this is a request to it; the work
// is the key lifecycle's (KeyLifecycle.ReleaseCDS), on the engine's
// goroutine.
//
// All three triggers are best-effort: on any error, log WARN and
// return without escalating. CDS RRset is not on any rollover-critical
// path; an orphaned CDS will eventually be replaced by the general
// delegation-sync path or by another rollover attempt.
func cleanupCdsAfterConfirm(ctx context.Context, zd *ZoneData, kdb *KeyDB) {
	if err := releaseRolloverCDSClaim(ctx, zd, kdb); err != nil {
		lgSigner.Warn("rollover: cleanupCdsAfterConfirm", "zone", dns.Fqdn(zd.ZoneName), "err", err)
	}
}

// releaseRolloverCDSClaim is cleanupCdsAfterConfirm for a caller that must
// know whether the release happened: the spawn of an algorithm roll from
// the first DS publication does not go ahead while the old KSK's CDS may
// still be served. nil means the claim is gone -- the CDS withdrawn, or
// found to be someone else's and left to them.
func releaseRolloverCDSClaim(ctx context.Context, zd *ZoneData, kdb *KeyDB) error {
	if zd == nil || kdb == nil {
		return nil
	}
	return kdb.askDSEngine(ctx, DSEngineRequest{cmd: dsCmdReleaseRolloverCDS, zd: zd}).err
}

// withdrawUnclaimedCDS takes down a CDS just published whose claim could not be
// recorded, and returns cause, with the withdrawal's own failure if it had one.
func (zd *ZoneData) withdrawUnclaimedCDS(ctx context.Context, kdb *KeyDB, cause error) error {
	if uerr := zd.unpublishCDSAndWait(ctx, kdb); uerr != nil {
		return fmt.Errorf("%w; the CDS it was for is still published: %v", cause, uerr)
	}
	return fmt.Errorf("%w; the CDS it was for has been withdrawn", cause)
}

// ensureCDS makes the zone serve the CDS its DS model says the parent should
// hold now, for delegation sync's NOTIFY(CDS).
//
// An error means there is no CDS to point the parent at, and the NOTIFY must not
// go out: a parent that scans and finds nothing concludes there is nothing to do,
// both ends report success, and the plan never tries UPDATE or API.
func (kdb *KeyDB) ensureCDS(ctx context.Context, zd *ZoneData) dsEngineResult {
	model := dsModelForZone(zd)
	var cds []dns.RR
	switch {
	case zd.Option(OptMultiProvider):
		// A multi-provider zone's DS set is its owner's (§4). On the signer
		// of an owned zone the CDS is the owner's DS set (arrow 1): the
		// owner knows which of its own and the other providers' KSKs
		// warrant a DS. Elsewhere it is not this zone's decision: the agent
		// serves nothing the parent reads, and the DNSKEY RRset carries
		// keys in the owner's states, whose DS the owner decides; what is
		// served as CDS is all a NOTIFY(CDS) may point the parent at.
		if ownedZoneSignedHere(zd) {
			intent, err := DSIntentForZone(kdb, zd.ZoneName, dns.SHA256)
			if err != nil {
				return dsEngineResult{err: err}
			}
			if intent.Known {
				cds = cdsFromDS(zd.ZoneName, intent.Set)
				break
			}
		}
		served, err := servedCDSRRs(zd)
		if err != nil {
			return dsEngineResult{err: err}
		}
		if len(served) > 0 {
			return dsEngineResult{cds: served}
		}
		return dsEngineResult{err: fmt.Errorf("zone %s: the zone serves no CDS, and its DS set is"+
			" its key lifecycle owner's to coordinate", zd.ZoneName)}
	case model == DSModelMultiDS:
		// The rollover engine keeps this model's DS. While a phase is busy it is
		// pushing it right now, and its own NOTIFY carries its own CDS.
		if zd.rolloverOwnsDS() {
			return dsEngineResult{deferred: "the KSK rollover engine is pushing this zone's DS"}
		}
		return kdb.publishRolloverCDS(ctx, zd, nil, true)
	case model == DSModelDoubleSignature:
		return dsEngineResult{err: fmt.Errorf("zone %s: %w: %s", zd.ZoneName, errDSModelNotImplemented, model)}
	default:
		intent, err := DSIntentForZone(kdb, zd.ZoneName, dns.SHA256)
		if err != nil {
			return dsEngineResult{err: err}
		}
		if !intent.Known {
			// tdns does not manage this zone's keys, so the CDS is not ours to
			// write. Whoever signs the zone may publish one, though, and then a
			// NOTIFY(CDS) points the parent at something real.
			served, err := servedCDSRRs(zd)
			if err != nil {
				return dsEngineResult{err: err}
			}
			if len(served) > 0 {
				return dsEngineResult{cds: served}
			}
			return dsEngineResult{err: fmt.Errorf("zone %s: tdns does not manage this zone's keys"+
				" and the zone serves no CDS, so there is no CDS to point the parent at", zd.ZoneName)}
		}
		cds = cdsFromDS(zd.ZoneName, intent.Set)
	}
	if len(cds) == 0 {
		return dsEngineResult{err: fmt.Errorf("zone %s: no key warrants a DS; withdrawing the DS through CDS"+
			" needs an RFC 8078 delete CDS, which is not published", zd.ZoneName)}
	}
	// Already served: publishing again would delete and re-add identical
	// records, and the updater counts that as a change -- another serial,
	// another journal row. After a follow-keys change the parent is still
	// behind, so every explicit sync that follows one would do exactly that.
	// The CDNSKEY that goes with it counts too (#753).
	if served, err := currentCdsTuples(zd); err == nil && cdsTupleSetsEqual(cdsTuplesOf(cds), served) {
		if inStep, err := zd.cdnskeyInStep(kdb, cds); err == nil && inStep {
			lgDSEngine.Debug("the CDS for delegation sync is already served", "zone", zd.ZoneName,
				"keyids", cdsKeyids(cds))
			return dsEngineResult{cds: cds}
		}
	}
	if err := zd.publishCDSAndWait(ctx, kdb, cds); err != nil {
		return dsEngineResult{err: err}
	}
	lgDSEngine.Info("CDS published for delegation sync", "zone", zd.ZoneName, "model", model.String(),
		"keyids", cdsKeyids(cds))
	return dsEngineResult{cds: cds}
}

// followKeysWithCDS makes the CDS a zone serves match what its keys call for,
// and asks delegation sync to tell the parent when that is due
// (docs/2026-09-24-cds-publication-and-rfc-conformance.md §1.2).
//
// The CDS follows the keys, not the history of the zone. A zone signed here
// under the none model, whose keys tdns manages, serves the CDS of its DS
// intent from its first signing on, whether or not it has parentsync
// (cdsAlwaysPublishedLocked): the signer is not always what talks to the
// parent, and a parentsync-proxy agent downstream acts only on the CDS it
// transfers. Any other zone under none is followed once it serves a CDS,
// published by hand or by delegation sync, so a stale one cannot outlive a KSK
// change. An owned multi-provider zone signed here serves its owner's DS set
// (arrow 1). A zone whose keys tdns does not manage is left alone: its CDS is
// not ours. Under multi-DS the rollover engine's cleanup triggers look after
// its CDS; the other models are not followed here.
//
// Runs on the DS engine's goroutine, which is the only one that touches
// kdb.dsSyncPending.
func (kdb *KeyDB) followKeysWithCDS(ctx context.Context, zd *ZoneData) {
	owned := ownedZoneSignedHere(zd)
	if !owned && (zd.Option(OptMultiProvider) || dsModelForZone(zd) != DSModelNone) {
		return
	}
	current, err := currentCdsTuples(zd)
	if errors.Is(err, ErrZoneNotReady) {
		// A zone's first signing marks it before the zone is Ready. Not an
		// error: the next hint, or the backstop a tick later, runs it again.
		lgDSEngine.Debug("the zone is not ready yet; the CDS is looked at on the next run", "zone", zd.ZoneName)
		return
	}
	if err != nil {
		lgDSEngine.Warn("could not read the published CDS", "zone", zd.ZoneName, "err", err)
		return
	}
	zd.mu.Lock()
	always, settingIgnored := cdsAlwaysPublishedLocked(zd)
	zd.mu.Unlock()
	always = owned || (always && servesApexType(zd, dns.TypeDNSKEY))
	if len(current) == 0 && !always {
		return
	}
	intent, err := DSIntentForZone(kdb, zd.ZoneName, dns.SHA256)
	if err != nil {
		lgDSEngine.Warn("could not determine the DS intent; leaving the CDS as it is",
			"zone", zd.ZoneName, "err", err)
		return
	}
	if !intent.Known {
		return
	}
	if settingIgnored {
		kdb.noteCdsSettingIgnored(zd)
	}
	if len(intent.Set) == 0 {
		// An empty intent is never passed on to the parent: for a zone whose
		// keys tdns manages, the explicit sync reads it as "remove the DS", and
		// going insecure stays an operator's action (§8 Q2).
		delete(kdb.dsSyncPending, zd.ZoneName)
		if len(current) == 0 && !servesApexType(zd, dns.TypeCDNSKEY) {
			return
		}
		if err := zd.unpublishCDSAndWait(ctx, kdb); err != nil {
			lgDSEngine.Warn("could not withdraw the CDS of a zone whose keys warrant no DS",
				"zone", zd.ZoneName, "err", err)
			return
		}
		lgDSEngine.Info("CDS withdrawn: no key warrants a DS any more", "zone", zd.ZoneName)
		return
	}
	want := cdsFromDS(zd.ZoneName, intent.Set)
	// The parent is told only when the CDS changed: a CDNSKEY brought in step
	// with an unchanged CDS asks the parent for nothing new.
	changed := !cdsTupleSetsEqual(cdsTuplesOf(want), current)
	cdnskeyInStep, err := zd.cdnskeyInStep(kdb, want)
	if err != nil {
		lgDSEngine.Warn("could not read the published CDNSKEY", "zone", zd.ZoneName, "err", err)
		return
	}
	if changed || !cdnskeyInStep {
		if err := zd.publishCDSAndWait(ctx, kdb, want); err != nil {
			lgDSEngine.Warn("could not bring the CDS in step with the keys", "zone", zd.ZoneName, "err", err)
			return
		}
		if changed {
			lgDSEngine.Info("CDS brought in step with the keys", "zone", zd.ZoneName,
				"was", tupleKeyids(current), "now", cdsKeyids(want))
		} else {
			lgDSEngine.Info("CDNSKEY brought in step with the CDS", "zone", zd.ZoneName, "keyids", cdsKeyids(want))
		}
	}
	kdb.tellParentIfDue(zd, changed)
}

// cdsAlwaysPublishedLocked reports whether the DS engine publishes zd's CDS on
// its own, before anything asked for one (§1.2 (a)): a zone signed here under
// the none model. Whether tdns manages its keys, and whether it serves its
// DNSKEY RRset yet, the caller checks.
//
// `cds: false` in the zone's policy turns that off, with two limits (§8 Q10).
// It only stops a first publish: a CDS the zone serves is followed regardless,
// or a manual KSK roll under it would leave a parent on a key that no longer
// signs. And it has no effect on a zone in child delegation-sync mode, whose
// parent hears of a KSK going to standby or being rolled only through the CDS
// changing; settingIgnored reports that case. The caller holds zd.mu.
func cdsAlwaysPublishedLocked(zd *ZoneData) (always, settingIgnored bool) {
	// A multi-provider zone's CDS is its owner's DS set (ownedZoneCDS), not
	// this rule's.
	if !zd.signsHere() || zd.Option(OptMultiProvider) || dsModelForZone(zd) != DSModelNone {
		return false, false
	}
	if zd.DnssecPolicy != nil && zd.DnssecPolicy.SuppressCDS {
		if childDelegationSyncPredicate(Globals.App.Type, zd.OptionsSnapshot()) {
			return true, true
		}
		return false, false
	}
	return true, false
}

// noteCdsSettingIgnored logs, once per zone, that its policy's `cds: false`
// does not apply because the zone syncs its own delegation.
func (kdb *KeyDB) noteCdsSettingIgnored(zd *ZoneData) {
	if kdb.dsSettingNoted[zd.ZoneName] {
		return
	}
	if kdb.dsSettingNoted == nil {
		kdb.dsSettingNoted = make(map[string]bool)
	}
	kdb.dsSettingNoted[zd.ZoneName] = true
	lgDSEngine.Info("the policy's cds: false is ignored for a zone with parentsync: its parent learns"+
		" of KSK changes through the CDS, so the CDS is published", "zone", zd.ZoneName)
}

// tellParentIfDue queues an EXPLICIT-SYNC-DELEGATION for a zone in child
// delegation-sync mode whose parent may be out of step (§1.2 (c)): after the
// CDS changed, on the engine's first run for this ZoneData, and while an
// earlier send is still pending. The sync compares the parent's DS with the
// keys first, so a parent already in step costs a lookup, not a request.
//
// The send never blocks. A DelegationSyncher waiting in askDSEngine on this
// engine would otherwise deadlock against it. A send that finds the queue full
// puts the zone on dsSyncPending, and the engine's next run for the zone, which
// the key state worker's backstop makes at least once a tick, tries again
// whether or not the CDS changed.
func (kdb *KeyDB) tellParentIfDue(zd *ZoneData, changed bool) {
	if !zd.childDelegationSyncEnabled() {
		delete(kdb.dsSyncPending, zd.ZoneName)
		return
	}
	_, pending := kdb.dsSyncPending[zd.ZoneName]
	firstRun := !zd.dsFirstRunDone.Load()
	if !changed && !pending && !firstRun {
		return
	}
	zd.dsFirstRunDone.Store(true)
	if queueExplicitSync(zd) {
		delete(kdb.dsSyncPending, zd.ZoneName)
		return
	}
	if kdb.dsSyncPending == nil {
		kdb.dsSyncPending = make(map[string]*ZoneData)
	}
	kdb.dsSyncPending[zd.ZoneName] = zd
}

// queueExplicitSync hands zd's delegation syncher an EXPLICIT-SYNC-DELEGATION
// without waiting. It reports false only when the queue is full: a zone with no
// syncher has nothing to retry.
func queueExplicitSync(zd *ZoneData) bool {
	q := zd.DelegationSyncQ
	if q == nil {
		lgDSEngine.Debug("no delegation syncher for this zone; the parent is not told", "zone", zd.ZoneName)
		return true
	}
	select {
	case q <- DelegationSyncRequest{Command: "EXPLICIT-SYNC-DELEGATION", ZoneName: zd.ZoneName, ZoneData: zd}:
		lgDSEngine.Info("asked delegation sync to compare the parent's DS with the keys", "zone", zd.ZoneName)
		return true
	default:
		lgDSEngine.Warn("the delegation sync queue is full; the parent is told on the zone's next run",
			"zone", zd.ZoneName)
		return false
	}
}

// markZonesForDSEngine is the DS engine's backstop (§1.2 (b)): at the end of
// every key state worker tick it marks every zone the engine follows, so a
// change to a key row that no hint reported -- the DS reconciliation after a
// policy bind, an owner's UpdateKeyRow, a purge, an edit made to the database
// outside tdns -- reaches the CDS within a tick. It also retries a pending
// send (tellParentIfDue). The marks coalesce, and the engine publishes only
// when the CDS differs from the intent, so a tick costs a comparison per zone.
func markZonesForDSEngine(ctx context.Context, kdb *KeyDB) {
	if kdb == nil {
		return
	}
	for _, zd := range Zones.Items() {
		if ctx.Err() != nil {
			return
		}
		if zd.dsEngineFollows() {
			kdb.dsEngineKeysChanged(zd)
		}
	}
}

// dsEngineFollows reports whether followKeysWithCDS has anything to do for zd.
func (zd *ZoneData) dsEngineFollows() bool {
	zd.mu.Lock()
	model := dsModelForZone(zd)
	always, _ := cdsAlwaysPublishedLocked(zd)
	zd.mu.Unlock()
	switch {
	case zd.Option(OptMultiProvider):
		return ownedZoneSignedHere(zd)
	case model != DSModelNone:
		return false
	case always:
		return true
	}
	return servesApexType(zd, dns.TypeCDS)
}

// servesApexType reports whether zd serves an RRset of this type at its apex.
// Unknown reads as no.
func servesApexType(zd *ZoneData, rrtype uint16) bool {
	apex, err := zd.GetOwner(zd.ZoneName)
	return err == nil && apex != nil && apex.RRtypes != nil && len(apex.RRtypes.GetOnlyRRSet(rrtype).RRs) > 0
}

// publishCDSAndWait replaces the zone's CDS RRset with cds, and its CDNSKEY
// RRset with the one that goes with it (#753), and returns once the zone serves
// exactly those.
//
// Delete then add, in one update, so the apex never holds a mixture of old and
// new, or a CDS and a CDNSKEY that disagree. And the postcondition is checked
// rather than inferred from the reply: the zone updater answers "not applied"
// both for an identical republish, where the CDS is there, and for an update it
// declined, where it is not -- the lesson of PublishCsyncRRAndWait.
//
// The CDNSKEY is left out under `cdnskey: false`, and when the CDS names a key
// tdns holds no copy of; the latter is logged, since a parent that applies
// RFC 9975 strictly refuses such a CDS.
func (zd *ZoneData) publishCDSAndWait(ctx context.Context, kdb *KeyDB, cds []dns.RR) error {
	cdnskey, unmatched, err := zd.cdnskeyFor(kdb, cds)
	if err != nil {
		return fmt.Errorf("publishing the CDS for %s: %w", zd.ZoneName, err)
	}
	if len(unmatched) > 0 {
		lgDSEngine.Warn("publishing the CDS without a CDNSKEY: tdns holds no DNSKEY for the CDS records"+
			" of these keyids, and a parent that applies RFC 9975 strictly will refuse the CDS",
			"zone", zd.ZoneName, "keyids", unmatched)
	}
	actions := make([]dns.RR, 0, 2+len(cds)+len(cdnskey))
	actions = append(actions, cdsDeleteRR(zd.ZoneName), cdnskeyDeleteRR(zd.ZoneName))
	actions = append(actions, cds...)
	actions = append(actions, cdnskey...)
	if err := kdb.applyInternalUpdateAndWait(ctx, zd, actions); err != nil {
		return fmt.Errorf("publishing the CDS for %s: %w", zd.ZoneName, err)
	}
	got, err := currentCdsTuples(zd)
	if err != nil {
		return fmt.Errorf("publishing the CDS for %s: reading it back: %w", zd.ZoneName, err)
	}
	if !cdsTupleSetsEqual(cdsTuplesOf(cds), got) {
		return fmt.Errorf("publishing the CDS for %s: the update was accepted but the zone serves"+
			" CDS for keyids %v, not the requested %v", zd.ZoneName, tupleKeyids(got), cdsKeyids(cds))
	}
	served, err := servedCdnskeyRRs(zd)
	if err != nil {
		return fmt.Errorf("publishing the CDS for %s: reading the CDNSKEY back: %w", zd.ZoneName, err)
	}
	if !sameKeyIdentities(keyIdentities(cdnskey), keyIdentities(served)) {
		return fmt.Errorf("publishing the CDS for %s: the update was accepted but the zone serves"+
			" %d CDNSKEY records, not the %d that go with the CDS", zd.ZoneName, len(served), len(cdnskey))
	}
	return nil
}

// unpublishCDSAndWait removes the zone's CDS and CDNSKEY RRsets and returns
// once the zone serves neither.
func (zd *ZoneData) unpublishCDSAndWait(ctx context.Context, kdb *KeyDB) error {
	if err := kdb.applyInternalUpdateAndWait(ctx, zd, []dns.RR{cdsDeleteRR(zd.ZoneName), cdnskeyDeleteRR(zd.ZoneName)}); err != nil {
		return fmt.Errorf("withdrawing the CDS for %s: %w", zd.ZoneName, err)
	}
	got, err := currentCdsTuples(zd)
	if err != nil {
		return fmt.Errorf("withdrawing the CDS for %s: reading it back: %w", zd.ZoneName, err)
	}
	if len(got) != 0 {
		return fmt.Errorf("withdrawing the CDS for %s: the update was accepted but the zone still serves"+
			" CDS for keyids %v", zd.ZoneName, tupleKeyids(got))
	}
	if served, err := servedCdnskeyRRs(zd); err != nil || len(served) != 0 {
		return fmt.Errorf("withdrawing the CDS for %s: the zone still serves %d CDNSKEY records (%v)",
			zd.ZoneName, len(served), err)
	}
	return nil
}

// applyInternalUpdateAndWait queues an internal ZONE-UPDATE and waits for the
// zone updater to apply it.
func (kdb *KeyDB) applyInternalUpdateAndWait(ctx context.Context, zd *ZoneData, actions []dns.RR) error {
	if kdb.UpdateQ == nil {
		return errors.New("no zone updater queue")
	}
	resp := make(chan ZoneUpdateResult, 1)
	select {
	case kdb.UpdateQ <- UpdateRequest{
		Cmd:            "ZONE-UPDATE",
		ZoneName:       zd.ZoneName,
		Actions:        actions,
		InternalUpdate: true,
		Resp:           resp,
	}:
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(dsEngineEnqueueTimeout):
		return fmt.Errorf("the zone updater's queue took nothing for %s", dsEngineEnqueueTimeout)
	}
	select {
	case res := <-resp:
		return res.Err
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(updateWaitBound(zd.ZoneName)):
		return fmt.Errorf("timed out after %s waiting for the update to be applied", updateWaitBound(zd.ZoneName))
	}
}

// cdsDeleteRR is the class-ANY record that removes the whole CDS RRset at
// zone's apex (RFC 2136 section 2.5.2).
func cdsDeleteRR(zone string) dns.RR {
	anti := &dns.CDS{}
	anti.Hdr = dns.RR_Header{
		Name:   dns.Fqdn(zone),
		Rrtype: dns.TypeCDS,
		Class:  dns.ClassANY,
		Ttl:    0,
	}
	return anti
}

// cdsFromDS is the CDS RRset asking the parent for dsSet.
// ownedZoneSignedHere: a multi-provider zone whose key lifecycle is owned
// and which this instance signs, so its served zone carries the CDS the
// owner's DS set says (key lifecycle ownership design §4.1, arrow 1). The
// agent of the same zone signs nothing and serves nothing the parent reads.
func ownedZoneSignedHere(zd *ZoneData) bool {
	return zd != nil && ownedZoneSignedHereIn(zd, zd.OptionsSnapshot())
}

// ownedZoneSignedHereIn is ownedZoneSignedHere asked of the options opts, the
// ones the caller took, for a caller that asks other questions of the same set
// and must get one answer from it: every zd.Option is a look at the zone's
// options of its own, and a config update between two looks answers from the
// old set and the new at once. The signing options and the ownership test
// (zoneOwnedIn) are read from opts; what the registered owner decides in Owns
// is not an option of the zone and is asked as it is.
func ownedZoneSignedHereIn(zd *ZoneData, opts map[ZoneOption]bool) bool {
	return zd != nil && (opts[OptOnlineSigning] || opts[OptInlineSigning]) && zoneOwnedIn(zd, opts)
}

// ownedZoneCDS is the CDS such a zone serves: the owner's DS set as CDS,
// nothing while the set is unknown.
func ownedZoneCDS(zd *ZoneData) []dns.RR {
	if zd == nil {
		return nil
	}
	return ownedZoneCDSIn(zd, zd.OptionsSnapshot())
}

// ownedZoneCDSIn is ownedZoneCDS under the options opts (ownedZoneSignedHereIn).
func ownedZoneCDSIn(zd *ZoneData, opts map[ZoneOption]bool) []dns.RR {
	if !ownedZoneSignedHereIn(zd, opts) || zd.KeyDB == nil {
		return nil
	}
	// The owner's answer, asked directly: ownership was just decided from opts,
	// and DSIntentForZone would decide it again from the zone's options as they
	// are by now.
	intent, err := ownedDSIntent(zd, dns.SHA256)
	if err != nil {
		lgDSEngine.Warn("could not determine the DS intent; serving no CDS from it", "zone", zd.ZoneName, "err", err)
		return nil
	}
	if !intent.Known {
		return nil
	}
	return cdsFromDS(zd.ZoneName, intent.Set)
}

func cdsFromDS(zone string, dsSet []dns.RR) []dns.RR {
	out := make([]dns.RR, 0, len(dsSet))
	for _, rr := range dsSet {
		ds, ok := rr.(*dns.DS)
		if !ok {
			continue
		}
		c := &dns.CDS{DS: *ds}
		c.Hdr = dns.RR_Header{
			Name:   dns.Fqdn(zone),
			Rrtype: dns.TypeCDS,
			Class:  dns.ClassINET,
			Ttl:    120,
		}
		out = append(out, c)
	}
	return out
}

// servedCDSRRs returns the CDS RRset the zone serves at its apex, if any.
func servedCDSRRs(zd *ZoneData) ([]dns.RR, error) {
	apex, err := zd.GetOwner(zd.ZoneName)
	if err != nil {
		return nil, fmt.Errorf("zone %s: reading the served CDS: %w", zd.ZoneName, err)
	}
	if apex == nil || apex.RRtypes == nil {
		return nil, nil
	}
	return apex.RRtypes.GetOnlyRRSet(dns.TypeCDS).RRs, nil
}

// cdsTuplesOf is the comparison set of a CDS RRset (see cdsTuple).
func cdsTuplesOf(rrs []dns.RR) map[cdsTuple]struct{} {
	out := make(map[cdsTuple]struct{}, len(rrs))
	for _, rr := range rrs {
		c, ok := rr.(*dns.CDS)
		if !ok {
			continue
		}
		out[newCdsTuple(c.DS.KeyTag, c.DS.Algorithm, c.DS.DigestType, c.DS.Digest)] = struct{}{}
	}
	return out
}

// tupleKeyids lists the key tags in a CDS comparison set, sorted, for logs and
// errors.
func tupleKeyids(set map[cdsTuple]struct{}) []uint16 {
	out := make([]uint16, 0, len(set))
	for t := range set {
		out = append(out, t.KeyTag)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// sepKeyIdentities is the set of SEP DNSKEYs in rrs, keyed on what makes a key
// that key: flags, protocol, algorithm and public key. TTL and owner case do not.
func sepKeyIdentities(rrs []dns.RR) map[string]struct{} {
	out := make(map[string]struct{})
	for _, rr := range rrs {
		dk, ok := rr.(*dns.DNSKEY)
		if !ok || dk.Flags&dns.SEP == 0 {
			continue
		}
		out[fmt.Sprintf("%d %d %d %s", dk.Flags, dk.Protocol, dk.Algorithm, dk.PublicKey)] = struct{}{}
	}
	return out
}

func sameKeyIdentities(a, b map[string]struct{}) bool {
	if len(a) != len(b) {
		return false
	}
	for k := range a {
		if _, ok := b[k]; !ok {
			return false
		}
	}
	return true
}
