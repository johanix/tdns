package tdns

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"sort"
	"time"
	"weak"

	core "github.com/johanix/tdns/v2/core"
	"github.com/johanix/tdns/v2/xfr"
	"github.com/miekg/dns"
)

func (zd *ZoneData) ensureWorkingSet() {
	if zd.workingSet != nil {
		return
	}
	zd.wsFromReplacement = false
	zd.wsRecordShift = 0
	snap := zd.snapshot.Load()
	zd.wsBase, zd.wsChanged = weak.Pointer[zoneSnapshot]{}, nil
	if snap == nil {
		zd.workingSet = snapshotMapFromData(zd.Data)
		return
	}
	// maps.Clone copies the map's storage as it stands, far faster than inserting
	// every name again.
	zd.workingSet = maps.Clone(snap.Data)
	if zd.workingSet == nil {
		zd.workingSet = map[string]*OwnerData{}
	}
	zd.wsBase, zd.wsChanged = weak.Make(snap), map[string]bool{}
	if zd.wsSignalSynth == nil {
		zd.wsSignalSynth = cloneSignalSynth(snap.signalSynth)
	}
}

// flushStagedReplacementLocked publishes a replacement that is still staged,
// before a zone-updater change that will be journalled is applied. The caller
// holds zd.mu.
//
// A replacement stays staged when its publish was refused
// (refuseUnsignableWorkingSetLocked, refuseUnrepairableChainLocked); a refresh
// that meets an open transaction is refused instead (ErrRefreshHeld), but a
// transaction can open after a refusal. An update applied on top of it would be journalled
// together with it, because the journal records the difference from the
// published snapshot (#748). So the replacement is published first,
// unjournalled, as the publisher's retry publishes it: at a new serial. If it
// is still staged after that -- it still cannot be signed, or a transaction
// holds the zone and no publish may pass -- the update is refused. Applied on
// top, it would publish with the replacement or not at all.
func (zd *ZoneData) flushStagedReplacementLocked() error {
	if zd.workingSet == nil || !zd.wsFromReplacement {
		return nil
	}
	if !zd.txHeldLocked() {
		zd.publishLocked(zd.generation.Load())
	}
	if zd.workingSet != nil && zd.wsFromReplacement {
		return fmt.Errorf("zone %s: a refreshed copy of the zone is staged and not published yet"+
			" (it cannot be signed, or a transaction holds the zone); this change is refused until"+
			" it has been published, so that the refreshed content is not recorded as a local"+
			" change", zd.ZoneName)
	}
	return nil
}

// cloneOwner returns a fresh, mutable copy of one owner in the working set.
//
// The working set is keyed canonically, like the snapshot it is built from, so
// an update naming an owner in a different case than the zone file used reaches
// the owner that is already there instead of creating a second one beside it.
// The owner's own Name keeps a spelling that was actually published: an
// existing owner keeps its own, and a name appearing here for the first time
// keeps the caller's.
func (zd *ZoneData) cloneOwner(name string) *OwnerData {
	key := core.CanonicalizeName(name)
	src := zd.workingSet[key]
	stored := name
	if src != nil {
		stored = src.Name
	}
	nod := &OwnerData{Name: stored, RRtypes: NewRRTypeStore()}
	if src != nil {
		for _, t := range src.RRtypes.Keys() {
			rs, _ := src.RRtypes.Get(t)
			nod.RRtypes.Set(t, rs) // mutator-ok: cloneOwner: into the fresh store it has just made
		}
		// The NSEC property travels with the owner. Rebuilding an owner from
		// its RRtypes alone would drop the chain entry silently, and the name
		// would fall out of the chain on the next publish without anything
		// having asked for that.
		//
		// Deep-copied, because the published snapshot shares these records.
		// This copy used to be what kept the TTL clamp from rewriting a served
		// NSEC in place; signing no longer writes into records it is handed
		// (SignRRset's storage contract, #797), and the copy is kept -- it is
		// one small RRset per owner, and the RRtypes entries above are still
		// shared with the snapshot, so a writer here must not assume otherwise.
		nod.NSEC = cloneRRset(src.NSEC)
	}
	zd.workingSet[key] = nod
	zd.noteChangedLocked(key)
	return nod
}

// noteChangedLocked records that the working set's entry for key, a canonical
// name, is no longer its base snapshot's. Whatever writes a single entry calls
// it: a name left out is left out of the IXFR delta and the journal.
func (zd *ZoneData) noteChangedLocked(key string) {
	if zd.wsChanged != nil {
		zd.wsChanged[key] = true
	}
}

// changedNamesLocked is the names at which the working set can differ from old,
// or nil when that is not known and the two have to be compared whole: after a
// replacement, or when old is not the snapshot the working set was copied from.
func (zd *ZoneData) changedNamesLocked(old *zoneSnapshot) map[string]bool {
	if old == nil || zd.wsBase.Value() != old {
		return nil
	}
	return zd.wsChanged
}

func (zd *ZoneData) stageRRset(name string, rs core.RRset) {
	zd.ensureWorkingSet()
	zd.cloneOwner(name).RRtypes.Set(rs.RRtype, cloneRRset(rs)) // mutator-ok: the working set's own copy of the owner (cloneOwner)
}

func (zd *ZoneData) stageDelete(name string, rrtype uint16) {
	zd.ensureWorkingSet()
	zd.cloneOwner(name).RRtypes.Delete(rrtype) // mutator-ok: the working set's own copy of the owner (cloneOwner)
}

func (zd *ZoneData) stageOwnerReplace(name string, od *OwnerData) {
	zd.ensureWorkingSet()
	key := core.CanonicalizeName(name)
	zd.workingSet[key] = od
	zd.noteChangedLocked(key)
}

func (zd *ZoneData) pendingChanges() *PendingChanges {
	zd.mu.Lock()
	defer zd.mu.Unlock()
	return zd.pendingChangesLocked()
}

func (zd *ZoneData) pendingChangesLocked() *PendingChanges {
	held := zd.txHeldLocked()
	if zd.workingSet == nil && !zd.publishQueued && !held {
		return nil
	}
	snap := zd.snapshot.Load()
	publishedSerial := zd.CurrentSerial
	if snap != nil {
		publishedSerial = snap.Serial
	}
	pc := &PendingChanges{
		PublishedSerial: publishedSerial,
		PublishQueued:   zd.publishQueued,
		Cadence:         publishCadenceForZone(zd),
		Waiters:         len(zd.waiters),
		FollowUps:       len(zd.afterPublish),
		Held:            held,
		HoldSince:       zd.tx.holdStart,
		HoldStopped:     zd.tx.stopped,
	}
	if pc.PublishQueued {
		pc.NextPublishAt = zd.lastPublish.Add(pc.Cadence)
	}
	if held {
		pc.HoldCap = txHoldAgeCap
		for id, tx := range zd.tx.open {
			pc.Transactions = append(pc.Transactions, pendingTx{ID: id, Started: tx.start, Limit: tx.limit, Overdue: tx.overdue})
		}
		sort.Slice(pc.Transactions, func(i, j int) bool { return pc.Transactions[i].Started.Before(pc.Transactions[j].Started) })
	}
	if zd.workingSet == nil {
		return pc
	}
	published := map[string]*OwnerData{}
	if snap != nil {
		published = snap.Data
	}
	seen := map[string]bool{}
	for name, wsOd := range zd.workingSet {
		seen[name] = true
		pubOd := published[name]
		if pubOd == nil {
			pc.Added = append(pc.Added, name)
			continue
		}
		changed := ownerTypesChanged(pubOd, wsOd)
		if len(changed) > 0 {
			pc.Replaced = append(pc.Replaced, pendingOwnerChange{Owner: name, RRtypes: changed})
		}
	}
	for name, pubOd := range published {
		if seen[name] {
			continue
		}
		if pubOd == nil {
			continue
		}
		pc.Deleted = append(pc.Deleted, pendingOwnerChange{Owner: name, RRtypes: pubOd.RRtypes.Keys()})
	}
	if len(pc.Added) == 0 && len(pc.Replaced) == 0 && len(pc.Deleted) == 0 && !pc.PublishQueued && !held {
		return nil
	}
	return pc
}

func ownerTypesChanged(a, b *OwnerData) []uint16 {
	if a == nil || b == nil {
		return nil
	}
	aTypes := map[uint16]bool{}
	for _, t := range a.RRtypes.Keys() {
		aTypes[t] = true
	}
	var changed []uint16
	for _, t := range b.RRtypes.Keys() {
		brs, ok := b.RRtypes.Get(t)
		if !ok {
			continue
		}
		ars, aok := a.RRtypes.Get(t)
		if !aok || !rrsetEqual(ars, brs) {
			changed = append(changed, t)
		}
		delete(aTypes, t)
	}
	for t := range aTypes {
		changed = append(changed, t)
	}
	return changed
}

func (zd *ZoneData) stagedOwner(name string) *OwnerData {
	zd.ensureWorkingSet()
	return zd.workingSet[core.CanonicalizeName(name)]
}

func (zd *ZoneData) getOrCreateWorkingOwner(name string) *OwnerData {
	zd.ensureWorkingSet()
	if od := zd.workingSet[core.CanonicalizeName(name)]; od != nil {
		return od
	}
	return zd.cloneOwner(name)
}

func (zd *ZoneData) workingOwnerNamesLocked() []string {
	if zd.workingSet == nil {
		return nil
	}
	names := make([]string, 0, len(zd.workingSet))
	for name := range zd.workingSet {
		names = append(names, name)
	}
	// Canonical order (RFC 4034 §6.1), NOT lexicographic. The NSEC chain is
	// built by walking this slice and linking each name to the next, so the
	// order IS the chain: a lexicographic sort produces a chain that is a
	// permutation of the right names in the wrong sequence, which no validator
	// will accept and which no query against the signer will reveal, because
	// denial is answered by compact denial rather than from the chain.
	//
	// The two differ whenever a name is a SUFFIX of another rather than a
	// prefix, which for a zone is every name in it against the apex: a
	// lexicographic sort of `clean.example.` with `alpha` and `ns` beneath it
	// puts the apex in the middle.
	//
	// Sorted on precomputed keys rather than by comparing names pairwise.
	// core.CanonicalNameLess allocates six times per comparison and this sort runs
	// on every publish of every signed zone, so the cost is O(n log n)
	// allocations where O(n) will do. core.CanonicalSortKey's byte order IS
	// canonical order, so the result is identical.
	//
	// Shared with the digest, which needs the same order over the same names.
	core.SortCanonical(names)
	return names
}

// publishOutcome is what publishOrQueueLocked reports to the writer that
// asked it.
type publishOutcome uint8

const (
	// publishedHere: the publish ran in the caller and installed a snapshot;
	// the writer's change is served. (Also reported when nothing was staged:
	// nothing to publish, nothing refused.)
	publishedHere publishOutcome = iota
	// publishRefused: the publish ran in the caller and installed nothing.
	// The change is still staged when the refusal keeps the working set (a
	// zone that cannot sign it, an NSEC chain that cannot be repaired, a held
	// zone's unsigned first content) and gone when it does not (the journal, a
	// zone no longer live): zd.workingSet tells which. The zone's error says
	// why; publishRefusalErrorLocked spells it.
	publishRefused
	// publishQueued: the change stays staged, marked queued, and runPublisher
	// publishes it at lastPublish + cadence with everything staged by then.
	publishQueued
	// publishHeld: stopped by an open transaction (step 1's hold); the commit
	// that closes the hold carries the change.
	publishHeld
)

// publishOrQueueLocked is the gate's entry for a writer that has staged a
// change (docs/2026-09-17-publish-gate-and-transactions.md, Amendment 5). It
// reports what became of the publish:
//
//   - a held zone: the publish is stopped inside, and the commit that closes
//     the hold carries the change (publishHeld);
//   - now, a zone that is not Ready, or an idle zone (no publish within the
//     cadence): the publish runs here, under the zd.mu the caller holds,
//     exactly as every publish did before the gate -- and the result says
//     whether it installed a snapshot (publishedHere) or was refused
//     (publishRefused): a refusal is decided by the snapshot, not by the
//     publish having run;
//   - otherwise the change stays staged, marked queued, and runPublisher
//     publishes it at lastPublish + cadence with everything staged by then
//     (publishQueued).
//
// A caller whose publish did not run here hands its Resp to zd.waiters, and
// what it would do after a publish to zd.afterPublish; so does one whose
// publish was refused with the change kept staged, since the next publish
// carries it. Caller holds zd.mu.
func (zd *ZoneData) publishOrQueueLocked(gen uint64, now bool) publishOutcome {
	if zd.txHeldLocked() {
		zd.publishLocked(gen)
		return publishHeld
	}
	if now || !zd.Ready || zd.lastPublish.IsZero() || time.Since(zd.lastPublish) >= publishCadenceForZone(zd) {
		if zd.workingSet == nil {
			zd.publishLocked(gen)
			return publishedHere
		}
		before := zd.snapshot.Load()
		zd.publishLocked(gen)
		if zd.snapshot.Load() == before {
			return publishRefused
		}
		return publishedHere
	}
	zd.requestPublishLocked()
	return publishQueued
}

func (zd *ZoneData) requestPublish(urgent bool) {
	if urgent {
		_, _ = zd.publishSync()
		return
	}
	zd.startPublisher()
	zd.mu.Lock()
	zd.publishQueued = true
	zd.mu.Unlock()
	zd.wakePublisher()
}

// publishSync runs publish immediately under zd.mu (serial bump + snapshot swap).
func (zd *ZoneData) resignWorkingSetSOAIfSigned(sm *signingMaterial) {
	// sm carries the publish's role and policy gates already: it is nil for a
	// zone that does not sign, for one that must not originate content, and for
	// one whose keys cannot be resolved yet. One resolution per publish, made by
	// publishWorkingSetLocked. See signingMaterial.
	if sm == nil {
		return
	}
	if zd.workingSet == nil {
		return
	}
	apex := zd.workingSet[zd.ZoneName]
	if apex == nil {
		return
	}
	rs := apex.RRtypes.GetOnlyRRSet(dns.TypeSOA)
	if len(rs.RRs) == 0 {
		return
	}
	// SignRRset takes the pre-resolved keys so it does not reach its own
	// EnsureActiveDnssecKeys, which gets to PublishDnskeyRRs and re-locks zd.mu
	// (the 6e090a9 deadlock class).
	//
	// clamp stays nil here, as it always has: the K-step TTL clamp is for the
	// zone's authored records, and the apex SOA is rewritten on every publish
	// regardless.
	if _, err := zd.SignRRset(&rs, zd.ZoneName, sm.dak, true, nil); err != nil {
		lg.Error("publish: failed to re-sign SOA", "zone", zd.ZoneName, "err", err)
		return
	}
	zd.cloneOwner(zd.ZoneName).RRtypes.Set(dns.TypeSOA, cloneRRset(rs)) // mutator-ok: the re-signed SOA, into the working set's own apex (cloneOwner)
}

func (zd *ZoneData) publishSync() (BumperResponse, error) {
	resp := BumperResponse{Zone: zd.ZoneName}
	zd.mu.Lock()
	defer zd.mu.Unlock()
	resp.OldSerial, resp.NewSerial = zd.CurrentSerial, zd.CurrentSerial
	if zd.txHeldLocked() {
		// The hold would stop the publish inside; say so instead of reporting
		// success with the serial unchanged.
		resp.Msg = fmt.Sprintf("zone %s is held by an open transaction; nothing published until its commit", zd.ZoneName)
		return resp, nil
	}
	if zd.workingSet == nil {
		zd.ensureWorkingSet()
	}
	zd.publishLocked(zd.generation.Load())
	resp.NewSerial = zd.CurrentSerial
	return resp, nil
}

// dropBareWorkingSetLocked discards a working set that carries nothing.
//
// ApplyZoneUpdateToZoneData calls ensureWorkingSet BEFORE anything decides
// whether the update applies, so an update that is rejected, or that turns out
// to be a no-op, leaves a shallow copy of the snapshot behind with no publish
// coming to clear it. On a zone nobody updates again it stays there forever.
//
// That leftover is not free. It makes every renewal pass treat the zone as
// having a pending change, which leaves its renewal schedule permanently
// unknown -- and nextResignWake returns the floor for the WHOLE watchlist as
// soon as any one zone is unknown. One stale leftover on one zone therefore
// turns the scheduled sleep off across the server.
//
// Only a BARE working set is dropped: nothing added, replaced or deleted, no
// queued publish, and none of the staged-intent flags set. Such a working set
// is by definition identical to the snapshot it was copied from, so there is
// nothing in it to lose. Anything else is somebody's pending work and is left
// alone.
//
// Reports whether it dropped one. Caller holds zd.mu.
func (zd *ZoneData) dropBareWorkingSetLocked() bool {
	if zd.workingSet == nil {
		return false
	}
	if zd.wsIxfrEpochReset || zd.wsNeedsFullSign || zd.wsPersistDelta ||
		zd.wsSignOwners != nil || zd.wsPersistErr != nil ||
		zd.publishQueued || zd.publishUrgent {
		return false
	}
	if zd.pendingChangesLocked() != nil {
		return false
	}
	zd.workingSet = nil
	zd.wsSignalSynth = nil
	return true
}

func (zd *ZoneData) stageRRsetLocked(name string, rs core.RRset) {
	// The store keys by RR type, but callers frequently build rs via
	// GetOnlyRRSet (which leaves rs.RRtype unset) or via signing helpers that
	// drop it. Derive the type from the RRs when rs.RRtype is 0 so the RRset is
	// never mis-keyed under type 0.
	rrtype := rs.RRtype
	if rrtype == 0 && len(rs.RRs) > 0 {
		rrtype = rs.RRs[0].Header().Rrtype
	}
	rs.RRtype = rrtype
	zd.ensureWorkingSet()
	zd.cloneOwner(name).RRtypes.Set(rrtype, cloneRRset(rs)) // mutator-ok: the working set's own copy of the owner (cloneOwner)
}

// stageNsecLocked sets an owner's NSEC property. Unlike stageRRsetLocked it
// cannot bring an owner into existence: an NSEC belongs to a name that has
// authoritative data, and staging one for a name with none would recreate the
// ghosts the property exists to prevent.
func (zd *ZoneData) stageNsecLocked(name string, rs core.RRset) {
	zd.ensureWorkingSet()
	od := zd.stagedOwner(name)
	if od == nil {
		return
	}
	rs.Name, rs.RRtype, rs.Class = name, dns.TypeNSEC, dns.ClassINET
	zd.cloneOwner(name).NSEC = cloneRRset(rs)
}

// stageNsecDeleteLocked drops an owner's NSEC property, for a name leaving the
// chain.
func (zd *ZoneData) stageNsecDeleteLocked(name string) {
	zd.ensureWorkingSet()
	if od := zd.stagedOwner(name); od == nil {
		return
	}
	zd.cloneOwner(name).NSEC = core.RRset{}
}

func (zd *ZoneData) stageDeleteLocked(name string, rrtype uint16) {
	zd.ensureWorkingSet()
	zd.cloneOwner(name).RRtypes.Delete(rrtype) // mutator-ok: the working set's own copy of the owner (cloneOwner)
}

func (zd *ZoneData) stageOwnerReplaceLocked(name string, od *OwnerData) {
	zd.ensureWorkingSet()
	key := core.CanonicalizeName(name)
	zd.workingSet[key] = od
	zd.noteChangedLocked(key)
}

func (zd *ZoneData) stageOwnerDeleteLocked(name string) {
	zd.ensureWorkingSet()
	key := core.CanonicalizeName(name)
	delete(zd.workingSet, key)
	zd.noteChangedLocked(key)
}

func (zd *ZoneData) publishLocked(gen uint64) {
	zd.publishWorkingSetLocked(gen, true)
}

// publishWorkingSetLocked stores the current working set. When bumpSerial is
// false the caller has already set zd.CurrentSerial (refresh flips, transport
// signal synthesis without a content serial change).
func (zd *ZoneData) publishWorkingSetLocked(gen uint64, bumpSerial bool) {
	// Consumed here, before any exit, so a dropped publish cannot carry them
	// into a later, unrelated one. A publish refused below -- signing failed,
	// say -- leaves the working set staged for a retry, and the flags go back
	// with it: the retry still skips a reload that changed nothing, and still
	// records its digest. A publish that goes out, is skipped or drops the
	// working set leaves them cleared.
	skipIfUnchanged := zd.wsSkipIfUnchanged
	zd.wsSkipIfUnchanged = false
	recordContentDigest := zd.wsRecordContentDigest
	zd.wsRecordContentDigest = false
	defer func() {
		if zd.workingSet != nil {
			zd.wsSkipIfUnchanged = skipIfUnchanged
			zd.wsRecordContentDigest = recordContentDigest
		}
	}()

	// The changes waiting to be published (updates the gate deferred, commits
	// waiting for their transaction: zone_tx.go) are answered by this publish,
	// however it ends: every refusal below returns through here. Nothing
	// waiting, and nothing is deferred.
	if len(zd.waiters) > 0 || len(zd.afterPublish) > 0 {
		before, errBefore := zd.snapshot.Load(), zd.ErrorMsg
		defer func() { zd.publishDoneLocked(before, errBefore) }()
	}
	if zd.workingSet == nil {
		zd.publishQueued = false
		zd.publishUrgent = false
		// The epoch-reset flag is staged together with a working set; with no
		// working set it is orphaned. Clear it so a dropped publish cannot
		// carry it into a later unrelated publish (which would needlessly
		// wipe the IXFR history).
		zd.wsIxfrEpochReset = false
		zd.wsNeedsFullSign, zd.wsSignOwners = false, nil
		// Same reasoning for the delta staging: wsPersistDelta says "the
		// working set about to be published carries a change worth
		// journalling". A dropped publish leaves it staged, and the NEXT
		// publish for this zone -- a refresh, a reload, a signalSynth-only
		// republish -- would then write a ZoneDelta row it does not own,
		// diffed against a working set no applier staged. Replay would later
		// apply that row as though it were an update. wsPersistErr is cleared
		// with it so a later applier cannot read a failure belonging to a
		// publish that never happened.
		zd.wsPersistDelta = false
		zd.wsPersistErr = nil
		return
	}
	if !zoneStillLive(zd, gen) {
		zd.workingSet = nil
		zd.wsSignalSynth = nil
		zd.publishQueued = false
		zd.publishUrgent = false
		zd.wsIxfrEpochReset = false
		zd.wsNeedsFullSign, zd.wsSignOwners = false, nil
		// Same reasoning for the delta staging: wsPersistDelta says "the
		// working set about to be published carries a change worth
		// journalling". A dropped publish leaves it staged, and the NEXT
		// publish for this zone -- a refresh, a reload, a signalSynth-only
		// republish -- would then write a ZoneDelta row it does not own,
		// diffed against a working set no applier staged. Replay would later
		// apply that row as though it were an update. wsPersistErr is cleared
		// with it so a later applier cannot read a failure belonging to a
		// publish that never happened.
		zd.wsPersistDelta = false
		zd.wsPersistErr = nil
		return
	}

	// An open transaction holds the zone: nothing publishes it. HERE, where
	// every publish passes, because SignZone, StageBatch, the catalog, the
	// update appliers and the rest call publishLocked directly and a check in
	// runPublisher alone would let each of them through. After the two exits
	// above, since a zone that is no longer live drops its working set held or
	// not; before anything below touches the serial, so that a stopped publish
	// changes nothing at all.
	if zd.txStopPublishLocked() {
		return
	}

	// Atomic-swap invariant: never store a snapshot without an apex. An
	// apex-less working set (e.g. an empty rebuild during reload) would yield a
	// snapshot with nil Apex/SOA; storing it would leave a Ready zone with no
	// servable SOA and crash readers (GetSOA -> nil). A zone with no apex SOA is
	// not servable, so refuse the swap and keep serving the current snapshot; a
	// later valid rebuild will publish correctly. Serial is not bumped here, so
	// the refused publish does not advance the zone's serial.
	if apexFromSnapshotData(zd, zd.workingSet) == nil {
		lg.Error("publish: refusing to swap in an apex-less snapshot; keeping current snapshot",
			"zone", zd.ZoneName)
		zd.workingSet = nil
		zd.wsSignalSynth = nil
		zd.publishQueued = false
		zd.publishUrgent = false
		zd.wsIxfrEpochReset = false
		zd.wsNeedsFullSign, zd.wsSignOwners = false, nil
		// A refused publish must not leave the delta staged; see above.
		zd.wsPersistDelta = false
		zd.wsPersistErr = nil
		return
	}

	prevSerial := zd.CurrentSerial
	serial := zd.CurrentSerial
	if bumpSerial {
		zd.CurrentSerial = nextOutboundSerial(zd)
		if zd.wsPersistDelta && zd.snapshot.Load() != nil {
			zd.CurrentSerial = zd.serialPastReceivedAnchorLocked(zd.CurrentSerial)
		}
		serial = zd.CurrentSerial
	}
	soaSerialChanged := zd.setWorkingSetSOASerial(serial)

	// One resolution for the whole publish; every signing step below consumes
	// it. A real failure refuses the publish; "cannot sign yet" is nil and
	// every step stands down, so a brand-new zone publishes unsigned and stays
	// not Ready until the policy apply signs it.
	sm, kerr := zd.resolveSigningMaterialLocked()
	if kerr != nil {
		zd.refuseUnsignableWorkingSetLocked(prevSerial, kerr)
		return
	}

	// An SOA whose serial was just rewritten and cannot be re-signed keeps the
	// RRSIG it came with, which covers the OLD serial and fails validation. The
	// servable gate counts any SOA RRSIG as signed, so a first load that lifts
	// the serial before the policy binds would go Ready on it, and the sign
	// after the bind would then skip the zone as already signed (#655). Drop
	// it: the zone stays not Ready until it is signed.
	if sm == nil && soaSerialChanged && zd.signsItsOwnContent() {
		zd.dropWorkingSetSOASignaturesLocked()
	}

	// The first snapshot of a zone created held (zone_tx.go) that signs its own
	// content is the complete SIGNED zone, or there is none. "Cannot sign yet"
	// is nil above and, for every other zone, means "publish unsigned and stay
	// not Ready"; but queries follow the snapshot, not Ready, so that unsigned
	// snapshot would be queryable. And what this publish signs by itself is the
	// apex SOA, the chain, the ZONEMD and a staged scope: a record staged
	// before the keys resolved, or by a writer that does not sign, would go out
	// unsigned beside a signed SOA. So the whole zone is put in scope, not
	// forced: a working set that is signed already costs a walk.
	if zd.txFirstSnapshotMustBeSignedLocked() {
		if sm == nil {
			zd.refuseUnsignedFirstContentLocked(prevSerial)
			return
		}
		zd.wsNeedsFullSign, zd.wsSignOwners = true, nil
	}

	zd.resignWorkingSetSOAIfSigned(sm)

	// Authored content, for a working set that arrived unsigned. This is the
	// same argument the NSEC restitch below makes for the chain, applied to the
	// data: signing in a LATER pass publishes a second serial and leaves a
	// window -- the length of a full signing pass -- in which this zone serves
	// its transferred RRsets with a signed SOA, a signed NSEC chain and no
	// RRSIGs on the answers themselves. A validator asking during that window
	// gets the worst combination available, and ZoneTransferOut's fail-closed
	// guard passes it, because that guard inspects the SOA.
	//
	// Refuse rather than publish unsigned: the previous snapshot is still good
	// and is still being served.
	// context.Background(), deliberately and for now.
	//
	// publishWorkingSetLocked has no context, and giving it one means threading
	// it through eighteen publish call sites across the updater, the refresh
	// engine, the catalog API and the signal paths -- a change with its own
	// blast radius that does not belong inside a signing fix. The whole-zone
	// walk that SignZone drives IS cancellable now, which is the unbounded one
	// an operator waits on.
	// Both cleared below, and wanted at the install. A scoped staging is only
	// ever made for a delta adopted on a base that is signed throughout
	// (applyRefreshReplacementLocked), so the owners it leaves alone are signed
	// and what it signs completes the zone.
	fullPass := zd.wsNeedsFullSign
	scoped := zd.wsSignOwners != nil
	if err := zd.signStagedScopeLocked(context.Background(), sm); err != nil {
		zd.refuseUnsignableWorkingSetLocked(prevSerial, err)
		return
	}
	// Cleared only on success. Clearing before the attempt would leave a
	// refused-but-still-staged working set marked as already signed, and the
	// next publish would put it on the wire unsigned -- the exact defect the
	// staged scope exists to prevent.
	zd.wsNeedsFullSign, zd.wsSignOwners = false, nil

	// Whether the apex carries a ZONEMD is settled BEFORE the restitch, so the
	// apex NSEC bitmap describes the record set this snapshot will hold. The
	// digest itself cannot be computed yet: it covers the NSEC records the
	// restitch is about to write. See zonemd_publish.go.
	zd.ensureZonemdPresenceLocked(sm)

	// The chain must describe the snapshot about to be published, so it is
	// repaired HERE -- before the delta is computed and before the swap, so
	// that secondaries receive the change together with the data that caused
	// it. Doing it in a later pass would publish a second serial and leave a
	// window in which the served chain contradicts the served zone.
	if err := zd.restitchNsecLocked(sm); err != nil {
		zd.refuseUnrepairableChainLocked(prevSerial, err)
		return
	}

	// And now the digest, over a working set that is finally complete. This is
	// the LAST step that may change zone content: everything below only reads
	// the working set. Writing the ZONEMD RDATA and its RRSIG here cannot
	// invalidate what was just computed, because zonemd.Digest excludes both.
	//
	// A zone that cannot produce a digest is published WITHOUT one. The one
	// case that refuses the publish is a chain left claiming a ZONEMD the zone
	// no longer carries -- the same defect the restitch above refuses, reached
	// from the other side.
	if !zd.updateZonemdLocked(serial, prevSerial, sm) {
		return
	}

	data := zd.workingSet
	oldSnap := zd.snapshot.Load()

	// A reload whose content is what the zone already serves publishes nothing
	// (#1006): no new serial, no NOTIFY, no IXFR link. Decided HERE, after
	// signing, the restitch and the ZONEMD, because a zone that signs its own
	// content gains its keys and signatures only in those steps, and comparing
	// before them would find a difference in every signed zone. The comparison
	// leaves out what those steps regenerate anyway (authoredContentEqual).
	if skipIfUnchanged && oldSnap != nil &&
		authoredContentEqual(zd.ZoneName, oldSnap.Data, data, zd.contentTerms()) {
		lg.Info("reload: the zone's content is unchanged; keeping its serial and not notifying",
			"zone", zd.ZoneName, "serial", oldSnap.Serial)
		// The file now holds what that serial serves -- a journalled change
		// folded into it, say -- so record that, and a restart that loads
		// the file serves the serial again instead of the next one.
		if recordContentDigest {
			zd.recordPublishedContentDigestLocked(oldSnap.Serial, data)
		}
		zd.CurrentSerial = oldSnap.Serial
		zd.workingSet = nil
		zd.wsFromReplacement = false
		zd.wsSignalSynth = nil
		zd.publishQueued = false
		zd.publishUrgent = false
		zd.wsIxfrEpochReset = false
		zd.wsNeedsFullSign, zd.wsSignOwners = false, nil
		zd.wsPersistDelta = false
		zd.wsPersistErr = nil
		return
	}

	// Phase 2: make the change DURABLE BEFORE making it VISIBLE.
	//
	// This runs ahead of updateIxfrChainLocked and the snapshot swap on
	// purpose. Once the snapshot is stored the content is being served and a
	// secondary can pull it via NOTIFY -> IXFR; if the process then died before
	// the row was written, that secondary would hold content the primary has
	// no record of and silently rolls back on restart. Durable-then-visible is
	// the only order in which a crash cannot desync a secondary, and it is what
	// F12 of the design specified.
	//
	// The difference is computed here rather than reused from
	// updateIxfrChainLocked: that function returns early on a zero retention
	// budget, on an epoch reset and on a missing baseline, none of which say
	// anything about whether a change should survive a restart. The two
	// histories answer different questions and must not share an early return.
	//
	// Yes, this is a database write under zd.mu. That is deliberate and it is
	// what BIND does with its journal. The earlier arrangement -- persisting
	// after the unlock -- was chosen to keep disk I/O off the zone lock, citing
	// this tree's deadlock history. That history is about paths which RE-ENTER
	// zone locking (signing, PublishDnskeyRRs); PersistZoneDelta is a leaf that
	// runs a few INSERTs in one transaction and calls nothing back. So the cost
	// here is latency, not deadlock, and latency is the cheaper thing to pay
	// for durability.
	// The _dns. owners whose SVCB RRset the delta journalled below changes,
	// for the record of what the transport signal pass stored: a restart
	// replays what the journal holds there (noteSignalsJournaled).
	var journaledSignalOwners []string
	if zd.wsPersistDelta {
		zd.wsPersistDelta = false
		// The kill-switch (journal: active: false). Checked HERE, at the single
		// point where a delta would be written, rather than at the two places
		// that set wsPersistDelta -- one gate cannot drift from the other, and a
		// future third setter is covered without being remembered.
		//
		// Only the WRITE side is gated. Replay is untouched: an operator who
		// disables the journal must not thereby discard the deltas already in
		// it, or the escape hatch becomes a second way to lose data.
		if !JournalActive() {
			lg.Debug("delta persistence is disabled (journal: active: false);"+
				" this change will NOT survive a restart",
				"zone", zd.ZoneName, "serial", serial)
		} else if oldSnap != nil && zd.KeyDB != nil {
			removed, added, _, _ := xfr.ComputeChangedDelta(zd.ZoneName, oldSnap.Data, data, zd.changedNamesLocked(oldSnap), -1)
			// The journal carries authored data only. NSEC is derived -- this
			// publish just regenerated it -- and the same delta computation
			// feeds the IXFR chain, where secondaries DO need it.
			//
			// Journalling it would replay regenerated records onto a zone file
			// as though an operator had written them, and the zone-file
			// reconciliation would then report conflicts on records nobody
			// authored and offer .rejected artefacts full of them. It also
			// reinstates the ghosts the property model removes, by putting
			// NSEC back into an owner's RRtypes on replay.
			removed, added = zd.withoutDerivedRecords(removed), zd.withoutDerivedRecords(added)
			if len(removed) > 0 || len(added) > 0 {
				// What this delta chains FROM.
				//
				// NOT oldSnap.Serial, which is where the zone was last
				// published. A zone that re-signs or republishes during load
				// advances its published serial past the serial its FILE
				// carries -- on a signed zone, by several -- so the first
				// change after a load would be journalled as starting from a
				// serial the file has never had. The next load reads the file,
				// compares it against that base, finds a mismatch, and refuses
				// the entire journal: every change lost, and the operator told
				// their zone file had been edited. That is the shape of the
				// bug this replaces.
				//
				// The first delta of a journal anchors to the FILE; every
				// later one anchors to the journal's own tail. The chain is
				// then continuous by construction and starts where the next
				// load will actually begin.
				//
				// Except on an overlay zone (journal_overlay.go). Its journal
				// is not a chain from a file: it is applied to every full
				// transfer, and its serials only order its rows. Its fileSerial
				// is the upstream's serial and its tail can be ahead of what it
				// serves after a restart, and either refuses the change. The
				// served serial the change was computed from always advances.
				fromSerial := zd.fileSerial
				if zd.isOverlayZoneLocked() {
					fromSerial = oldSnap.Serial
				} else if last, have, lerr := zd.KeyDB.LastZoneDeltaSerial(zd.ZoneName); lerr != nil {
					// Refusing here rather than guessing: a wrong base is
					// silent data loss at the next restart, which is exactly
					// what this whole path exists to prevent.
					zd.wsPersistErr = lerr
					zd.CurrentSerial = prevSerial
					zd.workingSet = nil
					zd.wsSignalSynth = nil
					zd.publishQueued = false
					zd.publishUrgent = false
					zd.wsIxfrEpochReset = false
					zd.wsNeedsFullSign, zd.wsSignOwners = false, nil
					lg.Error("publish refused: could not determine the delta chain base",
						"zone", zd.ZoneName, "error", lerr)
					return
				} else if have {
					fromSerial = last
				}

				if err := zd.KeyDB.PersistZoneDelta(zd.ZoneName,
					fromSerial, serial, removed, added); err != nil {
					// Refuse the publish. The alternative is to serve a change
					// that is guaranteed to vanish at the next restart, which
					// is worse than not serving it: the operator gets an error
					// they can act on instead of silent data loss later.
					//
					// Unwind cleanly. Nothing else has been touched yet -- the
					// IXFR chain has not been updated and no snapshot has been
					// stored -- so dropping the working set and restoring the
					// serial leaves the zone exactly as it was, still serving
					// the previous snapshot.
					zd.wsPersistErr = err
					zd.CurrentSerial = prevSerial
					zd.workingSet = nil
					zd.wsSignalSynth = nil
					zd.publishQueued = false
					zd.publishUrgent = false
					zd.wsIxfrEpochReset = false
					zd.wsNeedsFullSign, zd.wsSignOwners = false, nil
					lg.Error("refusing to publish a zone change that could not be persisted;"+
						" the zone continues to serve its previous content",
						"zone", zd.ZoneName, "from_serial", oldSnap.Serial,
						"to_serial", serial, "error", err)
					return
				}
				journaledSignalOwners = signalOwnersInDelta(removed, added)
			}
		}
	}

	// Record the serial before it becomes visible, for the same reason the
	// delta above is persisted first: a serial a secondary may already hold
	// must survive a crash, or the restart publishes it again with other
	// content (#655).
	zd.recordPublishedSerialLocked(serial)
	if recordContentDigest {
		zd.recordPublishedContentDigestLocked(serial, data)
	}

	// Maintain the IXFR delta history BEFORE building the snapshot so the
	// chain copied into it ends exactly at this publish's serial (Project C).
	zd.updateIxfrChainLocked(oldSnap, serial, data)

	snap := zd.buildSnapshotLocked(serial, data, zd.wsSignalSynth)
	snap.prepareDenialIndex()
	// Signed throughout if this publish could sign and either ran the full pass,
	// completed a scoped one on a signed base, or extended a snapshot that
	// already was (an incremental change signs what it stages). A publish that
	// could not sign leaves the content unsigned. Set before the store: the
	// snapshot carries it from then on.
	snap.signed = sm != nil && (fullPass || scoped || (oldSnap != nil && oldSnap.signed))
	// The record count (zone_sizes.go): a replacement's own, staged with it,
	// unknown if nothing counted it, since the previous count no longer
	// describes the content. Any other publish changes the zone in place and
	// carries the count it had. Either moves by what the transport-signal
	// pass staged (wsRecordShift).
	switch {
	case zd.wsFromReplacement:
		snap.records = zd.wsRecords.plus(zd.wsRecordShift)
	case oldSnap != nil:
		snap.records = oldSnap.records.plus(zd.wsRecordShift)
	}
	zd.snapshot.Store(snap)
	if len(journaledSignalOwners) > 0 {
		zd.noteSignalsJournaled(journaledSignalOwners, snap, serial)
	}

	zd.workingSet = nil
	zd.wsChanged = nil
	zd.wsFromReplacement = false
	zd.wsRecords = recordCount{}
	zd.wsRecordShift = 0
	zd.wsSignalSynth = nil
	zd.publishQueued = false
	zd.publishUrgent = false
	zd.lastPublish = time.Now()
	if zd.tx.createdHeld && oldSnap == nil {
		zd.txFirstSnapshotInstalledLocked()
	}

	if loaded := zd.snapshot.Load(); loaded != nil && loaded.Serial != zd.CurrentSerial {
		lg.Error("publish: serial mirror drift", "zone", zd.ZoneName, "current", zd.CurrentSerial, "snapshot", loaded.Serial)
	}

	// Becoming servable is decided on the CONTENT half alone. The notify test
	// below ands that with Ready, which is right for notifying and circular
	// here: with Ready still false it would answer false for every zone, signed
	// or not, and nothing would ever be flipped or ever serve.
	//
	// This is also the only writer that runs after the policy apply.
	// applyRefreshReplacementLocked withholds Ready on a first load and
	// InstallInitialSnapshot runs BEFORE the apply, so without this a zone that
	// the apply publish signs correctly would stay invisible for good.
	if !zd.Ready && zd.snapshotContentIsServableLocked(snap) {
		zd.Ready = true
		zd.Status = ZoneStatusReady
	}

	zd.notifyIfServableLocked(snap)
}

// notifyIfServableLocked emits at most one NOTIFY for the version just
// published, and only if a downstream could actually take it.
//
// The predicate is deliberately ZoneTransferOut's own admission test. A NOTIFY
// about a version we would then REFUSE to transfer only burns the downstream's
// retry budget, and first load publishes exactly such a version: the load path
// publishes before InstallInitialSnapshot marks the zone Ready, and a downstream
// acting on that notification is refused because the zone is not Ready.
//
// The hand-off is a NON-BLOCKING send to the Notifier, replacing the inline
// NotifyDownstreams loop that used to run here (deleted with the refresh
// engine's own notify calls). That loop ran under zd.mu, at dns.Exchange's 2s
// per unreachable downstream, with no way to interrupt it: it used dns.Exchange
// rather than ExchangeContext, so no deadline or cancellation reached it. A publish therefore held the zone's own lock across
// network I/O to every downstream, blocking every reader of that zone for as
// long as it took.
//
// The hand-off goes to the NotifyTracker's pending set (#1007): it coalesces a
// burst of publishes into one NOTIFY per zone carrying the latest SOA, never
// blocks and never drops. A NOTIFY is not best-effort any more -- one that gets
// no answer is sent again -- and a NOTIFY dropped here on a full queue would be
// one that is never sent at all. Neither path can block, which is what makes
// the hand-off safe to do while holding zd.mu.
//
// The queue remains for a daemon that runs no tracker. There a full queue still
// drops, and says so.
func (zd *ZoneData) notifyIfServableLocked(snap *zoneSnapshot) {
	if len(zd.Notify) == 0 {
		// The last downstream may just have been removed: an empty request
		// tells the tracker to forget the zone's targets (and to resend to
		// none). Only when it holds some, so a zone that never had a
		// downstream costs nothing here.
		if t := Conf.Internal.NotifyTracker; t != nil && t.TracksDownstreams(zd.ZoneName) {
			t.Mark(NotifyRequest{ZoneName: zd.ZoneName, ZoneData: zd, RRtype: dns.TypeSOA, Downstream: true})
		}
		return
	}
	if !zd.snapshotIsServableLocked(snap) {
		lg.Debug("publish: not notifying downstreams, this version is not servable yet",
			"zone", zd.ZoneName, "ready", zd.Ready)
		return
	}
	req := NotifyRequest{
		ZoneName:   zd.ZoneName,
		ZoneData:   zd,
		RRtype:     dns.TypeSOA,
		Targets:    peerAddrs(zd.Notify),
		Downstream: true,
	}
	if t := Conf.Internal.NotifyTracker; t != nil {
		t.Mark(req)
		return
	}
	q := Conf.Internal.NotifyQ
	if q == nil {
		return
	}
	select {
	case q <- req:
	default:
		lg.Warn("publish: NOTIFY queue is full, dropping a downstream notification;"+
			" the downstream picks this up on its own SOA timer instead",
			"zone", zd.ZoneName, "serial", snap.Serial, "downstreams", len(zd.Notify))
	}
}

// snapshotIsServableLocked reports whether a downstream could take this
// snapshot. The two gates are ZoneTransferOut's, for its reasons: the zone must
// be Ready, and a zone configured to be signed must not be offering an unsigned
// apex SOA. What we notify about and what we will hand over should be the same
// set of versions.
//
// They are not quite: ZoneTransferOut also refuses a zone in a service-impacting
// error and a secondary past SOA EXPIRE, states of the zone at the moment of
// asking that are not asked here (HasExpired takes its own locks and cannot be
// called with zd.mu held). A publish in either state can therefore notify a
// version the transfer then refuses, which costs the downstream one retry and
// never a wrong answer.
func (zd *ZoneData) snapshotIsServableLocked(snap *zoneSnapshot) bool {
	return zd.Ready && zd.snapshotContentIsServableLocked(snap)
}

// snapshotContentIsServableLocked is the CONTENT half of that test: would this
// snapshot be servable if the zone were Ready? A zone that does not sign its own
// content qualifies; one that does must not offer an unsigned apex SOA; and a
// withheld zone offers nothing, since its daemon does not know yet which of the
// two it is.
//
// Separate from the test above because this one decides whether to SET Ready,
// and a predicate that reads Ready cannot do that -- it would answer false for
// every zone forever. Same content rule, no Ready in it.
//
// The content rule itself is snapshotContentIsServable, which the query path
// asks too: what is published, notified and transferred is what is answered.
func (zd *ZoneData) snapshotContentIsServableLocked(snap *zoneSnapshot) bool {
	if snap == nil || zd.withheld {
		return false
	}
	return zd.snapshotContentIsServable(snap)
}

// snapshotApexIsSigned reports whether the snapshot's apex SOA carries an RRSIG:
// what "signed" means to the servable test, and nothing about whether the zone
// is to be offered.
func snapshotApexIsSigned(snap *zoneSnapshot) bool {
	if snap == nil || snap.Apex == nil {
		return false
	}
	soa := snap.Apex.RRtypes.GetOnlyRRSet(dns.TypeSOA)
	return len(soa.RRSIGs) > 0
}

// applyRefreshReplacementLocked swaps freshly loaded zone data in and publishes
// it.
//
// fromZoneFile says the replacement was read from this zone's own file rather
// than transferred from an upstream. It governs the serial floor in the default
// branch below and nothing else, because only a file-backed zone anchors its
// delta journal to the content it has just loaded.
// ErrRefreshHeld: the zone has an open transaction, so the refresh was
// refused before it touched anything, and is to be tried again shortly
// (publish gate, step 3). A hold on a published zone ends within its limit,
// so the refresh is late by that much at most; a zone that has never
// published has nothing to refresh. Waiting would tie an inbound transfer to
// a local writer's hold; replacing would discard what the transaction staged
// (tdns #749).
var ErrRefreshHeld = errors.New("the zone has an open transaction; the refresh is refused and retried")

// ErrRefreshStaged: the zone holds a change of its own that its publish refused
// and kept staged for a later pass (one it cannot sign yet, or whose NSEC
// chain it cannot repair), so the refresh was refused rather than let the
// replacement take that change. The refresh engine tries again shortly.
var ErrRefreshStaged = errors.New("the zone has a staged change it could not publish; the refresh is refused and retried")

// ErrSignedFileChangedUnderServedSerial: a zone file signed elsewhere changed
// but kept the serial the zone serves (#1006). Downstreams that hold that
// serial would never transfer the change, while this server served it, so the
// reload is refused and the published version stays. A failure of the zone,
// not a deferral: it holds until the file is re-signed under a newer serial.
var ErrSignedFileChangedUnderServedSerial = errors.New("the zone file is signed elsewhere and its content changed but its serial did not;" +
	" downstreams that hold that serial would never transfer the change, so the published version is still served;" +
	" re-sign the file with a newer serial")

// refreshDeferred reports whether err is one of the two refusals that are not
// a failure of the zone and are retried shortly.
func refreshDeferred(err error) bool {
	return errors.Is(err, ErrRefreshHeld) || errors.Is(err, ErrRefreshStaged)
}

func (zd *ZoneData) applyRefreshReplacementLocked(new_zd *ZoneData, dynamicRRs []*core.RRset,
	firstLoad, fromZoneFile bool) error {
	// Under a hold the refresh is refused before it touches anything: the
	// commit that closes the hold carries what the transaction staged, and
	// the refresh engine tries again shortly (ErrRefreshHeld).
	if zd.txHeldLocked() {
		return fmt.Errorf("zone %s: %w", zd.ZoneName, ErrRefreshHeld)
	}
	// A local change staged and waiting for the gate is published first, so
	// it is served and journalled and its waiters answered, before the
	// replacement takes the working set it was staged in. A replacement that
	// is itself still staged (refused at signing) is simply replaced. A local
	// change the publish refused and kept staged (unsignable yet, chain not
	// repairable) is not taken either: the refresh is refused and retried
	// shortly, and the change waits for the pass that can publish it. Not at
	// first load, where the transfer is the zone's first content.
	if zd.workingSet != nil && !zd.wsFromReplacement {
		zd.publishLocked(zd.generation.Load())
		if !firstLoad && zd.workingSet != nil && !zd.wsFromReplacement {
			return fmt.Errorf("zone %s: %w", zd.ZoneName, ErrRefreshStaged)
		}
	}
	// The highest serial this zone has published, which a first load must
	// land past (#655), read before this function changes anything: a read
	// that fails must leave the zone exactly as it was, IncomingSerial
	// included, or the retry would take the upstream's serial as already held
	// and never transfer again. Only a missing record means nothing was
	// published. Any other error fails the load: carrying on would let the
	// first publish record a lower serial over the one already served.
	var restoreSerial uint32
	var haveRestoreSerial bool
	// The digest of the content published at restoreSerial, when that serial
	// is the recorded one and a digest was stored with it (#1006). Only for a
	// file-backed zone that does not sign its own content: one that signs
	// re-signs at load, so its content under the same serial would differ from
	// what downstreams hold. A failed read only means the restart lifts the
	// serial as before.
	var restoreDigest string
	if firstLoad && zd.KeyDB != nil && zd.KeyDB.DB != nil && zoneMayOriginateContent(zd) {
		high, have, err := zd.KeyDB.PublishedSerialFloor(zd.ZoneName)
		if err != nil {
			return fmt.Errorf("read the published serial for zone %s: %w", zd.ZoneName, err)
		}
		restoreSerial, haveRestoreSerial = high, have
		if have && fromZoneFile && !zd.signsItsOwnContent() {
			serial, digest, haveDigest, derr := zd.KeyDB.PublishedContentDigest(zd.ZoneName)
			switch {
			case derr != nil:
				lg.Debug("first load: could not read the published content digest; lifting the serial as usual",
					"zone", zd.ZoneName, "error", derr)
			case haveDigest && serial == high:
				restoreDigest = digest
			}
		}
	}
	keepRestoreSerial := false
	skipIfUnchanged := false
	refuseIfChanged := false
	// What the file it replaces left, put back if the reload is refused: the
	// journal anchors to fileSerial, and a refused file must not move it.
	prevFileSerial, prevFileDigest, prevIncoming, prevReplayed, prevServed :=
		zd.fileSerial, zd.fileDigest, zd.IncomingSerial, zd.deltasReplayed, zd.CurrentSerial
	prevApexLen, prevStore, prevType := zd.ApexLen, zd.ZoneStore, zd.ZoneType
	prevFirstZoneLoad := zd.FirstZoneLoad
	// undo puts back what this function changed before a refusal below: the
	// zone goes on serving, and refreshing, exactly as it did.
	undo := func() {
		zd.workingSet, zd.wsFromReplacement, zd.wsSignalSynth = nil, false, nil
		zd.wsRecords = recordCount{}
		zd.fileSerial, zd.fileDigest, zd.IncomingSerial, zd.deltasReplayed, zd.CurrentSerial =
			prevFileSerial, prevFileDigest, prevIncoming, prevReplayed, prevServed
		zd.ApexLen, zd.ZoneStore, zd.ZoneType = prevApexLen, prevStore, prevType
		zd.FirstZoneLoad = prevFirstZoneLoad
	}
	// The zone has just been re-read; whatever was replayed on top of the
	// PREVIOUS file no longer applies to this one, so a replay for the new file
	// is due again.
	zd.deltasReplayed = false
	// The file's serial travels with the data it came from. The parse happens
	// on a scratch ZoneData, so without this the live zone keeps a fileSerial
	// of 0 and the journal anchors to nothing.
	zd.fileSerial = new_zd.fileSerial
	zd.fileDigest = new_zd.fileDigest
	zd.contentFromTransfer = !fromZoneFile
	zd.IncomingSerial = new_zd.IncomingSerial
	// A full transfer at runtime replaces the zone, and the journal recorded
	// against the content it replaces goes with it (#919). Here, under the lock
	// the next local change has to take as well, and before the replacement is
	// published: a change journalled after the transfer would otherwise chain
	// from the tail of that journal, and at the next restart the whole journal
	// would be discarded for not starting at the serial received, the change
	// with it. All of it goes, including a journal that chains from the serial
	// received, which a forced retransfer at the serial the zone holds leaves:
	// the replacement does not carry its changes, and a restart would replay
	// them.
	//
	// Not at first load, where the zone has no content of its own yet and the
	// journal is from an earlier run: that is settled with the first load's
	// replay (reconcileZoneFileWithJournal), and the journal may chain from the
	// serial received. Not for a zone file, which is what the journal is a chain
	// from. Not for an applied IXFR, whose content is the zone as served plus the
	// difference, local changes included. Not for a zone that may not originate
	// content, which takes no local change to journal.
	//
	// Whatever becomes of the publish below, this stands. A replacement that is
	// refused at signing stays staged, and no local change is accepted until it
	// has been published (flushStagedReplacementLocked), so nothing is journalled
	// against the old content in the meantime.
	if !fromZoneFile && !firstLoad && !new_zd.ixfrDerived && zoneMayOriginateContent(zd) {
		if _, err := zd.discardJournalBehindTransferLocked(true); err != nil {
			// The zone has its ConfigWarning already, for a discard that failed.
			lg.Error("could not discard the persisted deltas recorded against the content a full"+
				" transfer has replaced; a change made from now on is not journalled reliably",
				"zone", zd.ZoneName, "error", err)
		}
	}
	switch {
	case firstLoad:
		zd.CurrentSerial = new_zd.CurrentSerial
		// A zone that originates content lands past the highest serial it
		// published before this start, in every outbound-soa-serial mode,
		// whenever that serial is newer than the one just loaded, in RFC 1982
		// order. The file, or the upstream's copy, lags what was served:
		// re-signs, DNSKEY publishes and serial bumps advance the serial
		// without reaching the file or the journal, and a serial reused after
		// a restart is one a secondary holding it never transfers (#655).
		//
		// HERE, before the first publish of the load, not in the replay: the
		// load publishes several times before the replay runs, and each of
		// those would otherwise reuse a served serial.
		//
		// One past it, not the serial itself: the content may have changed
		// while the zone was down, and a downstream that already holds that
		// serial would otherwise never fetch it. One extra transfer per restart
		// is the price, paid only when something was published after the file
		// was written. A file whose serial is newer is kept, which is what lets
		// the RFC 1982 procedure change a serial scheme. The two later
		// restores for outbound-soa-serial=persist, in initialLoadZone and
		// after a refresh, then find nothing newer than what is served.
		//
		// Unless the content is exactly what was published at that serial
		// (#1006): then a downstream holding it has this content already, and
		// the extra transfer buys nothing. That is decided once the working set
		// is built, below, by restoreDigest.
		//
		// Except a file signed elsewhere, which keeps its own serial whatever
		// it is: its SOA signature covers that serial, and a lifted one would
		// leave the served SOA failing validation. A downstream that already
		// holds a higher serial will not fetch it; that is the operator's to
		// fix, in the file, under a new signature.
		switch {
		case !haveRestoreSerial || !serialNewer(restoreSerial, zd.CurrentSerial):
		case fromZoneFile && !zd.signsItsOwnContent() && fileSOASigned(new_zd):
			lg.Warn("first load: the zone file is signed elsewhere, so its own serial is served although this zone has published a higher one; downstreams that hold that serial will not transfer this one",
				"zone", zd.ZoneName, "file", zd.CurrentSerial, "published", restoreSerial)
		default:
			lg.Info("first load; lifting the serial past the highest one this zone has published",
				"zone", zd.ZoneName, "loaded", zd.CurrentSerial, "published", restoreSerial, "serving", restoreSerial+1)
			zd.CurrentSerial = restoreSerial + 1
			keepRestoreSerial = restoreDigest != ""
		}
		zd.FirstZoneLoad = false

	case !zoneMayOriginateContent(zd):
		// MUST-NOT-MODIFY: a tdns-auth secondary that did not originate this
		// content mirrors the upstream serial verbatim (and so does a zone
		// that a derived app registered for the rule only relays). The historical
		// unconditional ++ below made every such secondary drift +1 per
		// refresh, so two masters downstream of one signer (say BIND9 and
		// tdns-auth) advertised different serials for identical content and
		// edge nodes always fetched from the tdns one — silently collapsing a
		// redundant pair. This is the fix.
		prev := zd.CurrentSerial
		zd.CurrentSerial = new_zd.IncomingSerial
		// A secondary that had already inflated its serial (or was running in
		// persist/unixtime mode before the upgrade) steps BACKWARDS here, once.
		// Its own downstreams will then refuse to transfer until upstream
		// climbs past the old value — RFC 1982 serial arithmetic, so BIND/NSD
		// behave the same and a NOTIFY carrying a lower serial is ignored.
		// Shout, so the operator can force a retransfer on the downstreams
		// (`tdns-cli zone reload --force <zone>`) instead of discovering it as
		// mysteriously stale data.
		if prev != 0 && zd.CurrentSerial < prev {
			lg.Error("secondary SOA serial steps BACKWARDS to mirror upstream; downstreams will refuse to transfer until forced",
				"zone", zd.ZoneName, "old_serial", prev, "new_serial", zd.CurrentSerial,
				"action", "force a retransfer on each downstream (tdns-cli zone reload --force)")
		}

	default:
		// Strictly newer than what this server has already served -- and, when
		// the content came from this zone's own file, than the serial that file
		// carries.
		//
		// The served serial alone is the obvious choice, and for a reload it is
		// not enough. A reload adopts the new file as the journal's anchor
		// (zd.fileSerial, assigned above), so a file whose serial jumped ahead
		// of what is being served leaves that anchor ahead of the zone: the
		// next change is then a delta from the file's serial to a lower one,
		// PersistZoneDelta refuses it, and the zone accepts no further update
		// until it is restarted. That was the second half of #362, and it needs
		// no journal to happen -- with an empty journal the next delta anchors
		// to zd.fileSerial directly.
		//
		// Same floor MergeJournalOverNewFile applies, and for the same reason;
		// it just has to hold whether or not there is a journal to merge.
		//
		// A TRANSFERRED zone is excluded deliberately. Its serial is its own,
		// not upstream's -- an inline-signing secondary re-signs what it
		// receives and advances in its own space (see the MUST-NOT-MODIFY
		// design), and for an app outside the rule the gate stands down. Its journal
		// needs no floor either: an overlay zone journals from the serial it
		// serves (publishWorkingSetLocked, journal_overlay.go). A journalling
		// secondary outside the overlay -- multi-provider, or a derived app's --
		// still anchors to the received serial, and a local change there is
		// refused whenever that serial, or the journal's tail, is ahead of the
		// one it serves.
		//
		// Equal is enough for #362, and it is what a file-backed zone serves
		// when the file's serial is ahead (#1006): the anchor is then the
		// served serial, never ahead of it, and the next journalled change runs
		// from it to the serial after. That serial cannot have been published
		// before -- the first load put the served serial past every one that
		// was. Serving file serial + 1 instead left the file and the zone
		// permanently one apart, which is what the default outbound-soa-serial
		// mode, "keep", says it does not do.
		//
		// A file whose serial is not ahead gets the zone's next serial, in its
		// outbound-soa-serial mode -- unless its content turns out to be what
		// the zone already serves, in which case nothing is published at all
		// (wsSkipIfUnchanged, decided after signing in publishWorkingSetLocked).
		//
		// A file signed elsewhere keeps its own serial in every case: the
		// SOA's signature covers it, and a serial of ours would leave the SOA
		// failing validation. Its signatures count as content (contentTerms).
		// One that did not change is not published. One that changed under
		// the served serial is refused (ErrSignedFileChangedUnderServedSerial),
		// decided once the working set is built, below.
		switch {
		case fromZoneFile && serialNewer(zd.fileSerial, zd.CurrentSerial):
			zd.CurrentSerial = zd.fileSerial
		case fromZoneFile && !zd.signsItsOwnContent() && fileSOASigned(new_zd):
			if zd.fileSerial == zd.CurrentSerial {
				refuseIfChanged = true
			} else {
				lg.Warn("reload: the zone file is signed elsewhere and its serial is behind the served one; serving it anyway, since its SOA signature covers that serial",
					"zone", zd.ZoneName, "file", zd.fileSerial, "served", zd.CurrentSerial)
			}
			zd.CurrentSerial = zd.fileSerial
			skipIfUnchanged = true
		case fromZoneFile:
			zd.CurrentSerial = nextOutboundSerial(zd)
			skipIfUnchanged = true
		default:
			zd.CurrentSerial++
		}
	}
	zd.ApexLen = new_zd.ApexLen
	zd.ZoneStore = new_zd.ZoneStore
	zd.ZoneType = new_zd.ZoneType

	// An overlay zone's own records, from its journal, go into the content
	// this replacement publishes (journal_overlay.go). Not for an applied IXFR:
	// its content is the published snapshot plus the delta, so it carries them
	// already, and that path signs only the owners the delta touched. A whole
	// zone sent in answer to an IXFR request is a full replacement and does
	// get the overlay.
	var overlay *journalOverlay
	if zd.KeyDB != nil && !new_zd.ixfrDerived && zd.isOverlayZoneLocked() {
		overlay = zd.applyJournalOverlayLocked(new_zd)
	}

	zd.workingSet = snapshotMapFromData(new_zd.Data)
	zd.wsBase, zd.wsChanged = weak.Pointer[zoneSnapshot]{}, nil
	zd.wsFromReplacement = true
	zd.wsRecordShift = 0
	// Whatever was staged before is gone with the working set it was staged
	// in, and so is its claim to be journalled: an update refused at signing
	// leaves wsPersistDelta set, and this publish would otherwise record the
	// replacement as that update (#748). A replacement is never journalled.
	zd.wsPersistDelta = false
	zd.wsPersistErr = nil
	// A refresh replaces zone data wholesale; carry the synthesized-signal
	// fallback over from the current snapshot so it survives until the transport
	// postpass recomputes it. The stored _dns.<ns> owner RRsets are preserved
	// separately by CollectDynamicRRs -> repopulateWorkingSetLocked.
	if old := zd.snapshot.Load(); old != nil {
		zd.wsSignalSynth = cloneSignalSynth(old.signalSynth)
	} else {
		zd.wsSignalSynth = nil
	}
	// The dynamic RRsets were collected before the callbacks ran, under the
	// options of that time: a SIG(0) KEY is among them unless the zone said
	// dont-publish-key then. A callback may have said it since (SetRuntimeOption
	// on this zone), and the options the zone has now are the ones that rule.
	// Only the collected KEY is dropped; one the replacement carries itself is
	// its content and stays.
	if zd.Option(OptDontPublishKey) {
		dynamicRRs = withoutCollectedSig0Key(dynamicRRs)
	}
	dynamicAdded := zd.repopulateWorkingSetLocked(dynamicRRs)
	// The record count this replacement publishes with (zone_sizes.go): what
	// arrived, what the overlay added or removed, and the dynamic records the
	// refresh put back. An IXFR's count already holds both of the latter, as
	// its base did: the overlay is not applied to it, and the dynamic records
	// it still has are merged, not added.
	zd.wsRecords = new_zd.inRecords.plus(overlay.recordDelta()).plus(dynamicAdded)
	// service.maxtransferrecords covers what a transfer leaves the zone
	// serving, not only what one transfer carries: an IXFR whose result
	// passes the cap is refused as an AXFR that passes it is, and so is any
	// transfer that the records carried over would take past it. Checked on
	// the number this snapshot would carry, so that an AXFR and an IXFR of the
	// same content get the same answer. Not for a zone file: the cap is on
	// incoming transfers. fetchFromUpstream records the refusal.
	if !fromZoneFile {
		if limit := maxTransferRecords(); limit > 0 && zd.wsRecords.known && zd.wsRecords.n > int64(limit) {
			capErr := &transferCapError{Zone: zd.ZoneName, Serial: new_zd.IncomingSerial,
				Records: zd.wsRecords.n, Max: limit, Delta: new_zd.ixfrDerived, Result: true}
			undo()
			return capErr
		}
	}
	if refuseIfChanged && overlay == nil {
		if old := zd.snapshot.Load(); old != nil &&
			!authoredContentEqual(zd.ZoneName, old.Data, zd.workingSet, zd.contentTerms()) {
			undo()
			return fmt.Errorf("zone %s: serial %d: %w", zd.ZoneName, old.Serial, ErrSignedFileChangedUnderServedSerial)
		}
	}
	if keepRestoreSerial && authoredContentDigest(zd.ZoneName, zd.workingSet, zd.contentTerms()) == restoreDigest {
		lg.Info("first load; the content is what this zone published at its last serial, so that serial is served again",
			"zone", zd.ZoneName, "serial", restoreSerial)
		zd.CurrentSerial = restoreSerial
	}
	// A reload of a zone that signs its own content keeps the signatures and
	// NSEC records of whatever did not change, so it re-signs and re-chains
	// only the edit, and its IXFR link holds only the edit (#1006).
	if !firstLoad && fromZoneFile && overlay == nil && zd.signsItsOwnContent() {
		if n := zd.carrySignaturesLocked(zd.snapshot.Load()); n > 0 {
			lg.Debug("reload: kept the signatures of unchanged RRsets", "zone", zd.ZoneName, "rrsets", n)
		}
	}
	zd.wsSkipIfUnchanged = skipIfUnchanged && overlay == nil
	zd.wsRecordContentDigest = fromZoneFile && overlay == nil &&
		zoneMayOriginateContent(zd) && !zd.signsItsOwnContent()
	// A refresh normally replaces zone data wholesale, which is a new IXFR
	// epoch by definition: nothing links the previous snapshot to this one, so
	// any delta across the boundary could be wrong for some downstream.
	//
	// An inbound IXFR is the exception, and the reason §5 exists. Its content
	// IS the previous snapshot plus a difference sequence, so the boundary is
	// exactly the kind of step the chain is made of -- and a cascaded
	// secondary can go on serving deltas to ITS downstreams across a refresh
	// instead of forcing them all to AXFR.
	//
	// The link is not translated from the inbound format. updateIxfrChainLocked
	// already diffs the outgoing snapshot against the data about to be
	// published, so letting it run produces a link computed from what we
	// actually served and are about to serve. That is stronger than relaying
	// the primary's sequence verbatim: it cannot ship a delta that disagrees
	// with our own content, whatever the primary sent.
	//
	// Signing secondaries included. §5 deferred them because the interaction
	// between signing, NSEC chain regeneration and the chain update had not
	// been audited. It has been now, and the reason it holds is that the link
	// is computed from OUR content rather than relayed: updateIxfrChainLocked
	// diffs the outgoing snapshot against the data about to be published, so
	// it sees the re-signed RRsets and the repaired NSEC records as ordinary
	// content, exactly as an AXFR of the same publish would.
	//
	// And with ixfr-from-differences, any replacement (#1006): the same
	// argument holds for a reload or an AXFR -- the link is our own diff of
	// what we served against what we are about to serve -- and the guards in
	// updateIxfrChainLocked cover a serial that does not advance. It is an
	// option because the diff compares the whole zone, which an inbound IXFR
	// does not: it shares every untouched owner with the snapshot.
	zd.wsIxfrEpochReset = !(new_zd != nil && new_zd.ixfrDerived) && !zd.Option(OptIxfrFromDifferences)
	// This content came from a file or from an upstream, so whatever RRSIGs it
	// carries are not ours. A zone that signs its own content must sign it
	// before it is published, not in a pass afterwards.
	//
	// Which owners to sign: what each pass may assume (johanix/tdns#981).
	//
	// The one fact a pass needs is whether the owners it does NOT sign carry
	// our signatures that still hold. For the scoped pass of an IXFR refresh
	// those owners are shared with the BASE of the delta: the snapshot
	// applyIxfrToScratch read when it built the delta, kept as new_zd.ixfrBase.
	// Whether that snapshot is signed throughout was taken with it
	// (zoneSnapshot.signed, immutable, so no lock is needed to read the pair).
	// The snapshot served NOW is not asked about: a publish between the capture
	// and this adoption (a full pass, SignZone, the resigner) is replaced by
	// base+delta, and what has to be signed is that content, whatever was served
	// in between. For the same reason the role the zone had when the refresh
	// began does not enter: a zone switched off and on again with no publish
	// between still has its signed base; one a callback made a signer
	// (SetRuntimeOption on this zone, before this adoption) has an unsigned base.
	//
	// A signed base is not enough either. A delegation cut the content being
	// adopted has lost makes the names below it authoritative without anything
	// naming them: occluded in the base, they carry no signatures, and a scope
	// of the touched owners does not reach them. That is decided here, once, by
	// ixfrScopedPassHolds, from the content as it stands now (new_zd.Data) set
	// against the base: not from the paths that changed it. Every path feeds
	// the same rule because every path ends in new_zd.Data: the wire delta
	// (applyIxfrSteps), and what a pre-refresh callback writes into the draft
	// (StageRRset, StageDelete, StageOwnerDelete, StageBatch, a write straight
	// into Data); the owner delete of a draft does not even join ixfrTouched,
	// which is why the rule does not ask the touched set.
	//
	// Which owners "the touched owners" are: ixfrChangedOwners, from the content
	// as well as the hint. The owners the delta touched (ixfrTouched, which the
	// draft writes of a pre-refresh callback extend), plus every owner of the
	// content being adopted that is not the base's own store: added, or replaced
	// by another store, by the delta or by a callback writing Data directly.
	// Covered: an owner added; an owner replaced; an RRset type added or removed
	// at an owner (its store is replaced, so the owner is in); the apex (always
	// touched, for the SOA); a delegation lost (the rule above); a delegation
	// added (the signing pass strips what it occludes, before it asks the
	// scope). Left to the signing pass, deliberately: an owner removed (nothing
	// to sign; the restitch repairs the chain); NSEC and RRSIG (derived, written
	// by the restitch and the forced pass, authored by nothing else). Out of
	// contract and not visible from here: a write through a store the incoming
	// zone shares with the base, which changes the served snapshot in place
	// (#965); the draft writes copy the owner first.
	//
	//   role now      base signed, and   pass                                  signed throughout after
	//                 no cut lost
	//   not signing   any                none: the publish cannot sign         no
	//   signing       yes                scoped: the touched owners, forced;   yes
	//                                    the rest keep the base's signatures
	//   signing       no: the base is    full, unforced, over every owner,     yes
	//                 unsigned or        then the touched owners again,
	//                 unmarked, or a     forced (an unmarked base may hold
	//                 cut was lost       signatures of ours from before the
	//                                    zone was switched off, over contents
	//                                    a delta changed; the names below a
	//                                    lost cut carry none)
	//   (a whole zone, AXFR or file)     full, unforced                        yes
	//   (an incremental change)          signs what it stages                  only if it extends a signed snapshot
	//
	// "Signed throughout after" is what publishWorkingSetLocked records in the
	// snapshot it installs: the publish could sign (resolved signing material),
	// and ran the full pass, completed a scoped one (which only a signed base
	// gets), or extended a snapshot that was signed. A publish
	// that cannot sign, or any snapshot nobody has marked, counts as not signed;
	// that is the safe direction, and costs one full pass. SignZone, which
	// signs the whole working set itself and publishes without the full-pass
	// flag, marks nothing: the first delta after the pass that follows a policy
	// bind takes the full pass once, and that publish marks the snapshot.
	//
	// Scoped, not wholesale, when the replacement is an applied IXFR delta on a
	// signed base: materializeForIxfr deep-copied exactly the owners the delta
	// reached and SHARES the rest with the base, and a full pass would stage --
	// and therefore cloneOwner -- every owner it walked, re-materialising the
	// whole zone for a two-record change. See wsSignOwners.
	var changed map[string]bool
	if new_zd != nil && new_zd.ixfrDerived && new_zd.ixfrTouched != nil {
		changed = ixfrChangedOwners(new_zd)
	}
	switch {
	case !zd.signsItsOwnContent():
		zd.wsNeedsFullSign, zd.wsSignOwners = false, nil
	case changed != nil && ixfrScopedPassHolds(zd.ZoneName, new_zd):
		zd.wsNeedsFullSign, zd.wsSignOwners = false, changed
	case changed != nil:
		zd.wsNeedsFullSign, zd.wsSignOwners = true, changed
	default:
		zd.wsNeedsFullSign, zd.wsSignOwners = true, nil
	}
	before := zd.snapshot.Load()
	zd.publishWorkingSetLocked(zd.generation.Load(), false)

	// Compact the journal the overlay read, under the lock it was read under.
	// Only when the publish took the content: it installed it, or an open
	// transaction holds it staged (a zone created held, at its first load).
	// After a refused publish the zone serves what it served before, and the
	// journal is left as it was for the next full replacement.
	if overlay != nil && (zd.snapshot.Load() != before || (zd.workingSet != nil && zd.txHeldLocked())) {
		zd.compactOverlayJournalLocked(overlay)
	}

	// Only advertise the zone as Ready once a snapshot actually exists. If the
	// publish was dropped (zone no longer live / generation guard), leaving
	// Ready=true with snapshot==nil would let a query dereference a nil apex
	// (M2). Gate Ready on a real published snapshot.
	if !firstLoad && zd.snapshotContentIsServableLocked(zd.snapshot.Load()) {
		zd.Ready = true
		zd.Status = ZoneStatusReady
	}
	return nil
}

// signingMaterial is one publish's signing context: the active keys and the TTL
// clamp, resolved ONCE at the top of publishWorkingSetLocked and handed to every
// step that signs.
//
// A nil *signingMaterial means "this publish cannot sign" -- either the zone
// does not sign its own content, or its keys cannot be resolved yet because the
// policy has not bound. Every signing step stands down on nil rather than
// deciding for itself.
//
// Resolving once is not just tidiness. Three helpers used to test
// zd.DnssecPolicy == nil independently -- the SOA re-sign, the NSEC restitch and
// the ZONEMD gate -- and each therefore skipped on a RESTART, where the policy
// is nil but the keys exist. A zone would then flip Ready with a signed apex SOA
// and no denial chain at all: signed positive answers, absent negative ones.
// One resolution, one answer, no way for the steps to disagree.
//
// It also fixes the shape problem in zonemdSignableLocked, which runs before the
// restitch (its answer decides whether the apex NSEC bitmap lists ZONEMD) and so
// cannot call EnsureActiveDnssecKeys itself -- that is not a predicate, it mints
// a zone's first keys as a side effect.
type signingMaterial struct {
	dak   *DnssecKeys
	clamp *ClampParams
}

// resolveSigningMaterialLocked resolves this publish's signing context.
//
// (nil, nil) means the publish cannot sign and that is ordinary: the zone does
// not sign its own content, must not originate it, or is a brand-new zone whose
// policy has not bound and whose keys therefore cannot be minted yet.
// (nil, err) means resolution genuinely failed and the publish must be refused.
//
// Two conditions produce (nil, nil), and the order they are tested in matters.
//
// An earlier revision made ErrDnssecPolicyNotBound the sole distinction, on the
// grounds that a restart has a nil policy AND usable keys and so must not be
// skipped by a pointer test. That was implemented, and it signed a lab zone into
// five-minute signatures: keys resolving says nothing about whether there is a
// policy to give the signatures a lifetime. The policy pointer is therefore
// tested FIRST, and the restart is made safe by deferring rather than skipping
// -- signOnceAfterPolicyBind signs it in the same load.
//
// A consequence worth knowing before trying to test it: that guard preempts the
// only condition under which EnsureActiveDnssecKeys raises the sentinel
// (sign.go, "no KSK or no real ZSK, AND a nil policy"), so the errors.Is arm
// below is unreachable today. It stays as a backstop. The behaviour it would
// implement is pinned through the guard instead, by
// TestPublishTreatsAnUnboundPolicyAsNotYetRatherThanAFault and three others.
func (zd *ZoneData) resolveSigningMaterialLocked() (*signingMaterial, error) {
	if !zd.signsItsOwnContent() || !zoneMayOriginateContent(zd) {
		return nil, nil
	}
	// An UNBOUND policy means this publish cannot sign, however resolvable the
	// keys are. Signing anyway is what produced the regression this guard
	// exists for: sigValiditySeconds(nil) returns 0, sigLifetime turns 0 into
	// FIVE MINUTES, and a zone loaded before its policy binds gets a whole
	// zone's worth of RRSIGs that expire in five minutes -- which nothing on
	// the normal path renews, because the policy sync's Branch 1 rebinds
	// without re-signing.
	//
	// The keys-not-the-pointer rule still holds for what it was written for:
	// the RESTART case must not be silently skipped. It is not skipped, it is
	// deferred by a few steps -- signOnceAfterPolicyBind signs the zone as soon
	// as the sync binds the policy, which is the same load. Until then the zone
	// publishes unsigned and stays not Ready, so nothing can see it.
	if zd.DnssecPolicy == nil {
		return nil, nil
	}
	// No KeyDB, nothing to resolve from. Matches what zonemdSignableLocked has
	// always said (`DnssecPolicy != nil && KeyDB != nil`) and is load-bearing
	// rather than defensive: the KeyDB accessors do not guard their receiver all
	// the way down -- loadDnssecKeysFromDB dereferences it -- so reaching them
	// with nil is a SIGSEGV in the publish path. The old DnssecPolicy == nil
	// test happened to shield this; the corrected predicate does not, so the
	// guard has to be explicit.
	if zd.KeyDB == nil {
		return nil, nil
	}
	// zdLocked=true: we hold zd.mu, and the resolution must not re-enter it.
	dak, err := zd.EnsureActiveDnssecKeys(zd.KeyDB, true)
	switch {
	case errors.Is(err, ErrDnssecPolicyNotBound):
		return nil, nil
	case errors.Is(err, ErrKeyGenerationDeferred) && !zd.Ready:
		// The zone's key lifecycle owner (KeyLifecycleOwner) has not released
		// a signing key of every role, and tdns mints none beside its keys.
		// On a zone that has never served a signed version that is the same
		// "not yet" as an unbound policy: publish unsigned, stay not Ready,
		// and sign when a key is released.
		// On a Ready signing zone the same answer would publish an unsigned
		// version over a signed one, which is the C1 defect; there it is a
		// fault and the publish is refused below.
		return nil, nil
	case err != nil:
		return nil, fmt.Errorf("resolving signing keys: %w", err)
	}
	var clamp *ClampParams
	if zd.DnssecPolicy != nil {
		if clamp, err = ClampParamsForZone(zd.KeyDB, zd.ZoneName, zd.DnssecPolicy, time.Now()); err != nil {
			return nil, fmt.Errorf("resolving the TTL clamp: %w", err)
		}
	}
	return &signingMaterial{dak: dak, clamp: clamp}, nil
}

// signStagedScopeLocked signs the scope applyRefreshReplacementLocked staged:
// every authored owner after an AXFR or a file reload, or just the owners an
// inbound IXFR touched. No staged scope means nothing to do.
func (zd *ZoneData) signStagedScopeLocked(ctx context.Context, sm *signingMaterial) error {
	if sm == nil || (!zd.wsNeedsFullSign && zd.wsSignOwners == nil) {
		return nil
	}
	// force follows the scope, and the two arms genuinely differ.
	//
	// A wholesale replacement (AXFR, file reload) arrives with no RRSIGs of
	// ours on it, so "sign what is unsigned" signs all of it -- and force=false
	// is what keeps a refresh of an unchanged large zone from re-signing every
	// RRset in it on every pass.
	//
	// A delta does NOT arrive that way. It is applied onto the copy we already
	// signed, so an RRset the delta changed but did not EMPTY still carries our
	// RRSIG over its previous contents. SignRRset compares keytag and remaining
	// lifetime, never rdata: it sees a signature by an active key that is
	// nowhere near expiry and stands down, and the publish serves changed
	// records under a signature that does not cover them. A validator calls
	// that bogus, and nothing on the normal path repairs it -- the resigner
	// only revisits signatures approaching expiry, so the name stays bogus for
	// the whole signature lifetime.
	//
	// Forcing is affordable here precisely because the scope is small:
	// wsSignOwners is the delta's touched set, a handful of owners, not the
	// zone. It does mean the apex is re-signed on every inbound delta
	// (ixfrTouchedOwners always includes it), the apex DNSKEY with it.
	//
	//
	// Both set is a delta adopted by a zone that did not sign when the refresh
	// began (applyRefreshReplacementLocked): what is unsigned is signed first,
	// everywhere, and then what the delta touched is signed again by force,
	// because the snapshot it was applied onto may hold signatures of ours that
	// are no longer true of those owners.
	//
	// signNsec=false: restitchNsecLocked regenerates and signs the chain a few
	// lines below, so signing it here would be thrown away.
	if zd.wsNeedsFullSign {
		if _, _, err := zd.signWorkingSetLocked(ctx, sm.dak, sm.clamp, false, false, nil); err != nil {
			return err
		}
	}
	if zd.wsSignOwners != nil {
		_, _, err := zd.signWorkingSetLocked(ctx, sm.dak, sm.clamp, true, false, zd.wsSignOwners)
		return err
	}
	return nil
}

// refuseUnsignableWorkingSetLocked drops a publish whose content could not be
// signed, keeping the previous snapshot on the wire.
//
// DnssecError, which is service-impacting (enums.go): the zone renders as an
// ERROR and the query, NOTIFY and UPDATE handlers refuse. That is deliberate. A
// signed zone whose signing is broken IS broken, and saying so is better than
// quietly serving an ageing snapshot while the operator believes all is well.
// The last good version stays published either way -- refusing the swap is what
// guarantees that -- but the zone does not pretend to be healthy.
//
// Note the contrast with refuseUnrepairableChainLocked below, which records a
// warning for a structurally similar refusal. The severities genuinely differ:
// an unrepairable chain is a defect in derived data, an unsignable zone means
// this server can no longer produce the signatures its own configuration says
// it must.
// clearQueuedPublishAfterRefusalLocked stops the publisher spinning on a
// publish that has just been refused.
//
// The refusal helpers restore the serial and leave the working set staged, on
// purpose: the change is not lost and a later publish retries it. But they left
// publishQueued set and lastPublish untouched, and runPublisher republishes
// whenever publishQueued is set and the cadence has elapsed -- which it has,
// because lastPublish never moved. So a zone that cannot sign was re-attempting
// the same doomed publish as fast as the publisher could take zd.mu.
//
// The queue flag goes and the clock moves, so the retry waits out the
// configured cadence like any other. The working set stays exactly where it is.
func (zd *ZoneData) clearQueuedPublishAfterRefusalLocked() {
	zd.publishQueued = false
	zd.publishUrgent = false
	zd.lastPublish = time.Now()
}

func (zd *ZoneData) refuseUnsignableWorkingSetLocked(prevSerial uint32, err error) {
	zd.CurrentSerial = prevSerial
	zd.clearQueuedPublishAfterRefusalLocked()
	lg.Error("publish: refusing to publish unsigned content for a zone that signs"+
		" its own; the previous snapshot is still being served and the change"+
		" remains staged", "zone", zd.ZoneName, "error", err)
	zd.setErrorLocked(DnssecError,
		"the refreshed zone could not be signed, so it was not published: %v", err)
}

// refuseUnrepairableChainLocked abandons a publish whose NSEC chain could not
// be repaired. Runs with zd.mu HELD, which is the whole reason it exists as a
// function: the obvious spelling of this -- zd.SetError -- takes zd.mu itself
// and deadlocks the publish it is trying to report on.
//
// Serving a zone whose chain does not describe it is the failure this path
// exists to prevent, and a secondary cannot repair it: having no private key,
// it answers denial from whatever chain it was handed. So the previous
// snapshot goes on being served, which is at least self-consistent, and the
// change stays staged in the working set for the next publish to retry.
//
// The serial is rolled back with it. It was advanced before the repair ran,
// and leaving it advanced would have publishSync report a serial to its caller
// that no snapshot carries and no secondary will ever be offered.
func (zd *ZoneData) refuseUnrepairableChainLocked(prevSerial uint32, err error) {
	zd.CurrentSerial = prevSerial
	zd.clearQueuedPublishAfterRefusalLocked()
	lg.Error("publish: refusing to publish, because the NSEC chain could not be"+
		" repaired to describe this zone; the previous snapshot is still being"+
		" served and the change remains staged",
		"zone", zd.ZoneName, "error", err)
	zd.setErrorLocked(DnssecPolicyWarning,
		"the NSEC chain could not be repaired, so the zone was not published: %v", err)
}

func (zd *ZoneData) buildSnapshotLocked(serial uint32, data map[string]*OwnerData, signalSynth map[string]*core.RRset) *zoneSnapshot {
	apex := apexFromSnapshotData(zd, data)
	return &zoneSnapshot{
		Serial:      serial,
		SOA:         soaFromApex(serial, apex),
		Apex:        apex,
		Data:        data,
		signalSynth: cloneSignalSynth(signalSynth),
		IxfrChain:   copyIxfrChain(zd.IxfrChain),
		// Derived from data rather than stored beside it, so it cannot go
		// stale: every snapshot recomputes it from the owners it publishes.
		ents: entNamesFrom(zd.ZoneName, data),
	}
}

// setWorkingSetSOASerial writes serial into the working set's apex SOA, and
// reports whether that changed the serial the SOA carried.
func (zd *ZoneData) setWorkingSetSOASerial(serial uint32) bool {
	if zd.workingSet == nil {
		return false
	}
	apex := zd.workingSet[zd.ZoneName]
	if apex == nil {
		return false
	}
	rs := cloneRRset(apex.RRtypes.GetOnlyRRSet(dns.TypeSOA))
	if len(rs.RRs) == 0 {
		return false
	}
	soa, ok := rs.RRs[0].(*dns.SOA)
	if !ok {
		return false
	}
	changed := soa.Serial != serial
	soa.Serial = serial
	// Stage into a cloned apex owner rather than writing through the shared
	// snapshot store — the previous in-place Set tore concurrent readers.
	zd.cloneOwner(zd.ZoneName).RRtypes.Set(dns.TypeSOA, rs) // mutator-ok: the new serial, into the working set's own apex (cloneOwner)
	return changed
}

// dropWorkingSetSOASignaturesLocked removes the RRSIGs from the working set's
// apex SOA. See the call in publishWorkingSetLocked.
func (zd *ZoneData) dropWorkingSetSOASignaturesLocked() {
	if zd.workingSet == nil {
		return
	}
	apex := zd.workingSet[zd.ZoneName]
	if apex == nil {
		return
	}
	rs := cloneRRset(apex.RRtypes.GetOnlyRRSet(dns.TypeSOA))
	if len(rs.RRSIGs) == 0 {
		return
	}
	rs.RRSIGs = nil
	zd.cloneOwner(zd.ZoneName).RRtypes.Set(dns.TypeSOA, rs) // mutator-ok: the unsigned SOA, into the working set's own apex (cloneOwner)
}

func (zd *ZoneData) publishNow(gen uint64) {
	zd.mu.Lock()
	defer zd.mu.Unlock()
	zd.publishLocked(gen)
}

// InstallInitialSnapshot builds the first published snapshot from the fully
// initialized zone data (after the OnFirstLoad callbacks) and marks the
// zone genuinely servable. Discharges the Ready=true "lie".
func (zd *ZoneData) InstallInitialSnapshot() {
	zd.startPublisher()
	zd.mu.Lock()
	defer zd.mu.Unlock()

	// This installs a snapshot outside the publish path, so the hold that
	// publishWorkingSetLocked enforces has to be repeated here: a zone with an
	// open transaction (zone_tx.go) gets its first snapshot from the commit.
	if zd.txHeldLocked() {
		lg.Error("InstallInitialSnapshot: the zone has an open transaction; its snapshot comes with the commit",
			"zone", zd.ZoneName, "open", len(zd.tx.open))
		return
	}
	// A zone created held takes every snapshot from a publish of its working
	// set, never from here. zd.Data is the creation's template, SOA and NS
	// alone; the zone's content lives in its working set and its snapshots.
	// Before the first snapshot (after a first content that could not be
	// signed, the zone has no hold and no snapshot until a signing pass or a
	// repeated commit installs it) this would install the partial zone the
	// transaction exists to hide. After it, it would put the template back over
	// the zone's content.
	if zd.tx.createdHeld {
		lg.Error("InstallInitialSnapshot: the zone was created held; its snapshots come from publishes",
			"zone", zd.ZoneName, "published", zd.snapshot.Load() != nil)
		return
	}

	data := snapshotMapFromData(zd.Data)
	if apexFromSnapshotData(zd, data) == nil {
		// zd.Data carries no apex. Two cases:
		//   1. The load path (initialLoadZone -> applyRefreshReplacementLocked)
		//      already published a valid snapshot and left zd.Data empty; here
		//      InstallInitialSnapshot's only job is to mark the zone Ready. Do NOT
		//      overwrite the good snapshot with an apex-less one — just flip Ready.
		//   2. There is also no valid snapshot: genuinely nothing to serve (e.g.
		//      an empty rebuild during reload). Refuse and leave the zone not
		//      Ready — marking a zone with a nil apex/SOA Ready is exactly what
		//      crashed readers (GetSOA -> nil).
		if cur := zd.snapshot.Load(); cur != nil && cur.SOA != nil {
			zd.markReadyIfServableLocked(cur)
			return
		}
		lg.Error("InstallInitialSnapshot: no apex in data and no valid snapshot; zone left not Ready", "zone", zd.ZoneName)
		return
	}
	// This is a re-baseline from zd.Data outside the publish path: a new
	// IXFR epoch by definition (no delta links the previous snapshot to it).
	zd.IxfrChain = nil
	snap := zd.buildSnapshotLocked(zd.CurrentSerial, data, nil)
	snap.prepareDenialIndex()
	// Counted if zd.Data came from the zone parser (CreateAutoZone reads its
	// template that way); content built any other way is not counted.
	snap.records = zd.inRecords
	zd.snapshot.Store(snap)
	zd.markReadyIfServableLocked(snap)
}

// markReadyIfServableLocked flips a zone to Ready on a snapshot that qualifies,
// and notifies downstreams ONLY if this call is what flipped it.
//
// Both halves matter. A signing zone must not become Ready on a snapshot with an
// unsigned apex SOA -- Ready is what makes queries answerable (GetOwner) and
// transfers possible, so publishing an unsigned first snapshot is only safe
// while the flag is false.
//
// And the notify has to be conditional, because publishWorkingSetLocked flips
// Ready too. On a restart the refresh publish signs, flips and notifies before
// this ever runs; emitting again here would be a second NOTIFY for one serial.
// The case that still needs it is a first load whose policy sync BACKFILLS:
// that publish was pre-Ready and silent, the backfill re-signs nothing and
// publishes nothing, so without this the zone serves a new serial no downstream
// is told about.
func (zd *ZoneData) markReadyIfServableLocked(snap *zoneSnapshot) {
	if zd.Ready || !zd.snapshotContentIsServableLocked(snap) {
		return
	}
	zd.Ready = true
	zd.Status = ZoneStatusReady
	zd.notifyIfServableLocked(snap)
}

func (zd *ZoneData) startPublisher() {
	zd.publisherOnce.Do(func() {
		zd.publishWake = make(chan struct{}, 1)
		zd.publishStop = make(chan struct{})
		zd.publishDone = make(chan struct{})
		go zd.runPublisher()
	})
}

// stopPublisher terminates the per-zone publisher goroutine started by
// startPublisher. Safe to call at most once; a no-op if the publisher never
// started. Callers that remove or replace a zone should call this so the
// goroutine does not stay parked on publishWake forever.
func (zd *ZoneData) stopPublisher() {
	zd.publishStopOnce.Do(func() {
		if zd.publishStop != nil {
			close(zd.publishStop)
		}
	})
}

// stopZonePublisher stops the per-zone publisher goroutine for the zone
// currently registered under name (if any), so it does not leak when the zone is
// removed from the Zones registry.
func stopZonePublisher(name string) {
	if zd, ok := Zones.Get(name); ok && zd != nil {
		zd.stopPublisher()
	}
}

func (zd *ZoneData) wakePublisher() {
	select {
	case zd.publishWake <- struct{}{}:
	default:
	}
}

// joinPublisher waits for the publisher goroutine to have returned after
// stopPublisher, so that nothing it was running, an after-publish action
// included, outlives the caller. Not from the publisher itself.
func (zd *ZoneData) joinPublisher() {
	zd.mu.Lock()
	done := zd.publishDone
	zd.mu.Unlock()
	if done != nil {
		<-done
	}
}

func (zd *ZoneData) runPublisher() {
	defer close(zd.publishDone)
	var timer *time.Timer
	var timerC <-chan time.Time
	for {
		select {
		case <-zd.publishStop:
			if timer != nil {
				timer.Stop()
			}
			return
		case <-zd.publishWake:
		case <-timerC:
		}
		if timer != nil {
			timer.Stop()
			timer = nil
			timerC = nil
		}

		for {
			zd.mu.Lock()
			if !zd.publishQueued {
				acts := zd.takeAfterPublishReadyLocked()
				zd.mu.Unlock()
				runAfterPublish(acts)
				break
			}
			urgent := zd.publishUrgent
			cadence := publishCadenceForZone(zd)
			since := time.Since(zd.lastPublish)
			if urgent || zd.lastPublish.IsZero() || since >= cadence {
				gen := zd.generation.Load()
				zd.publishLocked(gen)
				// The waiters were answered inside, with the journal's error
				// if it refused; left behind, the next update's applier would
				// read that error as its own.
				zd.wsPersistErr = nil
				acts := zd.takeAfterPublishReadyLocked()
				zd.mu.Unlock()
				runAfterPublish(acts)
				continue
			}
			wait := cadence - since
			acts := zd.takeAfterPublishReadyLocked()
			zd.mu.Unlock()
			runAfterPublish(acts)
			timer = time.NewTimer(wait)
			timerC = timer.C
			break
		}
	}
}

// takeAfterPublishReadyLocked hands over what a publish has made runnable.
// Caller holds zd.mu, and runs them after releasing it.
func (zd *ZoneData) takeAfterPublishReadyLocked() []func() {
	acts := zd.afterPublishReady
	zd.afterPublishReady = nil
	return acts
}

func runAfterPublish(acts []func()) {
	for _, f := range acts {
		f()
	}
}

// snapshotGeneration returns the live snapshot serial for tests.
func (zd *ZoneData) snapshotGeneration() uint32 {
	snap := zd.snapshot.Load()
	if snap == nil {
		return 0
	}
	return snap.Serial
}

func (zd *ZoneData) testPublishNow() {
	zd.publishNow(zd.generation.Load())
}

// ---------------------------------------------------------------------------
// The exported staging surface.
//
// Everything above is package-private: tdns's own writers reach the working set
// through the *Locked helpers under the zd.mu they already hold. A consumer in
// another package -- tdns-mp's combiner is the one this was built for -- cannot
// reach them, because embedding ZoneData does not promote unexported methods
// across a package boundary (the 2026-07-02 design's §9 assumed it did; see its
// dated amendment). What such a consumer gets instead is the surface below:
// one RRset at a time (StageRRset, StageDelete, StageOwnerDelete, then
// Publish), or one logical change at a time (StageBatch), which stages
// everything under one hold of zd.mu and publishes once.
//
// Both forms are DRAFT-AWARE. A draft is a ZoneData that holds content in Data
// and has published nothing: the scratch zone FetchFromUpstream and
// FetchFromFile hand to the OnZonePreRefresh callbacks, whose Data the refresh
// publish then consumes as its working set. Staging into a draft writes Data;
// staging into a live zone stages into the working set. In neither case does
// the served snapshot change before the next publish. The draft test is the
// same one ownerForAnalysis makes: no published snapshot.

// isDraftLocked reports whether the zone holds unpublished content in Data,
// the shape the pre-refresh callbacks receive. Caller holds zd.mu; a draft's
// mutex is uncontended, so taking it there costs nothing.
//
// A zone created held (zone_tx.go) has no snapshot either, and is NOT a draft:
// no refresh is coming to consume its Data, and once its working set has been
// seeded from Data a write to Data reaches nothing. It stages into the working
// set from creation on -- including after a first content that could not be
// signed, when it has neither a hold nor a snapshot.
func (zd *ZoneData) isDraftLocked() bool {
	return !zd.tx.createdHeld && zd.publishedSnapshot() == nil
}

// stageDraftRRsetLocked replaces one RRset of one owner in a draft's Data.
//
// The RRset is cloned, as it is for a live zone: the fresh-alloc rule holds for
// drafts too, because a caller's RRset may alias a store the caller keeps for
// itself (the combiner's contribution tables, for one) and would otherwise be
// shared with the snapshot the refresh is about to publish from this Data.
func (zd *ZoneData) stageDraftRRsetLocked(name string, rs core.RRset) {
	rrtype := rs.RRtype
	if rrtype == 0 && len(rs.RRs) > 0 {
		rrtype = rs.RRs[0].Header().Rrtype
	}
	rs.RRtype = rrtype
	if zd.Data == nil {
		zd.Data = core.NewNameMap[OwnerData]()
	}
	od, ok := zd.ownDraftOwnerLocked(name)
	if !ok {
		od = OwnerData{Name: name, RRtypes: NewRRTypeStore()}
	} else if od.RRtypes == nil {
		od.RRtypes = NewRRTypeStore()
	}
	od.RRtypes.Set(rrtype, cloneRRset(rs)) // mutator-ok: an owner the draft owns (ownDraftOwnerLocked), or a new owner's fresh store
	zd.Data.Set(name, od)                  // mutator-ok: the draft's own owner map, which no snapshot shares
}

// ownDraftOwnerLocked makes one owner of a draft the draft's own before a write
// reaches it, and returns the owner as Data then holds it.
//
// A draft built by an inbound IXFR (applyIxfrToScratch) deep-copied only the
// owners the delta touched. Every other owner shares its store and its NSEC
// with the snapshot being served (materializeForIxfr), so a write through it
// would change the served zone in place, at the old serial, and the outbound
// delta would never carry the change, because computeZoneDelta takes a shared
// store for an untouched one (#965). Such an owner is deep-copied here, once,
// as materializeForIxfr would have, and joins ixfrTouched, so the publish
// signs it (wsSignOwners). A name the draft does not hold joins too: a new
// owner needs signing as much as a changed one.
//
// Any other draft -- a zone file, an AXFR, an IXFR whose touched set is nil
// because it copied everything -- shares nothing with the snapshot, and its
// owners are returned as they are.
func (zd *ZoneData) ownDraftOwnerLocked(name string) (OwnerData, bool) {
	od, ok := zd.Data.Get(name)
	if !zd.ixfrDerived || zd.ixfrTouched == nil {
		return od, ok
	}
	key := core.CanonicalizeName(name)
	if zd.ixfrTouched[key] {
		return od, ok
	}
	zd.ixfrTouched[key] = true
	if !ok {
		return od, false
	}
	nod := OwnerData{Name: od.Name, RRtypes: NewRRTypeStore()}
	if od.RRtypes != nil {
		for _, t := range od.RRtypes.Keys() {
			if rs, ok := od.RRtypes.Get(t); ok {
				nod.RRtypes.Set(t, cloneRRset(rs)) // mutator-ok: the fresh store of the owner's deep copy
			}
		}
	}
	nod.NSEC = cloneRRset(od.NSEC)
	zd.Data.Set(name, nod) // mutator-ok: the draft's own owner map, which no snapshot shares
	return nod, true
}

// stageDraftDeleteLocked removes one RRset of one owner from a draft's Data.
// An absent owner is left absent: deleting a type from a name that is not
// there must not bring the name into existence.
func (zd *ZoneData) stageDraftDeleteLocked(name string, rrtype uint16) {
	if zd.Data == nil {
		return
	}
	od, ok := zd.Data.Get(name)
	if !ok || od.RRtypes == nil {
		return
	}
	// Nothing to delete is no write: the owner stays shared and untouched,
	// so a signing secondary does not re-sign what did not change.
	if _, ok := od.RRtypes.Get(rrtype); !ok {
		return
	}
	od, _ = zd.ownDraftOwnerLocked(name)
	// RRtypes is a pointer shared with the stored value, so the delete lands
	// in Data without a Set.
	od.RRtypes.Delete(rrtype) // mutator-ok: an owner the draft owns (ownDraftOwnerLocked)
}

// stageDraftOwnerDeleteLocked removes an owner from a draft's Data.
func (zd *ZoneData) stageDraftOwnerDeleteLocked(name string) {
	if zd.Data == nil {
		return
	}
	zd.Data.Remove(name)
}

// StageRRset replaces one RRset of one owner in the zone's next content.
//
// On a zone with a published snapshot it stages into the working set under
// zd.mu, cloning rs; the change is served by the next publish (Publish, or a
// StageBatch that reports a change, or any other writer's publish). On a draft
// -- a zone that holds content in Data and has published nothing, which is
// what the OnZonePreRefresh callbacks receive -- it writes Data, which the
// refresh publish consumes. Either way the served snapshot is untouched until
// the next publish.
//
// One call is one lock hold. A logical change that stages several RRsets and
// must publish exactly once belongs in StageBatch, where a refresh of the same
// zone cannot interleave between two of its writes.
func (zd *ZoneData) StageRRset(name string, rs core.RRset) {
	rs = onceEach(rs)
	zd.mu.Lock()
	defer zd.mu.Unlock()
	if zd.isDraftLocked() {
		zd.stageDraftRRsetLocked(name, rs)
		return
	}
	zd.stageRRsetLocked(name, rs)
}

// StageDelete removes one RRset of one owner from the zone's next content.
// Draft-aware like StageRRset. An owner that is not there stays not there. An
// owner whose last RRset this removes is NOT removed with it: that is
// StageOwnerDelete's job, and a caller that leaves such an owner behind
// publishes it as an empty name.
func (zd *ZoneData) StageDelete(name string, rrtype uint16) {
	zd.mu.Lock()
	defer zd.mu.Unlock()
	if zd.isDraftLocked() {
		zd.stageDraftDeleteLocked(name, rrtype)
		return
	}
	if zd.stagedOwner(name) == nil {
		return
	}
	zd.stageDeleteLocked(name, rrtype)
}

// StageOwnerDelete removes an owner, and everything under it, from the zone's
// next content. Draft-aware like StageRRset. This is what a caller uses when
// the last RRtype of a name goes: an owner left in the working set with no
// RRsets would publish as an empty name (compare the stageOwnerDeleteLocked
// callers in nsec_restitch.go).
func (zd *ZoneData) StageOwnerDelete(name string) {
	zd.mu.Lock()
	defer zd.mu.Unlock()
	if zd.isDraftLocked() {
		zd.stageDraftOwnerDeleteLocked(name)
		return
	}
	zd.stageOwnerDeleteLocked(name)
}

// Publish asks the gate for what is staged: an idle zone publishes in the
// caller and the response carries the new serial (one serial, one snapshot,
// one IXFR delta, one NOTIFY); a busy zone's publish is the gate's, at the
// next cadence, and the response says so with the serial unchanged; a held
// zone publishes nothing until its commit; a publish refused in the caller
// says why. It bumps nothing of its own: with nothing staged there is nothing
// to publish, and the response says that too. The operator's bump
// (BumpSerial) is the immediate call, and the one that bumps regardless.
func (zd *ZoneData) Publish() (BumperResponse, error) {
	resp := BumperResponse{Zone: zd.ZoneName}
	zd.mu.Lock()
	defer zd.mu.Unlock()
	resp.OldSerial, resp.NewSerial = zd.CurrentSerial, zd.CurrentSerial
	if zd.workingSet == nil && !zd.txHeldLocked() {
		resp.Msg = fmt.Sprintf("zone %s: nothing staged, nothing to publish", zd.ZoneName)
		return resp, nil
	}
	errBefore := zd.ErrorMsg
	switch zd.publishOrQueueLocked(zd.generation.Load(), false) {
	case publishedHere:
		resp.NewSerial = zd.CurrentSerial
	case publishRefused:
		resp.Msg = zd.publishRefusalErrorLocked(errBefore).Error()
	case publishHeld:
		// Asked, and stopped by the hold, which counts it; the commit that
		// closes the hold carries what is staged.
		resp.Msg = fmt.Sprintf("zone %s is held by an open transaction; nothing published until its commit", zd.ZoneName)
	case publishQueued:
		resp.Msg = fmt.Sprintf("zone %s: staged; the gate publishes it at the next cadence", zd.ZoneName)
	}
	return resp, nil
}

// StopPublisher terminates the zone's coalescing publisher goroutine, the one
// InstallInitialSnapshot and requestPublish start. For harnesses outside this
// package that build zones by hand (ReadZoneData, InstallInitialSnapshot) and
// would otherwise leak one goroutine per zone; a zone removed through the
// registry has it done for it. Safe to call more than once.
func (zd *ZoneData) StopPublisher() {
	zd.stopPublisher()
}

// Stager is what StageBatch hands its callback: staged writes, and reads of
// the zone's NEXT content, all under the zd.mu the batch holds.
type Stager interface {
	// RRset returns one RRset of the zone's next content -- the served content
	// plus whatever this batch has staged so far -- or nil when the owner or
	// the type is absent. On a live zone that means the working set, seeded
	// from the published snapshot on the first read if nothing was pending
	// (the working set is nil between publishes); on a draft it means Data.
	//
	// The result is a COPY. Edit it and hand it back through SetRRset; nothing
	// reachable from the served snapshot is reachable through it.
	RRset(name string, rrtype uint16) *core.RRset
	// Types lists the RR types an owner has in the zone's next content, nil
	// when the owner is absent. For "delete the owner when its last type
	// goes": after Delete, an owner with no types left is one DeleteOwner
	// should remove, or it publishes as an empty name.
	Types(name string) []uint16
	// SetRRset replaces one RRset of one owner: StageRRset, inside the batch.
	SetRRset(name string, rs core.RRset)
	// Delete removes one RRset of one owner: StageDelete, inside the batch. A
	// name with nothing left must be removed with DeleteOwner, or it
	// publishes as an empty owner.
	Delete(name string, rrtype uint16)
	// DeleteOwner removes an owner and everything under it: StageOwnerDelete,
	// inside the batch.
	DeleteOwner(name string)
}

// batchStager is the Stager StageBatch hands out. draft is decided once, when
// the batch starts, and every call goes to the matching branch.
type batchStager struct {
	zd    *ZoneData
	draft bool
}

func (s *batchStager) RRset(name string, rrtype uint16) *core.RRset {
	var od *OwnerData
	if s.draft {
		if s.zd.Data == nil {
			return nil
		}
		found, ok := s.zd.Data.Get(name)
		if !ok {
			return nil
		}
		od = &found
	} else {
		od = s.zd.stagedOwner(name)
	}
	if od == nil || od.RRtypes == nil {
		return nil
	}
	rs, ok := od.RRtypes.Get(rrtype)
	if !ok {
		return nil
	}
	out := cloneRRset(rs)
	return &out
}

func (s *batchStager) Types(name string) []uint16 {
	var od *OwnerData
	if s.draft {
		if s.zd.Data == nil {
			return nil
		}
		found, ok := s.zd.Data.Get(name)
		if !ok {
			return nil
		}
		od = &found
	} else {
		od = s.zd.stagedOwner(name)
	}
	if od == nil || od.RRtypes == nil {
		return nil
	}
	return od.RRtypes.Keys()
}

func (s *batchStager) SetRRset(name string, rs core.RRset) {
	rs = onceEach(rs)
	if s.draft {
		s.zd.stageDraftRRsetLocked(name, rs)
		return
	}
	s.zd.stageRRsetLocked(name, rs)
}

func (s *batchStager) Delete(name string, rrtype uint16) {
	if s.draft {
		s.zd.stageDraftDeleteLocked(name, rrtype)
		return
	}
	if s.zd.stagedOwner(name) == nil {
		return
	}
	s.zd.stageDeleteLocked(name, rrtype)
}

func (s *batchStager) DeleteOwner(name string) {
	if s.draft {
		s.zd.stageDraftOwnerDeleteLocked(name)
		return
	}
	s.zd.stageOwnerDeleteLocked(name)
}

// stagingSave is what a zone's working set held before a writer began staging,
// so that a writer that fails part-way can be unwound without dropping somebody
// else's staged work along with its own. Staging replaces an owner with a clone
// before it changes it (cloneOwner), so a copy of the map is enough. The common
// case is nothing: the working set is nil between publishes, and restoring nil
// is what discards the failed writer's changes.
type stagingSave struct {
	workingSet    map[string]*OwnerData
	wsSignalSynth map[string]*core.RRset
	wsRecordShift int64
}

// saveStagingLocked records what the working set holds now. The caller holds
// zd.mu.
func (zd *ZoneData) saveStagingLocked() stagingSave {
	return stagingSave{workingSet: maps.Clone(zd.workingSet), wsSignalSynth: zd.wsSignalSynth,
		wsRecordShift: zd.wsRecordShift}
}

// restoreStagingLocked puts the working set back as saveStagingLocked found it.
// The caller holds zd.mu.
func (zd *ZoneData) restoreStagingLocked(s stagingSave) {
	zd.workingSet = s.workingSet
	zd.wsSignalSynth = s.wsSignalSynth
	zd.wsRecordShift = s.wsRecordShift
}

// StageBatch runs fn with zd.mu held and publishes once, through the same
// path as Publish, if fn reports a change. On a draft it writes Data and
// publishes nothing: the refresh publish that consumes the draft is the
// publish.
//
// This is the form for a logical change of several RRsets -- a combiner pass
// over a zone, say -- that must cost exactly one serial. The per-call Stage*
// functions take and drop zd.mu per call, so a refresh of the same zone can
// land between two of them, replace the working set and publish on its own;
// the trailing Publish then republishes content the refresh already served,
// one serial later. Under StageBatch the refresh waits for zd.mu instead.
//
// fn MUST NOT call anything that takes zd.mu -- GetOwner and the other served
// readers included, since the lock is not re-entrant. Read the next content
// through the Stager it is given. Copy whatever else it needs out of the
// caller's own structures BEFORE the batch, under those structures' locks, so
// the callback takes no locks at all.
//
// A batch whose callback returns an error publishes nothing, and on a live
// zone its writes are unwound: the working set is put back to what it was when
// the batch started (nil, in the common case), so nothing the callback staged
// before failing can ride out on a later publish. On a draft the writes made
// before the error stay in Data; a callback on a draft that can fail part-way
// must undo its own writes.
//
// The response carries the serials before and after. NewSerial == OldSerial
// means this call published nothing: no change reported, a draft, a publish
// the zone refused (an apex-less or unsignable working set, which is logged),
// or a busy zone, where the batch is staged and the gate's publish carries it
// at the next cadence, with its own serial.
func (zd *ZoneData) StageBatch(fn func(s Stager) (changed bool, err error)) (BumperResponse, error) {
	resp := BumperResponse{Zone: zd.ZoneName}
	if fn == nil {
		resp.Error = true
		resp.ErrorMsg = "StageBatch: nil callback"
		return resp, fmt.Errorf("StageBatch: zone %s: nil callback", zd.ZoneName)
	}
	zd.mu.Lock()
	defer zd.mu.Unlock()
	resp.OldSerial = zd.CurrentSerial
	resp.NewSerial = zd.CurrentSerial

	draft := zd.isDraftLocked()
	s := &batchStager{zd: zd, draft: draft}

	var saved stagingSave
	if !draft {
		saved = zd.saveStagingLocked()
	}

	changed, err := fn(s)
	if err != nil {
		if !draft {
			zd.restoreStagingLocked(saved)
		}
		resp.Error = true
		resp.ErrorMsg = err.Error()
		return resp, fmt.Errorf("StageBatch: zone %s: %w", zd.ZoneName, err)
	}
	if draft {
		return resp, nil
	}
	if !changed {
		// The reads may have seeded a working set from the snapshot; a bare
		// one is dropped so the zone is not left looking as though it has a
		// pending change (see dropBareWorkingSetLocked for why that matters).
		zd.dropBareWorkingSetLocked()
		return resp, nil
	}
	errBefore := zd.ErrorMsg
	switch zd.publishOrQueueLocked(zd.generation.Load(), false) {
	case publishedHere:
		resp.NewSerial = zd.CurrentSerial
	case publishRefused:
		resp.Msg = zd.publishRefusalErrorLocked(errBefore).Error()
	}
	return resp, nil
}
