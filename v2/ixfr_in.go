/*
 * Copyright (c) 2026 Johan Stenstam, johani@johani.org
 *
 * Inbound IXFR (RFC 1995), the client side: parse a difference sequence and
 * apply it to the copy we hold. Project C2, per
 * docs/2026-07-25-inbound-ixfr-plan.md.
 *
 * The one invariant everything here serves (§1 of that plan): AXFR fallback is
 * always available and IXFR-in is never a correctness dependency. Every doubt
 * -- a malformed stream, a non-contiguous serial, a delete that does not match,
 * an RRset left unsigned -- resolves to an error, and the caller re-pulls a
 * full zone. The worst case of a bug in this file is a wasteful transfer, never
 * a corrupt local zone.
 */
package tdns

import (
	"fmt"

	core "github.com/johanix/tdns/v2/core"
	"github.com/johanix/tdns/v2/xfr"
	"github.com/miekg/dns"
)

// ixfrRemovesDelegation reports whether the content being adopted has lost a
// delegation cut the base had: an owner below the apex that held an NS RRset in
// the base holds none in after. The names below such a cut stop being occluded
// and become the zone's own data, which a signing pass scoped to the touched
// owners does not reach, since nothing names them; and they were skipped when
// the base was signed, so they carry no signatures. A cut whose NS RRset changed
// and is not empty is still a cut.
//
// It reads the content, not the paths that produced it: the wire delta, a
// pre-refresh callback's draft writes (StageDelete, StageOwnerDelete,
// StageRRset, StageBatch, a write straight into Data) and anything added later
// all end in the incoming zone's Data, and this compares that with the base. It
// asks every owner of the base, not only the touched ones: a draft owner delete
// does not join ixfrTouched. One pass over the base's owners, read-only, which
// is cheaper than the delegation survey the signing pass makes of every name.
func ixfrRemovesDelegation(zoneName string, base *zoneSnapshot, after *core.NameMap[OwnerData]) bool {
	hasNS := func(od *OwnerData) bool {
		if od == nil || od.RRtypes == nil {
			return false
		}
		rs, ok := od.RRtypes.Get(dns.TypeNS)
		return ok && len(rs.RRs) > 0
	}
	for name, od := range base.Data {
		if core.EqualNames(name, zoneName) || !hasNS(od) {
			continue
		}
		nod, ok := after.Get(name)
		if !ok || !hasNS(&nod) {
			return true
		}
	}
	return false
}

// ixfrScopedPassHolds reports whether the adoption of an IXFR-derived
// replacement may sign only the owners that changed (ixfrChangedOwners): the
// snapshot the delta was built on is signed throughout, and the content being
// adopted has lost none of its delegation cuts (ixfrRemovesDelegation). Asked
// at the adoption, after the pre-refresh callbacks have had their say, of the
// incoming zone's content as it is then.
func ixfrScopedPassHolds(zoneName string, newZd *ZoneData) bool {
	base := newZd.ixfrBase
	return base != nil && base.signed && !ixfrRemovesDelegation(zoneName, base, newZd.Data)
}

// ixfrChangedOwners is the set of owners the adoption of an IXFR-derived
// replacement must sign again: the ones the delta touched (ixfrTouched), and
// every other owner of the content being adopted that is not the base's own.
// An owner is the base's own when the incoming zone holds the very store the
// base holds, which is how materializeForIxfr leaves every owner the delta did
// not reach; one the incoming zone holds under another store was added or
// replaced, by the delta or by a pre-refresh callback that wrote Data directly,
// and has to be signed whether or not anything recorded it in ixfrTouched.
// ixfrTouched is a hint to the walk; the content decides.
//
// What it does not ask, and why:
//   - Owners the incoming zone lacks. Nothing is signed at a name that is gone;
//     the chain is repaired for it by the restitch, which diffs the zone being
//     published against the one served; and a removed delegation cut is the
//     other rule's business (ixfrRemovesDelegation).
//   - A write through a store the incoming zone shares with the base. That
//     changes the served snapshot in place, which nothing may do (#965); the
//     draft writes (StageRRset and the rest) copy the owner first, and a
//     callback that goes around them is outside the contract, and cannot be
//     seen from here.
//   - OwnerData.NSEC and the RRSIGs. They are derived: the restitch rewrites the
//     chain for the names that changed and their neighbours and signs it, and
//     the forced pass over the owners returned here replaces the RRSIGs of their
//     RRsets. Nothing outside the signer authors either.
//
// Read-only, one pass over the incoming zone's owners, comparing a pointer.
func ixfrChangedOwners(newZd *ZoneData) map[string]bool {
	changed := make(map[string]bool, len(newZd.ixfrTouched))
	for name := range newZd.ixfrTouched {
		changed[name] = true
	}
	base := newZd.ixfrBase
	if base == nil || newZd.Data == nil {
		return changed
	}
	newZd.Data.IterCb(func(name string, od OwnerData) {
		if b := base.Data[name]; b == nil || b.RRtypes != od.RRtypes {
			changed[name] = true
		}
	})
	return changed
}

// applyIxfrToScratch turns a collected difference stream into a ready-to-swap
// scratch zone, or refuses.
//
// Every refusal here is the caller's cue to re-pull a full zone from the SAME
// upstream: the primary answered, we simply could not use what it said.
func (zd *ZoneData) applyIxfrToScratch(newZd *ZoneData, rrs []dns.RR) error {
	snap := zd.publishedSnapshot()
	if snap == nil {
		// The attempt predicate checks this, so reaching here means the
		// snapshot went away mid-refresh. Not an error worth a stack trace --
		// just fall back.
		return fmt.Errorf("ixfr %s: no published snapshot to apply a delta onto", zd.ZoneName)
	}

	delta, err := xfr.ApplyIxfr(zd.ZoneName, &snap.Snapshot, rrs, zd.IncomingSerial)
	if err != nil {
		return err
	}
	data, touched, steps, target := delta.Data, delta.Touched, delta.Steps, delta.Serial
	removed, added := delta.Removed, delta.Added

	newZd.Data = data
	// The snapshot this delta was built on, kept for the adoption: what it may
	// assume about the owners the delta did not touch depends on whether that
	// snapshot is signed throughout (zoneSnapshot.signed, immutable, so the pair
	// is consistent) and on what the content being adopted has lost since,
	// which the pre-refresh callbacks can change too. See ixfrScopedPassHolds.
	newZd.ixfrBase = snap
	newZd.IncomingSerial = target
	newZd.CurrentSerial = target
	// This replacement is a delta applied to what we already served, not a
	// whole zone that arrived. applyRefreshReplacementLocked uses that to keep
	// the outbound chain contiguous instead of resetting it (§5).
	newZd.ixfrDerived = true
	// The same set the materialisation used, so the publish can sign exactly
	// what the delta reached instead of walking the zone. See wsSignOwners.
	newZd.ixfrTouched = touched
	// The journal anchors to the file, not to whatever the serial becomes after
	// load-time signing, exactly as the AXFR path records it.
	newZd.fileSerial = target

	// The record count (zone_sizes.go): the base's, less what the delta
	// removed, plus what it added, as xfr.ApplyIxfr counted them. A base
	// nobody counted gives a delta nobody can count.
	//
	// Less only what the count held, though. What the signing makes -- the
	// signatures and the NSEC chain -- is in it only if it arrived, and a base
	// that may hold our own (recordCount.ownSigs) keeps every such record the
	// delta took away in the count: the signatures the apply dropped with an
	// RRset or owner the delta emptied (delta.Dropped), and whatever of those
	// types the delta deleted itself, which an upstream can name once it has
	// read ours off the wire. Which of them arrived is not known. The zone's
	// signing role now, or whether the base is signed throughout, does not say
	// either: a zone that stopped signing still serves what it made. This errs
	// high, to a refusal under a cap, never low.
	counted := removed
	if snap.records.ownSigs {
		counted -= delta.Dropped + signingRecordsDeleted(steps)
	}
	newZd.inRecords = snap.records.plus(int64(added - counted))
	lg.Info("ixfr: delta applied", "zone", zd.ZoneName, "from", steps[0].From,
		"to", target, "sequences", len(steps), "removed", removed, "added", added)
	return nil
}

// signingRecordsDeleted is how many records of the types a signer makes the
// steps' delete sections name: RRSIG, and the denial chain. This signer builds
// NSEC and no NSEC3 yet; NSEC3 and NSEC3PARAM are in the list so the rule does
// not hang on which chain it builds.
func signingRecordsDeleted(steps []xfr.IxfrStep) int {
	n := 0
	for _, st := range steps {
		for _, rr := range st.Removed {
			switch rr.Header().Rrtype {
			case dns.TypeRRSIG, dns.TypeNSEC, dns.TypeNSEC3, dns.TypeNSEC3PARAM:
				n++
			}
		}
	}
	return n
}

// adoptFullZoneRRs applies an RFC 1995 §4 full-zone answer to an IXFR request,
// which is an ordinary AXFR body and goes through the ordinary AXFR routing.
func (zd *ZoneData) adoptFullZoneRRs(newZd *ZoneData, rrs []dns.RR) error {
	newZd.Data = core.NewNameMap[OwnerData]()
	firstSoaSeen := false
	for _, rr := range rrs {
		firstSoaSeen = newZd.SortFunc(rr, firstSoaSeen)
	}
	soa, err := newZd.TransferredApexSOA("(ixfr full-zone answer)")
	if err != nil {
		return err
	}
	newZd.IncomingSerial = soa.Serial
	newZd.CurrentSerial = soa.Serial
	newZd.fileSerial = soa.Serial
	// Counted as an AXFR is: every record, less the closing SOA.
	newZd.inRecords = countedRecords(int64(len(rrs) - 1))
	lg.Info("ixfr: primary answered with a full zone", "zone", zd.ZoneName,
		"serial", soa.Serial, "rrs", len(rrs))
	return nil
}

// requestIxfr reports whether this zone may ask for an incremental transfer.
//
// Default ON (F1). The default lives here rather than being materialised into
// zd.Options by the parser on purpose: asConfiguredOptions re-serializes the
// option set into the persisted zone config, so materialising would write
// `request-ixfr` into the config of every zone that never asked for it, and the
// operator's file would grow a setting they did not choose.
func (zd *ZoneData) requestIxfr() bool {
	if zd == nil {
		return false
	}
	// Explicit off wins over explicit on: the safe direction is the one that
	// only ever asks for a full transfer.
	if zd.Option(OptNoRequestIxfr) {
		return false
	}
	return true
}

// signsItsOwnContent reports whether this zone re-signs what it serves, so its
// served content is not a faithful mirror of what its primary sent.
//
// The distinction matters for onward relay (§5): a mirror can hand its own
// downstreams the same difference the chain records, while a re-signing
// secondary's records are its own and the two must not be conflated.
func (zd *ZoneData) signsItsOwnContent() bool {
	if zd == nil {
		return false
	}
	return signsFromOptions(zd.optionsMap())
}

// signsFromOptions is signsItsOwnContent for the options opts, taken once by a
// caller that has other questions to ask of the same set.
func signsFromOptions(opts map[ZoneOption]bool) bool {
	return opts[OptOnlineSigning] || opts[OptInlineSigning]
}
