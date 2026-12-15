package xfr

import (
	"context"
	"fmt"

	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

// CloneRRset returns a fresh RRset with copied RRs and RRSIGs. Whole-RRset
// replace and append paths must use this when rs may alias published snapshot
// memory (e.g. built from a GetOwner handle).
func CloneRRset(rs core.RRset) core.RRset {
	out := rs
	if len(rs.RRs) > 0 {
		out.RRs = make([]dns.RR, len(rs.RRs))
		for i, rr := range rs.RRs {
			out.RRs[i] = dns.Copy(rr)
		}
	} else {
		out.RRs = nil
	}
	if len(rs.RRSIGs) > 0 {
		out.RRSIGs = make([]dns.RR, len(rs.RRSIGs))
		for i, rr := range rs.RRSIGs {
			out.RRSIGs[i] = dns.Copy(rr)
		}
	} else {
		out.RRSIGs = nil
	}
	return out
}

// IxfrStep is one RFC 1995 difference sequence: everything that has to be
// removed from serial `from`, and everything added, to arrive at `to`.
type IxfrStep struct {
	From    uint32
	To      uint32
	Removed []dns.RR
	Added   []dns.RR
}

// ParseIxfrDeltas turns the flat RR stream of an IXFR response into ordered
// difference sequences.
//
// The shape, matching #328's own outbound emission:
//
//	SOA(S)                                   leading, S = server's current serial
//	  SOA(from_1) del_1…  SOA(to_1) add_1…   difference sequence 1
//	  SOA(from_2) del_2…  SOA(to_2) add_2…   difference sequence 2 (from_2 == to_1)
//	  …
//	SOA(S)                                   trailing bookend, to_last == S
//
// Section-boundary SOAs are DELIMITERS, not members of the section they open.
// That is what RFC 1995 means, and it is why the caller has to replace the apex
// SOA itself once the steps are applied (see ApplyIxfrSteps): nothing in here
// ever puts an SOA into `removed` or `added`.
//
// Which SOA is which is decided positionally, not by serial: after a delete
// section's RRs, the next SOA opens the add section; after an add section's
// RRs, the next SOA either opens the following sequence or is the trailing
// bookend, and it is the bookend exactly when it is the last RR. Serials are
// then checked against that structure rather than used to derive it, so a
// primary that repeats a serial cannot make us mis-slice the stream.
//
// Any violation is an error. The caller re-pulls via AXFR.
func ParseIxfrDeltas(zoneName string, rrs []dns.RR, clientSerial uint32) ([]IxfrStep, error) {
	// Two leading SOAs are what IsIxfr tests for, so a caller that classified
	// correctly cannot get here with fewer than three RRs. Checked anyway: this
	// function indexes both ends.
	if len(rrs) < 3 {
		return nil, fmt.Errorf("ixfr %s: %d RRs is too short to be a difference stream", zoneName, len(rrs))
	}
	first, ok := rrs[0].(*dns.SOA)
	if !ok {
		return nil, fmt.Errorf("ixfr %s: stream does not start with an SOA", zoneName)
	}
	last, ok := rrs[len(rrs)-1].(*dns.SOA)
	if !ok {
		return nil, fmt.Errorf("ixfr %s: stream does not end with an SOA", zoneName)
	}
	target := first.Serial
	if last.Serial != target {
		return nil, fmt.Errorf("ixfr %s: bookend serials disagree: leading %d, trailing %d",
			zoneName, target, last.Serial)
	}
	if !dns.IsDuplicate(first, last) {
		return nil, fmt.Errorf("ixfr %s: the closing SOA, serial %d, does not match the opening one", zoneName, target)
	}

	// Collect the run of non-SOA RRs starting at i, stopping at the next SOA.
	// The trailing bookend guarantees a terminator exists, so this cannot run
	// off the end.
	collect := func(i int) ([]dns.RR, int) {
		var out []dns.RR
		for i < len(rrs) {
			if _, isSOA := rrs[i].(*dns.SOA); isSOA {
				break
			}
			out = append(out, rrs[i])
			i++
		}
		return out, i
	}

	var steps []IxfrStep
	i := 1
	for i < len(rrs)-1 {
		fromSOA, ok := rrs[i].(*dns.SOA)
		if !ok {
			// Reachable only if the caller skipped classification: a stream
			// whose second RR is not an SOA is a full zone (RFC 1995 §4), and
			// IsIxfr exists to route it elsewhere.
			return nil, fmt.Errorf("ixfr %s: expected an SOA opening a delete section at RR %d, got %s",
				zoneName, i, dns.TypeToString[rrs[i].Header().Rrtype])
		}
		i++
		removed, next := collect(i)
		i = next

		// The add-section SOA cannot be the trailing bookend: something has to
		// close the stream after it. A delete section that runs straight into
		// the bookend is a truncated sequence.
		if i >= len(rrs)-1 {
			return nil, fmt.Errorf("ixfr %s: delete section for serial %d is not followed by an add section",
				zoneName, fromSOA.Serial)
		}
		toSOA, ok := rrs[i].(*dns.SOA)
		if !ok {
			return nil, fmt.Errorf("ixfr %s: expected an SOA opening an add section at RR %d, got %s",
				zoneName, i, dns.TypeToString[rrs[i].Header().Rrtype])
		}
		i++
		added, next := collect(i)
		i = next

		steps = append(steps, IxfrStep{
			From:    fromSOA.Serial,
			To:      toSOA.Serial,
			Removed: removed,
			Added:   added,
		})
	}

	if len(steps) == 0 {
		return nil, fmt.Errorf("ixfr %s: no difference sequences between the bookends", zoneName)
	}

	// The chain has to start where we are, be contiguous, and end where the
	// primary says it is. Any gap means we would be applying a delta to a base
	// it was not computed against, which is the one thing this must never do.
	if steps[0].From != clientSerial {
		return nil, fmt.Errorf("ixfr %s: first difference sequence starts at serial %d, we hold %d",
			zoneName, steps[0].From, clientSerial)
	}
	for k := 0; k+1 < len(steps); k++ {
		if steps[k].To != steps[k+1].From {
			return nil, fmt.Errorf("ixfr %s: non-contiguous difference sequences: %d→%d followed by %d→%d",
				zoneName, steps[k].From, steps[k].To, steps[k+1].From, steps[k+1].To)
		}
	}
	if final := steps[len(steps)-1].To; final != target {
		return nil, fmt.Errorf("ixfr %s: difference sequences end at serial %d, bookend says %d",
			zoneName, final, target)
	}

	// Out-of-bailiwick adds would land in the zone as names we are not
	// authoritative for. Deletes are not checked: one that names something
	// outside the zone cannot match anything we hold, and ApplyIxfrSteps
	// already treats a delete that matches nothing as a divergence.
	for _, st := range steps {
		for _, rr := range st.Added {
			if !dns.IsSubDomain(zoneName, rr.Header().Name) {
				return nil, fmt.Errorf("ixfr %s: difference sequence %d→%d adds out-of-bailiwick name %s",
					zoneName, st.From, st.To, rr.Header().Name)
			}
		}
	}

	return steps, nil
}

// IxfrTargetSerial is the serial the parsed steps arrive at.
func IxfrTargetSerial(steps []IxfrStep) uint32 {
	if len(steps) == 0 {
		return 0
	}
	return steps[len(steps)-1].To
}

// CountIxfrRRs reports how many records the steps move: for a log, where a
// delta that turns out to be most of the zone is worth seeing next to the AXFR
// it saved, and, once the steps are applied, with the signatures the apply
// dropped beside them, for the record count of the version they make
// (Delta.Removed and Delta.Added).
func CountIxfrRRs(steps []IxfrStep) (removed, added int) {
	for _, st := range steps {
		removed += len(st.Removed)
		added += len(st.Added)
	}
	return removed, added
}

// SignedKey identifies an RRset that carried signatures in the copy we started
// from, so ApplyIxfrSteps can tell "this delta legitimately removed the last
// RR" from "this delta silently stripped the signatures off an RRset that is
// still there".
type SignedKey struct {
	Owner string
	Type  uint16
}

// IxfrTouchedOwners returns every owner name the difference sequences mention,
// plus the apex, canonically keyed.
//
// This is the set MaterializeForIxfr deep-copies, so it must be a superset of
// every name ApplyIxfrSteps and ReplaceApexSOA can reach: an owner outside it
// is shared with the zone we are serving, and a mutator handed one would edit
// a published snapshot in place. The apex is included unconditionally because
// the bracket SOAs delimit the sequences rather than appearing inside them, so
// nothing else would mark the name ReplaceApexSOA rewrites.
func IxfrTouchedOwners(zoneName string, steps []IxfrStep) map[string]bool {
	touched := map[string]bool{core.CanonicalizeName(zoneName): true}
	for _, st := range steps {
		for _, rr := range st.Removed {
			touched[core.CanonicalizeName(rr.Header().Name)] = true
		}
		for _, rr := range st.Added {
			touched[core.CanonicalizeName(rr.Header().Name)] = true
		}
	}
	return touched
}

// MaterializeForIxfr copies the published snapshot into a fresh owner map that
// the delta can be applied to, and reports which RRsets were signed.
//
// touched names the owners the delta can reach. Those are copied DEEPLY, and
// they must be. RRTypeStore.Get returns core.RRset by VALUE, so a store-to-
// store copy leaves the RRs/RRSIGs slices sharing backing arrays with the
// snapshot that is being served right now -- and removing an RR shifts
// elements inside that shared array. That is the Project B invariant
// snapshotMapFromData exists to protect: a published snapshot is immutable
// while it is published.
//
// OwnerData.NSEC is carried too. It is a field beside RRtypes rather than an
// entry inside it, so an RRtypes-only copy drops the denial chain -- and
// nothing would notice, because the apply would SUCCEED and there would be no
// error to fall back from. The zone would simply be served unsigned-for-denial
// and resolvers would call it bogus.
//
// Deliberately NOT cloneOwner: that reads and writes zd.workingSet, so calling
// it here would mutate the live secondary, and its own RRtypes copy is the
// shallow one described above.
//
// Every owner OUTSIDE touched is shared with the snapshot instead, store
// pointer and all. The same reasoning says why that is safe rather than
// contradictory: the hazard above is a mutation, and no mutator is ever handed
// a name outside touched. The gain is the point of the exercise -- without it,
// applying a three-record delta deep-copies every owner in the zone, and
// computeZoneDelta then re-derives at O(zone) cost the difference the primary
// just handed us.
//
// A nil touched map means "copy everything". Sharing has to be asked for.
//
// signed is only ever consulted for owners a removal names, and those are in
// touched, so recording it for the deep-copied owners alone is complete.
func MaterializeForIxfr(snap *Snapshot, touched map[string]bool) (*core.NameMap[OwnerData], map[SignedKey]bool) {
	out := core.NewNameMap[OwnerData]()
	signed := map[SignedKey]bool{}
	if snap == nil {
		return out, signed
	}
	for name, src := range snap.Data {
		if src == nil {
			continue
		}
		if touched != nil && !touched[name] {
			// Shared with the published snapshot: the OwnerData struct is
			// copied by value, but its RRTypeStore pointer and NSEC slices are
			// carried over verbatim. Nothing will mutate this owner, and
			// computeZoneDelta recognises the shared storage and skips it.
			// Snapshot maps are canonically keyed (NameMap.Keys), which is
			// what makes this bare lookup right.
			out.Set(name, *src)
			continue
		}
		nod := OwnerData{Name: src.Name, RRtypes: NewRRTypeStore()}
		for _, t := range src.RRtypes.Keys() {
			rs, ok := src.RRtypes.Get(t)
			if !ok {
				continue
			}
			if len(rs.RRSIGs) > 0 {
				signed[SignedKey{Owner: core.CanonicalizeName(src.Name), Type: t}] = true
			}
			nod.RRtypes.Set(t, CloneRRset(rs)) // mutator-ok: the fresh store of a touched owner's deep copy
		}
		nod.NSEC = CloneRRset(src.NSEC)
		// The denial record is signed like any other RRset, and stripping its
		// signature while leaving it in place is the same failure -- a name
		// that still asserts what does not exist, with nothing to prove it.
		// Recorded under TypeNSEC, which no RRtypes entry can collide with
		// because SortFunc never puts NSEC there.
		if len(src.NSEC.RRSIGs) > 0 {
			signed[SignedKey{Owner: core.CanonicalizeName(src.Name), Type: dns.TypeNSEC}] = true
		}
		out.Set(name, nod)
	}
	return out, signed
}

// RemoveExact removes one RR from a slice by canonical-duplicate match,
// reporting whether it was found.
//
// Written here rather than reusing core.RRset.RemoveRR for two reasons, both of
// which would be silent: RemoveRR searches only the .RRs slice, so an RRSIG or
// NSEC delete would never match and would be read as divergence; and on a hit
// it clears the whole .RRSIGs list, which would strip an RRset's signatures as
// a side effect of removing one of its records.
func RemoveExact(rrs []dns.RR, victim dns.RR) ([]dns.RR, bool) {
	for i, rr := range rrs {
		if core.IsDuplicate(rr, victim) {
			return append(rrs[:i:i], rrs[i+1:]...), true
		}
	}
	return rrs, false
}

// ApplyIxfrSteps applies parsed difference sequences to a materialized copy.
//
// Routing mirrors SortFunc exactly, on the delete side as well as the add side:
// NSEC lands in OwnerData.NSEC, an RRSIG follows the type it covers (NSEC's
// signatures into OwnerData.NSEC.RRSIGs), and everything else into
// RRtypes[type]. Getting the delete side wrong does not corrupt anything -- it
// reads as "delete of a record we do not have" -- but it would abort every
// signed-zone IXFR to AXFR, which is the feature quietly doing nothing for the
// zones it matters most for.
//
// Any delete that does not match is a divergence signal: our base is not the
// base the delta was computed against. Abort, and let the caller re-pull.
func ApplyIxfrSteps(zoneName string, data *core.NameMap[OwnerData], signed map[SignedKey]bool, steps []IxfrStep) error {
	_, err := applyIxfrSteps(zoneName, data, signed, steps)
	return err
}

// applyIxfrSteps is ApplyIxfrSteps that also reports the records it dropped
// with what the deletes emptied, which the steps do not list (dropEmptied).
func applyIxfrSteps(zoneName string, data *core.NameMap[OwnerData], signed map[SignedKey]bool, steps []IxfrStep) (int, error) {
	dropped := 0
	for _, st := range steps {
		for _, rr := range st.Removed {
			if err := removeIxfrRR(data, rr); err != nil {
				return 0, fmt.Errorf("ixfr %s: sequence %d→%d: %w", zoneName, st.From, st.To, err)
			}
		}
		// Only now: an RRset or owner the section emptied still takes the deletes
		// of its signatures, which come after their records.
		for _, rr := range st.Removed {
			dropped += dropEmptied(data, rr)
		}
		for _, rr := range st.Added {
			if err := ApplyIxfrAdd(data, rr); err != nil {
				return 0, fmt.Errorf("ixfr %s: sequence %d→%d: %w", zoneName, st.From, st.To, err)
			}
		}
		// Per step, not once at the end: a later step may legitimately delete
		// the last RR of an RRset this step left unsigned, and then there is
		// nothing to complain about any more. Checking as we go catches the
		// window the served zone would actually have been published in.
		if err := CheckSignaturesIntact(data, signed, touchedByRemovals(st.Removed)); err != nil {
			return 0, fmt.Errorf("ixfr %s: sequence %d→%d: %w", zoneName, st.From, st.To, err)
		}
	}
	return dropped, nil
}

// ApplyIxfrRemove removes one record, and the RRset and owner it leaves empty.
func ApplyIxfrRemove(data *core.NameMap[OwnerData], rr dns.RR) error {
	if err := removeIxfrRR(data, rr); err != nil {
		return err
	}
	dropEmptied(data, rr)
	return nil
}

func removeIxfrRR(data *core.NameMap[OwnerData], rr dns.RR) error {
	owner := rr.Header().Name
	nod, ok := data.Get(owner)
	if !ok {
		return fmt.Errorf("delete of %s: no such owner name in the copy we hold", rr.String())
	}

	switch v := rr.(type) {
	case *dns.NSEC:
		out, found := RemoveExact(nod.NSEC.RRs, rr)
		if !found {
			return fmt.Errorf("delete of %s: not present", rr.String())
		}
		nod.NSEC.RRs = out

	case *dns.RRSIG:
		if v.TypeCovered == dns.TypeNSEC {
			out, found := RemoveExact(nod.NSEC.RRSIGs, rr)
			if !found {
				return fmt.Errorf("delete of %s: not present", rr.String())
			}
			nod.NSEC.RRSIGs = out
			break
		}
		rs, ok := nod.RRtypes.Get(v.TypeCovered)
		if !ok {
			return fmt.Errorf("delete of %s: no %s RRset to remove a signature from",
				rr.String(), dns.TypeToString[v.TypeCovered])
		}
		out, found := RemoveExact(rs.RRSIGs, rr)
		if !found {
			return fmt.Errorf("delete of %s: not present", rr.String())
		}
		rs.RRSIGs = out
		nod.RRtypes.Set(v.TypeCovered, rs) // mutator-ok: a delta name: a touched owner's deep copy, or the fresh store of an owner an earlier delta added

	default:
		rrtype := rr.Header().Rrtype
		rs, ok := nod.RRtypes.Get(rrtype)
		if !ok {
			return fmt.Errorf("delete of %s: no %s RRset at that name",
				rr.String(), dns.TypeToString[rrtype])
		}
		out, found := RemoveExact(rs.RRs, rr)
		if !found {
			return fmt.Errorf("delete of %s: not present", rr.String())
		}
		rs.RRs = out
		nod.RRtypes.Set(rrtype, rs) // mutator-ok: a delta name: a touched owner's deep copy, or the fresh store of an owner an earlier delta added
	}

	data.Set(owner, nod)
	return nil
}

// dropEmptied takes away what deleting rr left empty: its RRset, and the owner.
// It reports the records that went with them although the delta did not delete
// them: the signatures over the RRset, and over the NSEC of the owner.
func dropEmptied(data *core.NameMap[OwnerData], rr dns.RR) int {
	owner := rr.Header().Name
	nod, ok := data.Get(owner)
	if !ok {
		return 0
	}
	dropped := 0
	// The RRset is gone, and so are the signatures over it. Dropping the type is
	// what keeps a name from lingering with nothing but its own signatures.
	rrtype := rr.Header().Rrtype
	if rs, ok := nod.RRtypes.Get(rrtype); ok && len(rs.RRs) == 0 {
		dropped += len(rs.RRSIGs)
		nod.RRtypes.Delete(rrtype) // mutator-ok: a delta name: a touched owner's deep copy, or the fresh store of an owner an earlier delta added
	}
	// An owner with no RRsets and no denial record has stopped existing.
	if nod.RRtypes.Count() == 0 && len(nod.NSEC.RRs) == 0 {
		dropped += len(nod.NSEC.RRSIGs)
		data.Remove(owner)
	}
	return dropped
}

// ContainsRR reports whether the slice already holds this exact record.
func ContainsRR(rrs []dns.RR, rr dns.RR) bool {
	for _, have := range rrs {
		if core.IsDuplicate(have, rr) {
			return true
		}
	}
	return false
}

// ApplyIxfrAdd adds one record from a difference sequence's add section.
//
// An add that duplicates a record we already hold is a divergence signal, the
// mirror of a delete that matches nothing: in both cases our base is not the
// base the delta was computed against. Refusing rather than appending is what
// the plan asks for, and it is also what keeps this path from being a way to
// grow an RRset without bound -- a primary that re-sends the same add is then
// a wasteful AXFR rather than a zone with the same record in it twice.
func ApplyIxfrAdd(data *core.NameMap[OwnerData], rr dns.RR) error {
	owner := rr.Header().Name
	nod, ok := data.Get(owner)
	if !ok {
		nod = OwnerData{Name: owner, RRtypes: NewRRTypeStore()}
	}

	switch v := rr.(type) {
	case *dns.NSEC:
		if ContainsRR(nod.NSEC.RRs, rr) {
			return fmt.Errorf("add of %s: already present", rr.String())
		}
		nod.NSEC.Name, nod.NSEC.RRtype, nod.NSEC.Class = owner, dns.TypeNSEC, dns.ClassINET
		nod.NSEC.RRs = append(nod.NSEC.RRs, rr)

	case *dns.RRSIG:
		if v.TypeCovered == dns.TypeNSEC {
			if ContainsRR(nod.NSEC.RRSIGs, rr) {
				return fmt.Errorf("add of %s: already present", rr.String())
			}
			nod.NSEC.Name, nod.NSEC.RRtype, nod.NSEC.Class = owner, dns.TypeNSEC, dns.ClassINET
			nod.NSEC.RRSIGs = append(nod.NSEC.RRSIGs, rr)
			break
		}
		rs := nod.RRtypes.GetOnlyRRSet(v.TypeCovered)
		if ContainsRR(rs.RRSIGs, rr) {
			return fmt.Errorf("add of %s: already present", rr.String())
		}
		rs.RRSIGs = append(rs.RRSIGs, rr)
		nod.RRtypes.Set(v.TypeCovered, rs) // mutator-ok: a delta name: a touched owner's deep copy, or a new owner's fresh store

	default:
		rrtype := rr.Header().Rrtype
		rs := nod.RRtypes.GetOnlyRRSet(rrtype)
		if ContainsRR(rs.RRs, rr) {
			return fmt.Errorf("add of %s: already present", rr.String())
		}
		rs.Name, rs.RRtype, rs.Class = owner, rrtype, rr.Header().Class
		rs.RRs = append(rs.RRs, rr)
		nod.RRtypes.Set(rrtype, rs) // mutator-ok: a delta name: a touched owner's deep copy, or a new owner's fresh store
	}
	data.Set(owner, nod)
	return nil
}

// CheckSignaturesIntact refuses a delta that has left an RRset standing without
// the signatures it had.
//
// This is §1's rule applied to the one failure the invariant does NOT surface.
// A delete that does not match aborts to AXFR and self-heals loudly; an RRset
// silently stripped of its RRSIGs aborts nothing, publishes, and shows up as
// validation failures at other people's resolvers. Re-attaching signatures
// instead would be a second design -- it has to decide what to do when a delta
// legitimately removes the last one -- and is not this project.
func CheckSignaturesIntact(data *core.NameMap[OwnerData], signed map[SignedKey]bool, touched []SignedKey) error {
	for _, key := range touched {
		if !signed[key] {
			continue // it had no signatures to lose
		}
		nod, ok := data.Get(key.Owner)
		if !ok {
			continue // the whole name went away; nothing is being served unsigned
		}
		if key.Type == dns.TypeNSEC {
			if len(nod.NSEC.RRs) > 0 && len(nod.NSEC.RRSIGs) == 0 {
				return fmt.Errorf("%s NSEC would be served unsigned: it had signatures before this delta and has none after",
					key.Owner)
			}
			continue
		}
		rs, ok := nod.RRtypes.Get(key.Type)
		if !ok || len(rs.RRs) == 0 {
			continue // the RRset went away with its signatures
		}
		if len(rs.RRSIGs) == 0 {
			return fmt.Errorf("%s %s would be served unsigned: it had signatures before this delta and has none after",
				key.Owner, dns.TypeToString[key.Type])
		}
	}
	return nil
}

// touchedByRemovals is the set of RRsets a step's delete section could have
// stripped signatures from. Only these need re-checking: an RRset nothing was
// removed from cannot have lost anything.
//
// Scoped rather than walking the whole zone's signed set, which on a large
// signed zone is every RRset in it, once per difference sequence.
func touchedByRemovals(removed []dns.RR) []SignedKey {
	seen := map[SignedKey]bool{}
	var out []SignedKey
	for _, rr := range removed {
		key := SignedKey{Owner: core.CanonicalizeName(rr.Header().Name)}
		switch v := rr.(type) {
		case *dns.NSEC:
			key.Type = dns.TypeNSEC
		case *dns.RRSIG:
			key.Type = v.TypeCovered
		default:
			key.Type = rr.Header().Rrtype
		}
		if !seen[key] {
			seen[key] = true
			out = append(out, key)
		}
	}
	return out
}

// ReplaceApexSOA puts the serial the difference sequences arrived at into the
// zone's own apex SOA record.
//
// Not optional, and easy to miss: the parser treats section-boundary SOAs as
// delimiters (correctly, per RFC 1995), so nothing has touched the SOA RR
// sitting in the materialized copy -- it still carries the serial the snapshot
// was taken at. applyRefreshReplacementLocked publishes from this map, so
// without this the zone is served with the OLD SOA while CurrentSerial says the
// new one, which trips the serial-mirror drift check on the next publish and
// hands downstreams a SOA that disagrees with the IXFR brackets we are about to
// append to the outbound chain.
func ReplaceApexSOA(zoneName string, data *core.NameMap[OwnerData], bookend *dns.SOA) error {
	nod, ok := data.Get(zoneName)
	if !ok {
		return fmt.Errorf("ixfr %s: no apex in the copy after applying the delta", zoneName)
	}
	rs, ok := nod.RRtypes.Get(dns.TypeSOA)
	if !ok || len(rs.RRs) == 0 {
		return fmt.Errorf("ixfr %s: no apex SOA in the copy after applying the delta", zoneName)
	}
	soa := dns.Copy(bookend).(*dns.SOA)
	// Keep the owner spelling the zone already uses: the delta's bookend is the
	// primary's spelling of the apex. The TTL is the new version's, as after an
	// AXFR.
	soa.Hdr.Name = rs.RRs[0].Header().Name
	rs.RRs = []dns.RR{soa}
	nod.RRtypes.Set(dns.TypeSOA, rs) // mutator-ok: the apex, which IxfrTouchedOwners always includes
	data.Set(zoneName, nod)
	return nil
}

// MaxIxfrResponseRRs bounds what an IXFR response may buffer. Generous on
// purpose: a delta this large is one we would rather have taken as an AXFR
// anyway, so the cap costs nothing a real deployment wants and denies an
// upstream the ability to make us allocate without limit.
//
// A var rather than a const so a test can lower it: a test that had to send a
// million records to reach the cap would not be run, and the interesting part
// is not the number but what happens when it is hit.
var MaxIxfrResponseRRs = 1_000_000

// IxfrOutcome is the third thing an inbound transfer can be, alongside "failed"
// and "here is a zone".
//
// ZoneTransferIn cannot express it: it wipes zd.Data and returns
// (serial, error), so every non-error return means a zone body arrived and the
// caller decides whether to swap it. An up-to-date IXFR is neither an error nor
// a zone, and signalling it as a sentinel error would be worse than useless --
// FetchFromUpstream reads any error as "try the next primary" and would walk
// the whole list over a perfectly good answer.
type IxfrOutcome int

const (
	// IxfrUpToDate: the primary answered with a single SOA (RFC 1995 §2), so
	// our serial is current. Rare by construction -- the SOA probe already
	// filtered unchanged serials out, and `force` never asks for a delta -- so
	// this means the serial moved back, or changed between probe and request.
	IxfrUpToDate IxfrOutcome = iota
	// IxfrDelta: difference sequences, to be parsed and applied.
	IxfrDelta
	// IxfrFullZone: the primary answered our IXFR with an entire zone, which
	// RFC 1995 §4 explicitly allows. Apply it exactly as an AXFR.
	IxfrFullZone
)

func (o IxfrOutcome) String() string {
	switch o {
	case IxfrUpToDate:
		return "up-to-date"
	case IxfrDelta:
		return "delta"
	case IxfrFullZone:
		return "full-zone"
	}
	return "unknown"
}

// IxfrIn asks up for the changes since serial and returns the whole answer
// with its shape: already current, a difference sequence (apply it with
// ApplyIxfrSteps) or the whole zone.
//
// An answer whose records, less the closing SOA, are more than in.MaxRecords
// is stopped as soon as it passes the cap (overCap, count.go), with a
// *CapError whose Delta says whether it was a difference sequence: only a
// whole zone measures the zone.
func (zd *Zone) IxfrIn(ctx context.Context, up PeerConf, serial uint32, in Inbound) (IxfrOutcome, []dns.RR, error) {
	msg := new(dns.Msg)
	// Root MNAME/RNAME: SetIxfr("", "") packs zero bytes for the empty names,
	// which the primary reads as malformed SOA rdata and FORMERRs. The primary
	// only looks at the serial anyway.
	msg.SetIxfr(zd.ZoneName, serial, ".", ".")

	answerChan, transfer, err := zd.OpenTransferStream(ctx, up, msg, in)
	if err != nil {
		return IxfrUpToDate, nil, err
	}

	rrs, err := collectTransferEnvelopes(ctx, zd.ZoneName, up.Addr, answerChan, func() { _ = transfer.Close() },
		in.MaxRecords)
	if err != nil {
		return IxfrUpToDate, nil, err
	}
	if len(rrs) == 0 {
		return IxfrUpToDate, nil, fmt.Errorf("ixfr %s from %s: empty response", zd.ZoneName, up.Addr)
	}

	// Classification, in the order the shapes can be told apart.
	if len(rrs) == 1 {
		if soa, ok := rrs[0].(*dns.SOA); ok {
			// The library compares serials as numbers, and stops after the first
			// message when ours is not the smaller one. Across a serial wrap that
			// is the opening SOA of a newer version, not "you are current".
			if SerialNewer(soa.Serial, serial) {
				return IxfrUpToDate, nil, fmt.Errorf("ixfr %s from %s: an SOA alone, but its serial %d is newer than ours, %d",
					zd.ZoneName, up.Addr, soa.Serial, serial)
			}
			return IxfrUpToDate, rrs, nil
		}
		return IxfrUpToDate, nil, fmt.Errorf("ixfr %s from %s: single non-SOA record in response",
			zd.ZoneName, up.Addr)
	}
	if IsIxfr(rrs) {
		return IxfrDelta, rrs, nil
	}
	// A whole zone ends with the apex SOA it opened with. The library does not
	// see to that (above): a transfer cut short would be taken for the zone.
	first, ok1 := rrs[0].(*dns.SOA)
	last, ok2 := rrs[len(rrs)-1].(*dns.SOA)
	if !ok1 || !ok2 || !dns.IsDuplicate(first, last) ||
		!core.EqualNames(first.Hdr.Name, zd.ZoneName) || !core.EqualNames(last.Hdr.Name, zd.ZoneName) {
		return IxfrUpToDate, nil, fmt.Errorf("ixfr %s from %s: full-zone answer of %d records without its closing SOA",
			zd.ZoneName, up.Addr, len(rrs))
	}
	return IxfrFullZone, rrs, nil
}

// collectTransferEnvelopes drains a transfer stream into a flat RR slice.
//
// Mirrors drainTransferEnvelopes' cancellation contract exactly, and for the
// same reason: dns.Transfer's reader sends on an UNBUFFERED channel, so simply
// stopping receiving parks it forever and leaks the goroutine and its socket.
// Close the connection first, then drain until the reader has sent its final
// envelope and closed.
//
// limit is the record cap (Inbound.MaxRecords), 0 for none, and an answer
// that passes it is stopped the same way, as soon as it passes (overCap),
// with a *CapError. Whether the answer was a whole zone or a difference
// sequence is known by then -- the cap is at least one record, so at least
// three have arrived -- and the error says which: only a whole zone measures
// the zone.
func collectTransferEnvelopes(ctx context.Context, zoneName, upstream string,
	answerChan <-chan *dns.Envelope, abort func(), limit int) ([]dns.RR, error) {

	var out []dns.RR
	for {
		select {
		case <-ctx.Done():
			if abort != nil {
				abort()
			}
			if !DrainRemainder(answerChan, transferDrainGrace) {
				lg.Warn("ixfr: transfer reader did not exit after cancellation; goroutine may be retained",
					"zone", zoneName, "upstream", upstream, "grace", transferDrainGrace)
			}
			return nil, fmt.Errorf("ixfr %s from %s: %w", zoneName, upstream, ctx.Err())

		case envelope, ok := <-answerChan:
			if !ok {
				return out, nil
			}
			if envelope.Error != nil {
				return nil, ClarifyError(zoneName, upstream, envelope.Error)
			}
			for _, rr := range envelope.RR {
				out = append(out, rr)
				if !overCap(len(out), limit) {
					continue
				}
				// Stopped the way cancellation stops it; the response cap
				// below says why returning alone would leak.
				if abort != nil {
					abort()
				}
				if !DrainRemainder(answerChan, transferDrainGrace) {
					lg.Warn("ixfr: transfer reader did not exit after the record cap; goroutine may be retained",
						"zone", zoneName, "upstream", upstream, "grace", transferDrainGrace)
				}
				capErr := &CapError{Zone: zoneName, Upstream: upstream, Records: int64(len(out) - 1), Max: limit}
				if soa, ok := out[0].(*dns.SOA); ok {
					capErr.Serial = soa.Serial
				}
				capErr.Delta = IsIxfr(out) // as IxfrIn classifies it
				return nil, capErr
			}
			// Unlike AXFR, this path has to buffer: the difference between a
			// delta and a whole zone is not knowable until the second record.
			// So an upstream that never stops sending is an upstream we
			// accumulate for, which AXFR's streaming never allowed. Cap it,
			// and treat the cap as an ordinary IXFR failure -- the AXFR
			// fallback then streams whatever this peer really has, without
			// holding it all in memory first.
			if len(out) > MaxIxfrResponseRRs {
				// Fail the way cancellation does, and for the same reason:
				// the reader sends on an UNBUFFERED channel, so simply
				// returning parks it on its next send for the life of the
				// process -- goroutine and socket both -- while the caller
				// opens a SECOND connection to the same peer for the AXFR.
				// A cap written to bound memory would then have leaked
				// something worse than it saved.
				if abort != nil {
					abort()
				}
				if !DrainRemainder(answerChan, transferDrainGrace) {
					lg.Warn("ixfr: transfer reader did not exit after the response cap; goroutine may be retained",
						"zone", zoneName, "upstream", upstream, "grace", transferDrainGrace)
				}
				return nil, fmt.Errorf("ixfr %s from %s: response exceeds %d records; treating as unusable",
					zoneName, upstream, MaxIxfrResponseRRs)
			}
		}
	}
}

func IsIxfr(rrs []dns.RR) bool {
	first_soa := false

	if len(rrs) < 3 {
		return false
	}

	if _, ok := rrs[0].(*dns.SOA); ok {
		first_soa = true
	}

	if _, ok := rrs[1].(*dns.SOA); ok {
		if first_soa {
			return true
		}
	}
	return false
}

// Delta is an IXFR difference stream applied to a copy of the version it was
// asked against.
type Delta struct {
	Data    *core.NameMap[OwnerData] // the new version
	Touched map[string]bool          // owners the delta reached; the rest share storage with the base
	Steps   []IxfrStep
	Serial  uint32
	// Removed and Added are the records the delta took out of the base and
	// put in: the new version has Added-Removed records more than the base
	// (count.go). Those are the real changes, since ApplyIxfrSteps refuses a
	// delete of a record the base lacks and an add of one it holds, and the
	// bracket SOAs are in neither: the new SOA replaces the old. Removed also
	// holds the signatures that went with an RRset or an owner the delta
	// emptied without deleting them itself.
	Removed, Added int
	// Dropped is how many of Removed were those signatures. A base count that
	// holds every record of the base takes all of Removed off; one that left
	// some signatures out -- a server's own, made after the transfer -- takes
	// off only the dropped ones it counted.
	Dropped int
}

// ApplyIxfr applies the answer to an IXFR for serial have onto a copy of base.
// base is not changed.
func ApplyIxfr(zone string, base *Snapshot, rrs []dns.RR, have uint32) (Delta, error) {
	steps, err := ParseIxfrDeltas(zone, rrs, have)
	if err != nil {
		return Delta{}, err
	}

	touched := IxfrTouchedOwners(zone, steps)
	data, signed := MaterializeForIxfr(base, touched)
	dropped, err := applyIxfrSteps(zone, data, signed, steps)
	if err != nil {
		return Delta{}, err
	}

	bookend, ok := rrs[len(rrs)-1].(*dns.SOA)
	if !ok {
		// ParseIxfrDeltas already required this; belt and braces before we
		// dereference it.
		return Delta{}, fmt.Errorf("ixfr %s: stream does not end with an SOA", zone)
	}
	if err := ReplaceApexSOA(zone, data, bookend); err != nil {
		return Delta{}, err
	}
	removed, added := CountIxfrRRs(steps)
	return Delta{Data: data, Touched: touched, Steps: steps, Serial: IxfrTargetSerial(steps),
		Removed: removed + dropped, Added: added, Dropped: dropped}, nil
}
