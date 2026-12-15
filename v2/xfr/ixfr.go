package xfr

import (
	"log"
	"net"
	"sort"

	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

// Outbound IXFR (RFC 1995): delta retention at publish time plus incremental
// serving from one pinned snapshot.
//
// Invariants (tdns/docs/2026-07-02-ixfr-support.md):
//   - IXFR is never a correctness dependency: any doubt (unknown serial,
//     non-contiguous chain, same-serial content change, serial regression,
//     history past its limits, UDP) degrades to the full-transfer path or a
//     single-SOA answer. The worst case is a wasteful transfer, never a
//     wrong delta.
//   - Serving reads ONLY the pinned snapshot (IxfrChain / SOA / Data), so a
//     concurrent publish cannot tear a response.
//   - Chain order is newest-last; contiguity holds by construction at append
//     time and is re-verified at serve time.
//   - No bare SOA RR ever appears inside a link's Removed/Added: the
//     bracketing FromSOA/ToSOA carry the SOA change, and client-side framing
//     counts SOA records to delimit difference sequences. Apex SOA RRSIGs are
//     ordinary diff content.

const (
	// DefaultIxfrChainMaxRecords and DefaultIxfrChainMaxDeltas bound the IXFR
	// history of a zone whose holder sets no limits.
	DefaultIxfrChainMaxRecords = 100000
	DefaultIxfrChainMaxDeltas  = 50
	year68                     = 1 << 31 // For RFC1982 (Serial Arithmetic) calculations in 32 bits
)

// IxfrLimits bounds the IXFR history of a zone: the records it holds, each one
// removed or added counting, and the deltas, one for each version. 0 takes the
// default; a negative value in either keeps no history.
type IxfrLimits struct {
	Records int
	Deltas  int
}

// resolved fills in the defaults; false: no history is kept.
func (l IxfrLimits) resolved() (IxfrLimits, bool) {
	if l.Records < 0 || l.Deltas < 0 {
		return l, false
	}
	if l.Records == 0 {
		l.Records = DefaultIxfrChainMaxRecords
	}
	if l.Deltas == 0 {
		l.Deltas = DefaultIxfrChainMaxDeltas
	}
	return l, true
}

// SOAFromApex returns a copy of the apex SOA carrying serial, or nil.
func SOAFromApex(serial uint32, apex *OwnerData) *dns.SOA {
	rs := OwnerRRset(apex, dns.TypeSOA)
	if len(rs.RRs) == 0 {
		return nil
	}
	soa, ok := rs.RRs[0].(*dns.SOA)
	if !ok {
		return nil
	}
	copy := dns.Copy(soa).(*dns.SOA)
	copy.Serial = serial
	return copy
}

// SerialNewer reports whether serial a is newer than b in RFC 1982 serial
// arithmetic. Equal serials are not newer; the undefined half-way distance
// (2^31) reports not-newer in both directions, so callers degrade
// conservatively (single-SOA answer rather than a transfer).
func SerialNewer(a, b uint32) bool {
	d := a - b
	return d != 0 && d < year68
}

// NextChain returns the IXFR history after publishing newData at newSerial over
// old, trimmed to limits. A nil result means no history: every downstream gets a
// full transfer until it builds up again. zone is the canonical apex name, and
// changed is as for ComputeChangedDelta: the names to compare, or nil for all.
func NextChain(zone string, chain []Ixfr, old *Snapshot, newSerial uint32, newData map[string]*OwnerData, changed map[string]bool, limits IxfrLimits) []Ixfr {
	limits, keep := limits.resolved()
	if !keep {
		return nil // retention disabled for this zone
	}
	if old == nil || old.SOA == nil {
		return nil // no baseline: new epoch
	}
	newSOA := SOAFromApex(newSerial, newData[zone])
	if newSOA == nil {
		// Callers refuse apex-less swaps before this point; belt and braces.
		return nil
	}

	// Bounded by the record limit: a replacement shares no storage with the
	// snapshot it replaces, so its diff compares every owner, and a delta over
	// the limit is thrown away anyway. Stop as soon as it is.
	removed, added, records, complete := ComputeChangedDelta(zone, old.Data, newData, changed, limits.Records)
	if !complete {
		if newSerial == old.Serial {
			lg.Error("ixfr: zone content changed without a serial bump; resetting IXFR history",
				"zone", zone, "serial", newSerial)
		} else if !SerialNewer(newSerial, old.Serial) {
			lg.Error("ixfr: outbound serial did not advance (RFC 1982); resetting IXFR history",
				"zone", zone, "old", old.Serial, "new", newSerial)
		} else {
			lg.Warn("ixfr: single delta exceeds ixfr-chain-max-records; resetting IXFR history",
				"zone", zone, "delta_records_at_least", records, "max_records", limits.Records)
		}
		return nil
	}

	if newSerial == old.Serial {
		// The delta leaves the SOA out, so it is compared here.
		if len(removed) == 0 && len(added) == 0 && old.SOA.String() == newSOA.String() {
			return chain // nothing changed (e.g. signalSynth-only publish): keep history
		}
		// Content changed under an unchanged serial: "serial N" is now
		// ambiguous, so any delta through this point could be wrong for some
		// downstream. Drop history; serve full transfers until it rebuilds.
		lg.Error("ixfr: zone content changed without a serial bump; resetting IXFR history",
			"zone", zone, "serial", newSerial)
		return nil
	}
	if !SerialNewer(newSerial, old.Serial) {
		lg.Error("ixfr: outbound serial did not advance (RFC 1982); resetting IXFR history",
			"zone", zone, "old", old.Serial, "new", newSerial)
		return nil
	}

	// An empty delta still appends a link: a serial-only advance (e.g.
	// outbound-soa-serial=unixtime) is a legal empty difference sequence and
	// keeps the chain contiguous.
	return appendDelta(zone, chain, Ixfr{
		FromSerial: old.Serial,
		ToSerial:   newSerial,
		FromSOA:    old.SOA, // snapshot-owned; immutable
		ToSOA:      newSOA,  // fresh copy from SOAFromApex
		Removed:    removed,
		Added:      added,
		Records:    records,
	}, limits)
}

// appendDelta adds link to the history and drops the oldest deltas until it is
// within limits, which are resolved. A delta over the record limit leaves no
// history.
func appendDelta(zone string, chain []Ixfr, link Ixfr, limits IxfrLimits) []Ixfr {
	if link.Records > limits.Records {
		lg.Warn("ixfr: single delta exceeds ixfr-chain-max-records; resetting IXFR history",
			"zone", zone, "delta_records", link.Records, "max_records", limits.Records)
		return nil
	}

	if n := len(chain); n > 0 {
		link.Moved = chain[n-1].Moved + uint64(chain[n-1].ToSerial-chain[n-1].FromSerial)
	}
	chain = append(chain, link)
	total := 0
	for i := range chain {
		total += chain[i].Records
	}
	start := 0
	for total > limits.Records || len(chain)-start > limits.Deltas {
		total -= chain[start].Records
		start++
	}
	if start > 0 {
		// Fresh backing array so trimmed links do not linger via slice aliasing.
		chain = append([]Ixfr(nil), chain[start:]...)
	}
	return chain
}

// SharesOwnerStorage reports whether two owners carry the same underlying
// storage, and so cannot differ in content.
//
// The pointer check in computeZoneDelta covers the working-set path, where an
// untouched owner is literally the same *OwnerData (ensureWorkingSet copies the
// snapshot's pointers, cloneOwner replaces one only when something stages it).
// The refresh path needs the level below: snapshotMapFromData allocates a fresh
// *OwnerData per owner, so identity is lost at every publish even for owners
// nobody touched. What survives is the RRTypeStore pointer and the NSEC slices,
// carried over by the struct copy.
//
// This infers content from storage, which is sound for exactly the reason the
// pointer check already relies on: sharing is only ever created by copying an
// owner that nothing will mutate. cloneOwner allocates a new store before
// staging, and materializeForIxfr deep-copies before applying, so a shared
// store is a frozen one.
func SharesOwnerStorage(a, b *OwnerData) bool {
	if a == nil || b == nil {
		return false
	}
	return a.RRtypes == b.RRtypes &&
		sameRRSlice(a.NSEC.RRs, b.NSEC.RRs) &&
		sameRRSlice(a.NSEC.RRSIGs, b.NSEC.RRSIGs)
}

// sameRRSlice reports whether two slices are the same slice: equal length and,
// when non-empty, the same backing array.
func sameRRSlice(a, b []dns.RR) bool {
	if len(a) != len(b) {
		return false
	}
	return len(a) == 0 || &a[0] == &b[0]
}

// ComputeZoneDelta returns the RR-level difference between two snapshot owner
// maps and the number of records in it. It leans on the copy-on-write publish
// discipline: an owner that still carries the storage it had before was not
// touched by any stager, so only changed owners are content-compared (see
// SharesOwnerStorage for the two levels that check has). The apex SOA
// RRs are excluded (the IXFR brackets carry the SOA change); apex SOA RRSIGs
// are included. Output is sorted by owner name then type for determinism.
func ComputeZoneDelta(zoneName string, oldData, newData map[string]*OwnerData) (removed, added []core.RRset, records int) {
	removed, added, records, _ = ComputeZoneDeltaBounded(zoneName, oldData, newData, -1)
	return removed, added, records
}

// ComputeZoneDeltaBounded is ComputeZoneDelta with a size limit: it stops as
// soon as the delta holds more than limit records and reports complete=false, with a partial
// result the caller must not use. A negative limit means no limit.
func ComputeZoneDeltaBounded(zoneName string, oldData, newData map[string]*OwnerData, limit int) (removed, added []core.RRset, records int, complete bool) {
	return ComputeChangedDelta(zoneName, oldData, newData, nil, limit)
}

// ComputeChangedDelta is ComputeZoneDeltaBounded for a caller that knows where
// the two maps can differ. With changed non-nil it compares those names and no
// others, so the work grows with them and not with the zone: a listed name that
// is the same in both adds nothing, and a name that differs but is not listed is
// missing from the result. A nil changed compares every name.
func ComputeChangedDelta(zoneName string, oldData, newData map[string]*OwnerData, changed map[string]bool, limit int) (removed, added []core.RRset, records int, complete bool) {
	type ownerPair struct {
		name     string
		old, new *OwnerData
	}
	var pairs []ownerPair
	look := func(name string, ood, nod *OwnerData) {
		if ood == nod || SharesOwnerStorage(ood, nod) {
			return // COW: shared storage == untouched owner
		}
		pairs = append(pairs, ownerPair{name, ood, nod})
	}
	if changed != nil {
		for name := range changed {
			look(name, oldData[name], newData[name])
		}
	} else {
		for name, nod := range newData {
			look(name, oldData[name], nod)
		}
		for name, ood := range oldData {
			if _, ok := newData[name]; !ok {
				look(name, ood, nil)
			}
		}
	}
	sort.Slice(pairs, func(i, j int) bool { return pairs[i].name < pairs[j].name })

	for _, p := range pairs {
		rem, add, n := diffOwner(zoneName, p.name, p.old, p.new)
		removed = append(removed, rem...)
		added = append(added, add...)
		records += n
		if limit >= 0 && records > limit {
			return nil, nil, records, false
		}
	}
	return removed, added, records, true
}

func OwnerTypes(od *OwnerData) []uint16 {
	if od == nil || od.RRtypes == nil {
		return nil
	}
	return od.RRtypes.Keys()
}

// OwnerNsec returns an owner's NSEC property, tolerating a nil owner (one side
// of a diff where the name was added or deleted).
func OwnerNsec(od *OwnerData) core.RRset {
	if od == nil {
		return core.RRset{}
	}
	return od.NSEC
}

func OwnerRRset(od *OwnerData, t uint16) core.RRset {
	if od == nil || od.RRtypes == nil {
		return core.RRset{}
	}
	return od.RRtypes.GetOnlyRRSet(t)
}

// diffOwner computes per-RRset removed/added RRs for one owner name. Either
// side may be nil (owner added or deleted).
func diffOwner(zoneName, name string, old, new *OwnerData) (removed, added []core.RRset, records int) {
	types := map[uint16]bool{}
	for _, t := range OwnerTypes(old) {
		types[t] = true
	}
	for _, t := range OwnerTypes(new) {
		types[t] = true
	}
	sorted := make([]uint16, 0, len(types))
	for t := range types {
		sorted = append(sorted, t)
	}
	sort.Slice(sorted, func(i, j int) bool { return sorted[i] < sorted[j] })

	// The NSEC property is diffed alongside the RRtypes, because a secondary
	// answers denial from the chain it is handed -- it has no private key and
	// cannot synthesise one. A chain change that never reaches it leaves it
	// proving the wrong thing about the zone.
	//
	// Deliberately NOT an RRtypes entry: see OwnerData.NSEC. The journal reads
	// RRtypes only, which is what keeps regenerated NSECs out of it.
	nsecRem, nsecAdd := RRDiff(OwnerNsec(old).RRs, OwnerNsec(new).RRs)
	nsecSigRem, nsecSigAdd := RRDiff(OwnerNsec(old).RRSIGs, OwnerNsec(new).RRSIGs)
	if len(nsecRem) > 0 || len(nsecSigRem) > 0 {
		rs := core.RRset{Name: name, Class: dns.ClassINET, RRtype: dns.TypeNSEC, RRs: nsecRem, RRSIGs: nsecSigRem}
		removed = append(removed, rs)
		records += rrsetRecords(rs)
	}
	if len(nsecAdd) > 0 || len(nsecSigAdd) > 0 {
		rs := core.RRset{Name: name, Class: dns.ClassINET, RRtype: dns.TypeNSEC, RRs: nsecAdd, RRSIGs: nsecSigAdd}
		added = append(added, rs)
		records += rrsetRecords(rs)
	}

	apexSOA := name == zoneName
	for _, t := range sorted {
		ors := OwnerRRset(old, t)
		nrs := OwnerRRset(new, t)
		if RRsetEqual(ors, nrs) {
			continue
		}
		remRRs, addRRs := RRDiff(ors.RRs, nrs.RRs)
		remSigs, addSigs := RRDiff(ors.RRSIGs, nrs.RRSIGs)
		if apexSOA && t == dns.TypeSOA {
			// The bracketing FromSOA/ToSOA carry the SOA change on the wire;
			// a bare SOA inside a diff section would break client framing.
			remRRs, addRRs = nil, nil
		}
		if len(remRRs) > 0 || len(remSigs) > 0 {
			rs := core.RRset{Name: name, Class: dns.ClassINET, RRtype: t, RRs: remRRs, RRSIGs: remSigs}
			removed = append(removed, rs)
			records += rrsetRecords(rs)
		}
		if len(addRRs) > 0 || len(addSigs) > 0 {
			rs := core.RRset{Name: name, Class: dns.ClassINET, RRtype: t, RRs: addRRs, RRSIGs: addSigs}
			added = append(added, rs)
			records += rrsetRecords(rs)
		}
	}
	return removed, added, records
}

// RRDiff returns the string-keyed set difference between two RR slices:
// RRs only in a (removed) and RRs only in b (added). A TTL or RDATA change
// therefore becomes delete-old + add-new, per RFC 1995.
func RRDiff(a, b []dns.RR) (onlyA, onlyB []dns.RR) {
	inA := make(map[string]bool, len(a))
	for _, rr := range a {
		inA[rr.String()] = true
	}
	inB := make(map[string]bool, len(b))
	for _, rr := range b {
		inB[rr.String()] = true
	}
	for _, rr := range a {
		if !inB[rr.String()] {
			onlyA = append(onlyA, rr)
		}
	}
	for _, rr := range b {
		if !inA[rr.String()] {
			onlyB = append(onlyB, rr)
		}
	}
	return onlyA, onlyB
}

func rrsetRecords(rs core.RRset) int { return len(rs.RRs) + len(rs.RRSIGs) }

// ixfrQuerySOA returns the SOA the client presented in the IXFR query's
// authority section (the serial it currently holds), or nil.
func ixfrQuerySOA(r *dns.Msg) *dns.SOA {
	if r == nil {
		return nil
	}
	for _, rr := range r.Ns {
		if soa, ok := rr.(*dns.SOA); ok {
			return soa
		}
	}
	return nil
}

// DeltaSteps returns the contiguous run of chain links leading from
// clientSerial to the pinned snapshot's serial, or ok=false when no provable
// path exists (caller then serves a full transfer, RFC 1995 §4).
func DeltaSteps(snap *Snapshot, clientSerial uint32) (steps []Ixfr, ok bool) {
	if snap == nil || len(snap.IxfrChain) == 0 {
		return nil, false
	}
	chain := snap.IxfrChain
	start := -1
	for i := range chain {
		if chain[i].FromSerial == clientSerial {
			// Two retained versions had this serial (it went round): which of
			// them the client holds is not known.
			if start >= 0 {
				return nil, false
			}
			start = i
		}
	}
	// Moved: the serial has been all the way round since the history began, so
	// a version trimmed from it may have had this one too.
	if start < 0 || chain[start].Moved >= 1<<32 {
		return nil, false
	}
	for i := start; i < len(chain); i++ {
		if chain[i].FromSOA == nil || chain[i].ToSOA == nil {
			return nil, false
		}
		if i > start && chain[i].FromSerial != chain[i-1].ToSerial {
			return nil, false
		}
	}
	if chain[len(chain)-1].ToSerial != snap.Serial {
		return nil, false
	}
	return chain[start:], true
}

func soaOnlyRRset(soa *dns.SOA) core.RRset {
	return core.RRset{
		Name:   soa.Hdr.Name,
		Class:  soa.Hdr.Class,
		RRtype: dns.TypeSOA,
		RRs:    []dns.RR{soa},
	}
}

func isUDPTransport(w dns.ResponseWriter) bool {
	if w == nil || w.RemoteAddr() == nil {
		return false
	}
	switch w.RemoteAddr().(type) {
	case *net.UDPAddr:
		return true
	}
	return false
}

// singleSOAReply answers an IXFR query with a single SOA at the current
// serial: the up-to-date/client-ahead answer (RFC 1995 §2) and the
// retry-over-TCP signal for UDP (RFC 1995 §4). Signed like the request.
func singleSOAReply(w dns.ResponseWriter, r *dns.Msg, zoneName string, logger *log.Logger, soa *dns.SOA) (int, error) {
	m := new(dns.Msg)
	m.SetReply(r)
	m.Authoritative = true
	m.Answer = []dns.RR{soa}
	SignResponseLikeRequest(w, r, m)
	if err := w.WriteMsg(m); err != nil {
		logger.Printf("ZoneTransferOut: %s: WriteMsg on IXFR single-SOA reply failed: %v",
			dns.Fqdn(zoneName), err)
		return 0, err
	}
	return 1, nil
}

// emitIxfrDelta streams the RFC 1995 difference sequences through the shared
// transfer batcher: SOA(cur), then per step FromSOA / removed / ToSOA / added,
// then the trailing SOA(cur) via the same flush-before-trailing treatment as
// the full-transfer path.
func emitIxfrDelta(bs *batchState, currentSOA *dns.SOA, steps []Ixfr) (int, error) {
	if !appendRRset(bs, soaOnlyRRset(currentSOA)) {
		return 0, nil
	}
	for i := range steps {
		st := &steps[i]
		if !appendRRset(bs, soaOnlyRRset(st.FromSOA)) {
			return 0, nil
		}
		for _, rs := range st.Removed {
			if !appendRRset(bs, rs) {
				return 0, nil
			}
		}
		if !appendRRset(bs, soaOnlyRRset(st.ToSOA)) {
			return 0, nil
		}
		for _, rs := range st.Added {
			if !appendRRset(bs, rs) {
				return 0, nil
			}
		}
	}
	return finishTransferWithTrailingSOA(bs, currentSOA)
}

// RRsetEqual reports whether two RRsets hold the same records and signatures,
// in the same order.
func RRsetEqual(a, b core.RRset) bool {
	if len(a.RRs) != len(b.RRs) || len(a.RRSIGs) != len(b.RRSIGs) {
		return false
	}
	for i := range a.RRs {
		if a.RRs[i].String() != b.RRs[i].String() {
			return false
		}
	}
	for i := range a.RRSIGs {
		if a.RRSIGs[i].String() != b.RRSIGs[i].String() {
			return false
		}
	}
	return true
}
