package tdns

import (
	"fmt"
	"slices"

	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

// An RRset that does not fit in one message cannot be served: a query for it
// cannot be answered, and every full transfer of the zone is cut off at it. So
// it is refused where it enters the zone. "Fits" is what the transfer out
// asks: records and signatures under safeMessageSize.

// recordsSize estimates what rrs take in a message that is not compressed. It
// is not under.
func recordsSize(rrs []dns.RR) int {
	size := 0
	for _, rr := range rrs {
		size += dns.Len(rr)
	}
	return size
}

// servedSize is what rs takes with its signatures. zoneSigs is what the zone's
// keys add to an RRset, the size of the apex SOA's signatures, and stands in
// for the signatures of a set that does not carry them yet. As in the transfer
// out, a set the estimate calls too large is measured.
func servedSize(rs core.RRset, zoneSigs int) int {
	size := recordsSize(rs.RRs) + max(recordsSize(rs.RRSIGs), zoneSigs)
	if size >= safeMessageSize {
		size = packedSize(rs.RRs) + max(packedSize(rs.RRSIGs), zoneSigs)
	}
	return size
}

// oversizeRRsets names the RRsets in data that are too large to serve.
func oversizeRRsets(data *core.NameMap[OwnerData], apex string) []string {
	zoneSigs := 0
	if od, ok := data.Get(apex); ok {
		zoneSigs = recordsSize(od.RRtypes.GetOnlyRRSet(dns.TypeSOA).RRSIGs)
	}
	var big []string
	data.IterCb(func(name string, od OwnerData) {
		for _, rrtype := range od.RRtypes.Keys() {
			if size := servedSize(od.RRtypes.GetOnlyRRSet(rrtype), zoneSigs); size >= safeMessageSize {
				big = append(big, oversizeText(name, rrtype, size))
			}
		}
	})
	slices.Sort(big)
	return big
}

func oversizeText(owner string, rrtype uint16, size int) string {
	return fmt.Sprintf("the %s %s RRset would take %d bytes, more than one DNS message carries",
		owner, dns.TypeToString[rrtype], size)
}

// ownerForNextChange is the owner as the next change would find it: staged if
// there is a working set, published if not. Unlike stagedOwner it builds no
// working set, so a check that refuses a change leaves no trace. The caller
// holds zd.mu.
func (zd *ZoneData) ownerForNextChange(name string) *OwnerData {
	if zd.workingSet != nil {
		return zd.workingSet[core.CanonicalizeName(name)]
	}
	if snap := zd.publishedSnapshot(); snap != nil {
		return getOwnerFrom(snap, name)
	}
	if zd.Data != nil {
		if od, ok := zd.Data.Get(name); ok {
			return &od
		}
	}
	return nil
}

// refuseOversizeUpdateLocked applies an update's actions to a copy of each
// RRset they touch, as the appliers do (RFC 2136: class ANY deletes a set,
// class NONE one record, class IN adds one), and refuses the update if it
// would add to a set that is then too large to serve. One that only takes
// records out is not refused, so that such a set can be repaired. Nothing is
// staged by this; the caller holds zd.mu.
func (zd *ZoneData) refuseOversizeUpdateLocked(actions []dns.RR) error {
	type setKey struct {
		owner  string
		rrtype uint16
	}
	sets := map[setKey][]dns.RR{}
	added := map[setKey]bool{}
	load := func(k setKey) []dns.RR {
		rrs, ok := sets[k]
		if !ok {
			if od := zd.ownerForNextChange(k.owner); od != nil {
				rrs = slices.Clone(od.RRtypes.GetOnlyRRSet(k.rrtype).RRs)
			}
			sets[k] = rrs
		}
		return rrs
	}
	for _, rr := range actions {
		h := rr.Header()
		k := setKey{core.CanonicalizeName(h.Name), h.Rrtype}
		switch {
		case h.Class == dns.ClassANY && h.Rrtype == dns.TypeANY:
			if od := zd.ownerForNextChange(k.owner); od != nil {
				for _, rrtype := range od.RRtypes.Keys() {
					sets[setKey{k.owner, rrtype}] = nil
				}
			}
			for other := range sets {
				if other.owner == k.owner {
					sets[other], added[other] = nil, false
				}
			}
		case h.Class == dns.ClassANY:
			sets[k], added[k] = nil, false
		case h.Class == dns.ClassNONE:
			want := dns.Copy(rr)
			want.Header().Class = dns.ClassINET
			sets[k] = slices.DeleteFunc(load(k), func(have dns.RR) bool { return core.IsDuplicate(have, want) })
		case h.Class == dns.ClassINET:
			if rrs := load(k); !containsRR(rrs, rr) {
				sets[k], added[k] = append(rrs, rr), true
			}
		}
	}

	// From the published apex: a change being built may have dropped the SOA's
	// signatures until it is signed.
	zoneSigs := 0
	if apex := getOwnerFrom(zd.publishedSnapshot(), zd.ZoneName); apex != nil {
		zoneSigs = recordsSize(apex.RRtypes.GetOnlyRRSet(dns.TypeSOA).RRSIGs)
	}
	for k, rrs := range sets {
		if !added[k] {
			continue
		}
		if size := servedSize(core.RRset{RRs: rrs}, zoneSigs); size >= safeMessageSize {
			return fmt.Errorf("zone %s: update refused: %s", zd.ZoneName, oversizeText(k.owner, k.rrtype, size))
		}
	}
	return nil
}
