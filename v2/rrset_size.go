package tdns

// The size rule itself is xfr's (rrset_size.go there); here is how an UPDATE
// meets it.

import (
	"fmt"
	"slices"

	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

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
// records out is not refused, so that such a set can be repaired. An applier
// leaves out what the update policy does not allow, and keeps some sets at the
// apex: so does this, or a set that stays would be counted as gone. child says
// which applier. Nothing is staged by this; the caller holds zd.mu.
func (zd *ZoneData) refuseOversizeUpdateLocked(ur UpdateRequest, child bool) error {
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
	allowed := func(owner string, rrtype uint16) bool {
		if child {
			_, ok := zd.UpdatePolicy.Child.RRtypes[rrtype]
			return ok
		}
		return ur.typeAllowed(zd, owner, rrtype)
	}
	for i, rr := range ur.Actions {
		h := rr.Header()
		k := setKey{core.CanonicalizeName(h.Name), h.Rrtype}
		apex := core.EqualNames(h.Name, zd.ZoneName)
		switch {
		case h.Class == dns.ClassANY && h.Rrtype == dns.TypeANY:
			// Delete everything at the name. The child applier does nothing
			// with it.
			if child {
				continue
			}
			var types []uint16
			if od := zd.ownerForNextChange(k.owner); od != nil {
				types = od.RRtypes.Keys()
			}
			for other := range sets {
				if other.owner == k.owner {
					types = append(types, other.rrtype)
				}
			}
			for _, rrtype := range types {
				kept := apex && (apexRetainedOnDelname(rrtype) || rrtype == dns.TypeZONEMD && zd.zoneManagesZonemd())
				if !kept && allowed(h.Name, rrtype) {
					gone := setKey{k.owner, rrtype}
					sets[gone], added[gone] = nil, false
				}
			}
		case !allowed(h.Name, h.Rrtype):
		case h.Class == dns.ClassANY:
			// The apex SOA stays, and the apex NS unless the update replaces it.
			if apex && (h.Rrtype == dns.TypeSOA ||
				h.Rrtype == dns.TypeNS && !updateReplacesRRset(ur.Actions[i+1:], h.Name, h.Rrtype)) {
				continue
			}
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
	var apexSigs []dns.RR
	if apex := getOwnerFrom(zd.publishedSnapshot(), zd.ZoneName); apex != nil {
		apexSigs = apex.RRtypes.GetOnlyRRSet(dns.TypeSOA).RRSIGs
	}
	zoneSigs := signatureRoom(apexSigs, zd.ZoneName)
	for k, rrs := range sets {
		if !added[k] || k.rrtype == dns.TypeDNSKEY {
			continue
		}
		if size := servedSize(core.RRset{RRs: rrs}, zoneSigs(k.owner)); size > maxRRsetSize {
			return fmt.Errorf("zone %s: update refused: %s", zd.ZoneName, oversizeText(k.owner, k.rrtype, size))
		}
	}
	return nil
}
