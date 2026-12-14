package tdns

import (
	"fmt"
	"slices"
	"strings"

	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

// An RRset that does not fit in one message cannot be served: a query for it
// cannot be answered, and every full transfer of the zone is cut off at it. So
// it is refused where it enters the zone. A DNSKEY RRset is the exception and
// is accepted at any size: one close to the limit may be fitted to a response
// with more care than this check has.

// maxRRsetSize is what an RRset and its signatures may take: a DNS message less
// room for its header, question, OPT and TSIG. The room holds the longest names
// a zone and a key can have, so a set admitted here fits any transfer of it. It
// is not safeMessageSize, which is how full a transfer message is made with many
// sets.
const maxRRsetSize = dns.MaxMsgSize - 1024

// recordsSize estimates what rrs take in a message that is not compressed. It
// is not under.
func recordsSize(rrs []dns.RR) int {
	size := 0
	for _, rr := range rrs {
		size += dns.Len(rr)
	}
	return size
}

// nameLen is what a name takes in a message that is not compressed, however it
// is written: an escape such as \. or \105 is one byte there.
func nameLen(name string) int {
	if name == "." {
		return 1
	}
	if strings.Contains(name, `\`) {
		var buf [256]byte
		if n, err := dns.PackDomainName(name, buf[:], 0, nil, false); err == nil {
			return n
		}
	}
	return len(name) + 1
}

// signatureRoom is what the zone's keys add to an RRset at owner: the
// signatures on the apex SOA, each under owner's name instead of the apex.
func signatureRoom(apexSigs []dns.RR, apex string) func(owner string) int {
	size := recordsSize(apexSigs)
	return func(owner string) int {
		return size + len(apexSigs)*(nameLen(owner)-nameLen(apex))
	}
}

// servedSize is what rs takes with its signatures. zoneSigs is what the zone's
// keys add to it (signatureRoom), and stands in for the signatures of a set
// that does not carry them yet. As in the transfer
// out, a set the estimate calls too large is measured.
func servedSize(rs core.RRset, zoneSigs int) int {
	size := recordsSize(rs.RRs) + max(recordsSize(rs.RRSIGs), zoneSigs)
	if size > maxRRsetSize {
		size = packedSize(rs.RRs) + max(packedSize(rs.RRSIGs), zoneSigs)
	}
	return size
}

// oversizeRRsets names the RRsets in data that are too large to serve.
func oversizeRRsets(data *core.NameMap[OwnerData], apex string) []string {
	var apexSigs []dns.RR
	if od, ok := data.Get(apex); ok {
		apexSigs = od.RRtypes.GetOnlyRRSet(dns.TypeSOA).RRSIGs
	}
	zoneSigs := signatureRoom(apexSigs, apex)
	var big []string
	data.IterCb(func(name string, od OwnerData) {
		for _, rrtype := range od.RRtypes.Keys() {
			if rrtype == dns.TypeDNSKEY {
				continue
			}
			if size := servedSize(od.RRtypes.GetOnlyRRSet(rrtype), zoneSigs(name)); size > maxRRsetSize {
				big = append(big, oversizeText(name, rrtype, size))
			}
		}
		// The NSEC set is held apart from RRtypes, and is served like any set.
		if size := servedSize(od.NSEC, zoneSigs(name)); size > maxRRsetSize {
			big = append(big, oversizeText(name, dns.TypeNSEC, size))
		}
	})
	slices.Sort(big)
	return big
}

func oversizeText(owner string, rrtype uint16, size int) string {
	return fmt.Sprintf("the %s %s RRset would take %d bytes, more than one DNS message carries",
		owner, dns.Type(rrtype), size)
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
