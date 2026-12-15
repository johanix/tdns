package xfr

import (
	"fmt"
	"slices"

	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

// An RRset that does not fit in one message cannot be served: a query for it
// cannot be answered, and every full transfer of the zone is cut off at it. So
// it is refused where it enters the zone. A DNSKEY RRset is the exception and
// is accepted at any size: one close to the limit may be fitted to a response
// with more care than this check has.

// MaxRRsetSize is what an RRset and its signatures may take: a DNS message less
// room for its header, question, OPT and TSIG. The room holds the longest names
// a zone and a key can have, so a set admitted here fits any transfer of it. It
// is not safeMessageSize, which is how full a transfer message is made with many
// sets.
const MaxRRsetSize = dns.MaxMsgSize - 1024

// RecordsSize estimates what rrs take in a message that is not compressed. It
// is not under.
func RecordsSize(rrs []dns.RR) int {
	size := 0
	for _, rr := range rrs {
		size += dns.Len(rr)
	}
	return size
}

// SignatureRoom is what the zone's keys add to an RRset at owner: the
// signatures on the apex SOA, each under owner's name instead of the apex.
func SignatureRoom(apexSigs []dns.RR, apex string) func(owner string) int {
	size := RecordsSize(apexSigs)
	return func(owner string) int {
		return size + len(apexSigs)*(NameLen(owner)-NameLen(apex))
	}
}

// ServedSize is what rs takes with its signatures. zoneSigs is what the zone's
// keys add to it (SignatureRoom), and stands in for the signatures of a set
// that does not carry them yet. As in the transfer
// out, a set the estimate calls too large is measured.
func ServedSize(rs core.RRset, zoneSigs int) int {
	size := RecordsSize(rs.RRs) + max(RecordsSize(rs.RRSIGs), zoneSigs)
	if size > MaxRRsetSize {
		size = PackedSize(rs.RRs) + max(PackedSize(rs.RRSIGs), zoneSigs)
	}
	return size
}

// OversizeRRsets names the RRsets in data that are too large to serve.
func OversizeRRsets(data *core.NameMap[OwnerData], apex string) []string {
	var apexSigs []dns.RR
	if od, ok := data.Get(apex); ok {
		apexSigs = od.RRtypes.GetOnlyRRSet(dns.TypeSOA).RRSIGs
	}
	zoneSigs := SignatureRoom(apexSigs, apex)
	var big []string
	data.IterCb(func(name string, od OwnerData) {
		big = append(big, oversizeAt(name, &od, zoneSigs(name))...)
	})
	slices.Sort(big)
	return big
}

// oversizeAt names the RRsets at one owner that are too large to serve.
func oversizeAt(name string, od *OwnerData, zoneSigs int) []string {
	var big []string
	for _, rrtype := range od.RRtypes.Keys() {
		if rrtype == dns.TypeDNSKEY {
			continue
		}
		if size := ServedSize(od.RRtypes.GetOnlyRRSet(rrtype), zoneSigs); size > MaxRRsetSize {
			big = append(big, OversizeText(name, rrtype, size))
		}
	}
	// The NSEC set is held apart from RRtypes, and is served like any set.
	if size := ServedSize(od.NSEC, zoneSigs); size > MaxRRsetSize {
		big = append(big, OversizeText(name, dns.TypeNSEC, size))
	}
	return big
}

// OversizeText says why an RRset of size bytes is refused.
func OversizeText(owner string, rrtype uint16, size int) string {
	return fmt.Sprintf("the %s %s RRset would take %d bytes, more than one DNS message carries",
		owner, dns.Type(rrtype), size)
}
