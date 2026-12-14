/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package discovery

/*
 * The generic SVCB layer: one owner's SVCB RRset read by RFC 9460 alone,
 * with no transport policy in it. It knows ServiceMode and AliasMode, the
 * mandatory keys (understood and present), a "." target, the port, the
 * address hints, alpn as written and dohpath. What the records mean for
 * transports (oots, which alpn values count, dohpath rules) is the transport
 * signal reader's (signal.go). Other SVCB readers in tdns are to move onto
 * this layer once it has a package of its own.
 */

import (
	"net"

	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

// SVCBSet is the SVCB RRset of one owner, read.
type SVCBSet struct {
	// Owner is the owner the records were read at, fully qualified.
	Owner string
	// Alias is the TargetName of an AliasMode record at the owner, "" when
	// there is none; "." means no service. A client uses the ServiceMode
	// records beside an AliasMode one for nothing (RFC 9460 section 2.4.1).
	// With several, the first is taken (section 2.4.2 lets a client pick
	// any).
	Alias string
	// Records are the ServiceMode records at the owner, in the order given.
	Records []SVCBRecord
	// Malformed says why the RRset is malformed, nil when it is not: a
	// record whose mandatory list names a key twice, or names mandatory
	// itself (RFC 9460 section 8). A client rejects the entire RRset then
	// (section 2.2), whatever its other records hold.
	Malformed []string
}

// SVCBRecord is one ServiceMode record, read.
type SVCBRecord struct {
	RR       *dns.SVCB
	Priority uint16
	// Target is the effective TargetName, fully qualified: the owner for a
	// TargetName of "." (RFC 9460 section 2.5.2).
	Target string
	// Dot says the TargetName is ".".
	Dot bool
	// ALPN is the alpn SvcParam as written, nil for none.
	ALPN []string
	// NoDefaultALPN says the record has no-default-alpn.
	NoDefaultALPN bool
	// Port is the port SvcParam, 0 for none.
	Port uint16
	// Hints are the ipv4hint and ipv6hint addresses.
	Hints []net.IP
	// DoHPath is the dohpath URI template (RFC 9461 section 5), "" for
	// none.
	DoHPath string
	// Extra are the A and AAAA records for Target in the additional
	// section that came with the RRset.
	Extra []net.IP
	// Usable is false for a record a client must ignore: one that makes a
	// key mandatory that the reader does not understand (RFC 9460 section
	// 8); one that is not self-consistent (section 2.4.3), because it makes
	// a key mandatory that it does not hold (section 8) or has
	// no-default-alpn and no alpn (section 7.1.1); and one that is
	// malformed (SVCBSet.Malformed). Problems say which.
	Usable   bool
	Problems []string
}

// ReadSVCB reads the SVCB records of owner among rrs, records of other names
// and types left out. understood says which SvcParamKeys the caller acts on;
// a record that makes any other key mandatory is not usable, and neither is
// one that is malformed or not self-consistent (SVCBRecord.Usable). nil
// understands every key. extra is the additional section, for the targets'
// addresses; it may be nil.
func ReadSVCB(owner string, rrs, extra []dns.RR, understood func(dns.SVCBKey) bool) SVCBSet {
	set := SVCBSet{Owner: dns.Fqdn(owner)}
	for _, rr := range rrs {
		sv, ok := rr.(*dns.SVCB)
		if !ok || !core.EqualNames(sv.Hdr.Name, set.Owner) {
			continue
		}
		if sv.Priority == 0 {
			if set.Alias == "" {
				set.Alias = dns.Fqdn(sv.Target)
			}
			continue
		}
		r, malformed := readSVCBRecord(sv, set.Owner, extra, understood)
		set.Records = append(set.Records, r)
		set.Malformed = append(set.Malformed, malformed...)
	}
	return set
}

// readSVCBRecord reads one ServiceMode record, and says why it is
// malformed, nil when it is not.
//
// The order of the mandatory list is not judged. On the wire the keys are in
// increasing order (RFC 9460 section 8), but in presentation format any order
// is valid; the dns library keeps the order it was given whichever way the
// record came, and sorts the keys when it packs them, so a decoded record
// cannot show which way it came.
func readSVCBRecord(sv *dns.SVCB, owner string, extra []dns.RR, understood func(dns.SVCBKey) bool) (SVCBRecord, []string) {
	r := SVCBRecord{RR: sv, Priority: sv.Priority, Usable: true}
	var mandatory []dns.SVCBKey
	present := map[dns.SVCBKey]bool{}
	for _, kv := range sv.Value {
		present[kv.Key()] = true
		switch v := kv.(type) {
		case *dns.SVCBMandatory:
			mandatory = v.Code
		case *dns.SVCBAlpn:
			r.ALPN = v.Alpn
		case *dns.SVCBNoDefaultAlpn:
			r.NoDefaultALPN = true
		case *dns.SVCBPort:
			r.Port = v.Port
		case *dns.SVCBIPv4Hint:
			r.Hints = append(r.Hints, v.Hint...)
		case *dns.SVCBIPv6Hint:
			r.Hints = append(r.Hints, v.Hint...)
		case *dns.SVCBDoHPath:
			r.DoHPath = v.Template
		}
	}
	var malformed []string
	listed := map[dns.SVCBKey]bool{}
	for _, k := range mandatory {
		switch {
		case k == dns.SVCB_MANDATORY:
			malformed = append(malformed, "mandatory lists mandatory")
		case listed[k]:
			malformed = append(malformed, "mandatory lists "+k.String()+" twice")
		}
		listed[k] = true
	}
	if len(malformed) > 0 {
		r.Problems = append(r.Problems, malformed...)
		r.Usable = false
	}
	for _, k := range mandatory {
		if understood != nil && !understood(k) && k != dns.SVCB_MANDATORY {
			r.Problems = append(r.Problems, "mandatory "+k.String())
			r.Usable = false
		}
	}
	if r.NoDefaultALPN && len(r.ALPN) == 0 {
		r.Problems = append(r.Problems, "no-default-alpn without alpn")
		r.Usable = false
	}
	for _, k := range mandatory {
		if !present[k] {
			r.Problems = append(r.Problems, "mandatory "+k.String()+" absent")
			r.Usable = false
		}
	}
	r.Target = dns.Fqdn(sv.Target)
	if r.Target == "." {
		r.Dot, r.Target = true, owner
	}
	r.Extra = addrsIn(extra, r.Target)
	return r, malformed
}

// addrsIn are the addresses the A and AAAA records for name in rrs hold.
func addrsIn(rrs []dns.RR, name string) (ips []net.IP) {
	for _, x := range rrs {
		if !core.EqualNames(x.Header().Name, name) {
			continue
		}
		switch a := x.(type) {
		case *dns.A:
			ips = append(ips, a.A)
		case *dns.AAAA:
			ips = append(ips, a.AAAA)
		}
	}
	return ips
}
