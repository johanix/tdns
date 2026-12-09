/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package discovery

import (
	"fmt"
	"net"
	"slices"
	"sort"

	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

// The two kinds of signal, told apart by their data (Signal.Source).
const (
	styleAuth     = "auth-style"     // records with oots
	styleResolver = "resolver-style" // alpn, and no oots
)

// svcbEP is one transport a signal offers, with the addresses the answer
// itself gives for its target name.
type svcbEP struct {
	kind   string
	port   int    // 0: the port discovery asked on (udp the signal does not name)
	target string // the target name; "" for udp the signal does not name
	dot    bool   // the target is the server itself (SignalEndpoint.Self)
	forced bool   // the server itself, wherever read: its port was refused
	prio   uint16
	path   string   // dohpath, for doh
	http   []string // HTTP versions, for doh
	hints  []net.IP
	extra  []net.IP // A and AAAA for target in the additional section
	weight int      // oots weight; -1 for none
}

// svcbSignal is what an answer says for one owner.
type svcbSignal struct {
	style   string // styleAuth, styleResolver, or "": none
	records int    // ServiceMode records of the owner
	eps     []svcbEP
	alias   string // the target of an AliasMode record, "" if none
	// The end of the owner's CNAME chain when the answer holds no SVCB
	// record there: the name to ask next. "" if none.
	cname   string
	ignored []string
	// For an auth-style signal: udp's weight (-1 when the signal names
	// none), and how many encrypted transports it offers with a weight
	// above 1.
	udp     int
	offered int
	// read is what ReadSignal made of the records.
	read Signal
}

// maxCNAME bounds the CNAME chain readSignal follows in one answer.
const maxCNAME = 8

// canonical is the name owner's CNAME chain in answer ends at: owner itself
// when the answer holds no CNAME for it.
func canonical(answer []dns.RR, owner string) string {
	for range maxCNAME {
		next := ""
		for _, rr := range answer {
			if c, ok := rr.(*dns.CNAME); ok && core.EqualNames(c.Hdr.Name, owner) {
				next = dns.Fqdn(c.Target)
				break
			}
		}
		if next == "" {
			break
		}
		owner = next
	}
	return owner
}

// readSignal reads the SVCB records for owner in an answer, at the end of
// owner's CNAME chain in it (canonical): SVCB has ordinary CNAME processing.
// When the chain ends at a name with no SVCB record in the answer, that name
// is returned for the caller to ask (cname). The records are read by
// ReadSignal, with opts: a signal read from oots is auth-style, one read
// from alpn resolver-style, and its endpoints are those of that style
// (authEPs, resolverEPs). An AliasMode record is returned for the caller to
// follow; the ServiceMode records beside it do not count (RFC 9460 section
// 2.4.1).
func readSignal(answer, extra []dns.RR, owner string, opts SignalOptions) svcbSignal {
	s := svcbSignal{udp: -1}
	asked := owner
	owner = canonical(answer, owner)
	s.read = ReadSignal(owner, answer, extra, opts)
	s.records, s.alias = s.read.Records, s.read.Alias
	if s.records == 0 && s.alias == "" && !core.EqualNames(owner, asked) {
		s.cname = owner
	}
	s.ignored = s.read.Ignored
	var ign []string
	switch s.read.Source {
	case SourceOOTS:
		s.style = styleAuth
		s.eps, s.udp, s.offered, ign = s.authEPs()
	case SourceALPN:
		s.style = styleResolver
		s.eps, ign = s.resolverEPs()
	}
	s.ignored = dedup(append(s.ignored, ign...))
	sortEPs(s.eps)
	return s
}

// sortEPs puts endpoints in SvcPriority order, the order of equal ones kept:
// dog's choice keeps the first of equal shares.
func sortEPs(eps []svcbEP) {
	sort.SliceStable(eps, func(i, j int) bool { return eps[i].prio < eps[j].prio })
}

// authEPs are the endpoints of a signal used at an auth server that may get
// a share of the load: udp, and each encrypted transport with a weight above
// 1, from the combined signal (Signal.Endpoints). A signal read from alpn
// is read as oots at weight 100 (R4). udp with no weight in the signal is
// at the server's own address, on the port discovery asked on; its weight is
// then the default, 100. tcp is never drawn (TransportPool), and doh that is
// offered over h3 alone cannot be used (usableHTTP). With no transport, eps
// is nil: no signal.
func (s svcbSignal) authEPs() (eps []svcbEP, udp, offered int, ignored []string) {
	udp = -1
	if len(s.read.Endpoints) == 0 {
		return nil, udp, 0, nil
	}
	if e, ok := s.read.Endpoint(KindUDP); ok {
		udp = e.Weight
		eps = append(eps, toEP(e, e.Weight))
	} else {
		eps = append(eps, svcbEP{kind: KindUDP, weight: -1})
	}
	for _, e := range s.read.Endpoints {
		switch {
		case e.Transport == KindUDP:
		case e.Transport == KindTCP:
			ignored = append(ignored, fmt.Sprintf("tcp:%d (optional only)", e.Weight))
		case e.Weight <= 1:
			ignored = append(ignored, fmt.Sprintf("%s:%d not used", e.Transport, e.Weight))
		case !usableHTTP(e):
			offered++
			ignored = append(ignored, "doh over h3 only")
		default:
			offered++
			eps = append(eps, toEP(e, e.Weight))
		}
	}
	return eps, udp, offered, ignored
}

// resolverEPs are the endpoints of a resolver's signal: every transport of
// every record (Signal.ByRecord), in SvcPriority order, with no weight.
// doh that is offered over h3 alone cannot be used (usableHTTP).
func (s svcbSignal) resolverEPs() (eps []svcbEP, ignored []string) {
	for _, e := range s.read.ByRecord {
		if !usableHTTP(e) {
			ignored = append(ignored, "doh over h3 only")
			continue
		}
		eps = append(eps, toEP(e, -1))
	}
	return eps, ignored
}

// usableHTTP says whether discovery's callers can use e: doh only over h2,
// as they have no HTTP/3 client.
func usableHTTP(e SignalEndpoint) bool {
	return e.Transport != KindDoH || slices.Contains(e.HTTP, ALPNH2)
}

func toEP(e SignalEndpoint, weight int) svcbEP {
	return svcbEP{kind: e.Transport, port: e.Port, target: e.Target, dot: e.Self,
		forced: e.PortRefused, prio: e.Priority, path: e.DoHPath, http: e.HTTP,
		hints: e.Hints, extra: e.Extra, weight: weight}
}
