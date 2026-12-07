/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package discovery

import (
	"fmt"
	"net"
	"sort"
	"strings"

	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

// The two kinds of signal, told apart by their data.
const (
	styleAuth     = "auth-style"     // ServiceMode records with oots
	styleResolver = "resolver-style" // alpn, and no oots
)

// DefaultDoHPath is where doh goes when an oots signal gives no dohpath:
// tdns-imr reads no dohpath and posts to /dns-query (core exchangeDoH).
const DefaultDoHPath = "/dns-query"

// svcbEP is one transport a signal offers, with the addresses the answer
// itself gives for its target name.
type svcbEP struct {
	kind   string
	port   int    // 0: the port discovery asked on (udp at ".")
	target string // the TargetName, "." replaced by the owner
	dot    bool   // the TargetName is "."
	prio   uint16
	path   string // dohpath, for doh
	hints  []net.IP
	extra  []net.IP // A and AAAA for target in the additional section
	weight int      // oots weight; -1 for none
}

// svcbUnderstood are the keys a record may make mandatory and still be used:
// the ones readSignal acts on.
var svcbUnderstood = map[dns.SVCBKey]bool{
	dns.SVCB_MANDATORY:       true,
	dns.SVCB_ALPN:            true,
	dns.SVCB_NO_DEFAULT_ALPN: true, // does not apply to dns (RFC 9461 4.1)
	dns.SVCB_PORT:            true,
	dns.SVCB_IPV4HINT:        true,
	dns.SVCB_IPV6HINT:        true,
	dns.SVCB_DOHPATH:         true,
	dns.SVCB_OOTS:            true,
}

// svcbRecord is one ServiceMode record, read.
type svcbRecord struct {
	sv     *dns.SVCB
	usable bool // no mandatory key it cannot honour
	target string
	dot    bool // the TargetName is "."
	alpns  []string
	port   int
	hints  []net.IP
	extra  []net.IP
	path   string
	oots   *dns.SVCBOots
	// What the oots offers (ootsOffer), when the record has one: the
	// tokens discovery acts on and their weights, and what was left out.
	ootsRaw  map[string]uint8
	ootsSkip []string
	// For a record with oots and a "." reached through an AliasMode record
	// (readSignal): the host "." names, the alias target's, and its
	// addresses in the additional section. The record is then read as one
	// with that target. "" when "." is the server itself.
	dotHost   string
	hostExtra []net.IP
}

// readRecord reads one ServiceMode record of owner. A record with a mandatory
// key it does not understand is not usable (RFC 9462 section 3), and nor is
// one with a mandatory key it does not hold, which is malformed (RFC 9460
// section 8). dotHost, when not "", is the host a "." in its oots names
// (readSignal).
func readRecord(sv *dns.SVCB, extra []dns.RR, owner, dotHost string) (svcbRecord, []string) {
	r := svcbRecord{sv: sv, usable: true}
	var ignored []string
	var mandatory []dns.SVCBKey
	present := map[dns.SVCBKey]bool{}
	for _, kv := range sv.Value {
		present[kv.Key()] = true
		switch v := kv.(type) {
		case *dns.SVCBMandatory:
			mandatory = v.Code
			for _, k := range v.Code {
				if !svcbUnderstood[k] {
					ignored = append(ignored, "mandatory "+k.String())
					r.usable = false
				}
			}
		case *dns.SVCBAlpn:
			r.alpns = v.Alpn
		case *dns.SVCBPort:
			r.port = int(v.Port)
		case *dns.SVCBIPv4Hint:
			r.hints = append(r.hints, v.Hint...)
		case *dns.SVCBIPv6Hint:
			r.hints = append(r.hints, v.Hint...)
		case *dns.SVCBDoHPath:
			r.path = v.Template
		case *dns.SVCBOots:
			r.oots = v
		}
	}
	for _, k := range mandatory {
		if !present[k] {
			ignored = append(ignored, "mandatory "+k.String()+" absent")
			r.usable = false
		}
	}
	r.target = dns.Fqdn(sv.Target)
	if r.target == "." {
		r.dot, r.target = true, dns.Fqdn(owner)
		if r.oots != nil {
			r.dotHost = dotHost
		}
	}
	addrs := func(name string) (ips []net.IP) {
		for _, x := range extra {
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
	r.extra = addrs(r.target)
	if r.dotHost != "" {
		r.hostExtra = addrs(r.dotHost)
	}
	if r.oots != nil {
		r.ootsRaw, r.ootsSkip = ootsOffer(r)
	}
	return r, ignored
}

// ootsOffer is what a record's oots offers: its tokens and weights
// (ootsWeights), less do53 on a record with a target or a port, which do53
// never carries, as tdns-imr has it, a "." that names the alias target's
// host (dotHost) counting as a target; and what was left out. A record
// whose offer is empty is no auth-style signal.
func ootsOffer(r svcbRecord) (raw map[string]uint8, skipped []string) {
	raw, skipped = ootsWeights(r.oots)
	if _, ok := raw["do53"]; ok && (!r.dot || r.port != 0 || r.dotHost != "") {
		delete(raw, "do53")
		skipped = append(skipped, "do53 with a target or port")
	}
	return raw, skipped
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
}

// maxCNAME bounds the CNAME chain readSignal follows in one answer.
const maxCNAME = 8

// dnsHost is name without a leading _dns. label, in any case: the host a
// transport signal's owner is for. A name without one is its own host.
func dnsHost(name string) string {
	name = dns.Fqdn(name)
	if len(name) > len("_dns.") && strings.EqualFold(name[:len("_dns.")], "_dns.") {
		return name[len("_dns."):]
	}
	return name
}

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
// is returned for the caller to ask (cname). Usable records whose oots
// offers a transport (ootsOffer) make an auth-style signal, read as
// tdns-imr reads it (ootsEndpoints); otherwise usable records with alpn make
// a resolver-style one, read by alpn (alpnEndpoints). A record that is not
// usable counts for neither, and why is kept. An AliasMode record is
// returned for the caller to follow; the ServiceMode records beside it do
// not count (RFC 9460 section 2.4.1). dohPath is where an oots doh with no
// dohpath goes.
//
// aliasFrom is the server whose AliasMode record led to owner, "" when none
// did. A "." target is the record's owner (RFC 9460 section 2.5.2), so after
// an alias a "." in an oots record names the alias target's host: the owner
// at the end of the chain without its _dns. label. Unless that host is
// aliasFrom itself, the record is read as one with that target, as tdns-imr
// reads it (svcbSignalSet.forServer): its port goes with that host, and
// do53 is dropped from it. A CNAME alone changes nothing.
func readSignal(answer, extra []dns.RR, owner, dohPath, aliasFrom string) svcbSignal {
	s := svcbSignal{udp: -1}
	asked := owner
	owner = canonical(answer, owner)
	dotHost := ""
	if aliasFrom != "" {
		if h := dnsHost(owner); !core.EqualNames(h, aliasFrom) {
			dotHost = h
		}
	}
	var recs []svcbRecord
	for _, rr := range answer {
		sv, ok := rr.(*dns.SVCB)
		if !ok || !core.EqualNames(sv.Hdr.Name, owner) {
			continue
		}
		if sv.Priority == 0 {
			if s.alias == "" {
				s.alias = dns.Fqdn(sv.Target)
			}
			continue
		}
		s.records++
		r, ign := readRecord(sv, extra, owner, dotHost)
		s.ignored = append(s.ignored, ign...)
		recs = append(recs, r)
		if r.usable && len(r.ootsRaw) > 0 {
			s.style = styleAuth
		}
	}
	if s.records == 0 && s.alias == "" && !core.EqualNames(owner, asked) {
		s.cname = owner
	}
	if s.style == "" {
		for _, r := range recs {
			if r.usable && len(r.alpns) > 0 {
				s.style = styleResolver
			}
		}
	}
	var ign []string
	switch s.style {
	case styleAuth:
		s.eps, s.udp, s.offered, ign = ootsEndpoints(recs, dohPath)
	case styleResolver:
		s.eps, ign = alpnEndpoints(recs)
		for _, r := range recs {
			if r.usable {
				ign = append(ign, r.ootsSkip...) // why its oots was not used
			}
		}
	default:
		for _, r := range recs {
			switch {
			case !r.usable:
			case r.oots != nil:
				ign = append(ign, r.ootsSkip...)
			default:
				ign = append(ign, "no alpn")
			}
		}
	}
	s.ignored = append(s.ignored, ign...)
	sort.SliceStable(s.eps, func(i, j int) bool { return s.eps[i].prio < s.eps[j].prio })
	s.ignored = dedup(s.ignored)
	return s
}

// alpnEndpoints are the transports of a resolver-style signal: alpn dot, doq,
// and h2 (DoH) where the record has a dohpath (RFC 9461 section 5). h3 and
// unknown alpns are left out.
func alpnEndpoints(recs []svcbRecord) (eps []svcbEP, ignored []string) {
	for _, r := range recs {
		if !r.usable {
			continue
		}
		if len(r.alpns) == 0 {
			ignored = append(ignored, "no alpn") // RFC 9461 4.1
			continue
		}
		for _, a := range r.alpns {
			kind := ""
			switch a {
			case "dot":
				kind = KindDoT
			case "doq":
				kind = KindDoQ
			case "h2":
				if r.path == "" {
					ignored = append(ignored, "h2 without dohpath")
					continue
				}
				kind = KindDoH
			default:
				ignored = append(ignored, "alpn "+a)
				continue
			}
			p := r.port
			if p == 0 {
				p = defaultPort(kind)
			}
			eps = append(eps, svcbEP{kind: kind, port: p, target: r.target,
				dot: r.dot, prio: r.sv.Priority, path: r.path, hints: r.hints,
				extra: r.extra, weight: -1})
		}
	}
	return eps, ignored
}

// ootsEndpoints are the transports of an auth-style signal that may get a
// share of the load: udp, and each encrypted transport with a weight above 1.
// doh goes to its record's dohpath, or with none to dohPath (default
// /dns-query), as tdns-imr does. The records are combined as tdns-imr
// combines them (ootsCombine), each with what its oots offers (ootsOffer).
// udp with no weight in the signal is at the server's own address, on the
// port discovery asked on; its weight is then the default, 100. tcp is never
// drawn (TransportPool). With no record that offers anything, eps is nil: no
// signal.
func ootsEndpoints(recs []svcbRecord, dohPath string) (eps []svcbEP, udp, offered int, ignored []string) {
	var in []ootsRecord
	for i, r := range recs {
		if !r.usable {
			continue
		}
		if r.oots == nil {
			ignored = append(ignored, "record without oots")
			continue
		}
		ignored = append(ignored, r.ootsSkip...)
		if len(r.ootsRaw) == 0 {
			continue
		}
		in = append(in, ootsRecord{rec: i, raw: r.ootsRaw,
			priority: r.sv.Priority, rdata: svcbRdata(r.sv)})
	}
	udp = -1
	if len(in) == 0 {
		return nil, udp, 0, ignored
	}
	weights, from := ootsCombine(in)
	if w, ok := weights[KindUDP]; ok {
		udp = int(w)
	}
	if dohPath == "" {
		dohPath = DefaultDoHPath
	}
	ep := func(kind string, r svcbRecord, w int) svcbEP {
		target, dot, extra := r.target, r.dot, r.extra
		if r.dotHost != "" {
			target, dot, extra = r.dotHost, false, r.hostExtra
		}
		p := r.port
		if p == 0 && (!dot || isEncrypted(kind)) {
			p = defaultPort(kind)
		}
		e := svcbEP{kind: kind, port: p, target: target, dot: dot,
			prio: r.sv.Priority, hints: r.hints, extra: extra, weight: w}
		if kind == KindDoH {
			e.path = r.path
			if e.path == "" {
				e.path = dohPath
			}
		}
		return e
	}
	if udp >= 0 {
		eps = append(eps, ep(KindUDP, recs[from[KindUDP]], udp))
	} else {
		eps = append(eps, svcbEP{kind: KindUDP, weight: -1})
	}
	for _, k := range sortedKinds(weights) {
		w := weights[k]
		switch {
		case k == KindUDP:
		case k == KindTCP:
			ignored = append(ignored, fmt.Sprintf("tcp:%d (optional only)", w))
		case w <= 1:
			ignored = append(ignored, fmt.Sprintf("%s:%d not used", k, w))
		default:
			offered++
			eps = append(eps, ep(k, recs[from[k]], int(w)))
		}
	}
	return eps, udp, offered, ignored
}

func dedup(s []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, x := range s {
		if !seen[x] {
			seen[x] = true
			out = append(out, x)
		}
	}
	return out
}
