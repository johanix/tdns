/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package imr

import (
	"cmp"
	"context"
	"fmt"
	"net/netip"
	"slices"

	cache "github.com/johanix/tdns/v2/cache"
	core "github.com/johanix/tdns/v2/core"
	edns0 "github.com/johanix/tdns/v2/edns0"
	"github.com/miekg/dns"
)

// Discovery of Designated Resolvers (DDR, RFC 9462;
// docs/2026-12-01-imr-ddr.md).
//
// A client that knows only the resolver's address asks it for
// _dns.resolver.arpa SVCB over plain DNS, and the answer lists the resolver's
// encrypted endpoints in RFC 9461 form: one record per DoT, DoQ and DoH
// listener the daemon runs (SetDDRListeners), with the TargetName of
// imrengine.ddr.target-name.
//
// resolver.arpa is a locally served zone (RFC 9462 sections 6.1 and 6.4, and
// its special-use registration): no question in it is ever forwarded or
// iterated. Every other question in it, and the DDR question while DDR is
// off, is answered NODATA (section 6.4). The answer is the resolver's own:
// only a client's query gets it (Responder, and Query marked AsClientQuery).
// The resolver's own lookups, which reach the walk (IterativeDNSQuery), get
// the NODATA, so that the resolver never takes its own endpoints for another
// server's.

const (
	resolverArpa = "resolver.arpa."
	ddrOwner     = "_dns.resolver.arpa."
	// ddrTTL is the TTL of the records: short, as the answer follows the
	// listeners the daemon runs and changes with a restart.
	ddrTTL = 300
)

// InResolverArpa reports whether name is resolver.arpa or a name below it.
func InResolverArpa(name string) bool {
	return dns.IsSubDomain(resolverArpa, dns.Fqdn(name))
}

// DDRListener is one encrypted listener the resolver runs, as the daemon
// bound it: the transport (DoT, DoQ or DoH), the address and port, the address
// unspecified for a wildcard listener, and for DoH the path it answers on.
type DDRListener struct {
	Transport core.Transport
	Addr      netip.AddrPort
	DoHPath   string
}

// ddrAnswer is the resolver's answer to _dns.resolver.arpa SVCB.
type ddrAnswer struct {
	target string
	svcb   *core.RRset
}

// ddrAlpn is the ALPN of each transport (RFC 9461 section 4.1, RFC 9250
// section 4.1). The DoH listeners speak HTTP/2 and HTTP/1.1; h2 is the one
// RFC 9461 section 5 names.
var ddrAlpn = map[core.Transport]string{
	core.TransportDoQ: "doq",
	core.TransportDoT: "dot",
	core.TransportDoH: "h2",
}

// ddrOrder is the order of the transports, and their SvcPriority: DoQ 1, DoT
// 2, DoH 3.
var ddrOrder = []core.Transport{core.TransportDoQ, core.TransportDoT, core.TransportDoH}

// ddrRecords lays out the SVCB records for target from the listeners. One
// record per transport and port: its hints are the addresses that transport
// is bound on at that port. The port is stated only when it is not the
// transport's default, 853 for DoT and DoQ and 443 for DoH (standardPorts):
// port is automatically mandatory in SVCB for DNS, and a client that does not
// support it, as RFC 9461 section 4.2 says a client should not unless it is
// safe, ignores every record that carries one. A wildcard listener gives
// no hint. Loopback and link-local addresses are left out when there are other
// addresses beside them, as a client elsewhere cannot reach them; a resolver
// that listens only on such addresses hints them. A DoH record carries the
// listener's path as its dohpath, with the dns variable (RFC 9461 section 5).
// None when target is "" or no listener is an encrypted one.
func ddrRecords(target string, listeners []DDRListener) []SVCBRecord {
	if target == "" {
		return nil
	}
	type key struct {
		transport core.Transport
		port      uint16
		path      string
	}
	addrs := map[key][]netip.Addr{}
	for _, l := range listeners {
		if _, ok := ddrAlpn[l.Transport]; !ok || l.Addr.Port() == 0 {
			continue
		}
		k := key{transport: l.Transport, port: l.Addr.Port()}
		if l.Transport == core.TransportDoH {
			k.path = l.DoHPath
		}
		a := l.Addr.Addr().Unmap().WithZone("")
		if !a.IsValid() || a.IsUnspecified() {
			addrs[k] = append(addrs[k], netip.Addr{})
			continue
		}
		addrs[k] = append(addrs[k], a)
	}
	keys := make([]key, 0, len(addrs))
	for k := range addrs {
		keys = append(keys, k)
	}
	prio := func(t core.Transport) int { return slices.Index(ddrOrder, t) }
	slices.SortFunc(keys, func(a, b key) int {
		if c := cmp.Compare(prio(a.transport), prio(b.transport)); c != 0 {
			return c
		}
		if c := cmp.Compare(a.port, b.port); c != 0 {
			return c
		}
		return cmp.Compare(a.path, b.path)
	})
	recs := make([]SVCBRecord, 0, len(keys))
	for _, k := range keys {
		rec := SVCBRecord{
			Priority: uint16(prio(k.transport) + 1),
			Target:   target,
			Alpn:     []string{ddrAlpn[k.transport]},
			Hints:    ddrHints(addrs[k]),
		}
		if k.port != standardPorts[k.transport] {
			rec.Port = k.port
		}
		if k.transport == core.TransportDoH {
			path := k.path
			if path == "" {
				path = "/dns-query"
			}
			rec.DoHPath = path + "{?dns}"
		}
		recs = append(recs, rec)
	}
	return recs
}

// ddrHints is the hints of one record from the addresses its listeners are
// bound on (ddrRecords): sorted, each once, no wildcard, and no loopback or
// link-local address beside another.
func ddrHints(addrs []netip.Addr) []netip.Addr {
	var hints, local []netip.Addr
	for _, a := range addrs {
		switch {
		case !a.IsValid():
		case a.IsLoopback() || a.IsLinkLocalUnicast():
			local = append(local, a)
		default:
			hints = append(hints, a)
		}
	}
	if len(hints) == 0 {
		hints = local
	}
	slices.SortFunc(hints, func(a, b netip.Addr) int { return a.Compare(b) })
	return slices.Compact(hints)
}

// SetDDRListeners tells the resolver which encrypted listeners it runs, and so
// what it answers to _dns.resolver.arpa SVCB: the daemon calls it once its
// listeners are up, with those that bound. The TargetName is
// imrengine.ddr.target-name. Without one, or with no encrypted listener, the
// answer is NODATA. Safe to call while queries are answered.
func (imr *Imr) SetDDRListeners(listeners []DDRListener) {
	target := imr.bootConf.DDR.Target()
	recs := ddrRecords(target, listeners)
	if len(recs) == 0 {
		imr.ddr.Store(nil)
		switch {
		case target != "":
			imr.lgImr().Warn("imrengine.ddr.target-name is set, but the resolver runs no encrypted listener; _dns.resolver.arpa SVCB is answered NODATA",
				"target-name", target)
		case len(listeners) > 0:
			imr.lgImr().Info("DDR is off (imrengine.ddr.target-name is not set); _dns.resolver.arpa SVCB is answered NODATA")
		}
		return
	}
	rrset := &core.RRset{Name: ddrOwner, Class: dns.ClassINET, RRtype: dns.TypeSVCB}
	shown := make([]string, 0, len(recs))
	for _, rec := range recs {
		rr := rec.RR(ddrOwner, ddrTTL)
		rrset.RRs = append(rrset.RRs, rr)
		shown = append(shown, rr.String())
	}
	imr.ddr.Store(&ddrAnswer{target: target, svcb: rrset})
	imr.lgImr().Info("DDR: answering _dns.resolver.arpa SVCB", "target-name", target, "records", shown)
}

// ddrAnswerFor is the answer to <qname, qtype, qclass> when it is the DDR
// question, _dns.resolver.arpa SVCB IN, and DDR is on; nil otherwise.
func (imr *Imr) ddrAnswerFor(qname string, qtype, qclass uint16) *ddrAnswer {
	if qtype != dns.TypeSVCB || qclass != dns.ClassINET || !core.EqualNames(qname, ddrOwner) {
		return nil
	}
	return imr.ddr.Load()
}

// records is a copy of the answer's records, so that a response never shares
// one with the stored answer.
func (a *ddrAnswer) records() []dns.RR {
	out := make([]dns.RR, 0, len(a.svcb.RRs))
	for _, rr := range a.svcb.RRs {
		out = append(out, dns.Copy(rr))
	}
	return out
}

// answerResolverArpa answers a client's question in resolver.arpa, which the
// resolver serves itself: the DDR answer to _dns.resolver.arpa SVCB with the
// target's A and AAAA beside it (ddrAddresses), NODATA otherwise (RFC 9462
// section 6.4). Whatever RD says: nothing is recursed for. No AD: the records
// are the resolver's own, signed by no one.
func (imr *Imr) answerResolverArpa(w dns.ResponseWriter, r, m *dns.Msg, qname string, qtype uint16, msgoptions *edns0.MsgOptions) {
	m.SetRcode(r, dns.RcodeSuccess)
	qclass := uint16(dns.ClassINET)
	if len(r.Question) == 1 {
		qclass = r.Question[0].Qclass
	}
	if a := imr.ddrAnswerFor(qname, qtype, qclass); a != nil {
		m.Answer = a.records()
		m.Extra = append(m.Extra, imr.ddrAddresses(a.target, msgoptions)...)
	}
	// Nothing was fetched over any transport: the status that asserts nothing
	// about one.
	imr.setPrivacyStatus(m, msgoptions, edns0.PrivacyCached)
	w.WriteMsg(m)
}

// ddrAddresses is the target's A and AAAA RRsets as the cache holds them, for
// the additional section: only an answer the resolver would serve to a direct
// question, by the same verdict rule (dispositionFor), with its RRSIGs for a
// client that set DO. Nothing is looked up: a client asks for what is missing.
func (imr *Imr) ddrAddresses(target string, msgoptions *edns0.MsgOptions) []dns.RR {
	if imr.Cache == nil {
		return nil
	}
	var out []dns.RR
	for _, t := range []uint16{dns.TypeA, dns.TypeAAAA} {
		c := imr.Cache.Get(target, t)
		if imr.classifyHit(c, t, msgoptions.Privacy) != hitAnswer || c.Rcode != uint8(dns.RcodeSuccess) ||
			!core.EqualNames(c.RRset.Name, target) || len(c.RRset.RRs) == 0 {
			continue
		}
		if disp, _ := imr.dispositionFor(c.State, c.EDECode, len(c.RRset.RRSIGs) > 0, msgoptions); disp == answerServfail {
			continue
		}
		out = append(out, c.ServeAnswer(cache.Now(), msgoptions.DO)...)
	}
	return out
}

// queryResolverArpa is Query's answer to a question in resolver.arpa: for a
// client's query the DDR answer, and NODATA for the rest, as Responder answers
// (answerResolverArpa); for the resolver's own lookup always NODATA, as the
// walk answers. No verdict: nothing was validated.
func (imr *Imr) queryResolverArpa(ctx context.Context, qname string, qtype, qclass uint16) *Response {
	resp := &Response{Msg: fmt.Sprintf("ImrEngine: %s is answered locally (RFC 9462)", resolverArpa)}
	if a := imr.ddrAnswerFor(qname, qtype, qclass); a != nil && isClientQuery(ctx) {
		resp.RRset = &core.RRset{Name: ddrOwner, Class: dns.ClassINET, RRtype: dns.TypeSVCB, RRs: a.records()}
		return resp
	}
	resp.denied(cache.ContextNoErrNoAns, 0)
	return resp
}
