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
// only a client's query gets it (Responder, and Query marked AsClientQuery),
// asked directly or reached through a CNAME chain (addDDRAtChainEnd). The
// resolver's own lookups, which reach the walk (IterativeDNSQuery), get the
// NODATA, so that the resolver never takes its own endpoints for another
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

// questionClass is the class r asks for; IN when r holds no single question.
func questionClass(r *dns.Msg) uint16 {
	if r != nil && len(r.Question) == 1 {
		return r.Question[0].Qclass
	}
	return dns.ClassINET
}

// answerResolverArpa answers a client's question in resolver.arpa, which the
// resolver serves itself: the DDR answer to _dns.resolver.arpa SVCB with the
// target's A and AAAA beside it (ddrAddresses), NODATA otherwise (RFC 9462
// section 6.4). Whatever RD says: nothing is recursed for. No AD: the records
// are the resolver's own, signed by no one.
func (imr *Imr) answerResolverArpa(w dns.ResponseWriter, r, m *dns.Msg, qname string, qtype uint16, msgoptions *edns0.MsgOptions) {
	m.SetRcode(r, dns.RcodeSuccess)
	if a := imr.ddrAnswerFor(qname, qtype, questionClass(r)); a != nil {
		m.Answer = a.records()
		m.Extra = append(m.Extra, imr.ddrAddresses(a.target, msgoptions)...)
	}
	// Nothing was fetched over any transport: the status that asserts nothing
	// about one.
	imr.setPrivacyStatus(m, msgoptions, edns0.PrivacyCached)
	w.WriteMsg(m)
}

// A client's CNAME chain into resolver.arpa.
//
// A CNAME is zone data, so a name in any zone can point into resolver.arpa.
// The query restarts at the target (RFC 1034 sections 3.6.2 and 4.3.2), and
// the target is in a zone the resolver serves itself (RFC 9462 section 6.4,
// RFC 6303): the chain ends at its first name there, with what a client's
// question for that name gets (answerResolverArpa). That is the DDR answer at
// the DDR question while DDR is on, and NODATA for anything else. RFC 9462
// says nothing of CNAMEs, and nothing that keeps the DDR answer from a
// restarted query. The resolver's own lookups get NODATA there, as they do
// for a direct question (queryResolverArpa): the resolver never takes its own
// endpoints for another server's transport signal, wherever a chain points.

// addDDRAtChainEnd adds to m, a client's answer to r whose CNAME chain has
// reached end, the first name of the chain in resolver.arpa, what a question
// for end gets: the DDR records, with the target's A and AAAA in the
// additional section (ddrAddresses), when <end, qtype> in r's class is the
// DDR question and DDR is on; nothing, which leaves the NODATA, otherwise.
// The links' privacy status and the rest of m are the caller's: serveChain
// for a chain the resolver followed itself, also when its last name holds a
// trust-ad answer cut there, and writeAnswer for a trust-ad one.
func (imr *Imr) addDDRAtChainEnd(r, m *dns.Msg, end string, qtype uint16, msgoptions *edns0.MsgOptions) {
	if a := imr.ddrAnswerFor(end, qtype, questionClass(r)); a != nil {
		m.Answer = append(m.Answer, a.records()...)
		m.Extra = append(m.Extra, imr.ddrAddresses(a.target, msgoptions)...)
	}
}

// ddrChainEndForQuery gives a client's Query (ctx marked AsClientQuery) for
// <qname, qtype, qclass> the DDR answer at the end of a CNAME chain from
// qname that ends at the DDR question, as Responder gives it
// (addDDRAtChainEnd). resp is what the lookup found: the NODATA at the end of
// a chain the resolver followed itself, or a trust-ad answer, its chain cut
// at the first name in resolver.arpa (endChainAtResolverArpa), owned by qname
// or by the last name of a chain that reached it. The end of a chain the
// resolver followed is the name the lookup reached, as ctx's chain recorder
// holds it (withChainRecorder), not the chain the cache holds afterwards: a
// link stored or replaced since, or one the lookup went past, would give the
// DDR records to a lookup that never reached that name. Its verdict is left as
// it is, the links' (chainVerdict) or the upstream's: the DDR records add
// none. Anything else, and the resolver's own lookups, are left alone. A
// trust-ad answer is copied: the cached entry is never changed.
func (imr *Imr) ddrChainEndForQuery(ctx context.Context, resp *Response, qname string, qtype, qclass uint16) {
	if resp == nil || resp.Error || !isClientQuery(ctx) {
		return
	}
	switch {
	case resp.RRset == nil && resp.Denial == cache.ContextNoErrNoAns:
		end := chainReached(ctx)
		if end == "" || core.EqualNames(end, qname) || !InResolverArpa(end) {
			return
		}
		a := imr.ddrAnswerFor(end, qtype, qclass)
		if a == nil {
			return
		}
		resp.RRset = &core.RRset{Name: ddrOwner, Class: dns.ClassINET, RRtype: dns.TypeSVCB, RRs: a.records()}
		resp.Denial = 0
		resp.Msg = fmt.Sprintf("ImrEngine: a CNAME chain from %s ends at %s, answered locally (RFC 9462)", qname, ddrOwner)
	case resp.RRset != nil:
		// The trust-ad answer is owned by qname, or, when a chain from
		// outside the trust-ad zone reached it, by the chain's last name.
		_, _, end := chainIntoResolverArpa(resp.RRset.Name, resp.RRset.RRs)
		if end == "" {
			return
		}
		a := imr.ddrAnswerFor(end, qtype, qclass)
		if a == nil {
			return
		}
		resp.RRset = &core.RRset{
			Name: resp.RRset.Name, Class: resp.RRset.Class, RRtype: resp.RRset.RRtype,
			RRs:    append(slices.Clone(resp.RRset.RRs), a.records()...),
			RRSIGs: resp.RRset.RRSIGs,
		}
	}
}

// ddrAddresses is the target's A and AAAA RRsets as the cache holds them, for
// the additional section: only an answer the resolver would serve to a direct
// question, by the same verdict rule (dispositionFor), with its RRSIGs for a
// client that set DO. Nothing is looked up: a client asks for what is missing.
//
// Only the target's own A and AAAA records go in (ddrOwnRecords). A trust-ad
// answer is cached whole under its question (acceptForwardedAnswer): when the
// target is a CNAME there, the entry holds the chain and another name's
// addresses, and none of that is the target's address.
func (imr *Imr) ddrAddresses(target string, msgoptions *edns0.MsgOptions) []dns.RR {
	if imr.Cache == nil {
		return nil
	}
	var out []dns.RR
	now := cache.Now()
	for _, t := range []uint16{dns.TypeA, dns.TypeAAAA} {
		c := imr.Cache.Get(target, t)
		if imr.classifyHit(c, t, msgoptions.Privacy) != hitAnswer || c.Rcode != uint8(dns.RcodeSuccess) ||
			!core.EqualNames(c.RRset.Name, target) {
			continue
		}
		recs, sigs := ddrOwnRecords(c.RRset, target, t)
		if len(recs) == 0 {
			continue
		}
		if disp, _ := imr.dispositionFor(c.State, c.EDECode, len(c.RRset.RRSIGs) > 0, msgoptions); disp == answerServfail {
			continue
		}
		out = append(out, c.ServeRRs(recs, now)...)
		if msgoptions.DO {
			out = append(out, c.ServeRRs(sigs, now)...)
		}
	}
	return out
}

// ddrOwnRecords is what rrset holds of target's own <t> RRset: the records
// of type t owned by target, and the RRSIGs owned by target that cover t.
func ddrOwnRecords(rrset *core.RRset, target string, t uint16) (recs, sigs []dns.RR) {
	for _, rr := range rrset.RRs {
		if rr != nil && rr.Header().Rrtype == t && core.EqualNames(rr.Header().Name, target) {
			recs = append(recs, rr)
		}
	}
	for _, rr := range rrset.RRSIGs {
		if sig, ok := rr.(*dns.RRSIG); ok && sig.TypeCovered == t && core.EqualNames(sig.Hdr.Name, target) {
			sigs = append(sigs, sig)
		}
	}
	return recs, sigs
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
