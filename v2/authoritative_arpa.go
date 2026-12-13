/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package tdns

import (
	"context"
	"strings"

	core "github.com/johanix/tdns/v2/core"
	edns0 "github.com/johanix/tdns/v2/edns0"
	"github.com/miekg/dns"
)

// _dns.authoritative.arpa: transport discovery for a client that knows an
// authoritative server only by its address (the design note
// 2026-12-02-authoritative-arpa-design, with the rulings of 2026-12-10: an
// experiment). The client asks the server itself for
// _dns.authoritative.arpa SVCB, the way RFC 9462 has a client ask a
// resolver for _dns.resolver.arpa SVCB. The answer is the server's own
// transport signal, the records a query for _dns.<identity> SVCB gets, under
// the owner the client asked about. It is unsigned, and only a hint: no
// verification is built, nor a PTR step.
//
// authoritative.arpa is served locally, before any zone and before a KeyState
// option is looked at, as RFC 9462 section 6.4 has a resolver serve
// resolver.arpa: every other name and type at or under it is NODATA. The
// answer is AA, RA clear, with no DNSSEC records. A tdns-auth with no zones
// answers it too (AuthoritativeArpaQueryHandler).
// service.transport.authoritative-arpa: false turns it off, and the server
// then answers these names as before, from its zones or REFUSED.

const (
	authoritativeArpa      = "authoritative.arpa."
	authoritativeArpaOwner = "_dns." + authoritativeArpa
)

// authoritativeArpaOn says whether the server answers authoritative.arpa:
// service.transport.authoritative-arpa, on when absent.
func (t TransportConf) authoritativeArpaOn() bool {
	return t.AuthoritativeArpa == nil || *t.AuthoritativeArpa
}

// answersAuthoritativeArpa says whether qname is answered as the locally
// served authoritative.arpa: by tdns-auth, with the option on, at or under
// authoritative.arpa. The option is read from the configuration as last
// accepted (transportSignalConfig), as the signal is.
func (conf *Config) answersAuthoritativeArpa(qname string) bool {
	if Globals.App.Type != AppTypeAuth || !dns.IsSubDomain(authoritativeArpa, dns.Fqdn(qname)) {
		return false
	}
	return conf.transportSignalConfig().Service.Transport.authoritativeArpaOn()
}

// AuthoritativeArpaQueryHandler is the catch-all query handler of a tdns-auth
// that serves no zones and so has no DefaultQueryHandler (queryHandlerFor):
// it answers authoritative.arpa, as DefaultQueryHandler does, and passes
// every other query on, and these too with the option off, so they go as
// they went before.
func AuthoritativeArpaQueryHandler(ctx context.Context, req *DnsQueryRequest) error {
	conf := &Conf
	if !conf.answersAuthoritativeArpa(req.Qname) {
		return ErrNotHandled
	}
	conf.answerAuthoritativeArpa(req.ResponseWriter, req.Msg, req.Options)
	return nil
}

// answerAuthoritativeArpa answers a query at or under authoritative.arpa
// (answersAuthoritativeArpa): the server's signal for _dns.authoritative.arpa
// SVCB of class IN, NODATA for every other question.
func (conf *Config) answerAuthoritativeArpa(w dns.ResponseWriter, r *dns.Msg, msgoptions *edns0.MsgOptions) {
	m := authoritativeArpaResponse(conf.transportSignalConfig(), r)
	respondEDNS(m, r, msgoptions)
	if err := w.WriteMsg(m); err != nil {
		lgHandler.Debug("authoritative.arpa: response not sent", "err", err)
	}
}

// authoritativeArpaResponse is the response to r, a question at or under
// authoritative.arpa, from c, the configuration the signal's readers use.
func authoritativeArpaResponse(c *Config, r *dns.Msg) *dns.Msg {
	m := new(dns.Msg)
	m.SetReply(r)
	m.Authoritative = true
	m.RecursionAvailable = false
	if len(r.Question) != 1 {
		return m
	}
	q := r.Question[0]
	if q.Qtype == dns.TypeSVCB && q.Qclass == dns.ClassINET && core.EqualNames(q.Name, authoritativeArpaOwner) {
		m.Answer = authoritativeArpaRecords(c, q.Name)
	}
	return m
}

// authoritativeArpaRecords are the records of the answer to
// _dns.authoritative.arpa SVCB, owner the name as asked (owner): what this
// server answers for _dns.<identity> SVCB, for the first name in
// service.identities whose _dns owner is in a zone it serves and holds SVCB
// records there, provisioned or written by the signal pass (rule 1). Each
// record is copied as it is, TargetName, SvcParams and TTL, with only its
// owner changed. With no such zone, the records are laid out from
// service.transport, as the pass lays out the signal it writes, with the
// DoH path and ports the listeners started with (dohListenerConf). None
// unless service.transport.type is svcb.
func authoritativeArpaRecords(c *Config, owner string) []dns.RR {
	if !strings.EqualFold(c.Service.Transport.Type, "svcb") {
		return nil
	}
	for _, id := range c.Service.Identities {
		if rrs := servedSVCBAt("_dns." + dns.Fqdn(id)); len(rrs) > 0 {
			return withOwner(rrs, owner)
		}
	}
	rs, err := signalRRsetFor(c.Service.Transport, c.Listeners, authoritativeArpa)
	if err != nil || rs == nil {
		lgHandler.Warn("authoritative.arpa: no signal laid out from service.transport", "err", err)
		return nil
	}
	return withOwner(rs.RRs, owner)
}

// servedSVCBAt is the SVCB RRset at name as this server serves it: from the
// most specific zone it hosts that holds name, a hosted root holding every
// name no other zone does (FindZoneOrRoot), while that zone answers
// queries (servesQueries), from its servable snapshot, and not below a zone
// cut. Nil when there is none.
func servedSVCBAt(name string) []dns.RR {
	home := FindZoneOrRoot(name)
	if home == nil || !home.servesQueries() {
		return nil
	}
	snap := home.servableSnapshot()
	if snap == nil || home.findDelegationFrom(snap, name, false) != nil {
		return nil
	}
	od := getOwnerFrom(snap, name)
	if od == nil {
		return nil
	}
	rs, ok := od.RRtypes.Get(dns.TypeSVCB)
	if !ok {
		return nil
	}
	return rs.RRs
}

// withOwner is a copy of rrs, each with owner as its name. The records are
// the snapshot's own, so they are copied before the owner is changed.
func withOwner(rrs []dns.RR, owner string) []dns.RR {
	out := make([]dns.RR, 0, len(rrs))
	for _, rr := range rrs {
		c := dns.Copy(rr)
		c.Header().Name = owner
		out = append(out, c)
	}
	return out
}
