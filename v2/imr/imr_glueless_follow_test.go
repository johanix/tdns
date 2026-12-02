/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */
package imr

import (
	"context"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	cache "github.com/johanix/tdns/v2/cache"
	core "github.com/johanix/tdns/v2/core"
	"github.com/johanix/tdns/v2/edns0"
	"github.com/miekg/dns"
)

// The walk follows a delegation whose nameservers have no address yet (a
// glueless one) by itself: it looks the servers up and walks the zone with the
// first that has an address (walkGluelessZone). Before, it returned the
// referral, and imrQuery, Responder and the CNAME chase each had a loop of
// their own that resumed it.
// Uses the auth double and helpers of imr_oob_servers_stored_test.go.

// gluelessDelegation caches zone as a glueless referral leaves it: its NS
// RRset naming oobNSName, and an empty server map.
func gluelessDelegation(t *testing.T, imr *Imr, zone string) {
	t.Helper()
	cacheDelegation(imr.Cache, zone)
	if err := imr.Cache.AddServers(zone, map[string]*cache.AuthServer{}); err != nil {
		t.Fatalf("AddServers(%s): %v", zone, err)
	}
}

// clientQuery is a client's recursive query for <qname, A>, with the PRIVACY
// option at level privacy when that is not PrivacyNone.
func clientQuery(t *testing.T, qname string, privacy edns0.PrivacyLevel) (*dns.Msg, *edns0.MsgOptions) {
	t.Helper()
	r := new(dns.Msg)
	r.SetQuestion(qname, dns.TypeA)
	r.RecursionDesired = true
	r.SetEdns0(4096, false)
	if privacy != edns0.PrivacyNone {
		if err := edns0.AddPrivacyLevelToMessage(r, privacy); err != nil {
			t.Fatalf("AddPrivacyLevelToMessage: %v", err)
		}
	}
	opts, err := edns0.ExtractFlagsAndEDNS0Options(r)
	if err != nil {
		t.Fatalf("ExtractFlagsAndEDNS0Options: %v", err)
	}
	return r, opts
}

// respond runs Responder for r and returns the one response it wrote.
func respond(t *testing.T, imr *Imr, r *dns.Msg, opts *edns0.MsgOptions) *dns.Msg {
	t.Helper()
	cw := &captureWriter{}
	imr.Responder(context.Background(), cw, r, r.Question[0].Name, r.Question[0].Qtype, opts)
	if cw.writes != 1 {
		t.Fatalf("Responder wrote %d responses, want 1", cw.writes)
	}
	return cw.got
}

// privacyEDEText is the text of the response's privacy-unavailable EDE, and
// whether it has one.
func privacyEDEText(m *dns.Msg) (string, bool) {
	opt := m.IsEdns0()
	if opt == nil {
		return "", false
	}
	for _, o := range opt.Option {
		if ede, ok := o.(*dns.EDNS0_EDE); ok && ede.InfoCode == edns0.EDEPrivacyRequestedUnavailable {
			return ede.ExtraText, true
		}
	}
	return "", false
}

// encryptedOnly gives oobNSName a transport signal that offers DoT alone, and
// leaves the cache no client for an encrypted transport: an attempt over DoT
// fails at once, and the walk runs out of servers a strict query may use.
func encryptedOnly(imr *Imr) {
	srv := imr.Cache.GetOrCreateAuthServer(oobNSName)
	srv.SetTransportSignal([]core.Transport{core.TransportDoT}, nil, map[core.Transport]uint8{core.TransportDoT: 100}, nil)
	for _, tr := range []core.Transport{core.TransportDoT, core.TransportDoH, core.TransportDoQ} {
		delete(imr.Cache.DNSClient, tr)
	}
}

// Responder answers a question in a glueless zone with one walk, and the
// nameserver is looked up once.
func TestResponderFollowsGluelessDelegation(t *testing.T) {
	d := startOOBAuthDouble(t, 0)
	imr := newOOBTestImr(t, d)
	gluelessDelegation(t, imr, oobZone)

	r, opts := clientQuery(t, "www."+oobZone, edns0.PrivacyNone)
	m := respond(t, imr, r, opts)
	if m.Rcode != dns.RcodeSuccess || len(m.Answer) != 1 {
		t.Fatalf("got rcode %s with %d answers, want NOERROR and the double's A", dns.RcodeToString[m.Rcode], len(m.Answer))
	}
	if n := d.nsAQueries(); n != 1 {
		t.Errorf("%s A was queried %d times, want 1", oobNSName, n)
	}
}

// Query too: a glueless zone used to need imrQuery's loop and its NS-address
// callback.
func TestQueryFollowsGluelessDelegation(t *testing.T) {
	d := startOOBAuthDouble(t, 0)
	imr := newOOBTestImr(t, d)
	gluelessDelegation(t, imr, oobZone)

	resp, err := imr.imrQuery(context.Background(), "www."+oobZone, dns.TypeA, dns.ClassINET, false)
	if err != nil || resp == nil || resp.Error {
		t.Fatalf("imrQuery: resp=%+v err=%v", resp, err)
	}
	if resp.RRset == nil || len(resp.RRset.RRs) != 1 {
		t.Fatalf("answer %v, want the double's A", resp.RRset)
	}
}

// A glueless zone whose server refers the question on to a second glueless
// zone. The engine's NS-address callback met the second referral, could not
// follow it and dropped it: the client got a SERVFAIL. The walk follows both.
func TestNestedGluelessDelegations(t *testing.T) {
	const (
		sub    = "sub." + oobZone
		qname  = "www." + sub
		nsname = "ns2.other.test."
	)
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	host, port, _ := net.SplitHostPort(pc.LocalAddr().String())

	// One address plays every server: the first question for qname is the
	// parent's, and gets the referral to sub, with no glue; the next is the
	// child's, and gets the answer.
	var mu sync.Mutex
	referred := false
	nsAsked := map[string]int{}
	mux := dns.NewServeMux()
	mux.HandleFunc(oobZone, func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		mu.Lock()
		refer := !referred
		referred = true
		mu.Unlock()
		if refer {
			m.Ns = []dns.RR{mustRR(t, sub+" 3600 IN NS "+nsname)}
		} else {
			m.Authoritative = true
			m.Answer = []dns.RR{mustRR(t, qname+" 60 IN A 192.0.2.80")}
		}
		_ = w.WriteMsg(m)
	})
	mux.HandleFunc(oobNSZone, func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		m.Authoritative = true
		q := r.Question[0]
		if q.Qtype == dns.TypeA && (core.EqualNames(q.Name, oobNSName) || core.EqualNames(q.Name, nsname)) {
			mu.Lock()
			nsAsked[dns.CanonicalName(q.Name)]++
			mu.Unlock()
			m.Answer = []dns.RR{&dns.A{
				Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 3600},
				A:   net.ParseIP(host),
			}}
		} else {
			m.Ns = []dns.RR{mustRR(t, oobNSZone+" 60 IN SOA ns."+oobNSZone+" hostmaster."+oobNSZone+" 1 3600 600 86400 60")}
		}
		_ = w.WriteMsg(m)
	})
	started := make(chan struct{})
	srv := &dns.Server{PacketConn: pc, Handler: mux, NotifyStartedFunc: func() { close(started) }}
	go func() { _ = srv.ActivateAndServe() }()
	<-started
	t.Cleanup(func() { _ = srv.Shutdown() })

	imr := newOOBTestImr(t, &oobAuthDouble{host: host, port: port})
	gluelessDelegation(t, imr, oobZone)

	r, opts := clientQuery(t, qname, edns0.PrivacyNone)
	m := respond(t, imr, r, opts)
	if m.Rcode != dns.RcodeSuccess || len(m.Answer) != 1 {
		t.Fatalf("got rcode %s with %d answers, want NOERROR and the child's A", dns.RcodeToString[m.Rcode], len(m.Answer))
	}
	mu.Lock()
	defer mu.Unlock()
	if nsAsked[oobNSName] != 1 || nsAsked[nsname] != 1 {
		t.Errorf("nameserver A queries %v, want one each for %s and %s", nsAsked, oobNSName, nsname)
	}
}

// Strict privacy into a glueless zone. The server's address is looked up
// before the precheck judges it: the precheck used to come first, and with no
// server to judge it failed before any address was looked up. The failure
// that is left, no encrypted transport that answers, names the glueless zone.
func TestStrictPrivacyIntoGluelessZone(t *testing.T) {
	d := startOOBAuthDouble(t, 0)
	imr := newOOBTestImr(t, d)
	gluelessDelegation(t, imr, oobZone)
	encryptedOnly(imr)

	_, _, _, _, err := imr.IterativeDNSQuery(context.Background(), "www."+oobZone, dns.TypeA, nil, false, edns0.PrivacyStrict)
	if err == nil {
		t.Fatal("no error, but the cache has no client for the server's one transport")
	}
	if strings.Contains(err.Error(), strictPrecheck) {
		t.Errorf("the precheck failed before the server's address was looked up: %v", err)
	}
	if got := privacyErrZone(err); !core.EqualNames(got, oobZone) {
		t.Errorf("the privacy error names zone %q, want %s: %v", got, oobZone, err)
	}
	if n := d.nsAQueries(); n != 1 {
		t.Errorf("%s A was queried %d times, want 1", oobNSName, n)
	}

	r, opts := clientQuery(t, "host."+oobZone, edns0.PrivacyStrict)
	m := respond(t, imr, r, opts)
	if m.Rcode != dns.RcodeServerFailure {
		t.Fatalf("got rcode %s, want SERVFAIL", dns.RcodeToString[m.Rcode])
	}
	if text, ok := privacyEDEText(m); !ok || !strings.Contains(text, "for zone "+oobZone) {
		t.Errorf("EDE %q (present %v), want privacy unavailable for zone %s", text, ok, oobZone)
	}
}

// The same through a CNAME whose target is in a glueless zone: the chase
// follows it with one walk, and the EDE names the target's zone.
func TestStrictCNAMEChaseIntoGluelessZone(t *testing.T) {
	const alias = "alias.example."
	d := startOOBAuthDouble(t, 0)
	imr := newOOBTestImr(t, d)
	gluelessDelegation(t, imr, oobZone)
	encryptedOnly(imr)
	// The link arrived over an encrypted transport, so a strict query may
	// follow it from the cache.
	imr.Cache.Set(alias, dns.TypeCNAME, &cache.CachedRRset{
		Name: alias, RRtype: dns.TypeCNAME, Context: cache.ContextAnswer,
		State: cache.ValidationStateInsecure, Expiration: time.Now().Add(time.Hour), Transport: core.TransportDoT,
		RRset: &core.RRset{Name: alias, Class: dns.ClassINET, RRtype: dns.TypeCNAME,
			RRs: []dns.RR{mustRR(t, alias+" 3600 IN CNAME www."+oobZone)}},
	})

	r, opts := clientQuery(t, alias, edns0.PrivacyStrict)
	m := respond(t, imr, r, opts)
	if m.Rcode != dns.RcodeServerFailure {
		t.Fatalf("got rcode %s, want SERVFAIL", dns.RcodeToString[m.Rcode])
	}
	if text, ok := privacyEDEText(m); !ok || !strings.Contains(text, "for zone "+oobZone) {
		t.Errorf("EDE %q (present %v), want privacy unavailable for zone %s", text, ok, oobZone)
	}
	if n := d.nsAQueries(); n != 1 {
		t.Errorf("%s A was queried %d times, want 1", oobNSName, n)
	}
}

// A walk that fails, here because the glueless zone's nameserver has no
// address, ends in one SERVFAIL.
func TestResponderWritesOneServfailWhenTheWalkFails(t *testing.T) {
	d := startOOBAuthDouble(t, 0)
	imr := newOOBTestImr(t, d)
	const zone = "nowhere.test."
	imr.Cache.Set(zone, dns.TypeNS, &cache.CachedRRset{
		Name: zone, RRtype: dns.TypeNS, Context: cache.ContextReferral,
		State: cache.ValidationStateIndeterminate, Expiration: time.Now().Add(time.Hour),
		RRset: &core.RRset{Name: zone, Class: dns.ClassINET, RRtype: dns.TypeNS,
			RRs: []dns.RR{mustRR(t, zone+" 3600 IN NS ns.missing."+oobNSZone)}},
	})
	if err := imr.Cache.AddServers(zone, map[string]*cache.AuthServer{}); err != nil {
		t.Fatalf("AddServers: %v", err)
	}

	r, opts := clientQuery(t, "www."+zone, edns0.PrivacyNone)
	if m := respond(t, imr, r, opts); m.Rcode != dns.RcodeServerFailure {
		t.Errorf("got rcode %s, want SERVFAIL", dns.RcodeToString[m.Rcode])
	}
}

// What the walk returns with no data and no denial is answered with a
// SERVFAIL. ProcessAuthDNSResponse used to return "not done" for it, write
// nothing, and leave Responder to ask again until its iterations ran out, and
// then return without a response.
func TestProcessAuthDNSResponseAnswersWhatItCannotServe(t *testing.T) {
	imr := newTestImr(t)
	for _, cctx := range []cache.CacheContext{cache.ContextFailure, cache.ContextReferral} {
		r, opts := clientQuery(t, "www.example.", edns0.PrivacyNone)
		w := &fakeResponseWriter{}
		imr.ProcessAuthDNSResponse(context.Background(), "www.example.", dns.TypeA,
			nil, dns.RcodeSuccess, cctx, opts, new(dns.Msg), w, r, core.TransportDo53)
		if w.writes != 1 {
			t.Fatalf("%s: %d responses were written, want 1", cache.CacheContextToString[cctx], w.writes)
		}
		if w.msg.Rcode != dns.RcodeServerFailure {
			t.Errorf("%s: got rcode %s, want SERVFAIL", cache.CacheContextToString[cctx], dns.RcodeToString[w.msg.Rcode])
		}
	}
}

// slowGluelessDouble serves oobZone, whose A answers come after childDelay,
// and oobNSZone, whose answer for oobNSName's A comes after nsDelay, on one
// loopback address.
func slowGluelessDouble(t *testing.T, nsDelay, childDelay time.Duration) *oobAuthDouble {
	t.Helper()
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	host, port, _ := net.SplitHostPort(pc.LocalAddr().String())
	soa := func(zone string) dns.RR {
		return mustRR(t, zone+" 60 IN SOA ns."+zone+" hostmaster."+zone+" 1 3600 600 86400 60")
	}
	mux := dns.NewServeMux()
	mux.HandleFunc(oobZone, func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		m.Authoritative = true
		if q := r.Question[0]; q.Qtype == dns.TypeA {
			time.Sleep(childDelay)
			m.Answer = []dns.RR{mustRR(t, q.Name+" 60 IN A 192.0.2.1")}
		} else {
			m.Ns = []dns.RR{soa(oobZone)}
		}
		_ = w.WriteMsg(m)
	})
	mux.HandleFunc(oobNSZone, func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		m.Authoritative = true
		if q := r.Question[0]; core.EqualNames(q.Name, oobNSName) && q.Qtype == dns.TypeA {
			time.Sleep(nsDelay)
			m.Answer = []dns.RR{&dns.A{
				Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 3600},
				A:   net.ParseIP(host),
			}}
		} else {
			m.Ns = []dns.RR{soa(oobNSZone)}
		}
		_ = w.WriteMsg(m)
	})
	started := make(chan struct{})
	srv := &dns.Server{PacketConn: pc, Handler: mux, NotifyStartedFunc: func() { close(started) }}
	go func() { _ = srv.ActivateAndServe() }()
	<-started
	t.Cleanup(func() { _ = srv.Shutdown() })
	return &oobAuthDouble{host: host, port: port}
}

// Responder's walk of a glueless zone has a query budget of its own, which
// starts when a nameserver has an address, as each step of Responder's loop
// had before: the nameserver's address lookup and the child's answer each fit
// the budget, and together do not. Sharing one budget with the walk answered
// SERVFAIL here.
func TestResponderGluelessLegHasItsOwnBudget(t *testing.T) {
	imr := newOOBTestImr(t, slowGluelessDouble(t, 300*time.Millisecond, 300*time.Millisecond))
	imr.Tuning.QueryBudget = 500 * time.Millisecond
	gluelessDelegation(t, imr, oobZone)

	r, opts := clientQuery(t, "www."+oobZone, edns0.PrivacyNone)
	m := respond(t, imr, r, opts)
	if m.Rcode != dns.RcodeSuccess || len(m.Answer) != 1 {
		t.Fatalf("got rcode %s with %d answers, want NOERROR and one A", dns.RcodeToString[m.Rcode], len(m.Answer))
	}
}

// Query keeps one budget for the whole request, glueless legs included: the
// leg's budget is bounded by the caller's deadline, as the steps of imrQuery's
// loop were.
func TestQueryGluelessLegStaysWithinTheRequestBudget(t *testing.T) {
	imr := newOOBTestImr(t, slowGluelessDouble(t, 300*time.Millisecond, 300*time.Millisecond))
	imr.Tuning.QueryBudget = 500 * time.Millisecond
	gluelessDelegation(t, imr, oobZone)

	start := time.Now()
	resp, err := imr.imrQuery(context.Background(), "www."+oobZone, dns.TypeA, dns.ClassINET, false)
	if err == nil && resp != nil && resp.RRset != nil && len(resp.RRset.RRs) > 0 {
		t.Fatalf("answered after %v, beyond the request's budget of %v", time.Since(start), imr.Tuning.QueryBudget)
	}
	if took := time.Since(start); took > 2*imr.Tuning.QueryBudget {
		t.Errorf("took %v, want the request's budget of %v", took, imr.Tuning.QueryBudget)
	}
}

// A glueless zone whose only nameserver gets no address: Query returns an
// error response with no error, as it did when its loop resolved the
// addresses. A caller that skips a name it cannot resolve and goes on to the
// next, as FetchParentData does, would otherwise give up on all of them.
func TestQueryGluelessZoneWithNoAddressIsAnErrorResponse(t *testing.T) {
	d := startOOBAuthDouble(t, 0)
	imr := newOOBTestImr(t, d)
	const zone = "nowhere.test."
	imr.Cache.Set(zone, dns.TypeNS, &cache.CachedRRset{
		Name: zone, RRtype: dns.TypeNS, Context: cache.ContextReferral,
		State: cache.ValidationStateIndeterminate, Expiration: time.Now().Add(time.Hour),
		RRset: &core.RRset{Name: zone, Class: dns.ClassINET, RRtype: dns.TypeNS,
			RRs: []dns.RR{mustRR(t, zone+" 3600 IN NS ns.missing."+oobNSZone)}},
	})
	if err := imr.Cache.AddServers(zone, map[string]*cache.AuthServer{}); err != nil {
		t.Fatalf("AddServers: %v", err)
	}
	resp, err := imr.imrQuery(context.Background(), "ns1."+zone, dns.TypeA, dns.ClassINET, false)
	if err != nil {
		t.Fatalf("imrQuery returned the error %v, want an error response", err)
	}
	if resp == nil || !resp.Error {
		t.Fatalf("imrQuery returned %+v, want an error response", resp)
	}
}
