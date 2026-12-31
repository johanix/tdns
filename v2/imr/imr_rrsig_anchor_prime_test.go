/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */
package imr

import (
	"context"
	"net"
	"strconv"
	"sync"
	"testing"

	"github.com/johanix/tdns/v2/cache"
	core "github.com/johanix/tdns/v2/core"
	"github.com/johanix/tdns/v2/edns0"
	"github.com/miekg/dns"
)

const (
	primeZone = "prime.test."
	primeWWW  = "www." + primeZone
	primeNS   = "ns." + primeZone
)

// A positive answer to an RRSIG query is served, without AD, even when the
// zone is Secure and the signatures themselves carry no covering signature.
func TestRRSIGQueryIsAnsweredWithoutValidation(t *testing.T) {
	sig := mustRR(t, primeWWW+" 300 IN RRSIG A 15 3 300 20270101000000 20260101000000 12345 "+primeZone+" AAAA")
	imr := primeImr(t, func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		m.Authoritative = true
		if r.Question[0].Qtype == dns.TypeRRSIG {
			m.Answer = append(m.Answer, sig)
		}
		_ = w.WriteMsg(m)
	})
	for _, do := range []bool{false, true} {
		got := askPrime(t, imr, primeWWW, dns.TypeRRSIG, do)
		if got.Rcode != dns.RcodeSuccess || len(got.Answer) != 1 || got.Answer[0].Header().Rrtype != dns.TypeRRSIG {
			t.Fatalf("DO=%v: got %s, %d answers; want the RRSIG:\n%s", do, dns.RcodeToString[got.Rcode], len(got.Answer), got)
		}
		if got.AuthenticatedData {
			t.Errorf("DO=%v: AD set on an unvalidated RRSIG answer:\n%s", do, got)
		}
	}
}

// Unsigned data under a DS anchor whose DNSKEY answer is empty is SERVFAIL,
// and the resolver asks for the anchor DNSKEY rather than a DS.
func TestUnsignedDataUnderAnUnprimedAnchorAsksForDNSKEY(t *testing.T) {
	var mu sync.Mutex
	var asked []uint16
	soa := mustRR(t, primeZone+" 300 IN SOA "+primeNS+" hostmaster."+primeZone+" 1 7200 1800 604800 300")
	a := mustRR(t, primeWWW+" 300 IN A 192.0.2.9")
	imr := primeImr(t, func(w dns.ResponseWriter, r *dns.Msg) {
		q := r.Question[0]
		mu.Lock()
		asked = append(asked, q.Qtype)
		mu.Unlock()
		m := new(dns.Msg)
		m.SetReply(r)
		m.Authoritative = true
		switch q.Qtype {
		case dns.TypeDNSKEY:
			m.Ns = append(m.Ns, soa)
		case dns.TypeA:
			m.Answer = append(m.Answer, a)
		default:
			m.Rcode = dns.RcodeServerFailure
		}
		_ = w.WriteMsg(m)
	})
	got := askPrime(t, imr, primeWWW, dns.TypeA, true)
	if got.Rcode != dns.RcodeServerFailure || len(got.Answer) != 0 {
		t.Errorf("got %s, %d answers; want SERVFAIL:\n%s", dns.RcodeToString[got.Rcode], len(got.Answer), got)
	}
	mu.Lock()
	defer mu.Unlock()
	var dnskey, ds bool
	for _, qtype := range asked {
		dnskey = dnskey || qtype == dns.TypeDNSKEY
		ds = ds || qtype == dns.TypeDS
	}
	if !dnskey || ds {
		t.Errorf("asked %v; want a DNSKEY query and no DS query", asked)
	}
}

func primeImr(t *testing.T, handler dns.HandlerFunc) *Imr {
	t.Helper()
	port := startRefDouble(t, net.IPv4(127, 0, 0, 1), 0, handler)
	imr := newTestImr(t)
	imr.Cache.DnskeyCache = cache.NewDnskeyCache()
	p := strconv.Itoa(port)
	imr.Cache.DNSClient[core.TransportDo53] = core.NewDNSClient(core.TransportDo53, p, nil)
	imr.Cache.DNSClient[core.TransportDo53TCP] = core.NewDNSClient(core.TransportDo53TCP, p, nil)
	srv := imr.Cache.GetOrCreateAuthServer(primeNS)
	srv.SetAddrs([]string{"127.0.0.1"})
	imr.Cache.ServerMap.Set(primeZone, map[string]*cache.AuthServer{cache.ServerKey(primeNS): srv})
	ds := mustRR(t, primeZone+" 300 IN DS 12345 15 2 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef").(*dns.DS)
	imr.seedDSRRsetFromTrustAnchors(primeZone, []*dns.DS{ds})
	return imr
}

func askPrime(t *testing.T, imr *Imr, qname string, qtype uint16, do bool) *dns.Msg {
	t.Helper()
	r := new(dns.Msg)
	r.SetQuestion(qname, qtype)
	r.RecursionDesired = true
	if do {
		r.SetEdns0(4096, true)
	}
	cw := &captureWriter{}
	imr.Responder(context.Background(), cw, r, qname, qtype, &edns0.MsgOptions{RD: true, DO: do})
	if cw.got == nil {
		t.Fatalf("%s %s: responder wrote nothing", qname, dns.TypeToString[qtype])
	}
	return cw.got
}
