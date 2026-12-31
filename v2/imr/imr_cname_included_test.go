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

// An answer that carries a CNAME and the target's records is the whole
// answer. The resolver used to drop the target's records and ask again.
func TestCNAMEAnswerUsesRecordsAlreadyInTheAnswer(t *testing.T) {
	const (
		zone = "multi.test."
		from = "a." + zone
		to   = "b." + zone
		ns   = "ns." + zone
	)
	var mu sync.Mutex
	var asked []string
	cname := mustRR(t, from+" 300 IN CNAME "+to)
	addrs := []dns.RR{
		mustRR(t, to+" 300 IN A 192.0.2.5"),
		mustRR(t, to+" 300 IN A 192.0.2.6"),
		mustRR(t, to+" 300 IN A 192.0.2.7"),
	}
	port := startRefDouble(t, net.IPv4(127, 0, 0, 1), 0, func(w dns.ResponseWriter, r *dns.Msg) {
		q := r.Question[0]
		mu.Lock()
		asked = append(asked, q.Name+" "+dns.TypeToString[q.Qtype])
		mu.Unlock()
		m := new(dns.Msg)
		m.SetReply(r)
		m.Authoritative = true
		if q.Name == from && q.Qtype == dns.TypeA {
			m.Answer = append(m.Answer, cname)
			m.Answer = append(m.Answer, addrs...)
		} else {
			m.Rcode = dns.RcodeServerFailure
		}
		_ = w.WriteMsg(m)
	})
	imr := newTestImr(t)
	imr.Cache.DnskeyCache = cache.NewDnskeyCache()
	p := strconv.Itoa(port)
	imr.Cache.DNSClient[core.TransportDo53] = core.NewDNSClient(core.TransportDo53, p, nil)
	imr.Cache.DNSClient[core.TransportDo53TCP] = core.NewDNSClient(core.TransportDo53TCP, p, nil)
	srv := imr.Cache.GetOrCreateAuthServer(ns)
	srv.SetAddrs([]string{"127.0.0.1"})
	imr.Cache.ServerMap.Set(zone, map[string]*cache.AuthServer{cache.ServerKey(ns): srv})

	req := new(dns.Msg)
	req.SetQuestion(from, dns.TypeA)
	req.RecursionDesired = true
	cw := &captureWriter{}
	imr.Responder(context.Background(), cw, req, from, dns.TypeA, &edns0.MsgOptions{RD: true})
	if cw.got == nil {
		t.Fatal("responder wrote nothing")
	}
	if cw.got.Rcode != dns.RcodeSuccess {
		t.Fatalf("got %s; want NOERROR:\n%s", dns.RcodeToString[cw.got.Rcode], cw.got)
	}
	var gotA int
	for _, rr := range cw.got.Answer {
		if rr.Header().Rrtype == dns.TypeA {
			gotA++
		}
	}
	if gotA != 3 {
		t.Errorf("answer has %d A records, want 3:\n%s", gotA, cw.got)
	}
	mu.Lock()
	defer mu.Unlock()
	for _, q := range asked {
		if q == to+" A" {
			t.Errorf("asked %v; the target records were already in the answer", asked)
		}
	}
}

func serveCNAMEImr(t *testing.T, port int, zones ...string) *Imr {
	t.Helper()
	imr := newTestImr(t)
	imr.Cache.DnskeyCache = cache.NewDnskeyCache()
	p := strconv.Itoa(port)
	imr.Cache.DNSClient[core.TransportDo53] = core.NewDNSClient(core.TransportDo53, p, nil)
	imr.Cache.DNSClient[core.TransportDo53TCP] = core.NewDNSClient(core.TransportDo53TCP, p, nil)
	for _, zone := range zones {
		srv := imr.Cache.GetOrCreateAuthServer("ns." + zone)
		srv.SetAddrs([]string{"127.0.0.1"})
		imr.Cache.ServerMap.Set(zone, map[string]*cache.AuthServer{cache.ServerKey("ns." + zone): srv})
	}
	return imr
}

func resolveA(t *testing.T, imr *Imr, qname string) *dns.Msg {
	t.Helper()
	req := new(dns.Msg)
	req.SetQuestion(qname, dns.TypeA)
	cw := &captureWriter{}
	imr.Responder(context.Background(), cw, req, qname, dns.TypeA, &edns0.MsgOptions{RD: true})
	return cw.got
}

func TestCNAMEIncludedTargetRequiresAuthority(t *testing.T) {
	from, to, asked := "a.source.test.", "b.dest.test.", false
	port := startRefDouble(t, net.IPv4(127, 0, 0, 1), 0, func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		m.Authoritative = true
		if r.Question[0].Name == from {
			m.Answer = []dns.RR{mustRR(t, from+" 300 IN CNAME "+to), mustRR(t, to+" 300 IN A 192.0.2.1")}
		} else {
			asked = true
			m.Answer = []dns.RR{mustRR(t, to+" 300 IN A 192.0.2.99")}
		}
		_ = w.WriteMsg(m)
	})
	got := resolveA(t, serveCNAMEImr(t, port, "source.test.", "dest.test."), from)
	if !asked || got == nil || got.Rcode != dns.RcodeSuccess {
		t.Fatalf("unauthorized included target was reused; asked=%v got=%v", asked, got)
	}
}

func TestCNAMEIncludedTargetHonoursForwardZone(t *testing.T) {
	from, to, asked := "a.source.test.", "b.fwd.test.", false
	auth := startRefDouble(t, net.IPv4(127, 0, 0, 1), 0, func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		m.Authoritative = true
		m.Answer = []dns.RR{mustRR(t, from+" 300 IN CNAME "+to), mustRR(t, to+" 300 IN A 192.0.2.1")}
		_ = w.WriteMsg(m)
	})
	up := startRefDouble(t, net.IPv4(127, 0, 0, 1), 0, func(w dns.ResponseWriter, r *dns.Msg) {
		asked = true
		m := new(dns.Msg)
		m.SetReply(r)
		m.Answer = []dns.RR{mustRR(t, to+" 300 IN A 192.0.2.77")}
		_ = w.WriteMsg(m)
	})
	imr := serveCNAMEImr(t, auth, "source.test.")
	fwds, _ := BuildForwards([]ForwardConf{{Zone: "fwd.test.", Upstreams: []UpstreamConf{{Addr: "127.0.0.1", Port: uint16(up)}}}})
	imr.setZoneTable(fwds, nil, nil)
	got := resolveA(t, imr, from)
	if !asked || got == nil || got.Rcode != dns.RcodeSuccess {
		t.Fatalf("forwarded target was not chased; asked=%v got=%v", asked, got)
	}
}

func TestCNAMEIncludedTargetHasOwnHeldVerdict(t *testing.T) {
	imr := serveCNAMEImr(t, 0, "held.test.")
	from, to := "a.held.test.", "b.held.test."
	r := new(dns.Msg)
	r.Answer = []dns.RR{mustRR(t, from+" 300 IN CNAME "+to), mustRR(t, to+" 300 IN A 192.0.2.5")}
	held := &cache.AnswerVerdict{State: cache.ValidationStateBogus}
	if _, _, _, _, err, done := imr.handleAnswer(withRespondingZone(context.Background(), "held.test."), from, dns.TypeA, r, false, core.TransportDo53, edns0.PrivacyNone, held); err != nil || !done {
		t.Fatalf("handleAnswer: done=%v err=%v", done, err)
	}
	if e := imr.Cache.Peek(to, dns.TypeA); e == nil || e.State == cache.ValidationStateBogus {
		t.Fatalf("target kept the qname held verdict: %v", e)
	}
}
