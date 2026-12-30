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
