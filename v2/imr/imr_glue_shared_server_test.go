/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */
package imr

import (
	"context"
	"fmt"
	"log"
	"net"
	"os"
	"slices"
	"sync"
	"testing"

	cache "github.com/johanix/tdns/v2/cache"
	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

// A nameserver's AuthServer is one instance shared by every zone that names
// it. A referral that glues it for one zone updates that instance while other
// zones' queries read it and background address lookups add to it.
// ParseAdditionalForNSAddrs used to append to Addrs and set Expire directly,
// without the server's lock: under -race this test reported data races on
// both, and the glue writer could lose an address another goroutine had just
// added.
func TestGlueWriterSharesServerSafely(t *testing.T) {
	c := cache.NewRRsetCache(log.New(os.Stderr, "test", log.LstdFlags), false, false)
	imr := &Imr{Cache: c}
	const (
		zone   = "glued.test."
		nsname = "ns1.glued.test."
		rounds = 200
	)

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		// Referrals to zone, each gluing nsname with a new address.
		defer wg.Done()
		for i := 0; i < rounds; i++ {
			r := new(dns.Msg)
			r.Extra = []dns.RR{&dns.A{
				Hdr: dns.RR_Header{Name: nsname, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
				A:   net.IPv4(192, 0, 2, byte(i+1)),
			}}
			nsrrset := &core.RRset{Name: zone, Class: dns.ClassINET, RRtype: dns.TypeNS}
			if _, err := imr.ParseAdditionalForNSAddrs(context.Background(), "authority", nsrrset, zone, "test.",
				map[string]bool{nsname: true}, r); err != nil {
				t.Errorf("ParseAdditionalForNSAddrs: %v", err)
				return
			}
		}
	}()
	go func() {
		// What a background address lookup for another zone does meanwhile.
		defer wg.Done()
		srv := c.GetOrCreateAuthServer(nsname)
		for i := 0; i < rounds; i++ {
			srv.AddAddr(fmt.Sprintf("198.51.100.%d", i+1))
			_ = srv.GetAddrs()
			_ = srv.GetExpire()
		}
	}()
	wg.Wait()

	got := map[string]bool{}
	for _, a := range c.GetOrCreateAuthServer(nsname).GetAddrs() {
		got[a] = true
	}
	for i := 0; i < rounds; i++ {
		for _, want := range []string{fmt.Sprintf("192.0.2.%d", i+1), fmt.Sprintf("198.51.100.%d", i+1)} {
			if !got[want] {
				t.Errorf("%s lost address %s", nsname, want)
			}
		}
	}
}

// NS revalidation (revalidate-ns) collects the addresses of a referral's
// servers in a goroutine of its own, from the same shared instances that
// referrals for other zones glue and address lookups add to meanwhile.
// collectServerAddressesForRevalidation used to range over Addrs without the
// server's lock: under -race this test reported a data race.
func TestNSRevalidationReadsSharedServerSafely(t *testing.T) {
	c := cache.NewRRsetCache(log.New(os.Stderr, "test", log.LstdFlags), false, false)
	const (
		nsname = "ns1.reval.test."
		reads  = 300
	)
	srv := c.GetOrCreateAuthServer(nsname)
	srv.SetAddrs([]string{"192.0.2.1"})
	serverMap := map[string]*cache.AuthServer{cache.ServerKey(nsname): srv}

	done := rewriteAddrsUntilDone(srv)
	for i := 0; i < reads; i++ {
		if got := collectServerAddressesForRevalidation(serverMap, false); !slices.Contains(got, "192.0.2.1:53") {
			t.Errorf("read %d: addresses %v, want 192.0.2.1:53 among them", i, got)
			break
		}
	}
	done()
}

// Glue revalidation looks an in-bailiwick server's address up again at that
// server, the same shared instance. revalidateGlueRR used to read Addrs
// without the server's lock: under -race this test reported a data race.
func TestGlueRevalidationReadsSharedServerSafely(t *testing.T) {
	imr := newTestImr(t)
	const (
		zone    = "reval.test."
		nsname  = "ns1.reval.test."
		lookups = 100
	)
	q := new(dns.Msg)
	q.SetQuestion(nsname, dns.TypeA)
	reply := new(dns.Msg)
	reply.SetReply(q)
	reply.Authoritative = true
	reply.Answer = append(reply.Answer, mustRR(t, nsname+" 300 IN A 192.0.2.1"))
	do53 := core.NewFakeDNSClient(core.TransportDo53)
	do53.Set(nsname, "", core.FakeResponse{Msg: reply})
	imr.Cache.DNSClient[core.TransportDo53] = do53
	imr.Cache.ZoneMap.Set(".", &cache.Zone{ZoneName: ".", State: cache.ValidationStateIndeterminate})
	srv := imr.Cache.GetOrCreateAuthServer(nsname)
	srv.SetAddrs([]string{"192.0.2.1"})

	done := rewriteAddrsUntilDone(srv)
	for i := 0; i < lookups; i++ {
		imr.revalidateGlueRR(context.Background(), zone, nsname, dns.TypeA, srv, true)
	}
	done()
	if c := imr.Cache.Get(nsname, dns.TypeA); c == nil || c.Context != cache.ContextAnswer {
		t.Errorf("after revalidation %s A is %+v, want an answer", nsname, c)
	}
}

// rewriteAddrsUntilDone keeps setting srv's addresses and adding one, as glue
// from another referral and an address lookup do, until the function it
// returns is called. That function returns once the writer has written at
// least once and stopped, so -race has a write to set against the reads made
// before the call, however the two goroutines were scheduled.
func rewriteAddrsUntilDone(srv *cache.AuthServer) (done func()) {
	stop, wrote := make(chan struct{}), make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; !stopped(stop); i++ {
			srv.SetAddrs([]string{"192.0.2.1"})
			srv.AddAddr(fmt.Sprintf("198.51.100.%d", i%250+1))
			if i == 0 {
				close(wrote)
			}
		}
	}()
	return func() {
		<-wrote
		close(stop)
		wg.Wait()
	}
}
