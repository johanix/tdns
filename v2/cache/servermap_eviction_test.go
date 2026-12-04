/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package cache

import (
	"fmt"
	"io"
	"log"
	"testing"
	"time"

	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

// A zone's server map goes with its NS RRset when the RRset cache evicts that
// RRset to stay under rrsetCacheMaxEntries, as it goes when the RRset is found
// expired. It used to stay for good, and with it the zone's servers in
// AuthServerMap, which never evicts a server a zone lists (#1233). A stub's
// map is configuration and the root's is kept as a flush keeps it: both stay.
func TestServerMapGoesWithAnEvictedNSRRset(t *testing.T) {
	rc := NewRRsetCache(log.New(io.Discard, "", 0), false, false)
	soon := Now().Add(time.Minute)
	putNS := func(zone, ns string) {
		t.Helper()
		rr, err := dns.NewRR(zone + " 60 IN NS " + ns)
		if err != nil {
			t.Fatal(err)
		}
		rc.Set(zone, dns.TypeNS, &CachedRRset{Name: zone, RRtype: dns.TypeNS, Context: ContextReferral, Expiration: soon,
			RRset: &core.RRset{Name: zone, Class: dns.ClassINET, RRtype: dns.TypeNS, RRs: []dns.RR{rr}}})
	}
	putNS("learned.example.", "ns.learned.example.")
	if err := rc.AddServers("learned.example.", map[string]*AuthServer{
		"ns.learned.example.": rc.GetOrCreateAuthServer("ns.learned.example.")}); err != nil {
		t.Fatal(err)
	}
	putNS("stub.example.", "ns.stub.example.")
	if err := rc.AddStub("stub.example.", []AuthServer{{Name: "ns.stub.example.", Addrs: []string{"192.0.2.1"}}}); err != nil {
		t.Fatal(err)
	}
	putNS(".", "a.root.example.")
	if err := rc.AddServers(".", map[string]*AuthServer{"a.root.example.": rc.GetOrCreateAuthServer("a.root.example.")}); err != nil {
		t.Fatal(err)
	}

	// Fill the cache with entries that live longer, and three more: the
	// three NS RRsets, the first to expire, are evicted.
	later := Now().Add(time.Hour)
	for i, n := 0, rrsetCacheMaxEntries-rc.RRsets.Count()+3; i < n; i++ {
		rc.Set(fmt.Sprintf("n%d.filler.example.", i), dns.TypeTXT, &CachedRRset{Name: "filler", RRtype: dns.TypeTXT, Expiration: later, Ttl: 3600})
	}
	for _, zone := range []string{"learned.example.", "stub.example.", "."} {
		if rc.Peek(zone, dns.TypeNS) != nil {
			t.Fatalf("the NS RRset of %s was not evicted", zone)
		}
	}
	if rc.ServerMap.Has("learned.example.") {
		t.Error("the server map of learned.example. outlives its NS RRset, which the cache evicted")
	}
	if !rc.ServerMap.Has("stub.example.") {
		t.Error("the stub's server map went with an evicted NS RRset")
	}
	if !rc.ServerMap.Has(".") {
		t.Error("the root's server map went with an evicted NS RRset")
	}
}
