/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */
package cli

import (
	"fmt"
	"io"
	"log"
	"os"
	"testing"
	"time"

	cache "github.com/johanix/tdns/v2/cache"
	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

// A dump drops the expired entries it meets, as a read of the cache does. For
// an expired NS RRset it used to remove the zone's server map itself: a
// stub's map, which only the configuration changes, went too, and the
// servers a learned map listed were never counted toward the auth-server
// slots' next sweep, so the resolver kept them all.
func TestDumpDropsAnExpiredNSRRsetAsTheCacheDoes(t *testing.T) {
	savedCache, savedStdout := Conf.Internal.RRsetCache, os.Stdout
	t.Cleanup(func() {
		Conf.Internal.RRsetCache, os.Stdout = savedCache, savedStdout
	})
	const slots, zones, stub = 8, 64, "stub.dump.test."
	rc := cache.NewRRsetCache(log.New(io.Discard, "", 0), false, false)
	rc.SetAuthServerSlots(slots)
	rc.SetAuthServerHold(0)
	Conf.Internal.RRsetCache = rc

	putNS := func(zone, ns string) {
		t.Helper()
		rr, err := dns.NewRR(zone + " 3600 IN NS " + ns)
		if err != nil {
			t.Fatal(err)
		}
		rc.Set(zone, dns.TypeNS, &cache.CachedRRset{Name: zone, RRtype: dns.TypeNS, Context: cache.ContextReferral,
			RRset: &core.RRset{Name: zone, Class: dns.ClassINET, RRtype: dns.TypeNS, RRs: []dns.RR{rr}}})
	}
	zone := func(i int) string { return fmt.Sprintf("zone%d.dump.test.", i) }
	for i := 0; i < zones; i++ {
		ns := "ns." + zone(i)
		putNS(zone(i), ns)
		if err := rc.AddServers(zone(i), map[string]*cache.AuthServer{cache.ServerKey(ns): rc.GetOrCreateAuthServer(ns)}); err != nil {
			t.Fatal(err)
		}
	}
	putNS(stub, "ns."+stub)
	if err := rc.AddStub(stub, []cache.AuthServer{{Name: "ns." + stub, Addrs: []string{"192.0.2.53"}}}); err != nil {
		t.Fatal(err)
	}
	if got := rc.AuthServerMap.Count(); got != zones {
		t.Fatalf("setup: %d held with %d listed by a zone, want all %d", got, zones, zones)
	}
	for item := range rc.RRsets.IterBuffered() {
		item.Val.Expiration = cache.Now().Add(-time.Second)
		rc.RRsets.Set(item.Key, item.Val)
	}

	out, err := os.CreateTemp(t.TempDir(), "dump")
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()
	os.Stdout = out
	for item := range rc.RRsets.IterBuffered() {
		PrintCacheItem(item, ".")
	}

	if n := rc.RRsets.Count(); n != 0 {
		t.Errorf("%d expired entries stayed after the dump, want none", n)
	}
	for i := 0; i < zones; i++ {
		if rc.ServerMap.Has(zone(i)) {
			t.Errorf("the server map of %s stayed after its NS RRset expired", zone(i))
		}
	}
	if !rc.ServerMap.Has(stub) {
		t.Errorf("the stub %s lost its configured server map", stub)
	}
	if got := rc.AuthServerMap.Count(); got > slots {
		t.Errorf("%d held once no zone lists any, want at most the %d slots", got, slots)
	}
}
