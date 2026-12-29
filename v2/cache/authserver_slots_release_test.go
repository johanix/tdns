/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package cache

import (
	"fmt"
	"testing"
	"time"

	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

// putZoneNS caches zone's NS RRset naming ns, as a referral does.
func putZoneNS(t *testing.T, rc *RRsetCacheT, zone, ns string) {
	t.Helper()
	rr, err := dns.NewRR(zone + " 3600 IN NS " + ns)
	if err != nil {
		t.Fatal(err)
	}
	rc.Set(zone, dns.TypeNS, &CachedRRset{Name: zone, RRtype: dns.TypeNS, Context: ContextReferral,
		RRset: &core.RRset{Name: zone, Class: dns.ClassINET, RRtype: dns.TypeNS, RRs: []dns.RR{rr}}})
}

// #1233: a server that a zone's map lists takes no slot. Once the zone's map
// goes, as it goes with the zone's NS RRset, or a stub's map replaces it, the
// server counts toward the next sweep. It used to be counted only once as many new names as the slots
// had come: a resolver that had met all its nameservers kept every one,
// however often it used them again.
func TestAuthServerSlotsSweepWhenZonesLetGo(t *testing.T) {
	const slots, zones = 8, 64
	zone := func(i int) string { return fmt.Sprintf("zone%d.example.", i) }
	ns := func(i int) string { return fmt.Sprintf("ns.zone%d.example.", i) }
	for _, tc := range []struct {
		name string
		drop func(t *testing.T, rc *RRsetCacheT)
	}{
		{"the NS RRsets expire", func(t *testing.T, rc *RRsetCacheT) {
			for i := 0; i < zones; i++ {
				key := rrsetKey(zone(i), dns.TypeNS)
				crr, _ := rc.RRsets.Get(key)
				crr.Expiration = Now().Add(-time.Second)
				rc.RRsets.Set(key, crr)
				if rc.Get(zone(i), dns.TypeNS) != nil {
					t.Fatalf("setup: the expired NS RRset of %s was served", zone(i))
				}
			}
		}},
		{"the NS RRsets are evicted", func(t *testing.T, rc *RRsetCacheT) {
			rc.queue.limit = 1 // room for one entry only
			rc.Set("filler.example.", dns.TypeTXT, &CachedRRset{Name: "filler.example.", RRtype: dns.TypeTXT, Ttl: 3600})
		}},
		{"FlushDomain", func(t *testing.T, rc *RRsetCacheT) {
			if _, err := rc.FlushDomain("example.", false); err != nil {
				t.Fatal(err)
			}
		}},
		{"FlushAll", func(t *testing.T, rc *RRsetCacheT) {
			rc.FlushAll()
		}},
		{"stubs replace the learned maps", func(t *testing.T, rc *RRsetCacheT) {
			for i := 0; i < zones; i++ {
				if err := rc.AddStub(zone(i), []AuthServer{{Name: "stub." + zone(i), Addrs: []string{"192.0.2.53"}}}); err != nil {
					t.Fatal(err)
				}
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rc := newSlotsTestCache(slots)
			for i := 0; i < zones; i++ {
				putZoneNS(t, rc, zone(i), ns(i))
				if err := rc.AddServers(zone(i), map[string]*AuthServer{ns(i): rc.GetOrCreateAuthServer(ns(i))}); err != nil {
					t.Fatal(err)
				}
			}
			if got := rc.AuthServerMap.Count(); got != zones {
				t.Fatalf("%d held with %d listed by a zone, want all %d", got, zones, zones)
			}

			tc.drop(t, rc)
			for i := 0; i < zones; i++ {
				if sm, ok := rc.ServerMap.Get(zone(i)); ok && sm[ServerKey(ns(i))] != nil {
					t.Fatalf("setup: the server map of %s still lists %s", zone(i), ns(i))
				}
			}
			if got := rc.AuthServerMap.Count(); got > slots {
				t.Errorf("%d held once no zone lists any, want at most the %d slots", got, slots)
			}
			// Every name used again: those evicted come back as new names,
			// and the bound holds.
			for i := 0; i < zones; i++ {
				rc.GetOrCreateAuthServer(ns(i))
			}
			if got := rc.AuthServerMap.Count(); got > slots {
				t.Errorf("%d held after every name was used again, want at most the %d slots", got, slots)
			}
		})
	}
}

// A zone's map hands its servers out without GetOrCreateAuthServer, so a
// server a zone listed until a moment ago is in use, not idle since the
// referral that brought it. When the zones' maps go, a server handed out
// once since and never listed is evicted before theirs.
func TestAuthServerSlotsLetGoCountsAsUse(t *testing.T) {
	rc := newSlotsTestCache(4)
	for i := 0; i < 4; i++ {
		name := fmt.Sprintf("ns.zone%d.example.", i)
		if err := rc.AddServers(fmt.Sprintf("zone%d.example.", i), map[string]*AuthServer{name: rc.GetOrCreateAuthServer(name)}); err != nil {
			t.Fatal(err)
		}
	}
	rc.GetOrCreateAuthServer("once.example.") // the newest hand-out; never listed
	rc.FlushAll()
	if rc.AuthServerMap.Has("once.example.") {
		t.Error("once.example., never listed, was kept over a server a zone listed until the flush")
	}
	for i := 0; i < 4; i++ {
		if name := fmt.Sprintf("ns.zone%d.example.", i); !rc.AuthServerMap.Has(name) {
			t.Errorf("%s, listed until the flush, was evicted before a server never listed", name)
		}
	}
}

// #1233: every writer of the zones' maps runs, once it has let go of
// serverMapMu, the sweep that is due by then (releaseListingsLocked).
// RemoveStub counted the servers of the stub's map and returned. Those are
// instances of the stub's own, which AuthServerMap never holds, so what it
// counts says nothing of what it leaves unlisted, and may one day count
// nothing: the sweep is made due here before RemoveStub runs, as releases
// counted since the last sweep make it, and RemoveStub must leave none due
// whatever it counts itself.
func TestRemoveStubLeavesNoSweepDue(t *testing.T) {
	const slots = 8
	rc := newSlotsTestCache(slots)
	if err := rc.AddStub("stub.example.", []AuthServer{{Name: "ns.stub.example.", Addrs: []string{"192.0.2.53"}}}); err != nil {
		t.Fatal(err)
	}
	// Twice the slots in names no zone lists, each handed out within the
	// hold: the sweeps they make due evict none of them.
	rc.SetAuthServerHold(time.Hour)
	for i := 0; i < 2*slots; i++ {
		rc.GetOrCreateAuthServer(fmt.Sprintf("ns%d.example.", i))
	}
	rc.SetAuthServerHold(0)
	if got := rc.AuthServerMap.Count(); got != 2*slots {
		t.Fatalf("setup: %d held, want all %d names", got, 2*slots)
	}
	if rc.sweepDue(slots) {
		t.Fatal("setup: a sweep is due before any release")
	}
	// One release past the mark the last sweep set.
	mark := max(slots, int(rc.authServerSweepAt.Load()))
	rc.authServerReleased.Store(int64(mark - rc.AuthServerMap.Count() + 1))
	if !rc.sweepDue(slots) {
		t.Fatal("setup: no sweep due after the releases")
	}

	rc.RemoveStub("stub.example.")
	if rc.IsStubZone("stub.example.") {
		t.Fatal("stub.example. is still a stub after RemoveStub")
	}
	if rc.sweepDue(slots) {
		t.Error("a sweep is still due after RemoveStub let go of serverMapMu")
	}
	if got := rc.AuthServerMap.Count(); got > slots {
		t.Errorf("%d held, none listed by a zone, after RemoveStub; want at most the %d slots", got, slots)
	}
}
