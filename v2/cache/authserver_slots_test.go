/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package cache

import (
	"fmt"
	"io"
	"log"
	"sync"
	"testing"
	"time"

	core "github.com/johanix/tdns/v2/core"
)

func newSlotsTestCache(slots int) *RRsetCacheT {
	rc := NewRRsetCache(log.New(io.Discard, "", 0), false, false)
	rc.SetAuthServerSlots(slots)
	return rc
}

// #1233: every nameserver name the resolver met kept its AuthServer. With the
// default slots and no zone listing them, the map stays within the slots.
func TestAuthServerMapIsBounded(t *testing.T) {
	rc := NewRRsetCache(log.New(io.Discard, "", 0), false, false)
	if rc.AuthServerSlots() != DefaultAuthServerSlots {
		t.Fatalf("slots %d, want the default %d", rc.AuthServerSlots(), DefaultAuthServerSlots)
	}
	const names = 3 * DefaultAuthServerSlots
	for i := 0; i < names; i++ {
		rc.GetOrCreateAuthServer(fmt.Sprintf("ns%d.example.", i))
	}
	held := rc.AuthServerMap.Count()
	if held > DefaultAuthServerSlots {
		t.Fatalf("AuthServerMap holds %d instances after %d names, none listed by a zone; want at most %d", held, names, DefaultAuthServerSlots)
	}
	// The newest are the ones kept.
	if !rc.AuthServerMap.Has(fmt.Sprintf("ns%d.example.", names-1)) || rc.AuthServerMap.Has("ns0.example.") {
		t.Error("the bound kept the oldest instance or dropped the newest")
	}
	if _, _, ev := rc.AuthServerStats(false); ev.Servers != uint64(names-held) {
		t.Errorf("%d instances counted as evicted, want %d", ev.Servers, names-held)
	}
}

// The least recently used go first: a name handed out again is used, and an
// eighth of the slots goes at a time, here one of eight.
func TestAuthServerSlotsEvictLeastRecentlyUsed(t *testing.T) {
	rc := newSlotsTestCache(8)
	for i := 0; i < 8; i++ {
		rc.GetOrCreateAuthServer(fmt.Sprintf("ns%d.example.", i))
	}
	rc.GetOrCreateAuthServer("ns0.example.") // used again: now the most recent but one
	newest := rc.GetOrCreateAuthServer("ns8.example.")
	if got := rc.AuthServerMap.Count(); got != 7 {
		t.Fatalf("%d held after the ninth name, want 7 (8 slots less an eighth)", got)
	}
	for _, gone := range []string{"ns1.example.", "ns2.example."} {
		if rc.AuthServerMap.Has(gone) {
			t.Errorf("%s, least recently used, was kept", gone)
		}
	}
	for _, kept := range []string{"ns0.example.", "ns3.example.", "ns7.example."} {
		if !rc.AuthServerMap.Has(kept) {
			t.Errorf("%s was evicted before a less recently used one", kept)
		}
	}
	if got, ok := rc.AuthServerMap.Get("ns8.example."); !ok || got != newest {
		t.Error("the instance just made was evicted, or is not the one handed out")
	}
}

// An instance a zone's server map lists is never evicted, however long ago it
// was handed out: queries reach it through the zone's map. With the slots
// full of listed instances, the map goes over them rather than evict one, and
// a name stays one instance: the zone's and the registry's are the same.
func TestAuthServerSlotsNeverEvictAListedServer(t *testing.T) {
	rc := newSlotsTestCache(8)
	listed := map[string]*AuthServer{}
	for i := 0; i < 8; i++ {
		name := fmt.Sprintf("ns%d.zone%d.example.", i, i)
		as := rc.GetOrCreateAuthServer(name)
		if err := rc.AddServers(fmt.Sprintf("zone%d.example.", i), map[string]*AuthServer{name: as}); err != nil {
			t.Fatal(err)
		}
		listed[name] = as
	}
	for i := 0; i < 64; i++ {
		rc.GetOrCreateAuthServer(fmt.Sprintf("unlisted%d.example.", i))
	}
	for name, as := range listed {
		if got, ok := rc.AuthServerMap.Get(name); !ok || got != as {
			t.Errorf("%s, listed by a zone, was evicted", name)
		}
		if rc.GetOrCreateAuthServer(name) != as {
			t.Errorf("%s: GetOrCreateAuthServer and the zone's map hold different instances", name)
		}
	}
	// Over the slots by the listed ones, and by the few new names a sweep
	// waits for before it reads the zones' maps again.
	if got := rc.AuthServerMap.Count(); got > 8+2 {
		t.Errorf("%d held with 8 listed and 8 slots, want at most 10", got)
	}

	// Once the zones' maps go, so may their servers.
	for i := 0; i < 8; i++ {
		rc.ServerMap.Remove(fmt.Sprintf("zone%d.example.", i))
	}
	for i := 0; i < 16; i++ {
		rc.GetOrCreateAuthServer(fmt.Sprintf("later%d.example.", i))
	}
	if got := rc.AuthServerMap.Count(); got > 8 {
		t.Errorf("%d held after the zones' maps went, want at most 8", got)
	}
}

// An evicted instance's counters go into the evicted total, which the stats
// report and a reset clears with the rest. What a query still holding the
// instance counts afterwards goes there too: no count is lost.
func TestAuthServerSlotsFoldTheCounters(t *testing.T) {
	rc := newSlotsTestCache(4)
	old := rc.GetOrCreateAuthServer("old.example.")
	for i := 0; i < 3; i++ {
		old.IncrementTransportCounter(core.TransportDo53)
		old.IncrementUsedCounter(core.TransportDo53, ClassNone)
	}
	old.IncrementFailedCounter(core.TransportDoT)
	old.IncrementTruncated()
	old.IncrementRedirectedCounter(core.TransportDoT)
	old.AddIgnoredRedirects(2)
	for _, name := range []string{"b.example.", "c.example.", "d.example.", "e.example."} {
		rc.GetOrCreateAuthServer(name)
	}
	if rc.AuthServerMap.Has("old.example.") {
		t.Fatal("the least recently used instance was not evicted")
	}

	_, stats, ev := rc.AuthServerStats(false)
	for _, s := range stats {
		if s.Name == "old.example." {
			t.Errorf("the evicted instance still has a row: %+v", s)
		}
	}
	if ev.Servers != 1 || ev.Attempted[core.TransportDo53] != 3 || ev.Used[core.TransportDo53] != 3 ||
		ev.UsedByClass[ClassNone][core.TransportDo53] != 3 || ev.Failed[core.TransportDoT] != 1 ||
		ev.Truncated != 1 || ev.Redirected[core.TransportDoT] != 1 || ev.IgnoredRedirects != 2 || ev.LastUsed[core.TransportDo53].IsZero() {
		t.Errorf("evicted total %+v, want the evicted instance's counters", ev)
	}

	// A query that held the instance counts on it after the eviction.
	old.IncrementUsedCounter(core.TransportDo53, ClassStrict)
	if counted := old.SnapshotTransportStats(); len(counted.Used) != 0 {
		t.Errorf("the evicted instance kept a count of its own: %v", counted.Used)
	}
	_, _, ev = rc.AuthServerStats(true)
	if ev.Used[core.TransportDo53] != 4 || ev.UsedByClass[ClassStrict][core.TransportDo53] != 1 {
		t.Errorf("evicted total after a late count %+v, want 4 do53 answers, 1 of them strict", ev.Used)
	}
	if _, _, ev = rc.AuthServerStats(false); ev.Servers != 0 || len(ev.Used) != 0 || ev.Truncated != 0 {
		t.Errorf("evicted total after a reset %+v, want nothing", ev)
	}
}

// A caller that took an instance out before it was evicted, and stores it in
// a zone's map afterwards, stores the registry's instance with what the old
// one learned: the zone's map never lists an instance the registry does not
// hold.
func TestAuthServerSlotsStoreAfterEviction(t *testing.T) {
	rc := newSlotsTestCache(2)
	held := rc.GetOrCreateAuthServer("ns.held.example.")
	for _, name := range []string{"x.example.", "y.example.", "z.example."} {
		rc.GetOrCreateAuthServer(name)
	}
	if rc.AuthServerMap.Has("ns.held.example.") {
		t.Fatal("the held instance was not evicted")
	}
	held.AddAddr("192.0.2.53")
	if err := rc.AddServers("held.example.", map[string]*AuthServer{"ns.held.example.": held}); err != nil {
		t.Fatal(err)
	}
	stored, _ := rc.ServerMapCopy("held.example.")
	as := stored[ServerKey("ns.held.example.")]
	if reg, ok := rc.AuthServerMap.Get("ns.held.example."); !ok || reg != as {
		t.Fatal("the zone's map lists an instance the registry does not hold")
	}
	if as == held {
		t.Fatal("the zone's map lists the evicted instance")
	}
	if addrs := as.GetAddrs(); len(addrs) != 1 || addrs[0] != "192.0.2.53" {
		t.Errorf("stored instance addresses %v, want the held one's 192.0.2.53", addrs)
	}
}

// Under concurrent lookups, stores, counting and resets, every count lands in
// exactly one snapshot, and every zone's map lists only the instances the
// registry holds.
func TestAuthServerSlotsConcurrent(t *testing.T) {
	rc := newSlotsTestCache(16)
	const writers, per, names = 8, 2000, 200
	var wg sync.WaitGroup
	for w := 0; w < writers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < per; i++ {
				name := fmt.Sprintf("ns%d.example.", (i*7+w*13)%names)
				as := rc.GetOrCreateAuthServer(name)
				as.IncrementUsedCounter(core.TransportDo53, ClassNone)
				if i%5 == 0 {
					_ = rc.AddServers(fmt.Sprintf("zone%d.example.", i%40), map[string]*AuthServer{name: as})
				}
				if i%17 == 0 {
					rc.ServerMap.Remove(fmt.Sprintf("zone%d.example.", (i+w)%40))
				}
			}
		}(w)
	}
	var seen, evicted uint64
	sum := func(stats []AuthServerStats, ev EvictedAuthServerStats) {
		for _, s := range stats {
			seen += s.Used[core.TransportDo53]
		}
		seen += ev.Used[core.TransportDo53]
		evicted += ev.Servers
	}
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	for running := true; running; {
		select {
		case <-done:
			running = false
		default:
			time.Sleep(50 * time.Microsecond)
		}
		_, stats, ev := rc.AuthServerStats(true)
		sum(stats, ev)
	}
	if seen != writers*per {
		t.Errorf("counted %d answers across the resets, want %d", seen, writers*per)
	}
	if evicted == 0 {
		t.Error("nothing was evicted: the test did not exercise the slots")
	}
	for item := range rc.ServerMap.IterBuffered() {
		for name, as := range item.Val {
			if reg, ok := rc.AuthServerMap.Get(name); !ok || reg != as {
				t.Errorf("zone %s lists an instance of %s the registry does not hold", item.Key, name)
			}
		}
	}
}
