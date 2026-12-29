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

// newSlotsTestCache is a cache with the given slots and no hold: an instance
// may be evicted as soon as it has been handed out. The tests of the hold use
// a new cache's default hold, and move time with age.
func newSlotsTestCache(slots int) *RRsetCacheT {
	rc := NewRRsetCache(log.New(io.Discard, "", 0), false, false)
	rc.SetAuthServerSlots(slots)
	rc.SetAuthServerHold(0)
	return rc
}

// age moves the last hand-out of every instance the map holds d into the
// past, as if d had gone by.
func age(rc *RRsetCacheT, d time.Duration) {
	for item := range rc.AuthServerMap.IterBuffered() {
		item.Val.handedOut.Add(-int64(d))
	}
}

// #1233: every nameserver name the resolver met kept its AuthServer. With the
// default slots and no zone listing them, the map stays within the slots.
func TestAuthServerMapIsBounded(t *testing.T) {
	rc := newSlotsTestCache(0)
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
// was handed out: queries reach it through the zone's map. It takes no slot,
// so the map holds the listed ones and the slots' worth of unlisted ones, and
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
	// The listed ones and at most the slots' worth of the newest unlisted.
	if got := rc.AuthServerMap.Count(); got > 8+8 {
		t.Errorf("%d held with 8 listed and 8 slots, want at most 16", got)
	}
	if !rc.AuthServerMap.Has("unlisted63.example.") || rc.AuthServerMap.Has("unlisted0.example.") {
		t.Error("the bound kept the oldest unlisted instance or dropped the newest")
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
// a zone's map afterwards, stores the registry's instance with what was put
// on the held one, as a referral puts glue and a transport signal on its
// servers: the addresses, the received signal and the expiry. The zone's map
// never lists an instance the registry does not hold.
func TestAuthServerSlotsStoreAfterEviction(t *testing.T) {
	rc := newSlotsTestCache(2)
	held := rc.GetOrCreateAuthServer("ns.held.example.")
	for _, name := range []string{"x.example.", "y.example.", "z.example."} {
		rc.GetOrCreateAuthServer(name)
	}
	if rc.AuthServerMap.Has("ns.held.example.") {
		t.Fatal("the held instance was not evicted")
	}
	expire := time.Now().Add(time.Hour).Round(0)
	held.AddAddr("192.0.2.53")
	held.SetExpire(expire)
	held.InstallSignal(nil, BuildSignal(SignalSpec{Source: "oots", Weights: map[core.Transport]uint8{core.TransportDoT: 100}}))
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
	if as.Signal() != held.Signal() || as.GetTransportWeights()[core.TransportDoT] != 100 {
		t.Errorf("stored instance weights %v, want the held one's signal (dot 100)", as.GetTransportWeights())
	}
	if !as.GetExpire().Equal(expire) {
		t.Errorf("stored instance expiry %v, want the held one's %v", as.GetExpire(), expire)
	}

	// A signal the registry's instance received itself stays, and so does a
	// later expiry.
	again := rc.GetOrCreateAuthServer("ns.again.example.")
	for _, name := range []string{"p.example.", "q.example.", "r.example."} {
		rc.GetOrCreateAuthServer(name)
	}
	if rc.AuthServerMap.Has("ns.again.example.") {
		t.Fatal("the second held instance was not evicted")
	}
	again.SetExpire(expire)
	again.InstallSignal(nil, BuildSignal(SignalSpec{Source: "oots", Weights: map[core.Transport]uint8{core.TransportDoQ: 100}}))
	own := BuildSignal(SignalSpec{Source: "oots", Weights: map[core.Transport]uint8{core.TransportDoH: 100}})
	reg := rc.GetOrCreateAuthServer("ns.again.example.")
	reg.InstallSignal(nil, own)
	reg.SetExpire(expire.Add(time.Hour))
	if err := rc.AddServers("again.example.", map[string]*AuthServer{"ns.again.example.": again}); err != nil {
		t.Fatal(err)
	}
	if reg.Signal() != own {
		t.Errorf("the registry's own signal was replaced: weights %v", reg.GetTransportWeights())
	}
	if !reg.GetExpire().Equal(expire.Add(time.Hour)) {
		t.Errorf("the registry's later expiry was replaced by an earlier one: %v", reg.GetExpire())
	}
}

// A referral's new servers are taken from the cache one by one, glue and a
// transport signal put on each, and stored in the zone's map together
// (ParseAdditionalForNSAddrs in imr). A sweep in between must not evict the
// ones taken earlier, even with the zones' maps listing as many servers as
// there are slots: the zone would list other instances, without them.
func TestAuthServerSlotsKeepAReferralsServers(t *testing.T) {
	rc := NewRRsetCache(log.New(io.Discard, "", 0), false, false) // the default hold
	rc.SetAuthServerSlots(8)
	for i := 0; i < 8; i++ {
		name := fmt.Sprintf("ns.zone%d.example.", i)
		if err := rc.AddServers(fmt.Sprintf("zone%d.example.", i), map[string]*AuthServer{name: rc.GetOrCreateAuthServer(name)}); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 16; i++ {
		rc.GetOrCreateAuthServer(fmt.Sprintf("old%d.example.", i))
	}
	age(rc, time.Hour)

	sig := BuildSignal(SignalSpec{Source: "oots", Weights: map[core.Transport]uint8{core.TransportDoT: 100}})
	expire := time.Now().Add(time.Hour)
	referral := map[string]*AuthServer{}
	for i := 0; i < 12; i++ {
		name := fmt.Sprintf("ns%d.new.example.", i)
		as := rc.GetOrCreateAuthServer(name)
		as.AddAddr(fmt.Sprintf("192.0.2.%d", i+1))
		as.SetExpire(expire)
		as.InstallSignal(nil, sig)
		referral[name] = as
	}
	if err := rc.AddServers("new.example.", referral); err != nil {
		t.Fatal(err)
	}
	stored, _ := rc.ServerMapCopy("new.example.")
	for name, as := range referral {
		if got := stored[ServerKey(name)]; got != as {
			t.Errorf("%s: the zone lists another instance than the one the referral's glue and signal went on", name)
		}
	}
	// The sweeps ran meanwhile, and took what was long since handed out.
	if rc.AuthServerMap.Has("old0.example.") {
		t.Error("old0.example., unlisted and least recently used, was kept")
	}
	if _, _, ev := rc.AuthServerStats(false); ev.Servers == 0 {
		t.Error("nothing was evicted: the test did not exercise the slots")
	}
}

// An instance handed out within the hold is not evicted, however far over
// the slots the unlisted ones go; once the hold has gone by, the least
// recently used go. Meanwhile a sweep runs once per eighth of the slots, not
// for every new name.
func TestAuthServerSlotsHold(t *testing.T) {
	rc := NewRRsetCache(log.New(io.Discard, "", 0), false, false)
	rc.SetAuthServerSlots(16)
	if rc.AuthServerHold() != DefaultAuthServerHold {
		t.Fatalf("hold %v, want the default %v", rc.AuthServerHold(), DefaultAuthServerHold)
	}
	for i := 0; i < 100; i++ {
		rc.GetOrCreateAuthServer(fmt.Sprintf("ns%d.example.", i))
	}
	if got := rc.AuthServerMap.Count(); got != 100 {
		t.Errorf("%d held of 100 names handed out within the hold, want all 100", got)
	}
	if sweeps := rc.authServerSweeps.Load(); sweeps > 100/2+1 {
		t.Errorf("%d sweeps for 100 new names with 16 slots, want at most one per 2", sweeps)
	}

	age(rc, DefaultAuthServerHold)
	newest := rc.GetOrCreateAuthServer("newest.example.")
	for i := 0; i < 2; i++ { // enough new names for the next sweep
		rc.GetOrCreateAuthServer(fmt.Sprintf("later%d.example.", i))
	}
	if got := rc.AuthServerMap.Count(); got > 16 {
		t.Errorf("%d held once the hold had gone by, want at most the 16 slots", got)
	}
	if got, ok := rc.AuthServerMap.Get("newest.example."); !ok || got != newest {
		t.Error("an instance handed out within the hold was evicted")
	}
	if rc.AuthServerMap.Has("ns0.example.") || !rc.AuthServerMap.Has("ns99.example.") {
		t.Error("the bound kept the least recently used or dropped a more recent one")
	}
}

// With the zones' maps listing nearly as many servers as there are slots, a
// sweep still waits for an eighth of the slots in new names, and evicts the
// least recently used: the listed ones take no slot, so they neither make
// every new name start a sweep nor leave room for none but the newest.
func TestAuthServerSlotsSweepOncePerEighth(t *testing.T) {
	rc := newSlotsTestCache(64)
	for i := 0; i < 60; i++ {
		name := fmt.Sprintf("ns.zone%d.example.", i)
		if err := rc.AddServers(fmt.Sprintf("zone%d.example.", i), map[string]*AuthServer{name: rc.GetOrCreateAuthServer(name)}); err != nil {
			t.Fatal(err)
		}
	}
	before := rc.authServerSweeps.Load()
	const names = 400
	for i := 0; i < names; i++ {
		rc.GetOrCreateAuthServer(fmt.Sprintf("new%d.example.", i))
	}
	if sweeps := rc.authServerSweeps.Load() - before; sweeps > names/8+1 {
		t.Errorf("%d sweeps for %d new names with 64 slots, want at most one per 8", sweeps, names)
	}
	if got := rc.AuthServerMap.Count(); got > 60+64 {
		t.Errorf("%d held with 60 listed and 64 slots, want at most 124", got)
	}
	// At least seven eighths of the slots, the most recently used.
	for i := names - 56; i < names; i++ {
		if name := fmt.Sprintf("new%d.example.", i); !rc.AuthServerMap.Has(name) {
			t.Errorf("%s, among the 56 most recently used, was evicted", name)
			break
		}
	}
}

// A sweep folds what it evicted once it has let go of serverMapMu: a stats
// report holding statsMu must not hold up the stores into the zones' maps.
func TestAuthServerSlotsFoldOutsideServerMapLock(t *testing.T) {
	rc := newSlotsTestCache(2)
	rc.GetOrCreateAuthServer("a.example.")
	rc.GetOrCreateAuthServer("b.example.")

	rc.statsMu.Lock() // a report in progress
	swept := make(chan struct{})
	go func() {
		defer close(swept)
		rc.GetOrCreateAuthServer("c.example.") // evicts a.example.
	}()
	deadline := time.Now().Add(5 * time.Second)
	for rc.AuthServerMap.Has("a.example.") {
		if time.Now().After(deadline) {
			rc.statsMu.Unlock()
			t.Fatal("the sweep did not evict a.example.")
		}
		time.Sleep(time.Millisecond)
	}
	stored := make(chan error, 1)
	go func() {
		stored <- rc.AddServers("zone.example.", map[string]*AuthServer{"b.example.": rc.GetOrCreateAuthServer("b.example.")})
	}()
	select {
	case err := <-stored:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(5 * time.Second):
		t.Error("a store into a zone's map waited for the report: the sweep folds under serverMapMu")
	}
	rc.statsMu.Unlock()
	<-swept
	if _, _, ev := rc.AuthServerStats(false); ev.Servers != 1 {
		t.Errorf("%d evicted after the report, want 1", ev.Servers)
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

// A sweep reads which unlisted instances are idle before it removes any. An
// instance handed out in between, as a query can, is kept: the hold runs
// from the hand-out, whenever the sweep read it.
func TestAuthServerSlotsKeepAnInstanceHandedOutDuringASweep(t *testing.T) {
	rc := NewRRsetCache(log.New(io.Discard, "", 0), false, false) // the default hold
	rc.SetAuthServerSlots(1)
	victim := rc.GetOrCreateAuthServer("victim.example.")
	rc.GetOrCreateAuthServer("other.example.")
	age(rc, time.Hour)

	var got *AuthServer
	testHookAuthServerSweepScanned = func() {
		if got == nil {
			got = rc.GetOrCreateAuthServer("victim.example.")
		}
	}
	t.Cleanup(func() { testHookAuthServerSweepScanned = nil })
	for i := 0; got == nil && i < 16; i++ {
		rc.GetOrCreateAuthServer(fmt.Sprintf("new%d.example.", i))
	}
	if got == nil {
		t.Fatal("no sweep ran")
	}
	if got != victim {
		t.Fatal("setup: the hand-out during the sweep gave another instance")
	}
	if reg, ok := rc.AuthServerMap.Get("victim.example."); !ok || reg != victim {
		t.Error("the instance handed out while the sweep ran was evicted")
	}
	if rc.AuthServerMap.Has("other.example.") {
		t.Error("other.example., idle, was kept: the sweep evicted nothing")
	}
}

// The other order: a sweep that removes an instance between
// GetOrCreateAuthServer finding it and marking it handed out. The caller
// gets the instance the registry holds, never the removed one.
func TestAuthServerSlotsNeverHandOutAnEvictedInstance(t *testing.T) {
	rc := NewRRsetCache(log.New(io.Discard, "", 0), false, false) // the default hold
	rc.SetAuthServerSlots(1)
	victim := rc.GetOrCreateAuthServer("victim.example.")
	rc.GetOrCreateAuthServer("other.example.")
	rc.GetOrCreateAuthServer("third.example.")
	age(rc, time.Hour)

	swept := false
	testHookAuthServerFound = func(name string) {
		if name == "victim.example." && !swept {
			swept = true
			for i := 0; rc.AuthServerMap.Has("victim.example.") && i < 16; i++ {
				rc.GetOrCreateAuthServer(fmt.Sprintf("new%d.example.", i))
			}
		}
	}
	t.Cleanup(func() { testHookAuthServerFound = nil })
	got := rc.GetOrCreateAuthServer("victim.example.")
	if !swept {
		t.Fatal("setup: the hook did not run")
	}
	if got == victim {
		t.Error("GetOrCreateAuthServer handed out the instance a sweep had just evicted")
	}
	if reg, ok := rc.AuthServerMap.Get("victim.example."); !ok || reg != got {
		t.Error("the instance handed out is not the one the registry holds")
	}
}

// A DoH answer over HTTP/3 is counted as a DoH answer and as one over
// HTTP/3 in one step: a reset never falls between the two, so no period
// has more HTTP/3 answers than DoH answers. An evicted instance counts both
// in the evicted total.
func TestUsedOverH3CountsBothAtOnce(t *testing.T) {
	as := NewAuthServer("ns.h3.example.")
	const n = 20000
	done := make(chan struct{})
	var periods []TransportStats
	go func() {
		defer close(done)
		for i := 0; i < n/10; i++ {
			periods = append(periods, as.TakeTransportStats())
		}
	}()
	for i := 0; i < n; i++ {
		as.IncrementUsedOverH3(ClassNone)
	}
	<-done
	periods = append(periods, as.TakeTransportStats())
	var doh, h3 uint64
	for i, p := range periods {
		if p.H3Used() > p.Used[core.TransportDoH] {
			t.Fatalf("period %d: %d HTTP/3 answers and %d DoH answers", i, p.H3Used(), p.Used[core.TransportDoH])
		}
		doh += p.Used[core.TransportDoH]
		h3 += p.H3Used()
	}
	if doh != n || h3 != n {
		t.Errorf("counted %d DoH and %d HTTP/3 answers, want %d of each", doh, h3, n)
	}

	rc := newSlotsTestCache(1)
	old := rc.GetOrCreateAuthServer("old.example.")
	rc.GetOrCreateAuthServer("new.example.")
	if rc.AuthServerMap.Has("old.example.") {
		t.Fatal("the least recently used instance was not evicted")
	}
	old.IncrementUsedOverH3(ClassStrict)
	_, _, ev := rc.AuthServerStats(false)
	if ev.Used[core.TransportDoH] != 1 || ev.H3UsedByClass[ClassStrict] != 1 {
		t.Errorf("evicted total %+v / %v, want the DoH answer and its HTTP/3", ev.Used, ev.H3UsedByClass)
	}
}

// How soon the next sweep is due goes by what the last one left, not by what
// it found.
func TestAuthServerSlotsStepAfterASweep(t *testing.T) {
	const slots = 16
	rc := newSlotsTestCache(slots)
	rc.SetAuthServerHold(time.Hour)
	for i := range 100 * slots {
		rc.GetOrCreateAuthServer(fmt.Sprintf("ns%d.example.", i))
	}
	rc.SetAuthServerHold(0)
	rc.authServerSweepAt.Store(0)
	rc.boundAuthServers()
	if held, next := rc.AuthServerMap.Count(), int(rc.authServerSweepAt.Load()); held > slots || next > held+slots/8 {
		t.Errorf("%d instances held after a sweep, the next at %d; want at most %d, and an eighth more", held, next, slots)
	}
}
