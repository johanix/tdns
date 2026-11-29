/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package cache

import (
	"log"
	"maps"
	"os"
	"slices"
	"testing"
)

// TestSeedFromHintsCopiesTheRootMap extends the ServerMap invariant (#345) to
// priming, which is where it used to be false: seedFromHints publishes the
// root server map and priming then handed that same map to the priming query
// — IterativeDNSQuery, which writes into the map it is given. The published
// root delegation was editable by the priming query, at the one moment every
// later lookup depends on it. SeedFromHints returns the map for that query.
func TestSeedFromHintsCopiesTheRootMap(t *testing.T) {
	rrcache := NewRRsetCache(log.New(os.Stderr, "test ", log.LstdFlags), false, false)

	const intruder = "intruder.root."
	servers, err := rrcache.SeedFromHints("")
	if err != nil {
		t.Fatalf("SeedFromHints: %v", err)
	}
	if len(servers) == 0 {
		t.Fatal("SeedFromHints returned no root servers for the priming query")
	}
	// What IterativeDNSQuery does with the map it is handed.
	servers[ServerKey(intruder)] = NewAuthServer(intruder)

	stored, ok := rrcache.ServerMap.Get(".")
	if !ok {
		t.Fatal("no root entry in the server map after seeding")
	}
	if _, leaked := stored[ServerKey(intruder)]; leaked {
		t.Error("SeedFromHints returned the STORED root map: the query's write reached the cache")
	}
	if len(stored) == 0 {
		t.Error("root server map is empty after seeding")
	}
	if rrcache.IsPrimed() {
		t.Error("SeedFromHints marked the cache primed before the priming query")
	}
}

// A configured "." stub is the root's servers, and priming leaves them: when
// the hints are seeded for the live ". NS" query, and when the root is seeded
// from the hints alone. The query still asks the hints' servers. Seeding used
// to publish the hints under "." whatever was there, so the stub was gone from
// the moment priming began.
func TestPrimingKeepsARootStub(t *testing.T) {
	rrcache := NewRRsetCache(log.New(os.Stderr, "test ", log.LstdFlags), false, false)
	const stubNS = "ns.private-root.test."
	if err := rrcache.AddStub(".", []AuthServer{{Name: stubNS, Addrs: []string{"192.0.2.53"}}}); err != nil {
		t.Fatalf("AddStub: %v", err)
	}
	rootServers := func() []string {
		stored, _ := rrcache.ServerMap.Get(".")
		return slices.Sorted(maps.Keys(stored))
	}
	want := []string{ServerKey(stubNS)}
	check := func(got []string, when string) {
		t.Helper()
		if !slices.Equal(got, want) {
			t.Errorf("%s the root's servers are %v, want the stub's %v", when, got, want)
		}
	}

	servers, err := rrcache.SeedFromHints("")
	if err != nil {
		t.Fatalf("SeedFromHints: %v", err)
	}
	if handed := slices.Sorted(maps.Keys(servers)); !slices.Contains(handed, ServerKey("a.root-servers.net.")) {
		t.Errorf("the priming query is handed %v, not the hints' servers", handed)
	}
	check(rootServers(), "seeded for the priming query,")

	if err := rrcache.PrimeFromHintsOnly(""); err != nil {
		t.Fatalf("PrimeFromHintsOnly: %v", err)
	}
	check(rootServers(), "after seeding from the hints alone")
}
