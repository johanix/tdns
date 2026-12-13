/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package cache

import (
	"testing"
	"time"

	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

// #1263: a zone whose NS RRset has expired is not a known zone. Its server map
// is the delegation past its TTL, so FindClosestKnownZone must not hand it out,
// and the map is released, as a Get of the expired RRset releases it.
func TestFindClosestKnownZoneSkipsLapsedNS(t *testing.T) {
	rc := testCache(t)
	putZoneNS(t, rc, "example.", "ns1.example.")
	if err := rc.AddServers("example.", map[string]*AuthServer{
		"ns1.example.": rc.GetOrCreateAuthServer("ns1.example."),
	}); err != nil {
		t.Fatalf("AddServers: %v", err)
	}
	if zone, _, _ := rc.FindClosestKnownZone("www.example."); !core.EqualNames(zone, "example.") {
		t.Fatalf("setup: FindClosestKnownZone = %q before the NS RRset expired, want example.", zone)
	}

	key := rrsetKey("example.", dns.TypeNS)
	crr, _ := rc.RRsets.Get(key)
	crr.Expiration = Now().Add(-time.Second)
	rc.RRsets.Set(key, crr)

	zone, servers, _ := rc.FindClosestKnownZone("www.example.")
	if core.EqualNames(zone, "example.") || len(servers) != 0 {
		t.Errorf("FindClosestKnownZone = %q with %d servers after the NS RRset expired; want no zone: the delegation is past its TTL", zone, len(servers))
	}
	if _, ok := rc.ServerMap.Get("example."); ok {
		t.Error("the server map of example. was kept after its NS RRset expired, want it released")
	}
}
