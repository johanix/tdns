/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package cache

import (
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"

	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

const (
	nsA = "a.example."
	nsB = "b.example."
	nsC = "c.example."
)

// setNS caches zone's NS RRset naming names, with verdict state.
func setNS(t *testing.T, rc *RRsetCacheT, zone string, state ValidationState, names ...string) {
	t.Helper()
	set := &core.RRset{Name: zone, Class: dns.ClassINET, RRtype: dns.TypeNS}
	for _, n := range names {
		rr, err := dns.NewRR(zone + " 120 IN NS " + n)
		if err != nil {
			t.Fatal(err)
		}
		set.RRs = append(set.RRs, rr)
	}
	rc.Set(zone, dns.TypeNS, &CachedRRset{Name: zone, RRtype: dns.TypeNS, Context: ContextReferral, State: state, RRset: set})
}

// expireNS moves the expiry of zone's cached NS RRset into the past.
func expireNS(t *testing.T, rc *RRsetCacheT, zone string) {
	t.Helper()
	crr := rc.Peek(zone, dns.TypeNS)
	if crr == nil {
		t.Fatalf("setup: no NS RRset cached for %s", zone)
	}
	crr.Expiration = Now().Add(-time.Second)
	rc.RRsets.Set(rrsetKey(zone, dns.TypeNS), *crr)
}

// addServers stores names in zone's server map, each with an address, but for
// nsB when bare.
func addServers(t *testing.T, rc *RRsetCacheT, zone string, bare bool, names ...string) {
	t.Helper()
	sm := map[string]*AuthServer{}
	for _, n := range names {
		sm[n] = rc.GetOrCreateAuthServer(n)
		if n != nsB || !bare {
			sm[n].AddAddr("192.0.2.1")
		}
	}
	if err := rc.AddServers(zone, sm); err != nil {
		t.Fatal(err)
	}
}

// mapped is the names zone's server map lists, sorted, or nil without a map.
func mapped(rc *RRsetCacheT, zone string) []string {
	sm, ok := rc.ServerMap.Get(zone)
	if !ok {
		return nil
	}
	names := []string{}
	for n := range sm {
		names = append(names, n)
	}
	slices.Sort(names)
	return names
}

// #1306: a zone's server map lists only servers that the NS RRset stored last
// names. It only ever gained members, so a server taken out of the delegation
// was asked for as long as the map lived. A server that comes back is listed
// again.
func TestTheServerMapMatchesTheStoredNSRRset(t *testing.T) {
	both := []string{nsA, nsB}
	for _, tc := range []struct {
		name  string
		zone  string
		bare  bool // nsB has no address
		stub  bool
		state ValidationState
		ns    []string
		then  []string // stored after ns, unless nil
		want  []string
	}{
		{name: "one server left", ns: []string{nsB, nsC}, want: []string{nsB}},
		{name: "none left", ns: []string{"A.Example.", nsB}, want: both},
		{name: "none left, one has no address", bare: true, ns: both, want: both},
		{name: "one server left and came back", ns: []string{nsB}, then: both, want: both},
		{name: "every server left", ns: []string{nsC}, want: nil},
		{name: "the one that stays has no address", bare: true, ns: []string{nsB}, want: nil},
		{name: "a Bogus NS RRset", state: ValidationStateBogus, ns: []string{nsC}, want: both},
		{name: "a stub", stub: true, ns: []string{nsC}, want: both},
		{name: "the root, one server left", zone: ".", ns: []string{nsB, nsC}, want: []string{nsB}},
		{name: "the root, every server left", zone: ".", ns: []string{nsC}, want: both},
	} {
		t.Run(tc.name, func(t *testing.T) {
			zone := tc.zone
			if zone == "" {
				zone = "zone.example."
			}
			rc := newSlotsTestCache(8)
			rc.GetOrCreateAuthServer(nsC) // held, with no address
			setNS(t, rc, zone, ValidationStateIndeterminate, both...)
			if tc.stub {
				if err := rc.AddStub(zone, []AuthServer{{Name: nsA, Addrs: []string{"192.0.2.1"}}, {Name: nsB, Addrs: []string{"192.0.2.2"}}}); err != nil {
					t.Fatal(err)
				}
			} else {
				addServers(t, rc, zone, tc.bare, both...)
			}
			before, _ := rc.ServerMap.Get(zone)

			setNS(t, rc, zone, tc.state, tc.ns...)
			if tc.then != nil {
				setNS(t, rc, zone, tc.state, tc.then...)
			}
			if got := mapped(rc, zone); !slices.Equal(got, tc.want) || (got == nil) != (tc.want == nil) {
				t.Errorf("the zone's server map lists %v, want %v", got, tc.want)
			}
			if len(before) != 2 {
				t.Errorf("the map stored before was changed in place: it lists %d servers, want 2", len(before))
			}
		})
	}
}

// Two queries can store the zone's NS RRset at the same time: the map matches
// the one that stays cached, in whichever order the two reach it.
func TestRacingNSStoresLeaveTheServersOfTheCachedOne(t *testing.T) {
	rc := newSlotsTestCache(8)
	both := []string{nsA, nsB}
	for i := 0; i < 2000; i++ {
		setNS(t, rc, "zone.example.", ValidationStateIndeterminate, both...)
		addServers(t, rc, "zone.example.", false, both...)
		var wg sync.WaitGroup
		for _, names := range [][]string{both, {nsB}} {
			wg.Go(func() { setNS(t, rc, "zone.example.", ValidationStateIndeterminate, names...) })
		}
		wg.Wait()
		want := both[2-len(rc.Peek("zone.example.", dns.TypeNS).RRset.RRs):]
		if got := mapped(rc, "zone.example."); !slices.Equal(got, want) {
			t.Fatalf("round %d: the zone's server map lists %v, and the cached NS RRset names %v", i, got, want)
		}
	}
}

// A denial cached for <zone, NS> names no servers, and prunes none.
func TestADenialOfTheNSRRsetPrunesNoServers(t *testing.T) {
	rc := newSlotsTestCache(8)
	setNS(t, rc, "zone.example.", ValidationStateIndeterminate, nsA, nsB)
	addServers(t, rc, "zone.example.", false, nsA, nsB)
	soa, err := dns.NewRR("zone.example. 60 IN SOA a.example. hostmaster.example. 1 3600 600 86400 60")
	if err != nil {
		t.Fatal(err)
	}
	rc.Set("zone.example.", dns.TypeNS, &CachedRRset{Name: "zone.example.", RRtype: dns.TypeNS, Context: ContextNoErrNoAns,
		RRset: &core.RRset{Name: "zone.example.", Class: dns.ClassINET, RRtype: dns.TypeSOA, RRs: []dns.RR{soa}}})
	if got := mapped(rc, "zone.example."); !slices.Equal(got, []string{nsA, nsB}) {
		t.Errorf("the zone's server map lists %v, want both servers", got)
	}
}

// A query that took its copy of the map before the NS RRset was replaced can
// store that copy after: the server that left does not come back with it.
func TestAddServersKeepsOutAServerTheNSRRsetDoesNotName(t *testing.T) {
	rc := newSlotsTestCache(8)
	setNS(t, rc, "zone.example.", ValidationStateIndeterminate, nsA, nsB)
	addServers(t, rc, "zone.example.", false, nsA, nsB)
	stale, _ := rc.ServerMapCopy("zone.example.")
	setNS(t, rc, "zone.example.", ValidationStateIndeterminate, nsB)
	if err := rc.AddServers("zone.example.", stale); err != nil {
		t.Fatal(err)
	}
	if got := mapped(rc, "zone.example."); !slices.Equal(got, []string{nsB}) {
		t.Errorf("the zone's server map lists %v, want only %s", got, nsB)
	}
}

// #1263: a zone whose NS RRset has expired is not a known zone: a question in
// it starts at the closest zone above. A stub's servers are configuration, and
// the root has no zone above it: both are found all the same.
func TestFindClosestKnownZoneSkipsAnExpiredZone(t *testing.T) {
	rc := newSlotsTestCache(8)
	for _, zone := range []string{".", "example.", "child.example.", "stub.example."} {
		setNS(t, rc, zone, ValidationStateIndeterminate, nsA)
		addServers(t, rc, zone, false, nsA)
	}
	if err := rc.AddStub("stub.example.", []AuthServer{{Name: nsA, Addrs: []string{"192.0.2.1"}}}); err != nil {
		t.Fatal(err)
	}
	closest := func(qname, want string) {
		t.Helper()
		if zone, servers, _ := rc.FindClosestKnownZone(qname); zone != want || len(servers) != 1 {
			t.Errorf("%s: the closest known zone is %q with %d servers, want %q with one", qname, zone, len(servers), want)
		}
	}
	closest("www.child.example.", "child.example.")
	setNS(t, rc, "sub.child.example.", ValidationStateIndeterminate, nsA) // an NS RRset alone makes no known zone
	closest("www.sub.child.example.", "child.example.")
	expireNS(t, rc, "child.example.")
	expireNS(t, rc, "stub.example.")
	closest("www.child.example.", "example.")
	if _, ok := rc.ServerMapCopy("child.example."); ok {
		t.Error("ServerMapCopy hands out the servers of a zone whose NS RRset has expired")
	}
	closest("www.stub.example.", "stub.example.")
	expireNS(t, rc, "example.")
	expireNS(t, rc, ".")
	closest("www.child.example.", ".")
}

// #1263: the servers of zones whose NS RRsets have expired count against the
// auth-server slots, though nothing asks for those NS RRsets again.
func TestAuthServerSweepReleasesExpiredZones(t *testing.T) {
	const slots, zones = 8, 64
	rc := newSlotsTestCache(slots)
	for i := 0; i < zones; i++ {
		zone := fmt.Sprintf("zone%d.example.", i)
		setNS(t, rc, zone, ValidationStateIndeterminate, "ns."+zone)
		addServers(t, rc, zone, false, "ns."+zone)
	}
	if got := rc.AuthServerMap.Count(); got != zones {
		t.Fatalf("setup: %d servers held, want the %d the zones list", got, zones)
	}
	for i := 1; i < zones; i++ { // all but zone0's
		expireNS(t, rc, fmt.Sprintf("zone%d.example.", i))
	}
	for i := 0; i < 3*slots; i++ {
		rc.GetOrCreateAuthServer(fmt.Sprintf("new%d.example.", i))
	}
	if got := rc.AuthServerMap.Count(); got > slots+1 {
		t.Errorf("%d servers held, want at most the %d slots and the one listed by a live zone", got, slots)
	}
	if got := rc.ServerMap.Count(); got != 1 || mapped(rc, "zone0.example.") == nil {
		t.Errorf("%d zones have a server map, want only the one whose NS RRset is live", got)
	}
}
