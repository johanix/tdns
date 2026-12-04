/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package imr

import (
	"fmt"
	"slices"
	"testing"
	"time"
)

// #1233: a zone's map that lets its servers go counts them toward the
// auth-server slots' next sweep, and whoever lets them go runs that sweep
// once it has let go of the zones' maps. A reload that drops a stub lets go
// of the stub's servers (RemoveStub). They are instances of the stub's own,
// never in AuthServerMap, but they count all the same, and the count can
// make the sweep due. RemoveStub counted them and returned, so that sweep
// waited for some later lookup to run it, and the instances no zone lists
// stayed over the slots until then.
//
// This test relies on that count on purpose: the names below leave the next
// sweep due at exactly one more release, and the dropped stub's one server
// is that release. Dropping the stub leaves no instance of AuthServerMap
// unlisted, so if releaseListingsLocked ever stops counting a stub's own
// instances, no sweep is due here, the names may stay over the slots until
// the next one, as the slots allow for names met within the hold, and this
// test must change. TestRemoveStubLeavesNoSweepDue in the cache package
// checks RemoveStub's part whatever it counts.
func TestReloadThatDropsAStubRunsTheAuthServerSweep(t *testing.T) {
	const slots = 8
	imr := newReloadTestImr(t)
	imr.Cache.SetAuthServerSlots(slots)
	keep := stubConf("keep.example.", "ns.keep.example.", "192.0.2.1")
	drop := stubConf("drop.example.", "ns.drop.example.", "192.0.2.2")
	if _, err := imr.ReloadZones([]StubConf{keep, drop}, nil); err != nil {
		t.Fatalf("initial ReloadZones: %v", err)
	}

	// Twice the slots in names no zone lists, each handed out within the
	// hold: the sweeps they make due can evict none of them.
	imr.Cache.SetAuthServerHold(time.Hour)
	for i := 0; i < 2*slots; i++ {
		imr.Cache.GetOrCreateAuthServer(fmt.Sprintf("ns%d.example.", i))
	}
	if got := imr.Cache.AuthServerMap.Count(); got != 2*slots {
		t.Fatalf("setup: %d held, want all %d names within the hold", got, 2*slots)
	}
	// The hold lapses: every one of them is idle now, and nothing has
	// looked a server up since.
	imr.Cache.SetAuthServerHold(0)

	res, err := imr.ReloadZones([]StubConf{keep}, nil)
	if err != nil {
		t.Fatalf("ReloadZones: %v", err)
	}
	if !slices.Equal(res.StubsRemoved, []string{"drop.example."}) {
		t.Fatalf("StubsRemoved = %v, want [drop.example.]", res.StubsRemoved)
	}
	if got := imr.Cache.AuthServerMap.Count(); got > slots {
		t.Errorf("%d held, none listed by a zone, after a reload dropped a stub; want at most the %d slots without another lookup", got, slots)
	}
	if _, ok := imr.Cache.ServerMapCopy("keep.example."); !ok {
		t.Error("the stub the reload kept lost its server map")
	}
}
