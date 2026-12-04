/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package tdns

import (
	"context"
	"testing"
)

// johanix/tdns#981 review: a modify that names no options carries the zone's
// own forward, and the zone it builds keeps the frozen and dirty flags the old
// one had. The refresh request it queues repeats those options, and must not:
// a flag the request names is the request's word (withStateOptionsLocked), so a
// copy of the zone's record made at queue time would undo a freeze or a thaw
// the zone got between the queueing and the refresh. A thawed zone carries
// frozen as an explicit false, which the request would then name as well.
func TestModifyWithoutOptionsQueuesARequestSilentOnTheZonesStateFlags(t *testing.T) {
	resetZonesForTest()
	conf, ch := newTestConfigForCores(t)
	withOpKey(t, conf)
	ctx := context.Background()

	if _, err := conf.ProvisionDynamicZone(ctx, secondaryIn("f.example"), true); err != nil {
		t.Fatalf("add: %v", err)
	}
	<-ch // the add's own refresh request
	zd, _ := Zones.Get("f.example.")
	zd.SetOption(OptFrozen, true)
	zd.SetOption(OptFrozen, false) // a thaw: the zone's map holds frozen as an explicit false
	zd.SetOption(OptDirty, true)

	if _, err := conf.ModifyDynamicZone(ctx, DynamicZoneInput{Name: "f.example",
		Primaries: []PeerConf{{Addr: "198.51.100.2:53", Key: NOKEY}}}); err != nil {
		t.Fatalf("modify: %v", err)
	}
	zr := <-ch

	for _, opt := range stateOptions {
		if _, named := zr.Options[opt]; named {
			t.Errorf("the request names %s, which the modify copied from the zone's own record; "+
				"a freeze or a thaw made before the refresh would be undone", ZoneOptionToString[opt])
		}
	}
	// The zone the modify built keeps the state the old one had.
	nz, _ := Zones.Get("f.example.")
	if nz == zd {
		t.Fatal("the modify did not replace the zone")
	}
	if !nz.Option(OptDirty) {
		t.Error("the zone the modify built lost the dirty flag the old one had")
	}
	if nz.Option(OptFrozen) {
		t.Error("the zone the modify built is frozen, which the old one was not")
	}
}

// What a modify is told to set stays the request's: a flag named in its options
// is carried to the refresh and applies there.
func TestModifyWithOptionsKeepsTheFlagsItNames(t *testing.T) {
	resetZonesForTest()
	conf, ch := newTestConfigForCores(t)
	withOpKey(t, conf)
	ctx := context.Background()

	if _, err := conf.ProvisionDynamicZone(ctx, secondaryIn("n.example"), true); err != nil {
		t.Fatalf("add: %v", err)
	}
	<-ch
	if _, err := conf.ModifyDynamicZone(ctx, DynamicZoneInput{Name: "n.example",
		Options: map[ZoneOption]bool{OptFrozen: true}}); err != nil {
		t.Fatalf("modify: %v", err)
	}
	zr := <-ch
	if on, named := zr.Options[OptFrozen]; !named || !on {
		t.Errorf("a modify that names frozen did not carry it to the refresh: named=%v on=%v", named, on)
	}
}
