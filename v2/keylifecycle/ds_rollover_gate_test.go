package keylifecycle

import (
	"testing"

	tdns "github.com/johanix/tdns/v2"
)

// seedRolloverRow writes a RolloverZoneState row with rollover_in_progress set
// as given. The engine normally creates this row; the test writes it directly
// so the gate can be exercised without driving a whole rollover.
func seedRolloverRow(t *testing.T, kdb *tdns.KeyDB, zone string, inProgress int) {
	t.Helper()
	seedRolloverRowPhase(t, kdb, zone, inProgress, rolloverPhaseIdle)
}

// While a KSK rollover is in flight the delegation-sync comparison must not
// have an opinion about DS. A double-DS roll places the new DS at the parent
// before the matching DNSKEY is published, so a comparison derived from
// published SEP DNSKEYs would report that DS as surplus and remove it.
func TestRolloverOwnsDS(t *testing.T) {
	const zone = "child.example."

	t.Run("no keystore means not rolling", func(t *testing.T) {
		zd := &tdns.ZoneData{ZoneName: zone}
		if (tdnsKeyLifecycle{}).OwnsDS(zd) {
			t.Error("a zone with no keystore was reported as rolling")
		}
	})

	t.Run("nil zone means not rolling", func(t *testing.T) {
		var zd *tdns.ZoneData
		if (tdnsKeyLifecycle{}).OwnsDS(zd) {
			t.Error("a nil zone was reported as rolling")
		}
	})

	t.Run("no rollover row means not rolling", func(t *testing.T) {
		zd := &tdns.ZoneData{ZoneName: zone, KeyDB: gateTestKeyDB(t)}
		if (tdnsKeyLifecycle{}).OwnsDS(zd) {
			t.Error("a zone with no rollover row was reported as rolling")
		}
	})

	t.Run("cleared flag means not rolling", func(t *testing.T) {
		kdb := gateTestKeyDB(t)
		seedRolloverRow(t, kdb, zone, 0)
		zd := &tdns.ZoneData{ZoneName: zone, KeyDB: kdb}
		if (tdnsKeyLifecycle{}).OwnsDS(zd) {
			t.Error("rollover_in_progress=0 was reported as rolling")
		}
	})

	t.Run("set flag means rolling", func(t *testing.T) {
		kdb := gateTestKeyDB(t)
		seedRolloverRow(t, kdb, zone, 1)
		zd := &tdns.ZoneData{ZoneName: zone, KeyDB: kdb}
		if !(tdnsKeyLifecycle{}).OwnsDS(zd) {
			t.Fatal("rollover_in_progress=1 was NOT reported as rolling;" +
				" the reconcile would delete the DS the rollover just placed")
		}
	})

	// The window the flag alone did not cover, and the reason this gate reads
	// the phase. Only AtomicRollover sets RolloverInProgress. The engine's idle
	// branch arms pending-parent-push directly for steady-state pipeline
	// maintenance and pushes a DS with the flag still false, so gating on the
	// flag left the reconcile free to delete the DS the engine had just sent --
	// exactly the outage this is here to prevent.
	t.Run("a DS-push phase counts even with the flag clear", func(t *testing.T) {
		for _, phase := range []string{
			rolloverPhasePendingParentPush,
			rolloverPhasePendingParentObserve,
			rolloverPhasePushSoftfail,
			rolloverPhasePendingChildPublish,
			rolloverPhasePendingChildWithdraw,
		} {
			t.Run(phase, func(t *testing.T) {
				kdb := gateTestKeyDB(t)
				seedRolloverRowPhase(t, kdb, zone, 0, phase)
				zd := &tdns.ZoneData{ZoneName: zone, KeyDB: kdb}
				if !(tdnsKeyLifecycle{}).OwnsDS(zd) {
					t.Fatalf("phase %q with the flag clear was treated as not rolling;"+
						" the reconcile would delete the DS the engine just pushed", phase)
				}
			})
		}
	})

	t.Run("an explicitly idle phase with the flag clear is not rolling", func(t *testing.T) {
		kdb := gateTestKeyDB(t)
		seedRolloverRowPhase(t, kdb, zone, 0, rolloverPhaseIdle)
		zd := &tdns.ZoneData{ZoneName: zone, KeyDB: kdb}
		if (tdnsKeyLifecycle{}).OwnsDS(zd) {
			t.Error("an idle zone was treated as rolling; DS sync would never run")
		}
	})

	t.Run("an empty phase with the flag clear is not rolling", func(t *testing.T) {
		kdb := gateTestKeyDB(t)
		seedRolloverRowPhase(t, kdb, zone, 0, "")
		zd := &tdns.ZoneData{ZoneName: zone, KeyDB: kdb}
		if (tdnsKeyLifecycle{}).OwnsDS(zd) {
			t.Error("a zone with no recorded phase was treated as rolling")
		}
	})

	// The flag is per zone. A roll on a sibling must not suppress DS
	// synchronisation for a zone that is not rolling.
	t.Run("another zone rolling does not suppress this one", func(t *testing.T) {
		kdb := gateTestKeyDB(t)
		seedRolloverRow(t, kdb, "sibling.example.", 1)
		zd := &tdns.ZoneData{ZoneName: zone, KeyDB: kdb}
		if (tdnsKeyLifecycle{}).OwnsDS(zd) {
			t.Error("a rollover on a sibling zone suppressed this zone's DS sync")
		}
	})
}
