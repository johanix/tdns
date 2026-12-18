package tdns

import (
	"strings"
	"testing"
)

// A KSK whose ds is unset: the DS target fills it from the zone's model once
// and reads again. Where nothing can decide it (the zone is not loaded with a
// policy) the read declines rather than leave the key out of the set a push
// would replace the parent's DS with.
func TestDSTargetFillsAnUnsetDsOnceThenDeclines(t *testing.T) {
	kdb := newTestKeyDB(t)
	unset := func(zone string, keyid uint16) {
		t.Helper()
		if _, err := kdb.DB.Exec(`UPDATE DnssecKeyStore SET ds=NULL WHERE zonename=? AND keyid=?`, zone, keyid); err != nil {
			t.Fatal(err)
		}
	}

	t.Run("loaded with a policy", func(t *testing.T) {
		zd := dsTestZone(t, kdb, "fill.example.", RolloverMethodMultiDS)
		a := seedKeyWithIndex(t, kdb, zd.ZoneName, DnskeyStateActive, pubA, 0)
		b := seedKeyWithIndex(t, kdb, zd.ZoneName, DnskeyStateStandby, pubB, 1)
		unset(zd.ZoneName, b)

		target, err := LoadDSTarget(kdb, zd.ZoneName)
		if err != nil {
			t.Fatalf("LoadDSTarget: %v", err)
		}
		if got := dsOf(t, kdb, zd.ZoneName, b); got != "1" {
			t.Errorf("the standby KSK's ds after the read is %s, want 1 from the multi-DS model", got)
		}
		if len(target.Keys) != 2 || target.Keys[0].KeyID != a || target.Keys[1].KeyID != b {
			t.Errorf("target keys %+v, want %d then %d", target.Keys, a, b)
		}
		if !target.IndexRangeKnown || target.IndexLow != 0 || target.IndexHigh != 1 {
			t.Errorf("index range %d..%d known=%v, want 0..1 known", target.IndexLow, target.IndexHigh, target.IndexRangeKnown)
		}
	})

	t.Run("not loaded", func(t *testing.T) {
		const zone = "nopolicy.example."
		seedKeyWithIndex(t, kdb, zone, DnskeyStateActive, pubA, 0)
		b := seedKeyWithIndex(t, kdb, zone, DnskeyStateStandby, pubB, 1)
		unset(zone, b)

		target, err := LoadDSTarget(kdb, zone)
		if err == nil || !strings.Contains(err.Error(), "unset") {
			t.Fatalf("LoadDSTarget = %+v, %v; want a refusal naming the unset ds", target, err)
		}
		if got := dsOf(t, kdb, zone, b); got != "NULL" {
			t.Errorf("the read wrote ds=%s on a zone without a policy", got)
		}
	})
}
