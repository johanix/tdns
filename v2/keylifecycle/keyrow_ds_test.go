package keylifecycle

import (
	"context"
	"fmt"
	"testing"
	"time"

	tdns "github.com/johanix/tdns/v2"
	"github.com/miekg/dns"
)

// S1b: the ds column. The expectations follow design §3.4 as amended on
// 2026-09-14: per-model, retired as each model treats it today, and a
// created KSK under multi-DS carries its DS intent from creation.

// The old head of an in-flight algorithm rollover is active and signs, but
// has no DS: from the spawn on, and back once the roll is cleared.
func TestAlgRolloverOldHeadHasNoDs(t *testing.T) {
	kdb := newTestKeyDB(t)
	const zone = "algroll.ds.example."
	zd := dsTestZone(t, kdb, zone, tdns.RolloverMethodMultiDS)
	old := ktGenKSK(t, kdb, zone, tdns.DnskeyStateActive, dns.ED25519)
	ktGenZSK(t, kdb, zone, tdns.DnskeyStateActive, dns.ED25519)
	if got := dsOf(t, kdb, zone, old); got != "1" {
		t.Fatalf("active KSK before the roll: ds=%s, want 1", got)
	}
	if _, err := zd.SignZone(context.Background(), kdb, true); err != nil {
		t.Fatal(err)
	}
	zd.DnssecPolicy.KSKAlgorithm = dns.RSASHA256
	deps := ktDeps(zd, kdb, time.Now())
	deps.Imr = &tdns.Imr{}
	ktInstallFakeParent(t)
	if err := RolloverAutomatedTick(context.Background(), deps); err != nil {
		t.Fatalf("spawn tick: %v", err)
	}
	st, err := LoadKskAlgRollState(kdb, zone)
	if err != nil || st == nil || st.OldHeadKeyID != old {
		t.Fatalf("no algorithm roll after the spawn tick: %+v %v", st, err)
	}
	if got := dsOf(t, kdb, zone, old); got != "0" {
		t.Errorf("old head after the spawn: ds=%s, want 0", got)
	}
	if got := dsOf(t, kdb, zone, st.NewHeadKeyID); got != "1" {
		t.Errorf("new head after the spawn: ds=%s, want 1", got)
	}
	if vs := violationsByInvariant(tdns.CheckKeyInvariants(kdb, zd)); len(vs["I9"]) != 0 || len(vs["I3"]) != 0 || len(vs["I1"]) != 0 {
		t.Errorf("after the spawn: %s", violationList(tdns.CheckKeyInvariants(kdb, zd)))
	}
	// Abort: the old head is a plain active key again, with its DS.
	if _, err := AbortKskAlgRollover(context.Background(), &tdns.Conf, kdb, zone); err != nil {
		t.Fatalf("abort: %v", err)
	}
	if got := dsOf(t, kdb, zone, old); got != "1" {
		t.Errorf("old head after the abort: ds=%s, want 1", got)
	}
}

// T1b.3: the S1a fixtures, which carry ds unset, get ds from the one-time
// pass per the table.
func TestFixturesGetDsFromTheOneTimePass(t *testing.T) {
	cases := map[string]struct {
		method tdns.RolloverMethod
		mp     bool
	}{
		"none-standby-ksk":   {method: tdns.RolloverMethodNone},
		"multi-ds-pipeline":  {method: tdns.RolloverMethodMultiDS},
		"alg-roll-in-flight": {method: tdns.RolloverMethodMultiDS},
		"zsk-pipeline":       {method: tdns.RolloverMethodNone},
		"multi-provider":     {mp: true},
		"removed-key":        {method: tdns.RolloverMethodNone},
	}
	for _, fx := range keyFixtures {
		c, ok := cases[fx.name]
		if !ok {
			t.Fatalf("fixture %s has no case here", fx.name)
		}
		t.Run(fx.name, func(t *testing.T) {
			kdb := loadKeyFixture(t, fx.name)
			var zd *tdns.ZoneData
			if c.mp {
				zd = testZone(t, fx.zone, fmt.Sprintf("%s 3600 IN SOA ns.%s hostmaster.%s 1 7200 1800 604800 7200\n%s 3600 IN NS ns.%s\n", fx.zone, fx.zone, fx.zone, fx.zone, fx.zone))
				registerZones(t, zd)
				zd.KeyDB = kdb
				zd.Options = map[tdns.ZoneOption]bool{tdns.OptInlineSigning: true, tdns.OptMultiProvider: true}
			} else {
				zd = dsTestZone(t, kdb, fx.zone, c.method)
			}
			if _, err := kdb.FillDsForZone(zd); err != nil {
				t.Fatalf("pass: %v", err)
			}
			rows := dsRows(t, kdb, fx.zone)
			if c.mp {
				for _, r := range rows {
					if r.ds != nil {
						t.Errorf("multi-provider zone: key %d (%s) got ds=%d from tdns's pass", r.keyid, r.state, *r.ds)
					}
				}
				return
			}
			model := tdns.DSModelForZone(zd)
			var oldHead uint16
			if st, _ := LoadKskAlgRollState(kdb, fx.zone); st != nil {
				oldHead = st.OldHeadKeyID
			}
			for _, r := range rows {
				want := false
				if r.sep && r.keyid != oldHead {
					want = wantDs[model][r.state]
				}
				if r.ds == nil || (*r.ds != 0) != want {
					t.Errorf("key %d (%s, sep=%v): ds=%s, want %s", r.keyid, r.state, r.sep, flagString(r.ds), boolFlag(want))
				}
			}
			if vs := tdns.CheckKeyRowInvariants(kdb, fx.zone); len(vs) != 0 {
				t.Errorf("after the pass: %s", violationList(vs))
			}
			// A second pass touches nothing.
			rep2, err := kdb.FillDsForZone(zd)
			if err != nil || rep2.Filled != 0 {
				t.Errorf("second pass filled %d rows (err=%v), want 0", rep2.Filled, err)
			}
		})
	}
}
