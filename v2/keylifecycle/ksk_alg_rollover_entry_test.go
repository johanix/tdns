package keylifecycle

import (
	"context"
	"strings"
	"testing"
	"time"

	tdns "github.com/johanix/tdns/v2"
	"github.com/miekg/dns"
)

// Entry layer for the KSK algorithm rollover: the reconcile hand-off
// (KT-1), the change-policy gates (KT-2d), reload mid-roll (KT-9), the
// double-signature itself (KT-16), and the YAML routing predicate.

// ktWithLivePolicies publishes a runtime-config snapshot carrying exactly
// these policies, which is where ChangeZonePolicy resolves names from.
func ktWithLivePolicies(t *testing.T, policies map[string]tdns.DnssecPolicy) {
	t.Helper()
	prev := tdns.ConfLive()
	tdns.SetConfLive(&tdns.RuntimeConfig{DnssecPolicies: policies})
	t.Cleanup(func() { tdns.SetConfLive(prev) })
}

// ktBoundFixture: a signed, registered zone bound to policy "base" (KSK
// ED25519, multi-DS engine) with the target policy "newalg" (KSK
// RSASHA256, same engine) published alongside.
func ktBoundFixture(t *testing.T) (*tdns.ZoneData, *tdns.KeyDB, uint16) {
	t.Helper()
	withCompleteness(t, tdns.CompletenessRelaxed)
	kdb := newTestKeyDB(t)
	base := ktSequencePolicy(tdns.RolloverMethodMultiDS)
	base.Name = "base"
	target := *base
	target.Name = "newalg"
	target.KSKAlgorithm = dns.RSASHA256
	ktWithLivePolicies(t, map[string]tdns.DnssecPolicy{"base": *base, "newalg": target})

	zd := ktEngineZone(t, kdb, ktAlgZone, ktAlgZoneText, base)
	a := ktGenKSK(t, kdb, ktAlgZone, tdns.DnskeyStateActive, dns.ED25519)
	ktGenZSK(t, kdb, ktAlgZone, tdns.DnskeyStateActive, dns.ED25519)
	if _, err := zd.SignZone(context.Background(), kdb, true); err != nil {
		t.Fatalf("SignZone: %v", err)
	}
	return zd, kdb, a
}

// KT-3 proper: change-policy binds, the next tick spawns.
func TestKT3ChangePolicyThenTickSpawns(t *testing.T) {
	zd, kdb, a := ktBoundFixture(t)
	msg, err := tdns.ChangeZonePolicy(context.Background(), zd, kdb, "newalg")
	if err != nil {
		t.Fatalf("change-policy: %v", err)
	}
	if !strings.Contains(msg, "DOUBLE-SIGNATURE") || !strings.Contains(msg, "does NOT perform the roll") {
		t.Fatalf("bind message does not describe the KSK roll: %q", msg)
	}
	if zd.DnssecPolicy.KSKAlgorithm != dns.RSASHA256 {
		t.Fatalf("bound policy KSK algorithm = %s", dns.AlgorithmToString[zd.DnssecPolicy.KSKAlgorithm])
	}
	// The bind's re-sign did not retire A (D-5: the tick spawns, not the bind).
	if st := ktKeyState(t, kdb, ktAlgZone, a); st != tdns.DnskeyStateActive {
		t.Fatalf("after bind: A is %s", st)
	}
	if st, _ := LoadKskAlgRollState(kdb, ktAlgZone); st != nil {
		t.Fatalf("change-policy must not spawn itself: %+v", st)
	}

	ktTick(t, zd, kdb, time.Now())
	st, _ := LoadKskAlgRollState(kdb, ktAlgZone)
	if st == nil || st.OldHeadKeyID != a || st.FromAlg != dns.ED25519 || st.ToAlg != dns.RSASHA256 {
		t.Fatalf("tick after bind did not spawn: %+v", st)
	}
	if seps := ktActiveSEPs(t, kdb, ktAlgZone); len(seps) != 2 {
		t.Fatalf("active SEP keys = %d, want 2", len(seps))
	}
}

// KT-2d: re-entrancy, four sub-cases, all refused, none writing an override.
func TestKT2dChangePolicyReentrancy(t *testing.T) {
	refused := func(t *testing.T, zd *tdns.ZoneData, kdb *tdns.KeyDB, pol, want string) {
		t.Helper()
		_, err := tdns.ChangeZonePolicy(context.Background(), zd, kdb, pol)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("change-policy %q: err=%v, want refusal containing %q", pol, err, want)
		}
	}

	t.Run("i-mid-DS-dance", func(t *testing.T) {
		zd, kdb, _ := ktBoundFixture(t)
		if _, err := tdns.ChangeZonePolicy(context.Background(), zd, kdb, "newalg"); err != nil {
			t.Fatalf("first change-policy: %v", err)
		}
		ktTick(t, zd, kdb, time.Now()) // spawn: rollover_in_progress, pending-child-publish
		// A second change-policy (back to base) while the DS dance runs.
		refused(t, zd, kdb, "base", "already in progress")
	})

	t.Run("ii-mid-drain", func(t *testing.T) {
		zd, kdb, a := ktBoundFixture(t)
		if _, err := tdns.ChangeZonePolicy(context.Background(), zd, kdb, "newalg"); err != nil {
			t.Fatalf("first change-policy: %v", err)
		}
		ktTick(t, zd, kdb, time.Now())
		// Fake the confirm: clock stamped, phase withdraw; A still active.
		tx, err := kdb.Begin("test")
		if err != nil {
			t.Fatalf("begin: %v", err)
		}
		if err := setKskAlgRollOldHeadRetireAtTx(tx, ktAlgZone, time.Now()); err != nil {
			tx.Rollback()
			t.Fatalf("stamp retire_at: %v", err)
		}
		if err := setRolloverPhaseTx(tx, ktAlgZone, rolloverPhasePendingChildWithdraw); err != nil {
			tx.Rollback()
			t.Fatalf("set phase: %v", err)
		}
		if err := tx.Commit(); err != nil {
			t.Fatalf("commit: %v", err)
		}
		if st := ktKeyState(t, kdb, ktAlgZone, a); st != tdns.DnskeyStateActive {
			t.Fatalf("A is %s", st)
		}
		refused(t, zd, kdb, "base", "already in progress")
	})

	t.Run("iii-ksk-change-while-zsk-drains", func(t *testing.T) {
		zd, kdb, _ := ktBoundFixture(t)
		// A draining old-algorithm ZSK relative to the bound ZSK algorithm.
		ktGenZSK(t, kdb, ktAlgZone, tdns.DnskeyStateRetired, dns.RSASHA256)
		refused(t, zd, kdb, "newalg", "ZSK algorithm rollover is already in progress")
		if _, ok, _ := tdns.GetZonePolicyOverride(kdb, ktAlgZone); ok {
			t.Fatal("refusal must not write an override")
		}
	})

	t.Run("iv-zsk-change-while-ksk-drains", func(t *testing.T) {
		zd, kdb, _ := ktBoundFixture(t)
		if _, err := tdns.ChangeZonePolicy(context.Background(), zd, kdb, "newalg"); err != nil {
			t.Fatalf("first change-policy: %v", err)
		}
		ktTick(t, zd, kdb, time.Now())
		zskTarget := *zd.DnssecPolicy
		zskTarget.Name = "zskroll"
		zskTarget.ZSKAlgorithm = dns.RSASHA256
		ktWithLivePolicies(t, map[string]tdns.DnssecPolicy{"zskroll": zskTarget})
		refused(t, zd, kdb, "zskroll", "roll one role at a time")
	})

	t.Run("no-engine", func(t *testing.T) {
		zd, kdb, _ := ktBoundFixture(t)
		noEngine := *zd.DnssecPolicy
		noEngine.Name = "noengine"
		noEngine.KSKAlgorithm = dns.RSASHA256
		noEngine.Rollover.Method = tdns.RolloverMethodNone
		ktWithLivePolicies(t, map[string]tdns.DnssecPolicy{"noengine": noEngine})
		refused(t, zd, kdb, "noengine", "no auto-rollover engine")
	})
}

// KT-9: a zone reload (re-parse + re-sign) mid-roll neither retires the
// old-algorithm active KSK nor clears the roll state.
func TestKT9ReloadMidRollKeepsOldHead(t *testing.T) {
	zd, kdb, a := ktBoundFixture(t)
	if _, err := tdns.ChangeZonePolicy(context.Background(), zd, kdb, "newalg"); err != nil {
		t.Fatalf("change-policy: %v", err)
	}
	ktTick(t, zd, kdb, time.Now())
	before, _ := LoadKskAlgRollState(kdb, ktAlgZone)
	for i := 0; i < 3; i++ {
		if _, err := zd.SignZone(context.Background(), kdb, true); err != nil {
			t.Fatalf("re-sign %d mid-roll: %v", i, err)
		}
		dak, _ := kdb.GetDnssecKeys(ktAlgZone, tdns.DnskeyStateActive)
		if changed, err := zd.ReconcileActiveKeyAlgorithms(kdb, dak); err != nil || changed {
			t.Fatalf("reconcile %d mid-roll: changed=%v err=%v", i, changed, err)
		}
	}
	if st := ktKeyState(t, kdb, ktAlgZone, a); st != tdns.DnskeyStateActive {
		t.Fatalf("A is %s after reloads, want active", st)
	}
	after, _ := LoadKskAlgRollState(kdb, ktAlgZone)
	if after == nil || *before != *after {
		t.Fatalf("roll state changed across reloads: %+v → %+v", before, after)
	}
}

// KT-16: after the spawn's re-sign, the apex DNSKEY RRset carries exactly
// two RRSIGs, one per algorithm, and no other RRset gained a second.
func TestKT16SignerDoubleSignsDNSKEYOnly(t *testing.T) {
	zd, kdb, a := ktBoundFixture(t)
	if _, err := tdns.ChangeZonePolicy(context.Background(), zd, kdb, "newalg"); err != nil {
		t.Fatalf("change-policy: %v", err)
	}
	ktTick(t, zd, kdb, time.Now())
	st, _ := LoadKskAlgRollState(kdb, ktAlgZone)
	if st == nil {
		t.Fatal("no roll")
	}
	// The spawn's triggerResign is a no-op here (no resigner); do its job.
	if _, err := zd.SignZone(context.Background(), kdb, true); err != nil {
		t.Fatalf("SignZone after spawn: %v", err)
	}
	tags := mustRRSIGKeytags(zd, t, ktAlgZone, dns.TypeDNSKEY)
	if len(tags) != 2 || !ktHasKeytag(tags, a) || !ktHasKeytag(tags, st.NewHeadKeyID) {
		t.Fatalf("apex DNSKEY RRSIG keytags = %v, want exactly {%d, %d}", tags, a, st.NewHeadKeyID)
	}
	for _, name := range []string{ktAlgZone, "www." + ktAlgZone} {
		for _, rrt := range []uint16{dns.TypeSOA, dns.TypeNS, dns.TypeA} {
			owner, _ := zd.GetOwner(name)
			if owner == nil {
				continue
			}
			rrset, ok := owner.RRtypes.Get(rrt)
			if !ok || len(rrset.RRs) == 0 {
				continue
			}
			if n := len(rrset.RRSIGs); n != 1 {
				t.Fatalf("%s %s has %d RRSIGs, want 1 (only the DNSKEY RRset double-signs)", name, dns.TypeToString[rrt], n)
			}
		}
	}
}
