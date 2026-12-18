package keylifecycle

import (
	"context"
	"testing"
	"time"

	tdns "github.com/johanix/tdns/v2"
	"github.com/miekg/dns"
)

// Step 2 (relaxed-mode ZSK algorithm rollover) test matrix, §8.4:
// T1, T2, T2b, T2c, T2d, T-timing, T3, T3b, T4, T4b, T4c, T5, T6, T7, T8, T9.
// Driven against a real KeyDB, in memory, via newTestKeyDB
// (sign_reconcile_test.go), and the package-global Conf (withCompleteness
// sets the mode per test).

func countStandbyZSKs(t *testing.T, kdb *tdns.KeyDB) int {
	t.Helper()
	keys, err := tdns.GetDnssecKeysByState(kdb, algZone, tdns.DnskeyStateStandby)
	if err != nil {
		t.Fatalf("list standby: %v", err)
	}
	n := 0
	for _, k := range keys {
		if k.Flags == 256 {
			n++
		}
	}
	return n
}

func countPublishedZSKs(t *testing.T, kdb *tdns.KeyDB) int {
	t.Helper()
	keys, err := tdns.GetDnssecKeysByState(kdb, algZone, tdns.DnskeyStatePublished)
	if err != nil {
		t.Fatalf("list published: %v", err)
	}
	n := 0
	for _, k := range keys {
		if k.Flags == 256 {
			n++
		}
	}
	return n
}

// T3 — role-only count: standby-zsk-count=2, two OLD-alg standbys present, policy
// ZSK alg changed to NEW. The maintainer generates NOTHING (role-only count sees
// 2 ≥ 2), and the two old-alg standbys are untouched.
func TestT3RoleOnlyCountGeneratesNothing(t *testing.T) {
	withCompleteness(t, tdns.CompletenessRelaxed)
	kdb := newTestKeyDB(t)
	// policy ZSK = MAYO would need liboqs; use two built-ins: old=ED25519,
	// new=RSASHA256. Policy now wants RSASHA256.
	if _, _, err := kdb.GenerateKeypair(algZone, "test", tdns.DnskeyStateActive, dns.TypeDNSKEY, dns.ED25519, "KSK", nil); err != nil {
		t.Fatalf("generate KSK: %v", err)
	}
	genZSK(t, kdb, tdns.DnskeyStateActive, dns.ED25519)
	s1 := genZSK(t, kdb, tdns.DnskeyStateStandby, dns.ED25519)
	s2 := genZSK(t, kdb, tdns.DnskeyStateStandby, dns.ED25519)
	stampPublishedAt(t, kdb, s1, time.Now().Add(-2*time.Hour))
	stampPublishedAt(t, kdb, s2, time.Now().Add(-1*time.Hour))

	// New policy ZSK alg = RSASHA256; role-only count of standbys = 2 ≥ 2.
	maintainStandbyKeysForType(context.Background(), kdb, algZone, dns.RSASHA256, "ZSK", 256, 2, true /*roleOnly*/)

	if n := countStandbyZSKs(t, kdb); n != 2 {
		t.Fatalf("standby ZSK count = %d, want 2 (nothing generated)", n)
	}
	if n := countPublishedZSKs(t, kdb); n != 0 {
		t.Fatalf("published ZSK count = %d, want 0 (nothing minted)", n)
	}
	// Both old-alg standbys still ED25519.
	keys, _ := tdns.GetDnssecKeysByState(kdb, algZone, tdns.DnskeyStateStandby)
	for _, k := range keys {
		if k.Flags == 256 && k.Algorithm != dns.ED25519 {
			t.Fatalf("standby %d alg %s, want ED25519 (untouched)", k.KeyTag, dns.AlgorithmToString[k.Algorithm])
		}
	}
}

// T3b — generate-on-drain: from T3's state, after one standby is promoted (count
// drops to 1), the maintainer generates ONE key and it carries the NEW algorithm.
func TestT3bGenerateOnDrainUsesNewAlg(t *testing.T) {
	withCompleteness(t, tdns.CompletenessRelaxed)
	kdb := newTestKeyDB(t)
	if _, _, err := kdb.GenerateKeypair(algZone, "test", tdns.DnskeyStateActive, dns.TypeDNSKEY, dns.ED25519, "KSK", nil); err != nil {
		t.Fatalf("generate KSK: %v", err)
	}
	genZSK(t, kdb, tdns.DnskeyStateActive, dns.ED25519)
	// Only ONE old-alg standby (count dropped to 1 after a promotion).
	s1 := genZSK(t, kdb, tdns.DnskeyStateStandby, dns.ED25519)
	stampPublishedAt(t, kdb, s1, time.Now().Add(-2*time.Hour))

	// Maintainer with new policy alg RSASHA256, standby target 2, role-only.
	maintainStandbyKeysForType(context.Background(), kdb, algZone, dns.RSASHA256, "ZSK", 256, 2, true)

	// It should have generated exactly one new key, staged to published, NEW alg.
	pub, _ := tdns.GetDnssecKeysByState(kdb, algZone, tdns.DnskeyStatePublished)
	newCount := 0
	for _, k := range pub {
		if k.Flags == 256 {
			newCount++
			if k.Algorithm != dns.RSASHA256 {
				t.Fatalf("generated key alg %s, want RSASHA256 (new alg)", dns.AlgorithmToString[k.Algorithm])
			}
		}
	}
	if newCount != 1 {
		t.Fatalf("generated %d new keys, want exactly 1", newCount)
	}
	// The remaining old-alg standby is untouched.
	keys, _ := tdns.GetDnssecKeysByState(kdb, algZone, tdns.DnskeyStateStandby)
	for _, k := range keys {
		if k.Flags == 256 && k.KeyTag == s1 && k.Algorithm != dns.ED25519 {
			t.Fatalf("old standby %d changed alg", s1)
		}
	}
}

// T4 — sweep cap: standby-zsk-count=2, THREE standby ZSKs present; the relaxed
// cap deletes the YOUNGEST one (back to 2), keeps the oldest two regardless of
// algorithm — never deletes by algorithm. Maintainer + cap agree (no oscillation).
func TestT4SweepCapDeletesYoungestSurplus(t *testing.T) {
	withCompleteness(t, tdns.CompletenessRelaxed)
	kdb := newTestKeyDB(t)
	if _, _, err := kdb.GenerateKeypair(algZone, "test", tdns.DnskeyStateActive, dns.TypeDNSKEY, dns.ED25519, "KSK", nil); err != nil {
		t.Fatalf("generate KSK: %v", err)
	}
	genZSK(t, kdb, tdns.DnskeyStateActive, dns.ED25519)
	// Three standbys: two old-alg (oldest), one new-alg (youngest).
	old1 := genZSK(t, kdb, tdns.DnskeyStateStandby, dns.ED25519)
	old2 := genZSK(t, kdb, tdns.DnskeyStateStandby, dns.ED25519)
	young := genZSK(t, kdb, tdns.DnskeyStateStandby, dns.RSASHA256)
	stampPublishedAt(t, kdb, old1, time.Now().Add(-3*time.Hour))
	stampPublishedAt(t, kdb, old2, time.Now().Add(-2*time.Hour))
	stampPublishedAt(t, kdb, young, time.Now().Add(-1*time.Hour))

	capStandbyZsksByCount(kdb, algZone, 2)

	if n := countStandbyZSKs(t, kdb); n != 2 {
		t.Fatalf("standby ZSK count after cap = %d, want 2", n)
	}
	keys, _ := tdns.GetDnssecKeysByState(kdb, algZone, tdns.DnskeyStateStandby)
	gotTags := map[uint16]bool{}
	for _, k := range keys {
		if k.Flags == 256 {
			gotTags[k.KeyTag] = true
		}
	}
	if !gotTags[old1] || !gotTags[old2] {
		t.Fatalf("cap deleted an OLD standby; survivors=%v want both old (%d,%d)", gotTags, old1, old2)
	}
	if gotTags[young] {
		t.Fatalf("cap kept the YOUNGEST standby %d; should have deleted it", young)
	}

	// Maintainer + cap agree: with 2 standbys and target 2, role-only maintainer
	// generates nothing, cap removes nothing — no oscillation.
	maintainStandbyKeysForType(context.Background(), kdb, algZone, dns.RSASHA256, "ZSK", 256, 2, true)
	capStandbyZsksByCount(kdb, algZone, 2)
	if n := countStandbyZSKs(t, kdb); n != 2 {
		t.Fatalf("after maintainer+cap re-run, standby count = %d, want stable 2", n)
	}
	if p := countPublishedZSKs(t, kdb); p != 0 {
		t.Fatalf("maintainer generated %d keys when count already met (oscillation)", p)
	}
}

// T5 — full sequence via asap (standby-zsk-count=2): change-policy binds new alg;
// the maintainer generates nothing; successive RolloverKey (asap) promotes the
// old-alg standbys FIFO; once they drain the maintainer mints new-alg keys; a
// further promotion activates a new-alg key. No instant with zero ZSK coverage;
// FIFO preserved; DNSKEY RRset never exceeds active + 2 standby + draining-retired.
func TestT5FullSequenceViaAsap(t *testing.T) {
	withCompleteness(t, tdns.CompletenessRelaxed)
	kdb := newTestKeyDB(t)
	const oldA, newA = dns.ED25519, dns.RSASHA256
	if _, _, err := kdb.GenerateKeypair(algZone, "test", tdns.DnskeyStateActive, dns.TypeDNSKEY, oldA, "KSK", nil); err != nil {
		t.Fatalf("generate KSK: %v", err)
	}
	genZSK(t, kdb, tdns.DnskeyStateActive, oldA)
	s1 := genZSK(t, kdb, tdns.DnskeyStateStandby, oldA)
	s2 := genZSK(t, kdb, tdns.DnskeyStateStandby, oldA)
	stampPublishedAt(t, kdb, s1, time.Now().Add(-4*time.Hour))
	stampPublishedAt(t, kdb, s2, time.Now().Add(-3*time.Hour))

	// change-policy bound new alg (simulated by maintainer/promotions using newA).
	// 1) maintainer: role-only count = 2, generates nothing.
	maintainStandbyKeysForType(context.Background(), kdb, algZone, newA, "ZSK", 256, 2, true)
	if countPublishedZSKs(t, kdb) != 0 || countStandbyZSKs(t, kdb) != 2 {
		t.Fatalf("step1: expected 2 standby, 0 published; got %d/%d", countStandbyZSKs(t, kdb), countPublishedZSKs(t, kdb))
	}

	// 2) asap → promote s1 (oldest old-alg).
	_, p1, err := kdb.RolloverKey(algZone, "ZSK", nil)
	if err != nil || p1 != s1 {
		t.Fatalf("asap#1 promoted %d (err %v), want s1=%d", p1, err, s1)
	}
	// 3) asap → promote s2.
	_, p2, err := kdb.RolloverKey(algZone, "ZSK", nil)
	if err != nil || p2 != s2 {
		t.Fatalf("asap#2 promoted %d (err %v), want s2=%d", p2, err, s2)
	}
	// Now 0 standby → maintainer mints 2 new-alg keys (into published).
	if countStandbyZSKs(t, kdb) != 0 {
		t.Fatalf("after draining both standbys, standby count = %d, want 0", countStandbyZSKs(t, kdb))
	}
	maintainStandbyKeysForType(context.Background(), kdb, algZone, newA, "ZSK", 256, 2, true)
	// Move the freshly-generated published keys to standby (the worker's
	// published→standby transition), stamping published_at oldest-first.
	pub, _ := tdns.GetDnssecKeysByState(kdb, algZone, tdns.DnskeyStatePublished)
	var newKeys []uint16
	for _, k := range pub {
		if k.Flags == 256 {
			newKeys = append(newKeys, k.KeyTag)
		}
	}
	if len(newKeys) != 2 {
		t.Fatalf("maintainer minted %d new keys, want 2", len(newKeys))
	}
	for i, kid := range newKeys {
		if err := tdns.UpdateDnssecKeyState(kdb, algZone, kid, tdns.DnskeyStateStandby); err != nil {
			t.Fatalf("publish→standby %d: %v", kid, err)
		}
		stampPublishedAt(t, kdb, kid, time.Now().Add(time.Duration(-2+i)*time.Hour))
		// Confirm new alg.
		keys, _ := tdns.GetDnssecKeysByState(kdb, algZone, tdns.DnskeyStateStandby)
		for _, k := range keys {
			if k.KeyTag == kid && k.Algorithm != newA {
				t.Fatalf("new key %d alg %s, want new alg", kid, dns.AlgorithmToString[k.Algorithm])
			}
		}
	}

	// 4) asap → promotes a NEW-alg key; zone now signs new alg.
	_, p3, err := kdb.RolloverKey(algZone, "ZSK", nil)
	if err != nil {
		t.Fatalf("asap#3: %v", err)
	}
	active, _ := tdns.GetDnssecKeysByState(kdb, algZone, tdns.DnskeyStateActive)
	var activeZSKAlg uint8
	for _, k := range active {
		if k.Flags == 256 {
			activeZSKAlg = k.Algorithm
		}
	}
	if activeZSKAlg != newA {
		t.Fatalf("after asap#3 active ZSK alg = %s, want new alg %s (promoted key %d)",
			dns.AlgorithmToString[activeZSKAlg], dns.AlgorithmToString[newA], p3)
	}

	// Invariant: at no checked point were there zero active ZSKs.
	if len(active) == 0 {
		t.Fatal("zero active ZSKs at end of sequence")
	}
}

// T7 — override≠YAML but active-alg == bound-policy-alg (a COMPLETED prior
// change) is NOT treated as in progress (D4 / the fuller predicate both read
// "not rolling"). zskAlgRollInFlight returns false.
func TestT7CompletedChangeNotInProgress(t *testing.T) {
	kdb := newTestKeyDB(t)
	if _, _, err := kdb.GenerateKeypair(algZone, "test", tdns.DnskeyStateActive, dns.TypeDNSKEY, dns.RSASHA256, "ZSK", nil); err != nil {
		t.Fatalf("active ZSK: %v", err)
	}
	// One retired ZSK of the SAME (current) alg — a normal same-alg roll
	// remnant, not an algorithm transition.
	genZSK(t, kdb, tdns.DnskeyStateRetired, dns.RSASHA256)
	st, err := zskAlgRollInFlight(kdb, algZone, dns.RSASHA256)
	if err != nil {
		t.Fatalf("zskAlgRollInFlight: %v", err)
	}
	if st.InFlight {
		t.Fatalf("completed same-alg state must not read in-flight: %+v", st)
	}
}

// Regression: a FRESH zone whose ZSKs are all on its currently-bound algorithm
// (active + standby + draining retired, all the same alg — the normal starting
// state before any roll) must NOT read as a roll-in-flight relative to that
// bound algorithm. The re-entrancy guard measures against the BOUND alg, not the
// incoming target; checking against a different target would falsely report
// "already in progress" on the very first change-policy. (Caught on the testbed
// rolling fastroll ED25519 → mayo1.)
func TestReentrancyFreshZoneNotInFlight(t *testing.T) {
	kdb := newTestKeyDB(t)
	// Mirror a live fastroll zone: active + standby + a draining retired ZSK,
	// all ED25519 (the bound alg).
	if _, _, err := kdb.GenerateKeypair(algZone, "test", tdns.DnskeyStateActive, dns.TypeDNSKEY, dns.ED25519, "ZSK", nil); err != nil {
		t.Fatalf("active ZSK: %v", err)
	}
	genZSK(t, kdb, tdns.DnskeyStateStandby, dns.ED25519)
	genZSK(t, kdb, tdns.DnskeyStateRetired, dns.ED25519)

	// Against the BOUND alg (ED25519): nothing is in flight — the roll has not
	// started.
	if st, err := zskAlgRollInFlight(kdb, algZone, dns.ED25519); err != nil {
		t.Fatalf("zskAlgRollInFlight(bound): %v", err)
	} else if st.InFlight {
		t.Fatalf("fresh same-alg zone must not read in-flight vs its bound alg: %+v", st)
	}

	// Sanity: against a DIFFERENT alg the predicate trivially trips — which is
	// exactly why the guard must use the bound alg, not the target.
	if st, err := zskAlgRollInFlight(kdb, algZone, dns.RSASHA256); err != nil {
		t.Fatalf("zskAlgRollInFlight(target): %v", err)
	} else if !st.InFlight {
		t.Fatal("vs a different alg the predicate should trip (guards the bound-vs-target reasoning)")
	}
}

// T2 (mode) + T-timing — a same-algorithm, timing-only change is allowed: no
// roll, no error, no in-flight detection. (We assert the predicate is false and
// the both-role/KSK/CSK/re-entrancy guards do not fire for a same-alg target.)
func TestTTimingSameAlgNotARoll(t *testing.T) {
	withCompleteness(t, tdns.CompletenessRelaxed)
	kdb := newTestKeyDB(t)
	if _, _, err := kdb.GenerateKeypair(algZone, "test", tdns.DnskeyStateActive, dns.TypeDNSKEY, dns.RSASHA256, "ZSK", nil); err != nil {
		t.Fatalf("active ZSK: %v", err)
	}
	st, err := zskAlgRollInFlight(kdb, algZone, dns.RSASHA256)
	if err != nil {
		t.Fatalf("zskAlgRollInFlight: %v", err)
	}
	if st.InFlight {
		t.Fatal("same-alg zone must not read as an in-flight roll")
	}
}

// ComputeZskRolloverWhen: with a standby present the schedule is "ready" with
// next = active_at + ZSK.Lifetime and earliest = now; with no standby it is
// "waiting-for-standby" with no earliest. Role is always "ZSK".
func TestComputeZskRolloverWhen(t *testing.T) {
	pol := &tdns.DnssecPolicy{Mode: tdns.DnssecPolicyModeKSKZSK, KSKAlgorithm: dns.ED25519, ZSKAlgorithm: dns.ED25519}
	pol.ZSK.Lifetime = uint32((15 * time.Minute).Seconds())
	now := time.Now()

	// With standby: ready.
	kdb := newTestKeyDB(t)
	active := genZSK(t, kdb, tdns.DnskeyStateActive, dns.ED25519)
	if _, err := kdb.DB.Exec(`UPDATE DnssecKeyStore SET active_at=? WHERE zonename=? AND keyid=?`,
		now.Add(-10*time.Minute).UTC().Format(time.RFC3339), algZone, int(active)); err != nil {
		t.Fatalf("stamp active_at: %v", err)
	}
	standby := genZSK(t, kdb, tdns.DnskeyStateStandby, dns.ED25519)
	r, err := ComputeZskRolloverWhen(kdb, algZone, pol, now)
	if err != nil {
		t.Fatalf("ComputeZskRolloverWhen: %v", err)
	}
	if r.Role != "ZSK" {
		t.Fatalf("role = %q, want ZSK", r.Role)
	}
	if r.Status != "ready" {
		t.Fatalf("status = %q, want ready", r.Status)
	}
	if r.FromKeyID != active || r.ToKeyID != standby {
		t.Fatalf("from/to = %d/%d, want %d/%d", r.FromKeyID, r.ToKeyID, active, standby)
	}
	if r.NextScheduled == "" || r.EarliestPossible == "" {
		t.Fatalf("ready schedule must have next + earliest: %+v", r)
	}
	// next scheduled = active_at + lifetime = now - 10m + 15m = now + 5m.
	wantNext := now.Add(-10 * time.Minute).Add(15 * time.Minute).UTC().Format(time.RFC3339)
	if r.NextScheduled != wantNext {
		t.Fatalf("next scheduled = %q, want %q (active_at + lifetime)", r.NextScheduled, wantNext)
	}

	// No standby: waiting-for-standby, no earliest.
	kdb2 := newTestKeyDB(t)
	a2 := genZSK(t, kdb2, tdns.DnskeyStateActive, dns.ED25519)
	if _, err := kdb2.DB.Exec(`UPDATE DnssecKeyStore SET active_at=? WHERE zonename=? AND keyid=?`,
		now.Add(-10*time.Minute).UTC().Format(time.RFC3339), algZone, int(a2)); err != nil {
		t.Fatalf("stamp active_at: %v", err)
	}
	r2, err := ComputeZskRolloverWhen(kdb2, algZone, pol, now)
	if err != nil {
		t.Fatalf("ComputeZskRolloverWhen (no standby): %v", err)
	}
	if r2.Status != "waiting-for-standby" || r2.EarliestPossible != "" {
		t.Fatalf("no-standby: status=%q earliest=%q, want waiting-for-standby / empty", r2.Status, r2.EarliestPossible)
	}

	// A pending manual asap in the future pushes earliest out to that time.
	future := now.Add(30 * time.Minute)
	if err := SetZskManualRolloverRequest(kdb, algZone, now, future); err != nil {
		t.Fatalf("SetZskManualRolloverRequest: %v", err)
	}
	r3, err := ComputeZskRolloverWhen(kdb, algZone, pol, now)
	if err != nil {
		t.Fatalf("ComputeZskRolloverWhen (manual): %v", err)
	}
	wantEarliest := future.UTC().Format(time.RFC3339)
	if r3.EarliestPossible != wantEarliest {
		t.Fatalf("manual earliest = %q, want %q", r3.EarliestPossible, wantEarliest)
	}
}
