package tdns

import (
	"context"
	"log"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// Step 2 (relaxed-mode ZSK algorithm rollover) test matrix, §8.4:
// T1, T2, T2b, T2c, T2d, T-timing, T3, T3b, T4, T4b, T4c, T5, T6, T7, T8, T9.
// Driven against a real KeyDB, in memory, via newTestKeyDB
// (sign_reconcile_test.go), and the package-global Conf (withCompleteness
// sets the mode per test).

const algZone = "zsk-alg.example."

// algTestZone builds a minimal signing ZoneData with a bound KSK-ZSK policy.
func algTestZone(ksk, zsk uint8) *ZoneData {
	return &ZoneData{
		ZoneName: algZone,
		Options:  map[ZoneOption]bool{OptOnlineSigning: true},
		DnssecPolicy: &DnssecPolicy{
			Mode:         DnssecPolicyModeKSKZSK,
			KSKAlgorithm: ksk,
			ZSKAlgorithm: zsk,
		},
		DnssecPolicyName: "base",
		Logger:           log.New(os.Stderr, "", 0),
	}
}

// stampPublishedAt sets published_at on a standby ZSK so FIFO ordering is
// deterministic (GenerateKeypair directly into standby does not set it).
func stampPublishedAt(t *testing.T, kdb *KeyDB, keyid uint16, at time.Time) {
	t.Helper()
	if _, err := kdb.DB.Exec(`UPDATE DnssecKeyStore SET published_at=? WHERE zonename=? AND keyid=?`,
		at.UTC().Format(time.RFC3339), algZone, int(keyid)); err != nil {
		t.Fatalf("stamp published_at on %d: %v", keyid, err)
	}
}

func genZSK(t *testing.T, kdb *KeyDB, state string, alg uint8) uint16 {
	t.Helper()
	pkc, _, err := kdb.GenerateKeypair(algZone, "test", state, dns.TypeDNSKEY, alg, "ZSK", nil)
	if err != nil {
		t.Fatalf("generate ZSK (%s, %s): %v", state, dns.AlgorithmToString[alg], err)
	}
	return pkc.KeyId
}

// T1 — relaxed-mode reconcile with active ZSK alg ≠ policy alg does NOT retire
// the active ZSK (the §2 unsafe synchronous swap is gated off).
func TestT1RelaxedReconcileDoesNotRetireActiveZSK(t *testing.T) {
	withCompleteness(t, CompletenessRelaxed)
	kdb := newTestKeyDB(t)
	zd := algTestZone(dns.ED25519, dns.RSASHA256) // policy ZSK = RSASHA256

	if _, _, err := kdb.GenerateKeypair(algZone, "test", DnskeyStateActive, dns.TypeDNSKEY, dns.ED25519, "KSK", nil); err != nil {
		t.Fatalf("generate KSK: %v", err)
	}
	// Active ZSK is ED25519 — wrong alg vs policy RSASHA256.
	genZSK(t, kdb, DnskeyStateActive, dns.ED25519)

	dak, err := kdb.GetDnssecKeys(algZone, DnskeyStateActive)
	if err != nil {
		t.Fatalf("GetDnssecKeys: %v", err)
	}
	changed, err := zd.ReconcileActiveKeyAlgorithms(kdb, dak)
	if err != nil {
		t.Fatalf("relaxed reconcile must not error: %v", err)
	}
	if changed {
		t.Fatal("relaxed reconcile must not retire the wrong-alg active ZSK")
	}
	// The old-alg ZSK is still active.
	active, _ := GetDnssecKeysByState(kdb, algZone, DnskeyStateActive)
	found := false
	for _, k := range active {
		if k.Flags == 256 && k.Algorithm == dns.ED25519 {
			found = true
		}
	}
	if !found {
		t.Fatal("old-alg active ZSK should remain active (carried by the FIFO roll)")
	}
}

// T9 — reload mid-roll: the relaxed reconcile is invoked again (as a zone reload
// re-sign would) while the active ZSK is still old-alg; the T1 invariant holds
// (no retire) across the repeated call.
func TestT9RelaxedReconcileIdempotentMidRoll(t *testing.T) {
	withCompleteness(t, CompletenessRelaxed)
	kdb := newTestKeyDB(t)
	zd := algTestZone(dns.ED25519, dns.RSASHA256)
	if _, _, err := kdb.GenerateKeypair(algZone, "test", DnskeyStateActive, dns.TypeDNSKEY, dns.ED25519, "KSK", nil); err != nil {
		t.Fatalf("generate KSK: %v", err)
	}
	genZSK(t, kdb, DnskeyStateActive, dns.ED25519)

	for i := 0; i < 3; i++ {
		dak, _ := kdb.GetDnssecKeys(algZone, DnskeyStateActive)
		if changed, err := zd.ReconcileActiveKeyAlgorithms(kdb, dak); err != nil || changed {
			t.Fatalf("reload %d: changed=%v err=%v (want no-op)", i, changed, err)
		}
	}
	active, _ := GetDnssecKeysByState(kdb, algZone, DnskeyStateActive)
	realZSKs := 0
	for _, k := range active {
		if k.Flags == 256 {
			realZSKs++
		}
	}
	if realZSKs != 1 {
		t.Fatalf("active ZSK count after 3 reloads = %d, want 1 (never retired)", realZSKs)
	}
}

// T4b — no out-of-order promotion: an OLDER old-alg standby and a YOUNGER new-alg
// standby both present; a roll promotes the OLD-alg one (FIFO oldest-first).
func TestT4bNoOutOfOrderPromotion(t *testing.T) {
	kdb := newTestKeyDB(t)
	if _, _, err := kdb.GenerateKeypair(algZone, "test", DnskeyStateActive, dns.TypeDNSKEY, dns.ED25519, "ZSK", nil); err != nil {
		t.Fatalf("generate active ZSK: %v", err)
	}
	oldAlg := genZSK(t, kdb, DnskeyStateStandby, dns.ED25519)
	newAlg := genZSK(t, kdb, DnskeyStateStandby, dns.RSASHA256)
	stampPublishedAt(t, kdb, oldAlg, time.Now().Add(-2*time.Hour)) // older
	stampPublishedAt(t, kdb, newAlg, time.Now().Add(-1*time.Hour)) // younger

	_, promoted, err := kdb.RolloverKey(algZone, "ZSK", nil)
	if err != nil {
		t.Fatalf("RolloverKey: %v", err)
	}
	if promoted != oldAlg {
		t.Fatalf("promoted %d, want the OLDER old-alg standby %d (FIFO)", promoted, oldAlg)
	}
}

// T4c — FIFO ordering fix: with multiple same-role standbys created in a known
// order, RolloverKey promotes the OLDEST published_at deterministically,
// independent of insertion order. Asserts the ORDER BY published_at fix.
func TestT4cFifoOrderingByPublishedAt(t *testing.T) {
	kdb := newTestKeyDB(t)
	if _, _, err := kdb.GenerateKeypair(algZone, "test", DnskeyStateActive, dns.TypeDNSKEY, dns.ED25519, "ZSK", nil); err != nil {
		t.Fatalf("generate active ZSK: %v", err)
	}
	// Insert in NON-chronological order: a (newest), b (oldest), c (middle).
	a := genZSK(t, kdb, DnskeyStateStandby, dns.ED25519)
	b := genZSK(t, kdb, DnskeyStateStandby, dns.ED25519)
	c := genZSK(t, kdb, DnskeyStateStandby, dns.ED25519)
	stampPublishedAt(t, kdb, a, time.Now().Add(-1*time.Hour))
	stampPublishedAt(t, kdb, b, time.Now().Add(-3*time.Hour)) // oldest
	stampPublishedAt(t, kdb, c, time.Now().Add(-2*time.Hour))

	_, promoted, err := kdb.RolloverKey(algZone, "ZSK", nil)
	if err != nil {
		t.Fatalf("RolloverKey: %v", err)
	}
	if promoted != b {
		t.Fatalf("promoted %d, want the oldest-published standby %d", promoted, b)
	}
}

// ---- change-policy entry-guard tests (T2, T2b, T2c, T2d) ----
// These exercise the refusal guards, which return BEFORE SignZone, so they need
// only a bound current policy + a target in Conf.Internal.DnssecPolicies.

func withPolicies(t *testing.T, policies map[string]DnssecPolicy) {
	t.Helper()
	prev := Conf.Internal.DnssecPolicies
	Conf.Internal.DnssecPolicies = policies
	t.Cleanup(func() { Conf.Internal.DnssecPolicies = prev })
}

// T2 — STRICT mode ZSK alg change is refused at the entry, no key change.
func TestT2StrictModeZskAlgChangeRefused(t *testing.T) {
	withCompleteness(t, CompletenessStrict)
	kdb := newTestKeyDB(t)
	zd := algTestZone(dns.ED25519, dns.ED25519) // current ZSK ED25519
	withPolicies(t, map[string]DnssecPolicy{
		"target": {Mode: DnssecPolicyModeKSKZSK, KSKAlgorithm: dns.ED25519, ZSKAlgorithm: dns.RSASHA256},
	})
	_, err := ChangeZonePolicy(context.Background(), zd, kdb, "target")
	if err == nil {
		t.Fatal("strict-mode ZSK alg change must be refused")
	}
	// No override written.
	if _, ok, _ := GetZonePolicyOverride(kdb, algZone); ok {
		t.Fatal("strict refusal must not write an override")
	}
}

// T2b — KSK-only and CSK alg changes under RELAXED are refused; no key churn.
func TestT2bKskAndCskAlgChangeRefused(t *testing.T) {
	withCompleteness(t, CompletenessRelaxed)
	kdb := newTestKeyDB(t)

	// KSK-only change (ZSK same).
	zd := algTestZone(dns.ED25519, dns.RSASHA256)
	withPolicies(t, map[string]DnssecPolicy{
		"kskroll": {Mode: DnssecPolicyModeKSKZSK, KSKAlgorithm: dns.RSASHA256, ZSKAlgorithm: dns.RSASHA256},
	})
	if _, err := ChangeZonePolicy(context.Background(), zd, kdb, "kskroll"); err == nil {
		t.Fatal("KSK-only alg change must be refused")
	}
	if _, ok, _ := GetZonePolicyOverride(kdb, algZone); ok {
		t.Fatal("KSK refusal must not write an override")
	}

	// CSK target.
	zdCsk := algTestZone(dns.ED25519, dns.RSASHA256)
	withPolicies(t, map[string]DnssecPolicy{
		"csk": {Mode: DnssecPolicyModeCSK, Algorithm: dns.RSASHA256, KSKAlgorithm: dns.RSASHA256, ZSKAlgorithm: dns.RSASHA256},
	})
	if _, err := ChangeZonePolicy(context.Background(), zdCsk, kdb, "csk"); err == nil {
		t.Fatal("CSK alg change must be refused")
	}
}

// T2c — both-role target is rejected at entry before any override write.
func TestT2cBothRoleChangeRejected(t *testing.T) {
	withCompleteness(t, CompletenessRelaxed)
	kdb := newTestKeyDB(t)
	zd := algTestZone(dns.ED25519, dns.ED25519)
	withPolicies(t, map[string]DnssecPolicy{
		"both": {Mode: DnssecPolicyModeKSKZSK, KSKAlgorithm: dns.RSASHA256, ZSKAlgorithm: dns.RSASHA256},
	})
	_, err := ChangeZonePolicy(context.Background(), zd, kdb, "both")
	if err == nil {
		t.Fatal("both-role alg change must be rejected")
	}
	if _, ok, _ := GetZonePolicyOverride(kdb, algZone); ok {
		t.Fatal("both-role rejection must not write an override")
	}
}

// T2d — re-entrancy: a second change-policy while a ZSK alg roll is in flight is
// refused, covering both the pre-promotion phase and the drain window (D4's
// blind spot, where the new-alg key is active and an old-alg ZSK is still
// retired). Asserts the fuller predicate.
func TestT2dReentrancyRefused(t *testing.T) {
	withCompleteness(t, CompletenessRelaxed)

	t.Run("pre-promotion", func(t *testing.T) {
		kdb := newTestKeyDB(t)
		zd := algTestZone(dns.ED25519, dns.RSASHA256) // bound policy already RSASHA256
		// Active ZSK is still old-alg (ED25519) → roll in flight pre-promotion.
		if _, _, err := kdb.GenerateKeypair(algZone, "test", DnskeyStateActive, dns.TypeDNSKEY, dns.ED25519, "KSK", nil); err != nil {
			t.Fatalf("KSK: %v", err)
		}
		genZSK(t, kdb, DnskeyStateActive, dns.ED25519)
		withPolicies(t, map[string]DnssecPolicy{
			"target": {Mode: DnssecPolicyModeKSKZSK, KSKAlgorithm: dns.ED25519, ZSKAlgorithm: dns.RSASHA256},
		})
		if _, err := ChangeZonePolicy(context.Background(), zd, kdb, "target"); err == nil {
			t.Fatal("re-entrant change-policy (pre-promotion) must be refused")
		}
	})

	t.Run("drain-window", func(t *testing.T) {
		kdb := newTestKeyDB(t)
		zd := algTestZone(dns.ED25519, dns.RSASHA256)
		if _, _, err := kdb.GenerateKeypair(algZone, "test", DnskeyStateActive, dns.TypeDNSKEY, dns.ED25519, "KSK", nil); err != nil {
			t.Fatalf("KSK: %v", err)
		}
		// New-alg ZSK already promoted to active; old-alg ZSK still retired
		// (draining). active alg == policy alg (D4 reads false), but the fuller
		// predicate sees the retired old-alg key → still in flight.
		genZSK(t, kdb, DnskeyStateActive, dns.RSASHA256)
		genZSK(t, kdb, DnskeyStateRetired, dns.ED25519)
		withPolicies(t, map[string]DnssecPolicy{
			"target": {Mode: DnssecPolicyModeKSKZSK, KSKAlgorithm: dns.ED25519, ZSKAlgorithm: dns.RSASHA256},
		})
		if _, err := ChangeZonePolicy(context.Background(), zd, kdb, "target"); err == nil {
			t.Fatal("re-entrant change-policy (drain window) must be refused")
		}
	})
}

// Regression (end-to-end): ChangeZonePolicy on a fresh same-alg zone must get
// PAST the re-entrancy guard (it may fail later in SignZone for lack of real
// zone data, but it must NOT be refused as "already in progress").
func TestChangePolicyFreshZonePassesReentrancyGuard(t *testing.T) {
	withCompleteness(t, CompletenessRelaxed)
	kdb := newTestKeyDB(t)
	zd := algTestZone(dns.ED25519, dns.ED25519) // bound fastroll-like: ZSK ED25519
	if _, _, err := kdb.GenerateKeypair(algZone, "test", DnskeyStateActive, dns.TypeDNSKEY, dns.ED25519, "ZSK", nil); err != nil {
		t.Fatalf("active ZSK: %v", err)
	}
	genZSK(t, kdb, DnskeyStateStandby, dns.ED25519)
	withPolicies(t, map[string]DnssecPolicy{
		"mayoish": {Mode: DnssecPolicyModeKSKZSK, KSKAlgorithm: dns.ED25519, ZSKAlgorithm: dns.RSASHA256},
	})
	_, err := ChangeZonePolicy(context.Background(), zd, kdb, "mayoish")
	// It will likely error in SignZone (no real zone data), but NOT with the
	// re-entrancy refusal.
	if err != nil && strings.Contains(err.Error(), "already in progress") {
		t.Fatalf("fresh zone wrongly refused as already-in-progress: %v", err)
	}
}

// T6 — change-policy writes the override to the TARGET; a simulated restart
// (re-resolve via EffectiveDnssecPolicyName, given the YAML config base) rebinds
// to the target, not the old policy. This is the persistence half of
// change-policy (the override write) verified independently of the heavy
// SignZone path the success branch also runs.
func TestT6OverrideResumesToTargetOnRestart(t *testing.T) {
	kdb := newTestKeyDB(t)
	const configBase = "old-policy"
	const target = "new-policy"

	// Before any change-policy: effective == config base.
	eff, overridden, err := EffectiveDnssecPolicyName(kdb, algZone, configBase)
	if err != nil {
		t.Fatalf("EffectiveDnssecPolicyName (pre): %v", err)
	}
	if overridden || eff != configBase {
		t.Fatalf("pre-override: eff=%q overridden=%v, want %q/false", eff, overridden, configBase)
	}

	// change-policy's durable effect: write the override to the target.
	if err := SetZonePolicyOverride(kdb, algZone, target); err != nil {
		t.Fatalf("SetZonePolicyOverride: %v", err)
	}

	// Simulated restart: re-resolve from the YAML config base. The override wins.
	eff, overridden, err = EffectiveDnssecPolicyName(kdb, algZone, configBase)
	if err != nil {
		t.Fatalf("EffectiveDnssecPolicyName (post): %v", err)
	}
	if !overridden || eff != target {
		t.Fatalf("post-override: eff=%q overridden=%v, want %q/true (resume toward target)", eff, overridden, target)
	}
}

// T8 — relaxed roll does not maintain a whole-zone double-signature: the
// reconcile never re-activates or refreshes the old-alg ZSK once it has been
// retired; only the new-alg active key signs. We assert at the key-state level
// that a retired old-alg ZSK is not promoted back to active by the reconcile.
func TestT8NoMaintainedDoubleSignature(t *testing.T) {
	withCompleteness(t, CompletenessRelaxed)
	kdb := newTestKeyDB(t)
	zd := algTestZone(dns.ED25519, dns.RSASHA256)
	if _, _, err := kdb.GenerateKeypair(algZone, "test", DnskeyStateActive, dns.TypeDNSKEY, dns.ED25519, "KSK", nil); err != nil {
		t.Fatalf("KSK: %v", err)
	}
	genZSK(t, kdb, DnskeyStateActive, dns.RSASHA256) // new-alg active
	oldRetired := genZSK(t, kdb, DnskeyStateRetired, dns.ED25519)

	dak, _ := kdb.GetDnssecKeys(algZone, DnskeyStateActive)
	if changed, err := zd.ReconcileActiveKeyAlgorithms(kdb, dak); err != nil || changed {
		t.Fatalf("reconcile changed=%v err=%v (want no-op; new-alg active matches policy)", changed, err)
	}
	// The old-alg key is still retired (not promoted back to active).
	retired, _ := GetDnssecKeysByState(kdb, algZone, DnskeyStateRetired)
	stillRetired := false
	for _, k := range retired {
		if k.KeyTag == oldRetired {
			stillRetired = true
		}
	}
	if !stillRetired {
		t.Fatal("retired old-alg ZSK must stay retired (no maintained double-signature)")
	}
}
