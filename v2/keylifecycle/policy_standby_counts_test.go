package keylifecycle

import (
	"context"
	"fmt"
	"testing"
	"time"

	tdns "github.com/johanix/tdns/v2"
	"github.com/miekg/dns"
)

// S7 (key lifecycle ownership design §6, Q1): the standby counts as fields
// of the zone's DNSSEC policy. A policy may set standby-zsks and
// standby-ksks; unset leaves the global kasp count to apply, so a config
// without them keeps its behaviour.

// standbyZone is a signing zone bound to pol with an active KSK and ZSK and
// nothing in standby, registered so the worker's walk finds it.
func standbyZone(t *testing.T, kdb *tdns.KeyDB, name string, pol *tdns.DnssecPolicy) *tdns.ZoneData {
	t.Helper()
	text := fmt.Sprintf("%s 3600 IN SOA ns.%s hostmaster.%s 1 7200 1800 604800 7200\n%s 3600 IN NS ns.%s\nns.%s 3600 IN A 192.0.2.1\n", name, name, name, name, name, name)
	zd := ktEngineZone(t, kdb, name, text, pol)
	ktGenKSK(t, kdb, name, tdns.DnskeyStateActive, dns.ED25519)
	ktGenZSK(t, kdb, name, tdns.DnskeyStateActive, dns.ED25519)
	return zd
}

// publishedOfRole counts the zone's published keys of a role: what one tick
// of the standby maintenance mints.
func publishedOfRole(t *testing.T, kdb *tdns.KeyDB, zone string, sep bool) int {
	t.Helper()
	keys, err := tdns.GetDnssecKeysByState(kdb, zone, tdns.DnskeyStatePublished)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, k := range keys {
		if (k.Flags&dns.SEP != 0) == sep {
			n++
		}
	}
	return n
}

// The worker's standby maintenance reads the zone's policy first and falls
// back to the global counts: one tick over three zones under the globals
// (1, 0), one zone with no counts of its own, one with more of each role,
// one with none.
func TestStandbyMaintenanceReadsTheZonesPolicy(t *testing.T) {
	kdb := newTestKeyDB(t)
	plain := func(name string) *tdns.DnssecPolicy {
		return &tdns.DnssecPolicy{Name: name, Mode: tdns.DnssecPolicyModeKSKZSK, KSKAlgorithm: dns.ED25519, ZSKAlgorithm: dns.ED25519,
			SigValidity: tdns.PolicySigValidity{Default: 14 * 86400, DNSKEY: 14 * 86400, DS: 14 * 86400}}
	}
	fallback := plain("fallback")
	more := plain("more")
	more.StandbyZSKs, more.StandbyKSKs = intp(2), intp(1)
	none := plain("none")
	none.StandbyZSKs = intp(0)
	standbyZone(t, kdb, "sbfallback.example.", fallback)
	standbyZone(t, kdb, "sbmore.example.", more)
	standbyZone(t, kdb, "sbnone.example.", none)

	maintainStandbyKeys(context.Background(), kdb, time.Minute, 1, 0)

	for _, tc := range []struct {
		zone       string
		zsks, ksks int
	}{
		{"sbfallback.example.", 1, 0},
		{"sbmore.example.", 2, 1},
		{"sbnone.example.", 0, 0},
	} {
		if z, k := publishedOfRole(t, kdb, tc.zone, false), publishedOfRole(t, kdb, tc.zone, true); z != tc.zsks || k != tc.ksks {
			t.Errorf("%s: minted %d ZSKs and %d KSKs, want %d and %d", tc.zone, z, k, tc.zsks, tc.ksks)
		}
	}
}

// A policy that keeps no standby ZSK: the replacement is minted once the
// roll comes within the propagation window (propagation-delay plus the
// served DNSKEY TTL, what published takes to reach standby), not before and
// not at the lifetime, so it is standby when the roll fires; the roll
// promotes it, and the zone keeps none again. A manual request is minted
// at the request, with no lead. Lifetime 1 h, window 5 min + 10 min.
func TestZeroStandbyZsksMintTheReplacementAheadOfTheRoll(t *testing.T) {
	kdb := newTestKeyDB(t)
	conf := noResignQ()
	const propagation = 5 * time.Minute
	pol := &tdns.DnssecPolicy{Name: "nostandby", Mode: tdns.DnssecPolicyModeKSKZSK, KSKAlgorithm: dns.ED25519, ZSKAlgorithm: dns.ED25519,
		SigValidity: tdns.PolicySigValidity{Default: 14 * 86400, DNSKEY: 14 * 86400, DS: 14 * 86400}}
	pol.StandbyZSKs = intp(0)
	pol.ZSK.Lifetime = 3600
	pol.TTLS.DNSKEY = 600
	soon := standbyZone(t, kdb, "sbsoon.example.", pol)
	standbyZone(t, kdb, "sbearly.example.", pol)
	standbyZone(t, kdb, "sbmanual.example.", pol)
	stamp := func(zone, column, state string, flags int, age time.Duration) {
		t.Helper()
		at := time.Now().UTC().Add(-age).Format(time.RFC3339)
		if _, err := kdb.DB.Exec(`UPDATE DnssecKeyStore SET `+column+`=? WHERE zonename=? AND flags=? AND state=?`, at, zone, flags, state); err != nil {
			t.Fatalf("%s: set %s: %v", zone, column, err)
		}
	}
	zsks := func(zone, state string) int {
		t.Helper()
		keys, err := tdns.GetDnssecKeysByState(kdb, zone, state)
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, k := range keys {
			if k.Flags == 256 {
				n++
			}
		}
		return n
	}
	activeZSK := func(zone string) uint16 {
		t.Helper()
		keys, err := tdns.GetDnssecKeysByState(kdb, zone, tdns.DnskeyStateActive)
		if err != nil {
			t.Fatal(err)
		}
		for _, k := range keys {
			if k.Flags == 256 {
				return k.KeyTag
			}
		}
		t.Fatalf("%s: no active ZSK", zone)
		return 0
	}
	// soon's roll is due in 10 min, inside the 15 min window; early's in 20 min, outside it
	stamp("sbsoon.example.", "active_at", tdns.DnskeyStateActive, 256, 50*time.Minute)
	stamp("sbearly.example.", "active_at", tdns.DnskeyStateActive, 256, 40*time.Minute)

	maintainStandbyKeys(context.Background(), kdb, propagation, 1, 0)
	if z := zsks("sbsoon.example.", tdns.DnskeyStatePublished); z != 1 {
		t.Errorf("the zone whose roll is inside the window: minted %d ZSKs, want 1", z)
	}
	for _, zone := range []string{"sbearly.example.", "sbmanual.example."} {
		if z := zsks(zone, tdns.DnskeyStatePublished); z != 0 {
			t.Errorf("%s: minted %d ZSKs, want 0 (no standby kept, no roll in the window)", zone, z)
		}
	}

	// a manual request: minted at the request
	if err := SetZskManualRolloverRequest(kdb, "sbmanual.example.", time.Now(), time.Now()); err != nil {
		t.Fatalf("manual request: %v", err)
	}
	maintainStandbyKeys(context.Background(), kdb, propagation, 1, 0)
	if z := zsks("sbmanual.example.", tdns.DnskeyStatePublished); z != 1 {
		t.Errorf("the manual request: minted %d ZSKs, want 1", z)
	}

	// the window passes: the key is standby before the lifetime ends, and
	// nothing more is minted while the roll waits for it
	stamp("sbsoon.example.", "published_at", tdns.DnskeyStatePublished, 256, propagation+10*time.Minute+time.Second)
	transitionPublishedToStandby(kdb, time.Now(), propagation)
	if s, p := zsks("sbsoon.example.", tdns.DnskeyStateStandby), zsks("sbsoon.example.", tdns.DnskeyStatePublished); s != 1 || p != 0 {
		t.Fatalf("after the window: %d standby and %d published ZSKs, want 1 and 0", s, p)
	}
	maintainStandbyKeys(context.Background(), kdb, propagation, 1, 0)
	if p := zsks("sbsoon.example.", tdns.DnskeyStatePublished); p != 0 {
		t.Errorf("with the replacement standing by: minted %d more, want 0", p)
	}

	// the lifetime ends: the roll promotes the standby, and the zone keeps none again
	old := activeZSK("sbsoon.example.")
	stamp("sbsoon.example.", "active_at", tdns.DnskeyStateActive, 256, 61*time.Minute)
	if err := rolloverZskForZone(context.Background(), conf, kdb, soon, propagation, time.Now()); err != nil {
		t.Fatalf("the roll: %v", err)
	}
	if now := activeZSK("sbsoon.example."); now == old {
		t.Errorf("the roll did not promote the standby: active ZSK still %d", old)
	}
	if s := zsks("sbsoon.example.", tdns.DnskeyStateStandby); s != 0 {
		t.Errorf("after the roll: %d standby ZSKs, want 0", s)
	}
	if zskReplacementDue(kdb, "sbsoon.example.", pol, time.Now(), propagation) {
		t.Error("after the roll the replacement is reported due")
	}
	maintainStandbyKeys(context.Background(), kdb, propagation, 1, 0)
	if p := zsks("sbsoon.example.", tdns.DnskeyStatePublished); p != 0 {
		t.Errorf("after the roll: minted %d ZSKs, want 0", p)
	}
}
