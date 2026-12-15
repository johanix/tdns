package tdns

import (
	"testing"

	"github.com/miekg/dns"
)

// Step 0 (ZSK rollover robustness parity) tests: manual asap/cancel request,
// roll-due manual override, active_at self-heal, and the active_seq counter.
// Driven against a real KeyDB, in memory, via newTestKeyDB
// (sign_reconcile_test.go).

const zskTestZone = "zsk-step0.example."

// seedActiveZSK generates one active + (optionally) one standby ZSK so the
// roll path has something to work with. Returns the active keyid.
func seedActiveZSK(t *testing.T, kdb *KeyDB, withStandby bool) uint16 {
	t.Helper()
	pkc, _, err := kdb.GenerateKeypair(zskTestZone, "test", DnskeyStateActive, dns.TypeDNSKEY, dns.ED25519, "ZSK", nil)
	if err != nil {
		t.Fatalf("generate active ZSK: %v", err)
	}
	if withStandby {
		if _, _, err := kdb.GenerateKeypair(zskTestZone, "test", DnskeyStateStandby, dns.TypeDNSKEY, dns.ED25519, "ZSK", nil); err != nil {
			t.Fatalf("generate standby ZSK: %v", err)
		}
	}
	return pkc.KeyId
}

// T0.3 — a manual ZSK roll (RolloverKey) with a standby present swaps
// standby→active / active→retired. With no standby it errors (no key loss).
func TestZskRolloverKeySwapAndNoStandby(t *testing.T) {
	kdb := newTestKeyDB(t)
	oldActive := seedActiveZSK(t, kdb, true)

	old, neu, err := kdb.RolloverKey(zskTestZone, "ZSK", nil)
	if err != nil {
		t.Fatalf("RolloverKey: %v", err)
	}
	if old != oldActive {
		t.Fatalf("old active = %d, want %d", old, oldActive)
	}
	// old key now retired, new key active.
	retired, _ := GetDnssecKeysByState(kdb, zskTestZone, DnskeyStateRetired)
	if len(retired) != 1 || retired[0].KeyTag != old {
		t.Fatalf("expected retired key %d, got %+v", old, retired)
	}
	active, _ := GetDnssecKeysByState(kdb, zskTestZone, DnskeyStateActive)
	if len(active) != 1 || active[0].KeyTag != neu {
		t.Fatalf("expected active key %d, got %+v", neu, active)
	}

	// No standby remains → a second roll must error (and not lose the active).
	if _, _, err := kdb.RolloverKey(zskTestZone, "ZSK", nil); err == nil {
		t.Fatalf("expected error rolling with no standby")
	}
	active, _ = GetDnssecKeysByState(kdb, zskTestZone, DnskeyStateActive)
	if len(active) != 1 {
		t.Fatalf("active key lost after failed roll: %+v", active)
	}
}
