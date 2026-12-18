package tdns

import (
	"strings"
	"testing"

	"github.com/miekg/dns"
)

// KT-10 (D-9) and P1-1 / R2: "at most one active key per (role, algorithm)".

const ktInvZone = "inv.example."

// R2: the manual `keystore rollover` path must not pick between the two
// active KSKs of an algorithm rollover.
func TestKT10ManualKSKRolloverRefusedDuringAlgRoll(t *testing.T) {
	kdb := newTestKeyDB(t)
	a := ktGenKSK(t, kdb, ktInvZone, DnskeyStateActive, dns.ED25519)
	b := ktGenKSK(t, kdb, ktInvZone, DnskeyStateActive, dns.RSASHA256)
	standby := ktGenKSK(t, kdb, ktInvZone, DnskeyStateStandby, dns.RSASHA256)

	_, _, err := kdb.RolloverKey(ktInvZone, "KSK", nil)
	if err == nil || !strings.Contains(err.Error(), "algorithm rollover is in progress") {
		t.Fatalf("manual KSK rollover during an algorithm roll must be refused, got %v", err)
	}
	for _, kid := range []uint16{a, b} {
		if st := ktKeyState(t, kdb, ktInvZone, kid); st != DnskeyStateActive {
			t.Fatalf("refusal must not touch key %d: state=%s", kid, st)
		}
	}
	if st := ktKeyState(t, kdb, ktInvZone, standby); st != DnskeyStateStandby {
		t.Fatalf("refusal must not promote the standby: state=%s", st)
	}
}

// P1-1: RolloverKey errors rather than silently retiring one of two
// same-algorithm actives; the ordinary one-active case still rolls.
func TestKT10ManualRolloverSingleActiveGuard(t *testing.T) {
	t.Run("two-active-ZSKs", func(t *testing.T) {
		kdb := newTestKeyDB(t)
		z1 := ktGenZSK(t, kdb, ktInvZone, DnskeyStateActive, dns.ED25519)
		z2 := ktGenZSK(t, kdb, ktInvZone, DnskeyStateActive, dns.ED25519)
		ktGenZSK(t, kdb, ktInvZone, DnskeyStateStandby, dns.ED25519)
		_, _, err := kdb.RolloverKey(ktInvZone, "ZSK", nil)
		if err == nil || !strings.Contains(err.Error(), "one active key per role and algorithm") {
			t.Fatalf("two active ZSKs must be refused, got %v", err)
		}
		for _, kid := range []uint16{z1, z2} {
			if st := ktKeyState(t, kdb, ktInvZone, kid); st != DnskeyStateActive {
				t.Fatalf("refusal must not retire key %d: state=%s", kid, st)
			}
		}
	})

	t.Run("ordinary-roll", func(t *testing.T) {
		kdb := newTestKeyDB(t)
		z1 := ktGenZSK(t, kdb, ktInvZone, DnskeyStateActive, dns.ED25519)
		z2 := ktGenZSK(t, kdb, ktInvZone, DnskeyStateStandby, dns.ED25519)
		oldKid, newKid, err := kdb.RolloverKey(ktInvZone, "ZSK", nil)
		if err != nil {
			t.Fatalf("ordinary ZSK roll: %v", err)
		}
		if oldKid != z1 || newKid != z2 {
			t.Fatalf("roll picked %d→%d, want %d→%d", oldKid, newKid, z1, z2)
		}
	})
}
