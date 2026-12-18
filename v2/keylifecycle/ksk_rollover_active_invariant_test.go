package keylifecycle

import (
	"strings"
	"testing"

	tdns "github.com/johanix/tdns/v2"
	"github.com/miekg/dns"
)

// KT-10 (D-9) and P1-1 / R2: "at most one active key per (role, algorithm)".

func ktPickActive(t *testing.T, kdb *tdns.KeyDB) (uint16, error) {
	t.Helper()
	tx, err := kdb.Begin("test")
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	defer tx.Rollback()
	return pickActiveSEPTx(tx, ktInvZone)
}

func ktPickActiveByAlg(t *testing.T, kdb *tdns.KeyDB, alg uint8) (uint16, error) {
	t.Helper()
	tx, err := kdb.Begin("test")
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	defer tx.Rollback()
	return pickActiveSEPByAlgTx(tx, ktInvZone, alg)
}

func TestKT10PickActiveSEP(t *testing.T) {
	t.Run("none", func(t *testing.T) {
		kdb := newTestKeyDB(t)
		kid, err := ktPickActive(t, kdb)
		if err != nil || kid != 0 {
			t.Fatalf("no active SEP: got kid=%d err=%v, want 0/nil", kid, err)
		}
	})

	t.Run("single", func(t *testing.T) {
		kdb := newTestKeyDB(t)
		a := ktGenKSK(t, kdb, ktInvZone, tdns.DnskeyStateActive, dns.ED25519)
		kid, err := ktPickActive(t, kdb)
		if err != nil || kid != a {
			t.Fatalf("single active SEP: got kid=%d err=%v, want %d/nil", kid, err, a)
		}
	})

	t.Run("two-same-algorithm", func(t *testing.T) {
		kdb := newTestKeyDB(t)
		ktGenKSK(t, kdb, ktInvZone, tdns.DnskeyStateActive, dns.ED25519)
		ktGenKSK(t, kdb, ktInvZone, tdns.DnskeyStateActive, dns.ED25519)
		_, err := ktPickActive(t, kdb)
		if err == nil || !strings.Contains(err.Error(), "invariant violated") {
			t.Fatalf("two active SEPs of one algorithm must be an invariant error, got %v", err)
		}
	})

	t.Run("two-algorithms", func(t *testing.T) {
		kdb := newTestKeyDB(t)
		a := ktGenKSK(t, kdb, ktInvZone, tdns.DnskeyStateActive, dns.ED25519)
		b := ktGenKSK(t, kdb, ktInvZone, tdns.DnskeyStateActive, dns.RSASHA256)
		_, err := ktPickActive(t, kdb)
		if err == nil || !strings.Contains(err.Error(), "algorithm rollover") {
			t.Fatalf("two active SEPs of different algorithms must name the in-flight algorithm rollover, got %v", err)
		}
		// The per-algorithm pick still resolves each head.
		if kid, err := ktPickActiveByAlg(t, kdb, dns.ED25519); err != nil || kid != a {
			t.Fatalf("by-alg ED25519: kid=%d err=%v, want %d", kid, err, a)
		}
		if kid, err := ktPickActiveByAlg(t, kdb, dns.RSASHA256); err != nil || kid != b {
			t.Fatalf("by-alg RSASHA256: kid=%d err=%v, want %d", kid, err, b)
		}
		if kid, err := ktPickActiveByAlg(t, kdb, dns.ECDSAP256SHA256); err != nil || kid != 0 {
			t.Fatalf("by-alg absent algorithm: kid=%d err=%v, want 0/nil", kid, err)
		}
	})

	t.Run("by-alg-duplicate", func(t *testing.T) {
		kdb := newTestKeyDB(t)
		ktGenKSK(t, kdb, ktInvZone, tdns.DnskeyStateActive, dns.ED25519)
		ktGenKSK(t, kdb, ktInvZone, tdns.DnskeyStateActive, dns.ED25519)
		if _, err := ktPickActiveByAlg(t, kdb, dns.ED25519); err == nil {
			t.Fatal("two active SEPs of the requested algorithm must error")
		}
	})
}
