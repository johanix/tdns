package keylifecycle

import (
	"context"
	"testing"
	"time"

	tdns "github.com/johanix/tdns/v2"
	"github.com/miekg/dns"
)

// KT-11 (F2): the pending-child-withdraw phase strips a retired KSK's RRSIGs
// from the served zone before marking it removed, and a strip failure leaves
// the key retired for retry. Drives RolloverAutomatedTick against a real
// KeyDB (newTestKeyDB, in memory) and a real signed zone.

const ktWithdrawZone = "withdraw.example."

const ktWithdrawZoneText = `withdraw.example.	3600	IN	SOA	ns.withdraw.example. hostmaster.withdraw.example. 1 7200 1800 604800 7200
withdraw.example.	3600	IN	NS	ns.withdraw.example.
ns.withdraw.example.	3600	IN	A	192.0.2.1
www.withdraw.example.	3600	IN	A	192.0.2.2
`

// ktEngineZone builds a signable, registered zone bound to pol with a
// real KeyDB attached.
func ktEngineZone(t *testing.T, kdb *tdns.KeyDB, name, text string, pol *tdns.DnssecPolicy) *tdns.ZoneData {
	t.Helper()
	zd := testZone(t, name, text)
	registerZones(t, zd)
	zd.KeyDB = kdb
	zd.Options = map[tdns.ZoneOption]bool{tdns.OptInlineSigning: true}
	zd.DnssecPolicy = pol
	zd.DnssecPolicyName = pol.Name
	zd.InstallInitialSnapshot()
	return zd
}

func ktHasKeytag(tags []uint16, want uint16) bool {
	for _, k := range tags {
		if k == want {
			return true
		}
	}
	return false
}

func ktSetInProgress(t *testing.T, kdb *tdns.KeyDB, zone string, v bool) {
	t.Helper()
	if err := EnsureRolloverZoneRow(kdb, zone); err != nil {
		t.Fatalf("EnsureRolloverZoneRow: %v", err)
	}
	tx, err := kdb.Begin("test")
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	if err := setRolloverInProgressTx(tx, zone, v); err != nil {
		tx.Rollback()
		t.Fatalf("setRolloverInProgressTx: %v", err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("commit: %v", err)
	}
}

func ktBackdateRetiredAt(t *testing.T, kdb *tdns.KeyDB, zone string, keyid uint16, at time.Time) {
	t.Helper()
	if _, err := kdb.DB.Exec(`UPDATE DnssecKeyStore SET retired_at=? WHERE zonename=? AND keyid=?`,
		at.UTC().Format(time.RFC3339), zone, int(keyid)); err != nil {
		t.Fatalf("backdate retired_at on %d: %v", keyid, err)
	}
}

// ktWithdrawFixture: two KSKs (A retired with a long-elapsed retired_at, B
// active), both having signed the apex DNSKEY RRset, zone parked in
// pending-child-withdraw with rollover_in_progress set.
func ktWithdrawFixture(t *testing.T) (*tdns.ZoneData, *tdns.KeyDB, uint16, uint16) {
	t.Helper()
	kdb := newTestKeyDB(t)
	pol := ktMultiDSPolicy(dns.ED25519, dns.ED25519)
	zd := ktEngineZone(t, kdb, ktWithdrawZone, ktWithdrawZoneText, pol)

	a := ktGenKSK(t, kdb, ktWithdrawZone, tdns.DnskeyStateActive, dns.ED25519)
	ktGenZSK(t, kdb, ktWithdrawZone, tdns.DnskeyStateActive, dns.ED25519)
	if _, err := zd.SignZone(context.Background(), kdb, true); err != nil {
		t.Fatalf("SignZone (A): %v", err)
	}
	b := ktGenKSK(t, kdb, ktWithdrawZone, tdns.DnskeyStateActive, dns.ED25519)
	if _, err := zd.SignZone(context.Background(), kdb, true); err != nil {
		t.Fatalf("SignZone (A+B): %v", err)
	}
	tags := mustRRSIGKeytags(zd, t, ktWithdrawZone, dns.TypeDNSKEY)
	if !ktHasKeytag(tags, a) || !ktHasKeytag(tags, b) {
		t.Fatalf("fixture: apex DNSKEY RRSIG keytags = %v, want both %d and %d", tags, a, b)
	}

	if err := tdns.UpdateDnssecKeyState(kdb, ktWithdrawZone, a, tdns.DnskeyStateRetired); err != nil {
		t.Fatalf("retire A: %v", err)
	}
	ktBackdateRetiredAt(t, kdb, ktWithdrawZone, a, time.Now().Add(-2*time.Hour))
	ktSetInProgress(t, kdb, ktWithdrawZone, true)
	if err := SetRolloverPhase(kdb, ktWithdrawZone, rolloverPhasePendingChildWithdraw); err != nil {
		t.Fatalf("SetRolloverPhase: %v", err)
	}
	return zd, kdb, a, b
}

func ktDeps(zd *tdns.ZoneData, kdb *tdns.KeyDB, now time.Time) RolloverEngineDeps {
	return RolloverEngineDeps{
		Conf:             &tdns.Conf,
		KDB:              kdb,
		Zone:             zd,
		Policy:           zd.DnssecPolicy,
		Logger:           lgSigner,
		PropagationDelay: time.Minute,
		Now:              func() time.Time { return now },
	}
}

func TestKT11WithdrawStripsRemovedKeyRRSIGs(t *testing.T) {
	zd, kdb, a, b := ktWithdrawFixture(t)

	if err := RolloverAutomatedTick(context.Background(), ktDeps(zd, kdb, time.Now())); err != nil {
		t.Fatalf("tick: %v", err)
	}

	if st := ktKeyState(t, kdb, ktWithdrawZone, a); st != tdns.DnskeyStateRemoved {
		t.Fatalf("A state = %s, want removed", st)
	}
	tags := mustRRSIGKeytags(zd, t, ktWithdrawZone, dns.TypeDNSKEY)
	if ktHasKeytag(tags, a) {
		t.Fatalf("RRSIG by removed KSK %d still on the apex DNSKEY RRset: %v", a, tags)
	}
	if !ktHasKeytag(tags, b) {
		t.Fatalf("RRSIG by the active KSK %d missing after withdraw: %v", b, tags)
	}
	row, err := LoadRolloverZoneRow(kdb, ktWithdrawZone)
	if err != nil || row == nil {
		t.Fatalf("LoadRolloverZoneRow: row=%v err=%v", row, err)
	}
	if row.RolloverInProgress || row.RolloverPhase != rolloverPhaseIdle {
		t.Fatalf("after withdraw: in_progress=%v phase=%q, want false/idle", row.RolloverInProgress, row.RolloverPhase)
	}
}

func TestKT11WithdrawStripFailureLeavesKeyRetired(t *testing.T) {
	zd, kdb, a, _ := ktWithdrawFixture(t)

	// A cancelled context makes StripZoneRRSIGs fail before it touches
	// anything; the state write must not happen.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := RolloverAutomatedTick(ctx, ktDeps(zd, kdb, time.Now())); err != nil {
		t.Fatalf("tick: %v", err)
	}

	if st := ktKeyState(t, kdb, ktWithdrawZone, a); st != tdns.DnskeyStateRetired {
		t.Fatalf("A state = %s after a failed strip, want retired (retry next tick)", st)
	}
	if tags := mustRRSIGKeytags(zd, t, ktWithdrawZone, dns.TypeDNSKEY); !ktHasKeytag(tags, a) {
		t.Fatalf("RRSIG by %d was removed although the key is still retired: %v", a, tags)
	}
	row, _ := LoadRolloverZoneRow(kdb, ktWithdrawZone)
	if row == nil || !row.RolloverInProgress || row.RolloverPhase != rolloverPhasePendingChildWithdraw {
		t.Fatalf("a failed strip must leave the zone in pending-child-withdraw: %+v", row)
	}
}
