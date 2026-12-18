package keylifecycle

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	tdns "github.com/johanix/tdns/v2"
	"github.com/miekg/dns"
)

// T1a.3: fixture keystores, generated once from the code before the key
// columns and committed under testdata/keyfixtures, pass the migration with
// I1-I8 holding and the reference and column sets equal (T1a.2).
//
// The fixtures are the reference. They are regenerated only on purpose:
//
//	TDNS_WRITE_KEY_FIXTURES=1 go test -run TestWriteKeyFixtures .
//
// Each holds one zone, built through the writers of the day it was made, and
// dumped as SQL with the schema of that day, so loading one exercises the
// same path an operator's keystore takes.
var keyFixtures = []struct {
	name   string
	zone   string
	states map[string]int // state -> row count
	build  func(t *testing.T, kdb *tdns.KeyDB, zone string)
}{
	{
		// No automated rollover, with a standby KSK beside the active pair.
		name: "none-standby-ksk", zone: "none.example.",
		states: map[string]int{tdns.DnskeyStateActive: 2, tdns.DnskeyStateStandby: 2},
		build: func(t *testing.T, kdb *tdns.KeyDB, zone string) {
			fixtureActivePair(t, kdb, zone)
			fixtureStaged(t, kdb, zone, "KSK", tdns.DnskeyStateStandby)
			fixtureStaged(t, kdb, zone, "ZSK", tdns.DnskeyStateStandby)
		},
	},
	{
		// Multi-DS mid-pipeline: one KSK at ds-published, one at published.
		name: "multi-ds-pipeline", zone: "multids.example.",
		states: map[string]int{tdns.DnskeyStateActive: 2, tdns.DnskeyStateDsPublished: 1, tdns.DnskeyStatePublished: 1},
		build: func(t *testing.T, kdb *tdns.KeyDB, zone string) {
			ksk, _ := fixtureActivePair(t, kdb, zone)
			if err := RegisterBootstrapActiveKSK(kdb, zone, ksk, tdns.RolloverMethodMultiDS, dns.ED25519); err != nil {
				t.Fatal(err)
			}
			for _, st := range []string{tdns.DnskeyStateDsPublished, tdns.DnskeyStatePublished} {
				keyid, _, err := GenerateKskRolloverCreated(kdb, zone, "fixture", dns.ED25519, tdns.RolloverMethodMultiDS)
				if err != nil {
					t.Fatal(err)
				}
				fixtureTransition(t, kdb, zone, keyid, tdns.DnskeyStateDsPublished)
				if st == tdns.DnskeyStatePublished {
					fixtureTransition(t, kdb, zone, keyid, tdns.DnskeyStatePublished)
				}
			}
		},
	},
	{
		// A KSK algorithm rollover in flight: the old head is still active
		// beside the new one, and the zone row records the roll.
		name: "alg-roll-in-flight", zone: "algroll.example.",
		states: map[string]int{tdns.DnskeyStateActive: 3},
		build: func(t *testing.T, kdb *tdns.KeyDB, zone string) {
			oldHead, _ := fixtureActivePair(t, kdb, zone)
			if err := RegisterBootstrapActiveKSK(kdb, zone, oldHead, tdns.RolloverMethodDoubleSignature, dns.ED25519); err != nil {
				t.Fatal(err)
			}
			if err := EnsureRolloverZoneRow(kdb, zone); err != nil {
				t.Fatal(err)
			}
			tx, err := kdb.Begin("fixture")
			if err != nil {
				t.Fatal(err)
			}
			ri, err := nextRolloverIndexTx(tx, zone)
			if err != nil {
				t.Fatal(err)
			}
			pkc, _, err := kdb.GenerateKeypair(zone, "fixture", tdns.DnskeyStateActive, dns.TypeDNSKEY, dns.ECDSAP256SHA256, "KSK", tx)
			if err != nil {
				t.Fatal(err)
			}
			if err := insertRolloverKeyStateTx(tx, zone, pkc.KeyId, ri, tdns.RolloverMethodDoubleSignature); err != nil {
				t.Fatal(err)
			}
			if err := setRolloverInProgressTx(tx, zone, true); err != nil {
				t.Fatal(err)
			}
			if err := setKskAlgRollTx(tx, zone, KskAlgRollState{
				FromAlg: dns.ED25519, ToAlg: dns.ECDSAP256SHA256, StartedAt: time.Now().UTC(),
				NewHeadKeyID: pkc.KeyId, OldHeadKeyID: oldHead,
			}); err != nil {
				t.Fatal(err)
			}
			if err := tx.Commit(); err != nil {
				t.Fatal(err)
			}
		},
	},
	{
		// A ZSK pipeline with a standby and a retired key.
		name: "zsk-pipeline", zone: "zsk.example.",
		states: map[string]int{tdns.DnskeyStateActive: 2, tdns.DnskeyStateStandby: 1, tdns.DnskeyStateRetired: 1},
		build: func(t *testing.T, kdb *tdns.KeyDB, zone string) {
			fixtureActivePair(t, kdb, zone)
			fixtureStaged(t, kdb, zone, "ZSK", tdns.DnskeyStateStandby)
			if _, _, err := kdb.RolloverKey(zone, "ZSK", nil); err != nil {
				t.Fatal(err)
			}
			fixtureStaged(t, kdb, zone, "ZSK", tdns.DnskeyStateStandby)
		},
	},
	{
		// Multi-provider rows beside the own active pair: an mpdist KSK, a
		// foreign KSK written as tdns-mp writes it, and a ZSK on its way out.
		name: "multi-provider", zone: "mp.example.",
		states: map[string]int{tdns.DnskeyStateActive: 2, ownerStateMpdist: 1, ownerStateForeign: 1, ownerStateMpremove: 1},
		build: func(t *testing.T, kdb *tdns.KeyDB, zone string) {
			fixtureActivePair(t, kdb, zone)
			if _, _, err := kdb.GenerateKeypair(zone, "fixture", ownerStateMpdist, dns.TypeDNSKEY, dns.ED25519, "KSK", nil); err != nil {
				t.Fatal(err)
			}
			foreign := testDNSKEY(zone, "KSK", newTestRand(42))
			if _, err := kdb.DB.Exec(`INSERT OR IGNORE INTO DnssecKeyStore (zonename, state, keyid, flags, algorithm, creator, privatekey, keyrr) VALUES (?, ?, ?, ?, ?, 'foreign', '', ?)`,
				zone, ownerStateForeign, foreign.KeyTag(), foreign.Flags, dns.AlgorithmToString[foreign.Algorithm], foreign.String()); err != nil {
				t.Fatal(err)
			}
			fixtureStaged(t, kdb, zone, "ZSK", ownerStateMpremove)
		},
	},
	{
		// A removed key.
		name: "removed-key", zone: "removed.example.",
		states: map[string]int{tdns.DnskeyStateActive: 2, tdns.DnskeyStateRemoved: 1},
		build: func(t *testing.T, kdb *tdns.KeyDB, zone string) {
			fixtureActivePair(t, kdb, zone)
			fixtureStaged(t, kdb, zone, "ZSK", tdns.DnskeyStateStandby, tdns.DnskeyStateRemoved)
		},
	},
}

// TestWriteKeyFixtures regenerates the fixtures. Skipped unless asked for.
func TestWriteKeyFixtures(t *testing.T) {
	if os.Getenv("TDNS_WRITE_KEY_FIXTURES") == "" {
		t.Skip("set TDNS_WRITE_KEY_FIXTURES=1 to regenerate the fixtures")
	}
	for _, fx := range keyFixtures {
		f := filepath.Join(t.TempDir(), fx.name+".db")
		if err := os.WriteFile(f, nil, 0664); err != nil {
			t.Fatal(err)
		}
		kdb, err := tdns.NewKeyDB(f, false, nil)
		if err != nil {
			t.Fatal(err)
		}
		fx.build(t, kdb, fx.zone)
		dump := dumpKeyFixture(t, kdb)
		kdb.Close()
		if fixtureHasKeyColumns(dump) {
			t.Fatalf("%s: the dump carries the pub/sign/ds columns, so it would not exercise the migration; generate the fixtures from the code before the columns (the tests-first commit of S1a)", fx.name)
		}
		if err := os.WriteFile(keyFixturePath(fx.name), []byte(dump), 0644); err != nil {
			t.Fatal(err)
		}
		t.Logf("wrote %s", keyFixturePath(fx.name))
	}
}

func TestKeyFixturesMigrateWithTheInvariantsHolding(t *testing.T) {
	for _, fx := range keyFixtures {
		t.Run(fx.name, func(t *testing.T) {
			kdb := loadKeyFixture(t, fx.name)
			if got := fixtureStates(t, kdb, fx.zone); statesString(got) != statesString(fx.states) {
				t.Fatalf("rows: %s, want %s (was the fixture regenerated?)", statesString(got), statesString(fx.states))
			}
			if vs := tdns.CheckKeyRowInvariants(kdb, fx.zone); len(vs) != 0 {
				t.Errorf("after the migration: %s", violationList(vs))
			}
		})
	}
}
