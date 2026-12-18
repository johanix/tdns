package tdns

import (
	"context"
	"database/sql"
	"fmt"
	"testing"

	"github.com/miekg/dns"
)

// S1b: the ds column. The expectations follow design §3.4 as amended on
// 2026-09-14: per-model, retired as each model treats it today, and a
// created KSK under multi-DS carries its DS intent from creation.

// wantDs is the table for a KSK: model -> state -> ds.
var wantDs = map[DSModel]map[string]bool{
	DSModelMultiDS: {
		DnskeyStateCreated: true, DnskeyStateDsPublished: true, DnskeyStatePublished: true,
		DnskeyStateStandby: true, DnskeyStateActive: true, DnskeyStateRetired: true, DnskeyStateRemoved: false,
	},
	DSModelNone: {
		DnskeyStateCreated: false, DnskeyStateDsPublished: true, DnskeyStatePublished: false,
		DnskeyStateStandby: true, DnskeyStateActive: true, DnskeyStateRetired: false, DnskeyStateRemoved: false,
	},
	DSModelDoubleSignature: {
		DnskeyStateCreated: false, DnskeyStateDsPublished: true, DnskeyStatePublished: false,
		DnskeyStateStandby: true, DnskeyStateActive: true, DnskeyStateRetired: false, DnskeyStateRemoved: false,
	},
}

var tdnsKeyStates = []string{DnskeyStateCreated, DnskeyStateDsPublished, DnskeyStatePublished, DnskeyStateStandby, DnskeyStateActive, DnskeyStateRetired, DnskeyStateRemoved}

// T1b.1: every state x model gives the design's ds; a ZSK never has one; the
// owner's states get no answer from tdns.
func TestDsTableFollowsTheDesign(t *testing.T) {
	for model, states := range wantDs {
		for state, want := range states {
			got := DSFlagFor(model, state, true)
			if !got.Valid || got.Bool != want {
				t.Errorf("%s KSK %s: ds=%v (valid=%v), want %v", model, state, got.Bool, got.Valid, want)
			}
			if z := DSFlagFor(model, state, false); !z.Valid || z.Bool {
				t.Errorf("%s ZSK %s: ds=%v (valid=%v), want 0", model, state, z.Bool, z.Valid)
			}
		}
		for _, mp := range []string{ownerStateMpdist, ownerStateForeign, ownerStateMpremove} {
			if v := DSFlagFor(model, mp, true); v.Valid {
				t.Errorf("%s %s: tdns wrote ds=%v; the owner's states must stay unknown", model, mp, v.Bool)
			}
		}
	}
}

// dsTestZone registers a signing zone with a policy of the given rollover
// method, so the writers can look up its DS model.
func dsTestZone(t *testing.T, kdb *KeyDB, name string, method RolloverMethod) *ZoneData {
	t.Helper()
	pol := ktMultiDSPolicy(dns.ED25519, dns.ED25519)
	pol.Rollover.Method = method
	pol.Rollover.ParentAgent = "127.0.0.1:1"
	zd := testZone(t, name, fmt.Sprintf("%s 3600 IN SOA ns.%s hostmaster.%s 1 7200 1800 604800 7200\n%s 3600 IN NS ns.%s\nns.%s 3600 IN A 192.0.2.1\n", name, name, name, name, name, name))
	registerZones(t, zd)
	zd.KeyDB = kdb
	zd.Options = map[ZoneOption]bool{OptInlineSigning: true}
	zd.DnssecPolicy = pol
	zd.DnssecPolicyName = pol.Name
	zd.InstallInitialSnapshot()
	return zd
}

func dsOf(t *testing.T, kdb *KeyDB, zone string, keyid uint16) string {
	t.Helper()
	_, _, ds := readKeyRowFlags(t, kdb, zone, keyid)
	return flagString(ds)
}

// The same table through the writers: a state write on a loaded zone sets ds
// by the zone's model, including retired as the model treats it.
func TestStateWritesSetDsByTheZonesModel(t *testing.T) {
	kdb := newTestKeyDB(t)
	for model, method := range map[DSModel]RolloverMethod{DSModelNone: RolloverMethodNone, DSModelMultiDS: RolloverMethodMultiDS} {
		zone := fmt.Sprintf("%s.ds.example.", model)
		dsTestZone(t, kdb, zone, method)
		// Real keys: a transition on a loaded zone republishes its signing set.
		ksk := ktGenKSK(t, kdb, zone, DnskeyStateCreated, dns.ED25519)
		zsk := ktGenZSK(t, kdb, zone, DnskeyStateCreated, dns.ED25519)
		if got, want := dsOf(t, kdb, zone, ksk), boolFlag(wantDs[model][DnskeyStateCreated]); got != want {
			t.Errorf("%s: created KSK ds=%s, want %s", model, got, want)
		}
		for _, state := range []string{DnskeyStatePublished, DnskeyStateStandby, DnskeyStateActive, DnskeyStateRetired, DnskeyStateRemoved} {
			if err := UpdateDnssecKeyState(kdb, zone, ksk, state); err != nil {
				t.Fatalf("%s: KSK to %s: %v", model, state, err)
			}
			if got, want := dsOf(t, kdb, zone, ksk), boolFlag(wantDs[model][state]); got != want {
				t.Errorf("%s: KSK %s: ds=%s, want %s", model, state, got, want)
			}
			if err := UpdateDnssecKeyState(kdb, zone, zsk, state); err != nil {
				t.Fatalf("%s: ZSK to %s: %v", model, state, err)
			}
			if got := dsOf(t, kdb, zone, zsk); got != "0" {
				t.Errorf("%s: ZSK %s: ds=%s, want 0", model, state, got)
			}
		}
	}
	// A zone that is not loaded: the writer cannot know the model, ds stays unknown.
	rng := newTestRand(45)
	k := insertTestKeyRow(t, kdb, "unloaded.ds.example.", DnskeyStateActive, "KSK", rng)
	if got := dsOf(t, kdb, "unloaded.ds.example.", k); got != "NULL" {
		t.Errorf("unloaded zone: ds=%s, want NULL", got)
	}
}

// T1b.4: with any SEP row's ds unset, the DS intent is unknown, the DS engine
// leaves the served CDS as it is, and nothing is sent to the parent.
func TestUnsetDsMeansUnknown(t *testing.T) {
	r := buildDSEngineRig(t, 0, false)
	zd, kdb := r.zd, r.kdb
	zd.Options[OptInlineSigning] = true
	zd.DnssecPolicy = ktMultiDSPolicy(dns.ED25519, dns.ED25519)
	zd.DnssecPolicy.Rollover.Method = RolloverMethodNone
	rng := newTestRand(60)
	ksk := insertTestKeyRow(t, kdb, zd.ZoneName, DnskeyStateActive, "KSK", rng)
	standby := insertTestKeyRow(t, kdb, zd.ZoneName, DnskeyStateStandby, "KSK", rng)
	insertTestKeyRow(t, kdb, zd.ZoneName, DnskeyStateActive, "ZSK", rng)
	intent, err := DSIntentForZone(kdb, zd.ZoneName, dns.SHA256)
	if err != nil || !intent.Known || len(intent.Set) != 2 {
		t.Fatalf("with ds set on both KSKs: known=%v set=%d err=%v, want known with 2", intent.Known, len(intent.Set), err)
	}
	// One SEP row loses its ds: the answer is unknown, whatever the other says.
	if _, err := kdb.DB.Exec(`UPDATE DnssecKeyStore SET ds=NULL WHERE zonename=? AND keyid=?`, zd.ZoneName, standby); err != nil {
		t.Fatal(err)
	}
	intent, err = DSIntentForZone(kdb, zd.ZoneName, dns.SHA256)
	if err != nil || intent.Known {
		t.Errorf("with one ds unset: known=%v err=%v, want unknown", intent.Known, err)
	}
	// The DS engine leaves a served CDS alone.
	cds := cdsFor(zd.ZoneName, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
	stageCDS(t, zd, cds)
	before := servedCDS(t, zd)
	kdb.followKeysWithCDS(context.Background(), zd)
	if after := servedCDS(t, zd); !CdsTupleSetsEqual(before, after) {
		t.Errorf("the DS engine changed a CDS while a ds was unset: %v -> %v", TupleKeyids(before), TupleKeyids(after))
	}
	// And a ds of 0 on every SEP row is a known, empty answer: withdraw.
	if _, err := kdb.DB.Exec(`UPDATE DnssecKeyStore SET ds=0 WHERE zonename=? AND keyid IN (?, ?)`, zd.ZoneName, ksk, standby); err != nil {
		t.Fatal(err)
	}
	intent, err = DSIntentForZone(kdb, zd.ZoneName, dns.SHA256)
	if err != nil || !intent.Known || len(intent.Set) != 0 {
		t.Errorf("with every ds 0: known=%v set=%d err=%v, want known and empty", intent.Known, len(intent.Set), err)
	}
}

var _ = sql.NullBool{}

// T1b.3 per model and state: rows an older binary wrote (state only, no
// columns) get pub and sign from the backfill and ds from the one-time pass,
// per the table.
func TestOneTimePassOnPreColumnRows(t *testing.T) {
	kdb := newTestKeyDB(t)
	rng := newTestRand(70)
	for model, method := range map[DSModel]RolloverMethod{DSModelNone: RolloverMethodNone, DSModelMultiDS: RolloverMethodMultiDS, DSModelDoubleSignature: RolloverMethodDoubleSignature} {
		zone := fmt.Sprintf("precolumn-%s.ds.example.", model)
		zd := dsTestZone(t, kdb, zone, method)
		ksks := map[string]uint16{}
		for _, state := range tdnsKeyStates {
			ksks[state] = insertRawTestKeyRow(t, kdb, zone, state, "KSK", rng)
			insertRawTestKeyRow(t, kdb, zone, state, "ZSK", rng)
		}
		if _, err := kdb.BackfillKeyRowFlags(); err != nil {
			t.Fatalf("%s: backfill: %v", model, err)
		}
		rep, err := kdb.FillDsForZone(zd)
		if err != nil {
			t.Fatalf("%s: FillDsForZone: %v", model, err)
		}
		if rep.Filled != 2*len(tdnsKeyStates) {
			t.Errorf("%s: the pass filled %d rows, want %d", model, rep.Filled, 2*len(tdnsKeyStates))
		}
		for state, keyid := range ksks {
			if got, want := dsOf(t, kdb, zone, keyid), boolFlag(wantDs[model][state]); got != want {
				t.Errorf("%s: KSK %s: ds=%s after the pass, want %s", model, state, got, want)
			}
		}
		if vs := CheckKeyRowInvariants(kdb, zone); len(vs) != 0 {
			t.Errorf("%s: after the pass: %s", model, violationList(vs))
		}
	}
}

// A policy bind that changes the zone's DS model re-resolves ds for every
// row in one of tdns's own states: a published, created or retired KSK is 0
// under none and 1 under multi-DS, and no transition would rewrite it. A
// bind that keeps the model fills only what is unset.
func TestModelChangeReResolvesDs(t *testing.T) {
	kdb := newTestKeyDB(t)
	const zone = "modelchange.ds.example."
	zd := dsTestZone(t, kdb, zone, RolloverMethodNone)
	rng := newTestRand(80)
	rows := map[string]uint16{}
	for _, state := range []string{DnskeyStateCreated, DnskeyStatePublished, DnskeyStateActive, DnskeyStateRetired} {
		rows[state] = insertTestKeyRow(t, kdb, zone, state, "KSK", rng)
	}
	zsk := insertTestKeyRow(t, kdb, zone, DnskeyStateActive, "ZSK", rng)
	check := func(model DSModel) {
		t.Helper()
		for state, keyid := range rows {
			if got, want := dsOf(t, kdb, zone, keyid), boolFlag(wantDs[model][state]); got != want {
				t.Errorf("%s: KSK %s has ds=%s, want %s", model, state, got, want)
			}
		}
		if got := dsOf(t, kdb, zone, zsk); got != "0" {
			t.Errorf("%s: ZSK has ds=%s, want 0", model, got)
		}
	}
	check(DSModelNone)

	rebind := func(method RolloverMethod) *DnssecPolicy {
		old := *zd.DnssecPolicy
		pol := old
		pol.Rollover.Method = method
		zd.DnssecPolicy = &pol
		return &old
	}
	reconcileDsAfterBind(kdb, zd, rebind(RolloverMethodMultiDS))
	check(DSModelMultiDS)
	reconcileDsAfterBind(kdb, zd, rebind(RolloverMethodNone))
	check(DSModelNone)

	// The same model again: nothing to rewrite, and a row left unset is filled.
	if _, err := kdb.DB.Exec(`UPDATE DnssecKeyStore SET ds=NULL WHERE zonename=? AND keyid=?`, zone, rows[DnskeyStateActive]); err != nil {
		t.Fatal(err)
	}
	rep, err := kdb.RefreshDsForZone(zd)
	if err != nil || rep.Changed != 0 || rep.Filled != 1 {
		t.Errorf("refresh under the same model: changed=%d filled=%d err=%v, want 0 changed, 1 filled", rep.Changed, rep.Filled, err)
	}
	check(DSModelNone)
	if vs := CheckKeyRowInvariants(kdb, zone); len(vs) != 0 {
		t.Errorf("after the refreshes: %s", violationList(vs))
	}
}
