package keylifecycle

// Copies of tdns's own test helpers, which the tests here use and a test
// package cannot import.

import (
	"context"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"log"
	"math/rand/v2"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	tdns "github.com/johanix/tdns/v2"
	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

// From delegation_sync_notify_order_test.go.

var errTestApplyRefused = errors.New("the updater refused this update")

// fakeUpdaterLog records what the NOTIFY scheme did, in the order it happened.
type fakeUpdaterLog struct {
	mu     sync.Mutex
	events []string
}

func (l *fakeUpdaterLog) record(event string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.events = append(l.events, event)
}

// notifySchemeRig stands up the two goroutines SyncZoneDelegationViaNotify
// talks to -- the zone updater and the notifier -- and logs which one acted
// first.
//
// The updater deliberately takes its time before it responds. That delay is
// the whole test: the ordering bug is invisible when the apply is instant,
// because the race is only ever won by a hair in production too.
// serveQueue runs handle for every request on q, on its own goroutine, until
// the test ends.
//
// One shape for every fake engine in this file, because each of them used to
// get it slightly wrong: a done channel closed on the way out and never waited
// for, a receive that ignored ok (so a closed queue delivered zero values
// forever), and a sleep inside the loop that cancellation could not reach.
// Here the loop exits on the context or on a closed queue, handle is given the
// context so any wait inside it can be abandoned, and cleanup cancels and then
// WAITS -- with a deadline, so a wedged fake fails the test instead of hanging
// the run.
func serveQueue[T any](t *testing.T, q <-chan T, handle func(ctx context.Context, req T)) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	exited := make(chan struct{})
	go func(ctx context.Context) {
		defer close(exited)
		for {
			select {
			case req, ok := <-q:
				if !ok {
					return
				}
				handle(ctx, req)
			case <-ctx.Done():
				return
			}
		}
	}(ctx)
	t.Cleanup(func() {
		cancel()
		select {
		case <-exited:
		case <-time.After(5 * time.Second):
			t.Error("a fake engine did not exit within 5s of cancellation")
		}
	})
}

// From delsync_ds_test.go.

const dsSyncChildZoneText = `child.example. 3600 IN SOA ns.child.example. hostmaster.child.example. 1 7200 1800 604800 7200
child.example. 3600 IN NS ns.child.example.
ns.child.example. 3600 IN A 192.0.2.1
`

// dsSyncTestZone is a signed child of example., the shape the DS delivery's
// plan gates ask about.
func dsSyncTestZone(t *testing.T) *tdns.ZoneData {
	t.Helper()
	zd := testZone(t, "child.example.", dsSyncChildZoneText)
	zd.SetParent("example.")
	zd.Options = map[tdns.ZoneOption]bool{tdns.OptOnlineSigning: true}
	return zd
}

func dsSyncPolicy(pref string) *tdns.DnssecPolicy {
	pol := &tdns.DnssecPolicy{}
	pol.Rollover.DsyncSchemePreference = pref
	return pol
}

// From ds_engine_test.go.

// dsEngineRig is a keystore, a zone, a zone updater that really publishes what it
// is given, a notifier, and (normally) a running DS engine.
type dsEngineRig struct {
	kdb     *tdns.KeyDB
	zd      *tdns.ZoneData
	notifyq chan tdns.NotifyRequest
	log     *fakeUpdaterLog
}

// newDSEngineRig builds the rig and starts the DS engine. applyDelay slows the
// zone updater, which is what makes a caller that does not wait for its update
// visible. With serveNotify false nothing reads notifyq, so a test can count what
// was sent.
func newDSEngineRig(t *testing.T, applyDelay time.Duration, serveNotify bool) *dsEngineRig {
	t.Helper()
	r := buildDSEngineRig(t, applyDelay, serveNotify)
	startDSEngine(t, r.kdb)
	return r
}

// buildDSEngineRig is newDSEngineRig without starting the engine.
func buildDSEngineRig(t *testing.T, applyDelay time.Duration, serveNotify bool) *dsEngineRig {
	t.Helper()
	kdb := newTestKeyDB(t)
	kdb.UpdateQ = make(chan tdns.UpdateRequest, 8)
	kdb.DSEngineQ = make(chan tdns.DSEngineRequest, 8)
	r := &dsEngineRig{kdb: kdb, notifyq: make(chan tdns.NotifyRequest, 8), log: &fakeUpdaterLog{}}

	zd := testZone(t, "example.", csyncTestZone)
	registerZones(t, zd)
	zd.KeyDB = kdb
	zd.Options = map[tdns.ZoneOption]bool{tdns.OptAllowUpdates: true}
	zd.CurrentSerial = 17
	r.zd = zd

	serveQueue(t, kdb.UpdateQ, func(ctx context.Context, ur tdns.UpdateRequest) {
		select {
		case <-time.After(applyDelay):
		case <-ctx.Done():
			return
		}
		applyApexActions(zd, ur.Actions)
		r.log.record("published " + actionTypes(ur.Actions))
		respond(ur, true, nil)
	})
	if serveNotify {
		serveQueue(t, r.notifyq, func(_ context.Context, req tdns.NotifyRequest) {
			r.log.record("notified " + dns.TypeToString[req.RRtype])
			if req.Response != nil {
				req.Response <- tdns.NotifyResponse{Rcode: dns.RcodeSuccess}
			}
		})
	}
	return r
}

// startDSEngine runs the DS engine until the test ends. Registered after the
// fakes, so it is stopped before them.
func startDSEngine(t *testing.T, kdb *tdns.KeyDB) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	exited := make(chan struct{})
	go func() {
		defer close(exited)
		_ = kdb.DSEngine(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-exited:
		case <-time.After(5 * time.Second):
			t.Error("the DS engine did not exit within 5s of cancellation")
		}
	})
}

// applyApexActions applies a delete-then-add apex update the way the zone
// updater does for these publishers: a class-ANY record removes the RRset, and
// the class-IN records that follow become the new one.
func applyApexActions(zd *tdns.ZoneData, actions []dns.RR) {
	_, _ = zd.StageBatch(func(st tdns.Stager) (bool, error) {
		adds := map[uint16][]dns.RR{}
		var order []uint16
		for _, rr := range actions {
			h := rr.Header()
			switch h.Class {
			case dns.ClassANY:
				st.Delete(zd.ZoneName, h.Rrtype)
			case dns.ClassINET:
				if _, seen := adds[h.Rrtype]; !seen {
					order = append(order, h.Rrtype)
				}
				adds[h.Rrtype] = append(adds[h.Rrtype], rr)
			}
		}
		for _, rrtype := range order {
			st.SetRRset(zd.ZoneName, core.RRset{
				Name: zd.ZoneName, RRtype: rrtype, Class: dns.ClassINET, RRs: adds[rrtype],
			})
		}
		return true, nil
	})
}

// actionTypes names the RR types an update touches, for the event log.
func actionTypes(actions []dns.RR) string {
	seen := map[string]bool{}
	var out []string
	for _, rr := range actions {
		s := dns.TypeToString[rr.Header().Rrtype]
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return strings.Join(out, ",")
}

func testKSK(zone, pubkey string) *dns.DNSKEY {
	return &dns.DNSKEY{
		Hdr:       dns.RR_Header{Name: zone, Rrtype: dns.TypeDNSKEY, Class: dns.ClassINET, Ttl: 3600},
		Flags:     257,
		Protocol:  3,
		Algorithm: dns.ED25519,
		PublicKey: pubkey,
	}
}

// seedKeyWithIndex writes a KSK and the RolloverKeyState row that gives it a
// rollover index, as the multi-DS rollover engine does.
func seedKeyWithIndex(t *testing.T, kdb *tdns.KeyDB, zone, state, pubkey string, index int) uint16 {
	t.Helper()
	seedKey(t, kdb, zone, state, 257, pubkey)
	keyid := testKSK(zone, pubkey).KeyTag()
	_, err := kdb.DB.Exec(`INSERT INTO RolloverKeyState (zone, keyid, rollover_index, rollover_method, rollover_state_at)
		VALUES (?, ?, ?, 'multi-ds', ?)`, zone, int(keyid), index, time.Now().UTC().Format(time.RFC3339))
	if err != nil {
		t.Fatalf("seed RolloverKeyState(%s, %d): %v", zone, keyid, err)
	}
	return keyid
}

// cdsFor is the CDS RRset asking for the DS of the KSKs with these public keys.
func cdsFor(zone string, pubkeys ...string) []dns.RR {
	var ds []dns.RR
	for _, pk := range pubkeys {
		ds = append(ds, testKSK(zone, pk).ToDS(dns.SHA256))
	}
	return tdns.CdsFromDS(zone, ds)
}

func servedCDS(t *testing.T, zd *tdns.ZoneData) map[tdns.CdsTuple]struct{} {
	t.Helper()
	got, err := tdns.CurrentCdsTuples(zd)
	if err != nil {
		t.Fatalf("read the served CDS: %v", err)
	}
	return got
}

// stageCDS publishes cds at the apex directly, as a CDS already on the wire.
func stageCDS(t *testing.T, zd *tdns.ZoneData, cds []dns.RR) {
	t.Helper()
	if _, err := zd.StageBatch(func(st tdns.Stager) (bool, error) {
		st.SetRRset(zd.ZoneName, core.RRset{
			Name: zd.ZoneName, RRtype: dns.TypeCDS, Class: dns.ClassINET, RRs: cds,
		})
		return true, nil
	}); err != nil {
		t.Fatalf("stage the CDS: %v", err)
	}
}

// From ds_intent_test.go.

// seedKey writes one keystore row. flags 257 = ZONE|SEP (a KSK), 256 = ZONE
// only (a ZSK, which must never contribute a DS).
func seedKey(t *testing.T, kdb *tdns.KeyDB, zone, state string, flags uint16, pubkey string) {
	t.Helper()
	key := &dns.DNSKEY{
		Hdr:       dns.RR_Header{Name: zone, Rrtype: dns.TypeDNSKEY, Class: dns.ClassINET, Ttl: 3600},
		Flags:     flags,
		Protocol:  3,
		Algorithm: dns.ED25519,
		PublicKey: pubkey,
	}
	keyid := key.KeyTag()
	// Through the one insert, as every writer is: a raw insert would leave
	// pub and sign unset, and the key would be neither served nor signing.
	tx, err := kdb.Begin("seedKey")
	if err != nil {
		t.Fatalf("seed key: begin: %v", err)
	}
	row := tdns.KeyRow{
		Zone: zone, State: state, Keyid: keyid, Flags: flags,
		Algorithm: dns.AlgorithmToString[dns.ED25519], Creator: "test", KeyRR: key.String(),
	}
	if f, known := tdns.KeyFlagsForState(state); known {
		if _, loaded := tdns.DSModelForKeyWrite(zone); !loaded {
			// The zone is not loaded with a policy, so the writer cannot
			// resolve ds from its DS model; the test writes it the way a zone
			// without automated rollover gets it (design §3.4). A loaded zone
			// gets ds from the writer, per its model.
			f.DS = tdns.DSFlagFor(tdns.DSModelNone, state, flags&dns.SEP != 0)
		}
		row.RowFlags = &f
	} else {
		// A state nobody classified: written the way an owner writes its
		// own, with the flags given, so the test can seed one.
		row.RowFlags = &tdns.KeyRowFlags{}
	}
	err = tdns.InsertKeyRowTx(tx, row)
	if err == nil {
		err = tx.Commit()
	} else {
		tx.Rollback()
	}
	if err != nil {
		t.Fatalf("seed key (%s,%s,keyid=%d): %v", zone, state, keyid, err)
	}
}

// Distinct ED25519 public keys, so the seeded rows get distinct key tags.
const (
	pubA = "0F+2q0hUwq0k2iVfSmJDVWCMPRZ7hhQVR/4Gh0DBSD0="
	pubB = "1G+3r1iVxr1l3jWgTnKEWXDNQSa8iiRWS/5Hi1ECTE1="
)

// From ds_rollover_gate_test.go.

func gateTestKeyDB(t *testing.T) *tdns.KeyDB {
	t.Helper()
	kdb, err := tdns.NewKeyDBInMemory(t.Name())
	if err != nil {
		t.Fatalf("NewKeyDBInMemory: %v", err)
	}
	t.Cleanup(func() { kdb.Close() })
	return kdb
}

func seedRolloverRowPhase(t *testing.T, kdb *tdns.KeyDB, zone string, inProgress int, phase string) {
	t.Helper()
	_, err := kdb.DB.Exec(
		`INSERT INTO RolloverZoneState (zone, rollover_in_progress, rollover_phase) VALUES (?, ?, ?)`,
		zone, inProgress, phase)
	if err != nil {
		t.Fatalf("seed RolloverZoneState(%s, %d, %s): %v", zone, inProgress, phase, err)
	}
}

// From ixfr_test.go.

// loadIxfrTestZone loads the shared transfer-test zone AND registers it in the
// global Zones map so publishWorkingSetLocked's zoneStillLive gate passes for
// re-publishes (the retention path under test).
func loadIxfrTestZone(t *testing.T, zoneData string) *tdns.ZoneData {
	t.Helper()
	zd := loadTestTransferZone(t, zoneData)
	tdns.Zones.Set(zd.ZoneName, zd)
	t.Cleanup(func() { tdns.Zones.Remove(zd.ZoneName) })
	return zd
}

// From key_lifecycle_owner_test.go.

type testOwner struct {
	owns   map[string]bool
	intent map[string]tdns.DSIntent
	asked  []string
}

func (o *testOwner) Name() string { return "test-owner" }

func (o *testOwner) Owns(zd *tdns.ZoneData) bool {
	o.asked = append(o.asked, zd.ZoneName)
	return o.owns[zd.ZoneName]
}

func (o *testOwner) Command(verb string) string { return "tdns-mpcli signer key " + verb }

func (o *testOwner) DSIntent(zd *tdns.ZoneData, digest uint8) (tdns.DSIntent, error) {
	in, ok := o.intent[zd.ZoneName]
	if !ok {
		return tdns.DSIntent{}, nil
	}
	return in, nil
}

// installOwner registers o for the test and clears it afterwards.
func installOwner(t *testing.T, o tdns.KeyLifecycleOwner) {
	t.Helper()
	tdns.RegisterKeyLifecycleOwner(o)
	t.Cleanup(func() { tdns.RegisterKeyLifecycleOwner(nil) })
}

// ownerZone is a multi-provider signing zone bound to a multi-DS policy,
// with an active KSK and ZSK, signed.
func ownerZone(t *testing.T, kdb *tdns.KeyDB, name string) *tdns.ZoneData {
	t.Helper()
	pol := ktMultiDSPolicy(dns.ED25519, dns.ED25519)
	pol.Rollover.ParentAgent = "127.0.0.1:1"
	pol.ZSK = tdns.KeyLifetime{Lifetime: 30 * 86400}
	zd := testZone(t, name, fmt.Sprintf("%s 3600 IN SOA ns.%s hostmaster.%s 1 7200 1800 604800 7200\n%s 3600 IN NS ns.%s\nns.%s 3600 IN A 192.0.2.1\n", name, name, name, name, name, name))
	registerZones(t, zd)
	zd.KeyDB = kdb
	zd.Options = map[tdns.ZoneOption]bool{tdns.OptInlineSigning: true, tdns.OptMultiProvider: true}
	zd.DnssecPolicy = pol
	zd.DnssecPolicyName = pol.Name
	zd.InstallInitialSnapshot()
	ktGenKSK(t, kdb, name, tdns.DnskeyStateActive, dns.ED25519)
	ktGenZSK(t, kdb, name, tdns.DnskeyStateActive, dns.ED25519)
	if _, err := zd.SignZone(context.Background(), kdb, true); err != nil {
		t.Fatalf("SignZone: %v", err)
	}
	return zd
}

func keyStateOf(t *testing.T, kdb *tdns.KeyDB, zone string, keyid uint16) string {
	t.Helper()
	return ktKeyState(t, kdb, zone, keyid)
}

func activeKeytags(t *testing.T, kdb *tdns.KeyDB, zone string, sep bool) []uint16 {
	t.Helper()
	ks, err := tdns.GetDnssecKeysByState(kdb, zone, tdns.DnskeyStateActive)
	if err != nil {
		t.Fatal(err)
	}
	var out []uint16
	for _, k := range ks {
		if (k.Flags&dns.SEP != 0) == sep {
			out = append(out, k.KeyTag)
		}
	}
	return out
}

// From keyrow_ds_rollover_test.go.

func dsIntentKeytags(t *testing.T, kdb *tdns.KeyDB, zone string) (known bool, tags []uint16) {
	t.Helper()
	intent, err := tdns.DSIntentForZone(kdb, zone, dns.SHA256)
	if err != nil {
		t.Fatalf("DSIntentForZone: %v", err)
	}
	for _, rr := range intent.Set {
		tags = append(tags, rr.(*dns.DS).KeyTag)
	}
	sort.Slice(tags, func(i, j int) bool { return tags[i] < tags[j] })
	return intent.Known, tags
}

// From keyrow_ds_test.go.

// wantDs is the table for a KSK: model -> state -> ds.
var wantDs = map[tdns.DSModel]map[string]bool{
	tdns.DSModelMultiDS: {
		tdns.DnskeyStateCreated: true, tdns.DnskeyStateDsPublished: true, tdns.DnskeyStatePublished: true,
		tdns.DnskeyStateStandby: true, tdns.DnskeyStateActive: true, tdns.DnskeyStateRetired: true, tdns.DnskeyStateRemoved: false,
	},
	tdns.DSModelNone: {
		tdns.DnskeyStateCreated: false, tdns.DnskeyStateDsPublished: true, tdns.DnskeyStatePublished: false,
		tdns.DnskeyStateStandby: true, tdns.DnskeyStateActive: true, tdns.DnskeyStateRetired: false, tdns.DnskeyStateRemoved: false,
	},
	tdns.DSModelDoubleSignature: {
		tdns.DnskeyStateCreated: false, tdns.DnskeyStateDsPublished: true, tdns.DnskeyStatePublished: false,
		tdns.DnskeyStateStandby: true, tdns.DnskeyStateActive: true, tdns.DnskeyStateRetired: false, tdns.DnskeyStateRemoved: false,
	},
}

// dsTestZone registers a signing zone with a policy of the given rollover
// method, so the writers can look up its DS model.
func dsTestZone(t *testing.T, kdb *tdns.KeyDB, name string, method tdns.RolloverMethod) *tdns.ZoneData {
	t.Helper()
	pol := ktMultiDSPolicy(dns.ED25519, dns.ED25519)
	pol.Rollover.Method = method
	pol.Rollover.ParentAgent = "127.0.0.1:1"
	zd := testZone(t, name, fmt.Sprintf("%s 3600 IN SOA ns.%s hostmaster.%s 1 7200 1800 604800 7200\n%s 3600 IN NS ns.%s\nns.%s 3600 IN A 192.0.2.1\n", name, name, name, name, name, name))
	registerZones(t, zd)
	zd.KeyDB = kdb
	zd.Options = map[tdns.ZoneOption]bool{tdns.OptInlineSigning: true}
	zd.DnssecPolicy = pol
	zd.DnssecPolicyName = pol.Name
	zd.InstallInitialSnapshot()
	return zd
}

func dsOf(t *testing.T, kdb *tdns.KeyDB, zone string, keyid uint16) string {
	t.Helper()
	_, _, ds := readKeyRowFlags(t, kdb, zone, keyid)
	return flagString(ds)
}

type dsRow struct {
	keyid uint16
	state string
	sep   bool
	ds    *int64
}

func dsRows(t *testing.T, kdb *tdns.KeyDB, zone string) []dsRow {
	t.Helper()
	rows, err := kdb.DB.Query(`SELECT keyid, state, flags, ds FROM DnssecKeyStore WHERE zonename=? ORDER BY keyid`, zone)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []dsRow
	for rows.Next() {
		var r dsRow
		var flags int
		if err := rows.Scan(&r.keyid, &r.state, &flags, &r.ds); err != nil {
			t.Fatal(err)
		}
		r.sep = flags&int(dns.SEP) != 0
		out = append(out, r)
	}
	return out
}

// From keyrow_fixtures_test.go.

func fixtureActivePair(t *testing.T, kdb *tdns.KeyDB, zone string) (ksk, zsk uint16) {
	t.Helper()
	k, _, err := kdb.GenerateKeypair(zone, "fixture", tdns.DnskeyStateActive, dns.TypeDNSKEY, dns.ED25519, "KSK", nil)
	if err != nil {
		t.Fatal(err)
	}
	z, _, err := kdb.GenerateKeypair(zone, "fixture", tdns.DnskeyStateActive, dns.TypeDNSKEY, dns.ED25519, "ZSK", nil)
	if err != nil {
		t.Fatal(err)
	}
	return k.KeyId, z.KeyId
}

// fixtureStaged generates a key the way the key state worker does (staged
// as published) and walks it through the given states.
func fixtureStaged(t *testing.T, kdb *tdns.KeyDB, zone, role string, states ...string) uint16 {
	t.Helper()
	keyid, err := tdns.GenerateAndStageKey(kdb, zone, "fixture", dns.ED25519, role)
	if err != nil {
		t.Fatal(err)
	}
	for _, st := range states {
		fixtureTransition(t, kdb, zone, keyid, st)
	}
	return keyid
}

func fixtureTransition(t *testing.T, kdb *tdns.KeyDB, zone string, keyid uint16, state string) {
	t.Helper()
	if err := tdns.UpdateDnssecKeyState(kdb, zone, keyid, state); err != nil {
		t.Fatalf("%s/%d -> %s: %v", zone, keyid, state, err)
	}
}

func keyFixturePath(name string) string { return filepath.Join("testdata", "keyfixtures", name+".sql") }

// fixtureHasKeyColumns reports whether a dump's DnssecKeyStore already has
// the key columns: such a dump is post-migration and proves nothing.
func fixtureHasKeyColumns(dump string) bool {
	i := strings.Index(dump, "CREATE TABLE 'DnssecKeyStore'")
	if i < 0 {
		i = strings.Index(dump, "CREATE TABLE DnssecKeyStore")
	}
	if i < 0 {
		return false
	}
	ddl := dump[i:]
	if j := strings.Index(ddl, ";\n"); j >= 0 {
		ddl = ddl[:j]
	}
	return strings.Contains(ddl, "\npub ") || strings.Contains(ddl, "\nsign ") || strings.Contains(ddl, "\nds ")
}

// dumpKeyFixture renders the key-related tables as SQL: each table's CREATE
// statement as sqlite recorded it, then one INSERT per row.
func dumpKeyFixture(t *testing.T, kdb *tdns.KeyDB) string {
	t.Helper()
	var b strings.Builder
	fmt.Fprintf(&b, "-- keystore fixture written %s by TestWriteKeyFixtures; do not edit\n", time.Now().UTC().Format("2006-01-02"))
	for _, table := range []string{"DnssecKeyStore", "RolloverZoneState", "RolloverKeyState"} {
		var ddl string
		if err := kdb.DB.QueryRow(`SELECT sql FROM sqlite_master WHERE type='table' AND name=?`, table).Scan(&ddl); err != nil {
			t.Fatalf("%s: %v", table, err)
		}
		fmt.Fprintf(&b, "%s;\n", ddl)
		rows, err := kdb.DB.Query(`SELECT * FROM ` + table)
		if err != nil {
			t.Fatal(err)
		}
		cols, _ := rows.Columns()
		for rows.Next() {
			vals := make([]any, len(cols))
			ptrs := make([]any, len(cols))
			for i := range vals {
				ptrs[i] = &vals[i]
			}
			if err := rows.Scan(ptrs...); err != nil {
				t.Fatal(err)
			}
			var lits []string
			for _, v := range vals {
				lits = append(lits, sqlLiteral(v))
			}
			fmt.Fprintf(&b, "INSERT INTO %s (%s) VALUES (%s);\n", table, strings.Join(cols, ", "), strings.Join(lits, ", "))
		}
		rows.Close()
	}
	return b.String()
}

func sqlLiteral(v any) string {
	switch x := v.(type) {
	case nil:
		return "NULL"
	case int64:
		return fmt.Sprint(x)
	case float64:
		return fmt.Sprint(x)
	case bool:
		if x {
			return "1"
		}
		return "0"
	case []byte:
		return "'" + strings.ReplaceAll(string(x), "'", "''") + "'"
	case string:
		return "'" + strings.ReplaceAll(x, "'", "''") + "'"
	case time.Time:
		return "'" + x.UTC().Format(time.RFC3339) + "'"
	default:
		return "'" + strings.ReplaceAll(fmt.Sprint(x), "'", "''") + "'"
	}
}

// loadKeyFixture restores a fixture into a fresh file and opens it the way
// the daemon does, migrations included.
func loadKeyFixture(t *testing.T, name string) *tdns.KeyDB {
	t.Helper()
	script, err := os.ReadFile(keyFixturePath(name))
	if err != nil {
		t.Fatalf("fixture %s: %v (regenerate with TDNS_WRITE_KEY_FIXTURES=1)", name, err)
	}
	if fixtureHasKeyColumns(string(script)) {
		t.Fatalf("fixture %s already carries the pub/sign/ds columns and cannot exercise the migration", name)
	}
	f := filepath.Join(t.TempDir(), name+".db")
	raw, err := sql.Open("sqlite3", f)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(string(script)); err != nil {
		t.Fatalf("restore fixture %s: %v", name, err)
	}
	raw.Close()
	kdb, err := tdns.NewKeyDB(f, false, nil)
	if err != nil {
		t.Fatalf("open fixture %s: %v", name, err)
	}
	t.Cleanup(func() { kdb.Close() })
	return kdb
}

func fixtureStates(t *testing.T, kdb *tdns.KeyDB, zone string) map[string]int {
	t.Helper()
	rows, err := kdb.DB.Query(`SELECT state, COUNT(*) FROM DnssecKeyStore WHERE zonename=? GROUP BY state`, zone)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var st string
		var n int
		if err := rows.Scan(&st, &n); err != nil {
			t.Fatal(err)
		}
		out[st] = n
	}
	return out
}

func statesString(m map[string]int) string {
	var ks []string
	for k, n := range m {
		ks = append(ks, fmt.Sprintf("%s:%d", k, n))
	}
	sort.Strings(ks)
	return strings.Join(ks, " ")
}

// From keyrow_flags_test.go.

func boolFlag(b bool) string {
	if b {
		return "1"
	}
	return "0"
}

// From keyrow_helpers_test.go.

// The states a multi-provider owner (tdns-mp) stages its rows in, with the
// flags it registers for them. tdns names none of them (test plan T4.2): the
// tests register them the way the owner does, before any keystore opens, so
// the fixtures that carry such rows and the table tests over them run
// against the same schema the owner writes.
const (
	ownerStateMpdist   = "mpdist"
	ownerStateForeign  = "foreign"
	ownerStateMpremove = "mpremove"
)

// testDNSKEY is a DNSKEY whose public key is rng-derived bytes: it has a key
// tag and a wire form, and is never used for crypto. Row-level tests need the
// shape of a key, not signatures.
func testDNSKEY(zone, role string, rng *rand.Rand) *dns.DNSKEY {
	flags := uint16(257)
	if role == "ZSK" {
		flags = 256
	}
	pk := make([]byte, 32)
	for i := range pk {
		pk[i] = byte(rng.IntN(256))
	}
	return &dns.DNSKEY{
		Hdr:       dns.RR_Header{Name: zone, Rrtype: dns.TypeDNSKEY, Class: dns.ClassINET, Ttl: 3600},
		Flags:     flags,
		Protocol:  3,
		Algorithm: dns.ED25519,
		PublicKey: base64.StdEncoding.EncodeToString(pk),
	}
}

// readKeyRowFlags returns a row's pub, sign and ds columns; nil for NULL.
func readKeyRowFlags(t *testing.T, kdb *tdns.KeyDB, zone string, keyid uint16) (pub, sign, ds *int64) {
	t.Helper()
	var p, s, d *int64
	if err := kdb.DB.QueryRow(`SELECT pub, sign, ds FROM DnssecKeyStore WHERE zonename=? AND keyid=?`, zone, keyid).Scan(&p, &s, &d); err != nil {
		t.Fatalf("read flags of %s/%d: %v", zone, keyid, err)
	}
	return p, s, d
}

func flagString(v *int64) string {
	if v == nil {
		return "NULL"
	}
	return fmt.Sprint(*v)
}

func newTestRand(seed uint64) *rand.Rand { return rand.New(rand.NewPCG(seed, seed^0x9e3779b97f4a7c15)) }

// installTestKeystoreGuards adds to a test keystore what the test plan asks of
// one (§4.1 T1a.5 and §5):
//
//   - a trigger that aborts any update of state that leaves pub or sign
//     unset, once the columns exist;
//   - a write recorder: every insert, update and delete on DnssecKeyStore is
//     logged in KeystoreWriteLog, so a test can assert that a code path wrote
//     nothing (T2.1).
func installTestKeystoreGuards(t *testing.T, kdb *tdns.KeyDB) {
	t.Helper()
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS KeystoreWriteLog (id INTEGER PRIMARY KEY, op TEXT, zonename TEXT, keyid INTEGER)`,
		`CREATE TRIGGER IF NOT EXISTS KeystoreWriteLog_insert AFTER INSERT ON DnssecKeyStore
BEGIN INSERT INTO KeystoreWriteLog (op, zonename, keyid) VALUES ('insert', NEW.zonename, NEW.keyid); END`,
		`CREATE TRIGGER IF NOT EXISTS KeystoreWriteLog_update AFTER UPDATE ON DnssecKeyStore
BEGIN INSERT INTO KeystoreWriteLog (op, zonename, keyid) VALUES ('update', NEW.zonename, NEW.keyid); END`,
		`CREATE TRIGGER IF NOT EXISTS KeystoreWriteLog_delete AFTER DELETE ON DnssecKeyStore
BEGIN INSERT INTO KeystoreWriteLog (op, zonename, keyid) VALUES ('delete', OLD.zonename, OLD.keyid); END`,
	}
	if tdns.DBColumnExists(kdb.DB, "DnssecKeyStore", "pub") {
		stmts = append(stmts, `CREATE TRIGGER IF NOT EXISTS DnssecKeyStore_flags_guard
BEFORE UPDATE OF state ON DnssecKeyStore FOR EACH ROW
WHEN NEW.pub IS NULL OR NEW.sign IS NULL
BEGIN SELECT RAISE(ABORT, 'DnssecKeyStore: a state update left pub or sign unset'); END`)
	}
	for _, s := range stmts {
		if _, err := kdb.DB.Exec(s); err != nil {
			t.Fatalf("install keystore guard: %v\n%s", err, s)
		}
	}
}

// keystoreWrites returns the recorded writes since the last reset, as
// "op zone keyid" lines.
func keystoreWrites(t *testing.T, kdb *tdns.KeyDB) []string {
	t.Helper()
	rows, err := kdb.DB.Query(`SELECT op, zonename, keyid FROM KeystoreWriteLog ORDER BY id`)
	if err != nil {
		t.Fatalf("read the write log: %v", err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var op, zone string
		var keyid int
		if err := rows.Scan(&op, &zone, &keyid); err != nil {
			t.Fatalf("scan the write log: %v", err)
		}
		out = append(out, fmt.Sprintf("%s %s %d", op, zone, keyid))
	}
	return out
}

func resetKeystoreWrites(t *testing.T, kdb *tdns.KeyDB) {
	t.Helper()
	if _, err := kdb.DB.Exec(`DELETE FROM KeystoreWriteLog`); err != nil {
		t.Fatalf("reset the write log: %v", err)
	}
}

// violationsByInvariant indexes what the checker found.
func violationsByInvariant(vs []tdns.KeyInvariantViolation) map[string][]tdns.KeyInvariantViolation {
	out := map[string][]tdns.KeyInvariantViolation{}
	for _, v := range vs {
		out[v.Invariant] = append(out[v.Invariant], v)
	}
	return out
}

func violationList(vs []tdns.KeyInvariantViolation) string {
	var ss []string
	for _, v := range vs {
		ss = append(ss, v.String())
	}
	return strings.Join(ss, "; ")
}

// From keystore_tx_reads_test.go.

// impatientTestKeyDB is an in-memory keystore whose pool does not wait for a
// lock: a read through the pool beside an open transaction fails at once with
// "database is locked", where newTestKeyDB's waits out the busy timeout first.
func impatientTestKeyDB(t *testing.T) *tdns.KeyDB {
	t.Helper()
	wait := fmt.Sprintf("_busy_timeout=%d", tdns.KeystoreBusyTimeoutMs)
	dsn := tdns.KeystoreDSN("/tdns-keystore-impatient-"+t.Name()) + "&vfs=memdb"
	if !strings.Contains(dsn, wait) {
		t.Fatalf("the keystore DSN %q sets no %s", dsn, wait)
	}
	kdb, err := tdns.NewKeyDBInMemoryDSN(strings.Replace(dsn, wait, "_busy_timeout=0", 1))
	if err != nil {
		t.Fatalf("NewKeyDBInMemoryDSN: %v", err)
	}
	t.Cleanup(func() { kdb.Close() })
	return kdb
}

// From ksk_alg_rollover_test.go.

const ktAlgZone = "kskalg.example."

// From ksk_rollover_active_invariant_test.go.

const ktInvZone = "inv.example."

// From ksk_rollover_withdraw_test.go.

// ktMultiDSPolicy is a KSK-ZSK policy with the multi-DS engine configured
// and a short clamping margin, so a withdraw-phase test can run its clock
// with a backdated retired_at.
func ktMultiDSPolicy(ksk, zsk uint8) *tdns.DnssecPolicy {
	return &tdns.DnssecPolicy{
		Name:         "mds",
		Mode:         tdns.DnssecPolicyModeKSKZSK,
		KSKAlgorithm: ksk,
		ZSKAlgorithm: zsk,
		KSK:          tdns.KeyLifetime{Lifetime: 30 * 86400},
		SigValidity:  tdns.PolicySigValidity{Default: 14 * 86400, DNSKEY: 14 * 86400, DS: 14 * 86400},
		Rollover: tdns.RolloverPolicy{
			Method:         tdns.RolloverMethodMultiDS,
			NumDS:          2,
			DsPublishDelay: 5 * time.Minute,
		},
		Clamping: tdns.ClampingPolicy{Margin: time.Minute},
	}
}

func ktGenKSK(t *testing.T, kdb *tdns.KeyDB, zone, state string, alg uint8) uint16 {
	t.Helper()
	pkc, _, err := kdb.GenerateKeypair(zone, "test", state, dns.TypeDNSKEY, alg, "KSK", nil)
	if err != nil {
		t.Fatalf("generate KSK (%s, %s): %v", state, dns.AlgorithmToString[alg], err)
	}
	return pkc.KeyId
}

func ktGenZSK(t *testing.T, kdb *tdns.KeyDB, zone, state string, alg uint8) uint16 {
	t.Helper()
	pkc, _, err := kdb.GenerateKeypair(zone, "test", state, dns.TypeDNSKEY, alg, "ZSK", nil)
	if err != nil {
		t.Fatalf("generate ZSK (%s, %s): %v", state, dns.AlgorithmToString[alg], err)
	}
	return pkc.KeyId
}

func ktKeyState(t *testing.T, kdb *tdns.KeyDB, zone string, keyid uint16) string {
	t.Helper()
	var st string
	if err := kdb.DB.QueryRow(`SELECT state FROM DnssecKeyStore WHERE zonename=? AND keyid=?`, zone, int(keyid)).Scan(&st); err != nil {
		t.Fatalf("state of %d: %v", keyid, err)
	}
	return st
}

// From ops_csync_test.go.

const csyncTestZone = `example. 3600 IN SOA ns.example. hostmaster.example. 17 7200 1800 604800 7200
example. 3600 IN NS ns.example.
ns.example. 3600 IN A 192.0.2.1
`

// From policy_standby_counts_test.go.

func intp(n int) *int { return &n }

// From resign_key_state_test.go.

// rolledZone builds a signed zone, records the ZSK that signed it, then rolls
// that ZSK out: a new one is active and the old one is retired. What the zone is
// serving at that point is a valid signature by a key that is no longer active,
// which is precisely the state a key-state resign exists to clear.
func rolledZone(t *testing.T) (*tdns.ZoneData, *tdns.KeyDB, uint16) {
	t.Helper()
	zd := loadIxfrTestZone(t, basicZone)
	kdb := newTestKeyDB(t)
	if zd.Options == nil {
		zd.Options = map[tdns.ZoneOption]bool{}
	}
	zd.Options[tdns.OptOnlineSigning] = true
	zd.KeyDB = kdb
	zd.DnssecPolicy = &tdns.DnssecPolicy{
		Mode:         tdns.DnssecPolicyModeKSKZSK,
		KSKAlgorithm: dns.ED25519,
		ZSKAlgorithm: dns.ED25519,
		// Above the floor SignZone's tail checks: a zero validity is rejected
		// as "sigvalidity <= 2x(servedTTL+propagationDelay)", which would set
		// DnssecError and make every later pass refuse before it signs.
		SigValidity: tdns.PolicySigValidity{Default: 14 * 86400, DNSKEY: 14 * 86400, DS: 14 * 86400},
	}
	if _, _, err := kdb.GenerateKeypair(zd.ZoneName, "test", tdns.DnskeyStateActive,
		dns.TypeDNSKEY, dns.ED25519, "KSK", nil); err != nil {
		t.Fatalf("generate KSK: %v", err)
	}
	oldZsk, _, err := kdb.GenerateKeypair(zd.ZoneName, "test", tdns.DnskeyStateActive,
		dns.TypeDNSKEY, dns.ED25519, "ZSK", nil)
	if err != nil {
		t.Fatalf("generate ZSK: %v", err)
	}
	oldTag := oldZsk.DnskeyRR.KeyTag()

	if _, err := zd.SignZone(context.Background(), kdb, false); err != nil {
		t.Fatalf("baseline SignZone: %v", err)
	}
	if !hasKeytag(mustRRSIGKeytags(zd, t, signedName, dns.TypeA), oldTag) {
		t.Fatalf("test setup: %s is not signed by the ZSK we are about to roll", signedName)
	}

	if _, _, err := kdb.GenerateKeypair(zd.ZoneName, "test", tdns.DnskeyStateActive,
		dns.TypeDNSKEY, dns.ED25519, "ZSK", nil); err != nil {
		t.Fatalf("generate replacement ZSK: %v", err)
	}
	if err := kdb.PromoteDnssecKey(zd.ZoneName, oldTag, tdns.DnskeyStateActive, tdns.DnskeyStateRetired); err != nil {
		t.Fatalf("retire the old ZSK: %v", err)
	}
	return zd, kdb, oldTag
}

const signedName = "ns.example.test."

func hasKeytag(tags []uint16, want uint16) bool {
	for _, tag := range tags {
		if tag == want {
			return true
		}
	}
	return false
}

// From resign_pending_test.go.

// countStandbyZsks returns how many standby ZSKs the zone has, any algorithm --
// which is what the relaxed-mode cap counts.
func countStandbyZsks(t *testing.T, kdb *tdns.KeyDB, zoneName string) int {
	t.Helper()
	keys, err := tdns.GetDnssecKeysByState(kdb, zoneName, tdns.DnskeyStateStandby)
	if err != nil {
		t.Fatalf("GetDnssecKeysByState: %v", err)
	}
	n := 0
	for _, k := range keys {
		if k.Flags == 256 {
			n++
		}
	}
	return n
}

// From sign_reconcile_test.go.

// testZone parses a small zone from a string into a Ready MapZone ZoneData.
func testZone(t *testing.T, name, zoneStr string) *tdns.ZoneData {
	t.Helper()
	zd := &tdns.ZoneData{
		ZoneName:  name,
		ZoneStore: tdns.MapZone,
		Logger:    log.New(os.Stderr, "", 0),
	}
	if _, _, err := zd.ReadZoneData(zoneStr, true); err != nil {
		t.Fatalf("ReadZoneData: %v", err)
	}
	zd.Ready = true
	// Publish the initial snapshot so post-B3 readers (GetOwner etc.) see the
	// data, mirroring the refresh engine (and testSnapshotZone/newMapZone).
	zd.InstallInitialSnapshot()
	t.Cleanup(zd.StopPublisher)
	return zd
}

// mustRRSIGKeytags returns the keytags of the RRSIGs on (name, rrtype).
func mustRRSIGKeytags(zd *tdns.ZoneData, t *testing.T, name string, rrtype uint16) []uint16 {
	t.Helper()
	owner, err := zd.GetOwner(name)
	if err != nil || owner == nil {
		t.Fatalf("GetOwner %s: owner=%v err=%v", name, owner, err)
	}
	rrset := owner.RRtypes.GetOnlyRRSet(rrtype)
	var tags []uint16
	for _, s := range rrset.RRSIGs {
		tags = append(tags, s.(*dns.RRSIG).KeyTag)
	}
	return tags
}

// newTestKeyDB is a keystore in memory (NewKeyDBInMemory), closed at the
// test's end. Its pool cannot read beside an open transaction: the read waits
// for the transaction's lock until the busy timeout (5 s) and fails with
// "database is locked". Code that holds a keystore transaction reads through
// it (#986); TestKeystoreReadsUnderATransactionGoThroughIt fails at once if a
// read through the pool comes back.
func newTestKeyDB(t *testing.T) *tdns.KeyDB {
	t.Helper()
	kdb, err := tdns.NewKeyDBInMemory(t.Name())
	if err != nil {
		t.Fatalf("NewKeyDBInMemory: %v", err)
	}
	t.Cleanup(func() { kdb.Close() })
	installTestKeystoreGuards(t, kdb)
	return kdb
}

// withCompleteness sets the global completeness mode for the duration of a test
// and restores it on cleanup. The reconcile reads Conf.Internal.Completeness.
func withCompleteness(t *testing.T, mode string) {
	t.Helper()
	prev := tdns.Conf.Internal.Completeness
	tdns.Conf.Internal.Completeness = mode
	t.Cleanup(func() { tdns.Conf.Internal.Completeness = prev })
}

// From signal_republish_test.go.

// registerZones puts the zones in the global registry for FindZone and removes
// them on cleanup so tests don't leak into each other.
func registerZones(t *testing.T, zds ...*tdns.ZoneData) {
	t.Helper()
	for _, zd := range zds {
		tdns.Zones.Set(zd.ZoneName, zd)
	}
	t.Cleanup(func() {
		for _, zd := range zds {
			tdns.Zones.Remove(zd.ZoneName)
		}
	})
}

// From zone_transfer_out_test.go.

func loadTestTransferZone(t *testing.T, zoneData string) *tdns.ZoneData {
	t.Helper()
	const zone = "example.test."
	zd := &tdns.ZoneData{
		ZoneName:  zone,
		ZoneStore: tdns.MapZone,
		ZoneType:  tdns.Primary,
		Logger:    log.Default(),
		Ready:     true,
		Status:    tdns.ZoneStatusReady,
		Downstreams: []tdns.AclEntry{{
			Prefix: "127.0.0.0/8",
			Key:    tdns.NOKEY,
		}},
	}
	if _, _, err := zd.ReadZoneData(zoneData, true); err != nil {
		t.Fatalf("ReadZoneData: %v", err)
	}
	zd.Ready = true
	zd.Status = tdns.ZoneStatusReady
	// Publish the initial snapshot so post-B3 readers (the transfer path) see
	// the data, mirroring the refresh engine.
	zd.InstallInitialSnapshot()
	t.Cleanup(zd.StopPublisher)
	return zd
}

const basicZone = `
$ORIGIN example.test.
@ IN SOA ns.example.test. hostmaster.example.test. (
	1 ; serial
	3600 ; refresh
	600 ; retry
	86400 ; expire
	60 ; minimum
)
@ IN NS ns.example.test.
ns IN A 192.0.2.1
www IN A 192.0.2.2
`

// From zsk_alg_rollover_test.go.

const algZone = "zsk-alg.example."

// stampPublishedAt sets published_at on a standby ZSK so FIFO ordering is
// deterministic (GenerateKeypair directly into standby does not set it).
func stampPublishedAt(t *testing.T, kdb *tdns.KeyDB, keyid uint16, at time.Time) {
	t.Helper()
	if _, err := kdb.DB.Exec(`UPDATE DnssecKeyStore SET published_at=? WHERE zonename=? AND keyid=?`,
		at.UTC().Format(time.RFC3339), algZone, int(keyid)); err != nil {
		t.Fatalf("stamp published_at on %d: %v", keyid, err)
	}
}

func genZSK(t *testing.T, kdb *tdns.KeyDB, state string, alg uint8) uint16 {
	t.Helper()
	pkc, _, err := kdb.GenerateKeypair(algZone, "test", state, dns.TypeDNSKEY, alg, "ZSK", nil)
	if err != nil {
		t.Fatalf("generate ZSK (%s, %s): %v", state, dns.AlgorithmToString[alg], err)
	}
	return pkc.KeyId
}

// From zsk_rollover_step0_test.go.

const zskTestZone = "zsk-step0.example."

// seedActiveZSK generates one active + (optionally) one standby ZSK so the
// roll path has something to work with. Returns the active keyid.
func seedActiveZSK(t *testing.T, kdb *tdns.KeyDB, withStandby bool) uint16 {
	t.Helper()
	pkc, _, err := kdb.GenerateKeypair(zskTestZone, "test", tdns.DnskeyStateActive, dns.TypeDNSKEY, dns.ED25519, "ZSK", nil)
	if err != nil {
		t.Fatalf("generate active ZSK: %v", err)
	}
	if withStandby {
		if _, _, err := kdb.GenerateKeypair(zskTestZone, "test", tdns.DnskeyStateStandby, dns.TypeDNSKEY, dns.ED25519, "ZSK", nil); err != nil {
			t.Fatalf("generate standby ZSK: %v", err)
		}
	}
	return pkc.KeyId
}

// respond delivers the outcome to a waiting caller, without blocking, as the
// zone updater does.
func respond(ur tdns.UpdateRequest, applied bool, err error) {
	if ur.Resp == nil {
		return
	}
	select {
	case ur.Resp <- tdns.ZoneUpdateResult{Applied: applied, Err: err}:
	default:
	}
}
