package tdns

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// Removing a dynamic zone and the KeyDB records it leaves (CodeRabbit on
// #1118, issue #1134).

// removalFixture is an API-managed zone with a record of what the signal
// pass stored and a refresh confirmation, both under its canonical name.
func removalFixture(t *testing.T) (*Config, *KeyDB, *ZoneData) {
	t.Helper()
	const z = "remove.sig.example."
	kdb := newTestKeyDB(t)
	zd, _ := signalTestZone(t, z, z+"	3600	IN	NS	ns1."+z+"\nns1."+z+"	3600	IN	A	127.0.0.1\n", "127.0.0.1:53")
	zd.KeyDB = kdb
	zd.Options[OptApiManagedZone] = true
	if err := kdb.SetTransportSignalStored(z, "_dns.ns1."+z, []string{"d1"}); err != nil {
		t.Fatal(err)
	}
	if err := kdb.SetZoneRefreshState(z, 7, time.Now()); err != nil {
		t.Fatal(err)
	}
	conf := &Config{}
	conf.Internal.KeyDB = kdb
	return conf, kdb, zd
}

// A synced delete that could not remove a zone file reports it: a later
// add of the name loads it, and an application client's add of the name
// is refused for it (appZoneFileRefusal). An operator gets the command
// that removes it. An application client, which cannot run it, gets no
// path, and is told that a re-add is refused until an operator removes
// what was left. The delete still answers success. The lines it adds,
// the command aside, are at most 72 characters.
func TestZoneDeleteReportsAZoneFileItCouldNotRemove(t *testing.T) {
	for _, tc := range []struct {
		name, app string
	}{{"operator", ""}, {"application", "provisioner"}} {
		t.Run(tc.name, func(t *testing.T) {
			conf, _, zd := removalFixture(t)
			// A directory that is not empty: os.Remove refuses it.
			blocked := filepath.Join(t.TempDir(), "remove.sig.example.zone")
			if err := os.MkdirAll(filepath.Join(blocked, "inside"), 0o755); err != nil {
				t.Fatal(err)
			}
			zd.Zonefile = blocked
			zd.setApiOwner("cert:provisioner")

			r, err := conf.RemoveDynamicZoneFor(tc.app, zd.ZoneName, false)
			if err != nil {
				t.Fatalf("the delete: %v", err)
			}
			if !slices.Equal(r.ZoneFiles, []string{blocked}) {
				t.Errorf("the report names the zone files %q, want %q", r.ZoneFiles, blocked)
			}
			msg := r.Msg()
			if !strings.HasPrefix(msg, "zone "+zd.ZoneName+" deleted") || !strings.Contains(msg, "zone file not removed") {
				t.Errorf("the report does not say the zone file stayed:\n%s", msg)
			}
			const refused = "a re-add is refused until an operator removes what was left"
			cmd := "  rm -- " + shellWord(blocked)
			if tc.app == "" {
				if !strings.Contains(msg, cmd) || strings.Contains(msg, refused) {
					t.Errorf("an operator's report lacks the command, or has the application's line:\n%s", msg)
				}
			} else if !strings.Contains(msg, refused) || strings.Contains(msg, blocked) {
				t.Errorf("an application's report lacks the refusal, or names the path:\n%s", msg)
			}
			for _, l := range r.leftoverLines() {
				if len(l) > 72 && !strings.HasPrefix(l, "  rm -- ") {
					t.Errorf("a line over 72 characters: %q", l)
				}
			}
		})
	}
}

// An application client's delete report carries none of an operator's
// diagnostics: no internal error, no path on the server, no command to
// run there, in its message or in the report (forClient). It says the
// outcome, and that a re-add is refused until an operator removes what
// was left (or, for a removal not on disk, should a file come back);
// whether the delete finished still shows. Its lines are at most 72
// characters. An operator's report keeps them all.
func TestAppZoneDeleteReportHasNoOperatorDiagnostics(t *testing.T) {
	const zone = "app.example."
	const file = "/var/tdns/zones/app.example.zone"
	const file2 = "/etc/tdns/primaries/app.example"
	const internal = "syncing /var/tdns/zones: input/output error"
	const leftover = "a re-add is refused until an operator removes what was left"
	for _, tc := range []struct {
		name    string
		r       ZoneRemoval
		op      []string // what the operator's message says
		refused string   // what the application's says of a re-add
	}{
		{"not on disk", ZoneRemoval{Zone: zone, NotSynced: internal, ZoneFiles: []string{file}},
			[]string{internal, "keystore dnssec clear", "rm -- "}, leftover},
		{"keys not deleted", ZoneRemoval{Zone: zone, KeysError: internal},
			[]string{internal, "keystore dnssec clear"}, leftover},
		{"zone file not removed", ZoneRemoval{Zone: zone, DnssecKeys: 1, ZoneFiles: []string{file}},
			[]string{"rm -- "}, leftover},
		{"zone file removal not on disk", ZoneRemoval{Zone: zone, DnssecKeys: 1, ZoneFilesNotSynced: []string{file}},
			[]string{"zone file removal not on disk", "rm -- "},
			"if it comes back, a re-add is refused until an operator removes it"},
		{"zone file removals not on disk", ZoneRemoval{Zone: zone, ZoneFilesNotSynced: []string{file, file2}},
			[]string{"zone file removals not on disk", "rm -- "},
			"if they come back, a re-add is refused until an operator removes them"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			op := tc.r
			msg := op.Msg()
			for _, w := range tc.op {
				if !strings.Contains(msg, w) {
					t.Errorf("the operator's message lacks %q:\n%s", w, msg)
				}
			}
			if op.forClient() != &op {
				t.Error("the operator's report was changed")
			}

			app := tc.r
			app.forApp = true
			msg = app.Msg()
			for _, bad := range []string{internal, file, file2, "/var/tdns", "/etc/tdns", "keystore", "rm -- "} {
				if strings.Contains(msg, bad) {
					t.Errorf("the application's message has %q:\n%s", bad, msg)
				}
			}
			if !strings.HasPrefix(msg, "zone "+zone+" deleted") || !strings.Contains(msg, tc.refused) {
				t.Errorf("the application's message lacks the outcome or %q:\n%s", tc.refused, msg)
			}
			for _, l := range strings.Split(msg, "\n") {
				if len(l) > 72 {
					t.Errorf("a line over 72 characters: %q", l)
				}
			}
			c := app.forClient()
			if len(c.ZoneFiles) != 0 || len(c.ZoneFilesNotSynced) != 0 || strings.Contains(c.NotSynced+c.KeysError, internal) {
				t.Errorf("the application's report has the paths or the error: %+v", *c)
			}
			if (c.NotSynced != "") != (tc.r.NotSynced != "") || (c.KeysError != "") != (tc.r.KeysError != "") {
				t.Errorf("the application's report no longer shows the delete unfinished: %+v", *c)
			}
		})
	}
}

func storedSignalRows(t *testing.T, kdb *KeyDB, zone string) int {
	t.Helper()
	var n int
	if err := kdb.DB.QueryRow(`SELECT COUNT(*) FROM TransportSignalStored WHERE zone=?`, zone).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// A delete given the zone's name in another case drops the records kept
// under its canonical name: the stored-signal record and, as on main, the
// refresh confirmation.
func TestADeleteInAnotherCaseDropsTheZoneRecords(t *testing.T) {
	conf, kdb, zd := removalFixture(t)
	if _, err := conf.RemoveDynamicZone(strings.ToUpper(zd.ZoneName), false); err != nil {
		t.Fatalf("RemoveDynamicZone: %v", err)
	}
	if n := storedSignalRows(t, kdb, zd.ZoneName); n != 0 {
		t.Errorf("the stored-signal record outlived the zone (%d rows)", n)
	}
	if _, ok, _ := kdb.GetZoneRefreshState(zd.ZoneName); ok {
		t.Error("the refresh confirmation outlived the zone")
	}
}

// A KeyDB that cannot drop the stored-signal record fails the delete before
// anything is removed: the zone is still served and the delete can be run
// again. Logged and reported as a success, the record outlived the zone and
// a zone added later under the name inherited it.
func TestADeleteWhoseStoredSignalDeleteFailsRemovesNothing(t *testing.T) {
	conf, kdb, zd := removalFixture(t)
	gen := zd.generation.Load()
	if _, err := kdb.DB.Exec(`CREATE TRIGGER refuse_delete BEFORE DELETE ON TransportSignalStored
BEGIN SELECT RAISE(ABORT, 'delete refused by the test'); END`); err != nil {
		t.Fatal(err)
	}
	if removal, err := conf.RemoveDynamicZone(zd.ZoneName, false); err == nil {
		t.Fatalf("the delete succeeded (%q) with the stored-signal record left in the KeyDB", removal.Msg())
	}
	if cur, ok := Zones.Get(zd.ZoneName); !ok || cur != zd {
		t.Fatal("the failed delete removed the zone")
	}
	if zd.generation.Load() != gen {
		t.Error("the failed delete bumped the zone's generation")
	}
	if _, ok, _ := kdb.GetZoneRefreshState(zd.ZoneName); !ok {
		t.Error("the failed delete dropped the refresh confirmation")
	}
	if zd.signalPassRetired {
		t.Error("the failed delete left the zone's signal pass retired")
	}

	if _, err := kdb.DB.Exec(`DROP TRIGGER refuse_delete`); err != nil {
		t.Fatal(err)
	}
	if _, err := conf.RemoveDynamicZone(zd.ZoneName, false); err != nil {
		t.Fatalf("the delete run again: %v", err)
	}
	if n := storedSignalRows(t, kdb, zd.ZoneName); n != 0 {
		t.Errorf("the stored-signal record outlived the zone (%d rows)", n)
	}
}

// A delete whose dynamic config rewrite fails leaves the zone to come back
// on restart, from a zone file that can still hold the signals the pass
// stored. The record of them is put back as it was, every owner and every
// digest: without it the pass would take those signals for the operator's.
func TestADeleteWhoseConfigRewriteFailsKeepsTheSignalRecord(t *testing.T) {
	conf, kdb, zd := removalFixture(t)
	z := zd.ZoneName
	want := map[string][]string{
		"_dns.ns1." + z: {"d3", "d2", "d1"},
		"_dns.ns2." + z: {"e1"},
	}
	for owner, digests := range want {
		if err := kdb.SetTransportSignalStored(z, owner, digests); err != nil {
			t.Fatal(err)
		}
	}
	// A directory that does not exist: the rewrite cannot create its file.
	conf.DynamicZones.ConfigFile = filepath.Join(t.TempDir(), "missing", "dynamic.yaml")

	if _, err := conf.RemoveDynamicZone(z, false); err == nil || !strings.Contains(err.Error(), "will reappear on restart") {
		t.Fatalf("the delete with a failed config rewrite returned %v", err)
	}
	for owner, digests := range want {
		got, ok, err := kdb.GetTransportSignalStored(z, owner)
		if err != nil || !ok || !slices.Equal(got, digests) {
			t.Errorf("after the failed rewrite the record at %s is %v (present %v, error %v), want %v", owner, got, ok, err, digests)
		}
	}
	if n := storedSignalRows(t, kdb, z); n != len(want) {
		t.Errorf("after the failed rewrite the zone has %d stored-signal rows, want %d", n, len(want))
	}
}

// A release in a zone whose removal has started is refused. A removal whose
// config rewrite fails puts the record of what the pass stored back, and a
// release reported done in between would be undone by it: after the
// restart the pass would take the operator's RRset for its own.
func TestAReleaseDuringARemovalIsRefused(t *testing.T) {
	conf, kdb, zd := removalFixture(t)
	z := zd.ZoneName
	owner := "_dns.ns1." + z
	sconf := &Config{}
	sconf.Service.Transport.Type = "svcb"
	sconf.Service.Transport.Signal = "dot:50"
	sconf.Service.Identities = []string{"ns1." + z}
	sconf.Listeners.Addresses = []string{"127.0.0.1:53"}
	if err := zd.CreateTransportSignalRRs(sconf); err != nil {
		t.Fatal(err)
	}
	if len(svcbRecords(zd, owner)) == 0 {
		t.Fatal("the pass stored no signal")
	}
	conf.DynamicZones.ConfigFile = filepath.Join(t.TempDir(), "missing", "dynamic.yaml")

	var released bool
	var releaseErr error
	testHookSignalRecordTaken = func() { released, releaseErr = zd.releaseSignal(owner) }
	t.Cleanup(func() { testHookSignalRecordTaken = nil })
	if _, err := conf.RemoveDynamicZone(z, false); err == nil || !strings.Contains(err.Error(), "will reappear on restart") {
		t.Fatalf("the delete with a failed config rewrite returned %v", err)
	}
	if released || releaseErr == nil {
		t.Errorf("a release during the removal returned released=%v, error %v; the failed removal put the record back", released, releaseErr)
	}
	if _, ok, err := kdb.GetTransportSignalStored(z, owner); err != nil || !ok {
		t.Errorf("the failed removal left no record at %s (error %v)", owner, err)
	}
}

// When the record cannot be put back either, the error says so: after the
// restart the pass takes the zone file's signal for the operator's.
func TestADeleteWhoseRecordCannotBePutBackSaysSo(t *testing.T) {
	conf, kdb, zd := removalFixture(t)
	conf.DynamicZones.ConfigFile = filepath.Join(t.TempDir(), "missing", "dynamic.yaml")
	if _, err := kdb.DB.Exec(`CREATE TRIGGER refuse_insert BEFORE INSERT ON TransportSignalStored
BEGIN SELECT RAISE(ABORT, 'insert refused by the test'); END`); err != nil {
		t.Fatal(err)
	}
	_, err := conf.RemoveDynamicZone(zd.ZoneName, false)
	if err == nil || !strings.Contains(err.Error(), "will reappear on restart") || !strings.Contains(err.Error(), "could not be put back") {
		t.Fatalf("the delete whose record could not be put back returned %v", err)
	}
}

// The removed zone's own signal pass, starting after the delete (a first
// load still running, say), records nothing: a record written after the
// delete would outlive the zone.
func TestARemovedZonesSignalPassRecordsNothing(t *testing.T) {
	conf, kdb, zd := removalFixture(t)
	if _, err := conf.RemoveDynamicZone(zd.ZoneName, false); err != nil {
		t.Fatalf("RemoveDynamicZone: %v", err)
	}
	sconf := &Config{}
	sconf.Service.Transport.Type = "svcb"
	sconf.Service.Transport.Signal = "dot:50"
	sconf.Service.Identities = []string{"ns1." + zd.ZoneName}
	sconf.Listeners.Addresses = []string{"127.0.0.1:53"}
	Zones.Set(zd.ZoneName, zd) // the pass reads Zones to find an identity's home
	if err := zd.CreateTransportSignalRRs(sconf); err != nil {
		t.Fatal(err)
	}
	if n := storedSignalRows(t, kdb, zd.ZoneName); n != 0 {
		t.Errorf("the removed zone's pass recorded a stored signal (%d rows)", n)
	}
}

// An add of the same name waits for the removal (templateApplyMu, which an
// add holds until the zone is in Zones): the removal holds it throughout, so
// it cannot drop the records of the zone that add creates. The removal
// starts while the test holds templateApplyMu, as an add would, and reaches
// the lock before the test checks that the zone is still there. Once the
// test lets go, the lock is checked again from inside the removal, where
// its records have been taken: it must be held.
func TestADeleteHoldsOffAnAddOfTheSameName(t *testing.T) {
	conf, _, zd := removalFixture(t)
	reached := make(chan struct{})
	heldInside := false
	t.Cleanup(func() { testHookRemovalLocking, testHookSignalRecordTaken = nil, nil })
	testHookRemovalLocking = func() { close(reached) }
	testHookSignalRecordTaken = func() {
		if templateApplyMu.TryLock() {
			templateApplyMu.Unlock()
			return
		}
		heldInside = true
	}
	templateApplyMu.Lock()
	done := make(chan error, 1)
	go func() {
		_, err := conf.RemoveDynamicZone(zd.ZoneName, false)
		done <- err
	}()
	<-reached
	_, present := Zones.Get(zd.ZoneName)
	templateApplyMu.Unlock()
	if err := <-done; err != nil {
		t.Fatalf("RemoveDynamicZone: %v", err)
	}
	if !present {
		t.Fatal("the removal ran while an add held templateApplyMu")
	}
	if !heldInside {
		t.Fatal("the removal took the zone's records without holding templateApplyMu")
	}
	if _, ok := Zones.Get(zd.ZoneName); ok {
		t.Fatal("the zone is still present after the delete")
	}
}

// A signal pass on an instance that is no longer the zone's live one, one
// a modify replaced or one whose zone has been removed, records nothing:
// only the live instance is retired by a removal, and records written under
// the zone's name would pass to a zone added later under it (CodeRabbit on
// #1146).
func TestASignalPassOnAStaleInstanceRecordsNothing(t *testing.T) {
	const z = "remove.sig.example."
	const owner = "_dns.ns1." + z
	// The instance a modify replaces: the fixture's zone takes its place in
	// Zones.
	stale, sconf := signalTestZone(t, z, z+"	3600	IN	NS	ns1."+z+"\nns1."+z+"	3600	IN	A	127.0.0.1\n", "127.0.0.1:53")
	conf, kdb, zd := removalFixture(t)
	stale.KeyDB = kdb
	sconf.Service.Identities = []string{"ns1." + z}
	sconf.Service.Transport.Signal = "dot:50"

	if err := stale.CreateTransportSignalRRs(sconf); err != nil {
		t.Fatal(err)
	}
	if got, _, err := kdb.GetTransportSignalStored(z, owner); err != nil || !slices.Equal(got, []string{"d1"}) {
		t.Fatalf("the pass on the replaced instance changed the zone's record: %v (error %v)", got, err)
	}

	// And once the zone is gone.
	if _, err := conf.RemoveDynamicZone(zd.ZoneName, false); err != nil {
		t.Fatalf("RemoveDynamicZone: %v", err)
	}
	if err := stale.CreateTransportSignalRRs(sconf); err != nil {
		t.Fatal(err)
	}
	if n := storedSignalRows(t, kdb, z); n != 0 {
		t.Fatalf("the pass on an instance of the removed zone recorded a stored signal (%d rows)", n)
	}
}

// A delete whose rewrite of the dynamic config took effect but could not be
// synced to disk is a removal a crash could still undo. It is reported as
// such, not as a failed rewrite ("will reappear on restart"): the zone is
// out of Zones and out of the file, and a retry would find no zone. The
// keys are kept until the removal is on disk, and so is the record of the
// signals its zone file holds, for the zone a crash would bring back; the
// report offers the commands to delete the keys only for after that. The
// configured zone set follows the file, which no longer names the zone.
func TestADeleteNotSyncedToDiskIsReportedWithItsKeysKept(t *testing.T) {
	conf, kdb, zd := removalFixture(t)
	z := zd.ZoneName
	fixtureActivePair(t, kdb, z)
	generateSig0Key(t, kdb, z, Sig0StateActive)
	// With a space and an apostrophe in the path, which the command to
	// remove the zone file quotes for the shell, as it does whatever
	// TMPDIR holds.
	dir := filepath.Join(t.TempDir(), "zone's dir")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	conf.DynamicZones.ConfigFile = filepath.Join(dir, "dynamic.yaml")
	conf.DynamicZones.ZoneDirectory = dir
	// The file names the zone, as it does once the zone is added, so that
	// its not naming it after the delete tells that the rewrite took effect.
	if err := conf.writeDynamicConfigFile([]ZoneConf{zoneDataToZoneConf(zd, dir)}); err != nil {
		t.Fatal(err)
	}
	zoneFile := filepath.Join(dir, z+"zone")
	if err := os.WriteFile(zoneFile, []byte(z+" 3600 IN SOA . . 1 2 3 4 5\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	prev := syncDynamicConfigDir
	syncDynamicConfigDir = func(string) error { return errors.New("sync refused by the test") }
	t.Cleanup(func() { syncDynamicConfigDir = prev })
	signalConfiguredZones.Store(&map[string]bool{z: true})
	t.Cleanup(func() { signalConfiguredZones.Store(nil) })

	r, err := conf.RemoveDynamicZone(z, false)
	if err != nil {
		t.Fatalf("a delete whose removal is not on disk returned an error, not a report: %v", err)
	}
	if r == nil || r.NotSynced == "" {
		t.Fatalf("the report does not say the removal is not on disk: %+v", r)
	}
	if _, back := Zones.Get(z); back {
		t.Error("the zone is still in Zones")
	}
	cf, err := conf.loadDynamicConfigFile()
	if err != nil {
		t.Fatalf("reading the dynamic config file: %v", err)
	}
	for _, zc := range cf.Zones {
		if zc.Name == z {
			t.Error("the dynamic config file still names the zone")
		}
	}
	if n := countRows(t, kdb, "DnssecKeyStore", "zonename", z); n != 2 {
		t.Errorf("%d DNSSEC keys left, want the 2 kept", n)
	}
	if n := countRows(t, kdb, "Sig0KeyStore", "zonename", z); n != 1 {
		t.Errorf("%d SIG(0) keys left, want the 1 kept", n)
	}
	if n := storedSignalRows(t, kdb, z); n != 1 {
		t.Errorf("the zone has %d stored-signal rows, want its record put back", n)
	}
	// The refresh confirmation goes, as on the synced path: a later add of
	// the name that loads the kept zone file would take it at the same
	// serial, and a zone a crash brings back starts a fresh budget.
	if _, ok, err := kdb.GetZoneRefreshState(z); err != nil || ok {
		t.Errorf("the refresh confirmation outlived the delete (present %v, error %v)", ok, err)
	}
	msg := r.Msg()
	for _, want := range []string{
		"zone " + z + " deleted, but a crash could bring it back",
		"must stay until the removal is on disk",
	} {
		if !strings.Contains(msg, want) {
			t.Errorf("the report lacks %q:\n%s", want, msg)
		}
	}
	// The later rewrite does not delete the keys, so the report gives the
	// commands, after the steps they must wait for: a synced rewrite, which
	// the log tells, and the zone still gone.
	if !strings.Contains(msg, `logs "wrote dynamic config file"`) {
		t.Errorf("the report does not say how to tell that the removal is on disk:\n%s", msg)
	}
	after := strings.Index(msg, "unless zone "+z+" has been added again")
	if cmd := strings.Index(msg, "  keystore dnssec clear --zone "+z+" --force"); after < 0 || cmd < after {
		t.Errorf("the report lacks the commands to delete the keys once the removal is on disk, or offers them before that:\n%s", msg)
	}
	// The zone file is kept with the keys, for the zone a crash brings
	// back, and goes with them: a later add of the name would load it.
	if _, err := os.Stat(zoneFile); err != nil {
		t.Errorf("the zone file was not kept: %v", err)
	}
	if !slices.Equal(r.ZoneFiles, []string{zoneFile}) {
		t.Errorf("the report names the zone files %q, want %q", r.ZoneFiles, zoneFile)
	}
	if cmd := strings.Index(msg, "  rm -- "+shellWord(zoneFile)); after < 0 || cmd < after {
		t.Errorf("the report lacks the command to remove the zone file once the removal is on disk, or offers it before that:\n%s", msg)
	}
	if strings.Contains(msg, "reappear") || len(r.Warnings()) != 0 {
		t.Errorf("the report overstates it: %s %q", msg, r.Warnings())
	}
	if names := signalConfiguredZones.Load(); names == nil || (*names)[z] {
		t.Error("the configured zone set still counts the zone the file no longer names")
	}
}

// A write of the zone's file that is under way when the zone is deleted
// does not put the file back. An API-managed primary's update writes its
// file after the client has its answer and outside zd.mu, so a delete can
// run in between; a later add of the name would load the file put back,
// and after a re-add the write would replace the new zone's file
// (CodeRabbit on #1188, zone_updater.go:489).
func TestAZoneFileWriteDuringADeleteDoesNotPutTheFileBack(t *testing.T) {
	conf, _, zd := removalFixture(t)
	zd.Zonefile = filepath.Join(t.TempDir(), "remove.sig.example.zone")
	if _, err := zd.WriteZone(true, true); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(zd.Zonefile); err != nil {
		t.Fatalf("the zone file was not written: %v", err)
	}
	t.Cleanup(func() { testHookZoneFileWriting = nil })
	testHookZoneFileWriting = func() {
		testHookZoneFileWriting = nil
		if _, err := conf.RemoveDynamicZone(zd.ZoneName, false); err != nil {
			t.Errorf("RemoveDynamicZone: %v", err)
		}
		if _, err := os.Stat(zd.Zonefile); !os.IsNotExist(err) {
			t.Errorf("the delete did not remove the zone file: %v", err)
		}
	}
	if _, err := zd.WriteZone(true, true); !errors.Is(err, errZoneFileOfRemovedZone) {
		t.Errorf("the write under way during the delete returned %v, want it refused", err)
	}
	if _, err := os.Stat(zd.Zonefile); !os.IsNotExist(err) {
		t.Errorf("the write put the deleted zone's file back: %v", err)
	}
}

// A delete waits for a write of the zone's file that has passed that check
// and is renaming the file into place: leaveZones marks the zone under the
// write's zoneFileMu, so the delete removes the file after the rename, and
// no write renames one after the delete has removed it.
func TestADeleteWaitsForAZoneFileRenameUnderWay(t *testing.T) {
	conf, _, zd := removalFixture(t)
	zd.Zonefile = filepath.Join(t.TempDir(), "remove.sig.example.zone")
	removed := make(chan error, 1)
	// The wait is timed from the delete's arrival at the lock, not from
	// the start of a goroutine that may not have run yet.
	atLock := make(chan struct{}, 1)
	t.Cleanup(func() {
		testHookZoneFileRenamed = nil
		testHookLeaveZonesLocking = nil
	})
	testHookLeaveZonesLocking = func() {
		select {
		case atLock <- struct{}{}:
		default:
		}
	}
	// Set by the rename hook, which runs on this goroutine, in WriteZone.
	started := false
	testHookZoneFileRenamed = func() {
		testHookZoneFileRenamed = nil
		started = true
		go func() {
			_, err := conf.RemoveDynamicZone(zd.ZoneName, false)
			removed <- err
		}()
		select {
		case <-atLock:
		case <-time.After(10 * time.Second):
			t.Error("the delete did not reach the zone file lock")
			return
		}
		select {
		case err := <-removed:
			removed <- err
			t.Error("the delete finished while a write of the zone's file was renaming it into place")
		case <-time.After(200 * time.Millisecond):
		}
	}
	_, werr := zd.WriteZone(true, true)
	if !started {
		t.Fatalf("the write did not reach the rename hook (error %v)", werr)
	}
	// The delete is joined before either is reported: one still running
	// would use the hooks and the fixture while the cleanup takes them
	// apart.
	select {
	case err := <-removed:
		if err != nil {
			t.Errorf("RemoveDynamicZone: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the delete did not finish")
	}
	if werr != nil {
		t.Fatalf("the write: %v", werr)
	}
	if _, err := os.Stat(zd.Zonefile); !os.IsNotExist(err) {
		t.Errorf("the zone file outlived the delete: %v", err)
	}
}

// A parent DS TTL observation that looked the zone up before its delete
// and records the TTL after it does not put the deleted ZoneData back in
// Zones. Its republish did: the zone was served again, out of the dynamic
// config, and unsigned, as a removed ZoneData gets no keys (found while
// answering CodeRabbit on #1188, v2/zone_mutation.go:1503).
func TestADSTTLObservationAfterADeleteDoesNotBringTheZoneBack(t *testing.T) {
	conf, _, zd := removalFixture(t)
	z := zd.ZoneName
	t.Cleanup(func() { testHookParentDSTTLLookedUp = nil })
	testHookParentDSTTLLookedUp = func() {
		testHookParentDSTTLLookedUp = nil
		if _, err := conf.RemoveDynamicZone(z, false); err != nil {
			t.Errorf("RemoveDynamicZone: %v", err)
		}
	}
	ds := &dns.DS{Hdr: dns.RR_Header{Name: z, Rrtype: dns.TypeDS, Class: dns.ClassINET, Ttl: 7200},
		KeyTag: 12345, Algorithm: dns.ECDSAP256SHA256, DigestType: dns.SHA256, Digest: strings.Repeat("ab", 32)}
	recordParentDSTTLObservation(z, nil, []dns.RR{ds})
	if testHookParentDSTTLLookedUp != nil {
		t.Fatal("the observation did not look the zone up")
	}
	if cur, back := Zones.Get(z); back {
		t.Errorf("the DS TTL observation put the deleted zone back in Zones (the deleted instance: %v)", cur == zd)
	}
}

// A synced delete syncs the directory of each zone file it removes, so
// that the unlink is on disk: until then a crash can bring the file back,
// which the dynamic config no longer names, and a later add of the name
// loads it. A directory that could not be synced is reported with the
// files it held, and the commands that remove them should they come
// back, not as a clean removal. The delete still answers success, after
// its verdict, which comes first. The lines it adds, the commands aside,
// are at most 72 characters (CodeRabbit on #1188, dynamic_zones.go:1675).
func TestADeleteSyncsTheDirectoryOfTheZoneFilesItRemoves(t *testing.T) {
	for _, tc := range []struct {
		name string
		fail bool
	}{{"synced", false}, {"not synced", true}} {
		t.Run(tc.name, func(t *testing.T) {
			conf, _, zd := removalFixture(t)
			dir := t.TempDir()
			zd.Zonefile = filepath.Join(dir, "remove.sig.example.zone")
			if err := os.WriteFile(zd.Zonefile, []byte(zd.ZoneName+" 3600 IN SOA . . 1 2 3 4 5\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			var synced []string
			prev := syncRemovedZoneFileDir
			t.Cleanup(func() { syncRemovedZoneFileDir = prev })
			syncRemovedZoneFileDir = func(d string) error {
				synced = append(synced, d)
				if tc.fail {
					return errors.New("sync refused by the test")
				}
				return prev(d)
			}

			r, err := conf.RemoveDynamicZone(zd.ZoneName, false)
			if err != nil {
				t.Fatalf("the delete: %v", err)
			}
			if _, err := os.Stat(zd.Zonefile); !os.IsNotExist(err) {
				t.Errorf("the delete did not remove the zone file: %v", err)
			}
			if !slices.Equal(synced, []string{dir}) {
				t.Errorf("the delete synced the directories %q, want %q", synced, dir)
			}
			msg := r.Msg()
			if !strings.HasPrefix(msg, "zone "+zd.ZoneName+" deleted") {
				t.Errorf("the report does not start with the verdict:\n%s", msg)
			}
			if !tc.fail {
				if len(r.ZoneFilesNotSynced) != 0 || strings.Contains(msg, "not on disk") {
					t.Errorf("a synced removal is reported as not on disk (%q):\n%s", r.ZoneFilesNotSynced, msg)
				}
				return
			}
			if !slices.Equal(r.ZoneFilesNotSynced, []string{zd.Zonefile}) {
				t.Errorf("the report names the zone files %q, want %q", r.ZoneFilesNotSynced, zd.Zonefile)
			}
			for _, want := range []string{
				"zone file removal not on disk; a crash can bring it back",
				"  rm -- " + shellWord(zd.Zonefile),
			} {
				if !strings.Contains(msg, want) {
					t.Errorf("the report lacks %q:\n%s", want, msg)
				}
			}
			if len(r.Warnings()) != 0 {
				t.Errorf("the report warns: %q", r.Warnings())
			}
			for _, l := range r.notSyncedFileLines() {
				if len(l) > 72 && !strings.HasPrefix(l, "  rm -- ") {
					t.Errorf("a line over 72 characters: %q", l)
				}
			}
		})
	}
}
