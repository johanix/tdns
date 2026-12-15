/*
 * A publish over the snapshot its working set was copied from compares the
 * names staged since, not the whole zone (changedNamesLocked). These hold that
 * the IXFR link comes out as it would from comparing the whole zone.
 */
package tdns

import (
	"maps"
	"reflect"
	"slices"
	"testing"

	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

// lastLinkIsTheWholeCompare compares the newest IXFR link with the difference
// between every name of old and of what is served now.
func lastLinkIsTheWholeCompare(t *testing.T, zd *ZoneData, old *zoneSnapshot) {
	t.Helper()
	now := zd.publishedSnapshot()
	if now == old || len(now.IxfrChain) == 0 {
		t.Fatalf("no new version with a delta: serial %d, %d links", now.Serial, len(now.IxfrChain))
	}
	link := now.IxfrChain[len(now.IxfrChain)-1]
	removed, added, records := computeZoneDelta(zd.ZoneName, old.Data, now.Data)
	if link.FromSerial != old.Serial || link.Records != records ||
		!reflect.DeepEqual(link.Removed, removed) || !reflect.DeepEqual(link.Added, added) {
		t.Fatalf("link %d-%d, %d records: -%v +%v\nwhole compare, %d records: -%v +%v",
			link.FromSerial, link.ToSerial, link.Records, link.Removed, link.Added, records, removed, added)
	}
}

func TestPublishComparesTheStagedNames(t *testing.T) {
	zd := loadIxfrTestZone(t, basicZone)
	set := func(name, text string) core.RRset {
		rr := mustRR(t, text)
		return core.RRset{Name: name, Class: dns.ClassINET, RRtype: rr.Header().Rrtype, RRs: []dns.RR{rr}}
	}
	const a, b, c = "a.example.test.", "b.example.test.", "c.example.test."
	steps := []struct {
		what  string
		stage func()
		names []string
	}{
		{"new names", func() {
			zd.stageRRsetLocked(a, set(a, a+" 60 IN A 192.0.2.1"))
			zd.stageRRsetLocked(b, set(b, b+" 60 IN A 192.0.2.2"))
		}, []string{a, b}},
		{"another type at a name", func() {
			zd.stageRRsetLocked(a, set(a, a+` 60 IN TXT "x"`))
		}, []string{a}},
		{"an RRset deleted", func() { zd.stageDeleteLocked(a, dns.TypeTXT) }, []string{a}},
		{"an owner replaced", func() {
			od := NewOwnerData(c)
			od.RRtypes.Set(dns.TypeA, set(c, c+" 60 IN A 192.0.2.3"))
			zd.stageOwnerReplaceLocked(c, od)
		}, []string{c}},
		{"a name deleted, spelled in capitals", func() { zd.stageOwnerDeleteLocked("B.example.test.") }, []string{b}},
	}
	for _, step := range steps {
		zd.mu.Lock()
		zd.ensureWorkingSet()
		step.stage()
		old := zd.publishedSnapshot()
		names := slices.Sorted(maps.Keys(zd.changedNamesLocked(old)))
		zd.publishLocked(zd.generation.Load())
		zd.mu.Unlock()
		if !slices.Equal(names, step.names) {
			t.Fatalf("%s: names to compare %v, want %v", step.what, names, step.names)
		}
		lastLinkIsTheWholeCompare(t, zd, old)
	}
}

// Signing and the NSEC chain write names nobody asked to change.
func TestPublishComparesTheStagedNamesOnASignedZone(t *testing.T) {
	kdb := newTestKeyDB(t)
	zd := signingTestZone(t, kdb)
	for _, s := range []struct{ verb, rr string }{
		{VerbAddRR, "bravo.inv.example. 3600 IN A 10.0.0.2"},
		{VerbAddRR, `alpha.inv.example. 3600 IN TXT "x"`},
		{VerbDelRR, "bravo.inv.example. 3600 IN A 10.0.0.2"},
		{VerbDelRR, "charlie.inv.example. 3600 IN A 10.0.0.3"},
	} {
		old := zd.publishedSnapshot()
		applyRR(t, zd, kdb, s.verb, s.rr)
		lastLinkIsTheWholeCompare(t, zd, old)
	}
}

// The staged names say nothing about a snapshot the working set was not copied
// from: the publish then compares every name.
func TestPublishComparesEveryNameAfterTheSnapshotChanged(t *testing.T) {
	zd := loadIxfrTestZone(t, basicZone)
	zd.mu.Lock()
	zd.ensureWorkingSet()
	stageAddA(t, zd, "one.example.test.", "192.0.2.11")(zd)
	zd.mu.Unlock()

	zd.InstallInitialSnapshot()
	old := zd.publishedSnapshot()

	zd.mu.Lock()
	names := zd.changedNamesLocked(old)
	zd.publishLocked(zd.generation.Load())
	zd.mu.Unlock()
	if names != nil {
		t.Fatalf("names to compare %v over a snapshot the working set is not a copy of", names)
	}
	lastLinkIsTheWholeCompare(t, zd, old)
}
