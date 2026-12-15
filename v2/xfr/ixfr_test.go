package xfr

import (
	"context"
	"net"
	"strings"
	"testing"

	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

const testZone = "example."

func testRRs(t testing.TB, text ...string) []dns.RR {
	t.Helper()
	var out []dns.RR
	for _, s := range text {
		rr, err := dns.NewRR(s)
		if err != nil {
			t.Fatalf("%q: %v", s, err)
		}
		out = append(out, rr)
	}
	return out
}

func testSOA(serial uint32) string {
	rr := &dns.SOA{Hdr: dns.RR_Header{Name: testZone, Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: 300},
		Ns: "ns.example.", Mbox: "host.example.", Serial: serial, Refresh: 3600, Retry: 600, Expire: 86400, Minttl: 300}
	return rr.String()
}

func testData(t testing.TB, rrs []dns.RR) *core.NameMap[OwnerData] {
	t.Helper()
	z := &Zone{ZoneName: testZone, ZoneStore: MapZone, Data: core.NewNameMap[OwnerData]()}
	seen := false
	for _, rr := range rrs {
		seen = z.SortFunc(rr, seen)
	}
	return z.Data
}

func testSnapshot(t testing.TB, serial uint32, text ...string) *Snapshot {
	t.Helper()
	data := SnapshotData(testData(t, testRRs(t, append([]string{testSOA(serial)}, text...)...)))
	apex := data[testZone]
	return &Snapshot{Serial: serial, SOA: SOAFromApex(serial, apex), Apex: apex, Data: data}
}

// The transfer out sends an RRset's records before its signatures, so a delta
// that takes away the last of both must not lose the signatures to the first.
func TestApplyIxfrRemovesSignedRRsetsInEitherOrder(t *testing.T) {
	const (
		ns      = "example. 60 IN NS ns.example."
		a       = "www.example. 60 IN A 192.0.2.1"
		sigA    = "www.example. 60 IN RRSIG A 13 2 60 20270101000000 20260101000000 1 example. AAAA"
		txt     = `www.example. 60 IN TXT "stays"`
		goneA   = "gone.example. 60 IN A 192.0.2.2"
		goneSig = "gone.example. 60 IN RRSIG A 13 2 60 20270101000000 20260101000000 1 example. BBBB"
		nsec    = "gone.example. 60 IN NSEC www.example. A RRSIG NSEC"
		nsecSig = "gone.example. 60 IN RRSIG NSEC 13 2 60 20270101000000 20260101000000 1 example. CCCC"
	)
	base := testSnapshot(t, 7, ns, a, sigA, txt, goneA, goneSig, nsec, nsecSig)
	for what, removed := range map[string][]string{
		"records first":    {a, sigA, goneA, goneSig, nsec, nsecSig},
		"signatures first": {sigA, a, goneSig, goneA, nsecSig, nsec},
		"NSEC goes last":   {a, sigA, nsec, nsecSig, goneA, goneSig},
		"NSEC before its signature, sets in order": {sigA, a, goneSig, goneA, nsec, nsecSig},
	} {
		t.Run(what, func(t *testing.T) {
			stream := append([]string{testSOA(8), testSOA(7)}, removed...)
			stream = append(stream, testSOA(8), testSOA(8))
			delta, err := ApplyIxfr(testZone, base, testRRs(t, stream...), 7)
			if err != nil {
				t.Fatalf("apply: %v", err)
			}
			if _, ok := delta.Data.Get("gone.example."); ok {
				t.Error("gone.example. is still there")
			}
			www, ok := delta.Data.Get("www.example.")
			if !ok {
				t.Fatal("www.example. is gone")
			}
			if _, ok := www.RRtypes.Get(dns.TypeA); ok {
				t.Error("the emptied A RRset is still there")
			}
			if _, ok := www.RRtypes.Get(dns.TypeTXT); !ok {
				t.Error("the TXT RRset is gone")
			}
		})
	}

	// A delete that matches nothing is still refused, the RRset emptied or not.
	other := "www.example. 60 IN RRSIG A 13 2 60 20270101000000 20260101000000 2 example. DDDD"
	stream := testRRs(t, testSOA(8), testSOA(7), a, other, testSOA(8), testSOA(8))
	if _, err := ApplyIxfr(testZone, base, stream, 7); err == nil {
		t.Error("a delete of a signature we do not hold was applied")
	}
}

// The new version's SOA TTL is the bookend's, as after an AXFR; the owner keeps
// the spelling held.
func TestApplyIxfrKeepsTheTransferredSOATTL(t *testing.T) {
	base := testSnapshot(t, 7, "example. 60 IN NS ns.example.")
	bookend := testRRs(t, testSOA(8))[0]
	bookend.Header().Ttl = 600
	bookend.Header().Name = "EXAMPLE."
	stream := []dns.RR{bookend, testRRs(t, testSOA(7))[0], bookend, bookend}
	delta, err := ApplyIxfr(testZone, base, stream, 7)
	if err != nil {
		t.Fatal(err)
	}
	apex, _ := delta.Data.Get(testZone)
	soa := apex.RRtypes.GetOnlyRRSet(dns.TypeSOA).RRs[0].(*dns.SOA)
	if soa.Serial != 8 || soa.Hdr.Ttl != 600 || soa.Hdr.Name != testZone {
		t.Errorf("apex SOA %s %d serial %d, want %s 600 serial 8", soa.Hdr.Name, soa.Hdr.Ttl, soa.Serial, testZone)
	}
}

// A serial that two retained versions had does not say which of them the client
// holds.
func TestDeltaStepsRefusesAnAmbiguousStart(t *testing.T) {
	serials := []uint32{0, 1610612736, 3221225472, 0, 1}
	soa := func(serial uint32) *dns.SOA { return testRRs(t, testSOA(serial))[0].(*dns.SOA) }
	snap := &Snapshot{Serial: 1}
	for i := 1; i < len(serials); i++ {
		snap.IxfrChain = append(snap.IxfrChain, Ixfr{FromSerial: serials[i-1], ToSerial: serials[i],
			FromSOA: soa(serials[i-1]), ToSOA: soa(serials[i])})
	}
	if steps, ok := DeltaSteps(snap, 0); ok {
		t.Errorf("serial 0, held by two versions, got %d steps", len(steps))
	}
	if steps, ok := DeltaSteps(snap, 1610612736); !ok || len(steps) != 3 {
		t.Errorf("a serial held once: %d steps, %v; want 3", len(steps), ok)
	}
}

// Trimming the history must not make a serial that was used before look as if
// it had been used once.
func TestTrimmedHistoryDoesNotServeAReusedSerial(t *testing.T) {
	serials := []uint32{0, 1610612736, 3221225472, 0, 1}
	soa := func(serial uint32) *dns.SOA { return testRRs(t, testSOA(serial))[0].(*dns.SOA) }
	var chain []Ixfr
	for i := 1; i < len(serials); i++ {
		chain = appendDelta(testZone, chain, Ixfr{FromSerial: serials[i-1], ToSerial: serials[i],
			FromSOA: soa(serials[i-1]), ToSOA: soa(serials[i])}, IxfrLimits{Records: 100, Deltas: 3})
	}
	snap := &Snapshot{Serial: 1, IxfrChain: chain}
	if steps, ok := DeltaSteps(snap, 0); ok {
		t.Errorf("serial 0, whose first version is no longer kept, got %d steps", len(steps))
	}
	if steps, ok := DeltaSteps(snap, 1610612736); !ok || len(steps) != 3 {
		t.Errorf("a serial used once: %d steps, %v; want 3", len(steps), ok)
	}
}

// tcpUpstream serves h over TCP, as a primary.
func tcpUpstream(t *testing.T, h dns.HandlerFunc) PeerConf {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	started := make(chan struct{})
	srv := &dns.Server{Listener: l, Handler: h, NotifyStartedFunc: func() { close(started) }}
	go func() { _ = srv.ActivateAndServe() }()
	<-started
	t.Cleanup(func() { _ = srv.Shutdown() })
	return PeerConf{Addr: l.Addr().String(), Key: NOKEY}
}

// ixfrAnswer asks a primary that answers with msgs for the changes since serial.
func ixfrAnswer(t *testing.T, serial uint32, msgs ...[]dns.RR) (IxfrOutcome, []dns.RR, error) {
	t.Helper()
	up := tcpUpstream(t, func(w dns.ResponseWriter, r *dns.Msg) {
		for _, rrs := range msgs {
			m := new(dns.Msg)
			m.SetReply(r)
			m.Authoritative = true
			m.Answer = rrs
			_ = w.WriteMsg(m)
		}
	})
	return (&Zone{ZoneName: testZone}).IxfrIn(context.Background(), up, serial, Inbound{})
}

// The library ends an AXFR at any SOA: a stream that does not close with the SOA
// it opened with is not the zone.
func TestAxfrInChecksTheClosingSOA(t *testing.T) {
	axfr := func(msgs ...[]dns.RR) error {
		up := tcpUpstream(t, func(w dns.ResponseWriter, r *dns.Msg) {
			for _, rrs := range msgs {
				m := new(dns.Msg)
				m.SetReply(r)
				m.Authoritative = true
				m.Answer = rrs
				_ = w.WriteMsg(m)
			}
		})
		_, _, err := (&Zone{ZoneName: testZone}).AxfrIn(context.Background(), up, Inbound{})
		return err
	}
	const ns = "example. 60 IN NS ns.example."
	opening := testRRs(t, testSOA(10), ns)
	for _, msgs := range [][][]dns.RR{
		{testRRs(t, testSOA(10), ns, testSOA(10))},
		{opening, testRRs(t, testSOA(10))},
	} {
		if err := axfr(msgs...); err != nil {
			t.Errorf("a whole zone in %d messages: %v", len(msgs), err)
		}
	}
	for _, msgs := range [][][]dns.RR{
		{testRRs(t, testSOA(10), ns, testSOA(11))},
		{opening, testRRs(t, testSOA(11))},
	} {
		if err := axfr(msgs...); err == nil || !strings.Contains(err.Error(), "closing SOA") {
			t.Errorf("another serial at the end, in %d messages: %v", len(msgs), err)
		}
	}
	other := strings.Replace(testSOA(10), "host.example.", "other.example.", 1)
	if err := axfr(testRRs(t, testSOA(10), ns, other)); err == nil || !strings.Contains(err.Error(), "closing SOA") {
		t.Errorf("the same serial with other data at the end: %v", err)
	}
}

// The SOA that closes an IXFR reply, a whole zone or differences, is the one
// that opened it.
func TestIxfrInChecksTheClosingSOA(t *testing.T) {
	const ns = "example. 60 IN NS ns.example."
	other := strings.Replace(testSOA(10), "host.example.", "other.example.", 1)
	if outcome, _, err := ixfrAnswer(t, 9, testRRs(t, testSOA(10), ns, other)); err == nil || !strings.Contains(err.Error(), "closing SOA") {
		t.Errorf("a whole zone with other data at the end: %s, %v", outcome, err)
	}
	stream := testRRs(t, testSOA(10), testSOA(9), testSOA(10), other)
	if _, err := ApplyIxfr(testZone, testSnapshot(t, 9, ns), stream, 9); err == nil {
		t.Error("differences with other data in the closing SOA were applied")
	}
}

// Across a serial wrap the library stops after the first message: an opening SOA
// alone is not "up to date" when its serial is newer.
func TestIxfrInASingleNewerSOAIsNotUpToDate(t *testing.T) {
	if outcome, _, err := ixfrAnswer(t, 4294967295, testRRs(t, testSOA(0))); err == nil {
		t.Errorf("serial 0 after 4294967295: %s", outcome)
	}
	for _, serial := range []uint32{7, 6} {
		if outcome, _, err := ixfrAnswer(t, 7, testRRs(t, testSOA(serial))); err != nil || outcome != IxfrUpToDate {
			t.Errorf("serial %d when we hold 7: %s, %v; want up to date", serial, outcome, err)
		}
	}
}

// Across a serial wrap the library stops after the first message of a whole
// zone, without an error: what came is not the zone.
func TestIxfrInATruncatedFullZoneIsRefused(t *testing.T) {
	soa := testRRs(t, testSOA(0))[0]
	first := []dns.RR{soa, testRRs(t, "example. 60 IN NS ns.example.")[0]}
	rest := []dns.RR{testRRs(t, "www.example. 60 IN A 192.0.2.1")[0], soa}
	up := tcpUpstream(t, func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		m.Authoritative = true
		m.Answer = first
		_ = w.WriteMsg(m)
		_ = w.Close() // the rest never comes
	})
	if outcome, rrs, err := (&Zone{ZoneName: testZone}).IxfrIn(context.Background(), up, 4294967295, Inbound{}); err == nil {
		t.Errorf("a truncated transfer was taken: %s, %d RRs", outcome, len(rrs))
	}
	if outcome, _, err := ixfrAnswer(t, 4294967295, append(append([]dns.RR(nil), first...), rest...)); err != nil || outcome != IxfrFullZone {
		t.Errorf("a whole zone in one message: %s, %v", outcome, err)
	}
}

// recordsIn counts every record of data the slow way: every RR, RRSIG and
// NSEC of every owner.
func recordsIn(data *core.NameMap[OwnerData]) int {
	n := 0
	data.IterCb(func(_ string, od OwnerData) {
		for _, t := range od.RRtypes.Keys() {
			rs := od.RRtypes.GetOnlyRRSet(t)
			n += len(rs.RRs) + len(rs.RRSIGs)
		}
		n += len(od.NSEC.RRs) + len(od.NSEC.RRSIGs)
	})
	return n
}

// An applied delta says what it took out and put in, so a caller that knows
// the base's record count knows the new version's without walking it: the
// bracket SOAs are in neither, and a record replaced is one out and one in.
func TestApplyIxfrCountsTheChange(t *testing.T) {
	const (
		ns  = "example. 60 IN NS ns.example."
		a   = "www.example. 60 IN A 192.0.2.1"
		b   = "www.example. 60 IN A 192.0.2.2"
		txt = `www.example. 60 IN TXT "new"`
	)
	base := testSnapshot(t, 7, ns, a) // 3 records, the SOA included
	// 7 to 8 replaces a with b; 8 to 9 adds txt.
	stream := testRRs(t, testSOA(9),
		testSOA(7), a, testSOA(8), b,
		testSOA(8), testSOA(9), txt,
		testSOA(9))
	delta, err := ApplyIxfr(testZone, base, stream, 7)
	if err != nil {
		t.Fatal(err)
	}
	if delta.Removed != 1 || delta.Added != 2 {
		t.Errorf("removed %d, added %d; want 1 and 2", delta.Removed, delta.Added)
	}
	if got, want := recordsIn(delta.Data), 3-delta.Removed+delta.Added; got != want {
		t.Errorf("the new version holds %d records, the base's 3 moved by the delta is %d", got, want)
	}
}

// A delete that empties an RRset, or an owner, takes the signatures over it
// along even when the delta does not delete them, and the count says so: the
// new version still holds the base's records moved by Removed and Added.
func TestApplyIxfrCountsTheSignaturesItDrops(t *testing.T) {
	const (
		ns      = "example. 60 IN NS ns.example."
		a       = "www.example. 60 IN A 192.0.2.1"
		aSig    = "www.example. 60 IN RRSIG A 13 2 60 20270101000000 20261201000000 12345 example. AAAA"
		nsec    = "gone.example. 60 IN NSEC www.example. NSEC RRSIG"
		nsecSig = "gone.example. 60 IN RRSIG NSEC 13 2 60 20270101000000 20261201000000 12345 example. AAAA"
	)
	base := testSnapshot(t, 7, ns, a, aSig, nsec, nsecSig) // 6 records, the SOA included
	held := core.NewNameMap[OwnerData]()
	for name, od := range base.Data {
		held.Set(name, *od)
	}
	if got := recordsIn(held); got != 6 {
		t.Fatalf("the base holds %d records, want 6", got)
	}
	// 7 to 8 deletes the A and the NSEC, and neither signature.
	stream := testRRs(t, testSOA(8),
		testSOA(7), a, nsec, testSOA(8),
		testSOA(8))
	delta, err := ApplyIxfr(testZone, base, stream, 7)
	if err != nil {
		t.Fatal(err)
	}
	if delta.Removed != 4 || delta.Added != 0 || delta.Dropped != 2 {
		t.Errorf("removed %d, added %d, dropped %d; want 4 (two records, two signatures), 0 and 2 (the signatures)",
			delta.Removed, delta.Added, delta.Dropped)
	}
	if got, want := recordsIn(delta.Data), 6-delta.Removed+delta.Added; got != want {
		t.Errorf("the new version holds %d records, the base's 6 moved by the delta is %d", got, want)
	}
}

// With a list of changed names only those are compared; without one, all are.
func TestComputeChangedDelta(t *testing.T) {
	const (
		ns   = "example. 60 IN NS ns.example."
		kept = "kept.example. 60 IN A 192.0.2.1"
		old  = "a.example. 60 IN A 192.0.2.2"
		now  = "a.example. 60 IN A 192.0.2.3"
		gone = "gone.example. 60 IN A 192.0.2.4"
		born = "born.example. 60 IN A 192.0.2.5"
	)
	before := testSnapshot(t, 7, ns, kept, old, gone).Data
	after := testSnapshot(t, 8, ns, kept, now, born).Data
	count := func(changed map[string]bool) (int, int, int) {
		removed, added, records, complete := ComputeChangedDelta(testZone, before, after, changed, -1)
		if !complete {
			t.Fatal("not complete without a limit")
		}
		return len(removed), len(added), records
	}
	check := func(what string, changed map[string]bool, removed, added, records int) {
		t.Helper()
		if r, a, n := count(changed); r != removed || a != added || n != records {
			t.Errorf("%s: %d removed, %d added, %d records; want %d, %d, %d", what, r, a, n, removed, added, records)
		}
	}
	check("no list", nil, 2, 2, 4)
	check("the names that differ", map[string]bool{"a.example.": true, "gone.example.": true, "born.example.": true}, 2, 2, 4)
	// A name listed for nothing, or in neither version, adds nothing; a name
	// left off the list is not looked at.
	check("one name of three, and two that do not differ",
		map[string]bool{"gone.example.": true, "kept.example.": true, "nowhere.example.": true}, 1, 0, 1)
	check("an empty list", map[string]bool{}, 0, 0, 0)

	if _, _, _, complete := ComputeChangedDelta(testZone, before, after,
		map[string]bool{"a.example.": true, "gone.example.": true, "born.example.": true}, 3); complete {
		t.Error("4 records are within a limit of 3")
	}
}

// The SOA is part of the version: changed under the same serial, the history that
// ends in the old one cannot be served.
func TestSOAChangeAtTheSameSerialDropsTheHistory(t *testing.T) {
	const ns = "example. 60 IN NS ns.example."
	old := testSnapshot(t, 8, ns)
	chain := []Ixfr{{FromSerial: 7, ToSerial: 8}}
	limits := IxfrLimits{Records: 100, Deltas: 3}
	if got := NextChain(testZone, chain, old, 8, old.Data, nil, limits); len(got) != 1 {
		t.Errorf("nothing changed: %d deltas, want the one", len(got))
	}
	soa := testRRs(t, testSOA(8))[0].(*dns.SOA)
	soa.Retry = 900
	data := SnapshotData(testData(t, append([]dns.RR{soa}, testRRs(t, ns)...)))
	if got := NextChain(testZone, chain, old, 8, data, nil, limits); got != nil {
		t.Errorf("another SOA at serial 8: %d deltas kept", len(got))
	}
}

func TestSOAFromAnApexWithNoRecords(t *testing.T) {
	if soa := SOAFromApex(7, &OwnerData{}); soa != nil {
		t.Errorf("got %v", soa)
	}
}
