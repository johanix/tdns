/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package tdns

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
	"github.com/mitchellh/mapstructure"
	"gopkg.in/yaml.v3"
)

// Tests for tdns#1321: the record count per zone, the zone-sizes report, and
// service.maxtransferrecords.

// withTransferCap publishes a runtime config with the cap at n for the rest
// of the test, as a reload would.
func withTransferCap(t *testing.T, n int) {
	t.Helper()
	prev := ConfLive()
	cfg := *prev
	cfg.MaxTransferRecords = n
	liveConfig.Store(&cfg)
	t.Cleanup(func() { liveConfig.Store(prev) })
}

// setTransferCap changes the cap in the middle of a test that has already
// called withTransferCap, which puts the original back.
func setTransferCap(n int) {
	cfg := *ConfLive()
	cfg.MaxTransferRecords = n
	liveConfig.Store(&cfg)
}

// keptCount is the record count of zd's published version, and whether it
// has one.
func keptCount(zd *ZoneData) (int64, bool) {
	snap := zd.publishedSnapshot()
	if snap == nil {
		return 0, false
	}
	return snap.records.n, snap.records.known
}

// walkedCount counts zd's published records the slow way, which the count
// exists so that production never does: every RR, RRSIG and NSEC of every
// owner.
func walkedCount(t *testing.T, zd *ZoneData) int64 {
	t.Helper()
	snap := zd.publishedSnapshot()
	if snap == nil {
		t.Fatal("no published snapshot to walk")
	}
	var n int64
	for _, od := range snap.Data {
		if od == nil {
			continue
		}
		for _, rrtype := range od.RRtypes.Keys() {
			rs := od.RRtypes.GetOnlyRRSet(rrtype)
			n += int64(len(rs.RRs) + len(rs.RRSIGs))
		}
		n += int64(len(od.NSEC.RRs) + len(od.NSEC.RRSIGs))
	}
	return n
}

// wantCount fails unless zd's published version is counted at want and the
// walk agrees.
func wantCount(t *testing.T, zd *ZoneData, want int64) {
	t.Helper()
	n, known := keptCount(zd)
	if !known || n != want {
		t.Fatalf("kept count %d (known %v), want %d", n, known, want)
	}
	if walked := walkedCount(t, zd); walked != want {
		t.Errorf("kept count %d, but the published zone holds %d records", n, walked)
	}
}

// scriptZone is a whole zone at serial as a transfer carries it: the SOA, the
// zone's 2+extra other records, and the SOA again. 3+extra records.
func scriptZone(t *testing.T, serial uint32, extra int) []dns.RR {
	t.Helper()
	rrs := []dns.RR{ixSOA(t, serial), mustRR(t, "example. 3600 IN NS ns.example."), ixA(t, "ns.example.", "10.0.0.1")}
	for i := range extra {
		rrs = append(rrs, ixA(t, fmt.Sprintf("h%d.example.", i), fmt.Sprintf("10.1.%d.%d", i/250, i%250+1)))
	}
	return append(rrs, ixSOA(t, serial))
}

// scriptedPrimary answers from a script rather than a zone: the SOA probe
// with serial (or REFUSED, with refuseSOA), an AXFR with axfr, an IXFR with
// ixfr, or with axfr when ixfr is nil (a whole zone in answer, as RFC 1995
// allows). It counts the transfers it is asked for, which a test of a
// transfer that must NOT happen needs.
type scriptedPrimary struct {
	mu           sync.Mutex
	serial       uint32
	axfr, ixfr   []dns.RR
	refuseSOA    bool
	axfrs, ixfrs atomic.Int32
}

func (p *scriptedPrimary) setRefuseSOA(refuse bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.refuseSOA = refuse
}

func (p *scriptedPrimary) set(serial uint32, axfr, ixfr []dns.RR) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.serial, p.axfr, p.ixfr = serial, axfr, ixfr
}

func (p *scriptedPrimary) transfers() int { return int(p.axfrs.Load() + p.ixfrs.Load()) }

func startScriptedPrimary(t *testing.T, p *scriptedPrimary) string {
	t.Helper()
	ln, pc := listenTCPAndUDP(t, "127.0.0.1:0")
	mux := dns.NewServeMux()
	mux.HandleFunc("example.", func(w dns.ResponseWriter, r *dns.Msg) {
		p.mu.Lock()
		serial, axfr, ixfr, refuseSOA := p.serial, p.axfr, p.ixfr, p.refuseSOA
		p.mu.Unlock()
		if len(r.Question) == 1 && (r.Question[0].Qtype == dns.TypeAXFR || r.Question[0].Qtype == dns.TypeIXFR) {
			body := axfr
			if r.Question[0].Qtype == dns.TypeIXFR {
				p.ixfrs.Add(1)
				if ixfr != nil {
					body = ixfr
				}
			} else {
				p.axfrs.Add(1)
			}
			// Two records a message, so that a transfer spans envelopes.
			// Buffered and filled before Out: a client that stops reading
			// strands nothing on this side.
			ch := make(chan *dns.Envelope, len(body)/2+1)
			for i := 0; i < len(body); i += 2 {
				ch <- &dns.Envelope{RR: body[i:min(i+2, len(body))]}
			}
			close(ch)
			_ = new(dns.Transfer).Out(w, r, ch)
			_ = w.Close()
			return
		}
		m := new(dns.Msg)
		if refuseSOA {
			m.SetRcode(r, dns.RcodeRefused)
			_ = w.WriteMsg(m)
			return
		}
		m.SetReply(r)
		m.Authoritative = true
		m.Answer = append(m.Answer, ixSOA(t, serial))
		_ = w.WriteMsg(m)
	})
	var started sync.WaitGroup
	started.Add(2)
	tcpSrv := &dns.Server{Listener: ln, Handler: mux, MsgAcceptFunc: MsgAcceptFunc, NotifyStartedFunc: started.Done}
	udpSrv := &dns.Server{PacketConn: pc, Handler: mux, NotifyStartedFunc: started.Done}
	go func() { _ = tcpSrv.ActivateAndServe() }()
	go func() { _ = udpSrv.ActivateAndServe() }()
	done := make(chan struct{})
	go func() { started.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("scripted primary did not start")
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = tcpSrv.ShutdownContext(ctx)
		_ = udpSrv.ShutdownContext(ctx)
	})
	return ln.Addr().String()
}

// transferReaders is how many goroutines are inside the DNS library's
// transfer reader right now.
func transferReaders() int {
	buf := make([]byte, 1<<20)
	for {
		n := runtime.Stack(buf, true)
		if n < len(buf) {
			buf = buf[:n]
			break
		}
		buf = make([]byte, 2*len(buf))
	}
	count := 0
	for _, g := range strings.Split(string(buf), "\n\n") {
		if strings.Contains(g, "dns.(*Transfer).inAxfr") || strings.Contains(g, "dns.(*Transfer).inIxfr") {
			count++
		}
	}
	return count
}

// noReaderLeft fails unless the transfer readers are back to before within
// a few seconds: a transfer stopped by the cap left none behind.
func noReaderLeft(t *testing.T, before int) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for transferReaders() > before {
		if time.Now().After(deadline) {
			t.Errorf("%d transfer reader goroutines left behind (%d before the transfer)", transferReaders()-before, before)
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// ------------------------------------------------------------ the count

func TestRecordCountPlus(t *testing.T) {
	if c := countedRecords(10).plus(-3).plus(5); !c.known || c.n != 12 {
		t.Errorf("counted 10, -3, +5: %+v, want 12", c)
	}
	if c := (recordCount{}).plus(5); c.known {
		t.Errorf("an unknown count moved by 5 became %+v; it must stay unknown", c)
	}
	var none *journalOverlay
	if d := none.recordDelta(); d != 0 {
		t.Errorf("no overlay changed the count by %d", d)
	}
	if d := (&journalOverlay{added: 3, removed: 1}).recordDelta(); d != 2 {
		t.Errorf("overlay +3 -1 = %d, want 2", d)
	}
}

// A zone file is counted as it is parsed, and a zone installed from it starts
// with that count.
// A journalled delete of the last record of an RRset the transfer signed
// takes the RRset's signatures with it (applyIxfrRemove drops the RRset
// whole), and the overlay's count loses them too. A delete that leaves the
// RRset standing leaves its signatures.
func TestJournalOverlayCountsTheSignaturesItRemoves(t *testing.T) {
	cds1, cds2 := ovCDS(t, 1), ovCDS(t, 2)
	sig := mustRR(t, "example. 3600 IN RRSIG CDS 15 1 3600 20270101000000 20261201000000 12345 example. dGVzdA==")
	count := func(data *core.NameMap[OwnerData]) int64 {
		var n int64
		for _, od := range data.Items() {
			for _, rrtype := range od.RRtypes.Keys() {
				rs := od.RRtypes.GetOnlyRRSet(rrtype)
				n += int64(len(rs.RRs) + len(rs.RRSIGs))
			}
			n += int64(len(od.NSEC.RRs) + len(od.NSEC.RRSIGs))
		}
		return n
	}
	for _, c := range []struct {
		name  string
		data  []dns.RR
		delta int64
	}{
		{"the last CDS", []dns.RR{cds1, sig}, -2},
		{"one CDS of two", []dns.RR{cds1, cds2, sig}, -1},
	} {
		t.Run(c.name, func(t *testing.T) {
			zd := &ZoneData{ZoneName: ovZone, KeyDB: newTestKeyDB(t)}
			if err := zd.KeyDB.PersistZoneDelta(ovZone, 1, 2, []core.RRset{{RRs: []dns.RR{cds1}}}, nil); err != nil {
				t.Fatalf("PersistZoneDelta: %v", err)
			}
			incoming := &ZoneData{ZoneName: ovZone, Data: core.NewNameMap[OwnerData]()}
			for _, rr := range c.data {
				if err := applyIxfrAdd(incoming.Data, rr); err != nil {
					t.Fatalf("building the transferred zone: %v", err)
				}
			}
			before := count(incoming.Data)
			zd.mu.Lock()
			ov := zd.applyJournalOverlayLocked(incoming)
			zd.mu.Unlock()
			if got := ov.recordDelta(); got != c.delta {
				t.Errorf("overlay delta %d, want %d", got, c.delta)
			}
			if moved := count(incoming.Data) - before; moved != ov.recordDelta() {
				t.Errorf("the overlay moved the zone by %d records but counted %d", moved, ov.recordDelta())
			}
		})
	}
}

func TestRecordCountFromZoneFile(t *testing.T) {
	zd := &ZoneData{ZoneName: "example.", ZoneStore: MapZone, ZoneType: Primary, Logger: discardLogger()}
	if _, _, err := zd.ReadZoneData(ixApplyZone, true); err != nil {
		t.Fatalf("ReadZoneData: %v", err)
	}
	zd.InstallInitialSnapshot()
	t.Cleanup(zd.stopPublisher)
	wantCount(t, zd, 5)
}

// An AXFR is counted as it arrives: every record less the closing SOA, a
// record outside the zone included, though SortFunc drops it.
func TestRecordCountAfterAxfr(t *testing.T) {
	authApp(t)
	t.Run("in zone", func(t *testing.T) {
		p := &scriptedPrimary{}
		p.set(20, scriptZone(t, 20, 7), nil)
		addr := startScriptedPrimary(t, p)
		zd := ixfrTestSecondary(t, ixApplyZone, addr, map[ZoneOption]bool{OptNoRequestIxfr: true})
		wantCount(t, zd, 5)
		ovTransferFrom(t, zd, addr, false)
		if p.axfrs.Load() != 1 {
			t.Fatalf("%d AXFRs, want 1", p.axfrs.Load())
		}
		wantCount(t, zd, 10)
	})
	t.Run("a record outside the zone", func(t *testing.T) {
		body := scriptZone(t, 20, 2)
		body = append(body[:len(body)-1], ixA(t, "elsewhere.test.", "10.9.9.9"), body[len(body)-1])
		p := &scriptedPrimary{}
		p.set(20, body, nil)
		addr := startScriptedPrimary(t, p)
		zd := ixfrTestSecondary(t, ixApplyZone, addr, map[ZoneOption]bool{OptNoRequestIxfr: true})
		ovTransferFrom(t, zd, addr, false)
		n, known := keptCount(zd)
		if !known || n != 6 {
			t.Fatalf("kept count %d (known %v), want 6: the 5 of the zone and the one outside it", n, known)
		}
		if walked := walkedCount(t, zd); walked != 5 {
			t.Errorf("the zone holds %d records, want 5: the one outside it is not served", walked)
		}
	})
}

// An IXFR moves the count by what it removed and added, never by a walk.
func TestRecordCountAfterIxfr(t *testing.T) {
	authApp(t)
	pzd, addr, stop := ixfrTestPrimary(t, ixApplyZone)
	defer stop()
	zd := ixfrTestSecondary(t, ixApplyZone, addr, nil)
	wantCount(t, zd, 5)

	// Registered only while the primary publishes: publishWorkingSetLocked
	// drops a publish for a zone not in Zones. The secondary has the same
	// name, so it goes back afterwards.
	publish := func(stage func(*ZoneData)) {
		t.Helper()
		Zones.Set("example.", pzd)
		stageAndPublish(t, pzd, stage)
		Zones.Set("example.", zd)
	}
	fetchDelta := func() {
		t.Helper()
		outcome, _, err := zd.ixfrTransferIn(context.Background(), zd.Upstreams[0], zd.IncomingSerial, &Config{})
		if err != nil || outcome != ixfrDelta {
			t.Fatalf("the primary answered %v (%v), want a delta", outcome, err)
		}
		if _, err := zd.FetchFromUpstream(context.Background(), false, false, false, nil, &Config{}); err != nil {
			t.Fatalf("FetchFromUpstream: %v", err)
		}
		if got, want := zd.IncomingSerial, pzd.publishedSnapshot().Serial; got != want {
			t.Fatalf("secondary at serial %d, want the primary's %d", got, want)
		}
	}

	publish(stageAddA(t, pzd, "one.example.", "10.1.0.1"))
	publish(stageAddA(t, pzd, "two.example.", "10.1.0.2"))
	fetchDelta()
	wantCount(t, zd, 7)

	publish(func(p *ZoneData) { p.stageDeleteLocked("www.example.", dns.TypeAAAA) })
	fetchDelta()
	wantCount(t, zd, 6)
}

// The full transfer that follows an IXFR the secondary could not use, and a
// whole zone sent in answer to an IXFR, are counted as an AXFR is.
func TestRecordCountAfterFallbacks(t *testing.T) {
	authApp(t)
	t.Run("ixfr to axfr", func(t *testing.T) {
		newer := `example.	3600	IN	SOA	ns.example. hostmaster.example. 20 7200 1800 604800 7200
example.	3600	IN	NS	ns.example.
ns.example.	3600	IN	A	10.0.0.1
www.example.	3600	IN	A	10.0.0.3
fresh.example.	3600	IN	A	10.6.6.6
fresh.example.	3600	IN	TXT	"new"
`
		// A delta that removes what the secondary does not have: refused
		// in the apply, so the AXFR follows.
		bad := []dns.RR{
			ixSOA(t, 20),
			ixSOA(t, 7), ixA(t, "absent.example.", "10.0.0.9"),
			ixSOA(t, 20),
			ixSOA(t, 20),
		}
		addr, stop := startBadIxfrPrimary(t, newer, bad)
		defer stop()
		zd := ixfrTestSecondary(t, ixApplyZone, addr, nil)
		if _, err := zd.FetchFromUpstream(context.Background(), false, false, false, nil, &Config{}); err != nil {
			t.Fatalf("FetchFromUpstream: %v", err)
		}
		if zd.IncomingSerial != 20 {
			t.Fatalf("serial %d, want 20 from the AXFR", zd.IncomingSerial)
		}
		wantCount(t, zd, 6)
	})
	t.Run("whole zone in answer to an ixfr", func(t *testing.T) {
		p := &scriptedPrimary{}
		p.set(20, scriptZone(t, 20, 4), nil)
		addr := startScriptedPrimary(t, p)
		zd := ixfrTestSecondary(t, ixApplyZone, addr, nil)
		ovTransferFrom(t, zd, addr, false)
		if p.ixfrs.Load() != 1 || p.axfrs.Load() != 0 {
			t.Fatalf("%d IXFRs and %d AXFRs, want the IXFR alone", p.ixfrs.Load(), p.axfrs.Load())
		}
		wantCount(t, zd, 7)
	})
}

// The dynamic records a refresh puts back are added to the count: a record
// the transfer lacks, and the signatures it brings, but not a record the
// transfer already has.
func TestRecordCountWithDynamicRRs(t *testing.T) {
	authApp(t)
	p := &scriptedPrimary{}
	p.set(20, scriptZone(t, 20, 2), nil) // 5 records
	addr := startScriptedPrimary(t, p)
	zd := ixfrTestSecondary(t, ixApplyZone, addr, map[ZoneOption]bool{OptNoRequestIxfr: true})

	sig := func(covered string) dns.RR {
		return mustRR(t, "example. 3600 IN RRSIG "+covered+" 13 1 3600 20270101000000 20261201000000 12345 example. dGVzdA==")
	}
	dynamic := []*core.RRset{
		// New: two records and their signature.
		{Name: "example.", Class: dns.ClassINET, RRtype: dns.TypeTXT,
			RRs:    []dns.RR{mustRR(t, `example. 3600 IN TXT "one"`), mustRR(t, `example. 3600 IN TXT "two"`)},
			RRSIGs: []dns.RR{sig("TXT")}},
		// Already in the transfer: nothing added.
		{Name: "example.", Class: dns.ClassINET, RRtype: dns.TypeNS,
			RRs: []dns.RR{mustRR(t, "example. 3600 IN NS ns.example.")}},
		// Already there, but carrying a signature the transfer did not.
		{Name: "ns.example.", Class: dns.ClassINET, RRtype: dns.TypeA,
			RRs:    []dns.RR{ixA(t, "ns.example.", "10.0.0.1")},
			RRSIGs: []dns.RR{mustRR(t, "ns.example. 3600 IN RRSIG A 13 2 3600 20270101000000 20261201000000 12345 example. dGVzdA==")}},
	}
	if _, err := zd.FetchFromUpstream(context.Background(), false, false, false, dynamic, &Config{}); err != nil {
		t.Fatalf("FetchFromUpstream: %v", err)
	}
	wantCount(t, zd, 5+3+0+1)
}

// ------------------------------------------------------------ the cap

// The stream itself -- an AXFR or an IXFR answer stopped as soon as it
// passes the cap, and the reader goroutine let go -- is xfr's, and tested
// there (v2/xfr/count_test.go). What follows is what tdns does with a refusal.

// capWarnings captures the WARN of a refusal, its fields in order.
type capWarnings struct {
	mu   sync.Mutex
	recs [][]slog.Attr
}

const capWarnMsg = "transfer refused: the zone has more records than service.maxtransferrecords allows;" +
	" the copy it serves is kept, and this serial is not transferred again"

func (c *capWarnings) Enabled(context.Context, slog.Level) bool { return true }
func (c *capWarnings) Handle(_ context.Context, r slog.Record) error {
	if r.Level != slog.LevelWarn || r.Message != capWarnMsg {
		return nil
	}
	var attrs []slog.Attr
	r.Attrs(func(a slog.Attr) bool { attrs = append(attrs, a); return true })
	c.mu.Lock()
	c.recs = append(c.recs, attrs)
	c.mu.Unlock()
	return nil
}
func (c *capWarnings) WithAttrs([]slog.Attr) slog.Handler { return c }
func (c *capWarnings) WithGroup(string) slog.Handler      { return c }

func captureCapWarnings(t *testing.T) *capWarnings {
	t.Helper()
	c := &capWarnings{}
	prev := slog.Default()
	slog.SetDefault(slog.New(c))
	t.Cleanup(func() { slog.SetDefault(prev) })
	return c
}

// The cap stops an AXFR, the zone keeps serving what it had, and the refusal
// is recorded, said once as a WARN with the zone first, and left no transfer
// reader behind.
func TestTransferCapStopsAnAxfr(t *testing.T) {
	authApp(t)
	withTransferCap(t, 6)
	warns := captureCapWarnings(t)
	p := &scriptedPrimary{}
	p.set(20, scriptZone(t, 20, 200), nil)
	addr := startScriptedPrimary(t, p)
	zd := ixfrTestSecondary(t, ixApplyZone, addr, map[ZoneOption]bool{OptNoRequestIxfr: true})

	before := transferReaders()
	_, err := zd.FetchFromUpstream(context.Background(), false, false, false, nil, &Config{})
	var capErr *transferCapError
	if !errors.As(err, &capErr) {
		t.Fatalf("err %v, want the transfer refused by the cap", err)
	}
	if refreshErrorKind(err) != refreshKindCap {
		t.Errorf("kind %q, want %q", refreshErrorKind(err), refreshKindCap)
	}
	noReaderLeft(t, before)

	// The old copy, at the old serial, with its count.
	if snap := zd.publishedSnapshot(); snap == nil || snap.Serial != 7 || zd.IncomingSerial != 7 {
		t.Fatalf("the zone no longer serves serial 7 (incoming %d)", zd.IncomingSerial)
	}
	wantCount(t, zd, 5)
	if owner, _ := zd.GetOwner("www.example."); owner == nil {
		t.Error("the copy the zone served is gone")
	}

	r := zd.xfrCapRefusal.Load()
	if r == nil || !r.Waiting || r.Serial != 20 || r.Upstream != addr || r.Records != 7 || r.Max != 6 || r.Time.IsZero() {
		t.Fatalf("refusal %+v; want serial 20 from %s, 7 records, max 6, waiting", r, addr)
	}
	warns.mu.Lock()
	defer warns.mu.Unlock()
	if len(warns.recs) != 1 {
		t.Fatalf("%d refusal WARNs, want 1", len(warns.recs))
	}
	var keys []string
	for _, a := range warns.recs[0] {
		if a.Key != "subsystem" { // every line's, ahead of its own fields
			keys = append(keys, a.Key)
		}
	}
	if strings.Join(keys, ",") != "zone,upstream,serial,records,max" {
		t.Errorf("WARN fields %v, want zone first, then upstream, serial, records, max", keys)
	}
}

// A new zone the cap refuses stays without data.
func TestTransferCapLeavesANewZoneEmpty(t *testing.T) {
	authApp(t)
	withTransferCap(t, 6)
	p := &scriptedPrimary{}
	p.set(20, scriptZone(t, 20, 50), nil)
	addr := startScriptedPrimary(t, p)
	zd := &ZoneData{ZoneName: "example.", ZoneStore: MapZone, ZoneType: Secondary, Logger: discardLogger(),
		Options: map[ZoneOption]bool{}, Upstreams: []PeerConf{{Addr: addr}}}
	registerZones(t, zd)
	t.Cleanup(zd.stopPublisher)

	_, err := zd.FetchFromUpstream(context.Background(), false, false, false, nil, &Config{})
	var capErr *transferCapError
	if !errors.As(err, &capErr) {
		t.Fatalf("err %v, want the transfer refused by the cap", err)
	}
	if zd.publishedSnapshot() != nil {
		t.Error("the zone the cap refused publishes something")
	}
	rec := zoneSizeRecord("example.", zd)
	if rec.Serial != nil || rec.Records != nil || rec.Refused == nil || rec.Refused.Serial != 20 {
		t.Errorf("report %+v; want no serial, no count, and the refusal", rec)
	}
}

// The IXFR path: a whole zone in answer over the cap is the zone's size, so it
// is refused with no AXFR after it; a difference sequence over the cap is the
// size of a change, so the AXFR is still tried, under the same cap.
func TestTransferCapOnAnIxfrAnswer(t *testing.T) {
	authApp(t)
	t.Run("whole zone", func(t *testing.T) {
		withTransferCap(t, 6)
		p := &scriptedPrimary{}
		// Were the AXFR tried, it would bring in a zone that fits.
		p.set(20, scriptZone(t, 20, 2), scriptZone(t, 20, 50))
		addr := startScriptedPrimary(t, p)
		zd := ixfrTestSecondary(t, ixApplyZone, addr, nil)

		before := transferReaders()
		_, err := zd.FetchFromUpstream(context.Background(), false, false, false, nil, &Config{})
		var capErr *transferCapError
		if !errors.As(err, &capErr) || capErr.Delta {
			t.Fatalf("err %v, want the whole-zone answer refused by the cap", err)
		}
		noReaderLeft(t, before)
		if p.ixfrs.Load() != 1 || p.axfrs.Load() != 0 {
			t.Errorf("%d IXFRs and %d AXFRs; want the IXFR alone", p.ixfrs.Load(), p.axfrs.Load())
		}
		if snap := zd.publishedSnapshot(); snap == nil || snap.Serial != 7 {
			t.Fatal("the zone no longer serves serial 7")
		}
		wantCount(t, zd, 5)
		if r := zd.xfrCapRefusal.Load(); r == nil || r.Serial != 20 || !r.Waiting {
			t.Errorf("refusal %+v, want serial 20, waiting", r)
		}
	})
	t.Run("delta, then an axfr that fits", func(t *testing.T) {
		withTransferCap(t, 6)
		delta := []dns.RR{ixSOA(t, 20), ixSOA(t, 7)}
		for i := range 10 {
			delta = append(delta, ixA(t, fmt.Sprintf("d%d.example.", i), "10.0.0.9"))
		}
		delta = append(delta, ixSOA(t, 20), ixSOA(t, 20))
		p := &scriptedPrimary{}
		p.set(20, scriptZone(t, 20, 3), delta)
		addr := startScriptedPrimary(t, p)
		zd := ixfrTestSecondary(t, ixApplyZone, addr, nil)

		if _, err := zd.FetchFromUpstream(context.Background(), false, false, false, nil, &Config{}); err != nil {
			t.Fatalf("FetchFromUpstream: %v", err)
		}
		if p.ixfrs.Load() != 1 || p.axfrs.Load() != 1 {
			t.Errorf("%d IXFRs and %d AXFRs; want one of each", p.ixfrs.Load(), p.axfrs.Load())
		}
		if zd.IncomingSerial != 20 {
			t.Errorf("serial %d, want 20 from the AXFR", zd.IncomingSerial)
		}
		wantCount(t, zd, 6)
		if r := zd.xfrCapRefusal.Load(); r != nil {
			t.Errorf("refusal %+v recorded for a delta the AXFR replaced", r)
		}
	})
}

// A refused serial is not transferred again, by a refresh or a forced one,
// until the primary has a newer serial; the newer one is transferred (and
// refused again here, as it is no smaller). Raising the cap lifts the hold
// at once.
func TestTransferCapHoldsTheRefusedSerial(t *testing.T) {
	authApp(t)
	withTransferCap(t, 6)
	logs := captureRefreshLogs(t)
	p := &scriptedPrimary{}
	p.set(20, scriptZone(t, 20, 50), nil)
	addr := startScriptedPrimary(t, p)
	zd := ixfrTestSecondary(t, ixApplyZone, addr, map[ZoneOption]bool{OptNoRequestIxfr: true})

	_, err := zd.Refresh(context.Background(), false, false, false, &Config{})
	var capErr *transferCapError
	if !errors.As(err, &capErr) || p.transfers() != 1 {
		t.Fatalf("first refresh: err %v after %d transfers, want one transfer, refused", err, p.transfers())
	}
	if !noteRefreshFailure(zd, "example.", err, "zone refresh failed") {
		t.Fatal("the refusal was not taken as a failure")
	}
	errorsBefore := len(logs.mentioning("example.", slog.LevelError))
	if errorsBefore != 1 {
		t.Errorf("%d ERRORs for the refusal, want 1", errorsBefore)
	}

	for _, force := range []bool{false, true} {
		_, err = zd.Refresh(context.Background(), false, false, force, &Config{})
		var held *transferCapHeldError
		if !errors.As(err, &held) {
			t.Fatalf("refresh (force %v) at the refused serial: err %v, want it held", force, err)
		}
		if p.transfers() != 1 {
			t.Fatalf("refresh (force %v) at the refused serial transferred (%d transfers)", force, p.transfers())
		}
		if !noteRefreshFailure(zd, "example.", err, "zone refresh failed") {
			t.Error("a held refresh is not reported as failed")
		}
	}
	if n := len(logs.mentioning("example.", slog.LevelError)); n != errorsBefore {
		t.Errorf("%d new ERRORs for the held refreshes; the refusal was said once already", n-errorsBefore)
	}
	zd.mu.Lock()
	refreshErr := zd.Errors[RefreshError].Msg
	zd.mu.Unlock()
	if !strings.Contains(refreshErr, "newer serial") {
		t.Errorf("RefreshError %q does not say what the zone waits for", refreshErr)
	}

	// The primary REFUSES the probe: no usable SOA, so no newer serial and
	// no transfer, and the zone is still held, not refreshed.
	p.setRefuseSOA(true)
	_, err = zd.Refresh(context.Background(), false, false, false, &Config{})
	var held *transferCapHeldError
	if !errors.As(err, &held) || p.transfers() != 1 {
		t.Fatalf("refresh with the probe refused: err %v after %d transfers, want it held", err, p.transfers())
	}
	p.setRefuseSOA(false)

	// The primary moves on: transferred, and refused again.
	p.set(21, scriptZone(t, 21, 50), nil)
	if _, err := zd.Refresh(context.Background(), false, false, false, &Config{}); !errors.As(err, &capErr) || p.transfers() != 2 {
		t.Fatalf("newer serial: err %v after %d transfers, want a second transfer, refused", err, p.transfers())
	}
	if r := zd.xfrCapRefusal.Load(); r == nil || r.Serial != 21 || !r.Waiting {
		t.Fatalf("refusal %+v, want serial 21, waiting", r)
	}

	// The cap is raised: the same serial is transferred at once.
	setTransferCap(1000)
	if _, err := zd.Refresh(context.Background(), false, false, false, &Config{}); err != nil || p.transfers() != 3 {
		t.Fatalf("raised cap: err %v after %d transfers, want a third transfer", err, p.transfers())
	}
	if zd.IncomingSerial != 21 {
		t.Errorf("serial %d, want 21", zd.IncomingSerial)
	}
	wantCount(t, zd, 53)
	if r := zd.xfrCapRefusal.Load(); r == nil || r.Waiting || r.Serial != 21 {
		t.Errorf("refusal %+v, want serial 21 still reported, no longer waiting", r)
	}
}

// A primary whose newer serial fits is transferred, and the zone is free.
func TestTransferCapNewerSerialThatFits(t *testing.T) {
	authApp(t)
	withTransferCap(t, 6)
	p := &scriptedPrimary{}
	p.set(20, scriptZone(t, 20, 50), nil)
	addr := startScriptedPrimary(t, p)
	zd := ixfrTestSecondary(t, ixApplyZone, addr, map[ZoneOption]bool{OptNoRequestIxfr: true})
	if _, err := zd.Refresh(context.Background(), false, false, false, &Config{}); err == nil {
		t.Fatal("the first refresh was not refused")
	}

	p.set(22, scriptZone(t, 22, 3), nil)
	if _, err := zd.Refresh(context.Background(), false, false, false, &Config{}); err != nil {
		t.Fatalf("newer serial that fits: %v", err)
	}
	if p.transfers() != 2 || zd.IncomingSerial != 22 {
		t.Errorf("%d transfers, serial %d; want 2 and 22", p.transfers(), zd.IncomingSerial)
	}
	wantCount(t, zd, 6)
	if r := zd.xfrCapRefusal.Load(); r == nil || r.Waiting {
		t.Errorf("refusal %+v, want it reported and no longer waiting", r)
	}
}

func TestTransferCapHoldRules(t *testing.T) {
	withTransferCap(t, 100)
	zd := &ZoneData{ZoneName: "example."}
	if err := zd.transferCapHold(5, true); err != nil {
		t.Fatalf("no refusal, held: %v", err)
	}
	zd.xfrCapRefusal.Store(&TransferCapRefusal{Serial: 4294967290, Max: 100, Waiting: true})
	for _, c := range []struct {
		serial uint32
		usable bool
		cap    int
		held   bool
	}{
		{4294967290, true, 100, true}, // the refused serial
		{4294967280, true, 100, true}, // an older one
		{4294967291, true, 100, false},
		{3, true, 100, false},                 // newer across the wrap
		{4294967291, false, 100, true},        // no usable SOA: nothing to compare
		{4294967290, true, 50, true},          // a lower cap
		{4294967290, true, 101, false},        // raised
		{4294967290, true, 0, false},          // turned off
		{4294967290, true, -1, false},         // turned off another way
		{4294967290, false, 101, false},       // raised, no SOA needed
		{4294967290 - 1<<31, true, 100, true}, // as far behind as serials go
	} {
		setTransferCap(c.cap)
		err := zd.transferCapHold(c.serial, c.usable)
		if (err != nil) != c.held {
			t.Errorf("serial %d usable %v cap %d: held %v, want %v", c.serial, c.usable, c.cap, err != nil, c.held)
		}
	}
	setTransferCap(100)
	zd.endTransferCapHold()
	if err := zd.transferCapHold(4294967290, true); err != nil {
		t.Errorf("after a transfer completed, still held: %v", err)
	}
	if r := zd.xfrCapRefusal.Load(); r == nil || r.Serial != 4294967290 {
		t.Errorf("the refusal %+v is no longer reported", r)
	}
}

// A cap refusal after an upstream that failed some other way is kind cap,
// with both upstreams still listed; upstreams that failed differently, with
// no cap among them, are still mixed.
func TestTransferCapKindAfterAnotherFailure(t *testing.T) {
	kindOf := func(err error) any {
		attrs := refreshFailureAttrs("example.", err, 1, time.Now())
		for i := 0; i+1 < len(attrs); i += 2 {
			if attrs[i] == "kind" {
				return attrs[i+1]
			}
		}
		return nil
	}
	timedOut := upstreamFailure{addr: "192.0.2.1:53", err: context.DeadlineExceeded, kind: "timeout"}
	refused := upstreamFailure{addr: "192.0.2.2:53", err: errors.New("REFUSED"), kind: "refused"}
	capErr := &transferCapError{Zone: "example.", Upstream: "192.0.2.3:53", Serial: 20, Records: 7, Max: 6}
	capped := newUpstreamFailure("192.0.2.3:53", capErr)

	uf := &upstreamsFailedError{stage: refreshStageTransfer, failures: []upstreamFailure{timedOut, capped}, err: capErr}
	if k := kindOf(uf); k != refreshKindCap {
		t.Errorf("a timeout, then the cap: kind %v, want %q", k, refreshKindCap)
	}
	if got := uf.upstreams(); got != "192.0.2.1:53=timeout,192.0.2.3:53=cap" {
		t.Errorf("upstreams %q, want both, each with its own kind", got)
	}
	mixed := &upstreamsFailedError{stage: refreshStageTransfer, failures: []upstreamFailure{timedOut, refused},
		err: refused.err}
	if k := kindOf(mixed); k != refreshKindMixed {
		t.Errorf("a timeout and a refusal: kind %v, want %q", k, refreshKindMixed)
	}
}

// ------------------------------------------------------------ the config

// service.maxtransferrecords is a key the decoder knows, a reload that takes
// it out puts it back to 0, and the runtime config carries it.
func TestMaxTransferRecordsConfig(t *testing.T) {
	conf := &Config{}
	decode := func(text string) []string {
		t.Helper()
		var raw map[string]interface{}
		if err := yaml.Unmarshal([]byte(text), &raw); err != nil {
			t.Fatalf("yaml: %v", err)
		}
		var md mapstructure.Metadata
		if err := decodeConfigMap(raw, conf, &md); err != nil {
			t.Fatalf("decode: %v", err)
		}
		return md.Unused
	}
	if unused := decode("service:\n  name: x\n  maxtransferrecords: 5000\n"); len(unused) != 0 {
		t.Errorf("unused keys %v", unused)
	}
	if conf.Service.MaxTransferRecords != 5000 {
		t.Errorf("decoded %d, want 5000", conf.Service.MaxTransferRecords)
	}
	decode("service:\n  name: x\n")
	if conf.Service.MaxTransferRecords != 0 {
		t.Errorf("after the key is removed: %d, want 0", conf.Service.MaxTransferRecords)
	}

	conf.Service.MaxTransferRecords = 250000
	if rc := conf.buildRuntimeConfig(); rc.MaxTransferRecords != 250000 {
		t.Errorf("runtime config carries %d, want 250000", rc.MaxTransferRecords)
	}
	prev := ConfLive()
	t.Cleanup(func() { liveConfig.Store(prev) })
	for _, c := range []struct{ set, want int }{{250000, 250000}, {0, 0}, {-5, 0}} {
		liveConfig.Store(&RuntimeConfig{MaxTransferRecords: c.set})
		if got := maxTransferRecords(); got != c.want {
			t.Errorf("maxtransferrecords %d: cap %d, want %d", c.set, got, c.want)
		}
	}
}

// A full reload that decodes a new cap and is then refused leaves the
// running one in conf.Service, and the next publish of the runtime config (a
// single-zone reload publishes one) keeps it. The snapshot used to be built
// from viper, which a reload loads before checks that can still refuse it,
// and which nothing puts back: a refused cap of 0 went into force at the next
// single-zone reload.
func TestARefusedReloadKeepsTheTransferCap(t *testing.T) {
	keepLiveConfig(t)
	conf := &Config{}
	conf.Internal.KeyDB = newTestKeyDB(t)
	conf.Service.MaxTransferRecords = 1000
	conf.publishRuntimeConfig()
	// The cap is decoded; the debug address is then refused (it must be
	// loopback), after the decode.
	conf.Internal.CfgFile = writeCfg(t, "service:\n   maxtransferrecords: 0\n"+
		"listeners:\n   imr-debug-address: \"192.0.2.1:5353\"\n")

	if _, err := conf.ReloadConfig(); err == nil || !strings.Contains(err.Error(), "imr-debug-address") {
		t.Fatalf("the reload was not refused for its debug address: %v", err)
	}
	if conf.Service.MaxTransferRecords != 1000 {
		t.Errorf("the refused reload left service.maxtransferrecords %d", conf.Service.MaxTransferRecords)
	}
	conf.publishRuntimeConfig()
	if got := maxTransferRecords(); got != 1000 {
		t.Errorf("after a refused reload and a later publish the cap is %d, want 1000", got)
	}
}

// ------------------------------------------------------------ the report

// /stats zone-sizes: every zone, or the zones asked for, with the serial,
// the count and the refusal; a bad zone name is an error.
func TestZoneSizesStatsAPI(t *testing.T) {
	withTransferCap(t, 1000)
	counted := newMapZone("counted.example.", Secondary, nil)
	counted.snapshot.Store(&zoneSnapshot{Serial: 42, records: countedRecords(1234)})
	uncounted := newMapZone("uncounted.example.", Secondary, nil)
	uncounted.snapshot.Store(&zoneSnapshot{Serial: 7})
	empty := newMapZone("empty.example.", Secondary, nil)
	t0 := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	empty.xfrCapRefusal.Store(&TransferCapRefusal{Time: t0, Serial: 9, Upstream: "192.0.2.1:53", Records: 1001, Max: 1000, Waiting: true})
	registerZones(t, counted, uncounted, empty)

	call := func(body string) StatsResponse {
		t.Helper()
		w := httptest.NewRecorder()
		APIstats(&Config{})(w, httptest.NewRequest(http.MethodPost, "/stats", strings.NewReader(body)))
		var resp StatsResponse
		if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
			t.Fatalf("decode: %v (%s)", err, w.Body.String())
		}
		return resp
	}

	resp := call(`{"Command":"zone-sizes"}`)
	if resp.Error || resp.ZoneSizes == nil {
		t.Fatalf("all zones: %+v", resp)
	}
	if resp.ZoneSizes.MaxTransferRecords != 1000 {
		t.Errorf("cap %d, want 1000", resp.ZoneSizes.MaxTransferRecords)
	}
	byName := map[string]ZoneSizeRecord{}
	var names []string
	for _, z := range resp.ZoneSizes.Zones {
		byName[z.Zone] = z
		names = append(names, z.Zone)
	}
	for _, want := range []string{"counted.example.", "empty.example.", "uncounted.example."} {
		if _, ok := byName[want]; !ok {
			t.Errorf("%s missing from %v", want, names)
		}
	}
	if c := byName["counted.example."]; c.Serial == nil || *c.Serial != 42 || c.Records == nil || *c.Records != 1234 || c.Refused != nil {
		t.Errorf("counted: %+v", c)
	}
	if u := byName["uncounted.example."]; u.Serial == nil || *u.Serial != 7 || u.Records != nil {
		t.Errorf("uncounted: %+v, want serial 7 and no count", u)
	}
	if e := byName["empty.example."]; e.Serial != nil || e.Records != nil || e.Refused == nil ||
		!e.Refused.Time.Equal(t0) || e.Refused.Serial != 9 || e.Refused.Upstream != "192.0.2.1:53" ||
		e.Refused.Records != 1001 || e.Refused.Max != 1000 || !e.Refused.Waiting {
		t.Errorf("empty: %+v, refused %+v", e, e.Refused)
	}
	for i := 1; i < len(names); i++ {
		if names[i-1] > names[i] {
			t.Errorf("zones not sorted: %v", names)
		}
	}

	resp = call(`{"Command":"zone-sizes","zones":["COUNTED.example","empty.example.","counted.example.","not-here.example."]}`)
	if resp.Error || len(resp.ZoneSizes.Zones) != 2 ||
		resp.ZoneSizes.Zones[0].Zone != "counted.example." || resp.ZoneSizes.Zones[1].Zone != "empty.example." {
		t.Errorf("filtered: %+v", resp.ZoneSizes)
	}
	if resp := call(`{"Command":"zone-sizes","zones":[""]}`); !resp.Error || !strings.Contains(resp.ErrorMsg, "invalid zone name") {
		t.Errorf("empty zone name: %+v", resp)
	}
	if resp.NotifyReceived != nil || resp.ClientTransports != nil {
		t.Error("zone-sizes answered with another report too")
	}
	if got := RequiredApiRole("/api/v1/stats", "zone-sizes"); got != RoleReadOnly {
		t.Errorf("zone-sizes needs %v, want read-only", got)
	}

	// The JSON a client decodes: absent fields are absent, not zero.
	raw, _ := json.Marshal(zoneSizeRecord("empty.example.", empty))
	if strings.Contains(string(raw), `"serial":0`) || strings.Contains(string(raw), `"records":0,`) ||
		!strings.Contains(string(raw), `"refused":{`) {
		t.Errorf("JSON %s", raw)
	}
}

// ------------------------------------------------------------ the cap on the result

// ixfrRefreshRig is a tdns primary serving example. as ixApplyZone with 20
// more records, 25 in all, and a secondary holding the same, refreshed the
// way the engine refreshes it (SOA probe, then IXFR). publish changes the
// primary and grows its chain. 25 records, so that a cap near the zone's size
// is far above the size of a delta (a one-record change is 5 records on the
// wire), and the IXFRs below stay deltas.
type ixfrRefreshRig struct {
	t    *testing.T
	pzd  *ZoneData
	zd   *ZoneData
	addr string
	// The transfers the primary was asked for, wantDelta's own included.
	axfrs, ixfrs atomic.Int32
}

const rigRecords = 25

func newIxfrRefreshRig(t *testing.T) *ixfrRefreshRig {
	t.Helper()
	var b strings.Builder
	b.WriteString(ixApplyZone)
	for i := range rigRecords - 5 {
		fmt.Fprintf(&b, "fill%d.example.\t3600\tIN\tA\t10.2.0.%d\n", i, i+1)
	}
	r := &ixfrRefreshRig{t: t}
	pzd, addr, stop := ixfrTestPrimaryWith(t, b.String(), func(qtype uint16) {
		if qtype == dns.TypeAXFR {
			r.axfrs.Add(1)
		} else {
			r.ixfrs.Add(1)
		}
	})
	t.Cleanup(stop)
	r.pzd, r.addr, r.zd = pzd, addr, ixfrTestSecondary(t, b.String(), addr, nil)
	return r
}

// wantDelta fails unless the primary answers the secondary's next IXFR with a
// difference sequence the stream cap lets through, so what follows is the
// delta path and not an AXFR fallback.
func (r *ixfrRefreshRig) wantDelta() {
	r.t.Helper()
	outcome, _, err := r.zd.ixfrTransferIn(context.Background(), r.zd.Upstreams[0], r.zd.IncomingSerial, &Config{})
	if err != nil || outcome != ixfrDelta {
		r.t.Fatalf("the primary answers %v (%v), want a delta under the cap", outcome, err)
	}
}

// publish changes the primary. Registered only while it publishes:
// publishWorkingSetLocked drops a publish for a zone not in Zones, and the
// secondary has the same name, so it goes back afterwards.
func (r *ixfrRefreshRig) publish(stage func(*ZoneData)) uint32 {
	r.t.Helper()
	Zones.Set("example.", r.pzd)
	stageAndPublish(r.t, r.pzd, stage)
	Zones.Set("example.", r.zd)
	return r.pzd.publishedSnapshot().Serial
}

func (r *ixfrRefreshRig) refresh() error {
	_, err := r.zd.Refresh(context.Background(), false, false, false, &Config{})
	return err
}

func (r *ixfrRefreshRig) served() uint32 { return r.zd.publishedSnapshot().Serial }

func deleteRRset(owner string, rrtype uint16) func(*ZoneData) {
	return func(p *ZoneData) { p.stageDeleteLocked(owner, rrtype) }
}

// wantResultRefusal fails unless err is the refusal of an IXFR whose result
// would have records records, more than max.
func wantResultRefusal(t *testing.T, err error, records int64, max int) {
	t.Helper()
	var capErr *transferCapError
	if !errors.As(err, &capErr) || !capErr.Result || !capErr.Delta {
		t.Fatalf("err %v, want an IXFR refused for the zone it would leave", err)
	}
	if capErr.Records != records || capErr.Max != max {
		t.Errorf("refused at %d records, max %d; want %d and %d", capErr.Records, capErr.Max, records, max)
	}
	if !strings.Contains(err.Error(), "service.maxtransferrecords") || !strings.Contains(err.Error(), "would have") {
		t.Errorf("%q does not name service.maxtransferrecords and the zone it would leave", err)
	}
	if refreshErrorKind(err) != refreshKindCap {
		t.Errorf("kind %q, want %q", refreshErrorKind(err), refreshKindCap)
	}
}

// IXFRs each well under the cap grow the zone to exactly the cap, which
// passes; the one that would take it past is refused like an oversized AXFR:
// no AXFR after it, the old copy served, the refusal recorded and said once,
// the serial held. A newer serial that shrinks the zone back is adopted.
func TestTransferCapCoversTheIxfrResult(t *testing.T) {
	authApp(t)
	withTransferCap(t, rigRecords+2)
	warns := captureCapWarnings(t)
	r := newIxfrRefreshRig(t)
	wantCount(t, r.zd, rigRecords)

	r.publish(stageAddA(t, r.pzd, "one.example.", "10.1.0.1"))
	r.wantDelta()
	if err := r.refresh(); err != nil {
		t.Fatalf("to cap-1 records: %v", err)
	}
	wantCount(t, r.zd, rigRecords+1)
	r.publish(stageAddA(t, r.pzd, "two.example.", "10.1.0.2"))
	r.wantDelta()
	if err := r.refresh(); err != nil {
		t.Fatalf("to exactly the cap: %v", err)
	}
	wantCount(t, r.zd, rigRecords+2)
	atCap := r.served()

	refused := r.publish(stageAddA(t, r.pzd, "three.example.", "10.1.0.3"))
	r.wantDelta()
	axfrs, ixfrs := r.axfrs.Load(), r.ixfrs.Load()
	err := r.refresh()
	wantResultRefusal(t, err, rigRecords+3, rigRecords+2)
	if a, i := r.axfrs.Load()-axfrs, r.ixfrs.Load()-ixfrs; a != 0 || i != 1 {
		t.Errorf("the refused refresh asked for %d IXFRs and %d AXFRs, want 1 and none", i, a)
	}
	if r.served() != atCap || r.zd.IncomingSerial != atCap {
		t.Fatalf("serving %d (incoming %d), want the copy at %d", r.served(), r.zd.IncomingSerial, atCap)
	}
	wantCount(t, r.zd, rigRecords+2)
	if owner, _ := r.zd.GetOwner("three.example."); owner != nil {
		t.Error("the refused IXFR's record is served")
	}
	rec := r.zd.xfrCapRefusal.Load()
	if rec == nil || !rec.Waiting || rec.Serial != refused || rec.Records != rigRecords+3 ||
		rec.Max != rigRecords+2 || rec.Upstream != r.addr {
		t.Fatalf("refusal %+v; want serial %d from %s, %d records, max %d, waiting",
			rec, refused, r.addr, rigRecords+3, rigRecords+2)
	}
	if rep := zoneSizesReport([]string{"example."}); len(rep.Zones) != 1 || rep.Zones[0].Refused == nil ||
		rep.Zones[0].Refused.Records != rigRecords+3 {
		t.Errorf("zone-sizes report %+v, want the refusal", rep)
	}
	warns.mu.Lock()
	n := len(warns.recs)
	warns.mu.Unlock()
	if n != 1 {
		t.Errorf("%d refusal WARNs, want 1", n)
	}

	var held *transferCapHeldError
	if err := r.refresh(); !errors.As(err, &held) {
		t.Fatalf("refresh at the refused serial: err %v, want it held", err)
	}

	r.publish(func(p *ZoneData) {
		p.stageDeleteLocked("one.example.", dns.TypeA)
		p.stageDeleteLocked("www.example.", dns.TypeAAAA)
	})
	r.wantDelta()
	if err := r.refresh(); err != nil {
		t.Fatalf("a newer serial that shrinks the zone back: %v", err)
	}
	wantCount(t, r.zd, rigRecords+1) // the cap, +three, -one, -www AAAA
	if owner, _ := r.zd.GetOwner("three.example."); owner == nil {
		t.Error("the adopted IXFR's record is not served")
	}
	if rec := r.zd.xfrCapRefusal.Load(); rec == nil || rec.Waiting {
		t.Errorf("refusal %+v, want it reported and no longer waiting", rec)
	}
}

// A cap lowered below a zone's size refuses its next IXFR unless that leaves
// the zone within the new cap: one that shrinks it, but not enough, is
// refused too. The zone serves what it has meanwhile.
func TestTransferCapLoweredBelowTheZone(t *testing.T) {
	authApp(t)
	withTransferCap(t, 0)
	r := newIxfrRefreshRig(t)
	wantCount(t, r.zd, rigRecords)
	before := r.served()
	setTransferCap(rigRecords - 2)

	r.publish(deleteRRset("www.example.", dns.TypeAAAA))
	r.wantDelta()
	wantResultRefusal(t, r.refresh(), rigRecords-1, rigRecords-2)
	if r.served() != before {
		t.Fatalf("serving %d, want the copy at %d", r.served(), before)
	}
	wantCount(t, r.zd, rigRecords)

	r.publish(deleteRRset("www.example.", dns.TypeA))
	r.wantDelta()
	if err := r.refresh(); err != nil {
		t.Fatalf("an IXFR that leaves the zone at the new cap: %v", err)
	}
	wantCount(t, r.zd, rigRecords-2)
}

// The check is on what the zone would serve, the same number for an AXFR as
// for an IXFR: a transfer of exactly the cap that the dynamic records would
// take past it is refused, and adopted without them. A new zone refused this
// way stays without data, and its first load is still to come.
func TestTransferCapCountsWhatTheZoneWouldServe(t *testing.T) {
	authApp(t)
	withTransferCap(t, 5)
	p := &scriptedPrimary{}
	p.set(20, scriptZone(t, 20, 2), nil) // 5 records
	addr := startScriptedPrimary(t, p)
	dynamic := []*core.RRset{{Name: "example.", Class: dns.ClassINET, RRtype: dns.TypeTXT,
		RRs: []dns.RR{mustRR(t, `example. 3600 IN TXT "ours"`)}}}

	t.Run("a zone that has a copy", func(t *testing.T) {
		zd := ixfrTestSecondary(t, ixApplyZone, addr, map[ZoneOption]bool{OptNoRequestIxfr: true})
		_, err := zd.FetchFromUpstream(context.Background(), false, false, false, dynamic, &Config{})
		var capErr *transferCapError
		if !errors.As(err, &capErr) || !capErr.Result || capErr.Delta || capErr.Records != 6 || capErr.Upstream != addr {
			t.Fatalf("err %v, want the AXFR refused for the 6 records it would leave", err)
		}
		if snap := zd.publishedSnapshot(); snap == nil || snap.Serial != 7 {
			t.Fatal("the zone no longer serves serial 7")
		}
		wantCount(t, zd, 5)
		if _, err := zd.FetchFromUpstream(context.Background(), false, false, false, nil, &Config{}); err != nil {
			t.Fatalf("the same zone, exactly the cap: %v", err)
		}
		wantCount(t, zd, 5)
		if zd.IncomingSerial != 20 {
			t.Errorf("serial %d, want 20", zd.IncomingSerial)
		}
	})
	t.Run("a new zone", func(t *testing.T) {
		zd := &ZoneData{ZoneName: "example.", ZoneStore: MapZone, ZoneType: Secondary, Logger: discardLogger(),
			Options: map[ZoneOption]bool{}, Upstreams: []PeerConf{{Addr: addr}}, FirstZoneLoad: true}
		registerZones(t, zd)
		t.Cleanup(zd.stopPublisher)
		_, err := zd.FetchFromUpstream(context.Background(), false, false, false, dynamic, &Config{})
		var capErr *transferCapError
		if !errors.As(err, &capErr) || !capErr.Result {
			t.Fatalf("err %v, want the AXFR refused for the zone it would leave", err)
		}
		if zd.publishedSnapshot() != nil || !zd.FirstZoneLoad || zd.IncomingSerial != 0 {
			t.Errorf("refused new zone: published %v, first load %v, serial %d; want nothing, true, 0",
				zd.publishedSnapshot() != nil, zd.FirstZoneLoad, zd.IncomingSerial)
		}
	})
}

// With a cap, a zone whose count nobody took asks for an AXFR, which counts
// it, rather than an IXFR whose result could not be measured.
func TestIxfrNeedsACountUnderACap(t *testing.T) {
	authApp(t)
	withTransferCap(t, 0)
	p := &scriptedPrimary{}
	p.set(20, scriptZone(t, 20, 2), nil)
	addr := startScriptedPrimary(t, p)

	zd := &ZoneData{ZoneName: "example.", ZoneStore: MapZone, ZoneType: Secondary, Logger: discardLogger(),
		Options: map[ZoneOption]bool{}, Upstreams: []PeerConf{{Addr: addr}}}
	if _, _, err := zd.ReadZoneData(ixApplyZone, true); err != nil {
		t.Fatalf("ReadZoneData: %v", err)
	}
	zd.inRecords = recordCount{} // as content that reached it some other way
	zd.InstallInitialSnapshot()
	registerZones(t, zd)
	t.Cleanup(zd.stopPublisher)
	if _, known := keptCount(zd); known {
		t.Fatal("precondition: the zone has a count")
	}

	if !zd.shouldRequestIxfr(false) {
		t.Error("no cap: an uncounted zone does not ask for an IXFR")
	}
	setTransferCap(100)
	if zd.shouldRequestIxfr(false) {
		t.Error("a cap: an uncounted zone still asks for an IXFR")
	}
	if _, err := zd.FetchFromUpstream(context.Background(), false, false, false, nil, &Config{}); err != nil {
		t.Fatalf("FetchFromUpstream: %v", err)
	}
	if p.axfrs.Load() != 1 || p.ixfrs.Load() != 0 {
		t.Errorf("%d AXFRs and %d IXFRs, want the AXFR alone", p.axfrs.Load(), p.ixfrs.Load())
	}
	wantCount(t, zd, 5)
	if !zd.shouldRequestIxfr(false) {
		t.Error("counted now, and still not asking for an IXFR")
	}
}

// The transport signal is written in place, and the count follows it, since a
// refresh that carries the signal counts it: an IXFR, whose base holds the
// signal, then leaves the count an AXFR of the same content does. Storing the
// signal adds its records; withdrawing it takes them away.
func TestTheSignalPassMovesTheRecordCount(t *testing.T) {
	const z = "count.sig.example."
	const owner = "_dns.ns1." + z
	body := z + strings.ReplaceAll(readErrZoneBody, "%[1]s", z)
	zd, conf := signalTestZone(t, z, body, "127.0.0.1:53")
	zd.KeyDB = newTestKeyDB(t)
	conf.Service.Identities = []string{"ns1." + z}
	conf.Service.Transport.Signal = "dot:50"
	base, known := keptCount(zd)
	if !known {
		t.Fatal("the zone loaded from text has no count")
	}

	if err := zd.CreateTransportSignalRRs(conf); err != nil {
		t.Fatal(err)
	}
	if n := len(svcbRecords(zd, owner)); n != 1 {
		t.Fatalf("the pass stored %d SVCB records, want 1", n)
	}
	wantCount(t, zd, base+1)

	conf.Service.Identities = nil
	if err := zd.CreateTransportSignalRRs(conf); err != nil {
		t.Fatal(err)
	}
	if n := len(svcbRecords(zd, owner)); n != 0 {
		t.Fatalf("the signal of a name no longer an identity is still served (%d records)", n)
	}
	wantCount(t, zd, base)
}

// An IXFR moves the count by what arrived. Deleting an RRset takes the
// signatures over it away too, dropped with it (xfr's Delta.Dropped) or deleted
// by name, and those come off the count only if they arrived with the zone: a signing secondary's are its own,
// which the count never held. Every zone below is one A deleted and two added
// from 7 counted records and, for the plain secondary, the signature over that
// A, which arrived and was counted.
func TestAnIxfrTakesOffOnlySignaturesThatArrived(t *testing.T) {
	delta := func(t *testing.T) []dns.RR {
		return ixDeltaStream(t, 7, 8,
			[]dns.RR{ixA(t, "aaa.example.", "10.0.0.7")},
			[]dns.RR{ixA(t, "new.example.", "10.0.0.11"), ixA(t, "new.example.", "10.0.0.12")})
	}
	counted := func(t *testing.T, zd *ZoneData, want int64) {
		t.Helper()
		n, known := keptCount(zd)
		if !known || n != want {
			t.Fatalf("kept count %d (known %v), want %d", n, known, want)
		}
	}

	t.Run("a signing secondary", func(t *testing.T) {
		zd := ixSigningSecondary(t, ixResignZone)
		counted(t, zd, 7)
		aaa := getOwnerFrom(zd.publishedSnapshot(), "aaa.example.")
		if aaa == nil || len(aaa.RRtypes.GetOnlyRRSet(dns.TypeA).RRSIGs) == 0 {
			t.Fatal("precondition: aaa.example. A is not signed by the secondary")
		}
		applyIxfrAndPublish(t, zd, delta(t))
		counted(t, zd, 7-1+2)
	})

	// Neither the signing option nor the signed flag says what the base holds:
	// a zone that stops signing publishes unsigned over the signatures it made,
	// and they are still not in the count.
	t.Run("a secondary that stopped signing", func(t *testing.T) {
		zd := ixSigningSecondary(t, ixResignZone)
		zd.mu.Lock()
		zd.Options[OptInlineSigning] = false
		zd.ensureWorkingSet()
		zd.publishWorkingSetLocked(zd.generation.Load(), false)
		zd.mu.Unlock()
		snap := zd.publishedSnapshot()
		aaa := getOwnerFrom(snap, "aaa.example.")
		if snap.signed || zd.signsItsOwnContent() || aaa == nil ||
			len(aaa.RRtypes.GetOnlyRRSet(dns.TypeA).RRSIGs) == 0 {
			t.Fatal("precondition: a zone that no longer signs, still serving aaa.example. A with our signature")
		}
		counted(t, zd, 7)
		applyIxfrAndPublish(t, zd, delta(t))
		counted(t, zd, 7-1+2)
	})

	// Nor does a signature of ours that the delta deletes itself, as an
	// upstream that read it off the wire can.
	t.Run("a signing secondary, its signature deleted by name", func(t *testing.T) {
		zd := ixSigningSecondary(t, ixResignZone)
		counted(t, zd, 7)
		aaa := getOwnerFrom(zd.publishedSnapshot(), "aaa.example.")
		if aaa == nil {
			t.Fatal("precondition: no aaa.example. in the published snapshot")
		}
		ours := aaa.RRtypes.GetOnlyRRSet(dns.TypeA).RRSIGs
		if len(ours) == 0 {
			t.Fatal("precondition: aaa.example. A is not signed by the secondary")
		}
		removed := append([]dns.RR{ixA(t, "aaa.example.", "10.0.0.7")}, ours...)
		applyIxfrAndPublish(t, zd, ixDeltaStream(t, 7, 8, removed,
			[]dns.RR{ixA(t, "new.example.", "10.0.0.11"), ixA(t, "new.example.", "10.0.0.12")}))
		counted(t, zd, 7-1+2)
	})

	// Nor does the NSEC chain the signing built, deleted by name with the rest
	// of the owner.
	t.Run("a signing secondary, its NSEC deleted by name", func(t *testing.T) {
		zd := ixSigningSecondary(t, ixResignZone)
		counted(t, zd, 7)
		aaa := getOwnerFrom(zd.publishedSnapshot(), "aaa.example.")
		if aaa == nil || len(aaa.NSEC.RRs) == 0 {
			t.Fatal("precondition: aaa.example. has no NSEC of the secondary's")
		}
		removed := []dns.RR{ixA(t, "aaa.example.", "10.0.0.7")}
		removed = append(removed, aaa.RRtypes.GetOnlyRRSet(dns.TypeA).RRSIGs...)
		removed = append(removed, aaa.NSEC.RRs...)
		removed = append(removed, aaa.NSEC.RRSIGs...)
		applyIxfrAndPublish(t, zd, ixDeltaStream(t, 7, 8, removed,
			[]dns.RR{ixA(t, "new.example.", "10.0.0.11"), ixA(t, "new.example.", "10.0.0.12")}))
		counted(t, zd, 7-1+2)
	})

	t.Run("a secondary that does not sign", func(t *testing.T) {
		zd := ixBase(t, ixResignZone+
			"aaa.example.\t3600\tIN\tRRSIG\tA 13 2 3600 20270101000000 20261201000000 12345 example. AAAA\n")
		zd.IncomingSerial = 7
		counted(t, zd, 8)
		newZd := &ZoneData{ZoneName: zd.ZoneName, ZoneStore: MapZone, Logger: discardLogger()}
		if err := zd.applyIxfrToScratch(newZd, delta(t)); err != nil {
			t.Fatal(err)
		}
		if want := countedRecords(8 - 2 + 2); newZd.inRecords != want {
			t.Errorf("the delta's count is %+v, want %+v", newZd.inRecords, want)
		}
	})

	// An arrived signature deleted by name, as a sound signed upstream deletes
	// it, comes off too.
	t.Run("a secondary that does not sign, the signature deleted by name", func(t *testing.T) {
		const sig = "aaa.example.\t3600\tIN\tRRSIG\tA 13 2 3600 20270101000000 20261201000000 12345 example. AAAA"
		zd := ixBase(t, ixResignZone+sig+"\n")
		zd.IncomingSerial = 7
		counted(t, zd, 8)
		rr, err := dns.NewRR(sig)
		if err != nil {
			t.Fatal(err)
		}
		newZd := &ZoneData{ZoneName: zd.ZoneName, ZoneStore: MapZone, Logger: discardLogger()}
		if err := zd.applyIxfrToScratch(newZd, ixDeltaStream(t, 7, 8,
			[]dns.RR{ixA(t, "aaa.example.", "10.0.0.7"), rr},
			[]dns.RR{ixA(t, "new.example.", "10.0.0.11"), ixA(t, "new.example.", "10.0.0.12")})); err != nil {
			t.Fatal(err)
		}
		if want := countedRecords(8 - 2 + 2); newZd.inRecords != want {
			t.Errorf("the delta's count is %+v, want %+v", newZd.inRecords, want)
		}
	})
}
