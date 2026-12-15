package xfr

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

// The record cap on a transfer stream (count.go), from tdns#1321.

// zoneStream is a whole zone at serial as a transfer carries it: the SOA, the
// zone's 2+extra other records, and the SOA again. 3+extra records.
func zoneStream(t testing.TB, serial uint32, extra int) []dns.RR {
	t.Helper()
	text := []string{testSOA(serial), "example. 3600 IN NS ns.example.", "ns.example. 3600 IN A 10.0.0.1"}
	for i := range extra {
		text = append(text, fmt.Sprintf("h%d.example. 3600 IN A 10.1.%d.%d", i, i/250, i%250+1))
	}
	return testRRs(t, append(text, testSOA(serial))...)
}

// deltaStream is a difference sequence from 7 to 20 that adds n records.
func deltaStream(t testing.TB, n int) []dns.RR {
	t.Helper()
	text := []string{testSOA(20), testSOA(7)}
	for i := range n {
		text = append(text, fmt.Sprintf("d%d.example. 3600 IN A 10.0.0.9", i))
	}
	return testRRs(t, append(text, testSOA(20), testSOA(20))...)
}

// capFeeder stands in for the DNS library's transfer reader: it sends envs
// one at a time on an unbuffered channel, as the reader does, until abort
// closes the connection under it, and then reports that and ends. exited is
// closed when it has: a stream the cap stopped left no reader behind.
func capFeeder(envs []*dns.Envelope) (ch chan *dns.Envelope, abort func(), exited <-chan struct{}) {
	ch = make(chan *dns.Envelope)
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer close(ch)
		for _, e := range envs {
			select {
			case ch <- e:
			case <-stop:
				ch <- &dns.Envelope{Error: net.ErrClosed}
				return
			}
		}
	}()
	var once sync.Once
	return ch, func() { once.Do(func() { close(stop) }) }, done
}

// envelopes splits rrs into messages of two records.
func envelopes(rrs []dns.RR) []*dns.Envelope {
	var out []*dns.Envelope
	for i := 0; i < len(rrs); i += 2 {
		out = append(out, &dns.Envelope{RR: rrs[i:min(i+2, len(rrs))]})
	}
	return out
}

func readerExited(t *testing.T, exited <-chan struct{}) {
	t.Helper()
	select {
	case <-exited:
	case <-time.After(3 * time.Second):
		t.Error("the transfer reader was left behind, parked on its next send")
	}
}

func TestOverCap(t *testing.T) {
	for _, c := range []struct {
		n, limit int
		over     bool
	}{
		{1_000_000, 0, false}, // no cap
		{5, -1, false},        // a negative cap is none too
		{4, 3, false},         // SOA, 2 records, SOA: a zone of exactly 3
		{5, 3, true},          // a 4th record, or the closing SOA of a zone of 4
		{2, 1, false},         // a zone that is its SOA alone
		{3, 1, true},
		{4, math.MaxInt, false}, // limit+1 would wrap and refuse it
		{math.MaxInt, math.MaxInt, false},
	} {
		if got := overCap(c.n, c.limit); got != c.over {
			t.Errorf("overCap(%d, %d) = %v, want %v", c.n, c.limit, got, c.over)
		}
	}
}

func TestDrainStopsAtTheCap(t *testing.T) {
	zd := &Zone{ZoneName: "example.", ZoneStore: MapZone, Data: core.NewNameMap[OwnerData]()}

	// A zone of 3+20 records against a cap of 6: stopped at the 8th record.
	ch, abort, exited := capFeeder(envelopes(zoneStream(t, 20, 20)))
	n, err := zd.DrainTransferEnvelopes(context.Background(), ch, "192.0.2.1:53", false, abort, 6)
	var capErr *CapError
	if !errors.As(err, &capErr) {
		t.Fatalf("err %v, want a CapError", err)
	}
	if n != 8 || capErr.Records != 7 || capErr.Serial != 20 || capErr.Max != 6 || capErr.Delta || capErr.Result ||
		capErr.Upstream != "192.0.2.1:53" || capErr.Zone != "example." {
		t.Errorf("stopped at %d with %+v; want 8 received, 7 records, serial 20, max 6, not a delta", n, capErr)
	}
	readerExited(t, exited)

	// A zone of exactly the cap passes.
	ch, abort, exited = capFeeder(envelopes(zoneStream(t, 20, 3))) // 6 records
	if n, err := zd.DrainTransferEnvelopes(context.Background(), ch, "192.0.2.1:53", false, abort, 6); err != nil || n != 7 {
		t.Errorf("a zone of 6 records under a cap of 6: %d received, %v", n, err)
	}
	readerExited(t, exited)
}

func TestCollectStopsAtTheCap(t *testing.T) {
	// A whole zone in answer to the IXFR.
	ch, abort, exited := capFeeder(envelopes(zoneStream(t, 20, 20)))
	rrs, err := collectTransferEnvelopes(context.Background(), "example.", "192.0.2.1:53", ch, abort, 6)
	var capErr *CapError
	if !errors.As(err, &capErr) || rrs != nil {
		t.Fatalf("whole zone: %d records, err %v; want a CapError and nothing kept", len(rrs), err)
	}
	if capErr.Delta || capErr.Serial != 20 || capErr.Records != 7 {
		t.Errorf("whole zone: %+v, want serial 20, 7 records, not a delta", capErr)
	}
	readerExited(t, exited)

	// A difference sequence.
	ch, abort, exited = capFeeder(envelopes(deltaStream(t, 10)))
	_, err = collectTransferEnvelopes(context.Background(), "example.", "192.0.2.1:53", ch, abort, 6)
	if !errors.As(err, &capErr) || !capErr.Delta || capErr.Serial != 20 {
		t.Errorf("delta: err %v, want a CapError for a delta at serial 20", err)
	}
	if err != nil && !strings.Contains(err.Error(), "incremental transfer of example. serial 20") {
		t.Errorf("delta: %q does not say it was an incremental transfer", err)
	}
	readerExited(t, exited)

	// No cap: everything.
	ch, abort, exited = capFeeder(envelopes(zoneStream(t, 20, 20)))
	if rrs, err := collectTransferEnvelopes(context.Background(), "example.", "192.0.2.1:53", ch, abort, 0); err != nil || len(rrs) != 24 {
		t.Errorf("no cap: %d records, %v; want all 24", len(rrs), err)
	}
	readerExited(t, exited)
}

// What a refusal says: the zone, the serial, the upstream and the cap, and
// whether it was a delta or the zone a transfer would leave. Nothing about
// where the cap came from, which xfr does not know.
func TestCapErrorText(t *testing.T) {
	for _, c := range []struct {
		err  CapError
		want string
	}{
		{CapError{Zone: "example.", Upstream: "192.0.2.1:53", Serial: 20, Records: 7, Max: 6},
			"transfer of example. serial 20 from 192.0.2.1:53 stopped: more than 6 records"},
		{CapError{Zone: "example.", Upstream: "192.0.2.1:53", Serial: 20, Records: 7, Max: 6, Delta: true},
			"incremental transfer of example. serial 20 from 192.0.2.1:53 stopped: more than 6 records"},
		{CapError{Zone: "example.", Upstream: "192.0.2.1:53", Serial: 20, Records: 9, Max: 6, Result: true},
			"transfer of example. serial 20 from 192.0.2.1:53 refused: the zone would have 9 records, more than 6"},
	} {
		if got := c.err.Error(); got != c.want {
			t.Errorf("%q, want %q", got, c.want)
		}
	}
}

// axfrUpstream answers any transfer with rrs, two records a message.
func axfrUpstream(t *testing.T, rrs []dns.RR) PeerConf {
	t.Helper()
	return tcpUpstream(t, func(w dns.ResponseWriter, r *dns.Msg) {
		for i := 0; i < len(rrs); i += 2 {
			m := new(dns.Msg)
			m.SetReply(r)
			m.Authoritative = true
			m.Answer = rrs[i:min(i+2, len(rrs))]
			if w.WriteMsg(m) != nil {
				return
			}
		}
	})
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

// noReaderLeft fails unless the transfer readers are back to before within a
// few seconds: a transfer stopped by the cap left none behind.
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

// A program with nothing but xfr transfers a zone under a cap and learns its
// size, or that it is too big: then the stream is stopped there, and its
// reader let go.
func TestAxfrInUnderACap(t *testing.T) {
	ctx := context.Background()
	z := &Zone{ZoneName: testZone}
	serial, records, err := z.AxfrIn(ctx, axfrUpstream(t, zoneStream(t, 20, 4)), Inbound{MaxRecords: 7})
	if err != nil || serial != 20 || records != 7 {
		t.Errorf("a zone of 7 under a cap of 7: serial %d, %d records, %v", serial, records, err)
	}
	if _, ok := z.Data.Get("h3.example."); !ok {
		t.Error("the zone that fits was not kept")
	}

	before := transferReaders()
	up := axfrUpstream(t, zoneStream(t, 20, 200))
	_, _, err = (&Zone{ZoneName: testZone}).AxfrIn(ctx, up, Inbound{MaxRecords: 7})
	var capErr *CapError
	if !errors.As(err, &capErr) || capErr.Serial != 20 || capErr.Records != 8 || capErr.Max != 7 ||
		capErr.Upstream != up.Addr || capErr.Delta {
		t.Errorf("a zone of 203 under a cap of 7: %v; want serial 20 stopped at 8 records", err)
	}
	noReaderLeft(t, before)
}

// An IXFR answered with the whole zone is held to the same cap, and says it
// was the zone, not a change.
func TestIxfrInUnderACap(t *testing.T) {
	before := transferReaders()
	up := axfrUpstream(t, zoneStream(t, 20, 200))
	_, _, err := (&Zone{ZoneName: testZone}).IxfrIn(context.Background(), up, 7, Inbound{MaxRecords: 7})
	var capErr *CapError
	if !errors.As(err, &capErr) || capErr.Delta || capErr.Serial != 20 {
		t.Errorf("a whole zone of 203 in answer, under a cap of 7: %v", err)
	}
	noReaderLeft(t, before)
}

// AxfrCount sizes a zone without keeping it, under the same cap.
func TestAxfrCount(t *testing.T) {
	ctx := context.Background()
	if serial, records, err := AxfrCount(ctx, "example", axfrUpstream(t, zoneStream(t, 20, 4)), Inbound{}); err != nil ||
		serial != 20 || records != 7 {
		t.Errorf("no cap: serial %d, %d records, %v; want 20 and 7", serial, records, err)
	}

	before := transferReaders()
	_, _, err := AxfrCount(ctx, testZone, axfrUpstream(t, zoneStream(t, 20, 200)), Inbound{MaxRecords: 7})
	var capErr *CapError
	if !errors.As(err, &capErr) || capErr.Serial != 20 || capErr.Records != 8 {
		t.Errorf("a zone of 203 under a cap of 7: %v; want serial 20 stopped at 8 records", err)
	}
	noReaderLeft(t, before)

	other := testRRs(t, "other. 300 IN SOA ns.other. host.other. 20 3600 600 86400 300",
		"other. 300 IN SOA ns.other. host.other. 20 3600 600 86400 300")
	if _, _, err := AxfrCount(ctx, testZone, axfrUpstream(t, other), Inbound{}); err == nil {
		t.Error("another zone's transfer was counted as this one")
	}
}

// Inbound's timeouts reach the transfer. A primary that pauses longer than
// ReadTimeout between messages fails it, and one that pauses less does not:
// a caller can give a slow primary more than the library's 2 seconds.
func TestInboundTimeouts(t *testing.T) {
	ctx := context.Background()
	rrs := zoneStream(t, 20, 4)
	paused := tcpUpstream(t, func(w dns.ResponseWriter, r *dns.Msg) {
		for i := 0; i < len(rrs); i += 2 {
			if i > 0 {
				time.Sleep(300 * time.Millisecond)
			}
			m := new(dns.Msg)
			m.SetReply(r)
			m.Authoritative = true
			m.Answer = rrs[i:min(i+2, len(rrs))]
			if w.WriteMsg(m) != nil {
				return
			}
		}
	})
	if _, _, err := AxfrCount(ctx, testZone, paused, Inbound{ReadTimeout: 100 * time.Millisecond}); err == nil {
		t.Error("a pause of 300 ms passed a read timeout of 100 ms")
	}
	if _, records, err := AxfrCount(ctx, testZone, paused, Inbound{ReadTimeout: time.Second}); err != nil || records != 7 {
		t.Errorf("a pause of 300 ms under a read timeout of 1 s: %d records, %v", records, err)
	}

	msg := new(dns.Msg)
	msg.SetAxfr(testZone)
	ch, tr, err := (&Zone{ZoneName: testZone}).OpenTransferStream(ctx, axfrUpstream(t, rrs), msg,
		Inbound{DialTimeout: 3 * time.Second, ReadTimeout: 7 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	for range ch {
	}
	_ = tr.Close()
	if tr.DialTimeout != 3*time.Second || tr.ReadTimeout != 7*time.Second {
		t.Errorf("the transfer's timeouts: dial %s, read %s; want 3s and 7s", tr.DialTimeout, tr.ReadTimeout)
	}
}
