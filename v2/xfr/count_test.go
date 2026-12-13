package xfr

import (
	"context"
	"errors"
	"fmt"
	"net"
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
