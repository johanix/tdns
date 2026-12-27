/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package cache

import (
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"

	core "github.com/johanix/tdns/v2/core"
)

func failKeyFor(zone string) FailKey {
	return FailKey{Zone: zone, Transport: core.TransportDo53, Addr: "192.0.2.1", Kind: FailTimeout}
}

// The same fail again counts up and moves to the front; a new one, when the
// list is full, drops the one seen longest ago. The count per transport
// keeps them all.
func TestRecordFailKeepsTheLatestDistinctFails(t *testing.T) {
	as := NewAuthServer("ns.example.")
	for i, zone := range []string{"a.", "b.", "A.", "c."} {
		as.RecordFail(failKeyFor(zone), FailQuery{Client: fmt.Sprint(i)}, i == 2, fmt.Errorf("error %d", i), 2)
	}
	ts := as.SnapshotTransportStats()
	if ts.Failed[core.TransportDo53] != 4 {
		t.Errorf("%d failed, want 4", ts.Failed[core.TransportDo53])
	}
	if len(ts.Fails) != 2 || ts.Fails[0].Zone != "c." || ts.Fails[1].Zone != "a." {
		t.Fatalf("fails %+v, want c. then a.", ts.Fails)
	}
	if a := ts.Fails[1]; a.Count != 2 || a.Probes != 1 || a.Error != "error 2" || a.Query.Client != "2" || a.Last.IsZero() {
		t.Errorf("a. is %+v, want 2 fails, 1 a probe, with the latest one's error, query and time", a)
	}
	// What a snapshot holds is not changed by a later fail.
	as.RecordFail(failKeyFor("a."), FailQuery{}, false, errors.New("later"), 2)
	if ts.Fails[0].Zone != "c." || ts.Fails[1].Count != 2 {
		t.Errorf("the snapshot changed to %+v", ts.Fails)
	}
}

// Each part of the key makes a fail another one.
func TestRecordFailKey(t *testing.T) {
	as := NewAuthServer("ns.example.")
	base := failKeyFor("a.")
	tcp, addr, kind := base, base, base
	tcp.Transport, addr.Addr, kind.Kind = core.TransportDo53TCP, "2001:db8::1", FailRefused
	for _, k := range []FailKey{base, tcp, addr, kind, base} {
		as.RecordFail(k, FailQuery{}, false, io.EOF, 10)
	}
	if got := as.SnapshotTransportStats().Fails; len(got) != 4 || got[0].FailKey != base || got[0].Count != 2 {
		t.Errorf("fails %+v, want 4, the first seen twice", got)
	}
}

// With 0 only the count is kept, a reset clears the fails, and an evicted
// server's later fails go to the evicted total without details.
func TestRecordFailOffResetAndEvicted(t *testing.T) {
	as := NewAuthServer("ns.example.")
	as.RecordFail(failKeyFor("a."), FailQuery{}, false, io.EOF, 10)
	as.RecordFail(failKeyFor("a."), FailQuery{}, false, io.EOF, 0)
	if ts := as.SnapshotTransportStats(); len(ts.Fails) != 0 || ts.Failed[core.TransportDo53] != 2 {
		t.Errorf("with 0: %+v, want 2 failed and no details", ts)
	}
	as.RecordFail(failKeyFor("a."), FailQuery{}, false, io.EOF, 10)
	if ts := as.TakeTransportStats(); len(ts.Fails) != 1 {
		t.Errorf("taken fails %+v, want 1", ts.Fails)
	}
	if ts := as.SnapshotTransportStats(); len(ts.Fails) != 0 {
		t.Errorf("after a reset: %+v, want none", ts.Fails)
	}
	into := NewAuthServer("evicted")
	as.retire(into)
	as.RecordFail(failKeyFor("a."), FailQuery{}, false, io.EOF, 10)
	if ts := into.SnapshotTransportStats(); ts.Failed[core.TransportDo53] != 1 || len(ts.Fails) != 0 ||
		len(ts.EvictedFails) != 1 || ts.EvictedFails[0].Server != as.Name {
		t.Errorf("evicted total %+v, want 1 failed, in the evicted servers' list", ts)
	}
	as.RecordFail(failKeyFor("b."), FailQuery{}, false, io.EOF, 0)
	if ts := into.SnapshotTransportStats(); ts.Failed[core.TransportDo53] != 2 || len(ts.EvictedFails) != 1 {
		t.Errorf("evicted total %+v, want the second counted without details", ts)
	}
}

// The evicted servers share one list, which holds the latest fails however
// many servers are evicted, and one entry for a fail seen before. Of fails at
// the same time, as a coarse clock gives, the one added last is the latest.
func TestEvictedFailsAreBounded(t *testing.T) {
	const servers = 3 * MaxEvictedFails
	start := time.Now()
	for name, step := range map[string]time.Duration{"distinct times": time.Second, "one time": 0} {
		into := NewAuthServer("evicted")
		evict := func(server string, at time.Time) {
			as := NewAuthServer(server)
			as.RecordFail(failKeyFor("a."), FailQuery{}, true, io.EOF, 10)
			ts := as.retire(into)
			ts.Fails[0].Last = at
			into.addTransportStats(server, ts)
		}
		for i := range servers {
			evict(fmt.Sprintf("ns%d.example.", i), start.Add(time.Duration(i)*step))
		}
		last := fmt.Sprintf("ns%d.example.", servers-1)
		evict(strings.ToUpper(last), start.Add(servers*step)) // a name is the same in any case
		evict("old.example.", start.Add(-time.Second))        // evicted last, but its fail is the oldest
		ts := into.SnapshotTransportStats()
		if len(ts.EvictedFails) != MaxEvictedFails || ts.Failed[core.TransportDo53] != servers+2 {
			t.Fatalf("%s: %d fails listed of %d, want %d of %d", name, len(ts.EvictedFails), ts.Failed[core.TransportDo53], MaxEvictedFails, servers+2)
		}
		if f := ts.EvictedFails[0]; !strings.EqualFold(f.Server, last) || f.Count != 2 || f.Probes != 2 {
			t.Errorf("%s: first %+v, want %s with 2 fails, both probes", name, f, last)
		}
		for i, f := range ts.EvictedFails[1:] {
			if want := fmt.Sprintf("ns%d.example.", servers-2-i); f.Server != want {
				t.Fatalf("%s: entry %d is %s, want %s", name, i+1, f.Server, want)
			}
		}
		into.TakeTransportStats()
		if ts := into.SnapshotTransportStats(); len(ts.EvictedFails) != 0 {
			t.Errorf("%s: %d fails left after a reset", name, len(ts.EvictedFails))
		}
	}
}

// A server's fails keep their order, the latest first, when it is evicted,
// also those at the same time, and the oldest of them go when the list is full.
func TestEvictedFailsOfOneServer(t *testing.T) {
	into, as, at := NewAuthServer("evicted"), NewAuthServer("ns.example."), time.Now()
	const fails = MaxEvictedFails + 5
	for i := range fails {
		as.RecordFail(failKeyFor(fmt.Sprintf("z%d.", i)), FailQuery{}, false, io.EOF, fails)
	}
	ts := as.retire(into)
	for i := range ts.Fails {
		ts.Fails[i].Last = at
	}
	into.addTransportStats(as.Name, ts)
	got := into.SnapshotTransportStats().EvictedFails
	if len(got) != MaxEvictedFails {
		t.Fatalf("%d fails listed, want %d", len(got), MaxEvictedFails)
	}
	for i, f := range got {
		if want := fmt.Sprintf("z%d.", fails-1-i); f.Zone != want {
			t.Fatalf("entry %d is for %s, want %s", i, f.Zone, want)
		}
	}
}

func TestFailKind(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want string
	}{
		{fmt.Errorf("read udp: %w", os.ErrDeadlineExceeded), FailTimeout},
		{errors.New("failed to connect to QUIC server: timeout: no recent network activity"), FailTimeout},
		{errors.New("net/http: TLS handshake timeout"), FailTimeout},
		{fmt.Errorf("dial tcp: %w", syscall.ECONNREFUSED), FailRefused},
		{errors.New("read: connection refused"), FailRefused},
		{fmt.Errorf("dial udp: %w", syscall.ENETUNREACH), FailUnreachable},
		{errors.New("connect: no route to host"), FailUnreachable},
		{tls.RecordHeaderError{Msg: "first record does not look like a TLS handshake"}, FailTLS},
		{errors.New("remote error: tls: handshake failure"), FailTLS},
		{errors.New("CRYPTO_ERROR 0x178 (remote): tls: no application protocol"), FailTLS},
		{io.EOF, FailReset},
		{fmt.Errorf("read tcp: %w", syscall.ECONNRESET), FailReset},
		{errors.New("HTTP status 503"), FailOther},
	} {
		if got := FailKind(tc.err); got != tc.want {
			t.Errorf("FailKind(%v) = %s, want %s", tc.err, got, tc.want)
		}
	}
}

// A server's own text in an error cannot reach a terminal as control codes,
// nor fill the list.
func TestFailErrorText(t *testing.T) {
	got := failErrorText(errors.New("\x1b[2J\n" + strings.Repeat("x", 1000)))
	if strings.ContainsAny(got, "\x1b\n") || len(got) != maxFailErrorLen+len("...") {
		t.Errorf("text %q (%d bytes)", got, len(got))
	}
}
