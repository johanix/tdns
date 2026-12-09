/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package tdns

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/johanix/tdns/v2/edns0"
	"github.com/miekg/dns"
)

func authRowFor(t *testing.T, rep AuthQueryStatsReport, client string) ImrClientStatsRow {
	t.Helper()
	for _, r := range rep.Rows {
		if r.Client == client {
			return r
		}
	}
	t.Fatalf("no row for %s in %+v", client, rep.Rows)
	return ImrClientStatsRow{}
}

func sumCounts(m map[string]uint64) (n uint64) {
	for _, c := range m {
		n += c
	}
	return n
}

// reportTotal is every query the report counts: the rows and the others.
func reportTotal(rep AuthQueryStatsReport) uint64 {
	n := sumCounts(rep.Others)
	for _, r := range rep.Rows {
		n += r.Total
	}
	return n
}

// Without a store the listener gets the handler itself. With one, queries
// are counted under the transport, NOTIFY and UPDATE are not, and the
// handler runs for all.
func TestCountAuthQueries(t *testing.T) {
	var served int
	handler := func(dns.ResponseWriter, *dns.Msg) { served++ }
	ptr := func(f func(dns.ResponseWriter, *dns.Msg)) uintptr { return reflect.ValueOf(f).Pointer() }
	if ptr(countAuthQueries(nil, ctDoT, handler)) != ptr(handler) {
		t.Error("no store: the listener's handler is not the server's own")
	}

	s := newAuthQueryStats(8)
	notify := new(dns.Msg)
	notify.SetNotify("example.test.")
	update := new(dns.Msg)
	update.SetUpdate("example.test.")
	axfr := new(dns.Msg)
	axfr.SetAxfr("example.test.")

	countAuthQueries(s, ctDo53UDP, handler)(&fakeRW{remote: udpFrom("192.0.2.1")}, queryMsg())
	countAuthQueries(s, ctDo53TCP, handler)(&fakeRW{remote: tcpFrom("192.0.2.1")}, axfr)
	countAuthQueries(s, ctDoT, handler)(&fakeRW{remote: tcpFrom("192.0.2.1")}, queryMsg())
	countAuthQueries(s, ctDoQ, handler)(&fakeRW{remote: udpFrom("192.0.2.1")}, queryMsg())
	countAuthQueries(s, ctDoH, handler)(dohWriterFrom(t, "192.0.2.1:44321", queryMsg()), queryMsg())
	countAuthQueries(s, ctDo53UDP, handler)(&fakeRW{remote: udpFrom("192.0.2.1")}, notify)
	countAuthQueries(s, ctDo53TCP, handler)(&fakeRW{remote: tcpFrom("192.0.2.1")}, update)
	if served != 7 {
		t.Fatalf("the server's handler ran %d times, want 7", served)
	}
	r := authRowFor(t, s.Snapshot(nil, false), "192.0.2.1")
	for _, tr := range ImrClientTransports {
		if r.Counts[tr] != 1 {
			t.Errorf("column %s = %d, want 1: NOTIFY and UPDATE are not queries, AXFR is (counts %v)", tr, r.Counts[tr], r.Counts)
		}
	}
}

// On Do53 the counter runs inside the TSIG check, as on DoT: a request whose
// TSIG fails is not counted. A query refused by debug-do53-queries-refused is
// (the client did try Do53), and a message with no question is not.
func TestDo53CountsAsDoT(t *testing.T) {
	s := newAuthQueryStats(0)
	served := 0
	auth := func(w dns.ResponseWriter, r *dns.Msg) {
		served++
		m := new(dns.Msg)
		m.SetReply(r)
		_ = w.WriteMsg(m)
	}
	count := func(h func(dns.ResponseWriter, *dns.Msg)) func(dns.ResponseWriter, *dns.Msg) {
		return countAuthQueries(s, ctDo53UDP, h)
	}

	signed := queryMsg()
	signed.SetTsig("key.example.", dns.HmacSHA256, 300, time.Now().Unix())
	do53Handler(false, auth, count)(&fakeRW{remote: udpFrom("192.0.2.1"), tsigStatus: dns.ErrSig}, signed)
	if n := reportTotal(s.Snapshot(nil, false)); n != 0 || served != 0 {
		t.Errorf("TSIG failed: %d counted, handler ran %d times; want neither", n, served)
	}

	do53Handler(true, auth, count)(&fakeRW{remote: udpFrom("192.0.2.1")}, queryMsg())
	if n := reportTotal(s.Snapshot(nil, false)); n != 1 {
		t.Errorf("refused Do53 query: %d counted, want 1", n)
	}

	empty := new(dns.Msg)
	empty.Opcode = dns.OpcodeQuery
	countAuthQueries(s, ctDoQ, auth)(&fakeRW{remote: udpFrom("192.0.2.1")}, empty)
	if n := reportTotal(s.Snapshot(nil, false)); n != 1 {
		t.Errorf("a message with no question was counted: total %d, want 1", n)
	}
}

// The first N clients get a row each and keep it; later clients are counted
// under the others; a client seen as 192.0.2.1 and as ::ffff:192.0.2.1 is one.
func TestAuthQueryStatsFirstClientsOnly(t *testing.T) {
	s := newAuthQueryStats(3)
	now := time.Now()
	for i := 1; i <= 5; i++ {
		s.record(udpFrom(fmt.Sprintf("192.0.2.%d", i)), ctDo53UDP, false, edns0.PrivacyNone, now)
	}
	s.record(tcpFrom("::ffff:192.0.2.1"), ctDoT, false, edns0.PrivacyNone, now)
	s.record(udpFrom("192.0.2.5"), ctDoQ, false, edns0.PrivacyNone, now)

	rep := s.Snapshot(nil, false)
	if rep.MaxClients != 3 || rep.Clients != 3 || len(rep.Rows) != 3 {
		t.Fatalf("report %+v, want 3 of 3 rows taken", rep)
	}
	if r := authRowFor(t, rep, "192.0.2.1"); r.Counts["do53/udp"] != 1 || r.Counts["dot"] != 1 {
		t.Errorf("192.0.2.1 counts %v, want one Do53/UDP and one DoT (the mapped form is the same client)", r.Counts)
	}
	if rep.Others["do53/udp"] != 2 || rep.Others["doq"] != 1 {
		t.Errorf("others %v, want the 4th and 5th clients' queries: do53/udp 2, doq 1", rep.Others)
	}
	if rep.OthersLastSeen["doq"].IsZero() {
		t.Error("the others have no last-seen time for DoQ")
	}
	if got := reportTotal(rep); got != 7 {
		t.Errorf("rows and others count %d queries, want all 7", got)
	}
}

// With no slots every query is counted under the others: the totals per
// transport are always there.
func TestAuthQueryStatsWithoutSlots(t *testing.T) {
	s := newAuthQueryStats(0)
	s.record(udpFrom("192.0.2.1"), ctDo53UDP, false, edns0.PrivacyNone, time.Now())
	s.record(tcpFrom("192.0.2.2"), ctDoT, false, edns0.PrivacyNone, time.Now())
	rep := s.Snapshot(nil, false)
	if rep.MaxClients != 0 || len(rep.Rows) != 0 || rep.Others["do53/udp"] != 1 || rep.Others["dot"] != 1 {
		t.Errorf("report %+v, want no rows and both queries under the others", rep)
	}
}

// A reset starts a new period with every row free, whatever the filter.
func TestAuthQueryStatsReset(t *testing.T) {
	s := newAuthQueryStats(2)
	s.record(udpFrom("192.0.2.1"), ctDo53UDP, false, edns0.PrivacyNone, time.Now())
	s.record(udpFrom("192.0.2.2"), ctDo53UDP, false, edns0.PrivacyNone, time.Now())
	s.record(udpFrom("192.0.2.3"), ctDo53UDP, false, edns0.PrivacyNone, time.Now())

	if all := s.Snapshot(nil, false); all.Others["do53/udp"] != 1 {
		t.Errorf("the third client is not under the others: %+v", all)
	}
	filter, _ := ParseClientFilter([]string{"192.0.2.1"})
	rep := s.Snapshot(filter, true)
	if !rep.Reset || rep.Clients != 2 || len(rep.Rows) != 1 || rep.Others != nil {
		t.Errorf("snapshot %+v, want one of the two rows shown, no others (a filter cannot select them), reset", rep)
	}
	s.record(udpFrom("192.0.2.3"), ctDoT, false, edns0.PrivacyNone, time.Now())
	after := s.Snapshot(nil, false)
	if after.Clients != 1 || len(after.Others) != 0 || !after.Since.After(rep.Since) {
		t.Errorf("after reset %+v, want the third client in a freed row and nothing else", after)
	}
	if r := authRowFor(t, after, "192.0.2.3"); r.Counts["dot"] != 1 || r.Total != 1 {
		t.Errorf("192.0.2.3 after reset: %v", r.Counts)
	}
}

// Many goroutines, no locks: no address gets two rows, no more rows than
// slots are taken, and every query is counted once, in a row or the others.
// Run with -race.
func TestAuthQueryStatsConcurrent(t *testing.T) {
	const goroutines, perG, slots = 16, 2000, 8
	s := newAuthQueryStats(slots)
	var wg sync.WaitGroup
	for g := 0; g < goroutines; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < perG; i++ {
				// Every goroutine starts with the same few new addresses,
				// to race for the same free slots, then spreads out.
				addr := fmt.Sprintf("10.0.0.%d", i%4)
				if i >= 100 {
					addr = fmt.Sprintf("10.%d.%d.%d", g, (i/250)%250, i%250)
				}
				s.record(udpFrom(addr), clientTransport(i%int(numClientTransports)), false, edns0.PrivacyNone, time.Now())
				if i%500 == 0 {
					s.Snapshot(nil, false)
				}
			}
		}(g)
	}
	wg.Wait()

	rep := s.Snapshot(nil, false)
	if rep.Clients > slots {
		t.Errorf("%d rows taken, there are %d slots", rep.Clients, slots)
	}
	seen := map[string]bool{}
	for _, r := range rep.Rows {
		if seen[r.Client] {
			t.Errorf("%s has two rows", r.Client)
		}
		seen[r.Client] = true
	}
	for i := 0; i < 4; i++ {
		if a := fmt.Sprintf("10.0.0.%d", i); !seen[a] {
			t.Errorf("%s, among the first addresses every goroutine used, has no row: %v", a, rep.Rows)
		}
	}
	if got, want := reportTotal(rep), uint64(goroutines*perG); got != want {
		t.Errorf("rows and others count %d queries, want %d", got, want)
	}
}

// Queries keep being counted while another goroutine resets: each one lands
// in exactly one period, none is lost in a swap. Run with -race.
func TestAuthQueryStatsResetUnderLoad(t *testing.T) {
	s := newAuthQueryStats(4)
	stop := make(chan struct{})
	var counted uint64
	var mu sync.Mutex
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
			}
			rep := s.Snapshot(nil, true)
			mu.Lock()
			counted += reportTotal(rep)
			mu.Unlock()
		}
	}()
	const n = 20000
	for i := 0; i < n; i++ {
		s.record(udpFrom(fmt.Sprintf("192.0.2.%d", i%10)), ctDo53UDP, false, edns0.PrivacyNone, time.Now())
	}
	close(stop)
	wg.Wait()
	counted += reportTotal(s.Snapshot(nil, false))
	if counted != n {
		t.Errorf("%d queries counted over the periods, %d were sent", counted, n)
	}
}

// The last-seen time never goes back: a query that took longer to be counted
// than a later one leaves the later time in place.
func TestStoreLatest(t *testing.T) {
	var a atomic.Int64
	storeLatest(&a, 200)
	storeLatest(&a, 100)
	if a.Load() != 200 {
		t.Errorf("last seen %d after 200 then 100, want 200", a.Load())
	}
	storeLatest(&a, 300)
	if a.Load() != 300 {
		t.Errorf("last seen %d after 300, want 300", a.Load())
	}
}

// The store exists only in tdns-auth; it has rows only when client-stats is
// on, as many as the tuning says, 8 by default.
func TestAuthQueryStatsFor(t *testing.T) {
	saved := Globals.App.Type
	t.Cleanup(func() { Globals.App.Type = saved })

	conf := &Config{}
	Globals.App.Type = AppTypeAuth
	if s := authQueryStatsFor(conf); s == nil || s.rows != 0 {
		t.Errorf("default: store %+v, want one with no rows (the totals are always counted)", s)
	}
	conf.AuthEngine.Tuning.ClientStatsSlots = 4
	if s := authQueryStatsFor(conf); s == nil || s.rows != 0 {
		t.Errorf("slots set, client-stats off: store %+v, want no rows", s)
	}
	conf.AuthEngine.ClientStats.Enabled = true
	if s := authQueryStatsFor(conf); s == nil || s.rows != 4 {
		t.Errorf("client-stats on, slots 4: store %+v", s)
	}
	conf.AuthEngine.Tuning.ClientStatsSlots = 0
	if s := authQueryStatsFor(conf); s == nil || s.rows != DefaultAuthClientStatsSlots {
		t.Errorf("client-stats on, slots unset: store %+v, want %d rows", s, DefaultAuthClientStatsSlots)
	}
	Globals.App.Type = AppTypeAgent
	if authQueryStatsFor(conf) != nil {
		t.Error("tdns-agent made a store it has no command to read")
	}
}

// client-stats-slots outside 0..64 is refused, under its own key.
func TestAuthTuningValidate(t *testing.T) {
	for _, tc := range []struct {
		slots int
		ok    bool
	}{{0, true}, {8, true}, {MaxAuthClientStatsSlots, true}, {-1, false}, {MaxAuthClientStatsSlots + 1, false}} {
		err := AuthTuningConf{ClientStatsSlots: tc.slots}.Validate()
		if (err == nil) != tc.ok {
			t.Errorf("client-stats-slots %d: error %v, want ok=%v", tc.slots, err, tc.ok)
		}
		if err != nil && !strings.Contains(err.Error(), "authengine.tuning.client-stats-slots") {
			t.Errorf("error %q does not name authengine.tuning.client-stats-slots", err)
		}
	}
}

// /stats client-transports: says so before the counters start, filters the
// rows it returns, and with reset frees every row.
func TestAuthStatsAPI(t *testing.T) {
	conf := &Config{}
	call := func(sp StatsPost) StatsResponse {
		t.Helper()
		body, _ := json.Marshal(sp)
		rec := httptest.NewRecorder()
		APIstats(conf)(rec, httptest.NewRequest(http.MethodPost, "/stats", bytes.NewReader(body)))
		var resp StatsResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("decode: %v (%s)", err, rec.Body.String())
		}
		return resp
	}

	if resp := call(StatsPost{Command: "client-transports"}); !resp.Error {
		t.Errorf("counters not started, yet no error: %+v", resp)
	}

	s := newAuthQueryStats(8)
	conf.Internal.authQueryStats.Store(s)
	s.record(udpFrom("192.0.2.1"), ctDoT, false, edns0.PrivacyNone, time.Now())
	s.record(udpFrom("198.51.100.1"), ctDo53UDP, false, edns0.PrivacyNone, time.Now())

	resp := call(StatsPost{Command: "client-transports", Clients: []string{"192.0.2.0/24"}, Reset: true})
	if resp.Error || resp.ClientTransports == nil {
		t.Fatalf("response %+v", resp)
	}
	rep := resp.ClientTransports
	if len(rep.Rows) != 1 || rep.Rows[0].Client != "192.0.2.1" || rep.Rows[0].Counts["dot"] != 1 || rep.Clients != 2 || !rep.Reset {
		t.Errorf("report %+v, want only 192.0.2.1 (one DoT query) of the two held, and reset", rep)
	}
	if after := s.Snapshot(nil, false); after.Clients != 0 {
		t.Errorf("after reset %d rows taken, want 0: the filter must not limit the reset", after.Clients)
	}

	rec := httptest.NewRecorder()
	APIstats(conf)(rec, httptest.NewRequest(http.MethodPost, "/stats", strings.NewReader("{not json")))
	var bad StatsResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &bad); rec.Code != http.StatusBadRequest || err != nil || !bad.Error {
		t.Errorf("a body that does not decode: status %d, %+v (%v), want 400 and an error", rec.Code, bad, err)
	}

	if resp := call(StatsPost{Command: "no-such"}); !resp.Error {
		t.Errorf("unknown command answered without an error: %+v", resp)
	}
	if resp := call(StatsPost{Command: "client-transports", Clients: []string{"not-an-address"}}); !resp.Error {
		t.Errorf("a bad filter answered without an error: %+v", resp)
	}
}
