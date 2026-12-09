/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package tdns

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	imrcore "github.com/johanix/tdns/v2/imr"

	"github.com/johanix/tdns/v2/cache"
	core "github.com/johanix/tdns/v2/core"
	"github.com/johanix/tdns/v2/edns0"
	"github.com/miekg/dns"
)

func authTransportsTestCache(t *testing.T) *cache.RRsetCacheT {
	t.Helper()
	rc := cache.NewRRsetCache(log.New(io.Discard, "", 0), false, false)
	ns1 := rc.GetOrCreateAuthServer("ns1.example.net.")
	// The signal as a server sends it, through the path a received one takes.
	if !imrcore.ApplyTransportSignal(ns1, map[string]uint8{"do53": 100, "dot": 50}) {
		t.Fatal("applyTransportMapToServer refused the signal")
	}
	ns1.IncrementUsedCounter(core.TransportDo53, cache.ClassNone)
	ns1.IncrementUsedCounter(core.TransportDo53TCP, cache.ClassInternal)
	ns1.IncrementUsedCounter(core.TransportDoT, cache.ClassStrict)
	ns1.IncrementFailedCounter(core.TransportDoT)
	ns1.IncrementFailedCounter(core.TransportDoQ)
	ns1.IncrementTruncated()
	rc.GetOrCreateAuthServer("ns2.example.net.").IncrementUsedCounter(core.TransportDo53, cache.ClassNone)
	rc.GetOrCreateAuthServer("x.test.") // known, never used
	if err := rc.AddServers("example.net.", map[string]*cache.AuthServer{"ns1.example.net.": ns1}); err != nil {
		t.Fatalf("AddServers: %v", err)
	}
	return rc
}

// Rows carry the counts under the client-stats column names, Do53 over UDP and
// TCP apart, the signal as given, and "no signal" as no signal.
func TestImrAuthTransportsSnapshot(t *testing.T) {
	rep := ImrAuthTransportsSnapshot(authTransportsTestCache(t), nil, "", false)
	if rep.Servers != 3 || len(rep.Rows) != 3 {
		t.Fatalf("report %+v, want 3 servers held and shown", rep)
	}
	ns1 := rep.Rows[0]
	if ns1.Server != "ns1.example.net." {
		t.Fatalf("first row %q, want ns1.example.net. (rows by name)", ns1.Server)
	}
	for col, want := range map[string]uint64{"do53/udp": 1, "do53/tcp": 1, "dot": 1} {
		if ns1.Counts[col] != want {
			t.Errorf("ns1 %s = %d, want %d (counts %v)", col, ns1.Counts[col], want, ns1.Counts)
		}
	}
	if ns1.Total != 3 || ns1.FailedTotal != 2 || ns1.Failed["doq"] != 1 || ns1.Truncated != 1 {
		t.Errorf("ns1 total %d failed %d (%v) truncated %d, want 3, 2 (doq 1), 1", ns1.Total, ns1.FailedTotal, ns1.Failed, ns1.Truncated)
	}
	// The signal as received: what the server named, not the defaults, in
	// its tokens: do53:100 is udp:100 and tcp:100.
	if len(ns1.Signal) != 3 || ns1.Signal["dot"] != 50 || ns1.Signal["udp"] != 100 || ns1.Signal["tcp"] != 100 || ns1.SignalSource != "oots" || len(ns1.Zones) != 1 || !ns1.Shared {
		t.Errorf("ns1 signal %v (%s) zones %v shared %v, want udp:100 tcp:100 dot:50 (do53:100 dot:50 as given), [example.net.], shared", ns1.Signal, ns1.SignalSource, ns1.Zones, ns1.Shared)
	}
	// The answers by class, under the same column names.
	if ns1.ByPrivacy["none"]["do53/udp"] != 1 || ns1.ByPrivacy["internal"]["do53/tcp"] != 1 || ns1.ByPrivacy["strict"]["dot"] != 1 || len(ns1.ByPrivacy) != 3 {
		t.Errorf("ns1 by privacy %v, want none do53/udp 1, internal do53/tcp 1, strict dot 1", ns1.ByPrivacy)
	}
	// What selection gives: DoT its weight, Do53 the rest (not its own 100).
	if e := ns1.Expected; e["none"]["do53"] != 50 || e["none"]["dot"] != 50 || e["opportunistic"]["dot"] != 100 || e["strict"]["dot"] != 100 {
		t.Errorf("ns1 expected %v, want none do53 50 dot 50, opportunistic and strict dot 100", e)
	}
	if ns1.LastAny.IsZero() || ns1.LastUsed["dot"].IsZero() {
		t.Errorf("ns1 last used %v / %v, want set", ns1.LastAny, ns1.LastUsed)
	}
	if q := rep.Rows[2]; q.Server != "x.test." || q.Signal != nil || q.Total != 0 || !q.LastAny.IsZero() || q.ByPrivacy != nil {
		t.Errorf("x.test. row %+v, want no signal, no traffic", q)
	}
	// Without a signal: Do53 unless the query asks for strict privacy, which
	// such a server cannot carry.
	if e := rep.Rows[2].Expected; e["none"]["do53"] != 100 || e["opportunistic"]["do53"] != 100 || e["strict"] != nil {
		t.Errorf("x.test. expected %v, want do53 100 without and with opportunistic privacy, no strict", e)
	}
}

// A name selects the servers at and below it, never a partial label.
func TestImrAuthTransportsFilter(t *testing.T) {
	filter, err := ParseServerFilter([]string{"example.net", " "})
	if err != nil || len(filter) != 1 || filter[0] != "example.net." {
		t.Fatalf("ParseServerFilter = %v, %v; want [example.net.]", filter, err)
	}
	rep := ImrAuthTransportsSnapshot(authTransportsTestCache(t), filter, "", false)
	if rep.Servers != 3 || len(rep.Rows) != 2 || rep.Rows[0].Server != "ns1.example.net." || rep.Rows[1].Server != "ns2.example.net." {
		t.Errorf("filter example.net.: %d held, rows %+v; want 3 held, ns1 and ns2 shown", rep.Servers, rep.Rows)
	}
	filter, _ = ParseServerFilter([]string{"ample.net."})
	if rep := ImrAuthTransportsSnapshot(authTransportsTestCache(t), filter, "", false); len(rep.Rows) != 0 {
		t.Errorf("filter ample.net. matched %+v; a partial label must not match", rep.Rows)
	}
	if _, err := ParseServerFilter([]string{"bad..name"}); err == nil {
		t.Error("ParseServerFilter accepted bad..name")
	}
	// A zone selects the servers it lists, whatever the case it is typed in.
	rep = ImrAuthTransportsSnapshot(authTransportsTestCache(t), nil, "EXAMPLE.NET.", false)
	if len(rep.Rows) != 1 || rep.Rows[0].Server != "ns1.example.net." || rep.Zone != "EXAMPLE.NET." {
		t.Errorf("zone example.net.: rows %+v, want ns1.example.net. alone (ns2 serves no zone)", rep.Rows)
	}
}

// The evicted servers (#1233): the report carries the slots, how many were
// evicted and their counts folded into one row, which a zone or a server name
// leaves out and a reset clears. ns1, which example.net. lists, takes no slot;
// with no hold, the third unlisted server evicts the least recently used.
func TestImrAuthTransportsEvicted(t *testing.T) {
	rc := authTransportsTestCache(t)
	rc.SetAuthServerSlots(2)
	rc.SetAuthServerHold(0)
	rc.GetOrCreateAuthServer("x.test.") // used again: ns2 is now the least recently used
	rc.GetOrCreateAuthServer("ns3.example.net.").IncrementUsedCounter(core.TransportDoT, cache.ClassStrict)
	rep := ImrAuthTransportsSnapshot(rc, nil, "", false)
	if rep.Slots != 2 || rep.EvictedServers != 1 || rep.Servers != 3 {
		t.Fatalf("report slots %d evicted %d held %d, want 2, 1, 3", rep.Slots, rep.EvictedServers, rep.Servers)
	}
	for _, r := range rep.Rows {
		if r.Server == "ns2.example.net." {
			t.Errorf("ns2, evicted, still has a row: %+v", r)
		}
	}
	ev := rep.Evicted
	if ev == nil || ev.Server != "" || ev.Total != 1 || ev.Counts["do53/udp"] != 1 || ev.ByPrivacy["none"]["do53/udp"] != 1 || ev.Expected != nil {
		t.Fatalf("evicted row %+v, want ns2's one do53/udp answer, no name, nothing expected", ev)
	}
	filter, _ := ParseServerFilter([]string{"example.net."})
	if rep := ImrAuthTransportsSnapshot(rc, filter, "", false); rep.Evicted != nil || rep.EvictedServers != 1 {
		t.Errorf("selected by name: evicted row %+v, %d evicted; want no row, the count", rep.Evicted, rep.EvictedServers)
	}
	if rep := ImrAuthTransportsSnapshot(rc, nil, "example.net.", false); rep.Evicted != nil {
		t.Errorf("selected by zone: evicted row %+v, want none", rep.Evicted)
	}
	ImrAuthTransportsSnapshot(rc, filter, "", true)
	if rep := ImrAuthTransportsSnapshot(rc, nil, "", false); rep.Evicted != nil || rep.EvictedServers != 0 {
		t.Errorf("after a reset: evicted row %+v, %d evicted; want none", rep.Evicted, rep.EvictedServers)
	}
}

// A negative auth-server-slots is a config error, not the default; unset is
// the default, 512.
func TestAuthServerSlotsRefusesANegative(t *testing.T) {
	for _, tc := range []struct {
		slots int
		ok    bool
	}{{0, true}, {10, true}, {-1, false}} {
		if err := (ImrTuningConf{AuthServerSlots: tc.slots}).ValidateAuthServerSlots(); (err == nil) != tc.ok {
			t.Errorf("auth-server-slots %d: error %v, want ok=%v", tc.slots, err, tc.ok)
		}
	}
	var tuning ImrTuningConf
	LoadImrTuningDefaults(&tuning)
	if tuning.AuthServerSlots != cache.DefaultAuthServerSlots || cache.DefaultAuthServerSlots != 512 {
		t.Errorf("default auth-server-slots %d, want 512", tuning.AuthServerSlots)
	}
}

// A reset through a filter still clears every server.
func TestImrAuthTransportsResetIgnoresFilter(t *testing.T) {
	rc := authTransportsTestCache(t)
	filter, _ := ParseServerFilter([]string{"ns2.example.net."})
	if rep := ImrAuthTransportsSnapshot(rc, filter, "", true); !rep.Reset || len(rep.Rows) != 1 {
		t.Fatalf("reset report %+v, want Reset and one row", rep)
	}
	for _, r := range ImrAuthTransportsSnapshot(rc, nil, "", false).Rows {
		if r.Total != 0 || r.FailedTotal != 0 || r.Truncated != 0 {
			t.Errorf("%s after a filtered reset: %+v, want all counters cleared", r.Server, r)
		}
	}
}

// The API command: filters, refuses a bad name, and says so without an engine.
func TestImrAuthTransportsAPI(t *testing.T) {
	prev := Globals.ImrEngine
	t.Cleanup(func() { Globals.ImrEngine = prev })
	call := func(zone string, servers ...string) (ImrMgmtResponse, string) {
		t.Helper()
		body, _ := json.Marshal(ImrMgmtPost{Command: "imr-auth-transports", Data: map[string]interface{}{"servers": servers, "zone": zone}})
		rec := httptest.NewRecorder()
		(&Config{}).APIimr()(rec, httptest.NewRequest(http.MethodPost, "/imr", bytes.NewReader(body)))
		var resp ImrMgmtResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("decode: %v (%s)", err, rec.Body.String())
		}
		return resp, rec.Body.String()
	}

	Globals.ImrEngine = &Imr{Imr: &imrcore.Imr{}}
	if resp, _ := call(""); !resp.Error {
		t.Error("no cache, yet the command answered without an error")
	}

	Globals.ImrEngine = &Imr{Imr: &imrcore.Imr{Cache: authTransportsTestCache(t)}}
	if resp, _ := call("", "bad..name"); !resp.Error {
		t.Error("a bad server name was accepted")
	}
	resp, body := call("", "x.test.")
	raw, _ := json.Marshal(resp.Data)
	var rep ImrAuthTransportsReport
	if err := json.Unmarshal(raw, &rep); err != nil || resp.Error {
		t.Fatalf("response %+v: %v", resp, err)
	}
	if rep.Servers != 3 || len(rep.Rows) != 1 || rep.Rows[0].Server != "x.test." || rep.Rows[0].Signal != nil {
		t.Errorf("report %+v, want x.test. alone of 3, with no signal", rep)
	}
	if strings.Contains(body, "last_any") {
		t.Errorf("an idle server carries a last_any: %s", body)
	}
	resp, _ = call("example.net")
	raw, _ = json.Marshal(resp.Data)
	rep = ImrAuthTransportsReport{}
	if err := json.Unmarshal(raw, &rep); err != nil || len(rep.Rows) != 1 || rep.Rows[0].Server != "ns1.example.net." || rep.Zone != "example.net." {
		t.Errorf("zone example.net over the API: %+v (%v), want ns1.example.net. alone", rep, err)
	}
}

// The join: an answer from a real query lands in the report, under the server
// that gave it. The stub's server is a private instance, marked as such.
func TestImrAuthTransportsCountsARealQuery(t *testing.T) {
	const zone = "counted.example."
	port, _ := startDenialAuthDouble(t, zone, "nope."+zone, "www."+zone, dns.TypeTXT, 60)
	imr := denialTestImr(t, zone, port)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if resp, err := imr.ImrQuery(ctx, "www."+zone, dns.TypeTXT, dns.ClassINET); err != nil || resp == nil || resp.Error {
		t.Fatalf("query: err=%v resp=%+v", err, resp)
	}

	filter, _ := ParseServerFilter([]string{zone})
	rep := ImrAuthTransportsSnapshot(imr.Cache, filter, "", false)
	if len(rep.Rows) != 1 {
		t.Fatalf("rows %+v, want the one server of %s", rep.Rows, zone)
	}
	r := rep.Rows[0]
	if r.Server != "ns."+zone || r.Shared || r.Src != "stub" || len(r.Zones) != 1 || r.Zones[0] != zone {
		t.Errorf("row %+v, want ns.%s, a stub instance serving %s", r, zone, zone)
	}
	if r.Counts["do53/udp"] == 0 || r.Total != r.Counts["do53/udp"] || r.LastAny.IsZero() || r.LastUsed["do53/udp"].IsZero() {
		t.Errorf("row counts %v total %d last %v, want the answers over do53/udp, last used set", r.Counts, r.Total, r.LastUsed)
	}
	// ImrQuery is not a DNS client's query: its answers are the resolver's own.
	if len(r.ByPrivacy) != 1 || r.ByPrivacy["internal"]["do53/udp"] != r.Total {
		t.Errorf("row by privacy %v, want all %d answers internal", r.ByPrivacy, r.Total)
	}
	// The stub's configured transports (transport: "do53:100"), as the
	// signal: Do53 is shown by its token, udp.
	if r.SignalSource != "config" || r.Signal["udp"] != 100 {
		t.Errorf("stub signal %v (%s), want its configured do53, as udp", r.Signal, r.SignalSource)
	}
}

// The join for a client: a query that carries PRIVACY opportunistic, through
// ImrResponder, is counted under opportunistic. The stub's server has only
// Do53, which opportunistic privacy falls back to.
func TestImrAuthTransportsCountsAClientsPrivacy(t *testing.T) {
	const zone = "private.example."
	port, _ := startDenialAuthDouble(t, zone, "nope."+zone, "www."+zone, dns.TypeTXT, 60)
	imr := denialTestImr(t, zone, port)

	r := new(dns.Msg)
	r.SetQuestion("www."+zone, dns.TypeTXT)
	r.SetEdns0(4096, false)
	if err := edns0.AddPrivacyLevelToMessage(r, edns0.PrivacyOpportunistic); err != nil {
		t.Fatalf("AddPrivacyLevelToMessage: %v", err)
	}
	msgo, err := edns0.ExtractFlagsAndEDNS0Options(r)
	if err != nil || msgo.Privacy != edns0.PrivacyOpportunistic {
		t.Fatalf("ExtractFlagsAndEDNS0Options: %+v, %v", msgo, err)
	}
	cw := &captureWriter{}
	imr.ImrResponder(context.Background(), cw, r, r.Question[0].Name, r.Question[0].Qtype, msgo)
	if cw.got == nil {
		t.Fatal("no response written")
	}

	filter, _ := ParseServerFilter([]string{zone})
	rep := ImrAuthTransportsSnapshot(imr.Cache, filter, "", false)
	if len(rep.Rows) != 1 {
		t.Fatalf("rows %+v, want the one server of %s", rep.Rows, zone)
	}
	bp := rep.Rows[0].ByPrivacy
	if bp["opportunistic"]["do53/udp"] == 0 || bp["none"] != nil || bp["strict"] != nil {
		t.Errorf("by privacy %v, want the client's answer under opportunistic, none under none or strict", bp)
	}
}

// A signal that arrived as alpn=h2 with a dohpath is reported as doh at 100,
// as oots="doh:100" would be, with its source, its target and its dohpath:
// the row webby reads carries all four, and the record lists the dohpath.
func TestAuthTransportsRowALPNDoHPath(t *testing.T) {
	const tmpl = "/ns1.example.net/dns-query{?dns}"
	row := authTransportsRow(cache.AuthServerStats{
		Name: "ns1.example.net.",
		Received: &cache.ReceivedSignal{
			Source:  "alpn",
			Weights: map[core.Transport]uint8{core.TransportDoH: 100},
			Targets: map[core.Transport]string{core.TransportDoH: "doh.example.net."},
			DoHPath: tmpl,
		},
	})
	if row.SignalSource != "alpn" || len(row.Signal) != 1 || row.Signal["doh"] != 100 {
		t.Errorf("signal %v from %q: want doh:100 from alpn", row.Signal, row.SignalSource)
	}
	if row.SignalTargets["doh"] != "doh.example.net." || row.SignalDoHPath != tmpl {
		t.Errorf("targets %v, dohpath %q", row.SignalTargets, row.SignalDoHPath)
	}
	b, err := json.Marshal(row)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"signal_dohpath":"`+tmpl+`"`) {
		t.Errorf("JSON lacks signal_dohpath: %s", b)
	}
	rr, err := dns.NewRR(`_dns.ns1.example.net. 300 IN SVCB 1 doh.example.net. alpn="h2" dohpath="` + tmpl + `"`)
	if err != nil {
		t.Fatal(err)
	}
	if rec := imrSignalRecord(rr.(*dns.SVCB)); rec.DoHPath != tmpl {
		t.Errorf("signal record %+v: want dohpath %q", rec, tmpl)
	}
}
