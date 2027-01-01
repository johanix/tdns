/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package tdns

import (
	"encoding/json"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	cache "github.com/johanix/tdns/v2/cache"
	"github.com/johanix/tdns/v2/core"
	imrcore "github.com/johanix/tdns/v2/imr"
	"github.com/miekg/dns"
)

func callStats(t *testing.T, body string) StatsResponse {
	t.Helper()
	w := httptest.NewRecorder()
	APIstats(&Config{})(w, httptest.NewRequest(http.MethodPost, "/stats", strings.NewReader(body)))
	var resp StatsResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode: %v (%s)", err, w.Body.String())
	}
	return resp
}

// /stats summary on tdns-auth: memory, zone counts, and the kept record
// counts added up. A zone in error is counted as such. Query numbers are
// not in the reply.
func TestSummaryStatsAPIAuth(t *testing.T) {
	withAppType(t, AppTypeAuth)
	before := callStats(t, `{"Command":"summary"}`)
	if before.Error || before.Summary == nil || before.Summary.Zones == nil || before.Summary.ZonesError == nil || before.Summary.Records == nil {
		t.Fatalf("baseline: %+v", before)
	}

	ok := newMapZone("ok.example.", Secondary, nil)
	ok.snapshot.Store(&zoneSnapshot{Serial: 1, records: countedRecords(10)})
	bad := newMapZone("bad.example.", Secondary, nil)
	bad.Ready = false
	bad.Error = true
	bad.snapshot.Store(&zoneSnapshot{Serial: 2, records: countedRecords(3)})
	unknown := newMapZone("unknown.example.", Secondary, nil)
	unknown.snapshot.Store(&zoneSnapshot{Serial: 3})
	registerZones(t, ok, bad, unknown)

	resp := callStats(t, `{"Command":"summary"}`)
	if resp.Error || resp.Summary == nil {
		t.Fatalf("summary: %+v", resp)
	}
	s := resp.Summary
	if s.Memory == 0 {
		t.Error("memory is 0")
	}
	if s.Zones == nil || *s.Zones != *before.Summary.Zones+3 {
		t.Errorf("zones %v, want %d", s.Zones, *before.Summary.Zones+3)
	}
	if s.ZonesError == nil || *s.ZonesError != *before.Summary.ZonesError+1 {
		t.Errorf("zones_error %v, want %d", s.ZonesError, *before.Summary.ZonesError+1)
	}
	if s.Records == nil || *s.Records != *before.Summary.Records+13 {
		t.Errorf("records %v, want %d", s.Records, *before.Summary.Records+13)
	}
	if s.Uptime != nil || s.CacheRRsets != nil || s.CacheRRs != nil || len(s.TrustAnchors) != 0 || len(s.Forward) != 0 || len(s.Inbound) != 0 || len(s.Outbound) != 0 {
		t.Errorf("auth summary has imr fields: %+v", s)
	}
	if resp.Queries != nil || resp.ClientTransports != nil || resp.ZoneSizes != nil {
		t.Error("summary answered with another report too")
	}
	if got := RequiredApiRole("/api/v1/stats", "summary"); got != RoleReadOnly {
		t.Errorf("summary needs %v, want read-only", got)
	}

	raw, _ := json.Marshal(s)
	if strings.Contains(string(raw), `"queries"`) || strings.Contains(string(raw), `"cache_`) {
		t.Errorf("JSON %s", raw)
	}
}

// /stats summary on tdns-imr: memory, uptime, cache counts, trust anchors,
// listeners, and outbound transports. No zone counts, and no cache bytes.
func TestSummaryStatsAPIImr(t *testing.T) {
	withAppType(t, AppTypeImr)
	rrcache := cache.NewRRsetCache(log.New(os.Stderr, "test ", 0), false, false)
	prev := Globals.ImrEngine
	Globals.ImrEngine = &Imr{Imr: &imrcore.Imr{Cache: rrcache}}
	t.Cleanup(func() { Globals.ImrEngine = prev })

	prevBoot := Globals.App.ServerBootTime
	Globals.App.ServerBootTime = time.Now().Add(-90 * time.Second)
	t.Cleanup(func() { Globals.App.ServerBootTime = prevBoot })

	a1 := &dns.A{Hdr: dns.RR_Header{Name: "a.example.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.ParseIP("192.0.2.1")}
	a2 := &dns.A{Hdr: dns.RR_Header{Name: "a.example.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.ParseIP("192.0.2.2")}
	rrcache.Set("a.example.", dns.TypeA, &cache.CachedRRset{
		Name: "a.example.", RRtype: dns.TypeA, Ttl: 60,
		RRset: &core.RRset{Name: "a.example.", Class: dns.ClassINET, RRtype: dns.TypeA, RRs: []dns.RR{a1, a2}},
	})
	key := &dns.DNSKEY{Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeDNSKEY, Class: dns.ClassINET, Ttl: 60}, Flags: 257, Protocol: 3, Algorithm: dns.ED25519, PublicKey: "abc"}
	rrcache.AddTrustAnchorKey(".", key)

	conf := &Config{}
	conf.Listeners.Addresses = []string{"127.0.0.1:53"}
	conf.Listeners.Transports = []string{"do53", "dot"}
	conf.Listeners.Ports.DoT = []uint16{853}

	w := httptest.NewRecorder()
	APIstats(conf)(w, httptest.NewRequest(http.MethodPost, "/stats", strings.NewReader(`{"Command":"summary"}`)))
	var resp StatsResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode: %v (%s)", err, w.Body.String())
	}
	if resp.Error || resp.Summary == nil {
		t.Fatalf("summary: %+v", resp)
	}
	s := resp.Summary
	if s.Memory == 0 {
		t.Error("memory is 0")
	}
	if s.Uptime == nil || *s.Uptime < 90 {
		t.Errorf("uptime %v, want at least 90", s.Uptime)
	}
	if s.CacheRRsets == nil || *s.CacheRRsets != 1 {
		t.Errorf("cache_rrsets %v, want 1", s.CacheRRsets)
	}
	if s.CacheRRs == nil || *s.CacheRRs != 2 {
		t.Errorf("cache_rrs %v, want 2", s.CacheRRs)
	}
	if len(s.TrustAnchors) != 1 || s.TrustAnchors[0].Name != "." || s.TrustAnchors[0].Algorithm != "ED25519" || s.TrustAnchors[0].PublicKey != "abc" {
		t.Errorf("trust anchors %+v", s.TrustAnchors)
	}
	if len(s.Forward) != 0 {
		t.Errorf("forward %+v, want none", s.Forward)
	}
	if len(s.Inbound) != 2 || s.Inbound[0] != (SummaryListener{Address: "127.0.0.1", Port: 53, Protocol: "do53"}) || s.Inbound[1] != (SummaryListener{Address: "127.0.0.1", Port: 853, Protocol: "dot"}) {
		t.Errorf("inbound %+v", s.Inbound)
	}
	if !slices.Contains(s.Outbound, "do53") || !slices.Contains(s.Outbound, "dot") {
		t.Errorf("outbound %v", s.Outbound)
	}
	if s.Zones != nil || s.ZonesError != nil || s.Records != nil {
		t.Errorf("imr summary has zone fields: %+v", s)
	}

	raw, _ := json.Marshal(s)
	if strings.Contains(string(raw), `"cache_size"`) || strings.Contains(string(raw), `"cache_limit"`) || strings.Contains(string(raw), `"cache_entries"`) {
		t.Errorf("JSON still has cache bytes: %s", raw)
	}

	if resp := callStats(t, `{"Command":"queries"}`); !resp.Error || !strings.Contains(resp.ErrorMsg, "unknown stats command") {
		t.Errorf("imr queries: %+v, want unknown stats command", resp)
	}
}

func TestSummaryStatsAPIImrWithoutEngine(t *testing.T) {
	withAppType(t, AppTypeImr)
	prev := Globals.ImrEngine
	Globals.ImrEngine = nil
	t.Cleanup(func() { Globals.ImrEngine = prev })

	resp := callStats(t, `{"Command":"summary"}`)
	if !resp.Error || !strings.Contains(resp.ErrorMsg, "IMR engine not available") {
		t.Errorf("no engine: %+v", resp)
	}
}
