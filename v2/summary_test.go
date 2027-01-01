/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package tdns

import (
	"encoding/json"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	cache "github.com/johanix/tdns/v2/cache"
	imrcore "github.com/johanix/tdns/v2/imr"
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
	if s.CacheEntries != nil || s.CacheSize != nil || s.CacheLimit != nil {
		t.Errorf("auth summary has cache fields: %+v", s)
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

// /stats summary on tdns-imr: memory and the cache, and no zone counts.
func TestSummaryStatsAPIImr(t *testing.T) {
	withAppType(t, AppTypeImr)
	rrcache := cache.NewRRsetCache(log.New(os.Stderr, "test ", 0), false, false)
	prev := Globals.ImrEngine
	Globals.ImrEngine = &Imr{Imr: &imrcore.Imr{Cache: rrcache}}
	t.Cleanup(func() { Globals.ImrEngine = prev })

	resp := callStats(t, `{"Command":"summary"}`)
	if resp.Error || resp.Summary == nil {
		t.Fatalf("summary: %+v", resp)
	}
	s := resp.Summary
	if s.Memory == 0 {
		t.Error("memory is 0")
	}
	if s.CacheEntries == nil || s.CacheSize == nil || s.CacheLimit == nil {
		t.Fatalf("cache fields missing: %+v", s)
	}
	if *s.CacheEntries != 0 {
		t.Errorf("cache_entries %d, want 0", *s.CacheEntries)
	}
	if s.Zones != nil || s.ZonesError != nil || s.Records != nil {
		t.Errorf("imr summary has zone fields: %+v", s)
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
