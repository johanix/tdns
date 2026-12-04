/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package tdns

import (
	"bytes"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	imrcore "github.com/johanix/tdns/v2/imr"

	"github.com/johanix/tdns/v2/cache"
	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

const (
	detailsZone          = "example.net."
	detailsProviderOwner = "_dns.ns2.provider.example."
)

// detailsTestCache holds one zone's servers, each with the SVCB RRsets its
// signal was read from in the cache: ns1 a plain ServiceMode signal of two
// records, ns2 an AliasMode record leading to a provider's RRset, ns3 an
// alias to an RRset that has expired, ns4 a signal without a path, and x one
// without a signal beside a cached RRset. It returns a redirect target's own
// instance too.
func detailsTestCache(t *testing.T) (*cache.RRsetCacheT, *cache.AuthServer) {
	t.Helper()
	rc := cache.NewRRsetCache(log.New(io.Discard, "", 0), false, false)
	cacheSVCB := func(owner string, rrs ...string) {
		t.Helper()
		var set []dns.RR
		for _, s := range rrs {
			rr, err := dns.NewRR(s)
			if err != nil {
				t.Fatalf("%s: %v", s, err)
			}
			set = append(set, rr)
		}
		rc.Set(owner, dns.TypeSVCB, &cache.CachedRRset{Name: owner, RRtype: dns.TypeSVCB, Context: cache.ContextAnswer,
			RRset: &core.RRset{Name: owner, Class: dns.ClassINET, RRtype: dns.TypeSVCB, RRs: set},
			State: cache.ValidationStateSecure})
	}
	hop := func(owner string, s cache.ValidationState) cache.SignalHop {
		return cache.SignalHop{Owner: owner, State: s}
	}
	secure, insecure := cache.ValidationStateSecure, cache.ValidationStateInsecure
	servers := map[string]*cache.AuthServer{}
	install := func(name string, kv map[string]uint8, ports map[core.Transport]uint16, path ...cache.SignalHop) {
		t.Helper()
		server := rc.GetOrCreateAuthServer(name)
		servers[name] = server
		via := ""
		if len(path) > 0 {
			via = cache.SignalViaLookup
		}
		if kv != nil && !imrcore.InstallTransportSignal(server, kv, ports, nil, via, path) {
			t.Fatalf("%s: signal not installed", name)
		}
	}

	cacheSVCB("_dns.ns1.example.net.",
		`_dns.ns1.example.net. 3600 IN SVCB 1 . port=8853 oots="dot:30"`,
		`_dns.ns1.example.net. 3600 IN SVCB 2 . alpn=doq oots="doq:60"`)
	install("ns1.example.net.", map[string]uint8{"dot": 30, "doq": 60}, map[core.Transport]uint16{core.TransportDoT: 8853},
		hop("_dns.ns1.example.net.", secure))

	cacheSVCB("_dns.ns2.example.net.", `_dns.ns2.example.net. 3600 IN SVCB 0 `+detailsProviderOwner)
	cacheSVCB(detailsProviderOwner,
		detailsProviderOwner+` 3600 IN SVCB 1 . alpn=doq oots="doq:60"`,
		detailsProviderOwner+` 3600 IN SVCB 1 dot.provider.example. port=8853 oots="dot:30"`)
	install("ns2.example.net.", map[string]uint8{"doq": 60}, nil,
		hop("_dns.ns2.example.net.", secure), hop(detailsProviderOwner, insecure))

	// An alias to an RRset with TTL 0, stored already expired.
	cacheSVCB("_dns.ns3.example.net.", `_dns.ns3.example.net. 3600 IN SVCB 0 _dns.ns3.provider.example.`)
	cacheSVCB("_dns.ns3.provider.example.", `_dns.ns3.provider.example. 0 IN SVCB 1 . oots="dot:10"`)
	install("ns3.example.net.", map[string]uint8{"dot": 10}, nil,
		hop("_dns.ns3.example.net.", secure), hop("_dns.ns3.provider.example.", secure))

	cacheSVCB("_dns.ns4.example.net.", `_dns.ns4.example.net. 3600 IN SVCB 1 . oots="dot:20"`)
	install("ns4.example.net.", map[string]uint8{"dot": 20}, nil)

	cacheSVCB("_dns.x.example.net.", `_dns.x.example.net. 3600 IN SVCB 1 . oots="dot:20"`)
	install("x.example.net.", nil, nil)

	if err := rc.AddServers(detailsZone, servers); err != nil {
		t.Fatalf("AddServers: %v", err)
	}
	return rc, cache.NewAuthServer("dot.provider.example.")
}

// detailsJSON is rep as the API sends it, its period start zeroed.
func detailsJSON(t *testing.T, rep ImrAuthTransportsReport) string {
	t.Helper()
	rep.Since = time.Time{}
	b, err := json.Marshal(rep)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return string(b)
}

// detailsOffJSON is the report on detailsTestCache as main sent it before
// imrengine.tuning.detailed-transport-stats existed, plus signal_alias on the
// two servers whose signal was read through an alias.
const detailsOffJSON = `{"since":"0001-01-01T00:00:00Z","servers":6,"slots":512,"rows":[{"server":"ns1.example.net.","src":"unknown","shared":true,"zones":["example.net."],"signal":{"doq":60,"dot":30},"signal_source":"oots","signal_ports":{"dot":8853},"counts":{},"expected":{"none":{"do53":10,"doq":60,"dot":30},"opportunistic":{"doq":67,"dot":33},"strict":{"doq":67,"dot":33}},"last_used":{},"total":0,"failed_total":0,"truncated":0},{"server":"ns2.example.net.","src":"unknown","shared":true,"zones":["example.net."],"signal":{"doq":60},"signal_source":"oots","signal_alias":["_dns.ns2.provider.example."],"counts":{},"expected":{"none":{"do53":40,"doq":60},"opportunistic":{"doq":100},"strict":{"doq":100}},"last_used":{},"total":0,"failed_total":0,"truncated":0},{"server":"ns3.example.net.","src":"unknown","shared":true,"zones":["example.net."],"signal":{"dot":10},"signal_source":"oots","signal_alias":["_dns.ns3.provider.example."],"counts":{},"expected":{"none":{"do53":90,"dot":10},"opportunistic":{"dot":100},"strict":{"dot":100}},"last_used":{},"total":0,"failed_total":0,"truncated":0},{"server":"ns4.example.net.","src":"unknown","shared":true,"zones":["example.net."],"signal":{"dot":20},"signal_source":"oots","counts":{},"expected":{"none":{"do53":80,"dot":20},"opportunistic":{"dot":100},"strict":{"dot":100}},"last_used":{},"total":0,"failed_total":0,"truncated":0},{"server":"x.example.net.","src":"unknown","shared":true,"zones":["example.net."],"counts":{},"expected":{"none":{"do53":100},"opportunistic":{"do53":100}},"last_used":{},"total":0,"failed_total":0,"truncated":0},{"server":"dot.provider.example.","src":"unknown","shared":false,"target":true,"counts":{},"expected":{"none":{"do53":100},"opportunistic":{"do53":100}},"last_used":{},"total":0,"failed_total":0,"truncated":0}]}`

// With imrengine.tuning.detailed-transport-stats off, the default, the report
// is the one main sent before the knob existed, byte for byte, but for the
// aliases a signal was read through.
func TestImrAuthTransportsDetailsOff(t *testing.T) {
	var tuning ImrTuningConf
	LoadImrTuningDefaults(&tuning)
	if tuning.DetailedTransportStats {
		t.Fatal("detailed-transport-stats is on by default")
	}
	rc, target := detailsTestCache(t)
	if got := detailsJSON(t, authTransportsSnapshot(rc, []*cache.AuthServer{target}, nil, "", false, tuning.DetailedTransportStats)); got != detailsOffJSON {
		t.Errorf("report with the details off:\n got  %s\n want %s", got, detailsOffJSON)
	}
}

// With the details on, each row with a received signal carries the path it
// was read from and the SVCB records of each RRset on it, from the cache; a
// row without a signal, and a redirect target's, carry nothing more.
func TestImrAuthTransportsDetails(t *testing.T) {
	rc, target := detailsTestCache(t)
	rep := authTransportsSnapshot(rc, []*cache.AuthServer{target}, nil, "", false, true)
	if !rep.Details {
		t.Error("details not marked in the report")
	}
	rows := map[string]ImrAuthTransportsRow{}
	for _, r := range rep.Rows {
		rows[r.Server] = r
	}
	type want struct {
		path    []ImrSignalHop
		recs    []ImrSignalRecord
		missing bool
	}
	ns1, ns3 := "_dns.ns1.example.net.", "_dns.ns3.example.net."
	for server, w := range map[string]want{
		// A plain ServiceMode signal of two records.
		"ns1.example.net.": {
			[]ImrSignalHop{{ns1, "secure"}},
			[]ImrSignalRecord{{Owner: ns1, Priority: 1, Target: ".", Port: 8853, Oots: "dot:30"},
				{Owner: ns1, Priority: 2, Target: ".", Oots: "doq:60", Alpn: []string{"doq"}}},
			false},
		// The alias's RRset is cached, the one it leads to has expired: the
		// alias record is listed, and the rest is missing.
		"ns3.example.net.": {
			[]ImrSignalHop{{ns3, "secure"}, {"_dns.ns3.provider.example.", "secure"}},
			[]ImrSignalRecord{{Owner: ns3, Priority: 0, Target: "_dns.ns3.provider.example."}},
			true},
		// No path: the RRset at the server's own _dns. owner.
		"ns4.example.net.": {nil,
			[]ImrSignalRecord{{Owner: "_dns.ns4.example.net.", Priority: 1, Target: ".", Oots: "dot:20"}},
			false},
		"x.example.net.":        {},
		"dot.provider.example.": {},
	} {
		r := rows[server]
		if !reflect.DeepEqual(r.SignalPath, w.path) || !reflect.DeepEqual(r.SignalRecords, w.recs) || r.SignalRecordsMissing != w.missing {
			t.Errorf("%s: path %+v records %+v missing %v\n want path %+v records %+v missing %v",
				server, r.SignalPath, r.SignalRecords, r.SignalRecordsMissing, w.path, w.recs, w.missing)
		}
	}
	// An AliasMode -> ServiceMode chain, as the API sends it.
	b, err := json.Marshal(struct {
		Path    []ImrSignalHop    `json:"signal_path"`
		Records []ImrSignalRecord `json:"signal_records"`
		Missing bool              `json:"signal_records_missing,omitempty"`
	}{rows["ns2.example.net."].SignalPath, rows["ns2.example.net."].SignalRecords, rows["ns2.example.net."].SignalRecordsMissing})
	if err != nil {
		t.Fatal(err)
	}
	const ns2 = `{"signal_path":[{"owner":"_dns.ns2.example.net.","state":"secure"},{"owner":"_dns.ns2.provider.example.","state":"insecure"}],` +
		`"signal_records":[{"owner":"_dns.ns2.example.net.","priority":0,"target":"_dns.ns2.provider.example."},` +
		`{"owner":"_dns.ns2.provider.example.","priority":1,"target":".","oots":"doq:60","alpn":["doq"]},` +
		`{"owner":"_dns.ns2.provider.example.","priority":1,"target":"dot.provider.example.","port":8853,"oots":"dot:30"}]}`
	if string(b) != ns2 {
		t.Errorf("ns2:\n got  %s\n want %s", b, ns2)
	}
}

// Over the API, the knob decides, and the details are read from the cache as
// it stands: nothing is looked up or stored, and an expired entry is left
// where it is (a Get would have dropped it).
func TestImrAuthTransportsDetailsAPI(t *testing.T) {
	prev := Globals.ImrEngine
	t.Cleanup(func() { Globals.ImrEngine = prev })
	rc, _ := detailsTestCache(t)
	// No resolver behind the cache: no root, no servers, no discovery.
	imr := &Imr{Imr: &imrcore.Imr{Cache: rc}}
	Globals.ImrEngine = imr
	call := func() string {
		t.Helper()
		body, _ := json.Marshal(ImrMgmtPost{Command: "imr-auth-transports", Data: map[string]interface{}{}})
		rec := httptest.NewRecorder()
		(&Config{}).APIimr()(rec, httptest.NewRequest(http.MethodPost, "/imr", bytes.NewReader(body)))
		return rec.Body.String()
	}
	if body := call(); strings.Contains(body, `"details"`) || strings.Contains(body, "signal_path") {
		t.Errorf("details sent with the knob off: %s", body)
	}
	entries := rc.RRsets.Count()
	imr.SetDetailedTransportStats(true)
	body := call()
	for _, s := range []string{`"details":true`, `"signal_path"`, `"signal_records"`, `"signal_records_missing":true`} {
		if !strings.Contains(body, s) {
			t.Errorf("%s missing with the knob on: %s", s, body)
		}
	}
	if n := rc.RRsets.Count(); n != entries {
		t.Errorf("the cache held %d entries before the report, %d after", entries, n)
	}
	if rc.Peek("_dns.ns3.provider.example.", dns.TypeSVCB) == nil {
		t.Error("the report dropped the expired entry from the cache")
	}
}

// The knob is read at start, and a reload applies it without a restart.
func TestDetailedTransportStatsReloads(t *testing.T) {
	if !runningImr(t, ImrEngineConf{Tuning: ImrTuningConf{DetailedTransportStats: true}}).DetailedTransportStats() {
		t.Error("detailed-transport-stats: true in the config, off in the resolver")
	}
	boot := ImrEngineConf{}
	imr := runningImr(t, boot)
	if imr.DetailedTransportStats() {
		t.Fatal("on in a resolver started without it")
	}
	conf := writeImrConfig(t, `imrengine:
   tuning:
      detailed-transport-stats: true
   forward:
      - zone: .
        upstreams:
           - addr: 192.0.2.1
`)
	conf.Internal.ImrEngine = imr
	conf.Imr = boot
	res, err := conf.applyImrEngineReload()
	if err != nil {
		t.Fatalf("applyImrEngineReload: %v", err)
	}
	if len(res.RestartRequired) != 0 {
		t.Errorf("RestartRequired = %v, want none", res.RestartRequired)
	}
	if !imr.DetailedTransportStats() {
		t.Error("the reload did not turn the details on")
	}
}
