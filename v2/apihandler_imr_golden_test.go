/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */
package tdns

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	imrcore "github.com/johanix/tdns/v2/imr"

	cache "github.com/johanix/tdns/v2/cache"
	core "github.com/johanix/tdns/v2/core"
	"github.com/johanix/tdns/v2/edns0"
	"github.com/miekg/dns"
)

// The /imr API answers tdns-cli and tdns-mp, which read its JSON back. Every
// command's response is pinned here, byte for byte apart from the values that
// move with the clock, so that a change to the handler shows up as a diff of
// testdata/imr_api_golden.txt. Run with -update-imr-golden to rewrite it.
var updateImrGolden = flag.Bool("update-imr-golden", false, "rewrite testdata/imr_api_golden.txt")

// goldenImr is a resolver holding one of everything the reports read: a
// positive and a negative cache entry, a zone-scoped backoff, an auth server
// with a signal and counters, a forward zone, a stub zone and client counters.
// It sends nothing: priming is off and no case asks it an uncached question.
func goldenImr(t *testing.T) *Imr {
	t.Helper()
	ic := ImrEngineConf{
		Forward: []ImrForwardConf{
			{Zone: "fwd.example.", Upstreams: []ImrUpstreamConf{
				{Addr: "192.0.2.1", Port: 853, Transport: "dot", TLSServerName: "dns.example.net"},
			}},
			{Zone: "lab.example.", Upstreams: []ImrUpstreamConf{
				{Addr: "192.0.2.2", Transport: "dot", Insecure: true},
			}},
		},
		Stubs: []ImrStubConf{stubConf("stub.example.", "ns.stub.example.", "192.0.2.98")},
	}
	ic.Testing.Priming = noPriming()
	imr := newForwardTestImrWith(t, ic, ImrOptions{})

	exp := time.Now().Add(time.Minute)
	imr.Cache.Set("www.example.", dns.TypeA, &cache.CachedRRset{
		Name: "www.example.", RRtype: dns.TypeA, Ttl: 60, Expiration: exp,
		Context: cache.ContextAnswer, State: cache.ValidationStateSecure,
		RRset: &core.RRset{Name: "www.example.", Class: dns.ClassINET, RRtype: dns.TypeA, RRs: []dns.RR{&dns.A{
			Hdr: dns.RR_Header{Name: "www.example.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
			A:   net.ParseIP("192.0.2.80"),
		}}},
	})
	imr.Cache.Set("nx.example.", dns.TypeA, &cache.CachedRRset{
		Name: "nx.example.", RRtype: dns.TypeA, Rcode: dns.RcodeNameError, Ttl: 30, Expiration: exp,
		Context: cache.ContextNXDOMAIN, State: cache.ValidationStateInsecure,
	})

	z := &cache.Zone{ZoneName: "example."}
	z.RecordZoneAddressFailureForRcode("192.0.2.53", core.TransportDo53, dns.RcodeRefused, false)
	imr.Cache.ZoneMap.Set("example.", z)

	ns1 := imr.Cache.GetOrCreateAuthServer("ns1.example.net.")
	if !imrcore.ApplyTransportSignal(ns1, map[string]uint8{"do53": 100, "dot": 50}) {
		t.Fatal("ApplyTransportSignal refused the signal")
	}
	ns1.IncrementUsedCounter(core.TransportDo53, cache.ClassNone)
	ns1.IncrementUsedCounter(core.TransportDoT, cache.ClassStrict)
	ns1.IncrementFailedCounter(core.TransportDoQ)
	ns1.IncrementTruncated()
	if err := imr.Cache.AddServers("example.net.", map[string]*cache.AuthServer{"ns1.example.net.": ns1}); err != nil {
		t.Fatalf("AddServers: %v", err)
	}

	imr.ClientStats = newImrClientStats(10)
	imr.ClientStats.record(udpFrom("192.0.2.1"), ctDo53UDP, false, edns0.PrivacyNone, time.Now())
	imr.ClientStats.record(udpFrom("198.51.100.1"), ctDo53UDP, false, edns0.PrivacyNone, time.Now())
	return imr
}

var (
	goldenTimeRE = regexp.MustCompile(`"\d{4}-\d{2}-\d{2}[T ][0-9:.]+(Z|[+-]\d{2}:\d{2})?"`)
	goldenDurRE  = regexp.MustCompile(`"(expires_in|remaining|rtt)":"[^"]*"`)
)

// normalizeImrBody replaces what moves with the clock and indents the rest,
// keeping the order the handler wrote the keys in.
func normalizeImrBody(body string) string {
	body = goldenTimeRE.ReplaceAllString(body, `"<time>"`)
	body = goldenDurRE.ReplaceAllString(body, `"$1":"<duration>"`)
	var out bytes.Buffer
	if err := json.Indent(&out, []byte(body), "", "  "); err != nil {
		return body
	}
	return out.String() + "\n"
}

func TestAPIimrGolden(t *testing.T) {
	saved := Globals.ImrEngine
	t.Cleanup(func() { Globals.ImrEngine = saved })

	tuned := &Config{}
	LoadImrTuningDefaults(&tuned.Imr.Tuning)
	explicit := &Config{}
	LoadImrTuningDefaults(&explicit.Imr.Tuning)
	off := false
	explicit.Imr.Tuning.UpgradeIndirectCacheHits = &off

	q := func(cmd string, data map[string]interface{}) ImrMgmtPost {
		return ImrMgmtPost{Command: cmd, Data: data}
	}
	type imrKind int
	const (
		fixture imrKind = iota
		none            // Globals.ImrEngine nil
		bare            // an Imr with no resolver and no counters
	)
	cases := []struct {
		name string
		imr  imrKind
		conf *Config
		post ImrMgmtPost
		raw  string // a body that is not an ImrMgmtPost
	}{
		{name: "bad json", raw: "{not json"},
		{name: "unknown command", post: q("imr-nonesuch", nil)},

		{name: "query hit", post: q("imr-query", map[string]interface{}{"qname": "www.example", "qtype": "a"})},
		{name: "query negative", post: q("imr-query", map[string]interface{}{"qname": "nx.example.", "qtype": "A"})},
		{name: "query miss", post: q("imr-query", map[string]interface{}{"qname": "none.example.", "qtype": "AAAA"})},
		{name: "query miss lowercase qtype", post: q("imr-query", map[string]interface{}{"qname": "none.example", "qtype": "txt"})},
		{name: "query no qtype", post: q("imr-query", map[string]interface{}{"qname": "www.example."})},
		{name: "query bad qtype", post: q("imr-query", map[string]interface{}{"qname": "www.example.", "qtype": "NOPE"})},
		{name: "query no imr", imr: none, post: q("imr-query", map[string]interface{}{"qname": "www.example.", "qtype": "A"})},

		{name: "flush", post: q("imr-flush", map[string]interface{}{"qname": "example"})},
		{name: "flush keep structural", post: q("imr-flush", map[string]interface{}{"qname": "example.", "keep_structural": true})},
		{name: "flush no qname", post: q("imr-flush", nil)},
		{name: "flush no imr", imr: none, post: q("imr-flush", map[string]interface{}{"qname": "example."})},

		{name: "reset", post: q("imr-reset", nil)},
		{name: "reset no imr", imr: none, post: q("imr-reset", nil)},

		{name: "forward list", post: q("imr-forward-list", nil)},
		{name: "forward status", post: q("imr-forward-status", nil)},
		{name: "forward probe unknown zone", post: ImrMgmtPost{Command: "imr-forward-probe", Zone: "nonesuch.example."}},
		{name: "forward list no imr", imr: none, post: q("imr-forward-list", nil)},
		{name: "stub list", post: q("imr-stub-list", nil)},
		{name: "stub status", post: q("imr-stub-status", nil)},
		{name: "stub probe unknown zone", post: ImrMgmtPost{Command: "imr-stub-probe", Zone: "nonesuch.example."}},
		{name: "stub status no imr", imr: none, post: q("imr-stub-status", nil)},

		{name: "show", post: ImrMgmtPost{Command: "imr-show", Id: "www.example"}},
		{name: "show negative", post: ImrMgmtPost{Command: "imr-show", Id: "nx.example."}},
		{name: "show nothing", post: ImrMgmtPost{Command: "imr-show", Id: "none.example."}},
		{name: "show no id", post: q("imr-show", nil)},
		{name: "show no imr", imr: none, post: ImrMgmtPost{Command: "imr-show", Id: "www.example."}},

		{name: "dump tuning", conf: tuned, post: q("imr-dump-tuning", nil)},
		{name: "dump tuning explicit, no imr", imr: none, conf: explicit, post: q("imr-dump-tuning", nil)},

		{name: "zone backoffs", post: q("imr-dump-zone-backoffs", nil)},
		{name: "zone backoffs mixed-case filter", post: q("imr-dump-zone-backoffs", map[string]interface{}{"zone": "EXAMPLE"})},
		{name: "zone backoffs no match", post: q("imr-dump-zone-backoffs", map[string]interface{}{"zone": "other.example."})},
		{name: "zone backoffs no imr", imr: none, post: q("imr-dump-zone-backoffs", nil)},

		{name: "resolve cached", post: q("imr-resolve", map[string]interface{}{"qname": "www.example", "qtype": "A"})},
		{name: "resolve negative", post: q("imr-resolve", map[string]interface{}{"qname": "nx.example.", "qtype": "A"})},
		{name: "resolve no qname", post: q("imr-resolve", map[string]interface{}{"qtype": "A"})},
		{name: "resolve bad qtype", post: q("imr-resolve", map[string]interface{}{"qname": "www.example.", "qtype": "NOPE"})},
		{name: "resolve no imr", imr: none, post: q("imr-resolve", map[string]interface{}{"qname": "www.example.", "qtype": "A"})},

		{name: "client stats", post: q("imr-client-stats", nil)},
		{name: "client stats filtered", post: q("imr-client-stats", map[string]interface{}{"clients": []interface{}{"192.0.2.0/24", 7}})},
		{name: "client stats bad filter", post: q("imr-client-stats", map[string]interface{}{"clients": []interface{}{"not-an-address"}})},
		{name: "client stats reset", post: q("imr-client-stats", map[string]interface{}{"clients": []interface{}{"192.0.2.1"}, "reset": true})},
		{name: "client stats off", imr: bare, post: q("imr-client-stats", nil)},
		{name: "client stats no imr", imr: none, post: q("imr-client-stats", nil)},

		{name: "auth transports by server", post: q("imr-auth-transports", map[string]interface{}{"servers": []interface{}{"example.net."}})},
		{name: "auth transports by zone", post: q("imr-auth-transports", map[string]interface{}{"zone": "stub.example"})},
		{name: "auth transports bad filter", post: q("imr-auth-transports", map[string]interface{}{"servers": []interface{}{"bad..name"}})},
		{name: "auth transports no imr", imr: none, post: q("imr-auth-transports", nil)},

		{name: "transport stats zone", post: q("imr-transport-stats", map[string]interface{}{"zone": "EXAMPLE.NET"})},
		{name: "transport stats suffix", post: q("imr-transport-stats", map[string]interface{}{"suffix": "stub.example"})},
		{name: "transport stats zone no match", post: q("imr-transport-stats", map[string]interface{}{"zone": "nonesuch."})},
		{name: "transport stats suffix no match", post: q("imr-transport-stats", map[string]interface{}{"suffix": "nonesuch."})},
		{name: "transport stats no imr", imr: none, post: q("imr-transport-stats", nil)},
	}

	var got strings.Builder
	for _, tc := range cases {
		switch tc.imr {
		case fixture:
			Globals.ImrEngine = goldenImr(t)
		case none:
			Globals.ImrEngine = nil
		case bare:
			Globals.ImrEngine = &Imr{}
		}
		conf := tc.conf
		if conf == nil {
			conf = &Config{}
		}
		body := []byte(tc.raw)
		if tc.raw == "" {
			body, _ = json.Marshal(tc.post)
		}
		rec := httptest.NewRecorder()
		conf.APIimr()(rec, httptest.NewRequest(http.MethodPost, "/imr", bytes.NewReader(body)))
		fmt.Fprintf(&got, "### %s\n%d %s\n%s\n", tc.name, rec.Code, rec.Header().Get("Content-Type"), normalizeImrBody(rec.Body.String()))
	}

	path := filepath.Join("testdata", "imr_api_golden.txt")
	if *updateImrGolden {
		if err := os.MkdirAll("testdata", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(got.String()), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v (run with -update-imr-golden to create it)", err)
	}
	if got.String() != string(want) {
		gotLines, wantLines := strings.Split(got.String(), "\n"), strings.Split(string(want), "\n")
		for i := 0; i < len(gotLines) || i < len(wantLines); i++ {
			var g, w string
			if i < len(gotLines) {
				g = gotLines[i]
			}
			if i < len(wantLines) {
				w = wantLines[i]
			}
			if g != w {
				t.Fatalf("/imr responses differ from %s at line %d:\n got: %s\nwant: %s", path, i+1, g, w)
			}
		}
	}
}
