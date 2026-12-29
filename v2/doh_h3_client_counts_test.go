/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */
package tdns

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/johanix/tdns/v2/edns0"
	"github.com/miekg/dns"
)

// dohRequestOver is a DoH request as it arrives over HTTP version major.
func dohRequestOver(major int) *http.Request {
	req := httptest.NewRequest(http.MethodPost, DefaultDoHPath, nil)
	req.ProtoMajor = major
	req.Proto = fmt.Sprintf("HTTP/%d", major)
	return req
}

func withRemote(req *http.Request, remote string) *http.Request {
	req.RemoteAddr = remote
	return req
}

// The DoH writer says whether its request came over HTTP/3; no other writer
// does.
func TestDoHWriterSaysHTTP3(t *testing.T) {
	for _, c := range []struct {
		major int
		want  bool
	}{{1, false}, {2, false}, {3, true}} {
		req := dohRequestOver(c.major)
		w := newDoHResponseWriter(nil, req, queryMsg())
		if got := overHTTP3(w); got != c.want {
			t.Errorf("HTTP/%d: overHTTP3 %v, want %v", c.major, got, c.want)
		}
	}
	if overHTTP3(nil) {
		t.Error("overHTTP3(nil) is true")
	}
}

// DoH queries over HTTP/3 are counted apart, per client and PRIVACY level,
// and in the evicted aggregate; a reset clears them; another transport never
// counts as HTTP/3.
func TestClientStatsCountsH3(t *testing.T) {
	s := newImrClientStats(1)
	now := time.Now()
	s.record(udpFrom("192.0.2.1"), ctDoH, true, edns0.PrivacyStrict, now)
	s.record(udpFrom("192.0.2.1"), ctDoH, true, edns0.PrivacyStrict, now)
	s.record(udpFrom("192.0.2.1"), ctDoH, false, edns0.PrivacyNone, now)
	s.record(udpFrom("192.0.2.1"), ctDoT, true, edns0.PrivacyNone, now) // not DoH: never HTTP/3

	r := rowFor(t, s.Snapshot(nil, false), "192.0.2.1")
	if r.Counts["doh"] != 3 || r.H3Used != 2 || r.H3ByPrivacy["strict"] != 2 || len(r.H3ByPrivacy) != 1 {
		t.Errorf("row %+v, want 3 DoH of which 2 over HTTP/3, both strict", r)
	}

	s.record(udpFrom("192.0.2.2"), ctDo53UDP, false, edns0.PrivacyNone, now.Add(time.Second)) // evicts .1
	rep := s.Snapshot(nil, true)
	if rep.EvictedH3Used != 2 || rep.EvictedH3ByPrivacy["strict"] != 2 || rep.EvictedCounts["doh"] != 3 {
		t.Errorf("evicted %v, h3 %d %v; want 3 DoH of which 2 over HTTP/3 (strict)", rep.EvictedCounts, rep.EvictedH3Used, rep.EvictedH3ByPrivacy)
	}
	if r := rowFor(t, rep, "192.0.2.2"); r.H3Used != 0 || r.H3ByPrivacy != nil {
		t.Errorf("a client without DoH has HTTP/3 counts: %+v", r)
	}
	if after := s.Snapshot(nil, false); after.EvictedH3Used != 0 || after.EvictedH3ByPrivacy != nil {
		t.Errorf("the reset left HTTP/3 counts: %+v", after)
	}
}

// tdns-auth counts them in the rows and under the other clients.
func TestAuthQueryStatsCountsH3(t *testing.T) {
	s := newAuthQueryStats(1)
	now := time.Now()
	s.record(udpFrom("192.0.2.1"), ctDoH, true, edns0.PrivacyNone, now)
	s.record(udpFrom("192.0.2.2"), ctDoH, true, edns0.PrivacyOpportunistic, now)
	s.record(udpFrom("192.0.2.2"), ctDoH, false, edns0.PrivacyNone, now)

	rep := s.Snapshot(nil, false)
	if r := authRowFor(t, rep, "192.0.2.1"); r.Counts["doh"] != 1 || r.H3Used != 1 || r.H3ByPrivacy["none"] != 1 {
		t.Errorf("row %+v, want one DoH query, over HTTP/3", r)
	}
	if rep.Others["doh"] != 2 || rep.OthersH3Used != 1 || rep.OthersH3ByPrivacy["opportunistic"] != 1 {
		t.Errorf("others %v, h3 %d %v; want 2 DoH of which 1 over HTTP/3 (opportunistic)", rep.Others, rep.OthersH3Used, rep.OthersH3ByPrivacy)
	}
}

// The counting wrappers read the HTTP version from the DoH writer.
func TestCountingWrappersSeeHTTP3(t *testing.T) {
	handler := func(dns.ResponseWriter, *dns.Msg) {}
	h3 := newDoHResponseWriter(nil, withRemote(dohRequestOver(3), "192.0.2.1:4443"), queryMsg())
	h2 := newDoHResponseWriter(nil, withRemote(dohRequestOver(2), "192.0.2.1:4443"), queryMsg())

	cs := newImrClientStats(4)
	hs := listenerHandlers(handler, cs)
	hs.doh(h3, queryMsg())
	hs.doh(h2, queryMsg())
	if r := rowFor(t, cs.Snapshot(nil, false), "192.0.2.1"); r.Counts["doh"] != 2 || r.H3Used != 1 {
		t.Errorf("imr row %+v, want 2 DoH of which 1 over HTTP/3", r)
	}

	as := newAuthQueryStats(4)
	ah := countAuthQueries(clientsOnly(as), ctDoH, handler)
	ah(h3, queryMsg())
	ah(h2, queryMsg())
	if r := authRowFor(t, as.Snapshot(nil, false), "192.0.2.1"); r.Counts["doh"] != 2 || r.H3Used != 1 {
		t.Errorf("auth row %+v, want 2 DoH of which 1 over HTTP/3", r)
	}
}
