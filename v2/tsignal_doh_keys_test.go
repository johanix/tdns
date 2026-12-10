/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 *
 * The published signal's DoH keys (the DoH design of 2026-12-09, P1 to P3):
 * the record that carries doh has an alpn that lists every encrypted
 * transport it carries and a dohpath with the dns variable, and no record
 * tdns publishes has keys that contradict each other.
 */

package tdns

import (
	"strings"
	"testing"

	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

// signalRRs is the RRset the start-up pass would write for t, with the DoH
// listeners on dohPath.
func signalRRs(t *testing.T, tc TransportConf, dohPath string) []string {
	t.Helper()
	rs, err := signalRRsetFor(tc, ListenersConf{DoHPath: dohPath}, pathNS)
	if err != nil {
		t.Fatalf("%+v: %v", tc, err)
	}
	var out []string
	for _, rr := range rs.RRs {
		svcb := rr.(*dns.SVCB)
		if why := svcbKeysContradict(svcb); why != "" {
			t.Errorf("%+v: published %s: %s", tc, rr, why)
		}
		out = append(out, strings.TrimPrefix(rr.String(), rr.Header().String()))
	}
	return out
}

// P1: the record that carries doh gets an alpn naming every encrypted
// transport it carries, DoH as h2, and the listeners' dohpath with the dns
// variable. A record without doh gets neither. P2: doh is in one record, so
// a port for doh moves the keys with it.
func TestPublishedDoHRecordHasALPNAndDohpath(t *testing.T) {
	for _, c := range []struct {
		signal  string
		ports   map[string]uint16
		dohPath string
		want    []string
	}{
		{"dot:30,doq:20,doh:10", nil, "",
			[]string{`1 . alpn="dot,doq,h2" dohpath="/dns-query{?dns}" oots="doh:10,doq:20,dot:30"`}},
		// udp and tcp have no ALPN; a weight of 1 is still carried.
		{"udp:50,dot:1,doh:10", nil, "",
			[]string{`1 . alpn="dot,h2" dohpath="/dns-query{?dns}" oots="doh:10,dot:1,udp:50"`}},
		// The listeners' own path.
		{"doh:40", nil, "/q",
			[]string{`1 . alpn="h2" dohpath="/q{?dns}" oots="doh:40"`}},
		// doh on a port: its own record carries the keys.
		{"dot:30,doh:10", map[string]uint16{"doh": 8443}, "",
			[]string{`1 . oots="dot:30"`,
				`1 . alpn="h2" port="8443" dohpath="/dns-query{?dns}" oots="doh:10"`}},
		// No doh, or doh at 0, which is not published: no keys.
		{"dot:30,doq:20", nil, "", []string{`1 . oots="doq:20,dot:30"`}},
		{"dot:30,doh:0", nil, "", []string{`1 . oots="dot:30"`}},
		{"", nil, "", []string{`1 .`}},
	} {
		got := signalRRs(t, TransportConf{Type: "svcb", Signal: c.signal, Ports: c.ports}, c.dohPath)
		if strings.Join(got, "|") != strings.Join(c.want, "|") {
			t.Errorf("%q %v %q:\n got %q\nwant %q", c.signal, c.ports, c.dohPath, got, c.want)
		}
	}
}

// P3: whatever the configuration, no published record names an HTTP
// version in alpn without a dohpath (signalRRs checks every record).
func TestPublishedSignalKeysNeverContradict(t *testing.T) {
	for _, signal := range []string{"doh:100", "do53:50,doh:20", "dot:10,doq:10,doh:10", "udp:0,doh:1"} {
		for _, ports := range []map[string]uint16{nil, {"doh": 8443}, {"dot": 8853, "doh": 8443}, {"udp": 5353}} {
			for _, path := range []string{"", "/dns-query", "/x/y"} {
				signalRRs(t, TransportConf{Type: "svcb", Signal: signal, Ports: ports}, path)
			}
		}
	}
}

func TestSvcbKeysContradict(t *testing.T) {
	for rec, want := range map[string]string{
		`1 . alpn=h2`:                     "alpn h2 without a dohpath",
		`1 . alpn=dot,h3 port=8853`:       "alpn h3 without a dohpath",
		`1 . alpn=h2,h3 dohpath=/q{?dns}`: "",
		`1 . alpn=dot`:                    "",
		`1 . oots="doh:10"`:               "",
	} {
		rr := mustRR(t, pathOwner+" 60 IN SVCB "+rec).(*dns.SVCB)
		if got := svcbKeysContradict(rr); !strings.HasPrefix(got, want) || (want == "") != (got == "") {
			t.Errorf("%s: %q, want %q", rec, got, want)
		}
	}
}

// The zone loader warns about an operator's record a resolver will ignore
// as a whole, at a _dns owner; an SVCB of another service is not DNS's, and
// RFC 9461 says nothing about it.
func TestSignalWarningsOnContradictingKeys(t *testing.T) {
	set := func(owner, rec string) []string {
		rr := mustRR(t, owner+" 60 IN SVCB "+rec)
		return svcbSignalWarnings(core.RRset{Name: owner, RRtype: dns.TypeSVCB, RRs: []dns.RR{rr}})
	}
	if w := set(pathOwner, `1 . alpn=dot,h2 oots="dot:30"`); len(w) != 1 ||
		!strings.Contains(w[0], "alpn h2 without a dohpath") {
		t.Errorf("_dns owner: %q", w)
	}
	if w := set("_foo._bar.example.", `1 . alpn=h2`); len(w) != 0 {
		t.Errorf("another service: %q", w)
	}
	if w := set(pathOwner, `1 . alpn=dot,h2 dohpath=/q{?dns} oots="dot:30"`); len(w) != 0 {
		t.Errorf("with a dohpath: %q", w)
	}
}
