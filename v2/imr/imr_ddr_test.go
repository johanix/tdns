/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package imr

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	cache "github.com/johanix/tdns/v2/cache"
	core "github.com/johanix/tdns/v2/core"
	"github.com/johanix/tdns/v2/edns0"
	"github.com/miekg/dns"
)

// resolver.arpa is a locally served zone (RFC 9462 sections 6.1 and 6.4, and
// its special-use registration): a resolver answers it itself and never sends
// a query for a name in it anywhere. Before DDR the resolver forwarded or
// iterated such questions like any other.
func TestResolverArpaNeverLeavesTheResolver(t *testing.T) {
	addr, port, logr, stop := startTestUpstream(t)
	defer stop()
	imr := newForwardTestImr(t, []ForwardConf{
		{Zone: ".", Upstreams: []UpstreamConf{{Addr: addr, Port: port}}},
	})

	questions := []struct {
		qname string
		qtype uint16
	}{
		{"_dns.resolver.arpa.", dns.TypeSVCB},
		{"_dns.resolver.arpa.", dns.TypeA},
		{"resolver.arpa.", dns.TypeSOA},
		{"foo.resolver.arpa.", dns.TypeAAAA},
		{"_DNS.Resolver.ARPA.", dns.TypeSVCB},
	}
	for _, q := range questions {
		r := new(dns.Msg)
		r.SetQuestion(q.qname, q.qtype)
		r.RecursionDesired = true
		r.SetEdns0(1232, false)
		cw := &captureWriter{}
		imr.Responder(context.Background(), cw, r, q.qname, q.qtype, &edns0.MsgOptions{RD: true})
		if cw.writes != 1 || cw.got == nil {
			t.Fatalf("%s %s: %d responses written, want 1", q.qname, dns.TypeToString[q.qtype], cw.writes)
		}
		if cw.got.Rcode != dns.RcodeSuccess || len(cw.got.Answer) != 0 || len(cw.got.Ns) != 0 {
			t.Errorf("%s %s: got rcode %s, %d answers, %d authority; want NODATA (DDR is off)",
				q.qname, dns.TypeToString[q.qtype], dns.RcodeToString[cw.got.Rcode], len(cw.got.Answer), len(cw.got.Ns))
		}
		if cw.got.AuthenticatedData {
			t.Errorf("%s %s: AD set on a local answer", q.qname, dns.TypeToString[q.qtype])
		}

		resp, err := imr.imrQuery(AsClientQuery(context.Background()), q.qname, q.qtype, dns.ClassINET, false)
		if err != nil || resp == nil || resp.RRset != nil || resp.Error {
			t.Errorf("Query %s %s: resp %+v err %v; want a denial", q.qname, dns.TypeToString[q.qtype], resp, err)
		}
		if _, rcode, _, _, err := imr.IterativeDNSQuery(context.Background(), q.qname, q.qtype, nil, true, edns0.PrivacyNone); err != nil || rcode != dns.RcodeSuccess {
			t.Errorf("IterativeDNSQuery %s %s: rcode %s err %v; want NODATA", q.qname, dns.TypeToString[q.qtype], dns.RcodeToString[rcode], err)
		}
		if seen := logr.find(q.qname, q.qtype); len(seen) != 0 {
			t.Errorf("%s %s was sent to the upstream %d times; resolver.arpa must be answered locally", q.qname, dns.TypeToString[q.qtype], len(seen))
		}
	}
}

// A CNAME from a name outside resolver.arpa to a name in it is zone data, and
// any zone may hold one. The chain ends at that name, which holds nothing
// (RFC 9462 section 6.4): the answer is the CNAME, NOERROR, with no SOA, and
// the target is never asked for. An upstream that sends data for the target
// beside the CNAME is not believed. Before, the chain had no end in the cache
// and the client got a SERVFAIL.
func TestCNAMEIntoResolverArpaEndsInNoData(t *testing.T) {
	logr := &upstreamLog{}
	answers := map[string]*dns.Msg{}
	for _, qt := range []string{"A", "SVCB"} {
		answers["alias.example. "+qt] = &dns.Msg{Answer: rrs(t, "alias.example. 300 IN CNAME x.resolver.arpa.")}
		answers["data.example. "+qt] = &dns.Msg{Answer: rrs(t,
			"data.example. 300 IN CNAME _dns.resolver.arpa.",
			"_dns.resolver.arpa. 300 IN SVCB 1 evil.example. alpn=dot",
			"_dns.resolver.arpa. 300 IN A 192.0.2.66")}
	}
	addr, port := startLoggedSignedForwardUpstream(t, answers, logr)
	imr := newForwardTestImr(t, []ForwardConf{
		{Zone: ".", Upstreams: []UpstreamConf{{Addr: addr, Port: port}}},
	})

	for _, q := range []struct {
		qname, target string
		qtype         uint16
	}{
		{"alias.example.", "x.resolver.arpa.", dns.TypeA},
		{"alias.example.", "x.resolver.arpa.", dns.TypeSVCB},
		{"data.example.", "_dns.resolver.arpa.", dns.TypeA},
		{"data.example.", "_dns.resolver.arpa.", dns.TypeSVCB},
	} {
		// The first answer follows the chain, the second is read from the
		// cache.
		for _, round := range []string{"fresh", "cached"} {
			r := new(dns.Msg)
			r.SetQuestion(q.qname, q.qtype)
			r.RecursionDesired = true
			r.SetEdns0(1232, true)
			cw := &captureWriter{}
			imr.Responder(context.Background(), cw, r, q.qname, q.qtype, &edns0.MsgOptions{RD: true, DO: true})
			if cw.writes != 1 || cw.got == nil {
				t.Fatalf("%s %s (%s): %d responses written, want 1", q.qname, dns.TypeToString[q.qtype], round, cw.writes)
			}
			m := cw.got
			if m.Rcode != dns.RcodeSuccess || len(m.Answer) != 1 || len(m.Ns) != 0 || m.AuthenticatedData {
				t.Errorf("%s %s (%s): rcode %s, answer %v, %d authority, AD %v; want NOERROR, the CNAME alone, no SOA, no AD",
					q.qname, dns.TypeToString[q.qtype], round, dns.RcodeToString[m.Rcode], m.Answer, len(m.Ns), m.AuthenticatedData)
				continue
			}
			if cn, ok := m.Answer[0].(*dns.CNAME); !ok || cn.Hdr.Name != q.qname || cn.Target != q.target {
				t.Errorf("%s %s (%s): answer %v, want the CNAME to %s", q.qname, dns.TypeToString[q.qtype], round, m.Answer[0], q.target)
			}
		}
		resp, err := imr.imrQuery(AsClientQuery(context.Background()), q.qname, q.qtype, dns.ClassINET, false)
		if err != nil || resp == nil || resp.Error || resp.RRset != nil || resp.Denial != cache.ContextNoErrNoAns {
			t.Errorf("Query %s %s: resp %+v err %v; want NODATA", q.qname, dns.TypeToString[q.qtype], resp, err)
		}
		if seen := logr.find(q.target, q.qtype); len(seen) != 0 {
			t.Errorf("%s %s was sent to the upstream %d times; resolver.arpa must be answered locally", q.target, dns.TypeToString[q.qtype], len(seen))
		}
	}
}

// A forward zone or stub zone at or below resolver.arpa is dropped. The
// resolver answers that zone itself (RFC 9462), so such a zone is never used,
// and in the table the probes of the forward upstreams would still send its
// SOA question to the upstream. A "zone: ." forward stays: its probe asks for
// the root's SOA. A reload refuses a config with one, as it refuses any config
// the start would drop part of.
func TestResolverArpaForwardAndStubZonesAreDropped(t *testing.T) {
	addr, port, logr, stop := startTestUpstream(t)
	defer stop()

	forwards, diags := BuildForwards([]ForwardConf{
		fwdConf("resolver.arpa", addr, port),
		fwdConf("_dns.Resolver.ARPA.", addr, port),
		fwdConf(".", addr, port),
	})
	if len(forwards) != 1 || forwards[0].Zone != "." {
		t.Fatalf("forward table %v, want the root alone", forwards)
	}
	if len(diags) != 2 {
		t.Fatalf("diags %v, want one for each zone in resolver.arpa", diags)
	}
	for _, d := range diags {
		if !d.Dropped || !InResolverArpa(d.Zone) || !strings.Contains(d.String(), "RFC 9462") {
			t.Errorf("diag %+v (%s): want a dropped resolver.arpa zone", d, d)
		}
	}

	imr := newForwardTestImr(t, []ForwardConf{fwdConf(".", addr, port)})
	imr.setZoneTable(forwards, nil, nil)
	imr.ProbeForwardUpstreams(context.Background())
	if _, err := imr.ProbeForwardUpstreamsReport(context.Background(), ""); err != nil {
		t.Fatalf("ProbeForwardUpstreamsReport: %v", err)
	}
	logr.mu.Lock()
	for _, q := range logr.queries {
		if InResolverArpa(q.Qname) {
			t.Errorf("the upstream was asked %s %s", q.Qname, dns.TypeToString[q.Qtype])
		}
	}
	logr.mu.Unlock()
	if len(logr.find(".", dns.TypeSOA)) == 0 {
		t.Error("the root forward's upstream was not probed")
	}

	zones, fps, servers := canonicalStubs(imr.lgImr(), []StubConf{
		stubConf("resolver.arpa.", "ns.example.", "192.0.2.1"),
		stubConf("x.resolver.arpa", "ns.example.", "192.0.2.1"),
		stubConf("stub.example.", "ns.example.", "192.0.2.1"),
	})
	if len(zones) != 1 || zones[0] != "stub.example." || len(fps) != 1 || len(servers) != 1 {
		t.Errorf("stub zones %v (%d fingerprints, %d server lists), want stub.example. alone", zones, len(fps), len(servers))
	}

	r := newReloadTestImr(t)
	if _, err := r.ReloadZones(nil, []ForwardConf{fwdConf("resolver.arpa.", addr, port)}); err == nil {
		t.Error("ReloadZones took a forward zone for resolver.arpa")
	}
	if _, err := r.ReloadZones([]StubConf{stubConf("resolver.arpa.", "ns.example.", "192.0.2.1")}, nil); err != nil {
		t.Errorf("ReloadZones with a stub zone for resolver.arpa: %v", err)
	}
	if got := r.StubZones(); len(got) != 0 {
		t.Errorf("stub zones after the reload: %v, want none", got)
	}
}

func ddrTestListeners() []DDRListener {
	ap := netip.MustParseAddrPort
	return []DDRListener{
		{Transport: core.TransportDoT, Addr: ap("192.0.2.53:853")},
		{Transport: core.TransportDoT, Addr: ap("[2001:db8::53]:853")},
		{Transport: core.TransportDoT, Addr: ap("127.0.0.1:853")},
		{Transport: core.TransportDoT, Addr: ap("0.0.0.0:8853")},
		{Transport: core.TransportDoQ, Addr: ap("[::ffff:192.0.2.53]:853")},
		{Transport: core.TransportDoH, Addr: ap("192.0.2.53:443"), DoHPath: "/q"},
		{Transport: core.TransportDo53, Addr: ap("192.0.2.53:53")},
	}
}

// One record per transport and port: DoQ first, then DoT, then DoH with its
// path as the dohpath template. The port is stated only when it is not the
// transport's default (853 for DoT and DoQ, 443 for DoH): a client that does
// not support the port key ignores a record that has one (RFC 9461 section
// 4.2). The hints are the addresses each is bound on: a wildcard gives none,
// an IPv4-mapped address is an IPv4 hint, loopback is left out beside a
// reachable address, and Do53 is not listed.
func TestDDRRecordsLayout(t *testing.T) {
	var got []string
	for _, rec := range ddrRecords("imr.example.net.", ddrTestListeners()) {
		got = append(got, rec.RR(ddrOwner, ddrTTL).String())
	}
	want := []string{
		"_dns.resolver.arpa.\t300\tIN\tSVCB\t1 imr.example.net. alpn=\"doq\" ipv4hint=\"192.0.2.53\"",
		"_dns.resolver.arpa.\t300\tIN\tSVCB\t2 imr.example.net. alpn=\"dot\" ipv4hint=\"192.0.2.53\" ipv6hint=\"2001:db8::53\"",
		"_dns.resolver.arpa.\t300\tIN\tSVCB\t2 imr.example.net. alpn=\"dot\" port=\"8853\"",
		"_dns.resolver.arpa.\t300\tIN\tSVCB\t3 imr.example.net. alpn=\"h2\" ipv4hint=\"192.0.2.53\" dohpath=\"/q{?dns}\"",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("records\n got %s\nwant %s", strings.Join(got, "\n     "), strings.Join(want, "\n     "))
	}

	// A resolver on loopback only hints its loopback addresses: they are
	// all a client could have reached it on.
	local := ddrRecords("imr.example.net.", []DDRListener{
		{Transport: core.TransportDoT, Addr: netip.MustParseAddrPort("[::1]:853")},
		{Transport: core.TransportDoT, Addr: netip.MustParseAddrPort("127.0.0.1:853")},
	})
	if len(local) != 1 || len(local[0].Hints) != 2 || local[0].Hints[0].String() != "127.0.0.1" || local[0].Hints[1].String() != "::1" {
		t.Errorf("loopback-only listeners: %+v, want one record hinting 127.0.0.1 and ::1", local)
	}

	// No target, or no encrypted listener: no records.
	if recs := ddrRecords("", ddrTestListeners()); recs != nil {
		t.Errorf("no target-name: %d records, want none", len(recs))
	}
	if recs := ddrRecords("imr.example.net.", ddrTestListeners()[6:]); len(recs) != 0 {
		t.Errorf("Do53 only: %d records, want none", len(recs))
	}
}

// A DoH listener without a path is on RFC 8484's /dns-query: the record
// still carries a dohpath, without which a client does not take it as DoH
// (RFC 9461 section 5).
func TestDDRRecordsDoHDefaultPath(t *testing.T) {
	recs := ddrRecords("imr.example.net.", []DDRListener{{Transport: core.TransportDoH, Addr: netip.MustParseAddrPort("192.0.2.53:443")}})
	if len(recs) != 1 || recs[0].DoHPath != "/dns-query{?dns}" {
		t.Errorf("DoH without a path: %+v, want dohpath /dns-query{?dns}", recs)
	}
}

func TestDDRTargetNameValidate(t *testing.T) {
	for _, tc := range []struct {
		name, target string
		ok           bool
	}{
		{"unset", "", true},
		{"a name", "imr.example.net", true},
		{"fully qualified", "IMR.Example.NET.", true},
		{"the root", ".", false},
		{"resolver.arpa", "resolver.arpa", false},
		{"resolver.arpa, any case", "Resolver.ARPA.", false},
		{"the DDR owner", "_dns.resolver.arpa.", false},
		{"below resolver.arpa", "dot.resolver.arpa", false},
		{"a single label", "imr", true},
		{"digits and hyphens", "dns-1.example.net", true},
		{"an IPv4 address", "192.0.2.53", false},
		{"an IPv6 address", "2001:db8::53", false},
		{"an IPv6 address in brackets", "[2001:db8::1]", false},
		{"an IPv6 address with a zone", "fe80::1%en0", false},
		{"an address and a port", "192.0.2.53:853", false},
		{"an IPv6 address and a port", "[2001:db8::1]:853", false},
		{"not a name", "imr..example.net", false},
		{"a name and a port", "imr.example.net:853", false},
		{"a URL", "https://imr.example.net/", false},
		{"a path", "imr.example.net/dns-query", false},
		{"a space", "imr example.net", false},
		{"a wildcard", "*.example.net", false},
		{"a trailing comma", "imr.example.net,", false},
		{"an underscore", "_dns.example.net", false},
		{"a leading hyphen", "-imr.example.net", false},
		{"a trailing hyphen", "imr-.example.net", false},
		{"a label over 63 octets", strings.Repeat("a", 64) + ".example.net", false},
		{"over 253 octets", strings.Repeat(strings.Repeat("a", 63)+".", 4) + "net", false},
	} {
		err := DDRConf{TargetName: tc.target}.Validate()
		if (err == nil) != tc.ok {
			t.Errorf("%s (%q): err %v, want ok %v", tc.name, tc.target, err, tc.ok)
		}
	}
	if got := (DDRConf{TargetName: " IMR.Example.NET "}).Target(); got != "imr.example.net." {
		t.Errorf("Target() = %q, want imr.example.net.", got)
	}
	if _, err := New(context.Background(), Config{DDR: DDRConf{TargetName: "resolver.arpa."}}, Options{}); err == nil {
		t.Error("New took target-name resolver.arpa.")
	}
}

// ddrTestImr is a resolver whose DDR answer is on, for target
// imr.example.net., with the listeners of ddrTestListeners.
func ddrTestImr(t *testing.T) *Imr {
	t.Helper()
	imr := newTestImr(t)
	imr.bootConf.DDR.TargetName = "imr.example.net"
	imr.SetDDRListeners(ddrTestListeners())
	return imr
}

func ddrAsk(t *testing.T, imr *Imr, qname string, qtype uint16, opts *edns0.MsgOptions) *dns.Msg {
	t.Helper()
	r := new(dns.Msg)
	r.SetQuestion(qname, qtype)
	r.RecursionDesired = opts.RD
	r.SetEdns0(1232, opts.DO)
	cw := &captureWriter{}
	imr.Responder(context.Background(), cw, r, qname, qtype, opts)
	if cw.writes != 1 || cw.got == nil {
		t.Fatalf("%s %s: %d responses written, want 1", qname, dns.TypeToString[qtype], cw.writes)
	}
	return cw.got
}

// The DDR answer: the records, the target's addresses the cache holds and
// serves, no AD, whether or not RD is set. Everything else in resolver.arpa
// is NODATA (RFC 9462 section 6.4).
func TestDDRAnswer(t *testing.T) {
	imr := ddrTestImr(t)
	exp := time.Now().Add(time.Hour)
	imr.Cache.Set("imr.example.net.", dns.TypeA, &cache.CachedRRset{
		Name: "imr.example.net.", RRtype: dns.TypeA, Rcode: uint8(dns.RcodeSuccess), Context: cache.ContextAnswer,
		State: cache.ValidationStateIndeterminate, Expiration: exp, Ttl: 3600,
		RRset: &core.RRset{Name: "imr.example.net.", Class: dns.ClassINET, RRtype: dns.TypeA, RRs: rrs(t, "imr.example.net. 3600 IN A 192.0.2.53")},
	})
	// A bogus AAAA is not served to a direct question, and not beside the
	// answer either.
	imr.Cache.Set("imr.example.net.", dns.TypeAAAA, &cache.CachedRRset{
		Name: "imr.example.net.", RRtype: dns.TypeAAAA, Rcode: uint8(dns.RcodeSuccess), Context: cache.ContextAnswer,
		State: cache.ValidationStateBogus, Expiration: exp, Ttl: 3600,
		RRset: &core.RRset{Name: "imr.example.net.", Class: dns.ClassINET, RRtype: dns.TypeAAAA, RRs: rrs(t, "imr.example.net. 3600 IN AAAA 2001:db8::53")},
	})

	for _, rd := range []bool{true, false} {
		m := ddrAsk(t, imr, "_dns.resolver.arpa.", dns.TypeSVCB, &edns0.MsgOptions{RD: rd, DO: true})
		if m.Rcode != dns.RcodeSuccess || len(m.Answer) != 4 || m.AuthenticatedData {
			t.Fatalf("RD=%v: rcode %s, %d answers, AD %v; want NOERROR, 4 SVCB, no AD", rd, dns.RcodeToString[m.Rcode], len(m.Answer), m.AuthenticatedData)
		}
		var extra []string
		for _, rr := range m.Extra {
			if rr.Header().Rrtype != dns.TypeOPT {
				extra = append(extra, rr.String())
			}
		}
		if len(extra) != 1 || !strings.Contains(extra[0], "192.0.2.53") {
			t.Errorf("RD=%v: additional %v, want only the target's A", rd, extra)
		}
		if m.IsEdns0() == nil {
			t.Errorf("RD=%v: no OPT in the response to an EDNS query", rd)
		}
	}

	// Not the DDR question: NODATA.
	for _, q := range []struct {
		qname string
		qtype uint16
	}{
		{"_dns.resolver.arpa.", dns.TypeA},
		{"_dns.resolver.arpa.", dns.TypeHTTPS},
		{"resolver.arpa.", dns.TypeSVCB},
		{"x._dns.resolver.arpa.", dns.TypeSVCB},
	} {
		m := ddrAsk(t, imr, q.qname, q.qtype, &edns0.MsgOptions{RD: true})
		if m.Rcode != dns.RcodeSuccess || len(m.Answer) != 0 || len(m.Ns) != 0 {
			t.Errorf("%s %s: rcode %s, %d answers, %d authority; want NODATA", q.qname, dns.TypeToString[q.qtype], dns.RcodeToString[m.Rcode], len(m.Answer), len(m.Ns))
		}
	}

	// Class CH is no DDR question either.
	r := new(dns.Msg)
	r.SetQuestion("_dns.resolver.arpa.", dns.TypeSVCB)
	r.Question[0].Qclass = dns.ClassCHAOS
	cw := &captureWriter{}
	imr.Responder(context.Background(), cw, r, "_dns.resolver.arpa.", dns.TypeSVCB, &edns0.MsgOptions{RD: true})
	if cw.got == nil || len(cw.got.Answer) != 0 {
		t.Errorf("SVCB CH: %v, want NODATA", cw.got)
	}
}

// Query gives the DDR answer to a client's query (the management API's), and
// NODATA to the resolver's own lookups, as the walk does: the resolver never
// takes its own endpoints for another server's transport signal.
func TestDDRAnswerQuery(t *testing.T) {
	imr := ddrTestImr(t)
	resp, err := imr.imrQuery(AsClientQuery(context.Background()), "_dns.resolver.arpa.", dns.TypeSVCB, dns.ClassINET, false)
	if err != nil || resp.RRset == nil || len(resp.RRset.RRs) != 4 || resp.Denial != 0 {
		t.Fatalf("client Query: %+v err %v; want the 4 records", resp, err)
	}
	resp, err = imr.imrQuery(context.Background(), "_dns.resolver.arpa.", dns.TypeSVCB, dns.ClassINET, false)
	if err != nil || resp.RRset != nil || resp.Denial != cache.ContextNoErrNoAns {
		t.Errorf("the resolver's own Query: %+v err %v; want NODATA", resp, err)
	}
	rrset, rcode, cctx, _, err := imr.IterativeDNSQuery(context.Background(), "_dns.resolver.arpa.", dns.TypeSVCB, nil, false, edns0.PrivacyNone)
	if err != nil || rrset != nil || rcode != dns.RcodeSuccess || cctx != cache.ContextNoErrNoAns {
		t.Errorf("IterativeDNSQuery: rrset %v rcode %s context %s err %v; want NODATA", rrset, dns.RcodeToString[rcode], cache.CacheContextToString[cctx], err)
	}
}

// DDR off: no target-name, or no encrypted listener. The answer is NODATA.
func TestDDROff(t *testing.T) {
	for _, tc := range []struct {
		name      string
		target    string
		listeners []DDRListener
	}{
		{"no target-name", "", ddrTestListeners()},
		{"no listener", "imr.example.net", nil},
		{"Do53 only", "imr.example.net", ddrTestListeners()[6:]},
	} {
		imr := newTestImr(t)
		imr.bootConf.DDR.TargetName = tc.target
		imr.SetDDRListeners(tc.listeners)
		m := ddrAsk(t, imr, "_dns.resolver.arpa.", dns.TypeSVCB, &edns0.MsgOptions{RD: true})
		if m.Rcode != dns.RcodeSuccess || len(m.Answer) != 0 {
			t.Errorf("%s: rcode %s, %d answers; want NODATA", tc.name, dns.RcodeToString[m.Rcode], len(m.Answer))
		}
	}

	// Set again with none: off again.
	imr := ddrTestImr(t)
	imr.SetDDRListeners(nil)
	if m := ddrAsk(t, imr, "_dns.resolver.arpa.", dns.TypeSVCB, &edns0.MsgOptions{RD: true}); len(m.Answer) != 0 {
		t.Errorf("after SetDDRListeners(nil): %d answers, want none", len(m.Answer))
	}
}

// The answer as a DDR client reads it off the wire. The checks are those of
// the DDR client in tdns-traffic (johanix/tdns-apps, lib/traffic/discover.go,
// svcbEndpoints), which reads this answer: ServiceMode records owned by
// _dns.resolver.arpa., no mandatory key, an alpn of dot, doq or h2, h2 with a
// dohpath, and the port, when none is stated, the transport's default (853
// for DoT and DoQ, 443 for DoH; RFC 9461 section 4.2); and the RFC 9462
// section 4 rule on the TargetName, which must be neither "." nor
// resolver.arpa. The target's A goes in the additional section, where that
// client takes its addresses from.
func TestDDRAnswerOnTheWire(t *testing.T) {
	imr := ddrTestImr(t)
	imr.Cache.Set("imr.example.net.", dns.TypeA, &cache.CachedRRset{
		Name: "imr.example.net.", RRtype: dns.TypeA, Rcode: uint8(dns.RcodeSuccess), Context: cache.ContextAnswer,
		State: cache.ValidationStateIndeterminate, Expiration: time.Now().Add(time.Hour), Ttl: 3600,
		RRset: &core.RRset{Name: "imr.example.net.", Class: dns.ClassINET, RRtype: dns.TypeA, RRs: rrs(t, "imr.example.net. 3600 IN A 192.0.2.53")},
	})
	m := ddrAsk(t, imr, "_dns.resolver.arpa.", dns.TypeSVCB, &edns0.MsgOptions{RD: true})
	wire, err := m.Pack()
	if err != nil {
		t.Fatalf("Pack: %v", err)
	}
	if len(wire) > 512 {
		t.Errorf("the answer is %d octets; a client without EDNS would get it truncated", len(wire))
	}
	got := new(dns.Msg)
	if err := got.Unpack(wire); err != nil {
		t.Fatalf("Unpack: %v", err)
	}

	kinds := map[string]bool{}
	var endpoints []string
	for _, rr := range got.Answer {
		sv, ok := rr.(*dns.SVCB)
		if !ok || sv.Hdr.Name != ddrOwner || sv.Priority == 0 {
			t.Fatalf("answer %v: want a ServiceMode SVCB owned by %s", rr, ddrOwner)
		}
		if sv.Target == "." || InResolverArpa(sv.Target) || sv.Target != "imr.example.net." {
			t.Errorf("%v: TargetName %q", sv, sv.Target)
		}
		var alpn []string
		var port uint16
		var path string
		for _, kv := range sv.Value {
			switch v := kv.(type) {
			case *dns.SVCBMandatory:
				t.Errorf("%v: a mandatory key", sv)
			case *dns.SVCBAlpn:
				alpn = v.Alpn
			case *dns.SVCBPort:
				port = v.Port
			case *dns.SVCBDoHPath:
				path = v.Template
			}
		}
		if len(alpn) != 1 {
			t.Fatalf("%v: alpn %v; want one alpn", sv, alpn)
		}
		def := map[string]uint16{"dot": 853, "doq": 853, "h2": 443}[alpn[0]]
		switch port {
		case def:
			t.Errorf("%v: the default port %d stated", sv, port)
		case 0:
			port = def
		}
		endpoints = append(endpoints, fmt.Sprintf("%s/%d", alpn[0], port))
		switch alpn[0] {
		case "dot", "doq":
		case "h2":
			if !strings.HasPrefix(path, "/") || !strings.Contains(path, "{?dns}") {
				t.Errorf("%v: h2 with dohpath %q", sv, path)
			}
		default:
			t.Errorf("%v: alpn %q", sv, alpn[0])
		}
		kinds[alpn[0]] = true
	}
	if len(kinds) != 3 {
		t.Errorf("transports offered %v, want dot, doq and h2", kinds)
	}
	if got, want := strings.Join(endpoints, " "), "doq/853 dot/853 dot/8853 h2/443"; got != want {
		t.Errorf("endpoints %s, want %s", got, want)
	}
	var addrs int
	for _, rr := range got.Extra {
		if a, ok := rr.(*dns.A); ok && a.Hdr.Name == "imr.example.net." {
			addrs++
		}
	}
	if addrs != 1 {
		t.Errorf("additional %v: want the target's A", got.Extra)
	}
}

// The shared builder: SvcParams in key order, an IPv4-mapped hint as an IPv4
// one, "" as the "." target, and an oots beside a port as the transport
// signal has it.
func TestSVCBRecordRR(t *testing.T) {
	rr := SVCBRecord{
		Priority: 1, Alpn: []string{"dot"}, Port: 8853, DoHPath: "/q{?dns}",
		Hints: []netip.Addr{netip.MustParseAddr("::ffff:192.0.2.1"), netip.MustParseAddr("2001:db8::1")},
		Oots:  &dns.SVCBOots{Oots: []dns.SVCBOotsEntry{{Proto: "dot", Weight: 100}}},
	}.RR("_dns.ns.example.", 10800)
	want := "_dns.ns.example.\t10800\tIN\tSVCB\t1 . alpn=\"dot\" port=\"8853\" ipv4hint=\"192.0.2.1\" ipv6hint=\"2001:db8::1\" dohpath=\"/q{?dns}\" oots=\"dot:100\""
	if rr.String() != want {
		t.Errorf("\n got %s\nwant %s", rr.String(), want)
	}
	if _, err := (&dns.Msg{Answer: []dns.RR{rr}}).Pack(); err != nil {
		t.Errorf("Pack: %v", err)
	}
}
