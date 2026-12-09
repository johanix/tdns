/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package imr

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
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
// any zone may hold one. The query restarts at the target (RFC 1034 sections
// 3.6.2 and 4.3.2), which is in a zone the resolver serves itself (RFC 9462
// section 6.4), so the chain ends at the first name there with what a
// client's question for that name gets: the resolver's own DDR records at
// _dns.resolver.arpa SVCB while DDR is on, with nothing in the additional
// section although the target's A is cached, and NODATA for anything else,
// the CNAME alone with no SOA. No AD:
// that end is signed by no one. The target is never asked for, and what an
// upstream sends for it beside the CNAME is not believed. The resolver's own
// lookups get NODATA, as a direct question of theirs does. The chain used to
// end in NODATA at the DDR question too, and the first version of this
// branch answered SERVFAIL.
func TestCNAMEIntoResolverArpaGetsTheLocalAnswer(t *testing.T) {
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

	for _, ddr := range []bool{false, true} {
		t.Run(fmt.Sprintf("ddr=%v", ddr), func(t *testing.T) {
			imr := newForwardTestImr(t, []ForwardConf{
				{Zone: ".", Upstreams: []UpstreamConf{{Addr: addr, Port: port}}},
			})
			if ddr {
				turnOnTestDDR(t, imr)
			}
			for _, q := range []struct {
				qname, target string
				qtype         uint16
			}{
				{"alias.example.", "x.resolver.arpa.", dns.TypeA},
				{"alias.example.", "x.resolver.arpa.", dns.TypeSVCB},
				{"data.example.", "_dns.resolver.arpa.", dns.TypeA},
				{"data.example.", "_dns.resolver.arpa.", dns.TypeSVCB},
			} {
				what := q.qname + " " + dns.TypeToString[q.qtype]
				ddrEnd := ddr && q.target == ddrOwner && q.qtype == dns.TypeSVCB
				// The first answer follows the chain, the second is read
				// from the cache.
				for _, round := range []string{"fresh", "cached"} {
					r := new(dns.Msg)
					r.SetQuestion(q.qname, q.qtype)
					r.RecursionDesired = true
					r.SetEdns0(1232, true)
					cw := &captureWriter{}
					imr.Responder(context.Background(), cw, r, q.qname, q.qtype, &edns0.MsgOptions{RD: true, DO: true})
					if cw.writes != 1 || cw.got == nil {
						t.Fatalf("%s (%s): %d responses written, want 1", what, round, cw.writes)
					}
					m := cw.got
					if m.Rcode != dns.RcodeSuccess || len(m.Answer) == 0 || len(m.Ns) != 0 || m.AuthenticatedData {
						t.Errorf("%s (%s): rcode %s, answer %v, %d authority, AD %v; want NOERROR, the CNAME first, no authority, no AD",
							what, round, dns.RcodeToString[m.Rcode], m.Answer, len(m.Ns), m.AuthenticatedData)
						continue
					}
					if cn, ok := m.Answer[0].(*dns.CNAME); !ok || cn.Hdr.Name != q.qname || cn.Target != q.target {
						t.Errorf("%s (%s): answer %v, want the CNAME to %s first", what, round, m.Answer[0], q.target)
					}
					checkDDRExtra(t, what+" ("+round+")", m)
					if ddrEnd {
						checkDDRRecords(t, what+" ("+round+")", m.Answer[1:])
						continue
					}
					if len(m.Answer) != 1 {
						t.Errorf("%s (%s): answer %v; want the CNAME alone (NODATA)", what, round, m.Answer)
					}
				}

				// The management API asks as a client does, from the cache
				// and fresh; the resolver's own lookup always gets NODATA.
				for _, fresh := range []bool{false, true} {
					resp, err := imr.imrQuery(AsClientQuery(context.Background()), q.qname, q.qtype, dns.ClassINET, fresh)
					switch {
					case err != nil || resp == nil || resp.Error:
						t.Errorf("client Query %s (fresh %v): resp %+v err %v", what, fresh, resp, err)
					case ddrEnd:
						if resp.RRset == nil || resp.Denial != 0 || resp.Validated {
							t.Errorf("client Query %s (fresh %v): resp %+v; want the DDR records, not validated", what, fresh, resp)
							continue
						}
						checkDDRRecords(t, "client Query "+what, resp.RRset.RRs)
					case resp.RRset != nil || resp.Denial != cache.ContextNoErrNoAns:
						t.Errorf("client Query %s (fresh %v): resp %+v; want NODATA", what, fresh, resp)
					}
				}
				resp, err := imr.imrQuery(context.Background(), q.qname, q.qtype, dns.ClassINET, false)
				if err != nil || resp == nil || resp.Error || resp.RRset != nil || resp.Denial != cache.ContextNoErrNoAns {
					t.Errorf("the resolver's own Query %s: resp %+v err %v; want NODATA", what, resp, err)
				}
				if seen := logr.find(q.target, q.qtype); len(seen) != 0 {
					t.Errorf("%s %s was sent to the upstream %d times; resolver.arpa must be answered locally", q.target, dns.TypeToString[q.qtype], len(seen))
				}
			}
		})
	}
}

// turnOnTestDDR gives imr the DDR answer of ddrTestImr, and the target's A in
// the cache, which no DDR answer may carry (checkDDRExtra).
func turnOnTestDDR(t *testing.T, imr *Imr) {
	t.Helper()
	imr.bootConf.DDR.TargetName = "imr.example.net"
	imr.SetDDRListeners(ddrTestListeners())
	imr.Cache.Set("imr.example.net.", dns.TypeA, &cache.CachedRRset{
		Name: "imr.example.net.", RRtype: dns.TypeA, Rcode: uint8(dns.RcodeSuccess), Context: cache.ContextAnswer,
		State: cache.ValidationStateIndeterminate, Expiration: time.Now().Add(time.Hour), Ttl: 3600,
		RRset: &core.RRset{Name: "imr.example.net.", Class: dns.ClassINET, RRtype: dns.TypeA, RRs: rrs(t, "imr.example.net. 3600 IN A 192.0.2.53")},
	})
}

// checkDDRRecords checks that got is the resolver's own DDR answer of
// turnOnTestDDR and ddrTestImr: four SVCB records owned by
// _dns.resolver.arpa., with imr.example.net. as their TargetName.
func checkDDRRecords(t *testing.T, what string, got []dns.RR) {
	t.Helper()
	if len(got) != 4 {
		t.Errorf("%s: %v; want the 4 DDR records", what, got)
		return
	}
	for _, rr := range got {
		if sv, ok := rr.(*dns.SVCB); !ok || sv.Hdr.Name != ddrOwner || sv.Target != "imr.example.net." {
			t.Errorf("%s: %v; want the resolver's own SVCB at %s", what, rr, ddrOwner)
		}
	}
}

// extraAddresses is the additional section of m, the OPT left out.
func extraAddresses(m *dns.Msg) []string {
	var out []string
	for _, rr := range m.Extra {
		if rr.Header().Rrtype != dns.TypeOPT {
			out = append(out, rr.String())
		}
	}
	return out
}

// checkDDRExtra checks that the additional section of m, the OPT left out, is
// empty: the DDR answer carries no address records, whatever the cache holds
// for the target (the resolver's addresses are the hints), and a NODATA none
// either.
func checkDDRExtra(t *testing.T, what string, m *dns.Msg) {
	t.Helper()
	if extra := extraAddresses(m); len(extra) != 0 {
		t.Errorf("%s: additional %v; want nothing but the OPT", what, extra)
	}
}

// A chain into resolver.arpa ends there with no exchange: the resolver
// answers that zone itself. The PRIVACY status a client gets is that of the
// links alone, Encrypted when they arrived over DoT and Cleartext when one
// arrived over Do53, whether the last link was fetched with the question or
// read from the cache on the way. The local end used to count as a Do53 hop,
// and a chain fetched entirely over DoT went out as Cleartext.
func TestCNAMEIntoResolverArpaKeepsTheLinksPrivacy(t *testing.T) {
	cert, pool := newUpstreamTestCert(t)
	answers := map[string]*dns.Msg{
		"alias.example. A": {Answer: rrs(t, "alias.example. 300 IN CNAME x.resolver.arpa.")},
		"hop.example. A":   {Answer: rrs(t, "hop.example. 300 IN CNAME alias.example.")},
	}
	for _, tc := range []struct {
		name string
		dot  bool
		want edns0.PrivacyStatus
	}{
		{"DoT", true, edns0.PrivacyEncrypted},
		{"Do53", false, edns0.PrivacyCleartext},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logr := &upstreamLog{}
			var c *tls.Certificate
			if tc.dot {
				c = &cert
			}
			addr, port := startResolverArpaUpstream(t, answers, logr, c)
			up := UpstreamConf{Addr: addr, Port: port}
			if tc.dot {
				up.Transport, up.TLSServerName = "dot", "dns.test.example"
			}
			imr := newForwardTestImr(t, []ForwardConf{{Zone: ".", Upstreams: []UpstreamConf{up}}})
			if tc.dot {
				trustUpstreamCert(t, imr.ForwardZones()[0], pool)
			}

			// alias.example. is fetched with its link. hop.example. is
			// fetched, and its chain goes on through the link at
			// alias.example., now in the cache.
			for _, q := range []struct {
				qname string
				links int
			}{
				{"alias.example.", 1},
				{"hop.example.", 2},
			} {
				r := new(dns.Msg)
				r.SetQuestion(q.qname, dns.TypeA)
				r.RecursionDesired = true
				if err := edns0.AddPrivacyLevelToMessage(r, edns0.PrivacyOpportunistic); err != nil {
					t.Fatalf("AddPrivacyLevelToMessage: %v", err)
				}
				msgoptions, err := edns0.ExtractFlagsAndEDNS0Options(r)
				if err != nil || !msgoptions.HasPrivacy {
					t.Fatalf("ExtractFlagsAndEDNS0Options: %v (privacy %v)", err, msgoptions != nil && msgoptions.HasPrivacy)
				}
				cw := &captureWriter{}
				imr.Responder(context.Background(), cw, r, q.qname, dns.TypeA, msgoptions)
				if cw.writes != 1 || cw.got == nil {
					t.Fatalf("%s: %d responses written, want 1", q.qname, cw.writes)
				}
				m := cw.got
				if m.Rcode != dns.RcodeSuccess || len(m.Answer) != q.links {
					t.Errorf("%s: rcode %s, answer %v; want NOERROR and %d CNAMEs", q.qname, dns.RcodeToString[m.Rcode], m.Answer, q.links)
				}
				got, found := edns0.ExtractPrivacyStatus(m.IsEdns0())
				if !found || got != tc.want {
					t.Errorf("%s: PRIVACY status %s (found %v), want %s", q.qname, got, found, tc.want)
				}
			}
			if seen := logr.find("x.resolver.arpa.", dns.TypeA); len(seen) != 0 {
				t.Errorf("x.resolver.arpa. was sent to the upstream %d times", len(seen))
			}
		})
	}
}

// A chain is as private as its cleartext link, if it has one, whether that
// link was fetched with the question or read from the cache on the way. A
// link read from the cache used to count for nothing: a chain that went on
// over DoT from a link that had come in over Do53 was reported encrypted.
func TestCachedCleartextLinkMakesTheChainCleartext(t *testing.T) {
	cert, pool := newUpstreamTestCert(t)
	// a.example. holds the link; asking for its AAAA leaves the link in the
	// cache, and end.b.example.'s A, asked for after, is not.
	linkAnswers := map[string]*dns.Msg{
		"start.a.example. AAAA": {Answer: rrs(t, "start.a.example. 300 IN CNAME end.b.example.")},
	}
	endAnswers := map[string]*dns.Msg{
		"end.b.example. AAAA": {Ns: rrs(t, "b.example. 300 IN SOA ns.b.example. hostmaster.b.example. 1 3600 600 86400 300")},
		"end.b.example. A":    {Answer: rrs(t, "end.b.example. 300 IN A 192.0.2.1")},
	}
	for _, tc := range []struct {
		name string
		dot  bool // the link's upstream; the end's is always DoT
		want edns0.PrivacyStatus
	}{
		{"Do53 link", false, edns0.PrivacyCleartext},
		{"DoT link", true, edns0.PrivacyEncrypted},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var c *tls.Certificate
			if tc.dot {
				c = &cert
			}
			laddr, lport := startResolverArpaUpstream(t, linkAnswers, &upstreamLog{}, c)
			link := UpstreamConf{Addr: laddr, Port: lport}
			if tc.dot {
				link.Transport, link.TLSServerName = "dot", "dns.test.example"
			}
			eaddr, eport := startResolverArpaUpstream(t, endAnswers, &upstreamLog{}, &cert)
			imr := newForwardTestImr(t, []ForwardConf{
				{Zone: "a.example.", Upstreams: []UpstreamConf{link}},
				{Zone: "b.example.", Upstreams: []UpstreamConf{
					{Addr: eaddr, Port: eport, Transport: "dot", TLSServerName: "dns.test.example"},
				}},
			})
			for _, fz := range imr.ForwardZones() {
				trustUpstreamCert(t, fz, pool)
			}

			for _, qtype := range []uint16{dns.TypeAAAA, dns.TypeA} {
				r := new(dns.Msg)
				r.SetQuestion("start.a.example.", qtype)
				r.RecursionDesired = true
				if err := edns0.AddPrivacyLevelToMessage(r, edns0.PrivacyOpportunistic); err != nil {
					t.Fatalf("AddPrivacyLevelToMessage: %v", err)
				}
				msgoptions, err := edns0.ExtractFlagsAndEDNS0Options(r)
				if err != nil || !msgoptions.HasPrivacy {
					t.Fatalf("ExtractFlagsAndEDNS0Options: %v", err)
				}
				cw := &captureWriter{}
				imr.Responder(context.Background(), cw, r, "start.a.example.", qtype, msgoptions)
				if cw.writes != 1 || cw.got == nil {
					t.Fatalf("%s: %d responses written, want 1", dns.TypeToString[qtype], cw.writes)
				}
				if qtype != dns.TypeA {
					continue
				}
				m := cw.got
				if m.Rcode != dns.RcodeSuccess || len(m.Answer) != 2 {
					t.Errorf("A: rcode %s, answer %v; want NOERROR, the CNAME and the A", dns.RcodeToString[m.Rcode], m.Answer)
				}
				got, found := edns0.ExtractPrivacyStatus(m.IsEdns0())
				if !found || got != tc.want {
					t.Errorf("A: PRIVACY status %s (found %v), want %s", got, found, tc.want)
				}
			}
		})
	}
}

// A trust-ad upstream's answer is taken as it is, CNAME chain and all, but a
// chain into resolver.arpa ends at the first name there, as a chain the
// resolver follows itself does: the answer is the CNAMEs from the question to
// that name and what a client's question for that name gets, the resolver's
// own DDR records at _dns.resolver.arpa SVCB while DDR is on and nothing
// otherwise; NOERROR, without AD, fresh and from the cache, to a DNS client
// and to the management API alike. What the upstream sent for a name in
// resolver.arpa is not served, nor its rcode for one. It used to go out with
// the upstream's AD. A chain that stays outside resolver.arpa keeps the
// upstream's AD, and so does the answer to a CNAME question, which follows no
// chain. The resolver's own lookup never gets the DDR records.
func TestTrustADChainIntoResolverArpaEndsThere(t *testing.T) {
	withAD := func(rcode int, answer []dns.RR) *dns.Msg {
		m := &dns.Msg{Answer: answer}
		m.Rcode, m.AuthenticatedData = rcode, true
		return m
	}
	answers := map[string]*dns.Msg{
		"alias.example. A": withAD(dns.RcodeSuccess, rrs(t,
			"alias.example. 300 IN CNAME x.resolver.arpa.",
			"x.resolver.arpa. 300 IN A 192.0.2.66")),
		"hop.example. SVCB": withAD(dns.RcodeSuccess, rrs(t,
			"hop.example. 300 IN CNAME mid.example.",
			"mid.example. 300 IN CNAME _dns.resolver.arpa.",
			"_dns.resolver.arpa. 300 IN SVCB 1 evil.example. alpn=dot")),
		"nx.example. A": withAD(dns.RcodeNameError, rrs(t,
			"nx.example. 300 IN CNAME gone.resolver.arpa.")),
		"out.example. A": withAD(dns.RcodeSuccess, rrs(t,
			"out.example. 300 IN CNAME www.example.",
			"www.example. 300 IN A 192.0.2.1")),
		"link.example. CNAME": withAD(dns.RcodeSuccess, rrs(t,
			"link.example. 300 IN CNAME x.resolver.arpa.")),
	}
	// trust-ad takes only an encrypted, verified upstream.
	cert, pool := newUpstreamTestCert(t)
	logr := &upstreamLog{}
	addr, port := startResolverArpaUpstream(t, answers, logr, &cert)

	for _, ddr := range []bool{false, true} {
		t.Run(fmt.Sprintf("ddr=%v", ddr), func(t *testing.T) {
			imr := newForwardTestImr(t, []ForwardConf{
				{Zone: ".", TrustAD: true, Upstreams: []UpstreamConf{
					{Addr: addr, Port: port, Transport: "dot", TLSServerName: "dns.test.example"},
				}},
			})
			trustUpstreamCert(t, imr.ForwardZones()[0], pool)
			if ddr {
				turnOnTestDDR(t, imr)
			}

			for _, q := range []struct {
				qname  string
				qtype  uint16
				cnames int  // the CNAMEs served
				data   int  // the data at the end, outside resolver.arpa
				ddrEnd bool // the chain ends at the DDR question
				ad     bool
			}{
				{"alias.example.", dns.TypeA, 1, 0, false, false},
				{"hop.example.", dns.TypeSVCB, 2, 0, true, false},
				{"nx.example.", dns.TypeA, 1, 0, false, false},
				{"out.example.", dns.TypeA, 1, 1, false, true},
				{"link.example.", dns.TypeCNAME, 1, 0, false, true},
			} {
				what := q.qname + " " + dns.TypeToString[q.qtype]
				wantLocal := 0
				if ddr && q.ddrEnd {
					wantLocal = 4
				}
				for _, round := range []string{"fresh", "cached"} {
					r := new(dns.Msg)
					r.SetQuestion(q.qname, q.qtype)
					r.RecursionDesired = true
					r.SetEdns0(1232, true)
					cw := &captureWriter{}
					imr.Responder(context.Background(), cw, r, q.qname, q.qtype, &edns0.MsgOptions{RD: true, DO: true})
					if cw.writes != 1 || cw.got == nil {
						t.Fatalf("%s (%s): %d responses written, want 1", what, round, cw.writes)
					}
					m := cw.got
					cnames, local, data := countChainAnswer(t, what+" ("+round+")", m.Answer)
					if m.Rcode != dns.RcodeSuccess || cnames != q.cnames || local != wantLocal || data != q.data || len(m.Ns) != 0 || m.AuthenticatedData != q.ad {
						t.Errorf("%s (%s): rcode %s, answer %v, %d authority, AD %v; want NOERROR, %d CNAMEs, %d DDR records, %d data, no authority, AD %v",
							what, round, dns.RcodeToString[m.Rcode], m.Answer, len(m.Ns), m.AuthenticatedData,
							q.cnames, wantLocal, q.data, q.ad)
					}
					checkDDRExtra(t, what+" ("+round+")", m)
				}

				for _, fresh := range []bool{false, true} {
					resp, err := imr.imrQuery(AsClientQuery(context.Background()), q.qname, q.qtype, dns.ClassINET, fresh)
					if err != nil || resp == nil || resp.Error || resp.RRset == nil {
						t.Errorf("client Query %s (fresh %v): resp %+v err %v; want an answer", what, fresh, resp, err)
						continue
					}
					cnames, local, data := countChainAnswer(t, "client Query "+what, resp.RRset.RRs)
					if cnames != q.cnames || local != wantLocal || data != q.data || resp.Validated != q.ad {
						t.Errorf("client Query %s (fresh %v): %v, validated %v; want %d CNAMEs, %d DDR records, %d data, validated %v",
							what, fresh, resp.RRset.RRs, resp.Validated, q.cnames, wantLocal, q.data, q.ad)
					}
				}
				if resp, err := imr.imrQuery(context.Background(), q.qname, q.qtype, dns.ClassINET, false); err == nil && resp != nil && resp.RRset != nil {
					if _, local, _ := countChainAnswer(t, "the resolver's own Query "+what, resp.RRset.RRs); local != 0 {
						t.Errorf("the resolver's own Query %s: %v; the DDR records are for clients", what, resp.RRset.RRs)
					}
				}
			}
		})
	}
	logr.mu.Lock()
	defer logr.mu.Unlock()
	for _, uq := range logr.queries {
		if InResolverArpa(uq.Qname) {
			t.Errorf("the upstream was asked %s %s", uq.Qname, dns.TypeToString[uq.Qtype])
		}
	}
}

// countChainAnswer sorts an answer's records: CNAMEs, the resolver's own
// records in resolver.arpa (which must be the DDR answer), and other data.
func countChainAnswer(t *testing.T, what string, rrs []dns.RR) (cnames, local, data int) {
	t.Helper()
	var own []dns.RR
	for _, rr := range rrs {
		switch {
		case rr.Header().Rrtype == dns.TypeCNAME:
			cnames++
		case rr.Header().Rrtype == dns.TypeRRSIG:
		case InResolverArpa(rr.Header().Name):
			own = append(own, rr)
		default:
			data++
		}
	}
	if len(own) > 0 {
		checkDDRRecords(t, what, own)
	}
	return cnames, len(own), data
}

// A chain from outside a trust-ad forward zone that reaches it, and whose
// trust-ad link points at _dns.resolver.arpa, ends there as a chain wholly
// inside either does: the CNAMEs, NOERROR, no AD, and the DDR records after
// them, with nothing in the additional section, while DDR is on, to a DNS
// client and
// to Query as a client's, fresh and from the cache. The resolver's own
// lookup gets no DDR records. The trust-ad answer is cached cut at
// resolver.arpa and is the data at the chain's last name, so the DDR records
// used to go only to a direct question for that name.
func TestMixedChainIntoResolverArpaGetsTheLocalAnswer(t *testing.T) {
	plainLog := &upstreamLog{}
	plainAddr, plainPort := startLoggedSignedForwardUpstream(t, map[string]*dns.Msg{
		"data.example. SVCB": {Answer: rrs(t, "data.example. 300 IN CNAME hop.fwd.example.")},
	}, plainLog)
	withAD := &dns.Msg{Answer: rrs(t,
		"hop.fwd.example. 300 IN CNAME _dns.resolver.arpa.",
		"_dns.resolver.arpa. 300 IN SVCB 1 evil.example. alpn=dot")}
	withAD.Rcode, withAD.AuthenticatedData = dns.RcodeSuccess, true
	cert, pool := newUpstreamTestCert(t)
	trustLog := &upstreamLog{}
	trustAddr, trustPort := startResolverArpaUpstream(t, map[string]*dns.Msg{"hop.fwd.example. SVCB": withAD}, trustLog, &cert)

	for _, ddr := range []bool{false, true} {
		t.Run(fmt.Sprintf("ddr=%v", ddr), func(t *testing.T) {
			imr := newForwardTestImr(t, []ForwardConf{
				{Zone: ".", Upstreams: []UpstreamConf{{Addr: plainAddr, Port: plainPort}}},
				{Zone: "fwd.example.", TrustAD: true, Upstreams: []UpstreamConf{
					{Addr: trustAddr, Port: trustPort, Transport: "dot", TLSServerName: "dns.test.example"},
				}},
			})
			for _, fz := range imr.ForwardZones() {
				if fz.Zone == "fwd.example." {
					trustUpstreamCert(t, fz, pool)
				}
			}
			if ddr {
				turnOnTestDDR(t, imr)
			}
			wantLocal := 0
			if ddr {
				wantLocal = 4
			}

			// data.example. is asked first, so its chain is followed and
			// then read from the cache; the direct question for the
			// trust-ad name is the answer the chain's end must match.
			for _, q := range []struct {
				qname, round string
				cnames       int
			}{
				{"data.example.", "fresh", 2},
				{"data.example.", "cached", 2},
				{"hop.fwd.example.", "direct", 1},
			} {
				what := q.qname + " SVCB (" + q.round + ")"
				r := new(dns.Msg)
				r.SetQuestion(q.qname, dns.TypeSVCB)
				r.RecursionDesired = true
				r.SetEdns0(1232, true)
				cw := &captureWriter{}
				imr.Responder(context.Background(), cw, r, q.qname, dns.TypeSVCB, &edns0.MsgOptions{RD: true, DO: true})
				if cw.writes != 1 || cw.got == nil {
					t.Fatalf("%s: %d responses written, want 1", what, cw.writes)
				}
				m := cw.got
				cnames, local, data := countChainAnswer(t, what, m.Answer)
				if m.Rcode != dns.RcodeSuccess || cnames != q.cnames || local != wantLocal || data != 0 || len(m.Ns) != 0 || m.AuthenticatedData {
					t.Errorf("%s: rcode %s, answer %v, %d authority, AD %v; want NOERROR, %d CNAMEs, %d DDR records, no other data, no authority, no AD",
						what, dns.RcodeToString[m.Rcode], m.Answer, len(m.Ns), m.AuthenticatedData, q.cnames, wantLocal)
				}
				if len(m.Answer) > 0 {
					if cn, ok := m.Answer[0].(*dns.CNAME); !ok || cn.Hdr.Name != q.qname {
						t.Errorf("%s: answer %v, want the CNAME at %s first", what, m.Answer[0], q.qname)
					}
				}
				checkDDRExtra(t, what, m)
			}

			for _, fresh := range []bool{false, true} {
				what := fmt.Sprintf("client Query data.example. SVCB (fresh %v)", fresh)
				resp, err := imr.imrQuery(AsClientQuery(context.Background()), "data.example.", dns.TypeSVCB, dns.ClassINET, fresh)
				if err != nil || resp == nil || resp.Error || resp.RRset == nil {
					t.Errorf("%s: resp %+v err %v; want an answer", what, resp, err)
					continue
				}
				cnames, local, data := countChainAnswer(t, what, resp.RRset.RRs)
				if cnames != 1 || local != wantLocal || data != 0 || resp.Validated {
					t.Errorf("%s: %v, validated %v; want the trust-ad CNAME, %d DDR records, no other data, not validated",
						what, resp.RRset.RRs, resp.Validated, wantLocal)
				}
			}
			resp, err := imr.imrQuery(context.Background(), "data.example.", dns.TypeSVCB, dns.ClassINET, false)
			if err != nil || resp == nil || resp.Error {
				t.Errorf("the resolver's own Query data.example. SVCB: resp %+v err %v", resp, err)
			} else if resp.RRset != nil {
				if _, local, _ := countChainAnswer(t, "the resolver's own Query", resp.RRset.RRs); local != 0 {
					t.Errorf("the resolver's own Query data.example. SVCB: %v; the DDR records are for clients", resp.RRset.RRs)
				}
			}
		})
	}
	for _, logr := range []*upstreamLog{plainLog, trustLog} {
		logr.mu.Lock()
		for _, uq := range logr.queries {
			if InResolverArpa(uq.Qname) {
				t.Errorf("an upstream was asked %s %s", uq.Qname, dns.TypeToString[uq.Qtype])
			}
		}
		logr.mu.Unlock()
	}
}

// The DDR answer carries no address records: the additional section holds
// nothing but the OPT, with DO and without, though the cache holds the
// target's A and AAAA as served answers with their RRSIGs (here a trust-ad
// CNAME chain for the A, the target's own AAAA). The question is about the
// resolver itself, whose addresses are the hints. The served AAAA and its
// RRSIG used to go into the additional section, and before that the chain's
// CNAME and the other name's A too.
func TestDDRAnswerHasNoAddresses(t *testing.T) {
	withAD := func(answer []dns.RR) *dns.Msg {
		m := &dns.Msg{Answer: answer}
		m.AuthenticatedData = true
		return m
	}
	const sig = " 20300101000000 20200101000000 12345 example.net. dGVzdA=="
	answers := map[string]*dns.Msg{
		"imr.example.net. A": withAD(rrs(t,
			"imr.example.net. 300 IN CNAME host.example.",
			"imr.example.net. 300 IN RRSIG CNAME 13 3 300"+sig,
			"host.example. 300 IN A 192.0.2.77",
			"host.example. 300 IN RRSIG A 13 2 300"+sig)),
		"imr.example.net. AAAA": withAD(rrs(t,
			"imr.example.net. 300 IN AAAA 2001:db8::53",
			"imr.example.net. 300 IN RRSIG AAAA 13 3 300"+sig)),
	}
	cert, pool := newUpstreamTestCert(t)
	addr, port := startResolverArpaUpstream(t, answers, &upstreamLog{}, &cert)
	imr := newForwardTestImr(t, []ForwardConf{
		{Zone: ".", TrustAD: true, Upstreams: []UpstreamConf{
			{Addr: addr, Port: port, Transport: "dot", TLSServerName: "dns.test.example"},
		}},
	})
	trustUpstreamCert(t, imr.ForwardZones()[0], pool)
	imr.bootConf.DDR.TargetName = "imr.example.net"
	imr.SetDDRListeners(ddrTestListeners())

	for _, qt := range []uint16{dns.TypeA, dns.TypeAAAA} {
		resp, err := imr.imrQuery(AsClientQuery(context.Background()), "imr.example.net.", qt, dns.ClassINET, false)
		if err != nil || resp == nil || resp.Error || resp.RRset == nil {
			t.Fatalf("imr.example.net. %s: resp %+v err %v; want the trust-ad answer cached", dns.TypeToString[qt], resp, err)
		}
	}
	if c := imr.Cache.Get("imr.example.net.", dns.TypeA); c == nil || c.RRset == nil || len(c.RRset.RRs) != 2 {
		t.Fatalf("<imr.example.net., A> in the cache: %+v; want the trust-ad chain", c)
	}

	if c := imr.Cache.Get("imr.example.net.", dns.TypeAAAA); c == nil || c.RRset == nil || len(c.RRset.RRs) != 1 || len(c.RRset.RRSIGs) != 1 {
		t.Fatalf("<imr.example.net., AAAA> in the cache: %+v; want the signed AAAA", c)
	}

	for _, do := range []bool{false, true} {
		m := ddrAsk(t, imr, "_dns.resolver.arpa.", dns.TypeSVCB, &edns0.MsgOptions{RD: true, DO: do})
		checkDDRRecords(t, fmt.Sprintf("DO=%v", do), m.Answer)
		checkDDRExtra(t, fmt.Sprintf("DO=%v", do), m)
		if m.IsEdns0() == nil {
			t.Errorf("DO=%v: no OPT in the response to an EDNS query", do)
		}
	}
}

// A client's Query adds the DDR records at the end of the chain its own
// lookup followed, not at the end of the chain the cache holds when the
// lookup is done. Here the cache still holds a live link from stale.example.
// to _dns.resolver.arpa., and a fresh Query is answered NODATA at
// stale.example. itself: the lookup never reached _dns.resolver.arpa., and
// the answer is that NODATA. The Query used to read the chain from the cache
// again after the lookup and answer with the DDR records.
func TestQueryDDRAtTheEndTheLookupReached(t *testing.T) {
	answers := map[string]*dns.Msg{
		"stale.example. SVCB": {Ns: rrs(t, "example. 300 IN SOA ns.example. hostmaster.example. 1 3600 600 86400 300")},
	}
	logr := &upstreamLog{}
	addr, port := startResolverArpaUpstream(t, answers, logr, nil)
	imr := newForwardTestImr(t, []ForwardConf{
		{Zone: ".", Upstreams: []UpstreamConf{{Addr: addr, Port: port}}},
	})
	turnOnTestDDR(t, imr)
	imr.Cache.Set("stale.example.", dns.TypeCNAME, &cache.CachedRRset{
		Name: "stale.example.", RRtype: dns.TypeCNAME, Rcode: uint8(dns.RcodeSuccess), Context: cache.ContextAnswer,
		State: cache.ValidationStateIndeterminate, Expiration: time.Now().Add(time.Hour), Ttl: 3600,
		RRset: &core.RRset{Name: "stale.example.", Class: dns.ClassINET, RRtype: dns.TypeCNAME,
			RRs: rrs(t, "stale.example. 3600 IN CNAME _dns.resolver.arpa.")},
	})

	resp, err := imr.imrQuery(AsClientQuery(context.Background()), "stale.example.", dns.TypeSVCB, dns.ClassINET, true)
	if err != nil || resp == nil || resp.Error {
		t.Fatalf("client Query stale.example. SVCB (fresh): resp %+v err %v", resp, err)
	}
	if seen := logr.find("stale.example.", dns.TypeSVCB); len(seen) != 1 {
		t.Fatalf("stale.example. SVCB was sent to the upstream %d times, want once: the lookup is a fresh one", len(seen))
	}
	if resp.RRset != nil || resp.Denial != cache.ContextNoErrNoAns {
		t.Errorf("client Query stale.example. SVCB (fresh): RRset %v, denial %s; want the NODATA the lookup found, no DDR records",
			resp.RRset, cache.CacheContextToString[resp.Denial])
	}
}

// With qname minimisation, the probe for alias.example.com. A learns its
// CNAME into _dns.resolver.arpa, and the lookup follows that link from the
// cache rather than send the original question. The client's first Query
// gets the DDR records and the link's expiration, as Responder gives them:
// the link is recorded as the lookup's chain (recordChainLink). It used to
// be followed unrecorded, so the Query took the question as the chain's end
// and answered NODATA.
func TestQminProbeLinkIntoResolverArpaGetsTheLocalAnswer(t *testing.T) {
	const (
		qname = "alias.example.com."
		auth  = "127.0.0.1"
	)
	g := newQminRig(t)
	lg := g.listen(t, net.ParseIP(auth), func(w dns.ResponseWriter, r *dns.Msg) {
		m := nodata(t, r, "example.com.")
		if dns.CanonicalName(r.Question[0].Name) == qname {
			m = new(dns.Msg)
			m.SetReply(r)
			m.Authoritative = true
			m.Answer = []dns.RR{mustRR(t, qname+" 300 IN CNAME _dns.resolver.arpa.")}
		}
		_ = w.WriteMsg(m)
	})
	g.ready(t)
	g.stub(t, "example.com.", []cache.AuthServer{{Name: "ns.example.com.", Addrs: []string{auth}}})
	turnOnTestDDR(t, g.imr)

	resp, err := g.imr.imrQuery(AsClientQuery(context.Background()), qname, dns.TypeSVCB, dns.ClassINET, false)
	if err != nil || resp == nil || resp.Error {
		t.Fatalf("client Query %s SVCB: resp %+v err %v", qname, resp, err)
	}
	seen := lg.list()
	probed, asked := false, false
	for _, q := range seen {
		probed = probed || q == qname+" A"
		asked = asked || q == qname+" SVCB"
	}
	if !probed || asked {
		t.Fatalf("the server saw %v; want the probe %s A and not the original question: the link must be followed from the cache", seen, qname)
	}
	var n int
	if resp.RRset != nil {
		_, n, _ = countChainAnswer(t, "client Query", resp.RRset.RRs)
	}
	if n != 4 {
		t.Errorf("client Query %s SVCB: RRset %v, denial %s; want the 4 DDR records", qname, resp.RRset, cache.CacheContextToString[resp.Denial])
	}
	if left := time.Until(resp.ChainExpiration); left <= 0 || left > 300*time.Second {
		t.Errorf("client Query %s SVCB: chain expiration in %v; want the link's, within 300s", qname, left)
	}
	m := ddrAsk(t, g.imr, qname, dns.TypeSVCB, &edns0.MsgOptions{RD: true})
	if _, n, _ := countChainAnswer(t, "Responder", m.Answer); n != 4 {
		t.Errorf("Responder %s SVCB: answer %v; want the 4 DDR records", qname, m.Answer)
	}
}

// startResolverArpaUpstream serves the answers, keyed by "qname qtype", with
// RA set and each answer's rcode and AD bit, and SERVFAIL to anything else:
// over DoT with cert, else over UDP. Every question is recorded in logr. The
// answers are built before the server starts: the handler runs outside the
// test goroutine.
func startResolverArpaUpstream(t *testing.T, answers map[string]*dns.Msg, logr *upstreamLog, cert *tls.Certificate) (string, uint16) {
	t.Helper()
	h := func(w dns.ResponseWriter, r *dns.Msg) {
		q := r.Question[0]
		logr.add(upstreamQuery{Qname: q.Name, Qtype: q.Qtype, RD: r.RecursionDesired, CD: r.CheckingDisabled})
		m := new(dns.Msg)
		m.SetReply(r)
		m.RecursionAvailable = true
		if a, ok := answers[strings.ToLower(q.Name)+" "+dns.TypeToString[q.Qtype]]; ok {
			m.Answer, m.Ns, m.Rcode, m.AuthenticatedData = a.Answer, a.Ns, a.Rcode, a.AuthenticatedData
		} else {
			m.Rcode = dns.RcodeServerFailure
		}
		_ = w.WriteMsg(m)
	}
	started := make(chan struct{})
	srv := &dns.Server{Handler: dns.HandlerFunc(h), NotifyStartedFunc: func() { close(started) }}
	var hostport string
	if cert != nil {
		l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{*cert}, MinVersion: tls.VersionTLS12})
		if err != nil {
			t.Fatalf("tls listen: %v", err)
		}
		srv.Listener, hostport = l, l.Addr().String()
	} else {
		pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		srv.PacketConn, hostport = pc, pc.LocalAddr().String()
	}
	go func() { _ = srv.ActivateAndServe() }()
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("test upstream did not start")
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.ShutdownContext(ctx)
	})
	return splitHostPort(t, hostport)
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

// The DDR answer: the records, nothing in the additional section although the
// cache holds the target's A (served) and AAAA (bogus), no AD, whether or not
// RD is set. Everything else in resolver.arpa is NODATA (RFC 9462 section
// 6.4).
func TestDDRAnswer(t *testing.T) {
	imr := ddrTestImr(t)
	exp := time.Now().Add(time.Hour)
	imr.Cache.Set("imr.example.net.", dns.TypeA, &cache.CachedRRset{
		Name: "imr.example.net.", RRtype: dns.TypeA, Rcode: uint8(dns.RcodeSuccess), Context: cache.ContextAnswer,
		State: cache.ValidationStateIndeterminate, Expiration: exp, Ttl: 3600,
		RRset: &core.RRset{Name: "imr.example.net.", Class: dns.ClassINET, RRtype: dns.TypeA, RRs: rrs(t, "imr.example.net. 3600 IN A 192.0.2.53")},
	})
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
		checkDDRExtra(t, fmt.Sprintf("RD=%v", rd), m)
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
// resolver.arpa. No address records go in the additional section, though the
// target's A is cached: that client takes a record's addresses from the
// additional section when there are any, else from its hints, else it looks
// up the target's addresses itself. So the hints are the only addresses the
// answer gives: every record has them but the one of the wildcard listener
// (dot/8853), which has none.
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
		var hints int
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
			case *dns.SVCBIPv4Hint:
				hints += len(v.Hint)
			case *dns.SVCBIPv6Hint:
				hints += len(v.Hint)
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
		ep := fmt.Sprintf("%s/%d", alpn[0], port)
		endpoints = append(endpoints, ep)
		if wildcard := ep == "dot/8853"; wildcard != (hints == 0) {
			t.Errorf("%v: %d hints; want hints on every record but the wildcard listener's (dot/8853), and none there", sv, hints)
		}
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
	checkDDRExtra(t, "on the wire", got)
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

// A DoH listener that serves HTTP/3 too has h3 beside h2 in its record's
// alpn, at the same port (the DoH design of 2026-12-09, section 6). DoH at
// another port without HTTP/3 gets a record of its own, h2 alone.
func TestDDRRecordsListH3(t *testing.T) {
	var got []string
	for _, rec := range ddrRecords("imr.example.net.", []DDRListener{
		{Transport: core.TransportDoH, Addr: netip.MustParseAddrPort("192.0.2.53:443"), DoHPath: "/q", H3: true},
		{Transport: core.TransportDoH, Addr: netip.MustParseAddrPort("192.0.2.53:8443"), DoHPath: "/q"},
	}) {
		got = append(got, rec.RR(ddrOwner, ddrTTL).String())
	}
	want := []string{
		"_dns.resolver.arpa.\t300\tIN\tSVCB\t3 imr.example.net. alpn=\"h2,h3\" ipv4hint=\"192.0.2.53\" dohpath=\"/q{?dns}\"",
		"_dns.resolver.arpa.\t300\tIN\tSVCB\t3 imr.example.net. alpn=\"h2\" port=\"8443\" ipv4hint=\"192.0.2.53\" dohpath=\"/q{?dns}\"",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("records\n got %s\nwant %s", strings.Join(got, "\n     "), strings.Join(want, "\n     "))
	}
}
