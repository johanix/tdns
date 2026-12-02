/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */
package imr

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	cache "github.com/johanix/tdns/v2/cache"
	core "github.com/johanix/tdns/v2/core"
	edns0 "github.com/johanix/tdns/v2/edns0"
	"github.com/miekg/dns"
)

const verdictName = "www.verdict.example."

func verdictRRset(signed bool) *core.RRset {
	rrset := &core.RRset{
		Name:   verdictName,
		Class:  dns.ClassINET,
		RRtype: dns.TypeA,
		RRs: []dns.RR{&dns.A{
			Hdr: dns.RR_Header{Name: verdictName, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
			A:   net.ParseIP("192.0.2.7"),
		}},
	}
	if signed {
		// A signature from a key nobody holds: validation cannot follow the
		// chain, which is what Indeterminate is.
		rrset.RRSIGs = []dns.RR{&dns.RRSIG{
			Hdr:         dns.RR_Header{Name: verdictName, Rrtype: dns.TypeRRSIG, Class: dns.ClassINET, Ttl: 60},
			TypeCovered: dns.TypeA, Algorithm: dns.ED25519, Labels: 3, OrigTtl: 60,
			Inception:  uint32(time.Now().Add(-time.Hour).Unix()),
			Expiration: uint32(time.Now().Add(time.Hour).Unix()),
			KeyTag:     4242, SignerName: "verdict.example.", Signature: "AAAA",
		}}
	}
	return rrset
}

// verdictImr is a resolver with its own DNSKEY cache (the default one is
// process-wide), optionally holding a trust anchor.
func verdictImr(t *testing.T, anchored bool) *Imr {
	t.Helper()
	imr := newTestImr(t)
	imr.Cache.DnskeyCache = cache.NewDnskeyCache()
	if anchored {
		imr.Cache.AddTrustAnchorKey(".", &dns.DNSKEY{Hdr: dns.RR_Header{Name: "."}, Flags: 257, Protocol: 3})
	}
	return imr
}

func seedVerdict(imr *Imr, rrset *core.RRset, state cache.ValidationState) {
	imr.Cache.Set(verdictName, dns.TypeA, &cache.CachedRRset{
		Name: verdictName, RRtype: dns.TypeA, Rcode: uint8(dns.RcodeSuccess), RRset: rrset,
		Context: cache.ContextAnswer, State: state, Expiration: time.Now().Add(time.Minute),
	})
}

type verdictQuery struct{ do, cd, ad bool }

func (q verdictQuery) msg() (*dns.Msg, *edns0.MsgOptions) {
	r := new(dns.Msg)
	r.SetQuestion(verdictName, dns.TypeA)
	r.RecursionDesired = true
	r.AuthenticatedData = q.ad
	r.CheckingDisabled = q.cd
	r.SetEdns0(4096, q.do)
	return r, &edns0.MsgOptions{RD: true, DO: q.do, CD: q.cd}
}

// fresh answers the query the way the iterative path does, for an RRset whose
// verdict handleAnswer has just cached.
func fresh(t *testing.T, imr *Imr, rrset *core.RRset, q verdictQuery) *dns.Msg {
	t.Helper()
	r, opts := q.msg()
	w := &fakeResponseWriter{}
	imr.ProcessAuthDNSResponse(context.Background(), verdictName, dns.TypeA,
		rrset, dns.RcodeSuccess, cache.ContextAnswer, opts, new(dns.Msg), w, r, core.TransportDo53)
	if w.msg == nil {
		t.Fatal("fresh path wrote nothing")
	}
	return w.msg
}

// cached answers the query from the cache entry.
func cached(t *testing.T, imr *Imr, q verdictQuery) *dns.Msg {
	t.Helper()
	r, opts := q.msg()
	cw := &captureWriter{}
	imr.Responder(context.Background(), cw, r, verdictName, dns.TypeA, opts)
	if cw.got == nil {
		t.Fatal("cached path wrote nothing")
	}
	return cw.got
}

func edeOf(m *dns.Msg) uint16 {
	opt := m.IsEdns0()
	if opt == nil {
		return 0
	}
	for _, o := range opt.Option {
		if e, ok := o.(*dns.EDNS0_EDE); ok {
			return e.InfoCode
		}
	}
	return 0
}

// THE DEFECT. An answer from an insecure zone was SERVFAIL when fetched and
// NOERROR from the cache, so every name in an unsigned zone -- or a signed one
// with no DS -- failed on the first ask and worked on the second.
func TestAnInsecureAnswerIsServedFreshAndCached(t *testing.T) {
	imr := verdictImr(t, true)
	rrset := verdictRRset(false)
	seedVerdict(imr, rrset, cache.ValidationStateInsecure)
	q := verdictQuery{do: true}

	for name, m := range map[string]*dns.Msg{"fresh": fresh(t, imr, rrset, q), "cached": cached(t, imr, q)} {
		if m.Rcode != dns.RcodeSuccess || len(m.Answer) == 0 {
			t.Errorf("%s: rcode %s, %d answer RRs; an insecure answer must be served", name, dns.RcodeToString[m.Rcode], len(m.Answer))
		}
		if m.AuthenticatedData {
			t.Errorf("%s: AD set on an insecure answer", name)
		}
	}
}

// Every verdict gets the same response on both paths.
func TestFreshAndCachedAnswersAgree(t *testing.T) {
	cases := []struct {
		name     string
		state    cache.ValidationState
		signed   bool
		anchored bool
		q        verdictQuery
		rcode    int
		ad       bool
		ede      uint16
	}{
		{"secure, DO", cache.ValidationStateSecure, true, true, verdictQuery{do: true}, dns.RcodeSuccess, true, 0},
		{"secure, AD bit", cache.ValidationStateSecure, true, true, verdictQuery{ad: true}, dns.RcodeSuccess, true, 0},
		{"secure, plain query", cache.ValidationStateSecure, true, true, verdictQuery{}, dns.RcodeSuccess, false, 0},
		{"insecure", cache.ValidationStateInsecure, false, true, verdictQuery{do: true}, dns.RcodeSuccess, false, 0},
		{"bogus, DO", cache.ValidationStateBogus, true, true, verdictQuery{do: true}, dns.RcodeServerFailure, false, edns0.EDEDNSSECBogus},
		{"bogus, no DO", cache.ValidationStateBogus, true, true, verdictQuery{}, dns.RcodeServerFailure, false, edns0.EDEDNSSECBogus},
		{"bogus, CD", cache.ValidationStateBogus, true, true, verdictQuery{do: true, cd: true}, dns.RcodeSuccess, false, 0},
		{"indeterminate signed, anchored", cache.ValidationStateIndeterminate, true, true, verdictQuery{do: true}, dns.RcodeServerFailure, false, edns0.EDEDNSSECIndeterminate},
		{"indeterminate signed, no anchors", cache.ValidationStateIndeterminate, true, false, verdictQuery{do: true}, dns.RcodeSuccess, false, 0},
		{"indeterminate unsigned, anchored", cache.ValidationStateIndeterminate, false, true, verdictQuery{do: true}, dns.RcodeSuccess, false, 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			imr := verdictImr(t, c.anchored)
			rrset := verdictRRset(c.signed)
			seedVerdict(imr, rrset, c.state)
			for path, m := range map[string]*dns.Msg{"fresh": fresh(t, imr, rrset, c.q), "cached": cached(t, imr, c.q)} {
				if m.Rcode != c.rcode {
					t.Errorf("%s: rcode %s, want %s", path, dns.RcodeToString[m.Rcode], dns.RcodeToString[c.rcode])
				}
				if m.AuthenticatedData != c.ad {
					t.Errorf("%s: AD %v, want %v", path, m.AuthenticatedData, c.ad)
				}
				if c.ede != 0 && edeOf(m) != c.ede {
					t.Errorf("%s: EDE %d, want %d", path, edeOf(m), c.ede)
				}
			}
		})
	}
}

func (q verdictQuery) msgFor(qname string, qtype uint16) (*dns.Msg, *edns0.MsgOptions) {
	r := new(dns.Msg)
	r.SetQuestion(qname, qtype)
	r.RecursionDesired = true
	r.AuthenticatedData = q.ad
	r.CheckingDisabled = q.cd
	r.SetEdns0(4096, q.do)
	return r, &edns0.MsgOptions{RD: true, DO: q.do, CD: q.cd}
}

// cachedAs answers a query for qname/qtype from the cache.
func cachedAs(t *testing.T, imr *Imr, qname string, qtype uint16, q verdictQuery) *dns.Msg {
	t.Helper()
	r, opts := q.msgFor(qname, qtype)
	cw := &captureWriter{}
	imr.Responder(context.Background(), cw, r, qname, qtype, opts)
	if cw.got == nil {
		t.Fatal("cached path wrote nothing")
	}
	return cw.got
}

// Two more cache branches serve positive data: a DS straight from the parent's
// referral, and referral/glue/hint data served without upgrading. Both set AD
// from the entry's state for every client and served a bogus entry as NOERROR.
// They follow the same rule as any other answer.
func TestCachedDSAndIndirectAnswersFollowTheSameRule(t *testing.T) {
	const dsName = "child.verdict.example."
	const glueName = "ns.child.verdict.example."
	dsRRset := &core.RRset{
		Name: dsName, Class: dns.ClassINET, RRtype: dns.TypeDS,
		RRs: []dns.RR{&dns.DS{
			Hdr:    dns.RR_Header{Name: dsName, Rrtype: dns.TypeDS, Class: dns.ClassINET, Ttl: 60},
			KeyTag: 4242, Algorithm: dns.ED25519, DigestType: dns.SHA256,
			Digest: "0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF",
		}},
		RRSIGs: []dns.RR{&dns.RRSIG{
			Hdr:         dns.RR_Header{Name: dsName, Rrtype: dns.TypeRRSIG, Class: dns.ClassINET, Ttl: 60},
			TypeCovered: dns.TypeDS, Algorithm: dns.ED25519, Labels: 3, OrigTtl: 60,
			Inception:  uint32(time.Now().Add(-time.Hour).Unix()),
			Expiration: uint32(time.Now().Add(time.Hour).Unix()),
			KeyTag:     4243, SignerName: "verdict.example.", Signature: "AAAA",
		}},
	}
	glueRRset := &core.RRset{
		Name: glueName, Class: dns.ClassINET, RRtype: dns.TypeA,
		RRs: []dns.RR{&dns.A{
			Hdr: dns.RR_Header{Name: glueName, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
			A:   net.ParseIP("192.0.2.53"),
		}},
	}

	kinds := []struct {
		name     string
		qname    string
		qtype    uint16
		context  cache.CacheContext
		rrset    *core.RRset
		indirect bool
	}{
		{"DS from a referral", dsName, dns.TypeDS, cache.ContextReferral, dsRRset, false},
		{"glue served without upgrading", glueName, dns.TypeA, cache.ContextGlue, glueRRset, true},
	}
	verdicts := []struct {
		name  string
		state cache.ValidationState
		q     verdictQuery
		rcode int
		ad    bool
		ede   uint16
	}{
		{"secure, plain query", cache.ValidationStateSecure, verdictQuery{}, dns.RcodeSuccess, false, 0},
		{"secure, DO", cache.ValidationStateSecure, verdictQuery{do: true}, dns.RcodeSuccess, true, 0},
		{"bogus, no DO", cache.ValidationStateBogus, verdictQuery{}, dns.RcodeServerFailure, false, edns0.EDEDNSSECBogus},
		{"bogus, CD", cache.ValidationStateBogus, verdictQuery{do: true, cd: true}, dns.RcodeSuccess, false, 0},
	}
	for _, k := range kinds {
		for _, v := range verdicts {
			t.Run(k.name+"/"+v.name, func(t *testing.T) {
				imr := verdictImr(t, true)
				if k.indirect {
					upgrade := false
					imr.Tuning.UpgradeIndirectCacheHits = &upgrade
				}
				imr.Cache.Set(k.qname, k.qtype, &cache.CachedRRset{
					Name: k.qname, RRtype: k.qtype, Rcode: uint8(dns.RcodeSuccess), RRset: k.rrset,
					Context: k.context, State: v.state, Expiration: time.Now().Add(time.Minute),
				})
				m := cachedAs(t, imr, k.qname, k.qtype, v.q)
				if m.Rcode != v.rcode {
					t.Errorf("rcode %s, want %s", dns.RcodeToString[m.Rcode], dns.RcodeToString[v.rcode])
				}
				if m.AuthenticatedData != v.ad {
					t.Errorf("AD %v, want %v", m.AuthenticatedData, v.ad)
				}
				if v.ede != 0 && edeOf(m) != v.ede {
					t.Errorf("EDE %d, want %d", edeOf(m), v.ede)
				}
			})
		}
	}
}

// A denial gets the same response fresh and cached. Both used to set AD for a
// secure proof whatever the client asked for, and the cached path dropped the
// EDE the fresh one attaches. A bogus denial is SERVFAIL unless the client set
// CD; both paths used to serve it. A signed denial held Indeterminate, from a
// zone at or below a trust anchor, is SERVFAIL with EDE 5, as a positive
// answer is; it used to be served, when every NSEC3 proof validated
// Indeterminate. An unsigned one, or one from a zone no anchor is above, is
// served.
func TestFreshAndCachedDenialsAgree(t *testing.T) {
	const denied = "nx.verdict.example."
	soa, err := dns.NewRR("verdict.example. 900 IN SOA ns1.verdict.example. hostmaster.verdict.example. 1 7200 1800 604800 900")
	if err != nil {
		t.Fatalf("NewRR: %v", err)
	}
	kinds := []struct {
		name    string
		context cache.CacheContext
		rcode   int
	}{
		{"NXDOMAIN", cache.ContextNXDOMAIN, dns.RcodeNameError},
		{"NODATA", cache.ContextNoErrNoAns, dns.RcodeSuccess},
	}
	sig := &dns.RRSIG{Hdr: dns.RR_Header{Name: "verdict.example.", Rrtype: dns.TypeRRSIG, Class: dns.ClassINET, Ttl: 900},
		TypeCovered: dns.TypeSOA, Algorithm: dns.ED25519, Labels: 2, OrigTtl: 900, KeyTag: 4711, SignerName: "verdict.example.",
		Inception: uint32(time.Now().Add(-time.Hour).Unix()), Expiration: uint32(time.Now().Add(time.Hour).Unix())}
	verdicts := []struct {
		name     string
		state    cache.ValidationState
		edeCode  uint16
		q        verdictQuery
		ad       bool
		servfail uint16 // the EDE of a SERVFAIL, 0 for an answer served
		signed   bool
		anchor   string // the zone of the trust anchor; "." when empty, none when "-"
	}{
		{"secure, plain query", cache.ValidationStateSecure, 0, verdictQuery{}, false, 0, false, ""},
		{"secure, AD bit", cache.ValidationStateSecure, 0, verdictQuery{ad: true}, true, 0, false, ""},
		{"secure, DO", cache.ValidationStateSecure, 0, verdictQuery{do: true}, true, 0, false, ""},
		{"insecure, DO", cache.ValidationStateInsecure, 0, verdictQuery{do: true}, false, 0, false, ""},
		{"insecure, signed, DO", cache.ValidationStateInsecure, 0, verdictQuery{do: true}, false, 0, true, ""},
		{"indeterminate, unsigned, DO", cache.ValidationStateIndeterminate, 0, verdictQuery{do: true}, false, 0, false, ""},
		{"indeterminate, signed, DO", cache.ValidationStateIndeterminate, 0, verdictQuery{do: true}, false, edns0.EDEDNSSECIndeterminate, true, ""},
		{"indeterminate, signed, no DO", cache.ValidationStateIndeterminate, 0, verdictQuery{}, false, edns0.EDEDNSSECIndeterminate, true, ""},
		{"indeterminate, signed, CD", cache.ValidationStateIndeterminate, 0, verdictQuery{do: true, cd: true}, false, 0, true, ""},
		{"indeterminate, signed, no trust anchors", cache.ValidationStateIndeterminate, 0, verdictQuery{do: true}, false, 0, true, "-"},
		{"indeterminate, signed, anchor at the zone", cache.ValidationStateIndeterminate, 0, verdictQuery{do: true}, false, edns0.EDEDNSSECIndeterminate, true, "verdict.example."},
		{"indeterminate, signed, anchor on an island below", cache.ValidationStateIndeterminate, 0, verdictQuery{do: true}, false, 0, true, "island.verdict.example."},
		{"DNSKEY missing, DO", cache.ValidationStateNone, 9, verdictQuery{do: true}, false, 0, true, ""},
		{"bogus, DO", cache.ValidationStateBogus, 0, verdictQuery{do: true}, false, edns0.EDEDNSSECBogus, false, ""},
		{"bogus, no DO", cache.ValidationStateBogus, 0, verdictQuery{}, false, edns0.EDEDNSSECBogus, false, ""},
		{"bogus, CD", cache.ValidationStateBogus, 0, verdictQuery{do: true, cd: true}, false, 0, false, ""},
	}
	for _, k := range kinds {
		for _, v := range verdicts {
			t.Run(k.name+"/"+v.name, func(t *testing.T) {
				imr := verdictImr(t, v.anchor == "")
				if a := v.anchor; a != "" && a != "-" {
					imr.Cache.AddTrustAnchorKey(a, &dns.DNSKEY{Hdr: dns.RR_Header{Name: a}, Flags: 257, Protocol: 3})
				}
				entry := &cache.CachedRRset{
					Name: denied, RRtype: dns.TypeA, Rcode: uint8(k.rcode),
					RRset:   &core.RRset{Name: "verdict.example.", Class: dns.ClassINET, RRtype: dns.TypeSOA, RRs: []dns.RR{soa}},
					Context: k.context, State: v.state, Expiration: time.Now().Add(15 * time.Minute),
					Transport: core.TransportDo53,
				}
				if v.signed {
					entry.RRset.RRSIGs = []dns.RR{sig}
				}
				if v.edeCode != 0 {
					entry.EDECode, entry.EDEText = v.edeCode, "no DNSKEY matches DS for zone verdict.example"
				}
				imr.Cache.Set(denied, dns.TypeA, entry)

				r, opts := v.q.msgFor(denied, dns.TypeA)
				fw := &fakeResponseWriter{}
				imr.ProcessAuthDNSResponse(context.Background(), denied, dns.TypeA, nil, k.rcode, k.context,
					opts, new(dns.Msg), fw, r, core.TransportDo53)
				if fw.msg == nil {
					t.Fatal("fresh path wrote nothing")
				}
				rcode, ede := k.rcode, v.edeCode
				if v.servfail != 0 {
					rcode, ede = dns.RcodeServerFailure, v.servfail
				}
				for path, m := range map[string]*dns.Msg{"fresh": fw.msg, "cached": cachedAs(t, imr, denied, dns.TypeA, v.q)} {
					if m.Rcode != rcode {
						t.Errorf("%s: rcode %s, want %s", path, dns.RcodeToString[m.Rcode], dns.RcodeToString[rcode])
					}
					if m.AuthenticatedData != v.ad {
						t.Errorf("%s: AD %v, want %v", path, m.AuthenticatedData, v.ad)
					}
					if edeOf(m) != ede {
						t.Errorf("%s: EDE %d, want %d", path, edeOf(m), ede)
					}
				}
			})
		}
	}
}

// The fresh path takes the verdict on the answer it serves, and the wildcard
// proof kept with it, from the cache entry for the answer's name and type.
// Another query can store other records there between the store and the
// read, and the walk's records went out with that entry's verdict and proof:
// an RRset no key validates was served with AD. An entry that does not hold
// the RRs and RRSIGs served is not used, and the RRset is judged on its own.
// One that holds them, with other TTLs, is.
func TestAFreshAnswerIsJudgedOnlyByAnEntryThatHoldsIt(t *testing.T) {
	rrset := verdictRRset(true) // no key validates it: Indeterminate on its own
	copied := func(rrs []dns.RR, ttl uint32) []dns.RR {
		var out []dns.RR
		for _, rr := range rrs {
			c := dns.Copy(rr)
			if ttl != 0 {
				c.Header().Ttl = ttl
			}
			out = append(out, c)
		}
		return out
	}
	otherSig := dns.Copy(rrset.RRSIGs[0]).(*dns.RRSIG)
	otherSig.KeyTag++
	proof := []*core.RRset{{Name: "v.verdict.example.", Class: dns.ClassINET, RRtype: dns.TypeNSEC,
		RRs: []dns.RR{mustRR(t, "v.verdict.example. 60 IN NSEC x.verdict.example. A RRSIG NSEC")}}}

	for _, tc := range []struct {
		name  string
		rrs   []dns.RR
		sigs  []dns.RR
		holds bool
	}{
		{"the same RRset, other TTLs", copied(rrset.RRs, 30), copied(rrset.RRSIGs, 30), true},
		{"other records", []dns.RR{mustRR(t, verdictName+" 60 IN A 192.0.2.8")}, copied(rrset.RRSIGs, 0), false},
		{"other signatures", copied(rrset.RRs, 0), []dns.RR{otherSig}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			imr := verdictImr(t, true)
			imr.Cache.Set(verdictName, dns.TypeA, &cache.CachedRRset{
				Name: verdictName, RRtype: dns.TypeA, Rcode: uint8(dns.RcodeSuccess),
				RRset:   &core.RRset{Name: verdictName, Class: dns.ClassINET, RRtype: dns.TypeA, RRs: tc.rrs, RRSIGs: tc.sigs},
				Context: cache.ContextAnswer, State: cache.ValidationStateSecure, WildcardProof: proof,
				Expiration: time.Now().Add(time.Minute),
			})
			m := fresh(t, imr, rrset, verdictQuery{do: true})
			if tc.holds {
				if m.Rcode != dns.RcodeSuccess || !m.AuthenticatedData || !authorityHas(m, dns.TypeNSEC) {
					t.Errorf("rcode %s, AD %v, AUTHORITY %v; want NOERROR with AD and the kept proof",
						dns.RcodeToString[m.Rcode], m.AuthenticatedData, m.Ns)
				}
				return
			}
			if m.AuthenticatedData || authorityHas(m, dns.TypeNSEC) {
				t.Errorf("AD %v, AUTHORITY %v; the entry's verdict or proof was used", m.AuthenticatedData, m.Ns)
			}
			if m.Rcode != dns.RcodeServerFailure || edeOf(m) != edns0.EDEDNSSECIndeterminate {
				t.Errorf("rcode %s, EDE %d; want SERVFAIL with EDE %d, the RRset's own verdict",
					dns.RcodeToString[m.Rcode], edeOf(m), edns0.EDEDNSSECIndeterminate)
			}
		})
	}
}

// #1235: a fresh answer judged Bogus is marked Bogus on the entry it was
// judged by (MarkRRsetBogus), and the SERVFAIL carries the EDE its signer's
// DNSKEY RRset holds. Another query may cache other records for the name
// while this one is judged: they are newer than the verdict, and the cache
// keeps them as they were stored.
func TestABogusFreshAnswerIsMarkedOnlyOnTheEntryItWasJudgedBy(t *testing.T) {
	for _, tc := range []struct {
		name      string
		meanwhile bool
	}{
		{"nothing cached meanwhile", false},
		{"other records cached meanwhile", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			imr := verdictImr(t, true)
			// The signer's keys match no DS: EDE 9, which the SERVFAIL carries.
			const signer = "verdict.example."
			imr.Cache.Set(signer, dns.TypeDNSKEY, &cache.CachedRRset{
				Name: signer, RRtype: dns.TypeDNSKEY, Rcode: uint8(dns.RcodeSuccess),
				RRset: &core.RRset{Name: signer, Class: dns.ClassINET, RRtype: dns.TypeDNSKEY,
					RRs: []dns.RR{mustRR(t, signer+" 3600 IN DNSKEY 257 3 15 l02Woi0iS8Aa25FQkUd9RMzZHJpBoRQwAQEX1SxZJA4=")}},
				Context: cache.ContextAnswer, State: cache.ValidationStateBogus, EDECode: 9, EDEText: "no DNSKEY matches DS",
			})
			rrset := verdictRRset(true)
			seedVerdict(imr, rrset, cache.ValidationStateBogus)
			entry := imr.Cache.Peek(verdictName, dns.TypeA)
			var newer *cache.CachedRRset
			if tc.meanwhile {
				imr.Cache.Set(verdictName, dns.TypeA, &cache.CachedRRset{
					Name: verdictName, RRtype: dns.TypeA, Rcode: uint8(dns.RcodeSuccess),
					RRset: &core.RRset{Name: verdictName, Class: dns.ClassINET, RRtype: dns.TypeA,
						RRs: []dns.RR{mustRR(t, verdictName+" 60 IN A 192.0.2.8")}},
					Context: cache.ContextAnswer, State: cache.ValidationStateSecure,
				})
				newer = imr.Cache.Peek(verdictName, dns.TypeA)
			}

			_, opts := verdictQuery{do: true}.msg()
			v, err := imr.judgeAnswer(context.Background(), verdictName, dns.TypeA, rrset, entry, entry, opts, true)
			if err != nil || v.disp != answerServfail || v.edeCode != 9 {
				t.Fatalf("disposition %v, EDE %d, err %v; want SERVFAIL with EDE 9", v.disp, v.edeCode, err)
			}

			got := imr.Cache.Peek(verdictName, dns.TypeA)
			switch {
			case got == nil:
				t.Fatal("entry gone after judgeAnswer")
			case !tc.meanwhile:
				if got.State != cache.ValidationStateBogus || got.EDECode != 9 || got.RRset == nil || len(got.RRset.RRSIGs) == 0 {
					t.Errorf("got %s with EDE %d; want the answer judged marked bogus with EDE 9",
						cache.ValidationStateToString[got.State], got.EDECode)
				}
			case got.RRset != newer.RRset || got.State != cache.ValidationStateSecure || got.EDECode != 0 ||
				!got.Expiration.Equal(newer.Expiration):
				t.Errorf("the records cached meanwhile were overwritten: %s, EDE %d, kept %v",
					cache.ValidationStateToString[got.State], got.EDECode, got.RRset == newer.RRset)
			}
		})
	}
}

// fetchHook is the resolver a cache asks for what it lacks, with Fetch
// answered by fetch: a test acts there, while an answer is being validated.
type fetchHook struct {
	*Imr
	fetch func(ctx context.Context, qname string, qtype uint16) (*core.RRset, error)
}

func (h fetchHook) Fetch(ctx context.Context, qname string, qtype uint16) (*core.RRset, error) {
	return h.fetch(ctx, qname, qtype)
}

// #1235: the fresh path reads the entry for the answer's name and type
// before it judges the answer, and takes a verdict and proof only from an
// entry that holds the answer. An entry that holds other records is not the
// one a Bogus verdict on the answer was reached on, and the verdict is
// written nowhere. Marked as if nothing had been cached, it would be stored
// once nothing is: had the other records been removed or expired while the
// answer was judged, the answer would be cached marked Bogus in their place.
// With nothing cached when the entry was read, the answer is cached marked
// Bogus, as before.
//
// judgeAnswer records only a Bogus verdict without an EDE (MarkRRsetBogus):
// one with an EDE, such as a signature that does not verify (6), is stored
// by handleAnswer with the entry it caches. So the answer here is
// synthesized from a wildcard, its expansion signature good, by a key held
// Secure, and comes without the proof that the name does not exist: Bogus,
// with no EDE that says why (wildcardAnswerProof), and a SERVFAIL with EDE 6.
func TestABogusFreshAnswerIsNotMarkedWhereOtherRecordsWereRead(t *testing.T) {
	for _, tc := range []struct {
		name    string
		other   bool // other records are cached when the answer comes back
		removed bool // and are removed while it is judged
	}{
		{"other records cached", true, false},
		{"other records cached, removed while it is judged", true, true},
		{"nothing cached", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			imr := verdictImr(t, true)
			const signer = "verdict.example."
			key := newSignerTestKey(t, signer, 257)
			// Signed at *.verdict.example., served owned by verdictName.
			rrset := key.sign(t, mustRR(t, "*."+signer+" 60 IN A 192.0.2.7"))
			rrset.Name = verdictName
			for _, rr := range rrset.RRs {
				rr.Header().Name = verdictName
			}
			for _, rr := range rrset.RRSIGs {
				rr.Header().Name = verdictName
			}
			var other *cache.CachedRRset
			if tc.other {
				imr.Cache.Set(verdictName, dns.TypeA, &cache.CachedRRset{
					Name: verdictName, RRtype: dns.TypeA, Rcode: uint8(dns.RcodeSuccess),
					RRset: &core.RRset{Name: verdictName, Class: dns.ClassINET, RRtype: dns.TypeA,
						RRs: []dns.RR{mustRR(t, verdictName+" 60 IN A 192.0.2.8")}},
					Context: cache.ContextAnswer, State: cache.ValidationStateSecure,
				})
				other = imr.Cache.Peek(verdictName, dns.TypeA)
			}
			// The signer's key is fetched while the answer is validated:
			// the key comes, Secure, and the other records may go.
			fetched := false
			imr.Cache.Resolver = fetchHook{Imr: imr, fetch: func(_ context.Context, qname string, qtype uint16) (*core.RRset, error) {
				fetched = true
				if tc.removed {
					if n, err := imr.Cache.FlushDomain(verdictName, true); n != 1 || err != nil {
						t.Errorf("flush removed %d entries (%v); want the other records", n, err)
					}
				}
				key.holdSecure(imr.Cache.DnskeyCache)
				return nil, errors.New("no answer")
			}}

			m := fresh(t, imr, rrset, verdictQuery{do: true})
			if !fetched || m.Rcode != dns.RcodeServerFailure || edeOf(m) != edns0.EDEDNSSECBogus {
				t.Fatalf("fetched %v, rcode %s, EDE %d; want the key fetched and SERVFAIL with EDE %d: the answer validates bogus",
					fetched, dns.RcodeToString[m.Rcode], edeOf(m), edns0.EDEDNSSECBogus)
			}

			got := imr.Cache.Peek(verdictName, dns.TypeA)
			switch {
			case !tc.other:
				if got == nil || got.State != cache.ValidationStateBogus || got.EDECode != 0 || !imr.Cache.HoldsRRset(got, rrset) {
					t.Errorf("got %v; want the answer cached marked bogus, with no EDE", got)
				}
			case tc.removed:
				if got != nil {
					t.Errorf("the answer judged was cached, %s, holding it %v; want nothing cached",
						cache.ValidationStateToString[got.State], imr.Cache.HoldsRRset(got, rrset))
				}
			case got == nil || got.RRset != other.RRset || got.State != cache.ValidationStateSecure || !got.Expiration.Equal(other.Expiration):
				t.Errorf("the other records were not left as they were: %v", got)
			}
		})
	}
}
