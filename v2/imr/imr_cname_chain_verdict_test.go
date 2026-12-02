/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */
package imr

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	cache "github.com/johanix/tdns/v2/cache"
	core "github.com/johanix/tdns/v2/core"
	"github.com/johanix/tdns/v2/edns0"
	"github.com/miekg/dns"
)

// The verdict Query, QueryFresh and Serve give on an answer reached through a
// CNAME chain is that of its weakest part, as for a client (serveChain). Only
// the data at the end of the chain was validated, so an answer reached through
// a Bogus link came back Secure, and the callers in process that act on that
// verdict trusted it. The zone and the double are sigChainImr's, with
// plain.test held Insecure.

// chainVerdictImr is sigChainImr with plain.test held Insecure.
func chainVerdictImr(t *testing.T) *Imr {
	t.Helper()
	imr, _ := sigChainImr(t)
	imr.Cache.ZoneMap.Set(plainZone, &cache.Zone{ZoneName: plainZone, State: cache.ValidationStateInsecure})
	return imr
}

// askQuery asks <qname, qtype> in process, the way how names: "Query",
// "QueryFresh", or "Serve" (a Request on the channel Serve reads).
func askQuery(t *testing.T, imr *Imr, how, qname string, qtype uint16) *Response {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var resp *Response
	var err error
	switch how {
	case "Query":
		resp, err = imr.Query(ctx, qname, qtype, dns.ClassINET)
	case "QueryFresh":
		resp, err = imr.QueryFresh(ctx, qname, qtype, dns.ClassINET)
	case "Serve":
		requests, answer := make(chan Request), make(chan Response, 1)
		go imr.Serve(ctx, requests)
		requests <- Request{Qname: qname, Qtype: qtype, Qclass: dns.ClassINET, ResponseCh: answer}
		select {
		case r := <-answer:
			resp = &r
		case <-ctx.Done():
			err = ctx.Err()
		}
	default:
		t.Fatalf("askQuery: no way to ask %q", how)
	}
	if err != nil || resp == nil || resp.Error {
		t.Fatalf("%s %s: err %v, response %+v", qname, dns.TypeToString[qtype], err, resp)
	}
	return resp
}

// Each chain is asked on a cold cache by Query, by QueryFresh, or by the
// Responder, and then by Query, QueryFresh and Serve on the cache that filled.
func TestQueryVerdictOnACNAMEChainIsItsWeakestPart(t *testing.T) {
	for _, c := range []struct {
		name  string
		qname string
		want  cache.ValidationState
	}{
		{"every part signed", "s1." + sigChainZone, cache.ValidationStateSecure},
		{"through a signed DNAME", "www.sub." + sigChainZone, cache.ValidationStateSecure},
		{"every part signed, the data with TTL 0", "s5." + sigChainZone, cache.ValidationStateSecure},
		{"a link with its RRSIG stripped", "bad." + sigChainZone, cache.ValidationStateBogus},
		{"an Insecure link to Secure data", "in." + plainZone, cache.ValidationStateInsecure},
		{"a Secure link to Insecure data", "out." + sigChainZone, cache.ValidationStateInsecure},
	} {
		for _, first := range []string{"Query", "QueryFresh", "Responder"} {
			t.Run(c.name+"/"+first+" first", func(t *testing.T) {
				imr := chainVerdictImr(t)
				asks := []string{"Query", "QueryFresh", "Serve"}
				if first == "Responder" {
					askChain(t, imr, c.qname, dns.TypeA)
				} else {
					asks = append([]string{first}, asks...)
				}
				for _, ask := range asks {
					r := askQuery(t, imr, ask, c.qname, dns.TypeA)
					if r.RRset == nil || core.EqualNames(r.RRset.Name, c.qname) {
						t.Fatalf("%s: answer %v; want the data at the end of the chain", ask, r.RRset)
					}
					if r.ValidationState != c.want || r.Validated != (c.want == cache.ValidationStateSecure) {
						t.Errorf("%s: %s A came back %s, Validated=%v; want %s",
							ask, c.qname, cache.ValidationStateToString[r.ValidationState], r.Validated,
							cache.ValidationStateToString[c.want])
					}
				}
			})
		}
	}
}

// A denial at the end of a chain is no better than the chain's weakest part
// either: Bogus through a stripped link, and Bogus when the denial itself is,
// at the end of a chain whose every link is signed. Through a chain whose
// every part is signed it is Secure.
func TestQueryDenialAtTheEndOfACNAMEChainIsItsWeakestPart(t *testing.T) {
	for _, how := range []string{"Query", "QueryFresh"} {
		imr := chainVerdictImr(t)
		for _, c := range []struct {
			qname string
			want  cache.ValidationState
		}{
			{"bad." + sigChainZone, cache.ValidationStateBogus},
			{"s4." + sigChainZone, cache.ValidationStateBogus},
			{"s1." + sigChainZone, cache.ValidationStateSecure},
		} {
			r := askQuery(t, imr, how, c.qname, dns.TypeTXT)
			if r.Denial != cache.ContextNoErrNoAns {
				t.Fatalf("%s: %s TXT: denial %s; want NODATA", how, c.qname, cache.CacheContextToString[r.Denial])
			}
			if r.ValidationState != c.want || r.Validated != (c.want == cache.ValidationStateSecure) {
				t.Errorf("%s: %s TXT came back with verdict %d (%s), Validated=%v; want %s",
					how, c.qname, r.ValidationState, cache.ValidationStateToString[r.ValidationState], r.Validated,
					cache.ValidationStateToString[c.want])
			}
		}
	}
}

// The verdict is folded from the chain that leads to the answer found. Here
// the Bogus link the lookup followed is replaced while the lookup waits for
// the data at its end, as another lookup of the same name would replace it,
// by a Secure link to a name whose data is cached Secure. That chain does not
// lead to the answer, and must not vouch for it.
func TestQueryVerdictIsNotTakenFromAnotherChain(t *testing.T) {
	imr, d := sigChainImr(t)
	qname, other := "bad."+sigChainZone, "www.tgt."+sigChainZone
	if r := askQuery(t, imr, "Query", other, dns.TypeA); r.ValidationState != cache.ValidationStateSecure {
		t.Fatalf("test setup: %s A is %s, want Secure", other, cache.ValidationStateToString[r.ValidationState])
	}
	link := &cache.CachedRRset{
		Name: qname, RRtype: dns.TypeCNAME, Rcode: uint8(dns.RcodeSuccess), Context: cache.ContextAnswer,
		State: cache.ValidationStateSecure, Expiration: time.Now().Add(time.Minute),
		RRset: &core.RRset{Name: qname, Class: dns.ClassINET, RRtype: dns.TypeCNAME,
			RRs: []dns.RR{mustRR(t, qname+" 300 IN CNAME "+other)}},
	}
	var replaced atomic.Bool
	d.mu.Lock()
	d.onQuery = func(name string, qtype uint16) {
		if name == "s3."+sigChainZone && qtype == dns.TypeA && !replaced.Swap(true) {
			imr.Cache.Set(qname, dns.TypeCNAME, link)
		}
	}
	d.mu.Unlock()

	r := askQuery(t, imr, "QueryFresh", qname, dns.TypeA)
	if !replaced.Load() || r.RRset == nil {
		t.Fatalf("link replaced %v, answer %v: the test did not exercise the lookup", replaced.Load(), r.RRset)
	}
	if r.ValidationState == cache.ValidationStateSecure || r.Validated {
		t.Errorf("%s A (owner %s) came back %s, Validated=%v; a chain to %s vouched for it",
			qname, r.RRset.Name, cache.ValidationStateToString[r.ValidationState], r.Validated, other)
	}
}

// A link synthesized from a DNAME takes the verdict of the DNAME held at its
// owner only while that DNAME synthesizes it. Here the DNAME at sub changes
// after the link at www.sub was cached, as another lookup below sub that
// finds the zone's new DNAME would cache it, Secure. The link still leads to
// www.tgt, where the new DNAME does not, and that DNAME must not vouch for it.
func TestQueryVerdictIsNotTakenFromADNAMEThatNoLongerSynthesizesTheLink(t *testing.T) {
	imr := chainVerdictImr(t)
	qname, owner, end := "www.sub."+sigChainZone, "sub."+sigChainZone, "www.tgt."+sigChainZone
	if r := askQuery(t, imr, "Query", qname, dns.TypeA); r.ValidationState != cache.ValidationStateSecure {
		t.Fatalf("test setup: %s A is %s, want Secure", qname, cache.ValidationStateToString[r.ValidationState])
	}
	held := imr.Cache.Peek(owner, dns.TypeDNAME)
	if held == nil || held.State != cache.ValidationStateSecure {
		t.Fatalf("test setup: the DNAME at %s is %+v, want it cached Secure", owner, held)
	}
	moved := *held
	moved.Expiration = time.Now().Add(time.Minute)
	moved.RRset = &core.RRset{Name: owner, Class: dns.ClassINET, RRtype: dns.TypeDNAME,
		RRs: []dns.RR{mustRR(t, owner+" 300 IN DNAME moved."+sigChainZone)}}
	imr.Cache.Set(owner, dns.TypeDNAME, &moved)

	r := askQuery(t, imr, "Query", qname, dns.TypeA)
	var target, dname string
	if link := imr.Cache.Peek(qname, dns.TypeCNAME); link != nil {
		target, _ = cnameTarget(link.RRset)
	}
	if d := imr.Cache.Peek(owner, dns.TypeDNAME); d != nil && d.RRset != nil && len(d.RRset.RRs) == 1 {
		if rr, ok := d.RRset.RRs[0].(*dns.DNAME); ok {
			dname = rr.Target
		}
	}
	if r.RRset == nil || !core.EqualNames(r.RRset.Name, end) || !core.EqualNames(target, end) ||
		!core.EqualNames(dname, "moved."+sigChainZone) {
		t.Fatalf("answer %v, link to %q, DNAME to %q: the test did not follow the cached link past the changed DNAME",
			r.RRset, target, dname)
	}
	if r.ValidationState == cache.ValidationStateSecure || r.Validated {
		t.Errorf("%s A (owner %s) came back %s, Validated=%v; a DNAME to moved.%s vouched for the link to %s",
			qname, r.RRset.Name, cache.ValidationStateToString[r.ValidationState], r.Validated, sigChainZone, end)
	}
}

// Revalidating the glue of a nameserver whose name is a CNAME caches nothing
// under that name: the lookup ends at another name, and the address is that
// name's. Cached as the host's, with the verdict on that RRset alone, it was
// served for the host as Secure by Query, and with AD by the Responder,
// though the link that led to it was Bogus.
func TestRevalidatedGlueIsNotTheAddressAtTheEndOfACNAMEChain(t *testing.T) {
	imr := chainVerdictImr(t)
	host := "bad." + sigChainZone
	servers, ok := imr.Cache.ServerMap.Get(sigChainZone)
	if !ok || servers["ns."+sigChainZone] == nil {
		t.Fatalf("test setup: no stub server for %s", sigChainZone)
	}
	imr.revalidateGlueRR(context.Background(), sigChainZone, host, dns.TypeA, servers["ns."+sigChainZone], true)

	if e := imr.Cache.Peek(host, dns.TypeA); e != nil && e.RRset != nil {
		t.Errorf("%s A is cached, owned by %s: the end of the chain was taken for the host's address", host, e.RRset.Name)
	}
	if r := askQuery(t, imr, "Query", host, dns.TypeA); r.ValidationState != cache.ValidationStateBogus || r.Validated {
		t.Errorf("Query: %s A came back %s, Validated=%v; want Bogus",
			host, cache.ValidationStateToString[r.ValidationState], r.Validated)
	}
	if m, _ := askChain(t, imr, host, dns.TypeA); m.Rcode != dns.RcodeServerFailure || m.AuthenticatedData || len(m.Answer) != 0 {
		t.Errorf("Responder: rcode %s, AD=%v, answer %v; want SERVFAIL, no AD, no answer",
			dns.RcodeToString[m.Rcode], m.AuthenticatedData, answerOrder(m))
	}
}

// A link held Indeterminate, a verdict that says "could not tell yet", is
// validated again when it is signed, as for a client (serveChain), and the
// answer is then as good as its parts. An unsigned link held Indeterminate
// stays so, and the answer with it.
func TestQueryValidatesAgainALinkHeldIndeterminate(t *testing.T) {
	for _, c := range []struct {
		qname string
		want  cache.ValidationState
	}{
		{"s1." + sigChainZone, cache.ValidationStateSecure},
		{"bad." + sigChainZone, cache.ValidationStateIndeterminate},
	} {
		imr := chainVerdictImr(t)
		askQuery(t, imr, "Query", c.qname, dns.TypeA)
		link := imr.Cache.Peek(c.qname, dns.TypeCNAME)
		if link == nil {
			t.Fatalf("test setup: no link cached at %s", c.qname)
		}
		held := *link
		held.State = cache.ValidationStateIndeterminate
		imr.Cache.Set(c.qname, dns.TypeCNAME, &held)
		for _, how := range []string{"Query", "Serve"} {
			r := askQuery(t, imr, how, c.qname, dns.TypeA)
			if r.ValidationState != c.want || r.Validated != (c.want == cache.ValidationStateSecure) {
				t.Errorf("%s: %s A, its link held Indeterminate, came back %s, Validated=%v; want %s",
					how, c.qname, cache.ValidationStateToString[r.ValidationState], r.Validated,
					cache.ValidationStateToString[c.want])
			}
		}
	}
}

// The TLSA a server's transport discovery finds through a CNAME chain is kept
// with the verdict on the whole chain. It was kept with the verdict on the
// TLSA RRset at the end alone, so a TLSA reached through a stripped link was
// kept as Secure, and XoT DANE pins only a Secure one.
func TestTransportTLSAThroughAStrippedCNAMELinkIsNotSecure(t *testing.T) {
	imr := chainVerdictImr(t)
	imr.TLSADiscovery = cache.NewDiscoveryTracker(time.Minute, 3)
	imr.Options[OptQueryForTransportTLSA] = "true"
	for _, c := range []struct {
		base   string
		secure bool
	}{
		{"good." + sigChainZone, true},
		{"badtls." + sigChainZone, false},
	} {
		owner := "_853._tcp." + c.base
		e := discoverTransportTLSA(t, imr, c.base)
		if (e.State == cache.ValidationStateSecure) != c.secure {
			t.Errorf("%s: TLSA kept as %s; want Secure: %v", owner, cache.ValidationStateToString[e.State], c.secure)
		}
	}
}

// discoverTransportTLSA runs a server's transport TLSA discovery for base and
// returns the TLSA it kept for _853._tcp.base.
func discoverTransportTLSA(t *testing.T, imr *Imr, base string) *cache.CachedRRset {
	t.Helper()
	owner := "_853._tcp." + base
	imr.maybeQueryTLSA(context.Background(), base)
	// It looks up the TLSA for UDP too, which the double denies. A lookup
	// that has already ended is no longer InProgress; one that has not
	// closes Ended when it does, taken before InProgress is asked.
	for _, o := range []string{"_853._udp." + base, owner} {
		deadline := time.After(10 * time.Second)
		for {
			ended := imr.TLSADiscovery.Ended()
			if !imr.TLSADiscovery.InProgress(o) {
				break
			}
			select {
			case <-ended:
			case <-deadline:
				t.Fatalf("%s: the TLSA lookup did not end", o)
			}
		}
		if st, ok := imr.TLSADiscovery.Snapshot()[o]; !ok || st.Status == cache.DiscoveryInProgress {
			t.Fatalf("%s: no TLSA lookup ran", o)
		}
	}
	e := imr.Cache.LookupTLSAForServer(base, owner)
	if e == nil {
		t.Fatalf("%s: no TLSA kept for %s", owner, base)
	}
	return e
}

// The TLSA a server's transport discovery finds through a CNAME chain is kept
// no longer than the chain's first link to run out. It was kept for the TTL
// of the TLSA RRset at the end, so once a shorter-lived link ran out, XoT
// DANE still pinned a Secure TLSA that the chain no longer led to.
func TestTransportTLSAThroughACNAMEChainExpiresWithItsFirstLink(t *testing.T) {
	imr := chainVerdictImr(t)
	imr.TLSADiscovery = cache.NewDiscoveryTracker(time.Minute, 3)
	imr.Options[OptQueryForTransportTLSA] = "true"
	base := "brief." + sigChainZone
	owner := "_853._tcp." + base
	e := discoverTransportTLSA(t, imr, base)
	if e.State != cache.ValidationStateSecure {
		t.Fatalf("%s: TLSA kept as %s; want Secure", owner, cache.ValidationStateToString[e.State])
	}
	link := imr.Cache.Peek(owner, dns.TypeCNAME)
	if link == nil {
		t.Fatalf("%s: the CNAME is not cached", owner)
	}
	if e.Expiration.After(link.Expiration) {
		t.Errorf("%s: TLSA kept until %v, after its CNAME runs out at %v", owner, e.Expiration, link.Expiration)
	}
	if left := time.Until(e.Expiration); left <= 0 || left > 60*time.Second {
		t.Errorf("%s: TLSA kept for %v; want at most the CNAME's TTL, 60s", owner, left)
	}
	// A TLSA asked for at its own name is kept for its own TTL.
	direct := discoverTransportTLSA(t, imr, "good."+sigChainZone)
	if left := time.Until(direct.Expiration); left <= 250*time.Second || left > 300*time.Second {
		t.Errorf("%s: TLSA kept for %v; want its TTL, 300s", "_853._tcp.good."+sigChainZone, left)
	}
}

// A trust anchor's name that is a CNAME is answered with the NS RRset at the
// end of its chain, which is another name's. It is not cached as the anchor
// zone's NS RRset, Secure.
func TestTrustAnchorNSRRsetIsNotTheOneAtTheEndOfACNAMEChain(t *testing.T) {
	imr := chainVerdictImr(t)
	anchor := "top." + sigChainZone
	servers, ok := imr.Cache.ServerMap.Get(sigChainZone)
	if !ok || len(servers) == 0 {
		t.Fatalf("test setup: no stub servers for %s", sigChainZone)
	}
	imr.validateNSRRsetForAnchor(context.Background(), anchor, servers, sigChainZone)
	if e := imr.Cache.Peek(anchor, dns.TypeNS); e != nil && e.State == cache.ValidationStateSecure {
		t.Errorf("%s NS is cached Secure, owned by %s: the NS RRset at the end of the chain was taken for the anchor's",
			anchor, e.RRset.Name)
	}
}

// The anchor zone's NS RRset, once it validates, is cached Secure in an entry
// that holds it. Another lookup may cache other NS records at the anchor's
// name between the fetch and the check: the parent's delegation, unsigned, or
// records nobody signed. That entry is replaced, not marked Secure, which
// served its records with AD although nothing had validated them. The entry
// that replaces it is an answer, as the fetch caches it, and not a priming
// entry, which cache-max-ttl leaves out.
func TestTrustAnchorNSRRsetIsCachedAsTheRRsetThatValidated(t *testing.T) {
	anchor := sigChainZone
	forged := &core.RRset{Name: anchor, Class: dns.ClassINET, RRtype: dns.TypeNS,
		RRs: []dns.RR{mustRR(t, anchor+" 300 IN NS ns.attacker.invalid.")}}
	for _, tc := range []struct {
		name string
		// other is the entry another lookup stores beside the fetch.
		other func(fetched *core.RRset) *cache.CachedRRset
	}{
		{"the parent's delegation", func(fetched *core.RRset) *cache.CachedRRset {
			unsigned := &core.RRset{Name: anchor, Class: dns.ClassINET, RRtype: dns.TypeNS, RRs: fetched.RRs}
			return &cache.CachedRRset{RRset: unsigned, Context: cache.ContextReferral, State: cache.ValidationStateIndeterminate}
		}},
		{"other records", func(*core.RRset) *cache.CachedRRset {
			return &cache.CachedRRset{RRset: forged, Context: cache.ContextAnswer, State: cache.ValidationStateIndeterminate}
		}},
		{"other records, Secure", func(*core.RRset) *cache.CachedRRset {
			return &cache.CachedRRset{RRset: forged, Context: cache.ContextAnswer, State: cache.ValidationStateSecure}
		}},
		// The fetched RRset itself, with an earlier verdict and its EDE: made
		// Secure in place, it loses the EDE, which kept had it answered
		// SERVFAIL (dispositionFor).
		{"the fetched RRset, Indeterminate with an EDE", func(fetched *core.RRset) *cache.CachedRRset {
			return &cache.CachedRRset{RRset: fetched, Context: cache.ContextAnswer, State: cache.ValidationStateIndeterminate,
				EDECode: edns0.EDEDNSSECIndeterminate, EDEText: "no DNSKEY for " + anchor}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			imr, _ := sigChainImr(t)
			servers, ok := imr.Cache.ServerMap.Get(sigChainZone)
			if !ok || len(servers) == 0 {
				t.Fatalf("test setup: no stub servers for %s", sigChainZone)
			}
			fetched, _, _, _, err := imr.IterativeDNSQueryInZone(context.Background(), anchor, dns.TypeNS, servers, sigChainZone, true, edns0.PrivacyNone)
			if err != nil || fetched == nil || len(fetched.RRs) == 0 || len(fetched.RRSIGs) == 0 {
				t.Fatalf("test setup: %s NS fetched as %v, %v; want a signed RRset", anchor, fetched, err)
			}
			other := tc.other(fetched)
			other.Name, other.RRtype, other.Rcode = anchor, dns.TypeNS, uint8(dns.RcodeSuccess)
			other.Expiration = time.Now().Add(time.Hour)
			imr.Cache.Set(anchor, dns.TypeNS, other)

			imr.validateAndCacheNSRRset(context.Background(), anchor, fetched)
			got := imr.Cache.Peek(anchor, dns.TypeNS)
			if got == nil {
				t.Fatalf("no %s NS entry is cached", anchor)
			}
			if holds := imr.Cache.HoldsRRset(got, fetched); !holds || got.State != cache.ValidationStateSecure {
				t.Fatalf("the cached %s NS entry is %s and holds the RRset that validated: %v; want it to, Secure:\n%s",
					anchor, cache.ValidationStateToString[got.State], holds, got.RRset.String(0))
			}
			if got.Context != cache.ContextAnswer {
				t.Errorf("the cached %s NS entry's context is %s; want %s", anchor,
					cache.CacheContextToString[got.Context], cache.CacheContextToString[cache.ContextAnswer])
			}
			if got.EDECode != 0 || got.EDEText != "" {
				t.Errorf("the cached %s NS entry is Secure with EDE %d (%q); want none", anchor, got.EDECode, got.EDEText)
			}
		})
	}
}
