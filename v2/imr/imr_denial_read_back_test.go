/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 *
 * A denial the resolver has just fetched and cannot read back from its cache
 * has no verdict, and below a trust anchor it is not served.
 */
package imr

import (
	"context"
	"fmt"
	"testing"

	"github.com/johanix/tdns/v2/cache"
	core "github.com/johanix/tdns/v2/core"
	edns0 "github.com/johanix/tdns/v2/edns0"
	"github.com/miekg/dns"
)

// cacheDenial stores a denial of kind for <qname, qtype>, its SOA from
// example. and nothing else, held as state: what handleNegative leaves in the
// cache for the caller to read back.
func cacheDenial(t *testing.T, imr *Imr, qname string, qtype uint16, kind cache.CacheContext, state cache.ValidationState) {
	t.Helper()
	rcode := uint8(dns.RcodeSuccess)
	if kind == cache.ContextNXDOMAIN {
		rcode = dns.RcodeNameError
	}
	soa := &core.RRset{Name: "example.", Class: dns.ClassINET, RRtype: dns.TypeSOA,
		RRs: []dns.RR{mustRR(t, "example. 60 IN SOA ns.example. hostmaster.example. 1 7200 1800 604800 60")}}
	imr.Cache.Set(qname, qtype, &cache.CachedRRset{Name: qname, RRtype: qtype, Rcode: rcode, RRset: soa,
		NegAuthority: []*core.RRset{soa}, Context: kind, State: state})
}

// The fresh path answers a denial from the entry handleNegative has just
// stored, read back from the cache. The read back can miss: another query's
// Get drops an entry stored already expired, and in a full cache other
// queries' new entries evict it. A miss served the
// rcode alone, with nothing to judge it by, so a stripped denial from a signed
// zone went out as NXDOMAIN or NODATA. So did one another query's entry had
// replaced, with that entry's verdict: an answer held Secure put its own
// records in the authority section and set AD.
//
// Below a trust anchor a denial that cannot be read back is SERVFAIL with EDE
// 5, since nothing says the zone is unsigned. With no trust anchor above the
// name nothing there is validated, and it is served from the rcode as before.
// A client that sets CD validates for itself, and gets the rcode. What is
// served carries no AD and nothing from the client's own query: a miss used to
// build its authority section from the query, and echoed an SOA planted there.
func TestADenialThatCannotBeReadBackIsNotServed(t *testing.T) {
	const qname = "nx.example."
	kinds := []struct {
		name  string
		kind  cache.CacheContext
		other cache.CacheContext
		rcode int
	}{
		{"NXDOMAIN", cache.ContextNXDOMAIN, cache.ContextNoErrNoAns, dns.RcodeNameError},
		{"NODATA", cache.ContextNoErrNoAns, cache.ContextNXDOMAIN, dns.RcodeSuccess},
	}
	reads := []struct {
		name  string
		store func(t *testing.T, imr *Imr, other cache.CacheContext)
	}{
		{"gone", func(*testing.T, *Imr, cache.CacheContext) {}},
		{"replaced by an answer", func(t *testing.T, imr *Imr, _ cache.CacheContext) {
			imr.Cache.Set(qname, dns.TypeA, &cache.CachedRRset{Name: qname, RRtype: dns.TypeA,
				Rcode: dns.RcodeSuccess, Context: cache.ContextAnswer, State: cache.ValidationStateSecure,
				RRset: &core.RRset{Name: qname, Class: dns.ClassINET, RRtype: dns.TypeA,
					RRs: []dns.RR{mustRR(t, qname+" 60 IN A 192.0.2.1")}}})
		}},
		{"replaced by the other denial", func(t *testing.T, imr *Imr, other cache.CacheContext) {
			cacheDenial(t, imr, qname, dns.TypeA, other, cache.ValidationStateSecure)
		}},
	}
	for _, k := range kinds {
		for _, rd := range reads {
			for _, anchored := range []bool{true, false} {
				for flags, q := range map[string]verdictQuery{"DO": {do: true}, "no DO": {}, "CD": {do: true, cd: true}} {
					t.Run(fmt.Sprintf("%s/%s/anchored %v/%s", k.name, rd.name, anchored, flags), func(t *testing.T) {
						imr := verdictImr(t, anchored)
						rd.store(t, imr, k.other)
						r, opts := q.msgFor(qname, dns.TypeA)
						r.Ns = append(r.Ns, mustRR(t, "example. 60 IN SOA planted.example. hostmaster.example. 1 7200 1800 604800 60"))
						w := &fakeResponseWriter{}
						imr.ProcessAuthDNSResponse(context.Background(), qname, dns.TypeA,
							nil, k.rcode, k.kind, opts, new(dns.Msg), w, r, core.TransportDo53)
						if w.msg == nil {
							t.Fatal("nothing was written")
						}
						m := w.msg
						if m.AuthenticatedData {
							t.Errorf("AD set on %s", dns.RcodeToString[m.Rcode])
						}
						if len(m.Answer) != 0 || len(m.Ns) != 0 {
							t.Errorf("rcode %s, %d answer, %d authority; want neither",
								dns.RcodeToString[m.Rcode], len(m.Answer), len(m.Ns))
						}
						if q.cd || !anchored {
							if m.Rcode != k.rcode || edeOf(m) != 0 {
								t.Errorf("rcode %s, EDE %d; want %s without EDE",
									dns.RcodeToString[m.Rcode], edeOf(m), dns.RcodeToString[k.rcode])
							}
							return
						}
						if m.Rcode != dns.RcodeServerFailure {
							t.Fatalf("rcode %s, want SERVFAIL", dns.RcodeToString[m.Rcode])
						}
						if ede := edeOf(m); ede != edns0.EDEDNSSECIndeterminate {
							t.Errorf("EDE %d, want %d (DNSSEC Indeterminate)", ede, edns0.EDEDNSSECIndeterminate)
						}
					})
				}
			}
		}
	}
}

// Through the responder, from a signed child under a trust anchor, from the
// same child with its denials stripped, and from an unsigned child: the
// denial is lost between handleNegative's store and the read back, as it is
// to a concurrent query. Whatever its verdict would have been, it is
// SERVFAIL with EDE 5; a client that sets CD gets the rcode, without AD.
func TestADenialLostBeforeItIsReadBackIsNotServed(t *testing.T) {
	zones := []struct {
		name  string
		setup denialSetup
	}{
		{"signed", denialSetup{}},
		{"stripped", denialSetup{stripped: true}},
		{"unsigned", denialSetup{delegation: delegatedByNSEC}},
	}
	losses := []struct {
		name    string
		zeroTTL bool
		full    bool // another query's new entries evict it from a full cache; else another query's Get drops it
	}{
		{"TTL 0, dropped by a Get", true, false},
		{"TTL 0, evicted from a full cache", true, true},
		{"TTL 300, evicted from a full cache", false, true},
	}
	for _, z := range zones {
		for _, l := range losses {
			for _, d := range kidDenials {
				t.Run(z.name+"/"+l.name+"/"+d.name, func(t *testing.T) {
					setup := z.setup
					setup.zeroTTL = l.zeroTTL
					imr := newDenialImr(t, setup)
					if l.full {
						fillRRsetCache(t, imr)
					}
					lost := 0
					testHookFreshDenial = func(qname string, qtype uint16) {
						// Has, not Peek, which would count as a use of the entry.
						// The resolver has used it already, which spares it
						// once: the new entries are used too, for the eviction
						// to come round to it again.
						key := fmt.Sprintf("%s::%d", qname, qtype)
						if !imr.Cache.RRsets.Has(key) {
							t.Errorf("%s %s: nothing stored to lose", qname, dns.TypeToString[qtype])
						}
						if !l.full {
							imr.Cache.Get(qname, qtype)
						}
						for i := 0; l.full && imr.Cache.RRsets.Has(key) && i < 100000; i++ {
							name := fmt.Sprintf("n%d.another.test.", i)
							imr.Cache.Set(name, dns.TypeA, &cache.CachedRRset{Name: name, RRtype: dns.TypeA,
								Context: cache.ContextAnswer, State: cache.ValidationStateInsecure,
								RRset: &core.RRset{Name: name, Class: dns.ClassINET, RRtype: dns.TypeA,
									RRs: []dns.RR{mustRR(t, name+" 86400 IN A 192.0.2.1")}}})
							imr.Cache.Peek(name, dns.TypeA)
						}
						if !imr.Cache.RRsets.Has(key) {
							lost++
						}
					}
					t.Cleanup(func() { testHookFreshDenial = nil })

					for flags, q := range map[string]verdictQuery{"DO": {do: true}, "no DO": {}} {
						m := askDenialImr(t, imr, d.qname, d.qtype, q)
						if m.Rcode != dns.RcodeServerFailure || m.AuthenticatedData {
							t.Errorf("%s: rcode %s, AD %v; want SERVFAIL", flags, dns.RcodeToString[m.Rcode], m.AuthenticatedData)
						} else if ede := edeOf(m); ede != edns0.EDEDNSSECIndeterminate {
							t.Errorf("%s: EDE %d, want %d (DNSSEC Indeterminate)", flags, ede, edns0.EDEDNSSECIndeterminate)
						}
					}
					if m := askDenialImr(t, imr, d.qname, d.qtype, verdictQuery{do: true, cd: true}); m.Rcode != d.rcode || m.AuthenticatedData {
						t.Errorf("CD: rcode %s, AD %v; want %s without AD", dns.RcodeToString[m.Rcode], m.AuthenticatedData, dns.RcodeToString[d.rcode])
					}
					if lost != 3 {
						t.Errorf("the denial was lost %d times, want 3", lost)
					}
				})
			}
		}
	}
}
