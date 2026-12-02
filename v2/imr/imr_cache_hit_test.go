/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package imr

import (
	"context"
	"crypto/tls"
	"sync/atomic"
	"testing"
	"time"

	cache "github.com/johanix/tdns/v2/cache"
	core "github.com/johanix/tdns/v2/core"
	edns0 "github.com/johanix/tdns/v2/edns0"
	"github.com/miekg/dns"
)

// One rule decides whether a cached entry answers the question, for every
// lookup that reads the cache for it (classifyHit).
func TestClassifyHit(t *testing.T) {
	const qname = "www.example."
	a := &core.RRset{Name: qname, Class: dns.ClassINET, RRtype: dns.TypeA,
		RRs: []dns.RR{mustRR(t, qname+" 3600 IN A 192.0.2.1")}}
	soa := &core.RRset{Name: "example.", Class: dns.ClassINET, RRtype: dns.TypeSOA,
		RRs: []dns.RR{mustRR(t, "example. 3600 IN SOA ns.example. h.example. 1 2 3 4 5")}}
	entry := func(ctx cache.CacheContext, rrset *core.RRset, tr core.Transport) *cache.CachedRRset {
		return &cache.CachedRRset{Name: qname, RRtype: dns.TypeA, Context: ctx, RRset: rrset, Transport: tr}
	}
	off, on := false, true
	tests := []struct {
		name    string
		c       *cache.CachedRRset
		privacy edns0.PrivacyLevel
		upgrade *bool
		want    hitKind
	}{
		{"no entry", nil, edns0.PrivacyNone, nil, hitNone},
		{"answer", entry(cache.ContextAnswer, a, core.TransportDo53), edns0.PrivacyNone, nil, hitAnswer},
		{"answer without qtype data", entry(cache.ContextAnswer, soa, core.TransportDo53), edns0.PrivacyNone, nil, hitRequery},
		{"answer without an RRset", entry(cache.ContextAnswer, nil, core.TransportDo53), edns0.PrivacyNone, nil, hitRequery},
		// A denial's RRset is its SOA, never the answer (#518, #698).
		{"NXDOMAIN", entry(cache.ContextNXDOMAIN, soa, core.TransportDo53), edns0.PrivacyNone, nil, hitDenial},
		{"NODATA", entry(cache.ContextNoErrNoAns, soa, core.TransportDo53), edns0.PrivacyNone, nil, hitDenial},
		{"NODATA without an SOA", entry(cache.ContextNoErrNoAns, nil, core.TransportDo53), edns0.PrivacyNone, nil, hitDenial},
		// Strict privacy skips cleartext; opportunistic keeps it.
		{"strict, cleartext answer", entry(cache.ContextAnswer, a, core.TransportDo53), edns0.PrivacyStrict, nil, hitNone},
		{"strict, cleartext denial", entry(cache.ContextNXDOMAIN, soa, core.TransportDo53), edns0.PrivacyStrict, nil, hitNone},
		{"strict, encrypted answer", entry(cache.ContextAnswer, a, core.TransportDoT), edns0.PrivacyStrict, nil, hitAnswer},
		{"opportunistic, cleartext answer", entry(cache.ContextAnswer, a, core.TransportDo53), edns0.PrivacyOpportunistic, nil, hitAnswer},
		// Indirect data is asked for again unless the toggle is off and the
		// type matches.
		{"glue, default", entry(cache.ContextGlue, a, core.TransportDo53), edns0.PrivacyNone, nil, hitRequery},
		{"glue, upgrade on", entry(cache.ContextGlue, a, core.TransportDo53), edns0.PrivacyNone, &on, hitRequery},
		{"glue, upgrade off", entry(cache.ContextGlue, a, core.TransportDo53), edns0.PrivacyNone, &off, hitIndirect},
		{"referral, upgrade off", entry(cache.ContextReferral, a, core.TransportDo53), edns0.PrivacyNone, &off, hitIndirect},
		{"hint, upgrade off", entry(cache.ContextHint, a, core.TransportDo53), edns0.PrivacyNone, &off, hitIndirect},
		{"glue of another type, upgrade off", entry(cache.ContextGlue, soa, core.TransportDo53), edns0.PrivacyNone, &off, hitRequery},
		{"strict, cleartext glue, upgrade off", entry(cache.ContextGlue, a, core.TransportDo53), edns0.PrivacyStrict, &off, hitNone},
		// Priming and failure entries are always asked for again.
		{"priming, upgrade off", entry(cache.ContextPriming, a, core.TransportDo53), edns0.PrivacyNone, &off, hitRequery},
		{"failure, upgrade off", entry(cache.ContextFailure, a, core.TransportDo53), edns0.PrivacyNone, &off, hitRequery},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			imr := newTestImr(t)
			imr.Tuning.UpgradeIndirectCacheHits = tc.upgrade
			if got := imr.classifyHit(tc.c, dns.TypeA, tc.privacy); got != tc.want {
				t.Errorf("classifyHit = %s, want %s", hitKindToString[got], hitKindToString[tc.want])
			}
		})
	}
}

// The parent's DS from a referral is served by Responder alone; Query and the
// walk ask for it again unless the toggle says indirect data may be served.
func TestParentSideDSStaysResponderOnly(t *testing.T) {
	const child = "child.example."
	ds := &core.RRset{Name: child, Class: dns.ClassINET, RRtype: dns.TypeDS,
		RRs: []dns.RR{mustRR(t, child+" 3600 IN DS 12345 13 2 0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF")}}
	c := &cache.CachedRRset{Name: child, RRtype: dns.TypeDS, Context: cache.ContextReferral, RRset: ds, Transport: core.TransportDo53}
	imr := newTestImr(t)
	if got := imr.classifyHit(c, dns.TypeDS, edns0.PrivacyNone); got != hitRequery {
		t.Errorf("classifyHit = %s, want requery", hitKindToString[got])
	}
	if !parentSideDS(c, dns.TypeDS) {
		t.Error("parentSideDS = false for the DS a referral carried")
	}
	if parentSideDS(c, dns.TypeA) {
		t.Error("parentSideDS = true for another qtype")
	}
}

// The channel API answers a cache hit through Query, so the verdict it reports
// is the entry's, in ValidationState as well as Validated. It used to set
// Validated alone, and a Secure answer came back with no verdict.
func TestRequestLoopCacheHitCarriesVerdict(t *testing.T) {
	const qname = "cached.example."
	for _, state := range []cache.ValidationState{cache.ValidationStateSecure, cache.ValidationStateInsecure, cache.ValidationStateBogus} {
		t.Run(cache.ValidationStateToString[state], func(t *testing.T) {
			imr := newTestImr(t)
			imr.Cache.Set(qname, dns.TypeA, &cache.CachedRRset{
				Name: qname, RRtype: dns.TypeA, Context: cache.ContextAnswer, State: state,
				RRset: &core.RRset{Name: qname, Class: dns.ClassINET, RRtype: dns.TypeA,
					RRs: []dns.RR{mustRR(t, qname+" 3600 IN A 192.0.2.7")}},
				Transport: core.TransportDo53,
			})
			ch := make(chan Response, 1)
			imr.handleRecursorRequest(context.Background(), Request{
				Qname: qname, Qclass: dns.ClassINET, Qtype: dns.TypeA, ResponseCh: ch,
			})
			select {
			case resp := <-ch:
				if resp.Error || resp.RRset == nil {
					t.Fatalf("response %+v, want the cached answer", resp)
				}
				if resp.ValidationState != state || resp.Validated != (state == cache.ValidationStateSecure) {
					t.Errorf("verdict %s/%v, want %s/%v", cache.ValidationStateToString[resp.ValidationState], resp.Validated,
						cache.ValidationStateToString[state], state == cache.ValidationStateSecure)
				}
				if resp.Expiration.IsZero() {
					t.Error("no Expiration on a cached answer")
				}
			case <-time.After(5 * time.Second):
				t.Fatal("no response from the request loop")
			}
		})
	}
}

// A trust-ad forward zone whose upstream answers a CNAME to a name that does
// not exist: NXDOMAIN with the CNAME in the answer section (RFC 6604). The
// answer is cached as ContextAnswer with its rcode, NXDOMAIN. Responder serves
// a cached positive answer as NOERROR (serveCachedPositive), so it leaves one
// cached with another rcode to the walk, which returns it with its rcode: every
// ask answers NXDOMAIN, and the upstream is asked once.
func TestResponderCachedAnswerKeepsNXDOMAIN(t *testing.T) {
	cert, pool := newUpstreamTestCert(t)
	l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatalf("tls listen: %v", err)
	}
	addr, port := splitHostPort(t, l.Addr().String())
	var asked atomic.Int32
	h := func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		m.RecursionAvailable = true
		if q := r.Question[0]; q.Name == "alias.fwd.example." && q.Qtype == dns.TypeA {
			asked.Add(1)
			m.Rcode = dns.RcodeNameError
			m.AuthenticatedData = true
			m.Answer = []dns.RR{mustRR(t, "alias.fwd.example. 300 IN CNAME gone.fwd.example.")}
			m.Ns = []dns.RR{mustRR(t, "fwd.example. 60 IN SOA ns.fwd.example. hostmaster.fwd.example. 1 3600 600 86400 60")}
		} else {
			m.Rcode = dns.RcodeServerFailure
		}
		_ = w.WriteMsg(m)
	}
	started := make(chan struct{})
	srv := &dns.Server{Listener: l, Handler: dns.HandlerFunc(h), NotifyStartedFunc: func() { close(started) }}
	go func() { _ = srv.ActivateAndServe() }()
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("DoT upstream did not start")
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.ShutdownContext(ctx)
	})

	imr := newForwardTestImr(t, []ForwardConf{
		{Zone: "fwd.example.", TrustAD: true, Upstreams: []UpstreamConf{
			{Addr: addr, Port: port, Transport: "dot", TLSServerName: "dns.test.example"},
		}},
	})
	trustUpstreamCert(t, imr.ForwardZones()[0], pool)

	for ask := 1; ask <= 3; ask++ {
		r := new(dns.Msg)
		r.SetQuestion("alias.fwd.example.", dns.TypeA)
		cw := &captureWriter{}
		imr.Responder(context.Background(), cw, r, "alias.fwd.example.", dns.TypeA, &edns0.MsgOptions{RD: true})
		if cw.got == nil {
			t.Fatalf("ask %d: nothing written", ask)
		}
		if cw.got.Rcode != dns.RcodeNameError {
			t.Errorf("ask %d: rcode %s, want NXDOMAIN (the CNAME's target does not exist)", ask, dns.RcodeToString[cw.got.Rcode])
		}
		if len(cw.got.Answer) == 0 {
			t.Errorf("ask %d: no CNAME in the answer section", ask)
		}
	}
	if c := imr.Cache.Get("alias.fwd.example.", dns.TypeA); c == nil || c.Context != cache.ContextAnswer || c.Rcode != uint8(dns.RcodeNameError) {
		t.Errorf("cache entry %+v, want ContextAnswer with rcode NXDOMAIN", c)
	}
	if n := asked.Load(); n != 1 {
		t.Errorf("upstream asked %d times, want 1 (asks 2 and 3 are answered from the cache)", n)
	}
}
