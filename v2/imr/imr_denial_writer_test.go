/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */
package imr

import (
	"context"
	"testing"
	"time"

	"github.com/johanix/tdns/v2/cache"
	core "github.com/johanix/tdns/v2/core"
	edns0 "github.com/johanix/tdns/v2/edns0"
	"github.com/miekg/dns"
)

// Every denial is written by writeDenial, from the cache entry that holds it
// and from nothing else. The fresh path read that entry with Get, which drops
// an entry stored already expired -- how a denial whose SOA has TTL 0 is
// stored -- and then filled the authority section from the client's own query.

const denialWriterZone = "zerottl.example."

// askDenialDouble asks Responder for <qname, TXT> of a denial double whose SOA
// has TTL and MINIMUM ttl. extraNs goes in the query's own authority section.
func askDenialDouble(t *testing.T, qname, nxname string, ttl uint32, extraNs ...dns.RR) *dns.Msg {
	t.Helper()
	port, _ := startDenialAuthDouble(t, denialWriterZone, nxname, qname, dns.TypeTXT, ttl)
	imr := denialTestImr(t, denialWriterZone, port)
	r := new(dns.Msg)
	r.SetQuestion(qname, dns.TypeTXT)
	r.Ns = append(r.Ns, extraNs...)
	cw := &captureWriter{}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	imr.Responder(ctx, cw, r, qname, dns.TypeTXT, &edns0.MsgOptions{RD: true})
	if cw.got == nil {
		t.Fatal("nothing was written")
	}
	return cw.got
}

// soaTTLs is the owner and TTL of every SOA in m's authority section.
func soaTTLs(m *dns.Msg) map[string]uint32 {
	out := map[string]uint32{}
	for _, rr := range m.Ns {
		if rr.Header().Rrtype == dns.TypeSOA {
			out[rr.Header().Name] = rr.Header().Ttl
		}
	}
	return out
}

// A fresh denial is served with its SOA whatever its TTL. With TTL 0 the
// fresh path found no entry, and served the rcode with an empty authority
// section.
func TestAFreshDenialIsServedWithItsSOA(t *testing.T) {
	const nxname = "nope." + denialWriterZone
	for _, tc := range []struct {
		name   string
		qname  string
		ttl    uint32
		rcode  int
		maxTTL uint32
	}{
		{"NODATA, TTL 60", "www." + denialWriterZone, 60, dns.RcodeSuccess, 60},
		{"NODATA, TTL 0", "www." + denialWriterZone, 0, dns.RcodeSuccess, 0},
		{"NXDOMAIN, TTL 0", nxname, 0, dns.RcodeNameError, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := askDenialDouble(t, tc.qname, nxname, tc.ttl)
			if m.Rcode != tc.rcode {
				t.Errorf("rcode %s, want %s", dns.RcodeToString[m.Rcode], dns.RcodeToString[tc.rcode])
			}
			ttl, ok := soaTTLs(m)[denialWriterZone]
			if !ok {
				t.Fatalf("no %s SOA in AUTHORITY: %v", denialWriterZone, m.Ns)
			}
			if ttl > tc.maxTTL {
				t.Errorf("SOA TTL %d, want at most %d", ttl, tc.maxTTL)
			}
		})
	}
}

// What a client put in its own query's authority section never comes back.
// The fresh path fell back to the query's SOA when it found no entry, so a
// TTL-0 denial answered with whatever SOA the client had planted.
func TestADenialNeverEchoesTheQueryAuthority(t *testing.T) {
	planted, err := dns.NewRR("planted.invalid. 3600 IN SOA a.invalid. b.invalid. 1 2 3 4 5")
	if err != nil {
		t.Fatal(err)
	}

	t.Run("fresh, TTL 0", func(t *testing.T) {
		m := askDenialDouble(t, "www."+denialWriterZone, "", 0, planted)
		soas := soaTTLs(m)
		if _, ok := soas["planted.invalid."]; ok {
			t.Errorf("the query's own SOA came back in AUTHORITY: %v", m.Ns)
		}
		if _, ok := soas[denialWriterZone]; !ok {
			t.Errorf("no %s SOA in AUTHORITY: %v", denialWriterZone, m.Ns)
		}
	})

	// An entry evicted between the store and the read: the bare rcode the
	// iteration reported, with nothing beside it.
	t.Run("entry gone", func(t *testing.T) {
		imr := newTestImr(t)
		const qname = "gone.example."
		r := new(dns.Msg)
		r.SetQuestion(qname, dns.TypeMX)
		r.Ns = append(r.Ns, planted)
		msgo := &edns0.MsgOptions{RD: true}
		w := &fakeResponseWriter{}
		imr.ProcessAuthDNSResponse(context.Background(), qname, dns.TypeMX,
			nil, dns.RcodeNameError, cache.ContextNXDOMAIN, msgo, new(dns.Msg), w, r, core.TransportDo53)
		if w.msg == nil {
			t.Fatal("nothing was written")
		}
		if w.msg.Rcode != dns.RcodeNameError {
			t.Errorf("rcode %s, want NXDOMAIN", dns.RcodeToString[w.msg.Rcode])
		}
		if len(w.msg.Ns) != 0 {
			t.Errorf("AUTHORITY %v, want empty", w.msg.Ns)
		}
	})
}

// A Bogus denial is SERVFAIL fresh as it is from the cache, whatever its TTL.
// With TTL 0 the fresh path found no entry, and denialServfail serves what it
// is not given.
func TestAFreshBogusDenialWithTTLZeroIsServfail(t *testing.T) {
	imr := newTestImr(t)
	const qname = "www.bogus.example."
	soa, err := dns.NewRR("bogus.example. 0 IN SOA ns.bogus.example. hostmaster.bogus.example. 1 3600 600 86400 0")
	if err != nil {
		t.Fatal(err)
	}
	set := &core.RRset{Name: "bogus.example.", Class: dns.ClassINET, RRtype: dns.TypeSOA, RRs: []dns.RR{soa}}
	imr.Cache.Set(qname, dns.TypeTXT, &cache.CachedRRset{
		Name:         qname,
		RRtype:       dns.TypeTXT,
		Rcode:        uint8(dns.RcodeSuccess),
		RRset:        set,
		NegAuthority: []*core.RRset{set},
		Context:      cache.ContextNoErrNoAns,
		State:        cache.ValidationStateBogus,
		Transport:    core.TransportDo53,
	})

	r := flaggedQuery(qname, dns.TypeTXT, false, false)
	msgo, err := edns0.ExtractFlagsAndEDNS0Options(r)
	if err != nil {
		t.Fatalf("ExtractFlagsAndEDNS0Options: %v", err)
	}
	m := new(dns.Msg)
	edns0.EnsureResponseOPT(m, r, dns.DefaultMsgSize)
	w := &fakeResponseWriter{}
	imr.ProcessAuthDNSResponse(context.Background(), qname, dns.TypeTXT,
		nil, dns.RcodeSuccess, cache.ContextNoErrNoAns, msgo, m, w, r, core.TransportDo53)
	if w.msg == nil {
		t.Fatal("nothing was written")
	}
	if w.msg.Rcode != dns.RcodeServerFailure {
		t.Errorf("rcode %s, want SERVFAIL", dns.RcodeToString[w.msg.Rcode])
	}
	if ede := edeOf(w.msg); ede != edns0.EDEDNSSECBogus {
		t.Errorf("EDE %d, want %d (DNSSEC Bogus)", ede, edns0.EDEDNSSECBogus)
	}
}

// CD without DO is answered by one rule, fresh or from the cache: AD for a
// Secure proof when the client can take it (negativeAD), and the EDE that goes
// beside a denial. The fresh path set neither.
func TestFreshAndCachedDenialsAgreeOnCDWithoutDO(t *testing.T) {
	const qname = "nosuch.example."
	for _, tc := range []struct {
		name   string
		state  cache.ValidationState
		signed bool
		ede    uint16
		adBit  bool
		wantAD bool
	}{
		{"Secure, AD in the query", cache.ValidationStateSecure, true, 0, true, true},
		{"Secure, no AD in the query", cache.ValidationStateSecure, true, 0, false, false},
		{"Insecure with EDE 27", cache.ValidationStateInsecure, false, edns0.EDEUnsupportedNSEC3Iterations, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			imr := newTestImr(t)
			soa, nsec := signedProof(t, qname, "example.", []uint16{dns.TypeNSEC, dns.TypeRRSIG})
			if !tc.signed {
				soa.RRSIGs, nsec.RRSIGs = nil, nil
			}
			imr.Cache.Set(qname, dns.TypeMX, &cache.CachedRRset{
				Name:         qname,
				RRtype:       dns.TypeMX,
				Rcode:        uint8(dns.RcodeNameError),
				RRset:        soa,
				NegAuthority: []*core.RRset{soa, nsec},
				Context:      cache.ContextNXDOMAIN,
				State:        tc.state,
				EDECode:      tc.ede,
				Transport:    core.TransportDo53,
			})
			query := func() *dns.Msg {
				r := flaggedQuery(qname, dns.TypeMX, false, false)
				r.CheckingDisabled = true
				r.AuthenticatedData = tc.adBit
				return r
			}

			cached := answerFromCache(t, imr, query())

			r := query()
			msgo, err := edns0.ExtractFlagsAndEDNS0Options(r)
			if err != nil {
				t.Fatalf("ExtractFlagsAndEDNS0Options: %v", err)
			}
			m := new(dns.Msg)
			edns0.EnsureResponseOPT(m, r, dns.DefaultMsgSize)
			w := &fakeResponseWriter{}
			imr.ProcessAuthDNSResponse(context.Background(), qname, dns.TypeMX,
				nil, dns.RcodeNameError, cache.ContextNXDOMAIN, msgo, m, w, r, core.TransportDo53)
			fresh := w.msg
			if fresh == nil {
				t.Fatal("the fresh path wrote nothing")
			}

			for _, got := range []struct {
				path string
				m    *dns.Msg
			}{{"cached", cached}, {"fresh", fresh}} {
				if got.m.Rcode != dns.RcodeNameError {
					t.Errorf("%s: rcode %s, want NXDOMAIN", got.path, dns.RcodeToString[got.m.Rcode])
				}
				if got.m.AuthenticatedData != tc.wantAD {
					t.Errorf("%s: AD %v, want %v", got.path, got.m.AuthenticatedData, tc.wantAD)
				}
				if ede := edeOf(got.m); ede != tc.ede {
					t.Errorf("%s: EDE %d, want %d", got.path, ede, tc.ede)
				}
				if authorityHas(got.m, dns.TypeNSEC) || authorityHas(got.m, dns.TypeRRSIG) {
					t.Errorf("%s: DNSSEC records in AUTHORITY for a client without DO: %v", got.path, got.m.Ns)
				}
				if !authorityHas(got.m, dns.TypeSOA) {
					t.Errorf("%s: no SOA in AUTHORITY", got.path)
				}
			}
		})
	}
}

// A fresh denial is read back from the cache only as the kind the query
// fetched. Another query can store the other kind for the same name and type
// between the store and the read; that entry says nothing about this denial,
// and it was served in its place: an NXDOMAIN went out as a NODATA, with that
// NODATA's proof and AD, and the other way round. A denial of the other kind
// stands in as the bare rcode the query fetched, with no proof and no AD.
func TestAFreshDenialIsNotReadBackAsTheOtherKind(t *testing.T) {
	const qname = "kind.example."
	for _, tc := range []struct {
		name    string
		fetched cache.CacheContext
		rcode   int
		cached  cache.CacheContext
		crcode  int
	}{
		{"NXDOMAIN fetched, NODATA cached", cache.ContextNXDOMAIN, dns.RcodeNameError, cache.ContextNoErrNoAns, dns.RcodeSuccess},
		{"NODATA fetched, NXDOMAIN cached", cache.ContextNoErrNoAns, dns.RcodeSuccess, cache.ContextNXDOMAIN, dns.RcodeNameError},
	} {
		for flags, q := range map[string]verdictQuery{"DO": {do: true}, "no DO": {}} {
			t.Run(tc.name+"/"+flags, func(t *testing.T) {
				imr := newTestImr(t)
				soa, nsec := signedProof(t, qname, "example.", []uint16{dns.TypeNSEC, dns.TypeRRSIG})
				imr.Cache.Set(qname, dns.TypeMX, &cache.CachedRRset{
					Name:         qname,
					RRtype:       dns.TypeMX,
					Rcode:        uint8(tc.crcode),
					RRset:        soa,
					NegAuthority: []*core.RRset{soa, nsec},
					Context:      tc.cached,
					State:        cache.ValidationStateSecure,
					Transport:    core.TransportDo53,
				})
				r, opts := q.msgFor(qname, dns.TypeMX)
				w := &fakeResponseWriter{}
				imr.ProcessAuthDNSResponse(context.Background(), qname, dns.TypeMX,
					nil, tc.rcode, tc.fetched, opts, new(dns.Msg), w, r, core.TransportDo53)
				if w.msg == nil {
					t.Fatal("nothing was written")
				}
				if w.msg.Rcode != tc.rcode {
					t.Errorf("rcode %s, want %s", dns.RcodeToString[w.msg.Rcode], dns.RcodeToString[tc.rcode])
				}
				if w.msg.AuthenticatedData {
					t.Error("AD set")
				}
				if len(w.msg.Ns) != 0 {
					t.Errorf("AUTHORITY %v, want empty", w.msg.Ns)
				}
			})
		}
	}
}
