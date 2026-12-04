/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */
package imr

import (
	"bytes"
	"context"
	"fmt"
	"log"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/johanix/tdns/v2/cache"
	"github.com/johanix/tdns/v2/core"
	edns0 "github.com/johanix/tdns/v2/edns0"
	"github.com/miekg/dns"
)

// revalidate-ns: after a referral, revalidateReferralNS asks the zone's own
// servers for its NS RRset, validates the answer and caches it as an answer
// with its verdict. A reply that is not an answer moves on to the next
// server; when none answers, the cache is left as it was.
//
// The double serves each zone below revalParent by the zone's first label:
//
//	signed    the NS RRset, signed with the zone's key (held Secure)
//	unsigned  the NS RRset, no RRSIG
//	foreign   revalVictim's NS RRset, no RRSIG: an answer for another name
//	bogus     the NS RRset, its signature broken
//	lame      NOERROR, no answer, the parent's SOA: a lame server's NODATA
//	referral  NOERROR, no answer, a referral for revalVictim with glue
//	window    the NS RRset, signed with a key the resolver does not hold
//	refused   REFUSED
//
// The servers named are outside every zone asked about, so no glue is
// revalidated after the NS RRset.
const (
	revalParent = "reval.test."
	revalVictim = "victim.test."
	revalVicNS  = "ns." + revalVictim
	revalNS1    = "ns1.out.test."
	revalNS2    = "ns2.out.test."
)

// revalUnsignedState is the verdict on the double's unsigned NS RRset when
// the resolver knows nothing of its zone, nor of any zone above it.
const revalUnsignedState = cache.ValidationStateIndeterminate

func revalZone(label string) string { return label + "." + revalParent }

func revalNSRRs(t *testing.T, zone string) []dns.RR {
	return []dns.RR{
		mustRR(t, zone+" 300 IN NS "+revalNS1),
		mustRR(t, zone+" 300 IN NS "+revalNS2),
	}
}

// revalDouble is what the double has been asked, and what the resolver's
// cache held for <window, NS> when the window zone's DNSKEY was asked for:
// while the NS RRset was being validated.
type revalDouble struct {
	port    int
	asked   atomic.Int32
	mu      sync.Mutex
	duringV *cache.CachedRRset
	sawV    bool
}

func startRevalDouble(t *testing.T, imr *Imr) *revalDouble {
	t.Helper()
	signed := newSignerTestKey(t, revalZone("signed"), 257)
	signed.holdSecure(imr.Cache.DnskeyCache)
	bogus := newSignerTestKey(t, revalZone("bogus"), 257)
	bogus.holdSecure(imr.Cache.DnskeyCache)
	window := newSignerTestKey(t, revalZone("window"), 257) // not held

	answers := map[string][]dns.RR{}
	add := func(rrset *core.RRset) {
		answers[rrset.Name] = append(append([]dns.RR{}, rrset.RRs...), rrset.RRSIGs...)
	}
	add(signed.sign(t, revalNSRRs(t, revalZone("signed"))...))
	add(window.sign(t, revalNSRRs(t, revalZone("window"))...))
	broken := bogus.sign(t, revalNSRRs(t, revalZone("bogus"))...)
	sig := broken.RRSIGs[0].(*dns.RRSIG)
	if sig.Signature[0] == 'A' {
		sig.Signature = "B" + sig.Signature[1:]
	} else {
		sig.Signature = "A" + sig.Signature[1:]
	}
	add(broken)
	answers[revalZone("unsigned")] = revalNSRRs(t, revalZone("unsigned"))
	answers[revalZone("foreign")] = revalNSRRs(t, revalVictim)

	d := &revalDouble{}
	d.port = startRefDouble(t, net.IPv4(127, 0, 0, 1), 0, func(w dns.ResponseWriter, r *dns.Msg) {
		d.asked.Add(1)
		q := r.Question[0]
		zone := dns.CanonicalName(q.Name)
		m := new(dns.Msg)
		m.SetReply(r)
		m.Authoritative = true
		switch {
		case q.Qtype == dns.TypeDNSKEY && zone == revalZone("window"):
			e := imr.Cache.Peek(zone, dns.TypeNS)
			d.mu.Lock()
			d.duringV, d.sawV = e, true
			d.mu.Unlock()
			m.Rcode = dns.RcodeRefused
		case q.Qtype != dns.TypeNS:
			m.Rcode = dns.RcodeRefused
		case len(answers[zone]) > 0:
			m.Answer = answers[zone]
		case zone == revalZone("lame"):
			m.Ns = []dns.RR{mustRR(t, revalParent+" 60 IN SOA ns."+revalParent+" hostmaster."+revalParent+" 1 3600 600 86400 60")}
		case zone == revalZone("referral"):
			m.Authoritative = false
			m.Ns = []dns.RR{mustRR(t, revalVictim+" 300 IN NS "+revalVicNS)}
			m.Extra = []dns.RR{mustRR(t, revalVicNS+" 300 IN A 192.0.2.66")}
		default:
			m.Rcode = dns.RcodeRefused
		}
		_ = w.WriteMsg(m)
	})
	return d
}

// revalImr is a resolver with revalidate-ns on and its own DNSKEY cache.
func revalImr(t *testing.T) *Imr {
	imr := verdictImr(t, false)
	imr.Options[OptRevalidateNS] = "true"
	return imr
}

// revalServerMap is a server map with one server per port, its address
// carrying the port (revalAddrs).
func revalServerMap(ports ...int) map[string]*cache.AuthServer {
	sm := map[string]*cache.AuthServer{}
	for i, port := range ports {
		name := revalNS1
		if i > 0 {
			name = fmt.Sprintf("ns%d.out.test.", i+1)
		}
		srv := cache.NewAuthServer(name)
		revalAddrs(srv, port)
		sm[cache.ServerKey(name)] = srv
	}
	return sm
}

// revalAddrs gives srv one address on 127.0.0.1 for each port, the port
// joined on. Each double listens on a port of its own, and the revalidation
// asks an address that carries a port at that port
// (collectServerAddressesForRevalidation). Written to Addrs directly, before
// srv is shared: AddAddr and SetAddrs refuse an address with a port (#1203).
func revalAddrs(srv *cache.AuthServer, ports ...int) {
	srv.Addrs = nil
	for _, port := range ports {
		srv.Addrs = append(srv.Addrs, net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	}
}

// seedRevalReferral caches zone's NS RRset as the referral left it.
func seedRevalReferral(t *testing.T, imr *Imr, zone string) {
	imr.Cache.Set(zone, dns.TypeNS, &cache.CachedRRset{
		Name: zone, RRtype: dns.TypeNS, Rcode: uint8(dns.RcodeSuccess),
		RRset:   &core.RRset{Name: zone, Class: dns.ClassINET, RRtype: dns.TypeNS, RRs: revalNSRRs(t, zone)},
		Context: cache.ContextReferral, State: cache.ValidationStateIndeterminate,
	})
}

// An answer is cached as an answer with the verdict on what the servers sent,
// records and RRSIGs both: Secure for a good signature, Bogus for a broken
// one, with the EDE that says why, 6. With none at all its zone decides
// (unsignedRRsetState), and the resolver knows nothing of the unsigned zone:
// Indeterminate. That case was cached with state None, never judged.
func TestRevalidateNSCachesTheAnswerWithItsVerdict(t *testing.T) {
	for _, c := range []struct {
		label string
		want  cache.ValidationState
		ede   uint16
	}{
		{"signed", cache.ValidationStateSecure, 0},
		{"bogus", cache.ValidationStateBogus, edns0.EDEDNSSECBogus},
		{"unsigned", revalUnsignedState, 0},
	} {
		t.Run(c.label, func(t *testing.T) {
			imr := revalImr(t)
			d := startRevalDouble(t, imr)
			zone := revalZone(c.label)
			seedRevalReferral(t, imr, zone)

			imr.revalidateReferralNS(context.Background(), zone, revalServerMap(d.port))

			e := imr.Cache.Peek(zone, dns.TypeNS)
			if e == nil || e.RRset == nil {
				t.Fatalf("<%s, NS> not cached", zone)
			}
			if e.Context != cache.ContextAnswer || e.State != c.want || e.EDECode != c.ede {
				t.Errorf("<%s, NS> is %s/%s with EDE %d, want %s/%s with EDE %d", zone, cache.CacheContextToString[e.Context],
					cache.ValidationStateToString[e.State], e.EDECode, cache.CacheContextToString[cache.ContextAnswer],
					cache.ValidationStateToString[c.want], c.ede)
			}
			if e.Rcode != uint8(dns.RcodeSuccess) || e.RRset.Name != zone || e.RRset.RRtype != dns.TypeNS || len(e.RRset.RRs) != 2 {
				t.Errorf("<%s, NS>: rcode %d, RRset %s %s with %d records; want NOERROR, %s NS with 2",
					zone, e.Rcode, e.RRset.Name, dns.TypeToString[e.RRset.RRtype], len(e.RRset.RRs), zone)
			}
			if wantSigs := c.label != "unsigned"; (len(e.RRset.RRSIGs) > 0) != wantSigs {
				t.Errorf("<%s, NS> holds %d RRSIGs, want some: %t", zone, len(e.RRset.RRSIGs), wantSigs)
			}
		})
	}
}

// An unsigned answer is judged by its zone, as a fresh answer is
// (unsignedRRsetState), and a query for it is answered by that verdict. AA
// proves nothing here: whoever forges the reply sets it. From a zone held
// Secure, behind a secure DS, an unsigned NS RRset had its signatures
// stripped: Bogus, and SERVFAIL with EDE 10, RRSIGs Missing (#1219). It was
// cached with state None, never judged, and served as NOERROR. The EDE is
// stored with the verdict: without it, the SERVFAIL carried EDE 6, and so
// did a later validation of the same RRset, which reuses the verdict
// cached. From a zone held Insecure it is Insecure, and from a zone the
// resolver knows nothing of, Indeterminate: both are served.
func TestRevalidateNSJudgesAnUnsignedAnswerByItsZone(t *testing.T) {
	for _, c := range []struct {
		name      string
		zoneState cache.ValidationState // the zone's ZoneMap entry; None: no entry
		want      cache.ValidationState
		rcode     int
		ede       uint16
	}{
		{"zone unknown", cache.ValidationStateNone, cache.ValidationStateIndeterminate, dns.RcodeSuccess, 0},
		{"zone held Insecure", cache.ValidationStateInsecure, cache.ValidationStateInsecure, dns.RcodeSuccess, 0},
		{"zone held Secure", cache.ValidationStateSecure, cache.ValidationStateBogus, dns.RcodeServerFailure, dns.ExtendedErrorCodeRRSIGsMissing},
	} {
		t.Run(c.name, func(t *testing.T) {
			imr := verdictImr(t, true)
			imr.Options[OptRevalidateNS] = "true"
			d := startRevalDouble(t, imr)
			zone := revalZone("unsigned")
			seedRevalReferral(t, imr, zone)
			if c.zoneState == cache.ValidationStateSecure {
				// The parent's DS for the zone, validated: a secure
				// delegation, so the zone's data is signed.
				ds := newSignerTestKey(t, zone, 257).dnskey.ToDS(dns.SHA256)
				imr.Cache.Set(zone, dns.TypeDS, &cache.CachedRRset{
					Name: zone, RRtype: dns.TypeDS, Rcode: uint8(dns.RcodeSuccess),
					RRset:   &core.RRset{Name: zone, Class: dns.ClassINET, RRtype: dns.TypeDS, RRs: []dns.RR{ds}},
					Context: cache.ContextReferral, State: cache.ValidationStateSecure,
				})
			}
			if c.zoneState != cache.ValidationStateNone {
				imr.Cache.SetZoneState(zone, c.zoneState)
			}

			imr.revalidateReferralNS(context.Background(), zone, revalServerMap(d.port))

			e := imr.Cache.Peek(zone, dns.TypeNS)
			if e == nil || e.RRset == nil || e.Context != cache.ContextAnswer || e.State != c.want || e.EDECode != c.ede {
				t.Fatalf("<%s, NS> after an unsigned answer: %+v; want %s/%s with EDE %d", zone, e,
					cache.CacheContextToString[cache.ContextAnswer], cache.ValidationStateToString[c.want], c.ede)
			}
			if v, err := imr.Cache.ValidateRRsetVerdict(context.Background(), e.RRset); err != nil || v.State != c.want || v.EDECode != c.ede {
				t.Errorf("<%s, NS> validated again: %s with EDE %d (%v), want %s with EDE %d", zone,
					cache.ValidationStateToString[v.State], v.EDECode, err, cache.ValidationStateToString[c.want], c.ede)
			}
			r := new(dns.Msg)
			r.SetQuestion(zone, dns.TypeNS)
			r.SetEdns0(4096, true)
			w := &fakeResponseWriter{}
			imr.serveCachedPositive(context.Background(), w, r, new(dns.Msg), zone, dns.TypeNS, e, &edns0.MsgOptions{RD: true, DO: true})
			if w.msg == nil {
				t.Fatalf("a query for <%s, NS> got no response", zone)
			}
			if w.msg.Rcode != c.rcode || edeOf(w.msg) != c.ede {
				t.Errorf("a query for <%s, NS>: %s with EDE %d, want %s with EDE %d", zone,
					dns.RcodeToString[w.msg.Rcode], edeOf(w.msg), dns.RcodeToString[c.rcode], c.ede)
			}
		})
	}
}

// A lame server's NODATA is no answer: the referral's NS RRset stays, not a
// denial in its place.
func TestRevalidateNSLameNoDataLeavesTheReferral(t *testing.T) {
	imr := revalImr(t)
	d := startRevalDouble(t, imr)
	zone := revalZone("lame")
	seedRevalReferral(t, imr, zone)

	imr.revalidateReferralNS(context.Background(), zone, revalServerMap(d.port))

	e := imr.Cache.Peek(zone, dns.TypeNS)
	if e == nil || e.Context != cache.ContextReferral || e.RRset == nil || len(e.RRset.RRs) != 2 {
		t.Errorf("<%s, NS> after a lame NODATA: %+v; want the referral's NS RRset", zone, e)
	}
}

// An answer that holds another name's NS RRset is no answer for the zone:
// the referral's NS RRset stays, and the other name's records are not cached
// under the zone, nor under their own name.
func TestRevalidateNSAnotherNamesAnswerLeavesTheReferral(t *testing.T) {
	imr := revalImr(t)
	d := startRevalDouble(t, imr)
	zone := revalZone("foreign")
	seedRevalReferral(t, imr, zone)

	imr.revalidateReferralNS(context.Background(), zone, revalServerMap(d.port))

	e := imr.Cache.Peek(zone, dns.TypeNS)
	if e == nil || e.Context != cache.ContextReferral || e.RRset == nil || len(e.RRset.RRs) != 2 {
		t.Fatalf("<%s, NS> after an answer for %s: %+v; want the referral's NS RRset", zone, revalVictim, e)
	}
	for _, rr := range e.RRset.RRs {
		if !strings.EqualFold(rr.Header().Name, zone) {
			t.Errorf("<%s, NS> holds %s", zone, rr)
		}
	}
	if e := imr.Cache.Peek(revalVictim, dns.TypeNS); e != nil {
		t.Errorf("<%s, NS> cached from an answer about %s: %+v", revalVictim, zone, e)
	}
}

// A lame server's referral elsewhere is no answer either: nothing of it is
// cached, not the other zone's NS RRset, nor its glue, nor an address for its
// server.
func TestRevalidateNSLameReferralCachesNothing(t *testing.T) {
	imr := revalImr(t)
	d := startRevalDouble(t, imr)
	zone := revalZone("referral")
	seedRevalReferral(t, imr, zone)
	victimNS := []dns.RR{mustRR(t, revalVictim+" 300 IN NS "+revalVicNS)}
	imr.Cache.Set(revalVictim, dns.TypeNS, &cache.CachedRRset{
		Name: revalVictim, RRtype: dns.TypeNS, Rcode: uint8(dns.RcodeSuccess),
		RRset:   &core.RRset{Name: revalVictim, Class: dns.ClassINET, RRtype: dns.TypeNS, RRs: victimNS},
		Context: cache.ContextAnswer, State: cache.ValidationStateSecure,
	})
	imr.Cache.GetOrCreateAuthServer(revalVicNS).SetAddrs([]string{"192.0.2.1"})

	imr.revalidateReferralNS(context.Background(), zone, revalServerMap(d.port))

	if e := imr.Cache.Peek(zone, dns.TypeNS); e == nil || e.Context != cache.ContextReferral {
		t.Errorf("<%s, NS> after a lame referral: %+v; want the referral's NS RRset", zone, e)
	}
	if e := imr.Cache.Peek(revalVictim, dns.TypeNS); e == nil || e.Context != cache.ContextAnswer || e.State != cache.ValidationStateSecure {
		t.Errorf("<%s, NS> after another zone's lame referral: %+v; want the Secure answer it was", revalVictim, e)
	}
	if e := imr.Cache.Peek(revalVicNS, dns.TypeA); e != nil {
		t.Errorf("<%s, A> cached from a lame referral's glue: %+v", revalVicNS, e)
	}
	if got := imr.Cache.GetOrCreateAuthServer(revalVicNS).GetAddrs(); !slices.Equal(got, []string{"192.0.2.1"}) {
		t.Errorf("%s has %v after a lame referral, want 192.0.2.1 alone", revalVicNS, got)
	}
}

// With verbose and debug off, a revalidation does not dump the NS answer into
// the cache logger: the method it replaced did not either.
func TestRevalidateNSDumpsNoAnswerUnlessVerbose(t *testing.T) {
	imr := revalImr(t)
	imr.Verbose, imr.Debug, imr.Cache.Verbose, imr.Cache.Debug = false, false, false, false
	var buf bytes.Buffer
	imr.Cache.Logger = log.New(&buf, "", 0)
	d := startRevalDouble(t, imr)
	zone := revalZone("signed")
	seedRevalReferral(t, imr, zone)

	imr.revalidateReferralNS(context.Background(), zone, revalServerMap(d.port))

	if e := imr.Cache.Peek(zone, dns.TypeNS); e == nil || e.Context != cache.ContextAnswer {
		t.Fatalf("<%s, NS> not cached as an answer: %+v", zone, e)
	}
	if out := buf.String(); strings.Contains(out, "stuff in Answer section") {
		t.Errorf("with verbose and debug off, the NS answer is dumped to the cache logger:\n%s", out)
	}
}

// Nothing is cached before the verdict: while the NS RRset is being validated
// (here, its signer's DNSKEY being fetched) the cache still holds the
// referral's, not the unvalidated answer as though it were one.
func TestRevalidateNSCachesNothingBeforeTheVerdict(t *testing.T) {
	imr := revalImr(t)
	d := startRevalDouble(t, imr)
	zone := revalZone("window")
	seedRevalReferral(t, imr, zone)
	// The DNSKEY is fetched from the zone's servers, through the iterative
	// path, which dials the address with the Do53 client's port.
	p := strconv.Itoa(d.port)
	imr.Cache.DNSClient[core.TransportDo53] = core.NewDNSClient(core.TransportDo53, p, nil)
	imr.Cache.DNSClient[core.TransportDo53TCP] = core.NewDNSClient(core.TransportDo53TCP, p, nil)
	ns := cache.NewAuthServer(revalNS1)
	ns.SetAddrs([]string{"127.0.0.1"})
	imr.Cache.ServerMap.Set(zone, map[string]*cache.AuthServer{cache.ServerKey(revalNS1): ns})

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	imr.revalidateReferralNS(ctx, zone, revalServerMap(d.port))

	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.sawV {
		t.Fatalf("the signer's DNSKEY was never asked for; the test did not reach validation")
	}
	if e := d.duringV; e == nil || e.Context != cache.ContextReferral {
		t.Errorf("<%s, NS> during validation: %+v; want the referral's NS RRset", zone, e)
	}
}

// At most maxNSRevalidateServers addresses are asked.
func TestRevalidateNSAsksAtMostMaxServers(t *testing.T) {
	imr := revalImr(t)
	var ports []int
	var doubles []*revalDouble
	for i := 0; i < maxNSRevalidateServers+2; i++ {
		d := startRevalDouble(t, imr)
		doubles = append(doubles, d)
		ports = append(ports, d.port)
	}
	zone := revalZone("refused")
	seedRevalReferral(t, imr, zone)

	imr.revalidateReferralNS(context.Background(), zone, revalServerMap(ports...))

	var asked int32
	for _, d := range doubles {
		asked += d.asked.Load()
	}
	if asked != maxNSRevalidateServers {
		t.Errorf("%d servers asked, want %d", asked, maxNSRevalidateServers)
	}
	if e := imr.Cache.Peek(zone, dns.TypeNS); e == nil || e.Context != cache.ContextReferral {
		t.Errorf("<%s, NS> after no answer: %+v; want the referral's NS RRset", zone, e)
	}
}

// startLameDouble answers every question with what lame makes of the reply,
// and counts the questions.
func startLameDouble(t *testing.T, lame func(m *dns.Msg)) (int, *atomic.Int32) {
	t.Helper()
	var asked atomic.Int32
	port := startRefDouble(t, net.IPv4(127, 0, 0, 1), 0, func(w dns.ResponseWriter, r *dns.Msg) {
		asked.Add(1)
		m := new(dns.Msg)
		m.SetReply(r)
		lame(m)
		_ = w.WriteMsg(m)
	})
	return port, &asked
}

// A lame server's reply is no answer, and the next address is asked. Handed
// every address at once, AuthDNSQuery ended at the first NOERROR without an
// answer, and the good server behind a lame one was never asked: the referral
// stayed, decided by the order the addresses came in.
func TestRevalidateNSTriesTheNextServerAfterALameReply(t *testing.T) {
	for _, c := range []struct {
		name string
		aa   bool
		ns   []dns.RR
	}{
		{"upward referral", false, []dns.RR{mustRR(t, ". 518400 IN NS a.root-servers.net.")}},
		{"empty NOERROR", false, nil},
		{"parent SOA NODATA", true, []dns.RR{mustRR(t, revalParent+" 60 IN SOA ns."+revalParent+" hostmaster."+revalParent+" 1 3600 600 86400 60")}},
	} {
		t.Run(c.name, func(t *testing.T) {
			imr := revalImr(t)
			good := startRevalDouble(t, imr)
			lamePort, lameAsked := startLameDouble(t, func(m *dns.Msg) { m.Authoritative, m.Ns = c.aa, c.ns })
			zone := revalZone("unsigned")
			seedRevalReferral(t, imr, zone)
			// One server, the lame address first: the order is the one the
			// addresses are asked in.
			srv := cache.NewAuthServer(revalNS1)
			revalAddrs(srv, lamePort, good.port)

			imr.revalidateReferralNS(context.Background(), zone, map[string]*cache.AuthServer{cache.ServerKey(revalNS1): srv})

			e := imr.Cache.Peek(zone, dns.TypeNS)
			if e == nil || e.Context != cache.ContextAnswer || e.State != revalUnsignedState {
				t.Errorf("<%s, NS> after a lame reply and a good one: %+v; want the answer, %s", zone, e,
					cache.ValidationStateToString[revalUnsignedState])
			}
			if n := lameAsked.Load(); n != 1 {
				t.Errorf("the lame server was asked %d times, want 1", n)
			}
			if n := good.asked.Load(); n != 1 {
				t.Errorf("the good server was asked %d times, want 1", n)
			}
		})
	}
}

// The first address that answers ends the run: a lame address after it is not
// asked, and cannot take the place of the answer already received.
func TestRevalidateNSStopsAtTheFirstAnswer(t *testing.T) {
	imr := revalImr(t)
	good := startRevalDouble(t, imr)
	lamePort, lameAsked := startLameDouble(t, func(m *dns.Msg) { m.Authoritative, m.Ns = false, nil })
	zone := revalZone("unsigned")
	seedRevalReferral(t, imr, zone)
	srv := cache.NewAuthServer(revalNS1)
	revalAddrs(srv, good.port, lamePort)

	imr.revalidateReferralNS(context.Background(), zone, map[string]*cache.AuthServer{cache.ServerKey(revalNS1): srv})

	e := imr.Cache.Peek(zone, dns.TypeNS)
	if e == nil || e.Context != cache.ContextAnswer || e.State != revalUnsignedState {
		t.Errorf("<%s, NS> after a good reply: %+v; want the answer, %s", zone, e,
			cache.ValidationStateToString[revalUnsignedState])
	}
	if n := good.asked.Load(); n != 1 {
		t.Errorf("the good server was asked %d times, want 1", n)
	}
	if n := lameAsked.Load(); n != 0 {
		t.Errorf("the lame server after it was asked %d times, want 0", n)
	}
}

// revalNotAnswers are replies that hold the zone's NS RRset, with the right
// name, class and type, but are not an authoritative NOERROR. A server that
// does not set AA is not speaking for the zone: its NS RRset, unsigned, was
// cached as the zone's answer with no signature to check it by. An error
// rcode says the server did not answer, whatever its answer section holds:
// the RRset was cached as an answer with that rcode.
var revalNotAnswers = []struct {
	name  string
	aa    bool
	rcode int
}{
	{"AA clear", false, dns.RcodeSuccess},
	{"SERVFAIL", true, dns.RcodeServerFailure},
	{"NXDOMAIN", true, dns.RcodeNameError},
}

// startNotAnswerDouble answers every question with zone's NS RRset, one
// record (revalNSRRs has two), AA set as aa says, and rcode.
func startNotAnswerDouble(t *testing.T, zone string, aa bool, rcode int) (int, *atomic.Int32) {
	rrs := []dns.RR{mustRR(t, zone+" 300 IN NS ns9.out.test.")}
	return startLameDouble(t, func(m *dns.Msg) {
		m.Authoritative, m.Rcode, m.Answer = aa, rcode, rrs
	})
}

// A reply that is not an authoritative NOERROR is no answer, though it holds
// the zone's NS RRset: the referral's NS RRset stays.
func TestRevalidateNSNonAuthoritativeAnswerLeavesTheReferral(t *testing.T) {
	for _, c := range revalNotAnswers {
		t.Run(c.name, func(t *testing.T) {
			imr := revalImr(t)
			zone := revalZone("unsigned")
			port, asked := startNotAnswerDouble(t, zone, c.aa, c.rcode)
			seedRevalReferral(t, imr, zone)

			imr.revalidateReferralNS(context.Background(), zone, revalServerMap(port))

			if n := asked.Load(); n != 1 {
				t.Fatalf("the server was asked %d times, want 1", n)
			}
			e := imr.Cache.Peek(zone, dns.TypeNS)
			if e == nil || e.Context != cache.ContextReferral || e.RRset == nil || len(e.RRset.RRs) != 2 {
				t.Errorf("<%s, NS> after a reply with AA %t, rcode %s: %+v; want the referral's NS RRset",
					zone, c.aa, dns.RcodeToString[c.rcode], e)
			}
		})
	}
}

// A reply that is not an authoritative NOERROR moves on to the next address,
// and the answer cached is the next server's, not the one before it.
func TestRevalidateNSTriesTheNextServerAfterANonAuthoritativeAnswer(t *testing.T) {
	for _, c := range revalNotAnswers {
		t.Run(c.name, func(t *testing.T) {
			imr := revalImr(t)
			good := startRevalDouble(t, imr)
			zone := revalZone("unsigned")
			badPort, badAsked := startNotAnswerDouble(t, zone, c.aa, c.rcode)
			seedRevalReferral(t, imr, zone)
			srv := cache.NewAuthServer(revalNS1)
			revalAddrs(srv, badPort, good.port)

			imr.revalidateReferralNS(context.Background(), zone, map[string]*cache.AuthServer{cache.ServerKey(revalNS1): srv})

			e := imr.Cache.Peek(zone, dns.TypeNS)
			if e == nil || e.RRset == nil || e.Context != cache.ContextAnswer || e.State != revalUnsignedState ||
				e.Rcode != uint8(dns.RcodeSuccess) || len(e.RRset.RRs) != 2 {
				t.Errorf("<%s, NS> after a reply with AA %t, rcode %s and a good one: %+v; want the good server's answer, NOERROR, %s",
					zone, c.aa, dns.RcodeToString[c.rcode], e, cache.ValidationStateToString[revalUnsignedState])
			}
			if n := badAsked.Load(); n != 1 {
				t.Errorf("the first server was asked %d times, want 1", n)
			}
			if n := good.asked.Load(); n != 1 {
				t.Errorf("the good server was asked %d times, want 1", n)
			}
		})
	}
}

// An answer cached while the NS RRset is fetched, a foreground query's with
// its own verdict, stays: the revalidation's answer is no fresher, and must
// not put its verdict in place of the foreground's. An answer that has
// expired by then is replaced. Set overwrote whatever had been stored since
// the check made before the fetch.
func TestRevalidateNSKeepsAnAnswerCachedDuringTheFetch(t *testing.T) {
	for _, c := range []struct {
		name    string
		expired bool
	}{
		{"live answer", false},
		{"expired answer", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			imr := revalImr(t)
			zone := revalZone("unsigned")
			marker := []dns.RR{mustRR(t, zone+" 300 IN NS ns9.out.test.")}
			answer := revalNSRRs(t, zone)
			port := startRefDouble(t, net.IPv4(127, 0, 0, 1), 0, func(w dns.ResponseWriter, r *dns.Msg) {
				// The foreground's answer is stored before the reply is
				// sent: it lands while the revalidation waits for it.
				imr.Cache.Set(zone, dns.TypeNS, &cache.CachedRRset{
					Name: zone, RRtype: dns.TypeNS, Rcode: uint8(dns.RcodeSuccess),
					RRset:   &core.RRset{Name: zone, Class: dns.ClassINET, RRtype: dns.TypeNS, RRs: marker},
					Context: cache.ContextAnswer, State: cache.ValidationStateSecure,
				})
				if c.expired {
					// Set computes the expiry from the TTLs; the entry is
					// written again through the raw key to expire it.
					e := imr.Cache.Peek(zone, dns.TypeNS)
					e.Expiration = cache.Now().Add(-time.Minute)
					imr.Cache.RRsets.Set(fmt.Sprintf("%s::%d", core.CanonicalizeName(zone), dns.TypeNS), *e)
				}
				m := new(dns.Msg)
				m.SetReply(r)
				m.Authoritative = true
				m.Answer = answer
				_ = w.WriteMsg(m)
			})
			seedRevalReferral(t, imr, zone)

			imr.revalidateReferralNS(context.Background(), zone, revalServerMap(port))

			e := imr.Cache.Peek(zone, dns.TypeNS)
			if e == nil || e.RRset == nil {
				t.Fatalf("<%s, NS> not cached", zone)
			}
			isMarker := len(e.RRset.RRs) == 1 && e.State == cache.ValidationStateSecure
			if c.expired {
				if isMarker || e.Context != cache.ContextAnswer || len(e.RRset.RRs) != 2 {
					t.Errorf("<%s, NS> after the fetch, the answer stored meanwhile expired: %+v; want the fetched answer", zone, e)
				}
				return
			}
			if !isMarker || e.Context != cache.ContextAnswer {
				t.Errorf("<%s, NS> after the fetch: %+v; want the Secure answer stored meanwhile", zone, e)
			}
		})
	}
}

// The server addresses are read under the server's lock: glue and address
// lookups add to a shared server while a revalidation reads it. Run with -race.
func TestRevalidateNSReadsAddrsLocked(t *testing.T) {
	srv := cache.NewAuthServer(revalNS1)
	sm := map[string]*cache.AuthServer{cache.ServerKey(revalNS1): srv}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 2000; i++ {
			srv.AddAddr(fmt.Sprintf("192.0.2.%d", i%250+1))
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 2000; i++ {
			_ = collectServerAddressesForRevalidation(sm, true)
		}
	}()
	wg.Wait()
}
