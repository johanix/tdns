/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */
package imr

import (
	"context"
	"errors"
	"net"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/johanix/tdns/v2/cache"
	"github.com/johanix/tdns/v2/core"
	"github.com/johanix/tdns/v2/edns0"
	"github.com/miekg/dns"
)

// When every server of a zone is in backoff, a query goes to the one whose
// backoff ends first instead of to none (#1217).

const (
	probeZone  = "probe.test."
	probeQname = "www.probe.test."
)

// probeBackoffPolicy is a known backoff policy for these tests, without jitter.
func probeBackoffPolicy(t *testing.T) {
	t.Helper()
	restoreProcessWideTuning(t)
	cache.SetBackoffPolicy(cache.BackoffPolicy{FirstFailure: time.Minute, MaxFailure: time.Hour, Multiplier: 3,
		RoutingFailure: time.Hour, LameDelegation: 5 * time.Minute})
}

// probeImr is a resolver whose zone probe.test. has the servers nsnames, on
// 127.0.0.1, where a double on port answers for them (or nothing does). The
// clients time out after 300ms and do not fall back to TCP.
func probeImr(t *testing.T, port int, nsnames ...string) (*Imr, map[string]*cache.AuthServer) {
	t.Helper()
	imr := newTestImr(t)
	p := strconv.Itoa(port)
	for _, tr := range []core.Transport{core.TransportDo53, core.TransportDo53TCP} {
		imr.Cache.DNSClient[tr] = core.NewDNSClient(tr, p, nil, core.WithTimeout(300*time.Millisecond), core.WithDisableFallback())
	}
	servers := map[string]*cache.AuthServer{}
	for _, nsname := range nsnames {
		srv := imr.Cache.GetOrCreateAuthServer(nsname)
		srv.SetAddrs([]string{"127.0.0.1"})
		servers[cache.ServerKey(nsname)] = srv
	}
	imr.Cache.ServerMap.Set(probeZone, servers)
	return imr, servers
}

// backoffOf is the backoff state of srv's address over Do53.
func backoffOf(t *testing.T, srv *cache.AuthServer, addr string) cache.AddressBackoff {
	t.Helper()
	b := srv.SnapshotAddressBackoffs(time.Now())[cache.AddrXport{Addr: addr, Transport: core.TransportDo53}]
	if b == nil {
		return cache.AddressBackoff{}
	}
	return *b
}

// The zone's only server refused one query, at start-up, before it was up,
// and is in backoff. It answers now. The next query is sent to it, answered,
// and the answer clears the backoff. Nothing was sent before.
func TestAQueryIsSentWhenEveryServerIsInBackoff(t *testing.T) {
	probeBackoffPolicy(t)
	const nsname = "ns.probe.test."
	var asked atomic.Int32
	port := startRefDouble(t, net.IPv4(127, 0, 0, 1), 0, func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		m.Authoritative = true
		if q := r.Question[0]; dns.CanonicalName(q.Name) == probeQname && q.Qtype == dns.TypeA {
			asked.Add(1)
			m.Answer = append(m.Answer, mustRR(t, probeQname+" 300 IN A 192.0.2.80"))
		} else {
			m.Ns = append(m.Ns, mustRR(t, probeZone+" 300 IN SOA "+nsname+" hostmaster."+probeZone+" 1 7200 1800 604800 300"))
		}
		_ = w.WriteMsg(m)
	})
	imr, servers := probeImr(t, port, nsname)
	srv := servers[cache.ServerKey(nsname)]
	srv.RecordAddressFailure("127.0.0.1", core.TransportDo53, errors.New("read udp: read: connection refused"))

	rrset, _, _, _, err := imr.IterativeDNSQuery(context.Background(), probeQname, dns.TypeA, nil, false, edns0.PrivacyNone)
	if err != nil || rrset == nil || len(rrset.RRs) != 1 || asked.Load() != 1 {
		t.Fatalf("IterativeDNSQuery: %v, %v (the server was asked %d times); want the server asked once and its answer",
			rrset, err, asked.Load())
	}
	if !srv.IsAddrXportAvailable("127.0.0.1", core.TransportDo53) {
		t.Error("the server answered, and is still in backoff")
	}
}

// A probe that fails leaves the backoff as it was: not longer, and not
// counted again (#913, #946). Nor is a query that is not sent because the
// address is in backoff, as the next one is not: the probe of the address
// holds for a while, so a burst of queries sends one.
func TestAFailedProbeLeavesTheBackoffAsItWas(t *testing.T) {
	probeBackoffPolicy(t)
	const nsname = "ns.probe.test."
	var asked atomic.Int32
	port := startRefDouble(t, net.IPv4(127, 0, 0, 1), 0, func(w dns.ResponseWriter, r *dns.Msg) {
		asked.Add(1) // and no answer
	})
	imr, servers := probeImr(t, port, nsname)
	srv := servers[cache.ServerKey(nsname)]
	srv.RecordAddressFailure("127.0.0.1", core.TransportDo53, errors.New("read udp: i/o timeout"))
	before := backoffOf(t, srv, "127.0.0.1")
	if before.FailureCount != 1 {
		t.Fatalf("setup: failure count %d, want 1", before.FailureCount)
	}

	for i, wantAsked := range []int32{1, 1} {
		_, _, _, _, err := imr.IterativeDNSQuery(context.Background(), probeQname, dns.TypeA, nil, false, edns0.PrivacyNone)
		if err == nil {
			t.Fatalf("query %d: no error from a server that does not answer", i+1)
		}
		if got := asked.Load(); got != wantAsked {
			t.Errorf("after query %d the server was asked %d times, want %d", i+1, got, wantAsked)
		}
		after := backoffOf(t, srv, "127.0.0.1")
		if after.FailureCount != before.FailureCount || !after.NextTry.Equal(before.NextTry) {
			t.Errorf("after query %d the backoff is %d failures until %s; want it as it was, %d until %s",
				i+1, after.FailureCount, after.NextTry, before.FailureCount, before.NextTry)
		}
	}
}

// probeZoneOf is the resolver's zone probe.test., made if it is not there.
func probeZoneOf(t *testing.T, imr *Imr) *cache.Zone {
	t.Helper()
	zone, ok := imr.Cache.ZoneMap.Get(probeZone)
	if !ok {
		zone = &cache.Zone{ZoneName: probeZone}
		imr.Cache.ZoneMap.Set(probeZone, zone)
	}
	return zone
}

// The probe goes to the address whose backoff ends first; another query, while
// that probe holds, to the one that ends next; with every one claimed, none.
// A zone's backoff on the ordinary schedule, a SERVFAIL's, is probed as a
// server backoff is. An address held back as lame for the zone is not probed.
func TestTheBackoffProbeGoesToTheBackoffThatEndsFirst(t *testing.T) {
	probeBackoffPolicy(t)
	imr, servers := probeImr(t, 53, "ns1.probe.test.", "ns2.probe.test.", "ns3.probe.test.", "ns4.probe.test.", "ns5.probe.test.")
	ns1, ns2, ns3 := servers["ns1.probe.test."], servers["ns2.probe.test."], servers["ns3.probe.test."]
	ns4, ns5 := servers["ns4.probe.test."], servers["ns5.probe.test."]
	ns1.SetAddrs([]string{"192.0.2.1"})
	ns2.SetAddrs([]string{"192.0.2.2"})
	ns3.SetAddrs([]string{"192.0.2.3"})
	ns4.SetAddrs([]string{"192.0.2.4"})
	ns5.SetAddrs([]string{"192.0.2.5"})
	timeout := errors.New("i/o timeout")
	// ns1 has failed twice (three minutes), ns2 once (one minute), ns3 once
	// but is lame for the zone too. ns4 is only lame for the zone, and ns5
	// answered the zone's query SERVFAIL once (one minute, from after ns2's).
	ns1.RecordAddressFailure("192.0.2.1", core.TransportDo53, timeout)
	ns1.RecordAddressFailure("192.0.2.1", core.TransportDo53, timeout)
	ns2.RecordAddressFailure("192.0.2.2", core.TransportDo53, timeout)
	ns3.RecordAddressFailure("192.0.2.3", core.TransportDo53, timeout)
	zone := probeZoneOf(t, imr)
	zone.RecordZoneEndpointFailureForRcode("192.0.2.3", 0, core.TransportDo53, dns.RcodeRefused, false)
	zone.RecordZoneEndpointFailureForRcode("192.0.2.4", 0, core.TransportDo53, dns.RcodeNotAuth, false)
	time.Sleep(5 * time.Millisecond)
	zone.RecordZoneEndpointFailureForRcode("192.0.2.5", 0, core.TransportDo53, dns.RcodeServerFailure, false)

	if _, _, tuples := imr.prioritizeServers(probeQname, dns.TypeA, servers, edns0.PrivacyNone); len(tuples) != 0 {
		t.Fatalf("setup: %d tuples usable, want none", len(tuples))
	}
	var probed []string
	for range 5 {
		_, _, tuples := imr.selectOrProbe(context.Background(), probeQname, dns.TypeA, servers, edns0.PrivacyNone)
		switch {
		case len(tuples) > 1:
			t.Fatalf("%d tuples, want at most the one probe", len(tuples))
		case len(tuples) == 1:
			if tuples[0].backoffProbe == nil || tuples[0].Transport != core.TransportDo53 {
				t.Errorf("tuple %+v is not a Do53 backoff probe", tuples[0])
			}
			probed = append(probed, tuples[0].Addr)
		}
	}
	if want := []string{"192.0.2.2", "192.0.2.5", "192.0.2.1"}; !slices.Equal(probed, want) {
		t.Errorf("probed %v, want %v: the backoff that ends first, then the next, and not the lame ones", probed, want)
	}
}

// answerProbeA is a double's handler that answers probeQname's A, counting the
// queries in asked, and anything else with the zone's SOA.
func answerProbeA(t *testing.T, asked *atomic.Int32) dns.HandlerFunc {
	return func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		m.Authoritative = true
		if q := r.Question[0]; dns.CanonicalName(q.Name) == probeQname && q.Qtype == dns.TypeA {
			asked.Add(1)
			m.Answer = append(m.Answer, mustRR(t, probeQname+" 300 IN A 192.0.2.80"))
		} else {
			m.Ns = append(m.Ns, mustRR(t, probeZone+" 300 IN SOA ns.probe.test. hostmaster."+probeZone+" 1 7200 1800 604800 300"))
		}
		_ = w.WriteMsg(m)
	}
}

// The zone's only server answered SERVFAIL once, while it loaded the zone,
// and the zone holds it back on the ordinary schedule; the server itself is
// not in backoff. It answers now. The next query is sent to it, and the
// answer clears the zone's backoff.
func TestAQueryIsSentWhenTheZoneHoldsItsOnlyServerBack(t *testing.T) {
	probeBackoffPolicy(t)
	const nsname = "ns.probe.test."
	var asked atomic.Int32
	port := startRefDouble(t, net.IPv4(127, 0, 0, 1), 0, answerProbeA(t, &asked))
	imr, _ := probeImr(t, port, nsname)
	zone := probeZoneOf(t, imr)
	zone.RecordZoneEndpointFailureForRcode("127.0.0.1", 0, core.TransportDo53, dns.RcodeServerFailure, false)

	rrset, _, _, _, err := imr.IterativeDNSQuery(context.Background(), probeQname, dns.TypeA, nil, false, edns0.PrivacyNone)
	if err != nil || rrset == nil || len(rrset.RRs) != 1 || asked.Load() != 1 {
		t.Fatalf("IterativeDNSQuery: %v, %v (the server was asked %d times); want the server asked once and its answer",
			rrset, err, asked.Load())
	}
	if !zone.IsZoneEndpointAvailable("127.0.0.1", 0, core.TransportDo53) {
		t.Error("the server answered, and the zone still holds it back")
	}
}

// A probe answered SERVFAIL leaves the zone's backoff as it was, as a probe
// that gets no answer leaves the server's: not longer, and not counted
// again. And the next query, while the probe holds, sends nothing.
func TestAProbeAnsweredServfailLeavesTheZoneBackoffAsItWas(t *testing.T) {
	probeBackoffPolicy(t)
	const nsname = "ns.probe.test."
	var asked atomic.Int32
	port := startRefDouble(t, net.IPv4(127, 0, 0, 1), 0, func(w dns.ResponseWriter, r *dns.Msg) {
		asked.Add(1)
		m := new(dns.Msg)
		m.SetRcode(r, dns.RcodeServerFailure)
		_ = w.WriteMsg(m)
	})
	imr, servers := probeImr(t, port, nsname)
	zone := probeZoneOf(t, imr)
	zone.RecordZoneEndpointFailureForRcode("127.0.0.1", 0, core.TransportDo53, dns.RcodeServerFailure, false)
	key := cache.AddrXport{Addr: "127.0.0.1", Transport: core.TransportDo53}
	before := *zone.SnapshotAddressBackoffs(time.Now())[key]

	for i := range 2 {
		if _, _, _, _, err := imr.IterativeDNSQuery(context.Background(), probeQname, dns.TypeA, nil, false, edns0.PrivacyNone); err == nil {
			t.Fatalf("query %d: no error from a server that answers SERVFAIL", i+1)
		}
		if got := asked.Load(); got != 1 {
			t.Errorf("after query %d the server was asked %d times, want once", i+1, got)
		}
		after := zone.SnapshotAddressBackoffs(time.Now())[key]
		if after == nil || after.FailureCount != before.FailureCount || !after.NextTry.Equal(before.NextTry) {
			t.Errorf("after query %d the zone's backoff is %+v; want it as it was, %+v", i+1, after, before)
		}
	}
	if srv := servers[cache.ServerKey(nsname)]; !srv.IsAddrXportAvailable("127.0.0.1", core.TransportDo53) {
		t.Error("the server answered the probe, and is in server backoff")
	}
}

// With no zone known for the query, an rcode on the ordinary schedule is
// booked on the server's own backoff. A probe answered with one, SERVFAIL,
// REFUSED or NOTAUTH, leaves that backoff as it was: the answer used to clear
// it as a successful probe does, and as the probe's rcode is not booked, the
// next query went out as ordinary traffic and booked the first step of the
// schedule again (CodeRabbit on #1239).
func TestAProbeAnsweredServfailWithNoZoneLeavesTheServerBackoffAsItWas(t *testing.T) {
	for _, rcode := range []int{dns.RcodeServerFailure, dns.RcodeRefused, dns.RcodeNotAuth} {
		t.Run(dns.RcodeToString[rcode], func(t *testing.T) {
			probeBackoffPolicy(t)
			const nsname = "ns.probe.test."
			var asked atomic.Int32
			port := startRefDouble(t, net.IPv4(127, 0, 0, 1), 0, func(w dns.ResponseWriter, r *dns.Msg) {
				asked.Add(1)
				m := new(dns.Msg)
				m.SetRcode(r, rcode)
				_ = w.WriteMsg(m)
			})
			imr, servers := probeImr(t, port, nsname)
			if _, ok := imr.Cache.ZoneMap.Get(probeZone); ok {
				t.Fatal("setup: the zone is known")
			}
			srv := servers[cache.ServerKey(nsname)]
			srv.RecordAddressFailureForRcode("127.0.0.1", core.TransportDo53, uint8(rcode))
			srv.RecordAddressFailureForRcode("127.0.0.1", core.TransportDo53, uint8(rcode))
			before := backoffOf(t, srv, "127.0.0.1")

			for i := range 2 {
				if _, _, _, _, err := imr.IterativeDNSQuery(context.Background(), probeQname, dns.TypeA, nil, false, edns0.PrivacyNone); err == nil {
					t.Fatalf("query %d: no error from a server that answers %s", i+1, dns.RcodeToString[rcode])
				}
				if got := asked.Load(); got != 1 {
					t.Errorf("after query %d the server was asked %d times, want once", i+1, got)
				}
				after := backoffOf(t, srv, "127.0.0.1")
				if after.FailureCount != before.FailureCount || !after.NextTry.Equal(before.NextTry) {
					t.Errorf("after query %d the server backoff is %d failures until %s; want it as it was, %d until %s",
						i+1, after.FailureCount, after.NextTry, before.FailureCount, before.NextTry)
				}
			}
		})
	}
}

// tryServer keeps the server backoff for an rcode on the ordinary schedule
// (probeAnswerKeepsBackoff): with no zone SERVFAIL, REFUSED and NOTAUTH, and
// with a zone SERVFAIL, whose server backoff it clears only once it has
// booked it on the zone. REFUSED and NOTAUTH are lame with a zone, and NOTIMP
// always is: booked, and any other answer clears the server backoff.
func TestProbeAnswerKeepsBackoff(t *testing.T) {
	zone := &cache.Zone{ZoneName: probeZone}
	for _, tc := range []struct {
		rcode int
		zone  *cache.Zone
		want  bool
	}{
		{dns.RcodeServerFailure, nil, true},
		{dns.RcodeRefused, nil, true},
		{dns.RcodeNotAuth, nil, true},
		{dns.RcodeNotImplemented, nil, false},
		{dns.RcodeSuccess, nil, false},
		{dns.RcodeNameError, nil, false},
		{dns.RcodeServerFailure, zone, true},
		{dns.RcodeRefused, zone, false},
		{dns.RcodeNotAuth, zone, false},
		{dns.RcodeSuccess, zone, false},
	} {
		if got := probeAnswerKeepsBackoff(tc.rcode, tc.zone); got != tc.want {
			t.Errorf("probeAnswerKeepsBackoff(%s, zone %v) = %v, want %v", dns.RcodeToString[tc.rcode], tc.zone != nil, got, tc.want)
		}
	}
}

// The zone is known, and its backoff does not hold the endpoint back; the
// server's, for a query that got no answer, does. A probe answered SERVFAIL
// left the zone's backoff as it was, there being none, and cleared the
// server's: nothing held the endpoint back any longer, and the next query
// went out as ordinary traffic (CodeRabbit on #1239). The server backoff is
// still cleared, the server having answered, and the SERVFAIL is booked on
// the zone, whose next probe of the endpoint waits as after any probe: the
// next query sends nothing. With the zone's backoff holding the endpoint
// too, the probe's answer clears the server backoff and leaves the zone's as
// it was.
func TestAProbeAnsweredServfailIsBookedOnTheZoneWhenOnlyTheServerHeldIt(t *testing.T) {
	for _, zoneToo := range []bool{false, true} {
		t.Run(map[bool]string{false: "server backoff", true: "server and zone backoff"}[zoneToo], func(t *testing.T) {
			probeBackoffPolicy(t)
			const nsname = "ns.probe.test."
			var asked atomic.Int32
			port := startRefDouble(t, net.IPv4(127, 0, 0, 1), 0, func(w dns.ResponseWriter, r *dns.Msg) {
				asked.Add(1)
				m := new(dns.Msg)
				m.SetRcode(r, dns.RcodeServerFailure)
				_ = w.WriteMsg(m)
			})
			imr, servers := probeImr(t, port, nsname)
			zone := probeZoneOf(t, imr)
			srv := servers[cache.ServerKey(nsname)]
			srv.RecordAddressFailure("127.0.0.1", core.TransportDo53, errors.New("read udp: i/o timeout"))
			if zoneToo {
				zone.RecordZoneEndpointFailureForRcode("127.0.0.1", 0, core.TransportDo53, dns.RcodeServerFailure, false)
			}
			key := cache.AddrXport{Addr: "127.0.0.1", Transport: core.TransportDo53}
			zoneBefore := zone.SnapshotAddressBackoffs(time.Now())[key]

			var zoneFirst *cache.AddressBackoff
			for i := range 2 {
				if _, _, _, _, err := imr.IterativeDNSQuery(context.Background(), probeQname, dns.TypeA, nil, false, edns0.PrivacyNone); err == nil {
					t.Fatalf("query %d: no error from a server that answers SERVFAIL", i+1)
				}
				if got := asked.Load(); got != 1 {
					t.Errorf("after query %d the server was asked %d times, want once", i+1, got)
				}
				if i == 0 {
					zoneFirst = zone.SnapshotAddressBackoffs(time.Now())[key]
				}
			}
			if !srv.IsAddrXportAvailable("127.0.0.1", core.TransportDo53) {
				t.Error("the server answered the probe, and is still in server backoff")
			}
			zoneAfter := zone.SnapshotAddressBackoffs(time.Now())[key]
			if zoneToo {
				if zoneAfter == nil || zoneAfter.FailureCount != zoneBefore.FailureCount || !zoneAfter.NextTry.Equal(zoneBefore.NextTry) {
					t.Errorf("the zone's backoff is %+v; want it as it was, %+v", zoneAfter, zoneBefore)
				}
				return
			}
			if zoneFirst == nil || zoneFirst.FailureCount != 1 || !zoneFirst.NextTry.After(time.Now()) {
				t.Fatalf("after the probe the zone's backoff is %+v; want the SERVFAIL booked, once", zoneFirst)
			}
			if zoneAfter == nil || zoneAfter.FailureCount != zoneFirst.FailureCount || !zoneAfter.NextTry.Equal(zoneFirst.NextTry) {
				t.Errorf("after the next query the zone's backoff is %+v; want it as the probe left it, %+v", zoneAfter, zoneFirst)
			}
		})
	}
}

// The probe's SERVFAIL is booked on the zone, with the zone's next probe
// claimed, before the server backoff is cleared. A query that comes in after
// the answer, here one sent from a response hook, finds the endpoint held
// back and its probe claimed, and sends nothing. Cleared first, by tryServer,
// the server backoff left the endpoint held back by neither backoff until
// the booking, which askServers made after the hooks, and such a query was
// sent as ordinary traffic (CodeRabbit on #1239).
func TestAProbeAnsweredServfailHandsTheEndpointToTheZoneWithNoGap(t *testing.T) {
	probeBackoffPolicy(t)
	const nsname = "ns.probe.test."
	var asked atomic.Int32
	port := startRefDouble(t, net.IPv4(127, 0, 0, 1), 0, func(w dns.ResponseWriter, r *dns.Msg) {
		asked.Add(1)
		m := new(dns.Msg)
		m.SetRcode(r, dns.RcodeServerFailure)
		_ = w.WriteMsg(m)
	})
	imr, servers := probeImr(t, port, nsname)
	zone := probeZoneOf(t, imr)
	srv := servers[cache.ServerKey(nsname)]
	srv.RecordAddressFailure("127.0.0.1", core.TransportDo53, errors.New("read udp: i/o timeout"))

	// The hook registry is a package global with no unregister.
	globalImrResponseHooksMutex.Lock()
	saved := globalImrResponseHooks
	globalImrResponseHooksMutex.Unlock()
	t.Cleanup(func() {
		globalImrResponseHooksMutex.Lock()
		globalImrResponseHooks = saved
		globalImrResponseHooksMutex.Unlock()
	})
	var hooked atomic.Bool
	var betweenErr error
	betweenRan := false
	if err := RegisterResponseHook(func(_ context.Context, qname string, _ uint16, _, _ string, _ core.Transport, _ *dns.Msg, rcode int) {
		if qname != probeQname || rcode != dns.RcodeServerFailure || !hooked.CompareAndSwap(false, true) {
			return
		}
		_, _, _, _, betweenErr = imr.IterativeDNSQuery(context.Background(), probeQname, dns.TypeA, nil, false, edns0.PrivacyNone)
		betweenRan = true
	}); err != nil {
		t.Fatal(err)
	}

	if _, _, _, _, err := imr.IterativeDNSQuery(context.Background(), probeQname, dns.TypeA, nil, false, edns0.PrivacyNone); err == nil {
		t.Fatal("no error from a server that answers SERVFAIL")
	}
	if !betweenRan {
		t.Fatal("setup: the response hook sent no query")
	}
	if got := asked.Load(); got != 1 {
		t.Errorf("the server was asked %d times, want once: the query between the probe's answer and its booking was sent", got)
	}
	if betweenErr == nil {
		t.Error("the query between the probe's answer and its booking got an answer")
	}
	key := cache.AddrXport{Addr: "127.0.0.1", Transport: core.TransportDo53}
	if b := zone.SnapshotAddressBackoffs(time.Now())[key]; b == nil || b.FailureCount != 1 {
		t.Errorf("the zone's backoff is %+v; want the probe's SERVFAIL booked, once", b)
	}
	if !srv.IsAddrXportAvailable("127.0.0.1", core.TransportDo53) {
		t.Error("the server answered the probe, and is still in server backoff")
	}
}

// A probe answered with lameness (REFUSED or NOTAUTH for a zone, NOTIMP with
// or without one) is booked before the server backoff is cleared, as a
// SERVFAIL is. A query that comes in after the answer, here one sent from a
// response hook, finds the endpoint held back as lame and sends nothing.
// Before the fix, tryServer cleared the server backoff first, and askServers
// booked the lameness only after the hooks. Until then no backoff held the
// endpoint back, and such a query was sent as ordinary traffic (review of
// #1261). With no zone the lameness takes the place of the server backoff,
// as booked after a clear: the timeouts before it are forgotten.
func TestAProbeAnsweredLameIsBookedBeforeTheServerBackoffIsCleared(t *testing.T) {
	for _, tc := range []struct {
		rcode int
		zone  bool
	}{
		{dns.RcodeRefused, true},
		{dns.RcodeNotAuth, true},
		{dns.RcodeNotImplemented, true},
		{dns.RcodeNotImplemented, false},
	} {
		t.Run(dns.RcodeToString[tc.rcode]+map[bool]string{false: " with no zone", true: " for a zone"}[tc.zone], func(t *testing.T) {
			probeBackoffPolicy(t)
			const nsname = "ns.probe.test."
			var asked atomic.Int32
			port := startRefDouble(t, net.IPv4(127, 0, 0, 1), 0, func(w dns.ResponseWriter, r *dns.Msg) {
				asked.Add(1)
				m := new(dns.Msg)
				m.SetRcode(r, tc.rcode)
				_ = w.WriteMsg(m)
			})
			imr, servers := probeImr(t, port, nsname)
			var zone *cache.Zone
			if tc.zone {
				zone = probeZoneOf(t, imr)
			} else if _, ok := imr.Cache.ZoneMap.Get(probeZone); ok {
				t.Fatal("setup: the zone is known")
			}
			srv := servers[cache.ServerKey(nsname)]
			srv.RecordAddressFailure("127.0.0.1", core.TransportDo53, errors.New("read udp: i/o timeout"))
			srv.RecordAddressFailure("127.0.0.1", core.TransportDo53, errors.New("read udp: i/o timeout"))

			var betweenErr error
			betweenRan := false
			onceOnRcode(t, probeQname, tc.rcode, func() {
				_, _, _, _, betweenErr = imr.IterativeDNSQuery(context.Background(), probeQname, dns.TypeA, nil, false, edns0.PrivacyNone)
				betweenRan = true
			})

			if _, _, _, _, err := imr.IterativeDNSQuery(context.Background(), probeQname, dns.TypeA, nil, false, edns0.PrivacyNone); err == nil {
				t.Fatalf("no error from a server that answers %s", dns.RcodeToString[tc.rcode])
			}
			if !betweenRan {
				t.Fatal("setup: the response hook sent no query")
			}
			if got := asked.Load(); got != 1 {
				t.Errorf("the server was asked %d times, want once: the query between the probe's answer and its booking was sent", got)
			}
			if betweenErr == nil {
				t.Error("the query between the probe's answer and its booking got an answer")
			}
			now := time.Now()
			key := cache.AddrXport{Addr: "127.0.0.1", Transport: core.TransportDo53}
			if !tc.zone {
				if b := srv.EndpointBackoffAt("127.0.0.1", 0, core.TransportDo53, now); !b.Held || !b.Lame {
					t.Errorf("the server backoff is %+v; want the endpoint held back as lame", b)
				}
				if got := backoffOf(t, srv, "127.0.0.1").FailureCount; got != 1 {
					t.Errorf("the server backoff counts %d failures; want the lameness alone, 1", got)
				}
				return
			}
			if b := zone.EndpointBackoffAt("127.0.0.1", 0, core.TransportDo53, now); !b.Held || !b.Lame {
				t.Errorf("the zone's backoff is %+v; want the endpoint held back as lame", b)
			}
			if b := zone.SnapshotAddressBackoffs(now)[key]; b == nil || b.FailureCount != 1 {
				t.Errorf("the zone's backoff is %+v; want the lameness booked, once", b)
			}
			if !srv.IsAddrXportAvailable("127.0.0.1", core.TransportDo53) {
				t.Error("the server answered the probe, and is still in server backoff")
			}
		})
	}
}

// A zone holds its only server back after a SERVFAIL, and a probe of it is
// answered with lameness. The lameness is booked on the zone, though the
// zone's backoff held the endpoint already: it takes the endpoint out of
// probing. A query already in flight to the server, answered SERVFAIL, is
// then booked over the lameness, here by hand, and the zone holds the
// endpoint on the ordinary schedule again. Its next probe waits only for the
// hold the probe was claimed with, as after any other answer to a probe. In
// the first fix of F1 (review of #1261) the booking came before the probe's
// exchangeEnded, which could no longer move the claim off the lame entry. The
// exchange's hold, four client timeouts, stayed on it, and no probe could be
// claimed until it ran out.
func TestAZoneHeldProbeAnsweredLameGivesItsClaimItsOwnHold(t *testing.T) {
	for _, rcode := range []int{dns.RcodeRefused, dns.RcodeNotAuth, dns.RcodeNotImplemented} {
		t.Run(dns.RcodeToString[rcode], func(t *testing.T) {
			probeBackoffPolicy(t)
			prev := backoffProbeHold
			backoffProbeHold = 50 * time.Millisecond
			t.Cleanup(func() { backoffProbeHold = prev })
			const nsname = "ns.probe.test."
			var asked atomic.Int32
			port := startRefDouble(t, net.IPv4(127, 0, 0, 1), 0, func(w dns.ResponseWriter, r *dns.Msg) {
				asked.Add(1)
				m := new(dns.Msg)
				m.SetRcode(r, rcode)
				_ = w.WriteMsg(m)
			})
			imr, _ := probeImr(t, port, nsname)
			zone := probeZoneOf(t, imr)
			zone.RecordZoneEndpointFailureForRcode("127.0.0.1", 0, core.TransportDo53, dns.RcodeServerFailure, false)

			start := time.Now()
			if _, _, _, _, err := imr.IterativeDNSQuery(context.Background(), probeQname, dns.TypeA, nil, false, edns0.PrivacyNone); err == nil {
				t.Fatalf("no error from a server that answers %s", dns.RcodeToString[rcode])
			}
			if got := asked.Load(); got != 1 {
				t.Fatalf("setup: the server was asked %d times, want once, the probe", got)
			}
			if b := zone.EndpointBackoffAt("127.0.0.1", 0, core.TransportDo53, time.Now()); !b.Held || !b.Lame {
				t.Fatalf("the zone's backoff is %+v; want the endpoint held back as lame", b)
			}

			zone.RecordZoneEndpointFailureForRcode("127.0.0.1", 0, core.TransportDo53, dns.RcodeServerFailure, false)
			// The claim was made after start and holds for backoffProbeHold
			// from then: it holds at start. Released rather than given its
			// hold, it would hold at no time, and the zone's next probe
			// would go at once.
			if !zone.HoldsEndpointBackoffProbe("127.0.0.1", 0, core.TransportDo53, start) {
				t.Error("the probe's claim was released, not given the hold it was claimed with")
			}
			// Well past the probe's own hold, and far short of the
			// exchange's (backoffProbeExchangeHold).
			time.Sleep(4 * backoffProbeHold)
			if zone.HoldsEndpointBackoffProbe("127.0.0.1", 0, core.TransportDo53, time.Now()) {
				t.Error("the zone's next probe is still claimed, past the hold the probe was claimed with")
			}
			_, _, _, _, _ = imr.IterativeDNSQuery(context.Background(), probeQname, dns.TypeA, nil, false, edns0.PrivacyNone)
			if got := asked.Load(); got != 2 {
				t.Errorf("the server was asked %d times, want twice: the next query sent no probe", got)
			}
		})
	}
}

// A probe is answered with an extended rcode whose low four bits are
// NOTIMP's (260: 16 in the OPT, 4 in the header). An extended rcode is no
// lameness: the answer clears the server backoff, as askServers, which
// matches whole rcodes, treats any other answer. Truncated to eight bits, it
// read as NOTIMP, and with no zone the endpoint was booked lame on the
// server backoff and taken out of probing (review of the F1 fix on #1261).
func TestAProbeAnsweredWithAnExtendedRcodeIsNotLame(t *testing.T) {
	probeBackoffPolicy(t)
	const nsname = "ns.probe.test."
	const rcode = 16<<4 | dns.RcodeNotImplemented
	var asked atomic.Int32
	port := startRefDouble(t, net.IPv4(127, 0, 0, 1), 0, func(w dns.ResponseWriter, r *dns.Msg) {
		asked.Add(1)
		m := new(dns.Msg)
		m.SetRcode(r, rcode)
		m.SetEdns0(1232, false)
		_ = w.WriteMsg(m)
	})
	imr, servers := probeImr(t, port, nsname)
	if _, ok := imr.Cache.ZoneMap.Get(probeZone); ok {
		t.Fatal("setup: the zone is known")
	}
	srv := servers[cache.ServerKey(nsname)]
	srv.RecordAddressFailure("127.0.0.1", core.TransportDo53, errors.New("read udp: i/o timeout"))
	if srv.IsAddrXportAvailable("127.0.0.1", core.TransportDo53) {
		t.Fatal("setup: the server is not in backoff, so the query is no probe")
	}

	_, _, _, _, _ = imr.IterativeDNSQuery(context.Background(), probeQname, dns.TypeA, nil, false, edns0.PrivacyNone)
	if got := asked.Load(); got != 1 {
		t.Fatalf("setup: the server was asked %d times, want once, the probe", got)
	}
	if b := srv.EndpointBackoffAt("127.0.0.1", 0, core.TransportDo53, time.Now()); b.Held {
		t.Errorf("the server backoff is %+v; want it cleared by the answer", b)
	}
}

// A probe of a DS query is answered REFUSED for the zone. A refusal of a DS
// query is the parent's data, not lameness (refusalIndicatesLameness): it is
// not booked, and the server backoff is cleared, the server having answered.
// tryServer, which books a probe's lameness, applies the same test as
// askServers does for any other query.
func TestAProbesRefusalOfADSQueryIsNotBookedAsLame(t *testing.T) {
	probeBackoffPolicy(t)
	const nsname = "ns.probe.test."
	var asked atomic.Int32
	port := startRefDouble(t, net.IPv4(127, 0, 0, 1), 0, func(w dns.ResponseWriter, r *dns.Msg) {
		asked.Add(1)
		m := new(dns.Msg)
		m.SetRcode(r, dns.RcodeRefused)
		_ = w.WriteMsg(m)
	})
	imr, servers := probeImr(t, port, nsname)
	zone := probeZoneOf(t, imr)
	srv := servers[cache.ServerKey(nsname)]
	srv.RecordAddressFailure("127.0.0.1", core.TransportDo53, errors.New("read udp: i/o timeout"))
	if srv.IsAddrXportAvailable("127.0.0.1", core.TransportDo53) {
		t.Fatal("setup: the server is not in backoff, so the query is no probe")
	}

	_, _, _, _, _ = imr.IterativeDNSQuery(context.Background(), probeQname, dns.TypeDS, nil, false, edns0.PrivacyNone)
	if got := asked.Load(); got != 1 {
		t.Fatalf("setup: the server was asked %d times, want once, the probe", got)
	}
	if b := zone.EndpointBackoffAt("127.0.0.1", 0, core.TransportDo53, time.Now()); b.Held {
		t.Errorf("the zone's backoff is %+v; want nothing booked for a refused DS query", b)
	}
	if !srv.IsAddrXportAvailable("127.0.0.1", core.TransportDo53) {
		t.Error("the server answered the probe, and is still in server backoff")
	}
}

// A server that serves two zones is in server backoff, for a query that got
// no answer. A probe for one zone, which the server answers SERVFAIL, clears
// the server backoff and is booked on that zone, and the other zone's next
// query is sent and answered. Kept for the first zone's SERVFAIL, the server
// backoff held the other zone back while the server answered for it.
func TestAProbeAnsweredServfailForOneZoneLeavesTheServerToAnother(t *testing.T) {
	probeBackoffPolicy(t)
	const (
		nsname     = "ns.probe.test."
		otherZone  = "other.test."
		otherQname = "www.other.test."
	)
	var askedProbe, askedOther atomic.Int32
	port := startRefDouble(t, net.IPv4(127, 0, 0, 1), 0, func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		q := r.Question[0]
		if !dns.IsSubDomain(otherZone, dns.CanonicalName(q.Name)) {
			askedProbe.Add(1)
			m.SetRcode(r, dns.RcodeServerFailure)
			_ = w.WriteMsg(m)
			return
		}
		askedOther.Add(1)
		m.SetReply(r)
		m.Authoritative = true
		if dns.CanonicalName(q.Name) == otherQname && q.Qtype == dns.TypeA {
			m.Answer = append(m.Answer, mustRR(t, otherQname+" 300 IN A 192.0.2.81"))
		} else {
			m.Ns = append(m.Ns, mustRR(t, otherZone+" 300 IN SOA ns.probe.test. hostmaster."+otherZone+" 1 7200 1800 604800 300"))
		}
		_ = w.WriteMsg(m)
	})
	imr, servers := probeImr(t, port, nsname)
	zone := probeZoneOf(t, imr)
	other := &cache.Zone{ZoneName: otherZone}
	imr.Cache.ServerMap.Set(otherZone, servers)
	imr.Cache.ZoneMap.Set(otherZone, other)
	srv := servers[cache.ServerKey(nsname)]
	srv.RecordAddressFailure("127.0.0.1", core.TransportDo53, errors.New("read udp: i/o timeout"))

	if _, _, _, _, err := imr.IterativeDNSQuery(context.Background(), probeQname, dns.TypeA, nil, false, edns0.PrivacyNone); err == nil || askedProbe.Load() != 1 {
		t.Fatalf("the probe for %s: %v, the server asked %d times; want it asked once, and SERVFAIL", probeZone, err, askedProbe.Load())
	}
	rrset, _, _, _, err := imr.IterativeDNSQuery(context.Background(), otherQname, dns.TypeA, nil, false, edns0.PrivacyNone)
	if err != nil || rrset == nil || len(rrset.RRs) != 1 || askedOther.Load() == 0 {
		t.Fatalf("the query for %s: %v, %v (the server asked %d times); want it sent, and answered", otherQname, rrset, err, askedOther.Load())
	}
	key := cache.AddrXport{Addr: "127.0.0.1", Transport: core.TransportDo53}
	if zone.SnapshotAddressBackoffs(time.Now())[key] == nil {
		t.Errorf("the SERVFAIL is not booked on %s", probeZone)
	}
	if b := other.SnapshotAddressBackoffs(time.Now())[key]; b != nil {
		t.Errorf("%s holds the server back, %+v; want nothing", otherZone, b)
	}
}

// onceOnServfail registers a response hook that runs fn once, for the first
// SERVFAIL for qname, and restores the hook registry, a package global with
// no unregister, when the test ends. fn runs after tryServer has returned,
// before askServers handles the response.
func onceOnServfail(t *testing.T, qname string, fn func()) {
	t.Helper()
	onceOnRcode(t, qname, dns.RcodeServerFailure, fn)
}

// onceOnRcode is onceOnServfail for the first answer for qname with rcode.
func onceOnRcode(t *testing.T, qname string, want int, fn func()) {
	t.Helper()
	globalImrResponseHooksMutex.Lock()
	saved := globalImrResponseHooks
	globalImrResponseHooksMutex.Unlock()
	t.Cleanup(func() {
		globalImrResponseHooksMutex.Lock()
		globalImrResponseHooks = saved
		globalImrResponseHooksMutex.Unlock()
	})
	var hooked atomic.Bool
	if err := RegisterResponseHook(func(_ context.Context, q string, _ uint16, _, _ string, _ core.Transport, _ *dns.Msg, rcode int) {
		if q == qname && rcode == want && hooked.CompareAndSwap(false, true) {
			fn()
		}
	}); err != nil {
		t.Fatal(err)
	}
}

// A probe's exchange may take longer than backoffProbeHold: a UDP leg that
// times out and a TCP leg after it. The probe's claim holds while the
// exchange runs, and a SERVFAIL that answers it is booked on the zone, with
// the zone's next probe claimed, and the server backoff cleared, before the
// claim is given back its hold. A query right after the answer finds the
// endpoint held back and its probe claimed, and sends nothing. Booked after
// the claim was given back, already run out, the server backoff held the
// endpoint with its probe unclaimed until the booking, and such a query sent
// a second probe.
func TestAProbeAnsweredAfterItsHoldIsBookedBeforeItsClaimIsGivenBack(t *testing.T) {
	probeBackoffPolicy(t)
	prev := backoffProbeHold
	// Long enough that a stall in a loaded or -race run does not let the
	// booked claim run out before the next query (CodeRabbit on #1261).
	backoffProbeHold = time.Second
	t.Cleanup(func() { backoffProbeHold = prev })
	const nsname = "ns.probe.test."
	var asked atomic.Int32
	port := startRefDouble(t, net.IPv4(127, 0, 0, 1), 0, func(w dns.ResponseWriter, r *dns.Msg) {
		asked.Add(1)
		time.Sleep(2 * backoffProbeHold)
		m := new(dns.Msg)
		m.SetRcode(r, dns.RcodeServerFailure)
		_ = w.WriteMsg(m)
	})
	imr, servers := probeImr(t, port, nsname)
	imr.Cache.DNSClient[core.TransportDo53] = core.NewDNSClient(core.TransportDo53, strconv.Itoa(port), nil,
		core.WithTimeout(5*time.Second), core.WithDisableFallback())
	zone := probeZoneOf(t, imr)
	srv := servers[cache.ServerKey(nsname)]
	srv.RecordAddressFailure("127.0.0.1", core.TransportDo53, errors.New("read udp: i/o timeout"))

	betweenRan := false
	var betweenErr error
	onceOnServfail(t, probeQname, func() {
		_, _, _, _, betweenErr = imr.IterativeDNSQuery(context.Background(), probeQname, dns.TypeA, nil, false, edns0.PrivacyNone)
		betweenRan = true
	})
	if _, _, _, _, err := imr.IterativeDNSQuery(context.Background(), probeQname, dns.TypeA, nil, false, edns0.PrivacyNone); err == nil {
		t.Fatal("no error from a server that answers SERVFAIL")
	}
	if !betweenRan {
		t.Fatal("setup: the response hook sent no query")
	}
	if got := asked.Load(); got != 1 {
		t.Errorf("the server was asked %d times, want once: the query right after the probe's answer sent a second probe", got)
	}
	if betweenErr == nil {
		t.Error("the query right after the probe's answer got an answer")
	}
	key := cache.AddrXport{Addr: "127.0.0.1", Transport: core.TransportDo53}
	if b := zone.SnapshotAddressBackoffs(time.Now())[key]; b == nil || b.FailureCount != 1 {
		t.Errorf("the zone's backoff is %+v; want the probe's SERVFAIL booked, once", b)
	}
	if !srv.IsAddrXportAvailable("127.0.0.1", core.TransportDo53) {
		t.Error("the server answered the probe, and is still in server backoff")
	}
}

// The zone's backoff holds its only endpoint when the probe is claimed, and
// runs out while the probe's exchange runs, which takes longer than
// backoffProbeHold. The server answers SERVFAIL, which is booked as the next
// step of the zone's schedule, with the zone's next probe claimed for
// backoffProbeHold from the booking: a query right after sends nothing. The
// probe's own exchange claim, still on the backoff when the SERVFAIL was
// booked, kept the booking from claiming, and when the exchange ended the
// claim was moved back to its first hold, already past: the zone held the
// endpoint with its probe unclaimed, and the next query sent a second probe.
func TestAZoneBackoffThatRunsOutDuringALongProbeIsBookedWithItsProbeClaimed(t *testing.T) {
	restoreProcessWideTuning(t)
	prev := backoffProbeHold
	// The zone's first step and the hold are a second each, and the
	// exchange two: a stall in a loaded or -race run shorter than a second
	// does not end the zone's backoff before the probe is sent, nor the
	// booked claim before the next query (CodeRabbit on #1261).
	backoffProbeHold = time.Second
	t.Cleanup(func() { backoffProbeHold = prev })
	var asked atomic.Int32
	port := startRefDouble(t, net.IPv4(127, 0, 0, 1), 0, func(w dns.ResponseWriter, r *dns.Msg) {
		asked.Add(1)
		time.Sleep(2 * backoffProbeHold)
		m := new(dns.Msg)
		m.SetRcode(r, dns.RcodeServerFailure)
		_ = w.WriteMsg(m)
	})
	imr, _ := probeImr(t, port, "ns.probe.test.")
	imr.Cache.DNSClient[core.TransportDo53] = core.NewDNSClient(core.TransportDo53, strconv.Itoa(port), nil,
		core.WithTimeout(5*time.Second), core.WithDisableFallback())
	zone := probeZoneOf(t, imr)
	// A short first step, so that the zone's backoff runs out during the
	// probe's exchange; then a long schedule, so that the next step holds.
	cache.SetBackoffPolicy(cache.BackoffPolicy{FirstFailure: backoffProbeHold, MaxFailure: time.Hour, Multiplier: 3,
		RoutingFailure: time.Hour, LameDelegation: 5 * time.Minute})
	zone.RecordZoneEndpointFailureForRcode("127.0.0.1", 0, core.TransportDo53, dns.RcodeServerFailure, false)
	cache.SetBackoffPolicy(cache.BackoffPolicy{FirstFailure: time.Minute, MaxFailure: time.Hour, Multiplier: 3,
		RoutingFailure: time.Hour, LameDelegation: 5 * time.Minute})

	if _, _, _, _, err := imr.IterativeDNSQuery(context.Background(), probeQname, dns.TypeA, nil, false, edns0.PrivacyNone); err == nil {
		t.Fatal("no error from a server that answers SERVFAIL")
	}
	if got := asked.Load(); got != 1 {
		t.Fatalf("setup: the first query asked the server %d times", got)
	}
	key := cache.AddrXport{Addr: "127.0.0.1", Transport: core.TransportDo53}
	if b := zone.SnapshotAddressBackoffs(time.Now())[key]; b == nil || b.FailureCount != 2 {
		t.Fatalf("the zone's backoff is %+v; want the probe's SERVFAIL booked as the second failure", b)
	}
	if !zone.HoldsEndpointBackoffProbe("127.0.0.1", 0, core.TransportDo53, time.Now()) {
		t.Error("the SERVFAIL was booked on the zone with the zone's next probe unclaimed")
	}
	_, _, _, _, _ = imr.IterativeDNSQuery(context.Background(), probeQname, dns.TypeA, nil, false, edns0.PrivacyNone)
	if got := asked.Load(); got != 1 {
		t.Errorf("the server was asked %d times, want once: the query right after the booked SERVFAIL sent a second probe", got)
	}
}

// A server that serves two zones is in server backoff, for a query that got
// no answer. A probe for one zone is answered SERVFAIL, and the server
// backoff is cleared as soon as the SERVFAIL is booked on that zone: a query
// for the other zone right after the answer, here from a response hook, is
// sent and answered. Cleared after the hooks, the server backoff held the
// endpoint, with its probe claimed, while they ran, and that query sent
// nothing.
func TestAProbeAnsweredServfailLeavesTheServerToAnotherZoneAtOnce(t *testing.T) {
	probeBackoffPolicy(t)
	const (
		nsname     = "ns.probe.test."
		otherZone  = "other.test."
		otherQname = "www.other.test."
	)
	var askedOther atomic.Int32
	port := startRefDouble(t, net.IPv4(127, 0, 0, 1), 0, func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		if !dns.IsSubDomain(otherZone, dns.CanonicalName(r.Question[0].Name)) {
			m.SetRcode(r, dns.RcodeServerFailure)
			_ = w.WriteMsg(m)
			return
		}
		askedOther.Add(1)
		m.SetReply(r)
		m.Authoritative = true
		m.Answer = append(m.Answer, mustRR(t, otherQname+" 300 IN A 192.0.2.81"))
		_ = w.WriteMsg(m)
	})
	imr, servers := probeImr(t, port, nsname)
	_ = probeZoneOf(t, imr)
	imr.Cache.ServerMap.Set(otherZone, servers)
	imr.Cache.ZoneMap.Set(otherZone, &cache.Zone{ZoneName: otherZone})
	srv := servers[cache.ServerKey(nsname)]
	srv.RecordAddressFailure("127.0.0.1", core.TransportDo53, errors.New("read udp: i/o timeout"))

	betweenRan := false
	var otherRRset *core.RRset
	var otherErr error
	onceOnServfail(t, probeQname, func() {
		otherRRset, _, _, _, otherErr = imr.IterativeDNSQuery(context.Background(), otherQname, dns.TypeA, nil, false, edns0.PrivacyNone)
		betweenRan = true
	})
	if _, _, _, _, err := imr.IterativeDNSQuery(context.Background(), probeQname, dns.TypeA, nil, false, edns0.PrivacyNone); err == nil {
		t.Fatal("no error from a server that answers SERVFAIL")
	}
	if !betweenRan {
		t.Fatal("setup: the response hook sent no query")
	}
	if otherErr != nil || otherRRset == nil || len(otherRRset.RRs) != 1 || askedOther.Load() != 1 {
		t.Errorf("the query for %s right after the probe's answer: %v, %v (the server asked %d times); want it sent once, and answered",
			otherQname, otherRRset, otherErr, askedOther.Load())
	}
}

// qminQname is the original question of the minimisation tests below, whose
// step asks for b.probe.test.
const qminQname = "a.b.probe.test."

// qminProbeDouble answers qminQname's A, and every other question with
// stepRcode, counting the queries in asked and those for qminQname in
// askedOrig.
func qminProbeDouble(t *testing.T, stepRcode int, asked, askedOrig *atomic.Int32) dns.HandlerFunc {
	return func(w dns.ResponseWriter, r *dns.Msg) {
		asked.Add(1)
		m := new(dns.Msg)
		if dns.CanonicalName(r.Question[0].Name) != qminQname {
			m.SetRcode(r, stepRcode)
			_ = w.WriteMsg(m)
			return
		}
		askedOrig.Add(1)
		m.SetReply(r)
		m.Authoritative = true
		m.Answer = append(m.Answer, mustRR(t, qminQname+" 300 IN A 192.0.2.82"))
		_ = w.WriteMsg(m)
	}
}

// With QNAME minimisation on, the zone's backoff holds its only endpoint, for
// an earlier SERVFAIL. The minimisation step is the probe, and the server
// answers it SERVFAIL, or REFUSED, as it may for a name it does not hold; it
// answers the original question. The step books nothing, and gives its claim
// back: the original question is sent as the probe, and answered. Kept, the
// step's claim held the endpoint, and the original question was not sent at
// all.
func TestAMinimisationStepsProbeAnsweredLeavesTheProbeToTheOriginalQuestion(t *testing.T) {
	for _, rcode := range []int{dns.RcodeServerFailure, dns.RcodeRefused} {
		t.Run(dns.RcodeToString[rcode], func(t *testing.T) {
			probeBackoffPolicy(t)
			var asked, askedOrig atomic.Int32
			port := startRefDouble(t, net.IPv4(127, 0, 0, 1), 0, qminProbeDouble(t, rcode, &asked, &askedOrig))
			imr, _ := probeImr(t, port, "ns.probe.test.")
			imr.Options[OptQnameMinimisation] = "true"
			zone := probeZoneOf(t, imr)
			zone.RecordZoneEndpointFailureForRcode("127.0.0.1", 0, core.TransportDo53, dns.RcodeServerFailure, false)

			rrset, _, _, _, err := imr.IterativeDNSQuery(context.Background(), qminQname, dns.TypeA, nil, false, edns0.PrivacyNone)
			if err != nil || rrset == nil || len(rrset.RRs) != 1 {
				t.Fatalf("IterativeDNSQuery: %v, %v; want the original question sent and answered", rrset, err)
			}
			if asked.Load() != 2 || askedOrig.Load() != 1 {
				t.Errorf("the server was asked %d times, %d of them the original question; want the step and the original question, once each",
					asked.Load(), askedOrig.Load())
			}
			if !zone.IsZoneEndpointAvailable("127.0.0.1", 0, core.TransportDo53) {
				t.Error("the server answered the original question, and the zone still holds it back")
			}
		})
	}
}

// With QNAME minimisation on, the zone's backoff does not hold its only
// endpoint, and the server's does, for a query that got no answer. The
// minimisation step is the probe, and the server answers it SERVFAIL. The
// step books nothing on the zone, as it books no refusal: the zone's backoff
// stays empty, and the original question is sent, and answered. Booked, the
// step's SERVFAIL held the endpoint for the zone with its next probe claimed,
// and the original question was not sent.
func TestAMinimisationStepsProbeAnsweredServfailIsNotBookedOnTheZone(t *testing.T) {
	probeBackoffPolicy(t)
	const nsname = "ns.probe.test."
	var asked, askedOrig atomic.Int32
	port := startRefDouble(t, net.IPv4(127, 0, 0, 1), 0, qminProbeDouble(t, dns.RcodeServerFailure, &asked, &askedOrig))
	imr, servers := probeImr(t, port, nsname)
	imr.Options[OptQnameMinimisation] = "true"
	zone := probeZoneOf(t, imr)
	srv := servers[cache.ServerKey(nsname)]
	srv.RecordAddressFailure("127.0.0.1", core.TransportDo53, errors.New("read udp: i/o timeout"))

	rrset, _, _, _, err := imr.IterativeDNSQuery(context.Background(), qminQname, dns.TypeA, nil, false, edns0.PrivacyNone)
	key := cache.AddrXport{Addr: "127.0.0.1", Transport: core.TransportDo53}
	if b := zone.SnapshotAddressBackoffs(time.Now())[key]; b != nil {
		t.Errorf("after the step's SERVFAIL the zone holds the endpoint back, %d failures until %s; want nothing booked",
			b.FailureCount, b.NextTry)
	}
	if err != nil || rrset == nil || len(rrset.RRs) != 1 || askedOrig.Load() != 1 {
		t.Fatalf("IterativeDNSQuery: %v, %v (the original question asked %d times); want it asked once, and answered",
			rrset, err, askedOrig.Load())
	}
	if !srv.IsAddrXportAvailable("127.0.0.1", core.TransportDo53) {
		t.Error("the server answered, and is still in server backoff")
	}
}

// With QNAME minimisation on, the zone's backoff holds its only endpoint.
// The minimisation step is the probe, and the server answers it SERVFAIL.
// The step's claim is given back before the response hooks run: a query for
// the same zone right after the step's answer, here from a response hook,
// claims the probe, and is sent and answered. Given back after the hooks,
// the step's claim held the endpoint while they ran, and that query sent
// nothing.
func TestAMinimisationStepsProbeAnsweredGivesItsClaimBackBeforeTheHooks(t *testing.T) {
	probeBackoffPolicy(t)
	var asked, askedOrig atomic.Int32
	port := startRefDouble(t, net.IPv4(127, 0, 0, 1), 0, qminProbeDouble(t, dns.RcodeServerFailure, &asked, &askedOrig))
	imr, _ := probeImr(t, port, "ns.probe.test.")
	imr.Options[OptQnameMinimisation] = "true"
	zone := probeZoneOf(t, imr)
	zone.RecordZoneEndpointFailureForRcode("127.0.0.1", 0, core.TransportDo53, dns.RcodeServerFailure, false)

	betweenRan := false
	var betweenRRset *core.RRset
	var betweenErr error
	onceOnServfail(t, "b.probe.test.", func() {
		betweenRRset, _, _, _, betweenErr = imr.IterativeDNSQuery(context.Background(), qminQname, dns.TypeA, nil, false, edns0.PrivacyNone)
		betweenRan = true
	})
	rrset, _, _, _, err := imr.IterativeDNSQuery(context.Background(), qminQname, dns.TypeA, nil, false, edns0.PrivacyNone)
	if !betweenRan {
		t.Fatal("setup: the response hook sent no query")
	}
	if betweenErr != nil || betweenRRset == nil || len(betweenRRset.RRs) != 1 {
		t.Errorf("the query right after the step's answer: %v, %v; want it sent and answered", betweenRRset, betweenErr)
	}
	if err != nil || rrset == nil || len(rrset.RRs) != 1 {
		t.Errorf("IterativeDNSQuery: %v, %v; want the original question sent and answered", rrset, err)
	}
	if askedOrig.Load() != 2 {
		t.Errorf("the original question was asked %d times, want twice: once for each query", askedOrig.Load())
	}
}

// The zone's backoff holds its only endpoint, for an earlier SERVFAIL, and
// the probe is answered. The zone's backoff is cleared before the response
// hooks run: a query for another name in the zone right after the answer,
// here from a response hook, is sent and answered. Cleared after the hooks,
// the zone's backoff held the endpoint, with its probe claimed, while they
// ran, and that query sent nothing, though the server had answered.
func TestAProbeAnsweredForAZoneLeavesTheZoneToTheNextQueryAtOnce(t *testing.T) {
	probeBackoffPolicy(t)
	const otherQname = "other.probe.test."
	var asked atomic.Int32
	port := startRefDouble(t, net.IPv4(127, 0, 0, 1), 0, func(w dns.ResponseWriter, r *dns.Msg) {
		asked.Add(1)
		m := new(dns.Msg)
		m.SetReply(r)
		m.Authoritative = true
		m.Answer = append(m.Answer, mustRR(t, r.Question[0].Name+" 300 IN A 192.0.2.83"))
		_ = w.WriteMsg(m)
	})
	imr, _ := probeImr(t, port, "ns.probe.test.")
	zone := probeZoneOf(t, imr)
	zone.RecordZoneEndpointFailureForRcode("127.0.0.1", 0, core.TransportDo53, dns.RcodeServerFailure, false)

	betweenRan := false
	var betweenRRset *core.RRset
	var betweenErr error
	onceOnRcode(t, probeQname, dns.RcodeSuccess, func() {
		betweenRRset, _, _, _, betweenErr = imr.IterativeDNSQuery(context.Background(), otherQname, dns.TypeA, nil, false, edns0.PrivacyNone)
		betweenRan = true
	})
	rrset, _, _, _, err := imr.IterativeDNSQuery(context.Background(), probeQname, dns.TypeA, nil, false, edns0.PrivacyNone)
	if err != nil || rrset == nil || len(rrset.RRs) != 1 {
		t.Fatalf("IterativeDNSQuery: %v, %v; want the probe sent and answered", rrset, err)
	}
	if !betweenRan {
		t.Fatal("setup: the response hook sent no query")
	}
	if betweenErr != nil || betweenRRset == nil || len(betweenRRset.RRs) != 1 || asked.Load() != 2 {
		t.Errorf("the query for %s right after the probe's answer: %v, %v (the server asked %d times); want it sent once, and answered",
			otherQname, betweenRRset, betweenErr, asked.Load())
	}
	if !zone.IsZoneEndpointAvailable("127.0.0.1", 0, core.TransportDo53) {
		t.Error("the server answered the probe, and the zone still holds it back")
	}
}

// A query that claimed a probe and stalled past the claim's hold before it
// dialed does not send it once another query has claimed the probe since:
// the two would be in flight at once (CodeRabbit on #1239). The claim made
// since is sent. On the server's backoff and on the zone's, and a claim on
// one zone's backoff allows no dial for another zone.
func TestAStaleBackoffClaimDoesNotDial(t *testing.T) {
	probeBackoffPolicy(t)
	imr, servers := probeImr(t, 53, "ns.probe.test.")
	srv := servers["ns.probe.test."]
	zone := probeZoneOf(t, imr)
	now := time.Now()
	stale := now.Add(-2 * backoffProbeHold)

	for i, held := range []struct {
		name          string
		srv, zoneHeld bool
	}{{"server", true, false}, {"zone", false, true}, {"both", true, true}} {
		t.Run(held.name, func(t *testing.T) {
			addr := "192.0.2." + strconv.Itoa(i+1)
			if held.srv {
				srv.RecordAddressFailure(addr, core.TransportDo53, errors.New("i/o timeout"))
			}
			if held.zoneHeld {
				zone.RecordZoneEndpointFailureForRcode(addr, 0, core.TransportDo53, dns.RcodeServerFailure, false)
			}
			ep := endpointDial{server: srv, addr: addr}
			a, ok := claimEndpointProbe(ep, zone, core.TransportDo53, held.srv, held.zoneHeld, stale)
			if !ok {
				t.Fatal("setup: no claim")
			}
			if !a.mayDial(ep, zone, core.TransportDo53, stale) {
				t.Fatal("setup: the claim may not dial within its hold")
			}
			b, ok := claimEndpointProbe(ep, zone, core.TransportDo53, held.srv, held.zoneHeld, now)
			if !ok {
				t.Fatal("no claim after the first ran out")
			}
			defer b.release()
			if a.mayDial(ep, zone, core.TransportDo53, now) {
				t.Error("the claim that ran out may dial beside the one made since")
			}
			if !b.mayDial(ep, zone, core.TransportDo53, now) {
				t.Error("the claim made since may not dial")
			}
		})
	}
	// A claim made on this zone's backoff does not allow a dial that another
	// zone's backoff holds back.
	const addr = "192.0.2.9"
	zone.RecordZoneEndpointFailureForRcode(addr, 0, core.TransportDo53, dns.RcodeServerFailure, false)
	other := &cache.Zone{ZoneName: "other.test."}
	other.RecordZoneEndpointFailureForRcode(addr, 0, core.TransportDo53, dns.RcodeServerFailure, false)
	ep := endpointDial{server: srv, addr: addr}
	c, ok := claimEndpointProbe(ep, zone, core.TransportDo53, false, true, now)
	if !ok {
		t.Fatal("setup: no claim on the zone")
	}
	defer c.release()
	if !c.mayDial(ep, zone, core.TransportDo53, now) {
		t.Error("setup: the claim may not dial for its own zone")
	}
	if _, ok := other.ClaimEndpointBackoffProbe(addr, 0, core.TransportDo53, now, backoffProbeHold); !ok {
		t.Fatal("setup: no claim on the other zone")
	}
	if c.mayDial(ep, other, core.TransportDo53, now) {
		t.Error("a claim on one zone's backoff allows a dial that another zone's holds back")
	}
}

// claimBackoffProbe finds the endpoints to probe, then claims the probe of
// the first it may. A probe another query claimed that ran out between the
// two was taken as still holding, the claim being judged at the time the
// search began: the endpoint was passed over, and with no other the query
// sent nothing (CodeRabbit on #1239). Each claim is now judged when it is
// made. A backoff that ends between the two still lets the endpoint
// through, as usable, and nothing is claimed on the backoff that ended.
func TestABackoffProbeIsJudgedWhenItIsClaimed(t *testing.T) {
	for _, backoffEnds := range []bool{false, true} {
		t.Run(map[bool]string{false: "an earlier claim runs out", true: "the backoff ends"}[backoffEnds], func(t *testing.T) {
			probeBackoffPolicy(t)
			imr, servers := probeImr(t, 53, "ns.probe.test.")
			srv := servers["ns.probe.test."]
			const addr = "192.0.2.1"
			srv.SetAddrs([]string{addr})
			timeout := errors.New("i/o timeout")
			var ends time.Time
			if backoffEnds {
				cache.SetBackoffPolicy(cache.BackoffPolicy{FirstFailure: 50 * time.Millisecond, MaxFailure: time.Hour, Multiplier: 3,
					RoutingFailure: time.Hour, LameDelegation: 5 * time.Minute})
				srv.RecordAddressFailure(addr, core.TransportDo53, timeout)
				ends = backoffOf(t, srv, addr).NextTry
			} else {
				srv.RecordAddressFailure(addr, core.TransportDo53, timeout)
				until, ok := srv.ClaimEndpointBackoffProbe(addr, 0, core.TransportDo53, time.Now(), 50*time.Millisecond)
				if !ok {
					t.Fatal("setup: no earlier claim")
				}
				ends = until
			}
			prevHook := testHookBackoffProbeScanned
			testHookBackoffProbeScanned = func() { time.Sleep(time.Until(ends) + 20*time.Millisecond) }
			t.Cleanup(func() { testHookBackoffProbeScanned = prevHook })

			_, _, tuples := imr.selectOrProbe(context.Background(), probeQname, dns.TypeA, servers, edns0.PrivacyNone)
			if len(tuples) != 1 || tuples[0].Addr != addr || tuples[0].backoffProbe == nil {
				t.Fatalf("tuples %+v; want the probe of %s", tuples, addr)
			}
			defer tuples[0].backoffProbe.release()
			if held := srv.HoldsEndpointBackoffProbe(addr, 0, core.TransportDo53, time.Now()); held == backoffEnds {
				t.Errorf("the probe is claimed on the server's backoff: %v, want %v", held, !backoffEnds)
			}
		})
	}
}

// A probe whose claim runs out while the outbound query hooks run, and which
// another query claims meanwhile, is not sent: the claim is checked again
// after the hooks, as the last thing before the exchange, and the probe
// claimed since is left to its own query (CodeRabbit on #1239). A probe
// whose claim still holds after the hooks is sent.
func TestABackoffClaimThatRunsOutInTheHooksDoesNotDial(t *testing.T) {
	probeBackoffPolicy(t)
	const nsname = "ns.probe.test."
	var asked atomic.Int32
	port := startRefDouble(t, net.IPv4(127, 0, 0, 1), 0, func(w dns.ResponseWriter, r *dns.Msg) {
		asked.Add(1)
		m := new(dns.Msg)
		m.SetReply(r)
		m.Authoritative = true
		m.Answer = append(m.Answer, mustRR(t, probeQname+" 300 IN A 192.0.2.80"))
		_ = w.WriteMsg(m)
	})
	imr, servers := probeImr(t, port, nsname)
	srv := servers[cache.ServerKey(nsname)]

	// The hook registry is a package global with no unregister.
	globalImrOutboundQueryHooksMutex.Lock()
	saved := globalImrOutboundQueryHooks
	globalImrOutboundQueryHooksMutex.Unlock()
	t.Cleanup(func() {
		globalImrOutboundQueryHooksMutex.Lock()
		globalImrOutboundQueryHooks = saved
		globalImrOutboundQueryHooksMutex.Unlock()
	})
	// While steal is set, the hook does what a hook that stalls past the
	// claim's hold lets happen: another query claims the probe once the
	// claim has run out.
	var steal atomic.Bool
	var since time.Time
	if err := RegisterOutboundQueryHook(func(_ context.Context, qname string, _ uint16, _, addr string, tr core.Transport) error {
		if steal.Load() && qname == probeQname {
			until, ok := srv.ClaimEndpointBackoffProbe(addr, 0, tr, time.Now().Add(backoffProbeHold+time.Second), backoffProbeHold)
			if !ok {
				t.Error("the hook could not claim the probe once the claim had run out")
			}
			since = until
		}
		return nil
	}); err != nil {
		t.Fatalf("registering the hook: %v", err)
	}

	m := new(dns.Msg)
	m.SetQuestion(probeQname, dns.TypeA)
	for _, tc := range []struct {
		name  string
		steal bool
	}{{"claim runs out", true}, {"claim holds", false}} {
		t.Run(tc.name, func(t *testing.T) {
			asked.Store(0)
			steal.Store(tc.steal)
			srv.RecordAddressFailure("127.0.0.1", core.TransportDo53, errors.New("read udp: i/o timeout"))
			_, zone, tuples := imr.selectOrProbe(context.Background(), probeQname, dns.TypeA, servers, edns0.PrivacyNone)
			if len(tuples) != 1 || tuples[0].backoffProbe == nil {
				t.Fatalf("tuples %+v; want the one backoff probe", tuples)
			}
			tup := tuples[0]
			r, _, _, _, err := imr.tryServer(context.Background(), srv, zone, tup.Addr, tup.Transport, m, probeQname, dns.TypeA, false, cache.ClassNone,
				attemptSelection{family: tup.Family, backoffProbe: tup.backoffProbe})
			if !tc.steal {
				if err != nil || r == nil || asked.Load() != 1 {
					t.Fatalf("tryServer: %v, %v (the server was asked %d times); want the probe sent once and answered", r, err, asked.Load())
				}
				return
			}
			var unavailable errEndpointUnavailable
			if !errors.As(err, &unavailable) || asked.Load() != 0 {
				t.Fatalf("tryServer: %v (the server was asked %d times); want the probe not sent, its endpoint unavailable", err, asked.Load())
			}
			if !srv.HoldsEndpointBackoffProbeClaim("127.0.0.1", 0, core.TransportDo53, since, time.Now()) {
				t.Error("the probe claimed since no longer holds: the query whose claim ran out gave it back")
			}
			srv.ReleaseEndpointBackoffProbe("127.0.0.1", 0, core.TransportDo53, since)
		})
	}
}

// Every address of the zone is in server backoff, on an address family held
// suspect. The family's own probe never picks an address in backoff, so the
// backoff probe goes as the family's probe too: once per probe interval, and
// marked so. A query that finds the family's probe used gives back the
// backoff probe it claimed.
func TestTheBackoffProbeOnASuspectFamilyIsTheFamilysProbe(t *testing.T) {
	probeBackoffPolicy(t)
	imr, servers := probeImr(t, 53, "ns1.probe.test.", "ns2.probe.test.")
	ns1, ns2 := servers["ns1.probe.test."], servers["ns2.probe.test."]
	ns1.SetAddrs([]string{"192.0.2.1"})
	ns2.SetAddrs([]string{"192.0.2.2"})
	timeout := errors.New("i/o timeout")
	ns1.RecordAddressFailure("192.0.2.1", core.TransportDo53, timeout)
	time.Sleep(5 * time.Millisecond)
	ns2.RecordAddressFailure("192.0.2.2", core.TransportDo53, timeout)
	for range 5 {
		imr.FamilyTracker.RecordResult("192.0.2.1", false)
	}
	if !imr.FamilyTracker.IsSuspect(cache.FamilyV4) {
		t.Fatal("setup: IPv4 is not suspect")
	}

	_, _, tuples := imr.selectOrProbe(context.Background(), probeQname, dns.TypeA, servers, edns0.PrivacyNone)
	if len(tuples) != 1 || tuples[0].Addr != "192.0.2.1" || tuples[0].backoffProbe == nil || !tuples[0].Probe || tuples[0].Family != cache.FamilyV4 {
		t.Fatalf("tuples %+v; want the backoff probe of 192.0.2.1 as the IPv4 probe", tuples)
	}
	if _, _, tuples := imr.selectOrProbe(context.Background(), probeQname, dns.TypeA, servers, edns0.PrivacyNone); len(tuples) != 0 {
		t.Fatalf("a second probe within the family's probe interval: %+v", tuples)
	}
	if ns2.HoldsEndpointBackoffProbe("192.0.2.2", 0, core.TransportDo53, time.Now()) {
		t.Error("the query that sent no probe kept the backoff probe of 192.0.2.2 claimed")
	}
}

// startProbeDouble is a double on one 127.0.0.1 port over both UDP and TCP
// that answers every query empty, and counts the queries over each.
func startProbeDouble(t *testing.T) (port int, udp, tcp *atomic.Int32) {
	t.Helper()
	udp, tcp = new(atomic.Int32), new(atomic.Int32)
	answer := func(n *atomic.Int32) dns.HandlerFunc {
		return func(w dns.ResponseWriter, r *dns.Msg) {
			n.Add(1)
			m := new(dns.Msg)
			m.SetReply(r)
			m.Authoritative = true
			_ = w.WriteMsg(m)
		}
	}
	return startUDPTCPDouble(t, answer(udp), answer(tcp)), udp, tcp
}

// startUDPTCPDouble is a double on one 127.0.0.1 port that answers over UDP
// with onUDP and over TCP with onTCP.
func startUDPTCPDouble(t *testing.T, onUDP, onTCP dns.HandlerFunc) int {
	t.Helper()
	var pc net.PacketConn
	var l net.Listener
	for i := 0; i < 10 && l == nil; i++ {
		var err error
		if pc, err = net.ListenPacket("udp", "127.0.0.1:0"); err != nil {
			t.Skipf("listen udp: %v", err)
		}
		if l, err = net.Listen("tcp", pc.LocalAddr().String()); err != nil {
			pc.Close() // the port is taken over TCP: try another
			l = nil
		}
	}
	if l == nil {
		t.Skip("no port free over both UDP and TCP")
	}
	for _, srv := range []*dns.Server{{PacketConn: pc, Handler: onUDP}, {Listener: l, Handler: onTCP}} {
		started := make(chan struct{})
		srv.NotifyStartedFunc = func() { close(started) }
		go func() { _ = srv.ActivateAndServe() }()
		select {
		case <-started:
		case <-time.After(2 * time.Second):
			t.Fatal("double did not start")
		}
		t.Cleanup(func() { _ = srv.Shutdown() })
	}
	return pc.LocalAddr().(*net.UDPAddr).Port
}

// A DNSKEY query under the transport bypass dials the transport it is
// bypassed onto, plain TCP for a server that offers nothing encrypted,
// whatever the tuple's. With TCP in backoff and Do53 not, a usable Do53 tuple
// sent nothing; with both in backoff, the probe claimed Do53 and dialed TCP,
// which it had not claimed. The probe is now of TCP, claimed there, and sent
// over it.
func TestTheBackoffProbeOfABypassedDNSKEYQueryIsOfTheBypassTransport(t *testing.T) {
	for _, do53Too := range []bool{false, true} {
		t.Run(map[bool]string{false: "tcp in backoff", true: "tcp and udp in backoff"}[do53Too], func(t *testing.T) {
			probeBackoffPolicy(t)
			const nsname = "ns.probe.test."
			port, udp, tcp := startProbeDouble(t)
			imr, servers := probeImr(t, port, nsname)
			imr.dnskeyTransport = DNSKEYTransportTryEncrypted
			srv := servers[cache.ServerKey(nsname)]
			refused := errors.New("read: connection refused")
			srv.RecordAddressFailure("127.0.0.1", core.TransportDo53TCP, refused)
			if do53Too {
				srv.RecordAddressFailure("127.0.0.1", core.TransportDo53, refused)
			}

			_, zone, tuples := imr.selectOrProbe(context.Background(), probeZone, dns.TypeDNSKEY, servers, edns0.PrivacyNone)
			if len(tuples) != 1 || tuples[0].backoffProbe == nil || tuples[0].Transport != core.TransportDo53TCP {
				t.Fatalf("tuples %+v; want the one backoff probe, over TCP", tuples)
			}
			now := time.Now()
			if !srv.HoldsEndpointBackoffProbe("127.0.0.1", 0, core.TransportDo53TCP, now) {
				t.Error("the probe is not claimed over TCP")
			}
			if srv.HoldsEndpointBackoffProbe("127.0.0.1", 0, core.TransportDo53, now) {
				t.Error("the probe is claimed over Do53, which the bypass does not dial")
			}
			tup := tuples[0]
			m := new(dns.Msg)
			m.SetQuestion(probeZone, dns.TypeDNSKEY)
			r, _, eff, _, err := imr.tryServer(context.Background(), srv, zone, tup.Addr, tup.Transport, m, probeZone, dns.TypeDNSKEY, true, cache.ClassNone,
				attemptSelection{family: tup.Family, probe: tup.Probe, backoffProbe: tup.backoffProbe})
			if err != nil || r == nil || eff != core.TransportDo53TCP {
				t.Fatalf("tryServer: %v, %v over %s; want an answer over TCP", r, err, core.TransportToString[eff])
			}
			if tcp.Load() != 1 || udp.Load() != 0 {
				t.Errorf("asked %d times over TCP and %d over UDP, want once over TCP", tcp.Load(), udp.Load())
			}
			if !srv.IsEndpointAddrAvailable("127.0.0.1", 0, core.TransportDo53TCP) {
				t.Error("the probe was answered, and TCP is still in backoff")
			}
		})
	}
}

// A query that claimed the probe and sends nothing after all, here because
// its context ended first, gives the claim back: the next query probes at
// once rather than when the claim would have run out.
func TestAProbeThatIsNotSentGivesItsClaimBack(t *testing.T) {
	probeBackoffPolicy(t)
	const nsname = "ns.probe.test."
	imr, servers := probeImr(t, 53, nsname)
	srv := servers[cache.ServerKey(nsname)]
	srv.SetAddrs([]string{"192.0.2.1"})
	srv.RecordAddressFailure("192.0.2.1", core.TransportDo53, errors.New("i/o timeout"))

	_, zone, tuples := imr.selectOrProbe(context.Background(), probeQname, dns.TypeA, servers, edns0.PrivacyNone)
	if len(tuples) != 1 || tuples[0].backoffProbe == nil {
		t.Fatalf("tuples %+v; want the one backoff probe", tuples)
	}
	tup := tuples[0]
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	m := new(dns.Msg)
	m.SetQuestion(probeQname, dns.TypeA)
	if _, _, _, _, err := imr.tryServer(ctx, srv, zone, tup.Addr, tup.Transport, m, probeQname, dns.TypeA, false, cache.ClassNone,
		attemptSelection{family: tup.Family, backoffProbe: tup.backoffProbe}); err == nil {
		t.Fatal("tryServer under an ended context sent the query")
	}
	if srv.HoldsEndpointBackoffProbe("192.0.2.1", 0, core.TransportDo53, time.Now()) {
		t.Error("the probe that was not sent still holds its claim")
	}
	if _, _, tuples := imr.selectOrProbe(context.Background(), probeQname, dns.TypeA, servers, edns0.PrivacyNone); len(tuples) != 1 {
		t.Errorf("%d tuples after the claim was given back, want the probe again", len(tuples))
	}
}

// A DNSKEY query under the transport bypass whose one usable tuple's bypass
// attempt goes to a target's address of a suspect family, with no probe of
// that family reserved for it: tryServer refuses that attempt before it
// dials, and the selection counted it usable all the same, so the query sent
// nothing and the other nameserver, in backoff, was not probed. The bypass
// check now admits the family as tryServer does, and the probe goes to the
// nameserver in backoff (CodeRabbit on #1239).
func TestABypassAttemptRefusedForItsFamilyIsNotUsable(t *testing.T) {
	probeBackoffPolicy(t)
	imr, server, zone, serverMap := epLameZoneImr(t)
	imr.dnskeyTransport = DNSKEYTransportTryEncrypted
	redirectTo(server, map[string]uint8{"dot": 60, "do53": 40}, core.TransportDoT, 1234)
	imr.endpointAddrs.set(epLameTarget, []string{"2001:db8::53"}, time.Now().Add(time.Hour))
	dot := core.NewFakeDNSClient(core.TransportDoT)
	imr.Cache.DNSClient[core.TransportDoT] = dot
	imr.FamilyTracker = cache.NewFamilyTracker(10*time.Minute, 10*time.Minute, time.Hour, 1)
	imr.FamilyTracker.RecordResult("2001:db8::99", false)
	if !imr.FamilyTracker.IsSuspect(cache.FamilyV6) || !imr.FamilyTracker.ShouldProbe(cache.FamilyV6) {
		t.Fatal("setup: IPv6 is not suspect, or its probe is not due")
	}
	// The other nameserver offers nothing encrypted: the bypass dials it
	// over plain TCP, which is in backoff, as is Do53.
	other := imr.Cache.GetOrCreateAuthServer("ns2." + epLameZone)
	other.AddAddr("192.0.2.2")
	timeout := errors.New("i/o timeout")
	other.RecordAddressFailure("192.0.2.2", core.TransportDo53, timeout)
	other.RecordAddressFailure("192.0.2.2", core.TransportDo53TCP, timeout)
	serverMap[cache.ServerKey(other.Name)] = other
	ctx := context.Background()

	// What selection leaves: the first nameserver's Do53 tuple, decided for
	// its own IPv4 address. Its bypass attempt goes to the target's IPv6
	// address, and tryServer refuses it.
	_, _, selected := imr.selectServerTuples(ctx, epLameZone, dns.TypeDNSKEY, serverMap, edns0.PrivacyNone, false, nil)
	if len(selected) != 1 || selected[0].Server != server || selected[0].Transport != core.TransportDo53 || selected[0].Family != cache.FamilyV4 || selected[0].Probe {
		t.Fatalf("selection %+v; want only the first nameserver's Do53 tuple, for IPv4", selected)
	}
	q := new(dns.Msg)
	q.SetQuestion(epLameZone, dns.TypeDNSKEY)
	_, _, _, _, err := imr.tryServer(ctx, server, zone, epLameNSAddr, core.TransportDo53, q, epLameZone, dns.TypeDNSKEY, true, cache.ClassNone,
		attemptSelection{family: selected[0].Family, probe: selected[0].Probe})
	var suspect errEndpointSuspectFamily
	if !errors.As(err, &suspect) || len(dot.Calls()) != 0 {
		t.Fatalf("tryServer: %v, %d dial(s); want the attempt refused for its family, undialed", err, len(dot.Calls()))
	}

	_, _, tuples := imr.selectOrProbe(ctx, epLameZone, dns.TypeDNSKEY, serverMap, edns0.PrivacyNone)
	if len(tuples) != 1 || tuples[0].Server != other || tuples[0].Transport != core.TransportDo53TCP || tuples[0].backoffProbe == nil {
		t.Fatalf("tuples %+v; want the backoff probe of the other nameserver over TCP", tuples)
	}
	tuples[0].backoffProbe.release()
}

// heldExchange is a DNS client whose exchange signals entered, then runs
// until release is closed, and fails as a query that got no answer does: an
// exchange exactly as long as the test makes it, whatever the scheduler does
// meanwhile.
type heldExchange struct {
	entered chan struct{}
	release chan struct{}
}

func (h *heldExchange) Exchange(m *dns.Msg, server string, debug bool) (*dns.Msg, time.Duration, error) {
	r, rtt, _, err := h.ExchangeWithResult(m, server, debug)
	return r, rtt, err
}

func (h *heldExchange) ExchangeWithResult(*dns.Msg, string, bool) (*dns.Msg, time.Duration, core.ExchangeResult, error) {
	h.entered <- struct{}{}
	<-h.release
	return nil, 0, core.ExchangeResult{WireTransport: core.TransportDo53}, errors.New("read udp: i/o timeout")
}

func (h *heldExchange) TransportKind() core.Transport { return core.TransportDo53 }

// A probe whose exchange outlasts the hold it was claimed with keeps its
// claim until the exchange ends, so that no other query probes the endpoint
// while it is in flight. The hold is one client timeout, and a Do53 exchange
// that falls back to TCP after its UDP leg, or a DoT one slow to connect,
// takes longer: the claim ran out mid-exchange and the next query sent a
// second probe beside the first. Once the exchange has ended, past the hold,
// the next query probes at once. The exchange runs until the test ends it:
// one ended by a client timeout could end before the test looked, on a
// loaded machine, and the claim would then rightly be free (CodeRabbit on
// #1239).
func TestAProbeHoldsItsClaimWhileItsExchangeRuns(t *testing.T) {
	probeBackoffPolicy(t)
	prev := backoffProbeHold
	backoffProbeHold = 50 * time.Millisecond
	t.Cleanup(func() { backoffProbeHold = prev })
	const nsname = "ns.probe.test."
	imr, servers := probeImr(t, 53, nsname)
	held := &heldExchange{entered: make(chan struct{}, 1), release: make(chan struct{})}
	var once sync.Once
	endExchange := func() { once.Do(func() { close(held.release) }) }
	t.Cleanup(endExchange)
	imr.Cache.DNSClient[core.TransportDo53] = held
	srv := servers[cache.ServerKey(nsname)]
	srv.RecordAddressFailure("127.0.0.1", core.TransportDo53, errors.New("read udp: i/o timeout"))

	_, zone, tuples := imr.selectOrProbe(context.Background(), probeQname, dns.TypeA, servers, edns0.PrivacyNone)
	if len(tuples) != 1 || tuples[0].backoffProbe == nil {
		t.Fatalf("tuples %+v; want the one backoff probe", tuples)
	}
	tup := tuples[0]
	m := new(dns.Msg)
	m.SetQuestion(probeQname, dns.TypeA)
	done := make(chan error, 1)
	go func() {
		_, _, _, _, err := imr.tryServer(context.Background(), srv, zone, tup.Addr, tup.Transport, m, probeQname, dns.TypeA, false, cache.ClassNone,
			attemptSelection{family: tup.Family, backoffProbe: tup.backoffProbe})
		done <- err
	}()
	select {
	case <-held.entered:
	case <-time.After(2 * time.Second):
		t.Fatal("the probe was not sent")
	}
	time.Sleep(4 * backoffProbeHold) // past the hold; the exchange runs until endExchange
	if _, _, during := imr.selectOrProbe(context.Background(), probeQname, dns.TypeA, servers, edns0.PrivacyNone); len(during) != 0 {
		t.Errorf("tuples %+v while the probe's exchange ran; want none, the probe still claimed", during)
		for _, d := range during {
			d.backoffProbe.release()
		}
	}
	endExchange()
	if err := <-done; err == nil {
		t.Fatal("tryServer: no error from an exchange that got no answer")
	}
	_, _, after := imr.selectOrProbe(context.Background(), probeQname, dns.TypeA, servers, edns0.PrivacyNone)
	if len(after) != 1 || after[0].backoffProbe == nil {
		t.Fatalf("tuples %+v once the exchange had ended, past the hold; want the probe again", after)
	}
	after[0].backoffProbe.release()
}

// Once its exchange has begun, a probe's claim holds past the longest
// exchange the client runs: a Do53 UDP read, then a TCP dial and a TCP read
// whose deadline is set only once the dial is done, each up to the client's
// timeout, and the time between holdForExchange and the exchange's start.
// Held for three timeouts exactly, the claim ran out just before such an
// exchange ended, and another query could claim a second probe beside it.
// On the server's backoff and on the zone's.
func TestAnExchangeClaimOutlastsTheLongestExchange(t *testing.T) {
	probeBackoffPolicy(t)
	imr, servers := probeImr(t, 53, "ns.probe.test.")
	srv := servers["ns.probe.test."]
	zone := probeZoneOf(t, imr)
	const addr = "192.0.2.1"
	srv.RecordAddressFailure(addr, core.TransportDo53, errors.New("i/o timeout"))
	zone.RecordZoneEndpointFailureForRcode(addr, 0, core.TransportDo53, dns.RcodeServerFailure, false)
	ep := endpointDial{server: srv, addr: addr}
	now := time.Now()
	c, ok := claimEndpointProbe(ep, zone, core.TransportDo53, true, true, now)
	if !ok {
		t.Fatal("setup: no claim")
	}
	defer c.release()
	if !c.holdForExchange(ep, zone, core.TransportDo53, now) {
		t.Fatal("holdForExchange refused the claim's own endpoint")
	}
	end := now.Add(3*core.DefaultClientTimeout + 500*time.Millisecond)
	if !c.mayDial(ep, zone, core.TransportDo53, end) {
		t.Errorf("the claim no longer holds %v after the exchange began; want it held past three client timeouts", end.Sub(now))
	}
	if other, ok := claimEndpointProbe(ep, zone, core.TransportDo53, true, true, end); ok {
		other.release()
		t.Errorf("another query claimed the probe %v after the exchange began, while it could still run", end.Sub(now))
	}
}

// A backoff probe that is also a suspect address family's probe, and is not
// sent after all, gives the family's probe back with its claim: the next
// query probes at once. Kept, the family's probe held every endpoint of the
// family back from probing for the whole probe interval.
func TestAProbeThatIsNotSentGivesTheFamilysProbeBack(t *testing.T) {
	probeBackoffPolicy(t)
	const nsname = "ns.probe.test."
	imr, servers := probeImr(t, 53, nsname)
	srv := servers[cache.ServerKey(nsname)]
	srv.SetAddrs([]string{"192.0.2.1"})
	srv.RecordAddressFailure("192.0.2.1", core.TransportDo53, errors.New("i/o timeout"))
	for range 5 {
		imr.FamilyTracker.RecordResult("192.0.2.1", false)
	}
	if !imr.FamilyTracker.IsSuspect(cache.FamilyV4) {
		t.Fatal("setup: IPv4 is not suspect")
	}

	_, zone, tuples := imr.selectOrProbe(context.Background(), probeQname, dns.TypeA, servers, edns0.PrivacyNone)
	if len(tuples) != 1 || tuples[0].backoffProbe == nil || !tuples[0].Probe {
		t.Fatalf("tuples %+v; want the backoff probe as the IPv4 probe", tuples)
	}
	tup := tuples[0]
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	m := new(dns.Msg)
	m.SetQuestion(probeQname, dns.TypeA)
	if _, _, _, _, err := imr.tryServer(ctx, srv, zone, tup.Addr, tup.Transport, m, probeQname, dns.TypeA, false, cache.ClassNone,
		attemptSelection{family: tup.Family, probe: tup.Probe, backoffProbe: tup.backoffProbe}); err == nil {
		t.Fatal("tryServer under an ended context sent the query")
	}
	_, _, again := imr.selectOrProbe(context.Background(), probeQname, dns.TypeA, servers, edns0.PrivacyNone)
	if len(again) != 1 || again[0].backoffProbe == nil || !again[0].Probe {
		t.Fatalf("tuples %+v after the probe was not sent; want the backoff probe again, as the IPv4 probe", again)
	}
	again[0].backoffProbe.release()
}

// The probe of an endpoint the zone holds back over Do53 is answered over TCP
// after a truncated UDP answer. The answer clears the zone's backoff over
// Do53, the transport the probe was claimed and booked on, not over TCP: the
// transport tryServer books a probe's answer on is the one it attempted,
// whatever the exchange fell back to on the wire.
func TestAProbeAnsweredAfterTruncationClearsTheZoneBackoff(t *testing.T) {
	probeBackoffPolicy(t)
	const nsname = "ns.probe.test."
	var udp, tcp atomic.Int32
	answer := func(n *atomic.Int32, truncated bool) dns.HandlerFunc {
		return func(w dns.ResponseWriter, r *dns.Msg) {
			n.Add(1)
			m := new(dns.Msg)
			m.SetReply(r)
			m.Authoritative = true
			if truncated {
				m.Truncated = true
			} else {
				m.Answer = append(m.Answer, mustRR(t, probeQname+" 300 IN A 192.0.2.80"))
			}
			_ = w.WriteMsg(m)
		}
	}
	port := startUDPTCPDouble(t, answer(&udp, true), answer(&tcp, false))
	imr, _ := probeImr(t, port, nsname)
	// Do53 falls back to TCP after a truncated answer.
	imr.Cache.DNSClient[core.TransportDo53] = core.NewDNSClient(core.TransportDo53, strconv.Itoa(port), nil, core.WithTimeout(time.Second))
	zone := probeZoneOf(t, imr)
	zone.RecordZoneEndpointFailureForRcode("127.0.0.1", 0, core.TransportDo53, dns.RcodeServerFailure, false)
	var probes atomic.Int32
	prevHook := testHookBackoffProbeClaimed
	testHookBackoffProbeClaimed = func(string, ServerAddrXportTuple) { probes.Add(1) }
	t.Cleanup(func() { testHookBackoffProbeClaimed = prevHook })

	rrset, _, _, _, err := imr.IterativeDNSQuery(context.Background(), probeQname, dns.TypeA, nil, false, edns0.PrivacyNone)
	if err != nil || rrset == nil || len(rrset.RRs) != 1 {
		t.Fatalf("IterativeDNSQuery: %v, %v; want the answer", rrset, err)
	}
	if probes.Load() != 1 || udp.Load() != 1 || tcp.Load() != 1 {
		t.Fatalf("%d probes, asked %d times over UDP and %d over TCP; want one probe, truncated over UDP and answered over TCP",
			probes.Load(), udp.Load(), tcp.Load())
	}
	if b := zone.EndpointBackoffAt("127.0.0.1", 0, core.TransportDo53, time.Now()); b.Held {
		t.Errorf("the probe was answered, and the zone still holds Do53 back until %s", b.Ends)
	}
}

// targetAnswer is an authoritative answer to qname's A, for a fake client to
// give.
func targetAnswer(t *testing.T, qname string) *dns.Msg {
	t.Helper()
	q := new(dns.Msg)
	q.SetQuestion(qname, dns.TypeA)
	r := new(dns.Msg)
	r.SetReply(q)
	r.Authoritative = true
	r.Answer = append(r.Answer, mustRR(t, qname+" 300 IN A 192.0.2.80"))
	return r
}

// A transport the signal sends to a target with one address, the only
// transport strict privacy leaves, and that address in backoff: the attempt
// dials nothing, every address of the target being held back, and the probe
// left the target out as well, so no query was sent until the backoff ran
// out. The probe now goes to the target's address, dials it, although
// resolved afresh the attempt is refused for the backoff, and the answer
// clears the backoff (CodeRabbit on #1239).
func TestTheBackoffProbeReachesARedirectTargetInBackoff(t *testing.T) {
	probeBackoffPolicy(t)
	imr, server, _, serverMap := epLameZoneImr(t)
	qname := "www." + epLameZone
	const targetAddr, port = "192.0.2.53", 1234
	dot := core.NewFakeDNSClient(core.TransportDoT)
	dot.Set(qname, "192.0.2.53:1234", core.FakeResponse{Msg: targetAnswer(t, qname)})
	imr.Cache.DNSClient = map[core.Transport]core.DNSClienter{core.TransportDoT: dot}
	redirectTo(server, map[string]uint8{"dot": 100}, core.TransportDoT, port)
	imr.endpointAddrs.set(epLameTarget, []string{targetAddr}, time.Now().Add(time.Hour))
	target, _, known, _ := imr.endpointAddrs.get(epLameTarget, time.Now())
	if !known {
		t.Fatal("setup: the target's address is not known")
	}
	target.RecordEndpointAddrFailure(targetAddr, port, core.TransportDoT, errors.New("i/o timeout"))
	if _, err := imr.endpointFor(context.Background(), server, nil, epLameNSAddr, core.TransportDoT); err == nil {
		t.Fatal("setup: the DoT attempt is not refused for the target's backoff")
	}

	rrset, _, _, _, err := imr.IterativeDNSQuery(context.Background(), qname, dns.TypeA, serverMap, true, edns0.PrivacyStrict)
	if err != nil || rrset == nil || len(rrset.RRs) != 1 {
		t.Fatalf("IterativeDNSQuery: %v, %v; want the target's answer", rrset, err)
	}
	if calls := dot.Calls(); len(calls) != 1 || calls[0].Addr != "192.0.2.53:1234" {
		t.Errorf("dialed %+v, want the target's address once", calls)
	}
	if !target.IsEndpointAddrAvailable(targetAddr, port, core.TransportDoT) {
		t.Error("the target answered the probe, and is still in backoff")
	}
}

// Strict privacy leaves DoT, which the signal sends to a target with an IPv4
// and an IPv6 address. The IPv4 address is in backoff, and the IPv6 one, in
// none, is of a family held suspect whose probe is not due: the attempt
// resolves to the IPv6 address, and selection leaves the tuple out for its
// family. The probe looked only at that address, which no backoff holds, so
// nothing was sent until the IPv4 backoff ran out (CodeRabbit on #1239).
// The probe now takes the target's other addresses as well, and tryServer
// dials the IPv4 address it claimed in place of the IPv6 one its family
// refuses. The answer clears the IPv4 backoff.
func TestTheBackoffProbeReachesATargetAddressBesideASuspectOne(t *testing.T) {
	probeBackoffPolicy(t)
	imr, server, _, serverMap := epLameZoneImr(t)
	qname := "www." + epLameZone
	const v4, v6, port = "192.0.2.53", "2001:db8::53", 1234
	dot := core.NewFakeDNSClient(core.TransportDoT)
	dot.Set(qname, "192.0.2.53:1234", core.FakeResponse{Msg: targetAnswer(t, qname)})
	imr.Cache.DNSClient = map[core.Transport]core.DNSClienter{core.TransportDoT: dot}
	redirectTo(server, map[string]uint8{"dot": 100}, core.TransportDoT, port)
	imr.endpointAddrs.set(epLameTarget, []string{v4, v6}, time.Now().Add(time.Hour))
	target, _, known, _ := imr.endpointAddrs.get(epLameTarget, time.Now())
	if !known {
		t.Fatal("setup: the target's addresses are not known")
	}
	target.RecordEndpointAddrFailure(v4, port, core.TransportDoT, errors.New("i/o timeout"))
	imr.FamilyTracker = cache.NewFamilyTracker(10*time.Minute, 10*time.Minute, time.Hour, 1)
	imr.FamilyTracker.RecordResult("2001:db8::99", false)
	if _, ok := imr.FamilyTracker.ClaimProbe(cache.FamilyV6); !ok || !imr.FamilyTracker.IsSuspect(cache.FamilyV6) {
		t.Fatal("setup: IPv6 is not suspect, or its probe was not there to use up")
	}
	ctx := context.Background()
	if ep, err := imr.endpointFor(ctx, server, nil, epLameNSAddr, core.TransportDoT); err != nil || ep.addr != v6 {
		t.Fatalf("setup: the DoT attempt resolves to %+v, %v; want the IPv6 address", ep, err)
	}

	rrset, _, _, _, err := imr.IterativeDNSQuery(ctx, qname, dns.TypeA, serverMap, true, edns0.PrivacyStrict)
	if err != nil || rrset == nil || len(rrset.RRs) != 1 {
		t.Fatalf("IterativeDNSQuery: %v, %v; want the target's answer", rrset, err)
	}
	if calls := dot.Calls(); len(calls) != 1 || calls[0].Addr != "192.0.2.53:1234" {
		t.Errorf("dialed %+v, want the target's IPv4 address once", calls)
	}
	if !target.IsEndpointAddrAvailable(v4, port, core.TransportDoT) {
		t.Error("the target answered the probe at its IPv4 address, which is still in backoff")
	}
}

// A DNSKEY query under the transport bypass, whose bypass transport goes to a
// target every address of which is in backoff, probes the target's address
// as the plain query does, and tryServer dials the address claimed.
func TestTheBackoffProbeOfABypassedDNSKEYQueryReachesARedirectTarget(t *testing.T) {
	probeBackoffPolicy(t)
	imr, server, _, serverMap := epLameZoneImr(t)
	imr.dnskeyTransport = DNSKEYTransportTryEncrypted
	const targetAddr, port = "192.0.2.53", 1234
	q := new(dns.Msg)
	q.SetQuestion(epLameZone, dns.TypeDNSKEY)
	r := new(dns.Msg)
	r.SetReply(q)
	r.Authoritative = true
	dot := core.NewFakeDNSClient(core.TransportDoT)
	dot.Set(epLameZone, "192.0.2.53:1234", core.FakeResponse{Msg: r})
	imr.Cache.DNSClient[core.TransportDoT] = dot
	redirectTo(server, map[string]uint8{"dot": 60, "do53": 40}, core.TransportDoT, port)
	imr.endpointAddrs.set(epLameTarget, []string{targetAddr}, time.Now().Add(time.Hour))
	target, _, _, _ := imr.endpointAddrs.get(epLameTarget, time.Now())
	target.RecordEndpointAddrFailure(targetAddr, port, core.TransportDoT, errors.New("i/o timeout"))
	ctx := context.Background()

	_, zone, tuples := imr.selectOrProbe(ctx, epLameZone, dns.TypeDNSKEY, serverMap, edns0.PrivacyNone)
	if len(tuples) != 1 || tuples[0].backoffProbe == nil || tuples[0].Transport != core.TransportDoT {
		t.Fatalf("tuples %+v; want the one backoff probe, over DoT", tuples)
	}
	if !target.HoldsEndpointBackoffProbe(targetAddr, port, core.TransportDoT, time.Now()) {
		t.Fatal("the probe is not claimed at the target's address")
	}
	tup := tuples[0]
	got, _, eff, ep, err := imr.tryServer(ctx, server, zone, tup.Addr, tup.Transport, q, epLameZone, dns.TypeDNSKEY, true, cache.ClassNone,
		attemptSelection{family: tup.Family, probe: tup.Probe, backoffProbe: tup.backoffProbe})
	if err != nil || got == nil || eff != core.TransportDoT || !ep.backoffProbe || ep.addr != targetAddr {
		t.Fatalf("tryServer: %v, %v over %s to %+v; want the probe answered by the target over DoT", got, err, core.TransportToString[eff], ep)
	}
	if calls := dot.Calls(); len(calls) != 1 || calls[0].Addr != "192.0.2.53:1234" {
		t.Errorf("dialed %+v, want the target's address once", calls)
	}
}

// A DNSKEY query under the transport bypass, whose bypass transport goes to a
// target with an IPv4 address in backoff and an IPv6 address, in none, of a
// family held suspect whose probe is used up, probes the IPv4 address as the
// plain query does (TestTheBackoffProbeReachesATargetAddressBesideASuspectOne):
// the bypass attempt resolves to the IPv6 address, and tryServer dials the
// IPv4 address claimed in its place. The answer clears the IPv4 backoff.
func TestTheBackoffProbeOfABypassedDNSKEYQueryReachesATargetAddressBesideASuspectOne(t *testing.T) {
	probeBackoffPolicy(t)
	imr, server, _, serverMap := epLameZoneImr(t)
	imr.dnskeyTransport = DNSKEYTransportTryEncrypted
	const v4, v6, port = "192.0.2.53", "2001:db8::53", 1234
	q := new(dns.Msg)
	q.SetQuestion(epLameZone, dns.TypeDNSKEY)
	r := new(dns.Msg)
	r.SetReply(q)
	r.Authoritative = true
	dot := core.NewFakeDNSClient(core.TransportDoT)
	dot.Set(epLameZone, "192.0.2.53:1234", core.FakeResponse{Msg: r})
	imr.Cache.DNSClient[core.TransportDoT] = dot
	redirectTo(server, map[string]uint8{"dot": 60, "do53": 40}, core.TransportDoT, port)
	imr.endpointAddrs.set(epLameTarget, []string{v4, v6}, time.Now().Add(time.Hour))
	target, _, known, _ := imr.endpointAddrs.get(epLameTarget, time.Now())
	if !known {
		t.Fatal("setup: the target's addresses are not known")
	}
	target.RecordEndpointAddrFailure(v4, port, core.TransportDoT, errors.New("i/o timeout"))
	imr.FamilyTracker = cache.NewFamilyTracker(10*time.Minute, 10*time.Minute, time.Hour, 1)
	imr.FamilyTracker.RecordResult("2001:db8::99", false)
	if _, ok := imr.FamilyTracker.ClaimProbe(cache.FamilyV6); !ok || !imr.FamilyTracker.IsSuspect(cache.FamilyV6) {
		t.Fatal("setup: IPv6 is not suspect, or its probe was not there to use up")
	}
	ctx := context.Background()
	if a := imr.resolveDNSKEYAttempt(ctx, server, nil, epLameNSAddr); a.err != nil || a.ep.addr != v6 {
		t.Fatalf("setup: the bypass attempt resolves to %+v, %v; want the IPv6 address", a.ep, a.err)
	}

	_, zone, tuples := imr.selectOrProbe(ctx, epLameZone, dns.TypeDNSKEY, serverMap, edns0.PrivacyNone)
	if len(tuples) != 1 || tuples[0].backoffProbe == nil || tuples[0].Transport != core.TransportDoT {
		t.Fatalf("tuples %+v; want the one backoff probe, over DoT", tuples)
	}
	if !target.HoldsEndpointBackoffProbe(v4, port, core.TransportDoT, time.Now()) {
		t.Fatal("the probe is not claimed at the target's IPv4 address")
	}
	tup := tuples[0]
	got, _, eff, ep, err := imr.tryServer(ctx, server, zone, tup.Addr, tup.Transport, q, epLameZone, dns.TypeDNSKEY, true, cache.ClassNone,
		attemptSelection{family: tup.Family, probe: tup.Probe, backoffProbe: tup.backoffProbe})
	if err != nil || got == nil || eff != core.TransportDoT || !ep.backoffProbe || ep.addr != v4 {
		t.Fatalf("tryServer: %v, %v over %s to %+v; want the probe answered at the target's IPv4 address over DoT", got, err, core.TransportToString[eff], ep)
	}
	if calls := dot.Calls(); len(calls) != 1 || calls[0].Addr != "192.0.2.53:1234" {
		t.Errorf("dialed %+v, want the target's IPv4 address once", calls)
	}
	if !target.IsEndpointAddrAvailable(v4, port, core.TransportDoT) {
		t.Error("the target answered the probe at its IPv4 address, which is still in backoff")
	}
}

// Selection claims the probe of the nameserver's own IPv6 address, in
// backoff over udp, as the probe of IPv6, held suspect, too. Before the
// attempt dials, a signal sends udp to a target whose address is usable, and
// tryServer dials that instead. The exchange is not the probe: the claim on
// the backoff is given back, and so is the probe of IPv6 when the target's
// address is IPv4, which the exchange did not use. Kept, it held every IPv6
// endpoint back from probing until the family's probe interval had passed.
// An exchange with a target address of IPv6 is that family's probe, which
// stays used. That exchange fails here, so IPv6 stays suspect: an answer
// would clear the suspect mark and make the probe not due either way, and
// the check would then pass whether or not the probe was kept (CodeRabbit
// on #1239).
func TestAProbeRedirectedToAUsableEndpointGivesBackWhatItDidNotUse(t *testing.T) {
	for _, tc := range []struct {
		name, targetAddr string
		answered         bool
		familyProbeBack  bool
	}{
		{"to IPv4", "192.0.2.53", true, true},
		{"to IPv6", "2001:db8::53", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			probeBackoffPolicy(t)
			imr, server, _, serverMap := epLameZoneImr(t)
			const ownAddr = "2001:db8::1"
			server.SetAddrs([]string{ownAddr})
			server.RecordAddressFailure(ownAddr, core.TransportDo53, errors.New("i/o timeout"))
			imr.FamilyTracker = cache.NewFamilyTracker(10*time.Minute, 10*time.Minute, time.Hour, 1)
			imr.FamilyTracker.RecordResult("2001:db8::99", false)
			if !imr.FamilyTracker.IsSuspect(cache.FamilyV6) {
				t.Fatal("setup: IPv6 is not suspect")
			}
			ctx := context.Background()
			qname := "www." + epLameZone

			_, zone, tuples := imr.selectOrProbe(ctx, qname, dns.TypeA, serverMap, edns0.PrivacyNone)
			if len(tuples) != 1 || tuples[0].backoffProbe == nil || !tuples[0].Probe || tuples[0].Family != cache.FamilyV6 || tuples[0].Addr != ownAddr {
				t.Fatalf("tuples %+v; want the backoff probe of %s as the IPv6 probe", tuples, ownAddr)
			}
			tup := tuples[0]

			redirectTo(server, map[string]uint8{"udp": 100}, core.TransportDo53, 5353)
			imr.endpointAddrs.set(epLameTarget, []string{tc.targetAddr}, time.Now().Add(time.Hour))
			dial := cache.JoinDialAddr(tc.targetAddr, 5353)
			udp := core.NewFakeDNSClient(core.TransportDo53)
			resp := core.FakeResponse{Msg: targetAnswer(t, qname)}
			if !tc.answered {
				resp = core.FakeResponse{Err: errors.New("i/o timeout")}
			}
			udp.Set(qname, dial, resp)
			imr.Cache.DNSClient[core.TransportDo53] = udp
			m := new(dns.Msg)
			m.SetQuestion(qname, dns.TypeA)
			r, _, _, ep, err := imr.tryServer(ctx, server, zone, tup.Addr, tup.Transport, m, qname, dns.TypeA, false, cache.ClassNone,
				attemptSelection{family: tup.Family, probe: tup.Probe, backoffProbe: tup.backoffProbe})
			if (err == nil) != tc.answered || (r != nil) != tc.answered || ep.addr != tc.targetAddr || ep.backoffProbe {
				t.Fatalf("tryServer: %v, %v to %+v; want an ordinary exchange with the target at %s, answered: %v", r, err, ep, tc.targetAddr, tc.answered)
			}
			if calls := udp.Calls(); len(calls) != 1 || calls[0].Addr != dial {
				t.Fatalf("dialed %+v, want %s once", calls, dial)
			}
			if server.HoldsEndpointBackoffProbe(ownAddr, 0, core.TransportDo53, time.Now()) {
				t.Error("the probe of the nameserver's own address, not sent, still holds its claim")
			}
			if !imr.FamilyTracker.IsSuspect(cache.FamilyV6) {
				t.Fatal("IPv6 is no longer suspect; the check of its probe below would prove nothing")
			}
			if back := imr.FamilyTracker.ShouldProbe(cache.FamilyV6); back != tc.familyProbeBack {
				t.Errorf("the IPv6 probe is due again: %v, want %v", back, tc.familyProbeBack)
			}
		})
	}
}
