/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */
package imr

import (
	"context"
	"errors"
	"net"
	"strconv"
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

// The probe goes to the address whose backoff ends first; another query, while
// that probe holds, to the one that ends next; with every one claimed, none.
// An address held back by anything but its server backoff is not probed.
func TestTheBackoffProbeGoesToTheBackoffThatEndsFirst(t *testing.T) {
	probeBackoffPolicy(t)
	imr, servers := probeImr(t, 53, "ns1.probe.test.", "ns2.probe.test.", "ns3.probe.test.")
	ns1, ns2, ns3 := servers["ns1.probe.test."], servers["ns2.probe.test."], servers["ns3.probe.test."]
	ns1.SetAddrs([]string{"192.0.2.1"})
	ns2.SetAddrs([]string{"192.0.2.2"})
	ns3.SetAddrs([]string{"192.0.2.3"})
	timeout := errors.New("i/o timeout")
	// ns1 has failed twice (three minutes), ns2 once (one minute), ns3 once
	// but is lame for the zone too.
	ns1.RecordAddressFailure("192.0.2.1", core.TransportDo53, timeout)
	ns1.RecordAddressFailure("192.0.2.1", core.TransportDo53, timeout)
	ns2.RecordAddressFailure("192.0.2.2", core.TransportDo53, timeout)
	ns3.RecordAddressFailure("192.0.2.3", core.TransportDo53, timeout)
	zone, ok := imr.Cache.ZoneMap.Get(probeZone)
	if !ok {
		zone = &cache.Zone{ZoneName: probeZone}
		imr.Cache.ZoneMap.Set(probeZone, zone)
	}
	zone.RecordZoneEndpointFailureForRcode("192.0.2.3", 0, core.TransportDo53, dns.RcodeRefused, false)

	if _, _, tuples := imr.prioritizeServers(probeQname, dns.TypeA, servers, edns0.PrivacyNone); len(tuples) != 0 {
		t.Fatalf("setup: %d tuples usable, want none", len(tuples))
	}
	var probed []string
	for range 3 {
		_, _, tuples := imr.selectOrProbe(context.Background(), probeQname, dns.TypeA, servers, edns0.PrivacyNone)
		switch {
		case len(tuples) > 1:
			t.Fatalf("%d tuples, want at most the one probe", len(tuples))
		case len(tuples) == 1:
			if !tuples[0].BackoffProbe || tuples[0].Transport != core.TransportDo53 {
				t.Errorf("tuple %+v is not a Do53 backoff probe", tuples[0])
			}
			probed = append(probed, tuples[0].Addr)
		}
	}
	if len(probed) != 2 || probed[0] != "192.0.2.2" || probed[1] != "192.0.2.1" {
		t.Errorf("probed %v, want [192.0.2.2 192.0.2.1]: the backoff that ends first, then the next, and not the lame one", probed)
	}
}
