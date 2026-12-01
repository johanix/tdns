/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */
package imr

import (
	"context"
	"net"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	cache "github.com/johanix/tdns/v2/cache"
	core "github.com/johanix/tdns/v2/core"
	"github.com/johanix/tdns/v2/edns0"
	"github.com/miekg/dns"
)

// A zone whose nameservers are all out of bailiwick is referred to without
// glue, and its cached server map stays empty until the address lookup that
// the referral started has stored a server (#682). A question sent into it in
// that window starts from that empty map (the walk takes the closest cut's).
// The walk stays at the cut and asks the cut's own nameservers once it has
// their addresses (walkGluelessZone, #675). It does not start again from the
// root, as the validator's fetches do for an empty cut (Fetch): for a zone the
// public tree does not know (a private zone reached through a stub) the root
// would answer NXDOMAIN, which would be served and cached.

// emptyCutImr is a resolver whose root server is 127.0.0.1:port, the doubles'
// port, with no transport signals.
func emptyCutImr(t *testing.T, port int) *Imr {
	t.Helper()
	const rootNS = "a.root-emptycut.test."
	imr := verdictImr(t, false)
	p := strconv.Itoa(port)
	imr.Cache.DNSClient[core.TransportDo53] = core.NewDNSClient(core.TransportDo53, p, nil)
	imr.Cache.DNSClient[core.TransportDo53TCP] = core.NewDNSClient(core.TransportDo53TCP, p, nil)
	imr.Options[OptUseTransportSignals] = "false"
	root := imr.Cache.GetOrCreateAuthServer(rootNS)
	root.SetAddrs([]string{"127.0.0.1"})
	imr.Cache.ServerMap.Set(".", map[string]*cache.AuthServer{cache.ServerKey(rootNS): root})
	imr.Cache.ZoneMap.Set(".", &cache.Zone{ZoneName: ".", State: cache.ValidationStateIndeterminate})
	return imr
}

// emptyCutZoneDouble serves zone on [::1]:port: target's A, and the zone's SOA
// for anything else.
func emptyCutZoneDouble(t *testing.T, port int, target string, answer, zoneSOA dns.RR) {
	t.Helper()
	startRefDouble(t, net.IPv6loopback, port, func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		m.Authoritative = true
		if q := r.Question[0]; dns.CanonicalName(q.Name) == target && q.Qtype == dns.TypeA {
			m.Answer = append(m.Answer, answer)
		} else {
			m.Ns = append(m.Ns, zoneSOA)
		}
		_ = w.WriteMsg(m)
	})
}

// A CNAME chased into a public glueless zone. The root refers the zone to an
// out-of-bailiwick nameserver with no glue, and answers that name's AAAA (::1)
// only after a delay, standing in for its own resolution. The chase waits at
// the cut for it, and asks the root about the target once.
func TestCNAMEChaseIntoAGluelessZoneWaitsAtTheCut(t *testing.T) {
	const (
		zone   = "emptycut.test."
		target = "c.emptycut.test."
		nsname = "ns1.emptycut-ns.test."
		delay  = 1200 * time.Millisecond
	)
	rootSOA := mustRR(t, ". 300 IN SOA a.root-emptycut.test. hostmaster.root-emptycut.test. 1 7200 1800 604800 300")
	zoneSOA := mustRR(t, zone+" 300 IN SOA "+nsname+" hostmaster."+zone+" 1 7200 1800 604800 300")
	delegation := mustRR(t, zone+" 300 IN NS "+nsname)
	nsAAAA := mustRR(t, nsname+" 300 IN AAAA ::1")
	answer := mustRR(t, target+" 300 IN A 192.0.2.175")

	var rootAskedForTarget atomic.Int32
	port := startRefDouble(t, net.IPv4(127, 0, 0, 1), 0, func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		q := r.Question[0]
		name := dns.CanonicalName(q.Name)
		switch {
		case dns.IsSubDomain(zone, name):
			if name == target {
				rootAskedForTarget.Add(1)
			}
			m.Ns = append(m.Ns, delegation) // no glue: out of bailiwick
		case name == nsname && q.Qtype == dns.TypeAAAA:
			time.Sleep(delay)
			m.Authoritative = true
			m.Answer = append(m.Answer, nsAAAA)
		case name == nsname:
			m.Authoritative = true
			m.Ns = append(m.Ns, rootSOA)
		default:
			m.Authoritative = true
			m.Rcode = dns.RcodeNameError
			m.Ns = append(m.Ns, rootSOA)
		}
		_ = w.WriteMsg(m)
	})
	emptyCutZoneDouble(t, port, target, answer, zoneSOA)
	imr := emptyCutImr(t, port)

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	rrset, rcode, _, _, err := imr.chaseCNAME(ctx, "alias.emptycut-owner.test.", target, dns.TypeA, core.TransportDo53, false, edns0.PrivacyNone)
	if err != nil || rrset == nil || len(rrset.RRs) != 1 {
		t.Fatalf("chase: rcode %s, rrset %v, err %v; want the zone's answer once its nameserver's address is known",
			dns.RcodeToString[rcode], rrset, err)
	}
	if a, ok := rrset.RRs[0].(*dns.A); !ok || a.A.String() != "192.0.2.175" {
		t.Fatalf("answer %v, want 192.0.2.175", rrset.RRs[0])
	}
	if n := rootAskedForTarget.Load(); n != 1 {
		t.Errorf("the root was asked for %s %d times, want once: the chase starts again from the root", target, n)
	}
}

// The walk handed an empty cut directly, as chaseCNAME hands it one: the
// zone's NS RRset is cached, its server map is empty, and its nameserver's
// address is known. The question goes to that nameserver, not to the root,
// which does not know the (private) zone and answers NXDOMAIN.
func TestTheWalkAsksAnEmptyCutsNameserversNotTheRoot(t *testing.T) {
	const (
		zone   = "lab.emptycut-corp.test."
		target = "www.lab.emptycut-corp.test."
		nsname = "ns.emptycut-corpdns.test."
	)
	rootSOA := mustRR(t, ". 300 IN SOA a.root-emptycut.test. hostmaster.root-emptycut.test. 1 7200 1800 604800 300")
	zoneSOA := mustRR(t, zone+" 300 IN SOA "+nsname+" hostmaster."+zone+" 1 7200 1800 604800 300")
	answer := mustRR(t, target+" 300 IN A 192.0.2.176")
	var rootAsked atomic.Int32
	port := startRefDouble(t, net.IPv4(127, 0, 0, 1), 0, func(w dns.ResponseWriter, r *dns.Msg) {
		rootAsked.Add(1)
		m := new(dns.Msg)
		m.SetReply(r)
		m.Authoritative = true
		m.Rcode = dns.RcodeNameError // the public tree has no such zone
		m.Ns = append(m.Ns, rootSOA)
		_ = w.WriteMsg(m)
	})
	emptyCutZoneDouble(t, port, target, answer, zoneSOA)
	imr := emptyCutImr(t, port)

	imr.Cache.Set(zone, dns.TypeNS, &cache.CachedRRset{
		Name: zone, RRtype: dns.TypeNS, Context: cache.ContextReferral, State: cache.ValidationStateInsecure,
		RRset: &core.RRset{Name: zone, Class: dns.ClassINET, RRtype: dns.TypeNS,
			RRs: []dns.RR{mustRR(t, zone+" 300 IN NS "+nsname)}},
		Expiration: time.Now().Add(time.Hour),
	})
	imr.Cache.ServerMap.Set(zone, map[string]*cache.AuthServer{})
	imr.Cache.GetOrCreateAuthServer(nsname).SetAddrs([]string{"::1"})

	bestmatch, servers, _ := imr.Cache.FindClosestKnownZoneFor(target, dns.TypeA)
	if bestmatch != zone || len(servers) != 0 {
		t.Fatalf("precondition: closest known zone %q with %d servers; want %s with none", bestmatch, len(servers), zone)
	}
	rrset, rcode, _, _, err := imr.IterativeDNSQueryInZone(context.Background(), target, dns.TypeA, servers, bestmatch, false, edns0.PrivacyNone)
	if err != nil || rcode != dns.RcodeSuccess || rrset == nil || len(rrset.RRs) != 1 {
		t.Fatalf("got rcode %s, rrset %v, err %v (root asked %d times); want the zone's own answer",
			dns.RcodeToString[rcode], rrset, err, rootAsked.Load())
	}
	if a, ok := rrset.RRs[0].(*dns.A); !ok || a.A.String() != "192.0.2.176" {
		t.Fatalf("answer %v, want 192.0.2.176", rrset.RRs[0])
	}
}

// The same, with the state built by the real referral path. A private zone's
// servers refer a child to an out-of-bailiwick nameserver with no glue: the
// child's map is empty, and the nameserver's address lookup starts. Its AAAA
// comes back at once and its A slowly; the child's map is filled only when
// both are in (lookupServerAddrs, storeZoneServers). A CNAME chased into the
// child in that window asks the nameserver, whose address it has, and gets
// the child's answer, not the root's NXDOMAIN.
func TestCNAMEChaseIntoAPrivateGluelessChildAsksItsNameserver(t *testing.T) {
	const (
		parent = "emptycut-corp2.test."
		zone   = "lab.emptycut-corp2.test."
		target = "www.lab.emptycut-corp2.test."
		nsname = "ns.emptycut-dns2.test."
	)
	rootSOA := mustRR(t, ". 300 IN SOA a.root-emptycut.test. hostmaster.root-emptycut.test. 1 7200 1800 604800 300")
	zoneSOA := mustRR(t, zone+" 300 IN SOA "+nsname+" hostmaster."+zone+" 1 7200 1800 604800 300")
	nsAAAA := mustRR(t, nsname+" 300 IN AAAA ::1")
	answer := mustRR(t, target+" 300 IN A 192.0.2.177")
	var rootAskedForTarget atomic.Int32
	release := make(chan struct{})
	port := startRefDouble(t, net.IPv4(127, 0, 0, 1), 0, func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		m.Authoritative = true
		q := r.Question[0]
		switch name := dns.CanonicalName(q.Name); {
		case name == nsname && q.Qtype == dns.TypeAAAA:
			m.Answer = append(m.Answer, nsAAAA)
		case name == nsname:
			select { // the A is slow
			case <-time.After(3 * time.Second):
			case <-release:
			}
			m.Ns = append(m.Ns, rootSOA)
		default:
			if name == target {
				rootAskedForTarget.Add(1)
			}
			m.Rcode = dns.RcodeNameError // the public tree has no private zone
			m.Ns = append(m.Ns, rootSOA)
		}
		_ = w.WriteMsg(m)
	})
	emptyCutZoneDouble(t, port, target, answer, zoneSOA)
	t.Cleanup(func() { close(release) }) // before the doubles shut down
	imr := emptyCutImr(t, port)

	ctx := context.Background()
	ref := new(dns.Msg)
	ref.SetQuestion(target, dns.TypeA)
	ref.Response = true
	ref.Ns = []dns.RR{mustRR(t, zone+" 300 IN NS "+nsname)}
	// The referral's own walk follows the glueless cut in place
	// (walkGluelessZone) and would wait there for the slow A. A short deadline
	// stops it waiting; the lookup it started goes on (nsLookup), and the
	// window stays open for the chase.
	rctx, rcancel := context.WithTimeout(ctx, 300*time.Millisecond)
	_, _, cctx, _, err := imr.handleReferral(rctx, target, dns.TypeA, ref, false,
		map[string]bool{}, parent, core.TransportDo53, edns0.PrivacyNone, nil)
	rcancel()
	if err == nil || cctx == cache.ContextAnswer {
		t.Fatalf("referral: context %s, err %v; want its walk stopped by its deadline", cache.CacheContextToString[cctx], err)
	}
	srv := imr.Cache.GetOrCreateAuthServer(nsname)
	deadline := time.Now().Add(2 * time.Second)
	for len(srv.GetAddrs()) == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if len(srv.GetAddrs()) == 0 {
		t.Fatal("precondition: the nameserver's AAAA did not come in")
	}
	if sm, _ := imr.Cache.ServerMapCopy(zone); len(sm) != 0 {
		t.Fatalf("precondition: %s already has %d servers in its map", zone, len(sm))
	}

	rrset, rcode, cctx, _, err := imr.chaseCNAME(ctx, "alias."+parent, target, dns.TypeA, core.TransportDo53, false, edns0.PrivacyNone)
	if err != nil || rrset == nil || len(rrset.RRs) != 1 {
		t.Fatalf("chase: rcode %s, context %s, rrset %v, err %v (root asked for the target %d times); want the child's answer",
			dns.RcodeToString[rcode], cache.CacheContextToString[cctx], rrset, err, rootAskedForTarget.Load())
	}
	if a, ok := rrset.RRs[0].(*dns.A); !ok || a.A.String() != "192.0.2.177" {
		t.Fatalf("answer %v, want 192.0.2.177", rrset.RRs[0])
	}
	if c := imr.Cache.Get(target, dns.TypeA); c == nil || c.Context != cache.ContextAnswer {
		t.Errorf("cached for %s A: %+v, want the child's answer", target, c)
	}
}
