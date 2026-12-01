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

	"github.com/johanix/tdns/v2/cache"
	"github.com/johanix/tdns/v2/core"
	"github.com/johanix/tdns/v2/edns0"
	"github.com/miekg/dns"
)

// A reply whose answer section does not answer the question, with a referral
// in its authority section (an embedded referral), is followed as the same
// reply without the answer section would be. The delegation is cached as any
// referral's is (handleReferral). It used to be followed with only the
// nameservers' glue stored: for a delegation without glue that left the child
// with an empty server map and no NS RRset, and every lookup below it failed
// until the cache was flushed.
//
// These tests run with qname minimisation off, the default. With it on, the
// minimisation probe meets the referral first and has its own handling of it.

const (
	embParent = "embref.test."
	embZone   = "kid.embref.test."
	embOther  = "embns.test."
	embNS     = "ns.embns.test."
)

// embeddedReferralImr: the parent of embZone, reached as a stub on 127.0.0.1,
// answers every query under embZone with an unrelated record in the answer
// section, embZone's delegation to embNS (in another zone, so without glue)
// in the authority section, and rcode. With parentSOA the authority section
// also holds the parent's SOA. embNS's zone and embZone itself are on ::1.
// The counter records the DS questions for embZone the parent received.
func embeddedReferralImr(t *testing.T, rcode int, parentSOA bool) (*Imr, *atomic.Int32) {
	t.Helper()
	unrelated := mustRR(t, "unrelated."+embParent+" 300 IN TXT \"not the answer\"")
	delegation := mustRR(t, embZone+" 300 IN NS "+embNS)
	soa := func(zone string) dns.RR {
		return mustRR(t, zone+" 300 IN SOA ns."+zone+" hostmaster."+zone+" 1 7200 1800 604800 300")
	}
	nsAAAA := mustRR(t, embNS+" 300 IN AAAA ::1")

	var dsQuestions atomic.Int32
	port := startRefDouble(t, net.IPv4(127, 0, 0, 1), 0, func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		q := r.Question[0]
		if q.Qtype == dns.TypeDS && dns.CanonicalName(q.Name) == embZone {
			dsQuestions.Add(1)
		}
		if dns.IsSubDomain(embZone, dns.CanonicalName(q.Name)) {
			m.Rcode = rcode
			m.Answer = append(m.Answer, unrelated)
			m.Ns = append(m.Ns, delegation)
			if parentSOA {
				m.Ns = append(m.Ns, soa(embParent))
			}
		} else {
			m.Authoritative = true
			m.Ns = append(m.Ns, soa(embParent))
		}
		_ = w.WriteMsg(m)
	})
	startRefDouble(t, net.IPv6loopback, port, func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		m.Authoritative = true
		q := r.Question[0]
		switch name := dns.CanonicalName(q.Name); {
		case name == embNS && q.Qtype == dns.TypeAAAA:
			m.Answer = append(m.Answer, nsAAAA)
		case dns.IsSubDomain(embZone, name) && q.Qtype == dns.TypeA:
			m.Answer = append(m.Answer, mustRR(t, name+" 300 IN A 192.0.2.81"))
		case dns.IsSubDomain(embZone, name):
			m.Ns = append(m.Ns, soa(embZone))
		default:
			m.Ns = append(m.Ns, soa(embOther))
		}
		_ = w.WriteMsg(m)
	})
	imr := verdictImr(t, false)
	p := strconv.Itoa(port)
	imr.Cache.DNSClient[core.TransportDo53] = core.NewDNSClient(core.TransportDo53, p, nil)
	imr.Cache.DNSClient[core.TransportDo53TCP] = core.NewDNSClient(core.TransportDo53TCP, p, nil)
	for zone, addr := range map[string]string{embParent: "127.0.0.1", embOther: "::1"} {
		if err := imr.Cache.AddStub(zone, []cache.AuthServer{
			{Name: "ns." + zone, Addrs: []string{addr}},
		}); err != nil {
			t.Fatalf("AddStub %s: %v", zone, err)
		}
	}
	imr.Cache.ZoneMap.Set(".", &cache.Zone{ZoneName: ".", State: cache.ValidationStateIndeterminate})
	return imr, &dsQuestions
}

// The first lookup below the child is answered, the delegation is cached, and
// a later lookup of another name below the child is answered too. Before, both
// were SERVFAIL: the child's server map was stored empty and its NS RRset not
// at all, so its nameservers could not be looked up.
func TestAnEmbeddedReferralIsCachedAndFollowed(t *testing.T) {
	imr, _ := embeddedReferralImr(t, dns.RcodeSuccess, false)
	for _, qname := range []string{"www." + embZone, "mail." + embZone} {
		got := askReferralImr(t, imr, qname)
		if got.Rcode != dns.RcodeSuccess || len(got.Answer) != 1 {
			t.Fatalf("%s: got %s with %d answers, want the answer from the child:\n%s",
				qname, dns.RcodeToString[got.Rcode], len(got.Answer), got)
		}
		ns := imr.Cache.Get(embZone, dns.TypeNS)
		if ns == nil || ns.RRset == nil || len(ns.RRset.RRs) != 1 || ns.Context != cache.ContextReferral {
			t.Fatalf("%s: %s NS is %+v, want the referral's NS RRset cached", qname, embZone, ns)
		}
	}
}

// A reply the referral path would not follow is not followed beside an answer
// either, and leaves nothing for the child: no NS RRset, and no server map.
// An NXDOMAIN, or a reply with an SOA that speaks for the name, is not a
// referral. Before, the server map was stored empty here too, and every later
// lookup below the child failed without asking anyone.
func TestAnEmbeddedReferralTheReferralPathRefusesCachesNothing(t *testing.T) {
	for _, tc := range []struct {
		name      string
		rcode     int
		parentSOA bool
	}{
		{"NXDOMAIN", dns.RcodeNameError, false},
		{"SOA of the parent", dns.RcodeSuccess, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			imr, _ := embeddedReferralImr(t, tc.rcode, tc.parentSOA)
			askReferralImr(t, imr, "www."+embZone)
			if ns := imr.Cache.Get(embZone, dns.TypeNS); ns != nil {
				t.Errorf("%s NS cached: %+v", embZone, ns)
			}
			if sm, ok := imr.Cache.ServerMapCopy(embZone); ok {
				t.Errorf("%s has a server map (%d servers), want none", embZone, len(sm))
			}
		})
	}
}

// The DS for the child is asked of the parent (FindClosestKnownZoneFor), and
// this parent answers it with the embedded referral to the child. Following
// that referral asks the parent again, which sends the same reply: the lookup
// ends there, as a second referral to a zone already followed does
// (handleReferral). Before, the referral was followed with nothing recorded,
// and the parent was asked again and again until the caller's deadline.
func TestAnEmbeddedReferralBackToTheParentEnds(t *testing.T) {
	imr, dsQuestions := embeddedReferralImr(t, dns.RcodeSuccess, false)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_, _, _, _, err := imr.IterativeDNSQuery(ctx, embZone, dns.TypeDS, nil, false, edns0.PrivacyNone)
	if err == nil {
		t.Error("no error, but the parent answers the DS question only with a referral to the child")
	}
	if ctx.Err() != nil {
		t.Errorf("the lookup ran until the deadline: %v", err)
	}
	// At least once: a lookup that fails before it reaches the parent passes
	// the checks above too, and would show nothing about the referral loop.
	if n := dsQuestions.Load(); n < 1 || n > 2 {
		t.Errorf("the parent was asked for the DS %d times, want 1 or 2", n)
	}
}
