/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 *
 * A signed zone whose parent publishes its first DS: denials from the zone.
 */
package imr

import (
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	cache "github.com/johanix/tdns/v2/cache"
	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

// firstDSRig is a resolver with a trust anchor for sec.example. and an
// authoritative double, on one address, for sec.example. and for
// kid.sec.example., which is signed and has no DS until publishDS. The double
// denies every name in kid but those in answers, with one NSEC, or one NSEC3,
// that covers the whole zone.
type firstDSRig struct {
	t       *testing.T
	imr     *Imr
	mu      sync.Mutex
	answers map[string]*dns.Msg // by "qname qtype"
	denial  []dns.RR            // the authority section of every other answer from kid
	parent  *fwdSecKey
	kid     *fwdSecKey
}

func (r *firstDSRig) ServeDNS(w dns.ResponseWriter, q *dns.Msg) {
	name := strings.ToLower(q.Question[0].Name)
	m := new(dns.Msg)
	m.SetReply(q)
	m.Authoritative = true
	r.mu.Lock()
	a := r.answers[name+" "+dns.TypeToString[q.Question[0].Qtype]]
	denial := r.denial
	r.mu.Unlock()
	switch {
	case a != nil:
		m.Rcode, m.Answer, m.Ns = a.Rcode, a.Answer, a.Ns
	case dns.IsSubDomain(fwdSecKid, name) && name != fwdSecKid:
		m.Rcode, m.Ns = dns.RcodeNameError, denial
	default:
		m.Rcode = dns.RcodeRefused
	}
	_ = w.WriteMsg(m)
}

// sign returns rrs followed by k's signature over them, valid for a week.
func (r *firstDSRig) sign(k *fwdSecKey, rrs ...dns.RR) []dns.RR {
	r.t.Helper()
	return k.signAt(r.t, time.Now().Add(-time.Hour), time.Now().Add(7*24*time.Hour), rrs...)
}

func (r *firstDSRig) set(key string, m *dns.Msg) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.answers[key] = m
}

// newFirstDSRig is a rig whose kid has the TTL ttl on every record, its SOA
// MINIMUM included. The zone states' recheck interval is an hour until
// publishDS.
func newFirstDSRig(t *testing.T, ttl int, nsec3 bool) *firstDSRig {
	t.Helper()
	r := &firstDSRig{t: t, parent: newFwdSecKey(t, fwdSecParent), kid: newFwdSecKey(t, fwdSecKid)}
	rr := func(format string, a ...any) dns.RR { return fwdSecRR(t, fmt.Sprintf(format, a...)) }
	soa := r.sign(r.kid, rr("%s %d IN SOA ns.%s h.%s 1 7200 1800 604800 %d", fwdSecKid, ttl, fwdSecKid, fwdSecKid, ttl))
	proof := rr("%s %d IN NSEC zzz.%s SOA NS RRSIG NSEC DNSKEY", fwdSecKid, ttl, fwdSecKid)
	if nsec3 {
		h := dns.HashName(fwdSecKid, dns.SHA1, 0, "") // the only one in the zone: its own next
		proof = rr("%s.%s %d IN NSEC3 1 0 0 - %s NS SOA RRSIG DNSKEY NSEC3PARAM", h, fwdSecKid, ttl, h)
	}
	r.denial = append(append([]dns.RR{}, soa...), r.sign(r.kid, proof)...)
	noDS := append(r.sign(r.parent, rr("%s 60 IN SOA ns.%s h.%s 1 7200 1800 604800 60", fwdSecParent, fwdSecParent, fwdSecParent)),
		r.sign(r.parent, rr("%s 60 IN NSEC zzz.%s NS RRSIG NSEC", fwdSecKid, fwdSecParent))...)
	r.answers = map[string]*dns.Msg{
		fwdSecParent + " DNSKEY": {Answer: r.sign(r.parent, dns.Copy(r.parent.dnskey))},
		fwdSecKid + " DNSKEY":    {Answer: r.sign(r.kid, dns.Copy(r.kid.dnskey))},
		fwdSecKid + " SOA":       {Answer: soa},
		fwdSecKid + " DS":        {Ns: noDS},
	}

	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Skipf("cannot listen on 127.0.0.1: %v", err)
	}
	started := make(chan struct{})
	srv := &dns.Server{PacketConn: pc, Handler: r, NotifyStartedFunc: func() { close(started) }}
	go func() { _ = srv.ActivateAndServe() }()
	<-started
	t.Cleanup(func() { _ = srv.Shutdown() })
	port := strconv.Itoa(pc.LocalAddr().(*net.UDPAddr).Port)

	r.imr = newTestImr(t)
	r.imr.Cache.DnskeyCache = cache.NewDnskeyCache() // not the process-wide one
	r.imr.Cache.DNSClient[core.TransportDo53] = core.NewDNSClient(core.TransportDo53, port, nil)
	r.imr.Cache.DNSClient[core.TransportDo53TCP] = core.NewDNSClient(core.TransportDo53TCP, port, nil)
	if err := r.imr.Cache.AddStub(fwdSecParent, []cache.AuthServer{{Name: "ns." + fwdSecParent, Addrs: []string{"127.0.0.1"}}}); err != nil {
		t.Fatalf("AddStub: %v", err)
	}
	r.imr.Cache.AddTrustAnchorKey(fwdSecParent, r.parent.dnskey)
	r.imr.Cache.ZoneMap.Set(fwdSecParent, &cache.Zone{ZoneName: fwdSecParent, State: cache.ValidationStateSecure})
	cache.SetZoneStateRecheck(time.Hour)
	t.Cleanup(func() { cache.SetZoneStateRecheck(0) })
	return r
}

// publishDS has the parent publish kid's first DS, and makes a recheck of
// kid's Insecure state due.
func (r *firstDSRig) publishDS() {
	r.t.Helper()
	r.set(fwdSecKid+" DS", &dns.Msg{Answer: r.sign(r.parent, r.kid.dnskey.ToDS(dns.SHA256))})
	cache.SetZoneStateRecheck(time.Nanosecond)
}

func (r *firstDSRig) kidState() string {
	z, ok := r.imr.Cache.ZoneMap.Get(fwdSecKid)
	if !ok {
		return "not known"
	}
	return cache.ValidationStateToString[z.GetState()]
}

// entry describes the cache entry for <name, qtype>, read without dropping it.
func (r *firstDSRig) entry(name string, qtype uint16) string {
	c := r.imr.Cache.Peek(name, qtype)
	if c == nil {
		return "none"
	}
	left := c.Expiration.Sub(cache.Now()).Round(time.Second)
	return fmt.Sprintf("%s/%s", cache.ValidationStateToString[c.State], left)
}

// ask asks <qname, qtype> as a client that sets DO does, and logs what it gets.
func (r *firstDSRig) ask(when, qname string, qtype uint16) *dns.Msg {
	r.t.Helper()
	m := askKid(r.t, r.imr, qname, qtype)
	ede := "-"
	if opt := m.IsEdns0(); opt != nil {
		for _, o := range opt.Option {
			if e, ok := o.(*dns.EDNS0_EDE); ok {
				ede = fmt.Sprintf("%d (%s)", e.InfoCode, e.ExtraText)
			}
		}
	}
	r.t.Logf("%-28s %-26s %-4s %-8s AD=%-5v zone=%-8s SOA=%-12s EDE %s", when, qname, dns.TypeToString[qtype],
		dns.RcodeToString[m.Rcode], m.AuthenticatedData, r.kidState(), r.entry(fwdSecKid, dns.TypeSOA), ede)
	return m
}

func (r *firstDSRig) wantDenial(when, qname string, ad bool) {
	r.t.Helper()
	m := r.ask(when, qname, dns.TypeA)
	if m.Rcode != dns.RcodeNameError || m.AuthenticatedData != ad {
		r.t.Errorf("%s: %s A: %s AD=%v EDE %d; want NXDOMAIN AD=%v", when, qname,
			dns.RcodeToString[m.Rcode], m.AuthenticatedData, edeOf(m), ad)
	}
}

// A signed zone without a DS is Insecure: its denials are NXDOMAIN without AD.
// Once its parent publishes the first DS and the resolver has found it
// (recheckInsecureZone), they are NXDOMAIN with AD. They were SERVFAIL with
// EDE 6: each denial's SOA was judged by the verdict cached with it while the
// zone was Insecure, which a zone now Secure made Bogus. The denial then cached
// the SOA again with that verdict for its whole TTL, so names asked for more
// often than that kept the zone's denials SERVFAIL for good.
func TestDenialsAfterAZonesFirstDS(t *testing.T) {
	for _, nsec3 := range []bool{false, true} {
		t.Run(map[bool]string{false: "NSEC", true: "NSEC3"}[nsec3], func(t *testing.T) {
			start := time.Now().Truncate(time.Second)
			path := startTestDataClock(t, start)
			r := newFirstDSRig(t, 60, nsec3)
			for i := range 2 {
				r.wantDenial("before the DS", fmt.Sprintf("before%d.%s", i, fwdSecKid), false)
			}
			r.publishDS()
			// The question that finds the DS, and one every 30 s for longer than
			// the TTL of anything the resolver holds from the zone.
			for s := 0; s <= 150; s += 30 {
				writeFaketimeFile(t, path, start.Add(time.Duration(s)*time.Second))
				r.wantDenial(fmt.Sprintf("the DS is out, %d s", s), fmt.Sprintf("after%d.%s", s, fwdSecKid), true)
			}
			if st := r.kidState(); st != "secure" {
				t.Errorf("kid is held %s, want secure", st)
			}
		})
	}
}
