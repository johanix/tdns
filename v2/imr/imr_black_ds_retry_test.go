/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 *
 * A referral whose DS does not validate is asked of the parent's other
 * servers before the child is treated as Bogus.
 */
package imr

import (
	"net"
	"strconv"
	"testing"
	"time"

	cache "github.com/johanix/tdns/v2/cache"
	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

const (
	blackParent = "black.example."
	blackKid    = "kid." + blackParent
	blackWWW    = "www." + blackKid
	blackKidNS  = "ns." + blackKid
)

// A parent with two servers. The faster one refers with a DS whose signature
// does not verify; the other refers with the DS that does. The child's answer
// validates, and the client gets AD.
func TestAReferralWithABogusDSIsAskedOfTheParentsOtherServer(t *testing.T) {
	imr := blackImr(t, false)
	m := askReferralImr(t, imr, blackWWW)
	if m.Rcode != dns.RcodeSuccess || !m.AuthenticatedData {
		t.Fatalf("rcode %s, AD %v; want NOERROR with AD", dns.RcodeToString[m.Rcode], m.AuthenticatedData)
	}
}

// When every server of the parent sends the same bad DS, the answer stays
// SERVFAIL.
func TestAReferralWithABogusDSFromEveryServerStaysBogus(t *testing.T) {
	imr := blackImr(t, true)
	m := askReferralImr(t, imr, blackWWW)
	if m.Rcode != dns.RcodeServerFailure {
		t.Fatalf("rcode %s; want SERVFAIL", dns.RcodeToString[m.Rcode])
	}
}

func blackImr(t *testing.T, bothBad bool) *Imr {
	t.Helper()
	parent, kid := newRefKey(t, blackParent), newRefKey(t, blackKid)
	ds := kid.key.ToDS(dns.SHA256)
	ds.Hdr.Ttl = 300
	goodDS := parent.sign(t, ds)
	badDS := append([]dns.RR{}, goodDS...)
	badSig := dns.Copy(goodDS[1]).(*dns.RRSIG)
	badSig.Signature = "AAAA" + badSig.Signature[4:]
	badDS[1] = badSig

	delegation := mustRR(t, blackKid+" 300 IN NS "+blackKidNS)
	glue := mustRR(t, blackKidNS+" 300 IN A 127.0.0.1")
	refer := func(dsRRs []dns.RR) dns.HandlerFunc {
		return func(w dns.ResponseWriter, r *dns.Msg) {
			m := new(dns.Msg)
			m.SetReply(r)
			m.Authoritative = true
			q := r.Question[0]
			name := dns.CanonicalName(q.Name)
			switch {
			case q.Qtype == dns.TypeDNSKEY && name == blackParent:
				m.Answer = parent.sign(t, parent.key)
			case q.Qtype == dns.TypeDS && name == blackKid:
				m.Answer = dsRRs
			case dns.IsSubDomain(blackKid, name) || name == blackKid:
				m.Authoritative = false
				m.Ns = append(append([]dns.RR{}, delegation), dsRRs...)
				m.Extra = append(m.Extra, glue)
			default:
				m.Ns = parent.sign(t, mustRR(t, blackParent+" 300 IN SOA ns."+blackParent+" hostmaster."+blackParent+" 1 7200 1800 604800 300"))
			}
			_ = w.WriteMsg(m)
		}
	}
	port := startRefDouble(t, net.IPv4(127, 0, 0, 1), 0, refer(badDS))
	good := badDS
	if !bothBad {
		good = goodDS
	}
	startRefDouble(t, net.IPv6loopback, port, refer(good))
	// The child answers on the same address as the bad parent. Its questions
	// are the ones under the child, which the parent handler above refers.
	startRefDouble(t, net.IPv4(127, 0, 0, 1), port, func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		m.Authoritative = true
		q := r.Question[0]
		name := dns.CanonicalName(q.Name)
		switch {
		case q.Qtype == dns.TypeDNSKEY && name == blackKid:
			m.Answer = kid.sign(t, kid.key)
		case q.Qtype == dns.TypeA && name == blackWWW:
			m.Answer = kid.sign(t, mustRR(t, blackWWW+" 300 IN A 192.0.2.10"))
		default:
			m.Ns = kid.sign(t, mustRR(t, blackKid+" 300 IN SOA "+blackKidNS+" hostmaster."+blackKid+" 1 7200 1800 604800 300"))
		}
		_ = w.WriteMsg(m)
	})

	imr := verdictImr(t, true)
	imr.Options[OptUseTransportSignals] = "false"
	p := strconv.Itoa(port)
	imr.Cache.DNSClient[core.TransportDo53] = core.NewDNSClient(core.TransportDo53, p, nil)
	imr.Cache.DNSClient[core.TransportDo53TCP] = core.NewDNSClient(core.TransportDo53TCP, p, nil)
	if err := imr.Cache.AddStub(blackParent, []cache.AuthServer{
		{Name: "ns-bad." + blackParent, Addrs: []string{"127.0.0.1"}},
		{Name: "ns-good." + blackParent, Addrs: []string{"::1"}},
	}); err != nil {
		t.Fatalf("AddStub: %v", err)
	}
	imr.Cache.AddTrustAnchorKey(blackParent, parent.key)
	imr.Cache.ZoneMap.Set(blackParent, &cache.Zone{ZoneName: blackParent, State: cache.ValidationStateSecure})
	sm, _ := imr.Cache.ServerMap.Get(blackParent)
	sm[cache.ServerKey("ns-bad."+blackParent)].RecordRTT("127.0.0.1", core.TransportDo53, time.Millisecond)
	sm[cache.ServerKey("ns-good."+blackParent)].RecordRTT("::1", core.TransportDo53, 150*time.Millisecond)
	return imr
}
