/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package imr

import (
	"net"
	"strconv"
	"testing"

	"github.com/johanix/tdns/v2/cache"
	"github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

// A stub server whose IPv6 address is configured in brackets is asked at that
// address (#1203). The address reached the server as written, and the client
// joined its port onto it as a host: every attempt dialed "[[::1]]:port",
// which fails with "missing port in address", and the stub zone answered
// SERVFAIL. The same server learned from a referral is another instance, with
// the address an AAAA record gives, and was dialed as it should be.
func TestAStubAddressInBracketsIsDialed(t *testing.T) {
	const zone = "bracket.test."
	port := startRefDouble(t, net.IPv6loopback, 0, func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		m.Authoritative = true
		if q := r.Question[0]; q.Qtype == dns.TypeA && dns.IsSubDomain(zone, dns.CanonicalName(q.Name)) {
			m.Answer = append(m.Answer, mustRR(t, dns.CanonicalName(q.Name)+" 300 IN A 192.0.2.82"))
		} else {
			m.Ns = append(m.Ns, mustRR(t, zone+" 300 IN SOA ns."+zone+" hostmaster."+zone+" 1 7200 1800 604800 300"))
		}
		_ = w.WriteMsg(m)
	})
	imr := verdictImr(t, false)
	p := strconv.Itoa(port)
	imr.Cache.DNSClient[core.TransportDo53] = core.NewDNSClient(core.TransportDo53, p, nil)
	imr.Cache.DNSClient[core.TransportDo53TCP] = core.NewDNSClient(core.TransportDo53TCP, p, nil)
	if err := imr.Cache.AddStub(zone, []cache.AuthServer{{Name: "ns." + zone, Addrs: []string{"[::1]"}}}); err != nil {
		t.Fatalf("AddStub: %v", err)
	}
	imr.Cache.ZoneMap.Set(".", &cache.Zone{ZoneName: ".", State: cache.ValidationStateIndeterminate})

	got := askReferralImr(t, imr, "www."+zone)
	if got.Rcode != dns.RcodeSuccess || len(got.Answer) != 1 {
		t.Fatalf("www.%s: got %s with %d answers, want the stub server's answer:\n%s",
			zone, dns.RcodeToString[got.Rcode], len(got.Answer), got)
	}
}
