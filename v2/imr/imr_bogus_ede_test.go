/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 *
 * An answer that fails validation beneath a trust anchor is SERVFAIL with
 * the EDE that says why (RFC 8914): DNSSEC Bogus, or the more specific code
 * where one fits. EDE 5, DNSSEC Indeterminate, is for a chain that cannot
 * be built.
 */
package imr

import (
	"context"
	"crypto"
	"strconv"
	"testing"
	"time"

	"github.com/johanix/tdns/v2/cache"
	core "github.com/johanix/tdns/v2/core"
	"github.com/johanix/tdns/v2/edns0"
	"github.com/miekg/dns"
)

// newFwdSecKeyWithFlags is newFwdSecKey for a key with flags: 256 for a ZSK.
func newFwdSecKeyWithFlags(t *testing.T, zone string, flags uint16) *fwdSecKey {
	t.Helper()
	k := &dns.DNSKEY{Hdr: dns.RR_Header{Name: zone, Rrtype: dns.TypeDNSKEY, Class: dns.ClassINET, Ttl: 300},
		Flags: flags, Protocol: 3, Algorithm: dns.ED25519}
	p, err := generateSigningKey(k, 256)
	if err != nil {
		t.Fatal(err)
	}
	return &fwdSecKey{dnskey: k, priv: p.(crypto.Signer)}
}

// kidImr is a resolver that holds a trust anchor for sec.example., parent's
// key, and reaches a double that serves answers: forwarding "." to it, or,
// iterative, through a stub for sec.example. that points at it.
func kidImr(t *testing.T, iterative bool, parent *fwdSecKey, answers map[string]*dns.Msg) *Imr {
	t.Helper()
	addr, port := startSignedForwardUpstream(t, answers)
	var imr *Imr
	if iterative {
		imr = newTestImr(t)
		p := strconv.Itoa(int(port))
		imr.Cache.DNSClient[core.TransportDo53] = core.NewDNSClient(core.TransportDo53, p, nil)
		imr.Cache.DNSClient[core.TransportDo53TCP] = core.NewDNSClient(core.TransportDo53TCP, p, nil)
		if err := imr.Cache.AddStub(fwdSecParent, []cache.AuthServer{{Name: "ns." + fwdSecParent, Addrs: []string{addr}}}); err != nil {
			t.Fatalf("AddStub: %v", err)
		}
	} else {
		imr = newForwardTestImr(t, []ForwardConf{{Zone: ".", Upstreams: []UpstreamConf{{Addr: addr, Port: port}}}})
		if err := imr.Cache.PrimeFromHintsOnly(""); err != nil {
			t.Fatalf("PrimeFromHintsOnly: %v", err)
		}
	}
	imr.Cache.DnskeyCache = cache.NewDnskeyCache() // not the process-wide one
	imr.Cache.AddTrustAnchorKey(fwdSecParent, parent.dnskey)
	imr.Cache.ZoneMap.Set(fwdSecParent, &cache.Zone{ZoneName: fwdSecParent, State: cache.ValidationStateSecure})
	return imr
}

// askKid asks imr for <qname, qtype> with DO, as a validating client does.
func askKid(t *testing.T, imr *Imr, qname string, qtype uint16) *dns.Msg {
	t.Helper()
	r := new(dns.Msg)
	r.SetQuestion(qname, qtype)
	r.SetEdns0(4096, true)
	cw := &captureWriter{}
	imr.Responder(context.Background(), cw, r, qname, qtype, &edns0.MsgOptions{RD: true, DO: true})
	if cw.got == nil {
		t.Fatalf("%s %s: nothing written", qname, dns.TypeToString[qtype])
	}
	return cw.got
}

// THE DEFECTS, through the resolver, fresh and from the cache. kid.sec.example.
// is signed, and sec.example., which the resolver holds a trust anchor for,
// has a DS for it: an answer from kid that fails validation is Bogus (RFC
// 4035 section 4.3). Where the failure was in kid's keys it was served with
// EDE 5 (#1218, #1232, #813), and where it was in the answer's own signature
// with EDE 6 where RFC 8914 has a more specific code (#1219).
func TestABogusAnswerIsServedWithTheEDEThatSaysWhy(t *testing.T) {
	expired := [2]time.Time{time.Now().Add(-2 * time.Hour), time.Now().Add(-time.Hour)}
	cases := []struct {
		name    string
		answers func(t *testing.T, ksk, zsk *fwdSecKey) (ds *dns.DS, dnskey, www []dns.RR)
		ede     uint16
	}{
		{"the DS matches no DNSKEY", func(t *testing.T, ksk, zsk *fwdSecKey) (*dns.DS, []dns.RR, []dns.RR) {
			other := newFwdSecKey(t, fwdSecKid)
			return other.dnskey.ToDS(dns.SHA256), ksk.sign(t, dns.Copy(ksk.dnskey), dns.Copy(zsk.dnskey)),
				zsk.sign(t, fwdSecRR(t, fwdSecWWW+" 300 IN A 192.0.2.7"))
		}, dns.ExtendedErrorCodeDNSKEYMissing},
		{"every signature in the zone has expired", func(t *testing.T, ksk, zsk *fwdSecKey) (*dns.DS, []dns.RR, []dns.RR) {
			return ksk.dnskey.ToDS(dns.SHA256), ksk.signAt(t, expired[0], expired[1], dns.Copy(ksk.dnskey), dns.Copy(zsk.dnskey)),
				zsk.signAt(t, expired[0], expired[1], fwdSecRR(t, fwdSecWWW+" 300 IN A 192.0.2.7"))
		}, dns.ExtendedErrorCodeSignatureExpired},
		{"the ZSK was removed from the DNSKEY RRset after signing", func(t *testing.T, ksk, zsk *fwdSecKey) (*dns.DS, []dns.RR, []dns.RR) {
			keys := ksk.sign(t, dns.Copy(ksk.dnskey), dns.Copy(zsk.dnskey))
			return ksk.dnskey.ToDS(dns.SHA256), []dns.RR{keys[0], keys[2]},
				zsk.sign(t, fwdSecRR(t, fwdSecWWW+" 300 IN A 192.0.2.7"))
		}, dns.ExtendedErrorCodeDNSBogus},
		{"the answer's RRSIG claims algorithm 1", func(t *testing.T, ksk, zsk *fwdSecKey) (*dns.DS, []dns.RR, []dns.RR) {
			www := zsk.sign(t, fwdSecRR(t, fwdSecWWW+" 300 IN A 192.0.2.7"))
			www[1].(*dns.RRSIG).Algorithm = dns.RSAMD5
			return ksk.dnskey.ToDS(dns.SHA256), ksk.sign(t, dns.Copy(ksk.dnskey), dns.Copy(zsk.dnskey)), www
		}, dns.ExtendedErrorCodeUnsupportedDNSKEYAlgorithm},
	}
	for _, c := range cases {
		for _, mode := range []string{"forwarded", "iterative"} {
			t.Run(c.name+"/"+mode, func(t *testing.T) {
				parent := newFwdSecKey(t, fwdSecParent)
				ksk, zsk := newFwdSecKey(t, fwdSecKid), newFwdSecKeyWithFlags(t, fwdSecKid, 256)
				ds, dnskey, www := c.answers(t, ksk, zsk)
				imr := kidImr(t, mode == "iterative", parent, map[string]*dns.Msg{
					fwdSecWWW + " A":         {Answer: www},
					fwdSecKid + " DNSKEY":    {Answer: dnskey},
					fwdSecKid + " DS":        {Answer: parent.sign(t, ds)},
					fwdSecParent + " DNSKEY": {Answer: parent.sign(t, dns.Copy(parent.dnskey))},
				})
				for _, path := range []string{"fresh", "cached"} {
					m := askKid(t, imr, fwdSecWWW, dns.TypeA)
					if m.Rcode != dns.RcodeServerFailure || len(m.Answer) != 0 {
						t.Fatalf("%s: rcode %s with %d answer RRs; want SERVFAIL", path, dns.RcodeToString[m.Rcode], len(m.Answer))
					}
					if got := edeOf(m); got != c.ede {
						t.Errorf("%s: EDE %d, want %d", path, got, c.ede)
					}
				}
			})
		}
	}
}

// A denial from kid whose records fail validation is not taken, and the next
// server is asked; when none is left the SERVFAIL says why, fresh and asked
// again. A denial whose signer's keys did not validate was Indeterminate,
// cached, and served with EDE 5 (#1232, #813); one whose own signature
// failed carried no EDE at all.
func TestADenialThatFailsValidationIsServedWithTheEDEThatSaysWhy(t *testing.T) {
	expired := [2]time.Time{time.Now().Add(-2 * time.Hour), time.Now().Add(-time.Hour)}
	soa := func(t *testing.T) dns.RR {
		return fwdSecRR(t, fwdSecKid+" 300 IN SOA ns."+fwdSecKid+" h."+fwdSecKid+" 1 7200 1800 604800 300")
	}
	nsec := func(t *testing.T) dns.RR {
		return fwdSecRR(t, fwdSecKid+" 300 IN NSEC zzz."+fwdSecKid+" SOA NS RRSIG NSEC DNSKEY")
	}
	cases := []struct {
		name    string
		answers func(t *testing.T, ksk *fwdSecKey) (ds *dns.DS, dnskey, denial []dns.RR)
		ede     uint16
	}{
		{"the DS matches no DNSKEY", func(t *testing.T, ksk *fwdSecKey) (*dns.DS, []dns.RR, []dns.RR) {
			return newFwdSecKey(t, fwdSecKid).dnskey.ToDS(dns.SHA256), ksk.sign(t, dns.Copy(ksk.dnskey)),
				append(ksk.sign(t, soa(t)), ksk.sign(t, nsec(t))...)
		}, dns.ExtendedErrorCodeDNSKEYMissing},
		{"every signature in the zone has expired", func(t *testing.T, ksk *fwdSecKey) (*dns.DS, []dns.RR, []dns.RR) {
			return ksk.dnskey.ToDS(dns.SHA256), ksk.signAt(t, expired[0], expired[1], dns.Copy(ksk.dnskey)),
				append(ksk.signAt(t, expired[0], expired[1], soa(t)), ksk.signAt(t, expired[0], expired[1], nsec(t))...)
		}, dns.ExtendedErrorCodeSignatureExpired},
		{"the NSEC's signature does not verify", func(t *testing.T, ksk *fwdSecKey) (*dns.DS, []dns.RR, []dns.RR) {
			other := ksk.sign(t, fwdSecRR(t, fwdSecKid+" 300 IN NSEC yyy."+fwdSecKid+" SOA NS RRSIG NSEC DNSKEY"))
			return ksk.dnskey.ToDS(dns.SHA256), ksk.sign(t, dns.Copy(ksk.dnskey)),
				append(ksk.sign(t, soa(t)), nsec(t), other[1])
		}, dns.ExtendedErrorCodeDNSBogus},
	}
	const nx = "nx." + fwdSecKid
	for _, c := range cases {
		for _, mode := range []string{"forwarded", "iterative"} {
			t.Run(c.name+"/"+mode, func(t *testing.T) {
				parent, ksk := newFwdSecKey(t, fwdSecParent), newFwdSecKey(t, fwdSecKid)
				ds, dnskey, denial := c.answers(t, ksk)
				imr := kidImr(t, mode == "iterative", parent, map[string]*dns.Msg{
					nx + " A":                {MsgHdr: dns.MsgHdr{Rcode: dns.RcodeNameError}, Ns: denial},
					fwdSecKid + " DNSKEY":    {Answer: dnskey},
					fwdSecKid + " DS":        {Answer: parent.sign(t, ds)},
					fwdSecParent + " DNSKEY": {Answer: parent.sign(t, dns.Copy(parent.dnskey))},
				})
				for _, path := range []string{"fresh", "asked again"} {
					m := askKid(t, imr, nx, dns.TypeA)
					if m.Rcode != dns.RcodeServerFailure {
						t.Fatalf("%s: rcode %s; want SERVFAIL", path, dns.RcodeToString[m.Rcode])
					}
					if got := edeOf(m); got != c.ede {
						t.Errorf("%s: EDE %d, want %d", path, got, c.ede)
					}
				}
			})
		}
	}
}
