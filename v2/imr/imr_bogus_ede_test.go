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
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"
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
	return kidImrLogged(t, iterative, parent, answers, nil)
}

// kidImrLogged is kidImr, its double recording every question it is asked in
// logr when logr is not nil.
func kidImrLogged(t *testing.T, iterative bool, parent *fwdSecKey, answers map[string]*dns.Msg, logr *upstreamLog) *Imr {
	t.Helper()
	addr, port := startLoggedSignedForwardUpstream(t, answers, logr)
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
				logr := &upstreamLog{}
				imr := kidImrLogged(t, mode == "iterative", parent, map[string]*dns.Msg{
					fwdSecWWW + " A":         {Answer: www},
					fwdSecKid + " DNSKEY":    {Answer: dnskey},
					fwdSecKid + " DS":        {Answer: parent.sign(t, ds)},
					fwdSecParent + " DNSKEY": {Answer: parent.sign(t, dns.Copy(parent.dnskey))},
				}, logr)
				fetched := 0
				for _, path := range []string{"fresh", "cached"} {
					m := askKid(t, imr, fwdSecWWW, dns.TypeA)
					if m.Rcode != dns.RcodeServerFailure || len(m.Answer) != 0 {
						t.Fatalf("%s: rcode %s with %d answer RRs; want SERVFAIL", path, dns.RcodeToString[m.Rcode], len(m.Answer))
					}
					if got := edeOf(m); got != c.ede {
						t.Errorf("%s: EDE %d, want %d", path, got, c.ede)
					}
					// The cached SERVFAIL is the Bogus verdict the cache
					// holds: the answer is not fetched again.
					n := len(logr.find(fwdSecWWW, dns.TypeA))
					switch {
					case path == "fresh" && n == 0:
						t.Fatalf("fresh: %s A was never asked upstream", fwdSecWWW)
					case path == "cached" && n != fetched:
						t.Errorf("cached: %s A asked upstream %d times, %d before: not served from the cache", fwdSecWWW, n, fetched)
					}
					fetched = n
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

// askKidCD asks imr for <qname, qtype> with DO, and with CD when cd is set:
// a client that validates for itself.
func askKidCD(t *testing.T, imr *Imr, qname string, qtype uint16, cd bool) *dns.Msg {
	t.Helper()
	r := new(dns.Msg)
	r.SetQuestion(qname, qtype)
	r.SetEdns0(4096, true)
	r.CheckingDisabled = cd
	cw := &captureWriter{}
	imr.Responder(context.Background(), cw, r, qname, qtype, &edns0.MsgOptions{RD: true, DO: true, CD: cd})
	if cw.got == nil {
		t.Fatalf("%s %s: nothing written", qname, dns.TypeToString[qtype])
	}
	return cw.got
}

// kidDenialAnswers is what the double serves for a denial of nx from kid,
// signed by ksk, beneath ds; with ownFails the NSEC's signature does not
// verify. alias, in sec.example., is a CNAME to nx.
func kidDenialAnswers(t *testing.T, parent, ksk *fwdSecKey, ds *dns.DS, ownFails bool, nx, alias string) map[string]*dns.Msg {
	t.Helper()
	soa := fwdSecRR(t, fwdSecKid+" 300 IN SOA ns."+fwdSecKid+" h."+fwdSecKid+" 1 7200 1800 604800 300")
	nsec := fwdSecRR(t, fwdSecKid+" 300 IN NSEC zzz."+fwdSecKid+" SOA NS RRSIG NSEC DNSKEY")
	denial := append(ksk.sign(t, soa), ksk.sign(t, nsec)...)
	if ownFails {
		other := ksk.sign(t, fwdSecRR(t, fwdSecKid+" 300 IN NSEC yyy."+fwdSecKid+" SOA NS RRSIG NSEC DNSKEY"))
		denial = append(ksk.sign(t, soa), nsec, other[1])
	}
	return map[string]*dns.Msg{
		nx + " A":                {MsgHdr: dns.MsgHdr{Rcode: dns.RcodeNameError}, Ns: denial},
		alias + " A":             {Answer: parent.sign(t, fwdSecRR(t, alias+" 300 IN CNAME "+nx))},
		fwdSecKid + " DNSKEY":    {Answer: ksk.sign(t, dns.Copy(ksk.dnskey))},
		fwdSecKid + " DS":        {Answer: parent.sign(t, ds)},
		fwdSecParent + " DNSKEY": {Answer: parent.sign(t, dns.Copy(parent.dnskey))},
	}
}

// missingDenialRecords names what of kid's signed denial -- its SOA and NSEC,
// each with the RRSIG over it -- m's authority section lacks: what a client
// that set CD needs to validate the denial for itself. Empty when nothing is
// missing.
func missingDenialRecords(m *dns.Msg) []string {
	return missingDenialRecordsAt(m, fwdSecKid, fwdSecKid)
}

// missingDenialRecordsAt is missingDenialRecords for a denial whose SOA is
// owned by soa and whose NSEC by nsec.
func missingDenialRecordsAt(m *dns.Msg, soa, nsec string) []string {
	have := map[string]bool{}
	for _, rr := range m.Ns {
		owner := dns.CanonicalName(rr.Header().Name)
		switch rr := rr.(type) {
		case *dns.SOA, *dns.NSEC:
			have[owner+" "+dns.TypeToString[rr.Header().Rrtype]] = true
		case *dns.RRSIG:
			have[owner+" RRSIG "+dns.TypeToString[rr.TypeCovered]] = true
		}
	}
	var missing []string
	soa, nsec = dns.CanonicalName(soa), dns.CanonicalName(nsec)
	for _, want := range []string{soa + " SOA", soa + " RRSIG SOA", nsec + " NSEC", nsec + " RRSIG NSEC"} {
		if !have[want] {
			missing = append(missing, want)
		}
	}
	return missing
}

// A denial whose signer's keys do not validate is cached Bogus, with the EDE
// that says why: a client that leaves validation to the resolver is answered
// SERVFAIL with it, and one that set CD gets the denial (RFC 4035 section
// 3.2.2), without AD and without that EDE, fresh and from the cache. Such a
// denial was not taken once #1232 made it Bogus, and a client that set CD
// got SERVFAIL where it used to get NXDOMAIN.
func TestADenialThroughKeysThatFailIsServedToACDClient(t *testing.T) {
	const nx, alias = "nx." + fwdSecKid, "alias." + fwdSecParent
	for _, mode := range []string{"forwarded", "iterative"} {
		t.Run(mode, func(t *testing.T) {
			parent, ksk := newFwdSecKey(t, fwdSecParent), newFwdSecKey(t, fwdSecKid)
			ds := newFwdSecKey(t, fwdSecKid).dnskey.ToDS(dns.SHA256) // matches no key of kid
			imr := kidImr(t, mode == "iterative", parent, kidDenialAnswers(t, parent, ksk, ds, false, nx, alias))
			for i, cd := range []bool{true, false, true} {
				m := askKidCD(t, imr, nx, dns.TypeA, cd)
				switch {
				case cd && (m.Rcode != dns.RcodeNameError || m.AuthenticatedData || edeOf(m) != 0):
					t.Errorf("ask %d, CD: rcode %s, AD %v, EDE %d; want NXDOMAIN, no AD, no EDE",
						i+1, dns.RcodeToString[m.Rcode], m.AuthenticatedData, edeOf(m))
				case cd && len(missingDenialRecords(m)) > 0:
					t.Errorf("ask %d, CD: the authority section lacks %v; want the signed denial", i+1, missingDenialRecords(m))
				case !cd && (m.Rcode != dns.RcodeServerFailure || edeOf(m) != dns.ExtendedErrorCodeDNSKEYMissing):
					t.Errorf("ask %d: rcode %s, EDE %d; want SERVFAIL, EDE 9", i+1, dns.RcodeToString[m.Rcode], edeOf(m))
				}
			}
		})
	}
}

// THE DEFECT. kid's SOA, asked for on its own, fails through keys that match
// no DS, and is cached Bogus with EDE 9. A denial from kid carries the same
// signed SOA, and its validation reused that verdict without knowing that it
// was the signer's keys that failed: the denial read as one whose own records
// fail, was not taken, and a client that set CD was answered SERVFAIL, where
// it got the denial when the SOA had not been asked for first. The verdict
// cached keeps whose failure it was now.
func TestADenialThroughKeysThatFailIsServedToACDClientAfterItsSOA(t *testing.T) {
	const nx, alias = "nx." + fwdSecKid, "alias." + fwdSecParent
	for _, mode := range []string{"forwarded", "iterative"} {
		t.Run(mode, func(t *testing.T) {
			parent, ksk := newFwdSecKey(t, fwdSecParent), newFwdSecKey(t, fwdSecKid)
			ds := newFwdSecKey(t, fwdSecKid).dnskey.ToDS(dns.SHA256) // matches no key of kid
			answers := kidDenialAnswers(t, parent, ksk, ds, false, nx, alias)
			answers[fwdSecKid+" SOA"] = &dns.Msg{Answer: answers[nx+" A"].Ns[:2]} // the denial's SOA and its RRSIG
			imr := kidImr(t, mode == "iterative", parent, answers)
			if m := askKidCD(t, imr, fwdSecKid, dns.TypeSOA, false); m.Rcode != dns.RcodeServerFailure || edeOf(m) != dns.ExtendedErrorCodeDNSKEYMissing {
				t.Fatalf("SOA: rcode %s, EDE %d; want SERVFAIL, EDE 9", dns.RcodeToString[m.Rcode], edeOf(m))
			}
			if m := askKidCD(t, imr, nx, dns.TypeA, true); m.Rcode != dns.RcodeNameError || m.AuthenticatedData || edeOf(m) != 0 {
				t.Errorf("CD: rcode %s, AD %v, EDE %d; want NXDOMAIN, no AD, no EDE",
					dns.RcodeToString[m.Rcode], m.AuthenticatedData, edeOf(m))
			} else if missing := missingDenialRecords(m); len(missing) > 0 {
				t.Errorf("CD: the authority section lacks %v; want the signed denial", missing)
			}
			if m := askKidCD(t, imr, nx, dns.TypeA, false); m.Rcode != dns.RcodeServerFailure || edeOf(m) != dns.ExtendedErrorCodeDNSKEYMissing {
				t.Errorf("rcode %s, EDE %d; want SERVFAIL, EDE 9", dns.RcodeToString[m.Rcode], edeOf(m))
			}
		})
	}
}

// THE DEFECT. A server's signed NSEC at the name lists the type asked for,
// and so disproves the NODATA it came with. The denial was Bogus without an
// error, cached so, and no other server was asked: the name was SERVFAIL for
// as long as the entry lived, whatever the other servers sent. It is not
// taken now, as a denial whose signatures fail is not: the next server is
// asked, and its denial, which validates, is the answer. When every server
// sends a denial that is disproved, the last is cached Bogus, for no longer
// than bogus-ttl (refusedDenial): the SERVFAIL says why, the next question
// asks no server, and a client that sets CD gets the denial.
func TestADenialItsOwnSignedNSECDisprovesIsNotTaken(t *testing.T) {
	const name = "a." + fwdSecKid
	parent, ksk := newFwdSecKey(t, fwdSecParent), newFwdSecKey(t, fwdSecKid)
	soa := fwdSecRR(t, fwdSecKid+" 300 IN SOA ns."+fwdSecKid+" h."+fwdSecKid+" 1 7200 1800 604800 300")
	nodata := func(types string) []dns.RR {
		nsec := fwdSecRR(t, name+" 300 IN NSEC zzz."+fwdSecKid+" "+types+" RRSIG NSEC")
		return append(ksk.sign(t, dns.Copy(soa)), ksk.sign(t, nsec)...)
	}
	answers := func(denial []dns.RR) map[string]*dns.Msg {
		return map[string]*dns.Msg{
			name + " A":              {Ns: denial},
			fwdSecKid + " DNSKEY":    {Answer: ksk.sign(t, dns.Copy(ksk.dnskey))},
			fwdSecKid + " DS":        {Answer: parent.sign(t, ksk.dnskey.ToDS(dns.SHA256))},
			fwdSecParent + " DNSKEY": {Answer: parent.sign(t, dns.Copy(parent.dnskey))},
		}
	}
	cases := []struct {
		name   string
		second []dns.RR // what the second server sends; the first sends nodata("A")
		rcode  int
	}{
		{"the other server's denial validates", nodata("TXT"), dns.RcodeSuccess},
		{"every server's denial is disproved", nodata("A"), dns.RcodeServerFailure},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			logs := []*upstreamLog{{}, {}}
			addr1, port1 := startLoggedSignedForwardUpstream(t, answers(nodata("A")), logs[0])
			addr2, port2 := startLoggedSignedForwardUpstream(t, answers(c.second), logs[1])
			imr := newForwardTestImr(t, []ForwardConf{{Zone: ".", Upstreams: []UpstreamConf{{Addr: addr1, Port: port1}, {Addr: addr2, Port: port2}}}})
			if err := imr.Cache.PrimeFromHintsOnly(""); err != nil {
				t.Fatalf("PrimeFromHintsOnly: %v", err)
			}
			imr.Cache.DnskeyCache = cache.NewDnskeyCache() // not the process-wide one
			imr.Cache.AddTrustAnchorKey(fwdSecParent, parent.dnskey)
			imr.Cache.ZoneMap.Set(fwdSecParent, &cache.Zone{ZoneName: fwdSecParent, State: cache.ValidationStateSecure})

			m := askKid(t, imr, name, dns.TypeA)
			asked := []int{len(logs[0].find(name, dns.TypeA)), len(logs[1].find(name, dns.TypeA))}
			cached := imr.Cache.Get(name, dns.TypeA)
			if c.rcode == dns.RcodeSuccess {
				if m.Rcode != dns.RcodeSuccess || len(m.Answer) != 0 || !m.AuthenticatedData {
					t.Errorf("rcode %s, %d answer RRs, AD %v, EDE %d; want the second server's NODATA, AD set. Asked %v",
						dns.RcodeToString[m.Rcode], len(m.Answer), m.AuthenticatedData, edeOf(m), asked)
				}
				if cached == nil || cached.State != cache.ValidationStateSecure {
					t.Errorf("cached %+v; want the second server's denial, secure", cached)
				}
				return
			}
			if m.Rcode != dns.RcodeServerFailure || edeOf(m) != dns.ExtendedErrorCodeDNSBogus {
				t.Errorf("rcode %s, EDE %d; want SERVFAIL, EDE 6", dns.RcodeToString[m.Rcode], edeOf(m))
			}
			if asked[0] == 0 || asked[1] == 0 {
				t.Errorf("%s A asked of the servers %v times; want each asked", name, asked)
			}
			if cached == nil || cached.State != cache.ValidationStateBogus || cached.EDECode != dns.ExtendedErrorCodeDNSBogus {
				t.Fatalf("the denial each server disproves is cached %+v; want it bogus, EDE 6", cached)
			}
			if left := cache.Until(cached.Expiration); left > time.Duration(cache.BogusTTL())*time.Second {
				t.Errorf("the bogus denial is cached for %v; want no longer than bogus-ttl, %ds", left, cache.BogusTTL())
			}
			// The failure is cached: the next question, and one with CD,
			// is answered from the cache, and asks no server.
			again := askKid(t, imr, name, dns.TypeA)
			cd := askKidCD(t, imr, name, dns.TypeA, true)
			after := []int{len(logs[0].find(name, dns.TypeA)), len(logs[1].find(name, dns.TypeA))}
			if again.Rcode != dns.RcodeServerFailure || edeOf(again) != dns.ExtendedErrorCodeDNSBogus {
				t.Errorf("asked again: rcode %s, EDE %d; want SERVFAIL, EDE 6", dns.RcodeToString[again.Rcode], edeOf(again))
			}
			if cd.Rcode != dns.RcodeSuccess || len(cd.Answer) != 0 || cd.AuthenticatedData {
				t.Errorf("asked with CD: rcode %s, %d answer RRs, AD %v; want the NODATA, AD clear",
					dns.RcodeToString[cd.Rcode], len(cd.Answer), cd.AuthenticatedData)
			}
			if !slices.Equal(after, asked) {
				t.Errorf("%s A asked of the servers %v times after two more questions, %v before; want no more",
					name, after, asked)
			}
		})
	}
}

// A parent's denial of a child's DS that the parent's own signed NSEC at the
// cut disproves, as it lists DS, holds the child Bogus, with the reason: the
// child's data is SERVFAIL with EDE 6, and the DS is asked about once. Not
// taken, the denial left nothing to read once no server sent better, and the
// child was Indeterminate, with EDE 5: why it failed was lost, and the DS
// was asked about again (refusedDenial).
func TestADSDenialItsOwnSignedNSECDisprovesHoldsTheZoneBogus(t *testing.T) {
	const www = "www." + fwdSecKid
	parent, ksk := newFwdSecKey(t, fwdSecParent), newFwdSecKey(t, fwdSecKid)
	soa := fwdSecRR(t, fwdSecParent+" 300 IN SOA ns."+fwdSecParent+" h."+fwdSecParent+" 1 7200 1800 604800 300")
	cut := fwdSecRR(t, fwdSecKid+" 300 IN NSEC zzz."+fwdSecParent+" NS DS RRSIG NSEC")
	logr := &upstreamLog{}
	imr := kidImrLogged(t, false, parent, map[string]*dns.Msg{
		www + " A":               {Answer: ksk.sign(t, fwdSecRR(t, www+" 300 IN A 192.0.2.1"))},
		fwdSecKid + " DNSKEY":    {Answer: ksk.sign(t, dns.Copy(ksk.dnskey))},
		fwdSecKid + " DS":        {Ns: append(parent.sign(t, soa), parent.sign(t, cut)...)},
		fwdSecParent + " DNSKEY": {Answer: parent.sign(t, dns.Copy(parent.dnskey))},
	}, logr)
	m := askKid(t, imr, www, dns.TypeA)
	if m.Rcode != dns.RcodeServerFailure || edeOf(m) != dns.ExtendedErrorCodeDNSBogus {
		t.Errorf("rcode %s, EDE %d; want SERVFAIL, EDE 6", dns.RcodeToString[m.Rcode], edeOf(m))
	}
	if z, ok := imr.Cache.ZoneMap.Get(fwdSecKid); !ok || z.GetState() != cache.ValidationStateBogus {
		t.Errorf("zone %s held %v (known %v); want bogus", fwdSecKid, z, ok)
	}
	if ds := imr.Cache.Get(fwdSecKid, dns.TypeDS); ds == nil || ds.State != cache.ValidationStateBogus || ds.EDECode != dns.ExtendedErrorCodeDNSBogus {
		t.Errorf("the DS denial is cached %+v; want it bogus, EDE 6", ds)
	}
	if n := len(logr.find(fwdSecKid, dns.TypeDS)); n != 1 {
		t.Errorf("%s DS asked %d times; want once", fwdSecKid, n)
	}
}

// denialOwnZone is a server's own zone (OwnZones) for tests: apex, and the
// responses in answers, keyed by "qname qtype", each sent authoritative. A
// copy each time: the resolver caps TTLs in place.
type denialOwnZone struct {
	apex    string
	answers map[string]*dns.Msg
}

func (z *denialOwnZone) ZoneFor(qname string, _ uint16) OwnZone {
	if dns.IsSubDomain(z.apex, qname) {
		return z
	}
	return nil
}

func (z *denialOwnZone) Apex() string { return z.apex }

func (z *denialOwnZone) Response(_ context.Context, qname string, qtype uint16) *dns.Msg {
	a, ok := z.answers[strings.ToLower(qname)+" "+dns.TypeToString[qtype]]
	if !ok {
		return nil
	}
	m := new(dns.Msg)
	m.SetQuestion(qname, qtype)
	m.Response, m.Authoritative, m.Rcode = true, true, a.Rcode
	for _, rr := range a.Answer {
		m.Answer = append(m.Answer, dns.Copy(rr))
	}
	for _, rr := range a.Ns {
		m.Ns = append(m.Ns, dns.Copy(rr))
	}
	return m
}

// An own zone is the one server for its names (#842): a denial from it that
// its own signed NSEC disproves is cached Bogus and answered from the zone,
// SERVFAIL with EDE 6, and the question is not asked of the world outside.
// It was, once such a denial was not taken: the forwarder's answer, signed
// with the zone's key, a stale secondary's, was served with AD.
func TestAnOwnZonesDenialItsOwnSignedNSECDisprovesIsNotAskedElsewhere(t *testing.T) {
	const name = "a." + disprovingOwnZone
	imr, logr, _ := disprovingOwnZoneImr(t, name)

	m := askKid(t, imr, name, dns.TypeA)
	if m.Rcode != dns.RcodeServerFailure || edeOf(m) != dns.ExtendedErrorCodeDNSBogus {
		t.Errorf("rcode %s, EDE %d, AD %v; want SERVFAIL, EDE 6", dns.RcodeToString[m.Rcode], edeOf(m), m.AuthenticatedData)
	}
	if n := len(logr.find(name, dns.TypeA)); n != 0 {
		t.Errorf("%s A asked of the forwarder %d times; want never", name, n)
	}
	if c := imr.Cache.Get(name, dns.TypeA); c == nil || c.State != cache.ValidationStateBogus || c.EDECode != dns.ExtendedErrorCodeDNSBogus {
		t.Errorf("cached %+v; want the own zone's denial, bogus, EDE 6", c)
	}
}

// disprovingOwnZone is the server's own zone of disprovingOwnZoneImr.
const disprovingOwnZone = "own.example."

// disprovingOwnZoneImr is a resolver whose server is authoritative for
// disprovingOwnZone, signed with the key it returns, and that forwards "."
// to a double logged in the upstreamLog it returns. The zone denies name A
// with an NSEC of its own that lists A; the double answers name A with an
// A record signed with the zone's key, a stale secondary's answer.
func disprovingOwnZoneImr(t *testing.T, name string) (*Imr, *upstreamLog, *fwdSecKey) {
	t.Helper()
	const apex = disprovingOwnZone
	k := newFwdSecKey(t, apex)
	soa := fwdSecRR(t, apex+" 300 IN SOA ns."+apex+" h."+apex+" 1 7200 1800 604800 300")
	nsec := fwdSecRR(t, name+" 300 IN NSEC zzz."+apex+" A RRSIG NSEC")
	logr := &upstreamLog{}
	addr, port := startLoggedSignedForwardUpstream(t, map[string]*dns.Msg{
		name + " A": {Answer: k.sign(t, fwdSecRR(t, name+" 300 IN A 192.0.2.1"))},
	}, logr)
	imr := newForwardTestImr(t, []ForwardConf{{Zone: ".", Upstreams: []UpstreamConf{{Addr: addr, Port: port}}}})
	if err := imr.Cache.PrimeFromHintsOnly(""); err != nil {
		t.Fatalf("PrimeFromHintsOnly: %v", err)
	}
	imr.Cache.DnskeyCache = cache.NewDnskeyCache() // not the process-wide one
	imr.ownZones = &denialOwnZone{apex: apex, answers: map[string]*dns.Msg{
		apex + " DNSKEY": {Answer: k.sign(t, dns.Copy(k.dnskey))},
		name + " A":      {Ns: append(k.sign(t, soa), k.sign(t, nsec)...)},
	}}
	return imr, logr, k
}

// THE DEFECT. An own zone's denial that its own signed NSEC disproves was
// asked of the world outside when the cache kept an entry stored before
// it, live and not Bogus, rather than cache the denial Bogus: a forced
// walk, past an answer cached Secure. The forwarder's answer, signed with
// the zone's key, a stale secondary's, was the walk's answer. The question
// stays in the zone now: the walk fails, the forwarder is not asked, and
// the entry cached is kept, as a walk that found nothing better keeps it.
func TestAnOwnZonesDisprovedDenialIsNotAskedElsewhereWhenTheCacheKeepsAnEntry(t *testing.T) {
	const name = "a." + disprovingOwnZone
	imr, logr, k := disprovingOwnZoneImr(t, name)
	a := k.sign(t, fwdSecRR(t, name+" 300 IN A 192.0.2.2"))
	held := &core.RRset{Name: name, Class: dns.ClassINET, RRtype: dns.TypeA, RRs: a[:1], RRSIGs: a[1:]}
	imr.Cache.Set(name, dns.TypeA, &cache.CachedRRset{
		Name: name, RRtype: dns.TypeA, Rcode: dns.RcodeSuccess, RRset: held,
		Context: cache.ContextAnswer, State: cache.ValidationStateSecure, Transport: core.TransportDo53,
	})

	rrset, rcode, _, _, err := imr.IterativeDNSQuery(context.Background(), name, dns.TypeA, nil, true, edns0.PrivacyNone)
	if n := len(logr.find(name, dns.TypeA)); n != 0 {
		t.Errorf("%s A asked of the forwarder %d times; want never", name, n)
	}
	if err == nil || rcode != dns.RcodeServerFailure || (rrset != nil && len(rrset.RRs) > 0) {
		t.Errorf("forced walk: rcode %s, RRset %v, error %v; want SERVFAIL, no RRset, an error",
			dns.RcodeToString[rcode], rrset, err)
	}
	if c := imr.Cache.Get(name, dns.TypeA); c == nil || c.State != cache.ValidationStateSecure || c.RRset != held {
		t.Errorf("cached %+v; want the entry cached before the walk, secure", c)
	}
}

// A walk that ends with only a denial its own records disprove, when the
// cache keeps an entry stored before it, live, not Bogus and an answer to
// the question, as for a forced walk (cacheRefusedDenial), fails, and the
// entry stays: the outcome an own zone's denial so disproved now has. So
// for a walk that forwards and one that iterates. The walk's error is what
// its callers read; the rcode is SERVFAIL when it forwards, and the last
// server's when it iterates.
func TestAForcedWalkThatFindsOnlyADisprovedDenialKeepsTheEntryCached(t *testing.T) {
	const name = "a." + fwdSecKid
	for _, iterative := range []bool{false, true} {
		t.Run(map[bool]string{false: "forwarded", true: "iterative"}[iterative], func(t *testing.T) {
			imr, logr, ksk := disprovingKidImr(t, iterative, name)
			a := ksk.sign(t, fwdSecRR(t, name+" 300 IN A 192.0.2.2"))
			held := &core.RRset{Name: name, Class: dns.ClassINET, RRtype: dns.TypeA, RRs: a[:1], RRSIGs: a[1:]}
			imr.Cache.Set(name, dns.TypeA, &cache.CachedRRset{
				Name: name, RRtype: dns.TypeA, Rcode: dns.RcodeSuccess, RRset: held,
				Context: cache.ContextAnswer, State: cache.ValidationStateSecure, Transport: core.TransportDo53,
			})

			rrset, rcode, _, _, err := imr.IterativeDNSQuery(context.Background(), name, dns.TypeA, nil, true, edns0.PrivacyNone)
			if n := len(logr.find(name, dns.TypeA)); n != 1 {
				t.Errorf("%s A asked %d times; want once", name, n)
			}
			if err == nil || (rrset != nil && len(rrset.RRs) > 0) {
				t.Errorf("forced walk: rcode %s, RRset %v, error %v; want an error, no RRset",
					dns.RcodeToString[rcode], rrset, err)
			}
			if !iterative && rcode != dns.RcodeServerFailure {
				t.Errorf("forced walk: rcode %s; want SERVFAIL", dns.RcodeToString[rcode])
			}
			if c := imr.Cache.Get(name, dns.TypeA); c == nil || c.State != cache.ValidationStateSecure || c.RRset != held {
				t.Errorf("cached %+v; want the entry cached before the walk, secure", c)
			}
		})
	}
}

// A client question that reaches an own zone's denial its own signed NSEC
// disproves, past an entry the cache keeps (cacheRefusedDenial), stays in
// the zone: an answer cached Secure from a cleartext server, which a client
// that asks for strict privacy does not take (usableUnder). Such a client
// gets SERVFAIL with EDE 6, with CD or without, AD clear; the forwarder is
// not asked, and the entry stays.
func TestAClientPastAnEntryTheCacheKeepsGetsTheOwnZonesFailure(t *testing.T) {
	const name = "a." + disprovingOwnZone
	imr, logr, k := disprovingOwnZoneImr(t, name)
	a := k.sign(t, fwdSecRR(t, name+" 300 IN A 192.0.2.2"))
	held := &core.RRset{Name: name, Class: dns.ClassINET, RRtype: dns.TypeA, RRs: a[:1], RRSIGs: a[1:]}
	imr.Cache.Set(name, dns.TypeA, &cache.CachedRRset{
		Name: name, RRtype: dns.TypeA, Rcode: dns.RcodeSuccess, RRset: held,
		Context: cache.ContextAnswer, State: cache.ValidationStateSecure, Transport: core.TransportDo53,
	})
	for _, cd := range []bool{false, true} {
		r := new(dns.Msg)
		r.SetQuestion(name, dns.TypeA)
		r.SetEdns0(4096, true)
		r.CheckingDisabled = cd
		cw := &captureWriter{}
		imr.Responder(context.Background(), cw, r, name, dns.TypeA,
			&edns0.MsgOptions{RD: true, DO: true, CD: cd, Privacy: edns0.PrivacyStrict, HasPrivacy: true})
		m := cw.got
		if m == nil {
			t.Fatalf("CD %v: nothing written", cd)
		}
		if m.Rcode != dns.RcodeServerFailure || edeOf(m) != dns.ExtendedErrorCodeDNSBogus || m.AuthenticatedData || len(m.Answer) != 0 {
			t.Errorf("CD %v: rcode %s, EDE %d, AD %v, %d answer RRs; want SERVFAIL, EDE 6, AD clear, no answer",
				cd, dns.RcodeToString[m.Rcode], edeOf(m), m.AuthenticatedData, len(m.Answer))
		}
	}
	if n := len(logr.find(name, dns.TypeA)); n != 0 {
		t.Errorf("%s A asked of the forwarder %d times; want never", name, n)
	}
	if c := imr.Cache.Get(name, dns.TypeA); c == nil || c.State != cache.ValidationStateSecure || c.RRset != held {
		t.Errorf("cached %+v; want the entry cached before, secure", c)
	}
}

// disprovingKidImr is kidImrLogged, iterative or forwarding, its questions
// logged in the upstreamLog it returns. Its double denies name A, in
// kid.sec.example., with an NSEC of kid's own that lists A, signed with
// kid's key.
func disprovingKidImr(t *testing.T, iterative bool, name string) (*Imr, *upstreamLog, *fwdSecKey) {
	t.Helper()
	parent, ksk := newFwdSecKey(t, fwdSecParent), newFwdSecKey(t, fwdSecKid)
	soa := fwdSecRR(t, fwdSecKid+" 300 IN SOA ns."+fwdSecKid+" h."+fwdSecKid+" 1 7200 1800 604800 300")
	nsec := fwdSecRR(t, name+" 300 IN NSEC zzz."+fwdSecKid+" A RRSIG NSEC")
	logr := &upstreamLog{}
	imr := kidImrLogged(t, iterative, parent, map[string]*dns.Msg{
		name + " A":              {Ns: append(ksk.sign(t, soa), ksk.sign(t, nsec)...)},
		fwdSecKid + " DNSKEY":    {Answer: ksk.sign(t, dns.Copy(ksk.dnskey))},
		fwdSecKid + " DS":        {Answer: parent.sign(t, ksk.dnskey.ToDS(dns.SHA256))},
		fwdSecParent + " DNSKEY": {Answer: parent.sign(t, dns.Copy(parent.dnskey))},
	}, logr)
	return imr, logr, ksk
}

// storeGlue caches glue for name A, live for an hour, as a referral that
// names name as a nameserver leaves it.
func storeGlue(t *testing.T, imr *Imr, name string) {
	t.Helper()
	imr.Cache.Set(name, dns.TypeA, &cache.CachedRRset{
		Name: name, RRtype: dns.TypeA, Rcode: dns.RcodeSuccess,
		RRset:   &core.RRset{Name: name, Class: dns.ClassINET, RRtype: dns.TypeA, RRs: []dns.RR{fwdSecRR(t, name+" 3600 IN A 192.0.2.3")}},
		Context: cache.ContextGlue, State: cache.ValidationStateNone, Transport: core.TransportDo53,
	})
}

// checkDisprovedDenialServed checks the answers to a question, a question
// with CD and the question again, for name A in zone, whose denial its own
// records disprove: SERVFAIL with EDE 6 for the first and the last, the
// NODATA for the CD client with its proof, signed, AD clear on each, and the
// denial cached Bogus, EDE 6.
func checkDisprovedDenialServed(t *testing.T, imr *Imr, zone, name string, first, cd, again *dns.Msg) {
	t.Helper()
	for _, m := range []*dns.Msg{first, again} {
		if m.Rcode != dns.RcodeServerFailure || edeOf(m) != dns.ExtendedErrorCodeDNSBogus || m.AuthenticatedData {
			t.Errorf("rcode %s, EDE %d, AD %v; want SERVFAIL, EDE 6, AD clear",
				dns.RcodeToString[m.Rcode], edeOf(m), m.AuthenticatedData)
		}
	}
	if cd.Rcode != dns.RcodeSuccess || len(cd.Answer) != 0 || cd.AuthenticatedData {
		t.Errorf("asked with CD: rcode %s, %d answer RRs, AD %v; want the NODATA, AD clear",
			dns.RcodeToString[cd.Rcode], len(cd.Answer), cd.AuthenticatedData)
	}
	if missing := missingDenialRecordsAt(cd, zone, name); len(missing) > 0 {
		t.Errorf("asked with CD: the authority section lacks %v; want the signed denial", missing)
	}
	if c := imr.Cache.Get(name, dns.TypeA); c == nil || c.Context != cache.ContextNoErrNoAns ||
		c.State != cache.ValidationStateBogus || c.EDECode != dns.ExtendedErrorCodeDNSBogus {
		t.Errorf("cached %+v; want the denial, bogus, EDE 6", c)
	}
}

// THE DEFECT. A denial its own records disprove was not cached when the
// cache held glue for the question, live: cacheRefusedDenial kept every
// entry live and not Bogus, though glue is not served as an answer
// (classifyHit), and handleNegative replaces it with a denial it takes.
// The failure was not cached (RFC 9520 section 3.2): each question asked
// the server again, for as long as the glue lived, and a client that set
// CD got SERVFAIL. The denial replaces the glue now: it is cached Bogus,
// the server is asked once, and a CD client gets the denial.
func TestADisprovedDenialReplacesGlueCachedForTheQuestion(t *testing.T) {
	const name = "a." + fwdSecKid
	for _, iterative := range []bool{false, true} {
		t.Run(map[bool]string{false: "forwarded", true: "iterative"}[iterative], func(t *testing.T) {
			imr, logr, _ := disprovingKidImr(t, iterative, name)
			storeGlue(t, imr, name)
			first := askKid(t, imr, name, dns.TypeA)
			cd := askKidCD(t, imr, name, dns.TypeA, true)
			again := askKid(t, imr, name, dns.TypeA)
			checkDisprovedDenialServed(t, imr, fwdSecKid, name, first, cd, again)
			if n := len(logr.find(name, dns.TypeA)); n != 1 {
				t.Errorf("%s A asked %d times for three questions; want once", name, n)
			}
		})
	}
}

// THE DEFECT, in an own zone. With glue cached for the question, live, an
// own zone's denial that its own signed NSEC disproves was not cached: each
// question failed, a CD client's too. The denial replaces the glue now, and
// is answered from the cache, as without the glue; the forwarder is never
// asked.
func TestAnOwnZonesDisprovedDenialReplacesGlueCachedForTheQuestion(t *testing.T) {
	const name = "a." + disprovingOwnZone
	imr, logr, _ := disprovingOwnZoneImr(t, name)
	storeGlue(t, imr, name)
	first := askKid(t, imr, name, dns.TypeA)
	cd := askKidCD(t, imr, name, dns.TypeA, true)
	again := askKid(t, imr, name, dns.TypeA)
	checkDisprovedDenialServed(t, imr, disprovingOwnZone, name, first, cd, again)
	if n := len(logr.find(name, dns.TypeA)); n != 0 {
		t.Errorf("%s A asked of the forwarder %d times; want never", name, n)
	}
}

// THE DEFECT. A denial its own records disprove, which a walk caches as its
// answer when no server sent better (cacheRefusedDenial), was read back from
// the cache to answer the client, and could be gone by then: in a full cache
// another query's new entry evicts the entry that expires first, as the
// hook here drops it. A client then got SERVFAIL with EDE 5, or the bare
// rcode, not the EDE the denial carries, and one that set CD got no proof.
// The client is answered from the entry the walk cached now, and the entry
// stays cached for the questions after. So for an own zone's denial
// (answerFromOwnZone) and for a walk that forwards or iterates.
func TestAKeptDisprovedDenialIsServedAsCachedNotReadBack(t *testing.T) {
	cases := []struct {
		name, zone, qname string
		imr               func(t *testing.T, qname string) *Imr
	}{
		{"own zone", disprovingOwnZone, "a." + disprovingOwnZone, func(t *testing.T, qname string) *Imr {
			imr, _, _ := disprovingOwnZoneImr(t, qname)
			return imr
		}},
		{"forwarded", fwdSecKid, "a." + fwdSecKid, func(t *testing.T, qname string) *Imr {
			imr, _, _ := disprovingKidImr(t, false, qname)
			return imr
		}},
		{"iterative", fwdSecKid, "a." + fwdSecKid, func(t *testing.T, qname string) *Imr {
			imr, _, _ := disprovingKidImr(t, true, qname)
			return imr
		}},
	}
	for _, c := range cases {
		for _, cd := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/CD %v", c.name, cd), func(t *testing.T) {
				imr := c.imr(t, c.qname)
				testHookFreshDenial = func(qname string, qtype uint16) {
					if qtype == dns.TypeA && core.EqualNames(qname, c.qname) {
						imr.Cache.FlushDomain(qname, true)
					}
				}
				t.Cleanup(func() { testHookFreshDenial = nil })
				m := askKidCD(t, imr, c.qname, dns.TypeA, cd)
				testHookFreshDenial = nil
				switch {
				case !cd && (m.Rcode != dns.RcodeServerFailure || edeOf(m) != dns.ExtendedErrorCodeDNSBogus || m.AuthenticatedData):
					t.Errorf("rcode %s, EDE %d, AD %v; want SERVFAIL, EDE 6, AD clear",
						dns.RcodeToString[m.Rcode], edeOf(m), m.AuthenticatedData)
				case cd && (m.Rcode != dns.RcodeSuccess || len(m.Answer) != 0 || m.AuthenticatedData):
					t.Errorf("CD: rcode %s, %d answer RRs, AD %v; want the NODATA, AD clear",
						dns.RcodeToString[m.Rcode], len(m.Answer), m.AuthenticatedData)
				case cd && len(missingDenialRecordsAt(m, c.zone, c.qname)) > 0:
					t.Errorf("CD: the authority section lacks %v; want the signed denial",
						missingDenialRecordsAt(m, c.zone, c.qname))
				}
				if e := imr.Cache.Get(c.qname, dns.TypeA); e == nil || e.Context != cache.ContextNoErrNoAns ||
					e.State != cache.ValidationStateBogus || e.EDECode != dns.ExtendedErrorCodeDNSBogus {
					t.Errorf("cached %+v; want the denial, bogus, EDE 6", e)
				}
			})
		}
	}
}

// Only the client's own walk keeps a denial to answer the client from
// (noteKeptDenial). A lookup the resolver makes for itself inside the
// client's query (withOwnTraffic) may cache a disproved denial of the
// client's very question; that is not the client's answer and is not
// kept. Nor is a denial of another name or type, and a kept denial is
// only returned for its own kind.
func TestOnlyTheClientsWalkKeepsADenialToAnswerFrom(t *testing.T) {
	const qname = "a." + fwdSecKid
	client := withBogusDenial(withClientQuery(context.Background()), qname, dns.TypeA)
	denial := func(name string, qtype uint16) *cache.CachedRRset {
		return &cache.CachedRRset{Name: name, RRtype: qtype, Context: cache.ContextNoErrNoAns}
	}
	for what, note := range map[string]func(){
		"the resolver's own lookup": func() { noteKeptDenial(withOwnTraffic(client), denial(qname, dns.TypeA)) },
		"another name":              func() { noteKeptDenial(client, denial("b."+fwdSecKid, dns.TypeA)) },
		"another type":              func() { noteKeptDenial(client, denial(qname, dns.TypeAAAA)) },
	} {
		note()
		if c := keptDenial(client, qname, dns.TypeA, cache.ContextNoErrNoAns); c != nil {
			t.Fatalf("kept %+v from %s; want none", c, what)
		}
	}
	want := denial(qname, dns.TypeA)
	noteKeptDenial(client, want)
	if c := keptDenial(client, qname, dns.TypeA, cache.ContextNoErrNoAns); c != want {
		t.Errorf("kept %+v; want the client's walk's denial", c)
	}
	if c := keptDenial(client, qname, dns.TypeA, cache.ContextNXDOMAIN); c != nil {
		t.Errorf("kept %+v as an NXDOMAIN; want none for another kind", c)
	}
}

// A denial cached Bogus because its signer's keys fail is stored saying so
// (CachedRRset.SignerKeysBogus): when it is taken, and when a denial held
// Indeterminate is validated again as it is served (revalidateDenial), on
// the entry and on the copy that is served. Neither said so: handleNegative
// stored the denial without it, and the new verdict of a revalidation was
// stored with it cleared.
func TestADenialThroughKeysThatFailIsCachedSayingWhoseKeysFailed(t *testing.T) {
	const nx, alias = "nx." + fwdSecKid, "alias." + fwdSecParent
	parent, ksk := newFwdSecKey(t, fwdSecParent), newFwdSecKey(t, fwdSecKid)
	ds := newFwdSecKey(t, fwdSecKid).dnskey.ToDS(dns.SHA256) // matches no key of kid
	imr := kidImr(t, false, parent, kidDenialAnswers(t, parent, ksk, ds, false, nx, alias))
	if m := askKidCD(t, imr, nx, dns.TypeA, false); m.Rcode != dns.RcodeServerFailure || edeOf(m) != dns.ExtendedErrorCodeDNSKEYMissing {
		t.Fatalf("rcode %s, EDE %d; want SERVFAIL, EDE 9", dns.RcodeToString[m.Rcode], edeOf(m))
	}
	bogusThroughKeys := func(c *cache.CachedRRset) bool {
		return c != nil && c.State == cache.ValidationStateBogus && c.EDECode == dns.ExtendedErrorCodeDNSKEYMissing && c.SignerKeysBogus
	}
	c := imr.Cache.Get(nx, dns.TypeA)
	if !bogusThroughKeys(c) {
		t.Fatalf("the denial taken is cached %+v; want bogus, EDE 9, its signer's keys failed", c)
	}

	// Held Indeterminate, as a denial is when its chain could not be
	// followed, it is validated again when it is served.
	if !imr.Cache.SetVerdict(c, cache.ValidationStateIndeterminate, 0, "", false) {
		t.Fatalf("the denial's verdict was not stored as indeterminate")
	}
	served := imr.revalidateDenial(context.Background(), imr.Cache.Get(nx, dns.TypeA), &edns0.MsgOptions{RD: true, DO: true})
	if !bogusThroughKeys(served) {
		t.Errorf("the denial validated again is served as %+v; want bogus, EDE 9, its signer's keys failed", served)
	}
	if c := imr.Cache.Get(nx, dns.TypeA); !bogusThroughKeys(c) {
		t.Errorf("the denial validated again is cached %+v; want bogus, EDE 9, its signer's keys failed", c)
	}
}

// A CNAME chain that ends in a denial that fails validation is SERVFAIL with
// the denial's EDE. Where the denial's signer's keys fail it is cached Bogus,
// and the chain is served from the cache, to a client that set CD as well;
// where its own records fail it is not taken, and the SERVFAIL says why.
// Both carried no EDE: the chain's last name is not the client's question.
func TestACNAMEChainEndingInADenialThatFailsSaysWhy(t *testing.T) {
	const nx, alias = "nx." + fwdSecKid, "alias." + fwdSecParent
	cases := []struct {
		name     string
		ownFails bool
		ede      uint16
	}{
		{"the denial's keys match no DS", false, dns.ExtendedErrorCodeDNSKEYMissing},
		{"the denial's NSEC signature does not verify", true, dns.ExtendedErrorCodeDNSBogus},
	}
	for _, c := range cases {
		for _, mode := range []string{"forwarded", "iterative"} {
			t.Run(c.name+"/"+mode, func(t *testing.T) {
				parent, ksk := newFwdSecKey(t, fwdSecParent), newFwdSecKey(t, fwdSecKid)
				ds := ksk.dnskey.ToDS(dns.SHA256)
				if !c.ownFails {
					ds = newFwdSecKey(t, fwdSecKid).dnskey.ToDS(dns.SHA256)
				}
				imr := kidImr(t, mode == "iterative", parent, kidDenialAnswers(t, parent, ksk, ds, c.ownFails, nx, alias))
				for _, path := range []string{"fresh", "asked again"} {
					m := askKid(t, imr, alias, dns.TypeA)
					if m.Rcode != dns.RcodeServerFailure || edeOf(m) != c.ede {
						t.Errorf("%s: rcode %s, EDE %d; want SERVFAIL, EDE %d", path, dns.RcodeToString[m.Rcode], edeOf(m), c.ede)
					}
				}
				if c.ownFails {
					return
				}
				m := askKidCD(t, imr, alias, dns.TypeA, true)
				if m.Rcode != dns.RcodeNameError || len(m.Answer) == 0 || m.AuthenticatedData || edeOf(m) != 0 {
					t.Errorf("CD: rcode %s, %d answer RRs, AD %v, EDE %d; want NXDOMAIN after the CNAME, no AD, no EDE",
						dns.RcodeToString[m.Rcode], len(m.Answer), m.AuthenticatedData, edeOf(m))
				}
				if missing := missingDenialRecords(m); len(missing) > 0 {
					t.Errorf("CD: the authority section lacks %v; want the signed denial at the end of the chain", missing)
				}
			})
		}
	}
}

// An answer that failed validation is held for bogus-ttl, not for its TTL: a
// zone that fixes its DS validates again soon after. The DS and DNSKEY RRsets
// have TTL 60 and the answer 3600. With the DS fixed and the data clock moved
// on 120 s, the answer validates. It stayed SERVFAIL, from the cache, for the
// rest of the hour (RFC 9520 section 3.2 caps how long a failure may be
// cached at five minutes).
func TestAnAnswerThatFailedValidatesOnceItsZoneIsFixed(t *testing.T) {
	const parent, child = "rec.example.", "kid.rec.example."
	const owner = "www." + child
	start := time.Now().Truncate(time.Second)
	path := startTestDataClock(t, start)
	from, until := start.Add(-time.Hour), start.Add(7*24*time.Hour)

	pk, ck := newFwdSecKey(t, parent), newFwdSecKey(t, child)
	rr := func(s string) dns.RR { return fwdSecRR(t, s) }
	answer := func(rrs ...dns.RR) *dns.Msg { return &dns.Msg{Answer: rrs} }
	key := dns.Copy(ck.dnskey).(*dns.DNSKEY)
	key.Hdr.Ttl = 60
	wrong, right := newFwdSecKey(t, child).dnskey.ToDS(dns.SHA256), ck.dnskey.ToDS(dns.SHA256)
	wrong.Hdr.Ttl, right.Hdr.Ttl = 60, 60
	srv := &dsWithdrawnServer{table: map[string]*dns.Msg{
		parent + " DNSKEY": answer(pk.signAt(t, from, until, dns.Copy(pk.dnskey))...),
		child + " DS":      answer(pk.signAt(t, from, until, wrong)...),
		child + " DNSKEY":  answer(ck.signAt(t, from, until, key)...),
		owner + " TXT":     answer(ck.signAt(t, from, until, rr(owner+` 3600 IN TXT "hello"`))...),
	}}
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Skipf("cannot listen: %v", err)
	}
	dsrv := &dns.Server{PacketConn: pc, Handler: srv}
	started := make(chan struct{})
	dsrv.NotifyStartedFunc = func() { close(started) }
	go func() { _ = dsrv.ActivateAndServe() }()
	<-started
	t.Cleanup(func() { _ = dsrv.Shutdown() })
	port := strconv.Itoa(pc.LocalAddr().(*net.UDPAddr).Port)

	imr := newTestImr(t)
	imr.Cache.DnskeyCache = cache.NewDnskeyCache()
	imr.Cache.DNSClient[core.TransportDo53] = core.NewDNSClient(core.TransportDo53, port, nil)
	imr.Cache.DNSClient[core.TransportDo53TCP] = core.NewDNSClient(core.TransportDo53TCP, port, nil)
	if err := imr.Cache.AddStub(parent, []cache.AuthServer{{Name: "ns." + parent, Addrs: []string{"127.0.0.1"}}}); err != nil {
		t.Fatalf("AddStub: %v", err)
	}
	imr.Cache.AddTrustAnchorKey(parent, pk.dnskey)
	imr.Cache.ZoneMap.Set(parent, &cache.Zone{ZoneName: parent, State: cache.ValidationStateSecure})

	if m := askKid(t, imr, owner, dns.TypeTXT); m.Rcode != dns.RcodeServerFailure || edeOf(m) != dns.ExtendedErrorCodeDNSKEYMissing {
		t.Fatalf("with the wrong DS: rcode %s, EDE %d; want SERVFAIL, EDE 9", dns.RcodeToString[m.Rcode], edeOf(m))
	}
	srv.set(child+" DS", answer(pk.signAt(t, from, until, right)...))
	// Within bogus-ttl the cached failure stands, the fixed DS unseen, and
	// the TXT is not fetched again. The wrong DS is still cached Secure, so
	// a TXT fetched and validated again would fail with EDE 9 too: only the
	// count of questions shows that the Bogus verdict was served from the
	// cache.
	txtAsked := func() int {
		n := 0
		for _, q := range srv.questions() {
			if q == owner+" TXT" {
				n++
			}
		}
		return n
	}
	before := txtAsked()
	if m := askKid(t, imr, owner, dns.TypeTXT); m.Rcode != dns.RcodeServerFailure || edeOf(m) != dns.ExtendedErrorCodeDNSKEYMissing {
		t.Fatalf("DS fixed, before bogus-ttl has run out: rcode %s, EDE %d; want SERVFAIL, EDE 9 from the cache",
			dns.RcodeToString[m.Rcode], edeOf(m))
	}
	if before == 0 {
		t.Fatalf("with the wrong DS: %s TXT was never asked upstream. Asked: %v", owner, srv.questions())
	}
	if after := txtAsked(); after != before {
		t.Fatalf("DS fixed, before bogus-ttl has run out: %s TXT asked upstream %d times, %d before: not served from the cache",
			owner, after, before)
	}
	writeFaketimeFile(t, path, start.Add(120*time.Second))
	if m := askKid(t, imr, owner, dns.TypeTXT); m.Rcode != dns.RcodeSuccess || len(m.Answer) == 0 || !m.AuthenticatedData {
		t.Errorf("DS fixed, 120 s on: rcode %s, %d answer RRs, AD %v, EDE %d; want a secure answer. Asked: %v",
			dns.RcodeToString[m.Rcode], len(m.Answer), m.AuthenticatedData, edeOf(m), srv.questions())
	}
}

// A DS that arrives in a referral and is Bogus is stored with the EDE that
// says why, and the zone below it is served that EDE: here 7, the parent's
// RRSIG over the DS has expired. It was stored without one, and the zone
// below was served EDE 6, where a DS fetched on its own gave the code. The
// parent would answer the DS question with the same DS, and that answer
// would give EDE 7 too: the DS cached is the referral's, and the question is
// never asked.
func TestABogusDSFromAReferralPassesItsEDEOn(t *testing.T) {
	imr, asked := newReferralImr(t, referralSetup{answer: kidGenuine, path: func(z *referralZones) referralPath {
		return referralPath{referral: z.dsExpired, dsAnswer: z.dsExpired}
	}})
	for _, via := range []string{"fresh", "cached"} {
		m := askReferralImr(t, imr, refKidWWW)
		if m.Rcode != dns.RcodeServerFailure || edeOf(m) != dns.ExtendedErrorCodeSignatureExpired {
			t.Errorf("%s: rcode %s, EDE %d; want SERVFAIL, EDE 7", via, dns.RcodeToString[m.Rcode], edeOf(m))
		}
	}
	ds := imr.Cache.Get(refKid, dns.TypeDS)
	switch {
	case ds == nil:
		t.Errorf("no DS cached for %s", refKid)
	case ds.Context != cache.ContextReferral || ds.State != cache.ValidationStateBogus || ds.EDECode != dns.ExtendedErrorCodeSignatureExpired:
		t.Errorf("the DS cached for %s: %s, %s, EDE %d; want the referral's, bogus, EDE 7", refKid,
			cache.CacheContextToString[ds.Context], cache.ValidationStateToString[ds.State], ds.EDECode)
	}
	if n := asked.Load(); n != 0 {
		t.Errorf("%d DS question(s) asked of the parent, want none: the referral's DS answers it", n)
	}
}

// bogus-ttl defaults to Unbound's val-bogus-ttl, 60 s, and is at most 300 s
// (RFC 9520 section 3.2).
func TestBogusTTLTuning(t *testing.T) {
	for _, c := range []struct{ set, want uint32 }{{0, 60}, {10, 10}, {300, 300}, {1000, 300}} {
		tc := TuningConf{BogusTTL: c.set}
		LoadTuningDefaults(&tc)
		if tc.BogusTTL != c.want {
			t.Errorf("bogus-ttl %d: %d, want %d", c.set, tc.BogusTTL, c.want)
		}
	}
}

// askKidDO asks imr for <qname, qtype> with EDNS, and with DO when do is set.
func askKidDO(t *testing.T, imr *Imr, qname string, qtype uint16, do bool) *dns.Msg {
	t.Helper()
	r := new(dns.Msg)
	r.SetQuestion(qname, qtype)
	r.SetEdns0(4096, do)
	cw := &captureWriter{}
	imr.Responder(context.Background(), cw, r, qname, qtype, &edns0.MsgOptions{RD: true, DO: do})
	if cw.got == nil {
		t.Fatalf("%s %s: nothing written", qname, dns.TypeToString[qtype])
	}
	return cw.got
}

// A SERVFAIL that says why validation failed echoes the query's DO bit in
// its OPT (RFC 3225 section 3), fresh and from the cache, for an answer, for
// a denial and for a CNAME chain that ends in one. A Bogus denial carries
// its EDE with a text, and the code that attached it cleared DO, where the
// SERVFAIL with EDE 5 it replaced kept it.
func TestASERVFAILThatSaysWhyEchoesDO(t *testing.T) {
	const nx, alias = "nx." + fwdSecKid, "alias." + fwdSecParent
	cases := []struct {
		name     string
		ownFails bool
		qname    string
	}{
		{"an answer through keys that match no DS", false, fwdSecWWW},
		{"a denial through keys that match no DS", false, nx},
		{"a CNAME chain to a denial through keys that match no DS", false, alias},
		{"a denial whose NSEC signature does not verify", true, nx},
	}
	for _, c := range cases {
		for _, mode := range []string{"forwarded", "iterative"} {
			for _, do := range []bool{true, false} {
				t.Run(c.name+"/"+mode+"/DO="+strconv.FormatBool(do), func(t *testing.T) {
					parent, ksk := newFwdSecKey(t, fwdSecParent), newFwdSecKey(t, fwdSecKid)
					ds := ksk.dnskey.ToDS(dns.SHA256)
					if !c.ownFails {
						ds = newFwdSecKey(t, fwdSecKid).dnskey.ToDS(dns.SHA256)
					}
					answers := kidDenialAnswers(t, parent, ksk, ds, c.ownFails, nx, alias)
					answers[fwdSecWWW+" A"] = &dns.Msg{Answer: ksk.sign(t, fwdSecRR(t, fwdSecWWW+" 300 IN A 192.0.2.7"))}
					imr := kidImr(t, mode == "iterative", parent, answers)
					for _, path := range []string{"fresh", "asked again"} {
						m := askKidDO(t, imr, c.qname, dns.TypeA, do)
						if m.Rcode != dns.RcodeServerFailure || edeOf(m) == 0 {
							t.Fatalf("%s: rcode %s, EDE %d; want SERVFAIL with an EDE", path, dns.RcodeToString[m.Rcode], edeOf(m))
						}
						opt := m.IsEdns0()
						if opt == nil {
							t.Fatalf("%s: no OPT in the response", path)
						}
						if opt.Do() != do {
							t.Errorf("%s: DO %v in the response, the query had %v", path, opt.Do(), do)
						}
					}
				})
			}
		}
	}
}
