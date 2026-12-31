/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */
package imr

import (
	"context"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	cache "github.com/johanix/tdns/v2/cache"
	core "github.com/johanix/tdns/v2/core"
	edns0 "github.com/johanix/tdns/v2/edns0"
	"github.com/miekg/dns"
)

// The answer to a query whose name is a CNAME (#717): every link of the chain
// in order, then the data or the denial at its last name; with DO, each
// RRset's RRSIGs; AD only if every part is Secure. Fresh and from the cache.

// answerOrder returns "owner TYPE" for each RR in the answer section, RRSIGs
// left out.
func answerOrder(m *dns.Msg) []string {
	var out []string
	for _, rr := range m.Answer {
		if rr.Header().Rrtype == dns.TypeRRSIG {
			continue
		}
		out = append(out, core.CanonicalizeName(rr.Header().Name)+" "+dns.TypeToString[rr.Header().Rrtype])
	}
	return out
}

func answerSigCount(m *dns.Msg) int {
	n := 0
	for _, rr := range m.Answer {
		if rr.Header().Rrtype == dns.TypeRRSIG {
			n++
		}
	}
	return n
}

func sameOrder(got, want []string) bool {
	if len(got) != len(want) {
		return false
	}
	for i := range got {
		if got[i] != want[i] {
			return false
		}
	}
	return true
}

func nsHasSOA(m *dns.Msg) bool {
	for _, rr := range m.Ns {
		if rr.Header().Rrtype == dns.TypeSOA {
			return true
		}
	}
	return false
}

// The whole chain is answered, in order, and from the cache without asking the
// auth server again.
func TestCNAMEChainAnswerHasEveryLink(t *testing.T) {
	imr, d := chainImr(t)
	want := []string{"a.chain.test. CNAME", "b.chain.test. CNAME", "c.chain.test. A"}
	for _, path := range []string{"fresh", "cached"} {
		m, _ := askChain(t, imr, "a."+chainZone, dns.TypeA)
		if m.Rcode != dns.RcodeSuccess || !sameOrder(answerOrder(m), want) {
			t.Errorf("%s: rcode %s, answer %v; want NOERROR with %v", path, dns.RcodeToString[m.Rcode], answerOrder(m), want)
		}
	}
	for _, name := range []string{"a", "b", "c"} {
		if n := d.count(name+"."+chainZone, dns.TypeA); n != 1 {
			t.Errorf("%s.%s A was queried %d times for two answers, want 1", name, chainZone, n)
		}
	}
}

// A chain that ends in NODATA or NXDOMAIN answers with every CNAME, the last
// name's rcode, and its SOA in the authority section.
func TestCNAMEChainAnswerNegativeEnds(t *testing.T) {
	imr, _ := chainImr(t)
	for _, tc := range []struct {
		qname string
		qtype uint16
		rcode int
		want  []string
	}{
		{"a." + chainZone, dns.TypeTXT, dns.RcodeSuccess, []string{"a.chain.test. CNAME", "b.chain.test. CNAME"}},
		{"nx." + chainZone, dns.TypeA, dns.RcodeNameError, []string{"nx.chain.test. CNAME"}},
	} {
		for _, path := range []string{"fresh", "cached"} {
			m, _ := askChain(t, imr, tc.qname, tc.qtype)
			if m.Rcode != tc.rcode || !sameOrder(answerOrder(m), tc.want) || !nsHasSOA(m) {
				t.Errorf("%s %s %s: rcode %s, answer %v, authority %v; want %s, %v and the SOA",
					path, tc.qname, dns.TypeToString[tc.qtype], dns.RcodeToString[m.Rcode], answerOrder(m), m.Ns,
					dns.RcodeToString[tc.rcode], tc.want)
			}
		}
	}
}

// The signed zone for the tests below, and an unsigned stub zone on the same
// server:
//
//	s1 -> s2 -> s3 A                 every RRset signed
//	bad -> s3                        the CNAME's RRSIG stripped on the way
//	out -> www.plain.test. A         into an unsigned zone
//	in.plain.test. -> s3             out of the unsigned zone into this one
//	s4 -> nod                        nod is NODATA, its SOA's RRSIG stripped
//	s5 -> zero A                     every RRset signed; zero's A has TTL 0
//	_853._tcp.badtls -> _853._tcp.good TLSA
//	                                 the CNAME's RRSIG stripped, as for bad
//	_853._tcp.brief -> _853._tcp.good TLSA
//	                                 signed; the CNAME's TTL is 60, the TLSA's 300
//	sub  DNAME tgt; www.tgt A        the server synthesizes www.sub -> www.tgt
//	lie  DNAME tgt                   the server's CNAME for www.lie says evil
//	old  DNAME tgt                   the DNAME's RRSIG has expired
//	s3 also has a DS, as though it were a delegation, for the DS test;
//	asked for any other type, s3 is NODATA, proved by a signed NSEC
//
// and, for the DS and DNSKEY questions at a CNAME owner (#875):
//
//	top -> the zone's apex, which has its DNSKEY and its NS
//	self -> s3                       signed by a key named self, its own owner
//	kid                              a signed child: its DS signed by the
//	                                 parent, its DNSKEY by itself
//	www.kid -> kid                   signed by kid; the response carries kid's
//	                                 own NODATA for kid DS in AUTHORITY, as the
//	                                 servers of a zone answering for its www do
//
// The double counts the questions it is asked, and calls its onQuery, when
// set, before it answers one.
const (
	sigChainZone = "sigchain.example."
	plainZone    = "plain.test."
)

func startSigChainDouble(t *testing.T, s *zoneSigner) (string, *chainDouble) {
	t.Helper()
	z := sigChainZone
	d := &chainDouble{queries: map[string]int{}}
	s3NSEC := mustRR(t, "s3."+z+" 300 IN NSEC sub."+z+" A RRSIG NSEC")
	soa := mustRR(t, z+" 300 IN SOA ns."+z+" hostmaster."+z+" 1 7200 1800 604800 300")
	plainSOA := mustRR(t, plainZone+" 300 IN SOA ns."+plainZone+" hostmaster."+plainZone+" 1 7200 1800 604800 300")
	cnames := map[string]string{
		"s1." + z:  "s2." + z,
		"s2." + z:  "s3." + z,
		"bad." + z: "s3." + z,
		"out." + z: "www." + plainZone,
		"top." + z: z,
		"s4." + z:  "nod." + z,
		"s5." + z:  "zero." + z,
		// badtls's transport TLSA: this link is stripped, like bad's.
		"_853._tcp.badtls." + z: "_853._tcp.good." + z,
	}
	kid := "kid." + z
	kidSigner := newZoneSigner(t, kid)
	selfSigner := newZoneSigner(t, "self."+z)
	kidDS := kidSigner.key.ToDS(dns.SHA256)
	kidDS.Hdr.Ttl = 300
	kidSOA := mustRR(t, kid+" 300 IN SOA ns."+kid+" hostmaster."+kid+" 1 7200 1800 604800 300")
	kidApexNSEC := mustRR(t, kid+" 300 IN NSEC www."+kid+" NS SOA RRSIG NSEC DNSKEY")
	addrs := map[string]string{
		"s3." + z:      "192.0.2.3",
		"www.tgt." + z: "192.0.2.4",
		"evil." + z:    "192.0.2.66",
	}
	// 252 octets on the wire: the target fits, and "too." in front of it does not.
	longTarget := strings.Repeat("x", 63) + "." + strings.Repeat("x", 63) + "." + strings.Repeat("x", 63) + "." + strings.Repeat("y", 58) + "."
	dnames := map[string]string{"sub." + z: "tgt." + z, "lie." + z: "tgt." + z, "old." + z: "tgt." + z,
		"branch." + z: "leaf." + z, "long." + z: longTarget}
	// Signed here, not on the server's goroutine.
	oldDNAME := s.signAt(t, time.Now().Add(-2*time.Hour), time.Now().Add(-time.Hour), mustRR(t, "old."+z+" 300 IN DNAME tgt."+z))

	handler := dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		m.Authoritative = true
		q := r.Question[0]
		name := core.CanonicalizeName(q.Name)
		d.mu.Lock()
		d.queries[name+"/"+dns.TypeToString[q.Qtype]]++
		onQuery := d.onQuery
		d.mu.Unlock()
		if onQuery != nil {
			onQuery(name, q.Qtype)
		}
		var dnameOwner string
		for owner := range dnames {
			if dns.IsSubDomain(owner, name) && name != owner {
				dnameOwner = owner
			}
		}
		switch {
		case dns.IsSubDomain(plainZone, name):
			if name == "www."+plainZone && q.Qtype == dns.TypeA {
				m.Answer = append(m.Answer, mustRR(t, q.Name+" 300 IN A 192.0.2.80"))
			} else if name == "in."+plainZone {
				m.Answer = append(m.Answer, mustRR(t, q.Name+" 300 IN CNAME s3."+z))
			} else {
				m.Ns = append(m.Ns, plainSOA)
			}
		case dnameOwner != "":
			dname := mustRR(t, dnameOwner+" 300 IN DNAME "+dnames[dnameOwner])
			target := synthesizeFromDNAME(name, dnameOwner, dnames[dnameOwner])
			if dnameOwner == "lie."+z {
				target = "evil." + z
			}
			signed := s.sign(t, dname)
			if dnameOwner == "old."+z {
				signed = append([]dns.RR{}, oldDNAME...)
			}
			if nameTooLong(target) {
				m.Rcode = dns.RcodeYXDomain
				m.Answer = signed
				break
			}
			m.Answer = append(signed, mustRR(t, q.Name+" 300 IN CNAME "+target))
		case name == "x.leaf."+z:
			m.Answer = s.sign(t, mustRR(t, q.Name+" 300 IN CNAME y.branch."+z))
		case name == "y.leaf."+z && q.Qtype == dns.TypeA:
			m.Answer = s.sign(t, mustRR(t, q.Name+" 300 IN A 192.0.2.9"))
		case name == "self."+z:
			m.Answer = selfSigner.sign(t, mustRR(t, q.Name+" 300 IN CNAME s3."+z))
		case name == "www."+kid:
			m.Answer = kidSigner.sign(t, mustRR(t, q.Name+" 300 IN CNAME "+kid))
			if q.Qtype == dns.TypeDS {
				m.Ns = append(kidSigner.sign(t, kidSOA), kidSigner.sign(t, kidApexNSEC)...)
			}
		case name == kid && q.Qtype == dns.TypeDS:
			m.Answer = s.sign(t, kidDS)
		case name == kid && q.Qtype == dns.TypeDNSKEY:
			m.Answer = kidSigner.sign(t, kidSigner.key)
		case name == z && q.Qtype == dns.TypeDNSKEY:
			m.Answer = s.sign(t, s.key)
		case name == z && q.Qtype == dns.TypeNS:
			m.Answer = s.sign(t, mustRR(t, z+" 300 IN NS ns."+z))
		case name == "nod."+z:
			m.Ns = append(m.Ns, soa)
		case name == "zero."+z && q.Qtype == dns.TypeA:
			m.Answer = s.sign(t, mustRR(t, q.Name+" 0 IN A 192.0.2.5"))
		case name == "_853._tcp.good."+z && q.Qtype == dns.TypeTLSA:
			m.Answer = s.sign(t, mustRR(t, q.Name+" 300 IN TLSA 3 1 1 "+strings.Repeat("AB", 32)))
		case name == "_853._tcp.brief."+z:
			m.Answer = s.sign(t, mustRR(t, q.Name+" 60 IN CNAME _853._tcp.good."+z))
		case cnames[name] != "":
			cn := mustRR(t, q.Name+" 300 IN CNAME "+cnames[name])
			if name == "bad."+z || name == "_853._tcp.badtls."+z {
				m.Answer = append(m.Answer, cn)
			} else {
				m.Answer = s.sign(t, cn)
			}
		case name == "s3."+z && q.Qtype == dns.TypeDS:
			m.Answer = s.sign(t, mustRR(t, q.Name+" 300 IN DS 12345 15 2 "+strings.Repeat("AB", 32)))
		case addrs[name] != "" && q.Qtype == dns.TypeA:
			m.Answer = s.sign(t, mustRR(t, q.Name+" 300 IN A "+addrs[name]))
		case name == "s3."+z:
			m.Ns = append(s.sign(t, soa), s.sign(t, s3NSEC)...)
		case q.Qtype == dns.TypeSOA && name == z:
			m.Answer = s.sign(t, soa)
		default:
			m.Ns = s.sign(t, soa)
		}
		_ = w.WriteMsg(m)
	})

	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Skipf("cannot listen on 127.0.0.1: %v", err)
	}
	started := make(chan struct{})
	served := make(chan error, 1)
	srv := &dns.Server{PacketConn: pc, Handler: handler, NotifyStartedFunc: func() { close(started) }}
	go func() { served <- srv.ActivateAndServe() }()
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("auth double did not start")
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := srv.ShutdownContext(ctx); err != nil {
			t.Errorf("auth double shutdown: %v", err)
		}
		select {
		case err := <-served:
			if err != nil {
				t.Errorf("auth double serve: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Error("auth double serve goroutine did not exit")
		}
	})
	return strconv.Itoa(pc.LocalAddr().(*net.UDPAddr).Port), d
}

// sigChainImr holds sigChainZone as Secure, under a trust anchor for its key,
// and reaches both zones through stubs pointing at the double, which it
// returns too.
func sigChainImr(t *testing.T) (*Imr, *chainDouble) {
	t.Helper()
	s := newZoneSigner(t, sigChainZone)
	port, d := startSigChainDouble(t, s)
	imr := verdictImr(t, true)
	imr.Cache.DNSClient[core.TransportDo53] = core.NewDNSClient(core.TransportDo53, port, nil)
	imr.Cache.DNSClient[core.TransportDo53TCP] = core.NewDNSClient(core.TransportDo53TCP, port, nil)
	for _, zone := range []string{sigChainZone, plainZone} {
		if err := imr.Cache.AddStub(zone, []cache.AuthServer{
			{Name: "ns." + zone, Addrs: []string{"127.0.0.1"}},
		}); err != nil {
			t.Fatalf("AddStub(%s): %v", zone, err)
		}
	}
	imr.Cache.AddTrustAnchorKey(sigChainZone, s.key)
	imr.Cache.ZoneMap.Set(sigChainZone, &cache.Zone{ZoneName: sigChainZone, State: cache.ValidationStateSecure})
	return imr, d
}

// A chain whose every RRset is signed is Secure: AD, and with DO the RRSIG of
// every link and of the data.
func TestSecureCNAMEChainIsAuthenticated(t *testing.T) {
	imr, _ := sigChainImr(t)
	want := []string{"s1.sigchain.example. CNAME", "s2.sigchain.example. CNAME", "s3.sigchain.example. A"}
	for _, path := range []string{"fresh", "cached"} {
		m, _ := askChain(t, imr, "s1."+sigChainZone, dns.TypeA)
		if m.Rcode != dns.RcodeSuccess || !sameOrder(answerOrder(m), want) {
			t.Fatalf("%s: rcode %s, answer %v; want NOERROR with %v", path, dns.RcodeToString[m.Rcode], answerOrder(m), want)
		}
		if !m.AuthenticatedData {
			t.Errorf("%s: AD not set on a chain whose every link is signed", path)
		}
		if n := answerSigCount(m); n != 3 {
			t.Errorf("%s: %d RRSIGs in the answer, want 3 (two CNAMEs and the A)", path, n)
		}
	}
}

// A link whose RRSIG was stripped, in a zone held Secure, fails the answer,
// with EDE 10, RRSIGs Missing (#1219).
func TestCNAMEChainWithAStrippedLinkIsBogus(t *testing.T) {
	imr, _ := sigChainImr(t)
	for _, path := range []string{"fresh", "cached"} {
		m, _ := askChain(t, imr, "bad."+sigChainZone, dns.TypeA)
		if m.Rcode != dns.RcodeServerFailure || len(m.Answer) != 0 {
			t.Fatalf("%s: rcode %s with %d answer RRs; a stripped link must be SERVFAIL",
				path, dns.RcodeToString[m.Rcode], len(m.Answer))
		}
		if got := edeOf(m); got != dns.ExtendedErrorCodeRRSIGsMissing {
			t.Errorf("%s: EDE %d, want %d (RRSIGs Missing)", path, got, dns.ExtendedErrorCodeRRSIGsMissing)
		}
	}
}

// A chain that leaves the signed zone for an unsigned one is served, without
// AD.
func TestCNAMEChainIntoAnUnsignedZoneIsNotAuthenticated(t *testing.T) {
	imr, _ := sigChainImr(t)
	want := []string{"out.sigchain.example. CNAME", "www.plain.test. A"}
	for _, path := range []string{"fresh", "cached"} {
		m, _ := askChain(t, imr, "out."+sigChainZone, dns.TypeA)
		if m.Rcode != dns.RcodeSuccess || !sameOrder(answerOrder(m), want) {
			t.Fatalf("%s: rcode %s, answer %v; want NOERROR with %v", path, dns.RcodeToString[m.Rcode], answerOrder(m), want)
		}
		if m.AuthenticatedData {
			t.Errorf("%s: AD set on a chain that ends in an unsigned zone", path)
		}
	}
}

// Two links synthesized from the same DNAME carry that DNAME once.
func TestAChainCarriesOneDNAMEForEveryLinkItSynthesized(t *testing.T) {
	imr, _ := sigChainImr(t)
	want := []string{
		"branch.sigchain.example. DNAME",
		"x.branch.sigchain.example. CNAME",
		"x.leaf.sigchain.example. CNAME",
		"y.branch.sigchain.example. CNAME",
		"y.leaf.sigchain.example. A",
	}
	for _, path := range []string{"fresh", "cached"} {
		m, _ := askChain(t, imr, "x.branch."+sigChainZone, dns.TypeA)
		if m.Rcode != dns.RcodeSuccess || !sameOrder(answerOrder(m), want) {
			t.Fatalf("%s: rcode %s, answer %v; want NOERROR with %v", path, dns.RcodeToString[m.Rcode], answerOrder(m), want)
		}
	}
}

// A CNAME question at a name a DNAME synthesized is answered with the DNAME
// and the CNAME, from the network and from the cache (RFC 6672 §3.2).
func TestACNAMEQuestionAtASynthesizedNameCarriesTheDNAME(t *testing.T) {
	imr, _ := sigChainImr(t)
	want := []string{"sub.sigchain.example. DNAME", "www.sub.sigchain.example. CNAME"}
	for _, path := range []string{"fresh", "cached"} {
		m, _ := askChain(t, imr, "www.sub."+sigChainZone, dns.TypeCNAME)
		if m.Rcode != dns.RcodeSuccess || !sameOrder(answerOrder(m), want) {
			t.Fatalf("%s: rcode %s, answer %v; want NOERROR with %v", path, dns.RcodeToString[m.Rcode], answerOrder(m), want)
		}
		if !m.AuthenticatedData {
			t.Errorf("%s: AD not set on a CNAME synthesized from a signed DNAME", path)
		}
	}
}

// A substitution longer than a domain name is YXDOMAIN, and the answer is
// the DNAME (RFC 6672 §2.2).
func TestADNAMESubstitutionThatDoesNotFitIsYXDOMAIN(t *testing.T) {
	imr, _ := sigChainImr(t)
	m, _ := askChain(t, imr, "too.long."+sigChainZone, dns.TypeA)
	if m.Rcode != dns.RcodeYXDomain || !answerHas(m, "long."+sigChainZone, dns.TypeDNAME) {
		t.Fatalf("rcode %s, answer %v; want YXDOMAIN with the DNAME", dns.RcodeToString[m.Rcode], answerOrder(m))
	}
}

// A CNAME synthesized from a signed DNAME is unsigned; the DNAME's signature
// covers it (RFC 6672 §5.3.1). The answer is Secure and carries the DNAME.
func TestCNAMESynthesizedFromASignedDNAMEIsAuthenticated(t *testing.T) {
	imr, _ := sigChainImr(t)
	want := []string{"sub.sigchain.example. DNAME", "www.sub.sigchain.example. CNAME", "www.tgt.sigchain.example. A"}
	for _, path := range []string{"fresh", "cached"} {
		m, _ := askChain(t, imr, "www.sub."+sigChainZone, dns.TypeA)
		if m.Rcode != dns.RcodeSuccess || !sameOrder(answerOrder(m), want) {
			t.Fatalf("%s: rcode %s, answer %v; want NOERROR with %v", path, dns.RcodeToString[m.Rcode], answerOrder(m), want)
		}
		if !m.AuthenticatedData {
			t.Errorf("%s: AD not set on an answer through a signed DNAME", path)
		}
	}
}

// A CNAME that differs from what its DNAME synthesizes is not followed: the
// chain goes where the signed DNAME says (RFC 6672 §3.2).
func TestCNAMEThatContradictsItsDNAMEIsNotFollowed(t *testing.T) {
	imr, _ := sigChainImr(t)
	m, _ := askChain(t, imr, "www.lie."+sigChainZone, dns.TypeA)
	want := []string{"lie.sigchain.example. DNAME", "www.lie.sigchain.example. CNAME", "www.tgt.sigchain.example. A"}
	if m.Rcode != dns.RcodeSuccess || !sameOrder(answerOrder(m), want) {
		t.Fatalf("rcode %s, answer %v; want NOERROR with %v", dns.RcodeToString[m.Rcode], answerOrder(m), want)
	}
	for _, rr := range m.Answer {
		if a, ok := rr.(*dns.A); ok && a.A.Equal(net.ParseIP("192.0.2.66")) {
			t.Errorf("the answer carries evil's address %v: the server's CNAME was followed", a)
		}
	}
}

// A CNAME synthesized from a DNAME takes the DNAME's verdict and the EDE that
// says why it is Bogus. old's DNAME carries an RRSIG that has expired: EDE 7,
// Signature Expired. The chain is judged by the DNAME's own entry, but the
// link was cached Bogus with no code, and asked for as a CNAME it was served
// EDE 6, DNSSEC Bogus.
func TestALinkSynthesizedFromABogusDNAMEKeepsItsEDE(t *testing.T) {
	imr, _ := sigChainImr(t)
	qname := "www.old." + sigChainZone
	if m, _ := askChain(t, imr, qname, dns.TypeA); m.Rcode != dns.RcodeServerFailure || edeOf(m) != dns.ExtendedErrorCodeSignatureExpired {
		t.Fatalf("%s A: rcode %s, EDE %d; want SERVFAIL, EDE 7", qname, dns.RcodeToString[m.Rcode], edeOf(m))
	}
	link := imr.Cache.Peek(qname, dns.TypeCNAME)
	if link == nil || link.SynthesizedFrom == "" || link.State != cache.ValidationStateBogus || link.EDECode != dns.ExtendedErrorCodeSignatureExpired {
		t.Errorf("the link at %s is cached as %+v; want it synthesized, bogus, with EDE 7", qname, link)
	}
	if m, _ := askChain(t, imr, qname, dns.TypeCNAME); m.Rcode != dns.RcodeServerFailure || edeOf(m) != dns.ExtendedErrorCodeSignatureExpired {
		t.Errorf("%s CNAME, from the cache: rcode %s, EDE %d; want SERVFAIL, EDE 7", qname, dns.RcodeToString[m.Rcode], edeOf(m))
	}
}

// A link that the DNAME held at its owner does not synthesize is not served,
// whatever that DNAME's verdict (#1385). Here the link at www.sub was made from
// a Bogus DNAME that led to evil, and a Secure one that leads to tgt has
// replaced that DNAME since. The link was served with AD beside the Secure
// DNAME. Now the question is asked again, and a query that has just followed
// the link itself does not serve it.
func TestALinkThatItsDNAMENoLongerSynthesizesIsNotServed(t *testing.T) {
	imr, d := sigChainImr(t)
	qname := "www.sub." + sigChainZone
	for _, name := range []string{qname, "evil." + sigChainZone} {
		if m, _ := askChain(t, imr, name, dns.TypeA); !m.AuthenticatedData {
			t.Fatalf("setup: %s A: no AD\n%s", name, m)
		}
	}
	link := *imr.Cache.Peek(qname, dns.TypeCNAME)
	link.State = cache.ValidationStateBogus
	link.RRset = &core.RRset{Name: qname, Class: dns.ClassINET, RRtype: dns.TypeCNAME,
		RRs: []dns.RR{mustRR(t, qname+" 300 IN CNAME evil."+sigChainZone)}}
	imr.Cache.Set(qname, dns.TypeCNAME, &link)

	r := new(dns.Msg)
	r.SetQuestion(qname, dns.TypeA)
	cw := &captureWriter{}
	if got := imr.serveChain(context.Background(), cw, r, new(dns.Msg), qname, dns.TypeA, &edns0.MsgOptions{RD: true, DO: true},
		edns0.PrivacyCached, imr.freshChainGrace()); got != chainIncomplete || cw.got != nil {
		t.Errorf("serveChain: outcome %d, wrote %v; want chainIncomplete and nothing", got, cw.got)
	}
	before := d.count(qname, dns.TypeA)
	m, _ := askChain(t, imr, qname, dns.TypeA)
	want := []string{"sub.sigchain.example. DNAME", "www.sub.sigchain.example. CNAME", "www.tgt.sigchain.example. A"}
	if !m.AuthenticatedData || !sameOrder(answerOrder(m), want) {
		t.Errorf("AD=%v, answer %v; want AD and %v", m.AuthenticatedData, answerOrder(m), want)
	}
	if n := d.count(qname, dns.TypeA) - before; n != 1 {
		t.Errorf("the zone's server was asked for %s A %d times, want once", qname, n)
	}
}

// A CNAME question for a name below a DNAME is answered with the DNAME and the
// CNAME it synthesizes, and leaves the name working for other questions
// (#1387). Judged on its own, the unsigned CNAME was Bogus: SERVFAIL for this
// question, and for every other one for the name until it expired. The CNAME
// is the DNAME's also when the server's says otherwise (lie). With query
// minimisation a probe finds the DNAME first, and the CNAME was followed.
func TestCNAMEQuestionBelowADNAMEIsAnsweredWithTheDNAME(t *testing.T) {
	for _, tc := range []struct {
		name, owner string
		qmin        bool
	}{{"signed", "sub.", false}, {"another CNAME sent", "lie.", false}, {"minimised", "sub.", true}} {
		t.Run(tc.name, func(t *testing.T) {
			imr, d := sigChainImr(t)
			owner := tc.owner + sigChainZone
			qname, target := "www."+owner, "www.tgt."+sigChainZone
			if tc.qmin {
				enableQmin(imr)
				cacheDenial(t, imr, owner, dns.TypeA, cache.ContextNoErrNoAns, cache.ValidationStateSecure)
			}
			want := []string{owner + " DNAME", qname + " CNAME"}
			for _, path := range []string{"fresh", "cached"} {
				m, _ := askChain(t, imr, qname, dns.TypeCNAME)
				if m.Rcode != dns.RcodeSuccess || !m.AuthenticatedData || !sameOrder(answerOrder(m), want) || answerSigCount(m) != 1 {
					t.Fatalf("%s: rcode %s, AD=%v, %d RRSIGs, answer %v; want NOERROR, AD, the DNAME's RRSIG and %v",
						path, dns.RcodeToString[m.Rcode], m.AuthenticatedData, answerSigCount(m), answerOrder(m), want)
				}
				if cn := cnameAt(m, qname); !core.EqualNames(cn.Target, target) {
					t.Errorf("%s: the CNAME leads to %s, want %s", path, cn.Target, target)
				}
			}
			if n := d.count(qname, dns.TypeCNAME) + d.count(qname, dns.TypeA); n != 1 {
				t.Errorf("the zone's server was asked about %s %d times, want once", qname, n)
			}
			m, _ := askChain(t, imr, qname, dns.TypeA)
			if !m.AuthenticatedData || !sameOrder(answerOrder(m), append(want, target+" A")) {
				t.Errorf("then %s A: rcode %s, AD=%v, answer %v", qname, dns.RcodeToString[m.Rcode], m.AuthenticatedData, answerOrder(m))
			}
		})
	}
}

// A CNAME question whose answer does not validate is still SERVFAIL: an
// unsigned CNAME with no DNAME (bad), and one whose DNAME is Bogus (old). The
// second time the cache answers, and no server is asked.
func TestCNAMEQuestionWithABogusAnswerIsServfail(t *testing.T) {
	for owner, ede := range map[string]uint16{"bad.": dns.ExtendedErrorCodeRRSIGsMissing, "www.old.": dns.ExtendedErrorCodeSignatureExpired} {
		imr, d := sigChainImr(t)
		for _, path := range []string{"fresh", "cached"} {
			if m, _ := askChain(t, imr, owner+sigChainZone, dns.TypeCNAME); m.Rcode != dns.RcodeServerFailure || edeOf(m) != ede {
				t.Errorf("%s, %s CNAME: rcode %s, EDE %d; want SERVFAIL, EDE %d", path, owner, dns.RcodeToString[m.Rcode], edeOf(m), ede)
			}
		}
		if n := d.count(owner+sigChainZone, dns.TypeCNAME); n != 1 {
			t.Errorf("%s CNAME: the zone's server was asked %d times, want once", owner, n)
		}
	}
}

// A CNAME question is not answered from a cached link that the DNAME held at
// its owner no longer synthesizes, or whose DNAME is gone: the question is
// asked again (#1388). The old link was served with AD.
func TestCNAMEQuestionIsNotAnsweredFromALinkItsDNAMENoLongerSynthesizes(t *testing.T) {
	qname, owner := "www.sub."+sigChainZone, "sub."+sigChainZone
	for _, dname := range []string{"300 IN DNAME moved.", "0 IN DNAME tgt."} { // the second has expired
		for _, how := range []string{"Responder", "Query"} {
			imr, d := sigChainImr(t)
			askChain(t, imr, qname, dns.TypeA)
			held := *imr.Cache.Peek(owner, dns.TypeDNAME)
			held.RRset = &core.RRset{Name: owner, Class: dns.ClassINET, RRtype: dns.TypeDNAME,
				RRs: []dns.RR{mustRR(t, owner+" "+dname+sigChainZone)}}
			imr.Cache.Set(owner, dns.TypeDNAME, &held)

			var secure bool
			if how == "Query" {
				secure = askQuery(t, imr, how, qname, dns.TypeCNAME).Validated
			} else {
				m, _ := askChain(t, imr, qname, dns.TypeCNAME)
				secure = m.AuthenticatedData
			}
			if n := d.count(qname, dns.TypeCNAME); n != 1 || !secure {
				t.Errorf("%s, DNAME now %q: the zone's server was asked %d times, secure=%v; want once, and secure", how, dname, n, secure)
			}
		}
	}
}

// A Bogus answer to a CNAME question is cached over a link that its DNAME no
// longer synthesizes, and not over one that it does. Kept, the old link was
// asked past each time, and the failure was never cached.
func TestABogusAnswerReplacesALinkItsDNAMENoLongerSynthesizes(t *testing.T) {
	qname, owner := "www.sub."+sigChainZone, "sub."+sigChainZone
	for _, moved := range []bool{false, true} {
		imr, _ := sigChainImr(t)
		askChain(t, imr, qname, dns.TypeA)
		if moved {
			held := *imr.Cache.Peek(owner, dns.TypeDNAME)
			held.RRset = &core.RRset{Name: owner, Class: dns.ClassINET, RRtype: dns.TypeDNAME,
				RRs: []dns.RR{mustRR(t, owner+" 300 IN DNAME moved."+sigChainZone)}}
			imr.Cache.Set(owner, dns.TypeDNAME, &held)
		}
		bogus := &cache.CachedRRset{Name: qname, RRtype: dns.TypeCNAME, Context: cache.ContextAnswer, State: cache.ValidationStateBogus,
			RRset: &core.RRset{Name: qname, Class: dns.ClassINET, RRtype: dns.TypeCNAME, RRs: []dns.RR{mustRR(t, qname+" 300 IN CNAME x."+sigChainZone)}}}
		if stored := imr.cacheRefusedDenial(bogus); stored != moved {
			t.Errorf("DNAME moved=%v: the Bogus answer was cached: %v", moved, stored)
		}
	}
}

// A DS question is never answered through a CNAME: DS is parent-side data about
// a delegation, and the chain's target is another name. The double answers
// every question at s1 with its CNAME, DS included, and s3 has a DS of its own.
// Asked the way the validator asks (IterativeDNSQuery), the chase used to come
// back with the chain's links and s3's DS.
//
// Two checks, so that a query that produces nothing cannot pass by accident:
// the double is never asked for s2's or s3's DS, and whatever comes back is a
// DS owned by s1.
func TestDSQuestionDoesNotFollowACNAME(t *testing.T) {
	imr, d := sigChainImr(t)
	_, servers, _ := imr.Cache.FindClosestKnownZoneFor("s1."+sigChainZone, dns.TypeDS)
	rrset, _, _, _, _ := imr.IterativeDNSQuery(context.Background(), "s1."+sigChainZone, dns.TypeDS, servers, false, edns0.PrivacyNone)

	if n := d.count("s1."+sigChainZone, dns.TypeDS); n == 0 {
		t.Fatal("s1 DS was never asked: the test did not exercise the query")
	}
	for _, name := range []string{"s2.", "s3."} {
		if n := d.count(name+sigChainZone, dns.TypeDS); n != 0 {
			t.Errorf("%s%s DS was asked %d times: the CNAME was followed", name, sigChainZone, n)
		}
	}
	if rrset == nil {
		return
	}
	for _, rr := range rrset.RRs {
		if rr.Header().Rrtype != dns.TypeDS || !core.EqualNames(rr.Header().Name, "s1."+sigChainZone) {
			t.Errorf("s1 DS: the result carries %s %s; only a DS owned by s1 may come back",
				core.CanonicalizeName(rr.Header().Name), dns.TypeToString[rr.Header().Rrtype])
		}
	}
}

// A signed chain that ends in NODATA, with a signed NSEC proving it, is Secure:
// every CNAME, the proof in AUTHORITY, and AD. The links go through the
// positive rule and the denial through its own; AD needs both.
func TestSecureCNAMEChainEndingInNODATAIsAuthenticated(t *testing.T) {
	imr, _ := sigChainImr(t)
	want := []string{"s1.sigchain.example. CNAME", "s2.sigchain.example. CNAME"}
	for _, path := range []string{"fresh", "cached"} {
		m, _ := askChain(t, imr, "s1."+sigChainZone, dns.TypeTXT)
		if m.Rcode != dns.RcodeSuccess || !sameOrder(answerOrder(m), want) {
			t.Fatalf("%s: rcode %s, answer %v; want NOERROR with %v", path, dns.RcodeToString[m.Rcode], answerOrder(m), want)
		}
		var nsec bool
		for _, rr := range m.Ns {
			if n, ok := rr.(*dns.NSEC); ok && core.EqualNames(n.Hdr.Name, "s3."+sigChainZone) {
				nsec = true
			}
		}
		if !nsec {
			t.Errorf("%s: AUTHORITY %v lacks s3's NSEC", path, m.Ns)
		}
		if !m.AuthenticatedData {
			t.Errorf("%s: AD not set on a signed chain ending in a proven NODATA", path)
		}
	}
}

// A chain whose links are Secure but whose NODATA comes from an unsigned zone
// is not: no AD.
func TestCNAMEChainEndingInAnUnsignedNODATAIsNotAuthenticated(t *testing.T) {
	imr, _ := sigChainImr(t)
	want := []string{"out.sigchain.example. CNAME"}
	for _, path := range []string{"fresh", "cached"} {
		m, _ := askChain(t, imr, "out."+sigChainZone, dns.TypeTXT)
		if m.Rcode != dns.RcodeSuccess || !sameOrder(answerOrder(m), want) {
			t.Fatalf("%s: rcode %s, answer %v; want NOERROR with %v", path, dns.RcodeToString[m.Rcode], answerOrder(m), want)
		}
		if m.AuthenticatedData {
			t.Errorf("%s: AD set on a chain whose NODATA comes from an unsigned zone", path)
		}
	}
}

// A chain whose records carry TTL 0 is answered in full. Such records are
// stored already expired, so the answer to the query that fetched them cannot
// come from the cache as it stands; and the end of the chain alone would
// answer a different name.
func TestCNAMEChainWithZeroTTLIsAnswered(t *testing.T) {
	imr, _ := chainImr(t)
	want := []string{"z0.chain.test. CNAME", "z1.chain.test. A"}
	for _, ask := range []string{"first", "second"} {
		m, _ := askChain(t, imr, "z0."+chainZone, dns.TypeA)
		if m.Rcode != dns.RcodeSuccess || !sameOrder(answerOrder(m), want) {
			t.Errorf("%s ask: rcode %s, answer %v; want NOERROR with %v", ask, dns.RcodeToString[m.Rcode], answerOrder(m), want)
		}
	}
}

// freshAnswer hands ProcessAuthDNSResponse what IterativeDNSQuery returned for
// <qname, qtype> and returns the response.
func freshAnswer(t *testing.T, imr *Imr, qname string, qtype uint16, rrset *core.RRset, rcode int, cctx cache.CacheContext) *dns.Msg {
	t.Helper()
	r, opts := verdictQuery{do: true}.msgFor(qname, qtype)
	w := &fakeResponseWriter{}
	imr.ProcessAuthDNSResponse(context.Background(), qname, qtype, rrset, rcode, cctx, opts, new(dns.Msg), w, r, core.TransportDo53)
	if w.msg == nil {
		t.Fatalf("%s %s: nothing written", qname, dns.TypeToString[qtype])
	}
	return w.msg
}

// A chain that was followed but cannot be put together -- here the data at its
// end is gone from the cache by the time the answer is built -- is a SERVFAIL.
// Serving that data alone, as it did, answered a different name than the one
// asked.
func TestIncompleteCNAMEChainIsNotAnsweredWithItsEnd(t *testing.T) {
	imr := verdictImr(t, false)
	imr.Cache.Set("q.example.", dns.TypeCNAME, &cache.CachedRRset{
		Name: "q.example.", RRtype: dns.TypeCNAME, Context: cache.ContextAnswer, State: cache.ValidationStateInsecure,
		RRset: &core.RRset{Name: "q.example.", Class: dns.ClassINET, RRtype: dns.TypeCNAME,
			RRs: []dns.RR{mustRR(t, "q.example. 60 IN CNAME t.example.")}},
	})
	end := &core.RRset{Name: "t.example.", Class: dns.ClassINET, RRtype: dns.TypeA,
		RRs: []dns.RR{mustRR(t, "t.example. 60 IN A 192.0.2.1")}}

	m := freshAnswer(t, imr, "q.example.", dns.TypeA, end, dns.RcodeSuccess, cache.ContextAnswer)
	if m.Rcode != dns.RcodeServerFailure || len(m.Answer) != 0 {
		t.Errorf("rcode %s, answer %v; want SERVFAIL and no answer, not t.example.'s A for q.example.",
			dns.RcodeToString[m.Rcode], answerOrder(m))
	}
}

// A CNAME that expired longer ago than one query budget is not part of this
// query's chain: a denial for qname is served as a denial, not failed as an
// incomplete chain.
func TestAStaleCNAMEDoesNotFailADenial(t *testing.T) {
	imr := verdictImr(t, false)
	imr.Tuning.QueryBudget = 10 * time.Millisecond
	imr.Cache.Set("q.example.", dns.TypeCNAME, &cache.CachedRRset{
		Name: "q.example.", RRtype: dns.TypeCNAME, Context: cache.ContextAnswer, State: cache.ValidationStateInsecure,
		RRset: &core.RRset{Name: "q.example.", Class: dns.ClassINET, RRtype: dns.TypeCNAME,
			RRs: []dns.RR{mustRR(t, "q.example. 0 IN CNAME t.example.")}},
	})
	time.Sleep(30 * time.Millisecond)
	cacheDenial(t, imr, "q.example.", dns.TypeA, cache.ContextNXDOMAIN, cache.ValidationStateInsecure)

	m := freshAnswer(t, imr, "q.example.", dns.TypeA, nil, dns.RcodeNameError, cache.ContextNXDOMAIN)
	if m.Rcode != dns.RcodeNameError {
		t.Errorf("rcode %s; want NXDOMAIN: the CNAME expired before this query and is not its chain", dns.RcodeToString[m.Rcode])
	}
}
