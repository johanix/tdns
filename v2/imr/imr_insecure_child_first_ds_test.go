/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 *
 * An unsigned child of a zone that gets its first DS (#1393).
 */
package imr

import (
	"context"
	"encoding/base32"
	"fmt"
	"math/big"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	core "github.com/johanix/tdns/v2/core"
	edns0 "github.com/johanix/tdns/v2/edns0"
	"github.com/miekg/dns"
)

// The links to names in kid that the tests cache: al.kid's own CNAME, the one
// *.kid synthesizes there, and the DNAME at d.kid, which synthesizes al.d.kid's.
const (
	alCNAME   = "al." + fwdSecKid + " 60 IN CNAME www." + fwdSecKid
	wildCNAME = "*." + fwdSecKid + " 60 IN CNAME www." + fwdSecKid
	dDNAME    = "d." + fwdSecKid + " 60 IN DNAME tgt." + fwdSecKid
)

// withChild gives r an unsigned child of kid, child, on kid's servers: kid
// denies the DS at child with an NSEC that has NS and no DS, and the names
// below child answer unsigned. ent, when set, is an empty non-terminal
// between kid and child, and kid denies the DS there with the NSEC that
// covers it.
func (r *firstDSRig) withChild(child, ent string) {
	rr := func(format string, a ...any) dns.RR { return fwdSecRR(r.t, fmt.Sprintf(format, a...)) }
	soa := r.denial[:2:2]
	r.set(child+" DS", &dns.Msg{Ns: append(soa, r.sign(r.kid, rr("%s 60 IN NSEC zzz.%s NS RRSIG NSEC", child, fwdSecKid))...)})
	if ent != "" {
		r.set(ent+" DS", &dns.Msg{Ns: append(soa, r.sign(r.kid, rr("%s 60 IN NSEC %s SOA NS RRSIG NSEC DNSKEY", fwdSecKid, child))...)})
	}
	for _, o := range []string{"a", "b", "b0", "b1", "b2", "b3", "b4"} {
		r.set(o+"."+child+" A", &dns.Msg{Answer: []dns.RR{rr("%s.%s 60 IN A 192.0.2.8", o, child)}})
	}
	r.set("w."+fwdSecKid+" A", &dns.Msg{Answer: r.sign(r.kid, rr("w.%s 60 IN A 192.0.2.7", fwdSecKid))})
	r.set("www."+fwdSecKid+" A", &dns.Msg{Answer: r.sign(r.kid, rr("www.%s 60 IN A 192.0.2.7", fwdSecKid))})
	r.link(r.sign(r.kid, rr(alCNAME)))
}

// link has kid's servers answer al.kid A with cname, al.kid's CNAME to
// www.kid signed as the case needs, and with proof in the authority section.
// They answer the DS question there with it too, as a server that holds the
// CNAME does (RFC 1034 section 4.3.2), and as one that forged it would: the
// validator asks that question again once kid is Secure (delegationEvidence).
func (r *firstDSRig) link(cname []dns.RR, proof ...dns.RR) {
	www := r.sign(r.kid, fwdSecRR(r.t, "www."+fwdSecKid+" 60 IN A 192.0.2.7"))
	m := &dns.Msg{Answer: append(append([]dns.RR{}, cname...), www...), Ns: proof}
	r.set("al."+fwdSecKid+" A", m)
	r.set("al."+fwdSecKid+" DS", m)
}

// dnameLink has kid's servers answer al.d.kid A with dname, d.kid's DNAME to
// tgt.kid signed as the case needs, and the CNAME it synthesizes, unsigned;
// and the DS question at al.d.kid with the same, as link does.
func (r *firstDSRig) dnameLink(dname []dns.RR) {
	tgt := r.sign(r.kid, fwdSecRR(r.t, "al.tgt."+fwdSecKid+" 60 IN A 192.0.2.7"))
	cname := fwdSecRR(r.t, "al.d."+fwdSecKid+" 60 IN CNAME al.tgt."+fwdSecKid)
	m := &dns.Msg{Answer: append(append(append([]dns.RR{}, dname...), cname), tgt...)}
	r.set("al.d."+fwdSecKid+" A", m)
	r.set("al.d."+fwdSecKid+" DS", m)
	r.set("al.tgt."+fwdSecKid+" A", &dns.Msg{Answer: tgt})
}

// turnSecure publishes kid's first DS and asks for kid's own data, which has
// the resolver find it.
func (r *firstDSRig) turnSecure() {
	r.t.Helper()
	r.publishDS()
	if m := r.ask("kid's own, after the DS", "w."+fwdSecKid, dns.TypeA); !m.AuthenticatedData {
		r.t.Fatalf("kid is held %s, want secure", r.kidState())
	}
}

// wantInsecure asks qname A, and wants NOERROR without AD.
func (r *firstDSRig) wantInsecure(when, qname string) {
	r.t.Helper()
	if m := r.ask(when, qname, dns.TypeA); m.Rcode != dns.RcodeSuccess || m.AuthenticatedData {
		r.t.Errorf("%s: %s A: %s AD=%v EDE %d; want NOERROR without AD", when, qname,
			dns.RcodeToString[m.Rcode], m.AuthenticatedData, edeOf(m))
	}
}

// wantCached wants the entry for <name, qtype> held with the verdict state.
func (r *firstDSRig) wantCached(name string, qtype uint16, state string) {
	r.t.Helper()
	if e := r.entry(name, qtype); !strings.HasPrefix(e, state+"/") {
		r.t.Errorf("%s %s is cached %s, want %s", name, dns.TypeToString[qtype], e, state)
	}
}

// stripped returns rrs without the records of a signed zone: RRSIG, NSEC,
// NSEC3 and DNSKEY.
func stripped(rrs []dns.RR) []dns.RR {
	var out []dns.RR
	for _, rr := range rrs {
		switch rr.Header().Rrtype {
		case dns.TypeRRSIG, dns.TypeNSEC, dns.TypeNSEC3, dns.TypeDNSKEY:
		default:
			out = append(out, rr)
		}
	}
	return out
}

// unsignedKid has kid's servers serve kid as it was before it was signed,
// stripped. It returns what has them serve kid signed again.
func (r *firstDSRig) unsignedKid() (sign func()) {
	r.mu.Lock()
	defer r.mu.Unlock()
	answers, denial := r.answers, r.denial
	r.answers, r.denial = map[string]*dns.Msg{}, stripped(denial)
	for key, m := range answers {
		if name := strings.Fields(key)[0]; dns.IsSubDomain(fwdSecKid, name) && key != fwdSecKid+" DS" {
			if m = (&dns.Msg{Answer: stripped(m.Answer), Ns: stripped(m.Ns)}); len(m.Answer)+len(m.Ns) == 0 {
				m.Ns = r.denial // kid's DNSKEY: NODATA
			}
		}
		r.answers[key] = m
	}
	return func() {
		r.mu.Lock()
		defer r.mu.Unlock()
		r.answers, r.denial = answers, denial
	}
}

// countQueries puts a server in front of r's that counts the questions it
// passes on, and points r's resolver at it. It returns how many times
// "qname qtype" has been asked.
func (r *firstDSRig) countQueries() func(key string) int {
	var mu sync.Mutex
	asked := map[string]int{}
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		r.t.Skipf("cannot listen on 127.0.0.1: %v", err)
	}
	started := make(chan struct{})
	srv := &dns.Server{PacketConn: pc, NotifyStartedFunc: func() { close(started) },
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
			key := strings.ToLower(q.Question[0].Name) + " " + dns.TypeToString[q.Question[0].Qtype]
			mu.Lock()
			asked[key]++
			mu.Unlock()
			r.ServeDNS(w, q)
		})}
	go func() { _ = srv.ActivateAndServe() }()
	<-started
	r.t.Cleanup(func() { _ = srv.Shutdown() })
	port := strconv.Itoa(pc.LocalAddr().(*net.UDPAddr).Port)
	r.imr.Cache.DNSClient[core.TransportDo53] = core.NewDNSClient(core.TransportDo53, port, nil)
	r.imr.Cache.DNSClient[core.TransportDo53TCP] = core.NewDNSClient(core.TransportDo53TCP, port, nil)
	return func(key string) int {
		mu.Lock()
		defer mu.Unlock()
		return asked[key]
	}
}

// An unsigned child of kid, on kid's servers, is Insecure: its data is
// NOERROR without AD, before kid's first DS and after it. A client that
// asked for the DS at a name on the way down to it while kid was Insecure,
// or for a CNAME there, plain, synthesized from a wildcard or from a DNAME,
// made it SERVFAIL with EDE 10 once kid was Secure, until what it asked for
// expired: the denial, or the link, was cached Insecure, and an Insecure
// verdict below a zone held Secure was read as evidence of Bogus. That
// question is asked again, and its answer replaces the entry.
func TestAnInsecureChildAfterItsParentsFirstDS(t *testing.T) {
	al := []dns.Question{{Name: "al." + fwdSecKid, Qtype: dns.TypeA}}
	cases := []struct {
		name, child, ent string
		asked            []dns.Question      // before the DS
		link             func(r *firstDSRig) // the CNAME link asked for, when not al.kid's own
	}{
		{"its DS asked for", "sub." + fwdSecKid, "", []dns.Question{{Name: "sub." + fwdSecKid, Qtype: dns.TypeDS}}, nil},
		{"below an empty non-terminal, the DS there asked for", "sub.ent." + fwdSecKid, "ent." + fwdSecKid,
			[]dns.Question{{Name: "ent." + fwdSecKid, Qtype: dns.TypeDS}, {Name: "sub.ent." + fwdSecKid, Qtype: dns.TypeDS}}, nil},
		{"below a CNAME, the CNAME asked for", "sub.al." + fwdSecKid, "", al, nil},
		{"below a CNAME from a wildcard, the CNAME asked for", "sub.al." + fwdSecKid, "", al, func(r *firstDSRig) {
			r.link(wildcardSigned(r.t, r.kid, wildCNAME, "al."+fwdSecKid), r.denial[2:]...) // kid's NSEC proves al.kid absent
		}},
		{"below a CNAME from a DNAME, the CNAME asked for", "sub.al.d." + fwdSecKid, "",
			[]dns.Question{{Name: "al.d." + fwdSecKid, Qtype: dns.TypeA}}, func(r *firstDSRig) {
				r.dnameLink(r.sign(r.kid, fwdSecRR(r.t, dDNAME)))
			}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := newFirstDSRig(t, 60, false)
			r.withChild(c.child, c.ent)
			if c.link != nil {
				c.link(r)
			}
			cached := func(q dns.Question) uint16 { // a DS question caches its denial, an A question its link
				return map[bool]uint16{true: dns.TypeCNAME, false: q.Qtype}[q.Qtype == dns.TypeA]
			}
			r.wantInsecure("before the DS", "a."+c.child)
			for _, q := range c.asked {
				r.ask("before the DS", q.Name, q.Qtype)
				r.wantCached(q.Name, cached(q), "insecure")
			}
			r.turnSecure()
			r.wantInsecure("after the DS", "b."+c.child)
			for _, q := range c.asked {
				r.wantCached(q.Name, cached(q), "secure")
			}
		})
	}
}

// kid was unsigned when a client asked for its child's DS, or for a CNAME
// above the child: the denial, or the link, was cached Insecure with no
// signatures. Then kid is signed and gets its first DS. Unsigned data in the
// child is NOERROR without AD: the question is asked again, and kid answers
// it signed. It was SERVFAIL with EDE 10, as there was nothing to validate
// again.
func TestAnInsecureChildAfterItsParentIsSigned(t *testing.T) {
	for _, c := range []struct {
		name, child string
		asked       dns.Question // while kid is unsigned
		cached      uint16
	}{
		{"its DS asked for", "sub." + fwdSecKid, dns.Question{Name: "sub." + fwdSecKid, Qtype: dns.TypeDS}, dns.TypeDS},
		{"below a CNAME, the CNAME asked for", "sub.al." + fwdSecKid, dns.Question{Name: "al." + fwdSecKid, Qtype: dns.TypeA}, dns.TypeCNAME},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newFirstDSRig(t, 60, false)
			r.withChild(c.child, "")
			sign := r.unsignedKid()
			r.wantInsecure("kid unsigned", "a."+c.child)
			r.ask("kid unsigned", c.asked.Name, c.asked.Qtype)
			r.wantCached(c.asked.Name, c.cached, "insecure")
			sign()
			r.turnSecure()
			r.wantInsecure("kid signed, after the DS", "b."+c.child)
			r.wantCached(c.asked.Name, c.cached, "secure")
		})
	}
}

// Once kid is Secure, an attacker strips the signatures from kid's answer to
// the question that is asked again: the DS at the child, or at the CNAME above
// it. The unsigned data below is SERVFAIL, and the question is asked again
// once: what the attacker sent is cached Bogus, and is not asked for again.
func TestAStrippedAnswerAboutAnInsecureChildAskedAgain(t *testing.T) {
	const lookups = 5
	for _, c := range []struct {
		name, child, at string
		asked           uint16 // before the DS
	}{
		{"the child's DS denial", "sub." + fwdSecKid, "sub." + fwdSecKid, dns.TypeDS},
		{"the CNAME above the child", "sub.al." + fwdSecKid, "al." + fwdSecKid, dns.TypeA},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newFirstDSRig(t, 60, false)
			r.withChild(c.child, "")
			asked := r.countQueries()
			r.ask("before the DS", c.at, c.asked)
			r.turnSecure()
			r.mu.Lock()
			m := r.answers[c.at+" DS"]
			r.answers[c.at+" DS"] = &dns.Msg{Answer: stripped(m.Answer), Ns: stripped(m.Ns)}
			r.mu.Unlock()
			before := asked(c.at + " DS")
			for i := range lookups {
				if m := r.ask("stripped", fmt.Sprintf("b%d.%s", i, c.child), dns.TypeA); m.Rcode != dns.RcodeServerFailure {
					t.Errorf("b%d.%s A: %s AD=%v; want SERVFAIL", i, c.child, dns.RcodeToString[m.Rcode], m.AuthenticatedData)
				}
			}
			if n := asked(c.at+" DS") - before; n != 1 {
				t.Errorf("%d lookups asked %s DS again %d times, want once", lookups, c.at, n)
			}
			r.wantCached(c.at, map[bool]uint16{true: dns.TypeCNAME, false: dns.TypeDS}[c.asked == dns.TypeA], "bogus")
		})
	}
}

// al.kid's CNAME, cached Insecure while kid was, leads into kid's insecure
// child below al.kid itself. Once kid is Secure, a client asks al.kid A: the
// chain is followed through the link, and the DS question at al.kid is asked
// again, once, for the unsigned data at its end. The chain is NOERROR without
// AD, and the link is not removed meanwhile: kid's servers' answer, the link
// or an NXDOMAIN, replaces it as the evidence at al.kid. Removed first, the
// link would be gone from under the chain, and with an NXDOMAIN, SERVFAIL.
func TestALinkAskedAgainKeepsServingItsChain(t *testing.T) {
	al := "al." + fwdSecKid
	sub := "sub." + al
	for _, c := range []struct {
		name  string
		link  bool   // kid's servers answer al.kid DS with the link, not NXDOMAIN
		fresh uint16 // what that answer is cached as
	}{
		{"answered with the link", true, dns.TypeCNAME},
		{"answered NXDOMAIN", false, dns.TypeDS},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newFirstDSRig(t, 60, false)
			r.withChild(sub, "")
			link := r.sign(r.kid, fwdSecRR(t, al+" 60 IN CNAME a."+sub))
			r.set(al+" A", &dns.Msg{Answer: link})
			r.set(al+" CNAME", &dns.Msg{Answer: link})
			r.set(al+" DS", map[bool]*dns.Msg{true: {Answer: link}}[c.link])
			asked := r.countQueries()
			r.ask("before the DS", al, dns.TypeCNAME) // the link, and not its target
			r.wantCached(al, dns.TypeCNAME, "insecure")
			r.turnSecure()
			before := asked(al + " DS")
			m := r.ask("after the DS", al, dns.TypeA)
			want := []dns.RR{link[0], fwdSecRR(t, "a."+sub+" 60 IN A 192.0.2.8")}
			if got := stripped(m.Answer); m.Rcode != dns.RcodeSuccess || m.AuthenticatedData || !slices.EqualFunc(got, want, dns.IsDuplicate) {
				t.Errorf("%s A: %s AD=%v %v; want NOERROR without AD, %v", al, dns.RcodeToString[m.Rcode], m.AuthenticatedData, got, want)
			}
			if n := asked(al+" DS") - before; n != 1 {
				t.Errorf("%s DS asked again %d times, want once", al, n)
			}
			r.wantCached(al, c.fresh, "secure")
			if e := r.entry(al, dns.TypeCNAME); e == "none" {
				t.Errorf("the link at %s was removed", al)
			}
		})
	}
}

// While kid is Insecure, al.kid does not exist, and kid's NXDOMAIN for the DS
// there is cached Insecure. Then kid makes al.kid a CNAME, signed, with an
// insecure child below it, and gets its first DS. Asked again, the DS question
// at al.kid is answered with the link, which is cached Secure, and the denial
// stays: the link decides, and the child's unsigned data is NOERROR without
// AD. With the denial read again, it was SERVFAIL with EDE 10 until the
// denial expired.
func TestANameDeniedThenMadeALinkAfterItsParentsFirstDS(t *testing.T) {
	al := "al." + fwdSecKid
	r := newFirstDSRig(t, 60, false)
	r.ask("before the DS", al, dns.TypeDS) // kid's NXDOMAIN
	r.wantCached(al, dns.TypeDS, "insecure")
	r.withChild("sub."+al, "") // al.kid's link, signed, and its child
	r.turnSecure()
	for i := range 3 {
		r.wantInsecure("after the DS", fmt.Sprintf("b%d.sub.%s", i, al))
	}
	r.wantCached(al, dns.TypeCNAME, "secure")
	r.wantCached(al, dns.TypeDS, "insecure") // the denial stays
}

// nsec3Plus returns the NSEC3 hash h, in base32hex, plus d.
func nsec3Plus(h string, d int64) string {
	enc := base32.HexEncoding.WithPadding(base32.NoPadding)
	b, _ := enc.DecodeString(strings.ToUpper(h))
	n := new(big.Int).Add(new(big.Int).SetBytes(b), big.NewInt(d))
	return strings.ToLower(enc.EncodeToString(n.FillBytes(make([]byte, len(b)))))
}

// kid is signed with NSEC3, and its child sits in an Opt-Out span: kid's
// denial of the DS at the child proves the insecure cut (RFC 5155 section
// 9.2) and is Insecure, before kid's first DS and after it. It is read for
// that proof first, and is not taken for an entry cached while kid was
// Insecure: the question is not asked again, however many lookups below it.
func TestAnOptOutChildAfterItsParentsFirstDS(t *testing.T) {
	r := newFirstDSRig(t, 60, true)
	child := "sub." + fwdSecKid
	r.withChild(child, "")
	hk, hs := strings.ToLower(dns.HashName(fwdSecKid, dns.SHA1, 0, "")), strings.ToLower(dns.HashName(child, dns.SHA1, 0, ""))
	ce := fwdSecRR(t, fmt.Sprintf("%s.%s 60 IN NSEC3 1 0 0 - %s NS SOA RRSIG DNSKEY NSEC3PARAM", hk, fwdSecKid, nsec3Plus(hk, 1)))
	span := fwdSecRR(t, fmt.Sprintf("%s.%s 60 IN NSEC3 1 1 0 - %s A RRSIG", nsec3Plus(hs, -1), fwdSecKid, nsec3Plus(hs, 1)))
	r.set(child+" DS", &dns.Msg{Ns: append(append(r.denial[:2:2], r.sign(r.kid, ce)...), r.sign(r.kid, span)...)})
	asked := r.countQueries()
	r.wantInsecure("before the DS", "a."+child)
	r.ask("before the DS", child, dns.TypeDS)
	r.wantCached(child, dns.TypeDS, "insecure")
	r.turnSecure()
	before := asked(child + " DS")
	for i := range 5 {
		r.wantInsecure("after the DS", fmt.Sprintf("b%d.%s", i, child))
	}
	if n := asked(child+" DS") - before; n != 0 {
		t.Errorf("5 lookups below the Opt-Out child asked its DS %d times, want 0", n)
	}
	r.wantCached(child, dns.TypeDS, "insecure")
}

// A DS denial for kid's child that does not validate, cached Insecure while
// kid was, proves nothing once kid is Secure: asked again, the denial kid's
// servers send is the same, and the unsigned data below it is SERVFAIL.
func TestAForgedChildDSDenialHeldInsecureProvesNothing(t *testing.T) {
	child := "sub." + fwdSecKid
	forged := []struct {
		name string
		nsec func(r *firstDSRig, cut dns.RR) []dns.RR
	}{
		{"the NSEC unsigned", func(r *firstDSRig, cut dns.RR) []dns.RR { return []dns.RR{cut} }},
		{"the NSEC signed by a key not in kid", func(r *firstDSRig, cut dns.RR) []dns.RR {
			return r.sign(newFwdSecKey(r.t, fwdSecKid), cut)
		}},
		{"the NSEC's signature broken", func(r *firstDSRig, cut dns.RR) []dns.RR {
			rrs := r.sign(r.kid, cut)
			sig := rrs[1].(*dns.RRSIG)
			sig.Signature = map[bool]string{true: "B", false: "A"}[sig.Signature[0] == 'A'] + sig.Signature[1:]
			return rrs
		}},
	}
	for _, f := range forged {
		t.Run(f.name, func(t *testing.T) {
			r := newFirstDSRig(t, 60, false)
			r.withChild(child, "")
			cut := fwdSecRR(t, fmt.Sprintf("%s 60 IN NSEC zzz.%s NS RRSIG NSEC", child, fwdSecKid))
			r.set(child+" DS", &dns.Msg{Ns: append(r.denial[:2:2], f.nsec(r, cut)...)})
			asked := r.countQueries()
			r.ask("before the DS", child, dns.TypeDS)
			r.wantCached(child, dns.TypeDS, "insecure")
			r.turnSecure()
			before := asked(child + " DS")
			if m := r.ask("after the DS", "b."+child, dns.TypeA); m.Rcode != dns.RcodeServerFailure {
				t.Errorf("b.%s A: %s AD=%v; want SERVFAIL", child, dns.RcodeToString[m.Rcode], m.AuthenticatedData)
			}
			if n := asked(child+" DS") - before; n != 1 {
				t.Errorf("%s DS asked again %d times, want once", child, n)
			}
		})
	}
}

// A CNAME link at a name of kid's, cached Insecure while kid was, proves
// nothing once kid is Secure unless it validates: below a link that does not,
// the unsigned data of a child whose insecure cut kid proves is SERVFAIL.
// Asked again, the link kid's servers send is the same (link, dnameLink), and
// it is cached Bogus: an unsigned one too, which names no signer, and whose
// Insecure verdict is not taken again for it. A link synthesized from a
// wildcard validates with the proof that comes with it, and one synthesized
// from a DNAME as the DNAME does. Nor does a link that validates prove
// anything about a cut below it: with the DS denial there forged, the
// unsigned data below it is SERVFAIL too.
func TestAForgedCNAMELinkHeldInsecureProvesNothing(t *testing.T) {
	al, dal := "al."+fwdSecKid, "al.d."+fwdSecKid
	other := func(r *firstDSRig) *fwdSecKey { return newFwdSecKey(r.t, fwdSecKid) } // a key not in kid
	wild := func(r *firstDSRig, proof ...dns.RR) { r.link(wildcardSigned(r.t, r.kid, wildCNAME, al), proof...) }
	apexNSEC := func(r *firstDSRig, next string) dns.RR {
		return fwdSecRR(r.t, fmt.Sprintf("%s 60 IN NSEC %s.%s SOA NS RRSIG NSEC DNSKEY", fwdSecKid, next, fwdSecKid))
	}
	cases := []struct {
		name   string
		at     string              // the link's owner
		link   func(r *firstDSRig) // has kid's servers answer at's A and DS with the link
		forged bool                // the DS denial below the link forged, the link genuine
	}{
		{"the link unsigned", al, func(r *firstDSRig) { r.link([]dns.RR{fwdSecRR(r.t, alCNAME)}) }, false},
		{"the link signed by a key not in kid", al, func(r *firstDSRig) { r.link(r.sign(other(r), fwdSecRR(r.t, alCNAME))) }, false},
		{"from a wildcard, its proof unsigned", al, func(r *firstDSRig) { wild(r, apexNSEC(r, "zzz")) }, false},
		{"from a wildcard, its proof signed by a key not in kid", al, func(r *firstDSRig) { wild(r, r.sign(other(r), apexNSEC(r, "zzz"))...) }, false},
		{"from a wildcard, its proof not covering it", al, func(r *firstDSRig) { wild(r, r.sign(r.kid, apexNSEC(r, "a"))...) }, false},
		{"from a DNAME unsigned", dal, func(r *firstDSRig) { r.dnameLink([]dns.RR{fwdSecRR(r.t, dDNAME)}) }, false},
		{"from a DNAME signed by a key not in kid", dal, func(r *firstDSRig) { r.dnameLink(r.sign(other(r), fwdSecRR(r.t, dDNAME))) }, false},
		{"the link genuine", al, func(r *firstDSRig) { r.link(r.sign(r.kid, fwdSecRR(r.t, alCNAME))) }, true},
		{"from a wildcard, genuine", al, func(r *firstDSRig) { wild(r, r.denial[2:]...) }, true},
		{"from a DNAME, genuine", dal, func(r *firstDSRig) { r.dnameLink(r.sign(r.kid, fwdSecRR(r.t, dDNAME))) }, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := newFirstDSRig(t, 60, false)
			sub := "sub." + c.at
			r.withChild(sub, "") // kid proves an insecure cut at sub
			c.link(r)
			if c.forged {
				// kid has no cut at sub: the NSEC of its DS denial is unsigned
				r.set(sub+" DS", &dns.Msg{Ns: append(r.denial[:2:2], fwdSecRR(t, fmt.Sprintf("%s 60 IN NSEC zzz.%s NS RRSIG NSEC", sub, fwdSecKid)))})
			}
			r.ask("before the DS", c.at, dns.TypeA)
			r.wantCached(c.at, dns.TypeCNAME, "insecure")
			r.ask("before the DS", sub, dns.TypeDS)
			r.turnSecure()
			if m := r.ask("after the DS", "b."+sub, dns.TypeA); m.Rcode != dns.RcodeServerFailure {
				t.Errorf("b.%s A: %s AD=%v; want SERVFAIL", sub, dns.RcodeToString[m.Rcode], m.AuthenticatedData)
			}
			r.wantCached(c.at, dns.TypeCNAME, map[bool]string{true: "secure", false: "bogus"}[c.forged])
		})
	}
}

// A DS cached Insecure while kid was is validated again on the way down to its
// zone once kid is Secure (cachedEvidence), while lookups of it are served from
// the cache. Validating lowers the TTLs of what it validates to what is left
// of its signature (capTTLToSignature): it is given a copy, not the records
// being served, whose TTL stays as it was. Run with -race too.
func TestADSValidatedAgainIsNotChangedWhileServed(t *testing.T) {
	r := newFirstDSRig(t, 60, false)
	sds := "sds." + fwdSecKid
	r.withChild(sds, "")
	ds := fwdSecRR(t, sds+" 60 IN DS 12345 15 2 "+strings.Repeat("ab", 32))
	r.set(sds+" DS", &dns.Msg{Answer: r.kid.signAt(t, time.Now().Add(-time.Hour), time.Now().Add(30*time.Second), ds)})
	r.ask("before the DS", sds, dns.TypeDS)
	r.turnSecure()
	ask := func(qname string, qtype uint16) { // askKid, without t: from other goroutines
		q := new(dns.Msg)
		q.SetQuestion(qname, qtype)
		q.SetEdns0(4096, true)
		r.imr.Responder(context.Background(), &captureWriter{}, q, qname, qtype, &edns0.MsgOptions{RD: true, DO: true})
	}
	var readers, walks sync.WaitGroup
	stop := make(chan struct{})
	for range 4 {
		readers.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
					ask(sds, dns.TypeDS)
				}
			}
		})
	}
	for _, o := range []string{"a", "b", "b0", "b1", "b2", "b3", "b4"} {
		walks.Go(func() { ask(o+"."+sds, dns.TypeA) })
	}
	walks.Wait()
	close(stop)
	readers.Wait()
	if c := r.imr.Cache.Peek(sds, dns.TypeDS); c == nil || c.RRset == nil || c.RRset.RRs[0].Header().Ttl != 60 {
		t.Errorf("the cached DS at %s was changed while served: %v", sds, c)
	}
}
