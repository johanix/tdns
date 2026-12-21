/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 *
 * An unsigned child of a zone that gets its first DS (#1393).
 */
package imr

import (
	"fmt"
	"strings"
	"testing"

	"github.com/miekg/dns"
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
	for _, o := range []string{"a", "b"} {
		r.set(o+"."+child+" A", &dns.Msg{Answer: []dns.RR{rr("%s.%s 60 IN A 192.0.2.8", o, child)}})
	}
	r.set("w."+fwdSecKid+" A", &dns.Msg{Answer: r.sign(r.kid, rr("w.%s 60 IN A 192.0.2.7", fwdSecKid))})
	r.set("www."+fwdSecKid+" A", &dns.Msg{Answer: r.sign(r.kid, rr("www.%s 60 IN A 192.0.2.7", fwdSecKid))})
	r.set("al."+fwdSecKid+" A", &dns.Msg{Answer: append(r.sign(r.kid, rr("al.%s 60 IN CNAME www.%s", fwdSecKid, fwdSecKid)),
		r.sign(r.kid, rr("www.%s 60 IN A 192.0.2.7", fwdSecKid))...)})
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

// An unsigned child of kid, on kid's servers, is Insecure: its data is
// NOERROR without AD, before kid's first DS and after it. A client that
// asked for the DS at a name on the way down to it while kid was Insecure,
// or for a CNAME there, made it SERVFAIL with EDE 10 once kid was Secure,
// until what it asked for expired: the denial, or the link, was cached
// Insecure, and an Insecure verdict below a zone held Secure was read as
// evidence of Bogus without being validated again.
func TestAnInsecureChildAfterItsParentsFirstDS(t *testing.T) {
	cases := []struct {
		name, child, ent string
		asked            []dns.Question // before the DS
	}{
		{"its DS asked for", "sub." + fwdSecKid, "", []dns.Question{{Name: "sub." + fwdSecKid, Qtype: dns.TypeDS}}},
		{"below an empty non-terminal, the DS there asked for", "sub.ent." + fwdSecKid, "ent." + fwdSecKid,
			[]dns.Question{{Name: "ent." + fwdSecKid, Qtype: dns.TypeDS}, {Name: "sub.ent." + fwdSecKid, Qtype: dns.TypeDS}}},
		{"below a CNAME, the CNAME asked for", "sub.al." + fwdSecKid, "", []dns.Question{{Name: "al." + fwdSecKid, Qtype: dns.TypeA}}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := newFirstDSRig(t, 60, false)
			r.withChild(c.child, c.ent)
			want := func(when, qname string) {
				t.Helper()
				if m := r.ask(when, qname, dns.TypeA); m.Rcode != dns.RcodeSuccess || m.AuthenticatedData {
					t.Errorf("%s: %s A: %s AD=%v EDE %d; want NOERROR without AD", when, qname,
						dns.RcodeToString[m.Rcode], m.AuthenticatedData, edeOf(m))
				}
			}
			want("before the DS", "a."+c.child)
			for _, q := range c.asked {
				r.ask("before the DS", q.Name, q.Qtype)
			}
			r.turnSecure()
			want("after the DS", "b."+c.child)
		})
	}
}

// A DS denial for kid's child that does not validate, cached Insecure while
// kid was, proves nothing once kid is Secure: the unsigned data below it is
// SERVFAIL.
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
			r.ask("before the DS", child, dns.TypeDS)
			if e := r.entry(child, dns.TypeDS); !strings.HasPrefix(e, "insecure/") {
				t.Fatalf("the DS denial is cached %s, want insecure", e)
			}
			r.turnSecure()
			if m := r.ask("after the DS", "b."+child, dns.TypeA); m.Rcode != dns.RcodeServerFailure {
				t.Errorf("b.%s A: %s AD=%v; want SERVFAIL", child, dns.RcodeToString[m.Rcode], m.AuthenticatedData)
			}
		})
	}
}

// A CNAME link at a name of kid's, cached Insecure while kid was, proves
// nothing once kid is Secure unless it validates, and a link that validates
// proves nothing about a cut below it: with the DS denial there forged, the
// unsigned data below it is SERVFAIL.
func TestAForgedCNAMELinkHeldInsecureProvesNothing(t *testing.T) {
	al, sub := "al."+fwdSecKid, "sub.al."+fwdSecKid
	for _, how := range []string{"the link unsigned", "the link signed by a key not in kid", "the link genuine"} {
		t.Run(how, func(t *testing.T) {
			r := newFirstDSRig(t, 60, false)
			rr := func(format string, a ...any) dns.RR { return fwdSecRR(t, fmt.Sprintf(format, a...)) }
			link := rr("%s 60 IN CNAME www.%s", al, fwdSecKid)
			l := map[string][]dns.RR{
				"the link unsigned":                   {link},
				"the link signed by a key not in kid": r.sign(newFwdSecKey(t, fwdSecKid), link),
				"the link genuine":                    r.sign(r.kid, link),
			}[how]
			www := r.sign(r.kid, rr("www.%s 60 IN A 192.0.2.7", fwdSecKid))
			r.set(al+" A", &dns.Msg{Answer: append(l, www...)})
			r.set("www."+fwdSecKid+" A", &dns.Msg{Answer: www})
			r.set("w."+fwdSecKid+" A", &dns.Msg{Answer: r.sign(r.kid, rr("w.%s 60 IN A 192.0.2.7", fwdSecKid))})
			// kid has no cut at sub: the NSEC of its DS denial is unsigned
			r.set(sub+" DS", &dns.Msg{Ns: append(r.denial[:2:2], rr("%s 60 IN NSEC zzz.%s NS RRSIG NSEC", sub, fwdSecKid))})
			r.set("b."+sub+" A", &dns.Msg{Answer: []dns.RR{rr("b.%s 60 IN A 192.0.2.66", sub)}})
			r.ask("before the DS", al, dns.TypeA)
			r.ask("before the DS", sub, dns.TypeDS)
			r.turnSecure()
			if m := r.ask("after the DS", "b."+sub, dns.TypeA); m.Rcode != dns.RcodeServerFailure {
				t.Errorf("b.%s A: %s AD=%v; want SERVFAIL", sub, dns.RcodeToString[m.Rcode], m.AuthenticatedData)
			}
		})
	}
}
