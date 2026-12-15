/*
 * Copyright (c) 2026 Johan Stenstam, johani@johani.org
 *
 * Resolver-side name handling: what comes back from OTHER servers.
 *
 * A resolver controls neither the case an authoritative server stores its names
 * in nor, once it randomises query case (0x20), the case it gets back. Records
 * in one response need not agree with each other either: a parent whose zone
 * file spells a delegation's NS owner and its DS owner differently serves them
 * back exactly that way. tdns itself does that as of the boundary work in
 * #417, which preserves the spelling a zone file used instead of folding it.
 */
package imr

import (
	"fmt"
	"strings"
	"testing"

	cache "github.com/johanix/tdns/v2/cache"
	"github.com/miekg/dns"
)

// referral builds a parent's authority section for child, spelling the NS owner
// and the DS/RRSIG owners independently. zonename is derived from the NS owner,
// so those two spellings are precisely what gets compared.
func referral(t *testing.T, child string, nsSpell, dsSpell func(string) string) []dns.RR {
	t.Helper()
	nsOwner, dsOwner := nsSpell(child), dsSpell(child)
	var out []dns.RR
	for _, text := range []string{
		nsOwner + " 3600 IN NS ns1." + child,
		nsOwner + " 3600 IN NS ns2." + child,
		dsOwner + " 3600 IN DS 12345 15 2 0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF",
		dsOwner + " 3600 IN RRSIG DS 15 2 3600 20260911000000 20260828000000 54321 example. " +
			"c29tZXNpZ25hdHVyZWJ5dGVzaGVyZXNvbWVzaWduYXR1cmVieXRlc2hlcmVzb21lc2lnbmF0dXJlYnl0ZXNoZXJlYWFhYWE9",
	} {
		rr, err := dns.NewRR(text)
		if err != nil {
			t.Fatalf("building %q: %v", text, err)
		}
		out = append(out, rr)
	}
	return out
}

func same(s string) string  { return s }
func upper(s string) string { return strings.ToUpper(s) }

// A referral whose DS owner is spelled differently from its NS owner must still
// yield the DS records AND their signatures. Dropping the DS makes a signed
// child look unsigned to the resolver. Keeping the DS while dropping the RRSIGs
// is worse -- a DS RRset that cannot be proven, which is bogus rather than
// merely insecure -- and the two comparisons used to be able to disagree.
func TestReferralDSSurvivesAnyOwnerSpelling(t *testing.T) {
	const child = "child.example."

	for _, tc := range []struct {
		what             string
		nsSpell, dsSpell func(string) string
	}{
		{"both as asked", same, same},
		{"DS owner upper", same, upper},
		{"NS owner upper", upper, same},
		{"DS owner zone part upper", same, func(string) string { return "child.EXAMPLE." }},
		{"DS owner left label upper", same, func(string) string { return "CHILD.example." }},
		{"both mixed, differently", func(string) string { return "ChIlD.eXaMpLe." },
			func(string) string { return "cHiLd.ExAmPlE." }},
	} {
		t.Run(tc.what, func(t *testing.T) {
			authority := referral(t, child, tc.nsSpell, tc.dsSpell)

			msg := new(dns.Msg)
			msg.Ns = authority
			nsRRset, zonename, nsMap := extractReferral(msg, child, dns.TypeA)
			if len(nsRRset.RRs) != 2 || len(nsMap) != 2 {
				t.Fatalf("referral lost its NS records: %d RRs, %d in nsMap", len(nsRRset.RRs), len(nsMap))
			}

			dsRRs, dsSigs := collectDSFromAuthority(authority, zonename)
			if len(dsRRs) != 1 {
				t.Errorf("got %d DS records for zonename %q, want 1: a signed child looks unsigned",
					len(dsRRs), zonename)
			}
			if len(dsSigs) != 1 {
				t.Errorf("got %d DS RRSIGs for zonename %q, want 1: the DS RRset cannot be validated",
					len(dsSigs), zonename)
			}
		})
	}
}

// A DS for a different name in the same authority section must not be picked
// up, or "fixing" the comparison by accepting everything would pass this.
func TestReferralDSIgnoresAnotherName(t *testing.T) {
	authority := referral(t, "child.example.", same, same)
	stray, err := dns.NewRR("other.example. 3600 IN DS 999 15 2 " +
		"0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF")
	if err != nil {
		t.Fatalf("building the stray DS: %v", err)
	}
	authority = append(authority, stray)

	if dsRRs, _ := collectDSFromAuthority(authority, "child.example."); len(dsRRs) != 1 {
		t.Errorf("got %d DS records, want only the one for child.example.", len(dsRRs))
	}
	// And not a name that merely ends with the zone name.
	if got, _ := collectDSFromAuthority(authority, "hild.example."); len(got) != 0 {
		t.Error("a DS for child.example. was collected for zone hild.example.")
	}
}

// Out-of-bailiwick transport signals live under a "_dns." owner prefix. The
// prefix TEST was folded and the STRIP was not, so _DNS.ns1.example. cleared
// the test and then kept its prefix: baseName stayed the whole owner, every
// lookup keyed on it missed, and the transport signal was silently dropped.
//
// The base name keeps the case it arrived with -- it is a nameserver name and
// the server map now folds its own keys, so there is nothing to gain by
// flattening it here and a spelling to lose.
func TestParseOwnerNameStripsThePrefixItMatched(t *testing.T) {
	for _, tc := range []struct {
		owner    string
		wantBase string
		wantOOTS bool
	}{
		{"_dns.ns1.example.", "ns1.example.", true},
		{"_DNS.ns1.example.", "ns1.example.", true},
		{"_Dns.NS1.Example.", "NS1.Example.", true},
		{"_DNS.NS1.EXAMPLE.", "NS1.EXAMPLE.", true},

		// Not a signal owner: left alone entirely.
		{"ns1.example.", "ns1.example.", false},
		{"_dnsx.ns1.example.", "_dnsx.ns1.example.", false},
		{"x_dns.ns1.example.", "x_dns.ns1.example.", false},
	} {
		t.Run(tc.owner, func(t *testing.T) {
			base, isOOTS, orig := parseOwnerName(tc.owner)
			if isOOTS != tc.wantOOTS {
				t.Errorf("parseOwnerName(%q) isOOTSOwner = %v, want %v",
					tc.owner, isOOTS, tc.wantOOTS)
			}
			if base != tc.wantBase {
				t.Errorf("parseOwnerName(%q) baseName = %q, want %q -- a base name "+
					"that still carries its prefix matches no server",
					tc.owner, base, tc.wantBase)
			}
			if orig != tc.owner {
				t.Errorf("parseOwnerName(%q) originalOwner = %q, want the input", tc.owner, orig)
			}
		})
	}
}

// mixed spells name in alternating case, PaReNt.ExAmPlE. for parent.example.,
// as a server that keeps the case of its zone file, or echoes a 0x20 query,
// may send it.
func mixed(name string) string {
	b := []byte(name)
	up := true
	for i, c := range b {
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' {
			if up {
				b[i] = c &^ 0x20
			} else {
				b[i] = c | 0x20
			}
			up = !up
		}
	}
	return string(b)
}

// respelled is section with the owner of each record that which picks spelled
// mixed; the rest, and the RDATA of all, as they were. An RRSIG's own owner is
// not part of what it signs, so a signature stays valid when it is respelled.
func respelled(section []dns.RR, which func(dns.RR) bool) []dns.RR {
	out := make([]dns.RR, 0, len(section))
	for _, rr := range section {
		rr = dns.Copy(rr)
		if which != nil && which(rr) {
			rr.Header().Name = mixed(rr.Header().Name)
		}
		out = append(out, rr)
	}
	return out
}

// sigOver picks the RRSIGs that cover rrtype; recOf the records of rrtype.
func sigOver(rrtype uint16) func(dns.RR) bool {
	return func(rr dns.RR) bool { s, ok := rr.(*dns.RRSIG); return ok && s.TypeCovered == rrtype }
}

func recOf(rrtype uint16) func(dns.RR) bool {
	return func(rr dns.RR) bool { return rr.Header().Rrtype == rrtype }
}

func everyOwner(dns.RR) bool { return true }

// caseSOA is the SOA of sec.example., the zone of the denials below.
func caseSOA(t *testing.T) dns.RR {
	t.Helper()
	return fwdSecRR(t, fwdSecParent+" 300 IN SOA ns."+fwdSecParent+" hostmaster."+fwdSecParent+" 1 7200 1800 604800 300")
}

// An RRSIG pairs with the RRset it covers whatever the case of either owner:
// the RRSIG(SOA) owned by SeC.eXaMpLe. covers the SOA owned by sec.example.
// AuthorityRRsets keyed its groups on the owner as spelled, so such a section
// gave two SOA RRsets, the record without its signature and the signature
// without its record, and the denial they carried could not be validated
// (johanix/tdns-mp#438). A group is named by the first spelling of its owner
// it sees; the records and signatures keep their own.
func TestAuthorityRRsetsPairsAcrossOwnerCase(t *testing.T) {
	zone := newFwdSecKey(t, fwdSecParent)
	soa := zone.sign(t, caseSOA(t))
	nsec := zone.sign(t, fwdSecRR(t, n3WWW+" 300 IN NSEC zz."+fwdSecParent+" A RRSIG NSEC"))
	soaSig := respelled(soa[1:], everyOwner)[0]
	nsecSig := respelled(nsec[1:], everyOwner)[0]

	for _, tc := range []struct {
		what              string
		section           []dns.RR
		soaName, nsecName string
	}{
		{"records first", []dns.RR{soa[0], soaSig, nsec[0], nsecSig}, fwdSecParent, n3WWW},
		{"signatures first", []dns.RR{soaSig, soa[0], nsecSig, nsec[0]}, mixed(fwdSecParent), mixed(n3WWW)},
		{"interleaved", []dns.RR{soa[0], nsecSig, nsec[0], soaSig}, fwdSecParent, mixed(n3WWW)},
	} {
		t.Run(tc.what, func(t *testing.T) {
			sets := AuthorityRRsets(tc.section)
			if len(sets) != 2 {
				var got []string
				for _, s := range sets {
					got = append(got, fmt.Sprintf("%s %s (%d records, %d signatures)",
						s.Name, dns.TypeToString[s.RRtype], len(s.RRs), len(s.RRSIGs)))
				}
				t.Fatalf("%d RRsets, want the SOA and the NSEC, each with its signature: %s",
					len(sets), strings.Join(got, "; "))
			}
			for i, want := range []struct {
				rrtype                   uint16
				name, recOwner, sigOwner string
			}{
				{dns.TypeSOA, tc.soaName, fwdSecParent, mixed(fwdSecParent)},
				{dns.TypeNSEC, tc.nsecName, n3WWW, mixed(n3WWW)},
			} {
				set := sets[i]
				what := dns.TypeToString[want.rrtype]
				if set.RRtype != want.rrtype || set.Name != want.name {
					t.Fatalf("RRset %d is %s %s, want %s %s", i, set.Name, dns.TypeToString[set.RRtype], want.name, what)
				}
				if len(set.RRs) != 1 || len(set.RRSIGs) != 1 {
					t.Fatalf("the %s RRset has %d records and %d signatures, want 1 and 1", what, len(set.RRs), len(set.RRSIGs))
				}
				if got := set.RRs[0].Header().Name; got != want.recOwner {
					t.Errorf("the %s record is owned by %q, want %q as it arrived", what, got, want.recOwner)
				}
				if got := set.RRSIGs[0].Header().Name; got != want.sigOwner {
					t.Errorf("the RRSIG(%s) is owned by %q, want %q as it arrived", what, got, want.sigOwner)
				}
			}
		})
	}
}

// A denial validates alike whatever the case of its owners: with the SOA's or
// an NSEC's signature owned by a name spelled otherwise than the records it
// covers, or the records spelled otherwise than their signature, as with every
// owner spelled alike. Paired by the owner as spelled, the signatures were
// kept apart from their records, and the denial was Bogus: SERVFAIL.
func TestADenialValidatesWhateverTheCaseOfItsOwners(t *testing.T) {
	denials := []struct {
		what  string
		qname string
		qtype uint16
		rcode int
		nsec  []string
	}{
		{"no data", n3WWW, dns.TypeMX, dns.RcodeSuccess, []string{
			n3WWW + " 300 IN NSEC zz." + fwdSecParent + " A RRSIG NSEC",
		}},
		{"name error", n3NX, dns.TypeA, dns.RcodeNameError, []string{
			fwdSecParent + " 300 IN NSEC a." + fwdSecParent + " NS SOA RRSIG NSEC DNSKEY",
			"mm." + fwdSecParent + " 300 IN NSEC zz." + fwdSecParent + " A RRSIG NSEC",
		}},
	}
	spellings := []struct {
		what  string
		which func(dns.RR) bool
	}{
		{"every owner as asked", nil},
		{"every owner in another case", everyOwner},
		{"the RRSIG(SOA) in another case", sigOver(dns.TypeSOA)},
		{"the SOA in another case", recOf(dns.TypeSOA)},
		{"the RRSIG(NSEC) in another case", sigOver(dns.TypeNSEC)},
		{"the NSEC in another case", recOf(dns.TypeNSEC)},
	}
	for _, d := range denials {
		for _, sp := range spellings {
			t.Run(d.what+", "+sp.what, func(t *testing.T) {
				imr := n3Rig(t, func(z *fwdSecKey) map[string]*dns.Msg {
					ns := z.sign(t, caseSOA(t))
					for _, s := range d.nsec {
						ns = append(ns, z.sign(t, fwdSecRR(t, s))...)
					}
					return map[string]*dns.Msg{d.qname + " " + dns.TypeToString[d.qtype]: {
						MsgHdr: dns.MsgHdr{Rcode: d.rcode}, Ns: respelled(ns, sp.which)}}
				})
				for _, from := range []string{"fresh", "cached"} {
					m := n3Ask(t, imr, d.qname, d.qtype, true, false)
					if m.Rcode != d.rcode || !m.AuthenticatedData || edeOf(m) != 0 {
						t.Fatalf("%s: %s AD=%v EDE %d, want %s with AD", from, dns.RcodeToString[m.Rcode],
							m.AuthenticatedData, edeOf(m), dns.RcodeToString[d.rcode])
					}
					if got, want := countType(m.Ns, dns.TypeRRSIG), 1+len(d.nsec); got != want {
						t.Errorf("%s: %d RRSIGs in the authority section, want %d: the SOA's and each NSEC's", from, got, want)
					}
				}
				if c := imr.Cache.Get(d.qname, d.qtype); c == nil || c.State != cache.ValidationStateSecure {
					t.Errorf("the denial is not cached Secure")
				}
			})
		}
	}
}
