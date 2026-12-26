/*
 * Copyright (c) 2026 Johan Stenstam, johani@johani.org
 *
 * The digest and the verifier must fold names by the same rule.
 */
package zonemd

import (
	"bytes"
	"net"
	"strings"
	"testing"

	"github.com/miekg/dns"
)

// Digest decides which records sit at the apex by EXCLUDING them;
// Verify decides the same thing by SELECTING them. Both are exported.
// Folded by two different functions they agree on every ASCII name and part
// company on the first octet that is not valid UTF-8 -- at which point a zone
// digests one set of records and is verified against another, and a correct
// zone reports as broken.
//
// Computed with one, verified with the other, end to end.
func TestVerifyZonemdFoldsLikeTheDigest(t *testing.T) {
	for _, apex := range []string{
		"example.",
		"EXAMPLE.",     // ASCII case: both folders always agreed here
		"ex\xffample.", // a raw octet: this is where they parted company
	} {
		t.Run(strings.ToValidUTF8(apex, "?"), func(t *testing.T) {
			mk := func(text string) dns.RR {
				t.Helper()
				rr, err := dns.NewRR(text)
				if err != nil {
					t.Fatalf("building %q: %v", text, err)
				}
				return rr
			}
			// Built by hand so the owner carries the exact octets, without
			// going through presentation-format escaping.
			soa := mk("placeholder. 3600 IN SOA ns.example. hostmaster.example. 7 7200 1800 604800 7200")
			soa.Header().Name = apex
			ns := mk("placeholder. 3600 IN NS ns.example.")
			ns.Header().Name = apex
			a := mk("ns.example. 3600 IN A 192.0.2.1")

			rrs := []dns.RR{soa, ns, a}

			digest, err := DigestHex(apex, rrs, SchemeSimple, AlgSHA384)
			if err != nil {
				t.Fatalf("DigestHex: %v", err)
			}

			zonemd := &dns.ZONEMD{
				Hdr:    dns.RR_Header{Name: apex, Rrtype: dns.TypeZONEMD, Class: dns.ClassINET, Ttl: 3600},
				Serial: 7, Scheme: SchemeSimple, Hash: AlgSHA384, Digest: digest,
			}

			rep, err := Verify(apex, append(rrs, zonemd), VerifyOpts{})
			if err != nil {
				t.Fatalf("Verify: %v", err)
			}
			if len(rep.Checks) != 1 {
				t.Fatalf("verifier found %d ZONEMD records, want 1: it is not "+
					"selecting the apex the digest excluded", len(rep.Checks))
			}
			if !rep.Checks[0].DigestMatch {
				t.Errorf("a digest computed by Digest does not verify: "+
					"computed=%s published=%s", rep.Checks[0].Computed, rep.Checks[0].Published)
			}
		})
	}
}

// The apex ZONEMD is excluded from its own digest (RFC 8976 §3.3). The
// exclusion is an apex test on the record's owner, and a digest that covers the
// ZONEMD it is supposed to be will never verify anywhere.
func TestZoneDigestExcludesTheApexZonemdInAnyCase(t *testing.T) {
	mk := func(t *testing.T, text string) dns.RR {
		t.Helper()
		rr, err := dns.NewRR(text)
		if err != nil {
			t.Fatalf("building %q: %v", text, err)
		}
		return rr
	}

	base := []dns.RR{
		mk(t, "example. 3600 IN SOA ns.example. hostmaster.example. 1 7200 1800 604800 7200"),
		mk(t, "example. 3600 IN NS ns.example."),
		mk(t, "ns.example. 3600 IN A 192.0.2.1"),
	}
	zonemd := "example. 3600 IN ZONEMD 1 1 1 " + strings.Repeat("ab", 48)

	want, err := Digest("example.", base, 1, 1)
	if err != nil {
		t.Fatalf("Digest: %v", err)
	}

	// The same zone plus an apex ZONEMD, spelled several ways, must digest to
	// the same value -- because the ZONEMD is excluded however it is written.
	for _, owner := range []string{"example.", "EXAMPLE.", "Example."} {
		withZonemd := append(append([]dns.RR{}, base...),
			mk(t, strings.Replace(zonemd, "example.", owner, 1)))
		got, err := Digest("example.", withZonemd, 1, 1)
		if err != nil {
			t.Fatalf("Digest with a %q ZONEMD: %v", owner, err)
		}
		if !bytes.Equal(got, want) {
			t.Errorf("an apex ZONEMD spelled %q was fed to its own digest: "+
				"the zone would never verify", owner)
		}
	}

	// A ZONEMD at another owner is ordinary data and MUST be digested, or this
	// test would pass with the exclusion applied to everything.
	elsewhere := append(append([]dns.RR{}, base...),
		mk(t, "sub.example. 3600 IN ZONEMD 1 1 1 "+strings.Repeat("ab", 48)))
	if got, err := Digest("example.", elsewhere, 1, 1); err != nil {
		t.Fatalf("Digest: %v", err)
	} else if bytes.Equal(got, want) {
		t.Error("a ZONEMD below the apex was excluded; only the apex one is")
	}
}

// groupByOwner buckets records by owner before they are sorted and hashed, so
// its key decides which records the digest treats as one name's. Built with
// dns.CanonicalName, every octet that is not valid UTF-8 became U+FFFD, so two
// owners differing only in such an octet merged into one bucket -- and were
// digested as a single owner's records.
//
// This is the shape the TLSA-key test in #421 used, applied to the digest.
func TestGroupByOwnerKeepsRawOctetsApart(t *testing.T) {
	mkA := func(owner, addr string) dns.RR {
		return &dns.A{
			Hdr: dns.RR_Header{Name: owner, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300},
			A:   net.ParseIP(addr),
		}
	}
	fe, ff := "ns\xfe1.example.", "ns\xff1.example."

	got := groupByOwner([]dns.RR{mkA(fe, "192.0.2.1"), mkA(ff, "192.0.2.2")})
	if len(got) != 2 {
		t.Errorf("groupByOwner put two distinct owners in %d bucket(s): they are "+
			"digested as one name's records", len(got))
	}

	// ASCII case still merges, which is the rule it implements.
	merged := groupByOwner([]dns.RR{
		mkA("NS1.EXAMPLE.", "192.0.2.1"), mkA("ns1.example.", "192.0.2.2"),
	})
	if len(merged) != 1 {
		t.Errorf("groupByOwner split one name spelled two ways into %d buckets", len(merged))
	}
}

// The whole digest, end to end: two names that differ by one octet must not
// produce the same digest as two copies of one name. Grouping, ordering and the
// hashed wire form all have to keep them apart, and this PR moved all three
// onto one folder.
func TestZoneDigestDistinguishesRawOctets(t *testing.T) {
	mkA := func(owner, addr string) dns.RR {
		return &dns.A{
			Hdr: dns.RR_Header{Name: owner, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300},
			A:   net.ParseIP(addr),
		}
	}
	soa, err := dns.NewRR("example. 3600 IN SOA ns.example. hostmaster.example. 1 7200 1800 604800 7200")
	if err != nil {
		t.Fatalf("building the SOA: %v", err)
	}

	distinct := []dns.RR{soa, mkA("ns\xfe1.example.", "192.0.2.1"), mkA("ns\xff1.example.", "192.0.2.2")}
	sameName := []dns.RR{soa, mkA("ns\xff1.example.", "192.0.2.1"), mkA("ns\xff1.example.", "192.0.2.2")}

	a, err := Digest("example.", distinct, 1, 1)
	if err != nil {
		t.Fatalf("Digest: %v", err)
	}
	b, err := Digest("example.", sameName, 1, 1)
	if err != nil {
		t.Fatalf("Digest: %v", err)
	}
	if bytes.Equal(a, b) {
		t.Error("a zone with two owners differing by one octet digests the same as " +
			"a zone where both records sit at one owner: the digest cannot tell " +
			"the two names apart, and no other implementation would agree with it")
	}
}
