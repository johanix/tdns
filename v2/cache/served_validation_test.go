/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */
package cache

import (
	"context"
	"testing"
	"time"

	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

// cacheVerdict stores rrset in the cache with the verdict state, as a
// validation at another time left it.
func cacheVerdict(rrcache *RRsetCacheT, rrset *core.RRset, state ValidationState) {
	rrcache.Set(rrset.Name, rrset.RRtype, &CachedRRset{Name: rrset.Name, RRtype: rrset.RRtype, RRset: rrset,
		Context: ContextAnswer, State: state, Expiration: time.Now().Add(time.Hour)})
}

// servedDS is a DS RRset of child.neg.example., signed by negZone.
func servedDS(t *testing.T, s *negSigner) *core.RRset {
	t.Helper()
	rr, err := dns.NewRR("child." + negZone + " 300 IN DS 12345 15 2 " +
		"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	if err != nil {
		t.Fatal(err)
	}
	return s.sign(t, rr)
}

// A served RRset is judged by its own signatures, never by the verdict the
// cache holds for an RRset with the same RRs and RRSIGs: a server's reply
// read on its own gets its own verdict. ValidateRRset takes the cached one.
func TestAServedRRsetIsNotGivenTheCachedVerdict(t *testing.T) {
	ctx := context.Background()

	t.Run("cached Secure, no key now", func(t *testing.T) {
		rrcache := negCache(t)
		s := newNegSigner(t, rrcache)
		ds := servedDS(t, s)
		cacheVerdict(rrcache, ds, ValidationStateSecure)
		rrcache.DnskeyCache = NewDnskeyCache() // the key is gone, and nothing fetches it

		if got, err := rrcache.ValidateRRset(ctx, ds); err != nil || got != ValidationStateSecure {
			t.Fatalf("ValidateRRset: %s (%v), want the cached secure verdict", ValidationStateToString[got], err)
		}
		v, err := rrcache.ValidateServedRRset(ctx, ds)
		if err != nil {
			t.Fatalf("ValidateServedRRset: %v", err)
		}
		if v.State == ValidationStateSecure {
			t.Fatal("ValidateServedRRset: secure with no key to verify it: the cached verdict was taken")
		}
	})

	t.Run("cached Bogus, key here", func(t *testing.T) {
		rrcache := negCache(t)
		s := newNegSigner(t, rrcache)
		ds := servedDS(t, s)
		cacheVerdict(rrcache, ds, ValidationStateBogus)

		if got, _ := rrcache.ValidateRRset(ctx, ds); got != ValidationStateBogus {
			t.Fatalf("ValidateRRset: %s, want the cached bogus verdict", ValidationStateToString[got])
		}
		v, err := rrcache.ValidateServedRRset(ctx, ds)
		if err != nil || v.State != ValidationStateSecure {
			t.Fatalf("ValidateServedRRset: %s (%v), want secure: its signature verifies", ValidationStateToString[v.State], err)
		}
		if c := rrcache.Get(ds.Name, dns.TypeDS); c == nil || c.State != ValidationStateBogus {
			t.Error("ValidateServedRRset changed the verdict the cache holds")
		}
	})
}

// A served denial is judged by its own records' signatures: a verdict the
// cache holds for its SOA or NSEC RRset is not taken.
func TestAServedDenialIsNotGivenTheCachedVerdict(t *testing.T) {
	ctx := context.Background()
	rrcache := negCache(t)
	s := newNegSigner(t, rrcache)
	// The NSEC at the delegation of child.neg.example.: NS and no DS.
	nsec, err := dns.NewRR("child." + negZone + " 300 IN NSEC zzz." + negZone + " NS RRSIG NSEC")
	if err != nil {
		t.Fatal(err)
	}
	soa := s.sign(t, negSOA(t))
	auth := []*core.RRset{soa, s.sign(t, nsec)}
	cacheVerdict(rrcache, soa, ValidationStateBogus)

	if v, _ := rrcache.ValidateDenial(ctx, "child."+negZone, dns.TypeDS, dns.RcodeSuccess, auth); v.State != ValidationStateBogus {
		t.Fatalf("ValidateDenial: %s, want bogus from the cached SOA verdict", ValidationStateToString[v.State])
	}
	v, err := rrcache.ValidateServedDenial(ctx, "child."+negZone, dns.TypeDS, dns.RcodeSuccess, auth)
	if err != nil || v.State != ValidationStateSecure {
		t.Fatalf("ValidateServedDenial: %s (%v), want secure: the NSEC at the delegation has no DS",
			ValidationStateToString[v.State], err)
	}
}

// A served RRset that only an expansion signature validates has no proof
// with it that its owner is absent: it is not Secure, whatever verdict the
// cache holds for the same RRs and RRSIGs, reached with the proof the answer
// that left it had.
func TestAServedRRsetWithAnExpansionSignatureAloneIsNotSecure(t *testing.T) {
	ctx := context.Background()
	rrcache := negCache(t)
	s := newNegSigner(t, rrcache)
	wild, err := dns.NewRR("*." + negZone + " 300 IN A 192.0.2.1")
	if err != nil {
		t.Fatal(err)
	}
	signed := s.sign(t, wild)
	// served as the expansion at www: the records and the RRSIG owned there
	a, sig := dns.Copy(wild), dns.Copy(signed.RRSIGs[0])
	a.Header().Name, sig.Header().Name = "www."+negZone, "www."+negZone
	served := &core.RRset{Name: "www." + negZone, Class: dns.ClassINET, RRtype: dns.TypeA, RRs: []dns.RR{a}, RRSIGs: []dns.RR{sig}}
	if !hasExpansionSignature(served) {
		t.Fatal("the RRSIG served at www is not an expansion signature")
	}
	cacheVerdict(rrcache, served, ValidationStateSecure)

	if got, _ := rrcache.ValidateRRset(ctx, served); got != ValidationStateSecure {
		t.Fatalf("ValidateRRset: %s, want the cached secure verdict", ValidationStateToString[got])
	}
	if v, _ := rrcache.ValidateServedRRset(ctx, served); v.State == ValidationStateSecure {
		t.Fatal("ValidateServedRRset: secure on an expansion signature with no proof: the cached verdict was taken")
	}

	// The server this resolver runs in is authoritative for the zone: its own
	// data goes without the proof, but a reply another server served does not
	// (CodeRabbit on tdns #1302).
	rrcache.Resolver = localResolver{}
	if v, _ := rrcache.ValidateAnswer(ctx, served, nil); v.State != ValidationStateSecure {
		t.Fatalf("ValidateAnswer with local authority: %s, want secure: the server's own data", ValidationStateToString[v.State])
	}
	if v, _ := rrcache.ValidateServedRRset(ctx, served); v.State == ValidationStateSecure {
		t.Fatal("ValidateServedRRset with local authority: secure on an expansion signature with no proof")
	}
}

// localResolver answers every name in process, from a zone the server it
// runs in is authoritative for, and fetches nothing.
type localResolver struct{ testResolver }

func (localResolver) AnsweredLocally(string, uint16) bool { return true }
