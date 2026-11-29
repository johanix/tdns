/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */
package cache

import (
	"context"
	"crypto"
	"errors"
	"log"
	"os"
	"testing"
	"time"

	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

// An Indeterminate zone state is a moment's verdict and must lapse; Secure and
// Insecure are not touched by this.
func TestZoneIndeterminateStateLapses(t *testing.T) {
	z := &Zone{ZoneName: "lapse.example.", State: ValidationStateIndeterminate}
	if got := z.GetState(); got != ValidationStateIndeterminate {
		t.Fatalf("fresh Indeterminate reads %s", ValidationStateToString[got])
	}
	z.stateSince = time.Now().Add(-ZoneStateRecheck() - time.Second)
	if got := z.GetState(); got != ValidationStateNone {
		t.Fatalf("Indeterminate older than %s reads %s, want none", ZoneStateRecheck(), ValidationStateToString[got])
	}

	for _, st := range []ValidationState{ValidationStateSecure, ValidationStateInsecure} {
		z := &Zone{ZoneName: "keep.example."}
		z.SetState(st)
		z.stateSince = time.Now().Add(-time.Hour)
		if got := z.GetState(); got != st {
			t.Errorf("%s lapsed to %s", ValidationStateToString[st], ValidationStateToString[got])
		}
	}
}

// THE DEFECT, through the validator. A zone marked Indeterminate while its key
// was unavailable stayed Indeterminate for good: validateRRsetWithRRSIG returns
// on that state before looking for a key, so the key arriving changed nothing.
func TestAZoneMarkedIndeterminateValidatesOnceTheStateLapses(t *testing.T) {
	rrcache := NewRRsetCache(log.New(os.Stderr, "test ", 0), false, false)
	rrcache.DnskeyCache = NewDnskeyCache()
	const zone = "gap.example."

	k := &dns.DNSKEY{Hdr: dns.RR_Header{Name: zone, Rrtype: dns.TypeDNSKEY, Class: dns.ClassINET, Ttl: 300},
		Flags: 256, Protocol: 3, Algorithm: dns.ED25519}
	priv, err := generateSigningKey(k, 256)
	if err != nil {
		t.Fatal(err)
	}
	a := &dns.A{Hdr: dns.RR_Header{Name: "www." + zone, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300}}
	sig := &dns.RRSIG{Algorithm: dns.ED25519, KeyTag: k.KeyTag(), SignerName: zone,
		Inception: uint32(time.Now().Add(-time.Hour).Unix()), Expiration: uint32(time.Now().Add(time.Hour).Unix())}
	if err := sig.Sign(priv.(crypto.Signer), []dns.RR{a}); err != nil {
		t.Fatal(err)
	}
	rrset := &core.RRset{Name: "www." + zone, Class: dns.ClassINET, RRtype: dns.TypeA, RRs: []dns.RR{a}, RRSIGs: []dns.RR{sig}}

	// The chain was unavailable, and the validator said so.
	z := &Zone{ZoneName: zone}
	z.SetState(ValidationStateIndeterminate)
	rrcache.ZoneMap.Set(zone, z)

	// The key becomes available.
	rrcache.DnskeyCache.Set(zone, k.KeyTag(), &CachedDnskeyRRset{Name: zone, Keyid: k.KeyTag(),
		State: ValidationStateSecure, Dnskey: *k, Expiration: time.Now().Add(time.Hour)})

	// While the state stands, the validator does not look (that is the point
	// of recording it).
	if got, _ := rrcache.ValidateRRsetWithParentZone(context.Background(), rrset, nil, nil); got != ValidationStateIndeterminate {
		t.Fatalf("within the retry interval: got %s, want indeterminate", ValidationStateToString[got])
	}

	// Once it lapses, it does.
	z.mu.Lock()
	z.stateSince = time.Now().Add(-ZoneStateRecheck() - time.Second)
	z.mu.Unlock()
	got, err := rrcache.ValidateRRsetWithParentZone(context.Background(), rrset, nil, nil)
	if err != nil {
		t.Fatalf("ValidateRRsetWithParentZone: %v", err)
	}
	if got != ValidationStateSecure {
		t.Fatalf("after the retry interval: got %s, want secure -- the zone stayed Indeterminate for good",
			ValidationStateToString[got])
	}
}

// cacheKidDS caches a Secure DS for kid's key in sec.example., as a DS the
// parent has published since kid was last looked at.
func cacheKidDS(t *testing.T, rrcache *RRsetCacheT, k *zoneKey, kid kidZone) {
	t.Helper()
	ds := kid.dnskey.RRs[0].(*dns.DNSKEY).ToDS(dns.SHA256)
	ds.Hdr.Ttl = 300
	rrcache.Set(secKid, dns.TypeDS, &CachedRRset{Name: secKid, RRtype: dns.TypeDS, RRset: k.sign(t, ds),
		Context: ContextAnswer, State: ValidationStateSecure, Expiration: time.Now().Add(5 * time.Minute)})
}

// An Indeterminate verdict that ValidateDNSKEYs gives a zone with no ZoneMap
// entry, because the parent's denial of its DS cannot be judged (NSEC3 over the
// iteration limit), lapses ZoneStateRecheck after it was set, not after it was
// first read: a DS published meanwhile is found by the next validation.
func TestAnUnjudgedIndeterminateLapsesFromWhenItWasSet(t *testing.T) {
	SetZoneStateRecheck(50 * time.Millisecond)
	t.Cleanup(func() { SetZoneStateRecheck(0) })
	rrcache, k := secCache(t)
	seedDSDenial(t, rrcache, secKid, k.sign(t, soaFor(t, secZone)),
		k.sign(t, nsec3In(secZone, secKid, false, 0, DefaultNSEC3MaxIterations+1, dns.TypeNS)))
	if _, ok := rrcache.ZoneMap.Get(secKid); ok {
		t.Fatalf("precondition: %s already has a ZoneMap entry", secKid)
	}
	kid := newKidZone(t)
	if got, _ := rrcache.ValidateDNSKEYs(context.Background(), kid.dnskey.Clone(), nil); got != ValidationStateIndeterminate {
		t.Fatalf("ValidateDNSKEYs = %s, want indeterminate", ValidationStateToString[got])
	}
	time.Sleep(200 * time.Millisecond)
	cacheKidDS(t, rrcache, k, kid)
	if got, _ := rrcache.ValidateDNSKEYs(context.Background(), kid.dnskey.Clone(), nil); got != ValidationStateSecure {
		t.Errorf("ValidateDNSKEYs 200ms after the Indeterminate verdict was set (recheck 50ms) = %s, want secure",
			ValidationStateToString[got])
	}
}

// The Indeterminate mark that a signer-key fetch leaves on a zone with no
// ZoneMap entry starts its recheck clock when it is first read (GetState), not
// when it is set: the validation that sets it returns at once. After a quiet
// spell the next validation still reads Indeterminate, which starts the clock,
// and the chain is followed again once that has stood ZoneStateRecheck.
func TestAFetchedSignerMarkStartsItsClockWhenFirstRead(t *testing.T) {
	SetZoneStateRecheck(50 * time.Millisecond)
	t.Cleanup(func() { SetZoneStateRecheck(0) })
	rrcache, k := secCache(t)
	kid := newKidZone(t)
	fetcher := func(_ context.Context, qname string, qtype uint16, _ map[string]*AuthServer) (*core.RRset, error) {
		if core.EqualNames(qname, secKid) && qtype == dns.TypeDNSKEY {
			return kid.dnskey.Clone(), nil
		}
		return nil, errors.New("no answer")
	}
	validate := func(when string, want ValidationState) {
		t.Helper()
		got, err := rrcache.ValidateRRset(context.Background(), kid.www.Clone(), fetcher)
		if err != nil || got != want {
			t.Fatalf("%s: got %s (err %v), want %s", when, ValidationStateToString[got], err, ValidationStateToString[want])
		}
	}
	if _, ok := rrcache.ZoneMap.Get(secKid); ok {
		t.Fatalf("precondition: %s already has a ZoneMap entry", secKid)
	}
	// No DS for kid: its fetched keys validate Indeterminate, and kid is marked.
	validate("no DS", ValidationStateIndeterminate)
	time.Sleep(200 * time.Millisecond)
	cacheKidDS(t, rrcache, k, kid)
	validate("200ms after the mark (recheck 50ms), its first read", ValidationStateIndeterminate)
	time.Sleep(200 * time.Millisecond)
	validate("200ms after the mark was first read", ValidationStateSecure)
}
