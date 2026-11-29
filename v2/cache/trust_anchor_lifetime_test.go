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

// A trust anchor's key is also a key in the zone's DNSKEY RRset, and every
// fetch of that RRset stores the key again with the RRset's TTL. Storing it
// again must refresh the key, not end the anchor.
func TestDnskeyCacheTrustAnchorSurvivesRecaching(t *testing.T) {
	withTTLLimits(t, TTLLimits{})
	dkc := NewDnskeyCache()
	now := time.Now()
	dkc.Set(".", 7, &CachedDnskeyRRset{Name: ".", Keyid: 7, State: ValidationStateSecure,
		TrustAnchor: true, Expiration: now.Add(365 * 24 * time.Hour)})

	// What a DNSKEY RRset refresh writes: the RRset's TTL, and no flag.
	dkc.Set(".", 7, &CachedDnskeyRRset{Name: ".", Keyid: 7, State: ValidationStateSecure,
		Expiration: now.Add(900 * time.Second)})

	k := dkc.Get(".", 7)
	if k == nil || !k.TrustAnchor {
		t.Fatalf("after re-caching: %+v, want the key still flagged as a trust anchor", k)
	}
	if k.Expiration.Sub(now) < 364*24*time.Hour {
		t.Errorf("after re-caching: anchor expires %v, want its configured one-year lifetime", k.Expiration)
	}
}

// A trust anchor is configuration: Get must return it whatever its
// Expiration says. The truststore loader stores anchors with no Expiration at
// all, which a Get that honoured it would discard on first use.
func TestDnskeyCacheTrustAnchorDoesNotExpire(t *testing.T) {
	dkc := NewDnskeyCache()
	dkc.Set("zero.example.", 1, &CachedDnskeyRRset{Name: "zero.example.", Keyid: 1, State: ValidationStateSecure, TrustAnchor: true})
	dkc.Set("past.example.", 2, &CachedDnskeyRRset{Name: "past.example.", Keyid: 2, State: ValidationStateSecure, TrustAnchor: true,
		Expiration: time.Now().Add(-time.Hour)})
	dkc.Set("learned.example.", 3, &CachedDnskeyRRset{Name: "learned.example.", Keyid: 3, State: ValidationStateSecure,
		Expiration: time.Now().Add(-time.Hour)})

	if dkc.Get("zero.example.", 1) == nil {
		t.Error("trust anchor with no Expiration was discarded")
	}
	if dkc.Get("past.example.", 2) == nil {
		t.Error("trust anchor past its Expiration was discarded")
	}
	if dkc.Get("learned.example.", 3) != nil {
		t.Error("an expired learned key is still returned")
	}
}

// The resolver-level failure: a root anchored only by a configured DNSKEY
// validates its DNSKEY RRset once, and on every later fetch after the RRset's
// TTL has run out. TTL 0 makes "later" the very next call.
//
// Before the fix the second fetch found the key expired, read it back through
// Get (which deleted it), stored it again without the TrustAnchor flag, and the
// third fetch had no anchor left: Indeterminate, which the caller then writes
// into ZoneMap for good.
func TestValidateDNSKEYs_TrustAnchorSurvivesDNSKEYRefresh(t *testing.T) {
	withTTLLimits(t, TTLLimits{})
	rrcache := NewRRsetCache(log.New(os.Stderr, "test ", 0), false, false)
	rrcache.DnskeyCache = NewDnskeyCache() // not the process-wide one
	rrcache.ZoneMap.Set(".", &Zone{ZoneName: ".", State: ValidationStateSecure})

	ksk := &dns.DNSKEY{
		Hdr:       dns.RR_Header{Name: ".", Rrtype: dns.TypeDNSKEY, Class: dns.ClassINET, Ttl: 0},
		Flags:     257,
		Protocol:  3,
		Algorithm: dns.ED25519,
	}
	priv, err := generateSigningKey(ksk, 256)
	if err != nil {
		t.Fatal(err)
	}
	zsk := &dns.DNSKEY{
		Hdr:       dns.RR_Header{Name: ".", Rrtype: dns.TypeDNSKEY, Class: dns.ClassINET, Ttl: 0},
		Flags:     256,
		Protocol:  3,
		Algorithm: dns.ED25519,
	}
	if _, err := generateSigningKey(zsk, 256); err != nil {
		t.Fatal(err)
	}

	rrcache.AddTrustAnchorKey(".", ksk)

	// A fresh RRset per fetch, as off the wire: validation caps TTLs in place.
	fetch := func() *core.RRset {
		k, z := *ksk, *zsk
		rrs := []dns.RR{&k, &z}
		sig := &dns.RRSIG{
			Algorithm:  dns.ED25519,
			KeyTag:     ksk.KeyTag(),
			SignerName: ".",
			Inception:  uint32(time.Now().Add(-time.Hour).Unix()),
			Expiration: uint32(time.Now().Add(24 * time.Hour).Unix()),
		}
		if err := sig.Sign(priv.(crypto.Signer), rrs); err != nil {
			t.Fatal(err)
		}
		return &core.RRset{Name: ".", Class: dns.ClassINET, RRtype: dns.TypeDNSKEY, RRs: rrs, RRSIGs: []dns.RR{sig}}
	}

	for i := 1; i <= 3; i++ {
		got, err := rrcache.ValidateDNSKEYs(context.Background(), fetch(), nil)
		if err != nil {
			t.Fatalf("fetch %d: %v", i, err)
		}
		if got != ValidationStateSecure {
			t.Fatalf("fetch %d: %s, want %s: the trust anchor did not survive the DNSKEY RRset expiring",
				i, ValidationStateToString[got], ValidationStateToString[ValidationStateSecure])
		}
		time.Sleep(time.Millisecond) // past the TTL-0 expiry of what was just cached
	}
	if k := rrcache.DnskeyCache.Get(".", ksk.KeyTag()); k == nil || !k.TrustAnchor {
		t.Errorf("root KSK after three fetches: %+v, want it still a trust anchor", k)
	}
}

// The root with a DNSKEY anchor that signs nothing (a standby or retired KSK)
// and a DS anchor whose key signs the DNSKEY RRset validates through the DS.
// The root has no DS block, so its anchor DS is tried after the anchor keys;
// it used to be skipped once there were anchor keys at all. With no DS anchor,
// or one that names no signing key, the RRset is Bogus, as before.
func TestValidateDNSKEYs_RootDSAnchorAfterAnchorKeysValidateNothing(t *testing.T) {
	withTTLLimits(t, TTLLimits{})
	newKey := func() (*dns.DNSKEY, crypto.Signer) {
		k := &dns.DNSKEY{Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeDNSKEY, Class: dns.ClassINET, Ttl: 3600},
			Flags: 257, Protocol: 3, Algorithm: dns.ED25519}
		priv, err := generateSigningKey(k, 256)
		if err != nil {
			t.Fatal(err)
		}
		return k, priv.(crypto.Signer)
	}
	ksk, kskPriv := newKey()
	standby, _ := newKey()
	unrelated, _ := newKey()
	for _, tc := range []struct {
		name     string
		anchorDS *dns.DNSKEY
		want     ValidationState
	}{
		{"DS anchor names the signing key", ksk, ValidationStateSecure},
		{"no DS anchor", nil, ValidationStateBogus},
		{"DS anchor names no signing key", unrelated, ValidationStateBogus},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rrcache := NewRRsetCache(log.New(os.Stderr, "test ", 0), false, false)
			rrcache.DnskeyCache = NewDnskeyCache()
			rrcache.ZoneMap.Set(".", &Zone{ZoneName: ".", State: ValidationStateSecure})
			rrcache.AddTrustAnchorKey(".", standby)
			if tc.anchorDS != nil {
				rrcache.AddTrustAnchorDS(".", []*dns.DS{tc.anchorDS.ToDS(dns.SHA256)})
			}
			k, s := *ksk, *standby
			rrs := []dns.RR{&k, &s}
			sig := &dns.RRSIG{Algorithm: dns.ED25519, KeyTag: ksk.KeyTag(), SignerName: ".",
				Inception:  uint32(time.Now().Add(-time.Hour).Unix()),
				Expiration: uint32(time.Now().Add(time.Hour).Unix())}
			if err := sig.Sign(kskPriv, rrs); err != nil {
				t.Fatal(err)
			}
			rrset := &core.RRset{Name: ".", Class: dns.ClassINET, RRtype: dns.TypeDNSKEY, RRs: rrs, RRSIGs: []dns.RR{sig}}
			got, err := rrcache.ValidateDNSKEYs(context.Background(), rrset, nil)
			if err != nil || got != tc.want {
				t.Errorf("ValidateDNSKEYs = %s, %v; want %s", ValidationStateToString[got], err, ValidationStateToString[tc.want])
			}
		})
	}
}

// A DNSKEY RRset with TTL 0, fetched to validate an RRset its key signed,
// validates that RRset. Its keys are stored already expired, so they are not
// read back from the DnskeyCache: the one that validated is used as it is.
// The anchor zone's DS-matched key used to be promoted to an anchor key that
// never expired, which covered this case for that zone alone.
func TestValidateRRset_UsesTheTTL0KeyItFetched(t *testing.T) {
	withTTLLimits(t, TTLLimits{})
	rrcache, sec := secCache(t)
	kidKey := &dns.DNSKEY{Hdr: dns.RR_Header{Name: secKid, Rrtype: dns.TypeDNSKEY, Class: dns.ClassINET, Ttl: 0},
		Flags: 257, Protocol: 3, Algorithm: dns.ED25519}
	p, err := generateSigningKey(kidKey, 256)
	if err != nil {
		t.Fatal(err)
	}
	kid := &zoneKey{zone: secKid, key: kidKey, priv: p.(crypto.Signer)}
	ds := kidKey.ToDS(dns.SHA256)
	ds.Hdr.Ttl = 300
	rrcache.Set(secKid, dns.TypeDS, &CachedRRset{Name: secKid, RRtype: dns.TypeDS, RRset: sec.sign(t, ds),
		Context: ContextAnswer, State: ValidationStateSecure, Expiration: time.Now().Add(time.Hour)})
	dnskey := kid.sign(t, kidKey)
	fetcher := func(_ context.Context, qname string, qtype uint16, _ map[string]*AuthServer) (*core.RRset, error) {
		if core.EqualNames(qname, secKid) && qtype == dns.TypeDNSKEY {
			return dnskey, nil
		}
		return nil, errors.New("no answer")
	}
	got, err := rrcache.ValidateRRset(context.Background(), kid.sign(t, rrFrom(t, kidWWW+" 300 IN A 192.0.2.7")), fetcher)
	if err != nil || got != ValidationStateSecure {
		t.Errorf("ValidateRRset = %s, %v; want secure", ValidationStateToString[got], err)
	}
}
