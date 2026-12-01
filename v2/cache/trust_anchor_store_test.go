/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */
package cache

import (
	"context"
	"io"
	"log"
	"strings"
	"testing"
	"time"

	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

func anchorTestCache() *RRsetCacheT {
	c := NewRRsetCache(log.New(io.Discard, "", 0), false, false)
	c.DnskeyCache = NewDnskeyCache() // not the process-wide one
	return c
}

func anchorTestKey(t *testing.T, zone string, flags uint16) *dns.DNSKEY {
	t.Helper()
	k := &dns.DNSKEY{Hdr: dns.RR_Header{Name: zone, Rrtype: dns.TypeDNSKEY, Class: dns.ClassINET, Ttl: 300},
		Flags: flags, Protocol: 3, Algorithm: dns.ED25519}
	if _, err := generateSigningKey(k, 256); err != nil {
		t.Fatal(err)
	}
	return k
}

// A DS trust anchor counts from the moment it is configured, before its zone's
// DNSKEY RRset has been fetched and matched, for every question about anchors
// but one: the ReferralChildState verdict for a child with no zone above it
// that decides. That verdict is Insecure only once an anchor key has been
// loaded, and Indeterminate before, as on main: a DS anchor whose activation
// never succeeds must not turn validation off below it.
func TestDSTrustAnchorCountsBeforeItsKeys(t *testing.T) {
	c := anchorTestCache()
	if c.HasTrustAnchors() {
		t.Fatal("a new cache holds a trust anchor")
	}
	if got, entered := c.ReferralChildState(context.Background(), "kid.unanchored.", nil); got != ValidationStateIndeterminate || !entered {
		t.Errorf("no anchor: ReferralChildState %s (entered %v), want indeterminate", ValidationStateToString[got], entered)
	}
	k := anchorTestKey(t, "island.example.", 257)
	c.AddTrustAnchorDS("island.example.", []*dns.DS{k.ToDS(dns.SHA256)})

	if !c.HasTrustAnchors() {
		t.Error("HasTrustAnchors: false with a DS anchor loaded")
	}
	if !c.hasTrustAnchor("ISLAND.example.") {
		t.Error("hasTrustAnchor: the DS anchor's zone (in another case) has none")
	}
	if !c.UnderTrustAnchor("www.island.example.") || c.UnderTrustAnchor("www.other.example.") {
		t.Error("UnderTrustAnchor: wrong for names below and beside the DS anchor")
	}
	if got, entered := c.ReferralChildState(context.Background(), "kid.unanchored.", nil); got != ValidationStateIndeterminate || !entered {
		t.Errorf("a DS anchor elsewhere, no key matched: ReferralChildState %s (entered %v), want indeterminate", ValidationStateToString[got], entered)
	}
	if len(c.trustAnchorKeys("island.example.")) != 0 {
		t.Error("a DS anchor put keys in the store before any were matched")
	}

	// The DS anchor's key is matched: now the fallback is Insecure.
	c.AddTrustAnchorKey("island.example.", k)
	if got, entered := c.ReferralChildState(context.Background(), "kid.unanchored.", nil); got != ValidationStateInsecure || !entered {
		t.Errorf("a DS anchor elsewhere, key matched: ReferralChildState %s (entered %v), want insecure", ValidationStateToString[got], entered)
	}
}

// A configured DNSKEY trust anchor is a loaded key from the start, so the
// ReferralChildState fallback is Insecure at once.
func TestDNSKEYTrustAnchorMakesTheFallbackInsecure(t *testing.T) {
	c := anchorTestCache()
	c.AddTrustAnchorKey("island.example.", anchorTestKey(t, "island.example.", 257))
	if !c.HasTrustAnchors() {
		t.Error("HasTrustAnchors: false with a DNSKEY anchor loaded")
	}
	if got, entered := c.ReferralChildState(context.Background(), "kid.unanchored.", nil); got != ValidationStateInsecure || !entered {
		t.Errorf("a DNSKEY anchor elsewhere: ReferralChildState %s (entered %v), want insecure", ValidationStateToString[got], entered)
	}
}

// ZoneDS gives a DS anchor's zone the anchor's DS whether or not the copy
// seeded in the cache is still there, and any other zone its cached DS.
func TestZoneDSIsTheAnchorsWithoutTheSeededCopy(t *testing.T) {
	c := anchorTestCache()
	k := anchorTestKey(t, "island.example.", 257)
	ds := k.ToDS(dns.SHA256)
	c.AddTrustAnchorDS("island.example.", []*dns.DS{ds})

	got := c.ZoneDS("island.example.")
	if got == nil || got.State != ValidationStateSecure || len(actualDSRecords(got)) != 1 || actualDSRecords(got)[0].Digest != ds.Digest {
		t.Fatalf("ZoneDS for the anchor zone with no DS cached: %+v, want the anchor's DS, Secure", got)
	}
	if c.ZoneDS("other.example.") != nil {
		t.Error("ZoneDS for a zone with neither anchor nor cached DS is not nil")
	}
	parent := anchorTestKey(t, "other.example.", 257).ToDS(dns.SHA256)
	c.Set("other.example.", dns.TypeDS, &CachedRRset{Name: "other.example.", RRtype: dns.TypeDS, State: ValidationStateSecure,
		RRset:      &core.RRset{Name: "other.example.", Class: dns.ClassINET, RRtype: dns.TypeDS, RRs: []dns.RR{parent}},
		Expiration: time.Now().Add(time.Hour)})
	if got := c.ZoneDS("other.example."); got == nil || len(actualDSRecords(got)) != 1 || actualDSRecords(got)[0].Digest != parent.Digest {
		t.Errorf("ZoneDS for a zone with a cached DS: %+v, want the cached DS", got)
	}
}

// A DS anchor's records are its own: editing the records it was loaded from,
// or the ones ZoneDS hands out, changes neither what ZoneDS gives next nor
// what the anchor validates. Both used to be the anchor's own records.
func TestDSTrustAnchorRecordsAreItsOwn(t *testing.T) {
	c := anchorTestCache()
	k := &dns.DNSKEY{Hdr: dns.RR_Header{Name: "island.example.", Rrtype: dns.TypeDNSKEY, Class: dns.ClassINET, Ttl: 300},
		Flags: 257, Protocol: 3, Algorithm: dns.ED25519}
	priv, err := generateSigningKey(k, 256)
	if err != nil {
		t.Fatal(err)
	}
	dnskeys := sign636(t, k, priv, k)
	loaded := k.ToDS(dns.SHA256)
	digest := loaded.Digest
	c.AddTrustAnchorDS("island.example.", []*dns.DS{loaded})

	anchorDigest := func() string {
		t.Helper()
		got := actualDSRecords(c.ZoneDS("island.example."))
		if len(got) != 1 {
			t.Fatalf("ZoneDS holds %d DS records, want the anchor's one", len(got))
		}
		return got[0].Digest
	}
	edit := strings.Repeat("0", len(digest))

	loaded.Digest = edit
	if got := anchorDigest(); got != digest {
		t.Errorf("after editing the loaded record: ZoneDS digest %s, want %s", got, digest)
	}
	if !c.TrustAnchorValidates("island.example.", dnskeys) {
		t.Error("after editing the loaded record: the anchor no longer validates its zone's DNSKEY RRset")
	}

	actualDSRecords(c.ZoneDS("island.example."))[0].Digest = edit
	if got := anchorDigest(); got != digest {
		t.Errorf("after editing a record from ZoneDS: ZoneDS digest %s, want %s", got, digest)
	}
	if !c.TrustAnchorValidates("island.example.", dnskeys) {
		t.Error("after editing a record from ZoneDS: the anchor no longer validates its zone's DNSKEY RRset")
	}
}

// A flush keeps the state of a zone with a DS anchor whose keys have not been
// matched, as it keeps one with a DNSKEY anchor.
func TestFlushKeepsDSAnchorZoneState(t *testing.T) {
	c := anchorTestCache()
	k := anchorTestKey(t, "island.example.", 257)
	c.AddTrustAnchorDS("island.example.", []*dns.DS{k.ToDS(dns.SHA256)})
	c.SetZoneState("island.example.", ValidationStateSecure)
	c.SetZoneState("learned.example.", ValidationStateInsecure)
	c.forgetZoneStates(".")
	if z, ok := c.ZoneMap.Get("island.example."); !ok || z.GetState() != ValidationStateSecure {
		t.Error("the DS anchor's zone lost its Secure state in a flush")
	}
	if _, ok := c.ZoneMap.Get("learned.example."); ok {
		t.Error("a learned zone state survived the flush")
	}
}

// KeyMatchesDS is RFC 4035 section 5.2: key tag, algorithm, a zone key, and
// the digest, compared without regard to case.
func TestKeyMatchesDS(t *testing.T) {
	k := anchorTestKey(t, "m.example.", 257)
	ds := k.ToDS(dns.SHA256)
	if !KeyMatchesDS(k, ds) {
		t.Fatal("a key does not match its own DS")
	}
	lower := *ds
	lower.Digest = strings.ToLower(ds.Digest)
	if !KeyMatchesDS(k, &lower) {
		t.Error("the digest comparison is case-sensitive")
	}
	otherAlg := *ds
	otherAlg.Algorithm = dns.ECDSAP256SHA256
	if KeyMatchesDS(k, &otherAlg) {
		t.Error("a DS naming another algorithm matches")
	}
	otherTag := *ds
	otherTag.KeyTag++
	if KeyMatchesDS(k, &otherTag) {
		t.Error("a DS with another key tag matches")
	}
	otherDigest := *ds
	otherDigest.Digest = strings.Repeat("0", len(ds.Digest))
	if KeyMatchesDS(k, &otherDigest) {
		t.Error("a DS with another digest matches")
	}
	notZone := *k
	notZone.Flags = 0
	if KeyMatchesDS(&notZone, notZone.ToDS(dns.SHA256)) {
		t.Error("a key without the Zone Key flag matches")
	}
	if KeyMatchesDS(nil, ds) || KeyMatchesDS(k, nil) {
		t.Error("a nil key or DS matches")
	}
}

// AddTrustAnchorKey stores an anchor key that does not expire, and a later
// AddValidatedKeys of the zone's DNSKEY RRset, with a short TTL, keeps it an
// anchor; a learned key in the same RRset gets the RRset's lifetime.
func TestAddValidatedKeysKeepsTheAnchor(t *testing.T) {
	withTTLLimits(t, TTLLimits{})
	c := anchorTestCache()
	ksk := anchorTestKey(t, "a.example.", 257)
	zsk := anchorTestKey(t, "a.example.", 256)
	c.AddTrustAnchorKey("a.example.", ksk)
	k1, z1 := *ksk, *zsk
	k1.Hdr.Ttl, z1.Hdr.Ttl = 60, 60
	c.AddValidatedKeys(&core.RRset{Name: "a.example.", Class: dns.ClassINET, RRtype: dns.TypeDNSKEY, RRs: []dns.RR{&k1, &z1}})

	now := time.Now()
	got := c.DnskeyCache.Get("a.example.", ksk.KeyTag())
	if got == nil || !got.TrustAnchor || got.Expiration.Sub(now) < 364*24*time.Hour {
		t.Errorf("anchor key after AddValidatedKeys: %+v, want a trust anchor a year out", got)
	}
	learned := c.DnskeyCache.Get("a.example.", zsk.KeyTag())
	if learned == nil || learned.TrustAnchor || learned.State != ValidationStateSecure || learned.Expiration.Sub(now) > 61*time.Second {
		t.Errorf("learned key: %+v, want Secure, no anchor, the RRset's 60s", learned)
	}
	if keys := c.trustAnchorKeys("a.example."); len(keys) != 1 || keys[0].KeyTag() != ksk.KeyTag() {
		t.Errorf("anchor store keys for a.example.: %d, want only the anchor KSK", len(keys))
	}
	// The same key recorded again replaces the stored one.
	c.AddTrustAnchorKey("a.example.", ksk)
	if keys := c.trustAnchorKeys("a.example."); len(keys) != 1 {
		t.Errorf("anchor recorded twice: %d keys stored, want 1", len(keys))
	}
}
