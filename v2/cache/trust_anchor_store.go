/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */
package cache

import (
	"slices"
	"sort"
	"time"

	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

// TrustAnchorKey is one loaded trust-anchor key: the zone it anchors, the
// algorithm, and the public key as the DNSKEY carries it.
type TrustAnchorKey struct {
	Name      string
	Algorithm string
	PublicKey string
}

// ActiveTrustAnchorKeys returns the trust-anchor keys that have been loaded.
// A DS anchor whose DNSKEY RRset has not been matched yet has no key here.
func (rrcache *RRsetCacheT) ActiveTrustAnchorKeys() []TrustAnchorKey {
	rrcache.anchorMu.RLock()
	defer rrcache.anchorMu.RUnlock()
	var out []TrustAnchorKey
	for zone, ta := range rrcache.anchors {
		for _, k := range ta.keys {
			alg := dns.AlgorithmToString[k.Algorithm]
			if alg == "" {
				alg = "unknown"
			}
			out = append(out, TrustAnchorKey{Name: zone, Algorithm: alg, PublicKey: k.PublicKey})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		if out[i].Algorithm != out[j].Algorithm {
			return out[i].Algorithm < out[j].Algorithm
		}
		return out[i].PublicKey < out[j].PublicKey
	})
	return out
}

// trustAnchor is what the configured trust anchors say about one zone: the DS
// records of its DS anchors, and the DNSKEYs of its DNSKEY anchors, joined by
// the keys a DS anchor has been found to match. A zone with an entry has an
// anchor, whether or not its DNSKEY RRset has been fetched yet.
type trustAnchor struct {
	ds   []*dns.DS
	keys []dns.DNSKEY
}

// trustAnchorLifetime is the Expiration a trust anchor's key is stored in the
// DnskeyCache with. DnskeyCacheT.Get never expires an anchor's key; this is
// only what a dump of the cache shows.
const trustAnchorLifetime = 365 * 24 * time.Hour

// anchor returns the trust anchor held for zone. The slices in it are never
// written to once stored: an update stores new ones.
func (rrcache *RRsetCacheT) anchor(zone string) (trustAnchor, bool) {
	rrcache.anchorMu.RLock()
	defer rrcache.anchorMu.RUnlock()
	ta, ok := rrcache.anchors[core.CanonicalizeName(zone)]
	return ta, ok
}

// updateAnchor applies fn to the trust anchor held for zone, creating it.
func (rrcache *RRsetCacheT) updateAnchor(zone string, fn func(ta *trustAnchor)) {
	rrcache.anchorMu.Lock()
	defer rrcache.anchorMu.Unlock()
	if rrcache.anchors == nil {
		rrcache.anchors = map[string]trustAnchor{}
	}
	key := core.CanonicalizeName(zone)
	ta := rrcache.anchors[key]
	fn(&ta)
	rrcache.anchors[key] = ta
}

// AddTrustAnchorDS records the DS records of a DS trust anchor for zone,
// replacing any recorded before. The zone has an anchor from now on, before
// its DNSKEY RRset has been fetched and matched to the DS.
func (rrcache *RRsetCacheT) AddTrustAnchorDS(zone string, ds []*dns.DS) {
	if len(ds) == 0 {
		return
	}
	rrcache.updateAnchor(zone, func(ta *trustAnchor) { ta.ds = copyDS(ds) })
}

// copyDS is a copy of each record in ds. The anchor keeps its own records
// and hands out copies, so that editing a record from the configuration or
// from ZoneDS leaves the anchor as configured.
func copyDS(ds []*dns.DS) []*dns.DS {
	out := make([]*dns.DS, 0, len(ds))
	for _, d := range ds {
		out = append(out, dns.Copy(d).(*dns.DS))
	}
	return out
}

// AddTrustAnchorKey records dk as a trust anchor key for zone: a configured
// DNSKEY anchor, or a key a DS anchor matched. The key is also stored in the
// DnskeyCache, Secure and flagged as an anchor, which keeps it there for good
// (DnskeyCacheT.Get, DnskeyCacheT.Set).
func (rrcache *RRsetCacheT) AddTrustAnchorKey(zone string, dk *dns.DNSKEY) {
	zone = dns.Fqdn(zone)
	keyid := dk.KeyTag()
	rrcache.updateAnchor(zone, func(ta *trustAnchor) {
		keys := slices.DeleteFunc(slices.Clone(ta.keys), func(k dns.DNSKEY) bool { return k.KeyTag() == keyid })
		ta.keys = append(keys, *dk)
	})
	if rrcache.DnskeyCache != nil {
		rrcache.DnskeyCache.Set(zone, keyid, &CachedDnskeyRRset{
			Name:        zone,
			Keyid:       keyid,
			State:       ValidationStateSecure,
			TrustAnchor: true,
			Dnskey:      *dk,
			Expiration:  Now().Add(trustAnchorLifetime),
		})
	}
}

// HasTrustAnchors reports whether a trust anchor is configured, whether or not
// its keys have been loaded, i.e. whether a signed answer could ever be Secure
// here. It is the fail-closed question: a signed answer that cannot be judged
// yet is SERVFAIL when it is true.
func (rrcache *RRsetCacheT) HasTrustAnchors() bool {
	rrcache.anchorMu.RLock()
	defer rrcache.anchorMu.RUnlock()
	return len(rrcache.anchors) > 0
}

// hasTrustAnchorKey reports whether a trust anchor key has been loaded: a
// configured DNSKEY anchor, or a key that activation, at start-up or retried
// after it, matched to a DS anchor in a DNSKEY RRset that validated
// (matchDSTrustAnchorsToDNSKEYs promotes it). Keys validated on demand
// against a DS anchor are not anchor keys and do not count.
// ReferralChildState's fallback is Insecure only once this is true, as on
// main, so a DS anchor whose activation never succeeds does not turn
// validation off below it.
func (rrcache *RRsetCacheT) hasTrustAnchorKey() bool {
	rrcache.anchorMu.RLock()
	defer rrcache.anchorMu.RUnlock()
	for _, ta := range rrcache.anchors {
		if len(ta.keys) > 0 {
			return true
		}
	}
	return false
}

// hasTrustAnchor reports whether a configured trust anchor vouches for zone.
func (rrcache *RRsetCacheT) hasTrustAnchor(zone string) bool {
	_, ok := rrcache.anchor(zone)
	return ok
}

// UnderTrustAnchor reports whether a configured trust anchor vouches for zone
// or for a zone above it: whether the chain of trust for data signed in zone
// has an anchor to lead to at all.
func (rrcache *RRsetCacheT) UnderTrustAnchor(zone string) bool {
	for n := dns.Fqdn(zone); ; n = parentOf(n) {
		if rrcache.hasTrustAnchor(n) {
			return true
		}
		if n == "." {
			return false
		}
	}
}

// trustAnchorKeys returns the DNSKEY trust anchors held for zone.
func (rrcache *RRsetCacheT) trustAnchorKeys(zone string) []dns.DNSKEY {
	ta, _ := rrcache.anchor(zone)
	return ta.keys
}

// trustAnchorDSRRset is the DS RRset of the DS trust anchor for zone, Secure,
// or nil when zone has none. The copy seeded in the cache expires and is
// flushed like any other RRset; the anchor is configuration and does neither.
// Without it, a zone whose keys had not been matched yet, or had expired from
// the DnskeyCache, could not be validated again, and a zone below the root
// asked its parent for a DS the anchor is there to stand in for.
func (rrcache *RRsetCacheT) trustAnchorDSRRset(zone string) *CachedRRset {
	ta, _ := rrcache.anchor(zone)
	if len(ta.ds) == 0 {
		return nil
	}
	rrs := make([]dns.RR, 0, len(ta.ds))
	for _, ds := range copyDS(ta.ds) {
		rrs = append(rrs, ds)
	}
	return &CachedRRset{
		Name:       dns.Fqdn(zone),
		RRtype:     dns.TypeDS,
		RRset:      &core.RRset{Name: dns.Fqdn(zone), Class: dns.ClassINET, RRtype: dns.TypeDS, RRs: rrs},
		Context:    ContextPriming,
		State:      ValidationStateSecure,
		Expiration: Now().Add(time.Hour),
	}
}

// ZoneDS is the DS RRset that speaks for zone: its DS trust anchor's, which
// neither expires nor gives way to what the parent side says, or else the one
// cached from the parent side. Nil when there is neither.
func (rrcache *RRsetCacheT) ZoneDS(zone string) *CachedRRset {
	if ds := rrcache.trustAnchorDSRRset(zone); ds != nil {
		return ds
	}
	return rrcache.Get(zone, dns.TypeDS)
}

// TrustAnchorValidates reports whether a configured trust anchor for zone
// validates rrset, its DNSKEY RRset: through a key in it that a DS anchor
// matches, or directly with a DNSKEY anchor. It stores nothing.
func (rrcache *RRsetCacheT) TrustAnchorValidates(zone string, rrset *core.RRset) bool {
	if rrset == nil {
		return false
	}
	name := dns.Fqdn(zone)
	ta, _ := rrcache.anchor(name)
	for _, ds := range ta.ds {
		if ok, _ := ValidateDNSKEYRRsetUsingDSWithLogger(rrcache.Logger, rrset, ds, name, rrcache.Verbose); ok {
			return true
		}
	}
	for i := range ta.keys {
		k := &ta.keys[i]
		if ok, _ := ValidateDNSKEYRRsetSignatureWithLogger(rrcache.Logger, rrset, k.KeyTag(), name, k, rrcache.Verbose); ok {
			return true
		}
	}
	return false
}

// AddValidatedKeys stores every DNSKEY in rrset, a DNSKEY RRset that has
// validated, in the DnskeyCache as Secure, for as long as the RRset lives:
// its smallest TTL, which validation caps at the signature's expiration. A
// trust anchor's key keeps its flag and lifetime (DnskeyCacheT.Set).
func (rrcache *RRsetCacheT) AddValidatedKeys(rrset *core.RRset) {
	if rrcache.DnskeyCache == nil || rrset == nil {
		return
	}
	exp := Now().Add(GetMinTTL(rrset.RRs))
	for _, rr := range rrset.RRs {
		dk, ok := rr.(*dns.DNSKEY)
		if !ok {
			continue
		}
		name := dns.Fqdn(dk.Hdr.Name)
		rrcache.DnskeyCache.Set(name, dk.KeyTag(), &CachedDnskeyRRset{
			Name:       name,
			Keyid:      dk.KeyTag(),
			State:      ValidationStateSecure,
			Dnskey:     *dk,
			Expiration: exp,
		})
	}
}
