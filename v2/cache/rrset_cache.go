/*
 * Copyright (c) 2024 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */
package cache

import (
	"context"
	"fmt"
	"log"
	"net"
	"os"
	"slices"
	"sort"
	"strings"
	"time"

	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

// This is still global, but also present in the RRsetCacheT struct
var DnskeyCache = NewDnskeyCache()

// NewDnskeyCache creates and returns a new DnskeyCacheT with its map initialized.
// The returned cache has Map set to a fresh concurrent map for storing CachedDnskeyRRset entries.
func NewDnskeyCache() *DnskeyCacheT {
	return &DnskeyCacheT{
		Map: core.NewCmap[CachedDnskeyRRset](),
	}
}

// dnskeyKey builds the composite map key. The name half is folded so a zone
// looked up in one spelling finds the key stored under another -- these names
// come off the wire, where 0x20 randomisation means the spelling differs every
// time. The keyid half is digits, which folding does not touch.
func dnskeyKey(zonename string, keyid uint16) string {
	return fmt.Sprintf("%s::%d", core.CanonicalizeName(zonename), keyid)
}

// Get returns the key stored under zonename::keyid. An expired learned key is
// removed and not returned. A trust anchor is returned whatever its Expiration
// says: it is configuration, and once it is gone nothing below it can validate
// again for the life of the process.
func (dkc *DnskeyCacheT) Get(zonename string, keyid uint16) *CachedDnskeyRRset {
	lookupKey := dnskeyKey(zonename, keyid)
	tmp, ok := dkc.Map.Get(lookupKey)
	if !ok {
		return nil
	}
	if !tmp.TrustAnchor && tmp.Expiration.Before(Now()) {
		// Under the shard lock, so a trust anchor stored since the read above
		// is not removed in its place.
		dkc.Map.RemoveCb(lookupKey, func(_ string, v CachedDnskeyRRset, exists bool) bool {
			return exists && !v.TrustAnchor && v.Expiration.Before(Now())
		})
		return nil
	}
	return &tmp
}

// Set stores a validated key. Keys learned from the network are subject to
// cache-min-ttl / cache-max-ttl like the DNSKEY RRset they came from; without
// that a key would stay usable for validation long after the RRset carrying it
// had been capped out of the RRset cache. Trust anchors are configuration and
// keep their own lifetime.
//
// A trust anchor's key is also a member of its zone's DNSKEY RRset, and every
// fetch of that RRset stores the key again, with the RRset's TTL and, from
// some callers, without the TrustAnchor flag. Such a write refreshes the key;
// it does not end the anchor, so the flag and the longer lifetime are kept.
func (dkc *DnskeyCacheT) Set(zonename string, keyid uint16, cdr *CachedDnskeyRRset) {
	lookupKey := dnskeyKey(zonename, keyid)
	limits := GetTTLLimits()
	now := Now()
	dkc.Map.Upsert(lookupKey, *cdr, func(exists bool, old, entry CachedDnskeyRRset) CachedDnskeyRRset {
		if exists && old.TrustAnchor {
			entry.TrustAnchor = true
			if old.Expiration.After(entry.Expiration) {
				entry.Expiration = old.Expiration
			}
		}
		if !entry.TrustAnchor {
			entry.Expiration, _, _ = limits.bound(entry.Expiration, now)
		}
		return entry
	})
}

// var RRsetCache = NewRRsetCache()

// DebugLog is where the per-RRset lines go: DebugLogger, or Logger.
func (rrcache *RRsetCacheT) DebugLog() *log.Logger {
	if rrcache.DebugLogger != nil {
		return rrcache.DebugLogger
	}
	return rrcache.Logger
}

// NewDNSClients is a DNS client per transport, at its standard port, each
// logging through lg (nil is the log package's). A client logs a line per
// exchange that it retries or that fails: a truncated UDP answer retried over
// TCP, a DoQ connection or stream that failed.
func NewDNSClients(lg *log.Logger) map[core.Transport]core.DNSClienter {
	return map[core.Transport]core.DNSClienter{
		core.TransportDo53:    core.NewDNSClient(core.TransportDo53, "53", nil, core.WithLogger(lg)),
		core.TransportDo53TCP: core.NewDNSClient(core.TransportDo53TCP, "53", nil, core.WithLogger(lg)),
		core.TransportDoT:     core.NewDNSClient(core.TransportDoT, "853", nil, core.WithLogger(lg)),
		core.TransportDoH:     core.NewDNSClient(core.TransportDoH, "443", nil, core.WithLogger(lg)),
		core.TransportDoQ:     core.NewDNSClient(core.TransportDoQ, "853", nil, core.WithLogger(lg)), // RFC 9250: DoQ uses port 853
	}
}

// NewRRsetCache creates and initializes an RRsetCacheT with per-transport DNS clients and empty concurrent maps.
//
// The returned cache has ready-to-use concurrent maps for RRsets, Servers, ServerMap, AuthServerMap, ZoneMap and a reference to the global DnskeyCache, along with per-transport DNS clients (Do53, DoT, DoH, DoQ) using standard ports. The provided logger is used for cache logging (nil is the log package's); the verbose and debug flags enable their respective logging modes.
func NewRRsetCache(lg *log.Logger, verbose, debug bool) *RRsetCacheT {
	if lg == nil {
		lg = log.Default()
	}
	return &RRsetCacheT{
		RRsets:               core.NewCmap[CachedRRset](),
		Servers:              core.NewNameMap[[]string](),               // servers stored as []string{ "1.2.3.4:53", "9.8.7.6:53"}
		ServerMap:            core.NewNameMap[map[string]*AuthServer](), // servers stored as map[nsname]*AuthServer{}
		stubZones:            core.NewNameMap[struct{}](),               // the zones AddStub stored a server map for
		anchorZones:          core.NewNameMap[struct{}](),               // the zones a configured trust anchor vouches for
		anchorDS:             core.NewNameMap[[]*dns.DS](),              // the DS records of the DS trust anchors
		families:             &familyPolicy{},                           // both address families until SetAddressFamilies says otherwise
		AuthServerMap:        core.NewNameMap[*AuthServer](),            // Global map: nsname -> *AuthServer (ensures single instance per nameserver)
		ZoneMap:              core.NewNameMap[*Zone](),                  // zone -> *Zone
		ServerTLSA:           core.NewNameMap[*ServerTLSARecords](),     // nsname -> validated TLSA cache
		DnskeyCache:          DnskeyCache,
		Logger:               lg,
		LineWidth:            130, // default line width for truncating long lines in logging and output
		Verbose:              verbose,
		Debug:                debug,
		DNSClient:            NewDNSClients(lg),
		nsRevalidateInFlight: make(map[string]struct{}),
		statsSince:           time.Now(),
	}
}

// rrsetKey builds the composite map key, folding the name half. See dnskeyKey.
func rrsetKey(qname string, qtype uint16) string {
	return fmt.Sprintf("%s::%d", core.CanonicalizeName(qname), qtype)
}

func (rrcache *RRsetCacheT) Get(qname string, qtype uint16) *CachedRRset {

	lookupKey := rrsetKey(qname, qtype)
	crrset, ok := rrcache.RRsets.Get(lookupKey)
	if !ok {
		return nil
	}
	// Expiration-based eviction
	if crrset.Expiration.Before(Now()) {
		rrcache.RRsets.Remove(lookupKey)
		if rrcache.Debug {
			rrcache.Logger.Printf("RRsetCache: Removed expired key %s (%s)", lookupKey, dns.TypeToString[qtype])
		}
		// If an NS RRset expired, also remove its server mappings for that
		// zone, unless the operator configured them (keepsServerMap)
		if qtype == dns.TypeNS {
			rrcache.serverMapMu.Lock()
			if !rrcache.keepsServerMap(qname) {
				rrcache.ServerMap.Remove(qname)
				if rrcache.Debug {
					rrcache.Logger.Printf("RRsetCache: Removed ServerMap entry for zone %s due to NS expiry", qname)
				}
			}
			rrcache.serverMapMu.Unlock()
		}
		return nil
	}
	return &crrset
}

// Peek returns the entry for <qname, qtype> as it is stored, expired or not,
// and leaves it in place. Get drops an expired entry, and a record with TTL 0
// is stored already expired: a caller that must see what it has itself just
// cached, whatever the TTL, reads it here and judges its age itself.
func (rrcache *RRsetCacheT) Peek(qname string, qtype uint16) *CachedRRset {
	crrset, ok := rrcache.RRsets.Get(rrsetKey(qname, qtype))
	if !ok {
		return nil
	}
	return &crrset
}

const rrsetCacheMaxEntries = 50000

func (rrcache *RRsetCacheT) Set(qname string, qtype uint16, crrset *CachedRRset) {
	rrcache.set(qname, qtype, crrset, nil)
}

// SetUnless stores crrset for <qname, qtype> unless keep says that the entry
// the cache holds there must stay. keep is called only when there is such an
// entry, with that entry, under the lock that the write takes too: deciding
// and writing are one step, so an entry stored in between by another writer
// is judged, not overwritten unseen. keep must not touch the cache. SetUnless
// reports whether crrset was stored.
func (rrcache *RRsetCacheT) SetUnless(qname string, qtype uint16, crrset *CachedRRset, keep func(stored CachedRRset) bool) bool {
	return rrcache.set(qname, qtype, crrset, keep)
}

// set is Set, and SetUnless when keep is not nil.
func (rrcache *RRsetCacheT) set(qname string, qtype uint16, crrset *CachedRRset, keep func(stored CachedRRset) bool) bool {
	lookupKey := rrsetKey(qname, qtype)
	if rrcache.Debug {
		rrcache.DebugLog().Printf("rrcache: Adding key %s (%s) to cache", lookupKey, dns.TypeToString[qtype])
	}

	if crrset == nil {
		rrcache.Logger.Printf("RRsetCache:Set: nil crrset for key %s - ignored", lookupKey)
		return false
	}

	// Evict oldest entry if cache exceeds max size (and this is a new key)
	if !rrcache.RRsets.Has(lookupKey) && rrcache.RRsets.Count() >= rrsetCacheMaxEntries {
		rrcache.evictOldestRRset()
	}

	// cache-min-ttl / cache-max-ttl, for data learned from the network. The
	// lifetime decided here is also the TTL every client is served, so this is
	// the one place the limits need to be applied.
	now := Now()
	bounded := ttlBounded(crrset.Context)
	limits := GetTTLLimits()

	// An entry with records lives as long as they do (entryLifetime); one
	// without, as long as its caller says.
	if crrset.RRset != nil && len(crrset.RRset.RRs) > 0 {
		crrset.Ttl, crrset.Expiration = entryLifetime(crrset, qtype, now, limits, bounded)
		if rrcache.Debug && qtype == dns.TypeNS {
			rrcache.Logger.Printf("RRsetCache:Set: NS lifetime %ds for zone %q (Context=%s)", crrset.Ttl, qname, CacheContextToString[crrset.Context])
		}
	} else {
		if crrset.Expiration.IsZero() && crrset.Ttl > 0 {
			// For negative/no-RRset entries, if Expiration not set but TTL is provided
			crrset.Expiration = now.Add(time.Duration(crrset.Ttl) * time.Second)
		}
		// A negative entry without an RRset carries the lifetime its caller
		// computed, so bound that.
		if bounded {
			if exp, ttl, changed := limits.bound(crrset.Expiration, now); changed {
				crrset.Expiration, crrset.Ttl = exp, ttl
			}
		}
	}

	// keep (SetUnless) decides first: an entry it says must stay is left as it
	// is. Otherwise, storing the entry that is cached again -- the same RRset,
	// as a Get hands it out and a caller hands it back with other fields
	// changed -- keeps the expiry it has: a re-store never extends an entry's
	// life. The lifetime computed above wins when it is shorter, as a verdict
	// that makes the entry Secure can make it. Fresh data always arrives in an
	// RRset of its own, and is given its full lifetime. Both are decided under
	// the lock the write takes.
	stored := false
	result := rrcache.RRsets.Upsert(lookupKey, *crrset, func(exist bool, cached, entry CachedRRset) CachedRRset {
		if exist && keep != nil && keep(cached) {
			return cached
		}
		stored = true
		if exist && entry.RRset != nil && cached.RRset == entry.RRset && cached.Expiration.Before(entry.Expiration) {
			entry.Ttl, entry.Expiration = cached.Ttl, cached.Expiration
		}
		return entry
	})
	if stored {
		crrset.Ttl, crrset.Expiration = result.Ttl, result.Expiration
	}
	return stored
}

// evictOldestRRset removes the entry with the earliest expiration time from the RRsets cache.
func (rrcache *RRsetCacheT) evictOldestRRset() {
	var oldestKey string
	var oldestTime time.Time
	first := true
	for item := range rrcache.RRsets.IterBuffered() {
		if first || item.Val.Expiration.Before(oldestTime) {
			oldestKey = item.Key
			oldestTime = item.Val.Expiration
			first = false
		}
	}
	if !first {
		rrcache.RRsets.Remove(oldestKey)
		if rrcache.Debug {
			rrcache.Logger.Printf("RRsetCache: evicted oldest entry %s (expired %v) to stay within %d limit", oldestKey, oldestTime, rrsetCacheMaxEntries)
		}
	}
}

// keepsServerMap reports whether zone's server map is configuration, which a
// flush and an NS expiry leave alone: a stub's (stubZones). The caller holds
// serverMapMu from the check until the delete it decides.
func (rrcache *RRsetCacheT) keepsServerMap(zone string) bool {
	return rrcache.stubZones.Has(zone)
}

// IsStubZone reports whether zone is a configured stub. Its server map is
// configuration (AddStub): nothing the resolver learns from a referral, glue,
// a transport signal or an address lookup changes it.
func (rrcache *RRsetCacheT) IsStubZone(zone string) bool {
	return rrcache.stubZones.Has(zone)
}

// FlushDomain removes cached RRsets at or below the provided domain.
// When keepStructural is true, NS/DS/DNSKEY RRsets and the address
// records for their nameservers are preserved. When it is false, the
// validation states of the zones at or below the domain go as well; see
// forgetZoneStates. So do the server maps of the zones there, except a
// configured stub's (keepsServerMap).
func (rrcache *RRsetCacheT) FlushDomain(domain string, keepStructural bool) (int, error) {
	if rrcache == nil {
		return 0, fmt.Errorf("rrcache is nil")
	}
	domain = core.CanonicalizeName(domain)
	if domain == "" || domain == "." {
		return 0, fmt.Errorf("invalid domain %q", domain)
	}

	var nsHosts map[string]struct{}
	if keepStructural {
		nsHosts = make(map[string]struct{})
		for item := range rrcache.RRsets.IterBuffered() {
			cr := item.Val
			if cr.Name == "" || !isSubdomainOf(cr.Name, domain) {
				continue
			}
			if cr.RRtype != dns.TypeNS || cr.RRset == nil {
				continue
			}
			for _, rr := range cr.RRset.RRs {
				ns, ok := rr.(*dns.NS)
				if !ok {
					continue
				}
				nsHosts[core.CanonicalizeName(ns.Ns)] = struct{}{}
			}
		}
	}

	var keysToRemove []string
	for item := range rrcache.RRsets.IterBuffered() {
		key := item.Key
		cr := item.Val
		if cr.Name == "" || !isSubdomainOf(cr.Name, domain) {
			continue
		}
		if keepStructural && isStructuralRRset(&cr, nsHosts) {
			continue
		}
		keysToRemove = append(keysToRemove, key)
	}

	for _, key := range keysToRemove {
		rrcache.RRsets.Remove(key)
	}
	removed := len(keysToRemove)

	if !keepStructural {
		rrcache.forgetZoneStates(domain)
	}

	if !keepStructural && removed > 0 {
		var auxKeys []string
		for item := range rrcache.Servers.IterBuffered() {
			if isSubdomainOf(item.Key, domain) {
				auxKeys = append(auxKeys, item.Key)
			}
		}
		for _, key := range auxKeys {
			rrcache.Servers.Remove(key)
		}
		auxKeys = auxKeys[:0]
		rrcache.serverMapMu.Lock()
		for item := range rrcache.ServerMap.IterBuffered() {
			if isSubdomainOf(item.Key, domain) && !rrcache.keepsServerMap(item.Key) {
				auxKeys = append(auxKeys, item.Key)
			}
		}
		for _, key := range auxKeys {
			rrcache.ServerMap.Remove(key)
		}
		rrcache.serverMapMu.Unlock()
	}

	return removed, nil
}

// FlushAll removes all cached data except root zone priming data (NS for ".",
// root server A/AAAA records) and the configured stubs' server maps
// (keepsServerMap), along with the validation state of every zone without a
// trust anchor (see forgetZoneStates). Returns the number of RRsets removed.
func (rrcache *RRsetCacheT) FlushAll() int {
	if rrcache == nil {
		return 0
	}

	// Collect root NS hosts so we can keep their A/AAAA glue
	rootNSHosts := make(map[string]struct{})
	for item := range rrcache.RRsets.IterBuffered() {
		cr := item.Val
		if core.CanonicalizeName(cr.Name) != "." || cr.RRtype != dns.TypeNS || cr.RRset == nil {
			continue
		}
		for _, rr := range cr.RRset.RRs {
			ns, ok := rr.(*dns.NS)
			if !ok {
				continue
			}
			rootNSHosts[core.CanonicalizeName(ns.Ns)] = struct{}{}
		}
	}

	// Remove all RRsets except root NS and root server glue
	var keysToRemove []string
	for item := range rrcache.RRsets.IterBuffered() {
		cr := item.Val
		// The SAME function rootNSHosts was built with, a few lines up. Built
		// with one and read with another is the drift this stage exists to
		// stop: they agree on every ASCII name and part company on the first
		// octet that is not valid UTF-8, which is when root glue would be
		// flushed as though it were ordinary data.
		name := core.CanonicalizeName(cr.Name)
		// Keep root NS
		if name == "." && cr.RRtype == dns.TypeNS {
			continue
		}
		// Keep root server A/AAAA glue
		if cr.RRtype == dns.TypeA || cr.RRtype == dns.TypeAAAA {
			if _, ok := rootNSHosts[name]; ok {
				continue
			}
		}
		keysToRemove = append(keysToRemove, item.Key)
	}
	for _, key := range keysToRemove {
		rrcache.RRsets.Remove(key)
	}

	// Clear non-root Servers and ServerMap entries
	var auxKeys []string
	for item := range rrcache.Servers.IterBuffered() {
		if dns.CanonicalName(item.Key) != "." {
			auxKeys = append(auxKeys, item.Key)
		}
	}
	for _, key := range auxKeys {
		rrcache.Servers.Remove(key)
	}
	auxKeys = auxKeys[:0]
	rrcache.serverMapMu.Lock()
	for item := range rrcache.ServerMap.IterBuffered() {
		if dns.CanonicalName(item.Key) != "." && !rrcache.keepsServerMap(item.Key) {
			auxKeys = append(auxKeys, item.Key)
		}
	}
	for _, key := range auxKeys {
		rrcache.ServerMap.Remove(key)
	}
	rrcache.serverMapMu.Unlock()

	rrcache.forgetZoneStates(".")

	return len(keysToRemove)
}

// forgetZoneStates drops the validation state, and with it the address
// backoffs, of every zone at or below domain ("." for all of them), except the
// zones holding a configured trust anchor, whose state is configuration rather
// than something learned. The next query into a dropped zone learns its state
// from the chain again, as after a restart.
//
// That is what a flush is for. A zone's state is drawn from the data being
// flushed -- the referral without a DS, the DNSKEY fetch that failed -- and kept
// past it, the resolver goes on acting on a verdict about data it no longer
// holds, and flushing changes nothing (#636).
func (rrcache *RRsetCacheT) forgetZoneStates(domain string) {
	anchored := rrcache.trustAnchorZones()
	var keys []string
	for item := range rrcache.ZoneMap.IterBuffered() {
		if !isSubdomainOf(item.Key, domain) {
			continue
		}
		if _, ok := anchored[core.CanonicalizeName(item.Key)]; ok {
			continue
		}
		keys = append(keys, item.Key)
	}
	for _, key := range keys {
		rrcache.ZoneMap.Remove(key)
	}
}

// trustAnchorZones returns the canonical names of the zones a configured trust
// anchor vouches for: those recorded by AddTrustAnchorZone, and those with a
// trust anchor key in the DNSKEY cache. A DS anchor has no such key until its
// zone's DNSKEY RRset has matched it, and a flush dropped its zone's state.
func (rrcache *RRsetCacheT) trustAnchorZones() map[string]struct{} {
	zones := map[string]struct{}{}
	if rrcache.anchorZones != nil {
		for _, zone := range rrcache.anchorZones.Keys() {
			zones[core.CanonicalizeName(zone)] = struct{}{}
		}
	}
	if rrcache.DnskeyCache == nil {
		return zones
	}
	for item := range rrcache.DnskeyCache.Map.IterBuffered() {
		if item.Val.TrustAnchor {
			zones[core.CanonicalizeName(item.Val.Name)] = struct{}{}
		}
	}
	return zones
}

func isStructuralRRset(cr *CachedRRset, nsHosts map[string]struct{}) bool {
	if cr == nil {
		return false
	}
	switch cr.RRtype {
	case dns.TypeNS, dns.TypeDS, dns.TypeDNSKEY:
		return true
	case dns.TypeA, dns.TypeAAAA:
		if nsHosts == nil {
			return false
		}
		_, ok := nsHosts[core.CanonicalizeName(cr.Name)]
		return ok
	default:
		return false
	}
}

// isSubdomainOf reports whether name is at or below parent.
//
// This was already correct -- it canonicalised both names and added the leading
// dot that a byte-wise suffix test needs to respect a label boundary. It is
// dns.IsSubDomain now because that says the same thing in one line and without
// the two canonicalisation allocations, not because the old one was wrong.
func isSubdomainOf(name, parent string) bool {
	return dns.IsSubDomain(parent, name)
}

// ServerKey is the key a per-zone server map -- the map[string]*AuthServer
// held inside RRsetCacheT.ServerMap -- is indexed by.
//
// The outer map folds for itself (it is a NameMap). The inner one is a plain
// map, deliberately: a concurrent map per zone would be the wrong shape for a
// handful of nameservers. But its keys are nameserver names off the wire, so
// they need folding too, and by the SAME function on both sides -- an insert
// under the spelling an upstream happened to use and a lookup under the
// canonical form are the same miss as any other.
//
// Every subscript of that map goes through here.
func ServerKey(nsname string) string {
	return core.CanonicalizeName(nsname)
}

func (rrcache *RRsetCacheT) lookupSOARRset(name string) *core.RRset {
	if rrcache == nil {
		return nil
	}
	cur := dns.Fqdn(strings.TrimSpace(name))
	visitedRoot := false
	for cur != "" {
		if c := rrcache.Get(cur, dns.TypeSOA); c != nil && c.RRset != nil && len(c.RRset.RRs) > 0 {
			return c.RRset
		}
		if cur == "." {
			if visitedRoot {
				break
			}
			visitedRoot = true
			continue
		}
		labels := dns.SplitDomainName(cur)
		if len(labels) <= 1 {
			cur = "."
			continue
		}
		cur = strings.Join(labels[1:], ".") + "."
	}
	return nil
}

// A stub is a static mapping from a zone name to a list of addresses (later probably AuthServers)
func (rrcache *RRsetCacheT) AddStub(zone string, servers []AuthServer) error {
	authservers := map[string]*AuthServer{}
	for i := range servers {
		server := &servers[i]
		// A stub gets a PRIVATE AuthServer instance (ServerMap only), never the
		// shared AuthServerMap one: the setters below (SetAddrs/SetTransports/
		// ForceSetSrc) would otherwise clobber the address/transport state that
		// IMR discovery maintains for the same nameserver name, skewing ordinary
		// recursion. TLSA visibility does NOT require sharing — it is cached at
		// cache level (rrcache.ServerTLSA), keyed by name, independent of which
		// AuthServer instance answered.
		tmpauthserver := NewAuthServer(server.Name)
		if tmpauthserver == nil {
			continue // Skip invalid server names
		}
		tmpauthserver.families = rrcache.families
		switch kept := rrcache.families.filter(server.Addrs); {
		case len(kept) == 0 && len(server.Addrs) > 0:
			rrcache.Logger.Printf("AddStub: zone %s server %s: WARNING: every configured address is of an address family not in use; the server cannot be queried (imrengine.outbound-address-families)", zone, server.Name)
		case len(kept) < len(server.Addrs):
			rrcache.Logger.Printf("AddStub: zone %s server %s: addresses of an address family not in use are left out (imrengine.outbound-address-families)", zone, server.Name)
		}
		// Override defaults with config values
		tmpauthserver.SetAddrs(server.Addrs)
		tmpauthserver.SetConfiguredAddrs(server.Addrs)
		tmpauthserver.SetAlpn(server.Alpn)
		tmpauthserver.ForceSetSrc("stub")
		tmpauthserver.PromoteConnMode(server.ConnMode)
		// New: prefer explicit transport signal string when provided
		if server.TransportSignal != "" {
			kvMap, err := core.ParseTransportString(server.TransportSignal)
			if err != nil {
				rrcache.Logger.Printf("AddStub: invalid transport string for %s: %q: %v", server.Name, server.TransportSignal, err)
			} else {
				// build weights and order by weight desc (stable)
				type pair struct {
					k string
					w uint8
				}
				var pairs []pair
				for k, v := range kvMap {
					pairs = append(pairs, pair{k: k, w: v})
				}
				slices.SortFunc(pairs, func(a, b pair) int {
					if a.w == b.w {
						if a.k < b.k {
							return -1
						}
						if a.k > b.k {
							return 1
						}
						return 0
					}
					if a.w > b.w {
						return -1
					}
					return 1
				})
				var transports []core.Transport
				var alpnOrder []string
				weights := map[core.Transport]uint8{}
				for _, p := range pairs {
					t, err := core.StringToTransport(p.k)
					if err != nil {
						rrcache.Logger.Printf("AddStub: unknown transport %q for %s", p.k, server.Name)
						continue
					}
					weights[t] = p.w
					// tcp keeps its weight, a cap on optional TCP, but
					// is not a transport selection chooses.
					if !core.SelectableTransport(t) {
						continue
					}
					transports = append(transports, t)
					alpnOrder = append(alpnOrder, core.TransportToString[t])
				}
				tmpauthserver.SetAlpn(alpnOrder)
				tmpauthserver.SetTransports(transports)
				tmpauthserver.MergeTransportWeights(weights)
				// The configured signal as written, for the transport
				// stats, with the do53 shorthand read as udp and tcp.
				if raw, err := core.ParseTransportStringRaw(server.TransportSignal); err == nil {
					core.ExpandDo53Shorthand(raw)
					received := &ReceivedSignal{Source: SignalSourceConfig, Weights: map[core.Transport]uint8{}}
					for k, v := range raw {
						if t, err := core.StringToTransport(k); err == nil {
							received.Weights[t] = v
						}
					}
					tmpauthserver.SetReceivedSignal(received)
				}
			}
		} else {
			// Back-compat: use ALPN order to set transports (no weights)
			if len(server.Alpn) == 0 {
				tmpauthserver.SetAlpn([]string{"do53"})
				tmpauthserver.SetTransports([]core.Transport{core.TransportDo53})
				tmpauthserver.MergeTransportWeights(map[core.Transport]uint8{core.TransportDo53: 100})
			} else {
				tmpauthserver.SetAlpn(server.Alpn)
				var transports []core.Transport
				weights := map[core.Transport]uint8{}
				for _, alpn := range server.Alpn {
					if t, err := core.StringToTransport(alpn); err == nil {
						transports = append(transports, t)
						weights[t] = 100
					}
				}
				tmpauthserver.SetTransports(transports)
				tmpauthserver.MergeTransportWeights(weights)
				tmpauthserver.SetReceivedSignal(&ReceivedSignal{Source: SignalSourceConfig, Weights: copyMap(weights)})
			}
		}
		authservers[ServerKey(server.Name)] = tmpauthserver
	}
	if rrcache.Debug {
		rrcache.DebugLog().Printf("rrcache: Adding stubs for zone %s to cache", zone)
	}
	rrcache.serverMapMu.Lock()
	rrcache.ServerMap.Set(zone, authservers)
	rrcache.stubZones.Set(zone, struct{}{})
	rrcache.serverMapMu.Unlock()
	return nil
}

// RemoveStub drops a stub zone's server map and the record that it is a stub,
// for a stub the configuration no longer has. Ordinary iteration re-learns the
// zone's servers from a referral on the next query into it.
func (rrcache *RRsetCacheT) RemoveStub(zone string) {
	rrcache.serverMapMu.Lock()
	rrcache.ServerMap.Remove(zone)
	rrcache.stubZones.Remove(zone)
	rrcache.serverMapMu.Unlock()
}

// AddServers merges sm into zone's server map. A stub's map is left as
// configured (keepsServerMap): servers learned from a referral or a lookup do
// not join it.
func (rrcache *RRsetCacheT) AddServers(zone string, sm map[string]*AuthServer) error {
	rrcache.serverMapMu.Lock()
	defer rrcache.serverMapMu.Unlock()
	if rrcache.keepsServerMap(zone) {
		return nil
	}
	serverMapOrig, ok := rrcache.ServerMap.Get(zone)

	// Create a copy of the map to avoid concurrent map read/write errors
	// The original map is stored in a concurrent map and may be read by other goroutines
	serverMap := make(map[string]*AuthServer)
	if ok {
		for k, v := range serverMapOrig {
			serverMap[ServerKey(k)] = v
		}
	}

	for name, server := range sm {
		// Ensure we use a shared AuthServer instance across all zones
		sharedServer := rrcache.GetOrCreateAuthServer(name)

		// Merge data from the input server into the shared instance using
		// thread-safe accessors on both sides. Most callers pass the shared
		// instance itself, which has nothing to merge.
		if server != sharedServer {
			for _, addr := range server.GetAddrs() {
				sharedServer.AddAddr(addr)
			}
			for _, alpn := range server.GetAlpn() {
				t, err := core.StringToTransport(alpn)
				if err != nil {
					rrcache.Logger.Printf("rrcache.AddServers: error from StringToTransport: %v", err)
					continue
				}
				sharedServer.AddAlpn(alpn)
				sharedServer.AddTransport(t)
			}
			// Merge/overwrite transport weights if provided
			if weights := server.GetTransportWeights(); len(weights) > 0 {
				sharedServer.MergeTransportWeights(weights)
			}
			// Update other fields if they're more specific
			if src := server.GetSrc(); src != "" {
				sharedServer.SetSrc(src)
			}
			if mode := server.ConnectionMode(); mode != ConnModeLegacy {
				sharedServer.PromoteConnMode(mode)
			}
			if server.GetDebug() {
				sharedServer.PromoteDebug()
			}
		}

		// Always assign the shared instance to this zone's map
		serverMap[ServerKey(name)] = sharedServer
	}
	if rrcache.Debug {
		rrcache.DebugLog().Printf("rrcache: Adding servers for zone %s to cache", zone)
	}
	rrcache.ServerMap.Set(zone, serverMap)
	return nil
}

// NewTargetAuthServer returns an AuthServer for a transport signal's
// redirect target name: a server of its own, under the cache's address-family
// policy, with Src "target". It is in neither AuthServerMap nor any zone's
// ServerMap; the resolver holds it, apart from a nameserver of the same name.
func (rrcache *RRsetCacheT) NewTargetAuthServer(name string) *AuthServer {
	as := NewAuthServer(name)
	if as == nil {
		return nil
	}
	as.families = rrcache.families
	as.ForceSetSrc("target")
	return as
}

// GetOrCreateAuthServer returns an existing AuthServer instance for the given nameserver name,
// or creates a new one if it doesn't exist. This ensures there is only one AuthServer instance
// per nameserver name across all zones. Uses O(1) map lookup instead of iterating through zones.
func (rrcache *RRsetCacheT) GetOrCreateAuthServer(nsname string) *AuthServer {
	// Try to get existing instance from global map (O(1) lookup)
	if existing, ok := rrcache.AuthServerMap.Get(nsname); ok {
		return existing
	}

	// No instance exists - create a new one
	newServer := NewAuthServer(nsname)
	if newServer != nil {
		newServer.families = rrcache.families
	}

	// Store it in the global map (use SetIfAbsent to handle race conditions)
	if rrcache.AuthServerMap.SetIfAbsent(nsname, newServer) {
		// We successfully added the new server
		return newServer
	}

	// Another goroutine created it between our Get and SetIfAbsent - get the existing one
	existing, _ := rrcache.AuthServerMap.Get(nsname)
	return existing
}

// tlsaOwnersForServer returns a sorted list of TLSA owner names for the given zone base and server.
// It maps DoT transports to "_853._tcp.<base>" and DoQ transports to "_853._udp.<base>"; if the server has no transports
// indicating DoT or DoQ, it yields the TCP owner by default. Returns nil when base is empty or the root ("."), and always
// returns a deterministically sorted slice when non-nil.
func tlsaOwnersForServer(base string, server *AuthServer) []string {
	base = dns.Fqdn(strings.TrimSpace(base))
	if base == "." || base == "" {
		return nil
	}
	owners := map[string]struct{}{}
	addOwner := func(proto string) {
		owner := dns.Fqdn(fmt.Sprintf("_853._%s.%s", proto, base))
		owners[owner] = struct{}{}
	}
	if server != nil {
		for _, t := range server.GetTransports() {
			switch t {
			case core.TransportDoT:
				addOwner("tcp")
			case core.TransportDoQ:
				addOwner("udp")
			}
		}
	}
	if len(owners) == 0 {
		addOwner("tcp")
	}
	var result []string
	for owner := range owners {
		result = append(result, owner)
	}
	sort.Strings(result)
	return result
}

func baseFromTLSAOwner(owner string) string {
	owner = dns.Fqdn(strings.TrimSpace(owner))
	if owner == "." || owner == "" {
		return ""
	}
	prefixes := []string{"_853._udp.", "_853._tcp."}
	canon := core.CanonicalizeName(owner)
	for _, prefix := range prefixes {
		if strings.HasPrefix(canon, prefix) {
			return owner[len(prefix):]
		}
	}
	return ""
}

func cloneRRs(rrs []dns.RR) []dns.RR {
	if len(rrs) == 0 {
		return nil
	}
	out := make([]dns.RR, 0, len(rrs))
	for _, rr := range rrs {
		if rr == nil {
			continue
		}
		out = append(out, dns.Copy(rr))
	}
	return out
}

// StoreTLSAForServer caches a validated TLSA RRset for the nameserver base
// (SVCB/TSYNC discovery and direct TLSA answers). The cache is keyed by the
// server's base name at cache level (rrcache.ServerTLSA), NOT on the AuthServer
// instance — so a stub's private AuthServer and a discovery-shared instance for
// the same name observe the same TLSA cache without co-mingling their
// address/transport state.
func (rrcache *RRsetCacheT) StoreTLSAForServer(base, owner string, rrset *core.RRset, vstate ValidationState) {
	rrcache.StoreTLSAForServerUntil(base, owner, rrset, vstate, time.Time{})
}

// StoreTLSAForServerUntil is StoreTLSAForServer for an RRset that must not
// be kept past notAfter, even when its TTL is longer: a TLSA reached through
// a CNAME chain from owner lives no longer than the first link of the chain
// to run out, since a link that changes may lead elsewhere. The zero
// notAfter sets no such limit.
func (rrcache *RRsetCacheT) StoreTLSAForServerUntil(base, owner string, rrset *core.RRset, vstate ValidationState, notAfter time.Time) {
	if rrcache == nil || rrset == nil || len(rrset.RRs) == 0 {
		return
	}
	// Canonicalize so mixed-case names key the same bucket; DNS names are
	// case-insensitive (ASCII, RFC 4343) and dns.Fqdn alone preserves case,
	// which would split NS1.Example. from ns1.example.
	//
	// core.CanonicalizeName, not dns.CanonicalName: these are map keys, and
	// dns.CanonicalName rewrites any octet that is not valid UTF-8 into U+FFFD,
	// so two distinct names can land on one key. st.recs below is keyed by
	// owner, so the inner map needs the same function as the outer one.
	base = core.CanonicalizeName(dns.Fqdn(strings.TrimSpace(base)))
	if base == "." || base == "" {
		return
	}
	owner = core.CanonicalizeName(dns.Fqdn(strings.TrimSpace(owner)))
	if owner == "." || owner == "" {
		return
	}
	st, ok := rrcache.ServerTLSA.Get(base)
	if !ok {
		st = &ServerTLSARecords{recs: make(map[string]*CachedRRset)}
		if !rrcache.ServerTLSA.SetIfAbsent(base, st) {
			// Lost the race; adopt the instance that won.
			st, _ = rrcache.ServerTLSA.Get(base)
		}
	}
	if st == nil {
		return
	}
	// Bounded like the copy of the same RRset in the RRset cache, so a DANE pin
	// does not outlive the data it was taken from.
	now := Now()
	exp, _, _ := GetTTLLimits().bound(now.Add(GetMinTTL(rrset.RRs)), now)
	if !notAfter.IsZero() && notAfter.Before(exp) {
		exp = notAfter
	}
	st.mu.Lock()
	st.recs[owner] = &CachedRRset{
		Name:   owner,
		RRtype: dns.TypeTLSA,
		RRset: &core.RRset{
			Name:   owner,
			Class:  dns.ClassINET,
			RRtype: dns.TypeTLSA,
			RRs:    cloneRRs(rrset.RRs),
			RRSIGs: cloneRRs(rrset.RRSIGs),
		},
		Context:    ContextAnswer,
		State:      vstate,
		Expiration: exp,
	}
	st.mu.Unlock()
}

// LookupTLSAForServer returns the cached TLSA RRset for owner (a
// _port._proto.name. label) on the nameserver base, or nil when absent or
// expired. Entries are written by StoreTLSAForServer (SVCB/TSYNC discovery and
// direct TLSA answers), which records the DNSSEC validation state the caller
// should check (XoT DANE requires ValidationStateSecure).
func (rrcache *RRsetCacheT) LookupTLSAForServer(base, owner string) *CachedRRset {
	if rrcache == nil {
		return nil
	}
	// Canonicalize to match StoreTLSAForServer's keying (case-insensitive).
	base = core.CanonicalizeName(dns.Fqdn(strings.TrimSpace(base)))
	owner = core.CanonicalizeName(dns.Fqdn(strings.TrimSpace(owner)))
	st, ok := rrcache.ServerTLSA.Get(base)
	if !ok || st == nil {
		return nil
	}
	st.mu.RLock()
	rec := st.recs[owner]
	st.mu.RUnlock()
	if rec == nil || Now().After(rec.Expiration) {
		return nil
	}
	return rec
}

// SnapshotTLSAForServer returns a copy of the cached TLSA records for the
// nameserver base (owner -> CachedRRset), or nil if none. Used by the IMR cache
// dump; expiry is not filtered here (the dump shows all cached entries).
func (rrcache *RRsetCacheT) SnapshotTLSAForServer(base string) map[string]*CachedRRset {
	if rrcache == nil {
		return nil
	}
	st, ok := rrcache.ServerTLSA.Get(core.CanonicalizeName(dns.Fqdn(strings.TrimSpace(base))))
	if !ok || st == nil {
		return nil
	}
	st.mu.RLock()
	defer st.mu.RUnlock()
	if len(st.recs) == 0 {
		return nil
	}
	snap := make(map[string]*CachedRRset, len(st.recs))
	for owner, rec := range st.recs {
		snap[owner] = rec
	}
	return snap
}

func (rrcache *RRsetCacheT) SetPrimed(primed bool) {
	rrcache.primedMu.Lock()
	defer rrcache.primedMu.Unlock()
	rrcache.Primed = primed
}

func (rrcache *RRsetCacheT) IsPrimed() bool {
	rrcache.primedMu.Lock()
	defer rrcache.primedMu.Unlock()
	return rrcache.Primed
}

// seedFromHints parses the root hints (file or compiled-in) and seeds the
// cache: the ". NS" hint RRset, per-server glue, and the root ServerMap
// entry unless "." is a configured stub. Offline — no queries are sent.
// Returns the hints' root server map for the caller's optional priming fetch.
func (rrcache *RRsetCacheT) seedFromHints(hintsfile string) (map[string]*AuthServer, error) {
	var data []byte
	var err error
	var source string

	// If no hints file is configured, use compiled-in hints
	if hintsfile == "" || strings.TrimSpace(hintsfile) == "" {
		rrcache.Logger.Printf("PrimeWithHints: no root-hints config provided, using compiled-in root hints")
		data = []byte(CompiledInRootHints)
		source = "compiled-in"
	} else {
		// Verify root hints file exists
		if _, err := os.Stat(hintsfile); err != nil {
			return nil, fmt.Errorf("Root hints file %s not found: %v", hintsfile, err)
		}

		rrcache.Logger.Printf("PrimeWithHints: reading root hints from file %s", hintsfile)
		// Read and parse root hints file
		data, err = os.ReadFile(hintsfile)
		if err != nil {
			return nil, fmt.Errorf("Error reading root hints file %s: %v", hintsfile, err)
		}
		source = hintsfile
	}

	zp := dns.NewZoneParser(strings.NewReader(string(data)), ".", source)
	zp.SetIncludeAllowed(true)

	// Maps to collect NS and A/AAAA records
	nsRecords := []dns.RR{}
	glueRecords := map[string][]dns.RR{}
	nsMap := map[string]bool{}
	authMap := map[string]*AuthServer{}

	var rootns []string

	// Parse all records from the root hints file
	for rr, ok := zp.Next(); ok; rr, ok = zp.Next() {
		switch rr.Header().Rrtype {
		case dns.TypeNS:
			if rr.Header().Name != "." {
				rrcache.Logger.Printf("Non-root NS record among hints: %v. Ignored.", rr.String())
				continue
			}
			nsRecords = append(nsRecords, rr)
			nsname := rr.(*dns.NS).Ns
			nsMap[nsname] = true
			// Use shared AuthServer instance (ensures single instance per nameserver).
			// A root refresh seeds from the hints while queries run, so the
			// server is changed only through its locked setters, here and for
			// the glue below.
			server := rrcache.GetOrCreateAuthServer(nsname)
			server.SetSrc("hint")
			server.SetTransportsIfNone([]core.Transport{core.TransportDo53})
			authMap[nsname] = server
			rootns = append(rootns, nsname)
			if rrcache.Debug {
				rrcache.Logger.Printf("PrimeWithHints: adding server for root: name %q: src %s, transports %v",
					nsname, server.GetSrc(), server.GetTransports())
			}

		case dns.TypeA, dns.TypeAAAA:
			// rrcache.Logger.Printf("PWH: read address RR: %s", rr.String())
			name := rr.Header().Name
			glueRecords[name] = append(glueRecords[name], rr)
		}
	}

	if err := zp.Err(); err != nil {
		return nil, fmt.Errorf("Error parsing root hints from %s: %v", source, err)
	}

	// Store NS records for root
	if len(nsRecords) > 0 {
		rrcache.DebugLog().Printf("Found %d NS RRs", len(nsRecords))
		rrcache.Set(".", dns.TypeNS, &CachedRRset{
			Name:    ".",
			RRtype:  dns.TypeNS,
			Context: ContextHint,
			State:   ValidationStateIndeterminate,
			RRset: &core.RRset{
				Name:   ".",
				RRtype: dns.TypeNS,
				Class:  dns.ClassINET,
				RRs:    nsRecords,
				RRSIGs: nil, // No DNSSEC in root hints
			},
		})
	} else {
		return nil, fmt.Errorf("No NS records found in root hints from %s", source)
	}

	// Store root zone data
	// cache.Data["."] = rootData
	var servers []string

	// Store glue records for root nameservers
	rrcache.DebugLog().Printf("Found %d glue records", len(glueRecords))
	for name, rrs := range glueRecords {
		if !nsMap[name] {
			rrcache.Logger.Printf("*** Glue record for a non-root nameserver found: %v. Ignored.", name)
			continue
		}

		// Group records by type (A or AAAA). AddAddr adds only the addresses
		// the server lacks: a re-seed fills gaps, keeps what the server has
		// learned since, and never lists an address twice.
		typeGroups := map[uint16][]dns.RR{}
		tmpsrv := authMap[name]
		for _, rr := range rrs {
			rrtype := rr.Header().Rrtype
			typeGroups[rrtype] = append(typeGroups[rrtype], rr)
			switch rr.Header().Rrtype {
			case dns.TypeA:
				servers = append(servers, net.JoinHostPort(rr.(*dns.A).A.String(), "53"))
				tmpsrv.AddAddr(rr.(*dns.A).A.String())
			case dns.TypeAAAA:
				servers = append(servers, net.JoinHostPort(rr.(*dns.AAAA).AAAA.String(), "53"))
				tmpsrv.AddAddr(rr.(*dns.AAAA).AAAA.String())
			}
		}
		authMap[name] = tmpsrv
		if rrcache.Debug {
			rrcache.Logger.Printf("PrimeWithHints: adding addrs to server for root: name %q: addrs %v", name, tmpsrv.GetAddrs())
		}

		// Create RRset for each type
		for rrtype, records := range typeGroups {
			rrcache.Set(name, rrtype, &CachedRRset{
				Name:    name,
				RRtype:  rrtype,
				Context: ContextHint,
				State:   ValidationStateIndeterminate,
				RRset: &core.RRset{
					Name:   name,
					Class:  dns.ClassINET,
					RRtype: rrtype,
					RRs:    records,
					RRSIGs: nil, // No DNSSEC in root hints
				},
			})
		}

		// cache.Data[name] = ownerData
	}

	// A configured "." stub keeps its servers (keepsServerMap): they are the
	// root's, and the hints are only where priming starts. The hint RRsets
	// above are seeded all the same, and a priming fetch still asks the
	// hints' servers (authMap).
	rrcache.serverMapMu.Lock()
	if !rrcache.keepsServerMap(".") {
		rrcache.ServerMap.Set(".", authMap)
	}
	rrcache.serverMapMu.Unlock()
	rrcache.Servers.Set(".", servers)

	if rrcache.Debug {
		rrcache.Logger.Printf("*** RRsetCache: seeded root hints from %s: %v", source, rootns)
	}
	return authMap, nil
}

// PrimeWithHints seeds the cache from the root hints and then upgrades the
// hint data with a live ". NS" query through the supplied fetcher. The fetch
// failing fails priming: an iterative resolver that cannot reach any root
// server has nothing to iterate from. A resolver whose root is forwarded
// should use PrimeFromHintsOnly instead.
func (rrcache *RRsetCacheT) PrimeWithHints(ctx context.Context, hintsfile string, fetcher RRsetFetcher) error {
	authMap, err := rrcache.seedFromHints(hintsfile)
	if err != nil {
		return err
	}
	// A COPY, not the map seedFromHints just published under ".": the fetcher
	// is IterativeDNSQuery, which writes into the server map it is given
	// (resolved NS addresses in, expired entries out). Handing it the stored
	// map would edit the published root delegation in place -- the one thing
	// the ServerMap invariant forbids, at the one moment every later lookup
	// depends on. What the fetch legitimately learns still reaches the cache,
	// through AddServers, which copies before it stores.
	fetchMap := make(map[string]*AuthServer, len(authMap))
	for name, server := range authMap {
		fetchMap[name] = server
	}
	rrset, err := fetcher(ctx, ".", dns.TypeNS, fetchMap) // force re-query bypassing cache (cancellable via ctx)
	if err != nil {
		return fmt.Errorf("Error priming RRsetCache with root hints: %v", err)
	}
	if rrset == nil {
		return fmt.Errorf("priming '. NS' query returned no data")
	}

	rrcache.SetPrimed(true)

	return nil
}

// PrimeFromHintsOnly seeds the cache from the root hints and marks it primed
// WITHOUT the live ". NS" upgrade fetch. The resolver uses it to re-prime a root
// NS that is gone, and as the first half of priming a root that a reload has
// stopped forwarding. A resolver whose root is forwarded does not prime at all.
func (rrcache *RRsetCacheT) PrimeFromHintsOnly(hintsfile string) error {
	if _, err := rrcache.seedFromHints(hintsfile); err != nil {
		return err
	}
	rrcache.SetPrimed(true)
	return nil
}

// ServerMapCopy returns a shallow copy of a zone's server map, for callers that
// pass it on to a query.
//
// ServerMap.Get hands out the map STORED in the cache, and IterativeDNSQuery
// writes into the map it is given (adding servers resolved from glue, pruning
// expired ones). A caller that forwarded the stored map would therefore edit
// the cache in place, from a code path that only meant to read it -- while
// FindClosestKnownZone, returning the same data, has always copied for exactly
// this reason. Two accessors with opposite aliasing rules is a footgun with no
// upside, so this is the accessor to reach for; see the ServerMap field
// comment for the invariant both of them uphold (#345).
//
// The copy is shallow, like FindClosestKnownZone's: the *AuthServer values are
// shared, so per-server state (addresses, transports, backoffs) is still common
// to all holders. That is deliberate -- backoff learned on one query should
// inform the next -- and it is only the map itself that must not be edited
// underneath the cache.
func (rrcache *RRsetCacheT) ServerMapCopy(zone string) (map[string]*AuthServer, bool) {
	stored, ok := rrcache.ServerMap.Get(zone)
	if !ok {
		return nil, false
	}
	cp := make(map[string]*AuthServer, len(stored))
	for k, v := range stored {
		cp[k] = v
	}
	return cp, true
}

func (rrcache *RRsetCacheT) FindClosestKnownZone(qname string) (string, map[string]*AuthServer, error) {
	// Iterate through known zone names and return the longest match.
	var bestmatch string
	// var servers []string
	var servers map[string]*AuthServer
	if rrcache.Debug {
		rrcache.Logger.Printf("FindClosestKnownZone: checking qname %q against %d zones with data in cache", qname, rrcache.Servers.Count())
	}

	for item := range rrcache.ServerMap.IterBuffered() {
		z := item.Key
		ss := item.Val
		// A DNS bailiwick test, not a byte suffix: the old form both missed
		// mis-cased names and matched across a label boundary, so a cached
		// "ample." could be picked as the closest known zone for "example.".
		if dns.IsSubDomain(z, qname) && len(z) > len(bestmatch) {
			bestmatch = z
			servers = ss
		}
	}

	// Return a shallow copy of the map so concurrent callers don't race
	// on writes (e.g. resolveNSAddresses adding resolved NS addresses).
	cp := make(map[string]*AuthServer, len(servers))
	for k, v := range servers {
		cp[k] = v
	}

	if rrcache.Debug {
		auths := []string{}
		for name := range cp {
			auths = append(auths, name)
		}
		rrcache.Logger.Printf("FindClosestKnownZone: authservers for zone %q: %s", qname, strings.Join(auths, ", "))
	}
	return bestmatch, cp, nil
}

// FindClosestKnownZoneFor is FindClosestKnownZone for a question rather than a
// name: the zone, and its servers, that hold <qname, qtype>.
//
// That is the closest zone to qname for every type but DS. A DS lives on the
// PARENT side of the zone cut (RFC 4035 §3.1.4.1), so it is found one label up:
// asked with qname itself, FindClosestKnownZone returns the child's own
// servers, which do not hold the DS and answer REFUSED or NODATA (#150). The
// root has no parent and no DS; parentOf(".") is the root again, whose servers
// will say so.
func (rrcache *RRsetCacheT) FindClosestKnownZoneFor(qname string, qtype uint16) (string, map[string]*AuthServer, error) {
	if qtype == dns.TypeDS {
		qname = parentOf(qname)
	}
	return rrcache.FindClosestKnownZone(qname)
}

// ServersFor returns the servers that the resolver's own fetch of <qname,
// qtype> is sent to, and whether there is anything to send it to. A question
// the server answers from its own zone is sent without servers, and so is a
// forwarded one, and for neither is a zone cut looked for: the fetcher answers
// the first from the zone (AnsweredLocally) and forwards the second
// (Forwarded). Any other goes to the closest cached zone that holds it
// (FindClosestKnownZoneFor), or to the root's servers when that zone has none.
//
// The fetches used to look for the cut first and give up without servers,
// which for a forwarded root is whenever the root NS it holds has expired: the
// root server map goes with it (#722). A parent's own DS for a child, which it
// needs to validate the child's keys, was given up on the same way (#842).
func (rrcache *RRsetCacheT) ServersFor(qname string, qtype uint16) (map[string]*AuthServer, bool) {
	if rrcache.AnsweredLocally != nil && rrcache.AnsweredLocally(qname, qtype) {
		return nil, true
	}
	if rrcache.Forwarded != nil && rrcache.Forwarded(qname, qtype) {
		return nil, true
	}
	_, servers, err := rrcache.FindClosestKnownZoneFor(qname, qtype)
	if err != nil {
		return nil, false
	}
	if len(servers) == 0 {
		servers, _ = rrcache.ServerMapCopy(".")
	}
	return servers, len(servers) > 0
}

func GetMinTTL(rrs []dns.RR) time.Duration {
	if len(rrs) == 0 {
		return 0
	}
	min := rrs[0].Header().Ttl
	for _, rr := range rrs[1:] {
		if rr.Header().Ttl < min {
			min = rr.Header().Ttl
		}
	}
	return time.Duration(min) * time.Second
}

func (rrcache *RRsetCacheT) MarkNSRevalidation(zone string) bool {
	rrcache.nsRevalidateMu.Lock()
	defer rrcache.nsRevalidateMu.Unlock()
	if rrcache.nsRevalidateInFlight == nil {
		rrcache.nsRevalidateInFlight = make(map[string]struct{})
	}
	zone = core.CanonicalizeName(zone)
	if _, ok := rrcache.nsRevalidateInFlight[zone]; ok {
		return false
	}
	rrcache.nsRevalidateInFlight[zone] = struct{}{}
	return true
}

func (rrcache *RRsetCacheT) ClearNSRevalidation(zone string) {
	rrcache.nsRevalidateMu.Lock()
	defer rrcache.nsRevalidateMu.Unlock()
	if rrcache.nsRevalidateInFlight == nil {
		return
	}
	delete(rrcache.nsRevalidateInFlight, core.CanonicalizeName(zone))
}

func (rrcache *RRsetCacheT) MarkRRsetBogus(qname string, qtype uint16, rrset *core.RRset, dnssecOK bool) (uint16, string) {
	if rrcache == nil || qname == "" {
		return 0, ""
	}
	var edeCode uint16
	var edeText string
	if dnssecOK {
		// Skip lookupDnskeyEDE when storing a DNSKEY RRset that signs itself (same zone).
		// In this case, we're storing the DNSKEY RRset itself with EDE info, so looking up
		// the signer's DNSKEY would be circular and wouldn't find the EDE info we're about to store.
		// The EDE info should be provided directly by the caller (e.g., ValidateDNSKEYs).
		skipLookup := false
		if qtype == dns.TypeDNSKEY && rrset != nil {
			qnameCanon := dns.CanonicalName(qname)
			for _, raw := range rrset.RRSIGs {
				sig, ok := raw.(*dns.RRSIG)
				if !ok || sig == nil {
					continue
				}
				signer := dns.CanonicalName(sig.SignerName)
				if signer == qnameCanon {
					skipLookup = true
					break
				}
			}
		}
		if !skipLookup {
			if code, text, ok := rrcache.lookupDnskeyEDE(rrset); ok {
				edeCode = code
				edeText = text
			}
		}
	}
	var cached *CachedRRset
	var keepExpiry time.Time
	if cached = rrcache.Get(qname, qtype); cached == nil {
		cached = &CachedRRset{
			Name:    qname,
			RRtype:  qtype,
			Rcode:   uint8(dns.RcodeSuccess),
			Context: ContextAnswer,
		}
	} else {
		keepExpiry = cached.Expiration
	}
	cached.State = ValidationStateBogus
	if edeCode != 0 {
		cached.EDECode = edeCode
		cached.EDEText = edeText
	}
	if rrset != nil {
		cached.RRset = rrset.Clone()
	}
	rrcache.Set(qname, qtype, cached)
	// Marking an entry bogus must not extend its life. Set recomputes the
	// expiry from the TTLs, so a stale DNSKEY RRset re-marked on every failed
	// validation was never let go: a child that had re-keyed kept being
	// checked against its old keys for as long as anything kept asking (#694).
	if !keepExpiry.IsZero() {
		key := rrsetKey(qname, qtype)
		if stored, ok := rrcache.RRsets.Get(key); ok && stored.Expiration.After(keepExpiry) {
			stored.Expiration = keepExpiry
			rrcache.RRsets.Set(key, stored)
		}
	}
	return edeCode, edeText
}

// SetVerdict changes the validation state, and the EDE, of the cached entry
// judged was read from. A verdict changed on every serve must not extend the
// entry's life (see MarkRRsetBogus). It may shorten it: an entry the verdict
// makes Secure lives no longer than its signatures allow, as it would had it
// been Secure when it was stored (entryLifetime, signature_lifetime.go). The
// lifetime is computed from the time the entry was stored, never moved later,
// and written back into judged as well, so an answer built from it is served
// with what is left of it.
//
// The verdict is stored only while that entry is still the one cached: the
// same records, the same expiry and the state judged had. Validation can take
// a while, and another query may have replaced the entry meanwhile; a verdict
// reached for one entry is never written onto another. It reports whether the
// verdict was stored.
func (rrcache *RRsetCacheT) SetVerdict(judged *CachedRRset, state ValidationState, edeCode uint16, edeText string) bool {
	if judged == nil {
		return false
	}
	stored := rrcache.RRsets.UpdateIf(rrsetKey(judged.Name, judged.RRtype), func(stored CachedRRset) (CachedRRset, bool) {
		if stored.RRset != judged.RRset || !stored.Expiration.Equal(judged.Expiration) || stored.State != judged.State {
			return stored, false
		}
		stored.State, stored.EDECode, stored.EDEText = state, edeCode, edeText
		if stored.RRset != nil && len(stored.RRset.RRs) > 0 {
			storedAt := stored.Expiration.Add(-time.Duration(stored.Ttl) * time.Second)
			ttl, exp := entryLifetime(&stored, judged.RRtype, storedAt, GetTTLLimits(), ttlBounded(stored.Context))
			if exp.Before(stored.Expiration) {
				stored.Ttl, stored.Expiration = ttl, exp
			}
		}
		judged.Ttl, judged.Expiration = stored.Ttl, stored.Expiration
		return stored, true
	})
	return stored
}

func (rrcache *RRsetCacheT) lookupDnskeyEDE(rrset *core.RRset) (uint16, string, bool) {
	if rrcache == nil || rrset == nil {
		return 0, "", false
	}

	for _, raw := range rrset.RRSIGs {
		sig, ok := raw.(*dns.RRSIG)
		if !ok || sig == nil {
			continue
		}
		signer := dns.CanonicalName(sig.SignerName)
		if signer == "" {
			continue
		}
		// First, try the standard path: check if DS is secure, then look up DNSKEY
		ds := rrcache.Get(signer, dns.TypeDS)
		if ds != nil && ds.RRset != nil && len(ds.RRset.RRs) > 0 && ds.State == ValidationStateSecure {
			dnskey := rrcache.Get(signer, dns.TypeDNSKEY)
			if dnskey != nil && dnskey.EDECode != 0 {
				text := dnskey.EDEText
				if text == "" && dnskey.EDECode == 9 {
					zone := strings.TrimSuffix(signer, ".")
					if zone == "" {
						zone = "."
					}
					text = fmt.Sprintf("no DNSKEY matches DS for zone %s", zone)
				}
				return dnskey.EDECode, text, true
			}
		}
		// Fallback: even if DS check failed, check if the signer's DNSKEY has EDE info.
		// This propagates EDE codes (like "No DNSKEY matches DS") to dependent RRsets
		// even when the DS validation state prevents the standard lookup path.
		dnskey := rrcache.Get(signer, dns.TypeDNSKEY)
		if dnskey != nil && dnskey.EDECode != 0 {
			text := dnskey.EDEText
			if text == "" && dnskey.EDECode == 9 {
				zone := strings.TrimSuffix(signer, ".")
				if zone == "" {
					zone = "."
				}
				text = fmt.Sprintf("no DNSKEY matches DS for zone %s", zone)
			}
			return dnskey.EDECode, text, true
		}
	}
	return 0, "", false
}
