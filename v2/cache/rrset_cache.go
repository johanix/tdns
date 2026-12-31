/*
 * Copyright (c) 2024 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */
package cache

import (
	"fmt"
	"log"
	"maps"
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
		core.TransportDoT:     core.NewDNSClient(core.TransportDoT, "853", nil, core.WithLogger(lg), core.WithConnReuse()),
		core.TransportDoH:     core.NewDNSClient(core.TransportDoH, "443", nil, core.WithLogger(lg)),
		core.TransportDoQ:     core.NewDNSClient(core.TransportDoQ, "853", nil, core.WithLogger(lg), core.WithConnReuse()), // RFC 9250: DoQ uses port 853
	}
}

// NewRRsetCache creates and initializes an RRsetCacheT with per-transport DNS clients and empty concurrent maps.
//
// The returned cache has ready-to-use concurrent maps for RRsets, ServerMap, AuthServerMap, ZoneMap and a reference to the global DnskeyCache, along with per-transport DNS clients (Do53, DoT, DoH, DoQ) using standard ports. The provided logger is used for cache logging (nil is the log package's); the verbose and debug flags enable their respective logging modes.
func NewRRsetCache(lg *log.Logger, verbose, debug bool) *RRsetCacheT {
	if lg == nil {
		lg = log.Default()
	}
	rrcache := &RRsetCacheT{
		RRsets:               core.NewCmap[CachedRRset](),
		ServerMap:            core.NewNameMap[map[string]*AuthServer](), // servers stored as map[nsname]*AuthServer{}
		stubZones:            core.NewNameMap[struct{}](),               // the zones AddStub stored a server map for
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
		evicted:              NewAuthServer("evicted"), // the evicted instances' counters (authserver_slots.go); in no map
	}
	rrcache.SetAuthServerHold(DefaultAuthServerHold)
	return rrcache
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
	if crrset.Expiration.Before(Now()) {
		// Only while it is expired: another query may have replaced it since
		// it was read (#1384).
		if !rrcache.removeIf(lookupKey, func(e *CachedRRset) bool { return e.Expiration.Before(Now()) }) {
			return rrcache.Get(qname, qtype)
		}
		if rrcache.Debug {
			rrcache.Logger.Printf("RRsetCache: Removed expired key %s (%s)", lookupKey, dns.TypeToString[qtype])
		}
		// If an NS RRset expired, also remove its server mappings for that
		// zone, unless the operator configured them (keepsServerMap) or the
		// RRset has been renewed since
		if qtype == dns.TypeNS {
			rrcache.serverMapMu.Lock()
			if !rrcache.keepsServerMap(qname) && !rrcache.RRsets.Has(lookupKey) {
				rrcache.forgetDelegationAddrsLocked(qname)
				rrcache.removeServerMapLocked(qname)
				if rrcache.Debug {
					rrcache.Logger.Printf("RRsetCache: Removed ServerMap entry for zone %s due to NS expiry", qname)
				}
			}
			rrcache.serverMapMu.Unlock()
			rrcache.boundAuthServers()
		}
		return nil
	}
	crrset.slot.use()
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
	crrset.slot.use()
	return &crrset
}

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

// setLifetime gives crrset, about to be stored for <qname, qtype>, the
// lifetime it is stored with: its Ttl and its Expiration.
func (rrcache *RRsetCacheT) setLifetime(qname string, qtype uint16, crrset *CachedRRset) {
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
		if crrset.State == ValidationStateBogus {
			if limit := now.Add(bogusLifetime()); crrset.Expiration.After(limit) {
				crrset.Expiration, crrset.Ttl = limit, BogusTTL()
			}
		}
	}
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

	rrcache.setLifetime(qname, qtype, crrset)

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
		// The slot is the key's, not that of the entry crrset may be a copy of.
		if entry.slot = cached.slot; entry.slot.cacheSlot == nil {
			entry.slot = slotRef{cacheSlot: &cacheSlot{key: lookupKey}}
		}
		entry.slot.version++
		if exist && entry.RRset != nil && cached.RRset == entry.RRset && cached.Expiration.Before(entry.Expiration) {
			entry.Ttl, entry.Expiration = cached.Ttl, cached.Expiration
		}
		return entry
	})
	if stored {
		crrset.Ttl, crrset.Expiration = result.Ttl, result.Expiration
		rrcache.account(&result)
		if qtype == dns.TypeNS {
			rrcache.matchServerMap(qname)
		}
	}
	return stored
}

// markJudged applies mark to the entry for <qname, qtype> that a verdict was
// reached on: judged, as the caller read it before it began to judge, or nil
// when nothing was cached then. mark gives the entry its new state, EDE and
// records, and must not touch the cache. The write is made only while judged
// is still the entry cached (stillJudged, as SetVerdict checks), or, when
// judged is nil, while nothing is cached. Deciding and writing are one step,
// under the lock the write takes. Judging can take network round trips, and
// an entry another writer stored, changed or removed meanwhile is newer than
// the verdict: it is left as it is. On judged, mark is applied to the entry
// as stored, so the fields it does not set stay as they are. In that same
// write the entry keeps its expiry, with the Ttl that goes with it, when that
// is earlier than the one its records now give it: a re-store never extends
// an entry's life (see set), whatever records mark gave it. It reports
// whether it wrote.
func (rrcache *RRsetCacheT) markJudged(qname string, qtype uint16, judged *CachedRRset, mark func(e *CachedRRset)) bool {
	if judged == nil {
		e := &CachedRRset{
			Name:    qname,
			RRtype:  qtype,
			Rcode:   uint8(dns.RcodeSuccess),
			Context: ContextAnswer,
		}
		mark(e)
		return rrcache.SetUnless(qname, qtype, e, func(CachedRRset) bool { return true })
	}
	var e CachedRRset
	marked := rrcache.RRsets.UpdateIf(rrsetKey(qname, qtype), func(stored CachedRRset) (CachedRRset, bool) {
		if !stillJudged(&stored, judged) {
			return stored, false
		}
		e = stored
		mark(&e)
		rrcache.setLifetime(qname, qtype, &e)
		if stored.Expiration.Before(e.Expiration) {
			e.Ttl, e.Expiration = stored.Ttl, stored.Expiration
		}
		e.slot.version++
		return e, true
	})
	if marked {
		rrcache.account(&e)
	}
	return marked
}

// stillJudged reports whether stored, the entry cached now, is still judged,
// the entry a verdict was reached on: the same records, the same expiry and
// the same state. Records are told apart by their RRset. Fresh data always
// arrives in an RRset of its own, and an entry stored again keeps the RRset
// it had, so one stored again with another field changed is still the entry
// judged (see set). An entry without an RRset has no records to tell it by:
// nil is nil, and another such entry stored meanwhile with the same expiry
// and state would pass for it. It is the entry judged only while every field
// is as judged had it, its RRset slices holding the same RRsets. Another entry
// that matches it in every field holds what judged held, and a verdict
// written on it is the one that would have been written had it not been
// stored.
func stillJudged(stored, judged *CachedRRset) bool {
	if stored.RRset != judged.RRset || !stored.Expiration.Equal(judged.Expiration) || stored.State != judged.State {
		return false
	}
	if stored.RRset != nil {
		return true
	}
	return stored.Name == judged.Name && stored.RRtype == judged.RRtype && stored.Rcode == judged.Rcode &&
		stored.CompactDenial == judged.CompactDenial && stored.Ttl == judged.Ttl && stored.Context == judged.Context &&
		stored.EDECode == judged.EDECode && stored.EDEText == judged.EDEText &&
		stored.SignerKeysBogus == judged.SignerKeysBogus && stored.Transport == judged.Transport &&
		stored.SynthesizedFrom == judged.SynthesizedFrom &&
		sameRRsets(stored.NegAuthority, judged.NegAuthority) && sameRRsets(stored.WildcardProof, judged.WildcardProof)
}

// sameRRsets reports whether a and b hold the same RRsets, the same pointers
// in the same order. The records are not read: a cached RRset is shared, and
// identity is what tells one store from another.
func sameRRsets(a, b []*core.RRset) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// forgetServerMapWithoutNS drops zone's server map once the zone's NS RRset
// has been evicted, as Get drops it once the RRset is found expired. Left
// behind, the map outlived the RRset for good: nothing looks the zone's NS
// RRset up again to find it gone. And the servers it lists stayed in
// AuthServerMap with it, which never evicts a server a zone lists
// (authserver_slots.go). A stub's map is configuration and stays
// (keepsServerMap), and so does the root's, as a flush keeps it (FlushAll);
// so does a map stored for an NS RRset cached since the eviction.
func (rrcache *RRsetCacheT) forgetServerMapWithoutNS(zone string) {
	if core.CanonicalizeName(zone) == "." {
		return
	}
	// Deferred first, so it runs after the unlock: it takes serverMapMu.
	defer rrcache.boundAuthServers()
	rrcache.serverMapMu.Lock()
	defer rrcache.serverMapMu.Unlock()
	if rrcache.keepsServerMap(zone) || rrcache.RRsets.Has(rrsetKey(zone, dns.TypeNS)) {
		return
	}
	rrcache.forgetDelegationAddrsLocked(zone)
	rrcache.removeServerMapLocked(zone)
	if rrcache.Debug {
		rrcache.Logger.Printf("RRsetCache: removed ServerMap entry for zone %s with its evicted NS RRset", zone)
	}
}

// nsExpired reports whether zone's server map was learned with an NS RRset
// that has expired since: its servers are not to be asked (#1263). Never for a
// stub, whose servers are configuration, nor for the root, which has no zone
// above it to learn them from again: the resolver renews it (RefreshRoot).
func (rrcache *RRsetCacheT) nsExpired(zone string) bool {
	if core.CanonicalizeName(zone) == "." || rrcache.IsStubZone(zone) {
		return false
	}
	// Not Peek: the sweep of the auth servers asks of every zone, which is no
	// use of it. usedZone marks the use.
	ns, ok := rrcache.RRsets.Get(rrsetKey(zone, dns.TypeNS))
	return ok && ns.Expiration.Before(Now())
}

// ForgetDelegationAddrs drops the addresses of zone's nameservers that no
// other live delegation lists. Those addresses were learned with the expired
// delegation. Left in place, the shared nameserver keeps them, a new referral
// adds its glue beside them, and the old address is still asked. A nameserver
// another live zone lists keeps its addresses, and so does one whose addresses
// the operator configured.
func (rrcache *RRsetCacheT) ForgetDelegationAddrs(zone string) {
	rrcache.serverMapMu.Lock()
	defer rrcache.serverMapMu.Unlock()
	rrcache.forgetDelegationAddrsLocked(zone)
}

// SetReferralNS stores a referral NS RRset. The expiry check, the address
// clear and the store are one step against another referral for the zone.
func (rrcache *RRsetCacheT) SetReferralNS(qname string, crrset *CachedRRset) {
	rrcache.referralMu.Lock()
	defer rrcache.referralMu.Unlock()
	rrcache.serverMapMu.Lock()
	if _, ok := rrcache.ServerMap.Get(qname); ok && rrcache.nsExpired(qname) {
		rrcache.forgetDelegationAddrsLocked(qname)
	}
	rrcache.serverMapMu.Unlock()
	rrcache.Set(qname, dns.TypeNS, crrset)
}

// forgetDelegationAddrsLocked is ForgetDelegationAddrs for a caller holding
// serverMapMu.
func (rrcache *RRsetCacheT) forgetDelegationAddrsLocked(zone string) {
	rrcache.dropDelegationAddrsLocked(zone, nil, nil)
}

// dropDelegationAddrsLocked clears addresses of zone's expired delegation.
// live and snap are set by a sweep. The caller holds serverMapMu.
func (rrcache *RRsetCacheT) dropDelegationAddrsLocked(zone string, live map[string]struct{}, snap map[string][]string) {
	servers, ok := rrcache.ServerMap.Get(zone)
	if !ok || rrcache.keepsServerMap(zone) || core.CanonicalizeName(zone) == "." {
		return
	}
	for name, srv := range servers {
		if srv == nil || srv.hasConfiguredAddrs() {
			continue
		}
		if live != nil {
			if _, listed := live[ServerKey(name)]; listed {
				continue
			}
		} else if rrcache.nameserverListedElsewhereLocked(zone, name) {
			continue
		}
		cur := srv.GetAddrs()
		if snap != nil && !slices.Equal(cur, snap[name]) {
			old := map[string]struct{}{}
			for _, a := range snap[name] {
				old[a] = struct{}{}
			}
			keep := cur[:0]
			for _, a := range cur {
				if _, had := old[a]; !had {
					keep = append(keep, a)
				}
			}
			srv.SetAddrs(keep)
			continue
		}
		srv.SetAddrs(nil)
	}
}

// liveNameserversLocked is the nameservers of zones whose delegation has not
// expired. The caller holds serverMapMu.
func (rrcache *RRsetCacheT) liveNameserversLocked() map[string]struct{} {
	live := map[string]struct{}{}
	for item := range rrcache.ServerMap.IterBuffered() {
		if rrcache.nsExpired(item.Key) {
			continue
		}
		for name := range item.Val {
			live[name] = struct{}{}
		}
	}
	return live
}

// nameserverListedElsewhereLocked reports whether a zone other than except,
// whose own delegation has not expired, lists ns. The caller holds serverMapMu.
func (rrcache *RRsetCacheT) nameserverListedElsewhereLocked(except, ns string) bool {
	want := ServerKey(ns)
	except = core.CanonicalizeName(except)
	for item := range rrcache.ServerMap.IterBuffered() {
		if item.Key == except || rrcache.nsExpired(item.Key) {
			continue
		}
		if _, ok := item.Val[want]; ok {
			return true
		}
	}
	return false
}

// nsNames returns the names, as ServerKey spells them, of the servers in
// zone's cached NS RRset. It returns nil when there is none to go by: nothing
// cached, a denial, or an RRset held Bogus, which must not decide who is asked.
func (rrcache *RRsetCacheT) nsNames(zone string) map[string]bool {
	crrset, ok := rrcache.RRsets.Get(rrsetKey(zone, dns.TypeNS)) // no use of it, as in nsExpired
	if !ok || crrset.RRset == nil || crrset.State == ValidationStateBogus {
		return nil
	}
	names := map[string]bool{}
	for _, rr := range crrset.RRset.RRs {
		if ns, ok := rr.(*dns.NS); ok {
			names[ServerKey(ns.Ns)] = true
		}
	}
	if len(names) == 0 {
		return nil
	}
	return names
}

// matchServerMap makes zone's server map list, of the servers that the zone's
// NS RRset, just stored, names, those it listed before and those the cache
// holds an address for. A server the RRset does not name has left the zone
// (#1306); one it names again is back. When that leaves no server with an
// address the whole map goes, and the next query into the zone learns its
// servers from the zone above. The root has none above it, and keeps the map
// it has. A stub's map is configuration (keepsServerMap).
func (rrcache *RRsetCacheT) matchServerMap(zone string) {
	// Deferred first, so it runs after the unlock: it takes serverMapMu.
	defer rrcache.boundAuthServers()
	rrcache.serverMapMu.Lock()
	defer rrcache.serverMapMu.Unlock()
	old, ok := rrcache.ServerMap.Get(zone)
	named := rrcache.nsNames(zone)
	if !ok || named == nil || rrcache.keepsServerMap(zone) {
		return
	}
	matched := make(map[string]*AuthServer, len(named))
	usable := false
	for name := range named {
		server, listed := old[name]
		if !listed {
			server, _ = rrcache.AuthServerMap.Get(name)
		}
		addressed := server != nil && len(server.GetAddrs()) > 0
		if listed || addressed {
			matched[name] = server
		}
		usable = usable || addressed
	}
	switch {
	case maps.Equal(matched, old): // the same servers
	case usable:
		rrcache.storeServerMapLocked(zone, matched)
	case core.CanonicalizeName(zone) != ".":
		rrcache.removeServerMapLocked(zone)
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
		rrcache.remove(key)
	}
	removed := len(keysToRemove)

	if !keepStructural {
		rrcache.forgetZoneStates(domain)
	}

	if !keepStructural && removed > 0 {
		var auxKeys []string
		rrcache.serverMapMu.Lock()
		for item := range rrcache.ServerMap.IterBuffered() {
			if isSubdomainOf(item.Key, domain) && !rrcache.keepsServerMap(item.Key) {
				auxKeys = append(auxKeys, item.Key)
			}
		}
		for _, key := range auxKeys {
			rrcache.removeServerMapLocked(key)
		}
		rrcache.serverMapMu.Unlock()
		rrcache.boundAuthServers()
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
		rrcache.remove(key)
	}

	// Clear non-root ServerMap entries
	var auxKeys []string
	rrcache.serverMapMu.Lock()
	for item := range rrcache.ServerMap.IterBuffered() {
		if dns.CanonicalName(item.Key) != "." && !rrcache.keepsServerMap(item.Key) {
			auxKeys = append(auxKeys, item.Key)
		}
	}
	for _, key := range auxKeys {
		rrcache.removeServerMapLocked(key)
	}
	rrcache.serverMapMu.Unlock()
	rrcache.boundAuthServers()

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
	var keys []string
	for item := range rrcache.ZoneMap.IterBuffered() {
		if isSubdomainOf(item.Key, domain) && !rrcache.hasTrustAnchor(item.Key) {
			keys = append(keys, item.Key)
		}
	}
	for _, key := range keys {
		rrcache.ZoneMap.Remove(key)
	}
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
		// shared AuthServerMap one: the setters below (SetAddrs/InstallSignal/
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
		// The configured addresses as the server holds them: bare, an
		// address in brackets without them, and none that carries a port
		// (bareAddr). They are the one place an address reaches a server
		// as the operator wrote it rather than as an A or AAAA record
		// renders it. The configuration cannot give a stub server a port
		// of its own: an address written as ip:port, which was dialed at
		// that port before #1203, is left out.
		addrs, refused := bareAddrs(server.Addrs)
		for _, a := range refused {
			rrcache.Logger.Printf("AddStub: zone %s server %s: WARNING: address %q carries a port and is left out: addrs are bare IPs, and the configuration cannot give a stub server a port of its own", zone, server.Name, a)
		}
		switch kept := rrcache.families.filter(addrs); {
		case len(addrs) == 0 && len(refused) > 0:
			rrcache.Logger.Printf("AddStub: zone %s server %s: WARNING: no configured address is a bare IP; the server cannot be queried", zone, server.Name)
		case len(kept) == 0 && len(addrs) > 0:
			rrcache.Logger.Printf("AddStub: zone %s server %s: WARNING: every configured address is of an address family not in use; the server cannot be queried (imrengine.outbound-address-families)", zone, server.Name)
		case len(kept) < len(addrs):
			rrcache.Logger.Printf("AddStub: zone %s server %s: addresses of an address family not in use are left out (imrengine.outbound-address-families)", zone, server.Name)
		}
		// Override defaults with config values
		tmpauthserver.SetAddrs(addrs)
		tmpauthserver.SetConfiguredAddrs(addrs)
		tmpauthserver.ForceSetSrc("stub")
		tmpauthserver.PromoteConnMode(server.ConnMode)
		tmpauthserver.InstallSignal(nil, BuildSignal(rrcache.stubSignal(server)))
		authservers[ServerKey(server.Name)] = tmpauthserver
	}
	if rrcache.Debug {
		rrcache.DebugLog().Printf("rrcache: Adding stubs for zone %s to cache", zone)
	}
	rrcache.serverMapMu.Lock()
	rrcache.storeServerMapLocked(zone, authservers)
	rrcache.stubZones.Set(zone, struct{}{})
	rrcache.serverMapMu.Unlock()
	rrcache.boundAuthServers() // the servers a learned map listed may go
	return nil
}

// stubSignal is the signal a stub's configuration gives its server: its
// transport string, read as an operator's (ParseSignalString). A stub
// configured without one holds do53 at 100 and no configured signal, which a
// received one may replace; one whose transport string does not parse holds
// the default signal.
func (rrcache *RRsetCacheT) stubSignal(server *AuthServer) SignalSpec {
	if server.TransportSignal == "" {
		return SignalSpec{List: []core.Transport{core.TransportDo53}}
	}
	spec, unknown, err := ParseSignalString(SignalSourceConfig, server.TransportSignal)
	if err != nil {
		rrcache.Logger.Printf("AddStub: invalid transport string for %s: %q: %v", server.Name, server.TransportSignal, err)
		return SignalSpec{}
	}
	for _, k := range unknown {
		rrcache.Logger.Printf("AddStub: unknown transport %q for %s", k, server.Name)
	}
	return spec
}

// RemoveStub drops a stub zone's server map and the record that it is a stub,
// for a stub the configuration no longer has. Ordinary iteration re-learns the
// zone's servers from a referral on the next query into it. The servers the
// map lets go count toward the auth-server slots' next sweep, and RemoveStub
// runs that sweep if they made it due (releaseListingsLocked), as every
// other writer of the zones' maps does.
func (rrcache *RRsetCacheT) RemoveStub(zone string) {
	rrcache.serverMapMu.Lock()
	rrcache.removeServerMapLocked(zone)
	rrcache.stubZones.Remove(zone)
	rrcache.serverMapMu.Unlock()
	rrcache.boundAuthServers()
}

// AddServers merges sm into zone's server map. A server that the zone's NS
// RRset does not name stays out (nsNames): sm can be a query's copy of the
// map, taken before the RRset was replaced. A stub's map is left as configured
// (keepsServerMap): servers learned from a referral or a lookup do not join
// it.
func (rrcache *RRsetCacheT) AddServers(zone string, sm map[string]*AuthServer) error {
	// Deferred first, so it runs after the unlock: it takes serverMapMu.
	defer rrcache.boundAuthServers()
	rrcache.referralMu.Lock()
	defer rrcache.referralMu.Unlock()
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

	named := rrcache.nsNames(zone)
	for name, server := range sm {
		if named != nil && !named[ServerKey(name)] {
			continue
		}
		// Always assign the shared instance to this zone's map
		serverMap[ServerKey(name)] = rrcache.sharedServerLocked(name, server)
	}
	if rrcache.Debug {
		rrcache.DebugLog().Printf("rrcache: Adding servers for zone %s to cache", zone)
	}
	rrcache.storeServerMapLocked(zone, serverMap)
	return nil
}

// sharedServerLocked returns the instance AuthServerMap holds for name, made
// if there is none, with what server knows merged into it when server is
// another instance: one the caller made, or one evicted since the caller took
// it, from AuthServerMap or from a copy of a zone's map (authserver_slots.go).
// The caller holds serverMapMu and stores the result in a zone's map before
// it lets go.
func (rrcache *RRsetCacheT) sharedServerLocked(name string, server *AuthServer) *AuthServer {
	// Ensure we use a shared AuthServer instance across all zones
	sharedServer, _ := rrcache.getOrCreateAuthServer(name)

	// Merge data from the input server into the shared instance using
	// thread-safe accessors on both sides. The resolver passes the shared
	// instance itself, which has nothing to merge, unless it was evicted
	// while the caller held it: then what was put on it since, glue and a
	// transport signal from a referral's Additional section, must not be
	// lost.
	if server != nil && server != sharedServer {
		for _, addr := range server.GetAddrs() {
			sharedServer.AddAddr(addr)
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
		// A received signal goes whole (InstallSignal), and only onto a
		// shared instance that holds none: one it holds came from a lookup
		// of its own, and stays. A stub's configured signal stays with the
		// stub's private instance.
		if sig := server.Signal(); sig.Received != nil && !sig.Configured() {
			sharedServer.InstallSignal(func(held *ServerSignal) bool { return held.Received == nil }, sig)
		}
		sharedServer.laterExpire(server.GetExpire())
	}
	return sharedServer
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
// Creating one may evict others that no zone lists, to keep the map within the auth-server
// slots (authserver_slots.go); never one handed out within the auth-server hold, so never the
// one returned before the caller has stored it in a zone's map.
func (rrcache *RRsetCacheT) GetOrCreateAuthServer(nsname string) *AuthServer {
	as, created := rrcache.getOrCreateAuthServer(nsname)
	if created {
		rrcache.boundAuthServers()
	}
	return as
}

// getOrCreateAuthServer is GetOrCreateAuthServer without the eviction, for a
// caller holding serverMapMu, and reports whether it made the instance.
func (rrcache *RRsetCacheT) getOrCreateAuthServer(nsname string) (*AuthServer, bool) {
	var newServer *AuthServer
	for {
		// Try to get existing instance from global map (O(1) lookup)
		if existing, ok := rrcache.AuthServerMap.Get(nsname); ok {
			if testHookAuthServerFound != nil {
				testHookAuthServerFound(nsname)
			}
			rrcache.touch(existing)
			// A sweep that read it as idle before the touch may have
			// removed it since; one that removes it after reads the touch
			// under the name's lock (evictAuthServers). So it is handed
			// out only if the registry still holds it now.
			if again, ok := rrcache.AuthServerMap.Get(nsname); ok && again == existing {
				return existing, false
			}
			continue
		}

		// No instance exists - create a new one
		if newServer == nil {
			if newServer = NewAuthServer(nsname); newServer == nil {
				return nil, false
			}
			newServer.families = rrcache.families
		}
		rrcache.touch(newServer)

		// Store it in the global map (use SetIfAbsent to handle race conditions)
		if rrcache.AuthServerMap.SetIfAbsent(nsname, newServer) {
			// We successfully added the new server
			return newServer, true
		}
		// Another goroutine created it between our Get and SetIfAbsent: get
		// that one, or, if it has been evicted since, try again.
	}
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
		rrcache.Logger.Printf("seedFromHints: no root-hints config provided, using compiled-in root hints")
		data = []byte(CompiledInRootHints)
		source = "compiled-in"
	} else {
		// Verify root hints file exists
		if _, err := os.Stat(hintsfile); err != nil {
			return nil, fmt.Errorf("Root hints file %s not found: %v", hintsfile, err)
		}

		rrcache.Logger.Printf("seedFromHints: reading root hints from file %s", hintsfile)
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
			// the glue below. Nothing is evicted while the hints are read
			// (getOrCreateAuthServer): that waits until the root's map is
			// stored.
			server, _ := rrcache.getOrCreateAuthServer(nsname)
			server.SetSrc("hint")
			server.SetTransportsIfNone([]core.Transport{core.TransportDo53})
			authMap[nsname] = server
			rootns = append(rootns, nsname)
			if rrcache.Debug {
				rrcache.Logger.Printf("seedFromHints: adding server for root: name %q: src %s, transports %v",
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
				tmpsrv.AddAddr(rr.(*dns.A).A.String())
			case dns.TypeAAAA:
				tmpsrv.AddAddr(rr.(*dns.AAAA).AAAA.String())
			}
		}
		authMap[name] = tmpsrv
		if rrcache.Debug {
			rrcache.Logger.Printf("seedFromHints: adding addrs to server for root: name %q: addrs %v", name, tmpsrv.GetAddrs())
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
		// The root's map lists the instances AuthServerMap holds: a server
		// taken out of it above, outside the lock, may have been evicted
		// since (authserver_slots.go).
		for name, server := range authMap {
			authMap[name] = rrcache.sharedServerLocked(name, server)
		}
		rrcache.storeServerMapLocked(".", authMap)
	}
	rrcache.serverMapMu.Unlock()
	rrcache.boundAuthServers()

	if rrcache.Debug {
		rrcache.Logger.Printf("*** RRsetCache: seeded root hints from %s: %v", source, rootns)
	}
	return authMap, nil
}

// SeedFromHints seeds the cache from the root hints, and returns a COPY of the
// root server map it publishes under ".", for the live ". NS" query that
// priming sends next. With a configured "." stub nothing is published under
// ".": the stub keeps its servers (keepsServerMap), and the copy returned is
// of the hints' servers, which the priming query asks. It is not the root
// delegation that lookups use. The query writes into the server map it is given
// (resolved NS addresses in, expired entries out); handed the stored map, it
// would edit the published root delegation in place -- the one thing the
// ServerMap invariant forbids, at the one moment every later lookup depends
// on. What the query legitimately learns still reaches the cache, through
// AddServers, which copies before it stores. The cache is not marked primed:
// the resolver does that once the query has succeeded (SetPrimed).
func (rrcache *RRsetCacheT) SeedFromHints(hintsfile string) (map[string]*AuthServer, error) {
	authMap, err := rrcache.seedFromHints(hintsfile)
	if err != nil {
		return nil, err
	}
	servers := make(map[string]*AuthServer, len(authMap))
	for name, server := range authMap {
		servers[name] = server
	}
	return servers, nil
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
// underneath the cache. Like FindClosestKnownZone it passes over a zone whose
// NS RRset has expired (nsExpired).
func (rrcache *RRsetCacheT) ServerMapCopy(zone string) (map[string]*AuthServer, bool) {
	stored, ok := rrcache.ServerMap.Get(zone)
	if !ok || rrcache.nsExpired(zone) {
		return nil, false
	}
	rrcache.usedZone(zone)
	cp := make(map[string]*AuthServer, len(stored))
	for k, v := range stored {
		cp[k] = v
	}
	return cp, true
}

// usedZone marks the zone's NS RRset as used. The zone's queries go by its
// server map, which goes when that RRset is evicted, and need not read it.
func (rrcache *RRsetCacheT) usedZone(zone string) {
	if ns, ok := rrcache.RRsets.Get(rrsetKey(zone, dns.TypeNS)); ok {
		ns.slot.use()
	}
}

// FindClosestKnownZone returns the closest zone at or above qname that the
// cache has a server map for, with a copy of that map. A zone whose NS RRset
// has expired is passed over, for the zone above it to refer to it again
// (nsExpired).
func (rrcache *RRsetCacheT) FindClosestKnownZone(qname string) (string, map[string]*AuthServer, error) {
	var bestmatch string
	// var servers []string
	var servers map[string]*AuthServer
	if rrcache.Debug {
		rrcache.Logger.Printf("FindClosestKnownZone: checking qname %q against %d zones with data in cache", qname, rrcache.ServerMap.Count())
	}

	// From qname up to the root, a label at a time. Not a walk through the
	// zones known: this runs for every query sent, and there may be 100,000.
	for z := dns.Fqdn(qname); ; {
		if ss, ok := rrcache.ServerMap.Get(z); ok && !rrcache.nsExpired(z) {
			bestmatch, servers = core.CanonicalizeName(z), ss
			rrcache.usedZone(z)
			break
		}
		if z == "." {
			break
		}
		next, end := dns.NextLabel(z, 0)
		if z = z[next:]; end {
			z = "."
		}
	}

	// Return a shallow copy of the map so concurrent callers don't race
	// on writes (e.g. expandServerMapWithMissingNS adding resolved NS addresses).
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

// MarkRRsetBogus records that rrset, the records cached for <qname, qtype>,
// validated Bogus, and returns the EDE that goes with that: the one the
// DNSKEY RRset of rrset's signer carries (lookupDnskeyEDE), if any. judged
// is the cache entry the verdict was reached on, as the caller read it
// before it began to validate, or nil when it had none. The entry is
// marked only while judged is still the one cached, or, with judged nil,
// while nothing is cached (markJudged): an entry another query stored
// while rrset was being judged is newer than the verdict and is left
// alone. A judged that does not hold rrset is not the entry the verdict
// was reached on, and nothing is written.
func (rrcache *RRsetCacheT) MarkRRsetBogus(qname string, qtype uint16, rrset *core.RRset, judged *CachedRRset, dnssecOK bool) (uint16, string) {
	return rrcache.markRRsetBogus(qname, qtype, rrset, judged, dnssecOK, 0, "")
}

// markRRsetBogus is MarkRRsetBogus with an EDE the caller gives. A caller's
// EDE wins over the one lookupDnskeyEDE would find, and is stored in the same
// write as the Bogus state. Stamped on afterwards, with a Get and a Set of its
// own, it could land on an entry another writer had stored in between, or put
// the older copy back over one.
func (rrcache *RRsetCacheT) markRRsetBogus(qname string, qtype uint16, rrset *core.RRset, judged *CachedRRset, dnssecOK bool,
	edeCode uint16, edeText string) (uint16, string) {
	if rrcache == nil || qname == "" {
		return 0, ""
	}
	if edeCode == 0 && dnssecOK {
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
	// The verdict is on rrset, and judged must hold it (HoldsRRset): the
	// same records and signatures, whatever their TTLs, in rrset itself or
	// in a copy. An entry that holds other records is not the one the
	// verdict was reached on: the caller read it after rrset was fetched,
	// and another query had cached newer records in between (#1235). They
	// are left alone. Nor is such an entry taken for none: judged nil lets
	// the mark be stored once nothing is cached. The check is made on
	// judged, outside the lock, and that is enough because markJudged
	// writes only while the stored entry has judged's RRset (stillJudged
	// compares the pointer), so the entry written then holds rrset too.
	// Were stillJudged to compare records by value instead, this would
	// have to move under the lock.
	if judged != nil && rrset != nil && !rrcache.HoldsRRset(judged, rrset) {
		if rrcache.Debug {
			rrcache.DebugLog().Printf("RRsetCache: %s %s held other records than the ones judged; not marked bogus",
				qname, dns.TypeToString[qtype])
		}
		return edeCode, edeText
	}
	var records *core.RRset
	if rrset != nil {
		records = rrset.Clone()
	}
	// One conditional write (markJudged, #1235): the entry is marked only
	// while it is still the one the caller judged, so an entry another
	// writer stored while rrset was being judged is never put back to the
	// older records marked Bogus. In the same write it keeps the expiry it
	// had, when that is earlier than the one its TTLs would give it now.
	// Marking an entry bogus must not extend its life: Set recomputes the
	// expiry from the TTLs, so a stale DNSKEY RRset re-marked on every
	// failed validation was never let go, and a child that had re-keyed kept
	// being checked against its old keys for as long as anything kept asking
	// (#694).
	marked := rrcache.markJudged(qname, qtype, judged, func(e *CachedRRset) {
		e.State = ValidationStateBogus
		if edeCode != 0 {
			e.EDECode, e.EDEText = edeCode, edeText
		}
		if records != nil {
			e.RRset = records
		}
	})
	if !marked && rrcache.Debug {
		rrcache.DebugLog().Printf("RRsetCache: %s %s changed since it was judged; not marked bogus",
			qname, dns.TypeToString[qtype])
	}
	return edeCode, edeText
}

// SetVerdict changes the validation state, the EDE, and whether the signer's
// keys are what failed (CachedRRset.SignerKeysBogus, set only on a Bogus
// state), of the cached entry judged was read from. A revalidated denial
// whose signer's keys fail is stored with it, as handleNegative stores one it
// takes so. A verdict changed on every serve must not extend the
// entry's life (see MarkRRsetBogus). It may shorten it: an entry the verdict
// makes Secure lives no longer than its signatures allow, as it would had it
// been Secure when it was stored (entryLifetime, signature_lifetime.go). The
// lifetime is computed from the time the entry was stored, never moved later,
// and written back into judged as well, so an answer built from it is served
// with what is left of it.
//
// The verdict is stored only while that entry is still the one cached: the
// same records, the same expiry and the state judged had (stillJudged).
// Validation can take a while, and another query may have replaced the entry
// meanwhile; a verdict reached for one entry is never written onto another.
// It reports whether the verdict was stored.
func (rrcache *RRsetCacheT) SetVerdict(judged *CachedRRset, state ValidationState, edeCode uint16, edeText string, signerKeysBogus bool) bool {
	if judged == nil {
		return false
	}
	var shortened *CachedRRset
	stored := rrcache.RRsets.UpdateIf(rrsetKey(judged.Name, judged.RRtype), func(stored CachedRRset) (CachedRRset, bool) {
		if !stillJudged(&stored, judged) {
			return stored, false
		}
		stored.State, stored.EDECode, stored.EDEText = state, edeCode, edeText
		stored.SignerKeysBogus = state == ValidationStateBogus && signerKeysBogus
		if stored.RRset != nil && len(stored.RRset.RRs) > 0 {
			storedAt := stored.Expiration.Add(-time.Duration(stored.Ttl) * time.Second)
			ttl, exp := entryLifetime(&stored, judged.RRtype, storedAt, GetTTLLimits(), ttlBounded(stored.Context))
			if exp.Before(stored.Expiration) {
				stored.Ttl, stored.Expiration = ttl, exp
				stored.slot.version++
				shortened = &stored
			}
		}
		judged.Ttl, judged.Expiration = stored.Ttl, stored.Expiration
		return stored, true
	})
	if shortened != nil {
		rrcache.account(shortened)
	}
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
		// The signer's DNSKEY RRset carries the EDE its validation failed
		// with (like "No DNSKEY matches DS"), whatever state its DS is in.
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
