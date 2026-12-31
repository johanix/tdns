/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package cache

import (
	"sort"
	"time"

	core "github.com/johanix/tdns/v2/core"
)

// The auth-server slots (imrengine.tuning.auth-server-slots, tdns#1233): a
// bound on AuthServerMap, which kept an instance for every nameserver name the
// resolver had ever met, with its addresses, signal, backoffs and transport
// counters.
//
// The slots count the instances that no zone's ServerMap lists. Once there
// are more of those than the slots, the least recently used of them are
// evicted, down to seven eighths of the slots. A sweep reads every zone's map,
// so it does not run on every change that can add an unlisted instance: a
// new name, and a server that a zone's map stops listing, as when the map
// goes with the zone's NS RRset (releaseListingsLocked). It runs once the
// changes since the last sweep may have taken the unlisted instances over
// the slots, and no sooner than an eighth of the slots' worth of them,
// whatever the last sweep could evict (sweepDue). Counting new names alone
// did not bound them: the listed instances take no slot, so once their
// zones' maps went, nothing evicted them until as many new names again had
// come, and a resolver that had met all its nameservers kept every one.
//
// An instance that a zone's ServerMap lists is never evicted, and takes no
// slot. Queries into the zone reach it through that map (FindClosestKnownZone,
// ServerMapCopy), not through GetOrCreateAuthServer, so evicting it would
// leave the zone listing an instance the registry no longer knows, and the
// next GetOrCreateAuthServer for the name would make a second one: two
// instances for one name, each with addresses, backoffs, RTTs, signal and
// counters of its own. For the same reason, when GetOrCreateAuthServer last
// handed out a listed instance says nothing about its use: zone maps hand it
// out without asking, and the busiest servers, the root's and the TLDs', are
// listed ones. A listed instance lives as long as the zone's map does, and
// that goes with the zone's NS RRset, so the RRset cache bounds them. When a
// zone's map lets an instance go, that is its last use: one a zone listed
// until then is not the first to be evicted.
//
// An unlisted instance is reached only through GetOrCreateAuthServer, so when
// it last handed one out is when it was last used. A caller that takes one
// from it to store in a zone's map holds it unlisted until the store: a
// referral's servers while the referral's glue and transport signals are put
// on them (ParseAdditionalForNSAddrs in imr), a nameserver's while its
// addresses are looked up (nsLookup, and the walks that wait for one).
// Evicting it then would lose what was put on it. So an instance handed out
// within the auth-server hold is never evicted (SetAuthServerHold): the
// resolver sets the hold to twice its query budget, the limit on an address
// lookup. Names first met within the hold may take the map over the slots
// for that long, and until the next sweep. A sweep reads which instances are
// idle before it removes them, and GetOrCreateAuthServer does not take
// serverMapMu, so an instance can be handed out in between: the sweep checks
// the hold again as it removes each instance, and GetOrCreateAuthServer hands
// out an instance it found only if the registry still holds it once it is
// marked handed out (getOrCreateAuthServer).
//
// A query can still hold an instance when it is evicted: one it took from a
// copy of a zone's map, when the zone's map has gone since. That is not
// prevented, and costs little. What it counts afterwards goes into the
// evicted total (retire), so no count is lost. A store into a zone's map
// (AddServers, the root hints' store) lists the registry's instance, never an
// evicted one, and merges into it the held one's addresses, its received
// signal when the registry's holds none, and its expiry when later
// (sharedServerLocked): what a referral put on it is kept. What the query
// learns on it otherwise, backoffs, round-trip times and a signal in a
// response, is lost until the server's next response or lookup brings it
// again.
//
// An evicted instance's counters are folded into one total, as the client
// counters fold an evicted client's (imr_client_stats.go), and "imr stats
// auth-transports" shows that total. Their latest fails are kept in one list of
// at most MaxEvictedFails: a server that never answers is little used, so it is
// soon evicted, and its fails are the ones worth reading.

// DefaultAuthServerSlots is imrengine.tuning.auth-server-slots when unset.
const DefaultAuthServerSlots = 512

// DefaultAuthServerHold is a new cache's auth-server hold: twice the
// resolver's default query budget, as the resolver sets it.
const DefaultAuthServerHold = 16 * time.Second

// authServerEpoch is what an instance's handedOut is measured from, on the
// monotonic clock: a step of the wall clock or a test clock (clock.go) does
// not move the hold.
var authServerEpoch = time.Now()

// SetAuthServerSlots sets how many instances that no zone lists AuthServerMap
// holds before it evicts the least recently used of them; n <= 0 is
// DefaultAuthServerSlots. It does not evict at once: the next instance made
// does.
func (rrcache *RRsetCacheT) SetAuthServerSlots(n int) {
	rrcache.authServerSlots.Store(int64(n))
}

// AuthServerSlots is the number SetAuthServerSlots set, or the default.
func (rrcache *RRsetCacheT) AuthServerSlots() int {
	if n := rrcache.authServerSlots.Load(); n > 0 {
		return int(n)
	}
	return DefaultAuthServerSlots
}

// SetAuthServerHold sets how long after GetOrCreateAuthServer last handed an
// instance out it is kept whatever the slots say: at least as long as a
// caller holds one it took from there before it stores it in a zone's map.
// d <= 0 keeps none that way.
func (rrcache *RRsetCacheT) SetAuthServerHold(d time.Duration) {
	rrcache.authServerHold.Store(int64(max(d, 0)))
}

// AuthServerHold is the hold SetAuthServerHold set.
func (rrcache *RRsetCacheT) AuthServerHold() time.Duration {
	return time.Duration(rrcache.authServerHold.Load())
}

// touch records that the instance was handed out now: on the cache's use
// clock, which orders the evictions, and as elapsed time, which the hold is
// measured on.
func (rrcache *RRsetCacheT) touch(as *AuthServer) {
	if as != nil {
		as.lastUse.Store(rrcache.authServerUse.Add(1))
		as.handedOut.Store(int64(time.Since(authServerEpoch)))
	}
}

// boundAuthServers evicts, once more instances that no zone's ServerMap lists
// are held than the slots, the least recently used of them
// (evictAuthServers), and folds their counters into the evicted total. The
// caller must hold neither serverMapMu nor statsMu.
func (rrcache *RRsetCacheT) boundAuthServers() {
	slots := rrcache.AuthServerSlots()
	if !rrcache.sweepDue(slots) {
		return
	}
	// Folded once serverMapMu is let go. AuthServerStats holds statsMu
	// while it reads every instance, and a fold under serverMapMu would make
	// every store into a zone's map wait for that. An instance removed is in
	// neither map by now, and no store lists it again (sharedServerLocked):
	// a report in between shows its counts in the next one.
	for _, as := range rrcache.evictAuthServers(slots) {
		rrcache.foldEvicted(as)
	}
}

// evictAuthServers removes from AuthServerMap, once more instances that no
// zone's ServerMap lists are held than the slots, the least recently used of
// them, down to seven eighths of the slots, and returns them. One handed out
// within the hold stays.
//
// It holds serverMapMu, which every writer that adds an instance to a zone's
// map holds from taking the instance out of AuthServerMap until it is stored
// (AddServers, seedFromHints): so an instance found unlisted here cannot be
// stored in a map before it is gone, and one stored after it is gone is a new
// instance the store made.
func (rrcache *RRsetCacheT) evictAuthServers(slots int) []*AuthServer {
	rrcache.serverMapMu.Lock()
	defer rrcache.serverMapMu.Unlock()
	if !rrcache.sweepDue(slots) {
		return nil
	}
	rrcache.authServerSweeps.Add(1)

	listed := map[*AuthServer]bool{}
	live := rrcache.liveNameserversLocked()
	type expiredMap struct {
		zone string
		snap map[string][]string
	}
	var expired []expiredMap
	for item := range rrcache.ServerMap.IterBuffered() {
		// The map of a zone whose NS RRset has expired is not used, and
		// nothing may ask for that RRset again (#1263): it goes here.
		if rrcache.nsExpired(item.Key) {
			snap := make(map[string][]string, len(item.Val))
			for name, as := range item.Val {
				if as != nil {
					snap[name] = as.GetAddrs()
				}
			}
			expired = append(expired, expiredMap{item.Key, snap})
			continue
		}
		for _, as := range item.Val {
			listed[as] = true
		}
	}
	if testHookExpiredDelegationSweep != nil {
		testHookExpiredDelegationSweep()
	}
	for _, z := range expired {
		if !rrcache.nsExpired(z.zone) {
			if sm, ok := rrcache.ServerMap.Get(z.zone); ok {
				for _, as := range sm {
					listed[as] = true
				}
			}
			continue
		}
		rrcache.dropDelegationAddrsLocked(z.zone, live, z.snap)
		rrcache.removeServerMapLocked(z.zone)
	}
	type candidate struct {
		name string
		as   *AuthServer
		use  uint64
	}
	var idle []candidate
	held, unlisted := 0, 0
	hold := int64(rrcache.AuthServerHold())
	now := int64(time.Since(authServerEpoch))
	for item := range rrcache.AuthServerMap.IterBuffered() {
		as := item.Val
		if as == nil {
			continue
		}
		held++
		if listed[as] {
			continue
		}
		unlisted++
		if withinHold(as, now, hold) {
			continue // a caller may hold it still, to store it in a zone's map
		}
		idle = append(idle, candidate{name: item.Key, as: as, use: as.lastUse.Load()})
	}
	if testHookAuthServerSweepScanned != nil {
		testHookAuthServerSweepScanned()
	}

	low := slots - slots/8
	var evicted []*AuthServer
	if unlisted > slots {
		sort.Slice(idle, func(i, j int) bool { return idle[i].use < idle[j].use })
		for _, c := range idle {
			if unlisted <= low {
				break
			}
			// Only a sweep removes an instance, and it holds serverMapMu;
			// but the name must still hold this very instance, and it must
			// not have been handed out since the scan: deciding and removing
			// under the name's lock, which getOrCreateAuthServer reads the
			// instance under again once it has marked it handed out.
			if !rrcache.AuthServerMap.RemoveIf(c.name, func(stored *AuthServer) bool {
				return stored == c.as && !withinHold(stored, int64(time.Since(authServerEpoch)), hold)
			}) {
				continue
			}
			held--
			unlisted--
			evicted = append(evicted, c.as)
		}
	}
	// The next sweep once the unlisted instances may have gone over the
	// slots again, and not before another eighth of them in new names and
	// released listings (sweepDue): a sweep that could not get down to seven
	// eighths, the rest being listed or within the hold, is not repeated for
	// every new name. A sweep reads every zone's map: the more instances are
	// left, the more must have changed for the next one.
	step := max(slots/8, held/16-slots, 1)
	rrcache.authServerSweepAt.Store(int64(held + max(slots-unlisted, step)))
	rrcache.authServerReleased.Store(0)
	if rrcache.Debug {
		rrcache.DebugLog().Printf("boundAuthServers: %d auth servers held, %d of them listed by a zone; %d unlisted (%d slots), %d evicted",
			held, held-unlisted, unlisted, slots, len(evicted))
	}
	return evicted
}

// sweepDue reports whether a sweep is due: whether the instances made and the
// listings released (releaseListingsLocked) since the last sweep may have
// taken the instances that no zone lists over the slots, and are at least an
// eighth of the slots, or more when very many are held. Each adds at most one
// unlisted instance, and the last sweep set authServerSweepAt to the instances
// it left plus the room the unlisted ones had then, or that least number if
// more.
func (rrcache *RRsetCacheT) sweepDue(slots int) bool {
	grown := rrcache.AuthServerMap.Count() + int(rrcache.authServerReleased.Load())
	return grown > max(slots, int(rrcache.authServerSweepAt.Load()))
}

// withinHold reports whether as was handed out less than hold before now,
// both measured from authServerEpoch.
func withinHold(as *AuthServer, now, hold int64) bool {
	return now-as.handedOut.Load() < hold
}

// releaseListingsLocked counts toward the next sweep (sweepDue) each server
// that old, a zone's map, lists and next, the map that replaces it (nil when
// it goes), does not list under the same name: each may now be listed by no
// zone. It counts each as used now, too: a zone's map hands its servers out
// without GetOrCreateAuthServer, so one a zone listed until now would
// otherwise look idle since the referral that brought it, and be evicted
// first. The caller holds serverMapMu, as every writer of ServerMap does
// (removeServerMapLocked, storeServerMapLocked), and calls boundAuthServers
// once it has let go of it: the count can make the sweep due, which would
// otherwise wait for the next writer or new name. The writers are
// Get on an NS RRset's expiry, forgetServerMapWithoutNS, matchServerMap,
// FlushDomain, FlushAll, AddServers, AddStub, RemoveStub and seeding the root
// from the hints, and every one of them does. A stub's map lists instances of
// its own, which AuthServerMap does not hold (AddStub): they are counted all
// the same, which brings the next sweep forward by no more than the stub's
// servers.
func (rrcache *RRsetCacheT) releaseListingsLocked(old, next map[string]*AuthServer) {
	released := 0
	for key, as := range old {
		if as == nil || next[key] == as {
			continue
		}
		as.lastUse.Store(rrcache.authServerUse.Add(1))
		released++
	}
	if released > 0 {
		rrcache.authServerReleased.Add(int64(released))
	}
}

// removeServerMapLocked removes zone's server map, for a caller holding
// serverMapMu, and counts the servers it listed toward the next sweep
// (releaseListingsLocked).
func (rrcache *RRsetCacheT) removeServerMapLocked(zone string) {
	if old, ok := rrcache.ServerMap.Get(zone); ok {
		rrcache.ServerMap.Remove(zone)
		rrcache.releaseListingsLocked(old, nil)
	}
}

// storeServerMapLocked stores sm as zone's server map, for a caller holding
// serverMapMu, and counts the servers the map it replaces listed and sm does
// not toward the next sweep (releaseListingsLocked).
func (rrcache *RRsetCacheT) storeServerMapLocked(zone string, sm map[string]*AuthServer) {
	old, _ := rrcache.ServerMap.Get(zone)
	rrcache.ServerMap.Set(zone, sm)
	rrcache.releaseListingsLocked(old, sm)
}

// testHookAuthServerSweepScanned, when set, runs in evictAuthServers once the
// sweep has read which unlisted instances are idle, before it removes any: a
// test hands one of them out there, as a query can.
var testHookAuthServerSweepScanned func()

var testHookExpiredDelegationSweep func()

// testHookAuthServerFound, when set, runs in getOrCreateAuthServer between
// finding the instance for name and marking it handed out: a test runs a
// sweep there, as another goroutine can.
var testHookAuthServerFound func(name string)

// foldEvicted folds the counters of as, just evicted, into the evicted
// instances' total, and counts it.
func (rrcache *RRsetCacheT) foldEvicted(as *AuthServer) {
	rrcache.statsMu.Lock()
	defer rrcache.statsMu.Unlock()
	rrcache.evictedServers++
	rrcache.evicted.addTransportStats(as.Name, as.retire(rrcache.evicted))
}

// retire takes the instance's counters, as TakeTransportStats does, and sends
// what it counts from now on to into: a query that still holds the instance
// counts there instead. Both in one step under the lock, so that every count
// lands in exactly one of the two.
func (as *AuthServer) retire(into *AuthServer) TransportStats {
	as.mu.Lock()
	defer as.mu.Unlock()
	ts := as.takeTransportStatsLocked()
	as.foldedInto = into
	return ts
}

// addTransportStats adds ts, what the evicted instance server counted, into
// the instance's counters; a LastUsed time replaces an earlier one. The fails
// go to the evicted servers' list, in the same step as their counts.
func (as *AuthServer) addTransportStats(server string, ts TransportStats) {
	if as == nil {
		return
	}
	as.mu.Lock()
	defer as.mu.Unlock()
	add := func(dst *map[core.Transport]uint64, src map[core.Transport]uint64) {
		for t, n := range src {
			if *dst == nil {
				*dst = make(map[core.Transport]uint64)
			}
			(*dst)[t] += n
		}
	}
	add(&as.TransportCounters, ts.Attempted)
	add(&as.UsedCounters, ts.Used)
	for c := range ts.UsedByClass {
		add(&as.UsedByClass[c], ts.UsedByClass[c])
	}
	add(&as.FailedCounters, ts.Failed)
	as.addEvictedFailsLocked(server, ts.Fails)
	add(&as.RedirectedCounters, ts.Redirected)
	for t, at := range ts.LastUsed {
		if as.LastUsed == nil {
			as.LastUsed = make(map[core.Transport]time.Time)
		}
		if at.After(as.LastUsed[t]) {
			as.LastUsed[t] = at
		}
	}
	as.TruncatedCount += ts.Truncated
	for c := range ts.H3UsedByClass {
		as.H3UsedByClass[c] += ts.H3UsedByClass[c]
	}
	as.H3FailedCount += ts.H3Failed
	as.IgnoredRedirects += ts.IgnoredRedirects
}

// laterExpire sets the instance's expiry to t when t is later, or when it has
// none, and t is set. Thread-safe.
func (as *AuthServer) laterExpire(t time.Time) {
	if as == nil || t.IsZero() {
		return
	}
	as.mu.Lock()
	defer as.mu.Unlock()
	if as.Expire.IsZero() || t.After(as.Expire) {
		as.Expire = t
	}
}
