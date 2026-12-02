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
// An instance that a zone's ServerMap lists is never evicted. Queries into the
// zone reach it through that map (FindClosestKnownZone, ServerMapCopy), not
// through GetOrCreateAuthServer, so evicting it would leave the zone listing
// an instance the registry no longer knows, and the next GetOrCreateAuthServer
// for the name would make a second one: two instances for one name, each with
// addresses, backoffs, RTTs, signal and counters of its own, and the zone's
// shown as a separate row by "imr stats auth-transports". For the same reason,
// when GetOrCreateAuthServer last handed out a listed instance says nothing
// about its use: zone maps hand it out without asking, and the busiest
// servers, the root's and the TLDs', are listed ones. A listed instance lives
// as long as the zone's map does, and that goes with the zone's NS RRset.
//
// What the slots bound is the rest: instances that no zone lists any more,
// once the map holds more than the slots. Those are reached only through
// GetOrCreateAuthServer, so when it last handed one out is when it was last
// used, and the least recently used go first. They go an eighth of the slots
// at a time (to seven eighths of them), so that the zone maps are read once
// per that many new names, not once per name. If the listed instances alone
// fill the slots, the map stays over them until their zones' maps go: a sweep
// that cannot get under the slots is not repeated until the map has grown by
// another eighth.
//
// An evicted instance's counters are folded into one total, as the client
// counters fold an evicted client's (imr_client_stats.go), and "imr stats
// auth-transports" shows that total. A query or an address lookup may still
// hold the instance when it goes. That is harmless: what it counts afterwards
// goes into the total too (retire), so no count is lost; the addresses it
// learns are merged into the registry's instance when the zone's map is
// stored (AddServers); and a query takes the signal the cache holds for
// whatever instance it holds (startSignalWaits in imr). What it learns of
// backoff and round-trip times is lost, which costs at most a retry.

// DefaultAuthServerSlots is imrengine.tuning.auth-server-slots when unset.
const DefaultAuthServerSlots = 512

// SetAuthServerSlots sets how many instances AuthServerMap holds before it
// evicts the least recently used of those no zone lists; n <= 0 is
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

// touch records that the instance was handed out now, on the cache's use
// clock.
func (rrcache *RRsetCacheT) touch(as *AuthServer) {
	if as != nil {
		as.lastUse.Store(rrcache.authServerUse.Add(1))
	}
}

// boundAuthServers evicts, once AuthServerMap holds more instances than the
// slots, the least recently used of those no zone's ServerMap lists, down to
// seven eighths of the slots. keep is never evicted: the instance the caller
// is about to hand out.
//
// It holds serverMapMu, which every writer that adds an instance to a zone's
// map holds from taking the instance out of AuthServerMap until it is stored
// (AddServers, seedFromHints): so an instance found unlisted here cannot be
// stored in a map before it is gone, and one stored after it is gone is a new
// instance the store made. The caller must not hold serverMapMu.
func (rrcache *RRsetCacheT) boundAuthServers(keep *AuthServer) {
	slots := rrcache.AuthServerSlots()
	if rrcache.AuthServerMap.Count() <= max(slots, int(rrcache.authServerSweepAt.Load())) {
		return
	}
	rrcache.serverMapMu.Lock()
	defer rrcache.serverMapMu.Unlock()
	held := rrcache.AuthServerMap.Count()
	if held <= max(slots, int(rrcache.authServerSweepAt.Load())) {
		return
	}

	listed := map[*AuthServer]bool{}
	for item := range rrcache.ServerMap.IterBuffered() {
		for _, as := range item.Val {
			listed[as] = true
		}
	}
	type candidate struct {
		name string
		as   *AuthServer
		use  uint64
	}
	var idle []candidate
	for item := range rrcache.AuthServerMap.IterBuffered() {
		if as := item.Val; as != nil && as != keep && !listed[as] {
			idle = append(idle, candidate{name: item.Key, as: as, use: as.lastUse.Load()})
		}
	}
	sort.Slice(idle, func(i, j int) bool { return idle[i].use < idle[j].use })

	step := max(slots/8, 1)
	low := slots - slots/8
	for _, c := range idle {
		if held <= low {
			break
		}
		// Only a sweep removes an instance, and it holds serverMapMu; but the
		// name must still hold this very instance.
		if !rrcache.AuthServerMap.RemoveIf(c.name, func(stored *AuthServer) bool { return stored == c.as }) {
			continue
		}
		held--
		rrcache.foldEvicted(c.as)
	}
	sweepAt := 0
	if held > slots {
		sweepAt = held + step
	}
	rrcache.authServerSweepAt.Store(int64(sweepAt))
	if rrcache.Debug {
		rrcache.DebugLog().Printf("boundAuthServers: %d auth servers held (%d slots), %d listed by a zone", held, slots, len(listed))
	}
}

// foldEvicted folds the counters of as, just evicted, into the evicted
// instances' total, and counts it.
func (rrcache *RRsetCacheT) foldEvicted(as *AuthServer) {
	rrcache.statsMu.Lock()
	defer rrcache.statsMu.Unlock()
	rrcache.evictedServers++
	rrcache.evicted.addTransportStats(as.retire(rrcache.evicted))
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

// addTransportStats adds ts into the instance's counters; a LastUsed time
// replaces an earlier one.
func (as *AuthServer) addTransportStats(ts TransportStats) {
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
	as.IgnoredRedirects += ts.IgnoredRedirects
}
