/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package cache

import (
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

// What the RRset cache keeps, and how much (imrengine.tuning.cache-size).
//
// The size is an estimate of the memory the entries take. When an entry takes
// the cache over it, others go, picked as SIEVE does (Zhang et al., NSDI 2024).
// The entries are in a queue in the order they were first stored. A hand walks
// it from the oldest to the newest and round again: an entry used since the
// hand last passed is spared, once, and the first that has not been used goes.
// So what is asked for stays, whatever its TTL, and names asked for once, a
// flood of them too, mostly push out each other. A hit only sets a flag.
//
// It used to be the entry closest to its expiry that went, found by reading
// all of the cache for every new name: slow, and popular data with a short TTL
// went before junk with a long one.
//
// Expired entries go as new ones come: each entry stored has a second hand
// look at the next two in the queue.

// DefaultCacheSize is imrengine.tuning.cache-size when unset, in MB.
const DefaultCacheSize = 256

// expiredKept is how long an entry is left in place once it has expired: a
// caller may still want what it has just stored with TTL 0 (Peek).
const expiredKept = time.Minute

// cacheSlot is an entry's place in the queue. The entry holds it for as long
// as it is cached, through every store under its key.
type cacheSlot struct {
	key  string
	used atomic.Bool // since the hand last passed

	// Under the queue's mu:
	version      uint64 // the store that size and expires are of, or a removal's
	size         int64
	expires      time.Time
	newer, older *cacheSlot
	queued       bool
}

// slotRef is what an entry knows of its slot. The stores under a key are
// numbered, under the lock of the write: the queue hears of them afterwards,
// in any order, and what it picks may have been replaced meanwhile.
type slotRef struct {
	*cacheSlot
	version uint64
}

// use marks the entry as used.
func (s *cacheSlot) use() {
	// Read first: a write each time would have the CPUs fight over it.
	if s != nil && !s.used.Load() {
		s.used.Store(true)
	}
}

// evictQueue is the slots of the entries cached. Its lock is taken inside no
// other and holds none: what it picks is removed from the cache afterwards.
type evictQueue struct {
	mu             sync.Mutex
	limit          int64 // bytes; 0 is DefaultCacheSize
	total          int64
	entries        int
	newest, oldest *cacheSlot
	hand           *cacheSlot // the next to consider for eviction; nil is oldest
	expiryHand     *cacheSlot // the next to look at for expiry; nil is oldest
}

// stored records that s's entry has been stored, with its size and expiry, and
// takes out of the queue the slots of the entries that are to go: expired ones,
// and what the cache must lose to be within its limit. The entry just stored is
// not one of them.
func (q *evictQueue) stored(ref slotRef, size int64, expires time.Time) (out []slotRef) {
	q.mu.Lock()
	defer q.mu.Unlock()
	s := ref.cacheSlot
	if ref.version <= s.version {
		return nil // replaced or removed already
	}
	s.version = ref.version
	if s.queued {
		q.total += size - s.size
	} else {
		q.total += size
	}
	s.size, s.expires = size, expires
	if !s.queued {
		s.queued = true
		q.entries++
		s.older = q.newest
		if q.newest != nil {
			q.newest.newer = s
		} else {
			q.oldest = s
		}
		q.newest = s
		limit := Now().Add(-expiredKept)
		for range 2 {
			e := q.expiryHand
			if e == nil {
				e = q.oldest
			}
			q.expiryHand = e.newer
			if e != s && e.expires.Before(limit) {
				q.dropLocked(e)
				out = append(out, slotRef{e, e.version})
			}
		}
	}
	for q.total > q.limitLocked() && q.entries > 1 {
		e := q.hand
		if e == nil {
			e = q.oldest
		}
		q.hand = e.newer
		if e == s || e.used.Swap(false) {
			continue
		}
		q.dropLocked(e)
		out = append(out, slotRef{e, e.version})
	}
	return out
}

func (q *evictQueue) limitLocked() int64 {
	if q.limit > 0 {
		return q.limit
	}
	return DefaultCacheSize << 20
}

// drop records that the entry with ref has been removed.
func (q *evictQueue) drop(ref slotRef) {
	q.mu.Lock()
	defer q.mu.Unlock()
	ref.cacheSlot.version = ref.version
	q.dropLocked(ref.cacheSlot)
}

func (q *evictQueue) dropLocked(s *cacheSlot) {
	if !s.queued {
		return
	}
	s.queued = false
	q.entries--
	q.total -= s.size
	if q.hand == s {
		q.hand = s.newer
	}
	if q.expiryHand == s {
		q.expiryHand = s.newer
	}
	if s.newer != nil {
		s.newer.older = s.older
	} else {
		q.newest = s.older
	}
	if s.older != nil {
		s.older.newer = s.newer
	} else {
		q.oldest = s.newer
	}
	s.newer, s.older = nil, nil
}

// SetCacheSize sets how much memory, in MB, the RRsets may take before some
// are evicted; mb <= 0 is DefaultCacheSize. It evicts none itself: the next
// entry stored does.
func (rrcache *RRsetCacheT) SetCacheSize(mb int) {
	rrcache.queue.mu.Lock()
	defer rrcache.queue.mu.Unlock()
	rrcache.queue.limit = int64(max(mb, 0)) << 20
}

// CacheUse is how many entries the cache holds, the memory they are estimated
// to take, and the most they may, in bytes.
func (rrcache *RRsetCacheT) CacheUse() (entries int, size, limit int64) {
	q := &rrcache.queue
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.entries, q.total, q.limitLocked()
}

// CacheCounts is how many RRsets the cache holds, and how many records those
// RRsets have. A negative entry with no RRset counts as an RRset and adds no
// records.
func (rrcache *RRsetCacheT) CacheCounts() (rrsets, rrs int) {
	for item := range rrcache.RRsets.IterBuffered() {
		rrsets++
		if item.Val.RRset != nil {
			rrs += len(item.Val.RRset.RRs)
		}
	}
	return rrsets, rrs
}

// account records that crrset has been stored, and removes from the cache what
// must go for it.
func (rrcache *RRsetCacheT) account(crrset *CachedRRset) {
	if crrset.slot.cacheSlot != nil {
		rrcache.evict(rrcache.queue.stored(crrset.slot, entrySize(crrset), crrset.Expiration))
	}
}

// evict removes the entries the queue has picked.
func (rrcache *RRsetCacheT) evict(picked []slotRef) {
	for _, s := range picked {
		// Not one stored since: it is queued when it is accounted for.
		if !rrcache.removeIf(s.key, func(e *CachedRRset) bool { return e.slot == s }) {
			continue
		}
		if rrcache.Debug {
			rrcache.DebugLog().Printf("RRsetCache: evicted %s", s.key)
		}
		if zone, ok := strings.CutSuffix(s.key, nsKeySuffix); ok {
			rrcache.forgetServerMapWithoutNS(zone)
		}
	}
}

// nsKeySuffix ends the key of an NS RRset (rrsetKey).
const nsKeySuffix = "::2"

// removeIf removes the entry stored under key if cond, called with it under
// the lock the removal takes, says so. cond must not touch the cache.
func (rrcache *RRsetCacheT) removeIf(key string, cond func(e *CachedRRset) bool) bool {
	var slot slotRef
	if !rrcache.RRsets.RemoveCb(key, func(_ string, e CachedRRset, exists bool) bool {
		slot = e.slot
		return exists && cond(&e)
	}) {
		return false
	}
	if slot.cacheSlot != nil {
		rrcache.queue.drop(slot)
	}
	return true
}

// remove removes the entry stored under key.
func (rrcache *RRsetCacheT) remove(key string) bool {
	return rrcache.removeIf(key, func(*CachedRRset) bool { return true })
}

// entrySize estimates the memory crrset takes in the cache, in bytes. The
// constants are fitted to what the Go heap says (TestEntrySize). RRsets that
// entries share are counted for each.
func entrySize(crrset *CachedRRset) int64 {
	// The entry in the map, which has room to spare, and its slot; and the
	// name, in the entry and in the key.
	n := int64(unsafe.Sizeof(*crrset))*3/2 + int64(unsafe.Sizeof(cacheSlot{})) + 2*int64(len(crrset.Name))
	add := func(rrset *core.RRset) {
		if rrset == nil {
			return
		}
		n += int64(unsafe.Sizeof(*rrset))
		for _, rrs := range [][]dns.RR{rrset.RRs, rrset.RRSIGs} {
			for _, rr := range rrs {
				n += rrOverhead + int64(dns.Len(rr))*4/3 // base64 and hex text
			}
		}
	}
	add(crrset.RRset)
	for _, rrsets := range [][]*core.RRset{crrset.NegAuthority, crrset.WildcardProof} {
		for _, rrset := range rrsets {
			add(rrset)
		}
	}
	return n
}

// rrOverhead is what a record takes beyond its length on the wire: its header,
// the pointers to it and the rounding up of what is allocated.
const rrOverhead = 80
