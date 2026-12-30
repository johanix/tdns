/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package cache

import (
	"fmt"
	"io"
	"log"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

func newEvictTestCache() *RRsetCacheT {
	return NewRRsetCache(log.New(io.Discard, "", 0), false, false)
}

// offTheWire is rr as a response brings it, sharing no text with another.
func offTheWire(rr dns.RR) dns.RR {
	buf := make([]byte, dns.Len(rr)+1)
	n, err := dns.PackRR(rr, buf, 0, nil, false)
	if err != nil {
		panic(err)
	}
	out, _, err := dns.UnpackRR(buf[:n], 0)
	if err != nil {
		panic(err)
	}
	return out
}

// putA caches name's address with ttl, and with sig, if any, signing it.
func putA(rc *RRsetCacheT, name string, ttl uint32, sig dns.RR) {
	hdr := dns.RR_Header{Name: name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: ttl}
	rrset := &core.RRset{Name: name, Class: dns.ClassINET, RRtype: dns.TypeA, RRs: []dns.RR{&dns.A{Hdr: hdr, A: []byte{192, 0, 2, 1}}}}
	if sig != nil {
		rrset.RRSIGs = []dns.RR{offTheWire(sig)}
	}
	rc.Set(name, dns.TypeA, &CachedRRset{Name: name, RRtype: dns.TypeA, Context: ContextAnswer, RRset: rrset})
}

// checkQueue checks that the queue has the slots of the entries cached, no
// more and no fewer, and adds up to their sizes.
func checkQueue(t *testing.T, rc *RRsetCacheT) {
	t.Helper()
	n, size := 0, int64(0)
	for s := rc.queue.oldest; s != nil; s = s.newer {
		if e, ok := rc.RRsets.Get(s.key); !ok || e.slot != (slotRef{s, s.version}) || !s.expires.Equal(e.Expiration) {
			t.Errorf("%s is in the queue, and not cached as it is there", s.key)
		}
		n++
		size += s.size
	}
	if entries, total, _ := rc.CacheUse(); n != rc.RRsets.Count() || n != entries || size != total {
		t.Errorf("%d slots of %d bytes in the queue; it counts %d of %d; %d entries cached", n, size, entries, total, rc.RRsets.Count())
	}
}

// What is asked for stays through a flood of names asked for once, though its
// TTL is short and theirs is long, and so does the zone the flood is in.
func TestEvictionKeepsWhatIsUsed(t *testing.T) {
	rc := newEvictTestCache()
	putZoneNS(t, rc, "flood.example.", "ns.flood.example.")
	if err := rc.AddServers("flood.example.", map[string]*AuthServer{"ns.flood.example.": rc.GetOrCreateAuthServer("ns.flood.example.")}); err != nil {
		t.Fatal(err)
	}
	popular := func(i int) string { return fmt.Sprintf("popular%d.example.", i) }
	for i := range 50 {
		putA(rc, popular(i), 60, nil)
	}
	rc.queue.limit = 4 * rc.queue.total
	for i := range 5000 {
		if rc.Get(popular(i%50), dns.TypeA) == nil {
			t.Fatalf("%s was evicted after %d names of the flood", popular(i%50), i)
		}
		name := fmt.Sprintf("x%d.flood.example.", i)
		if zone, _, _ := rc.FindClosestKnownZone(name); zone != "flood.example." {
			t.Fatalf("closest zone to %s is %q after %d names of the flood", name, zone, i)
		}
		putA(rc, name, 86400, nil)
	}
	if _, size, limit := rc.CacheUse(); size > limit || size < limit*9/10 {
		t.Errorf("the cache takes %d bytes of %d", size, limit)
	}
	checkQueue(t, rc)
}

// Entries nothing asks for again go once they have expired, though the cache
// is nowhere near full, but not at once.
func TestExpiredEntriesGo(t *testing.T) {
	rc := newEvictTestCache()
	put := func(name string, expired time.Duration) {
		rc.Set(name, dns.TypeA, &CachedRRset{Name: name, RRtype: dns.TypeA, Expiration: Now().Add(-expired)})
	}
	for i := range 100 {
		put(fmt.Sprintf("old%d.example.", i), 2*expiredKept)
	}
	put("justnow.example.", time.Second)
	for i := range 60 {
		putA(rc, fmt.Sprintf("new%d.example.", i), 300, nil)
	}
	if rc.Peek("justnow.example.", dns.TypeA) == nil {
		t.Error("an entry went a second after it expired")
	}
	if n := rc.RRsets.Count(); n != 61 {
		t.Errorf("%d entries, want the 60 new ones and the one just expired", n)
	}
	checkQueue(t, rc)
}

// The queue stays in step with the cache while entries are stored, stored
// again, read, evicted, expired and flushed at the same time.
func TestEvictionQueueInStep(t *testing.T) {
	rc := newEvictTestCache()
	rc.queue.limit = 100 << 10
	var wg sync.WaitGroup
	for g := range 8 {
		wg.Go(func() {
			for i := range 5000 {
				name := fmt.Sprintf("n%d.z%d.example.", (i*7+g)%700, i%3)
				switch (i + g) % 5 {
				case 0:
					rc.Set(name, dns.TypeA, &CachedRRset{Name: name, RRtype: dns.TypeA, Expiration: Now().Add(-time.Second)})
				case 1:
					if c := rc.Get(name, dns.TypeA); c != nil {
						rc.Set(name, dns.TypeA, c)
					}
				default:
					putA(rc, name, 300, nil)
				}
				if i%1000 == 999 {
					_, _ = rc.FlushDomain(fmt.Sprintf("z%d.example.", g%3), false)
				}
			}
		})
	}
	wg.Wait()
	checkQueue(t, rc)
}

// An entry stored anew after the queue has picked the one before it to go, and
// before that is removed, stays, and is queued.
func TestEvictionLeavesReplacement(t *testing.T) {
	rc := newEvictTestCache()
	putA(rc, "a.example.", 300, nil)
	rc.queue.limit = 1
	other := slotRef{&cacheSlot{key: "other"}, 1}
	picked := rc.queue.stored(other, 1, Now().Add(time.Hour))
	if len(picked) != 1 {
		t.Fatalf("%d entries picked, want 1", len(picked))
	}
	rc.queue.limit = 0
	putA(rc, "a.example.", 600, nil)
	rc.evict(picked)
	rc.queue.drop(other)
	if rc.Get("a.example.", dns.TypeA) == nil {
		t.Error("the replacement was removed")
	}
	checkQueue(t, rc)
}

// The queue goes by the latest store of an entry, whichever it hears of last.
func TestStoresAccountedForInAnyOrder(t *testing.T) {
	rc := newEvictTestCache()
	putA(rc, "a.example.", 300, nil)
	first, _ := rc.RRsets.Get(rrsetKey("a.example.", dns.TypeA))
	putA(rc, "a.example.", 600, nil)
	rc.account(&first)
	checkQueue(t, rc)
	rc.remove(rrsetKey("a.example.", dns.TypeA))
	rc.account(&first)
	checkQueue(t, rc)
}

// #1384: a Get that finds an entry expired must not remove the one that has
// replaced it.
func TestGetOfExpiredLeavesItsReplacement(t *testing.T) {
	rc := newEvictTestCache()
	for i := range 20000 {
		rc.Set("a.example.", dns.TypeA, &CachedRRset{Name: "a.example.", RRtype: dns.TypeA, Expiration: Now().Add(-time.Second)})
		var wg sync.WaitGroup
		wg.Go(func() { rc.Get("a.example.", dns.TypeA) })
		wg.Go(func() { putA(rc, "a.example.", 300, nil) })
		wg.Wait()
		if rc.Get("a.example.", dns.TypeA) == nil {
			t.Fatalf("the renewal was removed in round %d", i)
		}
	}
}

// The estimate is near what the heap says: cache-size is in terms of it.
func TestEntrySize(t *testing.T) {
	sig, err := dns.NewRR("www.some-example.com. 300 IN RRSIG A 13 3 300 20270101000000 20261201000000 12345 some-example.com. " +
		"oJB1W6WNGv+ldvQ3WDG0MQkg5IEhjRip8WTrPYGv07h108dUKGMeDPKijVCHX3DDKdfb+v6oB9wfuh3DTJXUAQ==")
	if err != nil {
		t.Fatal(err)
	}
	denial := func(rc *RRsetCacheT, name string) {
		var auth []*core.RRset
		for _, text := range []string{
			"some-example.com. 300 IN SOA ns1.some-example.com. hostmaster.some-example.com. 1 7200 3600 1209600 300",
			strings.Replace(name, "www", "wwv", 1) + " 300 IN NSEC " + strings.Replace(name, "www", "wwx", 1) + " A RRSIG NSEC",
		} {
			rr, err := dns.NewRR(text)
			if err != nil {
				t.Fatal(err)
			}
			auth = append(auth, &core.RRset{Name: rr.Header().Name, RRs: []dns.RR{rr}, RRSIGs: []dns.RR{offTheWire(sig)}})
		}
		rc.Set(name, dns.TypeA, &CachedRRset{Name: name, RRtype: dns.TypeA, Rcode: dns.RcodeNameError, Ttl: 300, NegAuthority: auth})
	}
	for _, tc := range []struct {
		name string
		put  func(rc *RRsetCacheT, name string)
	}{
		{"unsigned", func(rc *RRsetCacheT, name string) { putA(rc, name, 300, nil) }},
		{"signed", func(rc *RRsetCacheT, name string) { putA(rc, name, 300, sig) }},
		{"signed denial", denial},
	} {
		rc := newEvictTestCache()
		heap := func() int64 {
			var m runtime.MemStats
			runtime.GC()
			runtime.ReadMemStats(&m)
			return int64(m.HeapAlloc)
		}
		const n = 20000
		before := heap()
		for i := range n {
			tc.put(rc, fmt.Sprintf("www%d.some-example.com.", i))
		}
		took := heap() - before
		_, size, _ := rc.CacheUse()
		t.Logf("%s: %d bytes per entry, estimated %d", tc.name, took/n, size/n)
		if size < took*2/3 || size > took*3/2 {
			t.Errorf("%s: %d bytes per entry, estimated %d", tc.name, took/n, size/n)
		}
	}
}

func TestFindClosestKnownZone(t *testing.T) {
	rc := newEvictTestCache()
	for _, zone := range []string{".", "example.", "deep.sub.example."} {
		if err := rc.AddServers(zone, map[string]*AuthServer{"ns." + zone: rc.GetOrCreateAuthServer("ns.example.")}); err != nil {
			t.Fatal(err)
		}
	}
	for qname, want := range map[string]string{
		"a.deep.sub.EXAMPLE.": "deep.sub.example.", "deep.sub.example.": "deep.sub.example.", "sub.example": "example.",
		`a\.deep.sub.example.`: "example.", "ample.": ".", ".": ".",
	} {
		if got, servers, err := rc.FindClosestKnownZone(qname); got != want || len(servers) != 1 || err != nil {
			t.Errorf("%s: %q with %d servers, %v, want %q", qname, got, len(servers), err, want)
		}
	}
}

// A store into a full cache, and the question each query asks first, with as
// many zones known as a full cache may hold.
func BenchmarkFullCache(b *testing.B) {
	rc := newEvictTestCache()
	learn := func(i int) {
		zone := fmt.Sprintf("zone%d.example.", i)
		rr := &dns.NS{Hdr: dns.RR_Header{Name: zone, Rrtype: dns.TypeNS, Class: dns.ClassINET, Ttl: 3600}, Ns: "ns." + zone}
		rc.Set(zone, dns.TypeNS, &CachedRRset{Name: zone, RRtype: dns.TypeNS, Context: ContextReferral,
			RRset: &core.RRset{Name: zone, Class: dns.ClassINET, RRtype: dns.TypeNS, RRs: []dns.RR{rr}}})
		_ = rc.AddServers(zone, map[string]*AuthServer{"ns." + zone: rc.GetOrCreateAuthServer("ns." + zone)})
	}
	const zones = 100000
	for i := range zones {
		learn(i)
	}
	rc.queue.limit = rc.queue.total
	b.Run("StoreA", func(b *testing.B) {
		for i := range b.N {
			putA(rc, fmt.Sprintf("n%d.example.", i), 300, nil)
		}
	})
	for i := range zones {
		learn(zones + i)
	}
	next := 2 * zones
	b.Run("LearnZone", func(b *testing.B) {
		for range b.N {
			learn(next)
			next++
		}
	})
	b.Run("ClosestZone", func(b *testing.B) {
		for range b.N {
			_, _, _ = rc.FindClosestKnownZone("www.zone5.example.")
		}
	})
}
