/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */
package cache

import (
	"log"
	"os"
	"testing"
	"time"

	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

// #694: marking an entry bogus must not extend its life. The stale DNSKEY RRset
// of a child that had re-keyed was re-marked bogus on every failed validation,
// Set recomputed its expiry from the TTL each time, and it was never let go.
func TestMarkRRsetBogusKeepsTheExpiry(t *testing.T) {
	rrcache := NewRRsetCache(log.New(os.Stderr, "test ", 0), false, false)
	const zone = "kid.example."
	key := &dns.DNSKEY{Hdr: dns.RR_Header{Name: zone, Rrtype: dns.TypeDNSKEY, Class: dns.ClassINET, Ttl: 3600},
		Flags: 257, Protocol: 3, Algorithm: dns.ED25519, PublicKey: "l02Woi0iS8Aa25FQkUd9RMzZHJpBoRQwAQEX1SxZJA4="}
	set := &core.RRset{Name: zone, Class: dns.ClassINET, RRtype: dns.TypeDNSKEY, RRs: []dns.RR{key}}
	rrcache.Set(zone, dns.TypeDNSKEY, &CachedRRset{Name: zone, RRtype: dns.TypeDNSKEY, RRset: set, Context: ContextAnswer})

	// Most of its life has gone by: ten seconds left of the hour.
	k := rrsetKey(zone, dns.TypeDNSKEY)
	stored, _ := rrcache.RRsets.Get(k)
	soon := time.Now().Add(10 * time.Second)
	stored.Expiration = soon
	rrcache.RRsets.Set(k, stored)

	rrcache.MarkRRsetBogus(zone, dns.TypeDNSKEY, set, true)

	after, ok := rrcache.RRsets.Get(k)
	if !ok {
		t.Fatal("entry gone after MarkRRsetBogus")
	}
	if after.State != ValidationStateBogus {
		t.Errorf("state %s, want bogus", ValidationStateToString[after.State])
	}
	if after.Expiration.After(soon.Add(time.Second)) {
		t.Errorf("MarkRRsetBogus extended the entry's life: expires in %v, had %v left",
			time.Until(after.Expiration).Round(time.Second), 10*time.Second)
	}
}

// #1235: markRRsetBogus reads the cached entry and writes it back Bogus. An
// entry another writer stores between the read and the write is newer than
// the verdict, which was reached for the entry read, and must survive: not be
// put back to the older copy marked Bogus, nor have its expiry cut to the
// older entry's. This holds for the resolver's MarkRRsetBogus and for
// noKeyMatchesDS, which stores EDE 9 with the state, and whether or not an
// entry was cached when markRRsetBogus read.
func TestMarkRRsetBogusLeavesANewerEntryAlone(t *testing.T) {
	const zone = "kid.example."
	keyset := func(t *testing.T) *core.RRset {
		t.Helper()
		key := &dns.DNSKEY{Hdr: dns.RR_Header{Name: zone, Rrtype: dns.TypeDNSKEY, Class: dns.ClassINET, Ttl: 3600},
			Flags: 257, Protocol: 3, Algorithm: dns.ED25519}
		if _, err := key.Generate(256); err != nil {
			t.Fatal(err)
		}
		return rrsetOf(key)
	}
	resolver := func(rrcache *RRsetCacheT, set *core.RRset) { rrcache.MarkRRsetBogus(zone, dns.TypeDNSKEY, set, true) }
	noDSMatch := func(rrcache *RRsetCacheT, set *core.RRset) { rrcache.noKeyMatchesDS(zone, set) }
	for _, tc := range []struct {
		name   string
		cached bool // an entry is cached when markRRsetBogus reads
		mark   func(rrcache *RRsetCacheT, set *core.RRset)
	}{
		{"MarkRRsetBogus, an entry cached", true, resolver},
		{"MarkRRsetBogus, nothing cached", false, resolver},
		{"noKeyMatchesDS, an entry cached", true, noDSMatch},
		{"noKeyMatchesDS, nothing cached", false, noDSMatch},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rrcache := negCache(t)
			old := keyset(t)
			if tc.cached {
				rrcache.Set(zone, dns.TypeDNSKEY, &CachedRRset{Name: zone, RRtype: dns.TypeDNSKEY, RRset: old, Context: ContextAnswer})
				// Ten seconds left: an expiry cut to the old entry's shows.
				k := rrsetKey(zone, dns.TypeDNSKEY)
				stored, _ := rrcache.RRsets.Get(k)
				stored.Expiration = Now().Add(10 * time.Second)
				rrcache.RRsets.Set(k, stored)
			}
			// The zone has re-keyed, and another query cached its new DNSKEY
			// RRset, validated, while the old one was being judged.
			newer := keyset(t)
			var want CachedRRset
			saved := markRRsetBogusReadHook
			markRRsetBogusReadHook = func() {
				rrcache.Set(zone, dns.TypeDNSKEY, &CachedRRset{Name: zone, RRtype: dns.TypeDNSKEY, RRset: newer,
					Context: ContextAnswer, State: ValidationStateSecure})
				want = *rrcache.Peek(zone, dns.TypeDNSKEY)
			}
			t.Cleanup(func() { markRRsetBogusReadHook = saved })

			tc.mark(rrcache, old)

			got := rrcache.Peek(zone, dns.TypeDNSKEY)
			switch {
			case got == nil:
				t.Fatal("entry gone after markRRsetBogus")
			case got.RRset != want.RRset || got.State != ValidationStateSecure || got.EDECode != 0:
				t.Errorf("the newer entry was overwritten: state %s, EDE %d, its RRset kept %v; want it left as stored",
					ValidationStateToString[got.State], got.EDECode, got.RRset == want.RRset)
			case !got.Expiration.Equal(want.Expiration) || got.Ttl != want.Ttl:
				t.Errorf("the newer entry's lifetime changed: expires in %v (TTL %d), want %v (TTL %d)",
					Until(got.Expiration).Round(time.Second), got.Ttl, Until(want.Expiration).Round(time.Second), want.Ttl)
			}
		})
	}
}

// #1235: markRRsetBogus writes only over the entry it read. One removed in
// between, by a flush say, is not brought back marked Bogus. One given
// another verdict in between keeps that verdict, though its records are the
// same.
func TestMarkRRsetBogusWritesOnlyOverTheEntryItRead(t *testing.T) {
	const zone = "kid.example."
	key := &dns.DNSKEY{Hdr: dns.RR_Header{Name: zone, Rrtype: dns.TypeDNSKEY, Class: dns.ClassINET, Ttl: 3600},
		Flags: 257, Protocol: 3, Algorithm: dns.ED25519, PublicKey: "l02Woi0iS8Aa25FQkUd9RMzZHJpBoRQwAQEX1SxZJA4="}
	k := rrsetKey(zone, dns.TypeDNSKEY)
	for _, tc := range []struct {
		name      string
		meanwhile func(rrcache *RRsetCacheT)
		check     func(t *testing.T, got *CachedRRset)
	}{
		{
			name:      "removed",
			meanwhile: func(rrcache *RRsetCacheT) { rrcache.RRsets.Remove(k) },
			check: func(t *testing.T, got *CachedRRset) {
				if got != nil {
					t.Errorf("an entry removed meanwhile is back, %s", ValidationStateToString[got.State])
				}
			},
		},
		{
			name: "judged secure",
			meanwhile: func(rrcache *RRsetCacheT) {
				if !rrcache.SetVerdict(rrcache.Peek(zone, dns.TypeDNSKEY), ValidationStateSecure, 0, "") {
					t.Fatal("SetVerdict did not store the verdict")
				}
			},
			check: func(t *testing.T, got *CachedRRset) {
				switch {
				case got == nil:
					t.Error("entry gone after MarkRRsetBogus")
				case got.State != ValidationStateSecure:
					t.Errorf("the verdict reached meanwhile was overwritten: %s, want secure", ValidationStateToString[got.State])
				}
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rrcache := negCache(t)
			set := rrsetOf(key)
			rrcache.Set(zone, dns.TypeDNSKEY, &CachedRRset{Name: zone, RRtype: dns.TypeDNSKEY, RRset: set, Context: ContextAnswer})
			saved := markRRsetBogusReadHook
			markRRsetBogusReadHook = func() { tc.meanwhile(rrcache) }
			t.Cleanup(func() { markRRsetBogusReadHook = saved })

			rrcache.MarkRRsetBogus(zone, dns.TypeDNSKEY, set, true)

			tc.check(t, rrcache.Peek(zone, dns.TypeDNSKEY))
		})
	}
}
