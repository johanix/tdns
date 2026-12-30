/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */
package cache

import (
	"context"
	"errors"
	"log"
	"os"
	"reflect"
	"testing"
	"time"

	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

// #694: marking an entry bogus must not extend its life. The stale DNSKEY RRset
// of a child that had re-keyed was re-marked bogus on every failed validation,
// Set recomputed its expiry from the TTL each time, and it was never let go.
// The entry keeps its Ttl with its expiry: SetVerdict reads the time the entry
// was stored as the one less the other.
func TestMarkRRsetBogusKeepsTheExpiry(t *testing.T) {
	rrcache := NewRRsetCache(log.New(os.Stderr, "test ", 0), false, false)
	const zone = "kid.example."
	key := &dns.DNSKEY{Hdr: dns.RR_Header{Name: zone, Rrtype: dns.TypeDNSKEY, Class: dns.ClassINET, Ttl: 3600},
		Flags: 257, Protocol: 3, Algorithm: dns.ED25519, PublicKey: "l02Woi0iS8Aa25FQkUd9RMzZHJpBoRQwAQEX1SxZJA4="}
	set := &core.RRset{Name: zone, Class: dns.ClassINET, RRtype: dns.TypeDNSKEY, RRs: []dns.RR{key}}
	rrcache.Set(zone, dns.TypeDNSKEY, &CachedRRset{Name: zone, RRtype: dns.TypeDNSKEY, RRset: set, Context: ContextAnswer})

	// Stored 590 seconds ago for a life of 600, shorter than its TTLs give
	// (its signatures', say): ten seconds left.
	k := rrsetKey(zone, dns.TypeDNSKEY)
	stored, _ := rrcache.RRsets.Get(k)
	soon := time.Now().Add(10 * time.Second)
	stored.Ttl, stored.Expiration = 600, soon
	rrcache.RRsets.Set(k, stored)

	rrcache.MarkRRsetBogus(zone, dns.TypeDNSKEY, set, rrcache.Get(zone, dns.TypeDNSKEY), true)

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
	if !after.Expiration.Equal(soon) || after.Ttl != 600 {
		t.Errorf("expiry kept as %v from now with TTL %d, want %v with TTL 600: the time it was stored moved",
			time.Until(after.Expiration).Round(time.Second), after.Ttl, 10*time.Second)
	}
}

// #1235: a Bogus verdict is reached on the cache entry as it was read before
// the RRset was judged, and is written only over that entry. Validation can
// take network round trips. An entry another query stored meanwhile is newer
// than the verdict and must survive: not be put back to the older records
// marked Bogus, nor have its expiry cut to the older entry's. This holds for
// the resolver's MarkRRsetBogus and for noKeyValidates, which stores the EDE
// (here 9, no key matches the DS) with the state, and whether or not an
// entry was cached when judging began.
// It holds too when the entry was read only after the newer one was stored,
// the old records having been fetched before: it holds other records than
// the ones judged.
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
	resolver := func(rrcache *RRsetCacheT, set *core.RRset, judged *CachedRRset) {
		rrcache.MarkRRsetBogus(zone, dns.TypeDNSKEY, set, judged, true)
	}
	noDSMatch := func(rrcache *RRsetCacheT, set *core.RRset, judged *CachedRRset) {
		rrcache.noKeyValidates(zone, set, judged, (&dnskeyFailures{}).reason(zone, true))
	}
	for _, tc := range []struct {
		name     string
		cached   bool // an entry is cached when judging begins
		readLate bool // the entry is read after the newer one is stored
		mark     func(rrcache *RRsetCacheT, set *core.RRset, judged *CachedRRset)
	}{
		{"MarkRRsetBogus, an entry cached", true, false, resolver},
		{"MarkRRsetBogus, nothing cached", false, false, resolver},
		{"MarkRRsetBogus, the newer entry read", false, true, resolver},
		{"noKeyValidates, an entry cached", true, false, noDSMatch},
		{"noKeyValidates, nothing cached", false, false, noDSMatch},
		{"noKeyValidates, the newer entry read", false, true, noDSMatch},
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
			judged := rrcache.Get(zone, dns.TypeDNSKEY)
			// The zone has re-keyed, and while the old keys were being
			// judged another query cached the new ones, validated.
			newer := keyset(t)
			rrcache.Set(zone, dns.TypeDNSKEY, &CachedRRset{Name: zone, RRtype: dns.TypeDNSKEY, RRset: newer,
				Context: ContextAnswer, State: ValidationStateSecure})
			want := *rrcache.Peek(zone, dns.TypeDNSKEY)
			if tc.readLate {
				judged = rrcache.Get(zone, dns.TypeDNSKEY)
			}

			tc.mark(rrcache, old, judged)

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

// #1235: markRRsetBogus writes only over the entry judged. One left as it
// was is marked Bogus. One removed meanwhile, by a flush say, is not brought
// back marked Bogus. One given another verdict meanwhile keeps that verdict,
// though its records are the same. One stored again meanwhile with the same
// records, expiry and state, and another field changed, is marked, and keeps
// the field as it was stored.
func TestMarkRRsetBogusWritesOnlyOverTheEntryJudged(t *testing.T) {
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
			name:      "unchanged",
			meanwhile: func(*RRsetCacheT) {},
			check: func(t *testing.T, got *CachedRRset) {
				switch {
				case got == nil:
					t.Error("entry gone after MarkRRsetBogus")
				case got.State != ValidationStateBogus:
					t.Errorf("the entry judged was not marked: %s, want bogus", ValidationStateToString[got.State])
				}
			},
		},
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
				if !rrcache.SetVerdict(rrcache.Peek(zone, dns.TypeDNSKEY), ValidationStateSecure, 0, "", false) {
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
		{
			name: "stored again with an EDE",
			meanwhile: func(rrcache *RRsetCacheT) {
				c := rrcache.Peek(zone, dns.TypeDNSKEY)
				c.EDECode, c.EDEText = 9, "a stamp"
				rrcache.Set(zone, dns.TypeDNSKEY, c)
			},
			check: func(t *testing.T, got *CachedRRset) {
				switch {
				case got == nil:
					t.Error("entry gone after MarkRRsetBogus")
				case got.State != ValidationStateBogus || got.EDECode != 9 || got.EDEText != "a stamp":
					t.Errorf("got %s with EDE %d %q, want bogus with the EDE stored meanwhile",
						ValidationStateToString[got.State], got.EDECode, got.EDEText)
				}
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rrcache := negCache(t)
			set := rrsetOf(key)
			rrcache.Set(zone, dns.TypeDNSKEY, &CachedRRset{Name: zone, RRtype: dns.TypeDNSKEY, RRset: set, Context: ContextAnswer})
			judged := rrcache.Get(zone, dns.TypeDNSKEY)
			tc.meanwhile(rrcache)

			rrcache.MarkRRsetBogus(zone, dns.TypeDNSKEY, set, judged, true)

			tc.check(t, rrcache.Peek(zone, dns.TypeDNSKEY))
		})
	}
}

// #1235, end to end: ValidateDNSKEYs reads the zone's DNSKEY entry before it
// begins, and its Bogus verdict (noKeyValidates, EDE 9) is written only over
// that entry. Here the DS is not cached, and the validation fetches it. The
// parent's DS names the zone's new key. Before the DS comes back, another
// query caches the new keys, validated: they are newer than the verdict on
// the old ones, and stay. With nothing stored meanwhile, the old keys are
// marked Bogus with EDE 9.
func TestKeysCachedWhileTheDSIsFetchedSurvive(t *testing.T) {
	for _, tc := range []struct {
		name      string
		meanwhile bool
	}{
		{"nothing cached meanwhile", false},
		{"new keys cached meanwhile", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rrcache, k := secCache(t)
			old, newer := newKidZone(t), newKidZone(t)
			rrcache.Set(secKid, dns.TypeDNSKEY, &CachedRRset{Name: secKid, RRtype: dns.TypeDNSKEY, RRset: old.dnskey,
				Context: ContextAnswer})
			var want *CachedRRset
			withFetch(rrcache, func(_ context.Context, qname string, qtype uint16) (*core.RRset, error) {
				if !core.EqualNames(qname, secKid) || qtype != dns.TypeDS {
					return nil, errors.New("no answer")
				}
				if tc.meanwhile {
					rrcache.Set(secKid, dns.TypeDNSKEY, &CachedRRset{Name: secKid, RRtype: dns.TypeDNSKEY,
						RRset: newer.dnskey, Context: ContextAnswer, State: ValidationStateSecure})
					want = rrcache.Peek(secKid, dns.TypeDNSKEY)
				}
				ds := newer.dnskey.RRs[0].(*dns.DNSKEY).ToDS(dns.SHA256)
				ds.Hdr.Ttl = 300
				return k.sign(t, ds), nil
			})

			if got, err := rrcache.ValidateDNSKEYs(context.Background(), old.dnskey.Clone()); got != ValidationStateBogus {
				t.Fatalf("ValidateDNSKEYs = %s (%v), want bogus: the old keys match no DS", ValidationStateToString[got], err)
			}

			got := rrcache.Peek(secKid, dns.TypeDNSKEY)
			switch {
			case got == nil:
				t.Fatal("DNSKEY entry gone after ValidateDNSKEYs")
			case !tc.meanwhile:
				if got.State != ValidationStateBogus || got.EDECode != 9 || !rrcache.HoldsRRset(got, old.dnskey) {
					t.Errorf("got %s, EDE %d, old keys %v; want the old keys marked bogus with EDE 9",
						ValidationStateToString[got.State], got.EDECode, rrcache.HoldsRRset(got, old.dnskey))
				}
			case got.RRset != want.RRset || got.State != ValidationStateSecure || got.EDECode != 0 ||
				!got.Expiration.Equal(want.Expiration):
				t.Errorf("the new keys cached meanwhile were overwritten: %s, EDE %d, new keys kept %v, old keys back %v",
					ValidationStateToString[got.State], got.EDECode, got.RRset == want.RRset, rrcache.HoldsRRset(got, old.dnskey))
			}
		})
	}
}

// #1235: fetchSignerKeys fetches the signer's DNSKEY RRset first, and
// ValidateDNSKEYs reads the zone's DNSKEY entry only then, as it begins.
// Another query can cache newer keys, validated, in between, and the entry
// read holds those, not the keys fetched. The keys fetched match no DS, and
// the Bogus verdict on them (noKeyValidates, EDE 9) must not be written over
// the newer keys, nor must the entry read be taken for none. An entry that
// holds the keys fetched, in an RRset of its own as a copy stored again has
// them, is still the one judged, and is marked. With nothing cached, nothing
// is stored: whoever fetched the keys caches them (#1367).
func TestKeysCachedAfterTheKeysWereFetchedSurvive(t *testing.T) {
	for _, tc := range []struct {
		name string
		// what another query caches after the keys were fetched, if anything
		meanwhile func(old, newer kidZone) *CachedRRset
		marked    bool // the keys fetched end up cached, Bogus with EDE 9
	}{
		{"newer keys cached after the fetch", func(_, newer kidZone) *CachedRRset {
			return &CachedRRset{Name: secKid, RRtype: dns.TypeDNSKEY, RRset: newer.dnskey,
				Context: ContextAnswer, State: ValidationStateSecure}
		}, false},
		{"the keys fetched cached again after the fetch", func(old, _ kidZone) *CachedRRset {
			return &CachedRRset{Name: secKid, RRtype: dns.TypeDNSKEY, RRset: old.dnskey.Clone(),
				Context: ContextAnswer}
		}, true},
		{"nothing cached", func(kidZone, kidZone) *CachedRRset { return nil }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rrcache, k := secCache(t)
			old, newer := newKidZone(t), newKidZone(t)
			var want *CachedRRset
			var askedDS bool
			withFetch(rrcache, func(_ context.Context, qname string, qtype uint16) (*core.RRset, error) {
				switch {
				case core.EqualNames(qname, secKid) && qtype == dns.TypeDNSKEY:
					// The old keys come back, and before they are
					// validated another query caches what it got.
					if c := tc.meanwhile(old, newer); c != nil {
						rrcache.Set(secKid, dns.TypeDNSKEY, c)
						want = rrcache.Peek(secKid, dns.TypeDNSKEY)
					}
					return old.dnskey, nil
				case core.EqualNames(qname, secKid) && qtype == dns.TypeDS:
					// The parent's DS names the new key.
					askedDS = true
					ds := newer.dnskey.RRs[0].(*dns.DNSKEY).ToDS(dns.SHA256)
					ds.Hdr.Ttl = 300
					return k.sign(t, ds), nil
				}
				return nil, errors.New("no answer")
			})

			// Signed with the old key, which the validator does not hold:
			// it fetches kid's keys (fetchSignerKeys).
			_, _ = rrcache.ValidateRRset(context.Background(), old.www)
			if !askedDS {
				t.Fatal("the DS was not fetched: the keys fetched were not validated against it")
			}

			got := rrcache.Peek(secKid, dns.TypeDNSKEY)
			switch {
			case want == nil:
				if got != nil {
					t.Errorf("the validator cached the keys fetched itself: %+v", got)
				}
			case got == nil:
				t.Fatal("no DNSKEY entry after the validation")
			case tc.marked:
				if got.State != ValidationStateBogus || got.EDECode != 9 || !rrcache.HoldsRRset(got, old.dnskey) {
					t.Errorf("got %s, EDE %d, the keys fetched %v; want the keys fetched marked bogus with EDE 9",
						ValidationStateToString[got.State], got.EDECode, rrcache.HoldsRRset(got, old.dnskey))
				}
			case got.RRset != want.RRset || got.State != ValidationStateSecure || got.EDECode != 0 ||
				!got.Expiration.Equal(want.Expiration) || got.Ttl != want.Ttl:
				t.Errorf("the new keys cached after the fetch were overwritten: %s, EDE %d, new keys kept %v, old keys back %v",
					ValidationStateToString[got.State], got.EDECode, got.RRset == want.RRset, rrcache.HoldsRRset(got, old.dnskey))
			}
		})
	}
}

// #1235: an entry without an RRset -- a denial that came without an SOA, or
// one markRRsetBogus stored when nothing was cached -- has no records whose
// identity tells it from another entry: nil is nil. Matched only by expiry
// and state, another such entry stored while the first was being judged,
// with the same expiry and state and anything else different, took the
// verdict reached on the first. markRRsetBogus and SetVerdict write over an
// entry without an RRset only while every field is as it was read. Each case
// here stores, meanwhile, the entry judged with one field changed. Every
// field of CachedRRset is tried, so one added and not compared fails here.
func TestAVerdictOnAnEntryWithoutRecordsLandsOnlyWhileItIsUnchanged(t *testing.T) {
	const qname = "nodata.example."
	k := rrsetKey(qname, dns.TypeA)
	writers := []struct {
		name   string
		write  func(rrcache *RRsetCacheT, judged *CachedRRset)
		marked ValidationState
	}{
		{"MarkRRsetBogus", func(rrcache *RRsetCacheT, judged *CachedRRset) {
			rrcache.MarkRRsetBogus(qname, dns.TypeA, nil, judged, true)
		}, ValidationStateBogus},
		{"SetVerdict", func(rrcache *RRsetCacheT, judged *CachedRRset) {
			rrcache.SetVerdict(judged, ValidationStateIndeterminate, 0, "", false)
		}, ValidationStateIndeterminate},
	}
	type change struct {
		name      string
		meanwhile func(t *testing.T, rrcache *RRsetCacheT, judged *CachedRRset)
		lands     bool
	}
	changes := []change{
		{"unchanged", func(*testing.T, *RRsetCacheT, *CachedRRset) {}, true},
		{"stored again as it was", func(t *testing.T, rrcache *RRsetCacheT, judged *CachedRRset) {
			again := *judged
			rrcache.Set(qname, dns.TypeA, &again)
		}, true},
	}
	for i := 0; i < reflect.TypeOf(CachedRRset{}).NumField(); i++ {
		field := reflect.TypeOf(CachedRRset{}).Field(i).Name
		if field == "slot" {
			continue // where the entry is in the eviction queue, not what it holds
		}
		changes = append(changes, change{field + " changed", func(t *testing.T, rrcache *RRsetCacheT, judged *CachedRRset) {
			newer := *judged
			changeField(t, field, reflect.ValueOf(&newer).Elem().Field(i))
			rrcache.RRsets.Set(k, newer)
		}, false})
	}
	for _, w := range writers {
		for _, c := range changes {
			t.Run(w.name+", "+c.name, func(t *testing.T) {
				rrcache := negCache(t)
				rrcache.RRsets.Set(k, CachedRRset{
					Name: qname, RRtype: dns.TypeA, Rcode: uint8(dns.RcodeSuccess), Context: ContextNoErrNoAns,
					State: ValidationStateInsecure, Ttl: 300, Expiration: Now().Add(300 * time.Second),
					NegAuthority:  []*core.RRset{{Name: "example.", RRtype: dns.TypeNSEC}},
					WildcardProof: []*core.RRset{{Name: "example.", RRtype: dns.TypeNSEC}},
				})
				judged := rrcache.Peek(qname, dns.TypeA)
				c.meanwhile(t, rrcache, judged)
				want := *rrcache.Peek(qname, dns.TypeA)

				w.write(rrcache, judged)

				got := rrcache.Peek(qname, dns.TypeA)
				switch {
				case got == nil:
					t.Fatal("entry gone after the write")
				case c.lands && got.State != w.marked:
					t.Errorf("the entry judged was not written: %s, want %s",
						ValidationStateToString[got.State], ValidationStateToString[w.marked])
				case !c.lands && (got.State != want.State || got.RRset != want.RRset):
					t.Errorf("the entry stored meanwhile took the verdict: %s, want %s as stored",
						ValidationStateToString[got.State], ValidationStateToString[want.State])
				}
			})
		}
	}
}

// changeField gives v, the field named field of a CachedRRset, another value.
func changeField(t *testing.T, field string, v reflect.Value) {
	t.Helper()
	if !v.CanSet() {
		t.Fatalf("field %s cannot be set: teach changeField to change it", field)
	}
	switch v.Interface().(type) {
	case time.Time:
		v.Set(reflect.ValueOf(v.Interface().(time.Time).Add(time.Second)))
		return
	case *core.RRset:
		v.Set(reflect.ValueOf(&core.RRset{Name: "other.example.", RRtype: dns.TypeA}))
		return
	case []*core.RRset:
		v.Set(reflect.ValueOf([]*core.RRset{{Name: "example.", RRtype: dns.TypeNSEC}}))
		return
	}
	switch v.Kind() {
	case reflect.String:
		v.SetString(v.String() + "x")
	case reflect.Bool:
		v.SetBool(!v.Bool())
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		v.SetUint(v.Uint() + 1)
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		v.SetInt(v.Int() + 1)
	default:
		t.Fatalf("field %s is a %s: teach changeField to change it", field, v.Type())
	}
}
