/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */
package imr

import (
	"context"
	"fmt"
	"testing"
	"time"

	cache "github.com/johanix/tdns/v2/cache"
	core "github.com/johanix/tdns/v2/core"
	"github.com/johanix/tdns/v2/edns0"
	"github.com/miekg/dns"
)

// #1233: a walk or a fallback that waits for a nameserver's address lookup
// reads the server again once the lookup has ended. The cache may have
// evicted the instance it took before it waited (cache/authserver_slots.go):
// the lookup then stored its addresses on the instance the cache holds now,
// and the one the waiter held has none. Here the cache has no hold and one
// slot, and both the lookup's instance and the waiter's are evicted while the
// lookup runs: the case the hold keeps from happening in a resolver. Uses the
// auth double and helpers of imr_oob_servers_stored_test.go.
func TestWaiterReadsServerAgainAfterEviction(t *testing.T) {
	for _, tc := range []struct {
		name string
		run  func(ctx context.Context, imr *Imr) error
	}{
		{"walkGluelessZone", func(ctx context.Context, imr *Imr) error {
			rrset, _, _, _, err := imr.walkGluelessZone(ctx, "host."+oobZone, dns.TypeA, oobZone, false, map[string]bool{}, edns0.PrivacyNone)
			if err == nil && (rrset == nil || len(rrset.RRs) != 1) {
				err = fmt.Errorf("answer %v, want the double's A", rrset)
			}
			return err
		}},
		{"expandServerMapWithMissingNS", func(ctx context.Context, imr *Imr) error {
			sm := map[string]*cache.AuthServer{}
			if got := imr.expandServerMapWithMissingNS(ctx, "host."+oobZone, dns.TypeA, sm); got != 1 {
				return fmt.Errorf("expandServerMapWithMissingNS = %d, want 1", got)
			}
			if len(sm[cache.ServerKey(oobNSName)].GetAddrs()) == 0 {
				return fmt.Errorf("the caller's map has no %s with addresses", oobNSName)
			}
			return nil
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := startOOBAuthDouble(t, 500*time.Millisecond)
			imr := newOOBTestImr(t, d)
			imr.Cache.SetAuthServerSlots(1)
			imr.Cache.SetAuthServerHold(0)
			cacheDelegation(imr.Cache, oobZone)
			if err := imr.Cache.AddServers(oobZone, map[string]*cache.AuthServer{}); err != nil {
				t.Fatalf("AddServers: %v", err)
			}
			fill := 0
			// evict makes new names until the cache no longer holds
			// oobNSName's instance once it holds one.
			evict := func(what string) {
				t.Helper()
				deadline := time.Now().Add(2 * time.Second)
				for !imr.Cache.AuthServerMap.Has(oobNSName) {
					if time.Now().After(deadline) {
						t.Fatalf("%s never took an instance of %s", what, oobNSName)
					}
					time.Sleep(time.Millisecond)
				}
				for imr.Cache.AuthServerMap.Has(oobNSName) {
					if fill++; fill > 1000 {
						t.Fatalf("the cache kept %s's instance of %s", what, oobNSName)
					}
					imr.Cache.GetOrCreateAuthServer(fmt.Sprintf("fill%d.example.", fill))
				}
			}

			// The background lookup a referral would start.
			done := imr.nsLookup(context.Background(), oobNSName, oobZone)
			evict("the lookup")
			waited := make(chan error, 1)
			go func() { waited <- tc.run(context.Background(), imr) }()
			evict("the waiter")
			select {
			case <-done:
				t.Fatal("the lookup ended before both instances were evicted")
			default:
			}
			select {
			case err := <-waited:
				if err != nil {
					t.Error(err)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("the waiter did not return")
			}
		})
	}
}

// The lookup whose instance the cache evicts while it runs stores the
// addresses on the instance the cache holds now, and then replays the
// signal the cache holds for the nameserver. The instance the zone's map
// lists takes it, not only the evicted one the lookup held: the replay
// reaches every instance a zone's map lists (installTransportRRset).
func TestEvictedLookupSignalReachesTheListedServer(t *testing.T) {
	d := startOOBAuthDouble(t, 500*time.Millisecond)
	imr := newOOBTestImr(t, d)
	imr.Cache.SetAuthServerSlots(1)
	imr.Cache.SetAuthServerHold(0)
	cacheDelegation(imr.Cache, oobZone)
	owner := transportOwnerForNS(oobNSName)
	rr, err := dns.NewRR(owner + ` 3600 IN SVCB 1 . oots="do53:100,dot:50"`)
	if err != nil {
		t.Fatalf("setup: %v", err)
	}
	imr.Cache.Set(owner, dns.TypeSVCB, &cache.CachedRRset{
		Name: owner, RRtype: dns.TypeSVCB, Context: cache.ContextAnswer,
		State: cache.ValidationStateNone, Expiration: time.Now().Add(time.Hour),
		RRset: &core.RRset{Name: owner, Class: dns.ClassINET, RRtype: dns.TypeSVCB, RRs: []dns.RR{rr}},
	})

	done := imr.nsLookup(context.Background(), oobNSName, oobZone)
	deadline := time.Now().Add(2 * time.Second)
	for !imr.Cache.AuthServerMap.Has(oobNSName) {
		if time.Now().After(deadline) {
			t.Fatalf("the lookup never took an instance of %s", oobNSName)
		}
		time.Sleep(time.Millisecond)
	}
	held, _ := imr.Cache.AuthServerMap.Get(oobNSName)
	for fill := 0; imr.Cache.AuthServerMap.Has(oobNSName); {
		if fill++; fill > 1000 {
			t.Fatalf("the cache kept the lookup's instance of %s", oobNSName)
		}
		imr.Cache.GetOrCreateAuthServer(fmt.Sprintf("fill%d.example.", fill))
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the address lookup did not end")
	}

	stored, _ := imr.Cache.ServerMapCopy(oobZone)
	listed := stored[cache.ServerKey(oobNSName)]
	if listed == nil {
		t.Fatalf("%s lists no %s", oobZone, oobNSName)
	}
	if listed == held {
		t.Fatal("setup: the zone lists the instance the cache evicted")
	}
	if w := listed.GetTransportWeights(); w[core.TransportDoT] != 50 {
		t.Errorf("the listed instance's weights %v, want the cached signal's dot:50", w)
	}
}
