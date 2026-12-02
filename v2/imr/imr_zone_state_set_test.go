/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */
package imr

import (
	"fmt"
	"sync"
	"testing"

	"github.com/johanix/tdns/v2/cache"
	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

// Two writers create a zone's entry concurrently: one through SetIfAbsent
// (ReferralChildState's path) which then books a lameness backoff on the
// entry it got, the other marking the zone Secure for a trust anchor. The
// backoff must survive. markAnchorZoneSecure used Get, then new, then Set,
// and when its Get missed, its Set replaced the first writer's entry and the
// backoff booked on it was lost (about one creation in twenty).
func TestZoneStateWriterKeepsConcurrentBackoff(t *testing.T) {
	imr := newTestImr(t)
	lost := 0
	const n = 2000
	for i := 0; i < n; i++ {
		name := fmt.Sprintf("z%d.example.", i)
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			imr.Cache.ZoneMap.SetIfAbsent(name, &cache.Zone{ZoneName: name, State: cache.ValidationStateInsecure})
			if z, ok := imr.Cache.ZoneMap.Get(name); ok {
				z.RecordZoneEndpointFailureForRcode("192.0.2.1", 0, core.TransportDo53, dns.RcodeRefused, false)
			}
		}()
		go func() {
			defer wg.Done()
			imr.markAnchorZoneSecure(name, "test")
		}()
		wg.Wait()
		z, _ := imr.Cache.ZoneMap.Get(name)
		if z.IsZoneEndpointAvailable("192.0.2.1", 0, core.TransportDo53) {
			lost++
		}
	}
	if lost > 0 {
		t.Errorf("lameness backoff lost in %d of %d concurrent creations", lost, n)
	}
}
