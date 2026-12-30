/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */
package cache

import (
	"context"
	"time"

	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

// primingAnchorKey marks a context in which an anchor's DNSKEY is already
// being fetched, so validation of that fetch does not start another.
type primingAnchorKey struct{}

// dsAnchorAbove returns the closest DS trust anchor at or above name, or "".
func (rrcache *RRsetCacheT) dsAnchorAbove(name string) string {
	for n := dns.Fqdn(name); ; n = parentOf(n) {
		if ta, ok := rrcache.anchor(n); ok && len(ta.ds) > 0 {
			return core.CanonicalizeName(n)
		}
		if n == "." {
			return ""
		}
	}
}

// primeDSAnchor fetches and validates the DNSKEY RRset of the DS trust anchor
// above name, when that set is not already Secure. A fetch that fails, or a
// set that does not validate, holds the anchor zone Bogus. The caller then
// judges data under it without asking the parent side for a DS.
func (rrcache *RRsetCacheT) primeDSAnchor(ctx context.Context, name string) {
	if ctx != nil && ctx.Value(primingAnchorKey{}) != nil {
		return
	}
	zone := rrcache.dsAnchorAbove(name)
	if zone == "" || !rrcache.canFetch(ctx) {
		return
	}
	if keys := rrcache.Get(zone, dns.TypeDNSKEY); keys != nil && keys.State == ValidationStateSecure {
		return
	}
	ctx = context.WithValue(ctx, primingAnchorKey{}, true)
	rrset, err := rrcache.Resolver.Fetch(ctx, zone, dns.TypeDNSKEY)
	if ctx.Err() != nil {
		return
	}
	if err != nil || rrset == nil || len(rrset.RRs) == 0 {
		rrcache.holdZoneBogus(zone, time.Time{})
		return
	}
	state, _, err := rrcache.validateDNSKEYs(ctx, rrset)
	if err != nil || state != ValidationStateSecure {
		rrcache.holdZoneBogus(zone, time.Time{})
	}
}
