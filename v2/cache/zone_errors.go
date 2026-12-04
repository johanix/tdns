/*
 * Copyright (c) 2024 Johan Stenstam, johani@johani.org
 */
package cache

import (
	"fmt"
	"time"

	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

// RecordZoneAddressFailureForRcode records a zone-specific failure for the
// given (address, transport) tuple based on a DNS response code.
// REFUSED / NOTAUTH signal lame delegation and get the policy's
// LameDelegation backoff. NOTIMP is kept at a longer fixed 6h since it
// indicates the server speaks DNS but lacks features we need. These three
// are lameness (RcodeIsLame), which is never probed while it holds an
// address back. Other rcodes, SERVFAIL among them, follow the standard
// exponential schedule. Thread-safe.
func (z *Zone) RecordZoneAddressFailureForRcode(addr string, t core.Transport, rcode uint8, debug bool) {
	z.RecordZoneEndpointFailureForRcode(addr, 0, t, rcode, debug)
}

// RecordZoneEndpointFailureForRcode is RecordZoneAddressFailureForRcode for
// addr at port (0 for the transport's default). Thread-safe.
func (z *Zone) RecordZoneEndpointFailureForRcode(addr string, port uint16, t core.Transport, rcode uint8, debug bool) {
	if z == nil {
		return
	}
	z.mu.Lock()
	defer z.mu.Unlock()
	z.recordEndpointFailure(AddrXport{Addr: addr, Port: port, Transport: t}, rcode, time.Now(), debug)
}

// BookEndpointProbeAnswer books rcode, the answer on the ordinary schedule
// (a SERVFAIL) to a probe of addr at port over t, on the zone's backoff, as
// RecordZoneEndpointFailureForRcode books any, and claims the zone's next
// probe of the endpoint for hold, as a probe claims it
// (ClaimEndpointBackoffProbe). It books nothing, and reports false, when the
// zone's backoff holds the endpoint at now already: the answer confirms
// that backoff, which it must not lengthen. The check, the booking and the
// claim are one step, made in one critical section under the zone's lock:
// were the claim made apart from the booking, a query that came in between
// would find the endpoint held back for the zone with its probe unclaimed,
// and send a second probe.
//
// Whatever it books on the ordinary schedule, it claims: the claim replaces
// any left on the backoff, rather than give way to it as a probe's claim gives
// way to another's. A claim on a backoff that no longer holds the endpoint is
// the probe's own exchange claim, still held while the exchange runs (imr's
// backoffClaim.holdForExchange), or one left from before. Given way to, it
// left the booking unclaimed, and the probe's exchangeEnded then moved that
// claim back to its first hold, already past when the exchange took longer
// than that: the zone held the endpoint with its probe unclaimed, and the next
// query sent a second probe at once. Replaced, the exchange claim is no longer
// the probe's to move, and exchangeEnded leaves it as it is. That the claim
// follows every booking is tested; that no query comes between the two is by
// construction, since interleaving one would take a hook inside the lock, a
// test of where the hook sits rather than of the step. Thread-safe.
func (z *Zone) BookEndpointProbeAnswer(addr string, port uint16, t core.Transport, rcode uint8, now time.Time, hold time.Duration, debug bool) bool {
	if z == nil {
		return false
	}
	z.mu.Lock()
	defer z.mu.Unlock()
	key := AddrXport{Addr: addr, Port: port, Transport: t}
	if backoffAt(z.AddressBackoffs, key, now).Held {
		return false
	}
	z.recordEndpointFailure(key, rcode, now, debug)
	if b := z.AddressBackoffs[key]; !b.lame {
		b.probeUntil = now.Add(hold)
	}
	return true
}

// BookEndpointProbeLameness books rcode, lameness (RcodeIsLame) that answers
// a probe of addr at port over t, on the zone's backoff, as
// RecordZoneEndpointFailureForRcode books it. Where the claim on the
// endpoint is still the probe's own, the one that holds until, it gives that
// claim the hold it was made with, hold, in the same step, and reports true.
// The probe's exchangeEnded does that for any other answer once it is
// booked. It cannot for lameness: a lame entry holds no claim (holdsClaim),
// and the exchange's longer hold (imr's holdForExchange) was left on the
// entry. Should the entry stop being lame early, by a SERVFAIL booked over
// it, the zone's next probe waited for the exchange hold rather than the
// probe's own. A zero until moves nothing, nor does a claim another query
// made since. Thread-safe.
func (z *Zone) BookEndpointProbeLameness(addr string, port uint16, t core.Transport, rcode uint8, until, hold time.Time, debug bool) bool {
	if z == nil {
		return false
	}
	z.mu.Lock()
	defer z.mu.Unlock()
	key := AddrXport{Addr: addr, Port: port, Transport: t}
	z.recordEndpointFailure(key, rcode, time.Now(), debug)
	b := z.AddressBackoffs[key]
	if until.IsZero() || !b.probeUntil.Equal(until) {
		return false
	}
	b.probeUntil = hold
	return true
}

// recordEndpointFailure is RecordZoneEndpointFailureForRcode for key at now,
// with z.mu held.
func (z *Zone) recordEndpointFailure(key AddrXport, rcode uint8, now time.Time, debug bool) {
	if z.AddressBackoffs == nil {
		z.AddressBackoffs = make(map[AddrXport]*AddressBackoff)
	}
	backoff, exists := z.AddressBackoffs[key]

	var backoffDuration time.Duration
	var errMsg string
	switch rcode {
	// SERVFAIL is not evidence of lameness: a server that has the zone
	// configured but not loaded yet -- a secondary that has not finished its
	// first transfer -- says SERVFAIL for a few seconds. Booked as lame, that
	// shut the zone's servers out for the full LameDelegation backoff. It
	// takes the ordinary failure schedule below, as the server-scoped path
	// already does (RecordAddressFailureForRcode).
	case dns.RcodeRefused, dns.RcodeNotAuth:
		backoffDuration = applyJitter(GetBackoffPolicy().LameDelegation)
		if debug {
			errMsg = fmt.Sprintf("rcode=%d: lame delegation", rcode)
		}
	case dns.RcodeNotImplemented:
		backoffDuration = 6 * time.Hour
		if debug {
			errMsg = "rcode=NOTIMP; backoff=6h"
		}
	default:
		var count uint8
		if exists {
			count = backoff.FailureCount
		}
		backoffDuration = applyJitter(exponentialBackoff(count))
		if debug {
			errMsg = fmt.Sprintf("rcode=%d", rcode)
		}
	}

	lame := RcodeIsLame(rcode, true)
	if !exists {
		z.AddressBackoffs[key] = &AddressBackoff{
			NextTry:      now.Add(backoffDuration),
			FailureCount: 1,
			LastError:    errMsg,
			lame:         lame,
		}
		return
	}
	backoff.NextTry = now.Add(backoffDuration)
	backoff.lame = lame
	if debug {
		backoff.LastError = errMsg
	}
	if backoff.FailureCount < 255 {
		backoff.FailureCount++
	}
}

// IsZoneAddrXportAvailable returns true if the (address, transport) tuple is
// not in zone-specific backoff (or its backoff has expired). Thread-safe.
func (z *Zone) IsZoneAddrXportAvailable(addr string, t core.Transport) bool {
	return z.IsZoneEndpointAvailable(addr, 0, t)
}

// IsZoneEndpointAvailable is IsZoneAddrXportAvailable for addr at port (0 for
// the transport's default). Thread-safe.
func (z *Zone) IsZoneEndpointAvailable(addr string, port uint16, t core.Transport) bool {
	if z == nil {
		return true // No zone-specific restrictions
	}
	z.mu.Lock()
	defer z.mu.Unlock()
	if z.AddressBackoffs == nil {
		return true
	}
	backoff, exists := z.AddressBackoffs[AddrXport{Addr: addr, Port: port, Transport: t}]
	if !exists {
		return true
	}
	return time.Now().After(backoff.NextTry)
}

// SnapshotAddressBackoffs returns a copy of the zone's (address, transport)
// backoff map containing only entries whose NextTry is still in the future.
// Mirrors AuthServer.SnapshotAddressBackoffs. Thread-safe.
func (z *Zone) SnapshotAddressBackoffs(now time.Time) map[AddrXport]*AddressBackoff {
	if z == nil {
		return nil
	}
	z.mu.Lock()
	defer z.mu.Unlock()
	if len(z.AddressBackoffs) == 0 {
		return nil
	}
	snap := make(map[AddrXport]*AddressBackoff)
	for key, backoff := range z.AddressBackoffs {
		if backoff.NextTry.After(now) {
			snap[key] = &AddressBackoff{
				NextTry:      backoff.NextTry,
				FailureCount: backoff.FailureCount,
				LastError:    backoff.LastError,
			}
		}
	}
	if len(snap) == 0 {
		return nil
	}
	return snap
}

// RecordZoneAddressSuccess clears any zone-specific backoff for the given
// (address, transport) tuple. Thread-safe.
func (z *Zone) RecordZoneAddressSuccess(addr string, t core.Transport) {
	z.RecordZoneEndpointSuccess(addr, 0, t)
}

// RecordZoneEndpointSuccess is RecordZoneAddressSuccess for addr at port (0
// for the transport's default). Thread-safe.
func (z *Zone) RecordZoneEndpointSuccess(addr string, port uint16, t core.Transport) {
	if z == nil {
		return
	}
	z.mu.Lock()
	defer z.mu.Unlock()
	if z.AddressBackoffs != nil {
		delete(z.AddressBackoffs, AddrXport{Addr: addr, Port: port, Transport: t})
	}
}
