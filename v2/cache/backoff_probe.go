/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package cache

import (
	"time"

	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

// The probe of an endpoint in backoff (#1217). When every endpoint of a zone
// is held back, the IMR sends a query to the one whose backoff ends first all
// the same, rather than to none. The probe is claimed on each backoff that
// holds the endpoint, the server's and the zone's, so that a burst of queries
// sends one probe, not one each. The backoff itself is left as it is: a probe
// that fails is not recorded against it, and one that is answered clears it.
// An endpoint held back as lame or broken (RcodeIsLame) is not probed.

// RcodeIsLame reports whether a response with rcode books the address that
// gave it as lame or broken, held back for the LameDelegation policy, rather
// than on the ordinary failure schedule. For a zone's lameness
// (Zone.RecordZoneEndpointFailureForRcode) that is REFUSED, NOTAUTH and
// NOTIMP. For a server with no zone (AuthServer.RecordEndpointAddrFailureForRcode)
// it is NOTIMP only. SERVFAIL never is: a secondary that has not finished its
// first transfer says SERVFAIL for a few seconds.
func RcodeIsLame(rcode uint8, zoneScoped bool) bool {
	switch rcode {
	case dns.RcodeNotImplemented:
		return true
	case dns.RcodeRefused, dns.RcodeNotAuth:
		return zoneScoped
	}
	return false
}

// EndpointBackoff is what a backoff map says about one endpoint at a moment
// (EndpointBackoffAt): whether a backoff holds it back, until when, and
// whether as lame or broken (RcodeIsLame).
type EndpointBackoff struct {
	Held bool
	Ends time.Time
	Lame bool
}

func backoffAt(m map[AddrXport]*AddressBackoff, key AddrXport, now time.Time) EndpointBackoff {
	b, ok := m[key]
	if !ok || now.After(b.NextTry) {
		return EndpointBackoff{}
	}
	return EndpointBackoff{Held: true, Ends: b.NextTry, Lame: b.lame}
}

// claimProbe claims the probe of key in m: it reports false when key is not
// held back at now, when it is held back as lame, and when a probe of it
// claimed less than hold ago still holds. until is when the claim stops
// holding.
func claimProbe(m map[AddrXport]*AddressBackoff, key AddrXport, now time.Time, hold time.Duration) (until time.Time, ok bool) {
	b, exists := m[key]
	if !exists || now.After(b.NextTry) || b.lame || now.Before(b.probeUntil) {
		return time.Time{}, false
	}
	b.probeUntil = now.Add(hold)
	return b.probeUntil, true
}

func holdsProbe(m map[AddrXport]*AddressBackoff, key AddrXport, now time.Time) bool {
	b, exists := m[key]
	return exists && !b.lame && now.Before(b.probeUntil)
}

// holdsClaim reports whether the claim that holds until is the probe of key
// that holds at now: not one that ran out, and not one another query has
// made since.
func holdsClaim(m map[AddrXport]*AddressBackoff, key AddrXport, until, now time.Time) bool {
	b, exists := m[key]
	return exists && !b.lame && now.Before(b.probeUntil) && b.probeUntil.Equal(until)
}

// moveProbe makes the claim of key that holds until at now (holdsClaim) hold
// until to instead, and reports whether it did. A claim that ran out, or was
// released, or one made since by another query, is left as it is. A time to
// at or before now ends the claim.
func moveProbe(m map[AddrXport]*AddressBackoff, key AddrXport, until, now, to time.Time) bool {
	if !holdsClaim(m, key, until, now) {
		return false
	}
	m[key].probeUntil = to
	return true
}

// releaseProbe ends the claim that holds until: a claim made since, by
// another query, is left as it is.
func releaseProbe(m map[AddrXport]*AddressBackoff, key AddrXport, until time.Time) {
	if b, exists := m[key]; exists && b.probeUntil.Equal(until) {
		b.probeUntil = time.Time{}
	}
}

// EndpointBackoffAt is what the server backoff says about addr at port over t
// at now. Thread-safe.
func (as *AuthServer) EndpointBackoffAt(addr string, port uint16, t core.Transport, now time.Time) EndpointBackoff {
	if as == nil {
		return EndpointBackoff{}
	}
	as.mu.Lock()
	defer as.mu.Unlock()
	return backoffAt(as.AddressBackoffs, AddrXport{Addr: addr, Port: port, Transport: t}, now)
}

// ClaimEndpointBackoffProbe claims a probe of addr at port over t while its
// server backoff holds it back: one query sent to it all the same, which the
// IMR sends when every endpoint of a zone is held back. It reports false when
// the address is not in backoff at now, when the backoff holds it back as
// lame (RcodeIsLame), and when a probe of it was claimed less than hold ago,
// so that a burst of queries sends one probe, not one each. until is when the
// claim stops holding, which ReleaseEndpointBackoffProbe is given. The
// backoff itself is left as it is: a probe that fails is not recorded against
// it, and one that succeeds clears it (RecordEndpointAddrSuccess).
// Thread-safe.
func (as *AuthServer) ClaimEndpointBackoffProbe(addr string, port uint16, t core.Transport, now time.Time, hold time.Duration) (until time.Time, ok bool) {
	if as == nil {
		return time.Time{}, false
	}
	as.mu.Lock()
	defer as.mu.Unlock()
	return claimProbe(as.AddressBackoffs, AddrXport{Addr: addr, Port: port, Transport: t}, now, hold)
}

// HoldsEndpointBackoffProbe reports whether a probe of addr at port over t
// has been claimed (ClaimEndpointBackoffProbe) and still holds at now.
// Thread-safe.
func (as *AuthServer) HoldsEndpointBackoffProbe(addr string, port uint16, t core.Transport, now time.Time) bool {
	if as == nil {
		return false
	}
	as.mu.Lock()
	defer as.mu.Unlock()
	return holdsProbe(as.AddressBackoffs, AddrXport{Addr: addr, Port: port, Transport: t}, now)
}

// HoldsEndpointBackoffProbeClaim reports whether the probe of addr at port
// over t that ClaimEndpointBackoffProbe claimed until until still holds at
// now: it has not run out, nor been released, and the probe that holds is not
// one another query claimed after it ran out. Only that query may send it.
// Thread-safe.
func (as *AuthServer) HoldsEndpointBackoffProbeClaim(addr string, port uint16, t core.Transport, until, now time.Time) bool {
	if as == nil {
		return false
	}
	as.mu.Lock()
	defer as.mu.Unlock()
	return holdsClaim(as.AddressBackoffs, AddrXport{Addr: addr, Port: port, Transport: t}, until, now)
}

// MoveEndpointBackoffProbe makes the probe of addr at port over t that holds
// until until at now (HoldsEndpointBackoffProbeClaim) hold until to instead,
// and reports whether it did: later, for the query that holds it while its
// exchange runs, which may outlast the hold it was claimed with, and back
// once the exchange has ended. A claim that no longer holds is left as it
// is. A time to at or before now ends the claim. Thread-safe.
func (as *AuthServer) MoveEndpointBackoffProbe(addr string, port uint16, t core.Transport, until, now, to time.Time) bool {
	if as == nil {
		return false
	}
	as.mu.Lock()
	defer as.mu.Unlock()
	return moveProbe(as.AddressBackoffs, AddrXport{Addr: addr, Port: port, Transport: t}, until, now, to)
}

// ReleaseEndpointBackoffProbe ends the probe of addr at port over t that
// ClaimEndpointBackoffProbe claimed until until, for a query that sends none
// after all, so that the next one may probe at once. A claim made since is
// left as it is. Thread-safe.
func (as *AuthServer) ReleaseEndpointBackoffProbe(addr string, port uint16, t core.Transport, until time.Time) {
	if as == nil {
		return
	}
	as.mu.Lock()
	defer as.mu.Unlock()
	releaseProbe(as.AddressBackoffs, AddrXport{Addr: addr, Port: port, Transport: t}, until)
}

// EndpointBackoffAt is what the zone's backoff says about addr at port over t
// at now: one on the ordinary schedule, or lameness. A nil zone holds nothing
// back. Thread-safe.
func (z *Zone) EndpointBackoffAt(addr string, port uint16, t core.Transport, now time.Time) EndpointBackoff {
	if z == nil {
		return EndpointBackoff{}
	}
	z.mu.Lock()
	defer z.mu.Unlock()
	return backoffAt(z.AddressBackoffs, AddrXport{Addr: addr, Port: port, Transport: t}, now)
}

// ClaimEndpointBackoffProbe is AuthServer.ClaimEndpointBackoffProbe for the
// zone's backoff of addr at port over t: one on the ordinary schedule, a
// SERVFAIL's; never lameness. Thread-safe.
func (z *Zone) ClaimEndpointBackoffProbe(addr string, port uint16, t core.Transport, now time.Time, hold time.Duration) (until time.Time, ok bool) {
	if z == nil {
		return time.Time{}, false
	}
	z.mu.Lock()
	defer z.mu.Unlock()
	return claimProbe(z.AddressBackoffs, AddrXport{Addr: addr, Port: port, Transport: t}, now, hold)
}

// HoldsEndpointBackoffProbe is AuthServer.HoldsEndpointBackoffProbe for the
// zone's backoff. Thread-safe.
func (z *Zone) HoldsEndpointBackoffProbe(addr string, port uint16, t core.Transport, now time.Time) bool {
	if z == nil {
		return false
	}
	z.mu.Lock()
	defer z.mu.Unlock()
	return holdsProbe(z.AddressBackoffs, AddrXport{Addr: addr, Port: port, Transport: t}, now)
}

// HoldsEndpointBackoffProbeClaim is AuthServer.HoldsEndpointBackoffProbeClaim
// for the zone's backoff. Thread-safe.
func (z *Zone) HoldsEndpointBackoffProbeClaim(addr string, port uint16, t core.Transport, until, now time.Time) bool {
	if z == nil {
		return false
	}
	z.mu.Lock()
	defer z.mu.Unlock()
	return holdsClaim(z.AddressBackoffs, AddrXport{Addr: addr, Port: port, Transport: t}, until, now)
}

// MoveEndpointBackoffProbe is AuthServer.MoveEndpointBackoffProbe for the
// zone's backoff. Thread-safe.
func (z *Zone) MoveEndpointBackoffProbe(addr string, port uint16, t core.Transport, until, now, to time.Time) bool {
	if z == nil {
		return false
	}
	z.mu.Lock()
	defer z.mu.Unlock()
	return moveProbe(z.AddressBackoffs, AddrXport{Addr: addr, Port: port, Transport: t}, until, now, to)
}

// ReleaseEndpointBackoffProbe is AuthServer.ReleaseEndpointBackoffProbe for
// the zone's backoff. Thread-safe.
func (z *Zone) ReleaseEndpointBackoffProbe(addr string, port uint16, t core.Transport, until time.Time) {
	if z == nil {
		return
	}
	z.mu.Lock()
	defer z.mu.Unlock()
	releaseProbe(z.AddressBackoffs, AddrXport{Addr: addr, Port: port, Transport: t}, until)
}
