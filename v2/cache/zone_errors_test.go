/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */
package cache

import (
	"testing"
	"time"

	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

// A zone server that answers SERVFAIL gets the ordinary failure schedule, not
// the lame-delegation backoff. The case that found it: a secondary that has the
// zone configured but has not loaded it yet answers SERVFAIL for a few seconds,
// and booking that as lame shut every server of the zone out for an hour.
// REFUSED and NOTAUTH are still lameness.
func TestZoneRcodeBackoff_ServfailIsNotLame(t *testing.T) {
	prev := GetBackoffPolicy()
	t.Cleanup(func() { SetBackoffPolicy(prev) })
	SetBackoffPolicy(BackoffPolicy{
		FirstFailure:   15 * time.Second,
		MaxFailure:     time.Hour,
		Multiplier:     3.0,
		JitterFraction: 0,
		RoutingFailure: time.Hour,
		LameDelegation: 5 * time.Minute,
	})

	for _, tc := range []struct {
		name  string
		rcode int
		want  time.Duration
	}{
		{"SERVFAIL takes the first-failure backoff", dns.RcodeServerFailure, 15 * time.Second},
		{"REFUSED is a lame delegation", dns.RcodeRefused, 5 * time.Minute},
		{"NOTAUTH is a lame delegation", dns.RcodeNotAuth, 5 * time.Minute},
	} {
		t.Run(tc.name, func(t *testing.T) {
			z := &Zone{ZoneName: "example."}
			const addr = "192.0.2.1:53"
			before := time.Now()
			z.RecordZoneAddressFailureForRcode(addr, core.TransportDo53, uint8(tc.rcode), false)
			b := z.AddressBackoffs[AddrXport{Addr: addr, Transport: core.TransportDo53}]
			if b == nil {
				t.Fatal("no backoff recorded")
			}
			got := b.NextTry.Sub(before)
			if got < tc.want-time.Second || got > tc.want+time.Second {
				t.Errorf("backoff = %v, want %v", got.Round(time.Second), tc.want)
			}
		})
	}
}

// BookEndpointProbeAnswer books a probe's SERVFAIL on a zone whose backoff
// does not hold the endpoint, and claims the zone's next probe of it, in
// every case it books: also over a backoff that ran out while the probe's
// own exchange claim still held it, which the booking replaces. That no
// query comes between the booking and the claim holds by construction and
// is not tested here (see BookEndpointProbeAnswer). Over a backoff that has
// run out it books the next step of the schedule, as any SERVFAIL would.
// Over one that holds the endpoint it books nothing, claims nothing, and
// leaves that backoff as it was.
func TestBookEndpointProbeAnswer(t *testing.T) {
	prev := GetBackoffPolicy()
	t.Cleanup(func() { SetBackoffPolicy(prev) })
	SetBackoffPolicy(BackoffPolicy{FirstFailure: time.Minute, MaxFailure: time.Hour, Multiplier: 3,
		RoutingFailure: time.Hour, LameDelegation: 5 * time.Minute})
	const addr, hold = "192.0.2.1", 5 * time.Second
	key := AddrXport{Addr: addr, Transport: core.TransportDo53}
	book := func(z *Zone, now time.Time) bool {
		return z.BookEndpointProbeAnswer(addr, 0, core.TransportDo53, dns.RcodeServerFailure, now, hold, false)
	}

	t.Run("no backoff", func(t *testing.T) {
		z := &Zone{ZoneName: "example."}
		now := time.Now()
		if !book(z, now) {
			t.Fatal("not booked")
		}
		b := z.AddressBackoffs[key]
		if b == nil || b.FailureCount != 1 || !b.NextTry.Equal(now.Add(time.Minute)) {
			t.Fatalf("backoff %+v; want one failure, until a minute from now", b)
		}
		if !z.HoldsEndpointBackoffProbe(addr, 0, core.TransportDo53, now.Add(hold-time.Millisecond)) {
			t.Error("the zone's probe of the endpoint is not claimed")
		}
		if z.HoldsEndpointBackoffProbe(addr, 0, core.TransportDo53, now.Add(hold)) {
			t.Error("the zone's probe of the endpoint is claimed past the hold")
		}
	})

	t.Run("a backoff that has run out", func(t *testing.T) {
		z := &Zone{ZoneName: "example."}
		z.RecordZoneEndpointFailureForRcode(addr, 0, core.TransportDo53, dns.RcodeServerFailure, false)
		now := time.Now().Add(2 * time.Minute)
		if !book(z, now) {
			t.Fatal("not booked")
		}
		if b := z.AddressBackoffs[key]; b.FailureCount != 2 || !b.NextTry.Equal(now.Add(3*time.Minute)) {
			t.Fatalf("backoff %+v; want the second step, until three minutes from now", b)
		}
		if !z.HoldsEndpointBackoffProbe(addr, 0, core.TransportDo53, now) {
			t.Error("the zone's probe of the endpoint is not claimed")
		}
	})

	// The probe was claimed while the zone's backoff held the endpoint,
	// and its exchange held the claim longer than hold (holdForExchange).
	// The backoff runs out during the exchange, and the SERVFAIL is
	// booked: the zone's next probe is claimed for hold from the booking,
	// and the probe's exchangeEnded, moving its exchange claim back to the
	// hold it was made with, already past, leaves that claim as it is.
	// Given way to, the exchange claim left the booking unclaimed, and the
	// move then ended it: the zone held the endpoint with its probe
	// unclaimed.
	t.Run("a backoff that ran out under the probe's exchange claim", func(t *testing.T) {
		z := &Zone{ZoneName: "example."}
		z.RecordZoneEndpointFailureForRcode(addr, 0, core.TransportDo53, dns.RcodeServerFailure, false)
		claimAt := z.AddressBackoffs[key].NextTry.Add(-time.Second)
		until, ok := z.ClaimEndpointBackoffProbe(addr, 0, core.TransportDo53, claimAt, hold)
		if !ok {
			t.Fatal("setup: the probe not claimed")
		}
		exchange := claimAt.Add(4 * hold)
		if !z.MoveEndpointBackoffProbe(addr, 0, core.TransportDo53, until, claimAt, exchange) {
			t.Fatal("setup: the claim not held for the exchange")
		}
		now := claimAt.Add(2 * hold)
		if !book(z, now) {
			t.Fatal("not booked")
		}
		if b := z.AddressBackoffs[key]; b.FailureCount != 2 {
			t.Fatalf("backoff %+v; want the second step", b)
		}
		if !z.HoldsEndpointBackoffProbeClaim(addr, 0, core.TransportDo53, now.Add(hold), now) {
			t.Error("the zone's next probe is not claimed for hold from the booking")
		}
		if z.MoveEndpointBackoffProbe(addr, 0, core.TransportDo53, exchange, now, until) {
			t.Error("the probe's exchangeEnded moved a claim the booking replaced")
		}
		if !z.HoldsEndpointBackoffProbe(addr, 0, core.TransportDo53, now.Add(hold-time.Millisecond)) {
			t.Error("after exchangeEnded the zone holds the endpoint with its probe unclaimed")
		}
	})

	t.Run("a backoff that holds", func(t *testing.T) {
		z := &Zone{ZoneName: "example."}
		z.RecordZoneEndpointFailureForRcode(addr, 0, core.TransportDo53, dns.RcodeServerFailure, false)
		before := *z.AddressBackoffs[key]
		now := time.Now()
		if book(z, now) {
			t.Fatal("booked over a backoff that holds the endpoint")
		}
		if b := z.AddressBackoffs[key]; b.FailureCount != before.FailureCount || !b.NextTry.Equal(before.NextTry) {
			t.Errorf("backoff %+v; want it as it was, %+v", b, before)
		}
		if z.HoldsEndpointBackoffProbe(addr, 0, core.TransportDo53, now) {
			t.Error("the zone's probe of the endpoint is claimed")
		}
	})
}

// BookEndpointProbeLameness books a probe's lameness on the zone's backoff
// and, where the claim on the endpoint is still the probe's own, gives it the
// hold it was made with, as the probe's exchangeEnded gives it for any other
// answer: a SERVFAIL booked over the lame entry afterwards leaves the next
// probe waiting no longer than the probe's own hold. A claim another query
// made since is left as it is, and with no claim of its own (a zero until)
// the booking moves nothing.
func TestBookEndpointProbeLameness(t *testing.T) {
	prev := GetBackoffPolicy()
	t.Cleanup(func() { SetBackoffPolicy(prev) })
	SetBackoffPolicy(BackoffPolicy{FirstFailure: time.Minute, MaxFailure: time.Hour, Multiplier: 3,
		RoutingFailure: time.Hour, LameDelegation: 5 * time.Minute})
	const addr, hold = "192.0.2.1", 5 * time.Second
	key := AddrXport{Addr: addr, Transport: core.TransportDo53}
	// probed is a zone whose backoff holds the endpoint after a SERVFAIL,
	// with a probe claimed at claimAt and held for its exchange.
	probed := func(t *testing.T) (z *Zone, claimAt, exchange time.Time) {
		t.Helper()
		z = &Zone{ZoneName: "example."}
		z.RecordZoneEndpointFailureForRcode(addr, 0, core.TransportDo53, dns.RcodeServerFailure, false)
		claimAt = time.Now()
		until, ok := z.ClaimEndpointBackoffProbe(addr, 0, core.TransportDo53, claimAt, hold)
		if !ok {
			t.Fatal("setup: the probe not claimed")
		}
		exchange = claimAt.Add(4 * hold)
		if !z.MoveEndpointBackoffProbe(addr, 0, core.TransportDo53, until, claimAt, exchange) {
			t.Fatal("setup: the claim not held for the exchange")
		}
		return z, claimAt, exchange
	}

	t.Run("the probe's own claim", func(t *testing.T) {
		z, claimAt, exchange := probed(t)
		if !z.BookEndpointProbeLameness(addr, 0, core.TransportDo53, dns.RcodeRefused, exchange, claimAt.Add(hold), false) {
			t.Fatal("the probe's claim was not given its hold")
		}
		if b := z.EndpointBackoffAt(addr, 0, core.TransportDo53, time.Now()); !b.Held || !b.Lame {
			t.Fatalf("backoff %+v; want the endpoint held back as lame", b)
		}
		if got := z.AddressBackoffs[key].FailureCount; got != 2 {
			t.Errorf("the backoff counts %d failures, want 2: the SERVFAIL and the lameness", got)
		}
		z.RecordZoneEndpointFailureForRcode(addr, 0, core.TransportDo53, dns.RcodeServerFailure, false)
		if z.HoldsEndpointBackoffProbe(addr, 0, core.TransportDo53, claimAt.Add(hold)) {
			t.Error("after a SERVFAIL over the lameness the probe's exchange hold still claims the next probe")
		}
		if !z.HoldsEndpointBackoffProbe(addr, 0, core.TransportDo53, claimAt.Add(hold-time.Millisecond)) {
			t.Error("after a SERVFAIL over the lameness the probe's own hold is gone")
		}
	})

	t.Run("a claim made since by another query", func(t *testing.T) {
		z, claimAt, exchange := probed(t)
		other := exchange.Add(time.Second)
		z.AddressBackoffs[key].probeUntil = other
		if z.BookEndpointProbeLameness(addr, 0, core.TransportDo53, dns.RcodeRefused, exchange, claimAt.Add(hold), false) {
			t.Error("another query's claim was moved")
		}
		if got := z.AddressBackoffs[key].probeUntil; !got.Equal(other) {
			t.Errorf("the claim holds until %s, want the other query's, %s", got, other)
		}
	})

	t.Run("no claim of its own", func(t *testing.T) {
		z := &Zone{ZoneName: "example."}
		if z.BookEndpointProbeLameness(addr, 0, core.TransportDo53, dns.RcodeNotImplemented, time.Time{}, time.Now(), false) {
			t.Error("a zero until moved a claim")
		}
		if b := z.EndpointBackoffAt(addr, 0, core.TransportDo53, time.Now()); !b.Held || !b.Lame {
			t.Errorf("backoff %+v; want the endpoint held back as lame", b)
		}
		if got := z.AddressBackoffs[key].probeUntil; !got.IsZero() {
			t.Errorf("the claim holds until %s, want none", got)
		}
	})

	t.Run("nil zone", func(t *testing.T) {
		var z *Zone
		if z.BookEndpointProbeLameness(addr, 0, core.TransportDo53, dns.RcodeRefused, time.Now(), time.Now(), false) {
			t.Error("a nil zone reported a moved claim")
		}
	})
}
