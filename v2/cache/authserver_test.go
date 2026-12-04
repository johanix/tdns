/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package cache

import (
	"fmt"
	"testing"
	"time"

	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

// TestAddrXportKeying_PerTransportIsolation verifies that recording a failure
// against one transport does not affect availability of the same address on
// a different transport.
func TestAddrXportKeying_PerTransportIsolation(t *testing.T) {
	as := NewAuthServer("ns1.example.")
	as.SetAddrs([]string{"127.0.0.1"})

	if !as.IsAddrXportAvailable("127.0.0.1", core.TransportDo53) {
		t.Fatal("fresh tuple should be available")
	}

	as.RecordAddressFailure("127.0.0.1", core.TransportDoT, fmt.Errorf("tls handshake failed"))

	if as.IsAddrXportAvailable("127.0.0.1", core.TransportDoT) {
		t.Error("(addr, DoT) should be in backoff after a failure")
	}
	if !as.IsAddrXportAvailable("127.0.0.1", core.TransportDo53) {
		t.Error("(addr, Do53) should still be available — DoT failure must not poison Do53")
	}
	if !as.IsAddrXportAvailable("127.0.0.1", core.TransportDoH) {
		t.Error("(addr, DoH) should still be available — DoT failure must not poison DoH")
	}
}

// A probe of an address in backoff is claimed once per hold, only while the
// address is in backoff, and leaves the backoff as it was; an answer clears
// the backoff and the claim with it. A released claim lets the next query
// probe at once.
func TestEndpointBackoffProbeClaim(t *testing.T) {
	as := NewAuthServer("ns-probe.example.")
	const addr = "192.0.2.9"
	claim := func(t core.Transport, at time.Time) bool {
		_, ok := as.ClaimEndpointBackoffProbe(addr, 0, t, at, time.Second)
		return ok
	}
	now := time.Now()
	if claim(core.TransportDo53, now) {
		t.Fatal("claimed a probe of an address not in backoff")
	}
	as.RecordAddressFailure(addr, core.TransportDo53, fmt.Errorf("i/o timeout"))
	before := *as.SnapshotAddressBackoffs(now)[AddrXport{Addr: addr, Transport: core.TransportDo53}]
	if b := as.EndpointBackoffAt(addr, 0, core.TransportDo53, now); !b.Held || b.Lame || !b.Ends.Equal(before.NextTry) {
		t.Fatalf("EndpointBackoffAt = %+v; want held until %s, not lame", b, before.NextTry)
	}
	if claim(core.TransportDoT, now) {
		t.Error("claimed a probe over a transport that is not in backoff")
	}
	until, ok := as.ClaimEndpointBackoffProbe(addr, 0, core.TransportDo53, now, time.Second)
	if !ok {
		t.Fatal("no probe of an address in backoff")
	}
	if !as.HoldsEndpointBackoffProbe(addr, 0, core.TransportDo53, now) {
		t.Error("the claimed probe does not hold")
	}
	if claim(core.TransportDo53, now.Add(500*time.Millisecond)) {
		t.Error("a second probe within the hold")
	}
	as.ReleaseEndpointBackoffProbe(addr, 0, core.TransportDo53, until)
	if as.HoldsEndpointBackoffProbe(addr, 0, core.TransportDo53, now) {
		t.Error("the probe holds after it was released")
	}
	if !claim(core.TransportDo53, now) {
		t.Error("no probe after the claim was released")
	}
	later := now.Add(1500 * time.Millisecond)
	if as.HoldsEndpointBackoffProbe(addr, 0, core.TransportDo53, later) {
		t.Error("the probe still holds after its hold")
	}
	if !claim(core.TransportDo53, later) {
		t.Error("no probe after the hold")
	}
	// A release by a query whose claim ran out leaves the one made since.
	as.ReleaseEndpointBackoffProbe(addr, 0, core.TransportDo53, now.Add(time.Second))
	if !as.HoldsEndpointBackoffProbe(addr, 0, core.TransportDo53, later) {
		t.Error("an old claim's release ended the claim made since")
	}
	after := *as.SnapshotAddressBackoffs(now)[AddrXport{Addr: addr, Transport: core.TransportDo53}]
	if after.FailureCount != before.FailureCount || !after.NextTry.Equal(before.NextTry) {
		t.Errorf("claiming changed the backoff: %+v, was %+v", after, before)
	}
	if claim(core.TransportDo53, before.NextTry.Add(time.Millisecond)) {
		t.Error("claimed a probe after the backoff ended")
	}
	as.RecordAddressSuccess(addr, core.TransportDo53)
	if as.HoldsEndpointBackoffProbe(addr, 0, core.TransportDo53, later) {
		t.Error("the probe holds after an answer cleared the backoff")
	}
}

// A claim that ran out is not the probe that holds once another query has
// claimed it since, though a probe of the address holds: only the claim that
// holds may be sent, so that a query that stalled past its hold does not send
// a second probe beside the new claim's. On a server's backoff and a zone's
// alike.
func TestEndpointBackoffProbeClaimIsTheCallers(t *testing.T) {
	const addr = "192.0.2.11"
	now := time.Now()
	stale := now.Add(-2 * time.Second)
	as := NewAuthServer("ns-claim.example.")
	as.RecordAddressFailure(addr, core.TransportDo53, fmt.Errorf("i/o timeout"))
	z := &Zone{ZoneName: "claim.example."}
	z.RecordZoneEndpointFailureForRcode(addr, 0, core.TransportDo53, dns.RcodeServerFailure, false)
	type owner struct {
		name  string
		claim func(at time.Time) (time.Time, bool)
		holds func(until, at time.Time) bool
	}
	for _, o := range []owner{
		{"server",
			func(at time.Time) (time.Time, bool) {
				return as.ClaimEndpointBackoffProbe(addr, 0, core.TransportDo53, at, time.Second)
			},
			func(until, at time.Time) bool {
				return as.HoldsEndpointBackoffProbeClaim(addr, 0, core.TransportDo53, until, at)
			}},
		{"zone",
			func(at time.Time) (time.Time, bool) {
				return z.ClaimEndpointBackoffProbe(addr, 0, core.TransportDo53, at, time.Second)
			},
			func(until, at time.Time) bool {
				return z.HoldsEndpointBackoffProbeClaim(addr, 0, core.TransportDo53, until, at)
			}},
	} {
		a, ok := o.claim(stale)
		if !ok {
			t.Fatalf("%s: setup: no probe of an address in backoff", o.name)
		}
		if !o.holds(a, stale) {
			t.Errorf("%s: the claim does not hold within its hold", o.name)
		}
		b, ok := o.claim(now)
		if !ok {
			t.Fatalf("%s: no probe after the first claim ran out", o.name)
		}
		if o.holds(a, now) {
			t.Errorf("%s: the claim that ran out holds beside the one made since", o.name)
		}
		if !o.holds(b, now) {
			t.Errorf("%s: the claim made since does not hold", o.name)
		}
		if o.holds(time.Time{}, now) {
			t.Errorf("%s: no claim at all holds", o.name)
		}
	}
	var nilZone *Zone
	if nilZone.HoldsEndpointBackoffProbeClaim(addr, 0, core.TransportDo53, now, now) {
		t.Error("a nil zone holds a claim")
	}
}

// A claim that holds can be made to hold longer, as a probe's exchange
// keeps it, and back again; one that no longer holds, or that another query
// has made since, is left as it is. A time already past ends the claim. On a
// server's backoff and a zone's alike.
func TestEndpointBackoffProbeClaimMoves(t *testing.T) {
	const addr = "192.0.2.12"
	now := time.Now()
	as := NewAuthServer("ns-move.example.")
	as.RecordAddressFailure(addr, core.TransportDo53, fmt.Errorf("i/o timeout"))
	z := &Zone{ZoneName: "move.example."}
	z.RecordZoneEndpointFailureForRcode(addr, 0, core.TransportDo53, dns.RcodeServerFailure, false)
	type owner struct {
		name  string
		claim func(at time.Time) (time.Time, bool)
		holds func(until, at time.Time) bool
		move  func(until, at, to time.Time) bool
	}
	for _, o := range []owner{
		{"server",
			func(at time.Time) (time.Time, bool) {
				return as.ClaimEndpointBackoffProbe(addr, 0, core.TransportDo53, at, time.Second)
			},
			func(until, at time.Time) bool {
				return as.HoldsEndpointBackoffProbeClaim(addr, 0, core.TransportDo53, until, at)
			},
			func(until, at, to time.Time) bool {
				return as.MoveEndpointBackoffProbe(addr, 0, core.TransportDo53, until, at, to)
			}},
		{"zone",
			func(at time.Time) (time.Time, bool) {
				return z.ClaimEndpointBackoffProbe(addr, 0, core.TransportDo53, at, time.Second)
			},
			func(until, at time.Time) bool {
				return z.HoldsEndpointBackoffProbeClaim(addr, 0, core.TransportDo53, until, at)
			},
			func(until, at, to time.Time) bool {
				return z.MoveEndpointBackoffProbe(addr, 0, core.TransportDo53, until, at, to)
			}},
	} {
		held, ok := o.claim(now)
		if !ok {
			t.Fatalf("%s: setup: no probe of an address in backoff", o.name)
		}
		longer := now.Add(10 * time.Second)
		if !o.move(held, now, longer) {
			t.Fatalf("%s: the claim that holds was not moved", o.name)
		}
		if o.holds(held, now) || !o.holds(longer, now.Add(5*time.Second)) {
			t.Errorf("%s: the moved claim does not hold until its new time alone", o.name)
		}
		if _, ok := o.claim(now.Add(5 * time.Second)); ok {
			t.Errorf("%s: another probe was claimed while the moved claim held", o.name)
		}
		if o.move(held, now, longer) {
			t.Errorf("%s: the claim was moved by the time it no longer holds until", o.name)
		}
		// Back to its own hold, which has passed: the claim has ended.
		later := now.Add(2 * time.Second)
		if !o.move(longer, later, held) {
			t.Fatalf("%s: the claim was not moved back", o.name)
		}
		if o.holds(held, later) {
			t.Errorf("%s: a claim moved back to a time past still holds", o.name)
		}
		since, ok := o.claim(later)
		if !ok {
			t.Fatalf("%s: no probe once the claim was moved back past its hold", o.name)
		}
		if o.move(held, later, longer) || o.move(longer, later, held) {
			t.Errorf("%s: a claim that ended was moved, over the one made since", o.name)
		}
		if !o.holds(since, later) {
			t.Errorf("%s: the claim made since does not hold", o.name)
		}
	}
	var nilZone *Zone
	var nilServer *AuthServer
	if nilZone.MoveEndpointBackoffProbe(addr, 0, core.TransportDo53, now, now, now) || nilServer.MoveEndpointBackoffProbe(addr, 0, core.TransportDo53, now, now, now) {
		t.Error("a nil zone or server moved a claim")
	}
}

// A zone's backoff on the ordinary schedule, a SERVFAIL's, is probed as a
// server backoff is. Lameness is not: REFUSED, NOTAUTH and NOTIMP hold the
// address back for the zone, and no probe is claimed for it, nor is one
// claimed earlier held once the address is booked lame.
func TestZoneEndpointBackoffProbeClaim(t *testing.T) {
	z := &Zone{ZoneName: "probe.example."}
	const addr = "192.0.2.10"
	now := time.Now()
	z.RecordZoneEndpointFailureForRcode(addr, 0, core.TransportDo53, dns.RcodeServerFailure, false)
	if b := z.EndpointBackoffAt(addr, 0, core.TransportDo53, now); !b.Held || b.Lame {
		t.Fatalf("after SERVFAIL: %+v, want held and not lame", b)
	}
	if _, ok := z.ClaimEndpointBackoffProbe(addr, 0, core.TransportDo53, now, time.Second); !ok {
		t.Fatal("no probe of an address the zone holds back after a SERVFAIL")
	}
	if !z.HoldsEndpointBackoffProbe(addr, 0, core.TransportDo53, now) {
		t.Error("the claimed probe does not hold")
	}
	for _, rcode := range []int{dns.RcodeRefused, dns.RcodeNotAuth, dns.RcodeNotImplemented} {
		z := &Zone{ZoneName: "probe.example."}
		z.RecordZoneEndpointFailureForRcode(addr, 0, core.TransportDo53, dns.RcodeServerFailure, false)
		if _, ok := z.ClaimEndpointBackoffProbe(addr, 0, core.TransportDo53, now, time.Second); !ok {
			t.Fatalf("%s: setup: no probe after SERVFAIL", dns.RcodeToString[rcode])
		}
		z.RecordZoneEndpointFailureForRcode(addr, 0, core.TransportDo53, uint8(rcode), false)
		if b := z.EndpointBackoffAt(addr, 0, core.TransportDo53, now); !b.Held || !b.Lame {
			t.Errorf("%s: %+v, want held as lame", dns.RcodeToString[rcode], b)
		}
		if z.HoldsEndpointBackoffProbe(addr, 0, core.TransportDo53, now) {
			t.Errorf("%s: the probe claimed before still holds", dns.RcodeToString[rcode])
		}
		if _, ok := z.ClaimEndpointBackoffProbe(addr, 0, core.TransportDo53, now.Add(2*time.Second), time.Second); ok {
			t.Errorf("%s: claimed a probe of a lame address", dns.RcodeToString[rcode])
		}
	}
	var nilZone *Zone
	if _, ok := nilZone.ClaimEndpointBackoffProbe(addr, 0, core.TransportDo53, now, time.Second); ok || nilZone.EndpointBackoffAt(addr, 0, core.TransportDo53, now).Held {
		t.Error("a nil zone holds something back")
	}
}

// TestAddrXportKeying_SuccessClearsOnlyThatTransport verifies that
// RecordAddressSuccess on one transport leaves backoff on other transports
// intact.
func TestAddrXportKeying_SuccessClearsOnlyThatTransport(t *testing.T) {
	as := NewAuthServer("ns2.example.")
	as.RecordAddressFailure("10.0.0.1:53", core.TransportDoT, fmt.Errorf("x"))
	as.RecordAddressFailure("10.0.0.1:53", core.TransportDoQ, fmt.Errorf("y"))

	if as.IsAddrXportAvailable("10.0.0.1:53", core.TransportDoT) {
		t.Fatal("DoT should be in backoff")
	}
	if as.IsAddrXportAvailable("10.0.0.1:53", core.TransportDoQ) {
		t.Fatal("DoQ should be in backoff")
	}

	as.RecordAddressSuccess("10.0.0.1:53", core.TransportDoT)

	if !as.IsAddrXportAvailable("10.0.0.1:53", core.TransportDoT) {
		t.Error("DoT should be available after RecordAddressSuccess")
	}
	if as.IsAddrXportAvailable("10.0.0.1:53", core.TransportDoQ) {
		t.Error("DoQ should remain in backoff after clearing only DoT")
	}
}

// TestAddrXportKeying_RcodeBackoff verifies the rcode-based backoff path is
// also per-transport.
func TestAddrXportKeying_RcodeBackoff(t *testing.T) {
	as := NewAuthServer("ns3.example.")
	as.RecordAddressFailureForRcode("10.0.0.2:53", core.TransportDo53, 5 /*REFUSED*/)

	if as.IsAddrXportAvailable("10.0.0.2:53", core.TransportDo53) {
		t.Error("Do53 should be in backoff after rcode failure")
	}
	if !as.IsAddrXportAvailable("10.0.0.2:53", core.TransportDoT) {
		t.Error("DoT should not be poisoned by Do53 rcode failure")
	}
}

// TestZoneAddrXportKeying verifies zone-scoped lame-delegation backoff is
// also per-transport.
func TestZoneAddrXportKeying(t *testing.T) {
	z := &Zone{ZoneName: "example."}
	z.RecordZoneAddressFailureForRcode("10.0.0.3:53", core.TransportDoT, 5 /*REFUSED*/, false)

	if z.IsZoneAddrXportAvailable("10.0.0.3:53", core.TransportDoT) {
		t.Error("zone-scoped (addr, DoT) should be in backoff")
	}
	if !z.IsZoneAddrXportAvailable("10.0.0.3:53", core.TransportDo53) {
		t.Error("zone-scoped (addr, Do53) must not be poisoned by DoT lame-delegation")
	}
	z.RecordZoneAddressSuccess("10.0.0.3:53", core.TransportDoT)
	if !z.IsZoneAddrXportAvailable("10.0.0.3:53", core.TransportDoT) {
		t.Error("zone-scoped (addr, DoT) should be cleared after RecordZoneAddressSuccess")
	}
}

// TestRTT_DecayOthersOnRecord verifies the exploration mechanism:
// recording an RTT sample for one tuple multiplies every other tuple's
// EMA by rttDecayFactor. Over many picks of one winner, alternates'
// EMAs drift toward zero; once below the winner's actual EMA, the sort
// will pick a loser and re-sample it. Test verifies the per-record
// arithmetic and that the winner itself isn't decayed.
func TestRTT_DecayOthersOnRecord(t *testing.T) {
	as := NewAuthServer("rtt-decay.example.")
	as.RecordRTT("1.2.3.4:53", core.TransportDo53, 100*time.Millisecond)
	as.RecordRTT("5.6.7.8:53", core.TransportDo53, 200*time.Millisecond)
	as.RecordRTT("9.9.9.9:53", core.TransportDo53, 300*time.Millisecond)

	// Initial state: each has its own sample (no decay applied to peers
	// of a brand-new key since they were recorded first; the LATEST
	// record decays the prior ones).
	// After the 9.9.9.9 record:
	//   - 9.9.9.9 EMA = 300ms (untouched, just recorded)
	//   - 5.6.7.8 EMA = 200ms × 0.98 = 196ms (decayed by 9.9.9.9 pick)
	//   - 1.2.3.4 EMA = (decayed by 5.6.7.8 pick: 100 × 0.98 = 98)
	//                   then again by 9.9.9.9 pick: 98 × 0.98 = 96.04ms
	got1234, _ := as.GetRTT("1.2.3.4:53", core.TransportDo53)
	got5678, _ := as.GetRTT("5.6.7.8:53", core.TransportDo53)
	got9999, _ := as.GetRTT("9.9.9.9:53", core.TransportDo53)

	if got9999 != 300*time.Millisecond {
		t.Errorf("just-recorded EMA changed: 9.9.9.9 = %s, want 300ms", got9999)
	}
	want5678 := time.Duration(float64(200*time.Millisecond) * rttDecayFactor)
	if got5678 != want5678 {
		t.Errorf("5.6.7.8 EMA after 1 decay = %s, want %s", got5678, want5678)
	}
	want1234 := time.Duration(float64(time.Duration(float64(100*time.Millisecond)*rttDecayFactor)) * rttDecayFactor)
	if got1234 != want1234 {
		t.Errorf("1.2.3.4 EMA after 2 decays = %s, want %s", got1234, want1234)
	}

	// Pick the same winner again — winner unchanged, others decay once more.
	as.RecordRTT("9.9.9.9:53", core.TransportDo53, 300*time.Millisecond)
	got1234_2, _ := as.GetRTT("1.2.3.4:53", core.TransportDo53)
	if got1234_2 >= got1234 {
		t.Errorf("expected 1.2.3.4 EMA to decay further; before=%s after=%s", got1234, got1234_2)
	}
}

// An RTT estimate whose last sample is older than the policy's MaxFailure,
// which GetRTT no longer uses, is dropped when another endpoint takes a
// sample, so the map does not grow by one key for every endpoint ever
// dialed. A recent one is kept and decays as before (CodeRabbit on #1118).
func TestRTT_StaleEstimatesArePruned(t *testing.T) {
	as := NewAuthServer("rtt-prune.example.")
	as.RecordEndpointAddrRTT("192.0.2.1", 1234, core.TransportDoT, 10*time.Millisecond)
	as.RecordEndpointAddrRTT("192.0.2.2", 1234, core.TransportDoT, 10*time.Millisecond)
	as.mu.Lock()
	as.RTTEstimates[AddrXport{Addr: "192.0.2.1", Port: 1234, Transport: core.TransportDoT}].LastSampleAt =
		time.Now().Add(-GetBackoffPolicy().MaxFailure - time.Minute)
	as.mu.Unlock()

	as.RecordEndpointAddrRTT("192.0.2.3", 1234, core.TransportDoT, 10*time.Millisecond)
	snap := as.SnapshotRTTEstimates()
	if _, ok := snap[AddrXport{Addr: "192.0.2.1", Port: 1234, Transport: core.TransportDoT}]; ok {
		t.Error("a stale estimate was kept")
	}
	if len(snap) != 2 {
		t.Errorf("estimates %v, want the two recent ones", snap)
	}
}

// TestRTT_DecayCrossover verifies the exploration cross-over: with a
// fast winner and a slower-but-not-much-slower loser, after enough picks
// of the winner the loser's decayed EMA dips below the winner's,
// allowing the sort path to pick it. This is the end-to-end behaviour
// the decay mechanism is designed to produce.
func TestRTT_DecayCrossover(t *testing.T) {
	as := NewAuthServer("rtt-crossover.example.")
	const winnerAddr = "1.1.1.1:53"
	const loserAddr = "2.2.2.2:53"

	// Winner is consistently 20ms, loser is 25ms (1.25x slower). With
	// decay factor 0.98, loser's EMA needs to drop below 20ms = a factor
	// of 20/25 = 0.8, so K such that 0.98^K < 0.8, K > log(0.8)/log(0.98)
	// ≈ 11 picks of the winner.
	as.RecordRTT(loserAddr, core.TransportDo53, 25*time.Millisecond)
	for i := 0; i < 30; i++ {
		as.RecordRTT(winnerAddr, core.TransportDo53, 20*time.Millisecond)
	}
	winnerRTT, _ := as.GetRTT(winnerAddr, core.TransportDo53)
	loserRTT, _ := as.GetRTT(loserAddr, core.TransportDo53)
	if loserRTT >= winnerRTT {
		t.Errorf("after 30 winner picks expected loser EMA (%s) to drop below winner EMA (%s)", loserRTT, winnerRTT)
	}
}

// TestSnapshotAddressBackoffs_KeyShape verifies the snapshot returns the
// AddrXport-keyed map and only includes entries still in backoff.
func TestSnapshotAddressBackoffs_KeyShape(t *testing.T) {
	as := NewAuthServer("ns4.example.")
	as.RecordAddressFailure("1.2.3.4:53", core.TransportDo53, fmt.Errorf("nope"))
	as.RecordAddressFailure("1.2.3.4:53", core.TransportDoT, fmt.Errorf("also nope"))

	snap := as.SnapshotAddressBackoffs(time.Now())
	if len(snap) != 2 {
		t.Fatalf("expected 2 entries (Do53 + DoT), got %d", len(snap))
	}
	if _, ok := snap[AddrXport{Addr: "1.2.3.4:53", Transport: core.TransportDo53}]; !ok {
		t.Error("snapshot missing Do53 entry")
	}
	if _, ok := snap[AddrXport{Addr: "1.2.3.4:53", Transport: core.TransportDoT}]; !ok {
		t.Error("snapshot missing DoT entry")
	}

	// Expire one by querying with a far-future "now"
	snap = as.SnapshotAddressBackoffs(time.Now().Add(24 * time.Hour))
	if len(snap) != 0 {
		t.Errorf("expected 0 entries after virtual 24h elapsed, got %d", len(snap))
	}
}

// TestRTT_RecordAndGet verifies a fresh sample is returned exactly.
func TestRTT_RecordAndGet(t *testing.T) {
	as := NewAuthServer("rtt1.example.")
	as.RecordRTT("1.2.3.4:53", core.TransportDo53, 100*time.Millisecond)
	got, ok := as.GetRTT("1.2.3.4:53", core.TransportDo53)
	if !ok {
		t.Fatal("expected sample present")
	}
	if got != 100*time.Millisecond {
		t.Errorf("first sample should equal observation, got %s", got)
	}
}

// TestRTT_GetMiss verifies an unknown tuple returns ok=false.
func TestRTT_GetMiss(t *testing.T) {
	as := NewAuthServer("rtt2.example.")
	if _, ok := as.GetRTT("9.9.9.9:53", core.TransportDoT); ok {
		t.Error("expected ok=false for unprobed tuple")
	}
	as.RecordRTT("1.2.3.4:53", core.TransportDo53, 50*time.Millisecond)
	if _, ok := as.GetRTT("1.2.3.4:53", core.TransportDoT); ok {
		t.Error("Do53 sample should not satisfy DoT lookup")
	}
}

// TestRTT_EMAConvergence verifies multiple samples drift EMA toward the new
// value rather than jumping.
func TestRTT_EMAConvergence(t *testing.T) {
	as := NewAuthServer("rtt3.example.")
	as.RecordRTT("1.2.3.4:53", core.TransportDo53, 100*time.Millisecond)
	for i := 0; i < 10; i++ {
		as.RecordRTT("1.2.3.4:53", core.TransportDo53, 500*time.Millisecond)
	}
	got, _ := as.GetRTT("1.2.3.4:53", core.TransportDo53)
	if got < 300*time.Millisecond {
		t.Errorf("after 10 high samples EMA should have drifted upward toward 500ms, got %s", got)
	}
	if got > 500*time.Millisecond {
		t.Errorf("EMA must not exceed latest sample, got %s", got)
	}
	for i := 0; i < 10; i++ {
		as.RecordRTT("1.2.3.4:53", core.TransportDo53, 10*time.Millisecond)
	}
	got, _ = as.GetRTT("1.2.3.4:53", core.TransportDo53)
	if got > 100*time.Millisecond {
		t.Errorf("after 10 low samples EMA should have drifted toward 10ms, got %s", got)
	}
}

// TestRTT_IgnoresNonPositive verifies RecordRTT silently drops zero/negative.
func TestRTT_IgnoresNonPositive(t *testing.T) {
	as := NewAuthServer("rtt4.example.")
	as.RecordRTT("1.2.3.4:53", core.TransportDo53, 0)
	as.RecordRTT("1.2.3.4:53", core.TransportDo53, -1*time.Millisecond)
	if _, ok := as.GetRTT("1.2.3.4:53", core.TransportDo53); ok {
		t.Error("non-positive samples should not create an entry")
	}
}

// TestRTT_Decay verifies that a sample older than BackoffPolicy.MaxFailure
// is treated as expired (ok=false), so the sort path re-probes.
func TestRTT_Decay(t *testing.T) {
	as := NewAuthServer("rtt5.example.")
	as.RecordRTT("1.2.3.4:53", core.TransportDo53, 50*time.Millisecond)

	max := GetBackoffPolicy().MaxFailure
	as.mu.Lock()
	r := as.RTTEstimates[AddrXport{Addr: "1.2.3.4:53", Transport: core.TransportDo53}]
	r.LastSampleAt = time.Now().Add(-max - time.Minute)
	as.mu.Unlock()

	if _, ok := as.GetRTT("1.2.3.4:53", core.TransportDo53); ok {
		t.Error("expected stale RTT (older than MaxFailure) to read as missing")
	}
}

// ReplaceEndpointAddrBackoffForRcode puts rcode's backoff in place of the
// endpoint's, forgetting the failures before it and any claim on it, and
// leaves the other endpoints of the address as they were. A lame rcode
// takes the endpoint out of probing.
func TestReplaceEndpointAddrBackoffForRcode(t *testing.T) {
	prev := GetBackoffPolicy()
	t.Cleanup(func() { SetBackoffPolicy(prev) })
	SetBackoffPolicy(BackoffPolicy{FirstFailure: time.Minute, MaxFailure: time.Hour, Multiplier: 3,
		RoutingFailure: time.Hour, LameDelegation: 5 * time.Minute})
	const addr = "192.0.2.1"
	timeout := fmt.Errorf("read udp: i/o timeout")

	t.Run("no backoff", func(t *testing.T) {
		as := NewAuthServer("ns1.example.")
		as.ReplaceEndpointAddrBackoffForRcode(addr, 0, core.TransportDo53, dns.RcodeNotImplemented)
		b := as.EndpointBackoffAt(addr, 0, core.TransportDo53, time.Now())
		if !b.Held || !b.Lame {
			t.Fatalf("backoff %+v; want the endpoint held back as lame", b)
		}
		if got := as.AddressBackoffs[AddrXport{Addr: addr, Transport: core.TransportDo53}].FailureCount; got != 1 {
			t.Errorf("the backoff counts %d failures, want 1", got)
		}
	})

	t.Run("a claimed backoff after timeouts", func(t *testing.T) {
		as := NewAuthServer("ns1.example.")
		as.RecordEndpointAddrFailure(addr, 5353, core.TransportDo53, timeout)
		as.RecordEndpointAddrFailure(addr, 5353, core.TransportDo53, timeout)
		as.RecordEndpointAddrFailure(addr, 0, core.TransportDo53, timeout)
		now := time.Now()
		if _, ok := as.ClaimEndpointBackoffProbe(addr, 5353, core.TransportDo53, now, 5*time.Second); !ok {
			t.Fatal("setup: the probe not claimed")
		}
		other := as.AddressBackoffs[AddrXport{Addr: addr, Transport: core.TransportDo53}].NextTry

		as.ReplaceEndpointAddrBackoffForRcode(addr, 5353, core.TransportDo53, dns.RcodeNotImplemented)
		key := AddrXport{Addr: addr, Port: 5353, Transport: core.TransportDo53}
		if b := as.EndpointBackoffAt(addr, 5353, core.TransportDo53, now); !b.Held || !b.Lame {
			t.Fatalf("backoff %+v; want the endpoint held back as lame", b)
		}
		if b := as.AddressBackoffs[key]; b.FailureCount != 1 || !b.probeUntil.IsZero() {
			t.Errorf("backoff %+v; want the lameness alone: one failure and no claim", b)
		}
		if _, ok := as.ClaimEndpointBackoffProbe(addr, 5353, core.TransportDo53, now, 5*time.Second); ok {
			t.Error("a probe of the lame endpoint was claimed")
		}
		if b := as.AddressBackoffs[AddrXport{Addr: addr, Transport: core.TransportDo53}]; b == nil || b.lame || !b.NextTry.Equal(other) {
			t.Errorf("the endpoint at the default port has backoff %+v; want it as it was, until %s", b, other)
		}
	})

	t.Run("an rcode on the ordinary schedule", func(t *testing.T) {
		as := NewAuthServer("ns1.example.")
		as.RecordEndpointAddrFailure(addr, 0, core.TransportDo53, timeout)
		as.RecordEndpointAddrFailure(addr, 0, core.TransportDo53, timeout)
		before := time.Now()
		as.ReplaceEndpointAddrBackoffForRcode(addr, 0, core.TransportDo53, dns.RcodeServerFailure)
		b := as.AddressBackoffs[AddrXport{Addr: addr, Transport: core.TransportDo53}]
		if b == nil || b.lame || b.FailureCount != 1 {
			t.Fatalf("backoff %+v; want one failure, not lame", b)
		}
		if got := b.NextTry.Sub(before); got < time.Minute-time.Second || got > time.Minute+time.Second {
			t.Errorf("backoff for %v, want the first step, a minute", got.Round(time.Second))
		}
	})

	t.Run("nil server", func(t *testing.T) {
		var as *AuthServer
		as.ReplaceEndpointAddrBackoffForRcode(addr, 0, core.TransportDo53, dns.RcodeNotImplemented)
	})
}
