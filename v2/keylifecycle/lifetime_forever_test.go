package keylifecycle

import (
	"testing"
	"time"

	tdns "github.com/johanix/tdns/v2"
	"github.com/miekg/dns"
)

// The ZSK decision, through the function the engine actually calls: a key active
// for far longer than the forever sentinel must still not be due.
func TestZskRollNeverDueOnAForeverLifetime(t *testing.T) {
	now := time.Now().UTC()
	// Comfortably past 10000h, which is what the sentinel is worth in seconds.
	activeAt := now.Add(-3 * 10000 * time.Hour)

	if due, _ := zskRollDue(now, &activeAt, tdns.ForeverLifetimeSecs, ""); due {
		t.Error("a ZSK on a `forever` lifetime came due; BuiltinDefaultDnssecPolicy uses" +
			" forever for both KSK and ZSK and documents itself as making no automatic" +
			" rollovers, so this fired on every zone that took the built-in default")
	}
	if due, _ := zskRollDue(now, &activeAt, 0, ""); due {
		t.Error("an unset lifetime came due")
	}
	// And a real lifetime still rolls, or the fix would have disabled rollovers.
	if due, _ := zskRollDue(now, &activeAt, uint32(30*24*3600), ""); !due {
		t.Error("a 30-day lifetime did not come due for a key active far longer than that")
	}
}

// A manual request is an operator asking for a roll now, and it is answered
// before any lifetime is consulted -- forever must not veto it.
func TestForeverDoesNotBlockAManualRoll(t *testing.T) {
	now := time.Now().UTC()
	activeAt := now.Add(-time.Hour)
	earliest := now.Add(-time.Minute).Format(time.RFC3339)

	due, manual := zskRollDue(now, &activeAt, tdns.ForeverLifetimeSecs, earliest)
	if !due || !manual {
		t.Errorf("manual roll on a forever lifetime: due=%v manual=%v, want true/true", due, manual)
	}
}

// `auto-rollover status` timed the lifetime-driven transitions of a forever key
// from the sentinel: "active → retired, expected_at ... (9999h58m... ahead)", a
// date nothing will act on. It now says the transition is not scheduled, for
// the KSK pipeline and the ZSK table alike -- and a real lifetime is still timed.
func TestStatusDoesNotTimeAForeverRoll(t *testing.T) {
	const zone = "forever.example."
	kdb := newTestKeyDB(t)
	if err := RegisterBootstrapActiveKSK(kdb, zone, 1, tdns.RolloverMethodMultiDS, dns.ED25519); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	since := now.Add(-time.Hour).Format(time.RFC3339)
	status := func(ksk, zsk uint32) *RolloverStatus {
		pol := &tdns.DnssecPolicy{
			Mode: tdns.DnssecPolicyModeKSKZSK,
			KSK:  tdns.KeyLifetime{Lifetime: ksk},
			ZSK:  tdns.KeyLifetime{Lifetime: zsk},
		}
		pol.Rollover.Method = tdns.RolloverMethodMultiDS
		out := &RolloverStatus{
			KSKs: []RolloverKeyEntry{
				{KeyID: 1, State: tdns.DnskeyStateActive, StateSince: since},
				{KeyID: 2, State: tdns.DnskeyStateStandby, StateSince: since},
			},
			ZSKs: []RolloverKeyEntry{
				{KeyID: 3, State: tdns.DnskeyStateActive, StateSince: since},
				{KeyID: 4, State: tdns.DnskeyStateStandby, StateSince: since},
			},
		}
		populateNextTransitions(out, kdb, zone, pol, nil, time.Minute, now)
		return out
	}

	forever := status(tdns.ForeverLifetimeSecs, tdns.ForeverLifetimeSecs)
	for _, e := range append(forever.KSKs, forever.ZSKs...) {
		if e.NextTransitionAt != "" {
			t.Errorf("keyid %d (%s) on a forever lifetime is timed at %s", e.KeyID, e.State, e.NextTransitionAt)
		}
		if e.NextTransitionNote != lifetimeForeverNote {
			t.Errorf("keyid %d (%s): note %q, want %q", e.KeyID, e.State, e.NextTransitionNote, lifetimeForeverNote)
		}
	}

	finite := status(uint32(30*24*3600), uint32(24*3600))
	for _, e := range []RolloverKeyEntry{finite.KSKs[0], finite.ZSKs[0]} {
		if e.NextTransitionAt == "" {
			t.Errorf("keyid %d on a finite lifetime lost its time (note %q)", e.KeyID, e.NextTransitionNote)
		}
	}
}
