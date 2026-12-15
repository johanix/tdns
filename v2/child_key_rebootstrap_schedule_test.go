package tdns

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/johanix/tdns/v2/edns0"
	"github.com/miekg/dns"
)

// #677, fix 2, the child's side: a parent that holds the key without trusting
// it, or refuses the bootstrap, has the child re-bootstrap later, a few times,
// rather than stop (draft-ietf-dnsop-delegation-mgmt-via-ddns-03 §"Rolling the
// SIG(0) Key and Re-bootstrapping": "If null UPDATEs keep receiving REFUSED
// long after a bootstrap UPDATE, the child MAY send the bootstrap UPDATE
// again").

func TestTheChildsReBootstrapWaitOutlastsTheParentsCooldown(t *testing.T) {
	if childReBootstrapDelay(0) <= childKeyReBootstrapCooldown {
		t.Errorf("the first re-bootstrap comes after %v, within the parent's cooldown of %v;"+
			" the parent would refuse it and the round is wasted",
			childReBootstrapDelay(0), childKeyReBootstrapCooldown)
	}
	for round := 1; round < childReBootstrapRounds; round++ {
		if childReBootstrapDelay(round) <= childReBootstrapDelay(round-1) {
			t.Errorf("round %d waits %v, no longer than round %d", round, childReBootstrapDelay(round), round-1)
		}
	}
}

// keyStateParent plays the parent for pollParentKeyState: it answers with
// states in turn, taking the next set of answers each time the child
// bootstraps. It plays the clock too: each wait moves it on, and the poll's
// re-bootstrap schedule reads it. limit, when set, ends the poll (as a
// shutdown would) once that much time has passed.
type keyStateParent struct {
	t          *testing.T
	answers    [][]uint8 // per bootstrap round; the last answer repeats
	bootstraps int
	asked      int
	recorded   []uint8
	waits      []time.Duration
	waitOK     bool
	limit      time.Duration
	clock      time.Duration   // time since the poll started
	sentAt     []time.Duration // when each bootstrap went out
}

var keyStateParentEpoch = time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)

func (kp *keyStateParent) poll() parentKeyStatePoll {
	return parentKeyStatePoll{
		zone:  "child.example.",
		keyid: 4711,
		query: func(ctx context.Context) (*edns0.KeyStateOption, bool, error) {
			round := kp.answers[min(kp.bootstraps, len(kp.answers)-1)]
			state := round[min(kp.asked, len(round)-1)]
			kp.asked++
			return &edns0.KeyStateOption{KeyState: state, ExtraText: "no KEY at _sig0key.child.example._signal.ns.provider.net."}, false, nil
		},
		record: func(state uint8) { kp.recorded = append(kp.recorded, state) },
		bootstrap: func(ctx context.Context) error {
			kp.sentAt = append(kp.sentAt, kp.clock)
			kp.bootstraps++
			kp.asked = 0
			return nil
		},
		pollDelay: delegationSyncInitialDelay,
		wait: func(ctx context.Context, d time.Duration) bool {
			kp.waits = append(kp.waits, d)
			kp.clock += d
			return kp.waitOK && (kp.limit == 0 || kp.clock < kp.limit)
		},
		now:              func() time.Time { return keyStateParentEpoch.Add(kp.clock) },
		reBootstrapDelay: childReBootstrapDelay,
	}
}

// The lab sequence after fix 2: the parent's verification ran out before the
// provider published, and it holds the key without trusting it. A whole round
// after the bootstrap the child sends it again, the parent verifies again,
// and trusts the key.
func TestTheChildReSendsTheBootstrapAfterARoundOfREFUSED(t *testing.T) {
	kp := &keyStateParent{t: t, waitOK: true, answers: [][]uint8{
		{edns0.KeyStateBootstrapAutoOngoing},
		{edns0.KeyStateBootstrapAutoOngoing, edns0.KeyStateTrusted},
	}}
	poll := kp.poll()
	poll.bootstrapped = true // the ceremony went out before the poll

	err := (&Config{}).pollParentKeyState(context.Background(), poll)
	if err != nil {
		t.Fatalf("poll ended with %v, want the key trusted", err)
	}
	if kp.bootstraps != 1 {
		t.Errorf("%d re-bootstraps, want 1", kp.bootstraps)
	}
	if len(kp.sentAt) == 1 && kp.sentAt[0] < childReBootstrapDelay(0) {
		t.Errorf("re-sent the bootstrap %v into the poll, before the round of %v was over", kp.sentAt[0], childReBootstrapDelay(0))
	}
	if last := kp.recorded[len(kp.recorded)-1]; last != edns0.KeyStateTrusted {
		t.Errorf("recorded states %v; the last is not trusted", kp.recorded)
	}
}

// A parent that keeps the key known and untrusted gets childReBootstrapRounds
// re-sends, a round apart, and then the child stops sending and waits for it,
// polling an hour apart (the parent's operator may trust it by hand).
func TestTheChildStopsReSendingAfterItsRoundsAndKeepsPolling(t *testing.T) {
	kp := &keyStateParent{t: t, waitOK: true, limit: 12 * time.Hour,
		answers: [][]uint8{{edns0.KeyStateBootstrapAutoOngoing}}}
	poll := kp.poll()
	poll.bootstrapped = true

	err := (&Config{}).pollParentKeyState(context.Background(), poll)
	if err == nil || !strings.Contains(err.Error(), "shut down") {
		t.Errorf("poll ended with %v, want it still polling at the end", err)
	}
	if kp.bootstraps != childReBootstrapRounds {
		t.Fatalf("%d re-sends, want %d (at %v)", kp.bootstraps, childReBootstrapRounds, kp.sentAt)
	}
	prev := time.Duration(0)
	for i, at := range kp.sentAt {
		if gap := at - prev; gap < childReBootstrapDelay(i) {
			t.Errorf("re-send %d came %v after the one before, within the round of %v", i+1, gap, childReBootstrapDelay(i))
		}
		prev = at
	}
	if last := kp.waits[len(kp.waits)-1]; last != childKeyPollMaxDelay {
		t.Errorf("polling %v apart at the end, want the cap of %v", last, childKeyPollMaxDelay)
	}
}

// While the answer stays the same the null UPDATEs back off: 5 s, doubling,
// to an hour. A changed answer starts over.
func TestTheNullUpdatesBackOffWhileTheAnswerStaysTheSame(t *testing.T) {
	answers := []uint8{}
	for i := 0; i < 12; i++ {
		answers = append(answers, edns0.KeyStateBootstrapAutoOngoing)
	}
	answers = append(answers, edns0.KeyStateUnknown, edns0.KeyStateUnknown)
	kp := &keyStateParent{t: t, waitOK: true, answers: [][]uint8{answers}}
	poll := kp.poll()
	poll.bootstrapped = true
	poll.reBootstrapDelay = func(int) time.Duration { return 1000 * time.Hour } // no re-send
	asked := 0
	query := poll.query
	poll.query = func(ctx context.Context) (*edns0.KeyStateOption, bool, error) {
		asked++
		if asked > len(answers) {
			return &edns0.KeyStateOption{KeyState: edns0.KeyStateTrusted}, false, nil
		}
		return query(ctx)
	}
	if err := (&Config{}).pollParentKeyState(context.Background(), poll); err != nil {
		t.Fatalf("poll ended with %v", err)
	}
	var want []time.Duration
	d := delegationSyncInitialDelay
	for i := 0; i < 12; i++ {
		want = append(want, d)
		d = min(2*d, childKeyPollMaxDelay)
	}
	want = append(want, delegationSyncInitialDelay, 2*delegationSyncInitialDelay)
	if fmt.Sprint(kp.waits) != fmt.Sprint(want) {
		t.Errorf("waited %v, want %v", kp.waits, want)
	}
}

// A shutdown while waiting for the next null UPDATE sends nothing.
func TestAShutdownWhileWaitingToReBootstrapSendsNothing(t *testing.T) {
	kp := &keyStateParent{t: t, waitOK: false, answers: [][]uint8{{edns0.KeyStateBootstrapAutoOngoing}}}
	poll := kp.poll()
	poll.bootstrapped = true

	if err := (&Config{}).pollParentKeyState(context.Background(), poll); err == nil {
		t.Error("a shutdown during the wait was reported as success")
	}
	if kp.bootstraps != 0 {
		t.Errorf("%d re-bootstraps after the wait was cut short", kp.bootstraps)
	}
}

// A poll about a key that is no longer the zone's active key ends, and
// sends nothing: a bootstrap would upload another key, and a key the zone
// retired must never be sent again.
func TestAPollEndsWhenTheKeyIsRolledOut(t *testing.T) {
	kp := &keyStateParent{t: t, waitOK: true, answers: [][]uint8{{edns0.KeyStateUnknown}}}
	poll := kp.poll()
	active := true
	poll.current = func() bool { return active }
	poll.served = func(context.Context) (keyServedState, string) {
		active = false // rolled while the bootstrap waited for the key to be served
		return keyServed, ""
	}
	if err := (&Config{}).pollParentKeyState(context.Background(), poll); err != nil {
		t.Fatalf("poll ended with %v, want a quiet end", err)
	}
	if kp.bootstraps != 0 {
		t.Errorf("%d bootstraps of a key that is no longer active", kp.bootstraps)
	}
}

// The tdns-auth child's setup arm: a REFUSED bootstrap, whatever the EDE,
// schedules a re-bootstrap, until the rounds run out.
func TestTheSetupArmReBootstrapsAfterARefusalWithinItsRounds(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	conf, q := setupRig(t, true)

	refused := func() error {
		return bootstrapOutcome(UpdateResult{Rcode: dns.RcodeRefused}, nil)
	}

	ds := DelegationSyncRequest{Command: "DELEGATION-SYNC-SETUP", ZoneName: "child.example.", Attempt: 2}
	done := handleDelegationSyncSetupWith(ctx, conf, q, ds, refused)
	if done == nil {
		t.Error("a refused bootstrap scheduled no re-bootstrap; a single REFUSED is not a stop signal")
	}
	defer awaitExit(t, cancel, done)

	next, delay, ok := nextReBootstrap(ds)
	if !ok || next.ReBootstrapRound != 1 || next.Attempt != 0 || delay != childReBootstrapDelay(0) {
		t.Errorf("next re-bootstrap %+v after %v (ok=%v), want round 1, attempt 0, after %v",
			next, delay, ok, childReBootstrapDelay(0))
	}

	last := ds
	last.ReBootstrapRound = childReBootstrapRounds
	if handleDelegationSyncSetupWith(ctx, conf, q, last, refused) != nil {
		t.Error("still re-bootstrapping past the rounds; a key the parent keeps refusing" +
			" would be re-sent for the life of the process")
	}
	if !errors.Is(refused(), errBootstrapRefused) {
		t.Fatal("fixture: the setup error is not errBootstrapRefused")
	}
}

// A bootstrap that never reached the parent does not count as sent: when the
// parent then reports the key unknown, the poll sends the key at once rather
// than wait for a round to end. One the parent accepted counts as sent even
// if the local state change after it failed.
func TestAReBootstrapCountsAsSentOnlyIfItReachedTheParent(t *testing.T) {
	for _, tc := range []struct {
		name           string
		failure        error
		wantBootstraps int
	}{
		{"failed before the UPDATE", errors.New("DSYNC lookup failed"), 2},
		{"no answer", fmt.Errorf("%w: no answer", errBootstrapTransient), 2},
		{"failed after the parent accepted it", fmt.Errorf("%w: KeyDB busy", errBootstrapAfterSend), 1},
		{"refused", fmt.Errorf("%w (EDE 541)", errBootstrapRefused), 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			answers := []uint8{edns0.KeyStateUnknown, edns0.KeyStateUnknown, edns0.KeyStateTrusted}
			asked, bootstraps := 0, 0
			st := &childKeyPoll{}
			poll := parentKeyStatePoll{
				zone:  "child.example.",
				keyid: 4711,
				state: st,
				query: func(context.Context) (*edns0.KeyStateOption, bool, error) {
					s := answers[min(asked, len(answers)-1)]
					asked++
					return &edns0.KeyStateOption{KeyState: s}, true, nil
				},
				record: func(uint8) {},
				bootstrap: func(context.Context) error {
					bootstraps++
					if bootstraps == 1 {
						return tc.failure
					}
					return nil
				},
				pollDelay:        time.Millisecond,
				wait:             func(context.Context, time.Duration) bool { return true },
				reBootstrapDelay: childReBootstrapDelay,
			}
			if err := (&Config{}).pollParentKeyState(context.Background(), poll); err != nil {
				t.Fatalf("poll ended with %v", err)
			}
			if bootstraps != tc.wantBootstraps {
				t.Errorf("%d bootstraps, want %d", bootstraps, tc.wantBootstraps)
			}
			if !st.bootstrapped.Load() {
				t.Error("the poll ended without reading as bootstrapped")
			}
		})
	}
}

// A parent that answers FORMERR to the bootstrap will answer it again: the
// poll ends with the reason.
func TestAPollEndsOnABootstrapTheParentRejects(t *testing.T) {
	kp := &keyStateParent{t: t, waitOK: true, answers: [][]uint8{{edns0.KeyStateUnknown}}}
	poll := kp.poll()
	poll.bootstrap = func(context.Context) error {
		kp.bootstraps++
		return bootstrapOutcome(UpdateResult{Rcode: dns.RcodeFormatError}, nil)
	}
	err := (&Config{}).pollParentKeyState(context.Background(), poll)
	if !errors.Is(err, errBootstrapRejected) || kp.bootstraps != 1 {
		t.Errorf("poll ended with %v after %d bootstraps, want errBootstrapRejected after 1", err, kp.bootstraps)
	}
}

// A single REFUSED is not acted on: REFUSED may be transient, a rate limit
// among others (draft-ietf-dnsop-delegation-mgmt-via-ddns-03
// §"Interpretation of the Response"). The poll re-sends the bootstrap only
// when the answer has been REFUSED a whole round. A REFUSED that comes after
// a round of BADKEY and no answers starts that round rather than ending it,
// and a BADKEY between two REFUSEDs starts it over.
func TestASingleREFUSEDDoesNotReSendTheBootstrap(t *testing.T) {
	kp := &keyStateParent{t: t, waitOK: true, limit: 6 * time.Hour}
	poll := kp.poll()
	poll.bootstrapped = true
	round := childReBootstrapDelay(0)
	var refusedAt []time.Duration
	asked := 0
	poll.query = func(ctx context.Context) (*edns0.KeyStateOption, bool, error) {
		asked++
		switch {
		case kp.bootstraps > 0:
			return &edns0.KeyStateOption{KeyState: edns0.KeyStateTrusted}, false, nil
		case asked == 2:
			return &edns0.KeyStateOption{KeyState: edns0.KeyStateUnknown}, false, nil
		case asked > 2 && kp.clock < round:
			return nil, false, errors.New("no answer")
		}
		refusedAt = append(refusedAt, kp.clock)
		return &edns0.KeyStateOption{KeyState: edns0.KeyStateBootstrapAutoOngoing}, false, nil
	}
	if err := (&Config{}).pollParentKeyState(context.Background(), poll); err != nil {
		t.Fatalf("poll ended with %v, want the key trusted", err)
	}
	if kp.bootstraps != 1 || len(refusedAt) < 2 {
		t.Fatalf("%d re-sends after REFUSED at %v, want 1", kp.bootstraps, refusedAt)
	}
	// refusedAt[0] came before the BADKEY; the run starts at refusedAt[1].
	run := refusedAt[1:]
	if gap := kp.sentAt[0] - run[0]; gap < round {
		t.Errorf("re-sent the bootstrap %v after the first REFUSED of the run, within the round of %v (REFUSED at %v)",
			gap, round, refusedAt)
	}
	if len(run) < 2 {
		t.Errorf("re-sent the bootstrap after %d REFUSED, want at least two", len(run))
	}
}

const polledZone = `polled.example.	3600	IN	SOA	ns.polled.example. hostmaster.polled.example. 1 7200 1800 604800 7200
polled.example.	3600	IN	NS	ns.polled.example.
ns.polled.example.	3600	IN	A	192.0.2.3
`

// The tdns-auth child's poll does not give up on its own, so a zone that is
// removed, or no longer syncs its delegation (parentsync off), ends it. The
// zone is looked up by name: a reload, which replaces its ZoneData, does not
// end it.
func TestTheAuthPollEndsWhenTheZoneIsRemovedOrStopsSyncing(t *testing.T) {
	const zone = "polled.example."
	for _, tc := range []struct {
		name   string
		change func(t *testing.T, zd *ZoneData)
		ends   bool
	}{
		{"the zone is removed", func(*testing.T, *ZoneData) { Zones.Remove(zone) }, true},
		{"parentsync is turned off", func(_ *testing.T, zd *ZoneData) { zd.SetOption(OptParentSync, false) }, true},
		{"the zone is reloaded", func(t *testing.T, zd *ZoneData) {
			reloaded := testZone(t, zone, polledZone)
			reloaded.SetOption(OptParentSync, true)
			reloaded.KeyDB = zd.KeyDB
			Zones.Set(zone, reloaded)
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			zd := testZone(t, zone, polledZone)
			zd.SetOption(OptParentSync, true)
			kdb := newTestKeyDB(t)
			zd.KeyDB = kdb
			keyid := generateSig0Key(t, kdb, zone, Sig0StateActive)
			Zones.Set(zone, zd)
			t.Cleanup(func() { Zones.Remove(zone) })

			kp := &keyStateParent{t: t, waitOK: true, limit: 6 * time.Hour,
				answers: [][]uint8{{edns0.KeyStateBootstrapAutoOngoing}}}
			parent := kp.poll()
			poll := authKeyStatePoll(kdb, nil, zone, keyid, dns.ED25519)
			poll.query, poll.record, poll.bootstrap, poll.now = parent.query, parent.record, parent.bootstrap, parent.now
			waits := 0
			poll.wait = func(ctx context.Context, d time.Duration) bool {
				waits++
				if waits == 3 {
					tc.change(t, zd)
				}
				return parent.wait(ctx, d)
			}
			err := (&Config{}).pollParentKeyState(context.Background(), poll)
			if !tc.ends {
				if err == nil || !strings.Contains(err.Error(), "shut down") {
					t.Errorf("the poll ended with %v, want it still polling at the end", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("the poll ended with %v, want a quiet end", err)
			}
			if kp.asked != 3 {
				t.Errorf("%d null UPDATEs, want 3: none once the zone no longer syncs", kp.asked)
			}
		})
	}
}
