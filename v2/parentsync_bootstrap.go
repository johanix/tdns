/*
 * Copyright (c) 2024 Johan Stenstam, johani@johani.org
 */
package tdns

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	core "github.com/johanix/tdns/v2/core"
	"github.com/johanix/tdns/v2/edns0"
	"github.com/miekg/dns"
)

// ParentSyncAfterKeyPublication is called asynchronously after onLeaderElected
// publishes the SIG(0) KEY to the combiner. It asks the parent about the key
// with a null UPDATE (QueryParentKeyState) to determine if bootstrap is
// needed, and if so, sends the bootstrap UPDATE, and polls until the parent
// trusts the key.
//
// Flow (pollParentKeyState):
//  1. Check HSYNCPARAM parentsync=agent (caller already verified OptParentSync),
//     and again before every null UPDATE, bootstrap and delegation sync: the
//     poll stops when the zone's owner has taken the sync over
//  2. Null UPDATE signed with the key
//  3. NOERROR (trusted) → done
//  4. BADKEY (unknown) → bootstrap, once the zone's nameservers serve the
//     key (#917); again, at most once a round, if it stays unknown
//  5. REFUSED (known, not trusted) → poll; re-send the bootstrap if it stays
//     so long after the bootstrap
//  6. No answer, or an answer that says nothing about the key → poll
//
// The polls back off while the answer stays the same, up to an hour apart,
// and do not give up while the key is the zone's active key.
func (conf *Config) ParentSyncAfterKeyPublication(ctx context.Context, zone ZoneName, keyName string, keyid uint16, algorithm uint8) {
	kdb := conf.Internal.KeyDB

	// Wait for IMR to become available (it starts asynchronously).
	var imr *Imr
	for i := 0; i < 10; i++ {
		imr = conf.Internal.ImrEngine
		if imr != nil {
			break
		}
		lgElect.Info("ParentSyncAfterKeyPublication: waiting for IMR engine", "zone", zone, "attempt", i+1)
		if !waitOrDone(ctx, 2*time.Second) {
			lgElect.Info("ParentSyncAfterKeyPublication: shutting down while waiting for the IMR engine",
				"zone", zone)
			return
		}
	}
	if imr == nil {
		lgElect.Error("ParentSyncAfterKeyPublication: IMR engine not available after waiting", "zone", zone)
		return
	}

	// Check HSYNCPARAM parentsync=agent.
	if !ZoneHasParentSyncAgent(zone) {
		lgElect.Info("ParentSyncAfterKeyPublication: parentsync is not 'agent', skipping", "zone", zone)
		return
	}

	// One poll per key, shared with the tdns-auth post-bootstrap poll.
	id := childKeyVerificationID(keyName, keyid)
	st := &childKeyPoll{}
	if _, running := childKeyStatePolls.LoadOrStore(id, st); running {
		lgElect.Info("ParentSyncAfterKeyPublication: already polling the parent for this key",
			"zone", zone, "keyid", keyid)
		return
	}
	defer childKeyStatePolls.Delete(id)

	poll := agentKeyStatePoll(kdb, imr, zone, keyName, keyid, algorithm)
	poll.state = st
	syncErr := conf.pollParentKeyState(ctx, poll)
	if syncErr != nil {
		lgElect.Warn("ParentSyncAfterKeyPublication: the poll ended without the parent trusting the key",
			"zone", zone, "keyid", keyid, "err", syncErr)
	}
}

// agentKeyStatePoll is the agent's poll of the parent for its key. The poll
// can run for hours, and the zone's owner may take the delegation sync over
// meanwhile, so it asks HSYNCPARAM again before every null UPDATE, bootstrap
// and delegation sync.
func agentKeyStatePoll(kdb *KeyDB, imr *Imr, zone ZoneName, keyName string, keyid uint16, algorithm uint8) parentKeyStatePoll {
	return parentKeyStatePoll{
		zone:                      zone,
		keyid:                     keyid,
		syncDelegationWhenTrusted: true,
		agentsSync:                func() bool { return ZoneHasParentSyncAgent(zone) },
		query: func(ctx context.Context) (*edns0.KeyStateOption, bool, error) {
			return QueryParentKeyState(ctx, kdb, imr, keyName, keyid)
		},
		record: func(state uint8) { UpdateParentState(kdb, keyName, keyid, state) },
		bootstrap: func(ctx context.Context) error {
			return BootstrapWithParent(ctx, zone, keyName, algorithm)
		},
		served:           sig0KeyServed(kdb, imr, keyName, keyid),
		current:          sig0KeyIsActive(kdb, keyName, keyid),
		pollDelay:        delegationSyncInitialDelay,
		wait:             waitOrDone,
		reBootstrapDelay: childReBootstrapDelay,
	}
}

// sig0KeyIsActive says whether zone's SIG(0) key keyid is still the zone's
// active key: the one a bootstrap uploads. A poll about a key that has been
// rolled out or deleted ends rather than bootstrap: the bootstrap would send
// the zone's current key, not this one, and a key the zone retired must never
// be sent again. A keystore that cannot be read does not end the poll.
func sig0KeyIsActive(kdb *KeyDB, zone string, keyid uint16) func() bool {
	if kdb == nil {
		return nil
	}
	return func() bool {
		sak, err := kdb.GetSig0Keys(zone, Sig0StateActive)
		if err != nil {
			return true
		}
		if sak != nil {
			for _, pkc := range sak.Keys {
				if pkc.KeyRR.KeyTag() == keyid {
					return true
				}
			}
		}
		return false
	}
}

// zoneStillSyncs is the tdns-auth poll's lifetime: zone is still loaded,
// looked up by name (a reload replaces its ZoneData), still syncs its
// delegation (parentsync), and keyActive, when not nil, still says yes. The
// poll does not give up on its own, so a zone that is removed, or no longer
// syncs, has to end it.
func zoneStillSyncs(zone string, keyActive func() bool) func() bool {
	return func() bool {
		zd, ok := Zones.Get(zone)
		if !ok || zd == nil || !zd.Option(OptParentSync) {
			return false
		}
		return keyActive == nil || keyActive()
	}
}

// sig0KeyServed is the look at the zone's nameservers for its SIG(0) key
// keyid (keyServedCheck), the key read from the keystore when it looks. A key
// the keystore does not hold as active cannot be looked for, and does not
// hold the bootstrap. Without a keystore or a resolver there is no look.
func sig0KeyServed(kdb *KeyDB, imr *Imr, zone string, keyid uint16) func(context.Context) (keyServedState, string) {
	if kdb == nil || imr == nil {
		return nil
	}
	return func(ctx context.Context) (keyServedState, string) {
		sak, err := kdb.GetSig0Keys(zone, Sig0StateActive)
		if err != nil || sak == nil {
			return keyServedUnknown, fmt.Sprintf("the keystore cannot be read: %v", err)
		}
		for _, pkc := range sak.Keys {
			if pkc.KeyRR.KeyTag() == keyid {
				return imrKeyServedCheck(imr, zone, pkc.KeyRR.String()).look(ctx)
			}
		}
		return keyServedUnknown, fmt.Sprintf("no active SIG(0) key %d in the keystore", keyid)
	}
}

// childKeyStatePolls holds the child keys a null-UPDATE poll of the parent is
// running for in this process, so that there is at most one per key: the
// agent's (ParentSyncAfterKeyPublication) or the tdns-auth post-bootstrap one
// (pollAfterAcceptedBootstrap). Keyed like childKeyVerifications; the value is
// the poll's *childKeyPoll.
var childKeyStatePolls sync.Map

// childKeyPoll is what a running poll tells others about itself through
// childKeyStatePolls.
type childKeyPoll struct {
	// bootstrapped: the poll has sent its bootstrap. From then on it sends
	// the key again only on its re-bootstrap schedule, minutes away, so a
	// BADKEY re-bootstrap must not leave the upload to this poll (#944).
	bootstrapped atomic.Bool
}

// markBootstrapped records that the poll has sent its bootstrap. A poll run
// outside the registry (a test) has no entry.
func (st *childKeyPoll) markBootstrapped() {
	if st != nil {
		st.bootstrapped.Store(true)
	}
}

// startChildKeyStatePoll runs poll in its own goroutine, unless a poll for
// zone's key keyid is already running. poll gets the key's registry entry. It
// returns a channel closed when the goroutine exits, or nil when none was
// started.
func startChildKeyStatePoll(zone string, keyid uint16, poll func(st *childKeyPoll)) <-chan struct{} {
	id := childKeyVerificationID(zone, keyid)
	st := &childKeyPoll{}
	if _, running := childKeyStatePolls.LoadOrStore(id, st); running {
		return nil
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer childKeyStatePolls.Delete(id)
		poll(st)
	}()
	return done
}

// pollAfterAcceptedBootstrap polls the parent with null UPDATEs after it
// accepted a tdns-auth child's bootstrap ceremony, the way an agent polls
// after publishing its key (#677). A verification that fails, or a key the
// parent loses, then leads to a re-bootstrap on the child's schedule, not to
// silence.
//
// The key is the zone's first active SIG(0) key, the one the ceremony sent
// (bootstrapSig0KeyWithParent). The ceremony has been sent, so the poll
// starts in its first round: a parent that does not know the key yet is sent
// it again only when that round is over. Unlike the agent, this poll does not
// start a delegation sync when the key is trusted: the ceremony runs at every
// zone load, and so does this poll.
func (conf *Config) pollAfterAcceptedBootstrap(ctx context.Context, kdb *KeyDB, zd *ZoneData, algorithm uint8) <-chan struct{} {
	imr := conf.Internal.ImrEngine
	if imr == nil || kdb == nil {
		lgElect.Warn("pollAfterAcceptedBootstrap: no IMR or keystore; not polling the parent",
			"zone", zd.ZoneName)
		return nil
	}
	sak, err := kdb.GetSig0Keys(zd.ZoneName, Sig0StateActive)
	if err != nil || sak == nil || len(sak.Keys) == 0 {
		lgElect.Warn("pollAfterAcceptedBootstrap: no active SIG(0) key to poll the parent about",
			"zone", zd.ZoneName, "err", err)
		return nil
	}
	keyName := zd.ZoneName
	keyid := sak.Keys[0].KeyRR.KeyTag()

	done := startChildKeyStatePoll(keyName, keyid, func(st *childKeyPoll) {
		poll := authKeyStatePoll(kdb, imr, keyName, keyid, algorithm)
		poll.state = st
		err := conf.pollParentKeyState(ctx, poll)
		if err != nil {
			lgElect.Warn("pollAfterAcceptedBootstrap: gave up polling the parent",
				"zone", keyName, "keyid", keyid, "err", err)
		}
	})
	if done == nil {
		lgElect.Debug("pollAfterAcceptedBootstrap: already polling the parent for this key",
			"zone", keyName, "keyid", keyid)
	}
	return done
}

// authKeyStatePoll is the tdns-auth child's poll of the parent for its key,
// after the parent accepted the bootstrap ceremony. It ends when the zone is
// removed or no longer syncs its delegation, as well as when the key is
// rolled out (zoneStillSyncs).
func authKeyStatePoll(kdb *KeyDB, imr *Imr, keyName string, keyid uint16, algorithm uint8) parentKeyStatePoll {
	return parentKeyStatePoll{
		zone:         ZoneName(keyName),
		keyid:        keyid,
		bootstrapped: true,
		query: func(ctx context.Context) (*edns0.KeyStateOption, bool, error) {
			return QueryParentKeyState(ctx, kdb, imr, keyName, keyid)
		},
		record: func(state uint8) { UpdateParentState(kdb, keyName, keyid, state) },
		bootstrap: func(ctx context.Context) error {
			return BootstrapWithParent(ctx, ZoneName(keyName), keyName, algorithm)
		},
		served:           sig0KeyServed(kdb, imr, keyName, keyid),
		current:          zoneStillSyncs(keyName, sig0KeyIsActive(kdb, keyName, keyid)),
		pollDelay:        delegationSyncInitialDelay,
		wait:             waitOrDone,
		reBootstrapDelay: childReBootstrapDelay,
	}
}

// parentKeyStatePoll is what pollParentKeyState needs from the outside world,
// injected so a test can play the parent.
type parentKeyStatePoll struct {
	zone  ZoneName
	keyid uint16
	// bootstrapped: the ceremony has already been sent, so the poll starts in
	// its first round, and a parent that does not know the key yet is sent it
	// again only when that round is over.
	bootstrapped bool
	// state is the poll's entry in childKeyStatePolls, told when the poll
	// has sent its bootstrap. Nil when the poll is not registered.
	state *childKeyPoll
	// syncDelegationWhenTrusted enqueues a delegation sync once the parent
	// trusts the key.
	syncDelegationWhenTrusted bool
	// agentsSync says whether the zone's delegation sync is still the
	// agents' (HSYNCPARAM parentsync=agent). It is asked before each null
	// UPDATE, bootstrap and delegation sync, and the poll stops when it says
	// no. Nil for the tdns-auth child's poll, which is the owner's own.
	agentsSync func() bool
	// current says whether the key is still the zone's active key, and, for
	// the tdns-auth poll, the zone still loaded and syncing (zoneStillSyncs);
	// the poll ends when it is not (sig0KeyIsActive). Nil: always.
	current func() bool
	// query asks the parent for our key's state (QueryParentKeyState);
	// authenticated says whether the answer was.
	query func(ctx context.Context) (ks *edns0.KeyStateOption, authenticated bool, err error)
	// record stores the parent's answer in the local keystore.
	record func(state uint8)
	// bootstrap sends the bootstrap ceremony to the parent.
	bootstrap func(ctx context.Context) error
	// served looks at what the zone's nameservers serve of the key; a
	// bootstrap waits until they serve it (keyIsServed). Nil: no look.
	served func(ctx context.Context) (keyServedState, string)
	// pollDelay is the first wait between null UPDATEs. It doubles while
	// the parent's answer stays the same, up to maxPollDelay, and starts
	// over when the answer changes or a bootstrap goes out.
	pollDelay time.Duration
	// maxPollDelay caps the wait; zero means childKeyPollMaxDelay.
	maxPollDelay time.Duration
	// wait sleeps for d, or returns false when ctx is cancelled.
	wait func(ctx context.Context, d time.Duration) bool
	// now is the clock the re-bootstrap schedule is read against; nil means
	// time.Now. A test that plays the waits plays the clock with them.
	now func() time.Time
	// reBootstrapDelay is how long round (0-based) lasts: the time from a
	// bootstrap to the next one the poll may send.
	reBootstrapDelay func(round int) time.Duration
}

// childKeyPollMaxDelay caps the backoff between the null UPDATEs of a poll.
// The draft asks for exponential backoff while the answer stays the same
// (draft-ietf-dnsop-delegation-mgmt-via-ddns-03 §"Denial of Service") and
// sets no limit; an hour keeps a parent whose operator trusts the key by
// hand from waiting long for the child to notice.
const childKeyPollMaxDelay = time.Hour

// ownerTookOver reports whether the zone's owner has taken the delegation
// sync over since the poll started, in which case the poll stops before
// sending what it was about to send: next names it.
func (p parentKeyStatePoll) ownerTookOver(next string) bool {
	if p.agentsSync == nil || p.agentsSync() {
		return false
	}
	lgElect.Info("ParentSyncAfterKeyPublication: the zone no longer says parentsync=agent: its owner syncs its delegation, and the poll stops",
		"zone", p.zone, "keyid", p.keyid, "withheld", next)
	return true
}

// keyRolledOut reports whether the key is no longer the zone's active key (or
// the zone no longer loaded or syncing, p.current), in which case the poll
// stops before sending what it was about to send.
func (p parentKeyStatePoll) keyRolledOut(next string) bool {
	if p.current == nil || p.current() {
		return false
	}
	lgElect.Info("ParentSyncAfterKeyPublication: the key is no longer the zone's active SIG(0) key, or the zone no longer syncs its delegation, and the poll stops",
		"zone", p.zone, "keyid", p.keyid, "withheld", next)
	return true
}

// keyIsServed holds a bootstrap until the zone's nameservers serve the key
// (waitUntilKeyServed, #917). It returns false only when ctx ends first.
func (p parentKeyStatePoll) keyIsServed(ctx context.Context) bool {
	if p.served == nil {
		return true
	}
	return waitUntilKeyServed(ctx, p.zone, p.keyid, p.served, p.wait, keyServedWait)
}

// keyPollRounds is the poll's re-bootstrap schedule. A round starts with
// each bootstrap UPDATE the parent answered, and round r lasts
// reBootstrapDelay(r): 10, 20, 40, 80 minutes, the last repeating.
type keyPollRounds struct {
	sent     bool      // a bootstrap of the key has gone out
	lastSent time.Time // when the last one went out, or the poll started
	round    int       // bootstraps sent since the first one
	// refusedSince is when the parent's answers turned REFUSED: the first
	// REFUSED since the last bootstrap went out or the last BADKEY. Zero
	// when the last answer about the key was not REFUSED. Answers that say
	// nothing about the key (none, SERVFAIL and the like) leave it be.
	refusedSince time.Time
}

// due reports whether the current round is over at now.
func (r *keyPollRounds) due(now time.Time, delay func(int) time.Duration) bool {
	if !r.sent {
		return true
	}
	return now.Sub(r.lastSent) >= delay(min(r.round, childReBootstrapRounds-1))
}

// refusedAllRound reports whether, at now, the parent has answered REFUSED
// for as long as the current round lasts. The REFUSED that started that run
// is an earlier answer than the one at now, so it takes two REFUSEDs at
// least, a round apart: REFUSED may be transient, a rate limit among others,
// and a single one is not a signal to act on
// (draft-ietf-dnsop-delegation-mgmt-via-ddns-03 §"Interpretation of the
// Response").
func (r *keyPollRounds) refusedAllRound(now time.Time, delay func(int) time.Duration) bool {
	if r.refusedSince.IsZero() || !now.After(r.refusedSince) {
		return false
	}
	return now.Sub(r.refusedSince) >= delay(min(r.round, childReBootstrapRounds-1))
}

// pollParentKeyState polls the parent with null UPDATEs (p.query) until it
// trusts the key, bootstrapping when the parent does not know the key
// (draft-ietf-dnsop-delegation-mgmt-via-ddns-03 §"Rolling the SIG(0) Key and
// Re-bootstrapping"). The RCODE of each answer is the key's state:
//
//   - NOERROR, trusted: recorded, the delegation synced if the poll is to,
//     and done.
//   - BADKEY, unknown: the key is bootstrapped, once the zone's nameservers
//     serve it. Not again in the same round: a bootstrap the parent took may
//     not be visible to it yet, and a receiver may rate-limit bootstraps. A
//     key that stays unknown is bootstrapped again each round, without end:
//     "On BADKEY, the child bootstraps the key again".
//   - REFUSED, known and not trusted: the parent is verifying the key, or
//     waiting for its operator, or refused for a reason of the moment (a
//     rate limit). Polled; when the answer has been REFUSED for a whole
//     round (refusedAllRound), and the round is over, the bootstrap UPDATE
//     is sent again, which has the parent verify anew (#677), up to
//     childReBootstrapRounds times. After that the poll waits for the
//     parent, an hour apart.
//   - no answer, or one that says nothing about the key (FORMERR, BADTIME,
//     SERVFAIL): polled again.
//
// The polls back off while the answer stays the same (§"Denial of Service"):
// pollDelay, doubling, up to maxPollDelay. A changed answer, or a bootstrap,
// starts the backoff over. There is no fixed give-up: the poll ends when the
// key is trusted, when the key is no longer the zone's active key, when the
// zone's owner takes the sync over, on shutdown, or on a bootstrap that
// failed for good.
func (conf *Config) pollParentKeyState(ctx context.Context, p parentKeyStatePoll) error {
	now := p.now
	if now == nil {
		now = time.Now
	}
	maxDelay := p.maxPollDelay
	if maxDelay <= 0 {
		maxDelay = childKeyPollMaxDelay
	}
	var rounds keyPollRounds
	if p.bootstrapped {
		rounds = keyPollRounds{sent: true, lastSent: now()}
		p.state.markBootstrapped()
	}
	delay := p.pollDelay
	last := ""
	for {
		if p.ownerTookOver("the null UPDATE") || p.keyRolledOut("the null UPDATE") {
			return nil
		}
		ks, authenticated, err := p.query(ctx)
		answer := "no answer"
		if err == nil {
			answer = edns0.KeyStateToString(ks.KeyState)
		}
		done, bootstrapped, rerr := conf.onParentKeyState(ctx, p, ks, authenticated, err, &rounds, now)
		if done {
			return rerr
		}
		switch {
		case bootstrapped:
			delay, last = p.pollDelay, ""
		case answer == last:
			delay = min(2*delay, maxDelay)
		default:
			delay, last = p.pollDelay, answer
		}
		if !p.wait(ctx, delay) {
			return fmt.Errorf("shut down while polling the parent for key %d (last answer: %s): %w",
				p.keyid, answer, ctx.Err())
		}
	}
}

// onParentKeyState acts on the parent's answer to one null UPDATE. done ends
// the poll, with err; bootstrapped says a bootstrap went out.
func (conf *Config) onParentKeyState(ctx context.Context, p parentKeyStatePoll, ks *edns0.KeyStateOption,
	authenticated bool, qerr error, rounds *keyPollRounds, now func() time.Time) (done, bootstrapped bool, err error) {

	zone, keyid := p.zone, p.keyid
	if qerr != nil {
		lgElect.Warn("ParentSyncAfterKeyPublication: the null UPDATE got no answer about the key; polling again",
			"zone", zone, "keyid", keyid, "err", qerr)
		return false, false, nil
	}
	keyState := ks.KeyState
	if !authenticated {
		// The answer to a null UPDATE is not signed by the parent yet
		// (QueryParentKeyState), as no answer to an UPDATE is; it is acted
		// on by its RCODE, like those. Said at Debug, since it is every one.
		lgElect.Debug("ParentSyncAfterKeyPublication: the parent's answer is not authenticated",
			"zone", zone, "keyid", keyid, "state", edns0.KeyStateToString(keyState))
	}

	switch keyState {
	case edns0.KeyStateTrusted:
		lgElect.Info("ParentSyncAfterKeyPublication: parent trusts our key",
			"zone", zone, "keyid", keyid, "authenticated", authenticated)
		p.record(keyState)

		// Post-bootstrap: verify delegation data is in sync with parent.
		// Enqueue EXPLICIT-SYNC-DELEGATION which queries the parent and
		// only syncs if there is a real delta.
		if delsyncq := conf.Internal.DelegationSyncQ; delsyncq != nil && p.syncDelegationWhenTrusted &&
			!p.ownerTookOver("the delegation sync") {
			zd, exists := Zones.Get(string(zone))
			if exists {
				lgElect.Info("ParentSyncAfterKeyPublication: enqueuing post-bootstrap delegation verification", "zone", zone)
				delsyncq <- DelegationSyncRequest{
					Command:  "EXPLICIT-SYNC-DELEGATION",
					ZoneName: string(zone),
					ZoneData: zd,
				}
			} else {
				lgElect.Warn("ParentSyncAfterKeyPublication: zone not found, skipping delegation verification", "zone", zone)
			}
		}
		return true, false, nil

	case edns0.KeyStateUnknown:
		p.record(keyState)
		rounds.refusedSince = time.Time{}
		if rounds.sent && !rounds.due(now(), p.reBootstrapDelay) {
			lgElect.Info("ParentSyncAfterKeyPublication: the parent does not know our key yet; bootstrapping again when this round is over",
				"zone", zone, "keyid", keyid, "round", rounds.round,
				"next", rounds.lastSent.Add(p.reBootstrapDelay(min(rounds.round, childReBootstrapRounds-1))))
			return false, false, nil
		}
		why := "the parent does not know our key, bootstrapping"
		if rounds.sent {
			why = "the parent still does not know our key a round after the bootstrap, bootstrapping again"
		}
		return conf.bootstrapFromPoll(ctx, p, rounds, now, why)

	case edns0.KeyStateBootstrapAutoOngoing:
		p.record(keyState)
		t := now()
		if !rounds.sent {
			// Known to the parent from a bootstrap before this poll (an
			// earlier run, another agent). The round starts now.
			*rounds = keyPollRounds{sent: true, lastSent: t}
			p.state.markBootstrapped()
		}
		if rounds.refusedSince.IsZero() {
			rounds.refusedSince = t
		}
		if rounds.round < childReBootstrapRounds && rounds.due(t, p.reBootstrapDelay) &&
			rounds.refusedAllRound(t, p.reBootstrapDelay) {
			return conf.bootstrapFromPoll(ctx, p, rounds, now,
				"the parent has answered REFUSED a whole round; sending the bootstrap UPDATE again")
		}
		lgElect.Info("ParentSyncAfterKeyPublication: the parent knows our key and does not trust it yet; polling",
			"zone", zone, "keyid", keyid, "round", rounds.round, "detail", ks.ExtraText)
		return false, false, nil

	default:
		// QueryParentKeyState answers only the three states above.
		lgElect.Warn("ParentSyncAfterKeyPublication: the parent's answer is not a key state the poll knows; polling again",
			"zone", zone, "keyid", keyid, "state", keyState, "statename", edns0.KeyStateToString(keyState))
		return false, false, nil
	}
}

// bootstrapFromPoll sends the bootstrap UPDATE for the poll's key, once the
// zone's nameservers serve it, and starts a round when the parent answered
// it. why is logged.
func (conf *Config) bootstrapFromPoll(ctx context.Context, p parentKeyStatePoll, rounds *keyPollRounds,
	now func() time.Time, why string) (done, bootstrapped bool, err error) {

	zone, keyid := p.zone, p.keyid
	if !p.keyIsServed(ctx) {
		return true, false, fmt.Errorf("shut down while waiting for the key to be served: %w", ctx.Err())
	}
	// The null UPDATE, and the wait for the key to be served, took their
	// time; the owner may have taken over meanwhile, or the key been rolled.
	if p.ownerTookOver("the bootstrap") || p.keyRolledOut("the bootstrap") {
		return true, false, nil
	}
	lgElect.Info("ParentSyncAfterKeyPublication: "+why, "zone", zone, "keyid", keyid, "round", rounds.round)
	berr := p.bootstrap(ctx)
	switch {
	case berr == nil:
		lgElect.Info("ParentSyncAfterKeyPublication: bootstrap UPDATE sent to parent, will poll for trust",
			"zone", zone, "keyid", keyid)
	case errors.Is(berr, errBootstrapRefused):
		// Answered, and not applied (a rate limit, a key it will not
		// take). It counts as this round's bootstrap: the next one waits
		// for the round to end, and the poll goes on asking.
		lgElect.Warn("ParentSyncAfterKeyPublication: the parent refused the bootstrap UPDATE; polling, and bootstrapping again next round",
			"zone", zone, "keyid", keyid, "err", berr)
	case errors.Is(berr, errBootstrapAfterSend):
		// The parent accepted it; only the local state change failed.
		lgElect.Warn("ParentSyncAfterKeyPublication: bootstrap UPDATE accepted, but the local key state was not updated; polling",
			"zone", zone, "keyid", keyid, "err", berr)
	case errors.Is(berr, errBootstrapRejected), errors.Is(berr, errBootstrapNoActiveKey):
		// The parent's answer cannot change by sending the key again
		// (FORMERR and the like), or there is no key to send.
		lgElect.Error("ParentSyncAfterKeyPublication: bootstrap failed",
			"zone", zone, "keyid", keyid, "err", berr)
		return true, false, berr
	default:
		// Never went out (the parent's advertisement or DSYNC could not be
		// looked up, the KEY could not be published where the method needs
		// it), or no answer, SERVFAIL or BADTIME: not a verdict. The poll
		// asks again, backing off, and bootstraps again if the parent still
		// does not know the key.
		lgElect.Warn("ParentSyncAfterKeyPublication: the bootstrap got no final answer; polling again",
			"zone", zone, "keyid", keyid, "err", berr)
		return false, false, nil
	}
	if rounds.sent {
		rounds.round++
	}
	rounds.sent, rounds.lastSent = true, now()
	rounds.refusedSince = time.Time{}
	p.state.markBootstrapped()
	return false, true, nil
}

// UpdateParentState persists what the parent's answer to a null UPDATE said
// about the key (as a KeyState code, keyStateFromNullUpdate) in the local
// keystore.
func UpdateParentState(kdb *KeyDB, keyName string, keyid uint16, parentState uint8) {
	tx, err := kdb.Begin("UpdateParentState")
	if err != nil {
		lgElect.Error("UpdateParentState: failed to begin transaction", "err", err)
		return
	}

	kp := KeystorePost{
		Command:     "sig0-mgmt",
		SubCommand:  "setparentstate",
		Keyname:     keyName,
		Keyid:       keyid,
		ParentState: parentState,
	}

	_, err = kdb.Sig0KeyMgmt(tx, kp)
	if err != nil {
		lgElect.Error("UpdateParentState: failed to update parent state", "err", err)
		tx.Rollback()
		return
	}

	if err := tx.Commit(); err != nil {
		lgElect.Error("UpdateParentState: failed to commit", "err", err)
	}
}

// BootstrapWithParent sends a self-signed UPDATE to the parent to bootstrap
// trust for the child's SIG(0) key.
func BootstrapWithParent(ctx context.Context, zone ZoneName, keyName string, algorithm uint8) error {
	lgElect.Info("BootstrapWithParent: starting", "zone", zone, "keyName", keyName, "algorithm", algorithm)

	// Try Zones map first, then FindZone (label-walking).
	zd, ok := Zones.Get(keyName)
	if !ok || zd == nil {
		lgElect.Debug("BootstrapWithParent: zone not in Zones map, trying FindZone", "keyName", keyName)
		zd = FindZone(keyName)
	}
	if zd == nil {
		return fmt.Errorf("zone %s not found (available zones: %v)", keyName, Zones.Keys())
	}

	msg, ur, err := zd.BootstrapSig0KeyWithParent(ctx, algorithm)
	if err != nil {
		return fmt.Errorf("BootstrapSig0KeyWithParent: %s: %w", msg, err)
	}

	lgElect.Info("BootstrapWithParent: success", "zone", zone, "result", msg, "updateResult", ur)
	return nil
}

// ParentSyncAgentFunc answers whether the agents sync zone's delegation with
// its parent (parentsync=agent). An application that reads the zone owner's
// instructions by its own rules registers one, so that tdns asks it rather
// than reading its own copy of the zone (johanix/tdns-mp#211, step P3).
type ParentSyncAgentFunc func(zone ZoneName) bool

var (
	parentSyncAgentMu   sync.RWMutex
	parentSyncAgentFunc ParentSyncAgentFunc
)

// RegisterParentSyncAgentFunc installs f, replacing whatever was registered
// before; nil clears it, and ZoneHasParentSyncAgent reads the zone's copy
// again.
func RegisterParentSyncAgentFunc(f ParentSyncAgentFunc) {
	parentSyncAgentMu.Lock()
	defer parentSyncAgentMu.Unlock()
	parentSyncAgentFunc = f
}

func currentParentSyncAgentFunc() ParentSyncAgentFunc {
	parentSyncAgentMu.RLock()
	defer parentSyncAgentMu.RUnlock()
	return parentSyncAgentFunc
}

// ZoneHasParentSyncAgent reports whether the agents sync the zone's
// delegation with its parent. With a ParentSyncAgentFunc registered, its
// answer is the answer. Without one, the zone's HSYNCPARAM record says so with
// parentsync=agent; an absent HSYNCPARAM, or parentsync=owner, is false.
func ZoneHasParentSyncAgent(zone ZoneName) bool {
	if f := currentParentSyncAgentFunc(); f != nil {
		return f(zone)
	}
	zd, ok := Zones.Get(string(zone))
	if !ok || zd == nil {
		return false
	}

	apex, err := zd.GetOwner(zd.ZoneName)
	if err != nil || apex == nil {
		return false
	}

	hsyncparamRRset, exists := apex.RRtypes.Get(core.TypeHSYNCPARAM)
	if !exists || len(hsyncparamRRset.RRs) == 0 {
		return false
	}

	prr, ok := hsyncparamRRset.RRs[0].(*dns.PrivateRR)
	if !ok {
		return false
	}

	hsyncparam, ok := prr.Data.(*core.HSYNCPARAM)
	if !ok {
		return false
	}

	return hsyncparam.GetParentSync() == core.HsyncParentSyncAgent
}
