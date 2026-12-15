package tdns

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/johanix/tdns/v2/edns0"
	"github.com/miekg/dns"
)

// Delegation-sync retry schedule, per draft-ietf-dnsop-delegation-mgmt-via-ddns-03
// §"Interpretation of the Response": wait at least 5s before treating a
// missing response as a timeout (updateResponseTimeout), double the interval
// each time, and give up after no more than 5 retries. Five attempts in all,
// which is within that.
const (
	delegationSyncMaxRetries   = 5
	delegationSyncInitialDelay = 5 * time.Second
)

// retryWithBackoff runs fn up to maxRetries times, sleeping initialDelay and
// doubling it between attempts (with the delegation-sync schedule: 5s, 10s, 20s,
// 40s). fn returns done=true to stop early (success or a terminal condition);
// its error is then returned verbatim. If every attempt returns done=false the
// last error is returned, or a generic "exhausted" error if there was none.
//
// The schedule is parameterized so callers share one implementation (the
// KeyState poller and the UPDATE sender) and tests can use tiny delays.
// The backoff waits on ctx as well as the clock. With the delegation-sync
// schedule a caller can otherwise sit in uncancellable sleeps for 5+10+20+40 =
// 75 seconds per send, which a shutdown cannot interrupt and a cancelled
// operation keeps paying for.
func retryWithBackoff(ctx context.Context, maxRetries int, initialDelay time.Duration, fn func(attempt int) (done bool, err error)) error {
	if ctx == nil {
		ctx = context.Background()
	}
	delay := initialDelay
	var lastErr error
	for attempt := 1; attempt <= maxRetries; attempt++ {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("retryWithBackoff: cancelled before attempt %d: %w", attempt, err)
		}
		done, err := fn(attempt)
		if done {
			return err
		}
		lastErr = err
		if attempt < maxRetries {
			timer := time.NewTimer(delay)
			select {
			case <-ctx.Done():
				timer.Stop()
				if lastErr != nil {
					return fmt.Errorf("retryWithBackoff: cancelled after attempt %d (last error: %v): %w",
						attempt, lastErr, ctx.Err())
				}
				return fmt.Errorf("retryWithBackoff: cancelled after attempt %d: %w", attempt, ctx.Err())
			case <-timer.C:
			}
			delay *= 2
		}
	}
	if lastErr != nil {
		return lastErr
	}
	return fmt.Errorf("retryWithBackoff: exhausted %d attempts", maxRetries)
}

// sendUpdateWithRetry is the transport-independent core of SendUpdateWithRetry.
// send performs one UPDATE attempt, signing it anew; reBootstrap performs the
// bounded BADKEY recovery. Both are injected so the retry/backoff and
// re-bootstrap-bound logic can be unit-tested without real DNS.
//
// The RCODE alone decides (draft-ietf-dnsop-delegation-mgmt-via-ddns-03
// §"Interpretation of the Response"). An EDE that came with the answer is the
// parent's reason: it is logged and goes into the error the caller reports,
// and it changes nothing here (RFC 8914 §6).
//   - NOERROR  -> done.
//   - FORMERR  -> hard error: the UPDATE does not meet the draft's
//     requirements, and the same message would only be refused again.
//   - REFUSED  -> bounded retry. A single REFUSED is not a stop signal; the
//     receiver refuses for transient reasons too (a rate limit, a key still
//     being verified). The caller's own schedule retries after this bound
//     runs out.
//   - SERVFAIL -> bounded retry (transient parent-side failure).
//   - BADTIME  -> bounded retry: the parent does not accept the signature's
//     times, most likely clock skew. Logged as such. Every attempt is
//     signed anew, so a retry never repeats the rejected signature.
//   - BADKEY   -> re-bootstrap the child's key with the parent AT MOST ONCE,
//     then retry. A BADKEY that recurs after re-bootstrap is a hard error.
//   - no answer -> bounded retry.
//   - other    -> hard error.
//
// A send that could not sign the UPDATE (errChildUpdateSign) is a hard error:
// no retry signs it any better.
//
// The re-bootstrap is bounded to one attempt per call and reBootstrap must not
// itself route back through this function, so there is no BADKEY -> re-bootstrap
// -> BADKEY loop.
func sendUpdateWithRetry(ctx context.Context, maxRetries int, initialDelay time.Duration,
	send func() (int, UpdateResult, error), reBootstrap func() error) (int, UpdateResult, error) {

	reBootstrapped := false
	var lastRcode int
	var lastUR UpdateResult

	err := retryWithBackoff(ctx, maxRetries, initialDelay, func(attempt int) (bool, error) {
		rcode, ur, serr := send()
		lastRcode, lastUR = rcode, ur
		if serr != nil {
			if errors.Is(serr, errChildUpdateSign) {
				lgDns.Error("sendUpdateWithRetry: the UPDATE could not be signed", "attempt", attempt, "err", serr)
				return true, serr
			}
			// Transport error / no response — retry per the backoff.
			lgDns.Warn("sendUpdateWithRetry: send failed, will retry", "attempt", attempt, "err", serr)
			return false, serr
		}
		reason := edeSuffix(updateResultEDEText(ur))
		switch rcode {
		case dns.RcodeSuccess:
			return true, nil
		case dns.RcodeFormatError:
			lgDns.Error("sendUpdateWithRetry: parent answered FORMERR; not sending the UPDATE again",
				"attempt", attempt, "ede", ur.EDECode, "edeMsg", ur.EDEMessage)
			return true, fmt.Errorf("parent answered FORMERR to the delegation UPDATE: it does not meet the draft's requirements%s", reason)
		case dns.RcodeRefused:
			lgDns.Warn("sendUpdateWithRetry: parent REFUSED, bounded retry", "attempt", attempt, "ede", ur.EDECode, "edeMsg", ur.EDEMessage)
			// The EDE is the parent's reason. This error is what the caller
			// finally reports, so without it a refusal logged only its code
			// on the retry lines and nothing at all on the outcome.
			return false, fmt.Errorf("parent REFUSED the delegation UPDATE%s", reason)
		case dns.RcodeServerFailure:
			// Transient by definition: the parent failed to process a request
			// it did not reject. The draft is silent here, but treating
			// SERVFAIL as terminal gives up after one attempt on exactly the
			// failure a retry exists for -- and it is indistinguishable, to
			// the child, from the no-response case the draft does say to retry.
			lgDns.Warn("sendUpdateWithRetry: parent SERVFAIL, bounded retry", "attempt", attempt)
			return false, fmt.Errorf("parent returned SERVFAIL for the delegation UPDATE%s", reason)
		case dns.RcodeBadTime:
			lgDns.Warn("sendUpdateWithRetry: parent answered BADTIME: it does not accept the signature's times, most likely clock skew; check this host's clock. The next attempt is signed anew",
				"attempt", attempt)
			return false, fmt.Errorf("parent answered BADTIME to the delegation UPDATE: check this host's clock%s", reason)
		case dns.RcodeBadKey:
			if reBootstrapped {
				return true, fmt.Errorf("delegation UPDATE still BADKEY after re-bootstrap")
			}
			if reBootstrap == nil {
				return true, fmt.Errorf("delegation UPDATE got BADKEY and no re-bootstrap action is available")
			}
			lgDns.Warn("sendUpdateWithRetry: BADKEY, re-bootstrapping SIG(0) key once")
			if berr := reBootstrap(); berr != nil {
				if errors.Is(berr, errBootstrapAdvertisementLookup) || errors.Is(berr, errBootstrapDeferredToPoll) ||
					errors.Is(berr, errBootstrapKeyNotServed) || errors.Is(berr, errBootstrapTransient) {
					// The re-bootstrap never ran, or the parent's answer to it
					// is not final: advertisement lookup failed, a key-state
					// poll for this key is about to send it, the zone's
					// nameservers do not all serve it yet, or the ceremony
					// went unanswered, got SERVFAIL or BADTIME. Leave the one
					// re-bootstrap unspent and let the next attempt try again,
					// within the same bound.
					lgDns.Warn("sendUpdateWithRetry: re-bootstrap deferred", "attempt", attempt, "err", berr)
					return false, fmt.Errorf("re-bootstrap after BADKEY deferred: %w", berr)
				}
				return true, fmt.Errorf("re-bootstrap after BADKEY failed: %w", berr)
			}
			reBootstrapped = true
			return false, fmt.Errorf("re-bootstrapped after BADKEY, retrying UPDATE")
		default:
			return true, fmt.Errorf("parent returned rcode %s%s", rcodeName(rcode), reason)
		}
	})
	return lastRcode, lastUR, err
}

// SendUpdateWithRetry sends a delegation-sync DNS UPDATE with the retry/backoff
// and RCODE handling of draft-ietf-dnsop-delegation-mgmt-via-ddns-03. It is for
// the delegation-DATA senders only; the shared SendUpdate keeps single-shot
// semantics for its other callers (KSK DS push, CLI, etc.).
//
// msg is the UPDATE unsigned: each attempt signs it anew with the zone's
// active SIG(0) key (signChildUpdate), so that a retry carries a signature
// with a later inception, and so that a retry after a BADKEY recovery that
// changed the key is signed with the new one. A SIG(0) that msg carries is
// dropped.
//
// addrs alone do not name the UPDATE Receiver, so its answers cannot be
// authenticated here (§"Mutual Authentication") and are acted on as they
// come; the delegation sync itself sends through SendDelegationUpdate, which
// has the DSYNC target.
func (zd *ZoneData) SendUpdateWithRetry(ctx context.Context, msg *dns.Msg, parent string, addrs []string) (int, UpdateResult, error) {
	return zd.sendUpdateAttempts(ctx, zd.KeyDB, msg, parent, addressReceiver(addrs), delegationSyncMaxRetries, delegationSyncInitialDelay)
}

// sendUpdateAttempts is SendUpdateWithRetry with the keystore, the UPDATE
// Receiver and the budget chosen by the caller.
func (zd *ZoneData) sendUpdateAttempts(ctx context.Context, kdb *KeyDB, msg *dns.Msg, parent string, rcv *updateReceiver,
	attempts int, initialDelay time.Duration) (int, UpdateResult, error) {
	return sendUpdateWithRetry(ctx, attempts, initialDelay,
		func() (int, UpdateResult, error) {
			smsg, err := zd.signDelegationUpdate(kdb, msg)
			if err != nil {
				return 0, UpdateResult{}, err
			}
			return sendChildUpdate(ctx, smsg, parent, rcv)
		},
		func() error {
			// The caller's context, not a fresh Background one: a re-bootstrap
			// is part of the operation being cancelled, not separate from it.
			return zd.reBootstrapSig0KeyAfterBADKEY(ctx)
		})
}

// errBootstrapDeferredToPoll: a BADKEY re-bootstrap found a key-state poll for
// this key that has not sent its bootstrap yet. That poll waits for the key to
// be served and then sends it (#917); this path must not race it.
var errBootstrapDeferredToPoll = errors.New("SIG(0) key poll already running; leaving bootstrap to it")

// errBootstrapKeyNotServed: a BADKEY re-bootstrap found the key not yet served
// by all of the zone's nameservers. The UPDATE's retry backoff is the wait:
// waiting here would hold the zone's parent queue in the delegation syncher,
// and every sync to that parent behind it, for as long as the poll's wait
// (keyServedWait.limit).
var errBootstrapKeyNotServed = errors.New("SIG(0) key not yet served by all of the zone's nameservers")

// badkeyNotServedSince holds, per key, when a BADKEY re-bootstrap first found
// it not served. Once keyServedWait.limit has passed the re-bootstrap uploads
// all the same, as the poll does: a nameserver that never takes the key
// delays the bootstrap and does not stop it. Keyed like childKeyStatePolls.
var badkeyNotServedSince sync.Map

// sig0KeyLook is the look at the zone's nameservers for key keyid
// (sig0KeyServed); nil when there is nothing to look with.
type sig0KeyLook func(zone string, keyid uint16) func(context.Context) (keyServedState, string)

// reBootstrapSig0KeyAfterBADKEY re-uploads the zone's existing active SIG(0)
// key after a BADKEY (#944). It never generates a key. It uploads only once
// the zone's nameservers serve the key (#917), and leaves the upload to a
// key-state poll that is about to send it.
//
// A roll whose answer was lost comes first (settlePendingRolloverAfterBADKEY):
// the parent may have applied it, and then the BADKEY is for a key it has
// retired, which must not be sent to it again
// (draft-ietf-dnsop-delegation-mgmt-via-ddns-03 §"Rolling the SIG(0) Key and
// Re-bootstrapping"). Such a roll is finished here instead, and the retry is
// signed with the new key.
func (zd *ZoneData) reBootstrapSig0KeyAfterBADKEY(ctx context.Context) error {
	settled, err := zd.settlePendingRolloverAfterBADKEY(ctx, zd.nullUpdateKeyState)
	if err != nil || settled {
		return err
	}
	return zd.reBootstrapSig0KeyAfterBADKEYWith(ctx,
		func(zone string, keyid uint16) func(context.Context) (keyServedState, string) {
			return sig0KeyServed(zd.KeyDB, Globals.Imr(), zone, keyid)
		},
		func(ctx context.Context) error {
			// allowGenerate=false: never invent a key on BADKEY. Bootstrap never
			// calls SendUpdateWithRetry, so this cannot recurse.
			_, _, berr := zd.bootstrapSig0KeyWithParent(ctx, 0, zd.zoneChildBootstrapMethods(), false)
			return berr
		})
}

// nullUpdateKeyState asks the zone's parent about key pkc with one null UPDATE
// signed by pkc.
func (zd *ZoneData) nullUpdateKeyState(ctx context.Context, pkc *PrivateKeyCache) (*edns0.KeyStateOption, error) {
	parent, target, err := nullUpdateTarget(ctx, Globals.Imr(), zd.ZoneName)
	if err != nil {
		return nil, err
	}
	rcode, ur, err := sendNullUpdate(ctx, zd.ZoneName, pkc, parent, newUpdateReceiver(zd.KeyDB, Globals.Imr(), target))
	if err != nil {
		return nil, err
	}
	return keyStateFromNullUpdate(pkc.KeyRR.KeyTag(), rcode, ur)
}

// settleClaimed runs once settlePendingRolloverAfterBADKEY holds the roll
// claim, before it reads the keys again. A test replaces it to finish a roll
// in between.
var settleClaimed = func() {}

// settlePendingRolloverAfterBADKEY looks, after a BADKEY for the zone's active
// key, for a roll whose answer was lost (pendingRolloverKeys), and asks the
// parent about each pending key, newest first. settled: the parent trusts one,
// so it had applied that roll; the roll is finished here, the key active and
// the old one retired, and the UPDATE's retry signs with it. Not settled, nil
// error: no pending key explains the BADKEY (none, or the parent knows none of
// them), and the caller re-uploads the active key. An error: an answer that
// cannot be acted on yet (errBootstrapTransient, the retry asks again). That
// includes REFUSED for a pending key: the parent holds it without trusting it,
// or refused for a reason of the moment, such as its null UPDATE rate limit
// (§"Interpretation of the Response": a single REFUSED is not a signal to
// stop). Either way the active key is not bootstrapped over it.
//
// The pending keys and the active key that are acted on are read under the
// roll claim, so that a roll finished just before cannot leave a key read as
// pending that is the active key by now. A look without the claim comes
// first, so that a BADKEY with no roll pending does not wait for the claim.
func (zd *ZoneData) settlePendingRolloverAfterBADKEY(ctx context.Context,
	ask func(context.Context, *PrivateKeyCache) (*edns0.KeyStateOption, error)) (settled bool, err error) {
	if zd == nil || zd.KeyDB == nil {
		return false, nil
	}
	pending, err := zd.pendingRolloverKeys()
	if err != nil {
		return false, fmt.Errorf("%w: looking for an unfinished SIG(0) roll: %v", errBootstrapTransient, err)
	}
	if len(pending) == 0 {
		return false, nil
	}
	release, err := zd.KeyDB.beginSig0Rollover(zd.ZoneName)
	if err != nil {
		return false, fmt.Errorf("%w: %v", errBootstrapTransient, err)
	}
	defer release()
	settleClaimed()
	if pending, err = zd.pendingRolloverKeys(); err != nil {
		return false, fmt.Errorf("%w: looking for an unfinished SIG(0) roll: %v", errBootstrapTransient, err)
	}
	if len(pending) == 0 {
		return false, nil
	}
	sak, err := zd.KeyDB.GetSig0Keys(zd.ZoneName, Sig0StateActive)
	if err != nil {
		return false, fmt.Errorf("%w: %v", errBootstrapTransient, err)
	}
	if sak == nil || len(sak.Keys) == 0 {
		return false, fmt.Errorf("%w for zone %q", errBootstrapNoActiveKey, zd.ZoneName)
	}
	oldkey := sak.Keys[0]
	for _, pkc := range pending {
		keyid := pkc.KeyRR.KeyTag()
		if keyid == oldkey.KeyRR.KeyTag() {
			// Finishing a roll to the active key would retire it.
			continue
		}
		ks, kerr := ask(ctx, pkc)
		if kerr != nil {
			return false, fmt.Errorf("%w: asking the parent about key %d of an unfinished roll: %v", errBootstrapTransient, keyid, kerr)
		}
		switch ks.KeyState {
		case edns0.KeyStateTrusted:
			if _, _, _, _, ferr := zd.finishSig0Rollover(ctx, pkc, oldkey, UpdateResult{}, ""); ferr != nil {
				return false, ferr
			}
			lgDns.Warn("BADKEY: the parent had applied an earlier SIG(0) roll whose answer was lost; finished it here, and the retry signs with the new key",
				"zone", zd.ZoneName, "oldKeyid", oldkey.KeyRR.KeyTag(), "newKeyid", keyid)
			return true, nil
		case edns0.KeyStateUnknown:
			continue
		default:
			return false, fmt.Errorf("%w: the parent does not know the zone's active SIG(0) key %d and answered REFUSED about key %d of an unfinished roll%s; "+
				"not bootstrapping key %d over it. If it stays so, run roll-key to settle the roll",
				errBootstrapTransient, oldkey.KeyRR.KeyTag(), keyid, edeSuffix(ks.ExtraText), oldkey.KeyRR.KeyTag())
		}
	}
	return false, nil
}

// reBootstrapSig0KeyAfterBADKEYWith is reBootstrapSig0KeyAfterBADKEY with the
// look at the zone's nameservers and the upload given, so a test can play
// both. It looks once: a key not served yet is errBootstrapKeyNotServed, and
// the next UPDATE attempt looks again.
func (zd *ZoneData) reBootstrapSig0KeyAfterBADKEYWith(ctx context.Context, served sig0KeyLook,
	upload func(context.Context) error) error {
	if zd == nil || zd.KeyDB == nil {
		return fmt.Errorf("%w: no keystore", errBootstrapNoActiveKey)
	}
	sak, err := zd.KeyDB.GetSig0Keys(zd.ZoneName, Sig0StateActive)
	if err != nil {
		return err
	}
	if sak == nil || len(sak.Keys) == 0 {
		return fmt.Errorf("%w for zone %q", errBootstrapNoActiveKey, zd.ZoneName)
	}
	keyid := sak.Keys[0].KeyRR.KeyTag()
	id := childKeyVerificationID(zd.ZoneName, keyid)
	if v, running := childKeyStatePolls.Load(id); running {
		if st, ok := v.(*childKeyPoll); !ok || !st.bootstrapped.Load() {
			return fmt.Errorf("%w for %s key %d", errBootstrapDeferredToPoll, zd.ZoneName, keyid)
		}
		// That poll has sent the key, and sends it again only when its round
		// is over, minutes away, while this UPDATE waits now. So the upload
		// is ours.
	}
	if look := served(zd.ZoneName, keyid); look != nil {
		state, why := look(ctx)
		if ctx.Err() != nil {
			return fmt.Errorf("shut down while looking at what the zone's nameservers serve: %w", ctx.Err())
		}
		if state == keyNotServedYet {
			now := time.Now()
			first, _ := badkeyNotServedSince.LoadOrStore(id, now)
			waited := now.Sub(first.(time.Time))
			if waited < keyServedWait.limit {
				return fmt.Errorf("%w: %s key %d: %s", errBootstrapKeyNotServed, zd.ZoneName, keyid, why)
			}
			lgDns.Warn("BADKEY re-bootstrap: the zone's nameservers still do not all serve our key; uploading all the same",
				"zone", zd.ZoneName, "keyid", keyid, "waited", waited, "detail", why)
		}
	}
	badkeyNotServedSince.Delete(id)
	return upload(ctx)
}
