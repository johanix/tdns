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

// Delegation-sync retry schedule, per draft-ietf-dnsop-delegation-mgmt-via-ddns-02
// §"No response to a DNS UPDATE": wait at least 5s before treating a missing
// response as a timeout, double the interval each time, and give up after no
// more than 5 attempts.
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
// send performs one UPDATE send; reBootstrap performs the bounded BADKEY
// recovery. Both are injected so the retry/backoff and re-bootstrap-bound logic
// can be unit-tested without real DNS.
//
// RCODE handling (draft-ietf-dnsop-delegation-mgmt-via-ddns-02):
//   - NOERROR  -> done.
//   - REFUSED  -> bounded retry (a single REFUSED is not a stop signal).
//   - SERVFAIL -> bounded retry (transient parent-side failure).
//   - BADKEY   -> re-bootstrap the child's key with the parent AT MOST ONCE,
//     then retry. A BADKEY that recurs after re-bootstrap is a hard error.
//   - other    -> hard error.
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
			// Transport error / no response — retry per the backoff.
			lgDns.Warn("sendUpdateWithRetry: send failed, will retry", "attempt", attempt, "err", serr)
			return false, serr
		}
		switch rcode {
		case dns.RcodeSuccess:
			return true, nil
		case dns.RcodeRefused:
			// ddns-02 §"Communication in Case of Errors": a REFUSED for a known
			// key carries one of three bootstrap-state EDEs, and they mean
			// different things to a retry loop. KEY-KNOWN-NOT-TRUSTED (514):
			// bootstrap is in progress, waiting may help, bounded retry.
			// KEY-VALIDATION-FAILED (541) and MANUAL-BOOTSTRAP-REQUIRED (542):
			// waiting will not help, terminal, and the reason is actionable.
			// Without this the child saw only "REFUSED" five times over.
			if ur.EDEFound {
				switch ur.EDECode {
				case edns0.EDESig0KeyValidationFailed:
					return true, fmt.Errorf("parent REFUSED the delegation UPDATE: the parent's validation of our SIG(0) key FAILED (EDE %d: %s); fix the KEY's publication and re-bootstrap",
						ur.EDECode, ur.EDEMessage)
				case edns0.EDESig0ManualBootstrapRequired:
					return true, fmt.Errorf("parent REFUSED the delegation UPDATE: the parent requires manual SIG(0) bootstrap (EDE %d: %s); complete it and retry",
						ur.EDECode, ur.EDEMessage)
				case edns0.EDESig0UnvalidatedUploadNotAccepted:
					// Terminal for the same reason as the two above: the parent
					// will not take a key on trust, so re-sending the same
					// self-signed upload cannot start working. The way forward
					// is the other bootstrap direction entirely.
					return true, fmt.Errorf("parent REFUSED the delegation UPDATE: the parent does not accept unvalidated SIG(0) key uploads (EDE %d: %s); publish the KEY at the zone apex or the RFC 9615 signal name and let the parent fetch it",
						ur.EDECode, ur.EDEMessage)
				case edns0.EDESig0ReBootstrapTooSoon:
					// Terminal for this loop: the parent's cooldown
					// (childKeyReBootstrapCooldown, five minutes) outlasts
					// every retry here (five attempts from five seconds), so
					// they would all be refused. The text says when to try
					// again, and the caller's own schedule starts above it.
					return true, fmt.Errorf("parent REFUSED the delegation UPDATE: the parent's last verification of our SIG(0) key ended too recently (EDE %d: %s); try again after its cooldown",
						ur.EDECode, ur.EDEMessage)
				}
			}
			lgDns.Warn("sendUpdateWithRetry: parent REFUSED, bounded retry", "attempt", attempt, "ede", ur.EDECode, "edeMsg", ur.EDEMessage)
			// The EDE is the parent's reason. This error is what the caller
			// finally reports, so without it a refusal logged only its code
			// on the retry lines and nothing at all on the outcome.
			if ur.EDEFound {
				return false, fmt.Errorf("parent REFUSED the delegation UPDATE (EDE %d: %s)", ur.EDECode, ur.EDEMessage)
			}
			return false, fmt.Errorf("parent REFUSED the delegation UPDATE")
		case dns.RcodeServerFailure:
			// Transient by definition: the parent failed to process a request
			// it did not reject. The draft names BADKEY and REFUSED explicitly
			// and is silent here, but treating SERVFAIL as terminal gives up
			// after one attempt on exactly the failure a retry exists for --
			// and it is indistinguishable, to the child, from the no-response
			// case the draft does say to retry.
			lgDns.Warn("sendUpdateWithRetry: parent SERVFAIL, bounded retry", "attempt", attempt)
			return false, fmt.Errorf("parent returned SERVFAIL for the delegation UPDATE")
		case dns.RcodeBadKey:
			if reBootstrapped {
				return true, fmt.Errorf("delegation UPDATE still BADKEY after re-bootstrap")
			}
			if reBootstrap == nil {
				return true, fmt.Errorf("delegation UPDATE got BADKEY and no re-bootstrap action is available")
			}
			lgDns.Warn("sendUpdateWithRetry: BADKEY, re-bootstrapping SIG(0) key once")
			if berr := reBootstrap(); berr != nil {
				if errors.Is(berr, errBootstrapManual) {
					// Terminal, and the reason is actionable: the UPDATE
					// cannot proceed until the operator completes the
					// parent's manual bootstrap.
					return true, fmt.Errorf("delegation UPDATE got BADKEY and the parent requires manual SIG(0) bootstrap; complete it and retry: %w", berr)
				}
				if errors.Is(berr, errBootstrapAdvertisementLookup) || errors.Is(berr, errBootstrapDeferredToPoll) ||
					errors.Is(berr, errBootstrapKeyNotServed) || errors.Is(berr, errBootstrapTransient) {
					// The re-bootstrap never ran, or the parent's answer to it
					// is not final: advertisement lookup failed, a key-state
					// poll for this key is about to send it, the zone's
					// nameservers do not all serve it yet, or the ceremony
					// went unanswered, got SERVFAIL, or found the parent still
					// verifying the key (EDE 514). Leave the one re-bootstrap
					// unspent and let the next attempt try again, within the
					// same bound.
					lgDns.Warn("sendUpdateWithRetry: re-bootstrap deferred", "attempt", attempt, "err", berr)
					return false, fmt.Errorf("re-bootstrap after BADKEY deferred: %w", berr)
				}
				return true, fmt.Errorf("re-bootstrap after BADKEY failed: %w", berr)
			}
			reBootstrapped = true
			return false, fmt.Errorf("re-bootstrapped after BADKEY, retrying UPDATE")
		default:
			return true, fmt.Errorf("parent returned rcode %s", dns.RcodeToString[rcode])
		}
	})
	return lastRcode, lastUR, err
}

// SendUpdateWithRetry sends a delegation-sync DNS UPDATE with the retry/backoff
// and RCODE handling of draft-ietf-dnsop-delegation-mgmt-via-ddns-02. It is for
// the delegation-DATA senders only; the shared SendUpdate keeps single-shot
// semantics for its other callers (KSK DS push, CLI, etc.).
func (zd *ZoneData) SendUpdateWithRetry(ctx context.Context, msg *dns.Msg, parent string, addrs []string) (int, UpdateResult, error) {
	return zd.sendUpdateAttempts(ctx, msg, parent, addrs, delegationSyncMaxRetries, delegationSyncInitialDelay)
}

// sendUpdateAttempts is SendUpdateWithRetry with the budget chosen by the
// caller.
//
// An attempt that got no answer is not an attempt the parent did not apply: it
// may have applied it and answered after the read timeout (#1158). So once an
// attempt has gone unanswered, the parent's answers no longer settle the
// outcome by themselves:
//   - An NXRRSET to a later attempt is a delete of a record that is gone, and
//     the first attempt may be why. What the parent serves decides
//     (parentServesUpdate): the UPDATE's result there is NOERROR, anything else
//     is the NXRRSET it was, and a parent that cannot be read leaves the outcome
//     unknown, which is retried like an attempt with no answer.
//   - When the attempts run out with the last of them unanswered, what the
//     parent serves is read once more before the UPDATE is reported as failed.
func (zd *ZoneData) sendUpdateAttempts(ctx context.Context, msg *dns.Msg, parent string, addrs []string,
	attempts int, initialDelay time.Duration) (int, UpdateResult, error) {

	var everUnanswered, lastUnanswered bool
	rcode, ur, err := sendUpdateWithRetry(ctx, attempts, initialDelay,
		func() (int, UpdateResult, error) {
			rcode, ur, err := SendUpdate(ctx, msg, parent, addrs)
			// An address that gave no answer counts, whatever another address
			// then said: it may be the one that applied the change.
			lastUnanswered = err != nil || ur.unanswered
			if lastUnanswered {
				everUnanswered = true
			}
			if err != nil {
				return rcode, ur, err
			}
			if rcode != dns.RcodeNXRrset || !everUnanswered {
				return rcode, ur, nil
			}
			applied, detail, rerr := zd.parentServesUpdate(ctx, msg.Ns)
			switch {
			case rerr != nil:
				lastUnanswered = true
				return 0, ur, fmt.Errorf("%w: the parent answered NXRRSET to a resend of an UPDATE it had not answered,"+
					" and what it serves could not be read to tell whether the first was applied: %w",
					errUpdateOutcomeUnknown, rerr)
			case applied:
				lgDns.Info("the parent answered NXRRSET to a resend, but serves what the first UPDATE asked for: it was applied, and its answer did not arrive",
					"zone", zd.ZoneName, "parent", parent)
				return dns.RcodeSuccess, confirmedByReadBack(ur), nil
			}
			lgDns.Warn("the parent answered NXRRSET to a resend, and does not serve what the UPDATE asked for",
				"zone", zd.ZoneName, "parent", parent, "difference", detail)
			return rcode, ur, nil
		},
		func() error {
			// The caller's context, not a fresh Background one: a re-bootstrap
			// is part of the operation being cancelled, not separate from it.
			return zd.reBootstrapSig0KeyAfterBADKEY(ctx)
		})
	if err == nil || !lastUnanswered {
		return rcode, ur, err
	}
	if ctx.Err() != nil {
		return rcode, ur, withCancellation(ctx, err)
	}

	applied, detail, rerr := zd.parentServesUpdate(ctx, msg.Ns)
	switch {
	case rerr != nil:
		lgDns.Warn("the UPDATE got no answer, and what the parent serves could not be read to tell whether it was applied",
			"zone", zd.ZoneName, "parent", parent, "err", rerr)
		return rcode, ur, withCancellation(ctx, err)
	case applied:
		lgDns.Info("the UPDATE got no answer, but the parent serves what it asked for: it was applied",
			"zone", zd.ZoneName, "parent", parent)
		return dns.RcodeSuccess, confirmedByReadBack(ur), nil
	default:
		lgDns.Info("the UPDATE got no answer, and the parent does not serve what it asked for",
			"zone", zd.ZoneName, "parent", parent, "difference", detail)
	}
	return rcode, ur, err
}

// withCancellation is err with the caller's cancellation in it too, when ctx is
// done and err does not say so already. A sender cancelled while it waits to
// learn whether its UPDATE was applied has failed to learn it: the send error
// alone reads as a plain failure, and the cancellation alone loses what failed.
func withCancellation(ctx context.Context, err error) error {
	if cerr := ctx.Err(); cerr == nil || errors.Is(err, cerr) {
		return err
	}
	return fmt.Errorf("%w: %w", ctx.Err(), err)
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
func (zd *ZoneData) reBootstrapSig0KeyAfterBADKEY(ctx context.Context) error {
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
		// That poll has sent the key and only polls now: a parent that does
		// not know the key, which is what BADKEY says, is polled again by it,
		// not sent the key again. So the upload is ours.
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
