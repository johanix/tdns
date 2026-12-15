/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */
package tdns

import (
	"fmt"
	"sync"
	"time"

	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

// childKeyVerifications holds the child keys a verification is running for in
// this process, so that there is at most one per key.
//
// A re-bootstrap starts verification over (reBootstrapOfKnownKey), which is
// only safe while nothing is verifying the key already: a second verifier would
// race the first to promote or fail the same row, and a re-upload replacing the
// row under a running verifier would reset what that verifier is about to
// write. It also bounds what a child can make the parent do by re-sending its
// upload: one verification at a time, however often it asks.
var childKeyVerifications sync.Map

func childKeyVerificationID(child string, keyid uint16) string {
	return fmt.Sprintf("%s::%d", core.CanonicalizeName(child), keyid)
}

// childKeyReBootstrapCooldown is how long after a verification of a child key
// ends before a re-bootstrap of that key may start the next one (#677).
//
// A verification that failed tells the child to re-bootstrap, and a child
// that does starts it over. Without a pause a child could have the parent
// repeat its lookups back to back, as fast as it can send the ceremony. The
// child's own re-bootstrap schedule starts above this (childReBootstrapDelay),
// so a well-behaved child never meets it.
const childKeyReBootstrapCooldown = 5 * time.Minute

// childKeyVerificationsEnded holds, per child key, when its last verification
// in this process ended. In memory only: a restart forgets it, and a restart
// is pause enough.
var childKeyVerificationsEnded sync.Map

// noteChildKeyVerificationEnded records that a verification of child's key
// keyid ended at now().
func noteChildKeyVerificationEnded(child string, keyid uint16, now func() time.Time) {
	childKeyVerificationsEnded.Store(childKeyVerificationID(child, keyid), now())
}

// childKeyCoolingDown reports whether a verification of child's key keyid
// ended less than childKeyReBootstrapCooldown before now. An entry older than
// that is removed as it is found.
func childKeyCoolingDown(child string, keyid uint16, now time.Time) bool {
	return childKeyCooldownLeft(child, keyid, now) > 0
}

// childKeyCooldownLeft is how long until a re-bootstrap of child's key keyid
// may start a verification: zero when none ended within
// childKeyReBootstrapCooldown before now.
func childKeyCooldownLeft(child string, keyid uint16, now time.Time) time.Duration {
	id := childKeyVerificationID(child, keyid)
	v, ok := childKeyVerificationsEnded.Load(id)
	if !ok {
		return 0
	}
	if left := childKeyReBootstrapCooldown - now.Sub(v.(time.Time)); left > 0 {
		return left
	}
	childKeyVerificationsEnded.CompareAndDelete(id, v)
	return 0
}

// childKeyVerificationRunning reports whether a verification of child's key
// keyid is under way in this process.
func childKeyVerificationRunning(child string, keyid uint16) bool {
	_, ok := childKeyVerifications.Load(childKeyVerificationID(child, keyid))
	return ok
}

// reBootstrapOfKnownKey recognises a child re-bootstrapping a key the parent
// already holds but does not trust. It returns the signer's key as a
// self-signed upload, which sends the update down the same path as a first
// upload; nil for anything else.
//
// A first upload goes: TrustStore miss, self-signed upload, TRUSTSTORE-UPDATE,
// stored untrusted, verification. Every later upload of the same key hit the
// TrustStore first and stopped there, and TrustUpdate refused it as "known but
// not trusted". Once a verification had run out of attempts that refusal
// carried EDE KEY-VALIDATION-FAILED, whose text tells the child to re-bootstrap
// -- the one thing this made impossible, short of an operator deleting the row.
// A row left "in progress" by a restart was stuck the same way, with nothing
// running that could ever finish it.
//
// Only a genuine re-upload qualifies:
//   - the update is the bootstrap ceremony, and its ADD KEY is the signing key;
//   - the key's algorithm is one the receiver accepts (sig0RefusedAlgorithms);
//   - that key is the key already stored, byte for byte: a different key under
//     the same tag would replace a row it has no claim to;
//   - the stored key is not trusted, since a trusted key needs no bootstrap;
//   - no verification of it is running: that one will decide, and starting over
//     underneath it would reset the row it is about to write;
//   - none ended within childKeyReBootstrapCooldown.
func reBootstrapOfKnownKey(ns []dns.RR, sig *dns.SIG, known *Sig0Key) *Sig0Key {
	reupload, _, _ := reBootstrapDecision(ns, sig, known, time.Now())
	return reupload
}

// reBootstrapDecision is reBootstrapOfKnownKey, and also says how long is left
// of the cooldown when that alone refused a genuine re-upload of a key whose
// verification failed. The refusal then tells the child when to try again
// (EDESig0ReBootstrapTooSoon) rather than to re-bootstrap, which it just did
// (#1172).
//
// queued says that the genuine re-upload is of a key that is still queued for
// validation: one being verified right now, or one whose last verification
// ended without a verdict (a nameserver did not answer) and that the child key
// sweep will try again. "A bootstrap UPDATE re-sent while its key is already
// queued is answered NOERROR" (draft-ietf-dnsop-delegation-mgmt-via-ddns-03
// §"Bootstrapping the Child's Key", as the tdns design has it): it is answered
// so, starts no second verification, and leaves the row alone. It used to be
// refused as "known, but not yet trusted", which tells the child nothing it
// can act on.
func reBootstrapDecision(ns []dns.RR, sig *dns.SIG, known *Sig0Key, now time.Time) (reupload *Sig0Key, tooSoon time.Duration, queued bool) {
	if known == nil || known.Trusted || sig == nil {
		return nil, 0, false
	}
	addKey, _, ok := bootstrapCeremony(ns)
	if !ok || addKey.KeyTag() != sig.RRSIG.KeyTag || addKey.Algorithm != sig.RRSIG.Algorithm ||
		!core.EqualNames(addKey.Header().Name, sig.RRSIG.SignerName) {
		return nil, 0, false
	}
	// A key of an algorithm the receiver does not accept is not bootstrapped,
	// first time or again (sig0RefusedAlgorithms).
	if sig0AlgorithmRefused(addKey.Algorithm) {
		return nil, 0, false
	}
	if addKey.Flags != known.Key.Flags || addKey.Protocol != known.Key.Protocol ||
		addKey.Algorithm != known.Key.Algorithm || addKey.PublicKey != known.Key.PublicKey {
		return nil, 0, false
	}
	if childKeyVerificationRunning(sig.RRSIG.SignerName, sig.RRSIG.KeyTag) {
		return nil, 0, true
	}
	if left := childKeyCooldownLeft(sig.RRSIG.SignerName, sig.RRSIG.KeyTag, now); left > 0 {
		if !known.ValidationFailed {
			return nil, 0, true
		}
		lgSigner.Info("re-bootstrap of a child key refused: its last verification ended less than the cooldown ago",
			"zone", sig.RRSIG.SignerName, "keyid", sig.RRSIG.KeyTag, "cooldown", childKeyReBootstrapCooldown,
			"left", left.Round(time.Second))
		return nil, left, false
	}
	copied := *known
	reupload = &copied
	reupload.Key = *addKey
	reupload.Source = "child-key-upload"
	reupload.ValidationFailed = false
	reupload.ValidationError = ""
	return reupload, 0, false
}

// reBootstrapTooSoonText is the EXTRA-TEXT of EDESig0ReBootstrapTooSoon: when
// the same re-bootstrap will be accepted. Short, because the child prints it
// as it comes, after its own "key N: refused by parent (EDE <code>)": the code
// already says that the key's verification failed within the cooldown.
func reBootstrapTooSoonText(left time.Duration) string {
	// Up to the next whole second, never to the nearest: a retry at the
	// stated time must not still find the cooldown running (1.4s left is "2s").
	left = (left + time.Second - 1) / time.Second * time.Second
	if left < time.Second {
		left = time.Second
	}
	return fmt.Sprintf("verification failed; retry in %s", left)
}
