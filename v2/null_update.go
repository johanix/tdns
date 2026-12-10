/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */
package tdns

import (
	"fmt"
	"sync"
	"time"

	core "github.com/johanix/tdns/v2/core"
	edns0 "github.com/johanix/tdns/v2/edns0"
	"github.com/miekg/dns"
)

// The update types of the delegation-management UPDATEs of
// draft-ietf-dnsop-delegation-mgmt-via-ddns-03: a change to a child's
// delegation (CHILD-UPDATE), to its KEY RRset as the receiver holds it
// (TRUSTSTORE-UPDATE), and the null UPDATE (NULL-UPDATE), an UPDATE with an
// empty Update Section by which a child asks about the state of its key
// (§"Rolling the SIG(0) Key and Re-bootstrapping"). The draft's checks of
// §"Processing the UPDATE in the UPDATE Receiver" apply to these and to no
// other update: an ordinary RFC 2136 update of the zone's own data
// (ZONE-UPDATE), SIG(0) or TSIG, keeps its own rules.
const (
	updateTypeChild      = "CHILD-UPDATE"
	updateTypeTruststore = "TRUSTSTORE-UPDATE"
	updateTypeNull       = "NULL-UPDATE"
)

// isDelegationManagementUpdate reports whether an update of type t is a
// delegation-management UPDATE (see updateTypeChild).
func isDelegationManagementUpdate(t string) bool {
	switch t {
	case updateTypeChild, updateTypeTruststore, updateTypeNull:
		return true
	}
	return false
}

// nullUpdateChild reports whether r is a null UPDATE from a child of zd, and
// from which child: an empty Update Section, no TSIG authorizing it, a SIG(0)
// whose signer name is a child delegation of zd, and a Zone Section that
// names zd exactly (§"Sending the UPDATE": "The Zone Section of the UPDATE
// names the parent zone").
//
// An empty update signed by any other name is not a null UPDATE and is left
// to the ZONE-UPDATE handling it always had.
func (zd *ZoneData) nullUpdateChild(r *dns.Msg, viaTsig bool) (string, bool) {
	if r == nil || viaTsig || len(r.Ns) != 0 {
		return "", false
	}
	if len(r.Question) != 1 || !core.EqualNames(r.Question[0].Name, zd.ZoneName) {
		return "", false
	}
	for _, rr := range r.Extra {
		sig, ok := rr.(*dns.SIG)
		if !ok {
			continue
		}
		if zd.IsChildDelegation(sig.RRSIG.SignerName) {
			return sig.RRSIG.SignerName, true
		}
	}
	return "", false
}

// authorizedChildSigner is check 5 of
// draft-ietf-dnsop-delegation-mgmt-via-ddns-03 §"Processing the UPDATE in the
// UPDATE Receiver": a delegation-management UPDATE is allowed only when it is
// signed by a trusted SIG(0) key "whose name is the exact same name as the
// child zone". It returns that signer: one whose own signature verified, whose
// key is trusted and whose name is us.ChildZone. nil when there is none.
//
// tdns implements no alternative authorization scheme for SIG(0). A key of the
// parent zone itself, or of any other ancestor of the child, is trusted (the
// parent's own keys are trusted automatically) but does not authorize a change
// to a child's delegation: the update policy's selfsub let such a key through
// before. Operators change a child's delegation with TSIG or the API instead.
// In-bailiwick glue below the child is the child's own data, and the update
// policy still decides it.
func authorizedChildSigner(us *UpdateStatus) *Sig0UpdateSigner {
	if us == nil || us.ChildZone == "" {
		return nil
	}
	for i := range us.Signers {
		s := &us.Signers[i]
		if s.Validated && s.Sig0Key != nil && s.Sig0Key.Trusted && core.EqualNames(s.Name, us.ChildZone) {
			return s
		}
	}
	return nil
}

// firstValidatedSigner is the first signer whose own signature verified, or
// nil.
func firstValidatedSigner(us *UpdateStatus) *Sig0UpdateSigner {
	if us == nil {
		return nil
	}
	for i := range us.Signers {
		if us.Signers[i].Validated {
			return &us.Signers[i]
		}
	}
	return nil
}

// noteAcceptedSigner records that an UPDATE was accepted signed by s: the
// inception of s's signature becomes the key's last accepted inception, which
// verifySigners holds every later UPDATE signed by the key to
// (draft-ietf-dnsop-delegation-mgmt-via-ddns-03 §"Replay"). It is also put
// on us, for the ZoneUpdater to carry into the row of a key it stores: a
// bootstrap UPDATE's key has no row until then, so the update below changes
// nothing for it.
//
// A failure to record is returned, and the caller does not accept the UPDATE:
// an UPDATE accepted without its inception on record would leave older,
// still valid UPDATEs signed by the key acceptable once the database is
// available again. The child sees SERVFAIL and sends again, with a later
// inception.
func (zd *ZoneData) noteAcceptedSigner(us *UpdateStatus, s *Sig0UpdateSigner) error {
	if us == nil || s == nil || s.Sig == nil {
		return nil
	}
	us.AcceptedKeyName = s.Name
	us.AcceptedKeyid = s.KeyId
	us.AcceptedInception = s.Sig.Inception
	if zd.KeyDB == nil {
		return nil
	}
	if err := zd.KeyDB.RecordSig0Inception(s.Name, s.KeyId, s.Sig.Inception); err != nil {
		lgHandler.Error("could not record the SIG(0) inception of an accepted UPDATE; not accepting it",
			"zone", zd.ZoneName, "signer", s.Name, "keyid", s.KeyId, "inception", s.Sig.Inception, "err", err)
		return err
	}
	return nil
}

// refuseUnrecordedUpdate answers an UPDATE that was otherwise accepted but
// whose SIG(0) inception could not be recorded (noteAcceptedSigner): SERVFAIL,
// nothing changed, and the child sends again.
func refuseUnrecordedUpdate(w dns.ResponseWriter, m *dns.Msg, us *UpdateStatus) {
	us.Approved = false
	setUpdateRcode(m, dns.RcodeServerFailure)
	edns0.AttachEDEWithExtraText(m, edns0.EDEZoneUpdateNotApplied,
		"the receiver could not record the signature's inception; nothing changed, retry")
	w.WriteMsg(m)
}

// validatedSignerNamed reports whether a signer whose own signature verified
// has the name name.
func validatedSignerNamed(us *UpdateStatus, name string) bool {
	if us == nil || name == "" {
		return false
	}
	for i := range us.Signers {
		if us.Signers[i].Validated && core.EqualNames(us.Signers[i].Name, name) {
			return true
		}
	}
	return false
}

// The null UPDATE rate limit, per child: a token bucket that holds
// nullUpdateBurst tokens and gains one every nullUpdateRefill.
// draft-ietf-dnsop-delegation-mgmt-via-ddns-03 §"Denial of Service": "Null
// UPDATEs change nothing and MAY be rate-limited separately, so that checking
// the key does not use up the allowance for changes." A child backs off
// exponentially between null UPDATEs while the answer stays the same, so a
// well-behaved child polling during a bootstrap stays well inside this.
const (
	nullUpdateBurst  = 10
	nullUpdateRefill = time.Minute
	// nullUpdateBucketsSwept is the number of buckets past which full ones
	// (which say no more than an absent one) are dropped.
	nullUpdateBucketsSwept = 4096
)

type nullUpdateBucket struct {
	tokens float64
	last   time.Time
}

type nullUpdateLimiter struct {
	mu      sync.Mutex
	buckets map[string]*nullUpdateBucket
}

// nullUpdates is the receiver's null UPDATE rate limit. In memory only: a
// restart refills every bucket, which costs at most one burst per child.
var nullUpdates = &nullUpdateLimiter{buckets: map[string]*nullUpdateBucket{}}

// allow takes a token from child's bucket at now, and reports whether there
// was one.
func (l *nullUpdateLimiter) allow(child string, now time.Time) bool {
	key := core.CanonicalizeName(child)
	l.mu.Lock()
	defer l.mu.Unlock()
	b := l.buckets[key]
	if b == nil {
		if len(l.buckets) >= nullUpdateBucketsSwept {
			l.sweepLocked(now)
		}
		b = &nullUpdateBucket{tokens: nullUpdateBurst, last: now}
		l.buckets[key] = b
	} else if elapsed := now.Sub(b.last); elapsed > 0 {
		b.tokens = min(float64(nullUpdateBurst), b.tokens+float64(elapsed)/float64(nullUpdateRefill))
		b.last = now
	}
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// sweepLocked drops the buckets that would be full at now. l.mu is held.
func (l *nullUpdateLimiter) sweepLocked(now time.Time) {
	for k, b := range l.buckets {
		if b.tokens+float64(now.Sub(b.last))/float64(nullUpdateRefill) >= nullUpdateBurst {
			delete(l.buckets, k)
		}
	}
}

// reset empties the limiter. For tests.
func (l *nullUpdateLimiter) reset() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.buckets = map[string]*nullUpdateBucket{}
}

// answerNullUpdate answers a null UPDATE whose signature verified (check 3)
// and whose key TrustUpdate did not refuse: the UpdateResponder answers it
// itself, and it is never handed to the ZoneUpdater, so nothing changes, not
// even the SOA serial (§"Processing the UPDATE in the UPDATE Receiver": "A
// null UPDATE passes checks 5 to 7 and changes nothing ... The UPDATE
// Receiver answers it itself and does not pass it on").
//
// Its answer reports the state of the key and nothing else: NOERROR for a
// trusted key, REFUSED with one of the draft's three EDEs for a key that is
// known but not trusted. (BADKEY for an unknown key, and the failures of
// checks 1 to 4, are answered before this.) Check 5 has passed: the trusted
// key is the child's own.
func (zd *ZoneData) answerNullUpdate(w dns.ResponseWriter, m *dns.Msg, us *UpdateStatus) error {
	signer := authorizedChildSigner(us)
	if !us.ValidatedByTrustedKey || signer == nil {
		// TrustUpdate accepted a verified signature without trust: a key
		// that is DNSSEC-validated but not (yet) trusted. Known, not trusted.
		var key *Sig0Key
		if s := firstValidatedSigner(us); s != nil {
			key = s.Sig0Key
		}
		us.ValidationRcode = dns.RcodeRefused
		us.RejectionEDE = knownUntrustedKeyEDE(key, zd.boundDelegationPolicy().Manual)
		us.RejectionEDEText = ""
		applyValidationFailure(m, us)
		w.WriteMsg(m)
		return fmt.Errorf("null UPDATE from %s signed by a key that is known but not trusted", us.ChildZone)
	}
	if err := zd.noteAcceptedSigner(us, signer); err != nil {
		refuseUnrecordedUpdate(w, m, us)
		return err
	}
	us.Approved = true
	lgHandler.Info("null UPDATE: the child's key is trusted; answering NOERROR, nothing changed",
		"zone", zd.ZoneName, "child", us.ChildZone, "keyid", signer.KeyId)
	setUpdateRcode(m, dns.RcodeSuccess)
	w.WriteMsg(m)
	return nil
}

// refuseRateLimitedNullUpdate answers a null UPDATE from a child that has used
// up its allowance (nullUpdates): REFUSED, which the draft makes a transient
// answer, with the EDE that says why.
func (zd *ZoneData) refuseRateLimitedNullUpdate(w dns.ResponseWriter, m *dns.Msg, us *UpdateStatus) error {
	lgHandler.Warn("null UPDATE refused: rate limit for this child exceeded",
		"zone", zd.ZoneName, "child", us.ChildZone, "burst", nullUpdateBurst, "refill", nullUpdateRefill)
	us.ValidationRcode = dns.RcodeRefused
	us.RejectionEDE = edns0.EDENullUpdateRateLimited
	us.RejectionEDEText = ""
	applyValidationFailure(m, us)
	w.WriteMsg(m)
	return nil
}
