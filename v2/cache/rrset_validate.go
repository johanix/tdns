/*
 * Copyright (c) 2024 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */
package cache

import (
	"context"
	"crypto/subtle"
	"fmt"
	"log"
	"strings"
	"sync/atomic"
	"time"

	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

// secureHolderBelow reports whether a zone held Secure lies below signer and
// holds rrset, in which case signer did not sign it. The walk starts at the
// RRset's name, or at its parent for a DS and for an NSEC not owned by signer:
// at a cut both are the parent's records.
func (rrcache *RRsetCacheT) secureHolderBelow(rrset *core.RRset, signer string) bool {
	n := dns.Fqdn(rrset.Name)
	switch {
	case rrset.RRtype == dns.TypeDS:
		n = parentOf(n)
	case rrset.RRtype == dns.TypeNSEC && !core.EqualNames(n, signer):
		n = parentOf(n)
	}
	for ; !core.EqualNames(n, signer); n = parentOf(n) {
		if zone, ok := rrcache.ZoneMap.Get(n); ok && zone.GetState() == ValidationStateSecure {
			return true
		}
		if n == "." {
			return false
		}
	}
	return false
}

// SignerHoldsRRset reports whether sig's Signer's Name can be the zone that
// holds rrset (RFC 4035 section 5.3.1). RRSIG.Verify only checks that the
// owner ends with the signer's name as a string, which accepts "ictim.example."
// as the zone of "www.victim.example.", and it knows nothing of the name the
// RRset is cached and served under.
//
//   - The signer is that name or an ancestor of it, compared label by label,
//     and so is it for the owner of the records the signature covers.
//   - A DS is parent-side data: its signer is a strict ancestor.
//   - A wildcard expansion was signed as the wildcard at the owner cut down to
//     Labels labels, and that name must be inside the signer too.
func SignerHoldsRRset(rrset *core.RRset, sig *dns.RRSIG) bool {
	signer := dns.Fqdn(sig.SignerName)
	owners := []string{rrset.Name}
	if len(rrset.RRs) > 0 {
		owners = append(owners, rrset.RRs[0].Header().Name)
	}
	ds := rrset.RRtype == dns.TypeDS || sig.TypeCovered == dns.TypeDS
	for _, owner := range owners {
		owner = dns.Fqdn(owner)
		if !dns.IsSubDomain(signer, owner) {
			return false
		}
		if ds && core.EqualNames(signer, owner) {
			return false
		}
	}
	return int(sig.Labels) >= dns.CountLabel(signer)
}

// validateRRsetWithRRSIG validates a single RRSIG against an RRset. It returns
// the verdict the signature gives, why when it is Bogus, and whether that
// verdict is final for the RRset: Secure, a signer zone held Insecure or
// Indeterminate, or an error. A verdict that is not final is Bogus (the
// signature failed, its window is invalid, or the signer's keys do not
// validate beneath a DS or trust anchor, or lack its key) or Indeterminate (the
// chain is unavailable), and the caller goes on to the next signature. A final
// Indeterminate is final for the signer: the caller goes on to the next
// signature by another (validateSignatures).
//
// badKeys holds the signers whose DNSKEY RRset has come back Bogus in the
// caller's validation of rrset (validateSignatures), with why: a signature by
// one of them fails for that reason, and its keys are not fetched and
// validated again.
func (rrcache *RRsetCacheT) validateRRsetWithRRSIG(ctx context.Context, rrset *core.RRset, sig *dns.RRSIG, badKeys map[string]bogusReason) (ValidationState, bogusReason, bool, error) {
	signer := dns.Fqdn(sig.SignerName)
	keyid := sig.KeyTag
	what := rrset.Name + " " + dns.TypeToString[rrset.RRtype]
	if rrcache.Debug {
		rrcache.Logger.Printf("ValidateRRset: evaluating signature: signer=%q keyid=%d covered=%s inception=%d expiration=%d",
			signer, keyid, dns.TypeToString[sig.TypeCovered], sig.Inception, sig.Expiration)
	}
	// A signer that cannot hold the RRset did not sign it, whatever its key
	// says. Decided before the signer's zone state and keys are looked at: a
	// signer name the resolver holds Insecure used to make any RRset carrying
	// it Insecure, unverified, and an arbitrary one sent the resolver off to
	// fetch that zone's DNSKEYs.
	if !SignerHoldsRRset(rrset, sig) {
		rrcache.verbosef("ValidateRRset: signer %q cannot hold %s (labels=%d); signature rejected", signer, what, sig.Labels)
		return ValidationStateBogus, bogusf(dns.ExtendedErrorCodeDNSBogus, "signer %s cannot hold %s", signer, what), false, nil
	}
	// A signer above a zone held Secure that holds the RRset did not sign it,
	// whatever state its own zone is held in (RFC 4035 section 5.3.1): the Secure
	// zone signs what it holds. Decided before the signer's state is looked at,
	// which let an RRSIG that merely named a zone held Insecure make a DS
	// Insecure, unverified -- and the child below a secure parent with it, as
	// ValidateDNSKEYs gives a zone its DS's state.
	if rrcache.secureHolderBelow(rrset, signer) {
		rrcache.verbosef("ValidateRRset: signer %q is above a secure zone holding %s; signature rejected", signer, what)
		return ValidationStateBogus, bogusf(dns.ExtendedErrorCodeDNSBogus, "signer %s is above the signed zone that holds %s", signer, what), false, nil
	}
	// A signer held Insecure has its parent asked for a DS again once the state
	// has stood for ZoneStateRecheck.
	rrcache.recheckInsecureZone(ctx, signer)
	if state, stop := rrcache.signerZoneStops(signer, what); stop {
		return state, bogusReason{}, true, nil
	}
	dkc := rrcache.DnskeyCache
	dkrr := dkc.Get(signer, keyid)
	if dkrr == nil && rrcache.canFetch(ctx) {
		if why, ok := badKeys[core.CanonicalizeName(signer)]; ok {
			rrcache.verbosef("ValidateRRset: the DNSKEY RRset of %q is bogus; so is the signature over %s by %q::%d", signer, what, signer, keyid)
			return ValidationStateBogus, why, false, nil
		}
		rrcache.verbosef("ValidateRRset: signer DNSKEY %q::%d not in cache; attempting to obtain keys", signer, keyid)
		// Keys that validate Indeterminate are final at once: reading the mark
		// fetchSignerKeys leaves would start a new entry's recheck clock now.
		state, fetched, why, err := rrcache.fetchSignerKeys(ctx, signer, keyid)
		if err != nil || state == ValidationStateIndeterminate {
			return state, bogusReason{}, true, err
		}
		// Keys that do not validate beneath an authenticated DS, or a trust
		// anchor, fail this signature (RFC 4035 section 5): Bogus, not the
		// chain gap below, which said Indeterminate as if the keys could not
		// be fetched (#1232). Not final: another signature may validate.
		if state == ValidationStateBogus {
			rrcache.verbosef("ValidateRRset: the DNSKEY RRset of %q is bogus; so is the signature over %s", signer, what)
			why.keys = true
			return ValidationStateBogus, why, false, nil
		}
		// Validating the keys may have judged the signer's zone.
		if state, stop := rrcache.signerZoneStops(signer, what); stop {
			return state, bogusReason{}, true, nil
		}
		// A key whose RRset has TTL 0 is stored already expired, and Get
		// drops it; it validated just now, and validates this RRset.
		if dkrr = dkc.Get(signer, keyid); dkrr == nil {
			dkrr = fetched
		}
		// The signer's DNSKEY RRset validated, and does not hold the key: the
		// chain is there and this signature fails it (RFC 4035 section 5.3.1),
		// Bogus. It was the chain gap below (#1367). The failure is the
		// signature's, not the keys': another server's answer may be signed by
		// a key that is there (RFC 8901 model 2).
		if dkrr == nil && state == ValidationStateSecure {
			rrcache.verbosef("ValidateRRset: the DNSKEY RRset of %q holds no key %d; the signature over %s fails", signer, keyid, what)
			return ValidationStateBogus, bogusf(dns.ExtendedErrorCodeDNSKEYMissing, "%s is signed by %s::%d, which is not in the DNSKEY RRset of %s", what, signer, keyid, signer), false, nil
		}
	}
	if dkrr == nil || dkrr.State != ValidationStateSecure {
		// No usable DNSKEY for this signer -- chain unavailable. NOT a sig
		// verification failure: we couldn't even attempt the verify. The
		// caller reads this as Indeterminate so a missing chain doesn't get
		// slandered as Bogus.
		if rrcache.Debug {
			rrcache.Logger.Printf("ValidateRRset: no secure DNSKEY in cache for %q::%d", signer, keyid)
		}
		return ValidationStateIndeterminate, bogusReason{}, false, nil
	}
	if err := verifySignature(sig, &dkrr.Dnskey, rrset.RRs); err != nil {
		// Real verification failure: had the key, sig didn't verify.
		rrcache.verbosef("ValidateRRset: signature verify FAILED for %s using %s::%d: %v", what, signer, keyid, err)
		return ValidationStateBogus, signatureFailure(sig, what, "the signature over %s by %s::%d does not verify", what, signer, keyid), false, nil
	}
	// Time validity, and the TTL cap below, from one reading of the clock.
	now := Now()
	if !WithinValidityPeriod(sig.Inception, sig.Expiration, now.UTC()) {
		// The crypto verified, but the sig is not currently usable (premature
		// or expired): a real Bogus condition, not a chain gap.
		rrcache.verbosef("ValidateRRset: signature time INVALID for %s using %s::%d (inc=%d exp=%d now=%d)",
			what, signer, keyid, sig.Inception, sig.Expiration, now.UTC().Unix())
		return ValidationStateBogus, signatureWindowFailure(sig, what, now), false, nil
	}
	// If this is a DS RRset we now know that the zone is a secure zone.
	if rrset.RRtype == dns.TypeDS {
		rrcache.SetZoneState(rrset.Name, ValidationStateSecure)
	}
	capTTLToSignature(rrset.RRs, sig.Expiration, now)
	return ValidationStateSecure, bogusReason{}, true, nil
}

// bogusReason is why a validation came out Bogus: the RFC 8914 code that says
// so, and its extra text. It is served with the SERVFAIL (AnswerVerdict).
// The zero value says no more than Bogus does: the EDE served is 6, DNSSEC
// Bogus. Indeterminate never has one: dispositionFor gives it EDE 5.
//
// keys is set when the failure is the signer's: its DNSKEY RRset does not
// validate beneath its DS or trust anchor. The RRset's own signatures are
// not what failed, and another server of the zone would send the same RRset
// to the same verdict (DenialVerdict). A verdict reused from the cache says
// so when it was stored with it (CachedRRset.SignerKeysBogus).
type bogusReason struct {
	code uint16
	text string
	keys bool
}

// bogusf is a bogusReason with code and the text format makes.
func bogusf(code uint16, format string, args ...any) bogusReason {
	return bogusReason{code: code, text: fmt.Sprintf(format, args...)}
}

// and is why an RRset is Bogus when one signature over it failed for r and
// another for o. A code both give stands. Unsupported DNSKEY Algorithm gives
// way to any other: a signature the resolver cannot check says less about the
// RRset than one it could (RFC 8914 section 4.2 has it for when there are only
// such). Two other codes make DNSSEC Bogus. The failure is the signer's keys
// only when both are.
func (r bogusReason) and(o bogusReason) bogusReason {
	out := bogusReason{code: dns.ExtendedErrorCodeDNSBogus}
	switch {
	case r.code == o.code || o.code == dns.ExtendedErrorCodeUnsupportedDNSKEYAlgorithm:
		out = r
	case r.code == dns.ExtendedErrorCodeUnsupportedDNSKEYAlgorithm:
		out = o
	}
	out.keys = r.keys && o.keys
	return out
}

// signatureVerifications counts the signatures the validator has verified
// (verifySignature). A test bounds how many one validation makes: an RRset
// whose signer's keys fail must not cost a verification for every signature
// over it, nor for every signature over the keys (KeyTrap, CVE-2023-50387).
var signatureVerifications atomic.Uint64

// verifySignature is sig.Verify(key, rrs), counted (signatureVerifications).
func verifySignature(sig *dns.RRSIG, key *dns.DNSKEY, rrs []dns.RR) error {
	signatureVerifications.Add(1)
	return sig.Verify(key, rrs)
}

// signatureFailure is why sig, a signature over what, does not verify:
// Unsupported DNSKEY Algorithm when it claims an algorithm the resolver
// cannot verify signatures with (AlgorithmSupported), otherwise DNSSEC Bogus
// with the text format makes.
func signatureFailure(sig *dns.RRSIG, what, format string, args ...any) bogusReason {
	if !AlgorithmSupported(sig.Algorithm) {
		return bogusf(dns.ExtendedErrorCodeUnsupportedDNSKEYAlgorithm, "the signature over %s by %s::%d is made with algorithm %d, which is not supported",
			what, dns.Fqdn(sig.SignerName), sig.KeyTag, sig.Algorithm)
	}
	return bogusf(dns.ExtendedErrorCodeDNSBogus, format, args...)
}

// signatureWindowFailure is why sig, a signature over what that verifies, is
// not valid at now: Signature Expired once its expiration has passed,
// Signature Not Yet Valid before its inception (#813).
func signatureWindowFailure(sig *dns.RRSIG, what string, now time.Time) bogusReason {
	signer := dns.Fqdn(sig.SignerName)
	if _, te, t := validityWindow(sig.Inception, sig.Expiration, now); t > te {
		return bogusf(dns.ExtendedErrorCodeSignatureExpired, "the signature over %s by %s::%d expired at %s",
			what, signer, sig.KeyTag, dns.TimeToString(sig.Expiration))
	}
	return bogusf(dns.ExtendedErrorCodeSignatureNotYetValid, "the signature over %s by %s::%d is not valid until %s",
		what, signer, sig.KeyTag, dns.TimeToString(sig.Inception))
}

// signerZoneStops reports the state of signer's zone when it ends the
// validation of a signed RRset: Indeterminate, or Insecure, an unsigned zone
// with no chain of trust to validate a signature with.
func (rrcache *RRsetCacheT) signerZoneStops(signer, what string) (ValidationState, bool) {
	zone, ok := rrcache.ZoneMap.Get(signer)
	if !ok {
		return ValidationStateNone, false
	}
	switch state := zone.GetState(); state {
	case ValidationStateIndeterminate, ValidationStateInsecure:
		rrcache.verbosef("ValidateRRset: signer zone %q is %s; so is %s", signer, ValidationStateToString[state], what)
		return state, true
	}
	return ValidationStateNone, false
}

// fetchSignerKeys fetches the DNSKEY RRset of signer and validates it
// (ValidateDNSKEYs), which puts its keys in the DnskeyCache when it is Secure.
// The resolver routes the fetch (Resolver.Fetch); with nothing to ask, it
// fails and the chain is unavailable. Keys that validate
// Indeterminate mark the zone Indeterminate, so that it is not asked again
// until ZoneStateRecheck. Keys that validate Secure come with the key keyid
// among them, if there is one, for the validation that needed it. Keys that
// validate Bogus come with why.
func (rrcache *RRsetCacheT) fetchSignerKeys(ctx context.Context, signer string, keyid uint16) (ValidationState, *CachedDnskeyRRset, bogusReason, error) {
	rrcache.DebugLog().Printf("ValidateRRset: issuing a DNS query for DNSKEY RRset from the signer zone %q", signer)
	dkeys, err := rrcache.Resolver.Fetch(ctx, signer, dns.TypeDNSKEY)
	if err != nil || dkeys == nil || len(dkeys.RRs) == 0 {
		if err != nil {
			rrcache.verbosef("ValidateRRset: failed fetching DNSKEY for %q: %v", signer, err)
		}
		return ValidationStateNone, nil, bogusReason{}, nil
	}
	vstate, why, err := rrcache.validateDNSKEYs(ctx, dkeys)
	if err != nil {
		rrcache.Logger.Printf("ValidateRRset: failed validating DNSKEYs for %q: %v", signer, err)
		return vstate, nil, bogusReason{}, err
	}
	var key *CachedDnskeyRRset
	switch vstate {
	case ValidationStateIndeterminate:
		rrcache.markZoneState(signer, ValidationStateIndeterminate)
	case ValidationStateSecure:
		for _, rr := range dkeys.RRs {
			if dk, ok := rr.(*dns.DNSKEY); ok && dk.KeyTag() == keyid && core.EqualNames(dk.Hdr.Name, signer) {
				key = &CachedDnskeyRRset{Name: signer, Keyid: keyid, State: ValidationStateSecure, Dnskey: *dk}
			}
		}
	}
	return vstate, key, why, nil
}

// verbosef logs to the cache's logger when it is verbose.
func (rrcache *RRsetCacheT) verbosef(format string, args ...any) {
	if rrcache.Verbose {
		rrcache.Logger.Printf(format, args...)
	}
}

// capTTLToSignature lowers the TTLs of rrs to what is left, at now, of a
// signature that expires at expiration (signatureTTLCap), when that is less.
func capTTLToSignature(rrs []dns.RR, expiration uint32, now time.Time) {
	ttl := signatureTTLCap(expiration, now)
	if ttl >= GetMinTTL(rrs) {
		return
	}
	for _, rr := range rrs {
		rr.Header().Ttl = uint32(ttl / time.Second)
	}
}

// ValidateRRset attempts to validate the provided RRset using DNSKEYs present in the DnskeyCache.
// If a required signer key is missing, it asks the resolver for the signer's DNSKEY
// (Resolver.Fetch) and retries using keys from the cache. Only keys marked as
// ValidationStateSecure are accepted for successful validation. Returns
// ValidationStateSecure if at least one signature validates and is time-valid.
// If the RRset is already cached with a validation state, that state is returned
// without re-validating (reusableVerdict).
//
// An RRset with no RRSIGs is judged by its zone: the ZoneMap entry closest to
// the owner names it (unsignedRRsetState).
func (rrcache *RRsetCacheT) ValidateRRset(ctx context.Context, rrset *core.RRset) (ValidationState, error) {
	state, _, err := rrcache.validateRRset(ctx, rrset)
	return state, err
}

// ValidateRRsetVerdict is ValidateRRset, with the verdict as ValidateAnswer
// gives it: a Bogus RRset has the RFC 8914 code that says why, for a caller
// that stores the verdict with the RRset. A referral's DS is one: the zone
// below it takes that EDE when the DS is Bogus (validateDNSKEYs).
func (rrcache *RRsetCacheT) ValidateRRsetVerdict(ctx context.Context, rrset *core.RRset) (AnswerVerdict, error) {
	state, why, err := rrcache.validateRRset(ctx, rrset)
	v := AnswerVerdict{State: state}
	v.setBogusReason(why)
	return v, err
}

// ValidateServedRRset is ValidateRRset for an RRset as one server served it:
// it is validated afresh, and a verdict cached for the same name and type is
// never taken (reusableVerdict). A caller that asks each of a zone's servers
// for the same RRset, and reads each reply on its own, gets that reply's own
// verdict: ValidateRRset returns the verdict stored with an entry that holds
// the same RRs and RRSIGs, reached at another time, with the keys of then.
//
// The signer's keys are still the cache's, chained from the trust anchor as
// for any validation. An RRset with an expansion signature has no authority
// section here to prove its owner absent (ValidateAnswer): only a signature
// over the owner itself validates it, also where the server this resolver
// runs in is authoritative for the zone (AnsweredLocally). Like ValidateRRset, it lowers the TTLs
// of a Secure RRset's records to what is left of the signature that
// validated it (capTTLToSignature); a caller that keeps the TTLs served
// passes a copy.
func (rrcache *RRsetCacheT) ValidateServedRRset(ctx context.Context, rrset *core.RRset) (AnswerVerdict, error) {
	state, why, err := rrcache.validateRRsetReusing(ctx, rrset, false)
	v := AnswerVerdict{State: state}
	v.setBogusReason(why)
	return v, err
}

// validateRRset is ValidateRRset, and says why an RRset that is Bogus is:
// what ValidateAnswer serves with it.
func (rrcache *RRsetCacheT) validateRRset(ctx context.Context, rrset *core.RRset) (ValidationState, bogusReason, error) {
	return rrcache.validateRRsetReusing(ctx, rrset, true)
}

// validateRRsetReusing is validateRRset, taking a verdict cached for the
// RRset when reuse is set (reusableVerdict), and validating it afresh when
// it is not (ValidateServedRRset).
func (rrcache *RRsetCacheT) validateRRsetReusing(ctx context.Context, rrset *core.RRset, reuse bool) (ValidationState, bogusReason, error) {
	if rrcache == nil {
		return ValidationStateNone, bogusReason{}, fmt.Errorf("rrcache is nil; nothing to validate")
	}
	if rrset == nil {
		rrcache.Logger.Printf("ValidateRRset: rrset is nil; nothing to validate")
		return ValidationStateNone, bogusReason{}, fmt.Errorf("rrset is nil; nothing to validate")
	}

	// A positive answer to an RRSIG query is the signatures themselves.
	// Nothing covers an RRSIG RRset, so judging it as unsigned data under a
	// secure zone made the answer Bogus and the client got SERVFAIL. It is
	// served unvalidated, without AD. A denial of an RRSIG query is still
	// validated.
	if rrset.RRtype == dns.TypeRRSIG {
		return ValidationStateInsecure, bogusReason{}, nil
	}

	// An RRset synthesized from a wildcard is judged with the proof kept on
	// its cache entry (wildcard_answer.go).
	// Served afresh, it has no proof but the one it came with: none.
	if rrset.RRtype != dns.TypeDNSKEY && hasExpansionSignature(rrset) {
		if !reuse {
			v, err := rrcache.validateExpansionOf(ctx, rrset, nil, false)
			var why bogusReason
			if v.State == ValidationStateBogus {
				why = bogusReason{code: v.EDECode, text: v.EDEText, keys: v.SignerKeysBogus}
			}
			return v.State, why, err
		}
		return rrcache.validateWithKeptProof(ctx, rrset)
	}

	// Under a DS question asked again, any RRset with no RRSIGs is validated
	// afresh: the rule below needs a signer, and a reused Insecure was renewed.
	if len(rrset.RRSIGs) == 0 && ctx != nil && ctx.Value(refetchKey{}) != nil {
		reuse = false
	}
	// Insecure is the state the signer's zone was held in (signerZoneStops), and
	// is not reused once that zone is Secure: it may have got its first DS since
	// (recheckInsecureZone).
	if reuse {
		if state, why, ok := rrcache.reusableVerdict(rrset); ok && (state != ValidationStateInsecure || !rrcache.signerZoneSecure(rrset)) {
			return state, why, nil
		}
	}

	if rrcache.Debug {
		rrsetStr := rrset.String(rrcache.LineWidth)
		rrcache.Logger.Printf("ValidateRRset: start: rrset:")
		rrcache.Logger.Printf("%s", rrsetStr)
	}

	rrcache.DebugLog().Printf("ValidateRRset: start: owner=%q type=%s sigs=%d rrs=%d",
		rrset.Name, dns.TypeToString[rrset.RRtype], len(rrset.RRSIGs), len(rrset.RRs))

	// Special-case DNSKEY RRset validation: must anchor via DS and the specific KSK
	if rrset.RRtype == dns.TypeDNSKEY {
		if rrcache.Debug {
			rrcache.Logger.Printf("ValidateRRset: validating %s DNSKEY RRset; handing over to ValidateDNSKEYs", rrset.Name)
		}
		// ValidateDNSKEYs will add keys to DnskeyCache upon successful validation
		return rrcache.validateDNSKEYs(ctx, rrset)
	}
	if len(rrset.RRSIGs) == 0 {
		if rrcache.Debug {
			rrcache.Logger.Printf("ValidateRRset: no RRSIGs present for %s %s", rrset.Name, dns.TypeToString[rrset.RRtype])
		}
		state, why := rrcache.unsignedRRsetState(ctx, rrset)
		return state, why, nil
	}

	state, _, why, err := rrcache.validateSignatures(ctx, rrset, rrset.RRSIGs)
	return state, why, err
}

// reusableVerdict returns the verdict cached for rrset, when the entry holds
// the same RRs and RRSIGs, has not expired, and its verdict can be reused. A
// Bogus verdict comes with the EDE stored with it, which says why, and with
// whether it was the signer's keys that failed (CachedRRset.SignerKeysBogus).
// It came without that: an SOA asked for on its own and cached Bogus through
// keys that match no DS made a denial carrying the same SOA read as one whose
// own records fail, and the denial was not taken.
func (rrcache *RRsetCacheT) reusableVerdict(rrset *core.RRset) (ValidationState, bogusReason, bool) {
	// Only a verdict that can be served as it stands is reused
	// (ValidationState.Reusable). Not the zero value: a cached entry written
	// without an explicit State field is "not validated yet". Nor
	// Indeterminate: it records that the chain could not be followed when the
	// entry was made -- a DNSKEY fetch that timed out, an anchor not loaded yet
	// -- and reusing it turned a moment's gap into the verdict for the rest of
	// the entry's lifetime.
	//
	// Get returns nothing for an entry that has expired.
	cached := rrcache.Get(rrset.Name, rrset.RRtype)
	if cached == nil || !cached.State.Reusable() || !rrcache.HoldsRRset(cached, rrset) {
		return ValidationStateNone, bogusReason{}, false
	}
	if rrcache.Debug {
		rrcache.Logger.Printf("ValidateRRset: using cached validation state %s for %s %s (RRset unchanged, not expired)", ValidationStateToString[cached.State], rrset.Name, dns.TypeToString[rrset.RRtype])
	}
	var why bogusReason
	if cached.State == ValidationStateBogus {
		why = bogusReason{code: cached.EDECode, text: cached.EDEText, keys: cached.SignerKeysBogus}
	}
	return cached.State, why, true
}

// signerZoneSecure reports whether a zone that signed rrset is held Secure.
func (rrcache *RRsetCacheT) signerZoneSecure(rrset *core.RRset) bool {
	for _, rr := range rrset.RRSIGs {
		if sig, ok := rr.(*dns.RRSIG); ok {
			if zone, ok := rrcache.ZoneMap.Get(dns.Fqdn(sig.SignerName)); ok && zone.GetState() == ValidationStateSecure {
				return true
			}
		}
	}
	return false
}

// HoldsRRset reports whether the cache entry c holds the RRs and RRSIGs of
// rrset, whatever their TTLs: whether the verdict on c, and the proof kept
// with it, are rrset's.
func (rrcache *RRsetCacheT) HoldsRRset(c *CachedRRset, rrset *core.RRset) bool {
	if c == nil || c.RRset == nil {
		return false
	}
	differ, _, _ := c.RRset.RRsetDiffer(rrset, rrcache.DebugLog(), false, false)
	return !differ && !c.RRset.RRSIGsDiffer(rrset)
}

// validateSignatures tries the signatures in groups on rrset: a group at a
// time, in the order given, and within each group those whose key is held
// Secure first (heldKeysFirst). It returns Secure, and the signature, at the
// first that validates and is time-valid; otherwise the verdict the failures
// add up to, and, when it is Bogus, why (bogusReason.and).
//
// A signer whose zone is held Insecure ends the validation: the RRset is
// Insecure. A signer whose zone is held Indeterminate, or whose keys validate
// Indeterminate, is a gap in the chain like a key that is not there, and the
// signatures after it are still tried. It used to end the validation as
// Indeterminate: a signature that a later one would have validated was never
// tried, and a failure already found, keys that match no DS among them, was
// served as EDE 5.
func (rrcache *RRsetCacheT) validateSignatures(ctx context.Context, rrset *core.RRset, groups ...[]dns.RR) (ValidationState, *dns.RRSIG, bogusReason, error) {
	// A signature that is not final is Bogus when it actually failed
	// verification, its window is invalid or its signer's keys lack its key,
	// and Indeterminate when the chain to the signer's DNSKEY is unavailable
	// (no real verify happened). Bogus wins over Indeterminate so a single real
	// failure is reported truthfully even if other sigs couldn't be attempted.
	sawSigFail := false  // at least one sig actually failed verification
	sawChainGap := false // at least one sig couldn't be attempted at all
	var why bogusReason  // why the signatures that failed did
	// The signers whose DNSKEY RRset came back Bogus: the RRset is fetched and
	// validated once, not once for every signature by its zone. An answer
	// with many signatures by a zone whose keys fail made that work, and the
	// verifications in it, once per signature (KeyTrap, CVE-2023-50387).
	var badKeys map[string]bogusReason
	// The signers found to be a gap in the chain: their other signatures are
	// a gap as well, and are passed over. Not tried again, they do not read
	// the mark fetchSignerKeys leaves, whose recheck clock starts when it is
	// first read (markZoneState).
	var gaps map[string]bool
	for _, sig := range rrcache.heldKeysFirst(groups...) {
		signer := core.CanonicalizeName(sig.SignerName)
		if gaps[signer] {
			continue
		}
		state, reason, final, err := rrcache.validateRRsetWithRRSIG(ctx, rrset, sig, badKeys)
		switch {
		case err != nil:
			return state, nil, bogusReason{}, err
		case final && state == ValidationStateSecure:
			return state, sig, bogusReason{}, nil
		case final && state == ValidationStateIndeterminate:
			if gaps == nil {
				gaps = map[string]bool{}
			}
			gaps[signer] = true
			sawChainGap = true
		case final:
			return state, nil, bogusReason{}, nil
		case state == ValidationStateBogus:
			if reason.keys {
				if badKeys == nil {
					badKeys = map[string]bogusReason{}
				}
				badKeys[signer] = reason
			}
			if sawSigFail {
				reason = why.and(reason)
			}
			why, sawSigFail = reason, true
		case state == ValidationStateIndeterminate:
			sawChainGap = true
		}
	}
	rrcache.verbosef("ValidateRRset: no acceptable signature validated for %s %s (sawSigFail=%v sawChainGap=%v)",
		rrset.Name, dns.TypeToString[rrset.RRtype], sawSigFail, sawChainGap)
	// Only chain gaps: Indeterminate. A failure, or no signature at all: Bogus.
	if sawChainGap && !sawSigFail {
		return ValidationStateIndeterminate, nil, bogusReason{}, nil
	}
	if !sawSigFail {
		why = bogusf(dns.ExtendedErrorCodeRRSIGsMissing, "no RRSIG over %s %s", rrset.Name, dns.TypeToString[rrset.RRtype])
	}
	return ValidationStateBogus, nil, why, nil
}

// heldKeysFirst returns the RRSIGs in groups, a group at a time in the order
// given: within each, first those whose signer's key the DnskeyCache holds
// Secure, then the rest, each in the order given. A signature whose key is not
// held has its signer's DNSKEY RRset fetched (validateRRsetWithRRSIG). Tried
// in the order they came, such a signature hid a later one that a held key
// validates, as keys that validated Indeterminate ended the validation of the
// RRset (validateSignatures no longer lets them): in a key rollover, where the
// old key and the new both sign, the same RRset was Secure or not by the order
// of its signatures. The fetch stays for an RRset that no held key validates.
// A group stays ahead of the next whatever keys are held: the signatures over
// a wildcard answer's owner come before its expansion signatures
// (validateExpansion).
func (rrcache *RRsetCacheT) heldKeysFirst(groups ...[]dns.RR) []*dns.RRSIG {
	var sigs []*dns.RRSIG
	for _, group := range groups {
		var rest []*dns.RRSIG
		for _, rr := range group {
			sig, ok := rr.(*dns.RRSIG)
			if !ok {
				continue
			}
			if k := rrcache.DnskeyCache.Get(dns.Fqdn(sig.SignerName), sig.KeyTag); k != nil && k.State == ValidationStateSecure {
				sigs = append(sigs, sig)
			} else {
				rest = append(rest, sig)
			}
		}
		sigs = append(sigs, rest...)
	}
	return sigs
}

// KeyMatchesDS reports whether the DS record ds refers to the DNSKEY dk (RFC
// 4035 section 5.2): key tag and algorithm, then the digest. The digest covers
// the key's algorithm field but not the DS's, so a DS naming another algorithm
// would otherwise still match the key. A DS refers to a zone key (RFC 4034
// section 5.2): the Zone Key flag, 256. The SEP flag (1) is only a hint, and
// is not checked.
func KeyMatchesDS(dk *dns.DNSKEY, ds *dns.DS) bool {
	if dk == nil || ds == nil || dk.KeyTag() != ds.KeyTag || dk.Algorithm != ds.Algorithm || dk.Flags&dns.ZONE == 0 {
		return false
	}
	comp := dk.ToDS(ds.DigestType)
	// Use constant-time comparison to prevent timing side-channel attacks
	return comp != nil && subtle.ConstantTimeCompare([]byte(strings.ToLower(comp.Digest)), []byte(strings.ToLower(ds.Digest))) == 1
}

// ValidateDNSKEYRRsetUsingDS validates a DNSKEY RRset using a DS record.
// It finds the DNSKEY in the RRset that matches the DS (by keytag, SEP bit, and digest),
// then validates the RRset signature using that DNSKEY.
// Returns true if validation succeeds, false otherwise. Also returns the candidate DNSKEY if found.
// The function may modify the TTLs of RRs in rrset (capping them to signature expiration) but does not modify any caches.
func ValidateDNSKEYRRsetUsingDS(rrset *core.RRset, ds *dns.DS, signerName string, verbose bool) (bool, *dns.DNSKEY) {
	return ValidateDNSKEYRRsetUsingDSWithLogger(log.Default(), rrset, ds, signerName, verbose)
}

// ValidateDNSKEYRRsetUsingDSWithLogger is ValidateDNSKEYRRsetUsingDS, its
// verbose lines written to lg: a resolver passes its cache's logger.
func ValidateDNSKEYRRsetUsingDSWithLogger(lg *log.Logger, rrset *core.RRset, ds *dns.DS, signerName string, verbose bool) (bool, *dns.DNSKEY) {
	valid, key, _ := dnskeyRRsetUsingDS(lg, rrset, ds, signerName, verbose)
	return valid, key
}

// dnskeyRRsetUsingDS is ValidateDNSKEYRRsetUsingDSWithLogger, and says why
// the RRset does not validate when it does not: no key in it matches the DS
// (DNSKEY Missing), or the signature by the key that does fails
// (dnskeyRRsetSignature).
func dnskeyRRsetUsingDS(lg *log.Logger, rrset *core.RRset, ds *dns.DS, signerName string, verbose bool) (bool, *dns.DNSKEY, bogusReason) {
	if rrset == nil || ds == nil {
		return false, nil, bogusReason{}
	}
	name := dns.Fqdn(signerName)
	keyid := ds.KeyTag

	// Find the DNSKEY that matches this DS record
	var candidateKey *dns.DNSKEY
	for _, krr := range rrset.RRs {
		if dk, ok := krr.(*dns.DNSKEY); ok && KeyMatchesDS(dk, ds) {
			candidateKey = dk
			break
		}
	}
	if candidateKey == nil {
		if verbose {
			lg.Printf("validateDNSKEYRRsetUsingDS: no DNSKEY with keytag=%d and matching DS digest at %s", keyid, name)
		}
		return false, nil, bogusf(dns.ExtendedErrorCodeDNSKEYMissing, "No DNSKEY matches DS RRs of %s", name)
	}

	// Validate DNSKEY RRset signature using candidateKey
	valid, _, why := dnskeyRRsetSignature(lg, rrset, keyid, name, candidateKey, verbose)
	if !valid {
		return false, candidateKey, why
	}

	return true, candidateKey, bogusReason{}
}

// ValidateDNSKEYRRsetSignature validates a DNSKEY RRset signature using a provided DNSKEY.
// It finds the RRSIG(DNSKEY) signed by the specified key, verifies the signature, checks time validity,
// and caps TTLs to signature expiration if necessary.
// Returns true if validation succeeds, false otherwise. Also returns the RRSIG if found.
// signature's expiration; it does not modify any caches.
func ValidateDNSKEYRRsetSignature(rrset *core.RRset, keyid uint16, signerName string, dnskey *dns.DNSKEY, verbose bool) (bool, *dns.RRSIG) {
	return ValidateDNSKEYRRsetSignatureWithLogger(log.Default(), rrset, keyid, signerName, dnskey, verbose)
}

// ValidateDNSKEYRRsetSignatureWithLogger is ValidateDNSKEYRRsetSignature, its
// verbose lines written to lg: a resolver passes its cache's logger.
func ValidateDNSKEYRRsetSignatureWithLogger(lg *log.Logger, rrset *core.RRset, keyid uint16, signerName string, dnskey *dns.DNSKEY, verbose bool) (bool, *dns.RRSIG) {
	valid, sig, _ := dnskeyRRsetSignature(lg, rrset, keyid, signerName, dnskey, verbose)
	return valid, sig
}

// dnskeyRRsetSignature is ValidateDNSKEYRRsetSignatureWithLogger, and says
// why the RRset does not validate when it does not, from the checks it made:
// the RRset has no RRSIGs (RRSIGs Missing); none is by the key, or the first
// that is does not verify (DNSSEC Bogus, or Unsupported DNSKEY Algorithm when
// it is made with an algorithm the resolver cannot verify, as for a signature
// over data: signatureFailure); or it verifies, but is outside its validity
// period (Signature Expired, Signature Not Yet Valid). Nothing is verified
// again to tell why.
func dnskeyRRsetSignature(lg *log.Logger, rrset *core.RRset, keyid uint16, signerName string, dnskey *dns.DNSKEY, verbose bool) (bool, *dns.RRSIG, bogusReason) {
	if rrset == nil || dnskey == nil {
		return false, nil, bogusReason{}
	}
	name := dns.Fqdn(signerName)

	// Find an RRSIG(DNSKEY) created by this key
	var sigForKey *dns.RRSIG
	for _, srr := range rrset.RRSIGs {
		sig, ok := srr.(*dns.RRSIG)
		if !ok || sig.TypeCovered != dns.TypeDNSKEY {
			continue
		}
		if sig.KeyTag == keyid && core.EqualNames(dns.Fqdn(sig.SignerName), name) {
			sigForKey = sig
			break
		}
	}
	if sigForKey == nil {
		if verbose {
			lg.Printf("validateDNSKEYRRsetSignature: no RRSIG(DNSKEY) found for keytag=%d at %s", keyid, name)
		}
		if len(rrset.RRSIGs) == 0 {
			return false, nil, bogusf(dns.ExtendedErrorCodeRRSIGsMissing, "no RRSIG over the DNSKEY RRset of %s", name)
		}
		return false, nil, bogusf(dns.ExtendedErrorCodeDNSBogus, "no RRSIG over the DNSKEY RRset of %s by %s::%d", name, name, keyid)
	}

	// Verify the DNSKEY RRset signature
	if err := verifySignature(sigForKey, dnskey, rrset.RRs); err != nil {
		if verbose {
			lg.Printf("validateDNSKEYRRsetSignature: signature verify FAILED for %s with keytag=%d: %v", name, keyid, err)
		}
		return false, sigForKey, signatureFailure(sigForKey, name+" DNSKEY",
			"the signature over the DNSKEY RRset of %s by %s::%d does not verify", name, name, keyid)
	}

	// Check time validity, and cap the TTL below, from one reading of the
	// clock.
	now := Now()
	if !WithinValidityPeriod(sigForKey.Inception, sigForKey.Expiration, now.UTC()) {
		if verbose {
			lg.Printf("validateDNSKEYRRsetSignature: signature time INVALID for %s with keytag=%d (inc=%d exp=%d now=%d)",
				name, keyid, sigForKey.Inception, sigForKey.Expiration, now.UTC().Unix())
		}
		return false, sigForKey, signatureWindowFailure(sigForKey, name+" DNSKEY", now)
	}

	capTTLToSignature(rrset.RRs, sigForKey.Expiration, now)

	if verbose {
		lg.Printf("validateDNSKEYRRsetSignature: SUCCESS for %s with keytag=%d", name, keyid)
	}
	return true, sigForKey, bogusReason{}
}

// ValidateDNSKEYs validates a DNSKEY RRset of a zone against what vouches for
// the zone: a DNSKEY trust anchor, the anchor's DS, or the DS from the parent
// (fetched when not cached). Every key of an RRset that validates goes in the
// DnskeyCache as Secure.
func (rrcache *RRsetCacheT) ValidateDNSKEYs(ctx context.Context, rrset *core.RRset) (ValidationState, error) {
	state, _, err := rrcache.validateDNSKEYs(ctx, rrset)
	return state, err
}

// validateDNSKEYs is ValidateDNSKEYs, and says why a DNSKEY RRset that is
// Bogus is.
func (rrcache *RRsetCacheT) validateDNSKEYs(ctx context.Context, rrset *core.RRset) (ValidationState, bogusReason, error) {
	if rrcache == nil {
		return ValidationStateNone, bogusReason{}, fmt.Errorf("rrcache is nil")
	}
	if rrset == nil {
		rrcache.Logger.Printf("ValidateDNSKEYs: rrset is nil; nothing to validate")
		return ValidationStateNone, bogusReason{}, fmt.Errorf("rrset is nil; nothing to validate")
	}
	if rrcache.Debug {
		rrcache.Logger.Printf("ValidateDNSKEYs: start: rrset:")
		rrcache.Logger.Printf("%s", rrset.String(rrcache.LineWidth))
	}
	name := dns.Fqdn(rrset.Name)
	rrcache.verbosef("ValidateDNSKEYs: start: owner=%q rrs=%d sigs=%d", name, len(rrset.RRs), len(rrset.RRSIGs))

	// The DNSKEY entry as it stands before validation begins: a Bogus
	// verdict below is written only over this (noKeyValidates). Fetching the
	// DS takes network round trips, and the zone's keys that another query
	// caches meanwhile are newer than the verdict on these (#1235). It is
	// read after rrset was fetched (fetchSignerKeys), and may already hold
	// newer keys another query cached in between: the verdict is written
	// over it only if it holds rrset (markRRsetBogus).
	judged := rrcache.Get(name, dns.TypeDNSKEY)

	if len(rrset.RRSIGs) > 0 {
		rrcache.recheckInsecureZone(ctx, name)
	}
	if zone, ok := rrcache.ZoneMap.Get(name); ok {
		switch zstate := zone.GetState(); zstate {
		case ValidationStateIndeterminate, ValidationStateInsecure:
			rrcache.verbosef("ValidateDNSKEYs: zone %q is %s; returning it", name, ValidationStateToString[zstate])
			return zstate, bogusReason{}, nil
		}
	}

	// A zone with a DNSKEY trust anchor is validated with the anchor's keys
	// before any DS is looked up. The anchor vouches for the zone, and an
	// island of security below the root usually has no DS at its parent. The
	// DS used to be looked up first, and fetched when it was not cached: a
	// question to the parent side that the anchor makes unnecessary, and one
	// that took the resolver to the zone's own servers when the parent side
	// answered it with a referral. An anchor that validates no key leaves the
	// zone to the DS below, as before.
	taKeys := rrcache.trustAnchorKeys(name)
	var failed dnskeyFailures // why the anchor's keys, and the DS below, did not validate it
	if len(taKeys) > 0 && rrcache.validateWithTrustAnchorKeys(rrset, name, taKeys, &failed) {
		return ValidationStateSecure, bogusReason{}, nil
	}

	// A zone with a DS trust anchor has the anchor's DS, whatever its parent
	// says: an island of security usually has no DS there at all, and asking
	// for one proved the anchor's zone an insecure delegation once the seeded
	// copy had expired. The root has no parent: only a trust anchor's DS
	// counts there. (The copy seeded in the cache holds the same records; it
	// is never seeded without the anchor.) Any other zone's DS is fetched when
	// it is not cached (backfillDS).
	dsRRs := rrcache.trustAnchorDSRRset(name)
	fetchedDS := false // dsRRs was fetched and judged by this validation
	if dsRRs == nil && name != "." {
		if dsRRs = rrcache.Get(name, dns.TypeDS); dsRRs == nil {
			dsRRs = rrcache.backfillDS(ctx, name)
			fetchedDS = dsRRs != nil
		}
	}

	// A denial of the DS that proves an insecure delegation (RFC 4035
	// section 5.2) makes the zone Insecure, and its data is answered without
	// AD. This is decided before the denial's own state is given to the
	// zone below: a proof in a denial that validated Indeterminate or,
	// through an NSEC3 Opt-Out span, Insecure, still counts once its
	// records validate (denialEvidence).
	switch rrcache.dsCacheEvidence(ctx, name, dsRRs) {
	case evidenceInsecureCut:
		rrcache.markZoneState(name, ValidationStateInsecure)
		rrcache.verbosef("ValidateDNSKEYs: the parent proves %q an insecure delegation; returning insecure", name)
		return ValidationStateInsecure, bogusReason{}, nil
	case evidenceUnjudged:
		// A proof that cannot be judged -- NSEC3 over the iteration limit --
		// leaves the zone Indeterminate, as belowSecureZone and
		// ReferralChildState have it. The denial itself validates Insecure
		// (RFC 9276), which the zone must not take from it below. A new
		// entry starts its recheck clock now, not when first read.
		rrcache.SetZoneState(name, ValidationStateIndeterminate)
		rrcache.verbosef("ValidateDNSKEYs: the parent's proof about %q cannot be judged; returning indeterminate", name)
		return ValidationStateIndeterminate, bogusReason{}, nil
	}
	// A DS that is not secure cannot validate DNSKEYs: the zone takes its
	// state, and a Bogus one the EDE stored with it. A Bogus state is held
	// for as long as dsBogusDeadline says, from now, not from when a new
	// entry is first read.
	if dsRRs != nil && dsRRs.State != ValidationStateSecure {
		if dsRRs.State == ValidationStateBogus {
			rrcache.holdZoneBogus(name, dsBogusDeadline(dsRRs, fetchedDS))
		} else {
			rrcache.markZoneState(name, dsRRs.State)
		}
		rrcache.verbosef("ValidateDNSKEYs: DS for %q is %s; cannot validate DNSKEYs", name, ValidationStateToString[dsRRs.State])
		var why bogusReason
		if dsRRs.State == ValidationStateBogus {
			why = bogusReason{code: dsRRs.EDECode, text: dsRRs.EDEText}
			if why.code == 0 {
				why = bogusf(dns.ExtendedErrorCodeDNSBogus, "the parent's DS answer for %s is bogus", name)
			}
		}
		return dsRRs.State, why, nil
	}

	// Only actual DS records count: a Secure denial's SOA/NSEC RRs must not
	// be treated as a DS RRset (that path used to fall through to EDE 9).
	if dsRecs := actualDSRecords(dsRRs); len(dsRecs) > 0 {
		for _, ds := range dsRecs {
			valid, key, why := dnskeyRRsetUsingDS(rrcache.Logger, rrset, ds, name, rrcache.Verbose)
			if valid {
				rrcache.AddValidatedKeys(rrset)
				rrcache.verbosef("ValidateDNSKEYs: added %d DNSKEYs to DnskeyCache for %q", len(rrset.RRs), name)
				return ValidationStateSecure, bogusReason{}, nil
			}
			failed.add(key != nil, why)
		}
		rrcache.verbosef("ValidateDNSKEYs: no DS-backed DNSKEY/RRSIG combination validated for %s", name)
		return ValidationStateBogus, rrcache.noKeyValidates(name, rrset, judged, failed.reason(name, true)), nil
	}
	// A DNSKEY trust anchor was tried before the DS, and there is no DS.
	if len(taKeys) > 0 {
		return ValidationStateBogus, rrcache.noKeyValidates(name, rrset, judged, failed.reason(name, false)), nil
	}
	rrcache.verbosef("ValidateDNSKEYs: no DS RRset for %q and no trust anchors found", name)
	return ValidationStateIndeterminate, bogusReason{}, nil
}

// dsBogusDeadline is when, in data time, a zone held Bogus for ds, its DS
// entry held Bogus, is let go at the latest: the zero time for a hold of
// BogusTTL (Zone.holdBogus). A DS fetched and validated Bogus by the
// validation that asks (fetched, backfillDS) holds it for BogusTTL, whatever
// the DS's TTL: a TTL of 0 stores the entry already expired, and bounded by
// it, the zone was not held at all. Its unsigned data was then judged from
// the zone above, with a DS question to the parent for each answer, and
// served EDE 10, not 6.
//
// A DS entry read from the cache holds the zone no longer than the entry
// lives: its expiry. A zone held for BogusTTL from each reading of it
// outlived the entry: with bogus-ttl 60, the DS read 59 s after it was
// cached held the zone until 119 s, and unsigned data from it was Bogus that
// long without the zone above asked about the DS (unsignedRRsetState). A
// hold still running that ends later is kept (Zone.holdBogus).
func dsBogusDeadline(ds *CachedRRset, fetched bool) time.Time {
	if fetched {
		return time.Time{}
	}
	return ds.Expiration
}

// noKeyValidates stores zone's DNSKEY RRset as Bogus, with why, the EDE that
// says why no DS and no trust anchor key validates it (dnskeyFailures), where
// the RRsets it signs find it (lookupDnskeyEDE), and returns why. The state
// and the EDE are stored in one write (markRRsetBogus), and only while judged,
// the DNSKEY entry read before rrset was validated, is still the one cached
// and holds rrset. With none cached (nil), nothing is stored: whoever fetched
// rrset caches it, once the zone's other servers have been asked (#1367).
func (rrcache *RRsetCacheT) noKeyValidates(zone string, rrset *core.RRset, judged *CachedRRset, why bogusReason) bogusReason {
	if judged != nil {
		rrcache.markRRsetBogus(zone, dns.TypeDNSKEY, rrset, judged, true, why.code, why.text)
	}
	return why
}

// dnskeyFailures adds up why the keys that a zone's DS records, and its
// trust anchor keys, name did not validate its DNSKEY RRset (RFC 4035
// section 5.2), from the checks the validation made: one per DS and one per
// anchor key, each of the first RRSIG by its key (dnskeyRRsetSignature).
// Nothing is verified again to tell why. A second pass that verified every
// RRSIG by every such key made a zone that could fail its own keys cost as
// many verifications as it had RRSIGs over them, and that for every
// signature over the data (KeyTrap, CVE-2023-50387).
type dnskeyFailures struct {
	named  bool        // a DS or a trust anchor named a key in the RRset
	window bogusReason // the signature by such a key verified, but is not valid now
	other  bogusReason // the first other reason that signature failed for
}

// add records the check of the key that one DS or trust anchor key names:
// named when the RRset holds that key, and why its signature failed. A
// signature made with an algorithm the resolver cannot verify gives way to
// another reason, as it does among the signatures over data
// (bogusReason.and).
func (f *dnskeyFailures) add(named bool, why bogusReason) {
	if !named {
		return
	}
	f.named = true
	const unsupported = dns.ExtendedErrorCodeUnsupportedDNSKEYAlgorithm
	switch why.code {
	case dns.ExtendedErrorCodeSignatureExpired, dns.ExtendedErrorCodeSignatureNotYetValid:
		if f.window.code == 0 {
			f.window = why
		}
	default:
		if f.other.code == 0 || (f.other.code == unsupported && why.code != unsupported) {
			f.other = why
		}
	}
}

// reason is why zone's DNSKEY RRset did not validate, as the RFC 8914 code
// that says so. byDS is whether DS records were tried.
//
//   - DNSKEY Missing (9): no key in the RRset matches a DS or a trust anchor
//     key;
//   - Signature Expired (7), Signature Not Yet Valid (8): a signature by a key
//     that matches verifies, but is not valid now;
//   - RRSIGs Missing (10): the RRset has no RRSIGs;
//   - Unsupported DNSKEY Algorithm (1): every signature by a key that
//     matches that was checked is made with an algorithm the resolver
//     cannot verify;
//   - DNSSEC Bogus (6): no key that matches signed the RRset, or its
//     signature does not verify.
func (f *dnskeyFailures) reason(zone string, byDS bool) bogusReason {
	switch {
	case !f.named && byDS:
		return bogusf(dns.ExtendedErrorCodeDNSKEYMissing, "No DNSKEY matches DS RRs of %s", zone)
	case !f.named:
		return bogusf(dns.ExtendedErrorCodeDNSKEYMissing, "No DNSKEY matches a trust anchor of %s", zone)
	case f.window.code != 0:
		return f.window
	case f.other.code != 0:
		return f.other
	}
	return bogusf(dns.ExtendedErrorCodeDNSBogus, "no valid signature over the DNSKEY RRset of %s by a key its DS or trust anchor names", zone)
}

// holdsKey reports whether rrset holds k: the same flags, protocol,
// algorithm and public key.
func holdsKey(rrset *core.RRset, k *dns.DNSKEY) bool {
	for _, rr := range rrset.RRs {
		if dk, ok := rr.(*dns.DNSKEY); ok && dk.Flags == k.Flags && dk.Protocol == k.Protocol &&
			dk.Algorithm == k.Algorithm && dk.PublicKey == k.PublicKey {
			return true
		}
	}
	return false
}

// validateWithTrustAnchorKeys validates the DNSKEY RRset of zone with one of
// its trust anchor keys, and on success adds every key in it to the
// DnskeyCache as Secure (AddValidatedKeys). Otherwise failed holds why, for
// each anchor key.
func (rrcache *RRsetCacheT) validateWithTrustAnchorKeys(rrset *core.RRset, zone string, taKeys []dns.DNSKEY, failed *dnskeyFailures) bool {
	for i := range taKeys {
		k := &taKeys[i]
		valid, _, why := dnskeyRRsetSignature(rrcache.Logger, rrset, k.KeyTag(), zone, k, rrcache.Verbose)
		if valid {
			rrcache.AddValidatedKeys(rrset)
			rrcache.verbosef("ValidateDNSKEYs: added %d DNSKEYs to DnskeyCache for %q", len(rrset.RRs), zone)
			return true
		}
		failed.add(holdsKey(rrset, k), why)
	}
	return false
}

// actualDSRecords returns the DS records in a cached DS entry. SOA/NSEC/NSEC3
// that ride along on a denial must not be treated as a DS RRset.
func actualDSRecords(crr *CachedRRset) []*dns.DS {
	if crr == nil || crr.RRset == nil {
		return nil
	}
	var out []*dns.DS
	for _, rr := range crr.RRset.RRs {
		if ds, ok := rr.(*dns.DS); ok {
			out = append(out, ds)
		}
	}
	return out
}

// dsCacheEvidence is what a cached DS entry for name proves about a zone cut
// there: for a denial of the DS, what its proof shows (denialEvidence); for a
// DS RRset in which no DS is usable, an insecure cut, as a denial of the DS
// would be (RFC 4035 section 5.2; ds_usable.go); otherwise nothing. A denial
// is cached with its SOA as its RRset, and its proof beside it.
func (rrcache *RRsetCacheT) dsCacheEvidence(ctx context.Context, name string, dsRRs *CachedRRset) cutEvidence {
	if dsRRs == nil {
		return evidenceNone
	}
	switch dsRRs.Context {
	case ContextNoErrNoAns, ContextNXDOMAIN:
		return rrcache.denialEvidence(ctx, name, dsRRs)
	}
	if parentDSWithNoUsableDS(dsRRs) {
		return evidenceInsecureCut
	}
	return evidenceNone
}

// parentOf returns the parent zone name of a domain name. The root is its own
// parent; callers must not ask for the root's DS.
func parentOf(name string) string {
	labels := dns.SplitDomainName(name)
	if len(labels) <= 1 {
		return "."
	}
	return dns.Fqdn(strings.Join(labels[1:], "."))
}

// backfillDS fetches and validates the DS RRset for `name` when it is not
// already cached, so ValidateDNSKEYs can anchor the zone's DNSKEY to its parent
// without depending on a prior explicit DS query. The DS lives in the parent
// zone (signed by the parent's ZSK); fetching it drives its own validation up
// the chain to the trust anchor. On success the validated DS is cached so
// subsequent lookups hit the fast path.
//
// When there is no DS, the fetch caches the parent's denial of it, validated,
// with its proof (handleNegative), and returns no RRset. backfillDS then
// returns that cached denial, so ValidateDNSKEYs can read an insecure
// delegation from it on the same pass (dsCacheEvidence). It used to
// return nil, and the zone was Indeterminate until something validated its
// DNSKEYs a second time. It returns nil (leaving the caller to report
// Indeterminate) when neither a DS nor a denial can be obtained.
//
// Termination: validating the fetched DS needs the PARENT's DNSKEY, which may
// recurse into ValidateDNSKEYs(parent) → backfillDS(parent) → … strictly
// UP the tree, ending at the root / a configured trust anchor. It never
// re-enters for `name` itself, so there is no unbounded recursion.
func (rrcache *RRsetCacheT) backfillDS(ctx context.Context, name string) *CachedRRset {
	if !rrcache.canFetch(ctx) || name == "." {
		return nil
	}
	// A DS lives in the PARENT zone. The resolver asks the parent's servers
	// for it (FindClosestKnownZoneFor), not the child's, which are not
	// authoritative for it and answer REFUSED: booked as a lame delegation,
	// that refusal left the zone with no server to ask.
	since := Now()
	fetched, err := rrcache.Resolver.Fetch(ctx, name, dns.TypeDS)
	if err != nil || fetched == nil || len(fetched.RRs) == 0 {
		// No DS: a denial, which the fetch has cached, or no answer at all.
		// A denial with TTL 0 is cached already expired, and is read as it
		// is stored (fetchedEntry).
		if rrcache.Verbose {
			rrcache.Logger.Printf("backfillDS: no DS obtained for %q (err=%v)", name, err)
		}
		return rrcache.fetchedEntry(name, dns.TypeDS, since)
	}
	// Validate the fetched DS against the parent's DNSKEY (recurses up-tree).
	// This also marks the zone Secure in ZoneMap on success (see ValidateRRset's
	// DS special-case).
	vstate, why, err := rrcache.validateRRset(ctx, fetched)
	if err != nil {
		if rrcache.Verbose {
			rrcache.Logger.Printf("backfillDS: ValidateRRset for DS %q failed: %v", name, err)
		}
		return nil
	}
	entry := &CachedRRset{
		Name:       name,
		RRtype:     dns.TypeDS,
		RRset:      fetched,
		Context:    ContextAnswer,
		State:      vstate,
		EDECode:    why.code,
		EDEText:    why.text,
		Expiration: Now().Add(GetMinTTL(fetched.RRs)),
	}
	entry.SignerKeysBogus = vstate == ValidationStateBogus && why.keys
	rrcache.Set(name, dns.TypeDS, entry)
	if rrcache.Verbose {
		rrcache.Logger.Printf("backfillDS: fetched+validated DS for %q (state=%s)", name, ValidationStateToString[vstate])
	}
	return entry
}

// DenialVerdict is what ValidateDenial makes of a negative answer: its
// validation state, the rcode it proves, and an EDE to serve beside it.
type DenialVerdict struct {
	State ValidationState
	Rcode uint8
	// EDECode is 27 when an NSEC3 proof needs records over the iteration
	// limit. A denial whose records fail validation, Bogus, has the RFC 8914
	// code that says why, for the SERVFAIL it is answered with.
	EDECode uint16
	EDEText string
	// SignerKeysBogus is set on a Bogus denial whose records failed because
	// the keys of the zone that signed them do not validate beneath its DS or
	// trust anchor, not because of the records themselves. Another server of
	// the zone would send records that fail the same way, so the resolver
	// caches such a denial, as it does an answer that fails through the same
	// keys, where it asks the next server after a denial whose own records
	// fail.
	SignerKeysBogus bool
	// Disproved is set on a Bogus denial that a record which validated
	// disproves (disproved): the server's answer fails, and ValidateDenial
	// returns it with an error. The resolver asks the next server, and
	// takes the denial, Bogus, only when none sends better.
	Disproved bool
}

// ValidateNegativeResponse is ValidateDenial without the EDE.
func (rrcache *RRsetCacheT) ValidateNegativeResponse(ctx context.Context, qname string, qtype uint16, rcode uint8,
	negAuthority []*core.RRset) (ValidationState, uint8, error) {
	v, err := rrcache.ValidateDenial(ctx, qname, qtype, rcode, negAuthority)
	return v.State, v.Rcode, err
}

// ValidateDenial validates a negative answer for qname and qtype with rcode,
// from its authority section grouped into RRsets.
//
// The SOA names the zone that denies. Every signed RRset must validate, and
// only that zone's own records that validate Secure, with its signatures,
// prove anything: an NSEC proof (RFC 4035 section 5.4, RFC 9824), or an NSEC3
// proof (RFC 5155 section 8; nsec3.go). A signed denial with no proof, or
// one that its own records disprove, is Bogus with an error: the server's
// answer fails, and the caller asks another server (handleNegative). One
// whose proof falls short is Bogus. An NSEC3 proof through an Opt-Out span
// is Insecure (section 9.2), and so is one that needs records over the
// iteration limit, with EDE 27 (RFC 9276). A denial with no signatures, or
// with records from a zone held Insecure, is judged by what the resolver
// knows of its zone (unsignedDenialState).
func (rrcache *RRsetCacheT) ValidateDenial(ctx context.Context, qname string, qtype uint16, rcode uint8,
	negAuthority []*core.RRset) (DenialVerdict, error) {
	return rrcache.validateDenial(ctx, qname, qtype, rcode, negAuthority, true)
}

// ValidateServedDenial is ValidateDenial for a denial as one server served
// it: each RRset of negAuthority is validated afresh (ValidateServedRRset),
// and a verdict cached for the same name and type is never taken. A caller
// that asks each of a zone's servers, and reads each reply on its own, gets
// that reply's own verdict.
func (rrcache *RRsetCacheT) ValidateServedDenial(ctx context.Context, qname string, qtype uint16, rcode uint8,
	negAuthority []*core.RRset) (DenialVerdict, error) {
	return rrcache.validateDenial(ctx, qname, qtype, rcode, negAuthority, false)
}

// validateDenial is ValidateDenial, taking the verdicts cached for its RRsets
// when reuse is set, and validating each afresh when it is not
// (ValidateServedDenial).
func (rrcache *RRsetCacheT) validateDenial(ctx context.Context, qname string, qtype uint16, rcode uint8,
	negAuthority []*core.RRset, reuse bool) (DenialVerdict, error) {
	if len(negAuthority) == 0 {
		return DenialVerdict{State: ValidationStateNone, Rcode: rcode}, fmt.Errorf("no negative authority RRsets to validate")
	}

	if qtype == dns.TypeDNSKEY {
		// Cannot validate negative DNSKEY responses without the zone's DNSKEYs; treat as bogus
		if rrcache.Debug {
			rrcache.Logger.Printf("ValidateNegativeResponse: skipping validation for DNSKEY negative response at %q", qname)
		}
		return DenialVerdict{State: ValidationStateBogus, Rcode: rcode}, nil // XXX: Cannot validate negative DNSKEY responses without the zone's DNSKEYs
	}
	if ctx == nil {
		ctx = context.Background()
	}
	qnameCanon := dns.CanonicalName(qname)
	var soarrset *core.RRset
	hasSignatures := false
	for _, set := range negAuthority {
		if set == nil {
			continue
		}
		if set.RRtype == dns.TypeSOA && soarrset == nil {
			soarrset = set
		}
		hasSignatures = hasSignatures || len(set.RRSIGs) > 0
	}
	if soarrset == nil || len(soarrset.RRs) == 0 { // XXX: Here we need to know if the zone is insecure or not
		return DenialVerdict{State: ValidationStateIndeterminate, Rcode: rcode}, fmt.Errorf("no SOA found in negative authority for %s", qname)
	}
	zoneName := dns.CanonicalName(soarrset.Name)
	// The SOA in a negative answer only authorises a denial for names inside
	// its own zone. A byte suffix would accept an SOA for "ample." as covering
	// "example." -- a forged denial one label away from the real zone.
	if !dns.IsSubDomain(zoneName, qnameCanon) {
		return DenialVerdict{State: ValidationStateBogus, Rcode: rcode}, nil // XXX: The zone name does not match the qname
	}
	// What the resolver already knows decides what a missing signature means. A
	// denial with no signatures at all, from a zone known to be signed or from a
	// zone below one that nothing proves insecure, is not an insecure answer, it
	// is a stripped one (unsignedDenialState): RRSIGs Missing. One from a zone
	// held Bogus is Bogus for the zone's sake, DNSSEC Bogus.
	if !hasSignatures {
		return rrcache.unsignedDenialVerdict(ctx, zoneName, qnameCanon, qtype, rcode), nil
	}

	// Only records that validated can prove anything. The NSEC and NSEC3 records
	// collected above came from every authority RRset, signed or not, so the
	// coverage checks below used to accept an unsigned NSEC placed beside a
	// validly signed SOA as a secure proof. They now see only the ones that
	// validated Secure.
	//
	// And a proof that validated Insecure -- a zone the resolver holds as
	// insecure -- is served, but proves nothing: it used to fall through to the
	// coverage checks, which then returned Secure, and the answer went out with
	// AD from a zone that has no chain of trust.
	//
	//
	// A denial is read from records of the zone that denies, the one the SOA
	// names. NSEC3 records count only when they are owned directly below that
	// zone, NSEC records only when they are owned at or below it, and either
	// only when a signature by that zone validates them, as nsec3CutProof and
	// WildcardAnswerProof have it. Those are validated with that zone's
	// signatures alone. Other NSEC and NSEC3 records are validated as any
	// other RRset, and never count: another zone's NSEC chain says nothing
	// about the names of this one, and its last NSEC, or the NSEC of a zone of
	// one name, covers names far outside it in canonical order.
	var nsecs []*dns.NSEC
	var nsec3s []*dns.NSEC3
	sawInsecure := false
	var unsignedProof *core.RRset // the first NSEC or NSEC3 RRset of the zone that has no RRSIG
	for _, set := range negAuthority {
		if set == nil {
			continue
		}
		if len(set.RRSIGs) == 0 {
			if unsignedProof == nil && proofOwnedIn(set, zoneName) {
				unsignedProof = set
			}
			continue
		}
		counts := false
		if zs := zoneProofSet(set, zoneName); zs != nil {
			set, counts = zs, true
		}
		vstate, why, err := rrcache.validateRRsetReusing(ctx, set, reuse)
		if err != nil {
			return DenialVerdict{State: vstate, Rcode: rcode}, err
		}
		// The Auth section has a set of RRsets that prove non-existence. Each RRset must validate for the proof to be valid
		switch vstate {
		case ValidationStateBogus, ValidationStateIndeterminate:
			v := DenialVerdict{State: vstate, Rcode: rcode}
			if vstate == ValidationStateBogus {
				v.EDECode, v.EDEText, v.SignerKeysBogus = why.code, why.text, why.keys
			}
			return v, fmt.Errorf("negative authority RRset for %s is bogus or indeterminate", qname)
		case ValidationStateSecure:
		default:
			sawInsecure = true
			continue
		}
		if counts {
			nsecs, nsec3s = appendProofRecords(set.RRs, nsecs, nsec3s)
		}
	}
	if sawInsecure {
		state, why := rrcache.unsignedDenialState(ctx, zoneName, qnameCanon, qtype)
		// The zone may have turned Secure while its records were validated: the
		// signature over the NSEC has its DS asked for again
		// (recheckInsecureZone) after the SOA was found Insecure. The records
		// are then validated once more, with no cached verdict.
		if state == ValidationStateBogus && reuse {
			return rrcache.validateDenial(ctx, qname, qtype, rcode, negAuthority, false)
		}
		return DenialVerdict{State: state, Rcode: rcode, EDECode: why.code, EDEText: why.text}, nil
	}
	// The reading of the records that validated Secure (ProveDenial). Its
	// debug lines are this cache's, as they always were.
	if len(nsecs) > 0 || len(nsec3s) > 0 {
		var logf func(format string, args ...any)
		if rrcache.Debug {
			logf = rrcache.DebugLog().Printf
		}
		v := proveDenial(qname, qtype, rcode, zoneName, nsecs, nsec3s, logf)
		switch {
		case v.Disproved:
			// A record that validated Secure disproves the denial: the
			// server's answer fails, as one whose signatures fail does, and
			// another server may send what is there. The error keeps
			// handleNegative from caching it, so the next server is asked;
			// when none sends better, the denial is cached Bogus after all
			// (refusedDenial). A proof that only falls short is taken,
			// Bogus, and served to a client that sets CD to validate for
			// itself.
			return v, fmt.Errorf("the denial of %s %s from %s is disproved: %s",
				qname, dns.TypeToString[qtype], zoneName, v.EDEText)
		case v.State == ValidationStateBogus && v.EDECode == 0:
			v.setMissingRRSIG(unsignedProof, qname, qtype, zoneName)
		}
		return v, nil
	}

	// Every signed RRset validated Secure, and none of them is an NSEC or NSEC3
	// record of the zone that denies: a signed denial without its proof. The
	// error keeps handleNegative from caching it, so the next server is asked.
	v := DenialVerdict{State: ValidationStateBogus, Rcode: rcode}
	v.setMissingRRSIG(unsignedProof, qname, qtype, zoneName)
	return v, fmt.Errorf("no NSEC or NSEC3 record of %s proves the denial for %s", zoneName, qname)
}

// setMissingRRSIG gives v RRSIGs Missing (EDE 10) when unsigned is set: an
// NSEC or NSEC3 RRset of zone that came without an RRSIG, in a denial of
// qname and qtype that is Bogus because its signed records prove nothing
// (RFC 8914 section 4.11: an RRset a signature was expected over). A signed
// SOA beside it made the denial count as signed, the unsigned NSEC was
// skipped, and the Bogus verdict carried no code. A denial that its
// validated records prove, or disprove (disproved), is not asked about: an
// unsigned NSEC beside it changes nothing. Any unsigned NSEC or NSEC3 RRset
// of zone counts, whether it covers qname or not: section 4.11 asks for at
// least one RRset that came without the RRSIGs expected over it.
func (v *DenialVerdict) setMissingRRSIG(unsigned *core.RRset, qname string, qtype uint16, zone string) {
	if unsigned == nil {
		return
	}
	v.EDECode = dns.ExtendedErrorCodeRRSIGsMissing
	v.EDEText = fmt.Sprintf("no RRSIG over the %s at %s in the denial of %s %s from %s",
		dns.TypeToString[unsigned.RRtype], dns.Fqdn(unsigned.Name), qname, dns.TypeToString[qtype], zone)
}

// ProveDenial reads what nsecs and nsec3s, records of zone whose signatures by
// zone the caller has verified, prove about a negative answer for qname and
// qtype with rcode. It is the reading ValidateDenial makes of the records that
// validate Secure, for a caller that checks signatures with keys of its own,
// not the cache's: the chain walk of dog +sigchase. It looks at no
// signatures, cache or network.
//
// With NSEC records: an RFC 9824 compact denial, an NSEC at qname without
// qtype, the no data proofs of nsecNoData, or a name error proof (RFC 4035
// section 5.4). Otherwise the NSEC3 proofs of RFC 5155 section 8, through an
// Opt-Out span Insecure, over the iteration limit Insecure with EDE 27 (RFC
// 9276). With neither, nothing is proven: Bogus.
//
// An NSEC at a zone cut or a DNAME proves nothing about the names below it,
// nor one at a cut anything at the cut but the DS (RFC 6840 section 4.1):
// Insecure below a cut without DS, Bogus otherwise (cutDenial). The DS at a
// zone's apex is denied by the zone above, never by the zone itself.
func ProveDenial(qname string, qtype uint16, rcode uint8, zone string, nsecs []*dns.NSEC, nsec3s []*dns.NSEC3) DenialVerdict {
	return proveDenial(qname, qtype, rcode, dns.CanonicalName(zone), nsecs, nsec3s, nil)
}

// proveDenial is ProveDenial, logging with logf when it is set. zoneName is
// in canonical form. An NSEC proof is read when there are NSEC records, an
// NSEC3 proof otherwise.
func proveDenial(qname string, qtype uint16, rcode uint8, zoneName string, nsecs []*dns.NSEC, nsec3s []*dns.NSEC3,
	logf func(format string, args ...any)) DenialVerdict {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	qnameCanon := dns.CanonicalName(qname)

	// A DS is the zone above's data (RFC 4035 section 5.2): a zone's own
	// denial of the DS at its apex, its apex NSEC or NSEC3 without DS, is the
	// child side answering, and proves nothing about the delegation.
	if qtype == dns.TypeDS && qnameCanon == zoneName && zoneName != "." {
		logf("ValidateDenial: a denial of the DS at %s from %s itself, not the zone above", qname, zoneName)
		return DenialVerdict{State: ValidationStateBogus, Rcode: rcode}
	}

	// NSEC case (RFC 4035 section 5.4, RFC 9824). The proof must match the
	// rcode: a name error needs a proof that qname does not exist, and an
	// answer of no data a proof that it exists without qtype.
	if len(nsecs) > 0 {
		// An NSEC owned by qname. Its bitmap says what qname holds.
		for _, nsec := range nsecs {
			if dns.CanonicalName(nsec.Hdr.Name) != qnameCanon {
				continue
			}
			bm := nsec.TypeBitMap
			// An RFC 9824 compact denial: the bitmap is RRSIG, NSEC and NXNAME
			// alone, and qname does not exist, whatever rcode the server put
			// on it (NOERROR, unless the query set CO).
			if isCompactDenialNXDOMAIN(bm) {
				logf("ValidateDenial: compact denial (RFC 9824) for %s: the name does not exist", qname)
				return DenialVerdict{State: ValidationStateSecure, Rcode: dns.RcodeNameError}
			}

			// At a zone cut the zone above holds the delegation and its DS,
			// nothing else: any other type at the name is the child's
			// (RFC 6840 section 4.1). Without DS the child is proven
			// unsigned, and nothing about it can be Secure.
			if qtype != dns.TypeDS && delegationBitmap(bm) {
				logf("ValidateDenial: the NSEC at %s is the zone cut seen from %s: no proof about %s", qname, zoneName, dns.TypeToString[qtype])
				return DenialVerdict{State: cutDenial(nsec), Rcode: rcode}
			}

			// Any other NSEC at qname shows that qname exists. It proves no
			// data of qtype, and so an answer of NOERROR, when neither qtype
			// nor CNAME is in its bitmap: a CNAME at qname answers every type
			// (RFC 6840 section 4.3). It is no proof of a name error.
			//
			// Otherwise it disproves the denial, and says why (disproved).
			switch {
			case rcode != dns.RcodeSuccess:
				return disproved(logf, rcode, "the NSEC at %s shows that it exists, and the rcode is %s", qname, dns.RcodeToString[int(rcode)])
			case typeInList(qtype, bm):
				return disproved(logf, rcode, "the NSEC at %s lists %s", qname, dns.TypeToString[qtype])
			case typeInList(dns.TypeCNAME, bm):
				return disproved(logf, rcode, "the NSEC at %s lists a CNAME, which answers %s", qname, dns.TypeToString[qtype])
			}
			logf("ValidateDenial: the NSEC at %s proves no %s there", qname, dns.TypeToString[qtype])
			return DenialVerdict{State: ValidationStateSecure, Rcode: rcode}
		}

		// Below a zone cut or a DNAME the zone holds no names. Its NSEC there
		// covers every name below in canonical order, and proves nothing about
		// them (nsecAboveCut, cutDenial).
		for _, nsec := range nsecs {
			if nsecAboveCut(qnameCanon, nsec) && nsecCoversName(qnameCanon, nsec) {
				logf("ValidateDenial: %s lies below %s, a zone cut or DNAME in %s: the NSEC there is no proof about it", qname, nsec.Hdr.Name, zoneName)
				return DenialVerdict{State: cutDenial(nsec), Rcode: rcode}
			}
		}

		// No data at a name that owns no NSEC here: an empty non-terminal, or a
		// wildcard without qtype (nsecNoData). For NOERROR only: neither proof
		// is a name error.
		if rcode == dns.RcodeSuccess && nsecNoData(qnameCanon, qtype, zoneName, nsecs) {
			return DenialVerdict{State: ValidationStateSecure, Rcode: rcode}
		}

		// What is left is a name error proof, which an answer of NOERROR
		// contradicts: there qname exists.
		if rcode != dns.RcodeNameError {
			logf("ValidateDenial: no proof that %s exists without %s, and the rcode is %s", qname, dns.TypeToString[qtype], dns.RcodeToString[int(rcode)])
			return DenialVerdict{State: ValidationStateBogus, Rcode: rcode}
		}

		// Traditional denial (NXDOMAIN), RFC 4035 §5.4: an NSEC covering qname,
		// and one covering the wildcard at the closest encloser that NSEC
		// proves. The wildcard used to be the one at the zone apex, which is the
		// right name only when the closest encloser IS the apex: a denial below
		// an existing name was declared bogus for lacking a record it does not
		// need.
		//
		// A cover whose next name lies below qname shows that qname has a
		// descendant (nsecNextBelow): qname is an empty non-terminal and exists,
		// and that cover is no part of a name error proof.
		var qnameCover *dns.NSEC
		for _, nsec := range nsecs {
			if nsecCoversName(qnameCanon, nsec) && !nsecNextBelow(qnameCanon, nsec) {
				qnameCover = nsec
				break
			}
		}
		if qnameCover == nil {
			return DenialVerdict{State: ValidationStateBogus, Rcode: rcode} // no NSEC covers the qname
		}
		wildcard := wildcardAt(closestEncloser(qnameCanon, qnameCover, zoneName))
		for _, nsec := range nsecs {
			if nsecCoversName(wildcard, nsec) && !nsecAboveCut(wildcard, nsec) {
				// Every record used here validated Secure above.
				return DenialVerdict{State: ValidationStateSecure, Rcode: rcode}
			}
		}
		return DenialVerdict{State: ValidationStateBogus, Rcode: rcode} // no NSEC covers the wildcard at the closest encloser
	}

	// NSEC3 case (RFC 5155 section 8): a name error proof for NXDOMAIN, a no
	// data proof for anything else. An RFC 9824 compact denial with NSEC3 (a
	// match whose bitmap is NXNAME) reads as the no data the rcode says.
	proof := newNSEC3Proof(zoneName, nsec3s, NSEC3MaxIterations())
	var v nsec3Verdict
	if rcode == dns.RcodeNameError {
		v = proof.nameError(qnameCanon)
	} else {
		v = proof.noData(qnameCanon, qtype)
	}
	logf("ValidateDenial: NSEC3 proof for %s %s (rcode %s) in %s: %s, %d hashes",
		qname, dns.TypeToString[qtype], dns.RcodeToString[int(rcode)], zoneName, nsec3VerdictToString[v], proof.hashes)
	if v == nsec3Unproven {
		if d, ok := nsec3Disproof(proof, qnameCanon, qtype, rcode, logf); ok {
			return d
		}
	}
	verdict := DenialVerdict{State: v.state(), Rcode: rcode}
	if v == nsec3OverLimit {
		verdict.EDECode = edeUnsupportedNSEC3Iterations
		verdict.EDEText = fmt.Sprintf("NSEC3 iterations above the limit of %d", NSEC3MaxIterations())
	}
	return verdict
}

// disproved is the verdict on a denial that a record which validated
// disproves: an NSEC at qname, or an NSEC3 that matches it (nsec3Disproof),
// that shows qname exists, or holds qtype or a CNAME. Bogus, DNSSEC Bogus
// with the text format makes, logged with logf, and marked so
// (DenialVerdict.Disproved). The reason is that record: a signature missing
// from another NSEC or NSEC3 of the zone would change nothing, and is not
// given as why (setMissingRRSIG).
func disproved(logf func(format string, args ...any), rcode uint8, format string, args ...any) DenialVerdict {
	text := fmt.Sprintf(format, args...)
	logf("ValidateDenial: %s", text)
	return DenialVerdict{State: ValidationStateBogus, Rcode: rcode, EDECode: dns.ExtendedErrorCodeDNSBogus, EDEText: text, Disproved: true}
}

// nsec3Disproof reads, from proof, which did not hold, a denial of qname
// that the NSEC3 record matching qname disproves, as the NSEC at qname does
// (proveDenial): under a name error it shows that qname exists, and under
// no data it lists qtype or a CNAME, which answers every type. ok is false
// when no record matches qname, or the match disproves nothing: the zone
// cut seen from the zone above, for any type but DS, as the NSEC there is
// not read either, or an RFC 9824 compact denial, NXNAME, which says that
// qname does not exist. Such a match was Bogus with no code, and beside an
// unrelated unsigned NSEC3 of the zone was given EDE 10 (setMissingRRSIG),
// and the server's answer was taken.
func nsec3Disproof(proof *nsec3Proof, qname string, qtype uint16, rcode uint8, logf func(format string, args ...any)) (DenialVerdict, bool) {
	if !proof.inZone(qname) {
		return DenialVerdict{}, false
	}
	rec := proof.matching(qname)
	if rec == nil || rec.has(dns.TypeNXNAME) || (qtype != dns.TypeDS && rec.delegation()) {
		return DenialVerdict{}, false
	}
	owner := rec.rr.Hdr.Name
	switch {
	case rcode == dns.RcodeNameError:
		return disproved(logf, rcode, "the NSEC3 at %s matches %s, which so exists, and the rcode is %s", owner, qname, dns.RcodeToString[int(rcode)]), true
	case rec.has(qtype):
		return disproved(logf, rcode, "the NSEC3 at %s, which matches %s, lists %s", owner, qname, dns.TypeToString[qtype]), true
	case rec.has(dns.TypeCNAME):
		return disproved(logf, rcode, "the NSEC3 at %s, which matches %s, lists a CNAME, which answers %s", owner, qname, dns.TypeToString[qtype]), true
	}
	return DenialVerdict{}, false
}

// NSEC3WildcardProof reports what the NSEC3 RRsets in authority prove about an
// answer for qname that zone synthesised from a wildcard (RFC 5155 section
// 8.8). labels is the Labels field of the answer's RRSIG: the wildcard's
// closest encloser is qname's last labels labels, and an NSEC3 must cover the
// next closer name, one label longer.
//
// Only NSEC3 RRsets owned directly below zone count, validated with zone's
// signatures alone; one that does not validate Secure decides the verdict,
// with the EDE code that says why when it is Bogus. A cover through an
// Opt-Out span is Insecure (section 9.2), and so is a proof that needs
// records over the iteration limit, with EDE 27 (RFC 9276). No cover is
// Bogus. The EDE code is 0 otherwise.
//
// It is WildcardAnswerProof over the NSEC3 RRsets alone.
func (rrcache *RRsetCacheT) NSEC3WildcardProof(ctx context.Context, zone, qname string, labels uint8,
	authority []*core.RRset) (ValidationState, uint16) {
	var nsec3 []*core.RRset
	for _, set := range authority {
		if set != nil && set.RRtype == dns.TypeNSEC3 {
			nsec3 = append(nsec3, set)
		}
	}
	return rrcache.WildcardAnswerProof(ctx, zone, qname, labels, nsec3)
}

// From Mieks DNS lib:
// const year68 = 1 << 31 // For RFC1982 (Serial Arithmetic) calculations in 32 bits.

// ValidityPeriod uses RFC1982 serial arithmetic to calculate
// if a signature period is valid. If t is the zero time, the
// current time is taken other t is. Returns true if the signature
// is valid at the given time, otherwise returns false.

const year68 = 1 << 31 // For RFC1982 (Serial Arithmetic) calculations in 32 bits

// signatureTTLCap is how long an RRset validated with a signature that expires
// at expiration may be cached, at now: the signature's remaining lifetime in
// whole seconds, never below zero. The caller passes the reading of the clock
// it checked the signature's validity window with. A second reading could come
// after the expiry, if the clock moved in between, and a negative lifetime
// converted to a uint32 TTL is a very long one.
func signatureTTLCap(expiration uint32, now time.Time) time.Duration {
	remaining := time.Unix(int64(expiration), 0).Sub(now)
	if remaining <= 0 {
		return 0
	}
	return remaining.Truncate(time.Second)
}

func WithinValidityPeriod(inc, exp uint32, t time.Time) bool {
	ti, te, utc := validityWindow(inc, exp, t)
	return ti <= utc && utc <= te
}

// validityWindow is a signature's inception and expiration as the times
// nearest t they can stand for, the serial number arithmetic of RFC 4034
// section 3.1.5, and t, all in seconds since the epoch. The zero t is now.
func validityWindow(inc, exp uint32, t time.Time) (ti, te, utc int64) {
	if t.IsZero() {
		utc = Now().UTC().Unix()
	} else {
		utc = t.UTC().Unix()
	}
	modi := (int64(inc) - utc) / year68
	mode := (int64(exp) - utc) / year68
	return int64(inc) + modi*year68, int64(exp) + mode*year68, utc
}

// nsecCoversName reports whether an NSEC proves that name does not exist: name
// sorts strictly between the NSEC's owner and its next name in canonical order,
// or, for the NSEC that closes the chain (next sorts before owner), after the
// owner or before the next name.
//
// Canonical order, not string order: see canonicalNameCompare. And strictly
// between: the owner exists, so an NSEC never proves its own owner absent.
func nsecCoversName(name string, nsec *dns.NSEC) bool {
	if nsec == nil {
		return false
	}
	afterOwner := canonicalNameCompare(name, nsec.Hdr.Name) > 0
	beforeNext := canonicalNameCompare(name, nsec.NextDomain) < 0
	switch c := canonicalNameCompare(nsec.Hdr.Name, nsec.NextDomain); {
	case c == 0:
		// A zone of one name: its NSEC points at itself and covers every other name.
		return canonicalNameCompare(name, nsec.Hdr.Name) != 0
	case c < 0:
		return afterOwner && beforeNext
	default:
		return afterOwner || beforeNext
	}
}

// isCompactDenialNXDOMAIN checks if the type bitmap indicates compact denial NXDOMAIN.
// According to RFC 9824, compact denial NXDOMAIN is indicated when the bitmap contains
// exactly RRSIG, NSEC, and NXNAME (and no other types).
func isCompactDenialNXDOMAIN(bitmap []uint16) bool {
	// Must have exactly 3 types: RRSIG, NSEC, and NXNAME
	if len(bitmap) != 3 {
		return false
	}

	// Check that all three required types are present
	hasRRSIG := false
	hasNSEC := false
	hasNXNAME := false

	for _, t := range bitmap {
		switch t {
		case dns.TypeRRSIG:
			hasRRSIG = true
		case dns.TypeNSEC:
			hasNSEC = true
		case dns.TypeNXNAME:
			hasNXNAME = true
		default:
			// Any other type means this is not compact denial NXDOMAIN
			return false
		}
	}

	return hasRRSIG && hasNSEC && hasNXNAME
}

// CompactDenialNXDOMAIN reports whether negAuthority carries an RFC 9824
// compact denial proving that qname does not exist: an NSEC whose owner is
// qname itself and whose type bitmap is exactly RRSIG, NSEC and NXNAME.
//
// NSEC only. RFC 9824 section 4 defines the NSEC3 form too -- NXNAME as the
// sole entry in the bitmap, under a hashed owner -- and recognising that needs
// the qname hashed under the NSEC3 parameters before the owner can be
// compared. That is not done here: an NSEC3 compact denial validates as the
// no data proof it also is (RFC 5155 section 8.5; ValidateDenial), and is
// cached and served as the NODATA the upstream rcode says it is.
//
// This is a question about the SHAPE of the proof, not its validity, and the
// resolver asks it before validation runs. The rcode an authoritative server
// puts on such a response (NOERROR, unless the query set CO) describes how the
// NSEC reads to a validator without NXNAME support, not what it proves; and
// which name a denial is for has to be known whether or not the proof can be
// validated. ValidateDenial reads the same form from the records that count,
// and when its verdict is Secure, handleNegative caches only the rcode that
// verdict supports; this reading decides what gets cached otherwise.
func CompactDenialNXDOMAIN(qname string, negAuthority []*core.RRset) bool {
	// core.CanonicalizeName, not dns.CanonicalName: the latter rewrites every
	// octet that is not valid UTF-8 into U+FFFD, so two distinct binary labels
	// compare equal -- which here would let an NSEC owned by a DIFFERENT
	// nonexistent name satisfy the owner check and be cached as this name's
	// NXDOMAIN. Same reasoning as rrset_cache.go's map keys.
	qnameCanon := core.CanonicalizeName(qname)
	for _, set := range negAuthority {
		if set == nil || set.RRtype != dns.TypeNSEC {
			continue
		}
		for _, rr := range set.RRs {
			nsec, ok := rr.(*dns.NSEC)
			if !ok || core.CanonicalizeName(nsec.Hdr.Name) != qnameCanon {
				continue
			}
			if isCompactDenialNXDOMAIN(nsec.TypeBitMap) {
				return true
			}
		}
	}
	return false
}
