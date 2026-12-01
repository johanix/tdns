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
	"time"

	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

// RRsetFetcher is a function type for fetching RRsets by querying authoritative servers.
// It takes a context, query name, query type, and a map of authoritative servers,
// and returns the fetched RRset or an error.
type RRsetFetcher func(ctx context.Context, qname string, qtype uint16, servers map[string]*AuthServer) (*core.RRset, error)

// ParentZoneFinder finds the authoritative zone for a given domain name.
// It should check the cache first and only query if necessary.
// Returns the zone name and an error if not found.
type ParentZoneFinder func(name string) (string, error)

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

// validateRRsetWithRRSIG validates a single RRSIG against an RRset.
// Returns:
//   - valid: true if the signature is valid and time-valid
//   - shouldReturnEarly: true if we should return early (signer zone indeterminate or DNSKEY validation indeterminate)
//   - returnState: the state to return if shouldReturnEarly is true
//   - err: error if something went wrong
func (rrcache *RRsetCacheT) validateRRsetWithRRSIG(ctx context.Context, rrset *core.RRset, sig *dns.RRSIG, dkc *DnskeyCacheT, fetcher RRsetFetcher) (valid bool, shouldReturnEarly bool, returnState ValidationState, err error) {
	signer := dns.Fqdn(sig.SignerName)
	keyid := sig.KeyTag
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
		if rrcache.Verbose {
			rrcache.Logger.Printf("ValidateRRset: signer %q cannot hold %s %s (labels=%d); signature rejected",
				signer, rrset.Name, dns.TypeToString[rrset.RRtype], sig.Labels)
		}
		return false, false, ValidationStateBogus, nil
	}
	// A signer above a zone held Secure that holds the RRset did not sign it,
	// whatever state its own zone is held in (RFC 4035 section 5.3.1): the Secure
	// zone signs what it holds. Decided before the signer's state is looked at,
	// which let an RRSIG that merely named a zone held Insecure make a DS
	// Insecure, unverified -- and the child below a secure parent with it, as
	// ValidateDNSKEYs gives a zone its DS's state.
	if rrcache.secureHolderBelow(rrset, signer) {
		if rrcache.Verbose {
			rrcache.Logger.Printf("ValidateRRset: signer %q is above a secure zone holding %s %s; signature rejected",
				signer, rrset.Name, dns.TypeToString[rrset.RRtype])
		}
		return false, false, ValidationStateBogus, nil
	}
	// A signer held Insecure has its parent asked for a DS again once the state
	// has stood for ZoneStateRecheck.
	rrcache.recheckInsecureZone(ctx, signer, fetcher)
	// Check the signer zone's state in ZoneMap. If indeterminate or insecure, we cannot validate.
	if zone, ok := rrcache.ZoneMap.Get(signer); ok {
		switch zone.GetState() {
		case ValidationStateIndeterminate:
			if rrcache.Debug {
				rrcache.Logger.Printf("ValidateRRset: signer zone %q is indeterminate; returning indeterminate state for %s %s", signer, rrset.Name, dns.TypeToString[rrset.RRtype])
			}
			return false, true, ValidationStateIndeterminate, nil
		case ValidationStateInsecure:
			// Unsigned zone - signed RRsets cannot be validated (no chain of trust)
			if rrcache.Verbose {
				rrcache.Logger.Printf("ValidateRRset: signer zone %q is insecure (unsigned); cannot validate signed RRset %s %s", signer, rrset.Name, dns.TypeToString[rrset.RRtype])
			}
			return false, true, ValidationStateInsecure, nil
		}
	}

	dkrr := dkc.Get(signer, keyid)
	if rrcache.Debug {
		rrcache.Logger.Printf("ValidateRRset: TA %q::%d in cache: %+v", signer, keyid, dkrr)
	}
	if dkrr == nil && ctx != nil {
		// Before attempting to fetch, check again if signer zone is indeterminate or insecure
		// (it might have been added to ZoneMap since the initial check)
		if zone, ok := rrcache.ZoneMap.Get(signer); ok {
			switch zone.GetState() {
			case ValidationStateIndeterminate:
				if rrcache.Verbose {
					rrcache.Logger.Printf("ValidateRRset: signer zone %q is indeterminate; skipping DNSKEY fetch and returning indeterminate state for %s %s", signer, rrset.Name, dns.TypeToString[rrset.RRtype])
				}
				return false, true, ValidationStateIndeterminate, nil
			case ValidationStateInsecure:
				// Unsigned zone - cannot fetch DNSKEYs for validation
				if rrcache.Verbose {
					rrcache.Logger.Printf("ValidateRRset: signer zone %q is insecure (unsigned); skipping DNSKEY fetch and returning bogus state for %s %s", signer, rrset.Name, dns.TypeToString[rrset.RRtype])
				}
				return false, true, ValidationStateInsecure, nil
			}
		}
		if rrcache.Verbose {
			rrcache.Logger.Printf("ValidateRRset: signer DNSKEY %q::%d not in cache; attempting to obtain keys", signer, keyid)
		}
		// Attempt to fetch the signer's DNSKEY to populate cache (chain trust
		// evaluated by caller). A forwarded signer zone is fetched without
		// servers (ServersFor). With nothing to ask, the chain is unavailable
		// (below).
		servers, canFetch := rrcache.ServersFor(signer, dns.TypeDNSKEY)
		if rrcache.Debug {
			rrcache.Logger.Printf("ValidateRRset: %d servers to fetch the DNSKEY of %q from (fetch: %v)", len(servers), signer, canFetch)
		}
		if canFetch && fetcher != nil {
			// Final check before issuing query: if signer zone is indeterminate or insecure, don't query
			if zone, ok := rrcache.ZoneMap.Get(signer); ok {
				switch zone.GetState() {
				case ValidationStateIndeterminate:
					if rrcache.Verbose {
						rrcache.Logger.Printf("ValidateRRset: signer zone %q is indeterminate; skipping DNSKEY query and returning indeterminate state for %s %s", signer, rrset.Name, dns.TypeToString[rrset.RRtype])
					}
					return false, true, ValidationStateIndeterminate, nil
				case ValidationStateInsecure:
					// Unsigned zone - cannot query DNSKEYs
					if rrcache.Verbose {
						rrcache.Logger.Printf("ValidateRRset: signer zone %q is insecure (unsigned); skipping DNSKEY query and returning bogus state for %s %s", signer, rrset.Name, dns.TypeToString[rrset.RRtype])
					}
					return false, true, ValidationStateInsecure, nil
				}
			}
			rrcache.DebugLog().Printf("ValidateRRset: issuing a DNS query for DNSKEY RRset from the signer zone %q", signer)
			// Fetch DNSKEYs from the signer zone
			if dkeys, err := fetcher(ctx, signer, dns.TypeDNSKEY, servers); err == nil && dkeys != nil && len(dkeys.RRs) > 0 {
				if rrcache.Debug {
					rrcache.Logger.Printf("ValidateRRset: fetched %d DNSKEY RRs for %q", len(dkeys.RRs), signer)
				}
				// Add fetched keys to cache only after DS-based validation has been performed.
				// Compute min TTL for expiration.
				exp := Now().Add(GetMinTTL(dkeys.RRs))

				// Attempt to validate the fetched DNSKEY RRset using DS before adding to DnskeyCache
				// Only add validated/secure DNSKEYs to DnskeyCache, as it's used for validation of other data
				vstate, err := rrcache.ValidateDNSKEYs(ctx, dkeys, fetcher)
				if err != nil {
					rrcache.Logger.Printf("ValidateRRset: failed validating DNSKEYs for %q: %v", signer, err)
					return false, true, vstate, err
				}
				if vstate == ValidationStateSecure {
					if rrcache.Verbose {
						rrcache.Logger.Printf("ValidateRRset: signer DNSKEY RRset for %q validated; adding keys to DnskeyCache", signer)
					}
					for _, krr := range dkeys.RRs {
						if dk, ok := krr.(*dns.DNSKEY); ok {
							dkc.Set(dns.Fqdn(dk.Hdr.Name), dk.KeyTag(), &CachedDnskeyRRset{
								Name:  dns.Fqdn(dk.Hdr.Name),
								Keyid: dk.KeyTag(),
								State: vstate,
								//Trusted:    true,
								Dnskey:     *dk,
								Expiration: exp,
							})
						}
					}
				} else if vstate == ValidationStateIndeterminate {
					// If signer DNSKEYs are indeterminate, we cannot validate this RRset
					// Update ZoneMap to mark the zone as indeterminate so we don't query again
					zone, ok := rrcache.ZoneMap.Get(signer)
					if !ok {
						zone = &Zone{
							ZoneName: signer,
							State:    ValidationStateIndeterminate,
						}
					}
					if ok {
						zone.SetState(ValidationStateIndeterminate)
					}
					rrcache.ZoneMap.Set(signer, zone)
					if rrcache.Verbose {
						rrcache.Logger.Printf("ValidateRRset: signer zone %q DNSKEYs are indeterminate; marking zone as indeterminate and returning indeterminate state for %s %s", signer, rrset.Name, dns.TypeToString[rrset.RRtype])
					}
					return false, true, ValidationStateIndeterminate, nil
				} else {
					if rrcache.Verbose {
						rrcache.Logger.Printf("ValidateRRset: signer DNSKEY RRset for %q did not validate (vstate: %s); not adding to DnskeyCache", signer, ValidationStateToString[vstate])
					}
				}
			} else if err != nil && rrcache.Verbose {
				rrcache.Logger.Printf("ValidateRRset: failed fetching DNSKEY for %q: %v", signer, err)
			}
		}
		// After attempting to fetch, check again if signer zone became indeterminate or insecure
		// (might have been marked during DNSKEY validation)
		if zone, ok := rrcache.ZoneMap.Get(signer); ok {
			switch zone.GetState() {
			case ValidationStateIndeterminate:
				if rrcache.Verbose {
					rrcache.Logger.Printf("ValidateRRset: signer zone %q is indeterminate (after DNSKEY fetch attempt); returning indeterminate state for %s %s", signer, rrset.Name, dns.TypeToString[rrset.RRtype])
				}
				return false, true, ValidationStateIndeterminate, nil
			case ValidationStateInsecure:
				// Unsigned zone detected after fetch attempt
				if rrcache.Verbose {
					rrcache.Logger.Printf("ValidateRRset: signer zone %q is insecure/unsigned (after DNSKEY fetch attempt); returning insecure state for %s %s", signer, rrset.Name, dns.TypeToString[rrset.RRtype])
				}
				return false, true, ValidationStateInsecure, nil
			}
		}
		dkrr = dkc.Get(signer, keyid)
	}
	// Require a trusted key for a positive validation result
	if dkrr == nil || dkrr.State != ValidationStateSecure {
		if rrcache.Debug {
			if dkrr == nil {
				rrcache.Logger.Printf("ValidateRRset: no DNSKEY in cache for %q::%d", signer, keyid)
			} else {
				rrcache.Logger.Printf("ValidateRRset: DNSKEY present but not secure for %q::%d", signer, keyid)
			}
		}
		// Before continuing, check if signer zone is indeterminate or insecure (might have been added to ZoneMap during DNSKEY fetch)
		if zone, ok := rrcache.ZoneMap.Get(signer); ok {
			switch zone.GetState() {
			case ValidationStateIndeterminate:
				if rrcache.Verbose {
					rrcache.Logger.Printf("ValidateRRset: signer zone %q is indeterminate; returning indeterminate state for %s %s", signer, rrset.Name, dns.TypeToString[rrset.RRtype])
				}
				return false, true, ValidationStateIndeterminate, nil
			case ValidationStateInsecure:
				// Unsigned zone - cannot validate signed RRsets
				if rrcache.Verbose {
					rrcache.Logger.Printf("ValidateRRset: signer zone %q is insecure/unsigned; returning insecure state for %s %s", signer, rrset.Name, dns.TypeToString[rrset.RRtype])
				}
				return false, true, ValidationStateInsecure, nil
			}
		}

		// No usable DNSKEY for this signer — chain unavailable. NOT a sig
		// verification failure: we couldn't even attempt the verify. The
		// outer loop reads this as Indeterminate so a missing chain doesn't
		// get slandered as Bogus.
		return false, false, ValidationStateIndeterminate, nil
	}
	if err := sig.Verify(&dkrr.Dnskey, rrset.RRs); err != nil {
		if rrcache.Verbose {
			rrcache.Logger.Printf("ValidateRRset: signature verify FAILED for %s %s using %s::%d: %v",
				rrset.Name, dns.TypeToString[rrset.RRtype], signer, keyid, err)
		}
		// Real verification failure: had the key, sig didn't verify.
		// Outer loop reads this as Bogus.
		return false, false, ValidationStateBogus, nil
	}
	// Time validity, and the TTL cap below, from one reading of the clock.
	now := Now()
	if WithinValidityPeriod(sig.Inception, sig.Expiration, now.UTC()) {
		if rrcache.Debug {
			rrcache.Logger.Printf("ValidateRRset: signature verify OK and within validity window for %s %s using %s::%d",
				rrset.Name, dns.TypeToString[rrset.RRtype], signer, keyid)
		}
		if rrcache.Debug {
			rrcache.Logger.Printf("ValidateRRset: SUCCESS")
		}
		// If this is a DS RRset we now know that the zone is a secure zone.
		if rrset.RRtype == dns.TypeDS {
			zone, ok := rrcache.ZoneMap.Get(rrset.Name)
			if !ok {
				zone = &Zone{
					ZoneName: rrset.Name,
					State:    ValidationStateIndeterminate,
				}
			}
			zone.SetState(ValidationStateSecure)
			rrcache.ZoneMap.Set(rrset.Name, zone)
		}
		// cap ttl to the signature expiration
		ttl := signatureTTLCap(sig.Expiration, now)
		if ttl < GetMinTTL(rrset.RRs) {
			for _, rr := range rrset.RRs {
				rr.Header().Ttl = uint32(ttl / time.Second)
			}
		}
		return true, false, ValidationStateNone, nil
	}
	if rrcache.Verbose {
		rrcache.Logger.Printf("ValidateRRset: signature time INVALID for %s %s using %s::%d (inc=%d exp=%d now=%d)",
			rrset.Name, dns.TypeToString[rrset.RRtype], signer, keyid, sig.Inception, sig.Expiration, now.UTC().Unix())
	}
	// Signature inception/expiration window is invalid (premature or
	// expired). The crypto verified, but the sig is not currently
	// usable — that is a real Bogus condition, not a chain gap.
	return false, false, ValidationStateBogus, nil
}

// ValidateRRset attempts to validate the provided RRset using DNSKEYs present in the DnskeyCache.
// If a required signer key is missing, it will query for the signer's DNSKEY via the recursive
// engine and retry using keys from the cache. Only keys marked as ValidateionStateSecure are accepted for
// successful validation. Returns ValidationStateSecure if at least one signature validates and is time-valid.
func (rrcache *RRsetCacheT) ValidateRRset(ctx context.Context, rrset *core.RRset, fetcher RRsetFetcher) (ValidationState, error) {
	return rrcache.ValidateRRsetWithParentZone(ctx, rrset, fetcher, nil)
}

// ValidateRRsetWithParentZone validates an RRset.
// If the RRset is already cached with a validation state, that state is returned without re-validating.
//
// parentZoneFinder is ignored. It named the zone of an RRset with no RRSIGs, and
// for data at a zone apex it named the zone above, its SOA lookup starting one
// label up; the ZoneMap entry closest to the owner names that zone now
// (unsignedRRsetState).
func (rrcache *RRsetCacheT) ValidateRRsetWithParentZone(ctx context.Context, rrset *core.RRset, fetcher RRsetFetcher, parentZoneFinder ParentZoneFinder) (ValidationState, error) {
	if rrcache == nil {
		return ValidationStateNone, fmt.Errorf("rrcache is nil; nothing to validate")
	}
	if rrset == nil {
		rrcache.Logger.Printf("ValidateRRset: rrset is nil; nothing to validate")
		return ValidationStateNone, fmt.Errorf("rrset is nil; nothing to validate")
	}

	// An RRset synthesized from a wildcard is judged with the proof kept on
	// its cache entry (wildcard_answer.go).
	if rrset.RRtype != dns.TypeDNSKEY && hasExpansionSignature(rrset) {
		return rrcache.validateWithKeptProof(ctx, rrset, fetcher)
	}

	if state, ok := rrcache.reusableVerdict(rrset); ok {
		return state, nil
	}

	dkc := rrcache.DnskeyCache

	if rrcache.Debug {
		rrsetStr := rrset.String(rrcache.LineWidth)
		rrcache.Logger.Printf("ValidateRRset: start: rrset:")
		rrcache.Logger.Printf("%s", rrsetStr)
	}

	rrcache.DebugLog().Printf("ValidateRRset: start: owner=%q type=%s sigs=%d rrs=%d",
		rrset.Name, dns.TypeToString[rrset.RRtype], len(rrset.RRSIGs), len(rrset.RRs))

	// Early check, for an unsigned RRset: if the zone it belongs to is
	// insecure, so is the RRset. For a DS that zone is the parent's.
	//
	// A signed RRset is judged by its signer instead, in
	// validateRRsetWithRRSIG. Owner and signer differ at a zone cut, where the
	// parent's DS and NSEC carry the child's name but are the parent's data,
	// signed with the parent's key. Judged by the owner, a child held Insecure
	// had a new DS reported Insecure without the parent's signature being
	// looked at, so the child could never become Secure; and the parent's NSEC
	// proving there was no DS came back Insecure, which a denial from a secure
	// parent turns into Bogus (#636).
	if len(rrset.RRSIGs) == 0 {
		zoneName := dns.Fqdn(rrset.Name)
		if rrset.RRtype == dns.TypeDS {
			zoneName = parentOf(zoneName)
		}
		if zone, ok := rrcache.ZoneMap.Get(zoneName); ok && zone.GetState() == ValidationStateInsecure {
			if rrcache.Verbose {
				rrcache.Logger.Printf("ValidateRRset: zone %q is insecure (unsigned); returning insecure state for %s %s", zoneName, rrset.Name, dns.TypeToString[rrset.RRtype])
			}
			return ValidationStateInsecure, nil
		}
	}

	// Special-case DNSKEY RRset validation: must anchor via DS and the specific KSK
	if rrset.RRtype == dns.TypeDNSKEY {
		if rrcache.Debug {
			rrcache.Logger.Printf("ValidateRRset: validating %s DNSKEY RRset; handing over to ValidateDNSKEYs", rrset.Name)
		}
		// ValidateDNSKEYs will add keys to DnskeyCache upon successful validation
		return rrcache.ValidateDNSKEYs(ctx, rrset, fetcher)
	}
	if len(rrset.RRSIGs) == 0 {
		if rrcache.Debug {
			rrcache.Logger.Printf("ValidateRRset: no RRSIGs present for %s %s", rrset.Name, dns.TypeToString[rrset.RRtype])
		}
		return rrcache.unsignedRRsetState(ctx, rrset, fetcher), nil
	}

	state, _, err := rrcache.validateSignatures(ctx, rrset, rrset.RRSIGs, dkc, fetcher)
	return state, err
}

// reusableVerdict returns the verdict cached for rrset, when the entry holds
// the same RRs and RRSIGs, has not expired, and its verdict can be reused.
func (rrcache *RRsetCacheT) reusableVerdict(rrset *core.RRset) (ValidationState, bool) {
	// Check cache first - if we already have this RRset validated and it hasn't changed or expired, reuse the validation state.
	// Note: the ValidationState enum starts at iota+1, so the zero value
	// (Go-default-initialised) is 0, NOT ValidationStateNone (=1). A cached
	// entry written without an explicit State field has State==0 and must be
	// treated as "not validated yet", not as a usable cached verdict.
	//
	// Indeterminate is not reused either. It records that the chain could not be
	// followed when the entry was made -- a DNSKEY fetch that timed out, an
	// anchor not loaded yet -- and reusing it turned a moment's gap into the
	// verdict for the rest of the entry's lifetime.
	cached := rrcache.Get(rrset.Name, rrset.RRtype)
	if cached != nil && cached.State > ValidationStateNone && cached.State != ValidationStateIndeterminate {
		// Get() already checks expiration and returns nil if expired, so if cached is not nil, it's not expired
		// But we double-check expiration to be explicit about the semantics
		if cached.Expiration.Before(Now()) {
			if rrcache.Verbose {
				rrcache.Logger.Printf("ValidateRRset: cached RRset for %s %s has expired, re-validating", rrset.Name, dns.TypeToString[rrset.RRtype])
			}
			// Fall through to re-validate
		} else if cached.RRset != nil {
			// Check if the RRset content has changed by comparing RRs and RRSIGs
			// Use RRsetDiffer for RRs (it skips RRSIGs, which is what we want for data comparison)
			// Then separately compare RRSIGs
			rrsetDiffer, _, _ := cached.RRset.RRsetDiffer(rrset, rrcache.DebugLog(), false, false)
			// XXX: Should we really care about comparing RRSIGs? Or perhaps only compare inception?
			rrsigDiffer := cached.RRset.RRSIGsDiffer(rrset)

			if !rrsetDiffer && !rrsigDiffer {
				// RRset hasn't changed and hasn't expired - reuse cached validation state
				if rrcache.Debug {
					rrcache.Logger.Printf("ValidateRRset: using cached validation state %s for %s %s (RRset unchanged, not expired)", ValidationStateToString[cached.State], rrset.Name, dns.TypeToString[rrset.RRtype])
				}
				return cached.State, true
			} else {
				if rrcache.Debug {
					rrcache.Logger.Printf("ValidateRRset: cached RRset for %s %s has changed (RRs differ: %v, RRSIGs differ: %v), re-validating", rrset.Name, dns.TypeToString[rrset.RRtype], rrsetDiffer, rrsigDiffer)
				}
				// Fall through to re-validate
			}
		} else {
			// Cached RRset is nil - fall through to validate
			if rrcache.Debug {
				rrcache.Logger.Printf("ValidateRRset: cached entry for %s %s has no RRset, re-validating", rrset.Name, dns.TypeToString[rrset.RRtype])
			}
		}
	}

	return ValidationStateNone, false
}

// validateSignatures tries sigs, in order, on rrset. It returns Secure, and
// the signature, at the first that validates and is time-valid; otherwise the
// verdict the failures add up to.
func (rrcache *RRsetCacheT) validateSignatures(ctx context.Context, rrset *core.RRset, sigs []dns.RR, dkc *DnskeyCacheT, fetcher RRsetFetcher) (ValidationState, *dns.RRSIG, error) {
	// Track the failure category across all RRSIGs. The inner function
	// returns ValidationStateBogus when a sig actually failed verification
	// or its validity window is invalid, and ValidationStateIndeterminate
	// when the chain to the signer's DNSKEY is unavailable (no real
	// verify happened). Bogus wins over Indeterminate so a single real
	// failure is reported truthfully even if other sigs couldn't be
	// attempted.
	sawSigFail := false  // at least one sig actually failed verification
	sawChainGap := false // at least one sig couldn't be attempted at all
	for _, rr := range sigs {
		sig, ok := rr.(*dns.RRSIG)
		if !ok {
			if rrcache.Debug {
				rrcache.Logger.Printf("ValidateRRset: skipping non-RRSIG in RRSIGs slice: %T", rr)
			}
			continue
		}
		valid, shouldReturnEarly, returnState, err := rrcache.validateRRsetWithRRSIG(ctx, rrset, sig, dkc, fetcher)
		if err != nil {
			return returnState, nil, err
		}
		if shouldReturnEarly {
			return returnState, nil, nil
		}
		if valid {
			return ValidationStateSecure, sig, nil
		}
		switch returnState {
		case ValidationStateBogus:
			sawSigFail = true
		case ValidationStateIndeterminate:
			sawChainGap = true
		}
	}
	if rrcache.Verbose {
		rrcache.Logger.Printf("ValidateRRset: no acceptable signature validated for %s %s (sawSigFail=%v sawChainGap=%v)",
			rrset.Name, dns.TypeToString[rrset.RRtype], sawSigFail, sawChainGap)
	}
	// Pick the verdict by precedence:
	//   - sigFail wins: at least one sig had keys and failed → Bogus.
	//   - chainGap only: every sig couldn't be attempted → Indeterminate.
	//   - neither (no sigs at all, or all returned an unexpected state):
	//     default to Bogus, matching the prior conservative behaviour.
	if sawSigFail {
		return ValidationStateBogus, nil, nil
	}
	if sawChainGap {
		return ValidationStateIndeterminate, nil, nil
	}
	return ValidationStateBogus, nil, nil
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
	if rrset == nil || ds == nil {
		return false, nil
	}
	name := dns.Fqdn(signerName)
	keyid := ds.KeyTag

	// Find the DNSKEY that matches this DS record
	var candidateKey *dns.DNSKEY
	for _, krr := range rrset.RRs {
		dk, ok := krr.(*dns.DNSKEY)
		if !ok {
			continue
		}
		// RFC 4035 section 5.2: key tag and algorithm, then the digest. The
		// digest covers the key's algorithm field but not the DS's, so a DS
		// naming another algorithm would otherwise still match the key.
		if dk.KeyTag() != keyid || dk.Algorithm != ds.Algorithm {
			continue
		}
		// A DS refers to a zone key (RFC 4034 section 5.2): the Zone Key flag,
		// 256. The SEP flag (1) is only a hint, and is not checked.
		if dk.Flags&dns.ZONE == 0 {
			continue
		}
		// Check that DS digest matches this DNSKEY
		comp := dk.ToDS(ds.DigestType)
		// Use constant-time comparison to prevent timing side-channel attacks
		if comp == nil || subtle.ConstantTimeCompare([]byte(strings.ToLower(comp.Digest)), []byte(strings.ToLower(ds.Digest))) != 1 {
			continue
		}
		candidateKey = dk
		break
	}
	if candidateKey == nil {
		if verbose {
			lg.Printf("validateDNSKEYRRsetUsingDS: no DNSKEY with keytag=%d and matching DS digest at %s", keyid, name)
		}
		return false, nil
	}

	// Validate DNSKEY RRset signature using candidateKey
	valid, _ := ValidateDNSKEYRRsetSignatureWithLogger(lg, rrset, keyid, name, candidateKey, verbose)
	if !valid {
		return false, candidateKey
	}

	return true, candidateKey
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
	if rrset == nil || dnskey == nil {
		return false, nil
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
		return false, nil
	}

	// Verify the DNSKEY RRset signature
	if err := sigForKey.Verify(dnskey, rrset.RRs); err != nil {
		if verbose {
			lg.Printf("validateDNSKEYRRsetSignature: signature verify FAILED for %s with keytag=%d: %v", name, keyid, err)
		}
		return false, sigForKey
	}

	// Check time validity, and cap the TTL below, from one reading of the
	// clock.
	now := Now()
	if !WithinValidityPeriod(sigForKey.Inception, sigForKey.Expiration, now.UTC()) {
		if verbose {
			lg.Printf("validateDNSKEYRRsetSignature: signature time INVALID for %s with keytag=%d (inc=%d exp=%d now=%d)",
				name, keyid, sigForKey.Inception, sigForKey.Expiration, now.UTC().Unix())
		}
		return false, sigForKey
	}

	// Cap TTL to signature expiration
	minTTL := GetMinTTL(rrset.RRs)
	expttl := signatureTTLCap(sigForKey.Expiration, now)
	if expttl < minTTL {
		if len(rrset.RRs) > 0 {
			expttlSeconds := uint32(expttl / time.Second)
			for _, krr := range rrset.RRs {
				krr.Header().Ttl = expttlSeconds
			}
		}
	}

	if verbose {
		lg.Printf("validateDNSKEYRRsetSignature: SUCCESS for %s with keytag=%d", name, keyid)
	}
	return true, sigForKey
}

// ValidateDNSKEYs validates a DNSKEY RRset using DS from the parent and the specific KSK named in the RRSIG.
// Steps:
// 1) Identify signer (apex) and key tag from an RRSIG covering DNSKEY.
// 2) Find the matching DNSKEY in the RRset (should be KSK).
// 3) Ensure a validated DS RRset for this apex exists in the cache.
// 4) Match the DNSKEY against any DS digest present.
// 5) Verify the DNSKEY RRset RRSIG with the matched DNSKEY and time window.
func (rrcache *RRsetCacheT) ValidateDNSKEYs(ctx context.Context, rrset *core.RRset, fetcher RRsetFetcher) (ValidationState, error) {
	if rrcache == nil {
		return ValidationStateNone, fmt.Errorf("rrcache is nil")
	}

	if rrset == nil {
		rrcache.Logger.Printf("ValidateDNSKEYs: rrset is nil; nothing to validate")
		return ValidationStateNone, fmt.Errorf("rrset is nil; nothing to validate")
	}

	if rrcache.Debug {
		rrsetStr := rrset.String(rrcache.LineWidth)
		rrcache.Logger.Printf("ValidateDNSKEYs: start: rrset:")
		rrcache.Logger.Printf("%s", rrsetStr)
	}

	dkc := rrcache.DnskeyCache
	name := dns.Fqdn(rrset.Name)
	if rrcache.Verbose {
		rrcache.Logger.Printf("ValidateDNSKEYs: start: owner=%q rrs=%d sigs=%d", name, len(rrset.RRs), len(rrset.RRSIGs))
	}

	var zstate ValidationState

	// Check if zone is in ZoneMap and return early for cases not requiring further validation
	if len(rrset.RRSIGs) > 0 {
		rrcache.recheckInsecureZone(ctx, name, fetcher)
	}
	if zone, ok := rrcache.ZoneMap.Get(name); ok {
		zstate = zone.GetState()
		switch zstate {
		case ValidationStateIndeterminate, ValidationStateInsecure:
			if rrcache.Verbose {
				rrcache.Logger.Printf("ValidateDNSKEYs: zone %q is %s; returning %s state", name, ValidationStateToString[zstate], ValidationStateToString[zstate])
			}
			return zstate, nil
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
	if len(taKeys) > 0 && rrcache.validateWithTrustAnchorKeys(rrset, name, taKeys) {
		return ValidationStateSecure, nil
	}

	// OPTIMIZATION: Check for cached DS first (common case)
	// For root, there is no DS by definition, so skip this check
	var dsRRs *CachedRRset
	if name != "." {
		// A zone with a DS trust anchor has the anchor's DS, whatever its
		// parent says: an island of security usually has no DS there at all,
		// and asking for one proved the anchor's zone an insecure delegation
		// once the seeded copy had expired.
		dsRRs = rrcache.trustAnchorDSRRset(name)
		if dsRRs == nil {
			dsRRs = rrcache.Get(name, dns.TypeDS)
		}
		if dsRRs == nil {
			// Backfill: the DS for this zone is not cached, so the chain of
			// trust cannot be anchored yet. Fetch and validate it on demand
			// (mirroring the DNSKEY on-demand fetch a few lines above) instead
			// of giving up with Indeterminate. This is what lets a cold
			// resolution of a signed child's data validate without a prior
			// explicit DS query — a secure delegation is never conveyed to us
			// as a referral when the same server is authoritative for both
			// parent and child, so the DS must be fetched explicitly here.
			dsRRs = rrcache.backfillDS(ctx, name, fetcher)
		}
		// A denial of the DS that proves an insecure delegation (RFC 4035
		// section 5.2) makes the zone Insecure, and its data is answered without
		// AD. This is decided before the denial's own state is given to the
		// zone below: a proof in a denial that validated Indeterminate or,
		// through an NSEC3 Opt-Out span, Insecure, still counts once its
		// records validate (denialEvidence).
		switch rrcache.dsCacheEvidence(ctx, name, dsRRs, fetcher) {
		case evidenceInsecureCut:
			rrcache.markZoneInsecure(name)
			if rrcache.Verbose {
				rrcache.Logger.Printf("ValidateDNSKEYs: the parent proves %q an insecure delegation; returning insecure", name)
			}
			return ValidationStateInsecure, nil
		case evidenceUnjudged:
			// A proof that cannot be judged -- NSEC3 over the iteration
			// limit -- leaves the zone Indeterminate, as belowSecureZone and
			// ReferralChildState have it. The denial itself validates Insecure
			// (RFC 9276), which the zone must not take from it below.
			zone, ok := rrcache.ZoneMap.Get(name)
			if !ok {
				zone = &Zone{ZoneName: name}
			}
			zone.SetState(ValidationStateIndeterminate)
			rrcache.ZoneMap.Set(name, zone)
			if rrcache.Verbose {
				rrcache.Logger.Printf("ValidateDNSKEYs: the parent's proof about %q cannot be judged; returning indeterminate", name)
			}
			return ValidationStateIndeterminate, nil
		}
		// If DS exists but is not secure, we cannot validate DNSKEYs
		if dsRRs != nil && dsRRs.State != ValidationStateSecure {
			// Mark zone with same state as DS and return
			zone, ok := rrcache.ZoneMap.Get(name)
			if !ok {
				zone = &Zone{
					ZoneName: name,
					State:    dsRRs.State,
				}
				rrcache.ZoneMap.Set(name, zone)
			} else {
				zone.SetState(dsRRs.State)
				rrcache.ZoneMap.Set(name, zone)
			}
			if rrcache.Verbose {
				rrcache.Logger.Printf("ValidateDNSKEYs: DS for %q is %s; cannot validate DNSKEYs, returning %s", name, ValidationStateToString[dsRRs.State], ValidationStateToString[dsRRs.State])
			}
			return dsRRs.State, nil
		}
	}

	// If DS exists and is secure, use it directly (fast path).
	// Only actual DS records count: a Secure denial's SOA/NSEC RRs must not
	// be treated as a DS RRset (that path used to fall through to EDE 9).
	dsRecs := actualDSRecords(dsRRs)
	if dsRRs != nil && len(dsRecs) > 0 && dsRRs.State == ValidationStateSecure {
		// Use DS-based validation (common case)
		for _, ds := range dsRecs {
			valid, _ := ValidateDNSKEYRRsetUsingDSWithLogger(rrcache.Logger, rrset, ds, name, rrcache.Verbose)
			if !valid {
				continue
			}
			// Add all DNSKEYs from the validated RRset to DnskeyCache
			minTTL := GetMinTTL(rrset.RRs)
			exp := Now().Add(minTTL)
			for _, krr := range rrset.RRs {
				if dk, ok := krr.(*dns.DNSKEY); ok {
					dkc.Set(dns.Fqdn(dk.Hdr.Name), dk.KeyTag(), &CachedDnskeyRRset{
						Name:  dns.Fqdn(dk.Hdr.Name),
						Keyid: dk.KeyTag(),
						State: ValidationStateSecure,
						// Trusted:    true,
						Dnskey:     *dk,
						Expiration: exp,
					})
				}
			}
			if rrcache.Verbose {
				rrcache.Logger.Printf("ValidateDNSKEYs: added %d DNSKEYs to DnskeyCache for %q", len(rrset.RRs), name)
			}
			return ValidationStateSecure, nil
		}
		if rrcache.Verbose {
			rrcache.Logger.Printf("ValidateDNSKEYs: no DS-backed DNSKEY/RRSIG combination validated for %s", name)
		}
		// Store the DNSKEY RRset as bogus with EDE code 9 (DNSKEY Missing/No DNSKEY matches DS)
		// This ensures that dependent RRsets can retrieve the EDE info via lookupDnskeyEDE
		edeText := fmt.Sprintf("No DNSKEY matches DS RRs of %s", name)
		rrcache.MarkRRsetBogus(name, dns.TypeDNSKEY, rrset, true)
		// Update the cached entry with the specific EDE code and text
		if cached := rrcache.Get(name, dns.TypeDNSKEY); cached != nil {
			cached.EDECode = 9 // RFC 8914: DNSKEY Missing
			cached.EDEText = edeText
			rrcache.Set(name, dns.TypeDNSKEY, cached)
		}
		return ValidationStateBogus, nil
	}

	// No cached DS or DS not secure - check for TA initialization alternatives
	// Check for trust anchor DNSKEYs (taKeys, above) and seeded DS records
	var seededDSs []*CachedRRset

	// Check for seeded DS RRset (indicates DS-based TA initialization).
	// A Secure denial of DS is not a seeded DS; actualDSRecords keeps it out.
	// The seeded copy expires and is flushed; the anchor itself is used then.
	if dsRRs == nil || dsRRs.State != ValidationStateSecure {
		if seededDS := rrcache.Get(name, dns.TypeDS); seededDS != nil && seededDS.State == ValidationStateSecure && len(actualDSRecords(seededDS)) > 0 {
			seededDSs = append(seededDSs, seededDS)
		} else if anchor := rrcache.trustAnchorDSRRset(name); anchor != nil {
			seededDSs = append(seededDSs, anchor)
		}
	}

	// A DNSKEY trust anchor was tried before the DS. Without a seeded DS to
	// try, the keys are Bogus. With one, it is tried below: after the root
	// rolls its KSK to a key its DS anchor names, the key that start-up
	// promoted from that anchor no longer signs.
	if len(taKeys) > 0 && len(seededDSs) == 0 {
		// none of the TA keys validated, return bogus
		// Store the DNSKEY RRset as bogus with EDE code 9 (DNSKEY Missing/No DNSKEY matches DS)
		// This ensures that dependent RRsets can retrieve the EDE info via lookupDnskeyEDE
		edeText := fmt.Sprintf("No DNSKEY matches DS RRs of %s", name)
		rrcache.MarkRRsetBogus(name, dns.TypeDNSKEY, rrset, true)
		// Update the cached entry with the specific EDE code and text
		if cached := rrcache.Get(name, dns.TypeDNSKEY); cached != nil {
			cached.EDECode = 9 // RFC 8914: DNSKEY Missing
			cached.EDEText = edeText
			rrcache.Set(name, dns.TypeDNSKEY, cached)
		}
		return ValidationStateBogus, nil
	}

	// If we get here then there is no secure DS to validate against, so existence of seeded DS are the last hope
	// If we have seeded DS records, try those
	if len(seededDSs) > 0 {
		if rrcache.Verbose {
			rrcache.Logger.Printf("ValidateDNSKEYs: no DS RRset for %q but has %d seeded DS", name, len(seededDSs))
		}
		// If we're in TA initialization with seeded DS records, validate using those
		// Validate against seeded DS records
		for _, seededDS := range seededDSs {
			if seededDS.RRset == nil || len(seededDS.RRset.RRs) == 0 {
				continue
			}
			for _, rr := range seededDS.RRset.RRs {
				ds, ok := rr.(*dns.DS)
				if !ok {
					continue
				}
				valid, _ := ValidateDNSKEYRRsetUsingDSWithLogger(rrcache.Logger, rrset, ds, name, rrcache.Verbose)
				if !valid {
					continue
				}
				// Add all DNSKEYs from the validated RRset to DnskeyCache
				minTTL := GetMinTTL(rrset.RRs)
				exp := Now().Add(minTTL)
				for _, krr := range rrset.RRs {
					if dk, ok := krr.(*dns.DNSKEY); ok {
						dkc.Set(dns.Fqdn(dk.Hdr.Name), dk.KeyTag(), &CachedDnskeyRRset{
							Name:  dns.Fqdn(dk.Hdr.Name),
							Keyid: dk.KeyTag(),
							State: ValidationStateSecure,
							// Trusted:    true,
							Dnskey:     *dk,
							Expiration: exp,
						})
					}
				}
				if rrcache.Verbose {
					rrcache.Logger.Printf("ValidateDNSKEYs: added %d DNSKEYs to DnskeyCache for %q (validated against seeded DS)", len(rrset.RRs), name)
				}
				return ValidationStateSecure, nil
			}
		}
		// None of the seeded DS records validated
		if rrcache.Verbose {
			rrcache.Logger.Printf("ValidateDNSKEYs: no DNSKEY/RRSIG combination validated against seeded DS for %s", name)
		}
		// Store the DNSKEY RRset as bogus with EDE code 9 (DNSKEY Missing/No DNSKEY matches DS)
		// This ensures that dependent RRsets can retrieve the EDE info via lookupDnskeyEDE
		edeText := fmt.Sprintf("No DNSKEY matches DS RRs of %s", name)
		rrcache.MarkRRsetBogus(name, dns.TypeDNSKEY, rrset, true)
		// Update the cached entry with the specific EDE code and text
		if cached := rrcache.Get(name, dns.TypeDNSKEY); cached != nil {
			cached.EDECode = 9 // RFC 8914: DNSKEY Missing
			cached.EDEText = edeText
			rrcache.Set(name, dns.TypeDNSKEY, cached)
		}
		return ValidationStateBogus, nil
	}

	// No DS, no TA keys, no seededDSs - cannot validate
	if rrcache.Verbose {
		if name == "." {
			rrcache.Logger.Printf("ValidateDNSKEYs: root zone (no public DS by definition, no trust anchors found)")
		} else {
			rrcache.Logger.Printf("ValidateDNSKEYs: no DS RRset for %q and no trust anchors found", name)
		}
	}
	return ValidationStateIndeterminate, nil
}

// trustAnchorKeys returns the DNSKEY trust anchors held for zone.
func (rrcache *RRsetCacheT) trustAnchorKeys(zone string) []*CachedDnskeyRRset {
	if rrcache.DnskeyCache == nil {
		return nil
	}
	var keys []*CachedDnskeyRRset
	for item := range rrcache.DnskeyCache.Map.IterBuffered() {
		if core.EqualNames(item.Val.Name, zone) && item.Val.TrustAnchor && item.Val.State == ValidationStateSecure {
			keys = append(keys, &item.Val)
		}
	}
	return keys
}

// validateWithTrustAnchorKeys validates the DNSKEY RRset of zone with one of
// its trust anchor keys, and on success adds every key in it to the
// DnskeyCache as Secure, keeping the trust anchor flag of those that have it.
func (rrcache *RRsetCacheT) validateWithTrustAnchorKeys(rrset *core.RRset, zone string, taKeys []*CachedDnskeyRRset) bool {
	dkc := rrcache.DnskeyCache
	for _, taKey := range taKeys {
		if valid, _ := ValidateDNSKEYRRsetSignatureWithLogger(rrcache.Logger, rrset, taKey.Keyid, zone, &taKey.Dnskey, rrcache.Verbose); !valid {
			continue
		}
		exp := Now().Add(GetMinTTL(rrset.RRs))
		for _, krr := range rrset.RRs {
			dk, ok := krr.(*dns.DNSKEY)
			if !ok {
				continue
			}
			keyid := dk.KeyTag()
			trustAnchor := false
			if existing := dkc.Get(zone, keyid); existing != nil {
				trustAnchor = existing.TrustAnchor
			}
			dkc.Set(dns.Fqdn(dk.Hdr.Name), keyid, &CachedDnskeyRRset{
				Name:        dns.Fqdn(dk.Hdr.Name),
				Keyid:       keyid,
				State:       ValidationStateSecure,
				TrustAnchor: trustAnchor,
				Dnskey:      *dk,
				Expiration:  exp,
			})
		}
		if rrcache.Verbose {
			rrcache.Logger.Printf("ValidateDNSKEYs: added %d DNSKEYs to DnskeyCache for %q", len(rrset.RRs), zone)
		}
		return true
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
func (rrcache *RRsetCacheT) dsCacheEvidence(ctx context.Context, name string, dsRRs *CachedRRset, fetcher RRsetFetcher) cutEvidence {
	if dsRRs == nil {
		return evidenceNone
	}
	switch dsRRs.Context {
	case ContextNoErrNoAns, ContextNXDOMAIN:
		return rrcache.denialEvidence(ctx, name, dsRRs, fetcher)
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
func (rrcache *RRsetCacheT) backfillDS(ctx context.Context, name string, fetcher RRsetFetcher) *CachedRRset {
	if fetcher == nil || name == "." {
		return nil
	}
	// A DS lives in the PARENT zone, so it must be fetched from the parent's
	// servers. Asking FindClosestKnownZone(name) returns the servers for `name`
	// itself, which are authoritative for the child and not for the DS -- they
	// answer REFUSED, entirely correctly. That refusal was then booked as a
	// lame delegation, putting the (addr, transport) into a zone backoff, after
	// which prioritizeServers had nothing left to offer and every subsequent
	// query for the zone failed without a single auth-server attempt.
	// ServersFor asks for the parent's servers (FindClosestKnownZoneFor), or
	// none for a forwarded DS.
	servers, ok := rrcache.ServersFor(name, dns.TypeDS)
	if !ok {
		if rrcache.Verbose {
			rrcache.Logger.Printf("backfillDS: no servers to ask for the DS of %q", name)
		}
		return nil
	}
	fetched, err := fetcher(ctx, name, dns.TypeDS, servers)
	if err != nil || fetched == nil || len(fetched.RRs) == 0 {
		// No DS: a denial, which the fetch has cached, or no answer at all.
		if rrcache.Verbose {
			rrcache.Logger.Printf("backfillDS: no DS obtained for %q (err=%v)", name, err)
		}
		return rrcache.Get(name, dns.TypeDS)
	}
	// Validate the fetched DS against the parent's DNSKEY (recurses up-tree).
	// This also marks the zone Secure in ZoneMap on success (see ValidateRRset's
	// DS special-case).
	vstate, err := rrcache.ValidateRRset(ctx, fetched, fetcher)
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
		Expiration: Now().Add(GetMinTTL(fetched.RRs)),
	}
	rrcache.Set(name, dns.TypeDS, entry)
	if rrcache.Verbose {
		rrcache.Logger.Printf("backfillDS: fetched+validated DS for %q (state=%s)", name, ValidationStateToString[vstate])
	}
	return entry
}

// DenialVerdict is what ValidateDenial makes of a negative answer: its
// validation state, the rcode it proves, and an EDE to serve beside it.
type DenialVerdict struct {
	State   ValidationState
	Rcode   uint8
	EDECode uint16 // 27 when an NSEC3 proof needs records over the iteration limit
	EDEText string
}

// ValidateNegativeResponse is ValidateDenial without the EDE.
func (rrcache *RRsetCacheT) ValidateNegativeResponse(ctx context.Context, qname string, qtype uint16, rcode uint8,
	negAuthority []*core.RRset, fetcher RRsetFetcher) (ValidationState, uint8, error) {
	v, err := rrcache.ValidateDenial(ctx, qname, qtype, rcode, negAuthority, fetcher)
	return v.State, v.Rcode, err
}

// ValidateDenial validates a negative answer for qname and qtype with rcode,
// from its authority section grouped into RRsets.
//
// The SOA names the zone that denies. Every signed RRset must validate, and
// only that zone's own records that validate Secure, with its signatures,
// prove anything: an NSEC proof (RFC 4035 section 5.4, RFC 9824), or an NSEC3
// proof (RFC 5155 section 8; nsec3.go). A signed denial with none is Bogus.
// An NSEC3 proof through an Opt-Out span is Insecure (section 9.2), and so is
// one that needs records over the iteration limit, with EDE 27 (RFC 9276). A
// denial with no signatures, or with records from a zone held Insecure, is
// judged by what the resolver knows of its zone (unsignedDenialState).
func (rrcache *RRsetCacheT) ValidateDenial(ctx context.Context, qname string, qtype uint16, rcode uint8,
	negAuthority []*core.RRset, fetcher RRsetFetcher) (DenialVerdict, error) {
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
	var (
		soarrset      *core.RRset
		hasSignatures bool
		nsecs         []*dns.NSEC
		nsec3Present  bool
	)
	for _, set := range negAuthority {
		if set == nil {
			continue
		}
		if set.RRtype == dns.TypeSOA && soarrset == nil {
			soarrset = set
		}
		if len(set.RRSIGs) > 0 {
			hasSignatures = true
		}
		switch set.RRtype {
		case dns.TypeNSEC:
			for _, rr := range set.RRs {
				if nsec, ok := rr.(*dns.NSEC); ok {
					nsecs = append(nsecs, nsec)
				}
			}
		case dns.TypeNSEC3:
			nsec3Present = true
		}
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
	// is a stripped one (unsignedDenialState).
	if !hasSignatures {
		return DenialVerdict{State: rrcache.unsignedDenialState(ctx, zoneName, qnameCanon, qtype, fetcher), Rcode: rcode}, nil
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
	var provenNsecs []*dns.NSEC
	var provenNsec3s []*dns.NSEC3
	provenNsec3 := false
	sawInsecure := false
	for _, set := range negAuthority {
		if set == nil {
			continue
		}
		if len(set.RRSIGs) == 0 {
			continue
		}
		nsecCounts, nsec3Counts := false, false
		if (set.RRtype == dns.TypeNSEC || set.RRtype == dns.TypeNSEC3) && proofOwnedIn(set, zoneName) {
			if zs := signedBy(set, zoneName); zs != nil {
				set = zs
				nsecCounts = set.RRtype == dns.TypeNSEC
				nsec3Counts = set.RRtype == dns.TypeNSEC3
			}
		}
		vstate, err := rrcache.ValidateRRset(ctx, set, fetcher)
		if err != nil {
			return DenialVerdict{State: vstate, Rcode: rcode}, err
		}
		// The Auth section has a set of RRsets that prove non-existence. Each RRset must validate for the proof to be valid
		switch vstate {
		case ValidationStateBogus, ValidationStateIndeterminate:
			return DenialVerdict{State: vstate, Rcode: rcode}, fmt.Errorf("negative authority RRset for %s is bogus or indeterminate", qname)
		case ValidationStateSecure:
		default:
			sawInsecure = true
			continue
		}
		switch set.RRtype {
		case dns.TypeNSEC:
			if !nsecCounts {
				continue
			}
			for _, rr := range set.RRs {
				if nsec, ok := rr.(*dns.NSEC); ok {
					provenNsecs = append(provenNsecs, nsec)
				}
			}
		case dns.TypeNSEC3:
			if !nsec3Counts {
				continue
			}
			provenNsec3 = true
			for _, rr := range set.RRs {
				if n, ok := rr.(*dns.NSEC3); ok {
					provenNsec3s = append(provenNsec3s, n)
				}
			}
		}
	}
	if sawInsecure {
		return DenialVerdict{State: rrcache.unsignedDenialState(ctx, zoneName, qnameCanon, qtype, fetcher), Rcode: rcode}, nil
	}
	nsecs, nsec3Present = provenNsecs, provenNsec3

	// The reading of the records that validated Secure (ProveDenial). Its
	// debug lines are this cache's, as they always were.
	if len(nsecs) > 0 || nsec3Present {
		var logf func(format string, args ...any)
		if rrcache.Debug {
			logf = rrcache.DebugLog().Printf
		}
		return proveDenial(qname, qtype, rcode, zoneName, nsecs, provenNsec3s, logf), nil
	}

	// Every signed RRset validated Secure, and none of them is an NSEC or NSEC3
	// record of the zone that denies: a signed denial without its proof. The
	// error keeps handleNegative from caching it, so the next server is asked.
	return DenialVerdict{State: ValidationStateBogus, Rcode: rcode}, fmt.Errorf("no NSEC or NSEC3 record of %s proves the denial for %s", zoneName, qname)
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
			switch {
			case rcode != dns.RcodeSuccess:
				logf("ValidateDenial: the NSEC at %s shows that it exists, and the rcode is %s", qname, dns.RcodeToString[int(rcode)])
				return DenialVerdict{State: ValidationStateBogus, Rcode: rcode}
			case typeInList(qtype, bm):
				logf("ValidateDenial: the NSEC at %s lists %s", qname, dns.TypeToString[qtype])
				return DenialVerdict{State: ValidationStateBogus, Rcode: rcode}
			case typeInList(dns.TypeCNAME, bm):
				logf("ValidateDenial: the NSEC at %s lists a CNAME, which answers %s", qname, dns.TypeToString[qtype])
				return DenialVerdict{State: ValidationStateBogus, Rcode: rcode}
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
	verdict := DenialVerdict{State: v.state(), Rcode: rcode}
	if v == nsec3OverLimit {
		verdict.EDECode = edeUnsupportedNSEC3Iterations
		verdict.EDEText = fmt.Sprintf("NSEC3 iterations above the limit of %d", NSEC3MaxIterations())
	}
	return verdict
}

// NSEC3WildcardProof reports what the NSEC3 RRsets in authority prove about an
// answer for qname that zone synthesised from a wildcard (RFC 5155 section
// 8.8). labels is the Labels field of the answer's RRSIG: the wildcard's
// closest encloser is qname's last labels labels, and an NSEC3 must cover the
// next closer name, one label longer.
//
// Only NSEC3 RRsets owned directly below zone count, validated with zone's
// signatures alone; one that does not validate Secure decides the verdict. A
// cover through an Opt-Out span is Insecure (section 9.2), and so is a proof
// that needs records over the iteration limit, with EDE 27 (RFC 9276). No
// cover is Bogus. The EDE code is 0 otherwise.
//
// It is WildcardAnswerProof over the NSEC3 RRsets alone.
func (rrcache *RRsetCacheT) NSEC3WildcardProof(ctx context.Context, zone, qname string, labels uint8,
	authority []*core.RRset, fetcher RRsetFetcher) (ValidationState, uint16) {
	var nsec3 []*core.RRset
	for _, set := range authority {
		if set != nil && set.RRtype == dns.TypeNSEC3 {
			nsec3 = append(nsec3, set)
		}
	}
	return rrcache.WildcardAnswerProof(ctx, zone, qname, labels, nsec3, fetcher)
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
	var utc int64
	if t.IsZero() {
		utc = Now().UTC().Unix()
	} else {
		utc = t.UTC().Unix()
	}
	modi := (int64(inc) - utc) / year68
	mode := (int64(exp) - utc) / year68
	ti := int64(inc) + modi*year68
	te := int64(exp) + mode*year68
	return ti <= utc && utc <= te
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
