/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */
package cache

import (
	"context"
	"slices"

	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

// dsProofKey marks a context as inside ReferralChildState's questions to the
// parent side.
type dsProofKey struct{}

// ReferralChildState is the ZoneMap state for child, delegated by a referral
// with no DS that validated, and whether there is a state to enter at all.
//
// The closest zone above the child that decides (judgedZone) settles it:
//
//   - None: the verdict referrals always gave, Insecure once a trust anchor key
//     has been loaded (hasTrustAnchorKey) and Indeterminate before that, as on
//     main. A DS anchor gets its key only when activation matches it to its
//     zone's DNSKEY RRset. Until that succeeds, this stays Indeterminate,
//     failing closed; the resolver retries the activation until it does
//     (#1229).
//   - Insecure or Indeterminate: nothing below it has a chain of trust either,
//     and the child takes its state.
//   - Secure: the parent signs its delegations, so a child without a DS must be
//     proven insecure (RFC 4035 section 5.2, RFC 6840 section 4.4). The proof is
//     the referral's own NSEC or NSEC3 at the cut, or, when it carries none, the
//     parent side's answer to the DS question, asked for each name from the
//     parent down to the child as unsignedRRsetState asks it. A DS that
//     validates makes the child Secure, a proof of no DS Insecure, and a proof
//     over the NSEC3 iteration limit (NSEC3MaxIterations) Indeterminate.
//   - Bogus, or a Secure parent that proves nothing: the child is not entered,
//     and its data is judged when it arrives (unsignedRRsetState).
//
// This used to be Insecure whenever the resolver held any trust anchor. An
// attacker who stripped the DS and its RRSIG from the first referral to a
// signed zone had the zone entered as Insecure, and every answer from it,
// stripped or altered, validated Insecure from then on.
//
// A stub or forward zone at or above the child, below the zone that decides,
// keeps the old verdict: its servers are the operator's, and the public tree
// does not speak for it.
func (rrcache *RRsetCacheT) ReferralChildState(ctx context.Context, child string, authority []dns.RR) (ValidationState, bool) {
	child = dns.Fqdn(child)
	if child == "." {
		return ValidationStateNone, false
	}
	legacy := ValidationStateIndeterminate
	if rrcache.hasTrustAnchorKey() {
		legacy = ValidationStateInsecure
	}
	var parentName string
	var parent *Zone
	var parentState ValidationState
	for n := child; parent == nil; n = parentOf(n) {
		if !core.EqualNames(n, child) {
			if zone, ok := rrcache.ZoneMap.Get(n); ok {
				if state, judged := rrcache.judgedZone(n, zone); judged {
					parentName, parent, parentState = n, zone, state
					break
				}
			}
		}
		if n == "." || rrcache.configuredZone(n) {
			return legacy, true
		}
	}
	switch state := parentState; state {
	case ValidationStateSecure:
	case ValidationStateInsecure, ValidationStateIndeterminate:
		return state, true
	default:
		return ValidationStateNone, false
	}

	if ctx == nil {
		ctx = context.Background()
	}
	if ctx.Value(dsProofKey{}) != nil {
		// A DS question asked for another referral was itself answered with a
		// referral. What the cache holds is all there is to go on: asking again
		// from here is how two lying servers would keep the resolver asking.
		ctx = context.WithValue(ctx, noFetchKey{}, true)
	} else {
		ctx = context.WithValue(ctx, dsProofKey{}, true)
	}

	switch rrcache.cutProof(ctx, child, rrsetsOf(authority)) {
	case evidenceInsecureCut:
		return ValidationStateInsecure, true
	case evidenceUnjudged:
		return ValidationStateIndeterminate, true
	}
	for _, n := range rrcache.proofNames(parentName, child) {
		if n == "." {
			continue // the root has no parent side to ask
		}
		switch ev := rrcache.delegationEvidence(ctx, n); ev {
		case evidenceSecureCut, evidenceNoCut:
			if core.EqualNames(n, child) {
				if ev == evidenceSecureCut {
					return ValidationStateSecure, true
				}
				break // the parent denies the cut it has just referred to
			}
			continue
		case evidenceInsecureCut:
			if !core.EqualNames(n, child) {
				rrcache.markZoneState(n, ValidationStateInsecure)
			}
			return ValidationStateInsecure, true
		case evidenceUnjudged:
			return ValidationStateIndeterminate, true
		default:
			if rrcache.Verbose {
				rrcache.Logger.Printf("ReferralChildState: the DS question at %q below secure zone %q got %s; %q not entered",
					n, parentName, evidenceToString[ev], child)
			}
		}
		return ValidationStateNone, false
	}
	return ValidationStateNone, false
}

// judgedZone reports whether zone, the ZoneMap entry for name, decides for the
// names below it, and the state it decides with. An entry made before its zone
// was judged does not. Nor does one held Indeterminate below a zone held
// Secure: the chain from that zone is there to follow, and a step in it that
// could not be followed -- a DS question that went unanswered, a key signed by
// one the parent does not have -- is as easily an attacker's doing as a missing
// signature. The validator enters a zone as Indeterminate on such a step, and
// the unsigned data below it was served.
//
// The state is read once, and the caller decides with the state returned, not
// with another reading: a Bogus state that lapses in between reads as no state
// at all (Zone.GetState), and the zone that was chosen for it would then
// decide with none.
func (rrcache *RRsetCacheT) judgedZone(name string, zone *Zone) (ValidationState, bool) {
	if zone == nil {
		return ValidationStateNone, false
	}
	switch state := zone.GetState(); state {
	case ValidationStateSecure, ValidationStateInsecure, ValidationStateBogus:
		return state, true
	case ValidationStateIndeterminate:
		return state, !rrcache.parentSideSecure(name)
	default:
		return state, false
	}
}

// cutProof reads what the NSEC or NSEC3 records in sets, from a referral or a
// denial, prove about a zone cut at name. Only records signed by a zone above
// name count, and only once they validate: a delegation is the parent's to
// prove.
//
//   - evidenceInsecureCut: an NSEC at name whose bitmap has NS and neither DS
//     nor SOA (RFC 4035 section 5.2, RFC 6840 section 4.4), or an NSEC3 proof
//     of the same (nsec3CutProof).
//   - evidenceNoCut: an NSEC at name, or an NSEC3 proof, that shows no insecure
//     delegation at name.
//   - evidenceUnjudged: NSEC3 records over the iteration limit and nothing
//     else, or an NSEC3 proof that ran out of hashes (nsec3HashBudget).
//   - evidenceNone: nothing in sets proves anything about name.
func (rrcache *RRsetCacheT) cutProof(ctx context.Context, name string, sets []*core.RRset) cutEvidence {
	for _, set := range sets {
		if set == nil || set.RRtype != dns.TypeNSEC || !core.EqualNames(set.Name, name) {
			continue
		}
		proof := signedFromAbove(set, name)
		if proof == nil {
			continue
		}
		if state, err := rrcache.ValidateRRset(ctx, proof); err != nil || state != ValidationStateSecure {
			continue
		}
		return nsecCutEvidence(proof.RRs)
	}
	return rrcache.nsec3CutProof(ctx, name, sets)
}

// nsecCutEvidence reads the NSEC records at a name, from the zone above it,
// that have validated: a delegation with no DS when a bitmap has NS and
// neither DS nor SOA (RFC 4035 section 5.2, RFC 6840 section 4.4), no
// delegation otherwise.
func nsecCutEvidence(rrs []dns.RR) cutEvidence {
	for _, rr := range rrs {
		if nsec, ok := rr.(*dns.NSEC); ok && insecureDelegationBitmap(nsec.TypeBitMap) {
			return evidenceInsecureCut
		}
	}
	return evidenceNoCut
}

// nsec3CutProof is cutProof for a parent signed with NSEC3 (RFC 5155 section
// 8.9). An NSEC3 matching name with NS and neither DS nor SOA proves an
// insecure delegation, and so does a closest encloser proof (section 8.3) whose
// NSEC3 covering the next closer name has Opt-Out set: an unsigned delegation
// may sit in an Opt-Out span with no NSEC3 of its own (section 6). A matching
// NSEC3 without that bitmap, or a covering one without Opt-Out, proves there is
// no insecure delegation at name.
//
// Only NSEC3 records owned directly below the zone that signed them, a zone
// above name, count, and only those that validate. Which records count, and how
// names are hashed and compared, is nsec3.go's: records with an unknown hash
// algorithm or unknown flags are ignored (sections 8.1 and 8.2), cover is
// strict, and hashes compare as octets. Records over the iteration limit are
// set aside, and a proof that needs them, or runs out of hashes, is unjudged.
func (rrcache *RRsetCacheT) nsec3CutProof(ctx context.Context, name string, sets []*core.RRset) cutEvidence {
	var zone string
	var proven []*dns.NSEC3
	overLimit := false
	maxIter := NSEC3MaxIterations()
	for _, set := range sets {
		if set == nil || set.RRtype != dns.TypeNSEC3 || len(set.RRs) == 0 {
			continue
		}
		setZone := parentOf(dns.Fqdn(set.Name))
		if !dns.IsSubDomain(setZone, name) || core.EqualNames(setZone, name) {
			continue
		}
		if zone != "" && !core.EqualNames(setZone, zone) {
			continue
		}
		proof := signedBy(set, setZone)
		if proof == nil {
			continue
		}
		if state, err := rrcache.ValidateRRset(ctx, proof); err != nil || state != ValidationStateSecure {
			continue
		}
		for _, rr := range proof.RRs {
			n, ok := rr.(*dns.NSEC3)
			if !ok {
				continue
			}
			switch _, use := nsec3Usable(setZone, n, maxIter); use {
			case nsec3Counts:
				zone = setZone
				proven = append(proven, n)
			case nsec3OverTheLimit:
				overLimit = true
			}
		}
	}
	return nsec3CutEvidence(name, zone, proven, overLimit, maxIter)
}

// nsec3CutEvidence is nsec3CutProof's reading of proven, the NSEC3 records of
// zone that validated and count (nsec3Usable), when overLimit records over the
// iteration limit were set aside.
func nsec3CutEvidence(name, zone string, proven []*dns.NSEC3, overLimit bool, maxIter uint16) cutEvidence {
	unproven := evidenceNone
	if overLimit {
		unproven = evidenceUnjudged
	}
	if len(proven) == 0 {
		return unproven
	}
	p := newNSEC3Proof(zone, proven, maxIter)
	if rec := p.matching(name); rec != nil {
		if insecureDelegationBitmap(rec.rr.TypeBitMap) {
			return evidenceInsecureCut
		}
		return evidenceNoCut
	}
	nextCloser := name
	for ce := parentOf(name); dns.IsSubDomain(zone, ce); ce = parentOf(ce) {
		if rec := p.matching(ce); rec != nil {
			// The closest encloser is no DNAME and no delegation: one that is
			// would be speaking for names the zone does not hold (section 8.3).
			if rec.has(dns.TypeDNAME) || rec.delegation() {
				return evidenceNone
			}
			if cover := p.covering(nextCloser); cover != nil {
				if cover.optOut() {
					return evidenceInsecureCut
				}
				return evidenceNoCut
			}
			break
		}
		if core.EqualNames(ce, zone) {
			break
		}
		nextCloser = ce
	}
	// A proof that ran out of hashes on the way is not judged, as one over
	// the iteration limit is not.
	if p.spent {
		return evidenceUnjudged
	}
	return unproven
}

// DelegationProof is what NSEC or NSEC3 records of a zone show about a zone
// cut at a name below it (ProveDelegation).
type DelegationProof uint8

const (
	DelegationUnproven DelegationProof = iota // the records show nothing about a cut at the name
	DelegationNone                            // no delegation at the name
	DelegationInsecure                        // a delegation without DS, or an Opt-Out span that may hold one
	DelegationUnjudged                        // needs NSEC3 records over the iteration limit, or ran out of hashes
)

var delegationProofToString = map[DelegationProof]string{
	DelegationUnproven: "unproven",
	DelegationNone:     "no delegation",
	DelegationInsecure: "an insecure delegation",
	DelegationUnjudged: "cannot be judged",
}

func (p DelegationProof) String() string { return delegationProofToString[p] }

// ProveDelegation reads what nsecs and nsec3s, records of zone whose
// signatures by zone the caller has verified, show about a zone cut at name, a
// name below zone. It is the reading cutProof and nsec3CutProof make of the
// records that validate, for a caller that checks signatures with keys of its
// own, not the cache's: the chain walk of dog +sigchase. It looks at no
// signatures, cache or network.
//
//   - An NSEC owned by name: DelegationInsecure when its bitmap has NS and
//     neither DS nor SOA, DelegationNone otherwise (nsecCutEvidence).
//   - Otherwise the NSEC3 records owned directly below zone (nsec3Usable,
//     nsec3CutEvidence): a matching record with that bitmap, or an Opt-Out
//     span covering the next closer name, is DelegationInsecure (RFC 5155
//     sections 8.6, 8.9 and 9.2); a match or cover without it,
//     DelegationNone; records over the iteration limit, or a proof that ran
//     out of hashes, DelegationUnjudged.
//   - Nothing about name: DelegationUnproven.
func ProveDelegation(name, zone string, nsecs []*dns.NSEC, nsec3s []*dns.NSEC3) DelegationProof {
	name, zone = dns.Fqdn(name), dns.Fqdn(zone)
	if !dns.IsSubDomain(zone, name) || core.EqualNames(zone, name) {
		return DelegationUnproven
	}
	var at []dns.RR
	for _, nsec := range nsecs {
		if nsec != nil && core.EqualNames(nsec.Hdr.Name, name) {
			at = append(at, nsec)
		}
	}
	if len(at) > 0 {
		return delegationProofOf(nsecCutEvidence(at))
	}
	maxIter := NSEC3MaxIterations()
	var proven []*dns.NSEC3
	overLimit := false
	for _, n := range nsec3s {
		switch _, use := nsec3Usable(zone, n, maxIter); use {
		case nsec3Counts:
			proven = append(proven, n)
		case nsec3OverTheLimit:
			overLimit = true
		}
	}
	return delegationProofOf(nsec3CutEvidence(name, zone, proven, overLimit, maxIter))
}

// delegationProofOf is the DelegationProof for what cutProof reads.
func delegationProofOf(ev cutEvidence) DelegationProof {
	switch ev {
	case evidenceInsecureCut:
		return DelegationInsecure
	case evidenceNoCut:
		return DelegationNone
	case evidenceUnjudged:
		return DelegationUnjudged
	}
	return DelegationUnproven
}

// insecureDelegationBitmap reports whether the type bitmap of an NSEC or NSEC3
// at a name, from the zone above it, is a delegation with no DS: NS set, DS
// clear, and SOA clear -- the SOA is the child's apex answering, not the parent.
func insecureDelegationBitmap(bitmap []uint16) bool {
	return slices.Contains(bitmap, dns.TypeNS) &&
		!slices.Contains(bitmap, dns.TypeDS) && !slices.Contains(bitmap, dns.TypeSOA)
}

// signedBy returns set carrying only the signatures made by zone, or nil if
// there are none.
func signedBy(set *core.RRset, zone string) *core.RRset {
	var sigs []dns.RR
	for _, rr := range set.RRSIGs {
		if sig, ok := rr.(*dns.RRSIG); ok && core.EqualNames(sig.SignerName, zone) {
			sigs = append(sigs, rr)
		}
	}
	if len(sigs) == 0 {
		return nil
	}
	return &core.RRset{Name: set.Name, Class: set.Class, RRtype: set.RRtype, RRs: set.RRs, RRSIGs: sigs}
}

// rrsetsOf groups a message section into RRsets, each with the RRSIGs covering
// it. The records are copies: validation caps TTLs in place.
func rrsetsOf(rrs []dns.RR) []*core.RRset {
	var sets []*core.RRset
	setFor := func(name string, rrtype uint16) *core.RRset {
		for _, s := range sets {
			if s.RRtype == rrtype && core.EqualNames(s.Name, name) {
				return s
			}
		}
		s := &core.RRset{Name: name, Class: dns.ClassINET, RRtype: rrtype}
		sets = append(sets, s)
		return s
	}
	for _, rr := range rrs {
		if rr == nil {
			continue
		}
		if sig, ok := rr.(*dns.RRSIG); ok {
			s := setFor(sig.Hdr.Name, sig.TypeCovered)
			s.RRSIGs = append(s.RRSIGs, dns.Copy(rr))
			continue
		}
		s := setFor(rr.Header().Name, rr.Header().Rrtype)
		s.RRs = append(s.RRs, dns.Copy(rr))
	}
	return sets
}
