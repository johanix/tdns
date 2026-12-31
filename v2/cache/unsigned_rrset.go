/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */
package cache

import (
	"context"
	"fmt"
	"slices"
	"time"

	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

// unsignedRRsetState is the verdict for an RRset that arrived with no RRSIGs.
//
// The zone the RRset belongs to decides it. A zone the resolver holds as
// Insecure or Indeterminate lends the RRset its state. A zone it holds as Secure
// signs what it serves, so unsigned data from it had its signatures stripped on
// the way and is Bogus -- the rule ValidateNegativeResponse already applies to a
// denial. This used to return Insecure, and the responder served the data,
// without AD, to every client that does not validate for itself.
//
// But the closest zone in ZoneMap is only the closest zone the resolver knows.
// A child delegated insecurely from it, on the same servers, sends no referral
// and so has no entry of its own, and its data looks exactly like the secure
// parent's with the signatures gone. So before the verdict falls to Bogus the
// parent side is asked for the DS at each name from the secure zone down to the
// owner (delegationEvidence), and a proven insecure delegation on the way makes
// the data Insecure.
//
// Bogus comes with why: RRSIGs Missing (RFC 8914) for data stripped of its
// signatures below a zone held Secure (#1219), DNSSEC Bogus for data in a
// zone held Bogus. A zone is held Bogus for BogusTTL at most, and for a DS
// entry read from the cache no longer than that entry lives (Zone.GetState,
// dsBogusDeadline); then closestKnownZone passes over it, and its data is
// judged from the zone above, the DS asked for again -- a DS removed since
// makes it Insecure.
func (rrcache *RRsetCacheT) unsignedRRsetState(ctx context.Context, rrset *core.RRset) (ValidationState, bogusReason) {
	// A DS is the parent's data: its zone is the one holding the owner's parent.
	name := dns.Fqdn(rrset.Name)
	if rrset.RRtype == dns.TypeDS {
		name = parentOf(name)
	}
	what := rrset.Name + " " + dns.TypeToString[rrset.RRtype]
	zoneName, zone, zstate := rrcache.closestKnownZone(name)
	if rrcache.configuredOnPath(zoneName, name) {
		return ValidationStateInsecure, bogusReason{}
	}
	if zone == nil {
		rrcache.primeDSAnchor(ctx, name)
		zoneName, zone, zstate = rrcache.closestKnownZone(name)
		if rrcache.configuredOnPath(zoneName, name) {
			return ValidationStateInsecure, bogusReason{}
		}
	}
	if zone == nil {
		// No zone found - return indeterminate without flagging an error
		// This can happen during priming before zone state is established
		if rrcache.Verbose {
			rrcache.Logger.Printf("ValidateRRset: no zone found for %s %s; returning indeterminate", rrset.Name, dns.TypeToString[rrset.RRtype])
		}
		return ValidationStateIndeterminate, bogusReason{}
	}
	// closestKnownZone passes over entries that do not decide (judgedZone), so
	// the state it chose the zone by is a verdict, and any verdict but Secure
	// is the data's too: a zone held Bogus serves nothing, signed or not. The
	// zone's state is not read again: a Bogus state that lapsed since read as
	// none, and the data was served with no verdict at all.
	switch state := zstate; state {
	case ValidationStateSecure:
	case ValidationStateBogus:
		return state, bogusf(dns.ExtendedErrorCodeDNSBogus, "%s is in %s, which is bogus", what, zoneName)
	default:
		return state, bogusReason{}
	}
	// A DS anchor marks its zone Secure before the zone's DNSKEY RRset is
	// in. Unsigned data under it used to be judged by a DS question the
	// parent side answers. Prime the anchor first: a zone whose keys cannot
	// be fetched is held Bogus, and no DS is asked.
	rrcache.primeDSAnchor(ctx, name)
	zoneName, zone, zstate = rrcache.closestKnownZone(name)
	if zone == nil {
		rrcache.primeDSAnchor(ctx, name)
		zoneName, zone, zstate = rrcache.closestKnownZone(name)
	}
	if zone == nil {
		return ValidationStateIndeterminate, bogusReason{}
	}
	switch zstate {
	case ValidationStateSecure:
	case ValidationStateBogus:
		return zstate, bogusf(dns.ExtendedErrorCodeDNSBogus, "%s is in %s, which is bogus", what, zoneName)
	default:
		return zstate, bogusReason{}
	}
	if rrcache.configuredOnPath(zoneName, name) {
		return ValidationStateInsecure, bogusReason{}
	}
	state := rrcache.belowSecureZone(ctx, zoneName, name, what)
	if state != ValidationStateBogus {
		return state, bogusReason{}
	}
	return state, bogusf(dns.ExtendedErrorCodeRRSIGsMissing, "no RRSIG over %s, at or below the signed zone %s", what, zoneName)
}

// unsignedDenialState is the verdict for a denial from zone, its SOA owner, whose
// signatures prove nothing: it has none, or its proof validated Insecure.
//
// This used to be Bogus only when zone had a ZoneMap entry of its own held
// Secure. A signed child of a secure zone has none when its parent's servers
// serve it too, so the resolver never saw a referral, or when the DS question
// for its referral went unanswered (ReferralChildState). Its NXDOMAIN and NODATA
// answers, stripped of their RRSIGs and NSEC records on the way, validated
// Insecure.
//
// A denial is data from zone, and is judged as unsigned data is: below the
// closest zone held Secure it is Bogus unless the parent side proves an insecure
// delegation on the way down to zone (belowSecureZone). In a zone held Bogus it
// is Bogus, DNSSEC Bogus, as unsigned data there is (unsignedRRsetState). Only
// that verdict comes with its reason; the caller says why a denial below a zone
// held Secure is Bogus. It was Insecure, and a stripped NXDOMAIN or NODATA from
// a zone whose DS had failed was served while its data was SERVFAIL. Outside a
// zone held Secure or Bogus it is Insecure, as it always was.
//
// A denial of the DS at zone's own apex is the child speaking for its parent's
// data, and is judged from the zone above, as an unsigned DS is. That also keeps
// the DS questions asked for a DS denial strictly above the name denied, so the
// denials those questions draw cannot lead back to it.
// UnsignedDenialVerdict is unsignedDenialVerdict for the resolver: the verdict
// for a denial from zone, with rcode, that carries nothing to validate. The
// resolver uses it for a negative answer without an SOA, whose zone is known
// only from the servers that sent it. A Bogus one says why, for the SERVFAIL
// the resolver answers when no server sends a denial it can take. It came
// without, and that SERVFAIL carried no EDE.
func (rrcache *RRsetCacheT) UnsignedDenialVerdict(ctx context.Context, zone, qname string, qtype uint16, rcode uint8) DenialVerdict {
	return rrcache.unsignedDenialVerdict(ctx, dns.CanonicalName(zone), dns.CanonicalName(qname), qtype, rcode)
}

// unsignedDenialVerdict is the verdict for a denial of qname and qtype, with
// rcode, from zone that has no signatures (unsignedDenialState), as
// ValidateDenial gives it: a Bogus one says why, DNSSEC Bogus from a zone held
// Bogus, and RRSIGs Missing from one at or below a zone held Secure.
func (rrcache *RRsetCacheT) unsignedDenialVerdict(ctx context.Context, zone, qname string, qtype uint16, rcode uint8) DenialVerdict {
	state, why := rrcache.unsignedDenialState(ctx, zone, qname, qtype)
	v := DenialVerdict{State: state, Rcode: rcode, EDECode: why.code, EDEText: why.text}
	if v.State == ValidationStateBogus && v.EDECode == 0 {
		v.EDECode = dns.ExtendedErrorCodeRRSIGsMissing
		v.EDEText = fmt.Sprintf("no RRSIG over the denial of %s %s from %s, at or below a signed zone", qname, dns.TypeToString[qtype], zone)
	}
	return v
}

func (rrcache *RRsetCacheT) unsignedDenialState(ctx context.Context, zone, qname string, qtype uint16) (ValidationState, bogusReason) {
	name := dns.Fqdn(zone)
	if qtype == dns.TypeDS && core.EqualNames(name, qname) {
		name = parentOf(name)
	}
	what := "the denial of " + qname + " " + dns.TypeToString[qtype]
	// As in unsignedRRsetState, the state closestKnownZone chose the zone by
	// decides. Read again, a Bogus state that lapsed in between read as none,
	// and the denial was Insecure without the zone above asked.
	zoneName, z, zstate := rrcache.closestKnownZone(name)
	if rrcache.configuredOnPath(zoneName, name) {
		return ValidationStateInsecure, bogusReason{}
	}
	if z == nil {
		rrcache.primeDSAnchor(ctx, name)
		zoneName, z, zstate = rrcache.closestKnownZone(name)
		if rrcache.configuredOnPath(zoneName, name) {
			return ValidationStateInsecure, bogusReason{}
		}
	}
	if z == nil {
		return ValidationStateInsecure, bogusReason{}
	}
	switch zstate {
	case ValidationStateSecure:
	case ValidationStateBogus:
		return ValidationStateBogus, bogusf(dns.ExtendedErrorCodeDNSBogus, "%s is in %s, which is bogus", what, zoneName)
	default:
		return ValidationStateInsecure, bogusReason{}
	}
	rrcache.primeDSAnchor(ctx, name)
	zoneName, z, zstate = rrcache.closestKnownZone(name)
	if z == nil {
		rrcache.primeDSAnchor(ctx, name)
		zoneName, z, zstate = rrcache.closestKnownZone(name)
	}
	if z == nil {
		return ValidationStateInsecure, bogusReason{}
	}
	switch zstate {
	case ValidationStateSecure:
	case ValidationStateBogus:
		return ValidationStateBogus, bogusf(dns.ExtendedErrorCodeDNSBogus, "%s is in %s, which is bogus", what, zoneName)
	default:
		return ValidationStateInsecure, bogusReason{}
	}
	if rrcache.configuredOnPath(zoneName, name) {
		return ValidationStateInsecure, bogusReason{}
	}
	return rrcache.belowSecureZone(ctx, zoneName, name, what), bogusReason{}
}

func (rrcache *RRsetCacheT) configuredOnPath(zoneName, name string) bool {
	for n := dns.Fqdn(name); n != "."; n = parentOf(n) {
		if zoneName != "" && core.EqualNames(n, zoneName) {
			return false
		}
		if rrcache.configuredZone(n) {
			return true
		}
	}
	return false
}

// belowSecureZone is the verdict for unsigned data at name, in or below the zone
// zoneName held Secure: Insecure if the way down from zoneName passes a proven
// insecure delegation or a stub or forward zone, Indeterminate if it passes a
// proof that cannot be judged, and Bogus otherwise. what names the data in the
// log.
func (rrcache *RRsetCacheT) belowSecureZone(ctx context.Context, zoneName, name, what string) ValidationState {
	for _, n := range rrcache.proofNames(zoneName, name) {
		// A stub or forward zone is reached through servers the operator named,
		// and the public tree does not speak for it: its unsigned data is served
		// as it always was.
		if !core.EqualNames(n, zoneName) && rrcache.configuredZone(n) {
			return ValidationStateInsecure
		}
		ev := rrcache.delegationEvidence(ctx, n)
		switch ev {
		case evidenceSecureCut, evidenceNoCut:
			continue
		case evidenceInsecureCut:
			rrcache.markZoneState(n, ValidationStateInsecure)
			if rrcache.Verbose {
				rrcache.Logger.Printf("ValidateRRset: %q is an insecure delegation; %s is insecure", n, what)
			}
			return ValidationStateInsecure
		case evidenceUnjudged:
			// Nothing below a name that could not be judged can be judged
			// either: a proof further down would chain through it.
			return ValidationStateIndeterminate
		}
		if rrcache.Verbose {
			rrcache.Logger.Printf("ValidateRRset: %s is unsigned below secure zone %q, and the DS question at %q got %s; bogus",
				what, zoneName, n, evidenceToString[ev])
		}
		return ValidationStateBogus
	}
	if rrcache.Verbose {
		rrcache.Logger.Printf("ValidateRRset: %s is unsigned in secure zone %q; bogus", what, zoneName)
	}
	return ValidationStateBogus
}

// closestKnownZone is the ZoneMap entry at name or nearest above it that decides
// for the names below it (judgedZone), the root included, and the state it
// decides with: the one reading of the zone's state that chose it, which the
// caller decides with. The root used to be passed over, and unsigned data that
// no zone below it claimed -- the root's own, or a name under a TLD not met yet
// -- was Indeterminate and served, even with the root held Secure under its
// trust anchor.
func (rrcache *RRsetCacheT) closestKnownZone(name string) (string, *Zone, ValidationState) {
	for n := dns.Fqdn(name); ; n = parentOf(n) {
		if zone, ok := rrcache.ZoneMap.Get(n); ok {
			if state, judged := rrcache.judgedZone(n, zone); judged {
				if testHookZoneChosen != nil {
					testHookZoneChosen(n, zone)
				}
				return n, zone, state
			}
		}
		if n == "." {
			return "", nil, ValidationStateNone
		}
	}
}

// testHookZoneChosen, when set, runs in closestKnownZone once it has chosen
// zone, the entry for name, by its state: where a test lets that state lapse.
var testHookZoneChosen func(name string, zone *Zone)

// proofNames lists, top down, the names whose DS decides whether unsigned data
// at name is legitimate below the secure zone zoneName: every name below the
// zone down to name, and first the zone itself, whose DS may have been removed
// since it was found Secure -- unless a trust anchor vouches for the zone, which
// no DS removal undoes.
func (rrcache *RRsetCacheT) proofNames(zoneName, name string) []string {
	var names []string
	for n := name; !core.EqualNames(n, zoneName) && n != "."; n = parentOf(n) {
		names = append(names, n)
	}
	if !rrcache.hasTrustAnchor(zoneName) {
		names = append(names, zoneName)
	}
	slices.Reverse(names)
	return names
}

// SetZoneState gives zone name the validation state state, creating its
// ZoneMap entry when it has none. An existing entry is updated in place, so
// its address backoffs survive: replacing the entry, as a Get that missed
// followed by a Set did, lost what a writer that created it at the same
// moment had booked on it. A new entry's state clock starts now (SetState).
func (rrcache *RRsetCacheT) SetZoneState(name string, state ValidationState) {
	for {
		if zone, ok := rrcache.ZoneMap.Get(name); ok {
			zone.SetState(state)
			return
		}
		zone := &Zone{ZoneName: name}
		zone.SetState(state)
		if rrcache.ZoneMap.SetIfAbsent(name, zone) {
			return
		}
	}
}

// holdZoneBogus is SetZoneState for a Bogus state held for BogusTTL, or
// until dsExpires, in data time, when that is sooner (Zone.holdBogus). A
// zone it does not know is not entered for a deadline that has passed: the
// hold holds nothing, and the entry was left with no state.
func (rrcache *RRsetCacheT) holdZoneBogus(name string, dsExpires time.Time) {
	for {
		if zone, ok := rrcache.ZoneMap.Get(name); ok {
			zone.holdBogus(dsExpires)
			return
		}
		if !dsExpires.IsZero() && Until(dsExpires) <= 0 {
			return
		}
		zone := &Zone{ZoneName: name}
		zone.holdBogus(dsExpires)
		if rrcache.ZoneMap.SetIfAbsent(name, zone) {
			return
		}
	}
}

func (rrcache *RRsetCacheT) holdAnchorBogus(name string, gen uint64) {
	for {
		if zone, ok := rrcache.ZoneMap.Get(name); ok {
			zone.holdBogusUnlessGen(time.Time{}, &gen)
			return
		}
		if gen != 0 {
			return
		}
		zone := &Zone{ZoneName: name}
		zone.holdBogus(time.Time{})
		if rrcache.ZoneMap.SetIfAbsent(name, zone) {
			return
		}
	}
}

// markZoneState is SetZoneState for the writers that enter a new zone as a
// struct literal, whose state clock starts when it is first read
// (Zone.GetState), not now: after a quiet spell an Indeterminate or Insecure
// verdict then stands for one more ZoneStateRecheck. Those writers did so
// before SetZoneState, and keep their timing.
func (rrcache *RRsetCacheT) markZoneState(name string, state ValidationState) {
	if rrcache.ZoneMap.SetIfAbsent(name, &Zone{ZoneName: name, State: state}) {
		return
	}
	if zone, ok := rrcache.ZoneMap.Get(name); ok {
		zone.SetState(state)
	}
}

// cutEvidence is what the parent side says about a zone cut at a name.
type cutEvidence int

const (
	evidenceNone        cutEvidence = iota // no answer to the DS question
	evidenceSecureCut                      // a DS that validated: a signed zone starts here
	evidenceInsecureCut                    // a validated proof of a delegation with no DS
	evidenceNoCut                          // a validated denial at a name that is no delegation
	evidenceUnjudged                       // an answer this validator cannot judge
	evidenceBogus                          // an answer that had to validate, and did not
)

var evidenceToString = map[cutEvidence]string{
	evidenceNone:        "no answer",
	evidenceSecureCut:   "a secure DS",
	evidenceInsecureCut: "an insecure delegation",
	evidenceNoCut:       "no delegation",
	evidenceUnjudged:    "an answer that cannot be judged",
	evidenceBogus:       "a bogus answer",
}

// delegationEvidence reads what the resolver holds for the DS at name, asking
// the parent side first when it holds nothing:
//
//   - A DS that validates: a signed zone starts at name.
//   - A denial that validates, with an NSEC owned by name and signed from above
//     it whose bitmap has NS and neither DS nor SOA: an insecure delegation (RFC
//     4035 section 5.2). Any other validated denial -- name is ordinary data,
//     an empty non-terminal, or does not exist -- means no delegation at name.
//   - An NSEC3 denial is read the same way (nsec3CutProof): a matching NSEC3, or
//     an Opt-Out span covering name, proves an insecure delegation.
//   - A proof over the NSEC3 iteration limit cannot be judged, nor can a DS that
//     validated Insecure or Indeterminate when the zone above name is not held
//     Secure either.
//   - Everything else is bogus. The parent side of name lies inside the signed
//     tree, so its answer is signed: an unsigned denial is a stripped one, or
//     the child's own, which proves nothing about the parent side (RFC 6840
//     section 4.4). A signed answer whose chain cannot be followed below a
//     Secure zone, one that validates Indeterminate, counts the same, and so
//     does a DS that validated Insecure
//     there, a verdict an RRSIG earns unverified by naming a signer held
//     Insecure. And so does no answer at all, because whoever can strip the
//     signatures can as easily drop the question.
//
// A CNAME at name answers the DS question too (cnameCutEvidence). The resolver
// caches it as the link it is, at <name, CNAME>, and nothing under <name, DS>
// (#875); so with no DS entry, a cached link decides, before a question is
// asked and after one.
//
// An entry cached Insecure that reads as bogus while the zone above name is
// held Secure was cached before that zone's first DS, and says nothing now
// (#1393). The question is asked again past the cache (Refetching): a DS entry
// the fetch caches decides, else a link; with neither, the data is bogus.
// Nothing is removed: a link may serve a chain. An entry not replaced is asked
// for again by each lookup reading it until expiry.
func (rrcache *RRsetCacheT) delegationEvidence(ctx context.Context, name string) cutEvidence {
	crr := rrcache.Get(name, dns.TypeDS)
	ev, held := rrcache.cachedEvidence(ctx, name, crr), crr
	if held == nil {
		held = rrcache.cnameLinkAt(name)
	}
	stale := held != nil && held.State == ValidationStateInsecure && ev == evidenceBogus && rrcache.parentSideSecure(name)
	if (held == nil || stale) && rrcache.canFetch(ctx) {
		// The fetch caches what it gets, answer or denial, with its verdict.
		// What it got with TTL 0 is cached already expired, and is read as
		// it is stored (fetchedEntry).
		since, fctx := Now(), ctx
		if stale {
			fctx = context.WithValue(ctx, refetchKey{}, name)
		}
		if _, err := rrcache.Resolver.Fetch(fctx, name, dns.TypeDS); err != nil && rrcache.Verbose {
			rrcache.Logger.Printf("ValidateRRset: DS query for %q failed: %v", name, err)
		}
		got := rrcache.fetchedEntry(name, dns.TypeDS, since)
		if crr != nil && got != nil && stillJudged(got, crr) {
			got = nil // the stale entry, left in place: not read again
		}
		ev = rrcache.cachedEvidence(ctx, name, got)
	}
	return ev
}

// refetchKey holds the name whose DS question delegationEvidence asks again.
type refetchKey struct{}

// Refetching reports whether <qname, qtype> is the DS question asked again.
func Refetching(ctx context.Context, qname string, qtype uint16) bool {
	name, _ := ctx.Value(refetchKey{}).(string)
	return qtype == dns.TypeDS && name != "" && core.EqualNames(name, qname)
}

// cachedEvidence is delegationEvidence for crr, the entry cached for the DS at
// name, or for the CNAME link cached at name when crr is nil.
func (rrcache *RRsetCacheT) cachedEvidence(ctx context.Context, name string, crr *CachedRRset) cutEvidence {
	if crr == nil {
		if link := rrcache.cnameLinkAt(name); link != nil {
			return rrcache.cnameCutEvidence(name, link)
		}
		return evidenceNone
	}
	switch crr.Context {
	case ContextNoErrNoAns, ContextNXDOMAIN:
		return rrcache.denialEvidence(ctx, name, crr)
	case ContextAnswer, ContextReferral, ContextPriming:
	default:
		return evidenceNone
	}
	if crr.RRset == nil || len(crr.RRset.RRs) == 0 {
		return evidenceNone
	}
	state := crr.State
	if state != ValidationStateSecure && state != ValidationStateBogus {
		// A copy: validating lowers TTLs (capTTLToSignature); these are served.
		state, _ = rrcache.ValidateRRset(ctx, crr.RRset.Clone())
	}
	switch state {
	case ValidationStateSecure:
		// No DS the resolver can use: as if the parent had proven there is
		// none (RFC 4035 section 5.2; ds_usable.go). Not parentDSWithNoUsableDS,
		// which reads crr.State: state may be the verdict just computed above,
		// while crr.State is still the one cached before it.
		if (crr.Context == ContextAnswer || crr.Context == ContextReferral) && noUsableDS(crr.RRset.RRs) {
			return evidenceInsecureCut
		}
		return evidenceSecureCut
	case ValidationStateInsecure, ValidationStateIndeterminate:
		if !rrcache.parentSideSecure(name) {
			return evidenceUnjudged
		}
	}
	return evidenceBogus
}

// cnameLinkAt returns the CNAME link cached at name: an answer holding a CNAME
// owned by name. nil if there is none.
func (rrcache *RRsetCacheT) cnameLinkAt(name string) *CachedRRset {
	link := rrcache.Get(name, dns.TypeCNAME)
	if link == nil || link.Context != ContextAnswer || link.RRset == nil {
		return nil
	}
	for _, rr := range link.RRset.RRs {
		if c, ok := rr.(*dns.CNAME); ok && core.EqualNames(c.Hdr.Name, name) {
			return link
		}
	}
	return nil
}

// cnameCutEvidence is delegationEvidence for a name that owns a CNAME, link. A
// CNAME owner is no delegation (RFC 2181 §10.1), so the parent side's CNAME is
// as good a proof of no cut as its NSEC would be -- when it validates, and was
// signed by a zone above name:
//
//   - Secure, with every RRSIG made by a zone strictly above name: no cut.
//     A link synthesized from a DNAME has no RRSIGs of its own; its DNAME's
//     count, and the DNAME sits above name by construction.
//   - Secure, but signed by name itself: the signer would be a zone whose apex
//     holds a CNAME, which there cannot be. Bogus.
//   - Bogus: bogus.
//   - Insecure or Indeterminate: the rule a DS RRset with that verdict gets.
//     Below a zone held Secure it is bogus; elsewhere it cannot be judged.
func (rrcache *RRsetCacheT) cnameCutEvidence(name string, link *CachedRRset) cutEvidence {
	switch link.State {
	case ValidationStateSecure:
		signed := link.RRset
		if link.SynthesizedFrom != "" {
			dname := rrcache.Get(link.SynthesizedFrom, dns.TypeDNAME)
			if dname == nil {
				return evidenceNone
			}
			signed = dname.RRset
		}
		if signedOnlyFromAbove(signed, name) {
			return evidenceNoCut
		}
		return evidenceBogus
	case ValidationStateBogus:
		return evidenceBogus
	case ValidationStateInsecure, ValidationStateIndeterminate:
		if !rrcache.parentSideSecure(name) {
			return evidenceUnjudged
		}
		return evidenceBogus
	}
	return evidenceNone
}

// signedOnlyFromAbove reports whether set has RRSIGs, and every one of them
// names a signer strictly above name.
func signedOnlyFromAbove(set *core.RRset, name string) bool {
	if set == nil || len(set.RRSIGs) == 0 {
		return false
	}
	for _, rr := range set.RRSIGs {
		sig, ok := rr.(*dns.RRSIG)
		if !ok || !dns.IsSubDomain(sig.SignerName, name) || core.EqualNames(sig.SignerName, name) {
			return false
		}
	}
	return true
}

// denialEvidence is delegationEvidence for a cached denial of the DS at name,
// and its proof decides (cutProof). A denial that validated Secure with no
// proof about name in it shows that name is no delegation: ordinary data, an
// empty non-terminal, or no name at all. One that validated Indeterminate -- a
// chain that could not be followed -- and holds no proof that validates is
// bogus below a Secure zone: a chain that cannot be followed is not a reason
// to serve unsigned data.
//
// An NSEC3 denial of the DS through an Opt-Out span is Insecure (RFC 5155
// section 9.2), and so is one over the iteration limit (RFC 9276). Their
// records validate, and the NSEC3 reading of them decides (nsec3CutProof): an
// Opt-Out span is an insecure cut, records over the limit are unjudged. Any
// other Insecure denial -- unsigned, or from a zone held Insecure -- has no
// records that validate Secure, and is bogus evidence as it always was. The
// NSEC reading of an Insecure denial is not consulted.
func (rrcache *RRsetCacheT) denialEvidence(ctx context.Context, name string, crr *CachedRRset) cutEvidence {
	switch crr.State {
	case ValidationStateSecure, ValidationStateIndeterminate:
	case ValidationStateInsecure:
		if ev := rrcache.nsec3CutProof(ctx, name, crr.NegAuthority); ev != evidenceNone {
			return ev
		}
		return evidenceBogus
	case ValidationStateBogus:
		return evidenceBogus
	default:
		return evidenceNone
	}
	if ev := rrcache.cutProof(ctx, name, crr.NegAuthority); ev != evidenceNone {
		return ev
	}
	switch {
	case crr.State == ValidationStateSecure:
		return evidenceNoCut
	case !rrcache.parentSideSecure(name):
		return evidenceUnjudged
	}
	return evidenceBogus
}

// parentSideSecure reports whether the closest zone above name that decides
// (judgedZone) is held Secure. What that zone says about name is signed, and a
// signature whose chain cannot be followed there is an attacker's as easily as a
// missing one.
//
// Only zones held Secure, Insecure or Bogus are looked at, the root included. One
// held Indeterminate, or with no state, cannot change the answer: judgedZone
// counts it only when nothing above it is Secure, and then it is not Secure
// either. Asking judgedZone about each zone instead made the two call each other:
// over again for every zone above, doubling the work with each label, and for
// ever at the root, which is its own parent -- a root held Indeterminate
// overflowed the stack.
func (rrcache *RRsetCacheT) parentSideSecure(name string) bool {
	for n := dns.Fqdn(name); n != "."; {
		n = parentOf(n)
		if zone, ok := rrcache.ZoneMap.Get(n); ok && zone != nil {
			switch zone.GetState() {
			case ValidationStateSecure:
				return true
			case ValidationStateInsecure, ValidationStateBogus:
				return false
			}
		}
	}
	return false
}

// signedFromAbove returns set carrying only the signatures made by a zone above
// name, or nil if there are none. A delegation is the parent's to prove: an NSEC
// at name signed by name's own zone is the child's apex speaking, and one signed
// by a zone that does not enclose name speaks for nothing there.
func signedFromAbove(set *core.RRset, name string) *core.RRset {
	var sigs []dns.RR
	for _, rr := range set.RRSIGs {
		sig, ok := rr.(*dns.RRSIG)
		if ok && dns.IsSubDomain(sig.SignerName, name) && !core.EqualNames(sig.SignerName, name) {
			sigs = append(sigs, rr)
		}
	}
	if len(sigs) == 0 {
		return nil
	}
	return &core.RRset{Name: set.Name, Class: set.Class, RRtype: set.RRtype, RRs: set.RRs, RRSIGs: sigs}
}
