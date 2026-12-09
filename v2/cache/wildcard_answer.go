/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */
package cache

import (
	"context"
	"fmt"

	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

// Answers synthesized from a wildcard.
//
// An RRSIG whose Labels field is below its owner's label count, a leading "*"
// label not counted, was made over the wildcard at the owner's last Labels
// labels (RFC 4034 section 3.1.3, RFC 4035 section 5.3.2): an expansion
// signature. When the signature that validates an RRset is one, the RRset is
// validated together with the proof that its owner does not exist in the
// zone, nor anything between it and the wildcard (RFC 4035 section 5.3.4 for
// NSEC, RFC 5155 section 8.8 for NSEC3). The proof comes from the authority
// section of the response, and is kept with the cached answer
// (CachedRRset.WildcardProof).

// AnswerVerdict is what ValidateAnswer makes of a positive RRset.
type AnswerVerdict struct {
	State ValidationState
	// EDECode is 27 when the wildcard proof needs NSEC3 records over the
	// iteration limit. A Bogus RRset has the RFC 8914 code that says why, when
	// the validation knows: 1, 6, 7, 8, 9 or 10.
	EDECode uint16
	EDEText string
	// SignerKeysBogus is set on a Bogus RRset whose signer's keys do not
	// validate beneath its DS or trust anchor, as DenialVerdict has it: what
	// failed is not the RRset's own signatures. Stored with the verdict
	// (CachedRRset.SignerKeysBogus), it is reused with it.
	SignerKeysBogus bool
	// Proof is set when the RRset carries an expansion signature: the NSEC and
	// NSEC3 RRsets of the authority section that the signer's zone signed.
	Proof []*core.RRset
}

// ValidateAnswer validates a positive RRset together with the authority
// section it arrived with. An RRset without an expansion signature, and a
// DNSKEY RRset, is validated as ValidateRRset validates it.
// One with an expansion signature is validated afresh: a verdict cached for
// the same RRset is not reused, as the authority section is new.
func (rrcache *RRsetCacheT) ValidateAnswer(ctx context.Context, rrset *core.RRset, authority []*core.RRset) (AnswerVerdict, error) {
	if rrcache == nil || rrset == nil || rrset.RRtype == dns.TypeDNSKEY || !hasExpansionSignature(rrset) {
		state, why, err := rrcache.validateRRset(ctx, rrset)
		v := AnswerVerdict{State: state}
		v.setBogusReason(why)
		return v, err
	}
	return rrcache.validateExpansion(ctx, rrset, authority)
}

// setBogusReason gives a Bogus verdict the EDE that says why, and whether it
// was the signer's keys that failed.
func (v *AnswerVerdict) setBogusReason(why bogusReason) {
	if v.State == ValidationStateBogus {
		v.EDECode, v.EDEText, v.SignerKeysBogus = why.code, why.text, why.keys
	}
}

// validateWithKeptProof is ValidateRRset for an RRset with an
// expansion signature: its authority section is the proof kept on the cache
// entry that holds the same RRs and RRSIGs. A verdict cached for that RRset is
// reused, as for any other: it was reached with the proof. A Bogus verdict
// comes with why.
func (rrcache *RRsetCacheT) validateWithKeptProof(ctx context.Context, rrset *core.RRset) (ValidationState, bogusReason, error) {
	// Read before reusableVerdict, whose Get drops an expired entry: one
	// stored with TTL 0 holds the proof of the answer its query just fetched.
	kept := rrcache.keptProof(rrset)
	if state, why, ok := rrcache.reusableVerdict(rrset); ok {
		return state, why, nil
	}
	v, err := rrcache.validateExpansion(ctx, rrset, kept)
	var why bogusReason
	if v.State == ValidationStateBogus {
		why = bogusReason{code: v.EDECode, text: v.EDEText, keys: v.SignerKeysBogus}
	}
	return v.State, why, err
}

// keptProof returns the proof kept on the cache entry for rrset, if that
// entry holds the same RRs and RRSIGs, expired or not.
func (rrcache *RRsetCacheT) keptProof(rrset *core.RRset) []*core.RRset {
	c := rrcache.Peek(rrset.Name, rrset.RRtype)
	if c == nil || c.RRset == nil || len(c.WildcardProof) == 0 {
		return nil
	}
	if differ, _, _ := c.RRset.RRsetDiffer(rrset, rrcache.DebugLog(), false, false); differ || c.RRset.RRSIGsDiffer(rrset) {
		return nil
	}
	return c.WildcardProof
}

// validateExpansion validates rrset, which carries an expansion signature,
// with authority. Signatures over the owner itself are tried first: one that
// validates makes the RRset the owner's own, and no proof is needed. An
// expansion signature that validates needs the proof (WildcardAnswerProof).
// A verdict other than Secure stands as it is: a zone held Insecure or
// Indeterminate has nothing to check a proof against.
//
// Data from a zone the server this resolver runs in is authoritative for
// (AnsweredLocally) is the server's own, and is not held to the proof.
func (rrcache *RRsetCacheT) validateExpansion(ctx context.Context, rrset *core.RRset, authority []*core.RRset) (AnswerVerdict, error) {
	return rrcache.validateExpansionOf(ctx, rrset, authority, true)
}

// validateExpansionOf is validateExpansion. local lets data from a zone the
// server is authoritative for go without the proof; it is off for an RRset
// that one server served (ValidateServedRRset): that is the server's reply,
// whatever zones this resolver's own server holds.
func (rrcache *RRsetCacheT) validateExpansionOf(ctx context.Context, rrset *core.RRset, authority []*core.RRset, local bool) (AnswerVerdict, error) {
	owner := answerOwner(rrset)
	own, exp := splitExpansionSignatures(rrset)
	v := AnswerVerdict{Proof: wildcardProofSets(authority, signersOf(exp))}
	if rrcache.Verbose {
		rrcache.Logger.Printf("ValidateAnswer: %s %s carries %d expansion signature(s); %d proof RRset(s) in the authority section",
			owner, dns.TypeToString[rrset.RRtype], len(exp), len(v.Proof))
	}
	state, sig, why, err := rrcache.validateSignatures(ctx, rrset, own, exp)
	v.State = state
	v.setBogusReason(why)
	if err != nil || state != ValidationStateSecure || sig == nil {
		return v, err
	}
	if !ExpansionSignature(sig, owner) {
		v.Proof = nil
		return v, nil
	}
	if local && rrcache.answeredLocally(owner, rrset.RRtype) {
		return v, nil
	}
	v.State, v.EDECode, v.EDEText = rrcache.wildcardAnswerProof(ctx, sig.SignerName, owner, sig.Labels, v.Proof)
	if rrcache.Verbose {
		rrcache.Logger.Printf("ValidateAnswer: %s %s synthesized from *.%s in %s: %s",
			owner, dns.TypeToString[rrset.RRtype], lastLabels(dns.SplitDomainName(owner), int(sig.Labels)),
			sig.SignerName, ValidationStateToString[v.State])
	}
	return v, nil
}

// WildcardAnswerProof reports what the NSEC or NSEC3 RRsets in proof show
// about an answer for qname that zone synthesised from a wildcard: that qname
// does not exist, and nothing between it and the wildcard's closest encloser
// does (RFC 4035 section 5.3.4, RFC 5155 section 8.8). labels is the Labels
// field of the RRSIG that validated the answer.
//
// Only NSEC RRsets owned at or below zone, and NSEC3 RRsets owned directly
// below it, count, validated with zone's signatures alone; one that does not
// validate Secure decides the verdict, and when it is Bogus the EDE code is
// why (an expired signature over an NSEC is 7). An NSEC that proves it:
// Secure. Otherwise the NSEC3 verdict: Secure, Insecure through an Opt-Out
// span (section 9.2), Insecure with EDE 27 over the iteration limit (RFC
// 9276). No proof: Bogus, with EDE code 0.
func (rrcache *RRsetCacheT) WildcardAnswerProof(ctx context.Context, zone, qname string, labels uint8,
	proof []*core.RRset) (ValidationState, uint16) {
	state, code, _ := rrcache.wildcardAnswerProof(ctx, zone, qname, labels, proof)
	return state, code
}

// wildcardAnswerProof is WildcardAnswerProof, and gives the EDE's text too.
// A proof RRset that is Bogus makes the answer Bogus for the reason the RRset
// is (validateRRset). That reason was dropped: an answer whose own
// signature validated, with an NSEC whose signature had expired, was served
// as DNSSEC Bogus (6), not Signature Expired (7).
func (rrcache *RRsetCacheT) wildcardAnswerProof(ctx context.Context, zone, qname string, labels uint8,
	proof []*core.RRset) (ValidationState, uint16, string) {
	if ctx == nil {
		ctx = context.Background()
	}
	zone = dns.Fqdn(zone)
	qname = dns.CanonicalName(qname)
	var nsecs []*dns.NSEC
	var nsec3s []*dns.NSEC3
	for _, set := range proof {
		zs := zoneProofSet(set, zone)
		if zs == nil {
			continue
		}
		state, why, err := rrcache.validateRRset(ctx, zs)
		switch {
		case err != nil:
			return ValidationStateIndeterminate, 0, ""
		case state == ValidationStateBogus:
			return state, why.code, why.text
		case state != ValidationStateSecure:
			return state, 0, ""
		}
		nsecs, nsec3s = appendProofRecords(zs.RRs, nsecs, nsec3s)
	}
	state, code := ProveWildcardAnswer(zone, qname, labels, nsecs, nsec3s)
	if code == edeUnsupportedNSEC3Iterations {
		return state, code, fmt.Sprintf("NSEC3 iterations above the limit of %d", NSEC3MaxIterations())
	}
	return state, code, ""
}

// ProveWildcardAnswer reads what nsecs and nsec3s, records of zone whose
// signatures by zone the caller has verified, prove about an answer for qname
// that zone synthesized from a wildcard; labels is the Labels field of the
// RRSIG that verified the answer. It is the reading WildcardAnswerProof makes
// of the records that validate, for a caller that checks signatures with keys
// of its own, not the cache's: the chain walk of dog +sigchase. It looks at no
// signatures, cache or network.
//
// An NSEC that proves it (nsecWildcardAnswer): Secure. Otherwise the NSEC3
// verdict: Secure, Insecure through an Opt-Out span (RFC 5155 section 9.2),
// Insecure with EDE 27 over the iteration limit (RFC 9276). No proof: Bogus.
// The EDE code is 0 unless 27.
func ProveWildcardAnswer(zone, qname string, labels uint8, nsecs []*dns.NSEC, nsec3s []*dns.NSEC3) (ValidationState, uint16) {
	zone = dns.Fqdn(zone)
	qname = dns.CanonicalName(qname)
	if nsecWildcardAnswer(qname, labels, zone, nsecs) {
		return ValidationStateSecure, 0
	}
	if len(nsec3s) > 0 {
		v := newNSEC3Proof(zone, nsec3s, NSEC3MaxIterations()).wildcardAnswer(qname, labels)
		if v == nsec3OverLimit {
			return v.state(), edeUnsupportedNSEC3Iterations
		}
		return v.state(), 0
	}
	return ValidationStateBogus, 0
}

// nsecWildcardAnswer reports whether an NSEC in nsecs proves that qname does
// not exist in zone, and nothing between it and the wildcard's closest
// encloser, qname's last labels labels (RFC 4035 section 5.3.4). The NSEC:
//
//   - covers qname;
//   - proves that closest encloser: a longer one means a name between it and
//     qname exists, and the wildcard does not apply;
//   - has a next name that does not lie below qname, which would make qname
//     an empty non-terminal, a name that exists;
//   - has neither DNAME nor NS without SOA when its owner is an ancestor of
//     qname: the names below such an owner are not the zone's (nsecAboveCut).
func nsecWildcardAnswer(qname string, labels uint8, zone string, nsecs []*dns.NSEC) bool {
	ql := dns.SplitDomainName(qname)
	if int(labels) >= len(ql) {
		return false
	}
	ce := lastLabels(ql, int(labels))
	for _, nsec := range nsecs {
		if !nsecCoversName(qname, nsec) || dns.IsSubDomain(qname, nsec.NextDomain) {
			continue
		}
		if canonicalNameCompare(closestEncloser(qname, nsec, zone), ce) != 0 {
			continue
		}
		if nsecAboveCut(qname, nsec) {
			continue
		}
		return true
	}
	return false
}

// typeInList reports whether t is in bitmap, sorted or not.
func typeInList(t uint16, bitmap []uint16) bool {
	for _, b := range bitmap {
		if b == t {
			return true
		}
	}
	return false
}

// proofOwnedIn reports whether an NSEC or NSEC3 RRset can be zone's: an NSEC
// owned at or below zone, an NSEC3 owned directly below it.
func proofOwnedIn(set *core.RRset, zone string) bool {
	switch set.RRtype {
	case dns.TypeNSEC:
		return dns.IsSubDomain(zone, dns.Fqdn(set.Name))
	case dns.TypeNSEC3:
		return core.EqualNames(parentOf(dns.Fqdn(set.Name)), zone)
	}
	return false
}

// zoneProofSet returns set, an NSEC or NSEC3 RRset that can be zone's
// (proofOwnedIn), with zone's signatures alone; nil for any other set, or one
// zone did not sign.
func zoneProofSet(set *core.RRset, zone string) *core.RRset {
	if set == nil || !proofOwnedIn(set, zone) {
		return nil
	}
	return signedBy(set, zone)
}

// appendProofRecords appends the NSEC and NSEC3 records in rrs to nsecs and
// nsec3s.
func appendProofRecords(rrs []dns.RR, nsecs []*dns.NSEC, nsec3s []*dns.NSEC3) ([]*dns.NSEC, []*dns.NSEC3) {
	for _, rr := range rrs {
		switch r := rr.(type) {
		case *dns.NSEC:
			nsecs = append(nsecs, r)
		case *dns.NSEC3:
			nsec3s = append(nsec3s, r)
		}
	}
	return nsecs, nsec3s
}

// wildcardProofSets returns the NSEC and NSEC3 RRsets of authority that may be
// one of zones' proof (proofOwnedIn), each with that zone's RRSIGs only.
func wildcardProofSets(authority []*core.RRset, zones []string) []*core.RRset {
	var out []*core.RRset
	for _, set := range authority {
		if set == nil || (set.RRtype != dns.TypeNSEC && set.RRtype != dns.TypeNSEC3) {
			continue
		}
		for _, zone := range zones {
			if zs := zoneProofSet(set, zone); zs != nil {
				out = append(out, zs)
				break
			}
		}
	}
	return out
}

// answerOwner is the owner of rrset's records: the name its RRSIGs were made
// over, and the one a wildcard proof proves absent.
func answerOwner(rrset *core.RRset) string {
	if len(rrset.RRs) > 0 {
		return dns.Fqdn(rrset.RRs[0].Header().Name)
	}
	return dns.Fqdn(rrset.Name)
}

// ownerLabels is the label count of owner that an RRSIG Labels field is
// compared with: a leading "*" label is not counted (RFC 4034 section 3.1.3).
func ownerLabels(owner string) int {
	labels := dns.SplitDomainName(owner)
	if len(labels) > 0 && labels[0] == "*" {
		return len(labels) - 1
	}
	return len(labels)
}

// ExpansionSignature reports whether sig, over records owned by owner, was
// made over a wildcard: its Labels field is below owner's label count, a
// leading "*" label not counted (RFC 4034 section 3.1.3, RFC 4035 section
// 5.3.2). The chain walk of dog +sigchase asks it too, so that the two cannot
// tell expansions apart differently.
func ExpansionSignature(sig *dns.RRSIG, owner string) bool {
	return int(sig.Labels) < ownerLabels(owner)
}

// splitExpansionSignatures parts rrset's RRSIGs: those over its records that
// are expansion signatures, and the rest, in their order.
func splitExpansionSignatures(rrset *core.RRset) (rest, expansion []dns.RR) {
	owner := answerOwner(rrset)
	for _, rr := range rrset.RRSIGs {
		if sig, ok := rr.(*dns.RRSIG); ok && sig.TypeCovered == rrset.RRtype &&
			core.EqualNames(dns.Fqdn(sig.Hdr.Name), owner) && ExpansionSignature(sig, owner) {
			expansion = append(expansion, rr)
			continue
		}
		rest = append(rest, rr)
	}
	return rest, expansion
}

// hasExpansionSignature reports whether an RRSIG over rrset was made over a
// wildcard. Its callers do not ask it of a DNSKEY RRset, which is validated
// against the DS (ValidateDNSKEYs) and sits at a zone apex.
func hasExpansionSignature(rrset *core.RRset) bool {
	_, exp := splitExpansionSignatures(rrset)
	return len(exp) > 0
}

// signersOf is the Signer's Names of sigs, each once.
func signersOf(sigs []dns.RR) []string {
	var out []string
	for _, rr := range sigs {
		sig, ok := rr.(*dns.RRSIG)
		if !ok {
			continue
		}
		signer := dns.Fqdn(sig.SignerName)
		if !core.EqualNamesContains(out, signer) {
			out = append(out, signer)
		}
	}
	return out
}
