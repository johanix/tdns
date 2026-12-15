/*
 * Copyright (c) 2026 Johan Stenstam, johani@johani.org
 */
package tdns

import (
	"context"
	"errors"
	"fmt"
	"log"
	"slices"
	"strings"

	"github.com/johanix/tdns/v2/cache"
	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

// What the scanner has to see before it copies a child's data into the
// parent (#637).
//
// The delegation policy bound to the parent zone decides: the same policy that
// decides how a child's SIG(0) key is validated (selectMethod,
// truststore_verify.go). The scanner used to read the global scanner.options
// instead and never the policy, and it never validated CSYNC data at all, so a
// parent whose policy said require-dnssec applied NS changes from
// unauthenticated answers.
//
// Whatever the policy says, a CDS for a child that already has a DS validates
// Secure (RFC 7344 §6.2): the DS is the chain to validate it through, so there
// is no reason to accept one that does not. The §4.1 signer rule, a key in the
// DS RRset, is #641.
//
// require-dnssec: true
//   - CSYNC (RFC 7477 §2, §3): the SOA, the CSYNC and every RRset copied from
//     the child validate Secure, or the CSYNC is not processed.
//   - CDS for a child without a DS: a mechanism the policy lists, validated.
//     via-ns is RFC 9615; at-apex needs a CDS that validates at the apex.
//
// require-dnssec: false
//   - CSYNC, and CDS for a child without a DS, without validation, and the scan
//     response says so.
//
// What is validated is what the child's nameservers served, fetched directly
// with DO set and the RRSIGs kept, and handed to the IMR's validator. Asking the
// IMR for the RRsets instead would validate what it has cached, which right
// after a NOTIFY is typically the data the NOTIFY says has changed.

// ScanValidation says how the child data behind a scan result was
// authenticated. Empty means no decision was reached: the scan stopped before
// there was anything to copy.
type ScanValidation string

const (
	// ScanValidated: every RRset the result rests on validated Secure.
	ScanValidated ScanValidation = "validated"
	// ScanUnvalidated: accepted without validation, because the parent zone's
	// delegation policy does not require DNSSEC.
	ScanUnvalidated ScanValidation = "unvalidated"
	// ScanRefused: not processed, because the policy requires something the
	// child's data did not show.
	ScanRefused ScanValidation = "refused"
)

// scanRefusal is a refusal on trust grounds, as opposed to a failure to reach
// the child. The difference matters in computeCsyncDelta: a nameserver whose
// glue could not be fetched is skipped, but glue that was fetched and did not
// validate stops the whole CSYNC.
type scanRefusal struct{ msg string }

func (e *scanRefusal) Error() string { return e.msg }

func refusef(format string, args ...any) error {
	return &scanRefusal{msg: fmt.Sprintf(format, args...)}
}

func isScanRefusal(err error) bool {
	var r *scanRefusal
	return errors.As(err, &r)
}

// refuseScan marks a response refused and strips anything it would change.
func refuseScan(r *ScanTupleResponse, err error) {
	r.Error = true
	r.ErrorMsg = err.Error()
	r.Validation = ScanRefused
	r.ValidationReason = err.Error()
	r.DataChanged = false
	r.DSAdds, r.DSRemoves = nil, nil
	r.NSAdds, r.NSRemoves = nil, nil
	r.GlueAdds, r.GlueRemoves = nil, nil
}

// scanResponseChangesDelegation reports whether the engine applies a scan
// result. Only one that reached a trust decision, and was not refused, is
// applied; a result that carries changes without saying how its data was
// authenticated is not.
func scanResponseChangesDelegation(resp ScanTupleResponse) bool {
	if resp.Error || !resp.DataChanged {
		return false
	}
	if resp.Validation != ScanValidated && resp.Validation != ScanUnvalidated {
		return false
	}
	return len(resp.DSAdds)+len(resp.DSRemoves)+len(resp.NSAdds)+len(resp.NSRemoves)+
		len(resp.GlueAdds)+len(resp.GlueRemoves) > 0
}

func (p DelegationPolicy) hasMechanism(mech string) bool {
	for _, m := range p.Mechanisms {
		if m == mech {
			return true
		}
	}
	return false
}

// askChild asks every nameserver in nsRRset for (qname, qtype) and reports
// whether they agree. The RRset carries the RRSIGs of the first answer.
func (scanner *Scanner) askChild(ctx context.Context, qname string, qtype uint16, nsRRset *core.RRset, lg *log.Logger) (*core.RRset, bool, error) {
	rrset, _, inSync, err := scanner.askChildWithDenial(ctx, qname, qtype, nsRRset, lg)
	return rrset, inSync, err
}

// askChildWithDenial is askChild, and the authority section of the first
// answer, grouped into RRsets: when it is empty, the proof that there is no
// such RRset; when it was synthesized from a wildcard, the proof that goes
// with it.
func (scanner *Scanner) askChildWithDenial(ctx context.Context, qname string, qtype uint16, nsRRset *core.RRset, lg *log.Logger) (*core.RRset, []*core.RRset, bool, error) {
	if scanner.queryChild != nil {
		return scanner.queryChild(ctx, qname, qtype, nsRRset)
	}
	return scanner.queryAllNSAndCompareWithDenial(ctx, qname, qtype, nsRRset, scanner.imr(), lg)
}

// askChildServers asks every nameserver in nsRRset for (qname, qtype) and
// returns what each one that answered said, in the order of nsRRset, without
// comparing the answers. A nameserver that gives no answer is left out, as
// askChild leaves it out; no answer from any of them is an error. glue, the A
// and AAAA records of the nameservers that the caller knows, says where to ask
// those nameservers; the others are looked up (queryAllNS).
func (scanner *Scanner) askChildServers(ctx context.Context, qname string, qtype uint16, nsRRset *core.RRset, glue []dns.RR, lg *log.Logger) ([]childAnswer, error) {
	var answers []childAnswer
	var queryErrors []string
	var err error
	if scanner.queryChildServers != nil {
		answers, err = scanner.queryChildServers(ctx, qname, qtype, nsRRset)
	} else {
		answers, queryErrors, err = scanner.queryAllNS(ctx, qname, qtype, nsRRset, glue, scanner.imr(), lg)
	}
	if err != nil {
		return nil, err
	}
	if len(answers) == 0 {
		return nil, errNoChildAnswers(qtype, queryErrors)
	}
	for i := range answers {
		if answers[i].RRset == nil {
			answers[i].RRset = &core.RRset{Name: qname, Class: dns.ClassINET, RRtype: qtype}
		}
	}
	return answers, nil
}

// nsSerial is the SOA serial one nameserver of the child serves.
type nsSerial struct {
	NS     string
	Serial uint32
}

// serialAt returns the serial ns serves, and whether serials has one for it.
func serialAt(serials []nsSerial, ns string) (uint32, bool) {
	for _, s := range serials {
		if core.EqualNames(s.NS, ns) {
			return s.Serial, true
		}
	}
	return 0, false
}

// childSOASerials asks every nameserver in nsRRset for childZone's SOA and
// returns the serial each one that answered serves. The serials are not
// compared: the nameservers of a zone that several providers sign each count
// their own (RFC 9975 §3.2). A nameserver that answers that there is no SOA is
// an error.
//
// Under a policy that requires DNSSEC every nameserver's SOA validates Secure
// or the result is a refusal (requireSecureAnswers), as the one SOA the
// nameservers had to agree on did through securedChildRRsetFetcher. A missing
// SOA is an absenceNotProven error unless its absence is proven, as there.
func (scanner *Scanner) childSOASerials(ctx context.Context, childZone string, nsRRset *core.RRset, pol DelegationPolicy, lg *log.Logger) ([]nsSerial, error) {
	answers, err := scanner.askChildServers(ctx, childZone, dns.TypeSOA, nsRRset, nil, lg)
	if err != nil {
		return nil, err
	}
	var serials []nsSerial
	var none []string
	for _, a := range answers {
		var soa *dns.SOA
		for _, rr := range a.RRset.RRs {
			if s, ok := rr.(*dns.SOA); ok {
				soa = s
				break
			}
		}
		if soa == nil {
			if pol.RequireDnssec {
				if err := scanner.proveAbsent(ctx, childZone, childZone, dns.TypeSOA, a.Denial); err != nil {
					return nil, err
				}
			}
			none = append(none, a.NS)
			continue
		}
		serials = append(serials, nsSerial{NS: a.NS, Serial: soa.Serial})
	}
	if len(none) == len(answers) {
		return nil, fmt.Errorf("the child's nameservers serve no SOA for %s", childZone)
	}
	if len(none) > 0 {
		return nil, fmt.Errorf("the child's nameservers do not all serve an SOA for %s: none at %s", childZone, strings.Join(none, ", "))
	}
	if pol.RequireDnssec {
		if err := scanner.requireSecureAnswers(ctx, answers, pol); err != nil {
			return nil, err
		}
	}
	return serials, nil
}

// validateChildData runs the IMR's validator over an RRset fetched from the
// child, with the authority section it came with: an RRset synthesized from a
// wildcard is validated with the proof that its name does not exist.
func (scanner *Scanner) validateChildData(ctx context.Context, rrset *core.RRset, authority []*core.RRset) (cache.ValidationState, error) {
	if scanner.validateRRset != nil {
		return scanner.validateRRset(ctx, rrset)
	}
	imr := scanner.imr()
	if imr == nil || imr.Cache == nil {
		return cache.ValidationStateNone, errors.New("no IMR available to validate with")
	}
	v, err := imr.Cache.ValidateAnswer(ctx, rrset, authority)
	return v.State, err
}

// validateChildDenial runs the IMR's validator over the proof a child
// nameserver sent that there is no qname qtype RRset.
func (scanner *Scanner) validateChildDenial(ctx context.Context, qname string, qtype uint16, proof []*core.RRset) (cache.ValidationState, error) {
	if scanner.validateDenial != nil {
		return scanner.validateDenial(ctx, qname, qtype, proof)
	}
	imr := scanner.imr()
	if imr == nil || imr.Cache == nil {
		return cache.ValidationStateNone, errors.New("no IMR available to validate with")
	}
	state, _, err := imr.Cache.ValidateNegativeResponse(ctx, qname, qtype, dns.RcodeSuccess, proof)
	return state, err
}

// absenceNotProven: the child's nameservers agree that they serve no such
// RRset, and under a policy that requires DNSSEC the proof of that did not
// validate Secure. Not a refusal (scanRefusal): nothing is copied from the
// child on it, and the glue it concerns stays as the parent holds it.
type absenceNotProven struct{ msg string }

func (e *absenceNotProven) Error() string { return e.msg }

func isAbsenceNotProven(err error) bool {
	var a *absenceNotProven
	return errors.As(err, &a)
}

// proveAbsent returns nil when proof, the authority section a child
// nameserver sent with an empty answer, validates as a Secure denial of qname
// qtype and is the child zone's own NODATA for it (childNodataProof), and an
// absenceNotProven otherwise.
//
// RFC 7477 §3.2.2 removes a glue type the child no longer serves, and §3 wants
// everything the parent acts on validated, the absence included (#779). A
// proof that does not validate Secure changes nothing, whatever the verdict.
// Bogus included: a secondary that sends no NSEC records for a signed zone,
// as tdns secondaries did before #770, has its denials judged Bogus, and
// refusing the whole CSYNC over one would block every change the child makes
// while it keeps that nameserver.
func (scanner *Scanner) proveAbsent(ctx context.Context, childZone, qname string, qtype uint16, proof []*core.RRset) error {
	what := fmt.Sprintf("%s %s", qname, dns.TypeToString[qtype])
	state, err := scanner.validateChildDenial(ctx, qname, qtype, proof)
	switch {
	case state == cache.ValidationStateSecure && err == nil:
		if !childNodataProof(proof, childZone, qname, qtype) {
			return &absenceNotProven{msg: fmt.Sprintf("no %s served, and the proof that there is none is not %s's own NSEC at %s", what, childZone, qname)}
		}
		return nil
	case len(proof) == 0:
		return &absenceNotProven{msg: fmt.Sprintf("no %s served, and no proof that there is none", what)}
	case err != nil:
		return &absenceNotProven{msg: fmt.Sprintf("no %s served, and the proof that there is none is %s: %v", what, validationStateName(state), err)}
	default:
		return &absenceNotProven{msg: fmt.Sprintf("no %s served, and the proof that there is none is %s", what, validationStateName(state))}
	}
}

// childNodataProof reports whether proof is what a NODATA answer from the
// child zone is made of: the child's SOA, and an NSEC the child signed, owned
// by qname, whose bitmap lists neither qtype nor CNAME (RFC 4035 §5.4).
//
// The validator's Secure verdict says the proof's signatures hold, not that it
// proves this. It takes any ancestor's SOA, and an NSEC that covers qname as a
// proof that qname does not exist, whatever rcode was asked about. The
// parent's own NSEC at the zone cut covers every name below it, and the
// scanner runs for the parent, so that NSEC always validates: replayed by a
// child nameserver that still serves the glue, it would have the glue removed
// (#780 review, F1). An NSEC without the child's signature proves nothing
// here, even beside one that validated.
func childNodataProof(proof []*core.RRset, childZone, qname string, qtype uint16) bool {
	var childSOA, nodata bool
	for _, set := range proof {
		switch set.RRtype {
		case dns.TypeSOA:
			childSOA = childSOA || core.EqualNames(set.Name, childZone)
		case dns.TypeNSEC:
			if !core.EqualNames(set.Name, qname) || !signedBy(set, childZone) {
				continue
			}
			for _, rr := range set.RRs {
				nsec, ok := rr.(*dns.NSEC)
				if ok && !slices.Contains(nsec.TypeBitMap, qtype) && !slices.Contains(nsec.TypeBitMap, dns.TypeCNAME) {
					nodata = true
				}
			}
		}
	}
	return childSOA && nodata
}

// signedBy reports whether set carries an RRSIG made by zone.
func signedBy(set *core.RRset, zone string) bool {
	for _, rr := range set.RRSIGs {
		if sig, ok := rr.(*dns.RRSIG); ok && core.EqualNames(sig.SignerName, zone) {
			return true
		}
	}
	return false
}

func validationStateName(s cache.ValidationState) string {
	if name, ok := cache.ValidationStateToString[s]; ok {
		return name
	}
	return "not validated"
}

// requireSecure returns nil when rrset validates Secure, and otherwise a
// refusal that names the policy, the RRset and the verdict.
func (scanner *Scanner) requireSecure(ctx context.Context, rrset *core.RRset, pol DelegationPolicy) error {
	return scanner.requireSecureAnswer(ctx, rrset, nil, pol)
}

// requireSecureAnswer is requireSecure for an RRset that came with the
// authority section of its answer (askChildWithDenial).
func (scanner *Scanner) requireSecureAnswer(ctx context.Context, rrset *core.RRset, authority []*core.RRset, pol DelegationPolicy) error {
	return scanner.requireSecureBecause(ctx, rrset, authority, fmt.Sprintf("delegation policy %q requires DNSSEC", pol.Name))
}

// requireSecureBecause is requireSecure with the reason validation is required
// given by the caller, for a refusal that says why.
func (scanner *Scanner) requireSecureBecause(ctx context.Context, rrset *core.RRset, authority []*core.RRset, why string) error {
	what := fmt.Sprintf("%s %s", rrset.Name, dns.TypeToString[rrset.RRtype])
	state, err := scanner.validateChildData(ctx, rrset, authority)
	if err != nil {
		return refusef("%s, and %s could not be validated: %v", why, what, err)
	}
	if state != cache.ValidationStateSecure {
		return refusef("%s, and %s is %s", why, what, validationStateName(state))
	}
	return nil
}

// requireSecureAnswers is requireSecureAnswer for what each nameserver
// answered, where the answers are not required to be the same: every one of
// them validates Secure, with the RRSIGs and the authority section its
// nameserver sent, or the result is a refusal.
//
// Answers that carry the same records are one copy, validated once, through
// the first nameserver that served it, as an RRset the nameservers agree on
// is (askChild). Where the nameservers serve different copies, the refusal
// names the nameserver whose copy it is.
func (scanner *Scanner) requireSecureAnswers(ctx context.Context, answers []childAnswer, pol DelegationPolicy) error {
	var copies []childAnswer
	for _, a := range answers {
		same := func(c childAnswer) bool {
			differ, _, _ := core.RRsetDiffer(a.RRset.Name, a.RRset.RRs, c.RRset.RRs, a.RRset.RRtype, discardLog, false, false)
			return !differ
		}
		if !slices.ContainsFunc(copies, same) {
			copies = append(copies, a)
		}
	}
	for _, c := range copies {
		if err := scanner.requireSecureAnswer(ctx, c.RRset, c.Denial, pol); err != nil {
			if len(copies) > 1 {
				return refusef("%v (as served by %s)", err, c.NS)
			}
			return err
		}
	}
	return nil
}

// securedChildRRsetFetcher is childRRsetFetcher for a parent whose policy
// requires DNSSEC. An RRset the child's nameservers agree on is handed on only
// if it validates Secure (RFC 7477 §2: the parental agent "MUST perform DNSSEC
// validation of any data to be copied from the child to the parent").
//
// An empty RRset the nameservers agree on is handed on only if the proof the
// first of them sent validates Secure and is childZone's own NODATA for the
// name (proveAbsent): RFC 7477 wants the absence validated too. Otherwise it
// is an absenceNotProven error, and the glue pass leaves that nameserver's
// glue of that type as it is (computeCsyncDelta).
func (scanner *Scanner) securedChildRRsetFetcher(pol DelegationPolicy, childZone string, nsRRset *core.RRset, lg *log.Logger) childRRsetFetcher {
	return func(ctx context.Context, name string, qtype uint16) ([]dns.RR, bool, error) {
		rrset, authority, inSync, err := scanner.askChildWithDenial(ctx, name, qtype, nsRRset, lg)
		if err != nil {
			return nil, false, err
		}
		if !inSync {
			// Every caller stops on a disagreement; there is no one RRset to
			// validate.
			if rrset == nil {
				return nil, false, nil
			}
			return rrset.RRs, false, nil
		}
		if rrset == nil || len(rrset.RRs) == 0 {
			if err := scanner.proveAbsent(ctx, childZone, name, qtype, authority); err != nil {
				return nil, false, err
			}
			return nil, true, nil
		}
		if err := scanner.requireSecureAnswer(ctx, rrset, authority, pol); err != nil {
			return nil, false, err
		}
		return rrset.RRs, true, nil
	}
}

// checkDSMatchesChildKeys refuses a DS change that would leave the child with a
// DS RRset matching none of the DNSKEYs it publishes: applied, it would make
// the child's whole zone bogus. A CDS that validates can still ask for that --
// a typo in a digest, a CDS for a key not yet published or already withdrawn.
//
// The rule is the one a DS change by DNS UPDATE or the API meets
// (CheckDelegationCoherence): at least one DS of the resulting RRset matches a
// published key, an empty RRset (going insecure) is allowed, and for a child
// that already has a DS the DNSKEY RRset must validate, or be signed by a key
// matching the DS the parent holds, and a DS that is withdrawn must leave every
// nameserver's copy of it signed by a key the resulting DS RRset matches. The
// DNSKEYs are asked of the child's nameservers, as the CDS was, and they must
// agree on them. Each nameserver's copy is judged: they agree on the keys, and
// differ in the signatures when several providers sign the child (#925).
func (scanner *Scanner) checkDSMatchesChildKeys(ctx context.Context, childZone string, nsRRset *core.RRset,
	currentDS, adds, removes []dns.RR, lg *log.Logger) error {
	var actions []dns.RR
	for _, rr := range adds {
		cp := dns.Copy(rr)
		cp.Header().Class = dns.ClassINET
		actions = append(actions, cp)
	}
	for _, rr := range removes {
		cp := dns.Copy(rr)
		cp.Header().Class = dns.ClassNONE
		actions = append(actions, cp)
	}
	var servers childServers
	if nsRRset != nil {
		servers.NS = nsRRset.RRs
	}
	fetch := func(child string, _ childServers) ([]dnskeyCopy, error) {
		answers, err := scanner.askChildServers(ctx, child, dns.TypeDNSKEY, nsRRset, nil, lg)
		if err != nil {
			return nil, err
		}
		rrsets := make([]*core.RRset, len(answers))
		for i, a := range answers {
			rrsets[i] = a.RRset
		}
		keys, inSync, err := compareChildAnswers(child, dns.TypeDNSKEY, rrsets, nil, lg, scanner.Verbose, scanner.Debug)
		if err != nil {
			return nil, err
		}
		if !inSync {
			return nil, errors.New("the child's nameservers do not agree on its DNSKEY RRset")
		}
		if keys == nil || len(keys.RRs) == 0 {
			return nil, fmt.Errorf("%s publishes no DNSKEY RRset", child)
		}
		// Every nameserver's copy is judged, each signed by its own signer's key
		// (#925): the nameservers agree on the keys, not on the signatures.
		copies := make([]dnskeyCopy, 0, len(answers))
		secure := false
		for _, a := range answers {
			c := dnskeyCopy{Server: a.NS, RRset: a.RRset}
			// Validation matters only where a DS already exists (see
			// CheckDelegationCoherence); a child waiting for its first DS has no
			// chain to validate through. Without a verdict the DS the parent holds
			// still decides. One copy that validates Secure is all the check asks
			// of the resolver, so the rest are not put to it.
			if len(currentDS) > 0 && !secure {
				if state, err := scanner.validateChildData(ctx, a.RRset, nil); err == nil {
					c.State = state
					secure = state == cache.ValidationStateSecure
				}
			}
			copies = append(copies, c)
		}
		return withSilentServers(copies, servers.NS), nil
	}
	if err := CheckDelegationCoherence(childZone, servers, currentDS, actions, fetch); err != nil {
		return refusef("%v", err)
	}
	return nil
}

// authenticateCDS decides whether cds, which every one of the child's
// nameservers serves, may change the child's DS RRset under the parent zone's
// delegation policy. It returns the RRset to act on (the RFC 9615 path uses the
// signaling-name copy), how it was authenticated and why; or a refusal.
func (scanner *Scanner) authenticateCDS(ctx context.Context, childZone string, nsRRset, cds *core.RRset,
	hasDS bool, pol DelegationPolicy, lg *log.Logger) (*core.RRset, ScanValidation, string, error) {

	if hasDS {
		// RFC 7344 §6.2: the parental agent obtains a validated CDS. With a DS in
		// place the chain to validate it through exists, so it is validated
		// whatever the policy's require-dnssec says; that setting only decides
		// what is accepted from a child that has no DS yet. Otherwise an unsigned
		// or wrong CDS could replace a working DS and break the child.
		if err := scanner.requireSecureBecause(ctx, cds, nil, "the child has a DS, so its CDS must validate"); err != nil {
			return nil, ScanRefused, "", err
		}
		return cds, ScanValidated, "CDS validated through the child's DS", nil
	}

	// No DS: a bootstrap, through a mechanism the policy lists.
	if pol.hasMechanism("via-ns") {
		sigCDS, allValidated, err := scanner.queryCDSAtSignalingNames(ctx, childZone, nsRRset, cds, pol.RequireDnssec, lg)
		if err != nil {
			return nil, ScanRefused, "", refusef("delegation policy %q: RFC 9615 signaling verification failed: %v", pol.Name, err)
		}
		if sigCDS != nil {
			if allValidated {
				return sigCDS, ScanValidated, "CDS validated at the RFC 9615 signaling names", nil
			}
			return sigCDS, ScanUnvalidated, fmt.Sprintf("CDS found at the RFC 9615 signaling names; delegation policy %q does not require DNSSEC", pol.Name), nil
		}
		// Every nameserver is inside the child, so there is no signaling name.
	}
	if pol.hasMechanism("at-apex") {
		if pol.RequireDnssec {
			if err := scanner.requireSecure(ctx, cds, pol); err != nil {
				return nil, ScanRefused, "", err
			}
			return cds, ScanValidated, "CDS validated at the child's apex", nil
		}
		// RFC 8078 §3.3 "Accept after Delay" is monitoring over time. Only a
		// single check exists, so a config asking for more gets nothing rather
		// than less than it asked for.
		if scanner.AtApexChecks > 1 {
			return nil, ScanRefused, "", refusef("scanner.at-apex.checks is %d, but only one check is implemented: an unvalidated at-apex bootstrap is refused", scanner.AtApexChecks)
		}
		return cds, ScanUnvalidated, fmt.Sprintf("RFC 8078 at-apex bootstrap after one check; delegation policy %q does not require DNSSEC", pol.Name), nil
	}
	return nil, ScanRefused, "", refusef("delegation policy %q has no bootstrap mechanism that applies to %s (mechanisms %v)", pol.Name, childZone, pol.Mechanisms)
}

// retiredScannerOptions are the scanner.options tokens that used to decide
// what the scanner trusted, and the policy setting that decides it now.
var retiredScannerOptions = []struct{ option, replacement string }{
	{"no-dnssec-validation", "require-dnssec: false in the delegation policy bound to the parent zone"},
	{"at-apex", "at-apex in the mechanisms of the delegation policy bound to the parent zone"},
	// The scanner option was at-ns; the mechanism that replaces it is via-ns.
	{"at-ns", "via-ns in the mechanisms of the delegation policy bound to the parent zone"},
}

// logTrustConfig reports, at startup, scanner settings that no longer do what
// they say.
func (scanner *Scanner) logTrustConfig() {
	for _, r := range retiredScannerOptions {
		if scanner.HasOption(r.option) {
			lg.Warn("ScannerEngine: scanner.options no longer decides what the scanner trusts; the parent zone's delegation policy does",
				"option", r.option, "instead", r.replacement)
		}
	}
	if scanner.AtApexChecks > 1 {
		lg.Error("ScannerEngine: scanner.at-apex.checks > 1 is not implemented; an unvalidated at-apex CDS bootstrap will be refused",
			"checks", scanner.AtApexChecks)
	}
}

// noteIgnoredOptions says, at the point it matters, that no-dnssec-validation
// has no effect under a policy that requires DNSSEC.
func (scanner *Scanner) noteIgnoredOptions(pol DelegationPolicy, parent, child string) {
	if pol.RequireDnssec && scanner.HasOption("no-dnssec-validation") {
		lg.Warn("ScannerEngine: scanner.options no-dnssec-validation is ignored: the parent zone's delegation policy requires DNSSEC",
			"parent", parent, "child", child, "policy", pol.Name)
	}
}
