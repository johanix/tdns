/*
 * Copyright (c) 2024 Johan Stenstam, johani@johani.org
 *
 * Validation of a child's bootstrapped SIG(0) key, as
 * draft-ietf-dnsop-delegation-mgmt-via-ddns-03 §"Bootstrapping the Child's
 * Key" has it. The receiver selects the method from the child's DNSSEC status
 * (selectMethod): at-apex for a child with a DS, via-ns for one whose
 * nameservers publish signaling records, unsigned otherwise. The policy's
 * mechanisms say which of them the receiver is willing to use; a method that
 * fails is not remedied by a weaker one.
 */
package tdns

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net"
	"slices"
	"strings"
	"time"

	"github.com/johanix/tdns/v2/cache"
	core "github.com/johanix/tdns/v2/core"
	imrcore "github.com/johanix/tdns/v2/imr"
	"github.com/miekg/dns"
)

// childKeyQuery looks up the KEY RRset at a signal name through the IMR, with
// DNSSEC validation.
//
// Fresh, past the IMR cache (ImrQueryFresh). An attempt is only worth making
// if it can see what changed since the last one, and a KEY published after
// the first attempt would otherwise sit behind that attempt's cached NXDOMAIN
// for the whole negative TTL (#677).
//
// Indirected so a test can see which names are asked, and answer them,
// without standing up an IMR. Production code MUST NOT reassign this, nor the
// other seams below. Tests reassign them and restore the originals via
// t.Cleanup.
var childKeyQuery = func(ctx context.Context, imr *Imr, name string) (*ImrResponse, error) {
	if imr == nil {
		return nil, errors.New("IMR engine not available")
	}
	return imr.ImrQueryFresh(ctx, name, dns.TypeKEY, dns.ClassINET)
}

// childKeyAsk asks the nameserver at addr (host:port) for the KEY RRset at
// qname, over transport ("udp" or "tcp") with the DO bit set, and returns it
// with the RRSIGs that came with it and, when there is no KEY, the authority
// section. Any failure to get an authoritative NOERROR answer is an error:
// errChildKeyNoResponse when nothing came back, errChildKeyTruncated for a
// truncated UDP answer, and another error for an answer that is not good
// enough (an error rcode, not authoritative), which the address did send.
//
// Which transports are used is childKeyAskAddress's business. It asks
// directly, not through the scanner's AuthQueryEngine, which serves one query
// at a time: key verification must not hold up the scanner, and must stop
// when its context does.
var childKeyAsk = func(ctx context.Context, addr, qname, transport string) (*core.RRset, []*core.RRset, error) {
	m := new(dns.Msg)
	m.SetQuestion(qname, dns.TypeKEY)
	m.RecursionDesired = false
	m.SetEdns0(dns.DefaultMsgSize, true)
	c := &dns.Client{Net: transport, Timeout: childKeyQueryTimeout}
	res, _, err := c.ExchangeContext(ctx, m, addr)
	if err != nil {
		return nil, nil, fmt.Errorf("%w over %s: %v", errChildKeyNoResponse, transport, err)
	}
	if res.Truncated {
		return nil, nil, errChildKeyTruncated
	}
	if res.Rcode != dns.RcodeSuccess {
		return nil, nil, fmt.Errorf("rcode %s", dns.RcodeToString[res.Rcode])
	}
	if !res.Authoritative {
		return nil, nil, errors.New("the answer is not authoritative")
	}
	rrset := &core.RRset{Name: qname, Class: dns.ClassINET, RRtype: dns.TypeKEY}
	for _, rr := range res.Answer {
		if !core.EqualNames(rr.Header().Name, qname) {
			continue
		}
		switch rr := rr.(type) {
		case *dns.KEY:
			rrset.RRs = append(rrset.RRs, rr)
		case *dns.RRSIG:
			if rr.TypeCovered == dns.TypeKEY {
				rrset.RRSIGs = append(rrset.RRSIGs, rr)
			}
		}
	}
	var authority []*core.RRset
	if len(rrset.RRs) == 0 {
		authority = imrcore.AuthorityRRsets(res.Ns)
	}
	return rrset, authority, nil
}

var (
	// errChildKeyNoResponse: nothing came back from the address over the
	// transport asked (a timeout, a refused connection).
	errChildKeyNoResponse = errors.New("no response")
	// errChildKeyTruncated: the answer over UDP came back truncated.
	errChildKeyTruncated = errors.New("the answer over UDP is truncated")
	// errChildKeyUnreachable: the address answered neither over UDP nor over
	// TCP (childKeyAskAddress).
	errChildKeyUnreachable = errors.New("no response over UDP or TCP")
)

// childKeyTransports says how the addresses of the child's nameservers are
// asked.
type childKeyTransports int

const (
	// childKeyUDPThenTCP: over UDP, and again over TCP when UDP brings no
	// response or a truncated one. An address that answers neither is
	// unreachable, and the next one is asked; a nameserver unreachable at
	// every address is skipped (askNameserver). at-apex and via-ns.
	childKeyUDPThenTCP childKeyTransports = iota
	// childKeyTCPOnly: over TCP only. An address that does not answer is
	// passed over for the next, but a nameserver none of whose addresses
	// answers is silence, never skipped. The unsigned method (§"When Child Zone Is
	// Unsigned": "The lookups MUST use TCP").
	childKeyTCPOnly
)

// childKeyAskAddress asks the nameserver at addr for the KEY RRset at qname,
// as how says (childKeyTransports). Under childKeyUDPThenTCP an address that
// sent no response over either transport gives errChildKeyUnreachable; one
// that answered over UDP, even truncated, is never unreachable.
func childKeyAskAddress(ctx context.Context, addr, qname string, how childKeyTransports) (*core.RRset, []*core.RRset, error) {
	if how == childKeyTCPOnly {
		return childKeyAsk(ctx, addr, qname, "tcp")
	}
	rrset, authority, err := childKeyAsk(ctx, addr, qname, "udp")
	switch {
	case err == nil:
		return rrset, authority, nil
	case errors.Is(err, errChildKeyTruncated):
		return childKeyAsk(ctx, addr, qname, "tcp")
	case errors.Is(err, errChildKeyNoResponse):
		rrset, authority, terr := childKeyAsk(ctx, addr, qname, "tcp")
		if errors.Is(terr, errChildKeyNoResponse) {
			return nil, nil, fmt.Errorf("%w (%v; %v)", errChildKeyUnreachable, err, terr)
		}
		return rrset, authority, terr
	default:
		return nil, nil, err
	}
}

// childKeyAddresses returns the addresses of nameserver ns of one family
// (qtype A or AAAA), for a family the parent holds no glue in.
var childKeyAddresses = func(ctx context.Context, imr *Imr, ns string, qtype uint16) ([]string, error) {
	if imr == nil {
		return nil, errChildKeyNoImr
	}
	resp, err := imr.ImrQuery(ctx, ns, qtype, dns.ClassINET)
	return childKeyAddressesFrom(resp, err)
}

// childKeyAddressesFrom reads the addresses out of what the IMR answered for
// a nameserver's A or AAAA RRset. A response that carries an error is a
// failed lookup, like an error returned: it has no addresses to give. A
// denial is no addresses, and no failure.
func childKeyAddressesFrom(resp *ImrResponse, err error) ([]string, error) {
	if err != nil {
		return nil, err
	}
	if resp == nil {
		return nil, nil
	}
	if resp.Error {
		msg := resp.ErrorMsg
		if msg == "" {
			msg = "the lookup failed"
		}
		return nil, errors.New(msg)
	}
	if resp.RRset == nil {
		return nil, nil
	}
	var out []string
	for _, rr := range resp.RRset.RRs {
		switch rr := rr.(type) {
		case *dns.A:
			out = append(out, rr.A.String())
		case *dns.AAAA:
			out = append(out, rr.AAAA.String())
		}
	}
	return out, nil
}

// childKeyValidate runs the IMR's validator over an answer a nameserver gave.
var childKeyValidate = func(ctx context.Context, imr *Imr, rrset *core.RRset, authority []*core.RRset) (cache.ValidationState, error) {
	if imr == nil || imr.Cache == nil {
		return cache.ValidationStateNone, errChildKeyNoImr
	}
	v, err := imr.Cache.ValidateAnswer(ctx, rrset, authority)
	return v.State, err
}

const (
	// childKeyQueryTimeout bounds one query to one nameserver address.
	childKeyQueryTimeout = 5 * time.Second
)

var errChildKeyNoImr = errors.New("IMR engine not yet available")

// A verification attempt ends in one of four ways. Accepted returns the
// method. Otherwise the reason says why not, and its kind says what the
// retry loop (runChildKeyVerification) does with it:
//
//   - final (errChildKeyFinal): no further attempt can change it; the failure
//     is recorded at once.
//   - silent (errChildKeySilent): a nameserver, or a lookup the method needs,
//     gave no answer. "A nameserver that does not respond SHOULD be retried
//     later ... the key stays 'known' until every nameserver has responded"
//     (§"When Child Zone Is DNSSEC-signed"). Never recorded as a failure:
//     the key stays known, and the child key sweep tries again.
//   - anything else: not yet. Something answered, but not what validation
//     needs (the KEY not published there yet, the nameservers disagreeing).
//     Retried; recorded as a failure when the attempts run out.
var (
	errChildKeyFinal  = errors.New("a further attempt cannot change this verdict")
	errChildKeySilent = errors.New("not every nameserver or lookup answered")
	// errChildKeyInsecureWithDS marks a not-yet verdict that holds a KEY
	// validated insecure while the parent holds a DS for the child: perhaps
	// the resolver's verdict from before the DS was published
	// (runChildKeyVerification asks again once the resolver rechecks).
	errChildKeyInsecureWithDS = errors.New("a KEY validated insecure while the parent holds a DS")
)

type childKeyNotYetError struct {
	msg            string
	insecureWithDS bool
}

func (e *childKeyNotYetError) Error() string { return e.msg }
func (e *childKeyNotYetError) Is(target error) bool {
	return e.insecureWithDS && target == errChildKeyInsecureWithDS
}

type childKeyFinalError struct{ msg string }

func (e *childKeyFinalError) Error() string        { return e.msg }
func (e *childKeyFinalError) Is(target error) bool { return target == errChildKeyFinal }

type childKeySilentError struct{ msg string }

func (e *childKeySilentError) Error() string        { return e.msg }
func (e *childKeySilentError) Is(target error) bool { return target == errChildKeySilent }

// childKeyIssues collects what stands between an attempt and acceptance, by
// kind, so that the reason names every one.
type childKeyIssues struct {
	final, notYet, silent []string
	insecureWithDS        bool
}

func (c *childKeyIssues) finalf(format string, args ...any) {
	c.final = append(c.final, fmt.Sprintf(format, args...))
}
func (c *childKeyIssues) notYetf(format string, args ...any) {
	c.notYet = append(c.notYet, fmt.Sprintf(format, args...))
}
func (c *childKeyIssues) silentf(format string, args ...any) {
	c.silent = append(c.silent, fmt.Sprintf(format, args...))
}

// insecureWithDSf is notYetf for a KEY validated insecure while the parent
// holds a DS (errChildKeyInsecureWithDS).
func (c *childKeyIssues) insecureWithDSf(format string, args ...any) {
	c.notYetf(format, args...)
	c.insecureWithDS = true
}

// err sums the issues up, nil when there are none. A final issue makes the
// whole verdict final. Otherwise an answer that was not good enough outranks
// silence: what a nameserver did say is evidence, and the attempts run out on
// it, while silence alone keeps the key known indefinitely.
func (c *childKeyIssues) err() error {
	all := strings.Join(append(append(append([]string(nil), c.final...), c.notYet...), c.silent...), "; ")
	switch {
	case len(c.final) > 0:
		return &childKeyFinalError{msg: all}
	case len(c.notYet) > 0:
		return &childKeyNotYetError{msg: all, insecureWithDS: c.insecureWithDS}
	case len(c.silent) > 0:
		return &childKeySilentError{msg: all}
	}
	return nil
}

// childDelegation is the child's delegation as the parent holds it: read from
// the parent's own zone data, never resolved. The parent is authoritative for
// the delegation, so it has nothing to resolve and nothing to validate, and
// the child does not get to choose which nameservers are asked about its own
// key (#677: an IMR-cached NS RRset sent every attempt to the old
// nameservers).
type childDelegation struct {
	child, parent string
	nsRRset       *core.RRset
	hasDS         bool
	glue          map[string][]string // NS name -> addresses the parent holds
}

// readChildDelegation reads childZone's delegation from parentZone. Read at
// every attempt rather than once, so a delegation update that lands after the
// key upload is seen by the next attempt. An error means there is nothing to
// ask yet, which another attempt may change.
//
// When the delegating zone itself is what is missing (none known, not held
// here, not loaded yet) the error is silence (errChildKeySilent): that says
// nothing about the child, and is never recorded against its key. A
// delegating zone that holds no delegation for the child is not yet.
//
// The NS set, the DS and the glue are read from one published snapshot of
// the delegating zone, so that a publish between two reads cannot pair the NS
// set of one state of the zone with the DS of another.
func readChildDelegation(parentZone, childZone string) (*childDelegation, error) {
	if parentZone == "" {
		return nil, &childKeySilentError{msg: fmt.Sprintf("no delegating zone known for %s", childZone)}
	}
	if core.EqualNames(parentZone, childZone) {
		return nil, fmt.Errorf("%s cannot be its own delegating zone", childZone)
	}
	pzd, ok := Zones.Get(parentZone)
	if !ok {
		return nil, &childKeySilentError{msg: fmt.Sprintf("this server is not authoritative for %s, the zone delegating %s", parentZone, childZone)}
	}
	if !pzd.Ready || pzd.ZoneStore != MapZone {
		return nil, &childKeySilentError{msg: fmt.Sprintf("cannot read the delegation of %s from %s: %v", childZone, parentZone, ErrZoneNotReady)}
	}
	snap := pzd.publishedSnapshot()
	if snap == nil {
		return nil, &childKeySilentError{msg: fmt.Sprintf("cannot read the delegation of %s from %s: nothing published yet", childZone, parentZone)}
	}
	child := dns.Fqdn(childZone)
	var nsRRset, dsRRset core.RRset
	if owner := getOwnerFrom(snap, child); owner != nil && owner.RRtypes != nil {
		nsRRset = owner.RRtypes.GetOnlyRRSet(dns.TypeNS)
		dsRRset = owner.RRtypes.GetOnlyRRSet(dns.TypeDS)
	}
	if len(nsRRset.RRs) == 0 {
		return nil, fmt.Errorf("%s holds no NS delegation for %s", parentZone, childZone)
	}
	d := &childDelegation{
		child:   child,
		parent:  parentZone,
		nsRRset: &nsRRset,
		hasDS:   len(dsRRset.RRs) > 0,
		glue:    map[string][]string{},
	}
	for _, ns := range d.nameservers() {
		owner := getOwnerFrom(snap, ns)
		if owner == nil || owner.RRtypes == nil {
			continue
		}
		for _, qtype := range []uint16{dns.TypeA, dns.TypeAAAA} {
			for _, rr := range owner.RRtypes.GetOnlyRRSet(qtype).RRs {
				switch rr := rr.(type) {
				case *dns.A:
					d.glue[ns] = append(d.glue[ns], rr.A.String())
				case *dns.AAAA:
					d.glue[ns] = append(d.glue[ns], rr.AAAA.String())
				}
			}
		}
	}
	return d, nil
}

func (d *childDelegation) nameservers() []string {
	var out []string
	for _, rr := range d.nsRRset.RRs {
		if ns, ok := rr.(*dns.NS); ok {
			out = append(out, dns.Fqdn(ns.Ns))
		}
	}
	return out
}

// sameNameservers reports whether d and o delegate to the same nameservers.
func (d *childDelegation) sameNameservers(o *childDelegation) bool {
	set := func(names []string) map[string]bool {
		m := map[string]bool{}
		for _, n := range names {
			m[core.CanonicalizeName(n)] = true
		}
		return m
	}
	a, b := set(d.nameservers()), set(o.nameservers())
	if len(a) != len(b) {
		return false
	}
	for n := range a {
		if !b[n] {
			return false
		}
	}
	return true
}

// childKeyRequest is one verification of a child's bootstrapped key: the key
// offered (keyRR), the policy of the delegating zone, and the IMR to validate
// with.
type childKeyRequest struct {
	child, parent, keyRR string
	pol                  DelegationPolicy
	imr                  *Imr
	// strongerKey reports a trusted key of the child that another method
	// than unsigned brought in, which unsigned may not supersede
	// (strongerTrustedChildKey). nil: none is looked for here; the
	// promotion still refuses (promoteChildKey).
	strongerKey func() (keyid uint16, method string, found bool, err error)
}

// VerifyChildKey makes one attempt at validating keyRR, offered for
// childZone in a bootstrap UPDATE to parentZone, under pol. It returns the
// method that validated it, or why it did not (see errChildKeyFinal for the
// kinds of reason). imr is the IMR to validate with.
func VerifyChildKey(ctx context.Context, childZone, parentZone string, keyRR string, imr *Imr, pol DelegationPolicy) (string, error) {
	r := &childKeyRequest{child: dns.Fqdn(childZone), parent: parentZone, keyRR: keyRR, pol: pol, imr: imr}
	return r.verify(ctx)
}

func (r *childKeyRequest) verify(ctx context.Context) (string, error) {
	d, err := readChildDelegation(r.parent, r.child)
	if err != nil {
		lgSigner.Info("VerifyChildKey: no delegation to verify against", "zone", r.child, "parent", r.parent, "err", err)
		return "", err
	}
	method, survey, err := r.selectMethod(ctx, d)
	if err != nil {
		return "", err
	}
	lgSigner.Debug("VerifyChildKey: method selected", "zone", r.child, "method", method)
	switch method {
	case sig0MethodAtApex:
		err = r.atApex(ctx, d)
	case sig0MethodViaNs:
		err = r.viaNs(ctx, d, survey)
	case sig0MethodUnsigned:
		err = r.unsigned(ctx, d)
	default:
		err = &childKeyFinalError{msg: fmt.Sprintf("no validation method %q", method)}
	}
	if err != nil {
		return "", fmt.Errorf("%s: %w", method, err)
	}
	lgSigner.Info("VerifyChildKey: key validated", "zone", r.child, "method", method)
	return method, nil
}

// signalKind is what one signaling name said, for method selection.
type signalKind int

const (
	signalFailed       signalKind = iota // the lookup did not complete
	signalUnclear                        // answered, but neither a KEY that validated nor a usable denial
	signalSecureKey                      // a KEY RRset, DNSSEC-secure
	signalBogus                          // a KEY RRset, DNSSEC-bogus
	signalInsecure                       // an insecure answer, with or without a KEY
	signalSecureDenial                   // a DNSSEC-secure denial that there is a KEY
)

func classifySignal(a signalingAnswer) (signalKind, string) {
	switch {
	case a.err != nil:
		return signalFailed, fmt.Sprintf("KEY lookup at %s failed: %v", a.name, a.err)
	case a.resp == nil:
		return signalFailed, fmt.Sprintf("KEY lookup at %s returned nothing", a.name)
	case a.resp.Error:
		return signalFailed, fmt.Sprintf("KEY lookup at %s failed: %s", a.name, a.resp.ErrorMsg)
	}
	state := a.resp.ValidationState
	if a.resp.Validated {
		state = cache.ValidationStateSecure
	}
	if a.copy != nil && len(a.copy.RRs) > 0 {
		switch state {
		case cache.ValidationStateSecure:
			return signalSecureKey, fmt.Sprintf("a DNSSEC-validated KEY at %s", a.name)
		case cache.ValidationStateBogus:
			return signalBogus, fmt.Sprintf("the KEY at %s is DNSSEC-bogus", a.name)
		case cache.ValidationStateInsecure:
			return signalInsecure, fmt.Sprintf("the KEY at %s is in an unsigned zone", a.name)
		}
		return signalUnclear, fmt.Sprintf("the KEY at %s could not be DNSSEC-validated (%s)", a.name, validationStateName(state))
	}
	switch {
	case state == cache.ValidationStateInsecure:
		return signalInsecure, fmt.Sprintf("no KEY at %s, in an unsigned zone", a.name)
	case state == cache.ValidationStateSecure && a.resp.Denial != 0:
		return signalSecureDenial, fmt.Sprintf("no KEY at %s (DNSSEC-validated denial)", a.name)
	}
	return signalUnclear, fmt.Sprintf("no KEY at %s, and the denial is not DNSSEC-validated (%s)", a.name, validationStateName(state))
}

// signalingLookup is the KEY lookup at the RFC 9615 signaling names,
// _sig0key.<child>._signal.<ns>.
func (r *childKeyRequest) signalingLookup() signalingLookup {
	return signalingLookup{
		qtype:  dns.TypeKEY,
		prefix: signalPrefixSig0Key,
		reown:  signalCopyAtChildOwner,
		query: func(ctx context.Context, name string, _ uint16) (*ImrResponse, error) {
			return childKeyQuery(ctx, r.imr, name)
		},
	}
}

// selectMethod is the receiver's choice of method (§"Bootstrapping the
// Child's Key"): "If a DS RRset is published for the child, it is the method
// of at-apex. Otherwise, it is the method of via-ns if signaling records
// exist, and else the method of unsigned, subject to the restriction above
// and to the UPDATE Receiver's policy."
//
// The restriction on unsigned is checked here: "MUST NOT be used unless no DS
// RRset is published for the child and a lookup of the KEY RRset at each of
// the child's signaling names yields a secure denial of existence or an
// insecure response (any other outcome, including a lookup failure, rules the
// method out)". A child whose nameservers are all inside it has no signaling
// name, and nothing to rule unsigned out.
//
// The applicable method decides; the policy only says whether the receiver
// will use it. An applicable method the policy does not enable is not
// replaced by another: with a DS or with signaling records that is final. A
// child with neither may still be about to publish signaling records, so a
// policy without unsigned waits for them as long as the attempts last.
//
// The KEY at each signaling name is looked up once, here, and the answers are
// handed to via-ns.
func (r *childKeyRequest) selectMethod(ctx context.Context, d *childDelegation) (string, []signalingAnswer, error) {
	if d.hasDS {
		if !r.pol.hasMechanism("at-apex") {
			return "", nil, &childKeyFinalError{msg: fmt.Sprintf(
				"%s holds a DS for %s, so the method is at-apex, which delegation policy %q does not enable",
				d.parent, d.child, r.pol.Name)}
		}
		return sig0MethodAtApex, nil, nil
	}
	viaNs, unsigned := r.pol.hasMechanism("at-ns"), r.pol.allowsUnsigned()
	if !viaNs && !unsigned {
		return "", nil, fmt.Errorf("%s holds no DS for %s, and delegation policy %q enables neither at-ns nor unsigned",
			d.parent, d.child, r.pol.Name)
	}

	survey := askSignalingNames(ctx, r.signalingLookup(), d.child, d.nsRRset, discardLog)
	var signals, denied int
	var whyFailed, whyUnclear []string
	for _, a := range survey {
		kind, why := classifySignal(a)
		lgSigner.Debug("VerifyChildKey: signaling name", "zone", d.child, "name", a.name, "finding", why)
		switch kind {
		case signalSecureKey, signalBogus:
			signals++
		case signalSecureDenial, signalInsecure:
			denied++
		case signalFailed:
			whyFailed = append(whyFailed, why)
		default:
			whyUnclear = append(whyUnclear, why)
		}
	}

	switch {
	case signals > 0:
		if !viaNs {
			return "", nil, &childKeyFinalError{msg: fmt.Sprintf(
				"%s has no DS but its nameservers publish signaling records, so the method is via-ns, which delegation policy %q does not enable (mechanism at-ns)",
				d.child, r.pol.Name)}
		}
		return sig0MethodViaNs, survey, nil
	case denied == len(survey):
		if !unsigned {
			if len(survey) == 0 {
				return "", nil, fmt.Errorf("%s has no DS and every nameserver is inside it, so there is no signaling name; delegation policy %q does not enable unsigned",
					d.child, r.pol.Name)
			}
			return "", nil, fmt.Errorf("%s has no DS and no DNSSEC-validated signaling records yet (%s); delegation policy %q does not enable unsigned",
				d.child, signalNames(survey), r.pol.Name)
		}
		return sig0MethodUnsigned, nil, nil
	}
	issues := &childKeyIssues{}
	for _, why := range whyUnclear {
		issues.notYetf("%s", why)
	}
	for _, why := range whyFailed {
		issues.silentf("%s", why)
	}
	return "", nil, fmt.Errorf("the method cannot be selected: %w", issues.err())
}

func signalNames(survey []signalingAnswer) string {
	var names []string
	for _, a := range survey {
		names = append(names, a.name)
	}
	return strings.Join(names, ", ")
}

// addrAnswer is what one of the child's nameservers answered, at addr, for
// the KEY RRset at the child's apex.
type addrAnswer struct {
	ns, addr  string
	rrset     *core.RRset
	authority []*core.RRset
}

// askEachNameserver asks each nameserver of the delegation for the KEY
// RRset at the child's apex, as how says (childKeyTransports), and returns
// one answer per nameserver that gave one.
//
// Where the draft says "all IP addresses of each nameserver", tdns asks
// every nameserver, not every address of every nameserver (decided by the
// owner, 2026-12-15): the addresses of a nameserver are asked in turn until
// one answers, and that answer is the nameserver's. There is no bound on
// how many addresses are asked; a nameserver whose first address answers
// costs one query.
//
// A nameserver that gives no answer goes into issues as silence, but for one
// that is unreachable under childKeyUDPThenTCP (askNameserver), which is
// skipped. At least one nameserver must answer: when none did, that is
// silence too. A nameserver that answers, whatever it answers, is never
// skipped: an answer that is not good enough stays silence, and one with
// another KEY RRset fails the check, as the method decides.
func (r *childKeyRequest) askEachNameserver(ctx context.Context, d *childDelegation, issues *childKeyIssues, how childKeyTransports) []addrAnswer {
	var answers []addrAnswer
	var unreachable []string
	for _, ns := range d.nameservers() {
		a, skip := r.askNameserver(ctx, d, ns, issues, how)
		switch {
		case a != nil:
			answers = append(answers, *a)
		case skip:
			unreachable = append(unreachable, ns)
		}
	}
	if len(answers) == 0 && len(unreachable) > 0 {
		issues.silentf("no nameserver of %s answered over UDP or TCP: %s", d.child, strings.Join(unreachable, ", "))
	}
	return answers
}

// askNameserver asks the addresses of ns in turn and returns the first
// answer (askEachNameserver). The addresses are the glue the parent holds
// and then, for each address family it holds no glue in (A, AAAA), what the
// IMR finds, looked up only when no address before has answered. A lookup
// that fails for one family is logged, and the other family is tried.
//
// With no answer, skip says whether ns is unreachable, to be skipped: under
// childKeyUDPThenTCP, every address asked answered neither over UDP nor over
// TCP, and every lookup succeeded, so no address went unasked. Otherwise
// the reason is recorded in issues as silence. On shutdown it is silence
// too: the nameserver was not asked to the end.
func (r *childKeyRequest) askNameserver(ctx context.Context, d *childDelegation, ns string, issues *childKeyIssues, how childKeyTransports) (answer *addrAnswer, skip bool) {
	glue := d.glue[ns]
	var have4, have6 bool
	for _, ip := range glue {
		if strings.Contains(ip, ":") {
			have6 = true
		} else {
			have4 = true
		}
	}
	// qtype 0 is the glue.
	sources := []uint16{0}
	if !have4 {
		sources = append(sources, dns.TypeA)
	}
	if !have6 {
		sources = append(sources, dns.TypeAAAA)
	}
	var asked, unreachable int
	var failures []string
	lookupFailed := false
	for _, qtype := range sources {
		addrs := glue
		if qtype != 0 {
			found, err := childKeyAddresses(ctx, r.imr, ns, qtype)
			if err != nil {
				lgSigner.Info("VerifyChildKey: address lookup failed; trying the other family",
					"zone", d.child, "ns", ns, "qtype", dns.TypeToString[qtype], "err", err)
				failures = append(failures, fmt.Sprintf("%s: %v", dns.TypeToString[qtype], err))
				lookupFailed = true
				continue
			}
			addrs = found
		}
		for _, ip := range addrs {
			addr := net.JoinHostPort(ip, "53")
			asked++
			rrset, authority, err := childKeyAskAddress(ctx, addr, d.child, how)
			if err == nil {
				if rrset == nil {
					rrset = &core.RRset{Name: d.child, Class: dns.ClassINET, RRtype: dns.TypeKEY}
				}
				return &addrAnswer{ns: ns, addr: addr, rrset: rrset, authority: authority}, false
			}
			if ctx.Err() != nil {
				issues.silentf("%s at %s did not answer: %v", ns, addr, err)
				return nil, false
			}
			if how == childKeyUDPThenTCP && errors.Is(err, errChildKeyUnreachable) {
				unreachable++
			}
			lgSigner.Info("VerifyChildKey: address did not answer; trying the next",
				"zone", d.child, "ns", ns, "addr", addr, "err", err)
			failures = append(failures, fmt.Sprintf("%s: %v", addr, err))
		}
	}
	switch {
	case asked == 0 && len(failures) > 0:
		issues.silentf("%s: no address to ask: %s", ns, strings.Join(failures, "; "))
	case asked == 0:
		issues.silentf("%s: no address to ask", ns)
	case unreachable == asked && !lookupFailed:
		lgSigner.Info("VerifyChildKey: nameserver unreachable over UDP and TCP at every address; skipped",
			"zone", d.child, "ns", ns, "addresses", asked, "err", strings.Join(failures, "; "))
		return nil, true
	default:
		issues.silentf("%s did not answer at any address: %s", ns, strings.Join(failures, "; "))
	}
	return nil, false
}

// sameKeySet reports whether a and b hold the same KEY records, by RDATA:
// owner and TTL do not matter (matchKeyRR says why).
func sameKeySet(a, b []dns.RR) bool {
	set := func(rrs []dns.RR) map[string]bool {
		m := map[string]bool{}
		for _, rr := range rrs {
			if k, ok := rr.(*dns.KEY); ok {
				m[fmt.Sprintf("%d %d %d %s", k.Flags, k.Protocol, k.Algorithm, k.PublicKey)] = true
			}
		}
		return m
	}
	sa, sb := set(a), set(b)
	if len(sa) != len(sb) {
		return false
	}
	for k := range sa {
		if !sb[k] {
			return false
		}
	}
	return true
}

// agreeAndContain adds an issue unless every answer holds the same KEY
// RRset, and that RRset contains the offered key. Both are not-yet issues: a
// nameserver that has not picked up the child's new KEY RRset yet is what
// either looks like.
func (r *childKeyRequest) agreeAndContain(answers []addrAnswer, issues *childKeyIssues) {
	if len(answers) == 0 {
		return
	}
	base := answers[0]
	for _, a := range answers[1:] {
		if !sameKeySet(base.rrset.RRs, a.rrset.RRs) {
			issues.notYetf("the KEY RRsets differ between %s at %s and %s at %s", base.ns, base.addr, a.ns, a.addr)
			return
		}
	}
	if !matchKeyRR(base.rrset.RRs, r.keyRR) {
		issues.notYetf("the KEY RRset at %s does not contain the offered key", r.child)
	}
}

// atApex is the method for a signed child (§"When Child Zone Is
// DNSSEC-signed"): "the UPDATE Receiver MUST retrieve the KEY RRset at the
// child apex, with DNSSEC validation, from all IP addresses of each
// nameserver listed in the delegation ... Validation succeeds if every
// response is DNSSEC-secure, the KEY RRsets are identical, and they contain
// the key received in the bootstrap UPDATE. A secure KEY RRset from a single
// nameserver is not sufficient".
//
// A KEY RRset that is bogus is final: another attempt validates it the same
// way. One that is insecure while the parent holds a DS is not yet: the
// resolver may still hold the child as insecure from before the DS was
// published, and a later attempt can find it secure (runChildKeyVerification
// makes sure one comes after the resolver rechecks the zone); when the
// attempts run out it is recorded as a failure. Secure means signed by the
// child itself, not just a chain that holds.
//
// "All IP addresses of each nameserver" is, for tdns, each nameserver at
// the first of its addresses that answers; a nameserver that answers at no
// address, over UDP or TCP, is skipped, and at least one nameserver must
// answer (askEachNameserver). via-ns does the same.
func (r *childKeyRequest) atApex(ctx context.Context, d *childDelegation) error {
	issues := &childKeyIssues{}
	answers := r.askEachNameserver(ctx, d, issues, childKeyUDPThenTCP)
	var good []addrAnswer
	for _, a := range answers {
		if len(a.rrset.RRs) == 0 {
			issues.notYetf("%s at %s serves no KEY at %s", a.ns, a.addr, d.child)
			continue
		}
		state, err := childKeyValidate(ctx, r.imr, a.rrset, a.authority)
		switch {
		case errors.Is(err, errChildKeyNoImr):
			issues.silentf("the KEY from %s at %s cannot be validated: %v", a.ns, a.addr, err)
		case err == nil && state == cache.ValidationStateSecure && signedBy(a.rrset, d.child):
			good = append(good, a)
		case state == cache.ValidationStateBogus:
			issues.finalf("the KEY from %s at %s is DNSSEC-bogus", a.ns, a.addr)
		case state == cache.ValidationStateInsecure:
			issues.insecureWithDSf("the KEY from %s at %s is insecure, although %s holds a DS for %s", a.ns, a.addr, d.parent, d.child)
		case state == cache.ValidationStateSecure:
			issues.finalf("the KEY from %s at %s is not signed by %s", a.ns, a.addr, d.child)
		case err != nil:
			issues.notYetf("the KEY from %s at %s could not be validated (%s): %v", a.ns, a.addr, validationStateName(state), err)
		default:
			issues.notYetf("the KEY from %s at %s could not be validated (%s)", a.ns, a.addr, validationStateName(state))
		}
	}
	if err := issues.err(); err != nil {
		return err
	}
	if len(good) == 0 {
		issues.notYetf("no nameserver of %s answered", d.child)
	}
	r.agreeAndContain(good, issues)
	return issues.err()
}

// viaNs is the method for an unsigned child whose nameservers are in signed
// zones (§"When Child Nameservers Are In DNSSEC-signed Zones"): the steps of
// RFC 9615 §4.2 with KEY in place of CDS and _sig0key in place of _dsboot.
// "the KEY RRset retrieved from the child apex via each of the delegation's
// nameservers has to equal the copies retrieved, with DNSSEC validation, from
// each signaling name; a signed KEY RRset under a single nameserver's
// hostname is not sufficient."
//
// This reverses the second fix of #677 (PR #684), which made one
// DNSSEC-validated KEY at any one place the policy looked enough. In a multi-provider setup that
// let either provider publish a key of its own and take over the delegation:
// every signaling name now has to hold the validated copy, and every
// nameserver has to serve the same RRset at the apex (at the first of its
// addresses that answers: askEachNameserver).
//
// survey is what selectMethod found at the signaling names: one entry per
// nameserver outside the child; those inside it have no signaling name but
// are asked at the apex like the others.
func (r *childKeyRequest) viaNs(ctx context.Context, d *childDelegation, survey []signalingAnswer) error {
	issues := &childKeyIssues{}
	var copies []signalingAnswer
	for _, a := range survey {
		kind, why := classifySignal(a)
		switch kind {
		case signalSecureKey:
			copies = append(copies, a)
		case signalBogus:
			issues.finalf("%s", why)
		case signalInsecure:
			issues.finalf("%s; via-ns needs a DNSSEC-validated copy at every signaling name", why)
		case signalFailed:
			issues.silentf("%s", why)
		default:
			issues.notYetf("%s", why)
		}
	}
	if err := issues.err(); err != nil {
		return err
	}
	if len(copies) == 0 {
		issues.notYetf("no signaling name holds a KEY")
		return issues.err()
	}
	signaled := copies[0].copy
	for _, a := range copies[1:] {
		if !sameKeySet(signaled.RRs, a.copy.RRs) {
			issues.notYetf("the KEY RRsets at %s and %s differ", copies[0].name, a.name)
			return issues.err()
		}
	}
	if !matchKeyRR(signaled.RRs, r.keyRR) {
		issues.notYetf("the KEY RRset at the signaling names does not contain the offered key")
		return issues.err()
	}

	answers := r.askEachNameserver(ctx, d, issues, childKeyUDPThenTCP)
	// No nameserver answered: askEachNameserver has recorded the silence, which is
	// what it is. A not-yet issue on top would outrank it, and silence would
	// be recorded against the key when the attempts ran out.
	if len(answers) == 0 && issues.err() == nil {
		issues.silentf("no nameserver of %s answered", d.child)
	}
	for _, a := range answers {
		if !sameKeySet(signaled.RRs, a.rrset.RRs) {
			issues.notYetf("the KEY RRset %s at %s serves at %s is not the one at the signaling names", a.ns, a.addr, d.child)
		}
	}
	return issues.err()
}

// unsigned is the method for a child that is neither signed nor served from
// signed zones (§"When Child Zone Is Unsigned"), modelled on RFC 8078 §3.3
// "Accept after Delay": the KEY RRset at the child apex, from every
// nameserver (at the first of its addresses that answers:
// askEachNameserver), over TCP, pol.UnsignedRounds times,
// pol.UnsignedInterval apart. "Validation succeeds if the KEY RRset is
// consistent over time and space and contains the key received in the
// bootstrap UPDATE." tdns asks from its own single vantage point; diversity
// of vantage points is not provided.
//
// The method is off by default and NOT RECOMMENDED by the draft: it
// authenticates only whoever answers for the child's nameservers. A key it
// validates never supersedes one trusted another way (checked before the
// rounds, so they are not spent in vain, and again at promotion).
//
// The rounds are about the delegation the method was selected for, and they
// run for hours. Each round after the first reads the delegation again: if a
// DS has been published meanwhile, or the NS set or the parent's glue is
// another, the method may no longer be the one that applies (at-apex for a
// child with a DS), and the rounds would be asking nameservers, or addresses,
// that are no longer the child's. That is
// not yet: the next attempt selects the method again. The delegation is read
// once more after the last round's queries, which take seconds, so a DS
// published during them is seen before the promotion that follows.
func (r *childKeyRequest) unsigned(ctx context.Context, d *childDelegation) error {
	if r.strongerKey != nil {
		other, method, found, err := r.strongerKey()
		if err != nil {
			return err
		}
		if found {
			if method == "" {
				method = "a method not recorded"
			}
			return &unsignedSupersedesError{msg: fmt.Sprintf(
				"%s holds trusted key %d (%s), which a key validated by the unsigned method may not supersede", d.child, other, method)}
		}
	}
	rounds := max(r.pol.UnsignedRounds, 1)
	var first []dns.RR
	for round := 1; round <= rounds; round++ {
		if round > 1 {
			lgSigner.Info("VerifyChildKey: unsigned: waiting for the next round", "zone", d.child,
				"round", round, "rounds", rounds, "interval", r.pol.UnsignedInterval)
			if !waitOrDone(ctx, r.pol.UnsignedInterval) {
				return ctx.Err()
			}
			now, err := unsignedDelegationStill(d)
			if err != nil {
				return fmt.Errorf("round %d of %d: %w", round, rounds, err)
			}
			d = now
		}
		issues := &childKeyIssues{}
		answers := r.askEachNameserver(ctx, d, issues, childKeyTCPOnly)
		// As for via-ns: no answer is silence, not not yet.
		if len(answers) == 0 && issues.err() == nil {
			issues.silentf("no nameserver of %s answered", d.child)
		}
		for _, a := range answers {
			if len(a.rrset.RRs) == 0 {
				issues.notYetf("%s at %s serves no KEY at %s", a.ns, a.addr, d.child)
			}
		}
		if issues.err() == nil {
			r.agreeAndContain(answers, issues)
		}
		if issues.err() == nil && round > 1 && !sameKeySet(first, answers[0].rrset.RRs) {
			issues.notYetf("the KEY RRset at %s changed since the first round", d.child)
		}
		if err := issues.err(); err != nil {
			return fmt.Errorf("round %d of %d: %w", round, rounds, err)
		}
		if round == 1 {
			first = answers[0].rrset.RRs
		}
	}
	if _, err := unsignedDelegationStill(d); err != nil {
		return fmt.Errorf("after round %d of %d: %w", rounds, rounds, err)
	}
	return nil
}

// unsignedDelegationStill reads the delegation of d.child again and returns
// it, or an error (not yet) when the parent now holds a DS for the child or
// another NS set than d.
func unsignedDelegationStill(d *childDelegation) (*childDelegation, error) {
	now, err := readChildDelegation(d.parent, d.child)
	if err != nil {
		return nil, err
	}
	switch {
	case now.hasDS:
		return nil, fmt.Errorf("%s now holds a DS for %s, which the unsigned method may not be used for",
			d.parent, d.child)
	case !now.sameNameservers(d):
		return nil, fmt.Errorf("the delegation of %s changed since the first round, from %s to %s",
			d.child, strings.Join(d.nameservers(), " "), strings.Join(now.nameservers(), " "))
	case !now.sameGlue(d):
		return nil, fmt.Errorf("the glue %s holds for the nameservers of %s changed since the first round",
			d.parent, d.child)
	}
	return now, nil
}

// sameGlue reports whether d and o hold the same glue addresses for each
// nameserver, in any order.
func (d *childDelegation) sameGlue(o *childDelegation) bool {
	norm := func(glue map[string][]string) map[string]string {
		m := map[string]string{}
		for ns, addrs := range glue {
			if len(addrs) == 0 {
				continue
			}
			sorted := slices.Clone(addrs)
			slices.Sort(sorted)
			m[core.CanonicalizeName(ns)] = strings.Join(slices.Compact(sorted), " ")
		}
		return m
	}
	return maps.Equal(norm(d.glue), norm(o.glue))
}

// matchKeyRR reports whether any of rrs carries the same KEY as keyRR: "a
// KEY RRset is said to contain the key if one of its records has the same
// RDATA as the KEY record in the bootstrap UPDATE" (§"Bootstrapping the
// Child's Key").
//
// Compares the RDATA -- flags, protocol, algorithm, public key -- rather than
// the rendered record, because the key is fetched under DIFFERENT owner names,
// and with whatever TTL the nameserver or cache has on it.
//
// via-ns is why. The child publishes its apex KEY re-owned to the RFC 9615
// signal name, _sig0key.<child>._signal.<ns>. -- that re-owning IS the
// mechanism -- while keyRR is the child-apex form the parent was handed. Two
// rendered strings that differ in their owner name by construction never
// compared equal, so the signal names could not verify a key in any
// configuration, and the log said "key not found" about a record that was
// present and validating (#569). TTL is the same defect one step quieter.
//
// No identity is given up by ignoring the owner: every lookup is already
// scoped to the child, at the apex by asking for it and at the signal names
// by building them from it, so the only open question here is whether the key
// found there is the key that was offered.
func matchKeyRR(rrs []dns.RR, keyRR string) bool {
	parsed, err := dns.NewRR(keyRR)
	if err != nil {
		lgSigner.Warn("matchKeyRR: cannot parse the offered key record", "err", err)
		return false
	}
	want, ok := parsed.(*dns.KEY)
	if !ok {
		lgSigner.Warn("matchKeyRR: the offered record is not a KEY",
			"rrtype", dns.TypeToString[parsed.Header().Rrtype])
		return false
	}

	for _, rr := range rrs {
		key, ok := rr.(*dns.KEY)
		if !ok {
			continue
		}
		if key.Flags == want.Flags &&
			key.Protocol == want.Protocol &&
			key.Algorithm == want.Algorithm &&
			key.PublicKey == want.PublicKey {
			return true
		}
	}
	return false
}

// waitOrDone sleeps for d, or returns false the moment ctx is cancelled.
//
// A plain time.Sleep kept the key-verification retry goroutine alive past
// shutdown for as long as the wait had left to run, and with a configured
// retry-interval that could be a long time after everything else had stopped.
func waitOrDone(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// TriggerChildKeyVerification starts an async verification of a child KEY
// that was just stored in the TrustStore: DNS lookups, a few spaced retries,
// then trust. ctx is the engine's lifetime context. The verification can be
// asleep between attempts when the process is asked to stop; without ctx the
// goroutine ignores shutdown and the deferred key cleanup it performs runs
// against a database that is closing.
// Returns a channel closed when the verifier goroutine exits, and nil when no
// verification was started. Production ignores it; it exists so a test can wait
// for THIS verifier rather than watching the process-wide goroutine count,
// which an unrelated goroutine starting or stopping makes meaningless in either
// direction. Same shape as deferForImr.
//
// Nothing is started under a policy with no mechanisms, or with manual set:
// "manual: true" is the operator deciding, and an automatic promotion would
// take that decision away. The key stays known until the operator trusts it.
func (kdb *KeyDB) TriggerChildKeyVerification(ctx context.Context, childZone, parentZone string, keyid uint16, keyRR string) <-chan struct{} {
	pol, parentZone := childKeyPolicy(childZone, parentZone)
	if len(pol.Mechanisms) == 0 {
		lgSigner.Info("TriggerChildKeyVerification: policy has empty mechanisms; not verifying",
			"zone", childZone, "keyid", keyid, "policy", pol.Name)
		return nil
	}
	if pol.Manual {
		lgSigner.Info("TriggerChildKeyVerification: policy is manual; the key stays known until an operator trusts it",
			"zone", childZone, "keyid", keyid, "policy", pol.Name)
		return nil
	}
	// One verification per key (childKeyVerifications says why). A second
	// request while one runs is not lost: the running one decides the same row.
	id := childKeyVerificationID(childZone, keyid)
	if _, running := childKeyVerifications.LoadOrStore(id, struct{}{}); running {
		lgSigner.Info("TriggerChildKeyVerification: already verifying this key; not starting another",
			"zone", childZone, "keyid", keyid)
		return nil
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		// Released before done closes, so a caller that waits on done can
		// start the next verification of the key.
		defer childKeyVerifications.Delete(id)
		// Stamped before the release above (defers run last-in, first-out),
		// so a re-bootstrap never finds the key neither verifying nor cooling
		// down (childKeyCoolingDown).
		defer noteChildKeyVerificationEnded(childZone, keyid, time.Now)
		kdb.runChildKeyVerification(ctx, childKeyCandidate{child: childZone, parent: parentZone, keyid: keyid, keyRR: keyRR}, pol,
			kdb.imrChildKeyVerifier(childZone, parentZone, keyid, keyRR, pol))
	}()
	return done
}

// childKeyPolicy resolves the delegation policy for verifying childZone's key,
// and the delegating zone the delegation is read from. Both come from the
// same zone, so the policy and the delegation it is applied to cannot belong
// to different parents.
//
// parentZone is the receiving zone when the caller knows it. When it is not
// held here, the compiled default policy applies and the name is kept:
// readChildDelegation reports it as not authoritative at each attempt. An
// empty parentZone means the caller does not know it (the child key sweep,
// and tests), and the closest enclosing zone held here is used.
func childKeyPolicy(childZone, parentZone string) (DelegationPolicy, string) {
	if parentZone != "" {
		if pzd, ok := Zones.Get(parentZone); ok {
			return pzd.boundDelegationPolicy(), parentZone
		}
		return compiledDefaultDelegationPolicy(), parentZone
	}
	if pzd := FindParentZone(childZone); pzd != nil {
		return pzd.boundDelegationPolicy(), pzd.ZoneName
	}
	return compiledDefaultDelegationPolicy(), ""
}

// childKeyVerifier makes one verification attempt. A non-empty method means
// the key may be promoted to trusted now, as validated by that method;
// otherwise reason says why not (see errChildKeyFinal for its kinds; it
// becomes the persisted ValidationError if the attempts run out on it).
// Injected so the retry/exhaustion engine can be tested without an IMR; the
// production verifier is imrChildKeyVerifier.
type childKeyVerifier func(ctx context.Context) (method string, reason error)

func (kdb *KeyDB) imrChildKeyVerifier(childZone, parentZone string, keyid uint16, keyRR string, pol DelegationPolicy) childKeyVerifier {
	return func(ctx context.Context) (string, error) {
		imr := Globals.Imr()
		if imr == nil {
			return "", &childKeySilentError{msg: errChildKeyNoImr.Error()}
		}
		return kdb.childKeyRequest(childZone, parentZone, keyid, keyRR, pol, imr).verify(ctx)
	}
}

// childKeyRequest is the verification of child's key keyid against the
// truststore of kdb, which the unsigned method looks in for a key it may not
// supersede.
func (kdb *KeyDB) childKeyRequest(childZone, parentZone string, keyid uint16, keyRR string, pol DelegationPolicy, imr *Imr) *childKeyRequest {
	child := dns.Fqdn(childZone)
	return &childKeyRequest{child: child, parent: parentZone, keyRR: keyRR, pol: pol, imr: imr,
		strongerKey: func() (uint16, string, bool, error) {
			return strongerTrustedChildKey(kdb, child, keyid)
		}}
}

// childKeyCandidate is the child key a verification is about: the row it was
// started for (child, keyid) and the key it validates (keyRR). The row can
// hold another key by the time the verification ends: the first one evicted,
// and another stored under the same 16-bit tag. What the verification
// concludes is therefore written only while the row still holds keyRR.
//
// parent is the delegating zone the verification was started for, whose
// policy it goes by; empty when the caller did not know it.
type childKeyCandidate struct {
	child  string
	parent string
	keyid  uint16
	keyRR  string
}

// livePolicy is the delegation policy in force now for the verification of
// cand, started under started: a reload may have changed it since. It is the
// policy of the zone the verification was started for (cand.parent), not of
// whichever zone encloses the child most closely: the two differ when the
// receiving zone delegates a name below another zone held here. When that
// zone is no longer held, or none was named and no zone delegating the child
// is held, started stands.
func (cand childKeyCandidate) livePolicy(started DelegationPolicy) DelegationPolicy {
	if cand.parent != "" {
		if pzd, ok := Zones.Get(cand.parent); ok {
			return pzd.boundDelegationPolicy()
		}
		return started
	}
	if pzd := FindParentZone(cand.child); pzd != nil {
		return pzd.boundDelegationPolicy()
	}
	return started
}

// promoteVerifiedChildKey promotes cand as validated by method, in a
// transaction of its own (promoteChildKey), provided its row still holds the
// key that was validated.
func (kdb *KeyDB) promoteVerifiedChildKey(cand childKeyCandidate, method string) (bool, error) {
	verified, err := parseSig0KeyRR(cand.keyRR)
	if err != nil {
		return false, fmt.Errorf("the validated key %d of %s does not parse: %v", cand.keyid, cand.child, err)
	}
	tx, err := kdb.Begin("VerifyChildKey")
	if err != nil {
		return false, err
	}
	promoted, err := kdb.promoteChildKey(tx, cand.child, cand.keyid, verified, method, method != sig0MethodUnsigned)
	if err != nil {
		tx.Rollback()
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return promoted, nil
}

// runChildKeyVerification is the retry/exhaustion engine behind
// TriggerChildKeyVerification. On acceptance it promotes the key to trusted
// (promoteChildKey, which also clears any earlier failure and applies the DEL
// ANY KEY of the bootstrap UPDATE that brought the key).
//
// Attempts are pol.RetryInterval apart, not backed off (#677). A KEY that is
// simply not there yet is worth a few attempts, each of which really asks
// (childKeyQuery bypasses the cache, childKeyAsk asks the nameservers). A
// longer wait belongs to the child, which knows when it asked for its key to
// be published; the parent keeps no goroutine waiting on someone else's
// schedule. A final verdict (errChildKeyFinal) ends the attempts at once.
//
// On a final verdict, or when the attempts run out on an answer that was not
// good enough, it RECORDS the failure on the truststore row (K-4 code 8):
// from then on the KeyState inquiry reports KEY_VALIDATION_FAILED rather than
// "in progress", and a signed UPDATE is refused with EDE
// KEY-VALIDATION-FAILED. The reason names every lookup. The child's remedy is
// to re-bootstrap, which starts verification over (reBootstrapOfKnownKey),
// once the cooldown has passed.
//
// When the attempts run out on silence (errChildKeySilent) nothing is
// recorded: a nameserver that does not answer is retried later, never held
// against the key (§"When Child Zone Is DNSSEC-signed"). The key stays
// known, and the child key sweep starts the next verification. A shutdown
// mid-way records nothing either.
//
// Either verdict is about the key in cand.keyRR: neither the promotion nor the
// failure is written to a row that holds another key by then
// (childKeyCandidate).
func (kdb *KeyDB) runChildKeyVerification(ctx context.Context, cand childKeyCandidate, pol DelegationPolicy, verify childKeyVerifier) bool {
	childZone, keyid := cand.child, cand.keyid
	maxAttempts, retryInterval := pol.RetryMaxAttempts, pol.RetryInterval
	var lastReason error
	attempts := 0

	// extra is one attempt more, made once, when the attempts run out on a
	// KEY validated insecure while the parent holds a DS: the resolver may
	// hold the child as insecure from before the DS was published, and looks
	// at an insecure zone again only once cache.ZoneStateRecheck has passed.
	// Attempts that all came before that asked the same cached question.
	extra := 0
	var insecureSince time.Time
	for attempt := 1; attempt <= maxAttempts+extra; attempt++ {
		attempts = attempt
		lgSigner.Info("verifying child key via DNS",
			"zone", childZone, "keyid", keyid, "attempt", attempt, "max", maxAttempts)

		method, reason := verify(ctx)
		if method != "" {
			// The policy may have changed (a reload) while this verification
			// ran. Under manual only an operator trusts a child key, so the
			// key is not promoted: it stays known and untrusted, with no
			// failure recorded, as any key under a manual policy, for the
			// operator to trust. A policy that no longer enables the method
			// that validated the key does not take its verdict either; the
			// key stays known, with no failure recorded, and the next
			// verification goes by the policy as it is.
			now := cand.livePolicy(pol)
			if now.Manual {
				lgSigner.Info("child key verified, but the delegation policy is now manual; leaving it for the operator to trust",
					"zone", childZone, "keyid", keyid, "method", method, "policy", now.Name)
				return false
			}
			if !now.usesMethod(method) {
				lgSigner.Info("child key verified, but the delegation policy no longer enables the method; not promoting it",
					"zone", childZone, "keyid", keyid, "method", method, "policy", now.Name, "mechanisms", now.Mechanisms)
				return false
			}
			promoted, err := kdb.promoteVerifiedChildKey(cand, method)
			if errors.Is(err, errUnsignedSupersedes) {
				lastReason = err
				break
			}
			if err != nil {
				lgSigner.Error("TriggerChildKeyVerification: failed to promote the key", "zone", childZone, "keyid", keyid, "err", err)
				return false
			}
			if !promoted {
				lgSigner.Info("child key validated, but there is no known key to promote: it was evicted, deleted, trusted or replaced by another key meanwhile",
					"zone", childZone, "keyid", keyid, "method", method)
				return false
			}
			lgSigner.Info("child key verified and trusted", "zone", childZone, "keyid", keyid, "method", method)
			return true
		}

		if reason == nil {
			reason = errors.New("the key was not accepted")
		}
		lastReason = reason
		if errors.Is(reason, errChildKeyFinal) {
			lgSigner.Info("child key verification reached a final verdict; not retrying",
				"zone", childZone, "keyid", keyid, "reason", reason)
			break
		}
		insecureWithDS := errors.Is(reason, errChildKeyInsecureWithDS)
		if insecureWithDS && insecureSince.IsZero() {
			insecureSince = time.Now()
		}
		delay := retryInterval
		if attempt >= maxAttempts+extra {
			if extra > 0 || !insecureWithDS {
				break
			}
			extra = 1
			delay = max(retryInterval, cache.ZoneStateRecheck()-time.Since(insecureSince)+time.Second)
			lgSigner.Info("child key insecure although the parent holds a DS; one more attempt once the resolver rechecks the zone",
				"zone", childZone, "keyid", keyid, "reason", reason, "delay", delay)
		} else {
			lgSigner.Info("child key not yet verifiable, will retry",
				"zone", childZone, "keyid", keyid, "reason", reason, "delay", retryInterval)
		}
		if !waitOrDone(ctx, delay) {
			lgSigner.Info("TriggerChildKeyVerification: shutting down, abandoning verification",
				"zone", childZone, "keyid", keyid)
			return false
		}
	}

	// A cancel that landed inside the last attempt is a shutdown, not a
	// verdict on the key: the loop fell out with a "context canceled" reason,
	// and recording that as a validation failure would tell the child that
	// waiting will not help when nothing was concluded. Same rule as the
	// backoff branch above.
	if ctx.Err() != nil {
		lgSigner.Info("TriggerChildKeyVerification: shutting down during the last attempt, not recording a verdict",
			"zone", childZone, "keyid", keyid)
		return false
	}
	if errors.Is(lastReason, errChildKeySilent) && !errors.Is(lastReason, errChildKeyFinal) {
		lgSigner.Info("child key verification ended with a nameserver or lookup not answering; the key stays known and is tried again later",
			"zone", childZone, "keyid", keyid, "reason", lastReason)
		return false
	}
	// The policy may have changed (a reload) while this verification ran. A
	// failure under methods the policy no longer enables, or under a policy
	// that is now manual, is not the verdict of the policy in force: the key
	// stays known, with no failure recorded, and the next verification (the
	// child key sweep's) goes by the policy as it is.
	if now := cand.livePolicy(pol); !now.sameMethods(pol) {
		lgSigner.Info("child key verification failed, but the delegation policy changed meanwhile; not recording the failure",
			"zone", childZone, "keyid", keyid, "reason", lastReason, "policy", now.Name, "mechanisms", now.Mechanisms, "manual", now.Manual)
		return false
	}

	why := fmt.Sprintf("%s via %v: %v", attemptsText(attempts), pol.Mechanisms, lastReason)
	lgSigner.Warn("child key verification failed; recording validation failure",
		"zone", childZone, "keyid", keyid, "reason", why)
	if _, err := kdb.Sig0TrustMgmt(nil, TruststorePost{
		Command:         "child-sig0-mgmt",
		SubCommand:      "validation-failed",
		Keyname:         childZone,
		Keyid:           int(keyid),
		KeyRR:           cand.keyRR,
		ValidationError: why,
	}); err != nil {
		lgSigner.Error("TriggerChildKeyVerification: failed to record validation failure",
			"zone", childZone, "keyid", keyid, "err", err)
	}
	return false
}

func attemptsText(n int) string {
	if n == 1 {
		return "1 attempt"
	}
	return fmt.Sprintf("%d attempts", n)
}
