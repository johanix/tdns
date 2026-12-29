/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package imr

import (
	"context"
	"slices"
	"sync"

	"github.com/johanix/tdns/v2/cache"
	core "github.com/johanix/tdns/v2/core"
	edns0 "github.com/johanix/tdns/v2/edns0"
	"github.com/miekg/dns"
)

// answerDisposition is what a positive answer's validation verdict means for
// the response.
//
// Decided in ONE place, for an answer just fetched and for one served from the
// cache. They used to be decided separately and disagreed: a fresh answer whose
// verdict was Insecure or Indeterminate was SERVFAIL, the same entry from the
// cache was NOERROR. Every name in an unsigned zone, or in a signed zone with no
// DS, failed on the first ask and worked on the second. And a fresh bogus answer
// was served to a client without the DO bit, while the cached copy of it was
// refused.
type answerDisposition int

const (
	answerServe       answerDisposition = iota // served, AD clear
	answerServeSecure                          // served, AD if the client can take it (adWanted)
	answerServfail                             // SERVFAIL, carrying the returned EDE
)

// dispositionFor maps a verdict onto a response.
//
//   - Secure is served, with AD when the client asked for DNSSEC.
//   - With CD set the client does its own validation: anything else is served,
//     never with AD.
//   - Bogus, or an entry already carrying an EDE, is SERVFAIL -- whether or not
//     the client set DO. A validating resolver protects the clients that do not
//     validate for themselves, and that is most of them. The exception is an
//     EDE that goes out beside the answer (edeBeside).
//   - Indeterminate means the chain could not be followed. For a signed RRset,
//     on a resolver that has trust anchors, that is a failure (EDE 5); it is
//     not the same as the zone being unsigned. Without trust anchors nothing
//     can be secure and Indeterminate is the ordinary state, so it is served.
//   - Insecure, and an RRset nothing was able to judge, is served without AD.
func (imr *Imr) dispositionFor(state cache.ValidationState, edeCode uint16, signed bool, msgoptions *edns0.MsgOptions) (answerDisposition, uint16) {
	if state == cache.ValidationStateSecure && edeCode == 0 {
		return answerServeSecure, 0
	}
	if msgoptions != nil && msgoptions.CD {
		return answerServe, 0
	}
	switch {
	case edeCode != 0 && !edeBeside(state, edeCode):
		return answerServfail, edeCode
	case state == cache.ValidationStateBogus:
		return answerServfail, edns0.EDEDNSSECBogus
	case state == cache.ValidationStateIndeterminate && signed && imr.hasTrustAnchors():
		return answerServfail, edns0.EDEDNSSECIndeterminate
	}
	return answerServe, 0
}

// edeBeside reports whether an EDE on a positive entry is served beside the
// answer rather than instead of it: 27, Unsupported NSEC3 Iterations Value, on
// an answer that is Insecure because the proof that came with it, for an
// answer synthesized from a wildcard, needs NSEC3 records over the iteration
// limit (RFC 9276). A denial carries it the same way (addDenial).
func edeBeside(state cache.ValidationState, ede uint16) bool {
	return state == cache.ValidationStateInsecure && ede == edns0.EDEUnsupportedNSEC3Iterations
}

// attachAnswerEDE attaches to a served answer the EDE that goes out beside it
// (edeBeside), when the query has EDNS.
func attachAnswerEDE(m, r *dns.Msg, state cache.ValidationState, ede uint16, text string, msgoptions *edns0.MsgOptions) {
	if m == nil || r == nil || r.IsEdns0() == nil || !edeBeside(state, ede) {
		return
	}
	if opt := m.IsEdns0(); opt != nil {
		for _, o := range opt.Option {
			if e, ok := o.(*dns.EDNS0_EDE); ok && e.InfoCode == ede {
				return // a denial at the end of a CNAME chain carries it already
			}
		}
	}
	// The EDE goes into the OPT mirrored from the request (RFC 6891
	// section 7); the helper no longer makes one of its own.
	edns0.EnsureResponseOPT(m, r, dns.DefaultMsgSize)
	edns0.AttachEDEToResponseWithText(m, ede, text, msgoptions != nil && msgoptions.DO)
}

// appendWildcardProof appends to m's authority section, for a client that set
// DO, the proof kept with c: for an answer synthesized from a wildcard, the
// NSEC or NSEC3 RRsets, and their RRSIGs, that prove the name does not exist.
// The records carry the entry's remaining lifetime, as the answer does. An
// RRset already in the section, from another part of a CNAME chain, goes in
// once.
func appendWildcardProof(m *dns.Msg, c *cache.CachedRRset, msgoptions *edns0.MsgOptions) {
	if m == nil || c == nil || len(c.WildcardProof) == 0 || msgoptions == nil || !msgoptions.DO {
		return
	}
	have := map[string]bool{}
	key := func(name string, t uint16) string { return core.CanonicalizeName(name) + "/" + dns.TypeToString[t] }
	for _, rr := range m.Ns {
		if rr != nil {
			have[key(rr.Header().Name, rr.Header().Rrtype)] = true
		}
	}
	now := cache.Now()
	for _, set := range c.WildcardProof {
		if set == nil || len(set.RRs) == 0 || have[key(set.RRs[0].Header().Name, set.RRtype)] {
			continue
		}
		have[key(set.RRs[0].Header().Name, set.RRtype)] = true
		m.Ns = append(m.Ns, c.ServeRRs(set.RRs, now)...)
		m.Ns = append(m.Ns, c.ServeRRs(set.RRSIGs, now)...)
	}
}

// adWanted reports whether a secure answer to r may carry AD: only if the client
// set DO, or set AD in the query to say it understands the bit (RFC 6840 §5.7,
// §5.8). The cached path used to set it for everyone.
func adWanted(r *dns.Msg, msgoptions *edns0.MsgOptions) bool {
	return (msgoptions != nil && msgoptions.DO) || (r != nil && r.AuthenticatedData)
}

// negativeAD reports whether a denial served from entry c may carry AD: only a
// Secure proof, and only to a client that can take the bit. A proof through an
// NSEC3 Opt-Out span, or over the NSEC3 iteration limit, is Insecure, and
// gets none.
//
// Denials do not go through dispositionFor: an EDE a cached denial that is
// served carries (27, or 9 on a DNSKEY denial) is served beside it rather
// than instead of it. A Bogus denial's EDE says why it failed, and goes out
// with the SERVFAIL. Which denials are SERVFAIL is denialServfail's.
func negativeAD(c *cache.CachedRRset, r *dns.Msg, msgoptions *edns0.MsgOptions) bool {
	return c != nil && c.State == cache.ValidationStateSecure && adWanted(r, msgoptions)
}

// denialServfail reports whether a denial cached as c is answered SERVFAIL
// rather than served, and with which EDE and its text. Denials follow
// dispositionFor's rule for positive answers:
//
//   - Bogus: SERVFAIL, with the EDE stored with it, which says why (RFC
//     8914: 7 for an expired signature, 9 for keys that match no DS, 10 for
//     a denial stripped of its RRSIGs, ...), and EDE 6 when none is.
//   - Indeterminate, signed, from a zone at or below a trust anchor: SERVFAIL,
//     EDE 5. The chain could not be followed, which is not the same as the
//     zone being unsigned.
//   - No entry (c nil): the query fetched a denial and cannot read it back
//     (freshDenial). There is no verdict, and nothing says the zone is
//     unsigned: SERVFAIL, EDE 5. freshDenialServfail asks this only below a
//     trust anchor.
//   - With CD the client validates for itself, and every denial is served.
//
// Everything else is served: Secure, Insecure (an unsigned zone, an insecure
// delegation, an NSEC3 Opt-Out span or iteration count), an unsigned
// Indeterminate one, and a signed one from a zone no trust anchor is above --
// outside an island of security, or on a resolver without trust anchors --
// whose chain has nothing to lead to.
//
// A bogus denial used to be served, without AD. handleNegative refuses a
// denial only when validation fails with an error, and a stripped denial from
// a zone known to be signed is not an error but a verdict: it was cached as
// Bogus, and the name was gone for every client that does not validate for
// itself. And an Indeterminate one was served because every NSEC3 proof
// validated Indeterminate; they are validated now.
func (imr *Imr) denialServfail(c *cache.CachedRRset, msgoptions *edns0.MsgOptions) (bool, uint16, string) {
	if msgoptions != nil && msgoptions.CD {
		return false, 0, ""
	}
	switch {
	case c == nil:
		return true, edns0.EDEDNSSECIndeterminate, ""
	case c.State == cache.ValidationStateBogus && c.EDECode != 0:
		return true, c.EDECode, c.EDEText
	case c.State == cache.ValidationStateBogus:
		return true, edns0.EDEDNSSECBogus, ""
	case c.State == cache.ValidationStateIndeterminate && denialSigned(c) && imr.denialUnderTrustAnchor(c):
		return true, edns0.EDEDNSSECIndeterminate, ""
	}
	return false, 0, ""
}

// freshDenialServfail is denialServfail for a denial the query being answered
// has just fetched, read back as c (freshDenial). A read back that misses has
// no verdict, and below a trust anchor it is SERVFAIL: served from the rcode
// alone, a stripped denial from a signed zone passed as the name gone. With
// no trust anchor at or above qname nothing there can validate as Secure, a
// stripped denial is served there when it is read back too, and a miss is
// served from the rcode as before.
func (imr *Imr) freshDenialServfail(qname string, c *cache.CachedRRset, msgoptions *edns0.MsgOptions) (bool, uint16, string) {
	if c == nil && (imr.Cache == nil || !imr.Cache.UnderTrustAnchor(qname)) {
		return false, 0, ""
	}
	return imr.denialServfail(c, msgoptions)
}

// denialUnderTrustAnchor reports whether a trust anchor is at or above the
// zone a cached denial comes from, its SOA's owner.
func (imr *Imr) denialUnderTrustAnchor(c *cache.CachedRRset) bool {
	return imr.Cache != nil && c.RRset != nil && imr.Cache.UnderTrustAnchor(c.RRset.Name)
}

// denialSigned reports whether a cached denial arrived with signatures: on
// its SOA, or anywhere in its proof.
func denialSigned(c *cache.CachedRRset) bool {
	if c.RRset != nil && len(c.RRset.RRSIGs) > 0 {
		return true
	}
	for _, set := range c.NegAuthority {
		if set != nil && len(set.RRSIGs) > 0 {
			return true
		}
	}
	return false
}

// servfailDenial answers r with a SERVFAIL carrying its EDE (writeServfail),
// as a failing answer is answered (dispositionFor), when denialServfail
// refuses the denial c, and reports whether it did.
func (imr *Imr) servfailDenial(w dns.ResponseWriter, r, m *dns.Msg, c *cache.CachedRRset, msgoptions *edns0.MsgOptions) bool {
	servfail, ede, text := imr.denialServfail(c, msgoptions)
	if servfail {
		writeServfail(w, r, m, ede, text)
	}
	return servfail
}

// bogusDenialKey is the context key for a client's bogusDenial.
type bogusDenialKey struct{}

// bogusDenial keeps, for a client's question, why the last denial of it that
// failed validation did: a server's denial whose own records validate Bogus
// is not taken, and the next server is asked (handleNegative). When none is
// left, the SERVFAIL the walk ends in carries that EDE (attachBogusDenialEDE).
// It used to carry none. A denial that fails because its signer's keys do
// not validate is cached Bogus instead, and carries its EDE from the cache.
//
// It also keeps the denial of the client's question that a walk cached as
// its answer when no server sent better (noteKeptDenial).
type bogusDenial struct {
	qname string
	qtype uint16
	mu    sync.Mutex
	code  uint16
	text  string
	seen  bool
	kept  *cache.CachedRRset
}

// withBogusDenial is ctx with a place to keep why denials of the client's
// question <qname, qtype> failed validation.
func withBogusDenial(ctx context.Context, qname string, qtype uint16) context.Context {
	return context.WithValue(ctx, bogusDenialKey{}, &bogusDenial{qname: qname, qtype: qtype})
}

// noteBogusDenial keeps v, the verdict on a denial of <qname, qtype> that
// failed validation Bogus, on ctx when it answers the client's question: that
// question, or the client's qtype at a name of the CNAME chain the client's
// qname starts (cnameChainKey), where the chain ends in that denial. A code
// of 0 is DNSSEC Bogus. Denials met on the way, for other questions, say
// nothing about it.
func noteBogusDenial(ctx context.Context, qname string, qtype uint16, v cache.DenialVerdict) {
	b, ok := ctx.Value(bogusDenialKey{}).(*bogusDenial)
	if !ok || b.qtype != qtype || !(core.EqualNames(b.qname, qname) || inClientChain(ctx, b.qname, qname)) {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.code, b.text, b.seen = v.EDECode, v.EDEText, true
	if b.code == 0 {
		b.code, b.text = edns0.EDEDNSSECBogus, ""
	}
}

// noteKeptDenial keeps c, a denial its own records disprove that a walk has
// just cached as its answer (cacheRefusedDenial), on ctx when it is the
// denial of the client's question itself, found by the client's walk and
// not by a lookup of the resolver's own inside it (isClientQuery):
// ProcessAuthDNSResponse answers the client from it (keptDenial), not from
// the cache. Read back from the cache, it could be gone by then: in a full
// cache another query's new entry evicts the entry that expires first. A
// client was then answered SERVFAIL with EDE 5, or the bare rcode, not the
// denial's EDE, and one that set CD got no proof.
func noteKeptDenial(ctx context.Context, c *cache.CachedRRset) {
	b, ok := ctx.Value(bogusDenialKey{}).(*bogusDenial)
	if !ok || !isClientQuery(ctx) || b.qtype != c.RRtype || !core.EqualNames(b.qname, c.Name) {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.kept = c
}

// keptDenial returns the denial of kind for the client's question <qname,
// qtype> that a walk cached as its answer (noteKeptDenial), or nil.
func keptDenial(ctx context.Context, qname string, qtype uint16, kind cache.CacheContext) *cache.CachedRRset {
	b, ok := ctx.Value(bogusDenialKey{}).(*bogusDenial)
	if !ok || b.qtype != qtype || !core.EqualNames(b.qname, qname) {
		return nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.kept == nil || b.kept.Context != kind {
		return nil
	}
	return b.kept
}

// inClientChain reports whether name is a name of the CNAME chain on ctx
// (cnameChainKey), and that chain starts at the client's qname.
func inClientChain(ctx context.Context, qname, name string) bool {
	chain, _ := ctx.Value(cnameChainKey{}).([]string)
	return len(chain) > 0 && core.EqualNames(chain[0], qname) && slices.Contains(chain, core.CanonicalizeName(name))
}

// refusedDenialKey is the context key for a walk's refusedDenial.
type refusedDenialKey struct{}

// refusedDenial keeps, for the question <qname, qtype> a walk is for
// (IterativeDNSQueryInZone), the last denial of it that a record of its own
// which validated disproves (cache.DenialVerdict.Disproved), or that is
// signed by a key its zone's DNSKEY RRset does not hold (#1367), as
// handleNegative would have cached it: Bogus, with the EDE that says why.
// Such a denial is not taken, and the next server is asked. When the walk
// ends with neither data nor a denial, the denial kept is cached and is the
// answer (cacheRefusedDenial): SERVFAIL with its EDE for a client that
// leaves validation to the resolver, the denial for one that set CD, for no
// longer than bogus-ttl, and a zone whose DS it denies is held Bogus.
//
// Before the next server was asked, such a denial was cached at once, and
// the name failed for bogus-ttl whatever the other servers sent. Not cached
// at all, the failure was not cached either (RFC 9520 section 3.2): each
// question asked every server again, a client that set CD got SERVFAIL, a
// zone whose DS was so denied was Indeterminate, and an own zone's denial
// was asked of the world outside (answerFromOwnZone).
type refusedDenial struct {
	qname string
	qtype uint16
	mu    sync.Mutex
	entry *cache.CachedRRset
}

// withRefusedDenial is ctx with a place to keep the denial of <qname, qtype>
// a server's own records disprove, and that place.
func withRefusedDenial(ctx context.Context, qname string, qtype uint16) (context.Context, *refusedDenial) {
	d := &refusedDenial{qname: qname, qtype: qtype}
	return context.WithValue(ctx, refusedDenialKey{}, d), d
}

// keepRefusedDenial keeps c, a denial that its own records disprove, on ctx
// when the walk ctx is for asks c's question; one kept before is replaced.
func keepRefusedDenial(ctx context.Context, c *cache.CachedRRset) {
	d, ok := ctx.Value(refusedDenialKey{}).(*refusedDenial)
	if !ok || d.qtype != c.RRtype || !core.EqualNames(d.qname, c.Name) {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.entry = c
}

// takeRefusedDenial returns, and forgets, the denial of <qname, qtype> kept
// on ctx (keepRefusedDenial), or nil.
func takeRefusedDenial(ctx context.Context, qname string, qtype uint16) *cache.CachedRRset {
	d, ok := ctx.Value(refusedDenialKey{}).(*refusedDenial)
	if !ok || d.qtype != qtype || !core.EqualNames(d.qname, qname) {
		return nil
	}
	return d.take()
}

// take returns, and forgets, the denial kept, or nil.
func (d *refusedDenial) take() *cache.CachedRRset {
	d.mu.Lock()
	defer d.mu.Unlock()
	c := d.entry
	d.entry = nil
	return c
}

// cacheRefusedDenial caches c, a denial kept by refusedDenial or an answer
// that was held back (cacheAnswer), and reports whether it did. An entry
// stored since that is still live, not Bogus, and answers the question is
// kept: a walk that found nothing better does not overwrite what another
// found, and a forced walk not what was cached before it. An entry that
// answers is one the cache serves for it (answersQuestion). Glue,
// referral, hint, priming and failure data the walk asks past is replaced,
// as handleNegative replaces it with a denial that is taken. Kept, it left
// the failure uncached (RFC 9520 section 3.2) for as long as it lived:
// each question asked the servers again, and a client that set CD got
// SERVFAIL, not the denial. So did a CNAME that its DNAME no longer
// synthesizes. That is decided here: the predicate must not read the cache.
func (imr *Imr) cacheRefusedDenial(c *cache.CachedRRset) bool {
	old := imr.Cache.Peek(c.Name, c.RRtype)
	stale := old != nil && !imr.stillSynthesized(old, edns0.PrivacyNone, 0)
	return imr.Cache.SetUnless(c.Name, c.RRtype, c, func(stored cache.CachedRRset) bool {
		if stale && stored.RRset == old.RRset {
			return false
		}
		return stored.State != cache.ValidationStateBogus && cache.Now().Before(stored.Expiration) &&
			imr.answersQuestion(&stored, c.RRtype)
	})
}

// answersQuestion reports whether c, cached for a qtype question, is served
// as its answer (classifyEntry, with no privacy demand): an answer holding
// qtype data, a denial, referral, glue or hint data served as it is, or a
// DS from the parent's referral (parentSideDS).
func (imr *Imr) answersQuestion(c *cache.CachedRRset, qtype uint16) bool {
	switch imr.classifyEntry(c, qtype, edns0.PrivacyNone) {
	case hitAnswer, hitDenial, hitIndirect:
		return true
	}
	return parentSideDS(c, qtype)
}

// attachBogusDenialEDE attaches to m, a SERVFAIL for the client's question
// r, the EDE of the denial of it that last failed validation, if one did
// (noteBogusDenial), when the query has EDNS. The OPT echoes the query's DO
// bit, as writeServfail's does.
func attachBogusDenialEDE(ctx context.Context, m, r *dns.Msg) {
	b, ok := ctx.Value(bogusDenialKey{}).(*bogusDenial)
	if !ok || r == nil {
		return
	}
	opt := r.IsEdns0()
	if opt == nil {
		return
	}
	b.mu.Lock()
	code, text, seen := b.code, b.text, b.seen
	b.mu.Unlock()
	if seen {
		// The EDE goes into the OPT mirrored from the request (RFC 6891
		// section 7); the helper no longer makes one of its own.
		edns0.EnsureResponseOPT(m, r, dns.DefaultMsgSize)
		edns0.AttachEDEToResponseWithText(m, code, text, opt.Do())
	}
}

// writeServfail answers r with a SERVFAIL carrying ede, with text when there
// is one, and no answer or authority records. ede 0 is a SERVFAIL without an
// EDE. A query without EDNS has nowhere to take an EDE. A SERVFAIL carries no
// PRIVACY status: there is no served data whose privacy could be reported.
//
// The response's OPT echoes the query's DO bit (RFC 3225 section 3), read
// from r: attaching an EDE with a text sets the bit to what it is given.
// Each caller used to pass it, and a denial's SERVFAIL passed false, which
// cleared DO once that SERVFAIL carried a Bogus denial's EDE text.
func writeServfail(w dns.ResponseWriter, r, m *dns.Msg, ede uint16, text string) {
	m.Answer, m.Ns = nil, nil
	m.SetRcode(r, dns.RcodeServerFailure)
	if opt := r.IsEdns0(); ede != 0 && opt != nil {
		// The EDE goes into the OPT mirrored from the request (RFC 6891
		// section 7); the helper no longer makes one of its own.
		edns0.EnsureResponseOPT(m, r, dns.DefaultMsgSize)
		edns0.AttachEDEToResponseWithText(m, ede, text, opt.Do())
	}
	w.WriteMsg(m)
}

// revalidateDenial validates a cached denial held Indeterminate again as it is
// served, as serveCachedPositive does a positive entry, and returns the entry
// with the new verdict. Indeterminate says the chain could not be followed
// when the denial was cached -- a DNSKEY fetch that failed, a zone not judged
// yet -- and denialServfail answers it SERVFAIL; held as it was, a moment's
// gap would fail the name for the whole negative TTL.
//
// The verdict and EDE are updated in the cache without extending the entry's
// life. Only Indeterminate, and only a signed denial: State None marks a DNSKEY
// denial handleNegative did not validate, and it stays as it is. With CD the
// client validates for itself.
func (imr *Imr) revalidateDenial(ctx context.Context, c *cache.CachedRRset, msgoptions *edns0.MsgOptions) *cache.CachedRRset {
	if c == nil || c.State != cache.ValidationStateIndeterminate || !denialSigned(c) ||
		(msgoptions != nil && msgoptions.CD) || imr.Cache == nil || len(c.NegAuthority) == 0 {
		return c
	}
	v, err := imr.Cache.ValidateDenial(ctx, c.Name, c.RRtype, c.Rcode, c.NegAuthority)
	if err != nil && v.State != cache.ValidationStateIndeterminate {
		// handleNegative does not take a denial whose own records fail to
		// validate this way; one already cached is Bogus, with the EDE that
		// says why, if the validation told.
		v.State, v.Rcode = cache.ValidationStateBogus, c.Rcode
	}
	if v.State == cache.ValidationStateNone || v.State == c.State {
		return c
	}
	// Stored only if c is still the entry cached; the answer being built is
	// made from c either way. A Bogus verdict keeps whether the signer's
	// keys are what failed, on the entry and on the copy returned, as
	// handleNegative stores it (CachedRRset.SignerKeysBogus).
	keys := v.State == cache.ValidationStateBogus && v.SignerKeysBogus
	imr.Cache.SetVerdict(c, v.State, v.EDECode, v.EDEText, keys)
	updated := *c
	updated.State, updated.EDECode, updated.EDEText, updated.SignerKeysBogus = v.State, v.EDECode, v.EDEText, keys
	return &updated
}

// answerJudgement is the verdict on a positive answer and what it means for
// the response (judgeAnswer). For an answer that is served, edeCode and
// edeText are the verdict's, and attachAnswerEDE decides whether they go out
// beside it. For a SERVFAIL they are the EDE it carries.
type answerJudgement struct {
	disp    answerDisposition
	state   cache.ValidationState
	edeCode uint16
	edeText string
}

// judgeAnswer judges rrset, a positive answer to <qname, qtype> or one part of
// a CNAME chain, under one rule for an answer just fetched (fresh) and one
// served from the cache. entry is the cache entry that holds it, if any. Its
// verdict is taken when it can be reused (ValidationState.Reusable); one that
// says "could not tell yet" is asked again, with the proof kept for an answer
// synthesized from a wildcard. The verdict then goes through dispositionFor.
//
// Three rules hold only for a fresh answer, the one handleAnswer has just
// cached: it is validated even when unsigned; a validation that fails with an
// error is a SERVFAIL with EDE 6 unless the client set CD, and the error is
// returned; and a Bogus verdict without an EDE is recorded on judged, if it
// is still the one cached and holds rrset (MarkRRsetBogus), and the more
// specific EDE MarkRRsetBogus finds is the one the SERVFAIL then carries. A
// cached answer is validated again only when it is signed and the client did
// not set CD, and keeps its verdict when that fails.
//
// judged is the entry for rrset's name and type as the caller read it before
// judging, whether it holds rrset or not, or nil when nothing was cached
// then. It is kept apart from entry, which is nil when the entry read holds
// other records: passed as judged, that nil would let the mark be stored
// once nothing is cached. For a cached answer it is entry.
//
// A SERVFAIL carries the verdict's EDE text only with the verdict's own EDE.
func (imr *Imr) judgeAnswer(ctx context.Context, qname string, qtype uint16, rrset *core.RRset, entry, judged *cache.CachedRRset, msgoptions *edns0.MsgOptions, fresh bool) (answerJudgement, error) {
	var v answerJudgement
	var proof []*core.RRset
	if entry != nil {
		v.state, v.edeCode, v.edeText, proof = entry.State, entry.EDECode, entry.EDEText, entry.WildcardProof
	}
	signed := rrset != nil && len(rrset.RRSIGs) > 0
	if !v.state.Reusable() && imr.Cache != nil && (fresh || (signed && !msgoptions.CD)) {
		got, err := imr.Cache.ValidateAnswer(ctx, rrset, proof)
		switch {
		case err == nil || (fresh && msgoptions.CD):
			v.state, v.edeCode, v.edeText = got.State, got.EDECode, got.EDEText
		case fresh:
			imr.lgImr().Error("failed to validate RRset", "qname", qname, "qtype", dns.TypeToString[qtype], "err", err)
			return answerJudgement{disp: answerServfail, state: got.State, edeCode: edns0.EDEDNSSECBogus}, err
		default:
			// A cached answer keeps the entry's verdict.
		}
	}
	var ede uint16
	if v.disp, ede = imr.dispositionFor(v.state, v.edeCode, signed, msgoptions); v.disp != answerServfail {
		return v, nil
	}
	text := ""
	if v.edeCode != 0 {
		text = v.edeText // dispositionFor returned the verdict's own EDE
	} else if fresh && v.state == cache.ValidationStateBogus {
		// Marked on judged, not entry (see above): an entry another query
		// cached, before or while this one validated, is newer than the
		// verdict, and stays.
		if code, t := imr.Cache.MarkRRsetBogus(qname, qtype, rrset, judged, msgoptions.DO); code != 0 {
			ede, text = code, t
		}
	}
	if rrset != nil {
		imr.lgImr().Debug("an answer that did not validate is a SERVFAIL",
			"qname", qname, "qtype", dns.TypeToString[qtype], "owner", rrset.Name, "type", dns.TypeToString[rrset.RRtype],
			"state", cache.ValidationStateToString[v.state], "ede", ede, "fresh", fresh)
	}
	v.edeCode, v.edeText = ede, text
	return v, nil
}

// writeAnswer finishes and sends a positive answer judged v, whose records
// are already in m: the wildcard proof kept with entry, the EDE that goes out
// beside the answer, AD for a Secure one to a client that can take it, and
// the PRIVACY status.
//
// A trust-ad answer whose CNAME chain leads into resolver.arpa is held cut at
// the first name there (endChainAtResolverArpa). What the resolver answers a
// question for that name is added here, as serveChain adds it to a chain the
// resolver followed itself (addDDRAtChainEnd).
func (imr *Imr) writeAnswer(w dns.ResponseWriter, r, m *dns.Msg, entry *cache.CachedRRset, v answerJudgement, msgoptions *edns0.MsgOptions, status edns0.PrivacyStatus) {
	if r != nil && len(r.Question) == 1 {
		if _, _, end := chainIntoResolverArpa(r.Question[0].Name, m.Answer); end != "" {
			imr.addDDRAtChainEnd(r, m, end, r.Question[0].Qtype)
		}
	}
	appendWildcardProof(m, entry, msgoptions)
	attachAnswerEDE(m, r, v.state, v.edeCode, v.edeText, msgoptions)
	m.AuthenticatedData = v.disp == answerServeSecure && adWanted(r, msgoptions)
	imr.setPrivacyStatus(m, msgoptions, status)
	w.WriteMsg(m)
}

// serveCachedPositive answers r from a cached positive entry under the same
// rule as a fresh answer (judgeAnswer): a verdict that says "could not tell
// yet" is asked again, a failing one is SERVFAIL with its EDE, and AD goes
// only to a client that can take it.
//
// Every cache branch that serves positive data comes through here: the ordinary
// answer, a DS served from the parent's referral, and indirect data (referral,
// glue, hint) served without upgrading. The last two used to set AD from the
// entry's state for every client, and served a bogus entry as NOERROR.
func (imr *Imr) serveCachedPositive(ctx context.Context, w dns.ResponseWriter, r, m *dns.Msg, qname string, qtype uint16, crrset *cache.CachedRRset, msgoptions *edns0.MsgOptions) {
	v, _ := imr.judgeAnswer(ctx, qname, qtype, crrset.RRset, crrset, crrset, msgoptions, false)
	if v.disp == answerServfail {
		writeServfail(w, r, m, v.edeCode, v.edeText)
		return
	}
	m.SetRcode(r, dns.RcodeSuccess)
	m.Answer = crrset.ServeAnswer(cache.Now(), msgoptions.DO)
	imr.writeAnswer(w, r, m, crrset, v, msgoptions, edns0.PrivacyCached)
}

// hasTrustAnchors reports whether this resolver holds any trust anchor
// (RRsetCacheT.HasTrustAnchors). A configured anchor counts from the moment it
// is loaded: until then the resolver used to serve what it could not validate
// as if it had no anchor.
func (imr *Imr) hasTrustAnchors() bool {
	return imr != nil && imr.Cache != nil && imr.Cache.HasTrustAnchors()
}
