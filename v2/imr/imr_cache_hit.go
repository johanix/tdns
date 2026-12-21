/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package imr

import (
	cache "github.com/johanix/tdns/v2/cache"
	core "github.com/johanix/tdns/v2/core"
	edns0 "github.com/johanix/tdns/v2/edns0"
)

// hitKind is what the entry cached for <qname, qtype> may do for the question
// (classifyHit).
type hitKind int

const (
	hitNone     hitKind = iota // no entry, or one strict privacy may not use
	hitRequery                 // an entry that does not answer the question: ask again
	hitAnswer                  // a positive answer holding qtype data
	hitDenial                  // NXDOMAIN or NODATA
	hitIndirect                // referral, glue or hint data served as it is
)

var hitKindToString = map[hitKind]string{
	hitNone: "none", hitRequery: "requery", hitAnswer: "answer", hitDenial: "denial", hitIndirect: "indirect",
}

// classifyHit decides whether c, the entry cached for <qname, qtype>, may
// answer the question for a client asking with privacy. Every lookup that
// reads the cache for its question decides it here: Responder, imrQuery, the
// walk and the minimisation probe. Responder adds two rules of its own: it
// serves a DS from the parent's referral (parentSideDS), and it leaves an
// answer cached with an rcode other than NOERROR to the walk.
//
//   - Under strict privacy an entry that arrived in cleartext is not used
//     (usableUnder).
//   - An answer counts when it holds qtype data. A CNAME that its DNAME no
//     longer synthesizes does not (stillSynthesized, #1388).
//   - A denial counts. Its RRset is the SOA that proves it, never the answer
//     (#518, #698).
//   - Referral, glue and hint data are asked for again, to get them with their
//     signatures, unless UpgradeIndirectCacheHits is off and the data is
//     qtype's.
//   - Priming and failure entries are always asked for again.
//
// A lookup that is forced past the cache does not read it at all.
func (imr *Imr) classifyHit(c *cache.CachedRRset, qtype uint16, privacy edns0.PrivacyLevel) hitKind {
	kind := imr.classifyEntry(c, qtype, privacy)
	if kind == hitAnswer && !imr.stillSynthesized(c, privacy, 0) {
		return hitRequery
	}
	return kind
}

// classifyEntry is classifyHit without the check on the DNAME, which reads the
// cache: cacheRefusedDenial calls it under the cache's lock.
func (imr *Imr) classifyEntry(c *cache.CachedRRset, qtype uint16, privacy edns0.PrivacyLevel) hitKind {
	if c == nil || !usableUnder(c, privacy) {
		return hitNone
	}
	holds := c.RRset != nil && c.RRset.RRtype == qtype
	switch c.Context {
	case cache.ContextAnswer:
		if holds {
			return hitAnswer
		}
	case cache.ContextNXDOMAIN, cache.ContextNoErrNoAns:
		return hitDenial
	case cache.ContextReferral, cache.ContextGlue, cache.ContextHint:
		if holds && !imr.upgradeIndirectCacheHits() {
			return hitIndirect
		}
	}
	return hitRequery
}

// usableUnder reports whether c may be used for a client asking with privacy.
// Strict privacy takes only what arrived over an encrypted transport; an
// opportunistic client accepted cleartext, and keeps the cache hit rather
// than paying for a query it did not ask for.
func usableUnder(c *cache.CachedRRset, privacy edns0.PrivacyLevel) bool {
	return privacy != edns0.PrivacyStrict || core.IsEncryptedTransport(c.Transport)
}
