/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package imr

import (
	"context"

	cache "github.com/johanix/tdns/v2/cache"
	core "github.com/johanix/tdns/v2/core"
	edns0 "github.com/johanix/tdns/v2/edns0"
	"github.com/miekg/dns"
)

// chainVerdict is the verdict on what a lookup of <qname, qtype> found at the
// end of the CNAME chain from qname, with the verdicts of the chain's links
// folded in: an answer reached through a chain is no better than its weakest
// part (RFC 4035 §3.2.3), as serveChain judges it for a client. The chain is
// read back from the cache as serveChain reads it (chainAt, freshChainGrace),
// and a signed link held Indeterminate, or with no verdict, is validated again,
// as serveChain's judge does.
//
// kind is what the lookup found. For an answer (ContextAnswer), end is its
// owner and state the verdict on it. The chain must lead from qname to end: if
// it does not, or cannot be read back whole, the verdict is no better than
// Indeterminate, since another lookup may have replaced a link while this one
// waited for the data at the end. For a denial (ContextNXDOMAIN,
// ContextNoErrNoAns) end is "", and the denial's own verdict is the one held
// with the chain, read as freshDenial reads one held for qname. A chain that
// does not end in a denial of that kind is no better than Indeterminate
// either. A qname that holds no CNAME leaves a denial's state as it is.
func (imr *Imr) chainVerdict(ctx context.Context, qname string, qtype uint16, kind cache.CacheContext, end string, state cache.ValidationState) cache.ValidationState {
	grace := imr.freshChainGrace()
	links, final, started, err := imr.chainAt(qname, qtype, edns0.PrivacyNone, grace)
	switch {
	case !started && kind != cache.ContextAnswer:
		return state
	case err != nil || final == nil || final.Context != kind ||
		(kind == cache.ContextAnswer && !core.EqualNames(final.Name, end)):
		return weakerVerdict(state, cache.ValidationStateIndeterminate)
	case kind != cache.ContextAnswer:
		state = final.State
	}
	for _, link := range links {
		part := link
		if link.SynthesizedFrom != "" {
			if part = imr.chainEntry(link.SynthesizedFrom, dns.TypeDNAME, edns0.PrivacyNone, grace); part == nil {
				return weakerVerdict(state, cache.ValidationStateIndeterminate)
			}
		}
		s := part.State
		switch s {
		case cache.ValidationStateSecure, cache.ValidationStateInsecure, cache.ValidationStateBogus:
		default:
			if part.RRset != nil && len(part.RRset.RRSIGs) > 0 {
				if v, err := imr.Cache.ValidateAnswer(ctx, part.RRset, part.WildcardProof, imr.IterativeDNSQueryFetcher()); err == nil {
					s = v.State
				}
			}
		}
		state = weakerVerdict(state, s)
	}
	return state
}

// weakerVerdict is the weaker of two verdicts on parts of one answer: Bogus,
// then Indeterminate (or no verdict), then Insecure, then Secure.
func weakerVerdict(a, b cache.ValidationState) cache.ValidationState {
	rank := func(s cache.ValidationState) int {
		switch s {
		case cache.ValidationStateSecure:
			return 0
		case cache.ValidationStateInsecure:
			return 1
		case cache.ValidationStateBogus:
			return 3
		}
		return 2
	}
	if rank(b) <= rank(a) {
		return a
	}
	if rank(b) == 2 {
		return cache.ValidationStateIndeterminate
	}
	return b
}
