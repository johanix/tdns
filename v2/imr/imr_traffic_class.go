/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package imr

import (
	"context"

	"github.com/johanix/tdns/v2/cache"
	"github.com/johanix/tdns/v2/edns0"
	"github.com/miekg/dns"
)

// Whose query is this? The transport stats count each answer from an auth
// server by the query that caused it: a DNS client's, by the PRIVACY level it
// carried, or the resolver's own. The level alone cannot tell them apart: the
// resolver's own lookups -- DNSKEY and DS for validation, nameserver
// addresses, transport signals, priming -- all go out with PrivacyNone, as a
// client query without PRIVACY does. So the client path marks its context
// (Responder), and the own lookups that run inside a client's query mark
// theirs back. A context without a mark is not a DNS client's: the transport
// signal and TLSA lookups start from a context of their own, and the embedded
// users (the scanner, the DSYNC lookups) never had one. "imr query" over the
// API is asked as a client's (AsClientQuery, #875).
//
// The mark also decides one thing about the answer: whether a DS or DNSKEY
// question follows a CNAME at the query name (followsCNAME, #875). A client's
// does, as for any other type; the resolver's own does not.

type queryOriginKey struct{}

// withClientQuery marks ctx as a DNS client's query.
func withClientQuery(ctx context.Context) context.Context {
	return context.WithValue(ctx, queryOriginKey{}, true)
}

// withOwnTraffic marks ctx as the resolver's own lookup, also when it runs
// inside a client's query.
func withOwnTraffic(ctx context.Context) context.Context {
	return context.WithValue(ctx, queryOriginKey{}, false)
}

// clientQuestionKey carries the DNS client's question a lookup is for, and the
// client's address (WithClientQuestion).
type clientQuestionKey struct{}

type clientQuestion struct {
	q      cache.Question
	client string
}

// WithClientQuestion says on ctx which client's question the lookups on it are
// for. Unlike the mark above it holds for the resolver's own lookups inside
// that query too: a server's failed attempts are kept with it (failQuery).
func WithClientQuestion(ctx context.Context, qname string, qtype uint16, client string) context.Context {
	return context.WithValue(ctx, clientQuestionKey{}, clientQuestion{cache.Question{Name: qname, Type: qtype}, client})
}

// failQuery is what a failed attempt with m on ctx is kept with.
func failQuery(ctx context.Context, m *dns.Msg) cache.FailQuery {
	var fq cache.FailQuery
	if len(m.Question) > 0 {
		fq.Sent = cache.Question{Name: m.Question[0].Name, Type: m.Question[0].Qtype}
	}
	if c, ok := ctx.Value(clientQuestionKey{}).(clientQuestion); ok {
		fq.ClientQ, fq.Client = c.q, c.client
	}
	return fq
}

// isClientQuery reports whether ctx carries a DNS client's query: marked by
// withClientQuery, and not marked again by withOwnTraffic.
func isClientQuery(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	client, _ := ctx.Value(queryOriginKey{}).(bool)
	return client
}

// trafficClass is the class an answer is counted under: the client's privacy
// level when ctx carries a client query, and internal otherwise.
func trafficClass(ctx context.Context, privacy edns0.PrivacyLevel) cache.TrafficClass {
	if !isClientQuery(ctx) {
		return cache.ClassInternal
	}
	switch privacy {
	case edns0.PrivacyOpportunistic:
		return cache.ClassOpportunistic
	case edns0.PrivacyStrict:
		return cache.ClassStrict
	}
	return cache.ClassNone
}

// imrQueryAsClientKey marks a context whose Query asks its question as a DNS
// client does (AsClientQuery).
type imrQueryAsClientKey struct{}

// AsClientQuery marks ctx for Query to ask its question as a DNS client's
// query (withClientQuery) rather than as the resolver's own lookup: a DS or
// DNSKEY question then follows a CNAME at the query name (followsCNAME), and
// the answers are counted under the client classes. Lookups nested inside
// that query are the resolver's own again (imrQueryContext).
//
// The API's "imr query" uses it (#875): a DS or DNSKEY question asked there
// at a CNAME owner is answered as a DNS client's is, through the CNAME. The
// embedded users -- the scanner, the delegation checks, the DSYNC lookups --
// do not: they ask about the name itself, and a CNAME there is "none there",
// with the CNAME's verdict.
func AsClientQuery(ctx context.Context) context.Context {
	return context.WithValue(ctx, imrQueryAsClientKey{}, true)
}

// imrQueryContext is the context Query's lookups run on: the resolver's own
// lookup, unless the caller marked ctx with AsClientQuery. The mark is taken
// off, so that an Query nested inside is the resolver's own.
func imrQueryContext(ctx context.Context) context.Context {
	if asClient, _ := ctx.Value(imrQueryAsClientKey{}).(bool); asClient {
		return withClientQuery(context.WithValue(ctx, imrQueryAsClientKey{}, false))
	}
	return withOwnTraffic(ctx)
}
