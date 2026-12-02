/*
 * Copyright (c) 2024 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */
package cache

import (
	"context"
	"time"

	core "github.com/johanix/tdns/v2/core"
)

// Resolver is what the cache asks of the resolver it is attached to
// (RRsetCacheT.Resolver): the records the validator lacks to follow a chain of
// trust, and what it needs to know of the resolver's zones. A cache with none
// attached asks nothing and knows no configured or own zone.
type Resolver interface {
	// Fetch resolves <qname, qtype> as the resolver's own traffic, routed as
	// any question is: from a zone the server is authoritative for, to a
	// forward zone's upstream, or by iteration from the closest cached zone
	// cut, a DS from the parent's, or from the root's servers when that cut
	// has none. What it gets, answer or denial, is cached with its verdict.
	// No data is an error, and so is having no servers to ask.
	Fetch(ctx context.Context, qname string, qtype uint16) (*core.RRset, error)
	// ConfiguredZone reports whether name is the apex of a stub or forward
	// zone, whose servers the operator named. Unsigned data from such a zone
	// is not held to a delegation proof from the public tree, which does not
	// speak for it (unsignedRRsetState).
	ConfiguredZone(name string) bool
	// AnsweredLocally reports whether <name, qtype> is answered in process,
	// from a zone the server this resolver runs in is authoritative for.
	AnsweredLocally(name string, qtype uint16) bool
}

// noFetchKey marks a context in which the validator asks nothing: what the
// cache holds is all there is to go on (ReferralChildState).
type noFetchKey struct{}

// canFetch reports whether the validator may ask the resolver for what it
// lacks: a resolver is attached, there is a context to ask within, and the
// context does not forbid it. A nil context is how SignalRRsetState keeps
// the validator from asking.
func (rrcache *RRsetCacheT) canFetch(ctx context.Context) bool {
	return rrcache.Resolver != nil && ctx != nil && ctx.Value(noFetchKey{}) == nil
}

// fetchedEntry reads the entry for <qname, qtype> that a Fetch begun at since
// has cached, as it is stored (Peek). What a fetch gets is cached for the TTL of
// its records, and an entry with TTL 0 is stored already expired: Get drops it,
// and the caller that asked would lose the answer or denial its own question
// has just drawn and validated. An entry that had expired before the fetch began
// is no result of it, and is not returned.
func (rrcache *RRsetCacheT) fetchedEntry(qname string, qtype uint16, since time.Time) *CachedRRset {
	c := rrcache.Peek(qname, qtype)
	if c == nil || c.Expiration.Before(since) {
		return nil
	}
	return c
}

// configuredZone is Resolver.ConfiguredZone, false with no resolver.
func (rrcache *RRsetCacheT) configuredZone(name string) bool {
	return rrcache.Resolver != nil && rrcache.Resolver.ConfiguredZone(name)
}

// answeredLocally is Resolver.AnsweredLocally, false with no resolver.
func (rrcache *RRsetCacheT) answeredLocally(name string, qtype uint16) bool {
	return rrcache.Resolver != nil && rrcache.Resolver.AnsweredLocally(name, qtype)
}
