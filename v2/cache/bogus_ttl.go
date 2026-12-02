/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 *
 * How long the resolver keeps a validation failure: Unbound's val-bogus-ttl.
 */
package cache

import (
	"sync/atomic"
	"time"
)

// DefaultBogusTTL is how long, in seconds, an entry held Bogus lives until
// SetBogusTTL is called, and what a setting of 0 restores. Unbound's
// val-bogus-ttl has the same default.
const DefaultBogusTTL = 60

// MaxBogusTTL is the most BogusTTL can be: RFC 9520 section 3.2 caps how
// long a resolution failure, a DNSSEC failure among them, is cached at five
// minutes.
const MaxBogusTTL = 300

// bogusTTL holds the setting in seconds; zero means the default.
var bogusTTL atomic.Uint32

// SetBogusTTL installs, for every cache in the process, how long in seconds
// an entry held Bogus lives (BogusTTL). 0 restores the default, and a value
// above MaxBogusTTL is lowered to it. Like the TTL limits it is process-wide,
// and the IMR sets it once, at init, from imrengine.tuning.bogus-ttl.
func SetBogusTTL(seconds uint32) {
	bogusTTL.Store(min(seconds, MaxBogusTTL))
}

// BogusTTL is how long, in seconds, an entry held Bogus lives at most: an
// answer or a denial that failed validation, and a DNSKEY or DS RRset that
// did. Its records' TTLs, and cache-min-ttl, do not make it live longer. A
// zone held Bogus, for a DS that is, is held so for as long at most, and for
// a DS entry read from the cache no longer than that entry lives
// (Zone.GetState, dsBogusDeadline).
//
// A Bogus verdict is reused while the entry lives (ValidationState.Reusable),
// and the name it is for is answered SERVFAIL until then. Held for the
// records' TTL, a zone that fixed its DS, or signed its records again, stayed
// failed for as long as the answer's TTL, hours where its DS and DNSKEY
// RRsets had a minute. Not cached at all, every query for the name validated
// it again, and asked its servers again. A short lifetime keeps a failure
// from costing work on every query, and lets a repaired zone validate within
// about that time.
func BogusTTL() uint32 {
	if s := bogusTTL.Load(); s > 0 {
		return s
	}
	return DefaultBogusTTL
}

// bogusLifetime is BogusTTL as a duration.
func bogusLifetime() time.Duration {
	return time.Duration(BogusTTL()) * time.Second
}
