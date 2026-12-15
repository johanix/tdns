/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */
package tdns

import (
	"context"
	"sync"
	"time"
)

// The child key sweep looks over the child keys that are known but not
// trusted, now and then, and does what nothing else would:
//
//   - resumes their verification after a restart, which forgets every
//     verification that was running (childKeyVerifications is in memory);
//   - tries again a key whose last verification ended without a verdict
//     because a nameserver did not answer: "A nameserver that does not respond
//     SHOULD be retried later ... the key stays 'known' until every nameserver
//     has responded" (draft-ietf-dnsop-delegation-mgmt-via-ddns-03 §"When
//     Child Zone Is DNSSEC-signed");
//   - evicts a known key held longer than its zone's delegation policy allows
//     (bootstrap.known-keys.lifetime; §"Denial of Service": "bounding the
//     number and lifetime of 'known' keys").
//
// A key whose verification failed is left for the child to re-bootstrap,
// which it is told to do; a key under a manual policy is left for the
// operator. Neither is verified again here, and both are evicted when their
// lifetime is up.
const (
	childKeySweepFirst    = 30 * time.Second
	childKeySweepInterval = 10 * time.Minute
	// childKeySweepBatch bounds the verifications one sweep starts, so that
	// a restart with many keys known does not start them all at once.
	childKeySweepBatch = 32
)

// childKeySweepNext is where the next sweep starts its verifications: the
// first key the last sweep left for want of room in its batch, by
// childKeyVerificationID; "" is the oldest key. Without it every sweep would
// start the same oldest keys first, and while they stayed silent a later key
// would never be tried.
var childKeySweepNext struct {
	sync.Mutex
	id string
}

// fromSweepNext returns known rotated to start at childKeySweepNext, or as it
// is when that key is gone.
func fromSweepNext(known []knownChildKey) []knownChildKey {
	childKeySweepNext.Lock()
	next := childKeySweepNext.id
	childKeySweepNext.Unlock()
	if next == "" {
		return known
	}
	for i, k := range known {
		if childKeyVerificationID(k.name, k.keyid) == next {
			return append(append([]knownChildKey(nil), known[i:]...), known[:i]...)
		}
	}
	return known
}

// ChildKeySweeper runs the child key sweep until ctx is done: first shortly
// after start, then every childKeySweepInterval.
func (kdb *KeyDB) ChildKeySweeper(ctx context.Context) error {
	t := time.NewTimer(childKeySweepFirst)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
		res, err := kdb.sweepChildKeysOnce(ctx, time.Now(), kdb.TriggerChildKeyVerification)
		if err != nil {
			lgSigner.Error("child key sweep failed", "err", err)
		} else if res != (childKeySweepResult{}) {
			lgSigner.Info("child key sweep", "started", res.started, "evicted", res.evicted,
				"stamped", res.stamped, "deferred", res.deferred)
		}
		t.Reset(childKeySweepInterval)
	}
}

// childKeySweepResult counts what one sweep did: verifications started, keys
// evicted for their age, rows given a known_since, keys left for the next
// sweep (by childKeySweepBatch, or because their delegating zone is not
// available yet).
type childKeySweepResult struct {
	started, evicted, stamped, deferred int
}

// childKeyTrigger starts the verification of a child key, as
// KeyDB.TriggerChildKeyVerification does; nil when none was started.
type childKeyTrigger func(ctx context.Context, childZone, parentZone string, keyid uint16, keyRR string) <-chan struct{}

// sweepChildKeysOnce is one sweep, at now.
func (kdb *KeyDB) sweepChildKeysOnce(ctx context.Context, now time.Time, trigger childKeyTrigger) (childKeySweepResult, error) {
	var res childKeySweepResult
	known, err := kdb.knownChildKeys()
	if err != nil {
		return res, err
	}
	var next string
	for _, k := range fromSweepNext(known) {
		if ctx.Err() != nil {
			return res, nil
		}
		// A key being verified is that verification's to decide.
		if childKeyVerificationRunning(k.name, k.keyid) {
			continue
		}
		pol, parent := childKeyPolicy(k.name, "")
		// Its delegating zone not held here yet, or not loaded yet (a
		// secondary still waiting for its first transfer): there is no
		// policy to go by, nor a delegation to verify against. Left for a
		// later sweep, neither verified nor aged out under the compiled
		// default policy in its place.
		if pzd, ok := Zones.Get(parent); parent == "" || !ok || !pzd.Ready {
			res.deferred++
			continue
		}
		if k.knownSince.IsZero() {
			// Stored before known_since was recorded: its lifetime starts now.
			if err := kdb.stampKnownSince(k.name, k.keyid, now); err != nil {
				lgSigner.Error("child key sweep: cannot record when a known key was first seen",
					"zone", k.name, "keyid", k.keyid, "err", err)
			} else {
				res.stamped++
			}
		} else if age := now.Sub(k.knownSince); pol.KnownKeysLifetime > 0 && age > pol.KnownKeysLifetime {
			evicted, err := kdb.evictKnownChildKey(k.name, k.keyid)
			if err != nil {
				lgSigner.Error("child key sweep: cannot evict a known key past its lifetime",
					"zone", k.name, "keyid", k.keyid, "err", err)
				continue
			}
			if evicted {
				res.evicted++
				lgSigner.Warn("child key sweep: known key evicted, held longer than its delegation policy allows",
					"zone", k.name, "keyid", k.keyid, "age", age.Round(time.Minute),
					"lifetime", pol.KnownKeysLifetime, "policy", pol.Name, "failed", k.failed)
			}
			continue
		}
		if k.failed || !pol.automaticBootstrap() || childKeyCoolingDown(k.name, k.keyid, now) {
			continue
		}
		if res.started >= childKeySweepBatch {
			if next == "" {
				next = childKeyVerificationID(k.name, k.keyid)
			}
			res.deferred++
			continue
		}
		if trigger(ctx, k.name, parent, k.keyid, k.keyRR) != nil {
			res.started++
		}
	}
	childKeySweepNext.Lock()
	childKeySweepNext.id = next
	childKeySweepNext.Unlock()
	return res, nil
}
