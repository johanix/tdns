/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package cache

import (
	"log"
	"net"
	"sync"
	"time"
)

// AddressFamily is v4 or v6. Other values (e.g. zero) mean "unknown".
type AddressFamily int

const (
	FamilyUnknown AddressFamily = 0
	FamilyV4      AddressFamily = 4
	FamilyV6      AddressFamily = 6
)

// FamilyTracker accumulates per-family reachability evidence from query
// outcomes and reports a "suspect" verdict for a family when the local host
// appears to have no working connectivity over it. Used by
// prioritizeServers to silence v6 tuples (or v4 tuples) on hosts where
// that family is broken — with periodic probes so the situation is noticed
// when it recovers.
type FamilyTracker struct {
	// Logger is where the tracker says a family went suspect or came back.
	// Nil is the log package's. Set it before the tracker is used.
	Logger *log.Logger

	mu              sync.Mutex
	window          time.Duration
	threshold       int
	suspectDuration time.Duration
	probeInterval   time.Duration

	v4 familyStats
	v6 familyStats
}

func (f *FamilyTracker) logger() *log.Logger {
	if f.Logger != nil {
		return f.Logger
	}
	return log.Default()
}

type familyStats struct {
	recentFailures  []time.Time // sliding window of failure timestamps
	recentSuccesses []time.Time // sliding window of success timestamps
	suspectUntil    time.Time   // zero if not suspect; otherwise the time the suspect mark lifts
	lastProbeAt     time.Time   // most recent time ShouldProbe returned true
	prevProbeAt     time.Time   // lastProbeAt before that, for ReleaseProbe
}

// FamilyStatsSnapshot is the read-only view returned by Snapshot for
// observability dumps.
type FamilyStatsSnapshot struct {
	RecentFailures  int
	RecentSuccesses int
	SuspectUntil    time.Time
	LastProbeAt     time.Time
}

// NewFamilyTracker constructs a tracker with the given knobs. All durations
// must be > 0 and threshold > 0; non-positive values are silently clamped to
// safe minima so a misconfigured caller can never disable the tracker or
// trip a divide-by-zero / "probe always allowed" foot-gun. Values are
// sourced from ImrTuningConf.AddressFamily via InitImrEngine.
func NewFamilyTracker(window, suspect, probe time.Duration, threshold int) *FamilyTracker {
	if window <= 0 {
		window = time.Minute
	}
	if suspect <= 0 {
		suspect = time.Minute
	}
	if probe <= 0 {
		probe = time.Second
	}
	if threshold <= 0 {
		threshold = 1
	}
	return &FamilyTracker{
		window:          window,
		threshold:       threshold,
		suspectDuration: suspect,
		probeInterval:   probe,
	}
}

// RecordResult folds a single query outcome into the tracker. A successful
// outcome immediately clears the suspect mark for that family (the path
// works again). A failure may mark the family suspect if enough failures
// accumulate within the sliding window with zero successes.
func (f *FamilyTracker) RecordResult(addr string, success bool) {
	if f == nil {
		return
	}
	fam := familyOf(addr)
	if fam == FamilyUnknown {
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	stats := f.statsFor(fam)
	now := time.Now()
	f.expire(stats, now)
	if success {
		stats.recentSuccesses = append(stats.recentSuccesses, now)
		if !stats.suspectUntil.IsZero() && now.Before(stats.suspectUntil) {
			// "Success" here means the path answered, which includes a refused
			// connection: the host was reached, whatever it said. Do not claim
			// the query succeeded.
			f.logger().Printf("FamilyTracker: IPv%d is reachable again (path to %s)", fam, addr)
		}
		stats.suspectUntil = time.Time{}
		return
	}
	stats.recentFailures = append(stats.recentFailures, now)
	if len(stats.recentFailures) >= f.threshold && len(stats.recentSuccesses) == 0 {
		// The transition is worth a line: while suspect, every tuple on the
		// family is skipped, and without this the only trace is a zone that
		// answers SERVFAIL (#703).
		if stats.suspectUntil.IsZero() || !now.Before(stats.suspectUntil) {
			f.logger().Printf("FamilyTracker: IPv%d marked suspect for %v: %d failures in %v and no success (last: %s)",
				fam, f.suspectDuration, len(stats.recentFailures), f.window, addr)
		}
		stats.suspectUntil = now.Add(f.suspectDuration)
	}
}

// IsSuspect reports whether a family is currently in the suspect state.
// Returns false once the suspect window expires (even with no fresh
// evidence) — that's the recovery handshake: at the end of SuspectDuration
// the family is given the benefit of the doubt and re-considered.
func (f *FamilyTracker) IsSuspect(fam AddressFamily) bool {
	if f == nil || fam == FamilyUnknown {
		return false
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	stats := f.statsFor(fam)
	return !stats.suspectUntil.IsZero() && time.Now().Before(stats.suspectUntil)
}

// ShouldProbe is the throttle for sneaking one suspect-family tuple into the
// prioritized list per ProbeInterval. Returns true at most once per
// ProbeInterval while suspect, and advances LastProbeAt as a side effect.
// Returns false when not suspect (the regular sort already includes that
// family) or when called too soon after a previous probe.
func (f *FamilyTracker) ShouldProbe(fam AddressFamily) bool {
	_, ok := f.ClaimProbe(fam)
	return ok
}

// ClaimProbe is ShouldProbe, and also returns when the probe was claimed,
// which ReleaseProbe is given to hand it back.
func (f *FamilyTracker) ClaimProbe(fam AddressFamily) (at time.Time, ok bool) {
	if f == nil || fam == FamilyUnknown {
		return time.Time{}, false
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	stats := f.statsFor(fam)
	if stats.suspectUntil.IsZero() {
		return time.Time{}, false
	}
	now := time.Now()
	if !now.Before(stats.suspectUntil) {
		// suspect period expired; nothing to probe
		return time.Time{}, false
	}
	if !stats.lastProbeAt.IsZero() && now.Sub(stats.lastProbeAt) < f.probeInterval {
		return time.Time{}, false
	}
	stats.prevProbeAt, stats.lastProbeAt = stats.lastProbeAt, now
	return now, true
}

// ReleaseProbe hands back the probe of fam that ClaimProbe claimed at at,
// for a caller that sends nothing after all: the family's last probe is the
// one before it again, and the next is due at once, as it was when this one
// was claimed, rather than a whole ProbeInterval later. A probe claimed since
// is left as it is.
func (f *FamilyTracker) ReleaseProbe(fam AddressFamily, at time.Time) {
	if f == nil || fam == FamilyUnknown || at.IsZero() {
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	stats := f.statsFor(fam)
	if stats.lastProbeAt.Equal(at) {
		stats.lastProbeAt = stats.prevProbeAt
	}
}

// Snapshot returns a thread-safe summary of the tracker state for dumps.
func (f *FamilyTracker) Snapshot() (v4, v6 FamilyStatsSnapshot) {
	if f == nil {
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	now := time.Now()
	f.expire(&f.v4, now)
	f.expire(&f.v6, now)
	v4 = FamilyStatsSnapshot{
		RecentFailures:  len(f.v4.recentFailures),
		RecentSuccesses: len(f.v4.recentSuccesses),
		SuspectUntil:    f.v4.suspectUntil,
		LastProbeAt:     f.v4.lastProbeAt,
	}
	v6 = FamilyStatsSnapshot{
		RecentFailures:  len(f.v6.recentFailures),
		RecentSuccesses: len(f.v6.recentSuccesses),
		SuspectUntil:    f.v6.suspectUntil,
		LastProbeAt:     f.v6.lastProbeAt,
	}
	return
}

// FamilyOf parses an address (with or without port) and returns its address
// family. Exported so the IMR can avoid duplicating the parsing logic.
func FamilyOf(addr string) AddressFamily {
	return familyOf(addr)
}

func (f *FamilyTracker) statsFor(fam AddressFamily) *familyStats {
	if fam == FamilyV4 {
		return &f.v4
	}
	return &f.v6
}

// expire trims failure / success slices to the sliding window. Caller holds
// f.mu.
func (f *FamilyTracker) expire(s *familyStats, now time.Time) {
	cutoff := now.Add(-f.window)
	s.recentFailures = trimBefore(s.recentFailures, cutoff)
	s.recentSuccesses = trimBefore(s.recentSuccesses, cutoff)
}

// trimBefore returns ts with all entries strictly before cutoff dropped.
// Allocates only when something is trimmed.
func trimBefore(ts []time.Time, cutoff time.Time) []time.Time {
	if len(ts) == 0 {
		return ts
	}
	keep := 0
	for _, t := range ts {
		if !t.Before(cutoff) {
			break
		}
		keep++
	}
	if keep == 0 {
		return ts
	}
	return append([]time.Time(nil), ts[keep:]...)
}

func familyOf(addr string) AddressFamily {
	host := addr
	if h, _, err := net.SplitHostPort(addr); err == nil {
		host = h
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return FamilyUnknown
	}
	if ip.To4() != nil {
		return FamilyV4
	}
	return FamilyV6
}
