package xfr

import (
	"time"

	"github.com/miekg/dns"
)

// The rules for when a secondary is refreshed. Server and tdns's own refresh
// engine both follow them.

const (
	DefaultMinRefresh uint32 = 60       // seconds
	DefaultMaxRefresh uint32 = 8 * 3600 // seconds

	DefaultFirstRetry      = 30 * time.Second // a zone never loaded: the first retry
	DefaultUnloadedRetry   = 5 * time.Minute  // and those after it
	DefaultProbeTimeout    = 5 * time.Second  // one SOA query to one upstream
	DefaultTransferTimeout = 300 * time.Second
)

// Timing is when a Server's secondaries are refreshed. A zero field is its
// default.
type Timing struct {
	MinRefresh, MaxRefresh uint32 // seconds; the bounds on SOA REFRESH and RETRY
	FirstRetry             time.Duration
	UnloadedRetry          time.Duration
	TransferTimeout        time.Duration // one attempt at one upstream
}

func (t Timing) withDefaults() Timing {
	if t.FirstRetry <= 0 {
		t.FirstRetry = DefaultFirstRetry
	}
	if t.UnloadedRetry <= 0 {
		t.UnloadedRetry = DefaultUnloadedRetry
	}
	if t.TransferTimeout <= 0 {
		t.TransferTimeout = DefaultTransferTimeout
	}
	return t
}

func (t Timing) interval(secs uint32) time.Duration {
	return time.Duration(ClampInterval(secs, t.MinRefresh, t.MaxRefresh)) * time.Second
}

// ClampInterval keeps an SOA REFRESH or RETRY within [least, most] seconds; a
// bound of 0 is its default. least wins when the two cross.
func ClampInterval(secs, least, most uint32) uint32 {
	if most == 0 {
		most = DefaultMaxRefresh
	}
	if least == 0 {
		least = DefaultMinRefresh
	}
	return max(min(secs, most), least)
}

// EffectiveExpire is the SOA EXPIRE a secondary is held to: at least
// REFRESH+RETRY, so that a primary publishing less, or 0, cannot take the zone
// dark before it could be refreshed. 0: it does not expire.
func EffectiveExpire(soa *dns.SOA) time.Duration {
	floor := uint64(soa.Refresh) + uint64(soa.Retry) // two uint32 would wrap
	return time.Duration(max(uint64(soa.Expire), floor)) * time.Second
}

// FirstRefresh spreads a zone's first refresh after loading over [1, refresh]
// seconds, so that zones sharing a REFRESH do not all come due together.
// int63n draws from [0, n).
func FirstRefresh(refresh uint32, int63n func(int64) int64) uint32 {
	if refresh <= 1 {
		return refresh
	}
	return 1 + uint32(int63n(int64(refresh)))
}
