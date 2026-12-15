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

// ExpireMargin is what a secondary's copy is given beyond one refresh and one
// retry, for the exchanges with the primaries: a round that finds two of them
// silent takes 22 s at the default probe budget, and the retry is only
// scheduled when it is over.
const ExpireMargin = 30 * time.Second

// expireMargin is ExpireMargin, but for a test that waits for a copy to expire.
var expireMargin = ExpireMargin

// EffectiveExpire is the SOA EXPIRE a secondary is held to: room for at least
// one refresh and one retry as it runs them, held within [least, most] seconds
// as ClampInterval does, plus ExpireMargin. So a primary publishing less, or 0,
// cannot take the zone dark before it could be refreshed. With the primary's
// own values a REFRESH below least would drop the copy between probes. 0, only
// for an SOA with all three 0: it does not expire.
func EffectiveExpire(soa *dns.SOA, least, most uint32) time.Duration {
	if soa.Expire == 0 && soa.Refresh == 0 && soa.Retry == 0 {
		return 0
	}
	floor := uint64(ClampInterval(soa.Refresh, least, most)) + uint64(ClampInterval(soa.Retry, least, most)) // two uint32 would wrap
	return max(time.Duration(soa.Expire)*time.Second, time.Duration(floor)*time.Second+expireMargin)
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
