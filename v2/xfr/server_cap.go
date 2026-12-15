package xfr

import (
	"fmt"
	"time"
)

// The record cap of a Server's secondary (ZoneConfig.MaxRecords): what tdns/v2
// does with service.maxtransferrecords, for a program that pulls its zones
// through a Server. The stream is stopped where it is read (count.go); what
// follows is here: the zone an IXFR would leave is checked against the cap,
// and a serial the cap refused is remembered, so that the zone is not pulled
// in up to the cap again at every retry. In memory only: a Server started
// again, or the zone added again, forgets it.

// CapRefusal is the last transfer of a zone that the record cap refused.
type CapRefusal struct {
	Time     time.Time `json:"time"`
	Serial   uint32    `json:"serial"`   // the serial the upstream offered
	Upstream string    `json:"upstream"` // the upstream that offered it
	Records  int64     `json:"records"`  // the records counted when it was refused
	Max      int       `json:"max"`      // the cap at the time
	// Waiting: the zone is not transferred again until its upstream has a
	// serial newer than Serial, or the cap is raised above Max or turned off.
	// Cleared by the first transfer installed after it; the refusal is still
	// reported after that.
	Waiting bool `json:"waiting"`
}

// CapHeldError is a round that did not transfer because the upstream still
// offers the serial the cap refused.
type CapHeldError struct {
	Zone    string
	Refusal CapRefusal
}

func (e *CapHeldError) Error() string {
	r := e.Refusal
	return fmt.Sprintf("the transfer of %s serial %d from %s was refused at %s: more than %d records;"+
		" not transferring again until the upstream has a newer serial,"+
		" or the cap is raised above %d or turned off",
		e.Zone, r.Serial, r.Upstream, r.Time.UTC().Format(time.RFC3339), r.Max, r.Max)
}

// MaxRecords is the zone's record cap now, 0 for none.
func (z *Served) MaxRecords() int { return int(z.maxRecords.Load()) }

// SetMaxRecords changes the zone's record cap; 0, or less, is none. It governs
// the transfers that start after it. A cap raised above the one that refused
// the serial the zone waits on, or turned off, lets that serial be transferred
// at once: the zone is refreshed as a NOTIFY would.
func (z *Served) SetMaxRecords(n int) {
	n = max(n, 0)
	z.maxRecords.Store(int64(n))
	if r := z.refusal.Load(); r != nil && r.Waiting && (n == 0 || n > r.Max) {
		select {
		case z.wake <- struct{}{}:
		default:
		}
	}
}

// noteRefusal records a transfer the cap refused, and says so once. The
// refresh loop only.
func (z *Served) noteRefusal(e *CapError) {
	z.refusal.Store(&CapRefusal{
		Time:     time.Now(),
		Serial:   e.Serial,
		Upstream: e.Upstream,
		Records:  e.Records,
		Max:      e.Max,
		Waiting:  true,
	})
	lg.Warn("xfr: transfer refused: the zone has more records than its cap allows;"+
		" the copy it serves is kept, and this serial is not transferred again",
		"zone", z.ZoneName, "upstream", e.Upstream, "serial", e.Serial, "records", e.Records, "max", e.Max)
}

// capHold returns why the zone must not be transferred from an upstream at
// serial now, or nil.
//
// It holds until the upstream has a serial newer than the refused one, in
// serial arithmetic; without it every round would pull in records up to the
// cap again, for as long as the primary keeps that serial. Not when the cap
// has been raised past the one that refused, or turned off, since: the serial
// may fit now.
func (z *Served) capHold(serial uint32) error {
	r := z.refusal.Load()
	if r == nil || !r.Waiting {
		return nil
	}
	if limit := z.MaxRecords(); limit == 0 || limit > r.Max {
		return nil
	}
	if SerialNewer(serial, r.Serial) {
		return nil
	}
	return &CapHeldError{Zone: z.ZoneName, Refusal: *r}
}

// endCapHold lets the zone be transferred freely again: a transfer has been
// installed under the cap. The refusal itself is still reported. The refresh
// loop only.
func (z *Served) endCapHold() {
	if r := z.refusal.Load(); r != nil && r.Waiting {
		ended := *r
		ended.Waiting = false
		z.refusal.Store(&ended)
	}
}

// resultOverCap refuses the version a difference sequence would make when it
// has more records than limit: a transfer that came in under the cap can still
// grow the zone past it.
func resultOverCap(zone, upstream string, serial uint32, records int64, limit int) error {
	if limit > 0 && records > int64(limit) {
		return &CapError{Zone: zone, Upstream: upstream, Serial: serial, Records: records, Max: limit,
			Delta: true, Result: true}
	}
	return nil
}
