/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package tdns

import (
	"fmt"
	"sort"
	"time"

	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

// A record count per zone, the stats command zone-sizes, and a cap on the
// records a zone may be given by its incoming transfers
// (service.maxtransferrecords, tdns#1321). The cap covers AXFR and IXFR
// alike: a transfer is stopped as soon as it passes the cap, and a transfer
// that came in under it is still refused if the zone it would leave is over
// it -- an IXFR that grows the zone past the cap, say.
//
// A secondary loads whatever its primary sends, into memory, in the process
// that serves every other zone. One zone of tens of millions of records, by
// accident or on purpose, can take the server down with it, and nothing told
// the operator -- or the front end that provisions the zones and sets limits
// per customer -- how big any zone was.
//
// The count is KEPT, never recounted. It is set where the records arrive -- an
// AXFR's receive loop, an IXFR's difference sequences, the zone file parser --
// and carried on the published snapshot beside the serial it belongs to, so it
// is read without a lock. Walking tens of thousands of zones, most of them
// unchanged, to count what each holds is the work this exists to avoid.
//
// What it counts is what arrived, not what the zone holds after this server is
// done with it: an inline-signing secondary's own signatures are not in it,
// and neither is a change made by DNS UPDATE, nor what a pre-refresh callback
// writes into the incoming zone.
//
// What happens to a transfer stream lives in v2/xfr (count.go there): the
// AXFR count, stopping an AXFR or an IXFR answer that passes the cap, and the
// error that says so, xfr.CapError (transferCapError here). xfr is handed the
// cap as a number (xfr.Inbound.MaxRecords) and reads no configuration. What is
// kept -- the count on the snapshot, the refused serial, the setting, the
// report -- is here.

// recordCount is the number of records a zone's content arrived with, and
// whether anything counted it. Every record counts: data, RRSIG, NSEC, NSEC3,
// the SOA once. The zero value is "not counted", which is what content that
// reached the zone any other way has: a zone built through the API, say.
type recordCount struct {
	n     int64
	known bool
}

// countedRecords is a count of n.
func countedRecords(n int64) recordCount { return recordCount{n: n, known: true} }

// plus is the count moved by d. A count nobody took stays unknown: adding to
// it would report a number that describes nothing.
func (c recordCount) plus(d int64) recordCount {
	if !c.known {
		return c
	}
	c.n += d
	return c
}

// maxTransferRecords is service.maxtransferrecords as it is now: the most
// records one incoming transfer may bring in, or 0 for no cap. Read from the
// runtime config, so a reload changes it. A negative value is no cap too.
func maxTransferRecords() int {
	if n := ConfLive().MaxTransferRecords; n > 0 {
		return n
	}
	return 0
}

// transferCapError (xfr.CapError) is a transfer refused because of the cap:
// stopped by xfr while it streamed in, or, with Result, refused by
// applyRefreshReplacementLocked once it was in because of the zone it would
// leave. A difference sequence over the cap (Delta) measures a change, not the
// zone, so the AXFR fallback is still tried; a refused result is not followed
// by an AXFR, which would leave the same zone.

// namingTheCap is a cap refusal as the zone's refresh error: xfr's error knows
// the number, not the setting it came from.
func namingTheCap(err error) error {
	return fmt.Errorf("%w (service.maxtransferrecords)", err)
}

// ixfrCountable reports whether an IXFR can be held to the cap. The cap
// applies to the zone a delta leaves, which is the count the delta is applied
// to moved by the delta; a zone that has no count (its content reached it
// some way that does not count) asks for a full transfer instead while there
// is a cap, which counts it, rather than take a delta nobody can measure.
func (zd *ZoneData) ixfrCountable() bool {
	if maxTransferRecords() == 0 {
		return true
	}
	snap := zd.publishedSnapshot()
	return snap != nil && snap.records.known
}

// TransferCapRefusal is the last transfer of a zone that the cap refused.
type TransferCapRefusal struct {
	Time     time.Time `json:"time"`
	Serial   uint32    `json:"serial"`   // the serial the upstream offered
	Upstream string    `json:"upstream"` // the upstream that offered it
	Records  int64     `json:"records"`  // the records counted when it was stopped
	Max      int       `json:"max"`      // service.maxtransferrecords at the time
	// Waiting: the zone is not transferred again until its upstream has a
	// serial newer than Serial, or the cap is raised above Max or turned off.
	// Cleared by the first transfer adopted after it; the refusal is still
	// reported after that.
	Waiting bool `json:"waiting"`
}

// transferCapHeldError is a refresh that did not transfer because the serial
// the upstream offers is one the cap has already refused.
type transferCapHeldError struct {
	zone    string
	refusal TransferCapRefusal
}

func (e *transferCapHeldError) Error() string {
	r := e.refusal
	return fmt.Sprintf("the transfer of %s serial %d from %s was refused at %s: more than %d records"+
		" (service.maxtransferrecords); not transferring again until the upstream has a newer serial",
		e.zone, r.Serial, r.Upstream, r.Time.UTC().Format(time.RFC3339), r.Max)
}

// noteTransferCapRefusal records a transfer the cap refused, and says so once:
// a WARN, zone first, then the upstream, the serial and the count. The ERROR
// of the refresh that failed follows from noteRefreshFailure, as for any
// failed transfer.
func (zd *ZoneData) noteTransferCapRefusal(e *transferCapError) {
	zd.xfrCapRefusal.Store(&TransferCapRefusal{
		Time:     time.Now(),
		Serial:   e.Serial,
		Upstream: e.Upstream,
		Records:  e.Records,
		Max:      e.Max,
		Waiting:  true,
	})
	lg.Warn("transfer refused: the zone has more records than service.maxtransferrecords allows;"+
		" the copy it serves is kept, and this serial is not transferred again",
		"zone", zd.ZoneName, "upstream", e.Upstream, "serial", e.Serial, "records", e.Records, "max", e.Max)
}

// transferCapHold returns why the zone must not be transferred now, or nil.
//
// A refused serial is remembered (noteTransferCapRefusal), and a refresh or a
// NOTIFY that finds the upstream still at it does nothing: without this, every
// retry would pull in records up to the cap again, at every SOA RETRY, for as
// long as the primary keeps that serial. It holds until the upstream has a
// serial newer than the refused one, in serial arithmetic. A probe that gave
// no usable SOA has no serial to compare, so the zone keeps waiting.
//
// Not when the cap has been raised past the one that refused, or turned off,
// since: the refused serial may fit now, and an operator who raised the cap
// should not have to wait for the primary as well. Not by a forced refresh
// either: the retry of a first load that failed is forced, and a new zone over
// the cap would be transferred at every one of them.
func (zd *ZoneData) transferCapHold(upstreamSerial uint32, usableSOA bool) error {
	r := zd.xfrCapRefusal.Load()
	if r == nil || !r.Waiting {
		return nil
	}
	if limit := maxTransferRecords(); limit == 0 || limit > r.Max {
		return nil
	}
	if usableSOA && serialNewer(upstreamSerial, r.Serial) {
		return nil
	}
	return &transferCapHeldError{zone: zd.ZoneName, refusal: *r}
}

// endTransferCapHold lets the zone be transferred freely again: a transfer has
// been adopted under the cap. The refusal itself is still reported.
func (zd *ZoneData) endTransferCapHold() {
	for {
		r := zd.xfrCapRefusal.Load()
		if r == nil || !r.Waiting {
			return
		}
		ended := *r
		ended.Waiting = false
		if zd.xfrCapRefusal.CompareAndSwap(r, &ended) {
			lg.Info("transfer cap: a transfer was adopted under the cap; the refused serial no longer holds the zone",
				"zone", zd.ZoneName, "refused_serial", r.Serial)
			return
		}
	}
}

// ZoneSizesReport is the stats command zone-sizes's answer.
type ZoneSizesReport struct {
	// MaxTransferRecords is service.maxtransferrecords as it is now; 0 is no
	// cap.
	MaxTransferRecords int              `json:"max_transfer_records"`
	Zones              []ZoneSizeRecord `json:"zones"` // sorted by zone name
}

// ZoneSizeRecord is one zone's size.
type ZoneSizeRecord struct {
	Zone string `json:"zone"` // FQDN, trailing dot
	// Serial is the serial of the published version the count belongs to;
	// absent when the zone has published nothing.
	Serial *uint32 `json:"serial,omitempty"`
	// Records is that version's record count; absent when nothing counted
	// it.
	Records *int64 `json:"records,omitempty"`
	// Refused is the last transfer the cap refused, if one was.
	Refused *TransferCapRefusal `json:"refused,omitempty"`
}

// zoneSizeRecord is zd's entry in the report. Lock-free: the count and its
// serial come from one published snapshot, and the refusal from its own
// pointer.
func zoneSizeRecord(name string, zd *ZoneData) ZoneSizeRecord {
	rec := ZoneSizeRecord{Zone: name}
	if snap := zd.publishedSnapshot(); snap != nil {
		serial := snap.Serial
		rec.Serial = &serial
		if snap.records.known {
			n := snap.records.n
			rec.Records = &n
		}
	}
	if r := zd.xfrCapRefusal.Load(); r != nil {
		c := *r
		rec.Refused = &c
	}
	return rec
}

// zoneSizesReport is the report for every zone this server holds, or with
// zones only those of them it holds.
func zoneSizesReport(zones []string) ZoneSizesReport {
	rep := ZoneSizesReport{MaxTransferRecords: maxTransferRecords(), Zones: []ZoneSizeRecord{}}
	if len(zones) > 0 {
		seen := make(map[string]bool, len(zones))
		for _, z := range zones {
			name := core.CanonicalizeName(dns.Fqdn(z))
			if seen[name] {
				continue
			}
			seen[name] = true
			if zd, ok := Zones.Get(name); ok && zd != nil {
				rep.Zones = append(rep.Zones, zoneSizeRecord(name, zd))
			}
		}
	} else {
		for item := range Zones.IterBuffered() {
			if item.Val != nil {
				rep.Zones = append(rep.Zones, zoneSizeRecord(item.Key, item.Val))
			}
		}
	}
	sort.Slice(rep.Zones, func(i, j int) bool { return rep.Zones[i].Zone < rep.Zones[j].Zone })
	return rep
}
