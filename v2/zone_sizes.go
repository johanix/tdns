/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package tdns

import (
	"fmt"
	"sort"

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
// writes into the incoming zone. The dynamic records a refresh puts back are
// in it, and so the transport signal, which the signal pass also writes in
// place, is followed there too (stageSignalLocked): an IXFR, whose base holds
// the signal already, then leaves the count an AXFR of the same content does.
//
// What happens to a transfer stream lives in v2/xfr (count.go there): the
// AXFR count, stopping an AXFR or an IXFR answer that passes the cap, and the
// error that says so, xfr.CapError (transferCapError here). xfr is handed the
// cap as a number (xfr.Inbound.MaxRecords) and reads no configuration. What is
// kept -- the count on the snapshot, the setting, the report -- is here; the
// refused serial is refresh state, and is kept with the rest of it
// (zone_refresh_state.go).

// recordCount is the number of records a zone's content arrived with, and
// whether anything counted it. Every record counts: data, RRSIG, NSEC, NSEC3,
// the SOA once. The zero value is "not counted", which is what content that
// reached the zone any other way has: a zone built through the API, say.
//
// ownSigs says the content may hold signatures of this server's, which n
// leaves out because they did not arrive. A publish that could sign sets it,
// and it is kept as the count is: every publish that carries content from
// before carries it, an IXFR's count inherits it from its base, and a count
// taken afresh, of an AXFR or a zone file, starts without it.
type recordCount struct {
	n       int64
	known   bool
	ownSigs bool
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
