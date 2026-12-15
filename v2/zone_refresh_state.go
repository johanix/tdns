/*
 * Copyright (c) 2026 Johan Stenstam, johani@johani.org
 */
package tdns

import (
	"database/sql"
	"fmt"
	"time"

	core "github.com/johanix/tdns/v2/core"
	"github.com/johanix/tdns/v2/xfr"
	"github.com/miekg/dns"
)

// ZoneRefreshState is the per-zone answer to "when did we last have proof this
// zone's primary was alive, and which copy was that proof about?".
//
// It is what RFC 1034 §4.3.5 measures SOA EXPIRE from, and it has to survive a
// restart: a process that has forgotten when it last heard from the primary
// cannot tell a copy that is minutes stale from one that expired last week.
//
// Deliberately its own table rather than a column on ZoneFileState, which is
// the obvious-looking home and the wrong one, twice over. SetZoneFileState
// writes with INSERT OR REPLACE naming every column, so a confirmation stamp
// parked there would be silently reset to its default by the very next
// file-identity record -- an expire clock that keeps forgetting. And the two
// are different facts with different lifetimes: "this is the file we hold"
// changes when the file changes, while "the primary was alive at T" changes on
// every confirmation, including the ones that change nothing at all.
type ZoneRefreshState struct {
	Zone string
	// LastConfirmed is when a usable SOA was last seen from a primary. Wall
	// clock, stored UTC. A clock step can expire a zone early or extend it;
	// that is accepted rather than designed around, and there is no injected
	// clock anywhere in this path.
	LastConfirmed time.Time
	// Serial is the copy that confirmation was about, so a restored stamp can
	// be matched against the copy that actually loaded. A cross-check, not a
	// shortcut: the copy is loaded first regardless.
	Serial uint32
}

// SetZoneRefreshState records that a usable SOA was seen for the zone.
func (kdb *KeyDB) SetZoneRefreshState(zone string, serial uint32, when time.Time) error {
	if kdb == nil || kdb.DB == nil {
		return fmt.Errorf("SetZoneRefreshState: no database")
	}
	zone = dns.Fqdn(zone)

	kdb.mu.Lock()
	defer kdb.mu.Unlock()

	_, err := kdb.DB.Exec(`
INSERT OR REPLACE INTO ZoneRefreshState (zone, last_confirmed, serial)
VALUES (?, ?, ?)`,
		zone, when.UTC().Format(time.RFC3339Nano), serial)
	if err != nil {
		return fmt.Errorf("SetZoneRefreshState: zone %s: %v", zone, err)
	}
	return nil
}

// GetZoneRefreshState returns the zone's last recorded confirmation, and
// whether there is one at all.
//
// "No record" is not an error: it is what every zone looks like against a
// database written by an older tdns, and what a zone looks like that has never
// completed a refresh. The caller starts the expire clock at load time instead
// (Option 3 in the brief) rather than treating the absence as expiry.
func (kdb *KeyDB) GetZoneRefreshState(zone string) (*ZoneRefreshState, bool, error) {
	if kdb == nil || kdb.DB == nil {
		return nil, false, fmt.Errorf("GetZoneRefreshState: no database")
	}
	zone = dns.Fqdn(zone)

	kdb.mu.Lock()
	defer kdb.mu.Unlock()

	var stamp string
	st := ZoneRefreshState{Zone: zone}
	err := kdb.DB.QueryRow(
		`SELECT last_confirmed, serial FROM ZoneRefreshState WHERE zone=?`,
		zone).Scan(&stamp, &st.Serial)
	if err == sql.ErrNoRows {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("GetZoneRefreshState: zone %s: %v", zone, err)
	}
	when, perr := time.Parse(time.RFC3339Nano, stamp)
	if perr != nil {
		// A stamp we cannot read is no stamp. Same handling as no row: the
		// caller falls back to load time rather than inventing an instant.
		return nil, false, fmt.Errorf("GetZoneRefreshState: zone %s: unparseable timestamp %q: %v", zone, stamp, perr)
	}
	st.LastConfirmed = when
	return &st, true, nil
}

// DeleteZoneRefreshState drops the recorded confirmation, used when a zone is
// removed.
//
// Not housekeeping. A stamp that outlives its zone is inherited by the next
// zone created under the same name, and if it is already past expire that zone
// is dark from its first bind -- strictly worse than having no stamp at all,
// which is the safe Option 3 path. The serial cross-check at restore time
// catches this too; deleting the row means not depending on it.
func (kdb *KeyDB) DeleteZoneRefreshState(zone string) error {
	if kdb == nil || kdb.DB == nil {
		return fmt.Errorf("DeleteZoneRefreshState: no database")
	}
	kdb.mu.Lock()
	defer kdb.mu.Unlock()

	if _, err := kdb.DB.Exec(`DELETE FROM ZoneRefreshState WHERE zone=?`, core.CanonicalizeName(dns.Fqdn(zone))); err != nil {
		return fmt.Errorf("DeleteZoneRefreshState: %v", err)
	}
	return nil
}

// noteSuccessfulRefresh records that a primary answered with a usable SOA: one
// with the serial we hold, or a newer one. An older one is no confirmation of
// our copy (see doTransfer).
//
// "Usable SOA", not "Refresh returned a nil error". DoTransfer returns
// (false, 0, nil) when at least one primary answered but none gave a usable
// SOA -- all REFUSED, NOERROR with an empty answer, NOERROR whose first RR is
// not an SOA -- and Refresh collapses that to (false, nil), the same pair as
// "serial unchanged". Stamping on a nil error would let a secondary whose
// primaries have revoked its ACL refresh its own expire clock every cycle and
// never expire, which is the exact failure expire exists to prevent.
//
// Called from DoTransfer's two usable-SOA returns, and once more from Refresh
// after a successful FetchFromUpstream -- the probe stamps the serial we held
// when we asked, which is right if the transfer then fails, and the second call
// corrects it to the copy we ended up with. Not from quiet backoff, not from
// all-unreachable (which returns an error anyway), and not from the file
// adoption at first bind, which is evidence about our own disk rather than
// about the primary.
//
// An unchanged serial is a confirmation. That is the whole point: it is the
// RFC's proof the primary is alive, and it writes no zone file and no journal,
// so this write stands alone rather than joining a transaction.
func (zd *ZoneData) noteSuccessfulRefresh(serial uint32) {
	if zd == nil {
		return
	}
	zd.refreshRun.confirmations.Add(1) // see refreshConfirmed
	now := time.Now()
	serial = zd.servedSerial(serial)

	zd.mu.Lock()
	zd.LatestRefresh = now
	zd.confirmedBounds = liveRefreshBounds()
	zd.mu.Unlock()

	if zd.KeyDB == nil {
		// In-memory only. The zone still serves; it just starts a fresh
		// expire budget on the next restart (Option 3).
		return
	}
	if err := zd.KeyDB.SetZoneRefreshState(zd.ZoneName, serial, now); err != nil {
		// Logged, never fatal. A confirmation we could not persist does not
		// make the copy we hold any less valid, and failing the refresh over
		// it would take a zone dark to protect a timestamp.
		lg.Warn("could not persist refresh confirmation", "zone", zd.ZoneName, "serial", serial, "err", err)
	}
}

// restoreRefreshStateAtFirstBind gives a freshly loaded copy its expire budget
// back, and is called only after that copy is in memory.
//
// The stamp is trusted only when it describes the copy that actually loaded.
// A serial that does not match means the stamp is about something else -- a
// hand-placed zone file, a restored backup, a zone re-created under a name
// that was used before -- and an expire budget measured against the wrong copy
// is worse than none, because it can be arbitrarily far in the past.
//
// The serial, and not also the recorded ZONEMD identity, though the brief asks
// for both. The identity would catch the one case a serial cannot -- a file
// regenerated or restored reusing the serial it had -- but it is not maintained
// on this path: WriteZone records the file it writes, and
// WriteDynamicZoneFile, which is what the refresh engine calls for a
// persistable dynamic zone, does not. So the record a restarted secondary
// finds describes some earlier read of the file, not the copy the engine last
// wrote, and consulting it would report ZoneFileChanged on essentially every
// restart that followed a content-changing transfer -- discarding a
// confirmation we genuinely have, which is the case this whole feature exists
// to preserve. Wrong in the permissive direction, but wrong every time.
//
// Making WriteDynamicZoneFile record identity the way WriteZone does is the
// fix that would let the digest back in. It also changes what the journal
// reconciliation decides on the next load, so it is its own change with its
// own analysis, not a line to add here.
//
// Anything short of a match falls back to Option 3: start the clock now, and
// say so. That can serve past the true expire by up to one expire interval,
// which is a real deviation from RFC 1034 §4.3.5 and the reason it is logged
// rather than done quietly. The alternative -- treating an unknown stamp as
// expired -- would take every zone dark on every upgrade.
func (zd *ZoneData) restoreRefreshStateAtFirstBind() {
	if zd == nil {
		return
	}
	fallback := func(why string) {
		zd.mu.Lock()
		zd.LatestRefresh = time.Now()
		zd.confirmedBounds = liveRefreshBounds() // as the first probe is scheduled
		zd.mu.Unlock()
		lg.Info("no usable refresh confirmation on record; expire budget restarts from now",
			"zone", zd.ZoneName, "reason", why, "serial", zd.IncomingSerial)
	}

	if zd.KeyDB == nil {
		fallback("no database")
		return
	}
	loaded := zd.servedSerial(zd.IncomingSerial)
	st, ok, err := zd.KeyDB.GetZoneRefreshState(zd.ZoneName)
	switch {
	case err != nil:
		fallback(fmt.Sprintf("unreadable: %v", err))
		return
	case !ok:
		fallback("no record")
		return
	case st.Serial != loaded:
		fallback(fmt.Sprintf("recorded for serial %d, loaded copy is serial %d", st.Serial, loaded))
		return
	}

	zd.mu.Lock()
	zd.LatestRefresh = st.LastConfirmed
	zd.confirmedBounds = liveRefreshBounds() // as the first probe is scheduled
	zd.mu.Unlock()
	lg.Info("restored refresh confirmation for the loaded copy",
		"zone", zd.ZoneName, "serial", st.Serial, "lastConfirmed", st.LastConfirmed.UTC().Format(time.RFC3339))
}

// lastRefresh reads the confirmation timestamp under the lock that guards it.
//
// Every writer takes zd.mu; the readers on the query and UPDATE paths run on
// handler goroutines while the refresh engine is writing on its own, so reading
// the field directly is a data race even when the value is only being logged.
// -race does not catch it because nothing in the suite drives a refresh and a
// query at the same instant, which production does constantly.
func (zd *ZoneData) lastRefresh() time.Time {
	if zd == nil {
		return time.Time{}
	}
	zd.mu.Lock()
	defer zd.mu.Unlock()
	return zd.LatestRefresh
}

// servedSerial is the serial of the copy we serve, which is the serial that
// lands in the zone file when it is persisted -- and therefore the serial the
// next process reads back when it adopts that file.
//
// Not IncomingSerial. For a mirroring (non-signing) secondary the two are the
// same by construction, but a secondary that re-signs carries its own outbound
// serial, and matching the upstream's serial against a file that holds the
// outbound one would discard every confirmation it ever recorded. The stamp
// and the check both go through here so they compare like with like.
func (zd *ZoneData) servedSerial(fallback uint32) uint32 {
	if snap := zd.publishedSnapshot(); snap != nil && snap.SOA != nil {
		return snap.SOA.Serial
	}
	return fallback
}

// effectiveExpire is the SOA EXPIRE this zone is actually held to, which is not
// always the one the primary published.
//
// Nothing in the protocol stops a primary publishing an EXPIRE of 0, or one
// below its own REFRESH. Taken literally, either expires the secondary before
// it can ever refresh: the zone goes dark on a schedule, driven by data
// somebody else controls. BIND warns about exactly this shape. So
// xfr.EffectiveExpire raises it to what leaves room for one refresh and one
// retry as this server runs them, held within service.minrefresh and
// maxrefresh. The SOA that is served is not changed.
//
// The bounds are those in force when the copy was last confirmed. A reload
// that lowers them does not move the next probe, so it must not shorten what
// the copy is held for either: the new bounds count from the next
// confirmation, when the probe is rescheduled by them too.
//
// Not a ConfigError. The value belongs to the primary, and a zone that is
// otherwise fine should not stop answering over it.
func (zd *ZoneData) effectiveExpire(soa *dns.SOA) time.Duration {
	published := time.Duration(soa.Expire) * time.Second
	bounds := zd.boundsInForce()
	effective := xfr.EffectiveExpire(soa, bounds.least, bounds.most)
	if effective == 0 || effective == published {
		return effective
	}

	// Once per zone per load: keyed on the serial of the copy being served, so
	// a zone whose primary keeps publishing a short EXPIRE says so on each new
	// copy and not on every query.
	zd.mu.Lock()
	first := zd.expireClampLoggedSerial != soa.Serial
	zd.expireClampLoggedSerial = soa.Serial
	zd.mu.Unlock()
	if first {
		lg.Warn("SOA EXPIRE is shorter than our refresh and retry; keeping the copy longer",
			"zone", zd.ZoneName, "serial", soa.Serial,
			"published", published, "using", effective)
	}
	return effective
}

// boundsInForce are the refresh bounds of the last confirmation, or those
// configured now when this process has seen none.
func (zd *ZoneData) boundsInForce() refreshBounds {
	zd.mu.Lock()
	b := zd.confirmedBounds
	zd.mu.Unlock()
	if b == (refreshBounds{}) {
		return liveRefreshBounds()
	}
	return b
}

// HasExpired reports whether this zone has gone past its SOA EXPIRE and must
// stop answering. RFC 1034 §4.3.5: a secondary serves the copy it holds until
// EXPIRE has elapsed since the last *successful* refresh, and then stops.
//
// False for everything that cannot expire, so callers need no role test of
// their own:
//
//   - primaries, which originate their data and have nothing to expire against
//   - every app type other than tdns-auth, matching the scoping
//     2026-07-25-secondary-zones-immutable.md §1.1 treats as load-bearing:
//     expire is a statement about authoritative service
//   - a zone holding nothing, which HasPublishedData already refuses, and
//   - a zone with no confirmation on record at all, which is the permissive
//     direction and the one Stage 1 shipped
//
// Expire is deliberately NOT a service-impacting error. That list is consulted
// by the refresh ticker, which skips the zones on it -- an expired zone would
// then have no way back. Instead the zone keeps being refreshed, and the next
// usable SOA moves LatestRefresh forward and un-expires it with no further
// machinery. Primaries that only have an older serial are the exception: their
// zone replaces the expired copy (refresh).
func (zd *ZoneData) HasExpired() bool {
	if zd == nil || zd.ZoneType != Secondary || Globals.App.Type != AppTypeAuth {
		return false
	}
	snap := zd.publishedSnapshot()
	if snap == nil || snap.SOA == nil {
		return false
	}

	zd.mu.Lock()
	last := zd.LatestRefresh
	zd.mu.Unlock()
	if last.IsZero() {
		return false
	}

	// An SOA carrying expire=0 AND refresh=retry=0 yields no interval at all.
	// Treating that as "expired" would take the zone dark immediately on a
	// garbage SOA -- the one outcome this whole guard exists to make
	// deliberate. Nothing derivable means nothing to enforce.
	expire := zd.effectiveExpire(snap.SOA)
	if expire <= 0 {
		return false
	}

	return time.Now().After(last.Add(expire))
}

// --- the transfer cap's refused serial (tdns#1321)
//
// A transfer that service.maxtransferrecords refused is remembered, so that
// the zone is not pulled in up to the cap again at every retry. In memory
// only, unlike the confirmation above: a restart forgets it. The cap itself,
// the count and the report are in zone_sizes.go; the stream is stopped by
// xfr.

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
		" (service.maxtransferrecords); not transferring again until the upstream has a newer serial,"+
		" or the cap is raised above %d or turned off",
		e.zone, r.Serial, r.Upstream, r.Time.UTC().Format(time.RFC3339), r.Max, r.Max)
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
