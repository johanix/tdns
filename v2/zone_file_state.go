/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package tdns

import (
	"database/sql"
	"fmt"
	"strings"

	"github.com/johanix/tdns/v2/zonemd"
	"github.com/miekg/dns"
)

// ZoneFileState records the IDENTITY of the zone file as tdns last read it or
// last wrote it: its SOA serial, and a ZONEMD digest of its contents.
//
// The serial alone cannot answer "is this the same file?". A zone file can be
// regenerated with the same serial, restored from a backup that reuses one, or
// reformatted without changing it at all -- and the delta journal is anchored
// to the file, so getting that question wrong means either replaying changes
// onto a base they were not computed against, or refusing a journal that was
// perfectly good. The digest answers it exactly, and answers it in terms of
// zone CONTENT: reordering records, editing comments, reflowing whitespace and
// changing $TTL style all leave it unchanged, because none of them change the
// zone.
//
// Recorded at both ends -- every read from the file and every write to it --
// so the comparison is always file-against-file. Never file against the
// in-memory zone: a loaded zone re-signs, so its digest diverges from the
// file's by construction and a comparison across that boundary would report
// every signed zone as modified.

// ZoneFileIdentity is one recorded observation of a zone file.
type ZoneFileIdentity struct {
	Zone      string
	Serial    uint32
	Digest    string // lowercase hex
	Scheme    uint8
	Algorithm uint8
	Variant   int
	UpdatedAt string
}

// zoneFileStateAlg is the digest algorithm used for the identity record.
// SHA-384 is ZONEMD's mandatory-to-implement algorithm and the one every
// published ZONEMD in the wild uses.
const zoneFileStateAlg = zonemd.AlgSHA384

// zoneFileDigestVariant identifies the computation that produced a stored
// digest. It is private to tdns and unrelated to the RFC 8976 registries.
//
// Bump it whenever a change to zonemd.Digest changes the value it returns for
// unchanged content. Every row carrying an older variant then reads as
// ZoneFileUnknown and re-baselines on the next write, instead of every signed
// zone in a fleet reporting its file as edited on the first restart after an
// upgrade -- which is the failure this whole detector exists to avoid, arrived
// at from the other direction.
//
//	0  the original digest, which broke the tie between two RRsets sharing an
//	   owner and a type on the whole wire record and therefore on the TTL. In a
//	   signed zone that misorders the RRSIG over the NSEC (TTL from the SOA
//	   minimum) against the RRSIGs over everything else.
//	1  ties broken on canonical RDATA, per RFC 4034 §6.3. Verified against
//	   dnspython's independent implementation.
const zoneFileDigestVariant = 1

// SetZoneFileState records what the zone file now holds.
func (kdb *KeyDB) SetZoneFileState(zone string, serial uint32, digest string) error {
	if kdb == nil || kdb.DB == nil {
		return fmt.Errorf("SetZoneFileState: no database")
	}
	zone = dns.Fqdn(zone)

	kdb.mu.Lock()
	defer kdb.mu.Unlock()

	_, err := kdb.DB.Exec(`
INSERT OR REPLACE INTO ZoneFileState (zone, serial, digest, scheme, algorithm, digest_variant, updated_at)
VALUES (?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)`,
		zone, serial, digest, zonemd.SchemeSimple, zoneFileStateAlg, zoneFileDigestVariant)
	if err != nil {
		return fmt.Errorf("SetZoneFileState: zone %s: %v", zone, err)
	}
	return nil
}

// GetZoneFileState returns the last recorded identity of the zone's file, and
// whether there is one at all.
//
// "No record" is not an error and not a mismatch. It is what every zone looks
// like the first time this code runs against an existing database, and the
// reconciliation path treats it as "no basis for comparison" rather than as
// evidence the file changed.
func (kdb *KeyDB) GetZoneFileState(zone string) (*ZoneFileIdentity, bool, error) {
	if kdb == nil || kdb.DB == nil {
		return nil, false, fmt.Errorf("GetZoneFileState: no database")
	}
	zone = dns.Fqdn(zone)

	kdb.mu.Lock()
	defer kdb.mu.Unlock()

	var id ZoneFileIdentity
	id.Zone = zone
	err := kdb.DB.QueryRow(
		`SELECT serial, digest, scheme, algorithm, digest_variant, updated_at FROM ZoneFileState WHERE zone=?`,
		zone).Scan(&id.Serial, &id.Digest, &id.Scheme, &id.Algorithm, &id.Variant, &id.UpdatedAt)
	if err == sql.ErrNoRows {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("GetZoneFileState: zone %s: %v", zone, err)
	}
	return &id, true, nil
}

// DeleteZoneFileState drops the recorded identity, used when a zone is removed.
func (kdb *KeyDB) DeleteZoneFileState(zone string) error {
	if kdb == nil || kdb.DB == nil {
		return fmt.Errorf("DeleteZoneFileState: no database")
	}
	kdb.mu.Lock()
	defer kdb.mu.Unlock()

	if _, err := kdb.DB.Exec(`DELETE FROM ZoneFileState WHERE zone=?`, dns.Fqdn(zone)); err != nil {
		return fmt.Errorf("DeleteZoneFileState: %v", err)
	}
	return nil
}

// zoneRRsFromSnapshot flattens a published snapshot into the RR list the digest
// is computed over.
//
// Deliberately mirrors what WriteZoneToFile serialises, RRSIGs included: the
// two must see the same records, or the digest recorded at write time would
// not match the digest computed when that same file is read back.
// ownerRRsForDigest returns every record an owner contributes to the ZONEMD
// digest: its RRsets, their signatures, and the NSEC property with its own.
//
// Both digest collectors go through here deliberately. The digest of the file
// just parsed and the digest of the zone about to be written must agree for
// identical content, and they are computed in different places over different
// structures. Omitting the NSEC property from one of them would make every
// load report the file as CHANGED -- the file itself still contains NSEC
// records, because a secondary loading from disk needs them -- and the zone
// would be merged and republished on every restart. See
// docs/2026-08-22-nsec-chain-correctness.md §3.
func ownerRRsForDigest(od *OwnerData) []dns.RR {
	if od == nil {
		return nil
	}
	var out []dns.RR
	for _, rrt := range od.RRtypes.Keys() {
		rrset := od.RRtypes.GetOnlyRRSet(rrt)
		out = append(out, rrset.RRs...)
		out = append(out, rrset.RRSIGs...)
	}
	out = append(out, od.NSEC.RRs...)
	out = append(out, od.NSEC.RRSIGs...)
	return out
}

func zoneRRsFromSnapshot(snap *zoneSnapshot) []dns.RR {
	if snap == nil {
		return nil
	}
	var out []dns.RR
	for name := range snap.Data {
		od := getOwnerFrom(snap, name)
		if od == nil {
			continue
		}
		out = append(out, ownerRRsForDigest(od)...)
	}
	return out
}

// ZoneDigestOfPublished computes the ZONEMD digest of the zone as currently
// published -- what a write-out would put in the file. Ordering is irrelevant
// to the result: zonemd.Digest sorts canonically, so no ordering guarantee is made
// or needed here.
func (zd *ZoneData) ZoneDigestOfPublished() (string, error) {
	if zd == nil {
		return "", fmt.Errorf("no zone")
	}
	snap := zd.publishedSnapshot()
	if snap == nil {
		return "", fmt.Errorf("zone %s: nothing published to digest", zd.ZoneName)
	}
	// A zone that publishes a ZONEMD has already computed this exact value for
	// this exact serial. zonemd.Digest excludes the apex ZONEMD and the RRSIG
	// covering it, so the published digest and the file-identity digest are one
	// computation over one set of records -- recomputing would return the
	// identical string at the cost of digesting the whole zone again.
	if d, ok := zd.cachedZonemdDigest(snap.Serial, zonemd.SchemeSimple, zoneFileStateAlg); ok {
		return d, nil
	}
	rrs := zoneRRsFromSnapshot(snap)
	if len(rrs) == 0 {
		return "", fmt.Errorf("zone %s: nothing published to digest", zd.ZoneName)
	}
	return zonemd.DigestHex(zd.ZoneName, rrs, zonemd.SchemeSimple, zoneFileStateAlg)
}

// zoneDigestOfWorkingData computes the digest over zd.Data -- the zone as just
// parsed, before any snapshot has been installed.
//
// The parse site is where the file digest has to be taken, for exactly the
// reason fileSerial is taken there: it is the last moment at which the
// in-memory zone is what the file says, and nothing else. A digest taken later
// includes load-time signing and republication, and would never match the file
// it is supposed to identify.
func (zd *ZoneData) zoneDigestOfWorkingData() (string, error) {
	if zd == nil || zd.Data == nil {
		return "", fmt.Errorf("no zone data")
	}
	var rrs []dns.RR
	for tuple := range zd.Data.Iter() {
		od := tuple.Val
		rrs = append(rrs, ownerRRsForDigest(&od)...)
	}
	if len(rrs) == 0 {
		return "", fmt.Errorf("zone %s: no data to digest", zd.ZoneName)
	}
	return zonemd.DigestHex(zd.ZoneName, rrs, zonemd.SchemeSimple, zoneFileStateAlg)
}

// CompareZoneFileState compares the file tdns has just read against the
// identity it recorded the last time it read or wrote that file.
//
// A missing record is ZoneFileUnknown, not ZoneFileChanged. Every zone looks
// like that the first time this code runs against an existing database, and
// treating "I have never seen this file" as "someone tampered with this file"
// would turn an upgrade into a fleet-wide false alarm.
func (zd *ZoneData) CompareZoneFileState() (ZoneFileVerdict, *ZoneFileIdentity, error) {
	if zd == nil || zd.KeyDB == nil {
		return ZoneFileUnknown, nil, fmt.Errorf("no zone or no database")
	}

	zd.mu.Lock()
	cur := zd.fileDigest
	zd.mu.Unlock()

	return zd.KeyDB.CompareZoneFileDigest(zd.ZoneName, cur)
}

// CompareZoneFileDigest compares a digest just computed from a zone file
// against the identity recorded for that zone.
//
// Split out of CompareZoneFileState because a RELOAD has to ask the question
// before it has adopted the file: the parse happens on a scratch ZoneData, and
// the answer is what decides whether that scratch zone is published at all.
// Reading the digest off the live zone at that point would answer for the file
// the zone is already serving, which is never the file being considered.
//
// An empty digest is ZoneFileUnknown, like a missing record: it means the
// comparison has no left-hand side, not that the file differs.
func (kdb *KeyDB) CompareZoneFileDigest(zone, digest string) (ZoneFileVerdict, *ZoneFileIdentity, error) {
	if kdb == nil {
		return ZoneFileUnknown, nil, fmt.Errorf("no database")
	}

	prev, have, err := kdb.GetZoneFileState(zone)
	if err != nil {
		return ZoneFileUnknown, nil, err
	}
	if !have {
		return ZoneFileUnknown, nil, nil
	}
	if prev.Variant != zoneFileDigestVariant {
		// Written by a version of tdns whose digest computation differs from
		// this one. The two values are not comparable, and reporting a
		// difference between them as "the file changed" would be a false
		// accusation against every zone at once. Re-baselines on the next
		// write.
		lg.Info("the recorded zone-file digest was produced by a different"+
			" computation and cannot be compared; re-establishing the baseline",
			"zone", zone, "recorded_variant", prev.Variant,
			"current_variant", zoneFileDigestVariant)
		return ZoneFileUnknown, prev, nil
	}
	if digest == "" {
		// Nothing to compare against on our side either -- a zone that reached
		// this point without passing the parse site, e.g. a transferred zone.
		return ZoneFileUnknown, prev, nil
	}
	if strings.EqualFold(digest, prev.Digest) {
		return ZoneFileUnchanged, prev, nil
	}
	return ZoneFileChanged, prev, nil
}

// RecordZoneFileState stores the identity of the file as it now stands, both in
// the database and on the zone.
func (zd *ZoneData) RecordZoneFileState(serial uint32, digest string) error {
	if zd == nil || zd.KeyDB == nil {
		return fmt.Errorf("no zone or no database")
	}
	if err := zd.KeyDB.SetZoneFileState(zd.ZoneName, serial, digest); err != nil {
		return err
	}
	zd.mu.Lock()
	zd.fileDigest = digest
	zd.mu.Unlock()
	return nil
}

// ZoneFileVerdict is what comparing the file against its recorded identity says.
type ZoneFileVerdict int

const (
	// ZoneFileUnchanged: the digest matches. The journal was computed against
	// this exact file and replays normally.
	ZoneFileUnchanged ZoneFileVerdict = iota
	// ZoneFileChanged: the digest differs. Someone edited or replaced the file,
	// in a way that changed the zone rather than merely its formatting.
	ZoneFileChanged
	// ZoneFileUnknown: nothing recorded, so there is no basis for comparison.
	// The upgrade case, and the first load of any zone.
	ZoneFileUnknown
)

func (v ZoneFileVerdict) String() string {
	switch v {
	case ZoneFileUnchanged:
		return "unchanged"
	case ZoneFileChanged:
		return "changed"
	default:
		return "unknown"
	}
}

// serialStillIs reports whether the zone is still publishing the serial a
// caller acted on. Used to close the gap between deciding that a written file
// matches what is being served and recording that fact: the lock is dropped in
// between, and a publish landing there would otherwise have its digest stored
// as the identity of an older file.
func (zd *ZoneData) serialStillIs(serial uint32) bool {
	zd.mu.Lock()
	defer zd.mu.Unlock()
	return zd.CurrentSerial == serial
}
