/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 *
 * The DS target: which keys the parent should hold a DS for, and the DS and
 * CDS RRsets derived from them. Read from the keystore's ds column, which the
 * state machine that owns a zone writes at its transitions. No network I/O.
 * The delivery to the parent is the delegation syncher's (delsync_ds.go,
 * SYNC-DS); the CDS is the DS engine's (ds_engine.go).
 */
package tdns

import (
	"database/sql"
	"fmt"
	"math"
	"sort"

	"github.com/miekg/dns"
)

// DSTargetKey is one key of a DS target: a KSK whose ds column is 1.
type DSTargetKey struct {
	KeyID uint16
	KeyRR string
}

// DSTarget is the set of keys the DS delivery works from. The key lifecycle
// takes one when it decides to push and hands it to the syncher, so that
// UPDATE, NOTIFY and API all describe the same key set however the keystore
// moves meanwhile. Read-only after construction.
//
// The keys are in the key lifecycle's order (KeyLifecycle.KeyIndexes): the
// order they entered its pipeline, keys it has no index for last, by keyid.
// IndexLow..IndexHigh is the range of those indexes, the lifecycle's claim
// on a CDS published for the target; IndexRangeKnown is false when not every
// key has an index, and then the range must not be recorded.
type DSTarget struct {
	Keys            []DSTargetKey
	IndexLow        int
	IndexHigh       int
	IndexRangeKnown bool
}

const dsTargetKeysSql = `
SELECT keyid, keyrr, ds
FROM DnssecKeyStore
WHERE zonename = ? AND (CAST(flags AS INTEGER) & ?) != 0`

// LoadDSTarget reads the zone's DS target: one key per KSK (SEP) whose ds
// column is 1, which under multi-DS is every state from created through
// retired (created is included for the multi-DS pre-publish DS at the
// parent).
//
// A KSK whose ds is unset is one nobody has decided yet: a row written where
// the zone was not loaded with a policy, before the fill pass reached it.
// Leaving it out would present a short set as the target, and a push replaces
// the parent's whole DS set, so a DS could go on the strength of a decision
// nobody made. The fill runs once (FillDsForZone, NULL-gated) and the keys are
// read again; a key still unset then makes the read decline, with an error,
// and the caller tries again later.
//
// An in-flight KSK algorithm rollover keeps its old-algorithm head ACTIVE
// through the drain (plan A2), but the parent must stop serving that key's
// DS before the head leaves the DNSKEY RRset (RFC 6781 section 4.1.4, plan
// A4): a validator that supports the old algorithm but not the new one holds
// DS {A,B} and, once A is gone from the child, has no supported path, which
// is bogus, where DS {B} alone would have made it insecure. The state machine
// writes ds=0 for the old head from the spawn on; the target drops it on its
// own as well, so the push that follows the D-7 wait swaps DS(A) for DS(B)
// in one step. Once the roll is cleared (completion, or an abort) the old
// head is a plain active key again and, if still present, returns to the
// set, which is what lets an abort push DS(A) back.
func LoadDSTarget(kdb *KeyDB, zone string) (*DSTarget, error) {
	zone = dns.Fqdn(zone)
	lc := currentKeyLifecycle()

	// Fail closed: without the rollover state the old head cannot be
	// filtered, and a push with {DS(A), DS(B)} is the order A4 exists to
	// prevent.
	roll, err := lc.KSKRoll(kdb, zone)
	if err != nil {
		return nil, fmt.Errorf("LoadDSTarget: read rollover state for %s: %w", zone, err)
	}

	t := &DSTarget{}
	undecided, unset, err := readDSTargetKeys(kdb, zone, roll.AlgOldHead, t)
	if err != nil {
		return nil, err
	}
	if unset {
		if zd, ok := Zones.Get(zone); ok && zd != nil {
			if _, err := kdb.FillDsForZone(zd); err != nil {
				return nil, fmt.Errorf("LoadDSTarget: fill the unset ds of %s: %w", zone, err)
			}
			t = &DSTarget{}
			if undecided, unset, err = readDSTargetKeys(kdb, zone, roll.AlgOldHead, t); err != nil {
				return nil, err
			}
		}
		if unset {
			return nil, fmt.Errorf("LoadDSTarget: %s: the ds of KSK %d is unset; no DS target until it is decided", zone, undecided)
		}
	}

	idx, err := lc.KeyIndexes(kdb, zone)
	if err != nil {
		return nil, fmt.Errorf("LoadDSTarget: read the key lifecycle's indexes of %s: %w", zone, err)
	}
	rank := func(k DSTargetKey) int {
		if i, ok := idx[k.KeyID]; ok {
			return i
		}
		return math.MaxInt32 - 1
	}
	sort.SliceStable(t.Keys, func(i, j int) bool {
		ri, rj := rank(t.Keys[i]), rank(t.Keys[j])
		if ri != rj {
			return ri < rj
		}
		return t.Keys[i].KeyID < t.Keys[j].KeyID
	})
	t.IndexRangeKnown = len(t.Keys) > 0
	for i, k := range t.Keys {
		v, ok := idx[k.KeyID]
		if !ok {
			t.IndexRangeKnown = false
			break
		}
		if i == 0 || v < t.IndexLow {
			t.IndexLow = v
		}
		if i == 0 || v > t.IndexHigh {
			t.IndexHigh = v
		}
	}
	if !t.IndexRangeKnown {
		t.IndexLow, t.IndexHigh = 0, 0
	}
	return t, nil
}

// readDSTargetKeys appends to t.Keys the zone's KSKs whose ds is 1, leaving
// out oldHead. unset reports a KSK whose ds is unset, and undecided names the
// first one.
func readDSTargetKeys(kdb *KeyDB, zone string, oldHead uint16, t *DSTarget) (undecided uint16, unset bool, err error) {
	rows, err := kdb.Query(dsTargetKeysSql, zone, int(dns.SEP))
	if err != nil {
		return 0, false, fmt.Errorf("LoadDSTarget: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var keyid int
		var keyrr string
		var ds sql.NullInt64
		if err := rows.Scan(&keyid, &keyrr, &ds); err != nil {
			return 0, false, fmt.Errorf("LoadDSTarget scan: %w", err)
		}
		if oldHead != 0 && uint16(keyid) == oldHead {
			continue
		}
		if !ds.Valid {
			if !unset {
				undecided, unset = uint16(keyid), true
			}
			continue
		}
		if ds.Int64 != 1 {
			continue
		}
		t.Keys = append(t.Keys, DSTargetKey{KeyID: uint16(keyid), KeyRR: keyrr})
	}
	return undecided, unset, rows.Err()
}

// DSSet derives the DS RRset from the target. DS owner names use zone as
// FQDN; the TTL is the policy's DS TTL when one is set.
func (t *DSTarget) DSSet(zone string, digest uint8, pol *DnssecPolicy) ([]dns.RR, error) {
	zone = dns.Fqdn(zone)
	out := make([]dns.RR, 0, len(t.Keys))
	for _, k := range t.Keys {
		ds, err := k.ds(digest)
		if err != nil {
			return nil, fmt.Errorf("DSSet: %w", err)
		}
		ds.Hdr.Name = zone
		applyChildDSFallbackTTL(&ds.Hdr, pol)
		out = append(out, ds)
	}
	return out, nil
}

// CDSSet is the CDS counterpart of DSSet, for the DS engine's publication of
// the target's CDS. CDS owner names use zone as FQDN; the TTL is 120s, as in
// ops_cds.go. The digest is SHA-256.
func (t *DSTarget) CDSSet(zone string) ([]dns.RR, error) {
	zone = dns.Fqdn(zone)
	out := make([]dns.RR, 0, len(t.Keys))
	for _, k := range t.Keys {
		ds, err := k.ds(uint8(dns.SHA256))
		if err != nil {
			return nil, fmt.Errorf("CDSSet: %w", err)
		}
		c := &dns.CDS{DS: *ds}
		c.Hdr = dns.RR_Header{
			Name:   zone,
			Rrtype: dns.TypeCDS,
			Class:  dns.ClassINET,
			Ttl:    120,
		}
		out = append(out, c)
	}
	return out, nil
}

func (k DSTargetKey) ds(digest uint8) (*dns.DS, error) {
	rr, err := dns.NewRR(k.KeyRR)
	if err != nil {
		return nil, fmt.Errorf("parse DNSKEY keyid=%d: %w", k.KeyID, err)
	}
	dk, ok := rr.(*dns.DNSKEY)
	if !ok {
		return nil, fmt.Errorf("keyid %d is not DNSKEY", k.KeyID)
	}
	ds := dk.ToDS(digest)
	if ds == nil {
		return nil, fmt.Errorf("ToDS failed for keyid %d", k.KeyID)
	}
	return ds, nil
}

// ComputeTargetDSSetForZone returns the DS RRset the parent should publish for
// this child: the DS target's (LoadDSTarget). The state machine writes ds by
// the zone's DS model (keyrow_ds.go): under multi-DS from created through
// retired, and 0 for the old-algorithm head of an in-flight KSK algorithm
// rollover, which the target also drops on its own.
//
// indexLow/indexHigh and indexRangeKnown are the target's index range; when
// indexRangeKnown is false the indices are not authoritative.
func ComputeTargetDSSetForZone(kdb *KeyDB, childZone string, digest uint8, pol *DnssecPolicy) (ds []dns.RR, indexLow, indexHigh int, indexRangeKnown bool, err error) {
	t, err := LoadDSTarget(kdb, childZone)
	if err != nil {
		return nil, 0, 0, false, err
	}
	ds, err = t.DSSet(childZone, digest, pol)
	if err != nil {
		return nil, 0, 0, false, err
	}
	return ds, t.IndexLow, t.IndexHigh, t.IndexRangeKnown, nil
}

// ComputeTargetCDSSetForZone returns the CDS RRset that mirrors the target's
// DS set, from the same keys ComputeTargetDSSetForZone uses, so an
// UPDATE-pushed DS RRset and a NOTIFY-pushed CDS RRset always describe the
// same keys.
//
// indexLow/indexHigh and indexRangeKnown are the key lifecycle's claim of
// CDS-RRset ownership for cleanup-time comparison. When not every key has an
// index, indexRangeKnown is false and the caller must not record the range.
func ComputeTargetCDSSetForZone(kdb *KeyDB, childZone string) (cds []dns.RR, indexLow, indexHigh int, indexRangeKnown bool, err error) {
	t, err := LoadDSTarget(kdb, childZone)
	if err != nil {
		return nil, 0, 0, false, err
	}
	cds, err = t.CDSSet(childZone)
	if err != nil {
		return nil, 0, 0, false, err
	}
	return cds, t.IndexLow, t.IndexHigh, t.IndexRangeKnown, nil
}
