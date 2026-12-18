/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package tdns

import (
	"database/sql"
	"fmt"
	"strings"
	"time"
)

// ZoneSigningState: what the signer last observed of a zone, the largest
// TTL it served.

// UpsertZoneSigningMaxTTL records the maximum RRset TTL observed during a
// full zone-sign pass. Called at end-of-pass from SignZone. The value is
// reset (not accumulated) per pass so a TTL reduction in the zone takes
// effect after one complete sign cycle. Read by the rollover worker's
// pending-child-withdraw phase to bound wait time by the longest-lived
// RRSIG that could still be cached at resolvers.
func UpsertZoneSigningMaxTTL(kdb *KeyDB, zone string, maxTTL uint32) error {
	zone = strings.TrimSpace(zone)
	if zone == "" {
		return fmt.Errorf("UpsertZoneSigningMaxTTL: empty zone")
	}
	now := time.Now().UTC().Format(time.RFC3339)
	const q = `
INSERT INTO ZoneSigningState (zone, max_observed_ttl, updated_at)
VALUES (?, ?, ?)
ON CONFLICT(zone) DO UPDATE SET
  max_observed_ttl = excluded.max_observed_ttl,
  updated_at = excluded.updated_at`
	_, err := kdb.DB.Exec(q, zone, int64(maxTTL), now)
	return err
}

// LoadZoneSigningMaxTTL returns the most recently persisted max_observed_ttl
// for the zone, or 0 if no row exists yet (e.g. zone has never completed a
// full sign pass since the column was introduced).
func LoadZoneSigningMaxTTL(kdb *KeyDB, zone string) (uint32, error) {
	zone = strings.TrimSpace(zone)
	var v sql.NullInt64
	err := kdb.DB.QueryRow(`SELECT max_observed_ttl FROM ZoneSigningState WHERE zone = ?`, zone).Scan(&v)
	if err == sql.ErrNoRows {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	if !v.Valid {
		return 0, nil
	}
	return uint32(v.Int64), nil
}
