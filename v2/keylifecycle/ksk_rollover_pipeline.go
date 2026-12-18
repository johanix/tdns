package keylifecycle

import (
	"database/sql"
	"fmt"
	"strings"
	"time"

	tdns "github.com/johanix/tdns/v2"

	"github.com/miekg/dns"
)

// GenerateKskRolloverCreated inserts a new KSK in state created with RolloverKeyState (multi-ds / double-signature pipeline).
func GenerateKskRolloverCreated(kdb *tdns.KeyDB, zone, creator string, alg uint8, method tdns.RolloverMethod) (keyid uint16, rolloverIndex int, err error) {
	zone = dns.Fqdn(zone)
	tx, err := kdb.Begin("GenerateKskRolloverCreated")
	if err != nil {
		return 0, 0, err
	}
	defer func() {
		if err != nil {
			tx.Rollback()
		} else {
			err = tx.Commit()
		}
	}()

	ri, err := nextRolloverIndexTx(tx, zone)
	if err != nil {
		return 0, 0, err
	}

	pkc, _, err := kdb.GenerateKeypair(zone, creator, tdns.DnskeyStateCreated, dns.TypeDNSKEY, alg, "KSK", tx)
	if err != nil {
		return 0, 0, fmt.Errorf("GenerateKskRolloverCreated: %w", err)
	}

	if err := insertRolloverKeyStateTx(tx, zone, pkc.KeyId, ri, method); err != nil {
		return 0, 0, fmt.Errorf("GenerateKskRolloverCreated: rollover state: %w", err)
	}

	// Created-state key does not affect the active signing-keys snapshot; the
	// caller republishes only if a later transition changes the active set (R1).
	return pkc.KeyId, ri, nil
}

// RegisterBootstrapActiveKSK records a KSK that was generated directly into
// state=active (e.g. by EnsureActiveDnssecKeys when no KSK existed yet) into
// RolloverKeyState, assigning it the next rollover_index for the zone and
// stamping active_at = now. Without this, rolloverDue cannot fire scheduled
// rollovers (active_at is unset) and the K-step clamp scheduler refuses to
// run (nextKSKRoll returns ok=false).
//
// Idempotent: if a row already exists for (zone, keyid), only active_at is
// updated. Skips when method == RolloverMethodNone (zone has no rollover
// policy).
func RegisterBootstrapActiveKSK(kdb *tdns.KeyDB, zone string, keyid uint16, method tdns.RolloverMethod, alg uint8) error {
	if method == tdns.RolloverMethodNone {
		return nil
	}
	zone = dns.Fqdn(zone)
	if err := EnsureRolloverZoneRow(kdb, zone); err != nil {
		return err
	}

	tx, err := kdb.Begin("RegisterBootstrapActiveKSK")
	if err != nil {
		return err
	}
	commit := false
	defer func() {
		if !commit {
			tx.Rollback()
		}
	}()

	// If a row already exists for this key, just stamp active_at.
	var existing int
	err = tx.QueryRow(`SELECT COUNT(*) FROM RolloverKeyState WHERE zone = ? AND keyid = ?`, zone, int(keyid)).Scan(&existing)
	if err != nil {
		return fmt.Errorf("query existing: %w", err)
	}
	if existing == 0 {
		ri, err := nextRolloverIndexTx(tx, zone)
		if err != nil {
			return fmt.Errorf("next rollover index: %w", err)
		}
		if err := insertRolloverKeyStateTx(tx, zone, keyid, ri, method); err != nil {
			return fmt.Errorf("insert rollover state: %w", err)
		}
	}

	now := time.Now().UTC()

	// Stamp active_at only if currently NULL. Each restart re-runs the
	// heal pass, but the active_at timestamp must reflect the actual
	// activation time — overwriting with now() on every restart would
	// continuously push T_roll = active_at + ksk.lifetime forward by the
	// time-since-last-restart, breaking the scheduled rollover trigger.
	var existingActiveAt sql.NullString
	if err := tx.QueryRow(`SELECT active_at FROM RolloverKeyState WHERE zone = ? AND keyid = ?`,
		zone, int(keyid)).Scan(&existingActiveAt); err != nil {
		return fmt.Errorf("read active_at: %w", err)
	}
	if !existingActiveAt.Valid || strings.TrimSpace(existingActiveAt.String) == "" {
		if err := setRolloverKeyActiveAtTx(tx, zone, keyid, now); err != nil {
			return fmt.Errorf("stamp active_at: %w", err)
		}
	}

	// Assign next per-zone active_seq if not already set. The bootstrap
	// KSK is by definition the first key to be active in this zone, so
	// nextActiveSeqTx returns 0 when no other key has ever been active.
	// On subsequent calls (idempotent re-stamp on a key that already had
	// active_seq), we leave the existing value alone — the operator-
	// facing counter is "n-th time this key became active," and re-stamps
	// don't represent new activations.
	var existingSeq sql.NullInt64
	if err := tx.QueryRow(`SELECT active_seq FROM RolloverKeyState WHERE zone = ? AND keyid = ?`,
		zone, int(keyid)).Scan(&existingSeq); err != nil {
		return fmt.Errorf("read active_seq: %w", err)
	}
	if !existingSeq.Valid {
		seq, err := nextActiveSeqTx(tx, zone)
		if err != nil {
			return fmt.Errorf("next active_seq: %w", err)
		}
		if err := setRolloverKeyActiveSeqTx(tx, zone, keyid, seq); err != nil {
			return fmt.Errorf("stamp active_seq: %w", err)
		}
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit: %w", err)
	}
	commit = true
	return nil
}

// CountKskWithDSAtParent returns the count of SEP keys whose DS belongs in
// the parent's DS RRset — sized against rollover.num_ds. Excludes 'created'
// (DS push in flight, not yet observed at parent) and terminal 'removed'.
func CountKskWithDSAtParent(kdb *tdns.KeyDB, zone string) (int, error) {
	zone = dns.Fqdn(zone)
	const q = `
SELECT COUNT(*) FROM DnssecKeyStore
WHERE zonename = ? AND (CAST(flags AS INTEGER) & ?) != 0
  AND state IN ('ds-published','published','standby','active','retired')`
	var n int
	err := kdb.DB.QueryRow(q, zone, int(dns.SEP)).Scan(&n)
	return n, err
}

// CountKskInPipeline returns the count of SEP keys in any non-terminal
// rollover state — including 'created'. Used as a hard cap on
// pipeline-fill so that a stalled DS-publication path (where 'created'
// keys never advance to 'ds-published') cannot drive the engine to
// generate keys without bound. Steady-state cap is num_ds + 1.
func CountKskInPipeline(kdb *tdns.KeyDB, zone string) (int, error) {
	zone = dns.Fqdn(zone)
	const q = `
SELECT COUNT(*) FROM DnssecKeyStore
WHERE zonename = ? AND (CAST(flags AS INTEGER) & ?) != 0
  AND state IN ('created','ds-published','published','standby','active','retired')`
	var n int
	err := kdb.DB.QueryRow(q, zone, int(dns.SEP)).Scan(&n)
	return n, err
}
