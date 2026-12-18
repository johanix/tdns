package keylifecycle

import (
	"database/sql"
	"fmt"
	"strings"
	"time"

	tdns "github.com/johanix/tdns/v2"

	"github.com/miekg/dns"
)

// AtomicRollover performs the active→retired / standby→active swap for a
// zone's KSK in a single transaction. Implements the §3.4 invariant: at any
// instant a zone has exactly one active KSK.
//
// For multi-ds the new KSK is collapsed published→active in this same TX
// (§8.8: pending-child-publish covers the visibility wait). The
// double-signature method is not handled here — that's 4E.
//
// Atomically:
//   - selects KSK_old (the active SEP)
//   - selects KSK_new (standby SEP with oldest published_at; tie-break by
//     rollover_index, then by keytag)
//   - KSK_old: active → retired (DnssecKeyStore: state, retired_at;
//     RolloverKeyState: rollover_state_at)
//   - KSK_new: standby → active (DnssecKeyStore: state;
//     RolloverKeyState: rollover_state_at, active_at)
//   - sets RolloverZoneState.rollover_in_progress = TRUE
//   - sets rollover_phase = pending-child-publish (with rollover_phase_at)
//
// On commit, fires triggerResign so the zone re-signs with KSK_new (and
// without KSK_old).
//
// rollover_due is the caller's responsibility; AtomicRollover assumes the
// trigger has already fired and there is a usable standby. Returns an error
// (no state change) if no standby SEP key exists.
func AtomicRollover(conf *tdns.Config, kdb *tdns.KeyDB, zone string) (oldKid, newKid uint16, err error) {
	if zd, owned := tdns.ZoneOwnedByName(zone); owned {
		return 0, 0, tdns.OwnedRefusal(zd, "rollover")
	}
	zone = dns.Fqdn(strings.TrimSpace(zone))
	if zone == "" {
		return 0, 0, fmt.Errorf("AtomicRollover: empty zone")
	}

	if err := EnsureRolloverZoneRow(kdb, zone); err != nil {
		return 0, 0, fmt.Errorf("ensure rollover zone row: %w", err)
	}

	tx, err := kdb.Begin("AtomicRollover")
	if err != nil {
		return 0, 0, fmt.Errorf("begin tx: %w", err)
	}
	commit := false
	defer func() {
		if !commit {
			tx.Rollback()
		}
	}()

	now := time.Now().UTC()

	// Re-check rollover_in_progress inside the TX so two concurrent callers
	// can't both promote: the second one will see TRUE here and bail.
	inProgress, err := getRolloverInProgressTx(tx, zone)
	if err != nil {
		return 0, 0, fmt.Errorf("read rollover_in_progress: %w", err)
	}
	if inProgress {
		return 0, 0, fmt.Errorf("AtomicRollover: zone %s already has a rollover in progress", zone)
	}

	// Pick KSK_old: the (single) active SEP key for the zone.
	oldKid, err = pickActiveSEPTx(tx, zone)
	if err != nil {
		return 0, 0, fmt.Errorf("pick active KSK: %w", err)
	}
	if oldKid == 0 {
		return 0, 0, fmt.Errorf("AtomicRollover: zone %s has no active KSK", zone)
	}

	// Pick KSK_new: SEP key in standby with oldest published_at, tie-break
	// rollover_index then keytag. Excludes KSK_old (which is in active,
	// not standby — but be defensive).
	standbys, err := listRolloverStandbyKeysTx(tx, zone)
	if err != nil {
		return 0, 0, fmt.Errorf("list standbys: %w", err)
	}
	newKid, err = pickStandbyForPromotion(tx, zone, standbys)
	if err != nil {
		return 0, 0, fmt.Errorf("pick standby: %w", err)
	}
	if newKid == 0 {
		return 0, 0, fmt.Errorf("AtomicRollover: zone %s has no standby SEP key to promote", zone)
	}
	if newKid == oldKid {
		return 0, 0, fmt.Errorf("AtomicRollover: refusing to promote keyid %d (same as active)", oldKid)
	}

	// active → retired (DnssecKeyStore.state + retired_at via
	// UpdateDnssecKeyStateTx, plus rollover_state_at on RolloverKeyState).
	if err := tdns.UpdateDnssecKeyStateTx(tx, kdb, zone, oldKid, tdns.DnskeyStateRetired); err != nil {
		return 0, 0, fmt.Errorf("active→retired (keyid %d): %w", oldKid, err)
	}
	if err := stampRolloverStateAtTx(tx, zone, oldKid, now); err != nil {
		return 0, 0, fmt.Errorf("rollover_state_at (keyid %d): %w", oldKid, err)
	}

	// standby → active. UpdateDnssecKeyStateTx does not stamp active_at on
	// DnssecKeyStore (no such column there). active_at lives in
	// RolloverKeyState (4B); stamp it explicitly. Also assign the next
	// per-zone active_seq — the operator-facing "n-th active KSK in this
	// zone's history" counter.
	if err := tdns.UpdateDnssecKeyStateTx(tx, kdb, zone, newKid, tdns.DnskeyStateActive); err != nil {
		return 0, 0, fmt.Errorf("standby→active (keyid %d): %w", newKid, err)
	}
	if err := setRolloverKeyActiveAtTx(tx, zone, newKid, now); err != nil {
		return 0, 0, fmt.Errorf("active_at (keyid %d): %w", newKid, err)
	}
	seq, err := nextActiveSeqTx(tx, zone)
	if err != nil {
		return 0, 0, fmt.Errorf("next active_seq: %w", err)
	}
	if err := setRolloverKeyActiveSeqTx(tx, zone, newKid, seq); err != nil {
		return 0, 0, fmt.Errorf("active_seq (keyid %d): %w", newKid, err)
	}
	if err := stampRolloverStateAtTx(tx, zone, newKid, now); err != nil {
		return 0, 0, fmt.Errorf("rollover_state_at (keyid %d): %w", newKid, err)
	}

	// Mark zone as mid-rollover and arm the §8.8 pending-child-publish phase.
	if err := setRolloverInProgressTx(tx, zone, true); err != nil {
		return 0, 0, fmt.Errorf("set rollover_in_progress: %w", err)
	}
	if err := setRolloverPhaseTx(tx, zone, rolloverPhasePendingChildPublish); err != nil {
		return 0, 0, fmt.Errorf("set rollover_phase: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return 0, 0, fmt.Errorf("commit: %w", err)
	}
	commit = true

	// Post-commit signing-keys republish (UpdateDnssecKeyStateTx is external-tx; R1).
	if rerr := tdns.RepublishSigningKeysForZone(kdb, zone); rerr != nil {
		return 0, 0, fmt.Errorf("AtomicRollover: republish signing keys: %w", rerr)
	}

	lgSigner.Info("rollover: atomic_rollover committed",
		"zone", zone, "old_keyid", oldKid, "new_keyid", newKid,
		"phase", rolloverPhasePendingChildPublish)

	tdns.TriggerResign(conf, zone)
	return oldKid, newKid, nil
}

// pickActiveSEPTx returns the (single) active SEP keyid for the zone, or 0
// if no active SEP exists.
//
// The invariant is one active SEP key per ALGORITHM, not one per zone: a
// KSK algorithm rollover double-signs the apex DNSKEY RRset with an active
// KSK of each algorithm for the whole of its drain window. So:
//   - one active key of one algorithm: return it;
//   - two or more active keys sharing an algorithm: the §3.4 invariant is
//     broken, error;
//   - active keys of two algorithms: an algorithm rollover is in flight and
//     a same-algorithm rollover must not run on top of it, error. The only
//     caller (AtomicRollover) is already gated by rollover_in_progress; this
//     is defence in depth with a message that names the real reason.
func pickActiveSEPTx(tx *tdns.Tx, zone string) (uint16, error) {
	byAlg, err := activeSEPsByAlgTx(tx, zone)
	if err != nil {
		return 0, err
	}
	if len(byAlg) == 0 {
		return 0, nil
	}
	if len(byAlg) > 1 {
		return 0, fmt.Errorf("zone %s has active SEP keys of %d algorithms; a same-algorithm rollover is refused while an algorithm rollover is in flight", zone, len(byAlg))
	}
	for _, kids := range byAlg {
		if len(kids) > 1 {
			return 0, fmt.Errorf("invariant violated: zone %s has %d active SEP keys (expected 1)", zone, len(kids))
		}
		return kids[0], nil
	}
	return 0, nil
}

// pickActiveSEPByAlgTx returns the active SEP keyid of the given algorithm,
// or 0 if there is none. Errors if more than one active SEP key carries
// that algorithm. Used by the algorithm-rollover spawn to identify the
// old-algorithm head it is rolling away from.
func pickActiveSEPByAlgTx(tx *tdns.Tx, zone string, alg uint8) (uint16, error) {
	byAlg, err := activeSEPsByAlgTx(tx, zone)
	if err != nil {
		return 0, err
	}
	kids := byAlg[alg]
	switch len(kids) {
	case 0:
		return 0, nil
	case 1:
		return kids[0], nil
	default:
		return 0, fmt.Errorf("invariant violated: zone %s has %d active SEP keys of algorithm %s (expected 1)",
			zone, len(kids), dns.AlgorithmToString[alg])
	}
}

// activeSEPsByAlgTx groups the zone's active SEP keyids by algorithm.
// Keys whose stored algorithm name does not resolve are skipped, matching
// GetDnssecKeysByState.
func activeSEPsByAlgTx(tx *tdns.Tx, zone string) (map[uint8][]uint16, error) {
	rows, err := tx.Query(`
SELECT keyid, algorithm FROM DnssecKeyStore
WHERE zonename = ? AND state = ? AND (flags & 1) = 1
ORDER BY keyid ASC`,
		zone, tdns.DnskeyStateActive)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[uint8][]uint16{}
	for rows.Next() {
		var k int
		var algName string
		if err := rows.Scan(&k, &algName); err != nil {
			return nil, err
		}
		alg, ok := dns.StringToAlgorithm[algName]
		if !ok {
			continue
		}
		out[alg] = append(out[alg], uint16(k))
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// pickStandbyForPromotion picks the standby SEP key with the oldest
// published_at; ties are broken by rollover_index ascending, then
// keytag ascending. Returns 0 if the standby list is empty.
//
// published_at (C16 rename of the old standby_at) is the moment the
// engine moved the DNSKEY into the served zone. AtomicRollover promotes
// the oldest such key — equivalent semantic to the pre-rename code.
func pickStandbyForPromotion(tx *tdns.Tx, zone string, standbys []struct {
	KeyID       uint16
	PublishedAt sql.NullString
}) (uint16, error) {
	if len(standbys) == 0 {
		return 0, nil
	}
	// listRolloverStandbyKeysTx already orders NULL/empty published_at
	// last, then published_at ascending, then keyid ascending. The
	// first non-null row is our oldest. If all published_at are
	// null/empty (legacy keys), fall back to lowest rollover_index,
	// then lowest keytag.
	for _, s := range standbys {
		if s.PublishedAt.Valid && strings.TrimSpace(s.PublishedAt.String) != "" {
			return s.KeyID, nil
		}
	}
	// All NULL: tie-break by rollover_index then keytag. Skip any
	// standby that has no RolloverKeyState row at all — promoting one
	// of those would leave the new active KSK with no active_at /
	// active_seq / rollover_state_at because the post-promotion writes
	// are UPDATE-only and would silently no-op on a missing row.
	type cand struct {
		kid uint16
		idx int
	}
	var cands []cand
	for _, s := range standbys {
		var ri sql.NullInt64
		err := tx.QueryRow(`SELECT rollover_index FROM RolloverKeyState WHERE zone = ? AND keyid = ?`,
			zone, int(s.KeyID)).Scan(&ri)
		if err == sql.ErrNoRows {
			continue
		}
		if err != nil {
			return 0, err
		}
		idx := -1
		if ri.Valid {
			idx = int(ri.Int64)
		}
		cands = append(cands, cand{kid: s.KeyID, idx: idx})
	}
	if len(cands) == 0 {
		return 0, nil
	}
	best := cands[0]
	for _, c := range cands[1:] {
		// Prefer rows with valid rollover_index (idx >= 0).
		bestHas := best.idx >= 0
		cHas := c.idx >= 0
		switch {
		case cHas && !bestHas:
			best = c
		case !cHas && bestHas:
			// keep best
		case cHas && bestHas:
			if c.idx < best.idx {
				best = c
			} else if c.idx == best.idx && c.kid < best.kid {
				best = c
			}
		default:
			if c.kid < best.kid {
				best = c
			}
		}
	}
	return best.kid, nil
}

// stampRolloverStateAtTx updates rollover_state_at on RolloverKeyState. Used
// by AtomicRollover to record the time of each per-key state advance inside
// the same TX as the DnssecKeyStore.state write (§9.4 two-store consistency).
func stampRolloverStateAtTx(tx *tdns.Tx, zone string, keyid uint16, at time.Time) error {
	s := at.UTC().Format(time.RFC3339)
	_, err := tx.Exec(`UPDATE RolloverKeyState SET rollover_state_at = ? WHERE zone = ? AND keyid = ?`,
		s, zone, int(keyid))
	return err
}
