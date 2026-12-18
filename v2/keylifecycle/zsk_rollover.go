/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 *
 * Automated ZSK rollover: age-based pre-publish roll driven by ZSK.Lifetime.
 */

package keylifecycle

import (
	"context"
	"database/sql"
	"fmt"
	"sort"
	"strings"
	"time"

	tdns "github.com/johanix/tdns/v2"

	"github.com/miekg/dns"
)

// zskRollDue reports whether a ZSK roll is due, and whether it was triggered
// manually. A roll is due when either:
//  1. an operator `asap --zsk` request's earliest moment has been reached
//     (manualEarliest, RFC3339; "" when none), OR
//  2. the active ZSK has lived past policy.ZSK.Lifetime (scheduled cadence).
//
// Manual takes precedence and bypasses the lifetime gate (operator override).
func zskRollDue(now time.Time, activeAt *time.Time, lifetimeSec uint32, manualEarliest string) (due bool, manual bool) {
	if s := strings.TrimSpace(manualEarliest); s != "" {
		if t, err := time.Parse(time.RFC3339, s); err == nil {
			if !now.Before(t) {
				return true, true
			}
		} else {
			lgSigner.Warn("zsk rollover: invalid manual_rollover_earliest", "value", manualEarliest, "err", err)
		}
	}
	if !tdns.LifetimeSchedulesRoll(lifetimeSec) || activeAt == nil {
		return false, false
	}
	lifetime := time.Duration(lifetimeSec) * time.Second
	return now.Sub(*activeAt) >= lifetime, false
}

// healZskActiveSeqAndActiveAt stamps a missing active_at (and active_seq) on
// the active ZSK, so the lifetime-driven roll becomes decidable
// (zskRollDue reads ActiveAt) and the operator-facing roll counter has a
// value. The ZSK analog of healBootstrapActiveAt (KSK). Simpler: ZSK state
// lives directly in DnssecKeyStore, so this is a direct stamp — no
// RolloverKeyState. First-observation semantics: stamp `now` only when the
// field is currently NULL (never overwrite a real timestamp, or every
// restart would push the roll forward).
func healZskActiveAt(kdb *tdns.KeyDB, zone string, activeZSK *tdns.DnssecKeyWithTimestamps) {
	if activeZSK == nil {
		return
	}
	needAt := activeZSK.ActiveAt == nil
	needSeq := activeZSK.ActiveSeq == nil
	if !needAt && !needSeq {
		return
	}
	tx, err := kdb.Begin("healZskActiveAt")
	if err != nil {
		lgSigner.Warn("zsk rollover: heal begin tx failed", "zone", zone, "keyid", activeZSK.KeyTag, "err", err)
		return
	}
	commit := false
	defer func() {
		if commit {
			tx.Commit()
		} else {
			tx.Rollback()
		}
	}()
	if needAt {
		now := time.Now().UTC().Format(time.RFC3339)
		if _, err := tx.Exec(`UPDATE DnssecKeyStore SET active_at=? WHERE zonename=? AND keyid=? AND (active_at IS NULL OR active_at='')`,
			now, zone, int(activeZSK.KeyTag)); err != nil {
			lgSigner.Warn("zsk rollover: heal active_at failed", "zone", zone, "keyid", activeZSK.KeyTag, "err", err)
			return
		}
	}
	if needSeq {
		seq, serr := nextZskActiveSeqTx(tx, zone)
		if serr != nil {
			lgSigner.Warn("zsk rollover: heal active_seq compute failed", "zone", zone, "keyid", activeZSK.KeyTag, "err", serr)
			return
		}
		if _, err := tx.Exec(`UPDATE DnssecKeyStore SET active_seq=? WHERE zonename=? AND keyid=? AND active_seq IS NULL`,
			seq, zone, int(activeZSK.KeyTag)); err != nil {
			lgSigner.Warn("zsk rollover: heal active_seq failed", "zone", zone, "keyid", activeZSK.KeyTag, "err", err)
			return
		}
	}
	commit = true
	lgSigner.Info("zsk rollover: healed active ZSK state", "zone", zone, "keyid", activeZSK.KeyTag,
		"healed_active_at", needAt, "healed_active_seq", needSeq)
}

// nextZskActiveSeqTx returns the next ZSK active_seq for a zone:
// MAX(active_seq)+1 over the zone's ZSK rows (flags=256) in DnssecKeyStore,
// or 0 if no ZSK has ever been active. This is the operator-facing
// "n-th active ZSK in this zone's history" counter — the ZSK analog of
// the KSK active_seq in RolloverKeyState, but sourced from DnssecKeyStore
// since ZSK rollover keeps no RolloverKeyState rows.
//
// Purge semantics: MAX+1 survives normal purges (retired→removed and
// policy-cleanup delete the OLDEST, lowest-seq keys, never the newest, so
// MAX stays held by the most-recent key). It resets only when ALL ZSK rows
// are deleted (`clear`), which is the intended "wipe and start over."
func nextZskActiveSeqTx(tx *tdns.Tx, zone string) (int, error) {
	var max sql.NullInt64
	// flags=256 = real ZSK (ZONE bit set, SEP clear), matching how the rest
	// of zsk_rollover.go identifies ZSKs. KSK/CSK (flags=257) are excluded,
	// so the ZSK and KSK active_seq counters are independent.
	err := tx.QueryRow(
		`SELECT MAX(active_seq) FROM DnssecKeyStore WHERE zonename=? AND CAST(flags AS INTEGER)=256`,
		zone).Scan(&max)
	if err != nil {
		return 0, err
	}
	if !max.Valid {
		return 0, nil
	}
	return int(max.Int64) + 1, nil
}

// setZskActiveSeqTx stamps active_seq for one ZSK on an existing TX.
func setZskActiveSeqTx(tx *tdns.Tx, zone string, keyid uint16, seq int) error {
	_, err := tx.Exec(`UPDATE DnssecKeyStore SET active_seq=? WHERE zonename=? AND keyid=?`,
		seq, zone, int(keyid))
	return err
}

// ZskManualRollover holds the per-zone manual ZSK-rollover request read
// from ZskRolloverState. Earliest is "" when no request is pending.
type ZskManualRollover struct {
	RequestedAt string
	Earliest    string
}

// EnsureZskRolloverRow creates the per-zone ZskRolloverState row if absent.
func EnsureZskRolloverRow(kdb *tdns.KeyDB, zone string) error {
	zone = strings.TrimSpace(zone)
	if zone == "" {
		return fmt.Errorf("EnsureZskRolloverRow: empty zone")
	}
	_, err := kdb.DB.Exec(
		`INSERT INTO ZskRolloverState (zone) VALUES (?) ON CONFLICT(zone) DO NOTHING`, zone)
	return err
}

// SetZskManualRolloverRequest stamps a manual ZSK-rollover request. Mirrors
// the KSK SetManualRolloverRequest, on ZskRolloverState. A repeat while a
// request is pending keeps that request's requested_at: the request is the
// same one, and it is cleared when the roll commits.
func SetZskManualRolloverRequest(kdb *tdns.KeyDB, zone string, requestedAt, earliest time.Time) error {
	if zd, owned := tdns.ZoneOwnedByName(zone); owned {
		return tdns.OwnedRefusal(zd, "asap")
	}
	if err := EnsureZskRolloverRow(kdb, zone); err != nil {
		return err
	}
	_, err := kdb.DB.Exec(`UPDATE ZskRolloverState
SET manual_rollover_requested_at = COALESCE(manual_rollover_requested_at, ?),
    manual_rollover_earliest = ?
WHERE zone = ?`,
		requestedAt.UTC().Format(time.RFC3339),
		earliest.UTC().Format(time.RFC3339),
		zone)
	return err
}

// ClearZskManualRolloverRequest nulls the manual-request columns. Called by
// `cancel --zsk` and after a manual ZSK roll commits.
func ClearZskManualRolloverRequest(kdb *tdns.KeyDB, zone string) error {
	if zd, owned := tdns.ZoneOwnedByName(zone); owned {
		return tdns.OwnedRefusal(zd, "cancel")
	}
	_, err := kdb.DB.Exec(`UPDATE ZskRolloverState
SET manual_rollover_requested_at = NULL,
    manual_rollover_earliest = NULL
WHERE zone = ?`, zone)
	return err
}

// LoadZskManualRollover returns the pending manual ZSK-rollover request for a
// zone (zero value when none / no row).
func LoadZskManualRollover(kdb *tdns.KeyDB, zone string) (ZskManualRollover, error) {
	zone = strings.TrimSpace(zone)
	var requestedAt, earliest sql.NullString
	err := kdb.DB.QueryRow(
		`SELECT manual_rollover_requested_at, manual_rollover_earliest FROM ZskRolloverState WHERE zone = ?`,
		zone).Scan(&requestedAt, &earliest)
	if err == sql.ErrNoRows {
		return ZskManualRollover{}, nil
	}
	if err != nil {
		return ZskManualRollover{}, err
	}
	out := ZskManualRollover{}
	if requestedAt.Valid {
		out.RequestedAt = requestedAt.String
	}
	if earliest.Valid {
		out.Earliest = earliest.String
	}
	return out, nil
}

// hasStandbyZSK reports whether the zone has a standby ZSK: one a roll can
// promote now.
func hasStandbyZSK(kdb *tdns.KeyDB, zone string) (bool, error) {
	standby, err := tdns.GetDnssecKeysByState(kdb, zone, tdns.DnskeyStateStandby)
	if err != nil {
		return false, err
	}
	for i := range standby {
		if standby[i].Flags == 256 {
			return true, nil
		}
	}
	return false, nil
}

// ZskAlgRollState describes an in-flight relaxed-mode ZSK algorithm rollover.
// FromAlg is an old algorithm still present in the pipeline; ToAlg is the
// target (effective-policy) ZSK algorithm. Done/Total give a coarse progress
// count for the operator (promotions of target-alg keys / total live ZSK
// pipeline members of any algorithm).
type ZskAlgRollState struct {
	InFlight bool
	// FromAlg is the source algorithm named in operator-facing text. With
	// more than one non-target algorithm present (FromAlgs) it is the one
	// with the most keys, lowest codepoint on a tie -- deterministic, unlike
	// the first-seen pick it replaces.
	FromAlg  uint8
	FromAlgs []uint8
	ToAlg    uint8
	Done     int
	Total    int
}

// AlgRollState is the role-generic answer to "is an algorithm rollover
// toward ToAlg in flight for this role". Both role wrappers derive from it.
type AlgRollState struct {
	InFlight bool
	Role     string // "KSK" | "ZSK"
	// FromAlgs is the set of non-target algorithms present among the
	// role's live keys, most-populated first with the lowest codepoint as
	// the tie-break; for a KSK roll the persisted marker is always first.
	// Normally one element; more than one means an earlier transition
	// never finished draining.
	FromAlgs []uint8
	ToAlg    uint8
	Done     int // live keys already on ToAlg
	Total    int // live keys of the role
}

// FromAlg returns the algorithm operator-facing text should name as the
// source: the most-populated non-target algorithm, lowest codepoint on a
// tie; 0 when nothing is in flight.
func (st AlgRollState) FromAlg() uint8 {
	if !st.InFlight || len(st.FromAlgs) == 0 {
		return 0
	}
	return st.FromAlgs[0]
}

// zskAlgRollLiveStates are the ZSK key states that count as "live" for the
// in-flight predicate: standby / active / retired. A published ZSK has not
// yet propagated and a removed one is terminal; neither says anything
// about which algorithm the zone is signing under.
var zskAlgRollLiveStates = []string{tdns.DnskeyStateStandby, tdns.DnskeyStateActive, tdns.DnskeyStateRetired}

// kskAlgRollLiveStates are the KSK states that count as live: everything
// non-terminal. A created or ds-published KSK of a wrong algorithm is a
// pipeline member the engine still has to deal with, so it keeps the roll
// "in flight" for the re-entrancy guard and for status.
var kskAlgRollLiveStates = []string{
	tdns.DnskeyStateCreated, tdns.DnskeyStateDsPublished, tdns.DnskeyStatePublished,
	tdns.DnskeyStateStandby, tdns.DnskeyStateActive, tdns.DnskeyStateRetired,
}

// algRollInFlight is the shared core of zskAlgRollInFlight and
// kskAlgRollInFlight: over the zone's keys of one role (sep selects the
// SEP bit) in the given states, count those on targetAlg and collect the
// set of other algorithms present. Any other algorithm present means a
// transition toward targetAlg is in flight -- the fuller drain-window
// predicate (§8.3), which stays true after the new-algorithm key is
// active while an old-algorithm key is still draining.
func algRollInFlight(kdb *tdns.KeyDB, zone string, sep bool, targetAlg uint8, states []string) (AlgRollState, error) {
	zone = dns.Fqdn(zone)
	role := "ZSK"
	if sep {
		role = "KSK"
	}
	out := AlgRollState{Role: role, ToAlg: targetAlg}
	counts := map[uint8]int{}
	for _, state := range states {
		keys, err := tdns.GetDnssecKeysByState(kdb, zone, state)
		if err != nil {
			return out, fmt.Errorf("algRollInFlight: list %s keys for zone %s: %w", state, zone, err)
		}
		for _, k := range keys {
			if (k.Flags&dns.SEP != 0) != sep {
				continue
			}
			out.Total++
			if k.Algorithm == targetAlg {
				out.Done++
				continue
			}
			counts[k.Algorithm]++
		}
	}
	if len(counts) == 0 {
		return out, nil
	}
	out.InFlight = true
	for alg := range counts {
		out.FromAlgs = append(out.FromAlgs, alg)
	}
	sort.Slice(out.FromAlgs, func(i, j int) bool {
		ci, cj := counts[out.FromAlgs[i]], counts[out.FromAlgs[j]]
		if ci != cj {
			return ci > cj
		}
		return out.FromAlgs[i] < out.FromAlgs[j]
	})
	return out, nil
}

// zskAlgRollInFlight reports whether a ZSK algorithm rollover toward targetZSKAlg
// is in flight for a zone, using the FULLER drain-window predicate (the spec's
// re-entrancy / status notion of "in progress", §8.3): a ZSK of an algorithm
// other than targetZSKAlg present in any of standby / active / retired. This is
// stricter than "active ZSK alg ≠ policy alg" (D4) — it stays true through the
// drain window, after the new-alg key has been promoted to active while an
// old-alg ZSK is still retired/draining. Both the change-policy re-entrancy
// guard and the status display derive "in flight" from this one function.
func zskAlgRollInFlight(kdb *tdns.KeyDB, zone string, targetZSKAlg uint8) (ZskAlgRollState, error) {
	st, err := algRollInFlight(kdb, zone, false, targetZSKAlg, zskAlgRollLiveStates)
	if err != nil {
		return ZskAlgRollState{}, err
	}
	out := ZskAlgRollState{
		InFlight: st.InFlight,
		FromAlgs: st.FromAlgs,
		Done:     st.Done,
		Total:    st.Total,
	}
	if st.InFlight {
		out.FromAlg = st.FromAlg()
		out.ToAlg = targetZSKAlg
	}
	return out, nil
}

// kskAlgRollInFlight is the KSK twin of zskAlgRollInFlight: a SEP key of an
// algorithm other than targetKSKAlg in any non-terminal state. Because the
// KSK algorithm rollover keeps the old-algorithm head ACTIVE through its
// drain (plan A2), the active state alone carries the whole roll; the other
// states cover the window between a policy bind and the engine's spawn.
//
// The persisted roll marker (alg_roll_from_alg on RolloverZoneState) is
// OR-ed in: it is authoritative from spawn to completion, including any
// instant where the key shape alone would read as settled.
func kskAlgRollInFlight(kdb *tdns.KeyDB, zone string, targetKSKAlg uint8) (AlgRollState, error) {
	st, err := algRollInFlight(kdb, zone, true, targetKSKAlg, kskAlgRollLiveStates)
	if err != nil {
		return st, err
	}
	roll, err := LoadKskAlgRollState(kdb, zone)
	if err != nil {
		return st, fmt.Errorf("kskAlgRollInFlight: load roll state for zone %s: %w", zone, err)
	}
	if roll == nil {
		return st, nil
	}
	st.InFlight = true
	// The marker is authoritative, so it is the head FromAlg() returns --
	// also when the key shape already lists it behind a more populated
	// leftover algorithm.
	ordered := make([]uint8, 0, len(st.FromAlgs)+1)
	ordered = append(ordered, roll.FromAlg)
	for _, a := range st.FromAlgs {
		if a != roll.FromAlg {
			ordered = append(ordered, a)
		}
	}
	st.FromAlgs = ordered
	return st, nil
}

// ComputeZskRolloverWhen answers "when will / could the ZSK roll" — the ZSK
// analog of ComputeRolloverWhen (KSK). A ZSK roll has NO parent-DS dimension,
// so there are no propagation gates: the only precondition is that a standby
// ZSK exists to promote. The schedule is therefore simple:
//
//   - next scheduled = active ZSK's active_at + ZSK.Lifetime (the
//     lifetime-driven cadence). Absent when ZSK.Lifetime == 0 (never) or no
//     active ZSK / no active_at.
//   - earliest possible = now when a standby ZSK is ready (a roll can fire on
//     the next tick), or the pending manual-asap earliest if later. When no
//     standby exists the roll is blocked until one reaches standby — reported
//     via Status="waiting-for-standby" with no Earliest.
//
// Soft conditions are surfaced via Note (200-style), mirroring the KSK path.
func ComputeZskRolloverWhen(kdb *tdns.KeyDB, zone string, pol *tdns.DnssecPolicy, now time.Time) (*RolloverWhenResponse, error) {
	zone = dns.Fqdn(strings.TrimSpace(zone))
	if zone == "." || zone == "" {
		return nil, fmt.Errorf("ComputeZskRolloverWhen: empty zone")
	}
	out := &RolloverWhenResponse{
		Zone:        zone,
		Role:        "ZSK",
		CurrentTime: now.UTC().Format(time.RFC3339),
	}
	if pol == nil {
		out.Note = "zone has no DNSSEC policy"
		return out, nil
	}
	if pol.Mode != tdns.DnssecPolicyModeKSKZSK {
		out.Note = "zone is not in ksk-zsk mode; no separate ZSK rollover"
		return out, nil
	}

	activeKeys, err := tdns.GetDnssecKeysByState(kdb, zone, tdns.DnskeyStateActive)
	if err != nil {
		return nil, fmt.Errorf("ComputeZskRolloverWhen: list active keys: %w", err)
	}
	var activeZSK *tdns.DnssecKeyWithTimestamps
	for i := range activeKeys {
		if activeKeys[i].Flags == 256 {
			activeZSK = &activeKeys[i]
			break
		}
	}
	if activeZSK == nil {
		out.Note = "no active ZSK"
		return out, nil
	}
	out.FromKeyID = activeZSK.KeyTag

	// Standby readiness: a ZSK roll cannot fire without one to promote.
	standbyKeys, err := tdns.GetDnssecKeysByState(kdb, zone, tdns.DnskeyStateStandby)
	if err != nil {
		return nil, fmt.Errorf("ComputeZskRolloverWhen: list standby keys: %w", err)
	}
	var standbyZSK *tdns.DnssecKeyWithTimestamps
	for i := range standbyKeys {
		if standbyKeys[i].Flags == 256 {
			// GetDnssecKeysByState is ordered published_at ASC, so the first
			// is the oldest — the FIFO next-to-promote.
			standbyZSK = &standbyKeys[i]
			break
		}
	}
	if standbyZSK != nil {
		out.ToKeyID = standbyZSK.KeyTag
	}

	// Next scheduled = active_at + ZSK.Lifetime.
	//
	// The SAME predicate the engine rolls on. `Lifetime > 0` is true for
	// `forever`, which the engine explicitly refuses to schedule, so this
	// reported a date that would never arrive -- an operator watching
	// NextScheduled would wait for a rollover nothing was ever going to
	// perform.
	if tdns.LifetimeSchedulesRoll(pol.ZSK.Lifetime) && activeZSK.ActiveAt != nil {
		out.NextScheduled = activeZSK.ActiveAt.Add(time.Duration(pol.ZSK.Lifetime) * time.Second).UTC().Format(time.RFC3339)
	} else if pol.ZSK.Lifetime == 0 {
		out.Note = "ZSK.Lifetime is 0 (no scheduled ZSK rollover); roll manually with \"asap --zsk\""
	} else if pol.ZSK.Lifetime == tdns.ForeverLifetimeSecs {
		out.Note = "ZSK.Lifetime is forever (no scheduled ZSK rollover); roll manually with \"asap --zsk\""
	}

	// Earliest possible. No parent gates — bounded only by standby readiness
	// and any pending manual-asap earliest.
	if standbyZSK == nil {
		out.Status = "waiting-for-standby"
		out.Note = "no standby ZSK available; a roll waits until one reaches standby"
		return out, nil
	}
	out.Status = "ready"
	earliest := now
	// A pending manual asap with a future earliest pushes the soonest roll out
	// to that time. A DB / parse failure here falls back to `earliest = now`
	// (safe: the worker re-evaluates the manual request before it actually
	// rolls — this is an observational read, so we log and continue rather than
	// fail the whole "when" response).
	if m, err := LoadZskManualRollover(kdb, zone); err != nil {
		lgSigner.Warn("ComputeZskRolloverWhen: LoadZskManualRollover failed; ignoring manual earliest", "zone", zone, "err", err)
	} else if m.Earliest != "" {
		if t, perr := time.Parse(time.RFC3339, m.Earliest); perr != nil {
			lgSigner.Warn("ComputeZskRolloverWhen: invalid manual_rollover_earliest; ignoring", "zone", zone, "value", m.Earliest, "err", perr)
		} else if t.After(earliest) {
			earliest = t
		}
	}
	out.EarliestPossible = earliest.UTC().Format(time.RFC3339)
	return out, nil
}

// zskRemovalMargin is the hold time before a retired ZSK may be removed:
// propagationDelay + max observed signing TTL (sum, not max).
func zskRemovalMargin(propagationDelay time.Duration, maxObservedTTL uint32) time.Duration {
	margin := propagationDelay
	if maxObservedTTL > 0 {
		margin += time.Duration(maxObservedTTL) * time.Second
	}
	return margin
}

// rolloverZsksForAllZones runs automated ZSK rollover for every eligible zone.
// Invoked from KeyStateWorker after published→standby and before retired→removed.
func rolloverZsksForAllZones(ctx context.Context, conf *tdns.Config, kdb *tdns.KeyDB, propagationDelay time.Duration, now time.Time) {
	for _, zd := range tdns.Zones.Items() {
		if ctx.Err() != nil {
			return
		}
		if !zd.SignsHere() {
			continue
		}
		if zd.Option(tdns.OptMultiProvider) {
			continue
		}
		pol := zd.DnssecPolicy
		if pol == nil || pol.Mode != tdns.DnssecPolicyModeKSKZSK || pol.ZSK.Lifetime == 0 {
			continue
		}
		if err := rolloverZskForZone(ctx, conf, kdb, zd, propagationDelay, now); err != nil {
			lgSigner.Error("zsk rollover: tick error", "zone", zd.ZoneName, "err", err)
		}
	}
}

func rolloverZskForZone(ctx context.Context, conf *tdns.Config, kdb *tdns.KeyDB, zd *tdns.ZoneData, propagationDelay time.Duration, now time.Time) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	pol := zd.DnssecPolicy
	zone := dns.Fqdn(zd.ZoneName)

	release, err := defaultAcquireRolloverLock(zone)
	if err != nil {
		lgSigner.Debug("zsk rollover: lock acquisition skipped", "zone", zone, "err", err)
		return nil
	}
	defer release()

	activeKeys, err := tdns.GetDnssecKeysByState(kdb, zone, tdns.DnskeyStateActive)
	if err != nil {
		return fmt.Errorf("list active keys: %w", err)
	}
	var activeZSK *tdns.DnssecKeyWithTimestamps
	for i := range activeKeys {
		if activeKeys[i].Flags == 256 {
			activeZSK = &activeKeys[i]
			break
		}
	}
	if activeZSK == nil {
		return nil
	}

	// Self-heal a missing active_at / active_seq so the roll is decidable
	// and the operator-facing counter has a value. Re-read the active ZSK
	// afterward if anything was stamped.
	if activeZSK.ActiveAt == nil || activeZSK.ActiveSeq == nil {
		healZskActiveAt(kdb, zone, activeZSK)
		// Metadata-only heal (active_at / active_seq); active key set unchanged —
		// no signing-keys snapshot republish.
		activeKeys, err = tdns.GetDnssecKeysByState(kdb, zone, tdns.DnskeyStateActive)
		if err != nil {
			return fmt.Errorf("re-list active keys after heal: %w", err)
		}
		activeZSK = nil
		for i := range activeKeys {
			if activeKeys[i].Flags == 256 {
				activeZSK = &activeKeys[i]
				break
			}
		}
		if activeZSK == nil {
			return nil
		}
	}

	manual, err := LoadZskManualRollover(kdb, zone)
	if err != nil {
		return fmt.Errorf("load manual zsk request: %w", err)
	}

	due, isManual := zskRollDue(now, activeZSK.ActiveAt, pol.ZSK.Lifetime, manual.Earliest)
	if !due {
		return nil
	}

	standbyKeys, err := tdns.GetDnssecKeysByState(kdb, zone, tdns.DnskeyStateStandby)
	if err != nil {
		return fmt.Errorf("list standby keys: %w", err)
	}
	haveStandby := false
	for i := range standbyKeys {
		if standbyKeys[i].Flags == 256 {
			haveStandby = true
			break
		}
	}
	if !haveStandby {
		// Roll is due but no standby yet. Do NOT clear a manual request
		// here — it must persist until the roll actually commits, so the
		// trigger fires when a standby appears (e.g. a fresh key still
		// propagating). Just wait for the next tick.
		//
		// Whether that is worth an operator's attention depends on WHY there is
		// no standby, and the two cases are indistinguishable from here without
		// the check below. A key the key-state worker has already generated
		// sits in `published` until it has propagated long enough to be
		// promoted, and during that window this is the system working -- but it
		// logged at Warn on every tick for the whole propagation delay, per
		// zone, which reads as a stuck rollover and was reported as one (#567).
		// An empty pipeline is the case actually worth reporting.
		published, perr := tdns.GetDnssecKeysByState(kdb, zone, tdns.DnskeyStatePublished)
		if perr != nil {
			// Unknown is not empty. Falling through left inFlight false, and
			// the line below then stated as fact that no replacement ZSK
			// exists -- an operator paging on "no standby ZSK available" would
			// be chasing a key that may well be propagating normally, when what
			// actually failed was the keystore lookup.
			lgSigner.Warn("zsk rollover: roll is due, but the keystore lookup failed so"+
				" whether a replacement ZSK is propagating is unknown",
				"zone", zone, "active_keyid", activeZSK.KeyTag, "err", perr)
			return nil
		}
		inFlight := false
		for i := range published {
			if published[i].Flags == 256 {
				inFlight = true
				break
			}
		}

		// The lifetime and the elapsed time say WHY the roll is due, which is
		// the question anyone reading this line asks next.
		args := []any{"zone", zone, "active_keyid", activeZSK.KeyTag, "manual", isManual,
			"zsk_lifetime", tdns.RenderLifetime(pol.ZSK.Lifetime)}
		if activeZSK.ActiveAt != nil {
			args = append(args, "active_for", now.Sub(*activeZSK.ActiveAt).Truncate(time.Second).String())
		}
		if inFlight {
			lgSigner.Debug("zsk rollover: roll due; the replacement ZSK is still propagating", args...)
		} else {
			lgSigner.Warn("zsk rollover: roll due but no standby ZSK available", args...)
		}
		return nil
	}

	oldActive, newActive, err := kdb.RolloverKey(zone, "ZSK", nil)
	if err != nil {
		return fmt.Errorf("RolloverKey: %w", err)
	}
	// Clear the manual request only after the roll has committed (mirrors
	// the KSK path: clear on fire, not on the no-standby no-op above).
	if isManual {
		if cerr := ClearZskManualRolloverRequest(kdb, zone); cerr != nil {
			lgSigner.Warn("zsk rollover: clear manual request failed", "zone", zone, "err", cerr)
		}
	}
	lgSigner.Info("zsk rollover: completed", "zone", zone, "old_active", oldActive, "new_active", newActive, "manual", isManual)
	tdns.TriggerResign(conf, zd.ZoneName)
	return nil
}
