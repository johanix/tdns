/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package keylifecycle

import (
	"context"
	"fmt"
	"strings"
	"time"

	tdns "github.com/johanix/tdns/v2"

	"github.com/miekg/dns"
)

// tdnsKeyLifecycle is tdns's own key lifecycle behind KeyLifecycle: the key
// state worker and the rollover engine.
type tdnsKeyLifecycle struct{}

func (tdnsKeyLifecycle) Run(ctx context.Context, conf *tdns.Config) error {
	return KeyStateWorker(ctx, conf)
}

func (tdnsKeyLifecycle) HoldZone(zone string) func() {
	m := AcquireRolloverLock(zone)
	m.Lock()
	return m.Unlock
}

func (tdnsKeyLifecycle) PolicyChangeWait(kdb *tdns.KeyDB, zd *tdns.ZoneData, from, to *tdns.DnssecPolicy, source tdns.PolicyApplySource) (string, string, error) {
	if source == tdns.PolicyApplySourceConfig {
		return configPolicyChangeWait(kdb, zd, from)
	}
	return commandPolicyChangeWait(kdb, zd, from, to)
}

// commandPolicyChangeWait is the rollover engine's gate on change-policy.
//
// KSK-only algorithm change: bound by the command, carried by the
// auto-rollover engine (double-signature ordering, whatever rollover.method
// says); the engine's next tick spawns the roll. Gates, in order: no KSK
// rollover of any kind may be in flight (K-3, both the DS dance and the
// drain); no ZSK algorithm roll may be draining (D-11, the shared check
// below); and the zone must not carry an engine-blocking error.
//
// The engine's first DS publication to a parent that holds no DS is not "in
// flight" in that sense (firstDSPublicationWithoutParentDS): it never ends on
// its own, and nothing at the parent depends on it, so it does not block. The
// roll it gives way to is recorded as insecure (kskAlgRollStartsInsecure),
// which the note tells the operator.
func commandPolicyChangeWait(kdb *tdns.KeyDB, zd *tdns.ZoneData, from, to *tdns.DnssecPolicy) (wait, note string, err error) {
	var curKSKAlg, curZSKAlg uint8
	if from != nil {
		curKSKAlg, curZSKAlg = from.KSKAlgorithm, from.ZSKAlgorithm
	}
	kskChanged := curKSKAlg != to.KSKAlgorithm
	zskChanged := curZSKAlg != to.ZSKAlgorithm

	if kskChanged {
		row, err := LoadRolloverZoneRow(kdb, zd.ZoneName)
		if err != nil {
			return "", "", fmt.Errorf("reading rollover state for zone %s: %w", zd.ZoneName, err)
		}
		if block := kskRolloverPolicyChangeBlock(zd.ZoneName, row); block != "" {
			return "cannot change the KSK algorithm yet: " + block, "", nil
		}
		if kskAlgRollStartsInsecure(row) {
			note = fmt.Sprintf("The parent held no DS for zone %s at the engine's last poll (%s), so the roll will not wait for the parent: the new KSK's DS is still requested, a poll that still shows no DS ends the parent step, and the %s KSK is removed after propagation-delay plus the DNSKEY/RRSIG TTL drain. Should the parent be seen holding a DS meanwhile, the roll continues as an ordinary one. Afterwards the first DS publication resumes for the %s KSK.\n",
				zd.ZoneName, strings.TrimSpace(row.LastDsObservedAt.String),
				dns.AlgorithmToString[curKSKAlg], dns.AlgorithmToString[to.KSKAlgorithm])
		}
		if st, err := kskAlgRollInFlight(kdb, zd.ZoneName, curKSKAlg); err != nil {
			return "", "", fmt.Errorf("checking in-flight KSK algorithm roll for zone %s: %w", zd.ZoneName, err)
		} else if st.InFlight {
			return fmt.Sprintf("a KSK algorithm rollover is already in progress for zone %s (%s→%s); let it finish and then change policy again, or cancel it before the parent has confirmed the DS with \"auto-rollover cancel -z %s --ksk --alg-roll\"",
				zd.ZoneName, dns.AlgorithmToString[st.FromAlg()], dns.AlgorithmToString[st.ToAlg], zd.ZoneName), "", nil
		}
		if zd.HasAutoRolloverImpactingError() {
			errs, _ := collectRolloverGatingErrorMessages(zd.ZoneName)
			return fmt.Sprintf("the auto-rollover engine is blocked for zone %s and cannot carry a KSK algorithm change: %s",
				zd.ZoneName, strings.Join(errs, "; ")), "", nil
		}
	}

	// Re-entrancy: refuse if a ZSK alg roll is already in flight. "In flight" is
	// measured against the zone's CURRENTLY-BOUND ZSK algorithm (curZSKAlg), NOT
	// the incoming target: before any roll, every ZSK is on the bound algorithm,
	// so there is nothing in flight and this first change-policy proceeds. A
	// genuine mid-roll has ZSKs of an algorithm other than the bound policy's
	// (standby/active/retired) — that is what we refuse a second change-policy
	// on. This also catches the back-to-original sub-case: mid fastroll→mayo1
	// (bound=mayo1) the still-draining old ED25519 ZSKs are ≠ the bound MAYO1, so
	// a change-policy back to ED25519 is correctly refused while they drain.
	if inflight, err := zskAlgRollInFlight(kdb, zd.ZoneName, curZSKAlg); err != nil {
		return "", "", fmt.Errorf("checking in-flight roll for zone %s: %w", zd.ZoneName, err)
	} else if inflight.InFlight {
		return fmt.Sprintf("a ZSK algorithm rollover is already in progress for zone %s (%s→%s); wait for it to complete, or cancel it with \"auto-rollover cancel -z %s --zsk\" before changing course",
			zd.ZoneName, dns.AlgorithmToString[inflight.FromAlg], dns.AlgorithmToString[inflight.ToAlg], zd.ZoneName), "", nil
	}

	// One role at a time, the other way round (D-11): a ZSK algorithm change
	// while a KSK algorithm rollover is draining is refused.
	if zskChanged {
		if st, err := kskAlgRollInFlight(kdb, zd.ZoneName, curKSKAlg); err != nil {
			return "", "", fmt.Errorf("checking in-flight KSK algorithm roll for zone %s: %w", zd.ZoneName, err)
		} else if st.InFlight {
			return fmt.Sprintf("a KSK algorithm rollover is in progress for zone %s (%s→%s); roll one role at a time -- wait for it to complete before changing the ZSK algorithm",
				zd.ZoneName, dns.AlgorithmToString[st.FromAlg()], dns.AlgorithmToString[st.ToAlg]), "", nil
		}
	}
	return "", note, nil
}

// configPolicyChangeWait is the rollover engine's gate on a policy change from
// config, which waits for any rollover in flight: the engine owns the keys of
// the role it rolls, and for a KSK the parent DS set, until the roll
// completes, and a config apply that rebinds mid-roll could only confuse it.
func configPolicyChangeWait(kdb *tdns.KeyDB, zd *tdns.ZoneData, applied *tdns.DnssecPolicy) (string, string, error) {
	// In-flight ZSK algorithm roll: do not clobber with config apply.
	st, err := zskAlgRollInFlight(kdb, zd.ZoneName, applied.ZSKAlgorithm)
	if err != nil {
		return "", "", fmt.Errorf("check ZSK algorithm rollover for zone %s: %w", zd.ZoneName, err)
	}
	if st.InFlight {
		return fmt.Sprintf("a ZSK algorithm rollover (%s→%s)", dns.AlgorithmToString[st.FromAlg], dns.AlgorithmToString[st.ToAlg]), "", nil
	}
	// In-flight KSK algorithm roll: likewise.
	kst, err := kskAlgRollInFlight(kdb, zd.ZoneName, applied.KSKAlgorithm)
	if err != nil {
		return "", "", fmt.Errorf("check KSK algorithm rollover for zone %s: %w", zd.ZoneName, err)
	}
	if kst.InFlight {
		return fmt.Sprintf("a KSK algorithm rollover (%s→%s)", dns.AlgorithmToString[kst.FromAlg()], dns.AlgorithmToString[kst.ToAlg]), "", nil
	}
	// ... and an ordinary KSK rollover owns the KSK and the parent DS set
	// just the same. The command path checks this (commandPolicyChangeWait);
	// the config path must not be the one that rebinds under it. The first DS
	// publication to a parent that holds no DS is not such a rollover and
	// does not hold the apply back (kskRolloverPolicyChangeBlock).
	row, err := LoadRolloverZoneRow(kdb, zd.ZoneName)
	if err != nil {
		return "", "", fmt.Errorf("check KSK rollover for zone %s: %w", zd.ZoneName, err)
	}
	return kskRolloverPolicyChangeBlock(zd.ZoneName, row), "", nil
}

func (tdnsKeyLifecycle) KSKRoll(kdb *tdns.KeyDB, zone string) (tdns.KSKRollInfo, error) {
	row, err := LoadRolloverZoneRow(kdb, zone)
	if err != nil || row == nil {
		return tdns.KSKRollInfo{}, err
	}
	out := tdns.KSKRollInfo{InProgress: row.RolloverInProgress}
	algRoll, err := kskAlgRollFromRow(row)
	if err != nil {
		return tdns.KSKRollInfo{}, err
	}
	if algRoll != nil {
		out.AlgFrom, out.AlgOldHead = algRoll.FromAlg, algRoll.OldHeadKeyID
	}
	return out, nil
}

func (tdnsKeyLifecycle) NextKSKRoll(kdb *tdns.KeyDB, zone string, pol *tdns.DnssecPolicy) (time.Time, bool, error) {
	return nextKSKRoll(kdb, zone, pol)
}

// nextKSKRoll returns the time of the next scheduled KSK rollover for the
// zone. Returns ok=false when clamping should be inactive (no policy, no
// active KSK, mid-rollover, or KSK.Lifetime == 0).
//
// Same source-of-truth as rolloverDue and ComputeEarliestRollover.
func nextKSKRoll(kdb *tdns.KeyDB, zone string, pol *tdns.DnssecPolicy) (time.Time, bool, error) {
	if pol == nil || pol.Rollover.Method == tdns.RolloverMethodNone {
		return time.Time{}, false, nil
	}
	row, err := LoadRolloverZoneRow(kdb, zone)
	if err != nil {
		return time.Time{}, false, err
	}
	if row != nil && row.RolloverInProgress {
		// Mid-rollover: clamp inactive.
		return time.Time{}, false, nil
	}

	// Manual-ASAP takes precedence (operator action honored).
	if row != nil && row.ManualRolloverEarliest.Valid {
		s := strings.TrimSpace(row.ManualRolloverEarliest.String)
		if s != "" {
			if t, e := time.Parse(time.RFC3339, s); e == nil {
				return t, true, nil
			}
		}
	}

	// Scheduled. An unset lifetime, and "forever", both mean never expires.
	if !tdns.LifetimeSchedulesRoll(pol.KSK.Lifetime) {
		return time.Time{}, false, nil
	}
	active, err := tdns.GetDnssecKeysByState(kdb, zone, tdns.DnskeyStateActive)
	if err != nil {
		return time.Time{}, false, err
	}
	var activeKid uint16
	for i := range active {
		if active[i].Flags&dns.SEP != 0 {
			activeKid = active[i].KeyTag
			break
		}
	}
	if activeKid == 0 {
		return time.Time{}, false, nil
	}
	at, err := RolloverKeyActiveAt(kdb, zone, activeKid)
	if err != nil {
		return time.Time{}, false, err
	}
	if at == nil {
		return time.Time{}, false, nil
	}
	return at.Add(time.Duration(pol.KSK.Lifetime) * time.Second), true, nil
}

// OwnsDS reports whether the rollover engine currently owns this zone's DS
// RRset, in which case the delegation-sync comparison must not touch it.
//
// The test is the rollover PHASE, not the RolloverInProgress flag. The flag is
// set only by AtomicRollover, which is one of two ways the engine comes to push
// a DS. The other is the idle branch's steady-state pipeline maintenance: when
// the target DS set differs from what has been submitted it arms
// pending-parent-push directly, and pushes on the next tick, with the flag
// never set at all. Gating on the flag alone therefore left open exactly the
// window this check exists to close -- the engine sends a DS for a key that is
// still `created`, the comparison derives the child's set from keys that
// warrant one, does not find it, and reports the just-sent DS for removal.
//
// Any phase other than idle means the engine has DS work in hand:
// pending-child-publish and pending-child-withdraw bracket the push,
// pending-parent-push and pending-parent-observe are the push and its
// confirmation, and parent-push-softfail is a push being retried. The flag is
// still consulted as well, so a zone mid-swap is covered even if its phase is
// momentarily idle.
//
// An absent row, an empty phase or an unreadable keystore all mean "not
// rolling". That matches every other reader of this state, and the failure it
// risks is the behaviour that exists today, whereas guessing "rolling" would
// silently freeze DS synchronisation for a zone that is not rolling at all.
//
// Suppression is logged each time: a rollover that dies without returning the
// zone to idle would otherwise stop DS synchronisation indefinitely with
// nothing said about why.
func (tdnsKeyLifecycle) OwnsDS(zd *tdns.ZoneData) bool {
	if zd == nil || zd.KeyDB == nil {
		return false
	}
	row, err := LoadRolloverZoneRow(zd.KeyDB, zd.ZoneName)
	if err != nil {
		lgDns.Warn("AnalyseZoneDelegation: could not read rollover state; treating the zone as not rolling",
			"zone", zd.ZoneName, "err", err)
		return false
	}
	if row == nil {
		return false
	}
	phaseBusy := row.RolloverPhase != "" && row.RolloverPhase != rolloverPhaseIdle
	if !row.RolloverInProgress && !phaseBusy {
		return false
	}
	lgDns.Info("AnalyseZoneDelegation: rollover engine owns the DS RRset for this zone; leaving it alone",
		"zone", zd.ZoneName, "phase", row.RolloverPhase, "in_progress", row.RolloverInProgress)
	return true
}

func (tdnsKeyLifecycle) KSKBootstrapped(kdb *tdns.KeyDB, zone string, keyid uint16, pol *tdns.DnssecPolicy) error {
	return RegisterBootstrapActiveKSK(kdb, zone, keyid, pol.Rollover.Method, pol.KSKAlgorithm)
}

// ZSKActivatedTx stamps the ZSK active_seq counter (operator-facing "n-th
// active ZSK") in the same transaction as active_at, so a roll visibly
// increments it. KSK active_seq lives in RolloverKeyState (stamped by
// AtomicRollover).
func (tdnsKeyLifecycle) ZSKActivatedTx(tx *tdns.Tx, zone string, keyid uint16) error {
	seq, err := nextZskActiveSeqTx(tx, zone)
	if err != nil {
		return fmt.Errorf("zsk active_seq: %w", err)
	}
	if err := setZskActiveSeqTx(tx, zone, keyid, seq); err != nil {
		return fmt.Errorf("stamp zsk active_seq: %w", err)
	}
	return nil
}

// ZoneLoaded validates the rollover policy, which requires loaded zone data,
// and starts observing the parent's DS TTL. It runs on the first load only:
// the ObserveParentDSTTL goroutine is long-running and re-spawning it on
// reload would leak. ctx is the zone parse's, so that the goroutine cancels
// on daemon shutdown.
func (tdnsKeyLifecycle) ZoneLoaded(ctx context.Context, zd *tdns.ZoneData) {
	if zd.DnssecPolicy == nil || zd.DnssecPolicy.Rollover.Method == tdns.RolloverMethodNone {
		return
	}
	EvaluateRolloverPolicyInvariants(zd, zd.DnssecPolicy)
	go ObserveParentDSTTL(ctx, zd, zd.DnssecPolicy)
}

func (tdnsKeyLifecycle) KeyIndexes(kdb *tdns.KeyDB, zone string) (map[uint16]int, error) {
	return rolloverKeyIndexes(kdb, zone)
}

// rolloverKeyIndexes is the rollover_index of each of the zone's keys that
// has a RolloverKeyState row.
func rolloverKeyIndexes(kdb *tdns.KeyDB, zone string) (map[uint16]int, error) {
	rows, err := kdb.Query(`SELECT keyid, rollover_index FROM RolloverKeyState WHERE zone = ?`, dns.Fqdn(zone))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[uint16]int)
	for rows.Next() {
		var keyid, idx int
		if err := rows.Scan(&keyid, &idx); err != nil {
			return nil, err
		}
		out[uint16(keyid)] = idx
	}
	return out, rows.Err()
}

func (tdnsKeyLifecycle) CDSPublished(kdb *tdns.KeyDB, zone string, low, high int, known bool) error {
	if known {
		return setPublishedCdsRange(kdb, zone, low, high)
	}
	return clearPublishedCdsRange(kdb, zone)
}

func (tdnsKeyLifecycle) ReleaseCDS(ctx context.Context, zd *tdns.ZoneData, kdb *tdns.KeyDB) error {
	return releaseRolloverCDS(ctx, kdb, zd)
}

// DSSubmitted records which rollover index range the parent accepted, when
// the target's keys all have one; otherwise it clears a stale range from an
// earlier submission rather than leave columns describing an older one.
func (tdnsKeyLifecycle) DSSubmitted(kdb *tdns.KeyDB, zone string, low, high int, known bool) error {
	if known {
		if err := saveLastDSSubmittedRange(kdb, zone, low, high); err != nil {
			return fmt.Errorf("persist submitted range: %w", err)
		}
		return nil
	}
	if err := clearLastDSSubmittedRange(kdb, zone); err != nil {
		return fmt.Errorf("clear stale submitted range: %w", err)
	}
	return nil
}

func (tdnsKeyLifecycle) CDSNotified(kdb *tdns.KeyDB, zone string, keyids []uint16, at time.Time) error {
	return setCdsPublication(kdb, zone, keyids, at)
}

func (tdnsKeyLifecycle) ParentDsyncSeen(kdb *tdns.KeyDB, zone string, update, notify bool) error {
	return setParentDsyncAdvertised(kdb, zone, update, notify)
}
