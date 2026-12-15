package keylifecycle

import (
	"context"
	"database/sql"
	"fmt"
	"math/rand"
	"sort"
	"strings"
	"time"

	tdns "github.com/johanix/tdns/v2"

	"github.com/miekg/dns"
)

const (
	rolloverPhaseIdle                 = "idle"
	rolloverPhasePendingChildPublish  = "pending-child-publish"
	rolloverPhasePendingParentPush    = "pending-parent-push"
	rolloverPhasePendingParentObserve = "pending-parent-observe"
	rolloverPhasePushSoftfail         = "parent-push-softfail"
	rolloverPhasePendingChildWithdraw = "pending-child-withdraw"
)

// The two operations the tick performs towards the parent, as package
// variables so the engine tests can drive a full rollover sequence against a
// fake parent. Production never reassigns them. The push is a request to the
// delegation syncher, which does the sending; the engine waits for its answer.
var (
	queryParentAgentDS     = QueryParentAgentDS
	pushDSRRsetForRollover = requestDSSyncForRollover
)

// jitterUpTo returns a random duration in [-d, +d]. Used to spread
// next_push_at across zones sharing a parent so that a parent outage
// doesn't cause every child zone's softfail probe to fire on the same
// hour boundary.
func jitterUpTo(d time.Duration) time.Duration {
	if d <= 0 {
		return 0
	}
	return time.Duration(rand.Int63n(int64(2*d))) - d
}

// kskIndexPushNeeded answers "should we push a fresh DS UPDATE to the
// parent right now?" by comparing the engine-computed target DS index
// range to what the parent has actually published.
//
// The comparison is against LastConfirmed* (parent reality) rather
// than LastSubmitted* (our local "I tried"). The two diverge whenever
// a previous attempt got rcode NOERROR back but the DS never actually
// appeared on the parent — silent policy reject, broken update→publish
// pipeline at the parent, etc. Comparing against LastSubmitted* in
// that situation says "we already tried this, nothing to do" and the
// zone gets stuck. Comparing against LastConfirmed* says "the parent
// still doesn't have it, push again."
func kskIndexPushNeeded(row *RolloverZoneRow, low, high int, indexOK bool, haveDS bool) bool {
	if !haveDS {
		return false
	}
	if !indexOK {
		return false
	}
	if row == nil || !row.LastConfirmedLow.Valid || !row.LastConfirmedHigh.Valid {
		return true
	}
	return int(row.LastConfirmedLow.Int64) != low || int(row.LastConfirmedHigh.Int64) != high
}

// RolloverAutomatedTick runs one slice of automated KSK rollover for multi-ds (pipeline fill,
// DS push / observe phase machine). double-signature is not implemented yet.
//
// All dependencies are passed via RolloverEngineDeps so the engine has no
// implicit globals. The orchestrator (KeyStateWorker) iterates its zones,
// builds deps for each, and calls this. deps.PropagationDelay is the
// kasp.propagation-delay used by pending-child-publish.
func RolloverAutomatedTick(ctx context.Context, deps RolloverEngineDeps) error {
	if tdns.ZoneOwned(deps.Zone) {
		return nil // the owner runs the rollovers of this zone
	}
	zd := deps.Zone
	if zd == nil {
		return nil
	}
	pol := deps.Policy
	if pol == nil {
		return nil
	}
	if pol.Rollover.Method == tdns.RolloverMethodNone {
		return nil
	}
	// D-4: the KSK algorithm rollover takes the double-signature ordering
	// regardless of rollover.method, so a method: double-signature zone is
	// let in far enough to spawn and drive one. Its SAME-algorithm cadence
	// is still unimplemented (4E): outside an algorithm roll such a zone
	// does no pipeline-fill, no scheduled rollover, and returns below once
	// the row shows it idle.
	dsOnly := pol.Rollover.Method == tdns.RolloverMethodDoubleSignature

	// Refuse to advance keys when the zone has an auto-rollover-
	// impacting error: a hard policy violation (E5/E10) means rolling
	// would demonstrably break cache-flush invariants; a parent-DSYNC
	// blocker means no DS push is possible. Manual auto-rollover asap
	// has its own gate (refuses on Case 1 — no DS at parent — but
	// allows operator override otherwise).
	if zd.HasAutoRolloverImpactingError() {
		return nil
	}

	conf := deps.Conf
	kdb := deps.KDB
	imr := deps.Imr
	propagationDelay := deps.PropagationDelay
	now := time.Now()
	if deps.Now != nil {
		now = deps.Now()
	}

	zone := dns.Fqdn(zd.ZoneName)

	// Serialize against API mutating handlers (asap, cancel, reset,
	// unstick). Held for the duration of one tick's per-zone work so
	// a CLI-driven write cannot interleave with a phase advance.
	acquire := deps.AcquireLock
	if acquire == nil {
		acquire = defaultAcquireRolloverLock
	}
	release, err := acquire(zone)
	if err != nil {
		// Soft acquisition failure (e.g. tdns-mp's leader-aware
		// acquirer returning ErrNotLeader for a zone owned by
		// another provider). Skip this cycle without escalating.
		lgSigner.Debug("rollover: lock acquisition skipped", "zone", zone, "err", err)
		return nil
	}
	defer release()

	if err := EnsureRolloverZoneRow(kdb, zone); err != nil {
		return err
	}

	// Self-heal: if the zone's active SEP KSK was minted by
	// EnsureActiveDnssecKeys before RegisterBootstrapActiveKSK was wired
	// in (or before active_at existed in the schema), the
	// RolloverKeyState row may be missing or have no active_at. Without
	// active_at, rolloverDue and nextKSKRoll both fail. Stamp it now using
	// "first observation" semantics — not perfectly accurate (the key may
	// have been active for hours/days already) but recoverable: a
	// scheduled rollover from today is better than no rollover ever.
	healBootstrapActiveAt(kdb, zone, pol)

	// 4D K-step TTL clamp: detect step boundaries and bump SOA serial so
	// secondaries pull AXFR with the new clamp ceiling. No-op for zones
	// with clamping.enabled: false.
	tdns.KStepScheduler(zd, kdb, pol, now)

	row, err := LoadRolloverZoneRow(kdb, zone)
	if err != nil {
		return err
	}
	if row == nil {
		return nil
	}
	phase := row.RolloverPhase
	if phase == "" {
		phase = rolloverPhaseIdle
	}
	algRoll, err := kskAlgRollFromRow(row)
	if err != nil {
		return err
	}

	// KSK algorithm rollover (D-5): change-policy binds and gates; the
	// tick spawns. Detecting the mismatch here -- an active KSK whose
	// algorithm differs from the bound policy's, on an idle zone with
	// nothing in flight -- is crash-safe and idempotent: a bind that
	// failed half-way is simply re-detected next tick.
	//
	// A zone whose engine is only publishing its first DS to a parent that
	// holds none (firstDSPublicationWithoutParentDS) has nothing in flight
	// either, and never goes idle on its own: the spawn takes over from
	// that publication instead of waiting for it.
	firstDS := firstDSPublicationWithoutParentDS(row)
	if algRoll == nil && !row.RolloverInProgress && (phase == rolloverPhaseIdle || firstDS) {
		from, to, mismatch, blocked, err := kskAlgRollNeeded(kdb, zone, pol)
		if err != nil {
			lgSigner.Warn("rollover: KSK algorithm-roll check failed", "zone", zone, "err", err)
			// The mismatch state is unknown. Do nothing else this tick:
			// pipeline-fill would mint new-algorithm keys ahead of a
			// spawn that may still be needed.
			return nil
		} else if mismatch && blocked {
			// A bind the engine cannot carry yet. Do nothing else this
			// tick: pipeline-fill would mint new-algorithm keys ahead of
			// the spawn and the idle branch would push their DS.
			return nil
		} else if mismatch {
			// The CDS this engine published (its claim, last_published_cds_*)
			// is released BEFORE the spawn. The release re-derives the
			// claimed CDS from the target key set, and the spawn takes the
			// old head out of that set: released after it, the claimed range
			// would match nothing, the CDS for the old KSK would read as
			// someone else's, and the claim would be dropped with that CDS
			// left on the wire. Released first, it still matches and is
			// withdrawn -- the right outcome, since the zone no longer wants
			// the old KSK's DS -- and the roll's own push publishes the CDS
			// for the new KSK.
			//
			// A release that fails keeps its claim. Taking over from the
			// first DS publication, the spawn then waits: the roll it starts
			// does not wait for the parent, so the old KSK could be gone
			// while its CDS is still served, asking the parent for a DS that
			// would make the zone bogus. Nothing else happens this tick, as
			// after a failed spawn, and the next tick tries again. From
			// idle the spawn goes ahead: that roll waits for the parent to
			// serve only the new DS, and a NOTIFY push replaces the CDS
			// RRset whole.
			if row.LastPublishedCdsIndexLow.Valid && row.LastPublishedCdsIndexHigh.Valid {
				if err := tdns.ReleaseRolloverCDSClaim(ctx, zd, kdb); err != nil {
					if firstDS {
						lgSigner.Warn("rollover: not starting the KSK algorithm rollover yet; the first DS publication's CDS could not be withdrawn, will retry next tick",
							"zone", zone, "err", err)
						return nil
					}
					lgSigner.Warn("rollover: CDS release before the KSK algorithm rollover failed; the old CDS stays until the next publication replaces it",
						"zone", zone, "err", err)
				}
			}
			if _, err := SpawnKskAlgRollover(conf, kdb, zone, from, to); err != nil {
				lgSigner.Error("rollover: KSK algorithm rollover spawn failed; will retry next tick", "zone", zone, "err", err)
				return nil
			}
			row, err = LoadRolloverZoneRow(kdb, zone)
			if err != nil {
				return err
			}
			if row == nil {
				return nil
			}
			phase = row.RolloverPhase
			if algRoll, err = kskAlgRollFromRow(row); err != nil {
				return err
			}
		}
	}
	if dsOnly && algRoll == nil && phase == rolloverPhaseIdle {
		// Same-algorithm double-signature cadence: not built (4E).
		return nil
	}

	// Pipeline-fill: maintain num_ds DS records at the parent, plus one
	// 'created' key in flight (total cap num_ds + 1). The two checks gate
	// generation independently:
	//   - DS-at-parent below target?  (intent of pipeline-fill)
	//   - Total pipeline below cap?   (safety against unbounded growth
	//     when DS publication is stalled — every tick would otherwise
	//     create a new 'created' key that never advances)
	//
	// Circuit breaker: if total ever exceeds 2 * (num_ds + 1), refuse to
	// generate regardless of intent. The cap above prevents unbounded
	// growth on a single tick; this layer catches a future bug that bypasses
	// or weakens the cap. CRIT log so the operator sees it before the
	// next status query.
	//
	// Suspended for the duration of a KSK algorithm rollover (D-8): the
	// counters are algorithm-blind and would mint new-algorithm keys into
	// slots the frozen old FIFO used to hold. The fill resumes when the
	// roll completes and refills the new-algorithm FIFO to num_ds.
	num := pol.Rollover.NumDS
	maxPipeline := num + 1
	circuitBreakerCeiling := 2 * maxPipeline
	for algRoll == nil && !dsOnly {
		total, err := CountKskInPipeline(kdb, zone)
		if err != nil {
			return err
		}
		if total > circuitBreakerCeiling {
			lgSigner.Error("rollover: pipeline-fill circuit breaker tripped — total exceeds 2*(num_ds+1); refusing to generate; investigate stuck pipeline",
				"zone", zone, "total", total, "ceiling", circuitBreakerCeiling, "num_ds", num)
			break
		}
		if total >= maxPipeline {
			break
		}
		n, err := CountKskWithDSAtParent(kdb, zone)
		if err != nil {
			return err
		}
		// A key already created counts toward the target: its DS goes out
		// with the next push. Counting DS-at-parent alone minted one key
		// per pass until the cap, and the parent ended up with num_ds+1
		// DS records (tdns#609).
		if n >= num || total >= num {
			break
		}
		kid, _, err := GenerateKskRolloverCreated(kdb, zone, "key-state-worker", pol.KSKAlgorithm, pol.Rollover.Method)
		if err != nil {
			lgSigner.Error("rollover: pipeline KSK generation failed", "zone", zone, "err", err)
			break
		}
		lgSigner.Info("rollover: generated pipeline KSK", "zone", zone, "keyid", kid)
	}

	// CDS-publication observability: when the engine claims ownership
	// of an apex CDS RRset (last_published_cds_index_low/high non-NULL),
	// log whether the CDS is actually present at the apex on this tick.
	// Mismatch indicates a refresh-time wipe between pushes — the
	// engine will re-publish on the next attempt but the operator
	// sees the churn in zone-update warnings.
	if row.LastPublishedCdsIndexLow.Valid && row.LastPublishedCdsIndexHigh.Valid {
		apexCdsRRs := 0
		if owner, _ := zd.GetOwner(zd.ZoneName); owner != nil {
			if rs, ok := owner.RRtypes.Get(dns.TypeCDS); ok {
				apexCdsRRs = len(rs.RRs)
			}
		}
		lgRollover.Debug("tick: CDS ownership marker set, observing apex",
			"zone", zone, "apex_cds_rrs", apexCdsRRs,
			"index_low", row.LastPublishedCdsIndexLow.Int64,
			"index_high", row.LastPublishedCdsIndexHigh.Int64)
	}

	// rollover_due (§8.1): when no rollover is in progress and either the
	// scheduled lifetime has elapsed OR a manual-ASAP request has reached
	// its computed earliest time, fire AtomicRollover. The tick then
	// re-loads phase and continues; the new pending-child-publish phase
	// will be handled below if reached this pass, or on the next tick.
	if phase == rolloverPhaseIdle && !row.RolloverInProgress {
		due, manual, err := rolloverDue(kdb, zone, pol, row, now)
		if err != nil {
			lgSigner.Warn("rollover: rollover_due check failed", "zone", zone, "err", err)
		} else if due {
			if _, _, err := AtomicRollover(conf, kdb, zone); err != nil {
				lgSigner.Warn("rollover: AtomicRollover failed", "zone", zone, "err", err)
			} else {
				if manual {
					if err := ClearManualRolloverRequest(kdb, zone); err != nil {
						lgSigner.Warn("rollover: clear manual_rollover_* failed", "zone", zone, "err", err)
					}
				}
				row, err = LoadRolloverZoneRow(kdb, zone)
				if err != nil {
					return err
				}
				if row != nil {
					phase = row.RolloverPhase
				}
			}
		}
	}

	switch phase {
	case rolloverPhaseIdle:
		// §8.8 idle branch: steady-state pipeline maintenance. Arm the
		// push phase if the target DS RRset differs from what we have
		// submitted. Arming is the single advance on this tick — the
		// actual push happens on the next tick under pending-parent-push.
		ds, low, high, idxOK, err := tdns.ComputeTargetDSSetForZone(kdb, zone, uint8(dns.SHA256), pol)
		if err != nil {
			return err
		}
		if kskIndexPushNeeded(row, low, high, idxOK, len(ds) > 0) {
			if err := SetRolloverPhase(kdb, zone, rolloverPhasePendingParentPush); err != nil {
				return err
			}
			lgSigner.Info("rollover: arming DS push", "zone", zone)
		}
	case rolloverPhasePendingChildPublish:
		// §8.8: wait kasp.propagation-delay from rollover_phase_at, then
		// arm the DS push. Real child-secondary observation is post-4
		// future work; here we use a fixed wait.
		//
		// During a KSK algorithm rollover the wait is propagation-delay
		// PLUS the served DNSKEY TTL (D-7): DS(B) must not appear at the
		// parent while any resolver can still hold a DNSKEY RRset without
		// B in it. Multi-DS pre-positions the DS long before the key is
		// active and never needs this; the double-signature ordering
		// publishes the DS for a key that is already signing.
		wait := propagationDelay
		if algRoll != nil {
			ttl, ok := effectiveServedDnskeyTTL(kdb, zone, pol)
			if !ok {
				lgSigner.Info("rollover: deferring DS push for the KSK algorithm rollover; served DNSKEY TTL not yet observable", "zone", zone)
				return nil
			}
			wait += ttl
		}
		if t, ok := parseOptionalTime(row.RolloverPhaseAt); ok {
			if now.Sub(t) < wait {
				return nil
			}
		} else {
			lgSigner.Warn("rollover: pending-child-publish without rollover_phase_at; arming push immediately", "zone", zone)
		}
		if err := SetRolloverPhase(kdb, zone, rolloverPhasePendingParentPush); err != nil {
			return err
		}
		lgSigner.Info("rollover: pending-child-publish elapsed, arming DS push", "zone", zone)
	case rolloverPhasePendingParentPush:
		// §8.8: send DS UPDATE. Arming the observe phase counts as the
		// advance; the actual parent DS query happens on the next tick
		// under pending-parent-observe.
		if imr == nil {
			lgSigner.Warn("rollover: ImrEngine nil, cannot DS push", "zone", zone)
			handleAttemptFailed(kdb, zone, pol, tdns.SoftfailChildConfigLocalError, "ImrEngine nil, cannot DS push", now)
			return nil
		}
		_ = setLastAttemptStarted(kdb, zone, now)
		pushCtx, cancel := context.WithTimeout(ctx, 45*time.Second)
		res, err := pushDSRRsetForRollover(pushCtx, deps)
		cancel()
		if err != nil {
			cat := res.Category
			if cat == "" {
				cat = tdns.SoftfailTransport
			}
			detail := err.Error()
			if res.Detail != "" {
				detail = res.Detail
			}
			lgSigner.Warn("rollover: DS push failed", "zone", zone, "err", err, "category", cat, "detail", detail)
			handleAttemptFailed(kdb, zone, pol, cat, detail, now)
			return nil
		}
		if res.Rcode != dns.RcodeSuccess {
			lgSigner.Warn("rollover: DS push non-NOERROR", "zone", zone, "rcode", dns.RcodeToString[res.Rcode])
			detail := fmt.Sprintf("rcode=%s", dns.RcodeToString[res.Rcode])
			if res.Detail != "" {
				detail = res.Detail
			}
			handleAttemptFailed(kdb, zone, pol, tdns.SoftfailParentRejected, detail, now)
			return nil
		}
		if res.Scheme != "" {
			_ = setLastAttemptScheme(kdb, zone, res.Scheme)
		}
		// Schedule the first parent-agent DS query: wait confirm-initial-wait
		// from now, then exponential backoff starting at confirm-initial-wait.
		initial := pol.Rollover.ConfirmInitialWait
		if initial <= 0 {
			initial = tdns.DefaultConfirmInitialWait
		}
		nextPoll := now.Add(initial)
		if err := setObserveSchedule(kdb, zone, now, nextPoll, int(initial.Seconds())); err != nil {
			lgSigner.Warn("rollover: set observe schedule", "zone", zone, "err", err)
		}
		if err := SetRolloverPhase(kdb, zone, rolloverPhasePendingParentObserve); err != nil {
			return err
		}
		lgSigner.Info("rollover: DS UPDATE accepted, arming observe", "zone", zone, "first_poll_at", nextPoll.Format(time.RFC3339))
		scheduleFastObservePoll(ctx, deps, initial)
	case rolloverPhasePendingParentObserve:
		agent := pol.Rollover.ParentAgent
		if agent == "" {
			lgSigner.Warn("rollover: parent-agent unset, cannot observe", "zone", zone)
			return nil
		}
		expected, low, high, idxOK, err := tdns.ComputeTargetDSSetForZone(kdb, zone, uint8(dns.SHA256), pol)
		if err != nil {
			return err
		}
		if len(expected) == 0 {
			// Steady state with no expected DS set; nothing to observe.
			_ = clearObserveSchedule(kdb, zone)
			if err := SetRolloverPhase(kdb, zone, rolloverPhaseIdle); err != nil {
				return err
			}
			return nil
		}

		// Enforce the §7.2 poll schedule: honor next-poll-at; hard-fail
		// past confirm-timeout.
		timeout := pol.Rollover.ConfirmTimeout
		if timeout <= 0 {
			timeout = tdns.DefaultConfirmTimeout
		}
		pollMax := pol.Rollover.ConfirmPollMax
		if pollMax <= 0 {
			pollMax = tdns.DefaultConfirmPollMax
		}
		if t, ok := parseOptionalTime(row.ObserveStartedAt); ok {
			if now.Sub(t) >= timeout {
				recordObserveTimeout(kdb, zone, low, high, timeout, pol, now)
				lgSigner.Error("rollover: DS observation timed out; keys marked with last_rollover_error", "zone", zone, "started_at", t.Format(time.RFC3339), "timeout", timeout)
				return nil
			}
		}
		if t, ok := parseOptionalTime(row.ObserveNextPollAt); ok {
			if now.Before(t) {
				// Backoff not yet elapsed; skip this tick.
				return nil
			}
		}

		obs, err := queryParentAgentDS(ctx, zone, agent)
		_ = setLastPoll(kdb, zone, now)
		if err != nil {
			lgSigner.Debug("rollover: parent-agent DS query failed", "zone", zone, "err", err)
			scheduleNextObservePoll(kdb, zone, row, now, pollMax)
			return nil
		}
		// W2: refresh observed parent DS TTL and re-evaluate cache-flush
		// invariants on every successful poll. Pure piggyback — this is
		// a DS query the engine was already doing.
		recordParentDSTTLObservation(zone, pol, obs)
		// Persist the polled keyid set + timestamp regardless of
		// whether it matches expected. The "DS observed" status line
		// shows the latest poll, not the latest confirmed match.
		_ = setLastDsObserved(kdb, zone, dsKeyids(obs), now)
		if algRoll != nil && algRoll.ParentInsecure {
			if len(dsKeyids(obs)) == 0 {
				return confirmInsecureKskAlgRoll(kdb, zone, now)
			}
			algRoll = parentHoldsDSAfterAll(kdb, zone, algRoll, obs)
		}
		if !ObservedDSSetMatchesExpected(obs, expected) || observedDSStillHasOldHead(obs, algRoll) {
			scheduleNextObservePoll(kdb, zone, row, now, pollMax)
			return nil
		}
		if !idxOK && algRoll == nil {
			lgSigner.Warn("rollover: DS observed but rollover_index incomplete for all KSK rows; cannot advance created→ds-published", "zone", zone)
			_ = clearObserveSchedule(kdb, zone)
			if err := SetRolloverPhase(kdb, zone, rolloverPhaseIdle); err != nil {
				return err
			}
			return nil
		}
		if !idxOK {
			// An algorithm roll has no created keys to advance (the fill is
			// suspended), so an incomplete index range must not park it:
			// idle with the marker still set is a roll that never confirms
			// and never spawns. Confirm without the range bookkeeping.
			lgSigner.Warn("rollover: DS observed with an incomplete rollover_index; confirming the algorithm roll without a confirmed range", "zone", zone)
		}

		// §9.4: wrap the confirmed-range write, the created→ds-published
		// state transitions, the ds_observed_at timestamps, the
		// observe-schedule clear, and the phase reset to idle in a
		// single transaction. An algorithm roll takes its own sibling:
		// the parent has been seen serving only DS(B), so the old head's
		// drain clock starts and the zone goes to pending-child-withdraw.
		var advanced int
		if algRoll != nil {
			advanced, err = confirmDSAndStartOldHeadDrainTx(kdb, zone, low, high, idxOK, false, now)
		} else {
			advanced, err = confirmDSAndAdvanceCreatedKeysTx(kdb, zone, low, high, now)
		}
		if err != nil {
			return fmt.Errorf("rollover: confirm DS and advance keys: %w", err)
		}
		_ = resetHardfailCount(kdb, zone)
		_ = setLastSuccess(kdb, zone, now)
		// last_attempt_started_at is *not* cleared on success. The
		// timestamp is the operator-facing "DS UPDATE: sent <time>"
		// in all states (in-flight, idle, softfail). The renderer
		// gates expected-by / attempt-timeout / attempt-index on
		// phase being an active push/observe phase, not on the
		// presence of LastAttemptStartedAt — so leaving the column
		// populated doesn't surface stale window lines in idle.
		// Clear last_softfail_*: the previous softfail event is no
		// longer informative now that we're back in sync.
		_ = clearLastSoftfail(kdb, zone)
		_ = clearNextPushAt(kdb, zone)
		// Trigger 1 — confirmed observation: if NOTIFY-pushed CDS is
		// still on the wire (last_published_cds_index_low/high
		// non-NULL), unpublish it now per RFC 7344 §4.1. Best-effort.
		tdns.CleanupCdsAfterConfirm(ctx, zd, kdb)
		if advanced > 0 {
			tdns.TriggerResign(conf, zone)
		}
		lgSigner.Info("rollover: parent DS observed, advanced created keys", "zone", zone, "advanced", advanced)
	case rolloverPhasePushSoftfail:
		// Long-term mode after the initial flurry exhausted. Two
		// concurrent activities run on every tick:
		//
		//   1. Observe-poll continues at confirm-poll-max cadence so a
		//      parent fix is auto-detected without requiring a probe.
		//      On confirmed observation, the engine transitions
		//      directly to the advance-keys path — skipping the next
		//      probe entirely.
		//   2. Once next_push_at elapses, send ONE probe UPDATE and
		//      schedule the next probe softfail_delay later (with
		//      ±5min jitter to spread thundering-herd against a
		//      shared parent). Probe failures keep the engine in this
		//      phase; we do NOT enter pending-parent-push as a fresh
		//      attempt group.
		expected, low, high, idxOK, err := tdns.ComputeTargetDSSetForZone(kdb, zone, uint8(dns.SHA256), pol)
		if err != nil {
			return err
		}
		if len(expected) == 0 {
			// Steady state — nothing to confirm. Return to idle.
			_ = clearObserveSchedule(kdb, zone)
			return SetRolloverPhase(kdb, zone, rolloverPhaseIdle)
		}
		pollMax := pol.Rollover.ConfirmPollMax
		if pollMax <= 0 {
			pollMax = tdns.DerivedPollMax(pol.Rollover.DsPublishDelay)
		}
		// (a) Observe-poll, if scheduled.
		pollDue := true
		if t, ok := parseOptionalTime(row.ObserveNextPollAt); ok && now.Before(t) {
			pollDue = false
		}
		agent := pol.Rollover.ParentAgent
		if pollDue && agent != "" {
			obs, qerr := queryParentAgentDS(ctx, zone, agent)
			_ = setLastPoll(kdb, zone, now)
			if qerr == nil {
				// W2: refresh observed parent DS TTL + re-evaluate
				// cache-flush invariants on every successful poll.
				recordParentDSTTLObservation(zone, pol, obs)
				// Persist the polled keyid set + timestamp regardless
				// of match status; the "DS observed" status line
				// reflects the latest poll, not the latest confirm.
				_ = setLastDsObserved(kdb, zone, dsKeyids(obs), now)
				// An insecure algorithm roll whose push the parent never
				// took (no usable DSYNC scheme, say) confirms here, from
				// the same poll the observe phase would have made.
				if algRoll != nil && algRoll.ParentInsecure {
					if len(dsKeyids(obs)) == 0 {
						return confirmInsecureKskAlgRoll(kdb, zone, now)
					}
					algRoll = parentHoldsDSAfterAll(kdb, zone, algRoll, obs)
				}
			}
			if qerr == nil && ObservedDSSetMatchesExpected(obs, expected) && !observedDSStillHasOldHead(obs, algRoll) {
				if !idxOK && algRoll == nil {
					lgSigner.Warn("rollover: DS observed during softfail but rollover_index incomplete; cannot advance", "zone", zone)
					_ = clearObserveSchedule(kdb, zone)
					return SetRolloverPhase(kdb, zone, rolloverPhaseIdle)
				}
				if !idxOK {
					lgSigner.Warn("rollover: DS observed during softfail with an incomplete rollover_index; confirming the algorithm roll without a confirmed range", "zone", zone)
				}
				var advanced int
				var terr error
				if algRoll != nil {
					advanced, terr = confirmDSAndStartOldHeadDrainTx(kdb, zone, low, high, idxOK, false, now)
				} else {
					advanced, terr = confirmDSAndAdvanceCreatedKeysTx(kdb, zone, low, high, now)
				}
				if terr != nil {
					return fmt.Errorf("rollover: confirm DS and advance keys: %w", terr)
				}
				_ = resetHardfailCount(kdb, zone)
				_ = setLastSuccess(kdb, zone, now)
				// last_attempt_started_at is preserved on success —
				// it's the operator-facing "DS UPDATE: sent <time>".
				// See the matching block in pendingParentObserve.
				_ = clearLastSoftfail(kdb, zone)
				_ = clearNextPushAt(kdb, zone)
				// Trigger 1 — confirmed observation, softfail-recovery path.
				tdns.CleanupCdsAfterConfirm(ctx, zd, kdb)
				if advanced > 0 {
					tdns.TriggerResign(conf, zone)
				}
				lgSigner.Info("rollover: parent recovered during softfail polling, advancing keys", "zone", zone, "advanced", advanced)
				return nil
			}
			scheduleNextObservePoll(kdb, zone, row, now, pollMax)
		}
		// (b) Probe UPDATE side. Fire only if next_push_at elapsed.
		nextPushDue := false
		if t, ok := parseOptionalTime(row.NextPushAt); !ok || !now.Before(t) {
			nextPushDue = true
		}
		if !nextPushDue {
			return nil
		}
		softfailDelay := pol.Rollover.SoftfailDelay
		if softfailDelay <= 0 {
			softfailDelay = tdns.DerivedSoftfailDelay(pol.Rollover.DsPublishDelay)
		}
		nextPush := now.Add(softfailDelay).Add(jitterUpTo(5 * time.Minute))
		if imr == nil {
			lgSigner.Warn("rollover: ImrEngine nil, cannot softfail probe", "zone", zone)
			_ = setSoftfail(kdb, zone, tdns.SoftfailChildConfigLocalError, "ImrEngine nil, cannot softfail probe", now, nextPush)
			return nil
		}
		_ = setLastAttemptStarted(kdb, zone, now)
		pushCtx, cancel := context.WithTimeout(ctx, 45*time.Second)
		res, perr := pushDSRRsetForRollover(pushCtx, deps)
		cancel()
		if perr != nil {
			cat := res.Category
			if cat == "" {
				cat = tdns.SoftfailTransport
			}
			detail := perr.Error()
			if res.Detail != "" {
				detail = res.Detail
			}
			// child-config:waiting-for-parent: cap softfail-delay at 1h
			// to keep the probe cadence reasonable when the parent is
			// indefinitely unreachable.
			probeNext := nextPush
			if cat == tdns.SoftfailChildConfigWaitingForParent {
				probeNext = now.Add(waitingForParentDelay(pol)).Add(jitterUpTo(5 * time.Minute))
			}
			lgSigner.Warn("rollover: softfail probe push failed", "zone", zone, "category", cat, "err", perr, "detail", detail)
			_ = setSoftfail(kdb, zone, cat, detail, now, probeNext)
			return nil
		}
		if res.Rcode != dns.RcodeSuccess {
			detail := fmt.Sprintf("rcode=%s", dns.RcodeToString[res.Rcode])
			if res.Detail != "" {
				detail = res.Detail
			}
			lgSigner.Warn("rollover: softfail probe push non-NOERROR", "zone", zone, "rcode", dns.RcodeToString[res.Rcode], "detail", detail)
			_ = setSoftfail(kdb, zone, tdns.SoftfailParentRejected, detail, now, nextPush)
			return nil
		}
		if res.Scheme != "" {
			_ = setLastAttemptScheme(kdb, zone, res.Scheme)
		}
		// Probe accepted at the wire. Restart observe to pick up DS
		// when it appears; bump next_push_at without overwriting the
		// most recent softfail context.
		initial := pol.Rollover.ConfirmInitialWait
		if initial <= 0 {
			initial = tdns.DefaultConfirmInitialWait
		}
		nextPoll := now.Add(initial)
		_ = setObserveSchedule(kdb, zone, now, nextPoll, int(initial.Seconds()))
		_ = setNextPushAt(kdb, zone, nextPush)
		lgSigner.Info("rollover: softfail probe accepted, observing", "zone", zone, "first_poll_at", nextPoll.Format(time.RFC3339), "next_probe_at", nextPush.Format(time.RFC3339))
		scheduleFastObservePoll(ctx, deps, initial)
	case rolloverPhasePendingChildWithdraw:
		if algRoll != nil {
			return withdrawKskAlgRoll(ctx, deps, zone, algRoll, now)
		}
		// §8.8: wait effective_margin = max(policy.clamping.margin,
		// max_observed_ttl) from each retired SEP key's retired_at, then
		// advance to removed. When all retired SEP keys for the zone have
		// reached removed, clear rollover_in_progress and return the zone
		// to idle. The next idle tick re-evaluates the DS set and arms a
		// fresh push if the set changed (foreign-DS dropped out).
		eff, err := effectiveMarginForZone(kdb, zone, pol)
		if err != nil {
			lgSigner.Warn("rollover: effective margin lookup failed", "zone", zone, "err", err)
			return nil
		}
		retired, err := tdns.GetDnssecKeysByState(kdb, zone, tdns.DnskeyStateRetired)
		if err != nil {
			return fmt.Errorf("list retired keys: %w", err)
		}
		var sepRetired []tdns.DnssecKeyWithTimestamps
		for i := range retired {
			if retired[i].Flags&dns.SEP != 0 {
				sepRetired = append(sepRetired, retired[i])
			}
		}
		if len(sepRetired) == 0 {
			// All retired SEP keys are gone (or there were none) — wrap up.
			if err := completeRolloverWithdraw(conf, kdb, zone); err != nil {
				return err
			}
			return nil
		}
		stillWaiting := 0
		advanced := 0
		for i := range sepRetired {
			k := &sepRetired[i]
			if k.RetiredAt == nil {
				lgSigner.Warn("rollover: retired SEP key has no retired_at; cannot advance", "zone", zone, "keyid", k.KeyTag)
				stillWaiting++
				continue
			}
			if now.Sub(*k.RetiredAt) < eff {
				stillWaiting++
				continue
			}
			// Strip the key's RRSIGs from the served zone BEFORE marking it
			// removed -- the same ordering as the generic worker's
			// retired→removed path (key_state_worker.go). SignRRset is
			// additive and only replaces an RRSIG when re-signing with that
			// same key, so without this the removed key's signature over the
			// apex DNSKEY RRset would stay on the wire indefinitely. Strip
			// first so a failure leaves the key retired and this tick's
			// sequence is retried next time; nothing is half-done.
			if err := stripRRSIGsBeforeRemoval(ctx, zd, k.KeyTag); err != nil {
				if ctx.Err() != nil {
					lgSigner.Info("rollover: stopping retired→removed sweep on context cancellation", "zone", zone)
					return nil
				}
				lgSigner.Error("rollover: failed to strip removed key's RRSIGs, will retry", "zone", zone, "keyid", k.KeyTag, "err", err)
				stillWaiting++
				continue
			}
			if err := tdns.UpdateDnssecKeyState(kdb, zone, k.KeyTag, tdns.DnskeyStateRemoved); err != nil {
				lgSigner.Error("rollover: retired→removed failed", "zone", zone, "keyid", k.KeyTag, "err", err)
				stillWaiting++
				continue
			}
			lgSigner.Info("rollover: retired→removed (pending-child-withdraw)", "zone", zone, "keyid", k.KeyTag, "effective_margin", eff)
			advanced++
		}
		if advanced > 0 {
			tdns.TriggerResign(conf, zone)
		}
		if stillWaiting == 0 {
			if err := completeRolloverWithdraw(conf, kdb, zone); err != nil {
				return err
			}
		}
	default:
		if err := SetRolloverPhase(kdb, zone, rolloverPhaseIdle); err != nil {
			return err
		}
	}
	return nil
}

// stripRRSIGsBeforeRemoval removes every RRSIG made by keytag from the
// served zone. Called by pending-child-withdraw immediately before a
// retired SEP key is marked removed, and by the algorithm-rollover
// withdraw arm for the old-algorithm head. A nil or unloaded zone has
// nothing to serve and nothing to strip.
func stripRRSIGsBeforeRemoval(ctx context.Context, zd *tdns.ZoneData, keytag uint16) error {
	if zd == nil {
		return nil
	}
	_, err := zd.StripZoneRRSIGs(ctx, func(s *dns.RRSIG) bool {
		return s.KeyTag == keytag
	})
	return err
}

// confirmDSAndAdvanceCreatedKeysTx performs all post-observation state writes
// in a single transaction: persist last_ds_confirmed_*, advance every created
// SEP key whose rollover_index falls inside [low, high] to ds-published, stamp
// ds_observed_at on each, clear the observe schedule, and reset rollover_phase
// to idle. Returns the number of keys advanced. §9.4 two-store consistency.
func confirmDSAndAdvanceCreatedKeysTx(kdb *tdns.KeyDB, zone string, low, high int, now time.Time) (int, error) {
	tx, err := kdb.Begin("confirmDSAndAdvanceCreatedKeysTx")
	if err != nil {
		return 0, fmt.Errorf("begin: %w", err)
	}
	commit := false
	defer func() {
		if !commit {
			tx.Rollback()
		}
	}()

	if err := saveLastDSConfirmedRangeTx(tx, zone, low, high); err != nil {
		return 0, fmt.Errorf("save confirmed range: %w", err)
	}

	advanced, err := advanceCreatedKeysInRangeTx(tx, kdb, zone, low, high, now)
	if err != nil {
		return 0, err
	}

	// Clear the observe-schedule fields and reset the phase, all inside
	// the same TX as the state advances.
	if err := clearObserveScheduleTx(tx, zone); err != nil {
		return 0, fmt.Errorf("clear observe schedule: %w", err)
	}
	// 4B routing: if a rollover is in progress (set by AtomicRollover),
	// the post-observe path leads to pending-child-withdraw, not idle.
	// Read rollover_in_progress inside this same TX so the read and the
	// phase write are atomic.
	inProgress, err := getRolloverInProgressTx(tx, zone)
	if err != nil {
		return 0, fmt.Errorf("read rollover_in_progress: %w", err)
	}
	nextPhase := rolloverPhaseIdle
	if inProgress {
		nextPhase = rolloverPhasePendingChildWithdraw
	}
	if err := setRolloverPhaseTx(tx, zone, nextPhase); err != nil {
		return 0, fmt.Errorf("reset phase: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("commit: %w", err)
	}
	commit = true
	return advanced, nil
}

// advanceCreatedKeysInRangeTx moves every created SEP key whose
// rollover_index lies in [low, high] to ds-published, stamps
// ds_observed_at, and clears any stale last_rollover_error. Shared by the
// same-algorithm confirm and the algorithm-roll confirm: a created key
// whose DS the parent has just confirmed advances the same way whichever
// kind of rollover carried the push.
func advanceCreatedKeysInRangeTx(tx *tdns.Tx, kdb *tdns.KeyDB, zone string, low, high int, now time.Time) (int, error) {
	created, err := tdns.GetDnssecKeysByStateTx(tx, zone, tdns.DnskeyStateCreated)
	if err != nil {
		return 0, fmt.Errorf("list created keys: %w", err)
	}
	advanced := 0
	for i := range created {
		k := &created[i]
		if k.Flags&dns.SEP == 0 {
			continue
		}
		var ri sql.NullInt64
		err := tx.QueryRow(`SELECT rollover_index FROM RolloverKeyState WHERE zone = ? AND keyid = ?`, zone, int(k.KeyTag)).Scan(&ri)
		if err == sql.ErrNoRows || !ri.Valid {
			continue
		}
		if err != nil {
			return 0, fmt.Errorf("rollover_index lookup: %w", err)
		}
		idx := int(ri.Int64)
		if idx < low || idx > high {
			continue
		}
		if err := tdns.UpdateDnssecKeyStateTx(tx, kdb, zone, k.KeyTag, tdns.DnskeyStateDsPublished); err != nil {
			return 0, fmt.Errorf("created→ds-published for keyid %d: %w", k.KeyTag, err)
		}
		if err := setRolloverKeyDsObservedAtTx(tx, zone, k.KeyTag, now); err != nil {
			return 0, fmt.Errorf("ds_observed_at for keyid %d: %w", k.KeyTag, err)
		}
		// A successful DS observation invalidates any prior
		// last_rollover_error (e.g. from a previous DS-observation
		// timeout that has since been resolved). The key is
		// progressing again; the stale error would only confuse
		// operators reading auto-rollover status output.
		if _, err := tx.Exec(`UPDATE RolloverKeyState SET last_rollover_error = NULL WHERE zone = ? AND keyid = ?`, zone, int(k.KeyTag)); err != nil {
			return 0, fmt.Errorf("clear last_rollover_error for keyid %d: %w", k.KeyTag, err)
		}
		advanced++
	}
	return advanced, nil
}

// observedDSStillHasOldHead is the algorithm-roll tightening of the DS
// confirm. ObservedDSSetMatchesExpected ignores DS records for keys the
// engine does not manage, but the roll's old-algorithm head IS managed:
// its DS must be gone from the parent before the drain clock starts,
// because the drain is what lets that RRset expire from caches before
// the old DNSKEY is withdrawn (RFC 6781 §4.1.4, plan A4). A lagging
// parent nameserver still serving {DS(A), DS(B)} therefore does not
// confirm. Never true without a roll in flight.
func observedDSStillHasOldHead(obs []dns.RR, algRoll *KskAlgRollState) bool {
	if algRoll == nil {
		return false
	}
	for _, rr := range obs {
		if d, ok := rr.(*dns.DS); ok && d.KeyTag == algRoll.OldHeadKeyID && d.Algorithm == algRoll.FromAlg {
			return true
		}
	}
	return false
}

// clearObserveScheduleTx clears the observe-phase schedule columns on an
// existing TX.
func clearObserveScheduleTx(tx *tdns.Tx, zone string) error {
	_, err := tx.Exec(`UPDATE RolloverZoneState
SET observe_started_at = NULL,
    observe_next_poll_at = NULL,
    observe_backoff_seconds = NULL
WHERE zone = ?`, zone)
	return err
}

// confirmDSAndStartOldHeadDrainTx is the algorithm-roll sibling of
// confirmDSAndAdvanceCreatedKeysTx, deliberately separate so no edit to
// one can regress the other. The parent has been observed serving the
// swapped DS RRset -- DS(B) present, DS(A) gone (RFC 6781 §4.1.4, plan
// A4). In one transaction: persist the confirmed range, advance any
// created keys the push carried, stamp the old head's drain clock
// (alg_roll_old_head_retire_at = now), clear the observe schedule, and
// move to pending-child-withdraw.
//
// The old head's key STATE is untouched: it stays active, and keeps
// signing the apex DNSKEY RRset under every re-sign path, for the whole
// drain (plan A2) -- a validator still holding the pre-swap {DS(A)}
// needs it until that RRset expires. Its removal is the withdraw arm's
// job, measured from the clock stamped here.
//
// rangeKnown is ComputeTargetDSSetForZone's indexRangeKnown: false when a
// KSK row has no rollover_index (an imported or hand-repaired keystore).
// The range is bookkeeping for created keys, of which an algorithm roll
// has none, so an unknown range is logged and skipped; the drain still
// starts.
//
// parentInsecure is the insecure roll's confirm (confirmInsecureKskAlgRoll):
// the parent still holds no DS, so nothing is confirmed and no created key
// advances. The confirmed range is cleared instead, so that once the roll
// is done the idle branch arms the first DS publication for the new KSK.
func confirmDSAndStartOldHeadDrainTx(kdb *tdns.KeyDB, zone string, low, high int, rangeKnown, parentInsecure bool, now time.Time) (int, error) {
	tx, err := kdb.Begin("confirmDSAndStartOldHeadDrainTx")
	if err != nil {
		return 0, fmt.Errorf("begin: %w", err)
	}
	commit := false
	defer func() {
		if !commit {
			tx.Rollback()
		}
	}()
	var advanced int
	switch {
	case parentInsecure:
		if err := clearLastDSConfirmedRangeTx(tx, zone); err != nil {
			return 0, fmt.Errorf("clear confirmed range: %w", err)
		}
	case rangeKnown:
		if err := saveLastDSConfirmedRangeTx(tx, zone, low, high); err != nil {
			return 0, fmt.Errorf("save confirmed range: %w", err)
		}
		if advanced, err = advanceCreatedKeysInRangeTx(tx, kdb, zone, low, high, now); err != nil {
			return 0, err
		}
	}
	if err := setKskAlgRollOldHeadRetireAtTx(tx, zone, now); err != nil {
		return 0, fmt.Errorf("stamp old head retire_at: %w", err)
	}
	if err := clearObserveScheduleTx(tx, zone); err != nil {
		return 0, fmt.Errorf("clear observe schedule: %w", err)
	}
	if err := setRolloverPhaseTx(tx, zone, rolloverPhasePendingChildWithdraw); err != nil {
		return 0, fmt.Errorf("set phase: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("commit: %w", err)
	}
	commit = true
	if parentInsecure {
		lgRollover.Info("rollover: parent still holds no DS for the zone; old-algorithm KSK drain started",
			"zone", zone, "retire_at", now.UTC().Format(time.RFC3339))
	} else {
		lgRollover.Info("rollover: parent now serves only the new-algorithm DS; old-algorithm KSK drain started",
			"zone", zone, "retire_at", now.UTC().Format(time.RFC3339))
	}
	return advanced, nil
}

// confirmInsecureKskAlgRoll completes the parent step of an insecure
// algorithm roll: the parent still holds no DS for the zone, so there is no
// DS at the parent to swap and no DS RRset for a resolver to have cached.
// The roll takes the ordinary confirm into the drain (pending-child-withdraw,
// the old head's clock started now), with two differences. Nothing is
// recorded as confirmed and last_success_at is left alone, since the
// parent has taken nothing. And the CDS the roll's push published is not
// withdrawn: it is still the zone's standing request to the parent, the
// same one the first DS publication makes again after the roll.
func confirmInsecureKskAlgRoll(kdb *tdns.KeyDB, zone string, now time.Time) error {
	if _, err := confirmDSAndStartOldHeadDrainTx(kdb, zone, 0, 0, false, true, now); err != nil {
		return fmt.Errorf("rollover: confirm the parent step of an insecure algorithm roll: %w", err)
	}
	// The push's attempt group is over, as at any confirm.
	_ = resetHardfailCount(kdb, zone)
	_ = clearLastSoftfail(kdb, zone)
	_ = clearNextPushAt(kdb, zone)
	return nil
}

// parentHoldsDSAfterAll handles a DS in the parent's answer during an
// insecure algorithm roll: the delegation is secure after all (the parent
// may have taken the old KSK's DS late, or the new one already), so the
// roll becomes an ordinary one -- it waits for the parent to serve only the
// new-algorithm DS and drains for the parent DS TTL. Returns the roll as
// the caller should treat it from here on. A failed write is retried by the
// next poll; this tick goes on as an ordinary roll either way.
func parentHoldsDSAfterAll(kdb *tdns.KeyDB, zone string, algRoll *KskAlgRollState, obs []dns.RR) *KskAlgRollState {
	if err := clearKskAlgRollParentInsecure(kdb, zone); err != nil {
		lgRollover.Warn("rollover: could not record that the parent holds DS; treating the algorithm roll as secure this tick",
			"zone", zone, "err", err)
	} else {
		lgRollover.Info("rollover: the parent holds DS for the zone; the KSK algorithm rollover continues as an ordinary one",
			"zone", zone, "observed_keyids", dsKeyids(obs))
	}
	secure := *algRoll
	secure.ParentInsecure = false
	return &secure
}

// effectiveMarginForRoll is the withdraw margin for a zone, widened for a
// KSK algorithm rollover. The same-algorithm multi-DS margin is
// max(clamping.margin, max_observed_ttl): every resolver that can hold a
// DS RRset old enough to predate the push already holds the incoming
// key's DS, because multi-DS pre-positions it. Double-signature swaps
// DS(A) for DS(B) in the push, so a resolver holding the pre-swap
// {DS(A)} keeps it for up to the parent DS TTL after the push -- and for
// that resolver the chain is DS(A) → A → RRSIG(A) until then; withdraw A
// earlier and it is bogus (RFC 6781 §4.1.4: the old DNSKEY goes only
// "after the cache data for the old DS RRset has expired"). So for an
// algorithm roll:
//
//	max( clamping.margin, max_observed_ttl, parent_DS_TTL + ds-publish-delay )
//
// measured from the confirm. The + ds-publish-delay term is not double
// counting: the confirm is a single parent-agent observation, and a
// lagging parent nameserver may still be serving the old RRset at that
// instant (plan A1(a)). ok=false when the parent DS TTL is not known --
// the caller defers, since the cost of deferring is only that A keeps
// signing an RRset it is entitled to sign. The TTL is in-memory state
// re-observed after every restart (A1(b)), so a deferral is routine, not
// an alarm.
//
// An insecure roll (algRoll.ParentInsecure) has no parent DS RRset to wait
// out; see insecureAlgRollMargin. propagationDelay is kasp.propagation-delay,
// which only that margin uses.
//
// With algRoll nil this is exactly effectiveMarginForZone. The exported
// EffectiveMarginForZone keeps its two-argument form for out-of-tree
// callers.
func effectiveMarginForRoll(zd *tdns.ZoneData, kdb *tdns.KeyDB, zone string, pol *tdns.DnssecPolicy, algRoll *KskAlgRollState, propagationDelay time.Duration) (time.Duration, bool, error) {
	base, err := effectiveMarginForZone(kdb, zone, pol)
	if err != nil {
		return base, false, err
	}
	if algRoll == nil {
		return base, true, nil
	}
	if algRoll.ParentInsecure {
		return insecureAlgRollMargin(kdb, zone, pol, base, propagationDelay)
	}
	dsTTL, known := resolveDSTTL(zd, pol)
	if !known {
		return base, false, nil
	}
	if widened := dsTTL + pol.Rollover.DsPublishDelay; widened > base {
		return widened, true, nil
	}
	return base, true, nil
}

// insecureAlgRollMargin is the withdraw margin for an insecure algorithm
// roll. The parent holds no DS, so no resolver can hold a DS RRset that
// points at the old KSK, and the parent DS TTL plays no part. What a
// validator can still hold -- one that trusts the zone through a
// configured trust anchor -- is the zone's own data: the DNSKEY RRset
// served before the confirm and every RRset signed with the old KSK. The
// old KSK goes once those have reached every secondary and expired:
//
//	max( base, propagation-delay + max(DNSKEY_TTL, max_observed_ttl) )
//
// base being effectiveMarginForZone's max(clamping.margin,
// max_observed_ttl), measured from the confirm. ok=false only when
// neither TTL is known (a zone never signed, with no TTLs in its policy),
// the same deferral pending-child-publish makes; nothing waits on the
// parent.
func insecureAlgRollMargin(kdb *tdns.KeyDB, zone string, pol *tdns.DnssecPolicy, base, propagationDelay time.Duration) (time.Duration, bool, error) {
	maxTTL, err := tdns.LoadZoneSigningMaxTTL(kdb, zone)
	if err != nil {
		return base, false, err
	}
	ttl := time.Duration(maxTTL) * time.Second
	if dnskeyTTL, ok := effectiveServedDnskeyTTL(kdb, zone, pol); ok && dnskeyTTL > ttl {
		ttl = dnskeyTTL
	}
	if ttl <= 0 {
		return base, false, nil
	}
	if m := propagationDelay + ttl; m > base {
		return m, true, nil
	}
	return base, true, nil
}

// withdrawKskAlgRoll is the pending-child-withdraw arm for a KSK
// algorithm rollover. Two clocks may be running: the old-algorithm head
// (active, measured from alg_roll_old_head_retire_at) and any SEP key
// already in retired (measured from its retired_at). Both use the
// widened algorithm-roll margin. Each key is stripped of its RRSIGs
// before its state changes (F2), fail-soft: a strip failure leaves it
// where it is and the next tick retries. When neither clock is left the
// roll completes. An insecure roll polls the parent once before it removes
// anything (insecureWithdrawMayProceed).
func withdrawKskAlgRoll(ctx context.Context, deps RolloverEngineDeps, zone string, algRoll *KskAlgRollState, now time.Time) error {
	zd, kdb, pol, conf := deps.Zone, deps.KDB, deps.Policy, deps.Conf

	if algRoll.OldHeadRetireAt == nil {
		// Cannot happen through the confirm path; a hand-edited row could
		// produce it. Never guess a clock: hold, loudly.
		lgSigner.Warn("rollover: KSK algorithm rollover in pending-child-withdraw with no old-head retire_at; holding", "zone", zone)
		return nil
	}
	eff, ok, err := effectiveMarginForRoll(zd, kdb, zone, pol, algRoll, deps.PropagationDelay)
	if err != nil {
		lgSigner.Warn("rollover: effective margin lookup failed", "zone", zone, "err", err)
		return nil
	}
	if !ok {
		if algRoll.ParentInsecure {
			lgSigner.Info("rollover: holding the old-algorithm KSK; neither the served DNSKEY TTL nor the zone's signed TTLs are known yet",
				"zone", zone, "old_head", algRoll.OldHeadKeyID)
		} else {
			lgSigner.Info("rollover: holding the old-algorithm KSK; parent DS TTL not yet observed since startup (expected after a restart)",
				"zone", zone, "old_head", algRoll.OldHeadKeyID)
		}
		return nil
	}

	oldState, err := dnssecKeyStateOf(kdb, zone, algRoll.OldHeadKeyID)
	if err != nil {
		return fmt.Errorf("old head state: %w", err)
	}
	retired, err := tdns.GetDnssecKeysByState(kdb, zone, tdns.DnskeyStateRetired)
	if err != nil {
		return fmt.Errorf("list retired keys: %w", err)
	}

	// An insecure roll removes nothing without first asking the parent once
	// more: the drain it has served assumes no DS at the parent, and a DS
	// that has appeared since the confirm (the first DS publication's
	// request, taken late) would point resolvers at the key about to go.
	// Asked only when a removal is actually due, so the drain itself costs
	// no queries.
	if algRoll.ParentInsecure && algRollRemovalDue(oldState, retired, algRoll, eff, now) {
		if !insecureWithdrawMayProceed(ctx, deps, zone, now) {
			return nil
		}
	}

	stillWaiting := 0
	advanced := 0

	// (a) The old-algorithm head.
	switch oldState {
	case tdns.DnskeyStateRemoved, "":
		// Already done (or gone); nothing to wait for.
	default:
		if now.Sub(*algRoll.OldHeadRetireAt) < eff {
			stillWaiting++
		} else {
			if err := stripRRSIGsBeforeRemoval(ctx, zd, algRoll.OldHeadKeyID); err != nil {
				if ctx.Err() != nil {
					lgSigner.Info("rollover: stopping algorithm-roll withdraw on context cancellation", "zone", zone)
					return nil
				}
				lgSigner.Error("rollover: failed to strip old-algorithm KSK's RRSIGs, will retry", "zone", zone, "keyid", algRoll.OldHeadKeyID, "err", err)
				stillWaiting++
			} else if err := tdns.UpdateDnssecKeyState(kdb, zone, algRoll.OldHeadKeyID, tdns.DnskeyStateRemoved); err != nil {
				lgSigner.Error("rollover: old-algorithm KSK active→removed failed", "zone", zone, "keyid", algRoll.OldHeadKeyID, "err", err)
				stillWaiting++
			} else {
				lgRollover.Info("rollover: old-algorithm KSK removed; drain complete",
					"zone", zone, "keyid", algRoll.OldHeadKeyID,
					"from", dns.AlgorithmToString[algRoll.FromAlg], "to", dns.AlgorithmToString[algRoll.ToAlg],
					"effective_margin", eff)
				advanced++
			}
		}
	}

	// (b) Retired SEP keys from an earlier same-algorithm roll's drain.
	for i := range retired {
		k := &retired[i]
		if k.Flags&dns.SEP == 0 {
			continue
		}
		if k.RetiredAt == nil {
			lgSigner.Warn("rollover: retired SEP key has no retired_at; cannot advance", "zone", zone, "keyid", k.KeyTag)
			stillWaiting++
			continue
		}
		if now.Sub(*k.RetiredAt) < eff {
			stillWaiting++
			continue
		}
		if err := stripRRSIGsBeforeRemoval(ctx, zd, k.KeyTag); err != nil {
			if ctx.Err() != nil {
				lgSigner.Info("rollover: stopping algorithm-roll retired-key sweep on context cancellation", "zone", zone)
				return nil
			}
			lgSigner.Error("rollover: failed to strip removed key's RRSIGs, will retry", "zone", zone, "keyid", k.KeyTag, "err", err)
			stillWaiting++
			continue
		}
		if err := tdns.UpdateDnssecKeyState(kdb, zone, k.KeyTag, tdns.DnskeyStateRemoved); err != nil {
			lgSigner.Error("rollover: retired→removed failed", "zone", zone, "keyid", k.KeyTag, "err", err)
			stillWaiting++
			continue
		}
		lgSigner.Info("rollover: retired→removed (pending-child-withdraw, algorithm roll)", "zone", zone, "keyid", k.KeyTag, "effective_margin", eff)
		advanced++
	}

	if advanced > 0 {
		tdns.TriggerResign(conf, zone)
	}
	if stillWaiting == 0 {
		return completeKskAlgRollWithdraw(conf, kdb, zone, algRoll)
	}
	return nil
}

// algRollRemovalDue reports whether withdrawKskAlgRoll would remove a key
// this tick: the old-algorithm head past its margin, or a retired SEP key
// past its own.
func algRollRemovalDue(oldState string, retired []tdns.DnssecKeyWithTimestamps, algRoll *KskAlgRollState, eff time.Duration, now time.Time) bool {
	if oldState != tdns.DnskeyStateRemoved && oldState != "" && now.Sub(*algRoll.OldHeadRetireAt) >= eff {
		return true
	}
	for i := range retired {
		k := &retired[i]
		if k.Flags&dns.SEP != 0 && k.RetiredAt != nil && now.Sub(*k.RetiredAt) >= eff {
			return true
		}
	}
	return false
}

// insecureWithdrawMayProceed is an insecure roll's last check before a
// removal: one parent DS poll, made and recorded the way the observe phase
// makes it. An answer with no DS lets the removal go ahead. A poll that
// fails holds this tick; the next tick asks again. An answer with any DS
// means the delegation is secure after all, and the roll goes back through
// the ordinary parent path (reopenAlgRollParentStep) with nothing removed.
// With no parent-agent configured the parent cannot be asked, and the roll
// holds.
func insecureWithdrawMayProceed(ctx context.Context, deps RolloverEngineDeps, zone string, now time.Time) bool {
	kdb, pol := deps.KDB, deps.Policy
	agent := pol.Rollover.ParentAgent
	if agent == "" {
		lgSigner.Warn("rollover: holding the old-algorithm KSK of an insecure algorithm roll; rollover.parent-agent is unset, so the parent cannot be checked for a DS before removal",
			"zone", zone)
		return false
	}
	obs, err := queryParentAgentDS(ctx, zone, agent)
	_ = setLastPoll(kdb, zone, now)
	if err != nil {
		lgSigner.Info("rollover: holding the old-algorithm KSK; the parent DS poll before its removal failed, asking again next tick",
			"zone", zone, "err", err)
		return false
	}
	recordParentDSTTLObservation(zone, pol, obs)
	_ = setLastDsObserved(kdb, zone, dsKeyids(obs), now)
	if len(dsKeyids(obs)) == 0 {
		return true
	}
	if err := reopenAlgRollParentStep(kdb, zone, obs); err != nil {
		lgSigner.Error("rollover: the parent holds DS for the zone, but the algorithm roll could not be sent back to the parent step; holding, will retry",
			"zone", zone, "err", err)
	}
	return false
}

// reopenAlgRollParentStep sends an insecure algorithm roll whose drain found
// a DS at the parent back through the ordinary parent path, in one
// transaction: the insecure flag cleared, the old head's drain clock
// cleared, and the phase set to pending-parent-push.
//
// pending-parent-push, because that is the step the parent now has to take:
// {DS(new)} replacing whatever it serves. The child side is long done -- the
// new KSK has been in the DNSKEY RRset since the spawn, well past
// propagation-delay plus the DNSKEY TTL -- so pending-child-publish would
// only serve that wait again; and pending-parent-observe would wait on a
// push the parent may have ignored while it had no DS. From the push on,
// everything is the ordinary roll's: rollover_in_progress is still set, the
// target set is still {DS(new)}, the observe insists the old head's DS is
// gone, and the confirm restarts the drain clock with the parent-DS-TTL
// margin. The clock is cleared rather than kept because the ordinary drain
// counts from the moment DS(old) is seen gone, not from the insecure
// confirm. The three writes cannot be split: the flag cleared with the
// clock still set would let the next tick withdraw on the ordinary margin,
// measured from the insecure confirm, while the parent still serves the old
// KSK's DS. With the clock cleared the roll is again before its confirm, so
// it may be aborted again too.
func reopenAlgRollParentStep(kdb *tdns.KeyDB, zone string, obs []dns.RR) error {
	tx, err := kdb.Begin("reopenAlgRollParentStep")
	if err != nil {
		return fmt.Errorf("begin: %w", err)
	}
	commit := false
	defer func() {
		if !commit {
			tx.Rollback()
		}
	}()
	if err := clearKskAlgRollParentInsecureTx(tx, zone); err != nil {
		return fmt.Errorf("clear the insecure flag: %w", err)
	}
	if err := clearKskAlgRollOldHeadRetireAtTx(tx, zone); err != nil {
		return fmt.Errorf("clear the old head's drain clock: %w", err)
	}
	if err := setRolloverPhaseTx(tx, zone, rolloverPhasePendingParentPush); err != nil {
		return fmt.Errorf("set phase: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit: %w", err)
	}
	commit = true
	lgRollover.Warn("rollover: the parent holds DS for the zone; the old-algorithm KSK is kept and the algorithm roll goes back through the ordinary parent step",
		"zone", zone, "observed_keyids", dsKeyids(obs))
	return nil
}

// dnssecKeyStateOf returns a key's state, or "" when the key does not
// exist.
func dnssecKeyStateOf(kdb *tdns.KeyDB, zone string, keyid uint16) (string, error) {
	var st string
	err := kdb.DB.QueryRow(`SELECT state FROM DnssecKeyStore WHERE zonename = ? AND keyid = ?`, zone, int(keyid)).Scan(&st)
	if err == sql.ErrNoRows {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	return st, nil
}

// completeKskAlgRollWithdraw ends a KSK algorithm rollover: in one
// transaction clear the roll marker, clear rollover_in_progress, and go
// idle. Nothing is left to push: the parent has served only the
// new-algorithm DS since the confirm (plan A4), and the withdrawn head
// no longer contributes to the target set. Pipeline-fill resumes on the
// next tick and refills the new-algorithm FIFO to num_ds; a multi-DS
// zone arms its own push from the idle branch as usual.
func completeKskAlgRollWithdraw(conf *tdns.Config, kdb *tdns.KeyDB, zone string, algRoll *KskAlgRollState) error {
	tx, err := kdb.Begin("completeKskAlgRollWithdraw")
	if err != nil {
		return fmt.Errorf("begin: %w", err)
	}
	commit := false
	defer func() {
		if !commit {
			tx.Rollback()
		}
	}()
	if err := clearKskAlgRollTx(tx, zone); err != nil {
		return fmt.Errorf("clear algorithm-roll state: %w", err)
	}
	if err := setRolloverInProgressTx(tx, zone, false); err != nil {
		return fmt.Errorf("clear rollover_in_progress: %w", err)
	}
	if err := setRolloverPhaseTx(tx, zone, rolloverPhaseIdle); err != nil {
		return fmt.Errorf("set phase idle: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit: %w", err)
	}
	commit = true
	lgRollover.Info("rollover: KSK algorithm rollover complete; the parent already serves only the new-algorithm DS",
		"zone", zone, "from", dns.AlgorithmToString[algRoll.FromAlg], "to", dns.AlgorithmToString[algRoll.ToAlg],
		"new_head", algRoll.NewHeadKeyID)
	tdns.TriggerResign(conf, zone)
	return nil
}

// scheduleFastObservePoll spawns a one-shot goroutine that fires the
// observe-phase poll exactly initial-wait after a successful UPDATE,
// independent of the worker tick cadence. Without this, the first
// parent-DS query is gated on the next KeyStateWorker tick, which can
// be up to kasp.check-interval seconds away — and if that exceeds
// attempt-timeout (= ds-publish-delay × 1.2 by default), the engine
// declares the attempt timed out before any poll has ever fired.
//
// The goroutine waits initial-wait seconds, then re-runs
// RolloverAutomatedTick for the same zone. RolloverAutomatedTick
// acquires the per-zone lock internally, so concurrent tick + fast-poll
// serialize cleanly. Daemon shutdown via ctx.Done() aborts the goroutine.
//
// Restart safety: if the daemon restarts while the goroutine is
// sleeping, the goroutine is gone but the DB state still carries
// observe_started_at + observe_next_poll_at. The next worker tick
// after restart picks up where this left off (at the cost of being
// bounded by check-interval — same as the pre-fix behavior). No state
// is lost; just slower recovery.
func scheduleFastObservePoll(ctx context.Context, deps RolloverEngineDeps, initial time.Duration) {
	if initial <= 0 {
		initial = tdns.DefaultConfirmInitialWait
	}
	if deps.Zone == nil {
		return
	}
	zone := deps.Zone.ZoneName
	// rolloverAutomatedForAllZones injects deps.Now as a closure that
	// returns the tick's frozen `now`. After the goroutine sleeps for
	// `initial`, that frozen time is stale — the tick handler would
	// see observe_next_poll_at as still in the future and skip the
	// poll. Reset Now to nil so the rerun's RolloverAutomatedTick
	// falls back to its time.Now() default. Copy deps so this
	// goroutine's mutation doesn't race the caller.
	fastDeps := deps
	fastDeps.Now = nil
	go func() {
		timer := time.NewTimer(initial)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		if err := RolloverAutomatedTick(ctx, fastDeps); err != nil {
			lgSigner.Debug("rollover: fast-poll tick error", "zone", zone, "err", err)
		}
	}()
}

// recordObserveTimeout stamps a per-key last_rollover_error on every
// SEP key in state=created that was waiting on confirmation of the
// [low, high] range, then delegates to handleAttemptFailed to
// increment the hardfail counter and decide whether to retry
// immediately or enter parent-push-softfail.
//
// Per-key stamping is purely diagnostic — status output renders the
// most recent error per key. The actual phase decision happens in
// handleAttemptFailed.
func recordObserveTimeout(kdb *tdns.KeyDB, zone string, low, high int, timeout time.Duration, pol *tdns.DnssecPolicy, now time.Time) {
	msg := fmt.Sprintf("DS observation timeout (%s): parent never published expected DS RRset", timeout)
	if low <= high {
		created, err := tdns.GetDnssecKeysByState(kdb, zone, tdns.DnskeyStateCreated)
		if err == nil {
			for i := range created {
				k := &created[i]
				if k.Flags&dns.SEP == 0 {
					continue
				}
				ri, ok, _ := RolloverIndexForKey(kdb, zone, k.KeyTag)
				if !ok || ri < low || ri > high {
					continue
				}
				_ = setLastRolloverError(kdb, zone, k.KeyTag, msg)
			}
		}
	}
	handleAttemptFailed(kdb, zone, pol, tdns.SoftfailParentPublishFailure, msg, now)
}

// waitingForParentDelay returns the capped softfail-delay used by
// child-config:waiting-for-parent. Falls back to the policy's
// SoftfailDelay (or defaults) but never exceeds waitingForParentBackoffCap.
// Pure helper, table-tested.
func waitingForParentDelay(pol *tdns.DnssecPolicy) time.Duration {
	var softfailDelay time.Duration
	if pol != nil {
		softfailDelay = pol.Rollover.SoftfailDelay
		if softfailDelay <= 0 {
			softfailDelay = tdns.DerivedSoftfailDelay(pol.Rollover.DsPublishDelay)
		}
	} else {
		softfailDelay = tdns.DefaultSoftfailDelayMinimum
	}
	if softfailDelay > waitingForParentBackoffCap {
		softfailDelay = waitingForParentBackoffCap
	}
	return softfailDelay
}

// handleAttemptFailed is the shared decision point for any failed
// rollover attempt — push error, push non-NOERROR, observe timeout.
// Increments the hardfail counter and decides the next phase:
//
//   - count < max-attempts-before-backoff → stay in / return to
//     pending-parent-push (retry on the very next tick).
//   - count >= max-attempts-before-backoff → enter parent-push-softfail
//     (long-term mode; one probe per softfail-delay forever).
//
// Special-case: child-config:waiting-for-parent never increments
// hardfail_count and always enters softfail mode immediately with the
// backoff capped at 1h. The parent has lost the ability to consume
// our push entirely (no usable DSYNC scheme advertised); there is
// nothing on the child side that retrying-faster would help. The
// engine probes forever at the 1h cap until DSYNC reappears, at which
// point the next probe succeeds and resetHardfailCount + clearLastSoftfail
// run via the confirmed-observation path.
//
// Records the failure category and detail in either case so status
// output can show what went wrong. Errors from the underlying writes
// are logged but not propagated — the caller's tick-level error path
// is for things that prevent the engine from advancing at all.
func handleAttemptFailed(kdb *tdns.KeyDB, zone string, pol *tdns.DnssecPolicy, category, detail string, now time.Time) {
	if category == tdns.SoftfailChildConfigWaitingForParent {
		// Indefinite softfail with 1h cap; do NOT increment hardfail_count.
		softfailDelay := waitingForParentDelay(pol)
		nextPush := now.Add(softfailDelay).Add(jitterUpTo(5 * time.Minute))
		if err := setSoftfail(kdb, zone, category, detail, now, nextPush); err != nil {
			lgSigner.Warn("rollover: setSoftfail (waiting-for-parent) failed", "zone", zone, "err", err)
		}
		if err := SetRolloverPhase(kdb, zone, rolloverPhasePushSoftfail); err != nil {
			lgSigner.Warn("rollover: set phase parent-push-softfail (waiting-for-parent) failed", "zone", zone, "err", err)
		}
		lgSigner.Warn("rollover: parent advertises no usable DSYNC scheme; halting until restored",
			"zone", zone, "category", category, "next_probe_at", nextPush.Format(time.RFC3339))
		return
	}
	n, err := incrementHardfailCount(kdb, zone)
	if err != nil {
		lgSigner.Warn("rollover: increment hardfail_count failed", "zone", zone, "err", err)
		return
	}
	maxAttempts := tdns.DefaultMaxAttemptsBeforeBackoff
	var softfailDelay time.Duration
	if pol != nil {
		if pol.Rollover.MaxAttemptsBeforeBackoff > 0 {
			maxAttempts = pol.Rollover.MaxAttemptsBeforeBackoff
		}
		softfailDelay = pol.Rollover.SoftfailDelay
		if softfailDelay <= 0 {
			softfailDelay = tdns.DerivedSoftfailDelay(pol.Rollover.DsPublishDelay)
		}
	} else {
		softfailDelay = tdns.DefaultSoftfailDelayMinimum
	}
	if n >= maxAttempts {
		nextPush := now.Add(softfailDelay).Add(jitterUpTo(5 * time.Minute))
		if err := setSoftfail(kdb, zone, category, detail, now, nextPush); err != nil {
			lgSigner.Warn("rollover: setSoftfail (entering softfail) failed", "zone", zone, "err", err)
		}
		// Leave observe schedule in place — polling continues during
		// softfail-delay, which is what gives the engine its
		// auto-recovery property when the operator fixes the parent.
		if err := SetRolloverPhase(kdb, zone, rolloverPhasePushSoftfail); err != nil {
			lgSigner.Warn("rollover: set phase parent-push-softfail failed", "zone", zone, "err", err)
		}
		lgSigner.Warn("rollover: initial flurry exhausted, entering softfail long-term mode",
			"zone", zone, "attempts", n, "category", category, "next_probe_at", nextPush.Format(time.RFC3339))
		return
	}
	// Mid-flurry retry: clear observe schedule (the failed attempt's
	// observe state is irrelevant; the next push starts fresh) and
	// transition back to pending-parent-push so the next tick sends
	// a fresh UPDATE.
	if err := setSoftfail(kdb, zone, category, detail, now, time.Time{}); err != nil {
		lgSigner.Warn("rollover: setSoftfail (mid-flurry) failed", "zone", zone, "err", err)
	}
	_ = clearObserveSchedule(kdb, zone)
	if err := SetRolloverPhase(kdb, zone, rolloverPhasePendingParentPush); err != nil {
		lgSigner.Warn("rollover: set phase pending-parent-push failed", "zone", zone, "err", err)
	}
	lgSigner.Warn("rollover: parent push failed, retrying immediately",
		"zone", zone, "attempt", n, "max_attempts", maxAttempts, "category", category)
}

// scheduleNextObservePoll advances the backoff interval for the next parent
// DS query. Doubles the current backoff up to pollMax. Updates
// observe_next_poll_at and observe_backoff_seconds.
func scheduleNextObservePoll(kdb *tdns.KeyDB, zone string, row *RolloverZoneRow, now time.Time, pollMax time.Duration) {
	cur := time.Duration(0)
	if row != nil && row.ObserveBackoffSecs.Valid {
		cur = time.Duration(row.ObserveBackoffSecs.Int64) * time.Second
	}
	next := cur * 2
	if next <= 0 {
		next = 2 * time.Second
	}
	if next > pollMax {
		next = pollMax
	}
	started := time.Time{}
	if row != nil {
		if t, ok := parseOptionalTime(row.ObserveStartedAt); ok {
			started = t
		}
	}
	if err := setObserveSchedule(kdb, zone, started, now.Add(next), int(next.Seconds())); err != nil {
		lgSigner.Warn("rollover: set next observe poll", "zone", zone, "err", err)
	}
}

// dsKeyids extracts the KeyTag from each DS RR in the slice. Used by
// the observe-poll path to persist the last observed keyid set
// (last_ds_observed_keyids on RolloverZoneState) regardless of
// whether it matches expected.
func dsKeyids(rrs []dns.RR) []uint16 {
	out := make([]uint16, 0, len(rrs))
	for _, rr := range rrs {
		if ds, ok := rr.(*dns.DS); ok {
			out = append(out, ds.KeyTag)
		}
	}
	return out
}

func parseOptionalTime(s sql.NullString) (time.Time, bool) {
	if !s.Valid {
		return time.Time{}, false
	}
	t, err := time.Parse(time.RFC3339, s.String)
	if err != nil {
		return time.Time{}, false
	}
	return t, true
}

// TransitionRolloverKskDsPublishedToPublished advances each SEP key
// from ds-published to published — the state in which the DNSKEY is
// in the served zone but propagation is not yet complete. The
// transition fires at T_publish per spec §4.7:
//
//	T_publish_i = T_roll_i − child_prop − DNSKEY_TTL
//
// where T_roll_i = active.active_at + i × KSK.Lifetime, child_prop is
// kasp.propagation-delay (the configured estimate of how long it takes
// the new RRset to reach all child secondaries), and DNSKEY_TTL is the
// served-wire TTL of the DNSKEY RRset. The − DNSKEY_TTL term guarantees
// the cache-flush invariant E3:
//
//	T_DNSKEY_pub_n + child_prop + DNSKEY_TTL ≤ T_roll_n
//
// Subsequent transition: published → standby fires once propagation is
// confirmed complete (max(T_published+child_prop+DNSKEY_TTL,
// T_ds_observed+parent_prop+DS_TTL) ≤ now), driven by
// transitionPublishedToStandbyForZone.
//
// DNSKEY_TTL is resolved per-zone via effectiveServedDnskeyTTL:
// min(pol.TTLS.DNSKEY, pol.TTLS.MaxServed) when both set, otherwise
// the one set value, otherwise the observed max_observed_ttl from the
// keystore. When none are known (zone has never been signed yet and
// policy has no TTL hints), the engine defers this transition to the
// next tick — the condition clears as soon as the first SignZone
// populates max_observed_ttl.
//
// Why not "advance after DS has been observed for propagationDelay
// seconds": that rule unconditionally advances every ds-published key
// shortly after its DS is seen at the parent, which puts the DNSKEY for
// every published into the zone. For multi-DS the operational intent
// is to keep DNSKEY material *out* of the zone for keys whose rollover
// is far in the future — DS hashes are post-quantum-opaque, but
// DNSKEYs reveal the public key. Pre-publication only has to satisfy
// the cache-flush invariant for the immediately-upcoming rollover; for
// keys further out, leave them in ds-published until their own
// T_publish comes around.
//
// Corner case: when propagationDelay+dnskey_ttl > KSK.Lifetime,
// T_publish_i for a key that's i slots out can land before
// T_publish_{i-1}'s rollover fires, meaning multiple keys may need
// DNSKEYs simultaneously. The per-promotion-position computation
// handles this correctly — each key is governed by its own T_publish.
func TransitionRolloverKskDsPublishedToPublished(ctx context.Context, conf *tdns.Config, kdb *tdns.KeyDB, now time.Time, propagationDelay time.Duration) {
	if err := ctx.Err(); err != nil {
		return
	}
	keys, err := tdns.GetDnssecKeysByState(kdb, "", tdns.DnskeyStateDsPublished)
	if err != nil {
		lgSigner.Error("rollover: list ds-published keys", "err", err)
		return
	}

	// Group ds-published SEP keys by zone.
	byZone := map[string][]*tdns.DnssecKeyWithTimestamps{}
	for i := range keys {
		k := &keys[i]
		if k.Flags&dns.SEP == 0 {
			continue
		}
		byZone[k.ZoneName] = append(byZone[k.ZoneName], k)
	}

	for zoneName, dsPubs := range byZone {
		if err := ctx.Err(); err != nil {
			return
		}
		zd, ok := tdns.Zones.Get(zoneName)
		if !ok || zd.DnssecPolicy == nil || zd.DnssecPolicy.Rollover.Method != tdns.RolloverMethodMultiDS || tdns.ZoneOwned(zd) {
			continue
		}
		pol := zd.DnssecPolicy
		deps := RolloverEngineDeps{
			Conf:             conf,
			KDB:              kdb,
			Zone:             zd,
			Policy:           pol,
			Logger:           lgSigner,
			PropagationDelay: propagationDelay,
			Now:              func() time.Time { return now },
		}
		transitionDsPublishedToPublishedForZone(deps, dsPubs)
	}
}

// transitionDsPublishedToPublishedForZone applies the E12 ds-published→
// published promotion for one zone. Per-zone counterpart of
// TransitionRolloverKskDsPublishedToPublished. Both share the per-zone
// logic but the global wrapper batches GetDnssecKeysByState across all
// zones (cheaper than N queries). tdns-mp can call this directly when
// it has a single zone in hand.
//
// dsPubs is the pre-filtered list of ds-published SEP keys for the
// zone. deps must have KDB, Zone, Policy, Logger, PropagationDelay,
// and Now populated.
func transitionDsPublishedToPublishedForZone(deps RolloverEngineDeps, dsPubs []*tdns.DnssecKeyWithTimestamps) {
	if deps.Zone.HasAutoRolloverImpactingError() {
		return
	}
	zoneName := deps.Zone.ZoneName
	pol := deps.Policy
	kdb := deps.KDB
	now := deps.Now()

	// Resolve the served DNSKEY TTL for E12. Defer this zone if no
	// TTL is yet knowable — the condition clears after the first
	// SignZone populates max_observed_ttl.
	dnskeyTTL, ok := effectiveServedDnskeyTTL(kdb, zoneName, pol)
	if !ok {
		deps.Logger.Debug("rollover: deferring ds-published→standby; DNSKEY TTL not yet observable",
			"zone", zoneName)
		return
	}

	// No scheduled lifetime (unset, or forever) means no T_roll to publish
	// towards, so the scheduled rule below cannot run. See
	// transitionDsPublishedForManualRollover for what replaces it.
	if !tdns.LifetimeSchedulesRoll(pol.KSK.Lifetime) {
		sortDsPublishedByPromotionOrder(kdb, zoneName, dsPubs)
		transitionDsPublishedForManualRollover(deps, dsPubs, dnskeyTTL)
		return
	}

	// Anchor T_roll on the active KSK's active_at.
	active, err := tdns.GetDnssecKeysByState(kdb, zoneName, tdns.DnskeyStateActive)
	if err != nil {
		return
	}
	var activeKid uint16
	for i := range active {
		if active[i].Flags&dns.SEP != 0 {
			activeKid = active[i].KeyTag
			break
		}
	}
	if activeKid == 0 {
		return
	}
	activeAt, err := RolloverKeyActiveAt(kdb, zoneName, activeKid)
	if err != nil {
		return
	}
	// A pending manual request is an anchor too, on a zone whose lifetime
	// does schedule a roll. `asap` persists manual_rollover_earliest computed
	// as if the next-up key were published now; if only the cadence could
	// publish it, the request would wait until this key's own T_publish --
	// weeks out for a long lifetime -- while rolloverDue waits for a standby
	// (tdns#609). A zone with no scheduled lifetime (unset or forever) never
	// gets here: transitionDsPublishedForManualRollover handles it above.
	var manualAt *time.Time
	if row, rerr := LoadRolloverZoneRow(kdb, zoneName); rerr != nil {
		deps.Logger.Warn("rollover: manual anchor lookup failed; using the scheduled anchor only",
			"zone", zoneName, "err", rerr)
	} else if row != nil && row.ManualRolloverEarliest.Valid {
		if t, perr := time.Parse(time.RFC3339, strings.TrimSpace(row.ManualRolloverEarliest.String)); perr == nil {
			manualAt = &t
		} else {
			deps.Logger.Warn("rollover: invalid manual_rollover_earliest; using the scheduled anchor only",
				"zone", zoneName, "value", row.ManualRolloverEarliest.String, "err", perr)
		}
	}
	if activeAt == nil && manualAt == nil {
		return
	}

	// Slot offset: the number of SEP keys *already* in the standby
	// state for this zone. Each of those occupies one of the next
	// promotion slots (slot 1 = oldest published_at = next-up); a
	// ds-published key promoting to standby joins the queue *after*
	// them.
	//
	// Without this offset the loop below assigns slot=i+1 starting
	// from 1 for any ds-published key, which is correct only when
	// no standby SEP keys exist. With existing standbys the slot
	// number is off by exactly the standby count — making T_roll
	// (and therefore T_publish) compute against the wrong rollover
	// cycle and promoting the DNSKEY into the served zone many
	// minutes before its actual rollover. Operational consequence:
	// quantum-opacity goal violated; DNSKEY public key visible in
	// the zone way ahead of need.
	standbyCount, err := countDnskeyInZoneSEPKeys(kdb, zoneName)
	inZoneKnown := err == nil
	if err != nil {
		deps.Logger.Warn("rollover: countDnskeyInZoneSEPKeys failed; defaulting to 0",
			"zone", zoneName, "err", err)
		standbyCount = 0
	}

	sortDsPublishedByPromotionOrder(kdb, zoneName, dsPubs)

	lifetime := time.Duration(pol.KSK.Lifetime) * time.Second
	promoted := false
	for i, k := range dsPubs {
		// Promotion position. i=0 is the first ds-published key
		// (oldest ds_observed_at). Its rollover slot is
		// standbyCount+1: standby keys 1..standbyCount activate
		// first, this key activates after them.
		slot := standbyCount + i + 1
		var tRoll time.Time
		if activeAt != nil {
			tRoll = activeAt.Add(time.Duration(slot) * lifetime)
		}
		// The manual request names the roll time of the next-up key only,
		// and only when no SEP key already has its DNSKEY in the zone -- the
		// same guard as transitionDsPublishedForManualRollover. A successor
		// already in the zone is the one the rollover will use; exposing a
		// second public key early, or on a count we could not read, is what
		// multi-DS exists to avoid.
		if i == 0 && manualAt != nil && inZoneKnown && standbyCount == 0 && (activeAt == nil || manualAt.Before(tRoll)) {
			tRoll = *manualAt
		}
		if tRoll.IsZero() {
			break
		}
		// E12: T_publish = T_roll − child_prop − DNSKEY_TTL.
		tPublish := tRoll.Add(-(deps.PropagationDelay + dnskeyTTL))
		if now.Before(tPublish) {
			// Sorted by promotion order; later keys have
			// strictly later tPublish (by exactly `lifetime`).
			// Nothing more to do for this zone this tick.
			break
		}
		if err := tdns.UpdateDnssecKeyState(kdb, zoneName, k.KeyTag, tdns.DnskeyStatePublished); err != nil {
			deps.Logger.Error("rollover: ds-published→published failed",
				"zone", zoneName, "keyid", k.KeyTag, "err", err)
			continue
		}
		if err := setRolloverKeyPublishedAt(kdb, zoneName, k.KeyTag, now); err != nil {
			deps.Logger.Warn("rollover: published_at stamp failed",
				"zone", zoneName, "keyid", k.KeyTag, "err", err)
		}
		deps.Logger.Info("rollover: ds-published→published",
			"zone", zoneName, "keyid", k.KeyTag,
			"slot", slot,
			"in_zone_offset", standbyCount,
			"t_roll", tRoll.UTC().Format(time.RFC3339),
			"t_publish", tPublish.UTC().Format(time.RFC3339),
			"dnskey_ttl", dnskeyTTL.String(),
			"child_prop", deps.PropagationDelay.String())
		promoted = true
	}
	if promoted {
		// One resign covers the whole batch — multiple per-key
		// triggerResign calls would just enqueue duplicate sign
		// jobs for the same zone state change.
		tdns.TriggerResign(deps.Conf, zoneName)
	}
}

// TransitionRolloverKskPublishedToStandby advances each SEP key from
// the "published" state (DNSKEY in zone, propagation incomplete) to
// the genuine "standby" state (propagation confirmed complete, ready
// for AtomicRollover). The transition fires when *both* of:
//
//	now ≥ T_published + child_prop + DNSKEY_TTL    (DNSKEY propagated)
//	now ≥ T_ds_observed + parent_prop + DS_TTL     (DS propagated)
//
// — the second clause covers the rare case where the parent's DS RRset
// reached its observed state more recently than the child's DNSKEY.
// In typical pipelines T_published ≫ T_ds_observed, so the DNSKEY
// gate dominates.
//
// Stamps standby_at on success — the moment the engine confirmed
// propagation. AtomicRollover gates standby→active on
// standby_at + rollover.standby_time (a configurable pause; see
// C19).
//
// Operator note: this transition gives the engine a state where it
// has done all the cache-flush waiting and the key is genuinely ready
// to fire. asap can then queue an AtomicRollover at standby_at + 0
// without violating cache-flush invariants.
func TransitionRolloverKskPublishedToStandby(ctx context.Context, conf *tdns.Config, kdb *tdns.KeyDB, now time.Time, propagationDelay time.Duration) {
	if err := ctx.Err(); err != nil {
		return
	}
	keys, err := tdns.GetDnssecKeysByState(kdb, "", tdns.DnskeyStatePublished)
	if err != nil {
		lgSigner.Error("rollover: list published keys", "err", err)
		return
	}
	byZone := map[string][]*tdns.DnssecKeyWithTimestamps{}
	for i := range keys {
		k := &keys[i]
		// SEP-only — published is also used for ZSKs but the new
		// genuine-standby semantic only applies to KSKs (multi-DS
		// rollover pipeline). ZSK published → standby uses the
		// transitionPublishedToStandby (non-rollover) path.
		if k.Flags&dns.SEP == 0 {
			continue
		}
		byZone[k.ZoneName] = append(byZone[k.ZoneName], k)
	}
	for zoneName, pubs := range byZone {
		if err := ctx.Err(); err != nil {
			return
		}
		zd, ok := tdns.Zones.Get(zoneName)
		if !ok || zd.DnssecPolicy == nil || zd.DnssecPolicy.Rollover.Method != tdns.RolloverMethodMultiDS || tdns.ZoneOwned(zd) {
			continue
		}
		pol := zd.DnssecPolicy
		deps := RolloverEngineDeps{
			Conf:             conf,
			KDB:              kdb,
			Zone:             zd,
			Policy:           pol,
			Logger:           lgSigner,
			PropagationDelay: propagationDelay,
			Now:              func() time.Time { return now },
		}
		transitionPublishedToStandbyForZone(deps, pubs)
	}
}

// transitionPublishedToStandbyForZone is the per-zone counterpart of
// TransitionRolloverKskPublishedToStandby. tdns-mp can call this
// directly when it has a single zone in hand.
func transitionPublishedToStandbyForZone(deps RolloverEngineDeps, pubs []*tdns.DnssecKeyWithTimestamps) {
	if deps.Zone.HasAutoRolloverImpactingError() {
		return
	}
	zoneName := deps.Zone.ZoneName
	pol := deps.Policy
	kdb := deps.KDB
	now := deps.Now()

	dnskeyTTL, dnskeyTTLKnown := effectiveServedDnskeyTTL(kdb, zoneName, pol)
	if !dnskeyTTLKnown {
		// Same defer-this-tick treatment as the prior transition.
		// Without a DNSKEY TTL we can't compute the propagation gate.
		deps.Logger.Debug("rollover: deferring published→standby; DNSKEY TTL not yet observable",
			"zone", zoneName)
		return
	}
	dsTTL, dsTTLKnown := resolveDSTTL(deps.Zone, pol)
	parentProp := pol.Rollover.DsPublishDelay

	promoted := false
	for _, k := range pubs {
		// child-side gate: T_published + child_prop + DNSKEY_TTL ≤ now.
		tPublished, err := RolloverKeyPublishedAt(kdb, zoneName, k.KeyTag)
		if err != nil || tPublished == nil {
			deps.Logger.Debug("rollover: published→standby skipped; no published_at",
				"zone", zoneName, "keyid", k.KeyTag)
			continue
		}
		dnskeyReadyAt := tPublished.Add(deps.PropagationDelay + dnskeyTTL)
		if now.Before(dnskeyReadyAt) {
			continue
		}
		// parent-side gate: T_ds_observed + parent_prop + DS_TTL ≤ now.
		// Cache-flush invariant E1 requires the full parent-side window
		// has elapsed before promoting. If DS_TTL is unknown, or no DS
		// observation has been recorded yet, defer — promoting on the
		// DNSKEY gate alone would risk validators still holding the
		// stale parent DS RRset.
		if !dsTTLKnown {
			deps.Logger.Debug("rollover: deferring published→standby; DS TTL not yet observable",
				"zone", zoneName, "keyid", k.KeyTag)
			continue
		}
		tDsObs, err := RolloverKeyDsObservedAt(kdb, zoneName, k.KeyTag)
		if err != nil || tDsObs == nil {
			deps.Logger.Debug("rollover: deferring published→standby; no DS observation yet",
				"zone", zoneName, "keyid", k.KeyTag, "err", err)
			continue
		}
		dsReadyAt := tDsObs.Add(parentProp + dsTTL)
		if now.Before(dsReadyAt) {
			continue
		}

		if err := tdns.UpdateDnssecKeyState(kdb, zoneName, k.KeyTag, tdns.DnskeyStateStandby); err != nil {
			deps.Logger.Error("rollover: published→standby failed",
				"zone", zoneName, "keyid", k.KeyTag, "err", err)
			continue
		}
		if err := setRolloverKeyStandbyAt(kdb, zoneName, k.KeyTag, now); err != nil {
			deps.Logger.Warn("rollover: standby_at stamp failed",
				"zone", zoneName, "keyid", k.KeyTag, "err", err)
		}
		deps.Logger.Info("rollover: published→standby",
			"zone", zoneName, "keyid", k.KeyTag,
			"published_at", tPublished.UTC().Format(time.RFC3339),
			"dnskey_ready_at", dnskeyReadyAt.UTC().Format(time.RFC3339),
			"dnskey_ttl", dnskeyTTL.String(),
			"child_prop", deps.PropagationDelay.String())
		promoted = true
	}
	if promoted {
		tdns.TriggerResign(deps.Conf, zoneName)
	}
}

// countDnskeyInZoneSEPKeys returns the number of SEP keys whose DNSKEY
// is currently in the served zone — that is, keys in either of the
// "published" or "standby" states (post-C18 split). Used by
// transitionDsPublishedToPublishedForZone to compute the slot offset
// for ds-published keys: a ds-published key promoting joins the
// rollover queue *after* the keys whose DNSKEYs are already in the
// zone, not at slot 1.
func countDnskeyInZoneSEPKeys(kdb *tdns.KeyDB, zone string) (int, error) {
	n := 0
	for _, st := range []string{tdns.DnskeyStatePublished, tdns.DnskeyStateStandby} {
		keys, err := tdns.GetDnssecKeysByState(kdb, zone, st)
		if err != nil {
			return 0, err
		}
		for i := range keys {
			if keys[i].Flags&dns.SEP != 0 {
				n++
			}
		}
	}
	return n, nil
}

// dsPubsRolloverIndexLess compares two ds-published SEP keys by
// rollover_index ascending, falling back to KeyTag when the index
// can't be resolved. Helper for the ds-published→standby promotion
// sort (ties on ds_observed_at).
func dsPubsRolloverIndexLess(kdb *tdns.KeyDB, zone string, a, b uint16) bool {
	ia, aOK, _ := RolloverIndexForKey(kdb, zone, a)
	ib, bOK, _ := RolloverIndexForKey(kdb, zone, b)
	switch {
	case aOK && bOK:
		if ia != ib {
			return ia < ib
		}
		return a < b
	case aOK:
		// b has no index — sort it to the back.
		return true
	case bOK:
		return false
	default:
		return a < b
	}
}

// effectiveServedDnskeyTTL returns the DNSKEY TTL the engine should
// subtract from T_roll for E12 (T_publish = T_roll − child_prop −
// DNSKEY_TTL). Resolution order:
//
//  1. min(pol.TTLS.DNSKEY, pol.TTLS.MaxServed) when both are set
//     (the served wire TTL — E13 form).
//  2. The single one set, when only one is set.
//  3. LoadZoneSigningMaxTTL — the value observed from served RRset
//     headers in the most recent SignZone pass.
//
// Returns (0, false) when none of these is positive: the zone has no
// TTL hints in policy and has never been signed. Caller defers the
// transition; condition clears after first SignZone.
func effectiveServedDnskeyTTL(kdb *tdns.KeyDB, zone string, pol *tdns.DnssecPolicy) (time.Duration, bool) {
	dnskey := pol.TTLS.DNSKEY
	maxServed := pol.TTLS.MaxServed
	var seconds uint32
	switch {
	case dnskey > 0 && maxServed > 0:
		if dnskey < maxServed {
			seconds = dnskey
		} else {
			seconds = maxServed
		}
	case dnskey > 0:
		seconds = dnskey
	case maxServed > 0:
		seconds = maxServed
	default:
		obs, err := tdns.LoadZoneSigningMaxTTL(kdb, zone)
		if err != nil || obs == 0 {
			return 0, false
		}
		seconds = obs
	}
	return time.Duration(seconds) * time.Second, true
}

// PromoteStandbyKskIfNoActive activates one standby KSK when the zone has none (bootstrap).
func PromoteStandbyKskIfNoActive(conf *tdns.Config, kdb *tdns.KeyDB, zone string) {
	if _, owned := tdns.ZoneOwnedByName(zone); owned {
		return
	}
	zone = dns.Fqdn(zone)
	active, err := tdns.GetDnssecKeysByState(kdb, zone, tdns.DnskeyStateActive)
	if err != nil {
		return
	}
	for i := range active {
		if active[i].Flags&dns.SEP != 0 {
			return
		}
	}
	standby, err := tdns.GetDnssecKeysByState(kdb, zone, tdns.DnskeyStateStandby)
	if err != nil {
		return
	}
	var best *tdns.DnssecKeyWithTimestamps
	for i := range standby {
		k := &standby[i]
		if k.Flags&dns.SEP == 0 {
			continue
		}
		if best == nil || k.KeyTag < best.KeyTag {
			best = k
		}
	}
	if best == nil {
		return
	}
	if err := tdns.UpdateDnssecKeyState(kdb, zone, best.KeyTag, tdns.DnskeyStateActive); err != nil {
		lgSigner.Error("rollover: standby→active (bootstrap) failed", "zone", zone, "keyid", best.KeyTag, "err", err)
		return
	}
	// Stamp active_at and assign the next active_seq atomically.
	tx, err := kdb.Begin("PromoteStandbyKskIfNoActive")
	if err != nil {
		lgSigner.Warn("rollover: bootstrap promote stamp tx begin failed", "zone", zone, "err", err)
	} else {
		commit := false
		if err := setRolloverKeyActiveAtTx(tx, zone, best.KeyTag, time.Now().UTC()); err != nil {
			lgSigner.Warn("rollover: active_at stamp failed (bootstrap)", "zone", zone, "keyid", best.KeyTag, "err", err)
		} else if seq, err := nextActiveSeqTx(tx, zone); err != nil {
			lgSigner.Warn("rollover: next active_seq failed (bootstrap)", "zone", zone, "err", err)
		} else if err := setRolloverKeyActiveSeqTx(tx, zone, best.KeyTag, seq); err != nil {
			lgSigner.Warn("rollover: active_seq stamp failed (bootstrap)", "zone", zone, "keyid", best.KeyTag, "err", err)
		} else if err := tx.Commit(); err != nil {
			lgSigner.Warn("rollover: bootstrap promote stamp tx commit failed", "zone", zone, "err", err)
		} else {
			commit = true
		}
		if !commit {
			tx.Rollback()
		}
	}
	lgSigner.Info("rollover: promoted standby KSK to active (no active KSK)", "zone", zone, "keyid", best.KeyTag)
	tdns.TriggerResign(conf, zone)
}

func rolloverAutomatedForAllZones(ctx context.Context, conf *tdns.Config, kdb *tdns.KeyDB, propagationDelay time.Duration, now time.Time) {
	imr := conf.Internal.ImrEngine
	nowFn := func() time.Time { return now }
	for _, zd := range tdns.Zones.Items() {
		if !zd.SignsHere() {
			continue
		}
		if zd.Option(tdns.OptMultiProvider) {
			continue
		}
		if zd.DnssecPolicy == nil {
			continue
		}
		var notifyq chan tdns.NotifyRequest
		if conf.Internal.NotifyQ != nil {
			notifyq = conf.Internal.NotifyQ
		}
		var updateq chan tdns.UpdateRequest
		if kdb != nil {
			updateq = kdb.UpdateQ
		}
		deps := RolloverEngineDeps{
			Conf:             conf,
			KDB:              kdb,
			Zone:             zd,
			Imr:              imr,
			NotifyQ:          notifyq,
			InternalUpdateQ:  updateq,
			DelegationSyncQ:  conf.Internal.DelegationSyncQ,
			Policy:           zd.DnssecPolicy,
			AcquireLock:      defaultAcquireRolloverLock,
			Logger:           lgSigner,
			PropagationDelay: propagationDelay,
			Now:              nowFn,
		}
		if err := RolloverAutomatedTick(ctx, deps); err != nil {
			lgSigner.Error("rollover: tick error", "zone", zd.ZoneName, "err", err)
		}
	}
}

// rolloverDue returns (due, manual, err). due == true means the zone should
// fire AtomicRollover this tick. manual == true means the trigger was a
// manual-ASAP request (callers must clear manual_rollover_* on success).
//
// Two independent triggers, OR'd:
//
//  1. Scheduled: active SEP KSK has lived past policy.ksk.lifetime.
//  2. Manual:    operator set manual_rollover_earliest <= now via `rollover asap`.
//
// Both require: no rollover in progress (caller-checked) and a standby SEP
// key exists.
func rolloverDue(kdb *tdns.KeyDB, zone string, pol *tdns.DnssecPolicy, row *RolloverZoneRow, now time.Time) (due bool, manual bool, err error) {
	if pol == nil || row == nil {
		return false, false, nil
	}

	// At least one standby SEP key must exist for either trigger.
	standby, err := tdns.GetDnssecKeysByState(kdb, zone, tdns.DnskeyStateStandby)
	if err != nil {
		return false, false, fmt.Errorf("list standby keys: %w", err)
	}
	haveStandby := false
	for i := range standby {
		if standby[i].Flags&dns.SEP != 0 {
			haveStandby = true
			break
		}
	}
	if !haveStandby {
		return false, false, nil
	}

	// Manual-ASAP: take precedence so operator action is honored even when
	// scheduled would also fire. Bypasses the standby_time pause: an
	// operator running asap is overriding the natural-cadence rollover,
	// and the pause is part of that natural cadence.
	if row.ManualRolloverEarliest.Valid && strings.TrimSpace(row.ManualRolloverEarliest.String) != "" {
		if t, e := time.Parse(time.RFC3339, strings.TrimSpace(row.ManualRolloverEarliest.String)); e == nil {
			if !now.Before(t) {
				return true, true, nil
			}
		} else {
			lgSigner.Warn("rollover: invalid manual_rollover_earliest", "zone", zone, "value", row.ManualRolloverEarliest.String, "err", e)
		}
	}

	// Scheduled. An unset lifetime, and "forever", both mean never expires.
	if !tdns.LifetimeSchedulesRoll(pol.KSK.Lifetime) {
		return false, false, nil
	}
	lifetime := time.Duration(pol.KSK.Lifetime) * time.Second
	active, err := tdns.GetDnssecKeysByState(kdb, zone, tdns.DnskeyStateActive)
	if err != nil {
		return false, false, fmt.Errorf("list active keys: %w", err)
	}
	var activeKid uint16
	for i := range active {
		if active[i].Flags&dns.SEP != 0 {
			activeKid = active[i].KeyTag
			break
		}
	}
	if activeKid == 0 {
		return false, false, nil
	}
	at, err := RolloverKeyActiveAt(kdb, zone, activeKid)
	if err != nil {
		return false, false, fmt.Errorf("active_at lookup: %w", err)
	}
	if at == nil {
		return false, false, nil
	}
	if now.Sub(*at) < lifetime {
		return false, false, nil
	}
	// Natural cadence has elapsed. Gate on the next-up standby having
	// been in genuine-standby for at least standby_time.
	//
	// pickEarliestStandbySEP picks the next-up standby by oldest
	// published_at (= AtomicRollover's selection). Read its
	// standby_at — set by transitionPublishedToStandbyForZone — and
	// require standby_at + standby_time ≤ now.
	//
	// Defensive: a standby key with NULL standby_at is one that hasn't
	// been through the new transition yet (e.g. legacy data not yet
	// migrated). In that case, fall back to the lifetime check alone
	// — same behavior as before C19.
	standbyKid, err := pickEarliestStandbySEP(kdb, zone)
	if err != nil {
		return false, false, fmt.Errorf("pick standby: %w", err)
	}
	if standbyKid != 0 {
		standbyAt, err := RolloverKeyStandbyAt(kdb, zone, standbyKid)
		if err == nil && standbyAt != nil {
			pause := pol.Rollover.StandbyTime
			if pause > 0 && now.Before(standbyAt.Add(pause)) {
				return false, false, nil
			}
		}
	}
	return true, false, nil
}

// EffectiveMarginForZone is the exported alias used by the auto-rollover
// status CLI to estimate the next pending-child-withdraw transition.
func EffectiveMarginForZone(kdb *tdns.KeyDB, zone string, pol *tdns.DnssecPolicy) (time.Duration, error) {
	return effectiveMarginForZone(kdb, zone, pol)
}

// effectiveMarginForZone returns max(policy.clamping.margin, max_observed_ttl)
// for the zone. Used by pending-child-withdraw to bound the wait by both the
// configured margin and the longest-lived RRSIG that could still be cached at
// resolvers. max_observed_ttl is whatever the most recent SignZone pass
// recorded; 0 if the zone has not yet completed a sign pass.
func effectiveMarginForZone(kdb *tdns.KeyDB, zone string, pol *tdns.DnssecPolicy) (time.Duration, error) {
	margin := pol.Clamping.Margin
	maxTTL, err := tdns.LoadZoneSigningMaxTTL(kdb, zone)
	if err != nil {
		return margin, err
	}
	ttlDur := time.Duration(maxTTL) * time.Second
	if ttlDur > margin {
		return ttlDur, nil
	}
	return margin, nil
}

// completeRolloverWithdraw is called when the last retired SEP key has been
// removed: clear rollover_in_progress and return the zone to idle. The next
// idle tick re-evaluates the DS set and arms a fresh push if needed (the
// retired key's DS dropping out is the typical trigger).
func completeRolloverWithdraw(conf *tdns.Config, kdb *tdns.KeyDB, zone string) error {
	tx, err := kdb.Begin("completeRolloverWithdraw")
	if err != nil {
		return fmt.Errorf("begin: %w", err)
	}
	commit := false
	defer func() {
		if !commit {
			tx.Rollback()
		}
	}()
	if err := setRolloverInProgressTx(tx, zone, false); err != nil {
		return fmt.Errorf("clear rollover_in_progress: %w", err)
	}
	if err := setRolloverPhaseTx(tx, zone, rolloverPhaseIdle); err != nil {
		return fmt.Errorf("reset phase: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit: %w", err)
	}
	commit = true
	lgSigner.Info("rollover: pending-child-withdraw complete; zone returned to idle", "zone", zone)
	tdns.TriggerResign(conf, zone)
	return nil
}

// healBootstrapActiveAt is a self-heal pass: if the zone has an active SEP
// KSK with no RolloverKeyState row, no active_at timestamp, OR no active_seq,
// register/backfill it now so rolloverDue, nextKSKRoll, and the operator-
// facing active_seq counter all work. Best-effort — silent on errors.
//
// active_seq backfill is necessary for active SEP keys promoted by an older
// binary that didn't yet stamp active_seq at AtomicRollover. The row exists
// and active_at is set, but active_seq is NULL. RegisterBootstrapActiveKSK
// is idempotent and only stamps active_seq when it is currently NULL, so
// calling it on already-healed keys is a no-op.
func healBootstrapActiveAt(kdb *tdns.KeyDB, zone string, pol *tdns.DnssecPolicy) {
	if pol == nil || pol.Rollover.Method == tdns.RolloverMethodNone {
		return
	}
	active, err := tdns.GetDnssecKeysByState(kdb, zone, tdns.DnskeyStateActive)
	if err != nil {
		return
	}
	for i := range active {
		k := &active[i]
		if k.Flags&dns.SEP == 0 {
			continue
		}
		at, atErr := RolloverKeyActiveAt(kdb, zone, k.KeyTag)
		seq, seqErr := RolloverKeyActiveSeq(kdb, zone, k.KeyTag)
		needHeal := atErr != nil || at == nil || seqErr != nil || seq < 0
		if !needHeal {
			continue
		}
		if err := RegisterBootstrapActiveKSK(kdb, zone, k.KeyTag, pol.Rollover.Method, pol.KSKAlgorithm); err != nil {
			lgSigner.Warn("rollover: heal active SEP KSK state failed", "zone", zone, "keyid", k.KeyTag, "err", err)
			continue
		}
		lgSigner.Info("rollover: healed active SEP KSK state", "zone", zone, "keyid", k.KeyTag,
			"had_active_at", at != nil, "had_active_seq", seq >= 0)
	}
}

func promoteStandbyKskBootstrapAll(conf *tdns.Config, kdb *tdns.KeyDB) {
	for zoneName, zd := range tdns.Zones.Items() {
		if !zd.SignsHere() {
			continue
		}
		if zd.Option(tdns.OptMultiProvider) || zd.DnssecPolicy == nil {
			continue
		}
		if zd.DnssecPolicy.Rollover.Method != tdns.RolloverMethodMultiDS {
			continue
		}
		PromoteStandbyKskIfNoActive(conf, kdb, zoneName)
	}
}

// sortDsPublishedByPromotionOrder orders ds-published keys the way they will
// be promoted, the next one up first. Shared by the scheduled and the manual
// path so they cannot disagree about which key is next.
func sortDsPublishedByPromotionOrder(kdb *tdns.KeyDB, zoneName string, dsPubs []*tdns.DnssecKeyWithTimestamps) {
	// Sort ds-published keys by ds_observed_at ascending — this is
	// the promotion order within the ds-published cohort (oldest =
	// next up).
	//
	// Tie-break: confirmDSAndAdvanceCreatedKeysTx() stamps the same
	// ds_observed_at on every key advanced in one confirmation
	// batch, so keys often share a timestamp. Order ties by
	// rollover_index ascending — that's the canonical rollover
	// sequence; earlier index promotes first. Final fallback to
	// KeyTag is defensive (shouldn't happen for keys with assigned
	// rollover_index).
	//
	// Keys with no ds_observed_at (shouldn't happen for
	// state=ds-published, but be defensive) sort to the back.
	sort.SliceStable(dsPubs, func(a, b int) bool {
		ta, _ := RolloverKeyDsObservedAt(kdb, zoneName, dsPubs[a].KeyTag)
		tb, _ := RolloverKeyDsObservedAt(kdb, zoneName, dsPubs[b].KeyTag)
		if ta == nil && tb == nil {
			return dsPubsRolloverIndexLess(kdb, zoneName, dsPubs[a].KeyTag, dsPubs[b].KeyTag)
		}
		if ta == nil {
			return false
		}
		if tb == nil {
			return true
		}
		if !ta.Equal(*tb) {
			return ta.Before(*tb)
		}
		return dsPubsRolloverIndexLess(kdb, zoneName, dsPubs[a].KeyTag, dsPubs[b].KeyTag)
	})
}

// transitionDsPublishedForManualRollover publishes the one ds-published key a
// pending manual rollover needs, for a zone whose lifetime schedules no roll.
//
// With no scheduled lifetime there is no T_roll, so the scheduled rule cannot
// place anything -- and it used to mean nothing ever left ds-published. That is
// right when nobody has asked for a roll, and wrong when an operator has:
// rolloverDue needs a standby before it will honour a manual request, and the
// only way to get one is through ds-published -> published -> standby. So the
// request sat pending and the key sat in ds-published, indefinitely. That was
// already so for an unset lifetime, and making `forever` mean never roll
// extended it to `forever` too.
//
// What still holds is multi-DS's reason for existing: a DNSKEY reveals the
// public key and a DS does not, so a future key's DNSKEY stays out of the zone
// until it is needed. Hence only when a manual request is pending, only when no
// SEP key already has its DNSKEY in the zone, and only the next key up. The
// request's earliest time stands in for T_roll, with the same E12 margin the
// scheduled path uses -- which for `rollover asap` is now, since
// ComputeEarliestRollover already assumes the successor's DNSKEY goes out
// immediately.
func transitionDsPublishedForManualRollover(deps RolloverEngineDeps, dsPubs []*tdns.DnssecKeyWithTimestamps, dnskeyTTL time.Duration) {
	if len(dsPubs) == 0 {
		return
	}
	zoneName := deps.Zone.ZoneName
	kdb := deps.KDB
	now := deps.Now()

	inZone, err := countDnskeyInZoneSEPKeys(kdb, zoneName)
	if err != nil || inZone > 0 {
		// A successor is already in the zone -- the rollover will use it --
		// or we cannot tell, and exposing a key on a guess is the one thing
		// this must not do.
		return
	}

	row, err := LoadRolloverZoneRow(kdb, zoneName)
	if err != nil || row == nil || !row.ManualRolloverEarliest.Valid {
		return
	}
	raw := strings.TrimSpace(row.ManualRolloverEarliest.String)
	if raw == "" {
		return
	}
	earliest, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		deps.Logger.Warn("rollover: invalid manual_rollover_earliest; not publishing a successor",
			"zone", zoneName, "value", raw, "err", err)
		return
	}
	tPublish := earliest.Add(-(deps.PropagationDelay + dnskeyTTL))
	if now.Before(tPublish) {
		return
	}

	k := dsPubs[0]
	if err := tdns.UpdateDnssecKeyState(kdb, zoneName, k.KeyTag, tdns.DnskeyStatePublished); err != nil {
		deps.Logger.Error("rollover: ds-published→published failed",
			"zone", zoneName, "keyid", k.KeyTag, "err", err)
		return
	}
	if err := setRolloverKeyPublishedAt(kdb, zoneName, k.KeyTag, now); err != nil {
		deps.Logger.Warn("rollover: published_at stamp failed",
			"zone", zoneName, "keyid", k.KeyTag, "err", err)
	}
	deps.Logger.Info("rollover: ds-published→published for a manual rollover (no scheduled lifetime)",
		"zone", zoneName, "keyid", k.KeyTag,
		"manual_earliest", earliest.UTC().Format(time.RFC3339),
		"t_publish", tPublish.UTC().Format(time.RFC3339))
	tdns.TriggerResign(deps.Conf, zoneName)
}

// waitingForParentBackoffCap is the upper bound on softfail-delay
// when category is SoftfailChildConfigWaitingForParent. The 1h cap
// matches the natural IMR DSYNC re-fetch cadence (typical parent
// DSYNC TTL); the probe IS the poll. No separate slow-tick
// infrastructure needed.
const waitingForParentBackoffCap = time.Hour
