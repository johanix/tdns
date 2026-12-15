package keylifecycle

import (
	"fmt"
	"sort"
	"strings"
	"time"

	tdns "github.com/johanix/tdns/v2"

	"github.com/miekg/dns"
)

// ComputeRolloverStatus reads the rollover state for one zone and
// returns the operator-facing status struct. Pure read, no DB writes.
// Side-effect free; safe to call from API handlers without taking
// the per-zone lock (NewKeyDB opens the keystore in WAL mode, so
// the reads neither wait for nor hold up writers, and the response
// is "best-effort current state at response time" by API contract).
//
// pol may be nil for zones that don't have a DNSSEC policy attached;
// the function still returns a valid struct (Headline=OK, no policy
// summary, no derived timing fields).
//
// checkInterval is kasp.check-interval (0 means "unknown / not
// applicable"). Used purely to populate the Warnings field by
// re-running the same kasp.check-interval / attempt-timeout
// invariant check that key_state_worker logs at startup. Surfacing
// it on every status query catches the case where the operator
// edited the YAML but didn't restart, or where rollover-driven
// behaviour has drifted from initial configuration.
func ComputeRolloverStatus(kdb *tdns.KeyDB, zone string, pol *tdns.DnssecPolicy, checkInterval, propagationDelay time.Duration, now time.Time) (*RolloverStatus, error) {
	zone = dns.Fqdn(strings.TrimSpace(zone))
	if zone == "." || zone == "" {
		return nil, fmt.Errorf("ComputeRolloverStatus: empty zone")
	}

	out := &RolloverStatus{
		Zone:        zone,
		CurrentTime: now.UTC().Format(time.RFC3339),
		Phase:       rolloverPhaseIdle,
		KSKs:        []RolloverKeyEntry{},
		ZSKs:        []RolloverKeyEntry{},
	}

	row, err := LoadRolloverZoneRow(kdb, zone)
	if err != nil {
		return nil, fmt.Errorf("LoadRolloverZoneRow: %w", err)
	}
	if row != nil {
		populateFromZoneRow(out, row)
	}
	algRoll, err := kskAlgRollFromRow(row)
	if err != nil {
		return nil, err
	}

	// CdsPublishedKeyIDs / CdsPublishedAt: historical fact — what
	// CDS RRset did the engine publish at the child apex via
	// NOTIFY(CDS), and when. Sourced from the sparse
	// RolloverCdsPublication table; survives Trigger-1 cleanup
	// (the cleanup-time ownership marker on RolloverZoneState is a
	// separate concern). The line shows up in status as long as
	// the most recent NOTIFY publication completed successfully,
	// regardless of whether the apex CDS RRset is still on disk.
	if ids, at, perr := loadCdsPublication(kdb, zone); perr == nil && len(ids) > 0 {
		out.CdsPublishedKeyIDs = ids
		out.CdsPublishedAt = at
	} else if perr != nil {
		lgRollover.Debug("ComputeRolloverStatus: loadCdsPublication failed", "zone", zone, "err", perr)
	}

	// ObservedKeyIDs / ObservedAt: latest parent-agent poll result.
	if row != nil && row.LastDsObservedKeyids.Valid {
		out.ObservedKeyIDs = parseDsObservedKeyids(row.LastDsObservedKeyids.String)
		if row.LastDsObservedAt.Valid {
			out.ObservedAt = row.LastDsObservedAt.String
		}
	}

	out.Headline = headlineForPhase(out.Phase)
	out.Hint = hintForState(out.Phase, row, pol, algRoll, now)

	if pol != nil {
		populateAttemptTiming(out, row, pol)
		out.Policy = policySummary(pol)

		// Surface in-flight algorithm rollovers in the header, KSK first,
		// each from the shared drain-window predicate the change-policy
		// re-entrancy guard uses. Only meaningful for KSK-ZSK mode; a CSK
		// has no separate per-role algorithm.
		if pol.Mode == tdns.DnssecPolicyModeKSKZSK && pol.KSKAlgorithm != 0 {
			if st, err := kskAlgRollInFlight(kdb, zone, pol.KSKAlgorithm); err != nil {
				lgRollover.Debug("ComputeRolloverStatus: kskAlgRollInFlight failed", "zone", zone, "err", err)
			} else if st.InFlight {
				out.AlgTransitions = append(out.AlgTransitions, AlgTransitionInfo{
					Role:    "KSK",
					FromAlg: dns.AlgorithmToString[st.FromAlg()],
					ToAlg:   dns.AlgorithmToString[st.ToAlg],
					Done:    st.Done,
					Total:   st.Total,
				})
			}
		}
		if pol.Mode == tdns.DnssecPolicyModeKSKZSK && pol.ZSKAlgorithm != 0 {
			if st, err := zskAlgRollInFlight(kdb, zone, pol.ZSKAlgorithm); err != nil {
				lgRollover.Debug("ComputeRolloverStatus: zskAlgRollInFlight failed", "zone", zone, "err", err)
			} else if st.InFlight {
				zt := AlgTransitionInfo{
					Role:    "ZSK",
					FromAlg: dns.AlgorithmToString[st.FromAlg],
					ToAlg:   dns.AlgorithmToString[st.ToAlg],
					Done:    st.Done,
					Total:   st.Total,
				}
				out.AlgTransitions = append(out.AlgTransitions, zt)
				out.AlgTransition = &zt // deprecated singular, one release
			}
		}
		populateKskAlgRollDetail(out, kdb, zone, pol, algRoll, propagationDelay)
	}

	var hiddenRemoved int
	out.KSKs, hiddenRemoved = loadRolloverKeyEntries(kdb, zone, true)
	out.HiddenRemovedKskCount = hiddenRemoved
	var hiddenRemovedZsk int
	out.ZSKs, hiddenRemovedZsk = loadRolloverKeyEntries(kdb, zone, false)
	out.HiddenRemovedZskCount = hiddenRemovedZsk

	if err := populateDSKeyidsForStatus(kdb, zone, out); err != nil {
		return nil, fmt.Errorf("ComputeRolloverStatus: %w", err)
	}

	applyInFlightPublicationLabels(out)
	populateRolloverWarnings(out, pol, checkInterval, now)
	populateKskAlgRollWarnings(out, kdb, zone, pol, algRoll, now)
	populateRolloverPolicyErrors(out, zone)
	populateNextTransitions(out, kdb, zone, pol, algRoll, propagationDelay, now)

	return out, nil
}

// populateKskAlgRollDetail fills the AlgRoll* fields from the persisted
// roll state, including the projected removal of the old-algorithm head
// when the drain margin can be computed.
func populateKskAlgRollDetail(out *RolloverStatus, kdb *tdns.KeyDB, zone string, pol *tdns.DnssecPolicy, algRoll *KskAlgRollState, propagationDelay time.Duration) {
	if algRoll == nil {
		return
	}
	out.AlgRollParentInsecure = algRoll.ParentInsecure
	out.AlgRollFromAlg = dns.AlgorithmToString[algRoll.FromAlg]
	out.AlgRollToAlg = dns.AlgorithmToString[algRoll.ToAlg]
	if !algRoll.StartedAt.IsZero() {
		out.AlgRollStartedAt = algRoll.StartedAt.UTC().Format(time.RFC3339)
	}
	out.AlgRollHeadKeyID = algRoll.NewHeadKeyID
	out.AlgRollOldHeadKeyID = algRoll.OldHeadKeyID
	if algRoll.OldHeadRetireAt != nil {
		out.AlgRollOldHeadRetireAt = algRoll.OldHeadRetireAt.UTC().Format(time.RFC3339)
		if at, ok := projectedAlgRollRemoveAt(kdb, zone, pol, algRoll, propagationDelay); ok {
			out.AlgRollProjectedRemoveAt = at.UTC().Format(time.RFC3339)
		}
	}
}

// projectedAlgRollRemoveAt is old_head_retire_at + the algorithm-roll
// drain margin, when both are known.
func projectedAlgRollRemoveAt(kdb *tdns.KeyDB, zone string, pol *tdns.DnssecPolicy, algRoll *KskAlgRollState, propagationDelay time.Duration) (time.Time, bool) {
	if algRoll == nil || algRoll.OldHeadRetireAt == nil || pol == nil {
		return time.Time{}, false
	}
	zd, _ := tdns.Zones.Get(zone)
	eff, ok, err := effectiveMarginForRoll(zd, kdb, zone, pol, algRoll, propagationDelay)
	if err != nil || !ok {
		return time.Time{}, false
	}
	return algRoll.OldHeadRetireAt.Add(eff), true
}

// populateKskAlgRollWarnings adds the algorithm-roll-specific warnings
// (plan §5.7 E13 and §9 Q3), computed at status time so they can never
// clobber the E5/E10/E11 zone-error categories:
//
//   - E13: the drain cannot finish until the parent DS TTL is known.
//     Routine after a restart (the observation is in-memory and is
//     re-made on the next observe poll or at zone load), so it is a
//     warning with a distinction between "not observed yet" and "cannot
//     be observed" -- only the latter is operator-actionable.
//   - Q3: the roll has been waiting on the parent for more than twice
//     confirm-timeout. Nothing else time-limits the double-signed state;
//     it is safe, but it should not be invisible.
func populateKskAlgRollWarnings(out *RolloverStatus, kdb *tdns.KeyDB, zone string, pol *tdns.DnssecPolicy, algRoll *KskAlgRollState, now time.Time) {
	if algRoll == nil || pol == nil {
		return
	}
	zd, _ := tdns.Zones.Get(zone)
	// An insecure roll's drain does not use the parent DS TTL, but it does
	// ask the parent once more before the old KSK goes.
	if algRoll.ParentInsecure && pol.Rollover.ParentAgent == "" {
		out.Warnings = append(out.Warnings,
			"rollover.parent-agent is unset: the parent holds no DS for the zone, and the old-algorithm KSK's removal waits for a parent DS poll that cannot be made -- set rollover.parent-agent")
	}
	if _, known := resolveDSTTL(zd, pol); !known && !algRoll.ParentInsecure {
		if pol.Rollover.ParentAgent == "" {
			out.Warnings = append(out.Warnings,
				"E13: no parent DS TTL can be observed (rollover.parent-agent is unset) and ttls.parent-ds is not set; the old-algorithm KSK's removal will defer indefinitely -- set ttls.parent-ds")
		} else {
			out.Warnings = append(out.Warnings,
				"E13: parent DS TTL not observed since startup; the old-algorithm KSK is held (still signing) until the next observe poll records it -- routine after a restart, or set ttls.parent-ds to override")
		}
	}
	waitingOnParent := out.Phase == rolloverPhasePendingParentPush ||
		out.Phase == rolloverPhasePendingParentObserve ||
		out.Phase == rolloverPhasePushSoftfail
	if waitingOnParent && !algRoll.StartedAt.IsZero() {
		timeout := pol.Rollover.ConfirmTimeout
		if timeout <= 0 {
			timeout = tdns.DefaultConfirmTimeout
		}
		if elapsed := now.Sub(algRoll.StartedAt); elapsed > 2*timeout {
			out.Warnings = append(out.Warnings,
				fmt.Sprintf("KSK algorithm rollover %s -> %s has waited %s for the parent to swap in the new-algorithm DS (more than 2 x confirm-timeout, %s); the zone stays valid and double-signed meanwhile -- check the parent and its DSYNC advertisement",
					dns.AlgorithmToString[algRoll.FromAlg], dns.AlgorithmToString[algRoll.ToAlg],
					elapsed.Truncate(time.Minute), 2*timeout))
		}
	}
}

// collectRolloverGatingErrorMessages returns active rollover-gating
// errors on the given zone, partitioned by severity:
//
//   - errors: hard engine-blocking conditions (RolloverPolicyViolation,
//     RolloverParentBlocker). Engine refuses to advance keys.
//   - warnings: rule-of-thumb concerns (RolloverPolicyWarning).
//     Engine keeps rolling.
//
// Returns (nil, nil) when the zone is not registered in Zones
// (offline-mode lookups) or when no rollover-gating errors are active.
func collectRolloverGatingErrorMessages(zone string) (errors, warnings []string) {
	zd, ok := tdns.Zones.Get(zone)
	if !ok || zd == nil {
		return nil, nil
	}
	for _, e := range zd.ErrorList() {
		switch {
		case e.Type == tdns.RolloverPolicyWarning:
			warnings = append(warnings, e.Msg)
		case isRolloverGatingError(e.Type):
			errors = append(errors, e.Msg)
		}
	}
	return errors, warnings
}

func populateRolloverPolicyErrors(out *RolloverStatus, zone string) {
	errs, warns := collectRolloverGatingErrorMessages(zone)
	out.PolicyErrors = append(out.PolicyErrors, errs...)
	out.PolicyWarnings = append(out.PolicyWarnings, warns...)
}

func isRolloverGatingError(t tdns.ErrorType) bool {
	for _, g := range tdns.RolloverGatingErrors {
		if t == g {
			return true
		}
	}
	return false
}

// isAutoRolloverImpactingError reports whether an error of this type
// gates the automated rollover engine (and refuses asap). Subset of
// RolloverGatingErrors that excludes RolloverPolicyWarning.
func isAutoRolloverImpactingError(t tdns.ErrorType) bool {
	for _, g := range tdns.AutoRolloverImpactingErrors {
		if t == g {
			return true
		}
	}
	return false
}

// earliestStatusToString maps the EarliestRolloverStatus enum to the
// JSON wire string used by RolloverWhenResponse.Status / similar.
func earliestStatusToString(s EarliestRolloverStatus) string {
	switch s {
	case EarliestStatusReady:
		return "ready"
	case EarliestStatusWaitingForParent:
		return "waiting-for-parent"
	case EarliestStatusPolicyBlocked:
		return "policy-blocked"
	}
	return "unknown"
}

// applyInFlightPublicationLabels overrides the Published column for
// SEP keys that are mid-publication: the engine has submitted DS for
// them to the parent (so they appear in SubmittedKeyIDs) but has not
// yet confirmed publication (not in ConfirmedKeyIDs). Without this,
// such keys display "none" — matching their local state but not the
// engine's intent or the parent's actual DS RRset, which the operator
// can verify via dig.
//
// Status remains advisory: a key labeled "DS pending" might already
// be at the parent (engine just hasn't polled yet) or might be still
// in flight. The "DS confirmed" line and last-poll timestamp give the
// operator the freshness context to disambiguate.
func applyInFlightPublicationLabels(out *RolloverStatus) {
	if len(out.SubmittedKeyIDs) == 0 {
		return
	}
	confirmed := make(map[uint16]bool, len(out.ConfirmedKeyIDs))
	for _, k := range out.ConfirmedKeyIDs {
		confirmed[k] = true
	}
	submitted := make(map[uint16]bool, len(out.SubmittedKeyIDs))
	for _, k := range out.SubmittedKeyIDs {
		submitted[k] = true
	}
	for i := range out.KSKs {
		k := &out.KSKs[i]
		if k.State != tdns.DnskeyStateCreated {
			continue
		}
		if submitted[k.KeyID] && !confirmed[k.KeyID] {
			k.Published = "DS pending"
		}
	}
}

// populateRolloverWarnings re-runs the cross-config invariant check
// that key_state_worker.go logs once at daemon startup, surfacing it
// on every status query. The most operationally consequential one
// today: kasp.check-interval must be < attempt-timeout / 2, otherwise
// observe-poll cadence is starved and rollover attempts deterministically
// time out before any poll fires.
//
// Also surfaces three trip-wires that catch engine pathologies the
// operator would otherwise have to notice from log volume or the size
// of status output:
//
//   - Pipeline depth above num_ds + 2 (cap is num_ds + 1; 2 above signals
//     a breach the engine should have prevented).
//   - CDS RRset above 10 keyids (parent-side stale-data accumulation, or
//     a runaway-style failure caught by the cap but with stale data still
//     visible).
//   - Time since last successful rollover above 2 × KSK.Lifetime (engine
//     cannot make progress on this zone for a multi-cycle stretch).
func populateRolloverWarnings(out *RolloverStatus, pol *tdns.DnssecPolicy, checkInterval time.Duration, now time.Time) {
	if pol == nil {
		return
	}
	if pol.Rollover.Method != tdns.RolloverMethodMultiDS && pol.Rollover.Method != tdns.RolloverMethodDoubleSignature {
		return
	}
	if checkInterval > 0 && pol.Rollover.ConfirmTimeout > 0 && pol.Rollover.ConfirmTimeout < 2*checkInterval {
		out.Warnings = append(out.Warnings,
			fmt.Sprintf("kasp.check-interval (%s) is too coarse for attempt-timeout (%s); observe polling will be starved — lower kasp.check-interval to < attempt-timeout/2 or raise rollover.ds-publish-delay",
				checkInterval, pol.Rollover.ConfirmTimeout))
	}
	if pol.Rollover.NumDS > 0 {
		nonTerminal := 0
		for _, e := range out.KSKs {
			if e.State != "" && e.State != tdns.DnskeyStateRemoved {
				nonTerminal++
			}
		}
		if nonTerminal > pol.Rollover.NumDS+2 {
			out.Warnings = append(out.Warnings,
				fmt.Sprintf("pipeline depth (%d non-terminal KSKs) exceeds num_ds+2 (%d) — engine cap is num_ds+1; investigate stuck pipeline (parent-publication softfail, DS-observation timeout)",
					nonTerminal, pol.Rollover.NumDS+2))
		}
	}
	if len(out.CdsPublishedKeyIDs) > 10 {
		out.Warnings = append(out.Warnings,
			fmt.Sprintf("CDS RRset published with %d records — should normally be ≤ num_ds+1; check for stale CDS publications or accumulated parent-side state",
				len(out.CdsPublishedKeyIDs)))
	}
	if pol.KSK.Lifetime > 0 {
		lifetime := time.Duration(pol.KSK.Lifetime) * time.Second
		var latestActive time.Time
		for _, e := range out.KSKs {
			if e.State != tdns.DnskeyStateActive {
				continue
			}
			if t, ok := parseRFC3339(e.StateSince); ok {
				if t.After(latestActive) {
					latestActive = t
				}
			}
		}
		if !latestActive.IsZero() {
			elapsed := now.Sub(latestActive)
			if elapsed > 2*lifetime {
				out.Warnings = append(out.Warnings,
					fmt.Sprintf("active KSK age (%s) exceeds 2 × KSK.Lifetime (%s) — rollover engine is not advancing this zone",
						elapsed.Truncate(time.Second), 2*lifetime))
			}
		}
	}
}

func populateDSKeyidsForStatus(kdb *tdns.KeyDB, zone string, out *RolloverStatus) error {
	if out.Submitted != nil {
		ids, err := RolloverKeyidsByIndexRange(kdb, zone, int64(out.Submitted.Low), int64(out.Submitted.High))
		if err != nil {
			return fmt.Errorf("submitted keyids: %w", err)
		}
		out.SubmittedKeyIDs = ids
	}
	if out.Confirmed != nil {
		ids, err := RolloverKeyidsByIndexRange(kdb, zone, int64(out.Confirmed.Low), int64(out.Confirmed.High))
		if err != nil {
			return fmt.Errorf("confirmed keyids: %w", err)
		}
		out.ConfirmedKeyIDs = ids
	}
	return nil
}

// ComputeRolloverWhen returns both the policy-driven scheduled rollover
// time (active_at + KSK.Lifetime, via nextKSKRoll) and the gate-driven
// earliest-possible time (max-ttl-expiry / ds-ready, via
// ComputeEarliestRollover). The two answer different operator
// questions: "when will the rollover fire" vs "if I needed to roll
// unscheduled, when's the soonest it could fire."
//
// Soft errors (no DNSSEC policy, no standby pipeline, etc.) are
// surfaced via Note rather than as a top-level error so the API
// returns 200 and the CLI can render the explanation cleanly.
//
// During an in-progress rollover, NextScheduled and EarliestPossible
// are projections of the rollover after the current one completes
// (assumed to land approximately now); InProgress=true marks the
// projection so the operator knows the times are approximate.
func ComputeRolloverWhen(kdb *tdns.KeyDB, zone string, pol *tdns.DnssecPolicy, now time.Time) (*RolloverWhenResponse, error) {
	zone = dns.Fqdn(strings.TrimSpace(zone))
	if zone == "." || zone == "" {
		return nil, fmt.Errorf("ComputeRolloverWhen: empty zone")
	}
	out := &RolloverWhenResponse{
		Zone:        zone,
		Role:        "KSK",
		CurrentTime: now.UTC().Format(time.RFC3339),
	}

	// PolicyErrors / PolicyWarnings must be populated for *every*
	// return path — the operator most needs to see active blockers
	// when the rollover state is degenerate (no policy, in-progress,
	// etc). Defer the populator to the end of the function.
	defer populateRolloverWhenPolicyErrors(out, zone)

	if pol == nil {
		out.Note = "zone has no DNSSEC policy"
		return out, nil
	}

	// One read of the zone row serves both checks below. A read failure is
	// an error, not "no roll": answering with a lifetime schedule while a
	// roll may be in flight would be wrong.
	row, err := LoadRolloverZoneRow(kdb, zone)
	if err != nil {
		return nil, fmt.Errorf("rollover when: read rollover state for %s: %w", zone, err)
	}

	// A KSK algorithm rollover drives itself: there is no next lifetime
	// roll to schedule until it completes. Report its projected completion
	// instead of a misleading NextScheduled.
	if row != nil {
		algRoll, aerr := kskAlgRollFromRow(row)
		if aerr != nil {
			return nil, aerr
		}
		if algRoll != nil {
			out.InProgress = true
			out.Status = "alg-rollover-in-progress"
			out.FromKeyID = algRoll.OldHeadKeyID
			out.ToKeyID = algRoll.NewHeadKeyID
			out.Note = fmt.Sprintf("KSK algorithm rollover %s -> %s in progress (phase %s); next scheduled is its projected completion",
				dns.AlgorithmToString[algRoll.FromAlg], dns.AlgorithmToString[algRoll.ToAlg], row.RolloverPhase)
			if at, ok := projectedAlgRollRemoveAt(kdb, zone, pol, algRoll, tdns.Conf.KaspPropagationDelay()); ok {
				out.NextScheduled = at.UTC().Format(time.RFC3339)
			} else if algRoll.OldHeadRetireAt == nil && algRoll.ParentInsecure {
				out.Note += "; completion is not projectable until the next parent poll (the parent holds no DS for the zone)"
			} else if algRoll.OldHeadRetireAt == nil {
				out.Note += "; completion is not projectable until the parent serves only the new-algorithm DS"
			} else if algRoll.ParentInsecure {
				out.Note += "; completion is not projectable until the served DNSKEY TTL is known"
			} else {
				out.Note += "; completion is not projectable until the parent DS TTL is observed"
			}
			return out, nil
		}
	}

	// In-progress: compute projections rather than refusing.
	if row != nil && row.RolloverInProgress {
		out.InProgress = true
		out.Note = "current rollover in progress; times below project the rollover after it completes"
		if pol.KSK.Lifetime > 0 {
			projected := now.Add(time.Duration(pol.KSK.Lifetime) * time.Second).UTC().Format(time.RFC3339)
			out.NextScheduled = projected
			out.EarliestPossible = projected
		}
		return out, nil
	}

	// Earliest possible — gate-driven.
	if res, err := ComputeEarliestRollover(kdb, zone, pol, now); err != nil {
		out.Note = err.Error()
	} else {
		out.FromKeyID = res.FromKID
		out.ToKeyID = res.ToKID
		out.Status = earliestStatusToString(res.Status)
		if res.Blocker != nil {
			out.Blocker = &RolloverBlockerEntry{
				Reason: res.Blocker.Reason,
				Cause:  res.Blocker.Cause,
				KeyID:  res.Blocker.KeyID,
				Detail: res.Blocker.Detail,
			}
		}
		if res.Status == EarliestStatusReady {
			out.EarliestPossible = res.Earliest.UTC().Format(time.RFC3339)
			out.Gates = make([]RolloverWhenGateEntry, 0, len(res.Gates))
			for _, g := range res.Gates {
				out.Gates = append(out.Gates, RolloverWhenGateEntry{
					Name: g.Name,
					At:   g.At.UTC().Format(time.RFC3339),
				})
			}
		}
	}

	// Next scheduled — policy-driven (active_at + KSK.Lifetime).
	if t, ok, err := nextKSKRoll(kdb, zone, pol); err == nil && ok {
		out.NextScheduled = t.UTC().Format(time.RFC3339)
	}

	// PolicyErrors/Warnings populated by the deferred call above.
	return out, nil
}

func populateRolloverWhenPolicyErrors(out *RolloverWhenResponse, zone string) {
	errs, warns := collectRolloverGatingErrorMessages(zone)
	out.PolicyErrors = append(out.PolicyErrors, errs...)
	out.PolicyWarnings = append(out.PolicyWarnings, warns...)
}

// populateFromZoneRow copies fields from the persisted row into the
// status struct. Translation of sql.NullString → string ("" when
// absent) and the two index ranges → *DSRange (nil when absent).
func populateFromZoneRow(out *RolloverStatus, row *RolloverZoneRow) {
	out.Phase = row.RolloverPhase
	if out.Phase == "" {
		out.Phase = rolloverPhaseIdle
	}
	if row.RolloverPhaseAt.Valid {
		out.PhaseAt = row.RolloverPhaseAt.String
	}
	out.InProgress = row.RolloverInProgress

	if row.LastSubmittedLow.Valid && row.LastSubmittedHigh.Valid {
		out.Submitted = &DSRange{
			Low:  int(row.LastSubmittedLow.Int64),
			High: int(row.LastSubmittedHigh.Int64),
		}
	}
	if row.LastConfirmedLow.Valid && row.LastConfirmedHigh.Valid {
		out.Confirmed = &DSRange{
			Low:  int(row.LastConfirmedLow.Int64),
			High: int(row.LastConfirmedHigh.Int64),
		}
	}

	if row.ManualRolloverRequestedAt.Valid {
		out.ManualRequestedAt = row.ManualRolloverRequestedAt.String
	}
	if row.ManualRolloverEarliest.Valid {
		out.ManualEarliest = row.ManualRolloverEarliest.String
	}

	if row.LastAttemptStartedAt.Valid {
		out.LastUpdate = row.LastAttemptStartedAt.String
		out.LastAttemptStarted = row.LastAttemptStartedAt.String
	}
	if row.LastAttemptScheme.Valid {
		out.LastAttemptScheme = row.LastAttemptScheme.String
	}

	out.HardfailCount = row.HardfailCount
	if row.NextPushAt.Valid {
		out.NextPushAt = row.NextPushAt.String
	}
	if row.LastSoftfailAt.Valid {
		out.LastSoftfailAt = row.LastSoftfailAt.String
	}
	if row.LastSoftfailCategory.Valid {
		out.LastSoftfailCat = row.LastSoftfailCategory.String
	}
	if row.LastSoftfailDetail.Valid {
		out.LastSoftfailDetail = row.LastSoftfailDetail.String
	}

	if row.LastPollAt.Valid {
		out.LastPoll = row.LastPollAt.String
	}
	if row.ObserveNextPollAt.Valid {
		out.NextPoll = row.ObserveNextPollAt.String
	}
	if row.LastSuccessAt.Valid {
		out.LastSuccess = row.LastSuccessAt.String
	}

	if row.ParentAdvertisesUpdate.Valid {
		out.ParentAdvertisesUpdateKnown = true
		out.ParentAdvertisesUpdate = row.ParentAdvertisesUpdate.Bool
	}
	if row.ParentAdvertisesNotify.Valid {
		out.ParentAdvertisesNotifyKnown = true
		out.ParentAdvertisesNotify = row.ParentAdvertisesNotify.Bool
	}
}

// populateAttemptTiming computes ExpectedBy and AttemptTimeout from
// LastUpdate + policy durations, and AttemptIndex/AttemptMax from the
// counter and policy. Only meaningful with a policy attached.
//
// Window-line gating: ExpectedBy and AttemptTimeout are deadlines
// relative to an in-flight attempt; they're meaningless in idle.
// Gate on the phase being an active push/observe phase, not on
// LastAttemptStartedAt's presence — the timestamp is preserved across
// confirmation so the DS UPDATE status line can render "sent <time>"
// in idle, but the deadline lines must still be suppressed there.
func populateAttemptTiming(out *RolloverStatus, row *RolloverZoneRow, pol *tdns.DnssecPolicy) {
	inFlight := out.Phase == rolloverPhasePendingParentPush ||
		out.Phase == rolloverPhasePendingParentObserve
	if inFlight && row != nil && row.LastAttemptStartedAt.Valid {
		if t, err := time.Parse(time.RFC3339, row.LastAttemptStartedAt.String); err == nil {
			if pol.Rollover.DsPublishDelay > 0 {
				out.ExpectedBy = t.Add(pol.Rollover.DsPublishDelay).UTC().Format(time.RFC3339)
			}
			if pol.Rollover.ConfirmTimeout > 0 {
				out.AttemptTimeout = t.Add(pol.Rollover.ConfirmTimeout).UTC().Format(time.RFC3339)
			}
		}
	}
	out.AttemptMax = pol.Rollover.MaxAttemptsBeforeBackoff
	// AttemptIndex is the operator-facing 1-based number for the
	// current attempt within an active push/observe cycle. Outside
	// an active cycle (idle, softfail, child-publish/withdraw) it
	// is 0 — the contract documented on RolloverStatus.
	if inFlight && row != nil && row.LastAttemptStartedAt.Valid {
		if row.HardfailCount < out.AttemptMax {
			out.AttemptIndex = row.HardfailCount + 1
		}
	}
}

// headlineForPhase maps the engine's phase string to the operator-
// facing one-word headline. OK = idle / steady-state. ACTIVE = an
// attempt is in flight. SOFTFAIL = long-term retry mode.
func headlineForPhase(phase string) string {
	switch phase {
	case rolloverPhasePushSoftfail:
		return "SOFTFAIL"
	case rolloverPhasePendingChildPublish,
		rolloverPhasePendingParentPush,
		rolloverPhasePendingParentObserve,
		rolloverPhasePendingChildWithdraw:
		return "ACTIVE"
	default:
		return "OK"
	}
}

// hintForState returns a plain-English diagnosis line keyed off the
// current phase plus the elapsed time relative to the policy's
// ds-publish-delay and confirm-timeout. Empty for steady states. During
// a KSK algorithm rollover (algRoll non-nil) the two "waiting is
// correct" states get a hint of their own, since their waits are longer
// than the same-algorithm ones and an operator would otherwise read them
// as stuck.
func hintForState(phase string, row *RolloverZoneRow, pol *tdns.DnssecPolicy, algRoll *KskAlgRollState, now time.Time) string {
	if algRoll != nil && algRoll.ParentInsecure {
		switch phase {
		case rolloverPhasePendingChildPublish:
			return "algorithm rollover (parent holds no DS): waiting propagation-delay + DNSKEY TTL so every resolver holds a DNSKEY RRset with the new key before the new key's DS is requested"
		case rolloverPhasePendingParentPush, rolloverPhasePendingParentObserve, rolloverPhasePushSoftfail:
			return "algorithm rollover (parent holds no DS): the new key's DS is requested, but the roll does not wait for the parent; the next poll that shows no DS starts the drain"
		case rolloverPhasePendingChildWithdraw:
			return "algorithm rollover (parent holds no DS): holding the old-algorithm KSK (still signing) for propagation-delay + the DNSKEY/RRSIG TTL drain, then asking the parent once more before removing it — waiting is correct"
		}
	}
	if algRoll != nil {
		switch phase {
		case rolloverPhasePendingChildPublish:
			return "algorithm rollover: waiting propagation-delay + DNSKEY TTL before swapping the DS at the parent, so every resolver holds a DNSKEY RRset with the new key first"
		case rolloverPhasePendingChildWithdraw:
			if algRoll.OldHeadRetireAt == nil {
				return "algorithm rollover: holding the old-algorithm KSK (still signing); awaiting the parent's confirmation"
			}
			return "algorithm rollover: holding the old-algorithm KSK (still signing) for the drain window, which includes the parent DS TTL — waiting is correct"
		case rolloverPhasePushSoftfail:
			if row != nil && row.LastSoftfailCategory.Valid &&
				row.LastSoftfailCategory.String == tdns.SoftfailChildConfigWaitingForParent {
				return "algorithm rollover blocked, safely: the parent advertises no usable DSYNC scheme; the zone stays valid and double-signed until it does"
			}
			return "algorithm rollover: parent fix will be auto-detected — the zone stays valid and double-signed meanwhile"
		}
	}
	switch phase {
	case rolloverPhasePushSoftfail:
		// child-config:waiting-for-parent has a different operational
		// shape: polling continues but the parent has lost the ability
		// to consume our push entirely. Operator action is on the
		// parent side (advertise DSYNC), not the child side.
		if row != nil && row.LastSoftfailCategory.Valid &&
			row.LastSoftfailCategory.String == tdns.SoftfailChildConfigWaitingForParent {
			return "waiting for parent to advertise a usable DSYNC scheme — auto-recovers when restored"
		}
		return "parent fix will be auto-detected — polling never stops"
	case rolloverPhasePendingParentObserve:
		if row == nil || pol == nil || !row.LastAttemptStartedAt.Valid {
			return ""
		}
		t, err := time.Parse(time.RFC3339, row.LastAttemptStartedAt.String)
		if err != nil {
			return ""
		}
		elapsed := now.Sub(t)
		dsDelay := pol.Rollover.DsPublishDelay
		if dsDelay <= 0 || elapsed < dsDelay {
			return "within expected publish window — polling continues"
		}
		return "past expected publish time, polling continues — approaching timeout"
	default:
		return ""
	}
}

// policySummary projects the operator-relevant slice of DnssecPolicy
// for status output.
func policySummary(pol *tdns.DnssecPolicy) *PolicySummary {
	out := &PolicySummary{
		Name:                     pol.Name,
		Algorithm:                dns.AlgorithmToString[pol.Algorithm],
		KSKAlgorithm:             dns.AlgorithmToString[pol.KSKAlgorithm],
		ZSKAlgorithm:             dns.AlgorithmToString[pol.ZSKAlgorithm],
		KskLifetime:              (time.Duration(pol.KSK.Lifetime) * time.Second).String(),
		ZskLifetime:              (time.Duration(pol.ZSK.Lifetime) * time.Second).String(),
		DsPublishDelay:           pol.Rollover.DsPublishDelay.String(),
		MaxAttemptsBeforeBackoff: pol.Rollover.MaxAttemptsBeforeBackoff,
		SoftfailDelay:            pol.Rollover.SoftfailDelay.String(),
	}
	if pol.Clamping.Margin > 0 {
		out.ClampingMargin = pol.Clamping.Margin.String()
	}
	return out
}

// rolloverStatusRemovedDisplayCap limits how many SEP keys in state
// "removed" appear in RolloverStatus.KSKs (most recent by active_seq
// first). Matches historical auto-rollover status CLI behavior.
const rolloverStatusRemovedDisplayCap = 2

// loadRolloverKeyEntries returns one RolloverKeyEntry per DNSSEC key
// for the zone, filtered by SEP flag. SEP keys go in KSKs; non-SEP in
// ZSKs. State, KeyID, and lifecycle timestamps come from
// DnssecKeyStore; ActiveSeq and LastRolloverErr come from
// RolloverKeyState.
//
// For SEP keys in "removed", only the first rolloverStatusRemovedDisplayCap
// rows after sorting by active_seq (descending; keys without seq sink to
// the bottom) are returned. The second return value is how many additional
// removed SEP keys were omitted (0 when wantSEP is false).
func loadRolloverKeyEntries(kdb *tdns.KeyDB, zone string, wantSEP bool) ([]RolloverKeyEntry, int) {
	out := []RolloverKeyEntry{}
	hiddenRemoved := 0
	states := []string{
		tdns.DnskeyStateCreated,
		tdns.DnskeyStateDsPublished,
		tdns.DnskeyStatePublished,
		tdns.DnskeyStateStandby,
		tdns.DnskeyStateActive,
		tdns.DnskeyStateRetired,
		tdns.DnskeyStateRemoved,
	}
	for _, st := range states {
		keys, err := tdns.GetDnssecKeysByState(kdb, zone, st)
		if err != nil {
			// Partial status is better than no status; log and skip
			// this state so the operator at least sees an entry in
			// the daemon log instead of the keystore failure being
			// silently swallowed.
			lgSigner.Debug("loadRolloverKeyEntries: GetDnssecKeysByState failed", "zone", zone, "state", st, "err", err)
			continue
		}
		var batch []RolloverKeyEntry
		for i := range keys {
			k := &keys[i]
			isSEP := k.Flags&dns.SEP != 0
			if isSEP != wantSEP {
				continue
			}
			batch = append(batch, rolloverKeyEntryFromKeystoreKey(kdb, zone, k, wantSEP))
		}
		// Cap + sort removed keys for BOTH roles (KSK and ZSK): show only
		// the most-recent rolloverStatusRemovedDisplayCap by active_seq
		// (descending; keys without a seq sink to the bottom), the rest
		// summarized as a hidden count. Also makes the removed rows read in
		// seq order rather than keytag order.
		if st == tdns.DnskeyStateRemoved {
			sort.SliceStable(batch, func(i, j int) bool {
				si := rolloverActiveSeqSortKey(batch[i].ActiveSeq)
				sj := rolloverActiveSeqSortKey(batch[j].ActiveSeq)
				if (si < 0) != (sj < 0) {
					return si >= 0
				}
				return si > sj
			})
			if len(batch) > rolloverStatusRemovedDisplayCap {
				hiddenRemoved = len(batch) - rolloverStatusRemovedDisplayCap
				batch = batch[:rolloverStatusRemovedDisplayCap]
			}
		}
		out = append(out, batch...)
	}
	return out, hiddenRemoved
}

func rolloverActiveSeqSortKey(p *int) int {
	if p == nil {
		return -1
	}
	return *p
}

func rolloverKeyEntryFromKeystoreKey(kdb *tdns.KeyDB, zone string, k *tdns.DnssecKeyWithTimestamps, wantSEP bool) RolloverKeyEntry {
	entry := RolloverKeyEntry{
		KeyID:     k.KeyTag,
		State:     k.State,
		Algorithm: dns.AlgorithmToString[k.Algorithm],
	}
	if wantSEP {
		entry.Published = DnskeyRolloverPublishLabel(k.State)
	} else if k.PublishedAt != nil && !k.PublishedAt.IsZero() {
		entry.Published = k.PublishedAt.UTC().Format(time.RFC3339)
	}
	if ts := StateSinceForDnssecKey(kdb, zone, k); !ts.IsZero() {
		entry.StateSince = ts.UTC().Format(time.RFC3339)
	}
	if wantSEP {
		// KSK active_seq lives in RolloverKeyState.
		seq, err := RolloverKeyActiveSeq(kdb, zone, k.KeyTag)
		if err != nil {
			// Don't fail the whole status response over one key's lookup
			// — partial status is still useful — but log so the failure
			// isn't invisible.
			lgSigner.Debug("rolloverKeyEntryFromKeystoreKey: RolloverKeyActiveSeq failed", "zone", zone, "keyid", k.KeyTag, "err", err)
		} else if seq >= 0 {
			v := seq
			entry.ActiveSeq = &v
		}
	} else if k.ActiveSeq != nil {
		// ZSK active_seq lives in DnssecKeyStore (loaded into the key).
		v := *k.ActiveSeq
		entry.ActiveSeq = &v
	}
	if msg, err := LoadLastRolloverError(kdb, zone, k.KeyTag); err != nil {
		lgSigner.Debug("rolloverKeyEntryFromKeystoreKey: LoadLastRolloverError failed", "zone", zone, "keyid", k.KeyTag, "err", err)
	} else if msg != "" {
		entry.LastRolloverErr = msg
	}
	return entry
}
