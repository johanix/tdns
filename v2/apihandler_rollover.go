/*
 * Copyright (c) 2024 Johan Stenstam, johani@johani.org
 */
package tdns

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/miekg/dns"
)

// APIRolloverStatus handles GET /api/v1/rollover/status?zone=<fqdn>.
// Reads RolloverZoneRow + per-state DnssecKeyStore rows + the zone's
// DnssecPolicy and returns the operator-facing RolloverStatus struct.
// Side-effect free; no per-zone lock taken. NewKeyDB opens the keystore
// in WAL mode, so these reads neither wait for nor hold up the writers
// (the rollover tick, mutating handlers). Each query sees the last
// committed state; the queries together are not one snapshot.
func APIRolloverStatus(conf *Config) func(w http.ResponseWriter, r *http.Request) {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		zone := strings.TrimSpace(r.URL.Query().Get("zone"))
		if zone == "" {
			http.Error(w, "missing zone parameter", http.StatusBadRequest)
			return
		}
		zone = dns.Fqdn(zone)
		// One lookup: an application client's ownership check and the
		// policy below are the same zone's.
		app := AppClientOf(r.Context())
		zd, _ := Zones.Get(zone)
		if err := appZoneRefusal(app, zone, zd); err != nil {
			http.Error(w, err.Error(), http.StatusForbidden)
			return
		}

		kdb := conf.Internal.KeyDB
		if kdb == nil {
			http.Error(w, "keystore not initialized", http.StatusServiceUnavailable)
			return
		}

		// Resolve the zone's DnssecPolicy from the loaded ZoneData.
		// The policy may be nil for zones that don't have one
		// configured; ComputeRolloverStatus tolerates that.
		var pol *DnssecPolicy
		if zd != nil {
			pol = zd.DnssecPolicy
		}

		// Surface the kasp.check-interval / attempt-timeout invariant
		// in every status response. Uses the parsed kasp.check-interval
		// the same way KeyStateWorker does at startup.
		var checkInterval time.Duration
		if conf.Dnssec.Kasp.CheckInterval != "" {
			if d, err := time.ParseDuration(conf.Dnssec.Kasp.CheckInterval); err == nil && d > 0 {
				checkInterval = d
			}
		}
		if checkInterval == 0 {
			checkInterval = time.Minute // defaultCheckInterval
		}
		// kasp.propagation-delay drives the ds-published → standby
		// timing computed in populateNextTransitions.
		var propagationDelay time.Duration
		if conf.Dnssec.Kasp.PropagationDelay != "" {
			if d, err := time.ParseDuration(conf.Dnssec.Kasp.PropagationDelay); err == nil && d > 0 {
				propagationDelay = d
			}
		}
		if propagationDelay == 0 {
			propagationDelay = time.Hour // defaultPropagationDelay
		}

		out, err := ComputeRolloverStatus(kdb, zone, pol, checkInterval, propagationDelay, time.Now())
		if err != nil {
			lgApi.Warn("rollover/status: ComputeRolloverStatus failed", "zone", zone, "err", err)
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		// The key state is read by the zone's name. For an application
		// client the zone must still be the one it was checked on, and
		// still its own: a zone of that name added meanwhile is not, and
		// may be another's, and a zone handed over may hold its new
		// owner's rollover state.
		if appRolloverZoneChanged(w, app, zone, zd, "its rollover status") {
			return
		}
		_ = json.NewEncoder(w).Encode(out)
	}
}

// APIRolloverAsap handles POST /api/v1/rollover/asap. Body:
// {"zone": "..."}. Computes earliest then persists the manual-
// rollover request. Held under the per-zone lock so the
// compute+set sequence is atomic against the rollover tick.
func APIRolloverAsap(conf *Config) func(w http.ResponseWriter, r *http.Request) {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		var req RolloverAsapRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, fmt.Sprintf("bad request: %v", err), http.StatusBadRequest)
			return
		}
		zone, kdb, pol, unlock, ok := resolveRolloverWriteRequest(conf, w, r, req.Zone, true)
		if !ok {
			return
		}
		// The reply is written once the locks below are released.
		reply := replyAfterRelease(w)
		defer reply.flush()
		w = reply
		defer unlock()

		lock := AcquireRolloverLock(zone)
		lock.Lock()
		defer lock.Unlock()

		// ZSK asap: no parent-DS coordination, so "earliest" is just now —
		// the next KeyStateWorker tick rolls if a standby ZSK exists. Set
		// the manual request and return; the worker handles the rest
		// (including the "due but no standby yet" wait, since the request
		// persists until the roll commits).
		if strings.EqualFold(req.KeyType, "ZSK") {
			// Without a standby, "now" is a promise the worker cannot keep:
			// leave Earliest empty, as "when --zsk" reports
			// waiting-for-standby for the same state.
			ready, err := hasStandbyZSK(kdb, zone)
			if err != nil {
				lgApi.Warn("rollover/asap: listing standby ZSKs failed", "zone", zone, "err", err)
				http.Error(w, "failed to read the key pipeline", http.StatusInternalServerError)
				return
			}
			now := time.Now()
			if err := SetZskManualRolloverRequest(kdb, zone, now, now); err != nil {
				lgApi.Warn("rollover/asap: SetZskManualRolloverRequest failed", "zone", zone, "err", err)
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			resp := RolloverAsapResponse{Zone: zone, RequestedAt: now.UTC().Format(time.RFC3339)}
			// A repeat keeps the pending request's own time.
			if m, err := LoadZskManualRollover(kdb, zone); err == nil && m.RequestedAt != "" {
				resp.RequestedAt = m.RequestedAt
			}
			if ready {
				resp.Earliest = now.UTC().Format(time.RFC3339)
			}
			_ = json.NewEncoder(w).Encode(resp)
			return
		}

		// asap is a write operation; refuse cleanly if a rollover is
		// already underway. ComputeEarliestRollover itself does not
		// gate on this (so that ComputeRolloverWhen can project past
		// the in-progress rollover); the gate belongs at the
		// write-side caller. Fail closed on DB read error: scheduling
		// without knowing current state could schedule on top of an
		// in-flight rollover.
		row, err := LoadRolloverZoneRow(kdb, zone)
		if err != nil {
			lgApi.Warn("rollover/asap: LoadRolloverZoneRow failed", "zone", zone, "err", err)
			http.Error(w, "failed to read rollover state", http.StatusInternalServerError)
			return
		}
		algRoll, aerr := kskAlgRollFromRow(row)
		if aerr != nil {
			lgApi.Warn("rollover/asap: corrupt algorithm-roll record", "zone", zone, "err", aerr)
			http.Error(w, "failed to read rollover state", http.StatusInternalServerError)
			return
		}
		if algRoll != nil {
			http.Error(w, fmt.Sprintf("zone %s: a KSK algorithm rollover (%s -> %s) is in progress and drives itself -- there is no standby to promote; watch it with \"auto-rollover status -z %s --ksk\"",
				zone, dns.AlgorithmToString[algRoll.FromAlg], dns.AlgorithmToString[algRoll.ToAlg], zone), http.StatusBadRequest)
			return
		}
		if row != nil && row.RolloverInProgress {
			http.Error(w, fmt.Sprintf("zone %s: rollover already in progress", zone), http.StatusBadRequest)
			return
		}

		now := time.Now()
		res, err := ComputeEarliestRollover(kdb, zone, pol, now)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		// Refuse on Case 1 (parent DS not ready) or PolicyBlocked
		// (E5/E10 violation). Both surface a structured blocker
		// diagnostic. Only Status == Ready means we queue:
		// EarliestStatusReady is Case 2 (DS at parent, awaiting
		// cache-flush) and the operator override applies — asap
		// schedules at res.Earliest as before.
		if res.Status != EarliestStatusReady {
			detail := "rollover not currently possible"
			if res.Blocker != nil {
				parts := make([]string, 0, 2)
				if res.Blocker.Reason != "" {
					parts = append(parts, res.Blocker.Reason)
				}
				if res.Blocker.Cause != "" {
					parts = append(parts, res.Blocker.Cause)
				}
				if len(parts) > 0 {
					detail = strings.Join(parts, ": ")
				}
				if res.Blocker.Detail != "" {
					detail = fmt.Sprintf("%s (%s)", detail, res.Blocker.Detail)
				}
			}
			http.Error(w, fmt.Sprintf("zone %s: %s", zone, detail), http.StatusBadRequest)
			return
		}
		// A request already pending is the same request: keep the earlier of
		// its time and the one just computed, so asking again never delays
		// the roll. The max-ttl-expiry gate is anchored at the moment of the
		// call, and a repeat used to move the roll later by the time between
		// calls (#705). The pending time stays safe: TTL clamping steers
		// toward the persisted manual_rollover_earliest (tNextRoll), and the
		// retired KSK's removal waits max(margin, max_observed_ttl) whether
		// or not the zone clamps (effectiveMarginForZone).
		earliest := res.Earliest
		requestedAt := now.UTC().Format(time.RFC3339)
		if row != nil && row.ManualRolloverEarliest.Valid {
			if t, err := time.Parse(time.RFC3339, strings.TrimSpace(row.ManualRolloverEarliest.String)); err == nil {
				if t.Before(earliest) {
					earliest = t
				}
				if row.ManualRolloverRequestedAt.Valid && row.ManualRolloverRequestedAt.String != "" {
					requestedAt = row.ManualRolloverRequestedAt.String
				}
			}
		}
		if err := SetManualRolloverRequest(kdb, zone, now, earliest); err != nil {
			lgApi.Warn("rollover/asap: SetManualRolloverRequest failed", "zone", zone, "err", err)
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		_ = json.NewEncoder(w).Encode(RolloverAsapResponse{
			Zone:        zone,
			RequestedAt: requestedAt,
			Earliest:    earliest.UTC().Format(time.RFC3339),
			FromKeyID:   res.FromKID,
			ToKeyID:     res.ToKID,
		})
	}
}

// APIRolloverCancel handles POST /api/v1/rollover/cancel. Body:
// {"zone": "..."}. Clears manual_rollover_* on the zone row.
func APIRolloverCancel(conf *Config) func(w http.ResponseWriter, r *http.Request) {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		var req RolloverCancelRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, fmt.Sprintf("bad request: %v", err), http.StatusBadRequest)
			return
		}
		zone, kdb, _, unlock, ok := resolveRolloverWriteRequest(conf, w, r, req.Zone, false)
		if !ok {
			return
		}
		// The reply is written once the locks below are released.
		reply := replyAfterRelease(w)
		defer reply.flush()
		w = reply
		defer unlock()

		lock := AcquireRolloverLock(zone)
		lock.Lock()
		defer lock.Unlock()

		// An algorithm-roll abort is a KSK operation. Sent with KeyType
		// "ZSK" it would fall into the branch below and clear a ZSK manual
		// request instead: refuse the combination outright.
		if req.AlgRoll && strings.EqualFold(req.KeyType, "ZSK") {
			http.Error(w, "algRoll applies to KSK rollovers only", http.StatusBadRequest)
			return
		}
		if strings.EqualFold(req.KeyType, "ZSK") {
			if err := ClearZskManualRolloverRequest(kdb, zone); err != nil {
				lgApi.Warn("rollover/cancel: ClearZskManualRolloverRequest failed", "zone", zone, "err", err)
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			_ = json.NewEncoder(w).Encode(RolloverCancelResponse{Zone: zone, Cleared: true})
			return
		}

		if req.AlgRoll {
			detail, err := AbortKskAlgRollover(r.Context(), conf, kdb, zone)
			if err != nil {
				lgApi.Warn("rollover/cancel: abort KSK algorithm rollover refused", "zone", zone, "err", err)
				http.Error(w, fmt.Sprintf("zone %s: %v", zone, err), http.StatusBadRequest)
				return
			}
			_ = json.NewEncoder(w).Encode(RolloverCancelResponse{Zone: zone, Cleared: true, Aborted: true, Detail: detail})
			return
		}

		if err := ClearManualRolloverRequest(kdb, zone); err != nil {
			lgApi.Warn("rollover/cancel: ClearManualRolloverRequest failed", "zone", zone, "err", err)
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		_ = json.NewEncoder(w).Encode(RolloverCancelResponse{Zone: zone, Cleared: true})
	}
}

// APIRolloverReset handles POST /api/v1/rollover/reset. Body:
// {"zone": "...", "keyid": N}. Clears last_rollover_error on one
// RolloverKeyState row.
func APIRolloverReset(conf *Config) func(w http.ResponseWriter, r *http.Request) {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		var req RolloverResetRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, fmt.Sprintf("bad request: %v", err), http.StatusBadRequest)
			return
		}
		if req.KeyID == 0 {
			http.Error(w, "keyid must be 1..65535", http.StatusBadRequest)
			return
		}
		zone, kdb, _, unlock, ok := resolveRolloverWriteRequest(conf, w, r, req.Zone, false)
		if !ok {
			return
		}
		// The reply is written once the locks below are released.
		reply := replyAfterRelease(w)
		defer reply.flush()
		w = reply
		defer unlock()

		lock := AcquireRolloverLock(zone)
		lock.Lock()
		defer lock.Unlock()

		if err := ClearLastRolloverError(kdb, zone, req.KeyID); err != nil {
			lgApi.Warn("rollover/reset: ClearLastRolloverError failed", "zone", zone, "keyid", req.KeyID, "err", err)
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(RolloverResetResponse{Zone: zone, KeyID: req.KeyID, Cleared: true})
	}
}

// APIRolloverUnstick handles POST /api/v1/rollover/unstick. Body:
// {"zone": "..."}. Clears next_push_at to skip the softfail-delay
// and probe on the next tick.
func APIRolloverUnstick(conf *Config) func(w http.ResponseWriter, r *http.Request) {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		var req RolloverUnstickRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, fmt.Sprintf("bad request: %v", err), http.StatusBadRequest)
			return
		}
		zone, kdb, _, unlock, ok := resolveRolloverWriteRequest(conf, w, r, req.Zone, false)
		if !ok {
			return
		}
		// The reply is written once the locks below are released.
		reply := replyAfterRelease(w)
		defer reply.flush()
		w = reply
		defer unlock()

		lock := AcquireRolloverLock(zone)
		lock.Lock()
		defer lock.Unlock()

		if err := UnstickRollover(kdb, zone); err != nil {
			lgApi.Warn("rollover/unstick: UnstickRollover failed", "zone", zone, "err", err)
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		_ = json.NewEncoder(w).Encode(RolloverUnstickResponse{Zone: zone, Cleared: true})
	}
}

// deferredReply holds a rollover write's reply while the handler holds its
// locks, and writes it to the client once they are released (flush), as
// APICatalog writes its reply after templateApplyMu: a client slow to read
// its reply then holds up no rollover tick, and no command that waits for
// templateApplyMu.
type deferredReply struct {
	out    http.ResponseWriter
	header http.Header
	status int
	body   bytes.Buffer
}

// replyAfterRelease is a deferredReply for out. The handler writes its
// reply to it, and defers its flush before it defers the release of its
// locks, so that the flush runs after them.
func replyAfterRelease(out http.ResponseWriter) *deferredReply {
	return &deferredReply{out: out, header: out.Header().Clone()}
}

func (d *deferredReply) Header() http.Header { return d.header }

func (d *deferredReply) WriteHeader(status int) {
	if d.status == 0 {
		d.status = status
	}
}

func (d *deferredReply) Write(b []byte) (int, error) {
	d.WriteHeader(http.StatusOK)
	return d.body.Write(b)
}

// flush writes the reply held to the client.
func (d *deferredReply) flush() {
	h := d.out.Header()
	for k := range h {
		delete(h, k)
	}
	for k, v := range d.header {
		h[k] = v
	}
	if d.status == 0 {
		d.status = http.StatusOK
	}
	d.out.WriteHeader(d.status)
	_, _ = d.out.Write(d.body.Bytes())
}

// resolveRolloverWriteRequest validates the zone and looks up the
// kdb / DnssecPolicy from the loaded ZoneData. requirePolicy=true
// for handlers like asap that compute against the policy; cancel,
// reset, and unstick do not need a policy. Returns false (and
// writes the HTTP error) if validation fails, or if an application client
// does not own the zone.
//
// For an application client it takes templateApplyMu before it looks the
// zone up, and returns its release as unlock, which the caller defers
// before it takes the rollover lock: zone setowner, delete, add and
// modify hold it, so the zone checked here stays the client's, and
// served, until the write under the rollover lock is done. The order is
// that of a zone delete: templateApplyMu, then the rollover lock. For any
// other caller unlock does nothing.
func resolveRolloverWriteRequest(conf *Config, w http.ResponseWriter, r *http.Request, rawZone string, requirePolicy bool) (string, *KeyDB, *DnssecPolicy, func(), bool) {
	zone := strings.TrimSpace(rawZone)
	if zone == "" {
		http.Error(w, "missing zone", http.StatusBadRequest)
		return "", nil, nil, nil, false
	}
	zone = dns.Fqdn(zone)
	app := AppClientOf(r.Context())
	unlock := func() {}
	if app != "" {
		templateApplyMu.Lock()
		unlock = templateApplyMu.Unlock
	}
	fail := func(msg string, status int) (string, *KeyDB, *DnssecPolicy, func(), bool) {
		unlock()
		http.Error(w, msg, status)
		return "", nil, nil, nil, false
	}
	// One lookup: the ownership check and the policy are the same zone's.
	zd, _ := Zones.Get(zone)
	if err := appZoneRefusal(app, zone, zd); err != nil {
		return fail(err.Error(), http.StatusForbidden)
	}
	kdb := conf.Internal.KeyDB
	if kdb == nil {
		return fail("keystore not initialized", http.StatusServiceUnavailable)
	}
	var pol *DnssecPolicy
	if zd != nil {
		pol = zd.DnssecPolicy
	}
	if requirePolicy && pol == nil {
		return fail(fmt.Sprintf("zone %s has no DNSSEC policy", zone), http.StatusBadRequest)
	}
	return zone, kdb, pol, unlock, true
}

// APIRolloverWhen handles GET /api/v1/rollover/when?zone=<fqdn>.
// Always returns 200 with a structured RolloverWhenResponse. "When
// is the next rollover" is a read-only observational question that
// is meaningful in every state — including missing zone parameter,
// no DNSSEC policy, no standby pipeline, daemon not fully
// initialized, or a rollover already in progress. All such
// conditions are reflected in out.Note alongside whatever scheduling
// info is available; the CLI renders them as informational text
// rather than failing with an HTTP error.
//
// The only thing this handler treats as a wire-level failure is the
// network/transport itself, which the API client surfaces.
func APIRolloverWhen(conf *Config) func(w http.ResponseWriter, r *http.Request) {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")

		zone := strings.TrimSpace(r.URL.Query().Get("zone"))
		if zone == "" {
			_ = json.NewEncoder(w).Encode(RolloverWhenResponse{Note: "missing zone parameter"})
			return
		}
		zone = dns.Fqdn(zone)
		// A refusal is not one of the states "when" answers with a note: the
		// caller may not ask about this zone at all. One lookup, as for
		// status: an application client's ownership check and the policy
		// below are the same zone's.
		app := AppClientOf(r.Context())
		zd, _ := Zones.Get(zone)
		if err := appZoneRefusal(app, zone, zd); err != nil {
			http.Error(w, err.Error(), http.StatusForbidden)
			return
		}

		kdb := conf.Internal.KeyDB
		if kdb == nil {
			_ = json.NewEncoder(w).Encode(RolloverWhenResponse{
				Zone: zone,
				Note: "keystore not initialized on this daemon",
			})
			return
		}

		var pol *DnssecPolicy
		if zd != nil {
			pol = zd.DnssecPolicy
		}

		// keytype selects the schedule: "" / "KSK" = the parent-DS-gated KSK
		// schedule (default); "ZSK" = the zone-local ZSK schedule.
		role := "KSK"
		if strings.EqualFold(r.URL.Query().Get("keytype"), "ZSK") {
			role = "ZSK"
		}
		var out *RolloverWhenResponse
		var err error
		if role == "ZSK" {
			out, err = ComputeZskRolloverWhen(kdb, zone, pol, time.Now())
		} else {
			out, err = ComputeRolloverWhen(kdb, zone, pol, time.Now())
		}
		if testHookRolloverWhenComputed != nil {
			testHookRolloverWhenComputed()
		}
		// The key state is read by the zone's name: as for status, an
		// application client's zone must still be the one it was checked
		// on, and still its own.
		if appRolloverZoneChanged(w, app, zone, zd, "its rollover schedule") {
			return
		}
		if err != nil {
			// The compute functions only return top-level errors for an empty
			// zone (already handled above). Defensive: surface any remaining
			// case as a Note rather than an HTTP error. Carry the requested
			// role so the CLI renders the right header even on this path.
			lgApi.Debug("rollover/when: compute returned error", "zone", zone, "err", err)
			_ = json.NewEncoder(w).Encode(RolloverWhenResponse{Zone: zone, Role: role, Note: err.Error()})
			return
		}
		_ = json.NewEncoder(w).Encode(out)
	}
}

// testHookRolloverWhenComputed, when set, runs in rollover/when once the
// answer is computed, before it is sent. Tests only.
var testHookRolloverWhenComputed func()

// appRolloverZoneChanged refuses (403, plain text) an application client
// a rollover read whose zone, zd when the client's ownership was checked,
// is no longer the zone served under its name, or no longer the client's,
// and says whether it did. The rollover reads go by the zone's name, so
// they may have read a zone of that name added meanwhile, which may be
// another's; and a zone handed over meanwhile (zone setowner, on the same
// ZoneData) may have had its rollover state changed by its new owner. For
// any other caller it refuses nothing.
func appRolloverZoneChanged(w http.ResponseWriter, app, zone string, zd *ZoneData, what string) bool {
	err := appZoneRecheck(app, zone, zd, what+" was read")
	if err == nil {
		return false
	}
	http.Error(w, err.Error(), http.StatusForbidden)
	return true
}
