/*
 * Copyright (c) 2024 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package tdns

import (
	"context"
	"errors"
	"fmt"
	"runtime/debug"
	"slices"
	"strings"
	"time"

	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

type UpdateRequest struct {
	Cmd            string
	UpdateType     string // "DSYNC", "KEY", ...
	ZoneName       string
	Adds           []dns.RR
	Removes        []dns.RR
	Actions        []dns.RR // The Update section from the dns.Msg
	Validated      bool     // Signature over update msg is validated
	Trusted        bool     // Content of update is trusted (via validation or policy)
	InternalUpdate bool     // Internal update, not a DNS UPDATE from the outside
	// Instance, when set, is the zone instance an internal update was made
	// for: a publication of a key that instance holds (PublishKeyRRs), or
	// of the DSYNC records computed from it (PublishDsyncRRs,
	// UnpublishDsyncRRs). The updater applies it to that instance only. It
	// refuses it when another zone is served under the name by then, after
	// a delete and an add of the name or a modify, and when the instance
	// has left Zones (zd.removed), which it checks again under zd.mu
	// before anything is staged (applyZoneUpdate). Any other update leaves
	// it unset and goes to the zone of its name.
	Instance *ZoneData
	// PreAuthorized marks a request whose authorization was already settled by
	// the management API handler (the X-API-Key is the credential) and which
	// therefore bypasses update-policy, exactly as InternalUpdate does. It is
	// set in ONE place -- the API zone-update handler, after that handler has
	// checked allow-api-updates -- and nowhere else. Nothing on the DNS
	// UPDATE path may ever set it: a wire request that arrived with this flag
	// would be an unauthenticated update.
	//
	// Deliberately a third boolean rather than folding wire/internal/api into
	// one Origin enum. The enum is the better model and worth doing, but it
	// touches every InternalUpdate site in the tree and that is a separate
	// change from adding a channel.
	PreAuthorized bool
	// AppClient and AppZone are set by the API zone-update handler for an
	// application client's update (api_app.go): the client, and the zone
	// instance its ownership was checked on. The updater applies such an
	// update to that instance only, never to another zone that has its name
	// by then, and refuses it when the instance is no longer the one served
	// under its name, its removal has started, or it is no longer the
	// client's (appUpdateTargetRefusalLocked, under zd.mu, in the hold that
	// stages and publishes the actions). Any other update leaves them unset
	// and goes to the zone of its name, as before.
	AppClient string
	AppZone   *ZoneData
	// Authz, when non-nil, is how a DNS UPDATE that did not come through the
	// SIG(0) path was authorized: today a TSIG key and the zone's grants
	// (tsig_update_policy.go). The applier's per-type checks ask it, through
	// typeAllowed, instead of the SIG(0) type list. Set only by the UPDATE
	// responder, after the key's MAC verified and every record passed the
	// grants.
	Authz *UpdateAuthz
	// Replay marks the re-application of already-persisted deltas over a
	// freshly loaded zone file. It suppresses persistence for that apply:
	// these changes are already in the ZoneDelta table, and recording them
	// again would double the stored history on every restart.
	Replay bool
	// Resp, when non-nil, receives the outcome once the update has been
	// applied, persisted and published -- or once it has been refused. It
	// exists so a caller can answer its own client only after the change is
	// durable, which is what RFC 2136 means by a NOERROR response: a promise
	// the server has already kept, not one it intends to.
	//
	// Buffered by the sender and written with a non-blocking send, so the
	// updater is never held up by a caller that has given up waiting, and a
	// double send (belt-and-braces responses on several exit paths) is
	// harmless.
	Resp chan ZoneUpdateResult
	// ParentSyncDone marks an update whose NS and glue the parent has already
	// been given -- a nameserver removal applied only after the parent
	// confirmed it, or the local half of one (delegation_parent_first.go). The
	// updater queues no delegation sync for it. A DNSKEY change riding in the
	// same update still gets one: the parent-first transaction says nothing
	// about DS.
	ParentSyncDone bool
	// TxID and TxFlags belong to the two transaction markers, TX-BEGIN and
	// TX-COMMIT (zone_tx.go). TxFlags is read from the begin marker only. A
	// marker may carry a Resp: a commit's is answered once the transaction is
	// published, or with the reason it was not.
	TxID         TxID
	TxFlags      TxFlags
	Status       *UpdateStatus
	Description  string
	PreCondition func() bool
	Action       func() error
}

// ZoneUpdateResult is the outcome of one update, delivered on UpdateRequest.Resp.
// Applied is false both for a refused update and for one that changed nothing.
type ZoneUpdateResult struct {
	Applied bool
	Err     error
}

// respond delivers the outcome to a waiting caller, if there is one.
//
// Non-blocking: a caller that timed out and walked away must never wedge the
// single ZoneUpdater goroutine, which serves every zone. Safe to call more than
// once for the same request, so exit paths can each report without having to
// reason about which one got there first.
func (ur *UpdateRequest) respond(applied bool, err error) {
	if ur.Resp == nil {
		return
	}
	select {
	case ur.Resp <- ZoneUpdateResult{Applied: applied, Err: err}:
	default:
	}
}

// errUpdateInstanceGone: an update made for a zone instance
// (UpdateRequest.Instance) that was deleted or replaced before it was
// applied. It is applied to no zone.
var errUpdateInstanceGone = errors.New("the zone instance it was made for was deleted or replaced while it waited")

// apexRetainedOnDelname reports whether an rrtype survives a DELNAME aimed at
// the zone apex.
//
// RFC 2136 §3.4.2.3 requires only SOA and NS to be retained. The rest are kept
// because DELNAME is a WHOLESALE statement -- "delete everything at this name"
// -- and nobody issuing it at the apex means "and also dismantle DNSSEC and
// stop every rollover signal mid-flight". Deleting the apex DNSKEY RRset on a
// zone whose DS is published at the parent does not make the zone insecure, it
// makes it BOGUS: resolvers stop answering for the whole zone. There is no
// legitimate use of DELNAME that wants that, and an operator who genuinely
// means it can still say "delrrset --type DNSKEY", which is unambiguous.
//
// This is a deliberate deviation from a strict reading of §3.4.2.3, in the
// conservative direction: it deletes less than the RFC permits, never more.
func apexRetainedOnDelname(rrtype uint16) bool {
	switch rrtype {
	case dns.TypeSOA, dns.TypeNS: // RFC 2136 §3.4.2.3
		return true
	case dns.TypeDNSKEY, dns.TypeCDS, dns.TypeCDNSKEY, dns.TypeCSYNC:
		return true // DNSSEC and delegation-maintenance signalling
	}
	return false
}

// updaterCmdMutatesZoneContent reports whether a ZoneUpdater command writes
// ZONE CONTENT (as opposed to some side store), and is therefore subject to the
// origination gate at the head of the updater loop.
//
// Only these two write the zone. TRUSTSTORE-UPDATE writes the keystore via
// TruststorePost and must pass through untouched even on a zone that may not
// originate — gating it would break SIG(0) key management on secondaries.
// DEFERRED-UPDATE is rejected by the loop as a wrong-queue error, and PING is
// handled before the zone is even resolved.
//
// A CHILD-UPDATE on a childsync-proxy zone does not write the zone either: the
// proxy's delegation backend cannot store into the served zone (config
// validation refuses store direct for it), so the update goes to the parent
// primary. Such a zone does not originate content (childUpdatesLeaveTheZone),
// and gating its child updates would stop the proxy doing its job.
func updaterCmdMutatesZoneContent(zd *ZoneData, cmd string) bool {
	switch cmd {
	case "ZONE-UPDATE":
		return true
	case "CHILD-UPDATE":
		return !zd.Options[OptChildSyncProxy]
	}
	return false
}

func SprintUpdates(actions []dns.RR) string {
	var buf string
	for _, rr := range actions {
		switch rr.Header().Class {
		case dns.ClassNONE:
			buf += fmt.Sprintf("DELETE:       %s\n", rr.String())
		case dns.ClassANY:
			buf += fmt.Sprintf("DELETE RRset: %s\n", rr.String())
		case dns.ClassINET:
			buf += fmt.Sprintf("ADD:   %s\n", rr.String())
		default:
			buf += fmt.Sprintf("UNKNOWN CLASS %s\n", rr.String())
		}
	}
	return buf
}

// logUpdateActions logs each RR in an update at Info level with
// ADDED/DELETED prefix based on the RR class.
func logUpdateActions(updateType string, actions []dns.RR) {
	for _, rr := range actions {
		rrcopy := dns.Copy(rr)
		rrcopy.Header().Class = dns.ClassINET
		switch rr.Header().Class {
		case dns.ClassINET:
			lg.Info(fmt.Sprintf("%s ADDED: %s", updateType, rrcopy.String()))
		case dns.ClassNONE:
			lg.Info(fmt.Sprintf("%s DELETED: %s", updateType, rrcopy.String()))
		case dns.ClassANY:
			lg.Info(fmt.Sprintf("%s DELETED[rrset]: %s %s", updateType,
				rr.Header().Name, dns.TypeToString[rr.Header().Rrtype]))
		}
	}
}

// enqueueDelegationSync offers req to the delegation-sync queue, giving up if
// the context is cancelled first. Reports whether it was queued.
//
// Extracted so the give-up path is testable without standing up the whole
// updater: a full queue plus a cancelled context must return, not block.
func enqueueDelegationSync(ctx context.Context, q chan DelegationSyncRequest, req DelegationSyncRequest) bool {
	select {
	case q <- req:
		return true
	case <-ctx.Done():
		return false
	}
}

func (kdb *KeyDB) ZoneUpdaterEngine(ctx context.Context) error {
	updateq := kdb.UpdateQ

	lg.Info("ZoneUpdater starting")
	for {
		select {
		case <-ctx.Done():
			lg.Info("ZoneUpdater: context cancelled")
			lg.Info("ZoneUpdater: terminating")
			return nil
		case ur, ok := <-updateq:
			if !ok {
				lg.Info("ZoneUpdater: updateq closed")
				lg.Info("ZoneUpdater: terminating")
				return nil
			}
			if kdb.applyUpdate(ctx, ur) {
				return nil
			}
		}
	}
}

// storeTrustKey is kdb.Sig0TrustMgmt, a variable so that a test can make a
// truststore update panic while its transaction is open.
var storeTrustKey = (*KeyDB).Sig0TrustMgmt

// applyUpdate applies one request from the ZoneUpdater's queue. It reports
// whether the engine is to stop, which it is only when ctx ends in the middle
// of a request.
//
// A panic in it -- reached, say, from a child's records in a CHILD-UPDATE or a
// TRUSTSTORE-UPDATE -- fails that request alone (#808). It is logged with the
// command, the zone and the stack, the caller is answered with an error, and
// the engine takes the next request. The engine's loop does not recover: a
// loop that stopped would leave every writer of every zone waiting on UpdateQ.
//
// Recovering is safe only because what a panic unwinds through leaves nothing
// behind. The appliers stage and publish through stageAndPublishLocked, a
// TX-COMMIT publishes under withLockPublishing, the delegation store's
// transaction ends in endTx, the truststore's is rolled back below, and zd.mu
// is released by a defer wherever something that can panic runs under it.
func (kdb *KeyDB) applyUpdate(ctx context.Context, ur UpdateRequest) (stop bool) {
	defer func() {
		if rec := recover(); rec != nil {
			lg.Error("ZoneUpdater: PANIC recovered; the update failed, the updater carries on",
				"cmd", ur.Cmd, "zone", ur.ZoneName, "description", ur.Description,
				"panic", fmt.Sprintf("%v", rec), "stack", string(debug.Stack()))
			ur.respond(false, fmt.Errorf("internal error: the update panicked: %v", rec))
			stop = false
		}
	}()

	lg.Debug("ZoneUpdater received update request")
	if ur.Cmd == "PING" {
		lg.Debug("ZoneUpdater: PING received, PONG!")
		return false
	}
	zd, ok := Zones.Get(ur.ZoneName)
	if ur.AppZone != nil && (!ok || zd != ur.AppZone) {
		// An application client's update goes to the zone it was
		// authorized against, never to another one that has its name
		// now (applyZoneUpdate checks again, under zd.mu).
		lg.Info("ZoneUpdater: refusing an application client's update: its zone was removed or replaced while it waited",
			"cmd", ur.Cmd, "zone", ur.ZoneName, "client", ur.AppClient)
		ur.respond(false, appZoneGone(ur.ZoneName))
		return false
	}
	if !ok {
		lg.Warn("ZoneUpdater: unknown zone in update request, ignoring", "cmd", ur.Cmd, "zone", ur.ZoneName)
		lg.Debug("ZoneUpdater: known zones", "zones", Zones.Keys())
		ur.respond(false, fmt.Errorf("unknown zone %s", ur.ZoneName))
		return false
	}
	if ur.Instance != nil && zd != ur.Instance {
		// Made for an instance replaced while it waited: what it
		// publishes is a key that instance held, or records computed
		// from it, which are not the zone's served under the name now.
		lg.Info("ZoneUpdater: refusing an internal update: the zone it was made for was replaced while it waited",
			"cmd", ur.Cmd, "zone", ur.ZoneName, "description", ur.Description)
		ur.respond(false, fmt.Errorf("zone %s: %w", ur.ZoneName, errUpdateInstanceGone))
		return false
	}

	// Fail-closed origination gate (Fix D). The per-command checks
	// below gate ZONE-UPDATE on allow-updates OR ur.InternalUpdate --
	// and EVERY ops_* publisher sets InternalUpdate, so allow-updates
	// is a call-site convention rather than an applier gate. Any
	// publisher that does not check the option at its own call site
	// therefore walks straight through and mutates the zone.
	//
	// This is the chokepoint that makes the invariant structural
	// rather than a promise kept by N call sites: a tdns-auth zone
	// that may not originate content never has zone content applied,
	// whatever flags the request carries.
	//
	// Scoped to the two zone-content commands. TRUSTSTORE-UPDATE must
	// pass through untouched -- it writes the keystore, never zone
	// content. DEFERRED-UPDATE errors out below; PING returned above.
	//
	// Logged at ERROR as an invariant violation, matching the existing
	// precedent for the child-updates case a few lines down: once the
	// origination options are normalized off, nothing should ever
	// reach this gate, so a hit means some path bypassed the option
	// system -- a code bug worth shouting about. Deliberately not
	// recorded in the zone's error registry, so it cannot collide with
	// the operator-facing config warning.
	if updaterCmdMutatesZoneContent(zd, ur.Cmd) && !zoneMayOriginateContent(zd) {
		lg.Error("ZoneUpdater: refusing zone mutation on a secondary that may not originate content (invariant violation)",
			"cmd", ur.Cmd, "zone", ur.ZoneName, "internal", ur.InternalUpdate,
			"description", ur.Description, "actions", len(ur.Actions))
		ur.respond(false, fmt.Errorf(
			"zone %s may not originate content", ur.ZoneName))
		return false
	}

	switch ur.Cmd {
	case "DEFERRED-UPDATE":
		lg.Error("ZoneUpdater: received deferred update on wrong queue", "description", ur.Description)
		ur.respond(false, fmt.Errorf("deferred update sent to the wrong queue"))
		return false

	case "CHILD-UPDATE":
		// Child delegation data update: dispatch to the configured DelegationBackend.
		// Config validation guarantees that any zone with
		// OptAllowChildUpdates has a non-nil DelegationBackend, so
		// there is no fallback path. If the invariant is violated
		// (which would indicate a code bug, not a config bug),
		// drop the update loudly rather than silently mutating
		// in-memory zone state behind the scanner's back.
		lg.Debug("ZoneUpdater: CHILD-UPDATE request", "zone", ur.ZoneName, "actions", len(ur.Actions))
		lg.Debug("ZoneUpdater: CHILD-UPDATE actions detail", "actions", SprintUpdates(ur.Actions))

		// Key material is not delegation data, enforced at the write
		// rather than only at the wire. The responder classifies a
		// KEY-only update as a TRUSTSTORE-UPDATE and refuses one that
		// mixes KEY with delegation records, so nothing should reach
		// here carrying a KEY -- but this is the one point EVERY
		// delegation backend passes through, and each of them got it
		// wrong in its own way: the direct backend published the KEY
		// into the parent zone at the delegation point, and the db
		// backend stored it in ChildDelegationData to be served from
		// there. A per-backend rule would have to be written, and kept
		// right, three times.
		//
		// The only type filter downstream is
		// updatepolicy.child.rrtypes, which is the WRONG instrument:
		// it has to contain KEY for a child to be allowed to upload
		// one at all, so allowing the bootstrap necessarily allowed
		// the publication.
		//
		// Logged as an invariant violation, like the origination gate
		// above: reaching it means a path bypassed the classifier.
		if keyRR := firstKeyRR(ur.Actions); keyRR != nil {
			lg.Error("ZoneUpdater: refusing to write child key material as zone content (invariant violation)",
				"zone", ur.ZoneName, "owner", keyRR.Header().Name, "cmd", ur.Cmd)
			ur.respond(false, fmt.Errorf(
				"KEY records belong in the truststore, not in the delegation data of zone %s", ur.ZoneName))
			return false
		}
		// Snapshot the two fields parseconfig.go mutates under
		// zd.mu during config reload (Options + DelegationBackend).
		// Reading them independently without the lock would let a
		// concurrent reload flip one between checks, producing a
		// spurious "invariant violation" ERROR.
		zd.mu.Lock()
		allowChildUpdates := zd.Options[OptAllowChildUpdates]
		backend := zd.DelegationBackend
		zd.mu.Unlock()

		// Every exit from here answers ur.Resp. A caller that is
		// waiting for the change to be durable before it says so --
		// the RFC 2136 responder, and the DSYNC API handler -- has no
		// other way to find out, and silence costs it a full
		// UpdateApplyTimeout before it gives up and reports failure
		// for an update that may well have succeeded.
		if !allowChildUpdates {
			lg.Warn("ZoneUpdater: zone does not allow child updates, dropping CHILD-UPDATE", "zone", ur.ZoneName)
			ur.respond(false, fmt.Errorf("zone %s does not allow child updates", ur.ZoneName))
			return false
		}
		if backend == nil {
			lg.Error("ZoneUpdater: zone allows child updates but has no DelegationBackend, dropping CHILD-UPDATE (invariant violation)", "zone", ur.ZoneName)
			ur.respond(false, fmt.Errorf("zone %s has no delegation backend", ur.ZoneName))
			return false
		}
		if err := backend.ApplyChildUpdate(ur.ZoneName, ur); errors.Is(err, errUpdateDeferred) {
			// Staged, its publish deferred to the gate or to a commit: the
			// zone answers the request from the publish that carries it.
			// The resolver's view of the delegation is dropped by the zone
			// after the publish that carries the change (applyChildUpdate).
			lg.Debug("ZoneUpdater: CHILD-UPDATE staged, its publish deferred",
				"zone", ur.ZoneName, "backend", backend.Name())
			logUpdateActions("CHILD-UPDATE", ur.Actions)
		} else if err != nil {
			lg.Error("ZoneUpdater: DelegationBackend.ApplyChildUpdate failed",
				"backend", backend.Name(), "error", err)
			ur.respond(false, err)
		} else {
			lg.Info("ZoneUpdater: CHILD-UPDATE applied",
				"zone", ur.ZoneName, "backend", backend.Name())
			// ApplyChildUpdate is durable by the time it returns: the
			// direct backend has written the zone file, the db backend
			// has written the row. So this is the same promise the
			// ZONE-UPDATE path makes.
			ur.respond(true, nil)
			invalidateImrDelegations(ur.ZoneName, ur.Actions)
			// OptDirty is managed by the backend: 'direct' sets
			// then clears it via WriteZone after persisting; DB-
			// and zonefile-backends don't touch in-memory zone
			// data so OptDirty stays as it was.
			logUpdateActions("CHILD-UPDATE", ur.Actions)
		}

	case "ZONE-UPDATE":
		// This is the case where a DNS UPDATE contains updates to authoritative data in the zone
		// (i.e. not child delegation information).
		lg.Info("ZoneUpdater: ZONE-UPDATE request", "zone", ur.ZoneName, "actions", len(ur.Actions))
		lg.Debug("ZoneUpdater: ZONE-UPDATE actions detail", "actions", SprintUpdates(ur.Actions))
		// Admission: the DDNS channel is gated by allow-updates, the
		// management-API channel by allow-api-updates (checked again
		// in the handler, which is where PreAuthorized is set -- this
		// is the backstop, not the only gate), and internal content
		// changes bypass both.
		//
		// Snapshot both options together under zd.mu: config reload
		// mutates the map under that lock, so an unlocked read is a
		// data race and two independent reads could straddle a reload.
		// Same treatment the CHILD-UPDATE case above gives its options.
		zd.mu.Lock()
		allowUpdates := zd.Options[OptAllowUpdates]
		allowApiUpdates := zd.Options[OptAllowApiUpdates]
		allowTsigUpdates := zd.Options[OptAllowTsigUpdates]
		zd.mu.Unlock()

		if allowUpdates || ur.InternalUpdate ||
			(ur.PreAuthorized && allowApiUpdates) ||
			(ur.Authz.isTsig() && allowTsigUpdates) {
			// Compute delegation sync status before apply (needs pre-state),
			// but only enqueue after successful apply.
			var dss DelegationSyncStatus
			if !ur.InternalUpdate {
				var err error
				dss, err = zd.ZoneUpdateChangesDelegationDataNG(ur)
				if err != nil {
					lg.Error("ZoneUpdateChangesDelegationData failed", "error", err)
				}
				lg.Debug("ZoneUpdater: delegation sync status", "inSync", dss.InSync)
			}

			// An operator's edit of the apex CDS, CDNSKEY or CSYNC is
			// passed on to the parent (delsync_signals.go). What the
			// zone served before is read now; what the update left is
			// read after it.
			var signalsBefore map[uint16][]dns.RR
			if !ur.InternalUpdate && touchesApexSignals(zd.ZoneName, ur.Actions) {
				signalsBefore = zd.servedApexSignals()
			}

			// What follows a publish. API-managed primaries persist updated
			// content (the mirror of the CHILD-UPDATE 'direct' backend
			// persist); internal updates are included, since they change
			// zone data too but never set OptDirty, so they need force.
			// Then the delegation sync, cancellable: the syncher reading that
			// queue exits on the same cancellation, so a plain send at
			// shutdown would block this engine forever; dropping it costs a
			// round of parent sync, not correctness. The operator's signal
			// edit is compared with what the update staged, not with the
			// served zone. Under the gate the publish may be the publisher's,
			// later: then the zone runs this after the publish that carried
			// the change, outside zd.mu, registered with the stage so that no
			// publish can slip in between. It reports whether the engine is to
			// stop, which is only when ctx ends during an enqueue, and only
			// matters inline. Defined before the apply: it reads the zone when
			// it runs, and dss and signalsBefore were read before the apply.
			afterPublish := func() (stop bool) {
				zd.mu.Lock()
				apiPrimary := zd.ZoneType == Primary && zd.Options[OptApiManagedZone]
				zonefile := zd.Zonefile
				zd.mu.Unlock()
				if apiPrimary && zonefile != "" {
					if _, werr := zd.WriteZone(true, ur.InternalUpdate); werr != nil {
						// Visible in zone list, deliberately NOT service-impacting
						// (the memory state is good).
						lg.Warn("ZoneUpdater: failed to persist API-managed primary after ZONE-UPDATE (updated content is in memory only until the next successful write)", "zone", zd.ZoneName, "file", zonefile, "error", werr)
						zd.SetError(RefreshError, "failed to persist zone after update: %v", werr)
						zd.LatestError = time.Now()
					} else {
						zd.ClearError(RefreshError)
						lg.Debug("ZoneUpdater: persisted API-managed primary after ZONE-UPDATE", "zone", zd.ZoneName, "file", zonefile, "internal", ur.InternalUpdate)
					}
				}

				if !ur.InternalUpdate && zd.Options[OptParentSync] && !dss.InSync &&
					(!ur.ParentSyncDone || len(dss.DNSKEYAdds)+len(dss.DNSKEYRemoves) > 0) {
					lg.Debug("ZoneUpdater: delegation out of sync, sending SYNC-DELEGATION", "zone", zd.ZoneName, "queueLen", len(zd.DelegationSyncQ))
					if !enqueueDelegationSync(ctx, zd.DelegationSyncQ, DelegationSyncRequest{
						Command:    "SYNC-DELEGATION",
						ZoneName:   zd.ZoneName,
						ZoneData:   zd,
						SyncStatus: dss,
					}) {
						lg.Info("ZoneUpdater: context cancelled before the delegation-sync enqueue; the parent will be re-synced on the next load",
							"zone", zd.ZoneName)
						return true
					}
					if err := zd.PublishCsyncRR(); err != nil {
						lg.Error("ZoneUpdater: error publishing CSYNC", "zone", zd.ZoneName, "err", err)
					} else {
						lg.Debug("ZoneUpdater: published CSYNC proactively", "zone", zd.ZoneName)
					}
				}

				if signalsBefore != nil && zd.DelegationSyncQ != nil {
					if types := editedSignalTypes(signalsBefore, zd.stagedApexSignals()); len(types) > 0 &&
						zd.childDelegationSyncEnabled() {
						lg.Debug("ZoneUpdater: an operator edited the zone's signals, sending SIGNALS-EDITED",
							"zone", zd.ZoneName, "types", types)
						if !enqueueDelegationSync(ctx, zd.DelegationSyncQ, DelegationSyncRequest{
							Command:     "SIGNALS-EDITED",
							ZoneName:    zd.ZoneName,
							ZoneData:    zd,
							SignalTypes: types,
						}) {
							lg.Info("ZoneUpdater: context cancelled before the SIGNALS-EDITED enqueue", "zone", zd.ZoneName)
							return true
						}
					}
				}
				return false
			}
			var updated bool
			var err error

			// Both roles apply to the zone data, and by this point
			// there is nothing role-specific left to decide. A
			// secondary only reaches here having passed the
			// origination gate at the head of the loop: it is an
			// inline-signing secondary, or a zone in a derived app
			// whose secondaries mutate by design. Either way the
			// content is this server's to write.
			//
			// What used to stand in the Secondary arm was
			// ApplyZoneUpdateToDB, a `return nil` placeholder. It
			// dropped the update and reported that it had landed --
			// and the DSYNC API turns that into a 200. Worse, its
			// `err :=` shadowed the err this switch returns, so even a
			// real failure could not have reached ur.respond (#554).
			var deferred bool
			switch zd.ZoneType {
			case Primary, Secondary:
				updated, deferred, err = zd.applyZoneUpdate(ur, kdb, func() { afterPublish() })
				if err != nil {
					lg.Error("ZoneUpdater: ApplyZoneUpdateToZoneData failed", "error", err)
				}

			default:
				// ZoneType unset (0). The switch used to fall straight
				// through, leaving updated=false and err=nil, which a
				// caller checking only the error reads as success.
				err = fmt.Errorf("zone %s has no zone type; refusing to apply a zone update", zd.ZoneName)
				lg.Error("ZoneUpdater: zone update on a zone with no zone type",
					"zone", zd.ZoneName, "cmd", ur.Cmd, "actions", len(ur.Actions))
			}
			// The change is durable and visible, or it failed, or its publish
			// is deferred to the gate. In the first two cases this is the
			// earliest point at which a caller may honestly answer its own
			// client, so the waiter is released here rather than at the end of
			// the case: the remaining work (the zone file of an API-managed
			// primary, the delegation sync) is follow-up, not part of the
			// promise. In the third the zone holds the request's Resp and
			// answers it from the publish that carries the change.
			if !deferred {
				ur.respond(updated, err)
			}

			// The resolver's view of a changed delegation is dropped once the
			// change is served, never before: a lookup in between would cache
			// the old delegation again, for its TTL. Deferred, the zone does it
			// after the publish that carries the change (applyZoneUpdate).
			if updated && !deferred {
				invalidateImrDelegations(zd.ZoneName, ur.Actions)
			}
			if updated && !ur.InternalUpdate {
				lg.Debug("ZoneUpdater: zone updated, setting dirty flag", "zone", zd.ZoneName)
				zd.SetOption(OptDirty, true)
				logUpdateActions("ZONE-UPDATE", ur.Actions)
			}

			// Published in the caller: what follows runs now. Deferred: the zone
			// registered it with the stage, and runs it after the publish that
			// carries the change.
			if updated && !deferred {
				if afterPublish() {
					lg.Info("ZoneUpdater: terminating")
					return true
				}
			}
		} else {
			lg.Warn("ZoneUpdater: updates disallowed for zone, dropping ZONE-UPDATE", "zone", zd.ZoneName)
			ur.respond(false, fmt.Errorf(
				"zone %s does not allow updates on this channel", zd.ZoneName))
		}
		lg.Debug("ZoneUpdater: ZONE-UPDATE done")

	case "TRUSTSTORE-UPDATE":
		lg.Debug("ZoneUpdater: TRUSTSTORE-UPDATE request", "zone", ur.ZoneName, "actions", len(ur.Actions))
		lg.Debug("ZoneUpdater: TRUSTSTORE-UPDATE actions detail", "actions", SprintUpdates(ur.Actions))
		tx, err := kdb.Begin("UpdaterEngine")
		if err != nil {
			lg.Error("kdb.Begin failed", "error", err)
			ur.respond(false, fmt.Errorf("truststore update not started: %v", err))
			return false
		}
		// Rolled back if a panic leaves it open: the loop below computes the
		// key tags of a child's KEYs. KeyDB runs one transaction at a time, so
		// one left open would refuse every later Begin in the process (#808).
		// txOpen is cleared by each explicit end, so that this never ends a
		// transaction twice: a second Rollback would clear KeyDB.Ctx under
		// somebody else's transaction.
		txOpen := true
		defer func() {
			if txOpen {
				if rerr := tx.Rollback(); rerr != nil {
					lg.Error("tx.Rollback after a panic failed", "error", rerr)
				}
			}
		}()
		type pendingVerification struct {
			childZone  string
			parentZone string
			keyid      uint16
			keyRR      string
		}
		var toVerify []pendingVerification

		// If this is a self-signed bootstrap ceremony carrying a
		// DEL-ANY-KEY, defer the DEL: register a pending key-replacement
		// so that once the newly-added (untrusted) key is validated and
		// promoted to trusted, the child's other keys are removed. The
		// DEL itself is not applied now (the class-ANY case below skips
		// it), so an un-validated bootstrap never evicts a trusted key.
		// Noted here, REGISTERED after the commit below succeeds. A
		// marker written for a key that then failed to store would
		// outlive the failure and could complete a cleanup for a key
		// this update never actually added.
		//
		// ceremonyHasDel and ceremonyDeferred are deliberately separate.
		// The first says "this class-ANY KEY record is the ceremony's own
		// DEL half", which is what licenses skipping it below; the second
		// says "and the new key is not yet trusted, so the cleanup has to
		// wait for validation". A ceremony that arrives already trusted
		// still has its DEL skipped -- as it did before this path learned
		// to reject class ANY -- but registers no deferred cleanup.
		ceremonyKey, hasDelAnyKey, isCeremony := bootstrapCeremony(ur.Actions)
		ceremonyHasDel := isCeremony && hasDelAnyKey
		ceremonyDeferred := ceremonyHasDel && !ur.Trusted

		var applyErr error
	trustLoop:
		for _, rr := range ur.Actions {
			var subcommand string
			switch rr.Header().Class {
			case dns.ClassINET:
				subcommand = "add"
			case dns.ClassNONE:
				subcommand = "delete"
			case dns.ClassANY:
				// The ONE class-ANY record this path accepts is the
				// "DEL <child> ANY KEY" half of the self-signed bootstrap
				// ceremony (draft-ietf-dnsop-delegation-mgmt-via-ddns-02
				// §"Bootstrapping the Child's Key"). It is deferred, not
				// ignored: the registration below completes it once the
				// newly added key has been independently validated, which
				// is the rule that stops a bogus self-signed UPDATE from
				// evicting the currently trusted key.
				//
				// Everything else class-ANY is a wholesale RRset delete
				// this path does not implement, and must fail the whole
				// update rather than be dropped -- silently dropping it is
				// how a truststore change that never landed got answered
				// NOERROR.
				if ceremonyHasDel && rr.Header().Rrtype == dns.TypeKEY {
					continue
				}
				applyErr = fmt.Errorf("class ANY (delete RRset) is not supported for a truststore update")
				break trustLoop
			default:
				applyErr = fmt.Errorf("unknown class %s in truststore update", dns.ClassToString[rr.Header().Class])
				break trustLoop
			}

			keyrr, ok := rr.(*dns.KEY)
			if !ok {
				applyErr = fmt.Errorf("truststore update is not a KEY RR")
				break trustLoop
			}
			tppost := TruststorePost{
				SubCommand: subcommand,
				Src:        "child-update",
				Keyname:    keyrr.Header().Name,
				Keyid:      int(keyrr.KeyTag()),
				KeyRR:      rr.String(),
				Validated:  ur.Validated,
				Trusted:    ur.Trusted,
			}

			// Sig0TrustMgmt reports storage failures two ways: a
			// returned error (canonicalisation, begin), and resp.Error
			// with a nil error (the SQL Exec paths). Both are a failed
			// update; checking only err is how a KEY upload that did
			// not land used to be answered NOERROR.
			resp, err := storeTrustKey(kdb, tx, tppost)
			if err != nil {
				applyErr = err
				break trustLoop
			}
			if resp != nil && resp.Error {
				applyErr = fmt.Errorf("truststore update failed: %s", resp.ErrorMsg)
				break trustLoop
			}

			if subcommand == "add" && !ur.Trusted {
				toVerify = append(toVerify, pendingVerification{
					childZone:  keyrr.Header().Name,
					parentZone: zd.ZoneName,
					keyid:      uint16(keyrr.KeyTag()),
					keyRR:      rr.String(),
				})
			}
		}
		if applyErr != nil {
			lg.Error("ZoneUpdater: TRUSTSTORE-UPDATE failed", "error", applyErr)
			if rerr := tx.Rollback(); rerr != nil {
				lg.Error("tx.Rollback failed", "error", rerr)
			}
			txOpen = false
			ur.respond(false, applyErr)
			return false
		}
		if len(ur.Actions) == 0 {
			if rerr := tx.Rollback(); rerr != nil {
				lg.Error("tx.Rollback failed", "error", rerr)
			}
			txOpen = false
			ur.respond(false, fmt.Errorf("truststore update contained no records"))
			return false
		}
		err = tx.Commit()
		txOpen = false
		if err != nil {
			lg.Error("tx.Commit failed", "error", err)
			ur.respond(false, fmt.Errorf("truststore update not committed: %v", err))
			return false
		}
		ur.respond(true, nil)
		logUpdateActions("TRUSTSTORE-UPDATE", ur.Actions)

		// The deferred half of a bootstrap DEL-ANY-KEY: the new key is
		// stored, so once it is validated and promoted to trusted the
		// child's superseded keys may be removed. Registered only here,
		// after the commit: every earlier exit rolls the transaction back
		// and continues, so reaching this line IS the proof that the key
		// landed. (The branch's own keyStoreFailed flag is gone with the
		// partial-commit behaviour it guarded against -- a store failure
		// now aborts and rolls back the whole truststore update.)
		if ceremonyDeferred {
			registerPendingKeyReplacement(ceremonyKey.Header().Name, ceremonyKey.KeyTag())
			lg.Info("ZoneUpdater: deferring DEL-ANY-KEY from self-signed bootstrap until new key is trusted",
				"child", ceremonyKey.Header().Name, "keyid", ceremonyKey.KeyTag())
		}

		// Trigger async DNS verification for newly stored untrusted child keys.
		for _, pv := range toVerify {
			lg.Info("ZoneUpdater: triggering child key verification",
				"zone", pv.childZone, "keyid", pv.keyid)
			kdb.TriggerChildKeyVerification(ctx, pv.childZone, pv.parentZone, pv.keyid, pv.keyRR)
		}
	case UpdateCmdTxBegin:
		// {start tx <zone> <id> <flags>}: a publish hold on the zone
		// (zone_tx.go). This queue is one ordered channel with one
		// consumer, so a writer's begin, changes and commit are applied
		// in the order it sent them.
		//
		// A zone that may not originate content has nothing of ours to
		// group, and a hold would stop its refresh publishes. A commit,
		// below, is never refused on those grounds: a hold that got
		// open must be closable.
		if !zoneMayOriginateContent(zd) {
			lg.Warn("ZoneUpdater: refusing a transaction on a zone that may not originate content",
				"zone", ur.ZoneName, "tx", string(ur.TxID))
			ur.respond(false, fmt.Errorf("zone %s may not originate content", ur.ZoneName))
			return false
		}
		err := zd.withLock(func() error { return zd.beginTxLocked(ur.TxID, ur.TxFlags) })
		if err != nil {
			lg.Error("ZoneUpdater: TX-BEGIN refused", "zone", ur.ZoneName, "error", err)
		}
		ur.respond(err == nil, err)

	case UpdateCmdTxCommit:
		// {commit tx <zone> <id>}. The Resp is NOT answered here unless
		// the commit is refused: it is answered once the transaction is
		// published, or with the reason it was not -- by the publish in
		// the caller when the zone is not Ready or the hold was urgent,
		// and otherwise by the gate's publish, in the publisher's
		// goroutine, where this handler cannot see the outcome.
		// The commit can publish (txHoldClosedLocked), so it is guarded like
		// the appliers' publish: a panic must not leave the zone locked, nor
		// leave what it had staged to go out with a later publish (#808).
		err := zd.withLockPublishing(func() error { return zd.commitTxLocked(ur.TxID, ur.Resp) })
		if err != nil {
			lg.Error("ZoneUpdater: TX-COMMIT refused", "zone", ur.ZoneName, "error", err)
			ur.respond(false, err)
		}

	default:
		lg.Error("ZoneUpdater: unknown command, ignoring", "cmd", ur.Cmd)
		// Including this one: a caller waiting on a command the
		// updater does not implement should be told so, not left to
		// time out.
		ur.respond(false, fmt.Errorf("unknown update command %q", ur.Cmd))
	}
	lg.Info("ZoneUpdater: update request completed", "type", ur.Cmd)
	return false
}

// ApplyChildUpdateToZoneData applies one child update's actions to the zone.
//
// A change that could not be persisted is an error, never "applied": on the
// DSYNC API path "applied" is answered 200, which is precisely the promise the
// persistence work exists to keep.
func (zd *ZoneData) ApplyChildUpdateToZoneData(ur UpdateRequest, kdb *KeyDB) (updated bool, err error) {
	updated, _, err = zd.applyChildUpdate(ur, kdb, nil)
	return updated, err
}

// applyChildUpdate is ApplyChildUpdateToZoneData, reporting a deferred
// publish (see applyZoneUpdate). after, if given, follows the publish that
// carries the change when that publish is deferred; the caller runs its own
// follow-up when the publish was in the caller.
func (zd *ZoneData) applyChildUpdate(ur UpdateRequest, kdb *KeyDB, after func()) (updated, deferred bool, err error) {

	lg.Debug("ApplyChildUpdateToZoneData", "request", fmt.Sprintf("%+v", ur))

	// If this zone is signed, fetch active keys up front so we can re-sign
	// modified delegation RRsets (notably DS, which is authoritative parent
	// data and MUST carry a fresh RRSIG).
	var dak *DnssecKeys
	if zd.Options[OptOnlineSigning] || zd.Options[OptInlineSigning] {
		var err error
		dak, err = kdb.GetDnssecKeys(zd.ZoneName, DnskeyStateActive)
		if err != nil || dak == nil || len(dak.ZSKs) == 0 {
			dak, err = zd.EnsureActiveDnssecKeys(kdb, false)
			if err != nil {
				lg.Error("ApplyChildUpdateToZoneData: failed to ensure active DNSSEC keys", "zone", zd.ZoneName, "error", err)
				return false, false, err
			}
			if dak == nil || len(dak.ZSKs) == 0 {
				return false, false, fmt.Errorf("zone %s has no active ZSKs and signing is enabled. child update is rejected", zd.ZoneName)
			}
		}
	}
	clamp, err := zd.updateClamp(kdb, dak)
	if err != nil {
		lg.Error("ApplyChildUpdateToZoneData: failed to resolve the TTL clamp", "zone", zd.ZoneName, "error", err)
		return false, false, err
	}

	zd.mu.Lock()
	// A defer of its own, so that the lock is released however this ends, a
	// publish that panics included (#808).
	defer zd.mu.Unlock()
	// Phase 2: delegation records written by a CHILD-UPDATE are zone content
	// like any other -- they are staged into the working set and published by
	// stageAndPublishLocked. Without that they would be served but not
	// recorded, and would silently roll back at the next restart while every
	// other kind of change survived.
	var persistErr error
	var absent []dns.RR
	updated, deferred, persistErr, err = zd.stageAndPublishLocked(ur, func() bool {
		// Before anything is staged: a refused update applies none of its
		// actions.
		if absent = zd.absentChildDeletesLocked(ur.Actions); len(absent) > 0 {
			return false
		}
		return zd.stageChildUpdateLocked(ur, dak, clamp)
	}, zd.followsPublish(ur, after))
	if len(absent) > 0 {
		err = &ChildDeleteNotInZoneError{Zone: zd.ZoneName, Records: absent}
	}
	if persistErr != nil {
		// An error, not just updated=false: the direct backend, this
		// applier's caller, reads only the error, and the ZoneUpdater would
		// answer the child's DSYNC API or RFC 2136 request with success for a
		// change the zone neither serves nor saved.
		lg.Error("child update not applied: could not persist the change",
			"zone", zd.ZoneName, "error", persistErr)
		err = fmt.Errorf("zone %s: child update not applied: could not persist the change: %w",
			zd.ZoneName, persistErr)
	}
	return updated, deferred, err
}

// updateClamp is the TTL clamp an update signs the RRsets it changes with: the
// one the zone's re-signing uses (ClampParamsForZone), so the policy's
// ttls.max-served ceiling and the rollover clamp hold for an update too. nil
// for a zone that does not sign here, has no keys or has no policy.
//
// Updates used to sign with no clamp, and an RRset an update wrote was served
// at the TTL the update carried until the next re-sign. A DS a child posted
// with TTL 3600 was served, and cached by validating resolvers, for an hour
// under a policy that serves nothing for longer than five minutes, and its
// withdrawal went unseen by them for as long.
func (zd *ZoneData) updateClamp(kdb *KeyDB, dak *DnssecKeys) (*ClampParams, error) {
	if !zd.signsHere() || dak == nil || zd.DnssecPolicy == nil {
		return nil, nil
	}
	clamp, err := ClampParamsForZone(kdb, zd.ZoneName, zd.DnssecPolicy, time.Now())
	if err != nil {
		return nil, fmt.Errorf("zone %s: resolving the TTL clamp: %w", zd.ZoneName, err)
	}
	return clamp, nil
}

// ChildDeleteNotInZoneError refuses a child update that deletes a record the
// zone does not hold (absentChildDeletesLocked). Nothing in the update was
// applied. The RFC 2136 responder answers it NXRRSET.
type ChildDeleteNotInZoneError struct {
	Zone    string
	Records []dns.RR // the class-NONE deletes that named no record in the zone
}

func (e *ChildDeleteNotInZoneError) Error() string {
	recs := make([]string, 0, len(e.Records))
	for _, rr := range e.Records {
		rrcopy := dns.Copy(rr)
		rrcopy.Header().Class = dns.ClassINET
		recs = append(recs, rrcopy.String())
	}
	return fmt.Sprintf("zone %s does not hold the record the update deletes, so nothing in it was applied: %s",
		e.Zone, strings.Join(recs, "; "))
}

// absentChildDeletesLocked returns the class-NONE deletes in a child update
// that name a record the working set does not hold. The caller holds zd.mu.
//
// RFC 2136 §3.4.2.4 lets such a delete pass as a no-op, answered NOERROR. But a
// child's delegation syncher deletes a record it saw the parent serve, and takes
// NOERROR to mean the parent serves it no longer: it does not send the delete
// again. A delete that matched nothing while the record stayed in the zone was
// answered exactly so (#843). So the update is refused, as a failed "RR exists"
// prerequisite is, and nothing in it is applied.
func (zd *ZoneData) absentChildDeletesLocked(actions []dns.RR) []dns.RR {
	var absent []dns.RR
	for _, rr := range actions {
		if rr.Header().Class != dns.ClassNONE {
			continue
		}
		// A type the policy denies is skipped by the staging, delete or not.
		if _, ok := zd.UpdatePolicy.Child.RRtypes[rr.Header().Rrtype]; !ok {
			continue
		}
		held := false
		if owner := zd.stagedOwner(rr.Header().Name); owner != nil {
			if rrset, exists := owner.RRtypes.Get(rr.Header().Rrtype); exists {
				want := dns.Copy(rr)
				want.Header().Class = dns.ClassINET
				for _, have := range rrset.RRs {
					if core.IsDuplicate(have, want) {
						held = true
						break
					}
				}
			}
		}
		if !held {
			absent = append(absent, rr)
		}
	}
	return absent
}

// stageChildUpdateLocked stages the actions of a child update in the working
// set, and reports whether it changed anything. The caller holds zd.mu, and
// publishes what it staged (stageAndPublishLocked).
func (zd *ZoneData) stageChildUpdateLocked(ur UpdateRequest, dak *DnssecKeys, clamp *ClampParams) (updated bool) {
	zd.ensureWorkingSet()

	// A CSYNC/DSYNC-driven child update can create or remove a delegation, and
	// the names under it are not in the update -- same reconciliation the zone
	// path needs, for the same reason (#550).
	childNsBefore := map[string]bool{}

	for _, rr := range ur.Actions {
		class := rr.Header().Class
		ownerName := rr.Header().Name
		rrtype := rr.Header().Rrtype
		rrtypestr := dns.TypeToString[rrtype]

		rrcopy := dns.Copy(rr)
		rrcopy.Header().Ttl = zd.UpdatePolicy.Child.TTL
		rrcopy.Header().Class = dns.ClassINET

		if _, seen := childNsBefore[ownerName]; !seen {
			childNsBefore[ownerName] = zd.ownerIsDelegationLocked(ownerName)
		}

		// No KEY guard here on purpose. ZoneUpdater's CHILD-UPDATE case
		// already refuses key material, loudly and for every delegation
		// backend, and this applier's only caller is the direct backend --
		// which runs downstream of it. Adding a second rule at one backend is
		// the per-backend enforcement that guard's own comment exists to
		// argue against. The reconcile below still deletes a KEY at a cut,
		// so a leak that predates the guard is cleaned up rather than kept.
		//
		// First check whether this update is allowed by the update-policy.
		if _, ok := zd.UpdatePolicy.Child.RRtypes[rrtype]; !ok {
			lg.Error("ApplyChildUpdateToZoneData: RR type denied by policy", "rrtype", rrtypestr)
			continue
		}

		// XXX: The logic here is a bit involved. If this is a delete then it is ~ok that the owner doesn't exist.
		// If it is an add then it is not ok, and then the owner must be created.

		owner := zd.stagedOwner(ownerName)
		if owner == nil {
			if class == dns.ClassNONE || class == dns.ClassANY {
				lg.Warn("ApplyChildUpdateToZoneData: unknown owner name", "owner", ownerName)
				continue
			}
			owner = zd.getOrCreateWorkingOwner(ownerName)
			updated = true
		}

		rrset, exists := owner.RRtypes.Get(rrtype)
		if !exists {
			// Neither branch is an anomaly, so neither warrants a warning --
			// the comment below already said as much about the delete while
			// the line above it warned anyway. The DSYNC API path makes this
			// routine rather than rare: it replaces a child's DS by sending a
			// delete of the RRset followed by the new record, so the delete
			// removes it and the add that follows in the same update finds
			// nothing.
			if class == dns.ClassNONE || class == dns.ClassANY {
				// A delete of an RRset that is not there is a no-op, and a
				// normal way to express "replace".
				lg.Debug("ApplyChildUpdateToZoneData: delete of an absent RRset, nothing to do",
					"owner", ownerName, "rrtype", rrtypestr)
				continue
			}
			// An add of a type this owner does not carry yet is how every new
			// RRset comes into existence.
			lg.Debug("ApplyChildUpdateToZoneData: creating a new RRset",
				"owner", ownerName, "rrtype", rrtypestr)
			rrset = core.RRset{
				RRs:    []dns.RR{},
				RRSIGs: []dns.RR{},
			}
		} else {
			// Get returns an RRset whose slices alias the published snapshot
			// (cloneOwner shares them). The TTL normalisation below writes
			// into the RRs themselves, so clone before mutating -- as the zone
			// path does.
			rrset = cloneRRset(rrset)
		}

		switch class {
		case dns.ClassNONE:
			// ClassNONE: Remove exact RR
			lg.Debug("ApplyChildUpdateToZoneData: Remove RR", "owner", ownerName, "rrtype", rrtypestr, "rr", rrcopy.String())
			if !rrset.RemoveRR(rrcopy, Globals.Verbose, Globals.Debug) { // Cannot remove rr, because it is in the wrong class.
				// The zone held it (absentChildDeletesLocked), so an earlier
				// action in this update removed it. Nothing left to change.
				lg.Debug("ApplyChildUpdateToZoneData: RR already removed by this update", "owner", ownerName, "rrtype", rrtypestr)
				continue
			}
			if len(rrset.RRs) == 0 {
				zd.stageDeleteLocked(ownerName, rrtype)
			} else {
				// RFC 4035 §2.2, via the predicate the whole tree now shares:
				// at a delegation point only the DS is authoritative parent
				// data. NS and glue are the child's, signed in the child.
				if dak != nil && zd.signableLocked(ownerName, rrtype) {
					_, err := zd.SignRRset(&rrset, ownerName, dak, true, clamp)
					if err != nil {
						lg.Error("ApplyChildUpdateToZoneData: signing failed after RR removal", "rrtype", rrtypestr, "owner", ownerName, "error", err)
					}
				}
				zd.stageRRsetLocked(ownerName, rrset)
			}
			updated = true
			// zd.Options["dirty"] = true
			lg.Debug("ApplyChildUpdateToZoneData: Remove RR done", "owner", ownerName, "rrtype", rrtypestr, "rr", rrcopy.String())
			continue

		case dns.ClassANY:
			// ClassANY: Remove RRset
			lg.Debug("ApplyChildUpdateToZoneData: Remove RRset", "rr", rr.String())
			zd.stageDeleteLocked(ownerName, rrtype)
			updated = true
			// zd.Options["dirty"] = true
			continue

		case dns.ClassINET:
			// Do nothing here, all adds are handled in the next section.
		default:
			lg.Error("ApplyChildUpdateToZoneData: unknown class", "rr", rr.String())
			continue
		}

		dup := false
		for _, oldrr := range rrset.RRs {
			// core.IsDuplicate: a DS read from the zone file matches the same
			// DS from the wire (#843), and is not added a second time.
			if core.IsDuplicate(oldrr, rrcopy) {
				lg.Debug("ApplyChildUpdateToZoneData: not adding duplicate", "rrtype", rrtypestr, "rr", rrcopy.String())
				dup = true
				break
			}
		}
		changed := false
		if !dup {
			lg.Debug("ApplyChildUpdateToZoneData: adding RR", "rrtype", rrtypestr, "rr", rrcopy.String())
			rrset.RRs = append(rrset.RRs, rrcopy)
			changed = true
		}
		// One TTL per RRset (RFC 2181 §5.2): the child-policy TTL the new RR
		// was given applies to the whole RRset. Also on a duplicate add, since
		// dns.IsDuplicate ignores the TTL. #767
		if setRRsetTTL(&rrset, rrcopy.Header().Ttl) {
			lg.Debug("ApplyChildUpdateToZoneData: normalised RRset TTL", "owner", ownerName,
				"rrtype", rrtypestr, "ttl", rrcopy.Header().Ttl)
			changed = true
		}
		if changed {
			rrset.RRSIGs = []dns.RR{}
			// See the removal branch above: only the DS at a delegation
			// point is ours to sign.
			if dak != nil && zd.signableLocked(ownerName, rrtype) {
				_, err := zd.SignRRset(&rrset, ownerName, dak, true, clamp)
				if err != nil {
					lg.Error("ApplyChildUpdateToZoneData: signing failed after RR add", "rrtype", rrtypestr, "owner", ownerName, "error", err)
				}
			}
			zd.stageRRsetLocked(ownerName, rrset)
			updated = true
			zd.Options[OptDirty] = true
		}
		continue
	}

	zd.reconcileDelegationChangesLocked(childNsBefore, dak, clamp)

	lg.Debug("ApplyChildUpdateToZoneData done", "updated", updated)

	return updated
}

// ApplyZoneUpdateToZoneData applies one update's actions to the zone.
//
// The publish can fail: a change whose delta cannot be persisted is refused
// rather than served (see publishWorkingSetLocked), and that has to surface as
// an error here rather than as a successful-looking (true, nil).
//
// For a caller that reads the zone back (a replay, a merge, the tests) the
// publish is in this call: a replay publishes at once, and a zone that is
// idle or not Ready publishes in the caller. On a busy zone the publish is
// deferred to the gate and "updated" says the change is staged; the
// ZoneUpdater uses applyZoneUpdate, which says so, and lets the zone answer
// the request.
func (zd *ZoneData) ApplyZoneUpdateToZoneData(ur UpdateRequest, kdb *KeyDB) (updated bool, err error) {
	updated, _, err = zd.applyZoneUpdate(ur, kdb, nil)
	return updated, err
}

// applyZoneUpdate is ApplyZoneUpdateToZoneData, reporting a deferred publish.
// after, if given, follows the publish that carries the change when that
// publish is deferred: it is registered with the stage, under the same lock, so
// that no publish can come between the two. When the publish was in the
// caller, the caller runs its own follow-up. The resolver's view of a changed
// delegation is dropped the same way (invalidateImrDelegations).
func (zd *ZoneData) applyZoneUpdate(ur UpdateRequest, kdb *KeyDB, after func()) (updated, deferred bool, err error) {

	// dump.P(ur)
	// log.Printf("**** ApplyZoneUpdateToZoneData: ur=%+v", ur)

	var dak *DnssecKeys
	dak, err = kdb.GetDnssecKeys(zd.ZoneName, DnskeyStateActive)
	// Resolve keys (generating if needed) BEFORE taking zd.mu below — including
	// the (nil,nil) "no error, no keys" case. Otherwise SignRRset is later called
	// under zd.mu with a nil dak, reaches PublishDnskeyRRs, and self-deadlocks
	// re-locking zd.mu.
	if (zd.Options[OptOnlineSigning] || zd.Options[OptInlineSigning]) && (err != nil || dak == nil || len(dak.KSKs) == 0) {
		lg.Debug("ApplyZoneUpdateToZoneData: GetDnssecKeys failed, attempting to ensure keys exist", "zone", zd.ZoneName)
		// Try to ensure active keys exist (will generate if needed)
		dak, err = zd.EnsureActiveDnssecKeys(kdb, false)
		if err != nil {
			lg.Error("ApplyZoneUpdateToZoneData: failed to ensure active DNSSEC keys", "zone", zd.ZoneName, "error", err)
			return false, false, err
		}
		if dak == nil || len(dak.KSKs) == 0 {
			lg.Error("ApplyZoneUpdateToZoneData: still no active KSKs after EnsureActiveDnssecKeys", "zone", zd.ZoneName)
			return false, false, fmt.Errorf("zone %s has no active KSKs and online-signing is enabled. zone update is rejected", zd.ZoneName)
		}
	}

	clamp, err := zd.updateClamp(kdb, dak)
	if err != nil {
		lg.Error("ApplyZoneUpdateToZoneData: failed to resolve the TTL clamp", "zone", zd.ZoneName, "error", err)
		return false, false, err
	}

	// Refuse (or, on replay, drop) any attempt to write the apex ZONEMD of a
	// zone that maintains its own. Done BEFORE the lock and before anything is
	// staged, so the update is rejected whole rather than half-applied.
	filteredActions, zerr := zd.filterManagedZonemdActions(ur.Actions, ur.Replay)
	if zerr != nil {
		return false, false, zerr
	}
	ur.Actions = filteredActions

	zd.mu.Lock()
	// A defer of its own, so that the lock is released however this ends, a
	// publish that panics included (#808).
	defer zd.mu.Unlock()
	// An application client's update, in the hold that stages and
	// publishes it: a removal that starts later waits for the publish.
	if err := zd.appUpdateTargetRefusalLocked(ur); err != nil {
		return false, false, err
	}
	// Refused whole, before anything is staged, and the sender is told: an
	// update that would leave an SVCB RRset mixing AliasMode and ServiceMode
	// records (RFC 9460 section 2.4.1), as the zone load refuses such a file.
	if err := zd.refuseMixedSvcbUpdateLocked(ur.Actions); err != nil {
		return false, false, err
	}
	// An update made for an instance (ur.Instance) that has left Zones
	// since the updater looked it up. A delete or a modify marks it under
	// zd.mu, so one that starts later waits for the stage.
	if ur.Instance != nil && (ur.Instance != zd || zd.removed.Load()) {
		return false, false, fmt.Errorf("zone %s: %w", zd.ZoneName, errUpdateInstanceGone)
	}
	var persistErr error
	updated, deferred, persistErr, err = zd.stageAndPublishLocked(ur, func() bool { return zd.stageZoneUpdateLocked(ur, dak, clamp) },
		zd.followsPublish(ur, after))
	if persistErr != nil {
		// Phase 2: the publish writes the delta durably BEFORE making the
		// change visible, and refuses the publish if that write fails -- see
		// publishWorkingSetLocked. Report such a failure as an error: nothing
		// was published, so returning success would claim a change the zone is
		// not serving and will not remember.
		err = fmt.Errorf("zone %s: update not applied: could not persist the change: %w",
			zd.ZoneName, persistErr)
	}
	return updated, deferred, err
}

// stageZoneUpdateLocked stages the actions of a zone update in the working
// set, and reports whether it changed anything. The caller holds zd.mu, and
// publishes what it staged (stageAndPublishLocked).
func (zd *ZoneData) stageZoneUpdateLocked(ur UpdateRequest, dak *DnssecKeys, clamp *ClampParams) (updated bool) {
	zd.ensureWorkingSet()

	lg.Debug("ApplyZoneUpdateToZoneData: processing actions", "zone", zd.ZoneName, "count", len(ur.Actions))

	// A delegation appearing or disappearing moves everything below it across
	// the boundary of the zone's authoritative data, without this update
	// touching those names at all. Remember what each owner this update touches
	// looked like beforehand; the reconcile after the loop compares (#550).
	// Keyed on every touched owner, not only the NS actions: a DELNAME arrives
	// as one TypeANY action and takes the NS RRset with it.
	nsBefore := map[string]bool{}

	for actionIdx, rr := range ur.Actions {
		class := rr.Header().Class
		ownerName := rr.Header().Name
		rrtype := rr.Header().Rrtype
		rrtypestr := dns.TypeToString[rrtype]

		if _, seen := nsBefore[ownerName]; !seen {
			nsBefore[ownerName] = zd.ownerIsDelegationLocked(ownerName)
		}

		// A KEY at a delegation point is a child's, and a child's KEY is never
		// zone content. Unlike CHILD-UPDATE, the ZONE-UPDATE path has no
		// choke-point guard in ZoneUpdater -- and two of this applier's three
		// callers never pass through ZoneUpdater at all. zone_delta_replay
		// re-applies persisted deltas with InternalUpdate set, deliberately
		// skipping the update-policy re-check, so anything that once reached a
		// delta replays past every check upstream of here. This is the last
		// point before the write, which is the only place that covers it.
		//
		// ADDS only. A delete must be able to take a KEY back out -- one that
		// leaked in before this rule existed, or through the ordering below --
		// and refusing the delete along with the add is how a leak becomes
		// permanent.
		//
		// And this test is deliberately not the whole rule: it asks whether
		// the name is a cut ALREADY, so an update that writes the KEY before
		// the NS that makes it one walks straight past. That is the same trap
		// signableLocked documents for NS. What closes it is removal rather
		// than refusal -- reconcileDelegationChangesLocked below, and the
		// signing passes, delete a KEY found at a cut however it arrived.
		//
		// The zone's OWN KEY, at the apex or at any name that is not a cut, is
		// ordinary content and is untouched by this.
		if rrtype == dns.TypeKEY && class == dns.ClassINET && zd.ownerIsDelegationLocked(ownerName) {
			lg.Warn("ApplyZoneUpdateToZoneData: refusing to add a KEY at a delegation point as zone content; a child's KEY belongs in the truststore",
				"zone", zd.ZoneName, "owner", ownerName)
			continue
		}

		// CDS-publication observability: trace the apex CDS RRset's
		// lifecycle through the update path so we can see whether the
		// engine's queued publish is landing on disk and surviving.
		if rrtype == dns.TypeCDS {
			before := 0
			if owner := zd.stagedOwner(ownerName); owner != nil {
				if rs, ok := owner.RRtypes.Get(dns.TypeCDS); ok {
					before = len(rs.RRs)
				}
			}
			lgRollover.Debug("zone-update CDS action received",
				"zone", zd.ZoneName, "owner", ownerName,
				"class", dns.ClassToString[class],
				"apex_cds_rrs_before", before,
				"internal_update", ur.InternalUpdate)
		}

		// DELNAME (RFC 2136 §2.5.3): CLASS=ANY with TYPE=ANY deletes every
		// RRset at the owner name. It has to be handled here, above the
		// per-rrtype policy gate below, because TypeANY is never a key in
		// UpdatePolicy.Zone.RRtypes -- the gate would take the "denied"
		// branch and `continue`, which is why DELNAME has always been a
		// silent no-op. That gap was not specific to our own CLI; bind9
		// nsupdate's "update delete <name>" hit it too.
		//
		// Two deliberate restrictions:
		//
		//   - At the apex, SOA and NS are retained (RFC 2136 §3.4.2.3).
		//     Deleting them would dismantle the zone rather than a name in it.
		//
		//   - Each rrtype is still checked against the update policy. Hoisting
		//     the whole statement above the gate would otherwise turn DELNAME
		//     into a privilege escalation: a requestor permitted to touch only
		//     TXT could erase every type at the name in one statement. Types
		//     the policy denies are skipped, so a DELNAME under a restrictive
		//     policy deletes what that requestor could have deleted one
		//     statement at a time, and nothing more.
		if class == dns.ClassANY && rrtype == dns.TypeANY {
			owner := zd.stagedOwner(ownerName)
			if owner == nil {
				lg.Warn("ApplyZoneUpdateToZoneData: DELNAME for unknown owner", "owner", ownerName)
				continue
			}
			isApex := core.EqualNames(ownerName, zd.ZoneName)
			var deleted, denied, retained int
			for _, t := range owner.RRtypes.Keys() {
				if isApex && apexRetainedOnDelname(t) {
					retained++
					continue
				}
				// The apex ZONEMD is retained for the same reason SOA and NS
				// are: while publish-zonemd is on it is the server's record,
				// and the next publish would recreate it anyway. Deleting it
				// here would make DELNAME report a deletion that does not
				// survive the breath after it.
				if isApex && t == dns.TypeZONEMD && zd.zoneManagesZonemd() {
					retained++
					continue
				}
				if !ur.typeAllowed(zd, ownerName, t) {
					denied++
					continue
				}
				zd.stageDeleteLocked(ownerName, t)
				deleted++
				updated = true
			}
			lg.Debug("ApplyZoneUpdateToZoneData: DELNAME", "owner", ownerName,
				"apex", isApex, "deleted", deleted, "denied_by_policy", denied,
				"retained_apex_rrsets", retained)
			continue
		}

		rrcopy := dns.Copy(rr)
		// update-policy dictates the TTL for records arriving over DDNS: a
		// wire client does not get to choose how long the zone caches what it
		// just added. It has no business rewriting the TTL on the other two
		// channels. An operator using the API said 3600 deliberately, and an
		// internal publisher (CSYNC/CDS/KEY) picks TTLs that matter to the
		// signalling it is driving -- a rollover wanting a short TTL would
		// silently get the policy's instead.
		if !ur.InternalUpdate && !ur.PreAuthorized {
			rrcopy.Header().Ttl = zd.UpdatePolicy.Zone.TTL
		}
		rrcopy.Header().Class = dns.ClassINET

		// First check whether this update is allowed by the update-policy.
		// update-policy governs the DDNS channel. Internal changes and
		// API-channel requests bypass it: the API's authorization is the API
		// key, already checked by the handler that set PreAuthorized. Zone
		// self-service therefore stays on DDNS, where the policy applies.
		if !ur.typeAllowed(zd, ownerName, rrtype) {
			lg.Error("ApplyZoneUpdateToZoneData: RR type denied by policy", "rrtype", rrtypestr)
			continue
		}

		// XXX: The logic here is a bit involved. If this is a delete then it is ~ok that the owner doesn't exist.
		// If it is an add then it is not ok, and then the owner must be created.

		owner := zd.stagedOwner(ownerName)
		if owner == nil {
			if class == dns.ClassNONE || class == dns.ClassANY {
				lg.Warn("ApplyZoneUpdateToZoneData: unknown owner name", "owner", ownerName)
				continue
			}
			owner = zd.getOrCreateWorkingOwner(ownerName)
			updated = true
		}

		rrset, exists := owner.RRtypes.Get(rrtype)
		if !exists {
			// Neither branch below is an anomaly, so neither warrants a
			// warning. This used to log one for both, which put a WARN on the
			// ordinary path that creates an RRset -- and, once a caller began
			// sending an unconditional delete ahead of its add so that
			// publishing REPLACES rather than appends (PublishCsyncRR), on
			// every such publish rather than only the first.
			if class == dns.ClassNONE || class == dns.ClassANY {
				// Delete of an RRset that is not there: a no-op, and a normal
				// thing to ask for -- "remove it if present" is how a
				// replace is expressed.
				lg.Debug("ApplyZoneUpdateToZoneData: delete of an absent RRset, nothing to do",
					"owner", ownerName, "rrtype", rrtypestr)
				continue
			}
			// Add of a type this owner does not carry yet: this is how every
			// new RRset comes into existence.
			lg.Debug("ApplyZoneUpdateToZoneData: creating a new RRset",
				"owner", ownerName, "rrtype", rrtypestr)
			rrset = core.RRset{
				RRs:    []dns.RR{},
				RRSIGs: []dns.RR{},
			}
		} else {
			// Get returns an RRset whose RRs/RRSIGs slices alias the published
			// snapshot's backing arrays (cloneOwner shares them). The in-place
			// RemoveRR / append / SignRRset below would otherwise tear the live
			// view for concurrent readers — clone before mutating.
			rrset = cloneRRset(rrset)
		}

		switch class {
		case dns.ClassNONE:
			// ClassNONE: Remove exact RR
			removed := rrset.RemoveRR(rrcopy, Globals.Verbose, Globals.Debug) // Cannot remove rr, because it is in the wrong class.
			if len(rrset.RRs) == 0 {
				zd.stageDeleteLocked(ownerName, rrtype)
			} else if zd.signsHere() && zd.signableLocked(ownerName, rrtype) {
				_, err := zd.SignRRset(&rrset, ownerName, dak, true, clamp)
				if err != nil {
					lg.Error("ApplyZoneUpdateToZoneData: signing failed after RR removal", "rrtype", rrtypestr, "owner", ownerName, "error", err)
					// Continue anyway - the record is still added, just not signed
				}
				zd.stageRRsetLocked(ownerName, rrset)
			} else {
				// Below a delegation, or the delegation's own NS RRset: not
				// this zone's authoritative data, so it carries no signature
				// (RFC 4035 §2.2, #550). Drop any it arrived holding.
				rrset.RRSIGs = nil
				zd.stageRRsetLocked(ownerName, rrset)
			}
			updated = true
			// zd.Options["dirty"] = true
			lg.Debug("ApplyZoneUpdateToZoneData: Remove RR", "owner", ownerName, "rrtype", rrtypestr, "rr", rrcopy.String(), "removed", removed)
			continue

		case dns.ClassANY:
			// ClassANY: Remove RRset.
			//
			// Refuse the two RRsets that constitute the zone itself. The CLI
			// builder already declines these, but actions can also be built
			// locally, and a zone whose apex SOA or NS RRset has been deleted
			// is not a zone -- the apex guard in publishWorkingSetLocked would
			// then refuse the whole publish, discarding every other change in
			// the same update along with it.
			//
			// Only SOA and NS, deliberately. DNSKEY and the signalling RRsets
			// are protected against wholesale DELNAME (see
			// apexRetainedOnDelname), but an explicit "delrrset --type DNSKEY"
			// is unambiguous intent and stays possible.
			//
			// UNLESS the same update replaces it. A replacerrset is a
			// ClassANY delete followed by the new records in one action list,
			// so the zone ends the update WITH an apex NS RRset and the
			// guard's concern does not apply. Without this exception the
			// delete is dropped and the additions still run, so
			// "replacerrset" on the apex NS silently APPENDS to the existing
			// RRset instead of replacing it -- the operator asks to move to a
			// new set of nameservers and gets the union of old and new.
			//
			// SOA has no such exception: tdns owns the serial, and the
			// builder refuses replacerrset for it outright so the failure is
			// loud and at the client rather than silent here.
			if core.EqualNames(ownerName, zd.ZoneName) &&
				(rrtype == dns.TypeSOA || rrtype == dns.TypeNS) {
				if rrtype == dns.TypeNS &&
					updateReplacesRRset(ur.Actions[actionIdx+1:], ownerName, rrtype) {
					lg.Debug("ApplyZoneUpdateToZoneData: apex NS delete is part of a replacement, allowing",
						"zone", zd.ZoneName)
				} else {
					lg.Warn("ApplyZoneUpdateToZoneData: refusing to delete an apex RRset the zone cannot exist without",
						"zone", zd.ZoneName, "rrtype", rrtypestr)
					continue
				}
			}
			zd.stageDeleteLocked(ownerName, rrtype)
			// XXX: As long as we don't maintain any NSEC chain removing a complete RRset should not require any resigning.
			updated = true
			// zd.Options["dirty"] = true
			lg.Debug("ApplyZoneUpdateToZoneData: Remove RRset", "rr", rr.String())
			if rrtype == dns.TypeCDS {
				lgRollover.Debug("zone-update CDS RRset deleted (ClassANY)",
					"zone", zd.ZoneName, "owner", ownerName)
			}
			continue

		case dns.ClassINET:
		default:
			lg.Error("ApplyZoneUpdateToZoneData: unknown class", "rr", rr.String())
		}

		dup := false
		for _, oldrr := range rrset.RRs {
			if dns.IsDuplicate(oldrr, rrcopy) {
				lg.Debug("ApplyZoneUpdateToZoneData: not adding duplicate", "rrtype", rrtypestr, "rr", rrcopy.String())
				dup = true
				break
			}
		}

		changed := false
		if !dup {
			lg.Debug("ApplyZoneUpdateToZoneData: adding RR", "rrtype", rrtypestr, "rr", rrcopy.String())
			rrset.RRs = append(rrset.RRs, rrcopy)
			changed = true
		}
		// All RRs in an RRset must share one TTL (RFC 2181 §5.2). The added
		// RR's TTL wins: over DDNS that is the update-policy TTL (the parent
		// decides how long child data is cached), on the API and internal
		// channels it is the TTL the caller chose deliberately. Also applied
		// when the add was a duplicate: dns.IsDuplicate ignores the TTL, so
		// re-adding an existing RR is how a mixed-TTL RRset gets repaired.
		// The RRs are safe to mutate: cloneRRset above deep-copies them. #767
		if setRRsetTTL(&rrset, rrcopy.Header().Ttl) {
			lg.Debug("ApplyZoneUpdateToZoneData: normalised RRset TTL", "owner", ownerName,
				"rrtype", rrtypestr, "ttl", rrcopy.Header().Ttl)
			changed = true
		}

		if changed {
			// rrset.RRSIGs = []dns.RR{} // XXX: The RRset changed, so any old RRSIGs are now invalid.
			// An unsigned zone has nothing to sign with: asking SignRRset
			// only logged an ERROR for every update to it.
			if zd.signsHere() && zd.signableLocked(ownerName, rrtype) {
				_, err := zd.SignRRset(&rrset, ownerName, dak, true, clamp)
				if err != nil {
					lg.Error("ApplyZoneUpdateToZoneData: signing failed after RR add", "rrtype", rrtypestr, "owner", ownerName, "error", err)
					// Continue anyway - the record is still added, just not signed
				}
			} else {
				// Not this zone's authoritative data; see the removal branch
				// above (RFC 4035 §2.2, #550).
				rrset.RRSIGs = nil
			}
			zd.stageRRsetLocked(ownerName, rrset)
			updated = true
			if rrtype == dns.TypeCDS {
				lgRollover.Debug("zone-update CDS add committed",
					"zone", zd.ZoneName, "owner", ownerName,
					"apex_cds_rrs_after", len(rrset.RRs),
					"rrsigs", len(rrset.RRSIGs))
			}
		}
		continue
	}

	zd.reconcileDelegationChangesLocked(nsBefore, dak, clamp)

	lg.Debug("ApplyZoneUpdateToZoneData done", "updated", updated)

	return updated
}

// stageAndPublishLocked is the locked part of the two update appliers. It
// publishes a replacement still staged, runs stage, which stages the update's
// actions in the working set, and publishes what stage staged. The caller holds
// zd.mu, and releases it in a defer of its own.
//
// It returns stage's outcome; err when a staged replacement could not be
// published first; and persistErr when the publish could not persist the
// change, which each applier reports in its own way.
//
// A panic is not recovered here: the ZoneUpdater recovers it (#808). This
// leaves the zone consistent for that:
//
//   - A panic in stage leaves nothing of the update behind. The working set is
//     put back as it was before stage ran, so that no later publish sends what
//     stage had staged before the panic. Somebody else's staged work is kept,
//     as StageBatch keeps it.
//   - A panic in a publish cannot be unwound (publishPanickedLocked).
//
// Before this, the publish ran from the same defer that unlocked zd.mu, when
// updated was set -- and stage sets it action by action. A panic part-way
// through published and journalled a partial change, just before the process
// died, and a panic in that publish skipped the unlock.
// errUpdateDeferred is what a DelegationBackend's ApplyChildUpdate returns
// when the change is staged and its publish deferred: the zone holds the
// request's Resp and answers it from the publish that carries the change.
var errUpdateDeferred = errors.New("the update is staged; its publish is deferred and the zone answers for it")

// after, if not nil, is registered to follow the publish when stage's work is
// left for the gate's publish or a commit, under the lock the stage ran under.
func (zd *ZoneData) stageAndPublishLocked(ur UpdateRequest, stage func() bool, after func()) (updated, deferred bool, persistErr, err error) {
	const (
		flushing = iota
		staging
		publishing
		finished
	)
	step := flushing
	var saved stagingSave
	defer func() {
		switch step {
		case staging:
			zd.restoreStagingLocked(saved)
		case flushing, publishing:
			zd.publishPanickedLocked()
		}
	}()

	// Not on top of a staged replacement: this change is journalled, and the
	// replacement would be journalled with it (#748). A replay is not.
	if !ur.Replay {
		if err = zd.flushStagedReplacementLocked(); err != nil {
			step = finished
			return false, false, nil, err
		}
	}

	saved = zd.saveStagingLocked()
	step = staging
	updated = stage()
	step = finished
	if !updated {
		return false, false, nil, nil
	}

	// Accumulated, not assigned: under the gate a replayed update staged after
	// a fresh one is published with it, and that publish journals the fresh
	// change.
	zd.wsPersistDelta = zd.wsPersistDelta || !ur.Replay
	step = publishing
	errBefore := zd.ErrorMsg
	outcome := zd.publishOrQueueLocked(zd.generation.Load(), ur.Replay)
	step = finished
	switch outcome {
	case publishQueued, publishHeld:
		// Staged and waiting for the gate's publish, or for the commit that
		// closes the hold. The outcome, the journal's error included, reaches
		// the sender through the zone's waiters.
		if ur.Resp != nil {
			zd.waiters = append(zd.waiters, ur.Resp)
		}
		if after != nil {
			zd.afterPublish = append(zd.afterPublish, after)
		}
		return true, true, nil, nil
	case publishRefused:
		if zd.wsPersistErr != nil {
			persistErr = zd.wsPersistErr
			zd.wsPersistErr = nil
			return false, false, persistErr, nil
		}
		// Refused before the journal: the zone cannot sign the change, its
		// NSEC chain cannot be repaired, a held zone's first content is still
		// unsigned. Nothing is served and nothing is written, so the sender
		// is told, with what the deferred path tells its waiter. The change
		// stays staged when the refusal kept the working set, and so does
		// its follow-up: the publish that carries the change runs it.
		if after != nil && zd.workingSet != nil {
			zd.afterPublish = append(zd.afterPublish, after)
		}
		return false, false, nil, zd.publishRefusalErrorLocked(errBefore)
	}
	return true, false, nil, nil
}

// followsPublish is what runs after the publish that carries a deferred
// update: the resolver's view of any delegation the update changed is dropped
// (it would otherwise re-cache the old one in the window before the publish),
// then the caller's own follow-up. Run by the publisher, outside zd.mu.
func (zd *ZoneData) followsPublish(ur UpdateRequest, after func()) func() {
	imr := Globals.ImrEngine // read here, on the staging goroutine, not on the publisher's
	return func() {
		invalidateDelegationsIn(imr, zd.ZoneName, ur.Actions)
		if after != nil {
			after()
		}
	}
}

// publishPanickedLocked is what is left to do after a publish panicked, before
// the panic reaches the ZoneUpdater's recover. The caller holds zd.mu.
//
// The publish cannot be unwound. It had moved the serial, and it may have
// written the change to the journal before it would have stored the snapshot.
// So nothing is retried: the working set is dropped, as the publish's own
// refusals drop it, and the zone carries a PublishError until a reload settles
// it with the journal -- which is what a restart after a crash at the same
// point would have done. The zone serves its last published content meanwhile.
// The serial stays where the publish left it: going back could reuse a serial
// the journal already holds, and a skipped serial is harmless.
func (zd *ZoneData) publishPanickedLocked() {
	zd.answerWaitersLocked(ZoneUpdateResult{Err: fmt.Errorf("zone %s: a publish of the zone failed part-way", zd.ZoneName)})
	zd.afterPublish = nil
	zd.workingSet = nil
	zd.wsSignalSynth = nil
	zd.wsFromReplacement = false
	zd.publishQueued = false
	zd.publishUrgent = false
	zd.wsIxfrEpochReset = false
	zd.wsNeedsFullSign, zd.wsSignOwners = false, nil
	zd.wsPersistDelta = false
	zd.wsPersistErr = nil
	zd.wsSkipIfUnchanged = false
	zd.wsRecordContentDigest = false
	zd.setErrorLocked(PublishError, "a publish of the zone failed part-way (internal error);"+
		" it serves its last published content, which may disagree with its journal until the zone is reloaded")
}

// withLock runs fn with zd.mu held, and releases the lock however fn ends, a
// panic included.
func (zd *ZoneData) withLock(fn func() error) error {
	zd.mu.Lock()
	defer zd.mu.Unlock()
	return fn()
}

// withLockPublishing is withLock for an fn that may publish on the ZoneUpdater's
// goroutine, where a panic is recovered: a panic in fn is handled as a publish
// that panicked (publishPanickedLocked) before the lock is released and the
// panic goes on.
//
// Only this goroutine's publishes are guarded. StageBatch, the publisher, and
// the refresh and signing engines publish on goroutines that are not the
// ZoneUpdater's; this change does not touch what a panic does there.
func (zd *ZoneData) withLockPublishing(fn func() error) error {
	zd.mu.Lock()
	defer zd.mu.Unlock()
	done := false
	defer func() {
		if !done {
			zd.publishPanickedLocked()
		}
	}()
	err := fn()
	done = true
	return err
}

// setRRsetTTL gives rrset the TTL an update carries, and reports whether that
// changed it. An RRset the signer has clamped is served below its own TTL,
// which UnclampedTTL holds: that is the TTL compared and set, and signing
// clamps the records again (applyClampToRRset). Compared with the records'
// TTL, an update re-adding an RRset at its own TTL changed it every time, and
// one lowering the TTL was signed at the clamp of the TTL it replaced.
func setRRsetTTL(rrset *core.RRset, ttl uint32) bool {
	if rrset.UnclampedTTL == 0 || len(rrset.RRs) == 0 {
		return unifyRRsetTTL(rrset.RRs, ttl)
	}
	if rrset.UnclampedTTL == ttl {
		// A record just added carries ttl, the others the clamped TTL. They
		// are one RRset, and signing brings all of them to the clamp.
		return unifyRRsetTTL(rrset.RRs, rrset.RRs[0].Header().Ttl)
	}
	rrset.UnclampedTTL = ttl
	unifyRRsetTTL(rrset.RRs, ttl)
	return true
}

// unifyRRsetTTL sets the TTL of every RR in rrs to ttl, so the RRset obeys
// RFC 2181 §5.2. It reports whether any RR changed.
func unifyRRsetTTL(rrs []dns.RR, ttl uint32) bool {
	changed := false
	for _, rr := range rrs {
		if rr.Header().Ttl != ttl {
			rr.Header().Ttl = ttl
			changed = true
		}
	}
	return changed
}

// reconcileDelegationChangesLocked repairs the RRSIGs below a delegation this
// update created or removed. nsBefore holds, per owner the update touched,
// whether it was a delegation point beforehand.
//
// The names below a cut are never in the update themselves, so nothing else on
// this path looks at them, and both directions leave the zone wrong until the
// next full signing pass:
//
//	a delegation appears    -> what was ours is the child's, and still signed
//	a delegation disappears -> what was the child's is ours, and still unsigned
//
// The second is the one that hurts. An extra RRSIG over occluded data is a
// protocol violation a resolver never sees; an unsigned RRset inside a signed
// zone is a SERVFAIL for anyone validating. The NSEC chain is already repaired
// for both directions by restitchNsecLocked, which walks every name for exactly
// this reason -- this is the signature half of the same reconciliation.
func (zd *ZoneData) reconcileDelegationChangesLocked(nsBefore map[string]bool, dak *DnssecKeys, clamp *ClampParams) {
	var flipped []string
	for name, had := range nsBefore {
		if had != zd.ownerIsDelegationLocked(name) {
			flipped = append(flipped, name)
		}
	}
	if len(flipped) == 0 {
		return
	}

	all := zd.workingOwnerNamesLocked()
	for _, cut := range flipped {
		// The cut itself is in scope, not only what is under it: the name at a
		// delegation point keeps its DS and loses everything else, and when the
		// delegation goes its former glue becomes ordinary address data. It
		// also covers an update whose own actions arrive in an awkward order --
		// glue added before the NS that turns the name into a cut.
		for _, name := range all {
			if !dns.IsSubDomain(cut, name) {
				continue
			}
			od := zd.stagedOwner(name)
			if od == nil {
				continue
			}
			isCut := zd.ownerIsDelegationLocked(name)
			for _, rrt := range od.RRtypes.Keys() {
				if rrt == dns.TypeRRSIG {
					continue
				}
				// Key material at a cut is removed, not merely unsigned. This
				// is what catches a KEY added before the NS that made the name
				// a delegation, which the applier's own test above cannot see.
				if rrt == dns.TypeKEY && isCut {
					zd.deleteChildKeyAtCutLocked(name)
					continue
				}
				rrset := od.RRtypes.GetOnlyRRSet(rrt)
				if !zd.signableLocked(name, rrt) {
					zd.stripRRSIGsLocked(name, rrt, rrset)
					continue
				}
				// Ours now. Sign only what is actually unsigned: everything
				// else under the cut was already correct before it moved.
				if !zd.signsHere() || dak == nil || len(rrset.RRs) == 0 || len(rrset.RRSIGs) > 0 {
					continue
				}
				rrset.RRtype = rrt
				// rrset's RRs are borrowed from the published snapshot;
				// SignRRset's storage contract keeps them unwritten (#797).
				if _, serr := zd.SignRRset(&rrset, name, dak, true, clamp); serr != nil {
					lg.Error("reconcileDelegationChangesLocked: signing a name the moved delegation uncovered failed",
						"zone", zd.ZoneName, "name", name, "rrtype", dns.TypeToString[rrt], "error", serr)
					continue
				}
				zd.stageRRsetLocked(name, rrset)
			}
		}
		lg.Debug("reconcileDelegationChangesLocked: delegation boundary moved",
			"zone", zd.ZoneName, "name", cut, "is_delegation_now", zd.ownerIsDelegationLocked(cut))
	}
}

// ZoneUpdateChangesDelegationDataNG: the list of actions in ddata.Actions
// is the complete set of actions that should be sent to the parent.

func (zd *ZoneData) ZoneUpdateChangesDelegationDataNG(ur UpdateRequest) (DelegationSyncStatus, error) {
	// log.Printf("*** Enter ZUCDDNGNG(). ur:\n%+v", ur)
	var dss = DelegationSyncStatus{
		ZoneName: zd.ZoneName,
		Time:     time.Now(),
		InSync:   true,
	}

	defer func() {
		// log.Printf("********* ZUCDDNGNG: returning")
	}()

	ddata, err := zd.DelegationData()
	if err != nil {
		return dss, err
	}

	apex, err := zd.GetOwner(zd.ZoneName)
	if err != nil {
		return dss, err
	}
	bns, err := BailiwickNS(zd.ZoneName, apex.RRtypes.GetOnlyRRSet(dns.TypeNS).RRs)
	if err != nil {
		return dss, err
	}

	// We must sort the ur.Actions to ensure that any NS actions come first (so that possible glue actions
	// have an NS to refer to.

	var new_bns []string

	var actions []dns.RR
	for _, rr := range ur.Actions {
		if rr.Header().Rrtype == dns.TypeNS {
			actions = append(actions, rr)
			if core.EqualNames(rr.Header().Name, zd.ZoneName) {
				new_bns = append(new_bns, rr.Header().Name)
			}
		}
	}
	for _, rr := range ur.Actions {
		if rr.Header().Rrtype != dns.TypeNS {
			actions = append(actions, rr)
		}
	}

	for _, rr := range actions {
		// log.Printf("ZUCDDNG: checking action: %s", rr.String())
		class := rr.Header().Class
		ownerName := rr.Header().Name
		rrtype := rr.Header().Rrtype
		rrtypestr := dns.TypeToString[rrtype]

		if rrtype != dns.TypeNS && rrtype != dns.TypeA && rrtype != dns.TypeAAAA && rrtype != dns.TypeDNSKEY {
			//log.Printf("ZUCDDNG: Update does not affect delegation data: %s", rrtypestr)
			continue
		}

		rrcopy := dns.Copy(rr)
		rrcopy.Header().Ttl = 3600
		// Why did we modify the class here?
		// rrcopy.Header().Class = dns.ClassINET

		// XXX: This is the wrong place for this check. These things should be already sorted out during the approval phase.
		// XXX: But we keep it here until the approval code is updated.
		// First check whether this update is allowed by the update-policy.
		var ok bool
		if ur.Authz != nil {
			ok = ur.typeAllowed(zd, ownerName, rrtype)
		} else {
			_, ok = zd.UpdatePolicy.Zone.RRtypes[rrtype]
		}
		if !ok && !ur.InternalUpdate {
			// log.Printf("ZUCDDNG: Error: request to add %s RR, which is denied by policy", rrtypestr)
			continue
		}

		if core.EqualNames(ownerName, zd.ZoneName) && rrtype == dns.TypeNS {
			dss.InSync = false
			// return dss, nil
		}

		switch class {
		case dns.ClassNONE:
			// ClassNONE: Remove exact RR
			//log.Printf("ZUCDDNG: Remove RR: %s %s %s", ownerName, rrtypestr, rrcopy.String())

			// Is this a change to the NS RRset?
			if core.EqualNames(ownerName, zd.ZoneName) && rrtype == dns.TypeNS {
				dss.InSync = false
				dss.NsRemoves = append(dss.NsRemoves, rrcopy)
				ddata.Actions = append(ddata.Actions, rrcopy)
				ddata.RemovedNS.RRs = append(ddata.RemovedNS.RRs, rrcopy)
				//log.Printf("ZUCDDNG: Removed NS: %s; now we need to remove any glue", rrcopy.String())
				if nsrr, ok := rr.(*dns.NS); ok {
					nsowner, err := zd.GetOwner(nsrr.Ns)
					if err != nil {
						lg.Error("ZUCDDNG: NS owner has no RRs", "nsname", nsrr.Ns, "ns", nsrr.String())
					} else if nsowner != nil { // nsowner != nil if the NS is in bailiwick
						// Removals are built from copies. These records are
						// the served zone's own: setting their class here
						// rewrote the zone, so the update that follows could
						// no longer find them to delete (#665).
						if a_rrset, exists := nsowner.RRtypes.Get(dns.TypeA); exists {
							for _, rr := range a_rrset.RRs {
								gone := removalOf(rr)
								dss.ARemoves = appendRecordOnce(dss.ARemoves, gone)
								ddata.Actions = append(ddata.Actions, gone)
							}
						}
						if aaaa_rrset, exists := nsowner.RRtypes.Get(dns.TypeAAAA); exists {
							for _, rr := range aaaa_rrset.RRs {
								gone := removalOf(rr)
								dss.AAAARemoves = appendRecordOnce(dss.AAAARemoves, gone)
								ddata.Actions = append(ddata.Actions, gone)
							}
						}
					}
				}
			}
			// Is this a change to glue for a nameserver?
			for _, nsname := range ddata.BailiwickNS {
				if core.EqualNames(nsname, ownerName) {
					// Once: removing a nameserver above already listed its
					// glue, and an update that also deletes that glue by hand
					// names the same records a second time.
					if rrtype == dns.TypeA {
						dss.InSync = false
						dss.ARemoves = appendRecordOnce(dss.ARemoves, rrcopy)
						ddata.Actions = append(ddata.Actions, rrcopy)
					} else if rrtype == dns.TypeAAAA {
						dss.InSync = false
						dss.AAAARemoves = appendRecordOnce(dss.AAAARemoves, rrcopy)
						ddata.Actions = append(ddata.Actions, rrcopy)
					}
				}
			}
			// Is this a KSK DNSKEY removal?
			if core.EqualNames(ownerName, zd.ZoneName) && rrtype == dns.TypeDNSKEY {
				if dk, ok := rr.(*dns.DNSKEY); ok {
					if dk.Flags&dns.SEP != 0 {
						dss.InSync = false
						dss.DNSKEYRemoves = append(dss.DNSKEYRemoves, rrcopy)
					}
				}
			}
			continue

		case dns.ClassANY:
			// ClassANY: Remove RRset.
			//log.Printf("ZUCDDNG: Remove RRset: %s", rr.String())
			switch rrtype {
			case dns.TypeNS:
				if core.EqualNames(ownerName, zd.ZoneName) {
					// A standalone delete of the apex NS RRset is refused by
					// the applier and correctly ignored here.
					//
					// A delete that is one half of a REPLACEMENT is applied,
					// though, and then this has to report it: otherwise the
					// local zone drops the old nameservers while the parent is
					// only ever told about the new ones, and ends up serving
					// the union -- the same append-instead-of-replace bug the
					// applier fix closed, one hop further out.
					//
					// Only the records the replacement does not re-add are
					// reported gone. A remove+add of the same record would be
					// churn at best, and on the delta path -- where the parent
					// applies the list in order -- an add reordered before its
					// own remove would lose the record.
					newNS := apexNSReplacementRecords(ur.Actions, zd.ZoneName)
					// No replacement records means this is a standalone
					// delete, which the applier refuses -- so nothing was
					// removed and nothing may be reported. Without this the
					// loop below finds none of the current records in an empty
					// replacement set and reports the whole RRset gone, telling
					// the parent to drop nameservers the child still serves.
					if len(newNS) == 0 {
						break
					}
					for _, cur := range apex.RRtypes.GetOnlyRRSet(dns.TypeNS).RRs {
						if rrPresentIn(newNS, cur) {
							continue
						}
						gone := dns.Copy(cur)
						gone.Header().Ttl = 3600
						dss.InSync = false
						dss.NsRemoves = append(dss.NsRemoves, gone)
						ddata.Actions = append(ddata.Actions, gone)
					}
				}

			case dns.TypeA:
				for _, nsname := range bns {
					if core.EqualNames(nsname, ownerName) {
						dss.InSync = false
						dss.ARemoves = append(dss.ARemoves, rrcopy)
						ddata.Actions = append(ddata.Actions, rrcopy)
					}
				}

			case dns.TypeAAAA:
				for _, nsname := range bns {
					if core.EqualNames(nsname, ownerName) {
						dss.InSync = false
						dss.AAAARemoves = append(dss.AAAARemoves, rrcopy)
						ddata.Actions = append(ddata.Actions, rrcopy)
					}
				}

			case dns.TypeDNSKEY:
				if core.EqualNames(ownerName, zd.ZoneName) {
					// Removing entire DNSKEY RRset — record all KSK removals
					dss.InSync = false
					apex, apexErr := zd.GetOwner(zd.ZoneName)
					if apexErr == nil && apex != nil {
						if dkRRset, exists := apex.RRtypes.Get(dns.TypeDNSKEY); exists {
							for _, dkrr := range dkRRset.RRs {
								if dk, ok := dkrr.(*dns.DNSKEY); ok && dk.Flags&dns.SEP != 0 {
									dss.DNSKEYRemoves = append(dss.DNSKEYRemoves, dns.Copy(dkrr))
								}
							}
						}
					}
					dss.NewDS = nil
				}
			}
			continue

		case dns.ClassINET:
		default:
			//log.Printf("ZUCDDNG: Error: unknown class: %s", rr.String())
			continue
		}

		// Here we know that the actions has class == ClassINET
		//log.Printf("ZUCDDNG: Class is INET, this is an ADD: %s", rr.String())

		dup := false
		switch rrtype {
		case dns.TypeNS:
			if core.EqualNames(ownerName, zd.ZoneName) {
				for _, rr := range ddata.CurrentNS.RRs {
					if dns.IsDuplicate(rr, rrcopy) {
						// log.Printf("ZUCDDNG: NOT adding duplicate %s record with RR=%s", rrtypestr, rrcopy.String())
						dup = true
						break
					}
				}
				if !dup {
					dss.InSync = false
					dss.NsAdds = append(dss.NsAdds, rrcopy)
					ddata.AddedNS.RRs = append(ddata.AddedNS.RRs, rrcopy)
					ddata.Actions = append(ddata.Actions, rrcopy)
					// XXX: This is a new NS. Now we must locate any existing address RRs for this name.
					if nsrr, ok := rr.(*dns.NS); ok {
						//log.Printf("ZUCDDNG: fetching owner for NS: %+v", nsrr.Ns)
						nsowner, err := zd.GetOwner(nsrr.Ns)
						if err != nil || nsowner == nil {
							// log.Printf("ZUCDDNG: Error: owner %s of NS %s is unknown", nsrr.Ns, nsrr.String())
						} else {
							// log.Printf("ZUCDDNG: nsowner: %+v", nsowner)
							if a_rrset, exists := nsowner.RRtypes.Get(dns.TypeA); exists {
								for _, rr := range a_rrset.RRs {
									dss.AAdds = append(dss.AAdds, rr)
									ddata.Actions = append(ddata.Actions, rr)
								}
							}
							if aaaa_rrset, exists := nsowner.RRtypes.Get(dns.TypeAAAA); exists {
								for _, rr := range aaaa_rrset.RRs {
									dss.AAAAAdds = append(dss.AAAAAdds, rr)
									ddata.Actions = append(ddata.Actions, rr)
								}
							}
						}
						// It is also possible that glue for the new NS is present later in the update.
						for _, action := range actions {
							if core.EqualNames(action.Header().Name, nsrr.Ns) {
								if action.Header().Rrtype == dns.TypeA {
									// log.Printf("ZUCDDNG: adding glue for new NS %s from later in the update: %s", nsrr.Ns, action.String())
									dss.AAdds = append(dss.AAdds, action)
									ddata.Actions = append(ddata.Actions, action)
								} else if action.Header().Rrtype == dns.TypeAAAA {
									// log.Printf("ZUCDDNG: adding glue for new NS %s from later in the update: %s", nsrr.Ns, action.String())
									dss.AAAAAdds = append(dss.AAAAAdds, action)
									ddata.Actions = append(ddata.Actions, action)
								}
							}
						}
					}
				}
			} else {
				// log.Printf("ZUCDDNG: Error: zone update tries to modify child delegation.")
			}

		case dns.TypeA:
			// XXX: There are two cases: adding a new A to a current or new NS and adding an A to an NS
			// that is being removed. Only the first case modifies the delegation.
			if oldglue, exist := ddata.A_glue[ownerName]; exist {
				for _, arr := range oldglue.RRs {
					if dns.IsDuplicate(arr, rrcopy) {
						// log.Printf("ZUCDDNG: NOT adding duplicate %s record with RR=%s", rrtypestr, rrcopy.String())
						dup = true
						break
					}
				}
				if !dup {
					dss.InSync = false
					dss.AAdds = append(dss.AAdds, rrcopy)
					ddata.Actions = append(ddata.Actions, rrcopy)
				}
			} else if slices.Contains(new_bns, ownerName) {
				// This is glue for a new NS that is being added.
				dss.InSync = false
				dss.AAdds = append(dss.AAdds, rrcopy)
				ddata.Actions = append(ddata.Actions, rrcopy)
			}

		case dns.TypeAAAA:
			// XXX: There are two cases: adding a new A to a current or new NS and adding an A to an NS
			// that is being removed. Only the first case modifies the delegation.
			if oldglue, exist := ddata.AAAA_glue[ownerName]; exist {
				for _, aaaa_rr := range oldglue.RRs {
					if dns.IsDuplicate(aaaa_rr, rrcopy) {
						// log.Printf("ZUCDDNG: NOT adding duplicate %s record with RR=%s", rrtypestr, rrcopy.String())
						dup = true
						break
					}
				}
				if !dup {
					dss.InSync = false
					dss.AAAAAdds = append(dss.AAAAAdds, rrcopy)
					ddata.Actions = append(ddata.Actions, rrcopy)
				}
			} else if slices.Contains(new_bns, ownerName) {
				// This is glue for a new NS that is being added.
				dss.InSync = false
				dss.AAAAAdds = append(dss.AAAAAdds, rrcopy)
				ddata.Actions = append(ddata.Actions, rrcopy)
			}

		case dns.TypeDNSKEY:
			if core.EqualNames(ownerName, zd.ZoneName) {
				if dk, ok := rr.(*dns.DNSKEY); ok {
					if dk.Flags&dns.SEP != 0 {
						dss.InSync = false
						dss.DNSKEYAdds = append(dss.DNSKEYAdds, rrcopy)
					}
				}
			}

		default:
			lg.Error("ZUCDDNG: unexpected RR type", "rrtype", rrtypestr, "rr", rr.String())
		}
	}

	lg.Debug("ZUCDDNG delegation data", "zone", zd.ZoneName, "ddata", fmt.Sprintf("%+v", ddata))
	lg.Debug("ZUCDDNG delegation actions", "zone", zd.ZoneName, "actions", SprintUpdates(ddata.Actions))

	computeNewNSFromCurrent(&dss, ddata.CurrentNS.RRs)
	err = computeNewGlue(&dss, zd.ZoneName, ddata)
	if err != nil {
		return dss, err
	}
	computeNewDS(&dss, zd)

	return dss, nil
}

// computeNewNSFromCurrent computes the complete new NS RRset for replace
// mode by starting from the current NS RRset and applying the adds/removes
// from dss.
func computeNewNSFromCurrent(dss *DelegationSyncStatus, currentNS []dns.RR) {
	dss.NewNS = make([]dns.RR, 0, len(currentNS))
	for _, rr := range currentNS {
		dss.NewNS = append(dss.NewNS, dns.Copy(rr))
	}

	// sameRecord, not dns.IsDuplicate: a removal carries CLASS NONE and the
	// record it removes is IN, and IsDuplicate compares class. Every removal
	// used to miss, so the "new" NS set was the current one (#665).
	for _, remove := range dss.NsRemoves {
		for i := len(dss.NewNS) - 1; i >= 0; i-- {
			if sameRecord(dss.NewNS[i], remove) {
				dss.NewNS = append(dss.NewNS[:i], dss.NewNS[i+1:]...)
				break
			}
		}
	}

	for _, add := range dss.NsAdds {
		dup := false
		for _, existing := range dss.NewNS {
			if dns.IsDuplicate(existing, add) {
				dup = true
				break
			}
		}
		if !dup {
			rrcopy := dns.Copy(add)
			rrcopy.Header().Ttl = 3600
			rrcopy.Header().Class = dns.ClassINET
			dss.NewNS = append(dss.NewNS, rrcopy)
		}
	}
}

// computeNewGlue computes the complete new A and AAAA glue records for
// replace mode. It builds maps of current glue, applies adds/removes,
// and collects glue for in-bailiwick NS names from the new NS RRset.
func computeNewGlue(dss *DelegationSyncStatus, zoneName string, ddata *DelegationData) error {
	new_bailiwick_ns, err := BailiwickNS(zoneName, dss.NewNS)
	if err != nil {
		lg.Error("computeNewGlue: failed to compute bailiwick NS", "error", err)
		return err
	}

	// Every map here is keyed by canonical name. The glue comes keyed by the
	// nameserver name as the NS record spells it, and the adds and removes by
	// the owner as the update spells it; DNS says those are the same name
	// whatever their case, and a raw-string key said they were not, so a
	// removal written in another case silently removed nothing.
	current_a_glue := make(map[string][]dns.RR)
	current_aaaa_glue := make(map[string][]dns.RR)
	for nsname, rrset := range ddata.A_glue {
		key := core.CanonicalizeName(nsname)
		for _, rr := range rrset.RRs {
			current_a_glue[key] = append(current_a_glue[key], dns.Copy(rr))
		}
	}
	for nsname, rrset := range ddata.AAAA_glue {
		key := core.CanonicalizeName(nsname)
		for _, rr := range rrset.RRs {
			current_aaaa_glue[key] = append(current_aaaa_glue[key], dns.Copy(rr))
		}
	}
	newNames := map[string]bool{}
	for _, nsname := range new_bailiwick_ns {
		newNames[core.CanonicalizeName(nsname)] = true
	}

	// Apply removes to current glue. sameRecord for the same reason as the NS
	// set above: a removal is CLASS NONE.
	applyRemoves := func(glueByName map[string][]dns.RR, removes []dns.RR) {
		for _, remove := range removes {
			key := core.CanonicalizeName(remove.Header().Name)
			glue := glueByName[key]
			for i := len(glue) - 1; i >= 0; i-- {
				if sameRecord(glue[i], remove) {
					glueByName[key] = append(glue[:i], glue[i+1:]...)
					break
				}
			}
		}
	}
	applyRemoves(current_a_glue, dss.ARemoves)
	applyRemoves(current_aaaa_glue, dss.AAAARemoves)

	// Apply adds to current glue, for nameservers of the new NS set only.
	applyAdds := func(glueByName map[string][]dns.RR, adds []dns.RR) {
		for _, add := range adds {
			key := core.CanonicalizeName(add.Header().Name)
			if !newNames[key] || recordIn(glueByName[key], add) {
				continue
			}
			rrcopy := dns.Copy(add)
			rrcopy.Header().Ttl = 3600
			rrcopy.Header().Class = dns.ClassINET
			glueByName[key] = append(glueByName[key], rrcopy)
		}
	}
	applyAdds(current_a_glue, dss.AAdds)
	applyAdds(current_aaaa_glue, dss.AAAAAdds)

	// Collect all glue records for the new bailiwick NS
	dss.NewA = []dns.RR{}
	dss.NewAAAA = []dns.RR{}
	collected := map[string]bool{}
	for _, nsname := range new_bailiwick_ns {
		key := core.CanonicalizeName(nsname)
		if collected[key] {
			continue
		}
		collected[key] = true
		for _, rr := range current_a_glue[key] {
			dss.NewA = append(dss.NewA, dns.Copy(rr))
		}
		for _, rr := range current_aaaa_glue[key] {
			dss.NewAAAA = append(dss.NewAAAA, dns.Copy(rr))
		}
	}

	return nil
}

// computeNewDS computes the complete new DS RRset for replace mode
// by deriving DS records from the current KSK DNSKEYs in the zone.
func computeNewDS(dss *DelegationSyncStatus, zd *ZoneData) {
	if len(dss.DNSKEYAdds) == 0 && len(dss.DNSKEYRemoves) == 0 {
		// The update said nothing about DNSKEYs, so it says nothing about DS.
		// NewDSKnown stays false and replace mode leaves the parent's DS alone,
		// which is the whole reason the flag exists: an NS-only edit must not
		// be read as "this child has no DS".
		return
	}

	// Not while the rollover engine owns the DS.
	//
	// The keystore intent below deliberately excludes `created` keys, because
	// outside a rollover a key that has had no DS placed should not have one
	// published on its behalf. During a rollover that exclusion is exactly
	// wrong: the engine has already sent the DS for a key that is still
	// `created`, so an authoritative set computed here omits it and replace
	// mode deletes it.
	//
	// AnalyseZoneDelegation defers to the engine for the same reason. This is
	// the other way in: an ordinary UPDATE that happens to touch a DNSKEY,
	// arriving while a DS-work phase is in flight.
	if zd.rolloverOwnsDS() {
		return
	}

	// The DS set comes from the keystore, not from the DNSKEY RRset this update
	// happens to produce.
	//
	// Deriving it here from published keys was wrong twice over. It hashed only
	// SEP-flagged keys, and the SEP bit is advisory -- a zone signed with a
	// flags-256 CSK produced an empty set, which now reads as "withdraw the DS"
	// and would make a perfectly good child bogus. And it could not see a
	// rollover: a key whose DS is at the parent but whose DNSKEY is not
	// published yet is absent from any set derived from the zone, so the update
	// path would hand replace mode a set missing it.
	//
	// DSIntentForZone answers the question the parent actually needs answered,
	// from the state machine that owns it, and says whether it has an answer at
	// all.
	intent, err := DSIntentForZone(zd.KeyDB, zd.ZoneName, dns.SHA256)
	if err != nil {
		lg.Warn("computeNewDS: could not determine the DS intent; leaving the parent DS alone",
			"zone", zd.ZoneName, "err", err)
		return
	}
	if !intent.Known {
		// No keystore KSKs: tdns does not manage this zone's keys, so its DS is
		// not ours to restate. Not the same as "the zone has no DS".
		lg.Debug("computeNewDS: no keystore KSKs for this zone; leaving the parent DS alone",
			"zone", zd.ZoneName)
		return
	}

	// Authoritative, empty included: a zone whose keys tdns holds and none of
	// which warrant a DS has been un-signed, and the parent should stop
	// publishing one.
	dss.NewDS = intent.Set
	dss.NewDSKnown = true
}

// updateReplacesRRset reports whether actions contain at least one record to
// ADD for owner/rrtype, i.e. whether a ClassANY delete of that RRset in the
// same update is one half of an atomic replacement rather than a removal.
//
// Callers pass the actions AFTER the delete, never the whole list. RFC 2136
// §3.4.2.6 processes the update section in order, so an add that comes BEFORE
// the delete is not a replacement -- it is a record the delete then removes.
// Scanning the whole list would read
//
//	[ add NS ns9, delete-RRset NS ]
//
// as a replacement, permit the delete, and leave the apex with no NS RRset at
// all: exactly the state the guard exists to prevent, reached through the
// exception meant to be safe. Actions built here always come delete-first, but
// the Ns section of a DNS UPDATE arrives in whatever order the client sent.
//
// BuildZoneUpdateActions emits replacerrset as exactly that pair, and the
// applier walks the whole list in one pass under one zd.mu and publishes once,
// so the empty intermediate RRset is never observable. That is what makes it
// safe to let a replacement delete an apex RRset the zone cannot be served
// without: by the end of the same pass, it has one again.
func updateReplacesRRset(actions []dns.RR, owner string, rrtype uint16) bool {
	for _, rr := range actions {
		if rr.Header().Class != dns.ClassINET {
			continue
		}
		if rr.Header().Rrtype == rrtype && core.EqualNames(rr.Header().Name, owner) {
			return true
		}
	}
	return false
}

// apexNSReplacementRecords returns the apex NS records an update adds AFTER a
// ClassANY delete of that RRset, i.e. the set an apex-NS replacement replaces
// the old one with. Empty when the update is not such a replacement.
//
// Walks in wire order, and deliberately shares that rule with the applier's
// updateReplacesRRset: the two must agree about what counts as a replacement,
// or the zone and the delegation report drift apart.
func apexNSReplacementRecords(actions []dns.RR, zone string) []dns.RR {
	for i, rr := range actions {
		if rr.Header().Class != dns.ClassANY || rr.Header().Rrtype != dns.TypeNS {
			continue
		}
		if !core.EqualNames(rr.Header().Name, zone) {
			continue
		}
		var newNS []dns.RR
		for _, later := range actions[i+1:] {
			if later.Header().Class == dns.ClassINET &&
				later.Header().Rrtype == dns.TypeNS &&
				core.EqualNames(later.Header().Name, zone) {
				newNS = append(newNS, later)
			}
		}
		return newNS
	}
	return nil
}

// removalOf returns a CLASS NONE copy of rr: the form a delete-RR takes in an
// update, built without touching rr itself.
//
// The records being removed are usually the served zone's own, read straight
// out of its RRsets. Setting the class on those in place changed what the zone
// served, and made the update that followed unable to delete them (#665).
func removalOf(rr dns.RR) dns.RR {
	gone := dns.Copy(rr)
	gone.Header().Class = dns.ClassNONE
	return gone
}

// appendRecordOnce appends rr unless the list already holds the same record,
// class and TTL aside.
func appendRecordOnce(list []dns.RR, rr dns.RR) []dns.RR {
	for _, have := range list {
		if sameRecord(have, rr) {
			return list
		}
	}
	return append(list, rr)
}

// rrPresentIn reports whether rr appears in the list, comparing rdata rather
// than TTL: a nameserver kept across a replacement is the same nameserver even
// if the new record spells its TTL differently.
func rrPresentIn(list []dns.RR, rr dns.RR) bool {
	for _, cand := range list {
		if dns.IsDuplicate(cand, rr) {
			return true
		}
	}
	return false
}

// invalidateImrDelegations drops what this server's own resolver holds about
// the delegations an update to zone just changed: everything cached at and
// below each child whose DS or NS moved, and the child's validation state.
//
// The resolver learned those from this very zone and is never told when the
// zone changes under it. So it went on validating a child against the
// delegation as it was -- a denial of the DS cached before the DS was added, a
// DNSKEY RRset from before a key roll -- until the entries ran out. For a child
// just made Secure that meant every CDS and CSYNC refused as "indeterminate" for
// up to half an hour, and a child that had re-keyed could not roll (#694).
func invalidateImrDelegations(zone string, actions []dns.RR) {
	invalidateDelegationsIn(Globals.ImrEngine, zone, actions)
}

// invalidateDelegationsIn is invalidateImrDelegations on a resolver read by
// the caller: a follow-up that runs on the publisher's goroutine takes the
// resolver when it is registered, on the goroutine that staged the change,
// and never reads the global from another.
func invalidateDelegationsIn(imr *Imr, zone string, actions []dns.RR) {
	if imr == nil || imr.Cache == nil {
		return
	}
	seen := map[string]bool{}
	for _, rr := range actions {
		h := rr.Header()
		if h.Rrtype != dns.TypeDS && h.Rrtype != dns.TypeNS {
			continue
		}
		child := core.CanonicalizeName(h.Name)
		if core.EqualNames(child, zone) || seen[child] {
			continue
		}
		seen[child] = true
		if n, err := imr.Cache.FlushDomain(child, false); err == nil {
			lg.Info("ZoneUpdater: dropped the resolver's view of a changed delegation",
				"zone", zone, "child", child, "entries", n)
		}
	}
}
