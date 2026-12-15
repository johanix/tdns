/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package tdns

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

// KeyLifecycleOwner is the state machine that runs the key lifecycle of the
// multi-provider zones it owns: tdns-mp (design §3.5, step S2). tdns keeps
// the keystore, the signing and publishing functions, the DS engine and the
// delegation syncher; for an owned zone it runs none of its own lifecycle
// paths and refuses the API verbs that are lifecycle policy, naming the
// owner's replacement.
//
// A zone is owned exactly when it carries OptMultiProvider, an owner is
// registered, and the owner answers Owns. Registration happens before
// MainInit, so it is in place before any zone's first refresh. With no owner
// registered, or Owns false, a multi-provider zone gets tdns's own lifecycle,
// as every other zone does: that is how the owner rolled out zone by zone
// (S3), and since S4 every multi-provider zone is owned.
//
// The states an owner stages its rows in are its own: it registers them
// with RegisterKeyStateFlags, and tdns reads the rows by their pub, sign and
// ds columns without naming the states.
type KeyLifecycleOwner interface {
	// Name is how tdns names the owner in a refusal.
	Name() string
	// Owns reports whether the owner runs zd's key lifecycle. Asked only for
	// a zone with OptMultiProvider.
	Owns(zd *ZoneData) bool
	// Command names the owner's replacement for one of tdns's lifecycle
	// verbs ("rollover", "clear", "policy-cleanup", "policy-change",
	// "policy-reset", "asap", "cancel", "reset", "unstick", "setstate",
	// "alg-rollover"), for the refusal.
	Command(verb string) string
	// DSIntent is the owner's answer to "which DS should the parent hold" for
	// a zone it owns (§4). Known false leaves the parent alone.
	DSIntent(zd *ZoneData, digest uint8) (DSIntent, error)
}

// KeyLifecycle is tdns's own key lifecycle (the key state worker and the
// rollover engine) as the rest of tdns sees it: what signing, the keystore,
// the API, the DS engine and delegation sync ask of it or tell it. It runs
// the key lifecycle of every zone that no KeyLifecycleOwner claims.
//
// It sits in a slot of its own, the default, beside the claiming owner's, so
// that tdns's engine and an owner are registered together. An owner does not
// implement it: tdns asks it nothing of this kind, since tdns runs none of
// its own lifecycle paths for a zone it claims. The ownership guards
// (ZoneOwned and the others) ask the claimer only.
type KeyLifecycle interface {
	// Run runs the lifecycle until ctx ends.
	Run(ctx context.Context, conf *Config) error

	// HoldZone keeps the lifecycle from moving the zone's keys until release
	// is called: what a policy change holds from reading the zone's binding
	// to the end of its bind.
	HoldZone(zone string) (release func())

	// PolicyChangeWait says what key work in hand a rebind of zd's DNSSEC
	// policy from 'from' to 'to' has to wait for, as a sentence for the
	// operator, or "" when there is none. note is what the operator should be
	// told about a change that goes ahead. source is who asks: the command
	// waits only for work that the change of a role's algorithm would cut
	// across, the config for any rollover in flight.
	PolicyChangeWait(kdb *KeyDB, zd *ZoneData, from, to *DnssecPolicy, source PolicyApplySource) (wait, note string, err error)

	// KSKRoll is the zone's KSK rollover as signing and the keystore read it.
	KSKRoll(kdb *KeyDB, zone string) (KSKRollInfo, error)

	// NextKSKRoll is when the zone's next KSK rollover is due, for the
	// signature clamp. ok is false when none is scheduled: no policy or one
	// without a rollover method, no active KSK, a rollover in progress, or a
	// KSK lifetime that never ends.
	NextKSKRoll(kdb *KeyDB, zone string, pol *DnssecPolicy) (at time.Time, ok bool, err error)

	// OwnsDS reports whether the lifecycle has zd's DS RRset in hand, so that
	// delegation sync leaves it alone.
	OwnsDS(zd *ZoneData) bool

	// KSKBootstrapped: the zone's first KSK, keyid, was made straight into
	// active under pol.
	KSKBootstrapped(kdb *KeyDB, zone string, keyid uint16, pol *DnssecPolicy) error

	// ZSKActivatedTx: inside tx, the ZSK keyid was made active by a roll by
	// hand.
	ZSKActivatedTx(tx *Tx, zone string, keyid uint16) error

	// ZoneLoaded: zd was loaded for the first time.
	ZoneLoaded(ctx context.Context, zd *ZoneData)

	// KeyIndexes is the lifecycle's index of each of the zone's keys that
	// has one: the order the keys entered its pipeline. The DS target is in
	// this order, and its range of indexes is the lifecycle's claim on a CDS
	// published for it (LoadDSTarget).
	KeyIndexes(kdb *KeyDB, zone string) (map[uint16]int, error)

	// What the DS delivery reports. low and high are the index range of the
	// DS target it worked from; known is false when not every one of its
	// keys has an index.

	// CDSPublished: the DS engine published the rollover target's CDS.
	CDSPublished(kdb *KeyDB, zone string, low, high int, known bool) error
	// ReleaseCDS is the DS engine's work on a release of the lifecycle's
	// claim on the CDS (CleanupCdsAfterConfirm), run on the engine's
	// goroutine.
	ReleaseCDS(ctx context.Context, zd *ZoneData, kdb *KeyDB) error
	// DSSubmitted: the parent accepted the target's DS set, by UPDATE or API.
	DSSubmitted(kdb *KeyDB, zone string, low, high int, known bool) error
	// CDSNotified: the parent acknowledged a NOTIFY for the CDS of keyids.
	CDSNotified(kdb *KeyDB, zone string, keyids []uint16, at time.Time) error
	// ParentDsyncSeen: the parent's DSYNC RRset offers UPDATE, NOTIFY.
	ParentDsyncSeen(kdb *KeyDB, zone string, update, notify bool) error
}

// KSKRollInfo is a zone's KSK rollover as signing and the keystore read it.
type KSKRollInfo struct {
	// InProgress: a KSK rollover is in progress.
	InProgress bool
	// AlgFrom is the algorithm that an in-flight KSK algorithm rollover
	// drains, and AlgOldHead that roll's old-algorithm head KSK. Both are 0
	// when no algorithm rollover is in flight.
	AlgFrom    uint8
	AlgOldHead uint16
}

var (
	keyLifecycleMu sync.RWMutex
	keyLifecycle   KeyLifecycle
)

// RegisterKeyLifecycle installs l as the default key lifecycle, replacing
// whatever was registered before. Register before MainInit. tdns's own is
// the keylifecycle package (keylifecycle.Register).
func RegisterKeyLifecycle(l KeyLifecycle) {
	keyLifecycleMu.Lock()
	defer keyLifecycleMu.Unlock()
	keyLifecycle = l
}

// currentKeyLifecycle is the registered default lifecycle, or one that does
// nothing (noKeyLifecycle) while none is.
func currentKeyLifecycle() KeyLifecycle {
	keyLifecycleMu.RLock()
	defer keyLifecycleMu.RUnlock()
	if keyLifecycle == nil {
		return noKeyLifecycle{}
	}
	return keyLifecycle
}

func keyLifecycleRegistered() bool {
	keyLifecycleMu.RLock()
	defer keyLifecycleMu.RUnlock()
	return keyLifecycle != nil
}

// ErrZoneOwned is in every refusal of a lifecycle verb on an owned zone.
var ErrZoneOwned = errors.New("the zone's key lifecycle is owned")

// ErrKeyGenerationDeferred reports that EnsureActiveDnssecKeys found no
// active key of a role on an owned zone: the owner has not released one
// yet, and tdns mints none beside it. Not a fault. The publish path reads it
// as "not yet" on a zone that has not served a signed version: it publishes
// unsigned and stays not Ready, exactly as it does before the policy binds.
var ErrKeyGenerationDeferred = errors.New("key generation deferred: the zone's owner has not released a key of this role yet")

var (
	keyLifecycleOwnerMu sync.RWMutex
	keyLifecycleOwner   KeyLifecycleOwner
)

// RegisterKeyLifecycleOwner installs o, replacing whatever was registered
// before; nil clears it. Register before MainInit.
func RegisterKeyLifecycleOwner(o KeyLifecycleOwner) {
	keyLifecycleOwnerMu.Lock()
	defer keyLifecycleOwnerMu.Unlock()
	keyLifecycleOwner = o
}

func currentKeyLifecycleOwner() KeyLifecycleOwner {
	keyLifecycleOwnerMu.RLock()
	defer keyLifecycleOwnerMu.RUnlock()
	return keyLifecycleOwner
}

// ZoneOwned is the ownership test: OptMultiProvider, an owner, and its
// answer. Every lifecycle path and every refused verb asks it.
func ZoneOwned(zd *ZoneData) bool {
	if zd == nil || !zd.Option(OptMultiProvider) {
		return false
	}
	o := currentKeyLifecycleOwner()
	return o != nil && o.Owns(zd)
}

// zoneOwnedIn is ZoneOwned with OptMultiProvider read from opts, the options
// the caller took, so that it agrees with the caller's other reads of them.
func zoneOwnedIn(zd *ZoneData, opts map[ZoneOption]bool) bool {
	if zd == nil || !opts[OptMultiProvider] {
		return false
	}
	o := currentKeyLifecycleOwner()
	return o != nil && o.Owns(zd)
}

// ZoneOwnedByName is ZoneOwned for the keystore functions, which are keyed
// by zone name; a zone that is not loaded is not owned.
func ZoneOwnedByName(zone string) (*ZoneData, bool) {
	zd, ok := Zones.Get(dns.Fqdn(zone))
	if !ok || zd == nil {
		return nil, false
	}
	return zd, ZoneOwned(zd)
}

// OwnedRefusal is the error a lifecycle verb returns on an owned zone: it
// names the owner and the owner's command for the verb.
func OwnedRefusal(zd *ZoneData, verb string) error {
	o := currentKeyLifecycleOwner()
	name, cmd := "its owner", ""
	if o != nil {
		name, cmd = o.Name(), o.Command(verb)
	}
	if cmd == "" {
		return fmt.Errorf("%w: zone %s: %s runs its key lifecycle, not tdns", ErrZoneOwned, zd.ZoneName, name)
	}
	return fmt.Errorf("%w: zone %s: %s runs its key lifecycle; use `%s`", ErrZoneOwned, zd.ZoneName, name, cmd)
}

// KeysOfUnownedZones drops the keys of owned zones from a global walk's list.
func KeysOfUnownedZones(keys []DnssecKeyWithTimestamps) []DnssecKeyWithTimestamps {
	if currentKeyLifecycleOwner() == nil {
		return keys
	}
	out := keys[:0]
	for _, k := range keys {
		if _, owned := ZoneOwnedByName(k.ZoneName); !owned {
			out = append(out, k)
		}
	}
	return out
}

// ownerPolicyFieldsDiffer reports whether two policies differ in a field
// that is the owner's on an owned zone (design Q1): the algorithms, the
// lifetimes, the standby counts and the rollover method. Signature
// validity, TTLs and the clamp's signature parameters are mechanism and
// tdns's to apply. A standby count differs when one policy sets it and the
// other leaves it to the global count, whatever that count is.
func ownerPolicyFieldsDiffer(a, b *DnssecPolicy) bool {
	if a == nil || b == nil {
		return a != b
	}
	return a.Mode != b.Mode || a.Algorithm != b.Algorithm || a.KSKAlgorithm != b.KSKAlgorithm || a.ZSKAlgorithm != b.ZSKAlgorithm ||
		a.KSK.Lifetime != b.KSK.Lifetime || a.ZSK.Lifetime != b.ZSK.Lifetime || a.CSK.Lifetime != b.CSK.Lifetime ||
		a.Rollover.Method != b.Rollover.Method || a.Rollover.NumDS != b.Rollover.NumDS || a.Rollover.StandbyTime != b.Rollover.StandbyTime ||
		!sameStandbyCount(a, b, false) || !sameStandbyCount(a, b, true)
}

// sameStandbyCount reports whether a and b say the same about the standby
// count of a role: both leave it to the global count, or both set the same
// number.
func sameStandbyCount(a, b *DnssecPolicy, sep bool) bool {
	an, aset := a.StandbyCount(sep)
	bn, bset := b.StandbyCount(sep)
	return aset == bset && an == bn
}

// What an owner needs from tdns (§3.5, "tdns exports what an owner needs").

// TriggerResign asks the signer to re-sign zone: what an owner calls after
// a key change of its own.
func TriggerResign(conf *Config, zone string) { triggerResign(conf, zone) }

// PublishCDSAndWait publishes cds as the zone's CDS RRset and returns once
// the zone serves it; UnpublishCDSAndWait removes the RRset and returns once
// the zone serves none. The pair an owner uses in place of SynthesizeCdsRRs.
func (zd *ZoneData) PublishCDSAndWait(ctx context.Context, kdb *KeyDB, cds []dns.RR) error {
	return zd.publishCDSAndWait(ctx, kdb, cds)
}

func (zd *ZoneData) UnpublishCDSAndWait(ctx context.Context, kdb *KeyDB) error {
	return zd.unpublishCDSAndWait(ctx, kdb)
}

// SetZonePolicyForOwner binds policyName to an owned zone on the owner's
// behalf, the way policy-set does for a zone nobody owns: the mechanism
// fields are applied by tdns as ever (a resign under the new policy), and
// the owner's fields (lifetimes, standby counts, the withdrawal margin)
// change with the binding, since they are the owner's to set (design Q1).
// What is not a binding but a rollover the owner runs is refused: the mode,
// an algorithm (the top-level one CSK mode generates with, or either
// role's), and the DS model (an owned zone is a multi-provider zone; its DS
// set is every signing provider's KSKs, D4). A zone nobody owns keeps
// policy-set.
func SetZonePolicyForOwner(ctx context.Context, zd *ZoneData, kdb *KeyDB, policyName string) (string, error) {
	if zd == nil {
		return "", fmt.Errorf("owner policy-set: no zone")
	}
	if !ZoneOwned(zd) {
		return "", fmt.Errorf("owner policy-set: zone %s: its key lifecycle is not owned; policy-set applies", zd.ZoneName)
	}
	policyName = strings.TrimSpace(policyName)
	if policyName == "" {
		return "", fmt.Errorf("owner policy-set: no policy specified")
	}
	pol, ok := ConfLive().DnssecPolicies[policyName]
	if !ok {
		return "", fmt.Errorf("owner policy-set: DNSSEC policy %q does not exist", policyName)
	}
	if pol.Error != "" {
		return "", fmt.Errorf("owner policy-set: DNSSEC policy %q is broken: %s", policyName, pol.Error)
	}
	if !zd.SignsHere() {
		return "", fmt.Errorf("owner policy-set: zone %s is not signed (neither online-signing nor inline-signing)", zd.ZoneName)
	}
	zd.mu.Lock()
	cur := zd.DnssecPolicy
	oldName := zd.DnssecPolicyName
	zd.mu.Unlock()
	if cur != nil {
		switch {
		case cur.Mode != pol.Mode:
			return "", fmt.Errorf("owner policy-set: zone %s: policy %q changes the mode (%s to %s); that is not a policy binding", zd.ZoneName, policyName, cur.Mode, pol.Mode)
		case cur.Algorithm != pol.Algorithm || cur.KSKAlgorithm != pol.KSKAlgorithm || cur.ZSKAlgorithm != pol.ZSKAlgorithm:
			return "", fmt.Errorf("owner policy-set: zone %s: policy %q changes an algorithm (CSK %d to %d, KSK %d to %d, ZSK %d to %d); that is a rollover the owner runs, not a policy binding", zd.ZoneName, policyName, cur.Algorithm, pol.Algorithm, cur.KSKAlgorithm, pol.KSKAlgorithm, cur.ZSKAlgorithm, pol.ZSKAlgorithm)
		case cur.Rollover.Method != pol.Rollover.Method || cur.Rollover.NumDS != pol.Rollover.NumDS:
			return "", fmt.Errorf("owner policy-set: zone %s: policy %q changes the DS model (%s/%d to %s/%d); an owned zone's DS set is the multi-provider one", zd.ZoneName, policyName, cur.Rollover.Method, cur.Rollover.NumDS, pol.Rollover.Method, pol.Rollover.NumDS)
		}
	}
	newrrsigs, err := applyZonePolicyTransactional(ctx, zd, kdb, &pol, policyName, PolicyApplySourceCommand)
	if err != nil {
		return "", fmt.Errorf("owner policy-set: %w", err)
	}
	if oldName != "" && oldName != policyName {
		return fmt.Sprintf("Zone %s: DNSSEC policy changed from %q to %q by its key lifecycle owner (%d new RRSIGs). Update the zone's dnssecpolicy in YAML to make %q permanent.", zd.ZoneName, oldName, policyName, newrrsigs, policyName), nil
	}
	return fmt.Sprintf("Zone %s: DNSSEC policy set to %q by its key lifecycle owner (%d new RRSIGs). Update the zone's dnssecpolicy in YAML to make %q permanent.", zd.ZoneName, policyName, newrrsigs, policyName), nil
}
