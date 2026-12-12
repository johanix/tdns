# The key lifecycle as a package of its own

**Date:** 2026-12-12. **Issue:** #1324. **Status:** step 2 of 4.

## Why

For each zone one owner decides the keys' states, and the signer signs with
whatever they say. tdns has two such owners: its own engine (the key state
worker and the rollover engine) and tdns-mp's, which claims multi-provider
zones through `KeyLifecycleOwner`. Today tdns's engine is built into the
signer and is switched off where the other takes over. With the lifecycle in
a package of its own, both plug in the same way. No new application comes out
of this; smaller builds are not the reason (no known app signs without a
lifecycle).

## Where the line goes

Not along the rollover file names:

- `key_state_worker.go`, which runs the key transitions, goes with the
  lifecycle;
- DS publication (`ds_engine.go`, `ds_intent.go`) stays with delegation sync;
- signature clamping (`ksk_rollover_clamp.go`) stays with signing.

So the lifecycle is `key_state_worker.go`, every `ksk_rollover_*.go` except
the clamp, `zsk_rollover.go`, `rollover_*.go`, `messages_rollover.go` and
`apihandler_rollover.go`.

## Two slots

`key_lifecycle_owner.go` holds two registrations:

| Slot | Interface | Who | What tdns asks it |
|---|---|---|---|
| claiming owner | `KeyLifecycleOwner` | tdns-mp | whether it owns a zone, its replacement for a refused verb, the DS a zone of its should have |
| default lifecycle | `KeyLifecycle` | tdns's own engine | everything below, for every zone the owner does not claim |

The ownership guards (`zoneOwned`, `zoneOwnedIn`, `zoneOwnedByName`,
`ownedRefusal`) ask the claiming owner only. An owner need not implement
`KeyLifecycle`: tdns asks it nothing of that kind, since it runs none of its
own lifecycle paths for a claimed zone.

## What the rest of tdns asks the default lifecycle

`KeyLifecycle`, the calls from signing, the keystore, the API, the DS engine
and delegation sync into the lifecycle:

| Method | Asked or told by | In place of |
|---|---|---|
| `Run` | `StartAuth` | `KeyStateWorker` |
| `HoldZone` | change-policy, from reading the binding to the end of the bind | `AcquireRolloverLock` |
| `PolicyChangeWait` | change-policy and the config apply | `kskRolloverPolicyChangeBlock`, `kskAlgRollStartsInsecure`, `kskAlgRollInFlight`, `zskAlgRollInFlight`, `collectRolloverGatingErrorMessages` |
| `KSKRoll` | key algorithm reconcile in signing, the keystore's `ds` fill | `LoadRolloverZoneRow`, `kskAlgRollFromRow`, `LoadKskAlgRollState` |
| `NextKSKRoll` | the signature clamp | `tNextRoll` (`LoadRolloverZoneRow`, `RolloverKeyActiveAt`) |
| `OwnsDS` | delegation sync's DS comparison, the DS engine, the zone updater | the body of `rolloverOwnsDS` |
| `KSKBootstrapped` | `EnsureActiveDnssecKeys` | `RegisterBootstrapActiveKSK` |
| `ZSKActivatedTx` | `RolloverKey`, inside its transaction | `nextZskActiveSeqTx`, `setZskActiveSeqTx` |
| `ZoneLoaded` | a zone's first load | `EvaluateRolloverPolicyInvariants`, `ObserveParentDSTTL` |
| `KeyIndexes` | the DS target (`LoadDSTarget`), for its order and index range | the `RolloverKeyState` join in `loadTargetKSKsForRollover` |
| `CDSPublished` | the DS engine | `setPublishedCdsRange`, `clearPublishedCdsRange` |
| `ReleaseCDS` | the DS engine | `releaseRolloverCDS` |
| `DSSubmitted` | the DS delivery, UPDATE and API | `saveLastDSSubmittedRange`, `clearLastDSSubmittedRange` |
| `CDSNotified` | the DS delivery, NOTIFY | `setCdsPublication` |
| `ParentDsyncSeen` | the DS delivery | `setParentDsyncAdvertised` |

The request to release the lifecycle's CDS claim (`cleanupCdsAfterConfirm`,
`releaseRolloverCDSClaim`) is a request to the DS engine, so it lives beside
the DS engine; the work it asks for is the lifecycle's (`ReleaseCDS`).

## The DS target

The DS set the parent should hold is the DS side's to work out:
`LoadDSTarget` (`ds_target.go`) reads the keystore's `ds` column, which the
state machine that owns a zone writes at its transitions. It keeps what the
rollover's reader (`loadTargetKSKsForRollover`) did, except for an unset
`ds`:

- one key per KSK whose `ds` is 1;
- a KSK whose `ds` is unset is one nobody has decided yet. The rollover's
  reader left it out, but a push replaces the parent's whole DS set, so that
  could remove a DS nobody decided to remove. `LoadDSTarget` runs the fill
  once (`FillDsForZone`, which touches only unset rows) and reads again; a
  key still unset then makes it decline, and the caller tries again later.
  `DSIntentForZone` already declined; the fill first means a row written
  offline does not hold a rollover's push until the next restart;
- the old-algorithm head of an in-flight KSK algorithm roll is dropped, from
  `KSKRoll`, and the read fails closed when the rollover state cannot be read;
- the keys come in the lifecycle's order, and the range of their indexes
  (`KeyIndexes`) is the claim the DS engine records for a CDS it publishes,
  and the one CDS cleanup compares against.

`DSTarget.DSSet` and `DSTarget.CDSSet` derive the two RRsets from it; the
DS delivery and the DS engine take a `DSTarget` where they took the
rollover's snapshot.

The change-policy gates moved behind `PolicyChangeWait` as they were. One
thing an operator can see changed: on the config path an algorithm roll in
flight used to be logged at debug and is now logged at info, the way a KSK
rollover in flight always was ("not applying the config DNSSEC policy yet").

## Steps

1. **The slot and the interface**, inside the root package,
   no files moved. tdns's engine is registered as the default.
2. **Misfiled declarations go back to the root**: policy parsing
   (`FinishDnssecPolicy`, `parseExtendedDuration`, `StandbyCount`), signing's
   bookkeeping (`triggerResign`, `UpdateSigValidityFloor`,
   `UpsertZoneSigningMaxTTL`) and the CDS record helpers (`cdsTupleSetsEqual`,
   `currentCdsTuples`, `newCdsTuple`). The DS side works out its own DS set
   from the keystore's `ds` column (`LoadDSTarget`, above).
3. **The files move to `v2/keylifecycle/`.** The package imports the root;
   the root reaches it only through the registered interfaces. It registers
   its own rollover API routes.
4. **tdns-mp registers the package**, which it needs because it starts the key
   state worker itself.
