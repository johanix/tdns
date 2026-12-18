# The key lifecycle as a package of its own

**Date:** 2026-12-12. **Issue:** #1324. **Status:** step 3 of 4.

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
`apihandler_rollover.go`, with `key_lifecycle_tdns.go`, its side of the
interface. Since step 3 they are in `v2/keylifecycle/`.

## Two slots

`key_lifecycle_owner.go` holds two registrations:

| Slot | Interface | Who | What tdns asks it |
|---|---|---|---|
| claiming owner | `KeyLifecycleOwner` | tdns-mp | whether it owns a zone, its replacement for a refused verb, the DS a zone of its should have |
| default lifecycle | `KeyLifecycle` | tdns's own engine | everything below, for every zone the owner does not claim |

The ownership guards (`ZoneOwned`, `zoneOwnedIn`, `ZoneOwnedByName`,
`OwnedRefusal`) ask the claiming owner only. An owner need not implement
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

The request to release the lifecycle's CDS claim (`CleanupCdsAfterConfirm`,
`ReleaseRolloverCDSClaim`) is a request to the DS engine, so it lives beside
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

## The package

`v2/keylifecycle` imports the root package; the root does not import it and
reaches it only through `KeyLifecycle`. An application that signs calls
`keylifecycle.Register()` before `MainInit`, as `tdns-auth` and `tdns-signer`
do. Register:

- installs the package as the default lifecycle (`RegisterKeyLifecycle`);
- gives the six `/api/v1/rollover/*` routes their roles
  (`RegisterApiRouteRoles`): status and when read-only, asap, cancel, reset
  and unstick read-write, as they were in the root's table;
- adds the routes themselves (`RegisterAPIRoute`), which `SetupAPIRouter`
  applies. As before, only the auth daemon hosts them.

With nothing registered, the root asks a lifecycle that does nothing
(`noKeyLifecycle`): no rollover is in progress, none is due, no key has an
index, and what the DS side reports is dropped. `StartAuth` refuses to start
that way, since an auth server whose keys never move is a misconfiguration,
not a mode.

The package has its own loggers, under the same subsystem names (`signer`,
`rollover`, `api`, `dns`), so the log levels set for those apply to it as
before.

What the package uses from the root was exported for it, in two commits
ahead of the move: the root's functions, constants and fields the lifecycle
called, and the internals of the test helpers it shares with the root's
tests. The root's names it already had wrappers for (`TriggerResign`,
`ZoneData.UnpublishCDSAndWait`, `InsertKeyRowTx`) are used as they are.

### Tests

The lifecycle's tests moved with it, as internal tests of the package. Test
helpers that the root's tests use too are copied into
`keylifecycle/helpers_test.go`; the key fixtures moved to
`keylifecycle/testdata/keyfixtures`. The package's `TestMain` registers it as
the lifecycle, so the signing, keystore and DS paths its tests drive reach
it.

The root's tests cannot link the package (it imports the root), so they see a
double of it (`key_lifecycle_double_test.go`): it records what the root
reports to the lifecycle, answers `OwnsDS` for a zone a test hands it, reads
key indexes from `RolloverKeyState`, and can be told to fail a read of the
rollover state or a CDS claim. Tests that checked the root and the lifecycle
in one go are split: the root's half checks what the root asks and reports,
the package's half what the lifecycle does with it (the CDS cleanup:
`TestRolloverCleanupWithdrawsItsCDSAndClearsTheClaim`).

The source scans in the root's tests (state writes outside the one write
function, key writers outside the ownership guards, two-look option reads,
`Zones.Set` without hooks, viper reads of the delegationsync block) read the
package's files too (`sourceFiles`).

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
   its own rollover API routes (above).
4. **tdns-mp registers the package**, which it needs because it starts the key
   state worker itself.
