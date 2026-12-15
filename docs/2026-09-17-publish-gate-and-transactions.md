# One publish gate for every zone change, and transactions for changes that belong together

**Written 2026-09-17.** #653. **Status: r4.** r3 was merged with #695. r4 was
written before any code, which is why it revises the text in place and is not
an amendment, and it arrived together with step 1 of "Size and order of work"
(transactions and held creation). **Steps 1 to 3 are merged; step 4 is
implemented (tdns #888), and with it the design.** Step 1: 2026-09-21, tdns #700 →
368a28ce; Amendment 1 (tdns #711 → e635f202) and Amendment 2, at the end,
record what changed in it after the reviews. Step 2: 2026-09-29, tdns-mp #97 →
3e21fe8: the identity zone is created held and published once, the agent's and
the auditor's first hello waits for that publish, and the zone's parentsync
work starts after it. It was checked on a multi-host test deployment: seven
cold starts in all (the PR records the first five), all converged, each
identity one complete transfer at its secondary, none of #653's cached-denial
warnings. Step 3: 2026-10-01, tdns #884 → 89b078a6: every update asks the
gate, the waiters are the zone's, a refresh under a hold is refused, the hold's
age is capped, and the two items the step-1 reviews carried to it are in;
Amendment 3 records what it settled. Step 4: 2026-10-01, tdns #888: the signing
passes, the catalog and the batch API through the gate, the transaction log
with the hold and the gate's state, the operator's page
(`2026-10-01-publish-cadence-what-an-operator-sees.md`), and the item the
step-1 reviews carried to it; Amendment 4 records what it settled.
Updates §1.3 and §1.6 of `2026-07-02-DONE-zone-mutation-snapshot-correctness.md`
("the July design"), which stays as it is.

**Revisions.** r1: first draft. r2, after review: queries follow the snapshot and
not Ready, so rule 5 and "First publish" are rewritten around the two gates; the
gate is no longer called "§1.3 unchanged", because RFC 2136 loses its bypass;
signing is behind the gate from the start, the hold is enforced where every
publish passes, and a zone that signs gets a signed first snapshot or none; a
refresh that meets an open transaction is refused and retried; the waiter margin
has a number; an idle zone's publish stays in the caller; new sections on risks,
size and order of work, and what must not regress. **r1 was wrong about one
fact:** it said a wire DNS UPDATE does not wait for its change. It does, and so
do seven other senders, not three. "What NOERROR promises" is new because of it.
r3: that question is decided, option A for the first implementation. Nothing is
left open. r4, before any code, from the implementer's read of r3 against the
code. **r3 was wrong about three things:** a publish stopped by a hold is not
"marked queued", which would spin the publisher; the publish does not sign what
an update staged, so the first-snapshot rule is stated on its own and sits where
every publish passes, not in the commit; and held creation's commit goes through
the queue only for a creator that queues its changes. New in r4: a zone created
held is never a draft; where a commit publishes and how its `Resp` is answered;
what retries a first content that could not be signed; a known limit of steps 1
and 2; the "one serial" test is the producer's half; `CreateAutoZoneHeld`; where
the hold check sits. The decisions of r1 to r3 stand.

## What went wrong

A multi-provider agent publishes its identity zone one record at a time. Each
`Publish*RR` call is its own internal ZONE-UPDATE, and the update path publishes
after every update: seven updates, seven serials and seven NOTIFYs inside one
second. The zone's secondary transferred an intermediate serial, 22 of 26
records, and served it for about a second. A peer looked the identity up in that
second and got a signed NODATA for a record that arrived a moment later. Its
resolver cached the denial for the zone's negative TTL, one hour, and the peer
was never discovered.

The same zone is visible even earlier. `CreateAutoZone` installs the first
snapshot while the zone holds only SOA and NS, before signing is turned on, so
the zone answers NXDOMAIN, authoritatively, for everything it is about to
contain.

Publishing per change is also a cost. One publish is a serial bump, a signing
pass, an NSEC restitch, a whole-zone delta, a journal transaction, an IXFR link,
a snapshot copy that is O(names), and a NOTIFY to every downstream. A large zone
taking tens of thousands of single-record changes distributes tens of thousands
of IXFRs. One publish per ten seconds makes that about a hundred.

The July design already says changes are coalesced: §1.3 is "the publisher:
rate-limited, coalescing", and §1.6 says an accepted DNS UPDATE "is staged in
`workingSet` but NOT yet served until the next publish". The implementation
went another way. `2f666892` made the update path "publish synchronously on
commit", and `435db717` put the journal's durable-before-visible write, and its
error return, inside that synchronous publish. The coalescing publisher is
built and tested, and `parseconfig.go` is its only caller.

## Two gates, as the code has them

What is visible, and to whom, is decided in two places. The rules below lean on
both, so they are stated first.

- **Queries follow the snapshot.** `QueryResponder` answers from
  `publishedSnapshot()` and says SERVFAIL when there is none. It never reads
  `Ready`, and neither does `FindZone`. A zone with a snapshot is queryable,
  Ready or not.
- **Transfers and NOTIFY follow Ready**, and so does `GetOwner`
  (`ErrZoneNotReady`). For a zone that signs, Ready also wants a signed apex SOA
  (`snapshotContentIsServableLocked`).

So "not yet visible" means **no snapshot**. "Not Ready" only means no
downstreams.

## The rules

1. **Every change is staged, and only the zone's publisher publishes.** This
   holds for every zone this server originates content for, and every writer:
   DNS UPDATE, the management API, the internal publishers, CHILD-UPDATE, the
   signing passes, the catalog, and the exported staging surface tdns-mp uses.
2. **The gate's timing is the July design's §1.3.** A change to an idle zone
   publishes at once. Otherwise the publish happens at `lastPublish + cadence`,
   and everything staged until then goes out with it. `publish-cadence` is per
   zone, default 5 s. One publish is one serial, one journal delta, one IXFR
   link and one NOTIFY.
   **What changes is who goes through it.** §1.3 let an RFC 2136 update bypass
   the gate as urgent, and the implementation never coalesced updates at all.
   Here a DNS UPDATE, an API change and an internal publish all go through the
   gate. Whoever runs a dynamic zone sees, for the first time, a busy zone take
   up to one cadence to serve a change, and to answer the UPDATE that made it
   (see "What NOERROR promises").
3. **Changes that belong together are a transaction.** Grouping is declared by
   the writer, never inferred from timing.
4. **A zone's first content can be a transaction.** Such a zone has no snapshot
   until the commit, so a zone holding only SOA and NS is never visible.
5. **A zone that is not Ready is not rate-limited, unless a transaction holds
   it.** It has no downstreams, so there is no distribution to spare, and a
   partial state is a transaction's business, not the gate's. Without this rule
   a signed zone becomes Ready a cadence late at every start: the load publishes
   first, and the signing pass that makes the zone Ready would wait behind it.
   ("Never published" would be too narrow a test for that reason: the zone
   waiting for its signing pass has published once already.)

## Transactions

```
{start tx  <zone> <id> <flags>}
   … changes …
{commit tx <zone> <id>}
```

- **A transaction is a publish hold on one zone.** While a zone has an open
  transaction, nothing publishes it.
- **It is not isolation.** A zone has one working set. What other writers
  stage during the hold goes out with the commit.
- **Several may be open on one zone.** The zone publishes when the last one
  commits. A commit must not publish another transaction's half.
- **`urgent` is a flag on the start marker.** If any transaction of the hold
  carried it, the closing commit publishes at once. Without it the commit
  requests a publish through the gate: at once on an idle zone, otherwise at
  `lastPublish + cadence`. Wrapping every change in a transaction therefore
  does not bring the churn back. A zone that is not Ready is not rate-limited
  (rule 5), so the commit of a zone's first content publishes at once too; see
  "Where a commit publishes".
- **No rollback.** A writer that fails part way commits what it has, or lets
  the hold run out, and logs it. Rollback needs a per-zone log of what each
  transaction staged, because restoring the working set saved at the start
  would also drop what other writers staged. Deferred, possibly for good.
  `StageBatch` keeps its own unwind, which is safe because it runs under one
  hold of `zd.mu`. A failing action inside a multi-action update is skipped
  today and the rest applied; that does not change.
- **Internal writers only, one zone per transaction.** A DNS UPDATE message or
  an API call is already one `UpdateRequest`, staged as a unit. It publishes
  through the gate.
- **Durability follows.** The journal is written once per publish, so a
  transaction's changes are one journal delta. A crash cannot make half of
  them durable.

### The hold's limit

A commit marker can be lost: a full queue, a writer that failed, a bug.

- **A zone that has published before:** a transaction older than the limit is
  released with a WARN, and when that ends the hold, what is staged publishes
  through the gate. The zone's previous content was valid, and so is each
  change added to it. The limit is each transaction's own, counted from its
  start; a late commit for a released transaction finds nothing to commit.
- **A zone that has never published: fail closed.** Releasing the hold would
  publish exactly the partial zone rule 4 forbids. The transaction stays open,
  the zone stays unpublished, logs an ERROR, and carries the error in its
  status (`FirstPublishError`) until a commit arrives. Its creator is local
  start-up code; if that never commits, start-up failed.

The limit is a constant, 30 s. No knob until something needs one.

## First publish

A zone created inside a transaction is registered, so queued changes find it,
and has **no snapshot**. That, and not Ready, is what keeps it out of sight.

- A query into it is SERVFAIL. A resolver does not cache SERVFAIL as a denial,
  and it is what a secondary says for a zone it has configured and not loaded.
- A transfer is refused and nothing is notified: the zone is not Ready either.
- Changes stage as for any zone. `ensureWorkingSet` seeds the working set from
  `zd.Data` when there is no snapshot.
- **A zone created held is never a draft.** The exported staging surface
  (`StageRRset`, `StageDelete`, `StageOwnerDelete`, `StageBatch`) takes a zone
  with no snapshot for a draft, the scratch zone a pre-refresh callback gets:
  it writes `zd.Data` and publishes nothing, because the refresh that consumes
  the draft is the publish. A held zone has no snapshot either, and no refresh
  is coming. Once its working set is seeded, a write to `zd.Data` reaches
  nothing and is lost without a trace. So held creation sets a flag on the zone,
  and a zone that carries it stages into the working set, from creation on.
  The flag, and not "has an open hold": a first content that could not be signed
  (below) leaves the zone with no hold and no snapshot, and it is still not a
  draft.
- **The commit installs the first snapshot, and it is the complete zone.** Then
  Ready, then one NOTIFY (`markReadyIfServableLocked` notifies only when Ready
  flips). A secondary goes from SERVFAIL to the whole zone.

### The first snapshot of a zone that signs: signed or none

For a zone that signs its own content the first snapshot is the complete
*signed* zone. A publish does not make it so by itself. What a publish signs is
the apex SOA, the NSEC chain, the ZONEMD and a signing scope somebody staged
(`wsNeedsFullSign`, `wsSignOwners`), which today only a refresh does. A record
staged by an update is signed by the update's applier, and the identity zone is
signed today because its creator calls `SignZone`. A creator that did not, or
whose records were staged before its keys resolved, would get a signed SOA, a
signed chain and unsigned answers. And "cannot sign yet" today means "publish
unsigned and stay not Ready", which is queryable.

**The rule sits in `publishWorkingSetLocked` and is keyed on the zone, not on
the commit.** On a zone that was created held, has never published and signs
its own content, *whichever* publish would install the first snapshot

1. stages a full signing scope (`wsNeedsFullSign`, not forced: a working set
   that is signed already costs a walk), and
2. installs **nothing** when signing resolves to "not yet"
   (`resolveSigningMaterialLocked`: no policy bound, no key store, or keys held
   back by the key lifecycle hooks). The working set stays staged, the serial is
   restored, and no publish stays queued.

It cannot sit in the commit alone. After a commit that could not sign, the hold
is closed, and the next publisher to arrive would install the first snapshot:
an update's own publish, for one. With keys present by then it would install a
zone whose earlier records are unsigned; with none, the unsigned zone.

**What a commit that could not sign does.** It closes the hold: the transaction
is over, and nothing more is coming from its writer. It logs an ERROR, puts the
error in the zone's status, and answers its `Resp` with it. The zone has no
snapshot and answers SERVFAIL: fail closed, as for a commit that never came.

**What retries it.** Two events. No timer, and not the publisher's loop, which
the refusal clears on purpose, because a zone that cannot sign used to retry
hot.

- **The next signing pass.** `SignZone`, `ResignZone` and
  `RenewZoneSignatures` end in a publish. With the hold closed it reaches the
  rule above, and passes it once signing material exists. These passes are what
  runs when the missing thing arrives: a policy binding, the policy apply, the
  resigner.
- **The creator commits again.** `TX-COMMIT` (or `CommitTx`) with the
  creation's transaction, on a zone whose first content is committed and
  unsigned, is accepted and tries the publish again; its `Resp` carries the
  outcome. A creator that wants a schedule has one it controls. Once the zone
  has published, that transaction is gone for good.

**The refusal has its own error category, `FirstPublishError`, and it is not
`DnssecError`.**
`SignZone`, `ResignZone` and `RenewZoneSignatures` all refuse a zone that
carries `DnssecError`, and only the policy and rollover validation clear it: a
"not yet" that set it would switch its own retry off. The category gates
nothing, and the publish that succeeds clears it. A *real* signing failure (keys
that do not resolve for a reason other than "not yet", a signing error) keeps
today's behaviour, `DnssecError` included: that is a fault.

In #653 the intermediate serial was signed: the denial that did the damage
carried a valid RRSIG. A signing pass that published during the hold would
recreate exactly that, which is why the hold is enforced where every publish
passes (next section) and not in the publisher's loop alone.

### Held creation

`CreateAutoZone` gets a held form beside it, `CreateAutoZoneHeld`, which opens
the transaction before the zone is registered, skips `InstallInitialSnapshot`,
marks the zone as created held, and returns the zone and the transaction.
`CreateAutoZone` itself keeps its signature and its behaviour, so no caller
changes until it chooses to. tdns-mp's `SetupAgentAutoZone` then sets its
options (signing, notify targets, the transfer ACL), publishes its records and
commits.

**What must be inside the identity's hold:** everything discovery reads, which
is what `SetupAgentAutoZone` itself publishes (URI, address records, SVCB, JWK,
TLSA), and the DNSKEY RRset, which the signing path stages directly into the
working set when the zone first signs, at the commit's publish at the latest.
The SIG(0) KEY that delegation sync publishes from its own goroutine may arrive
after the commit and go out with the next publish; the zone is valid without it.

**To prove first, by test:** that `ApplyZoneUpdateToZoneData` behaves on a
zone that has never published. The pieces exist (drafts, a working set seeded
from `Data`, silent pre-Ready publishes); they have not been run together.

## Mechanism

**Markers.** Two new `UpdateRequest` commands, `TX-BEGIN` (`ZoneName`, `TxID`,
`TxFlags`) and `TX-COMMIT` (`ZoneName`, `TxID`). `UpdateQ` is one ordered
channel, buffered 50, with one consumer (`ZoneUpdaterEngine`), so a writer's
begin, changes and commit are applied in the order sent. An identity's begin,
seven or so updates and commit fit; a queue that is full is the hold's-limit
case. The commit's send blocks until accepted; the 5 s give-up the `ops_*`
publishers use is wrong for it. (The buffer is the daemon's: a key store made
by `NewKeyDB` alone has an unbuffered queue, so a test runs the engine or
buffers the queue as the daemon does.) `TX-BEGIN` is refused on a zone that may
not originate content: it has nothing of ours to group, and a hold would stop
its refresh publishes. A `TX-COMMIT` is never refused on those grounds; a hold
that got open must be closable.

**The commit travels the way the changes did.** A writer that queued any of its
changes queues its commit, or the commit overtakes them and publishes an empty
hold. The in-process pair, `BeginTx(flags) TxID` and `CommitTx(id)` on
`*ZoneData`, is for a writer that also stages in-process, `StageBatch`'s kind.
It is not a shortcut for a writer that queues. Held creation always opens its
transaction in-process, because the zone must be held before it is registered.
Its commit follows the same rule as any other: through the queue, behind the
creator's updates, for a creator that queues its changes (`SetupAgentAutoZone`);
in-process for a creator that stages in-process (`handleCatalogCreate`, whose
key store has no queue at all).

**The hold is enforced at the choke point.** Every publish of a working set
passes `publishWorkingSetLocked`. That is where an open transaction stops it:
the caller's changes stay staged, the hold records that a publish is wanted,
and the call returns. `SignZone`, `StageBatch`, the catalog and the rest call
`publishLocked` directly today, so a check in `runPublisher` alone would let
them through. No publisher installs a snapshot on a held zone.

- **A stopped publish changes nothing.** The check sits after the two early
  exits (no working set; a zone that is no longer live, which drops its working
  set held or not) and before the apex check and the serial bump. The serial,
  `lastPublish` and every `ws*` flag are as they were.
  `InstallInitialSnapshot`, the one way to a snapshot that is not a publish of
  a working set, refuses a held zone as well, and a zone created held that has
  no snapshot yet, whose hold may have closed on a first content that could not
  be signed: it would install the creation's SOA and NS.
- **"Wanted" is not `publishQueued`.** `runPublisher` republishes for as long
  as `publishQueued` is set and the cadence has run out, and a publish that a
  hold stopped would leave both true: a hot loop on `zd.mu`, the one
  `clearQueuedPublishAfterRefusalLocked` exists to stop. So the want is part of
  the hold state, `runPublisher` stands down on a held zone, and the commit
  that closes the hold wakes it.

**Hold state.** On `ZoneData`, under `zd.mu`: the open transactions with their
start times, whether any was urgent, whether a publish is wanted, and the
commits waiting for their outcome.

**Where a commit publishes.** The commit that closes the hold publishes **in
the caller** (the updater's goroutine, or `CommitTx`'s caller) when the zone is
not Ready (rule 5; a zone's first content always is) or when the hold was
urgent, and answers its `Resp` there, with the refusal if there was one.
Otherwise it asks the gate, and the publish happens in the publisher's
goroutine, where the commit's handler cannot see its outcome. So a commit's
`Resp` on that path is kept on the zone and answered by the publish that
carries it, or by the refusal that drops it. This is the gate's entry, below,
arrived at early, and that list of waiting commits is the seed of "Waiters"; in
the first step it holds commits only. A commit that leaves other transactions
open publishes nothing, and its `Resp` waits for the commit that closes the
hold. A hold that closes on a published zone with nothing staged publishes
nothing and spends no serial; on a zone that has never published, the zone as
it was created is its first content.

**The gate's entry.** One call replaces the direct `publishLocked` in every
writer. With no hold, on a zone that is idle or not Ready, it publishes **in
the caller, under the `zd.mu` the caller already holds**, exactly as today.
Otherwise it marks the publish queued and wakes `runPublisher`, which publishes
at `lastPublish + cadence`. Keeping the idle publish in the caller matters
twice: a waiter on an idle zone is answered at once, with the journal's error if
there is one, as today; and a test that applies one change and reads the zone
back does not start racing a goroutine.

**The update path.** `ApplyZoneUpdateToZoneData` and
`ApplyChildUpdateToZoneData` stage, mark the delta for the journal, and call the
gate. `wsPersistDelta` is assigned per update today; under coalescing it
accumulates (`||`), or a replayed update staged last would switch the journal
off for a publish that carries fresh changes. A hold is coalescing already, so
the plain assignment matters from the first step on. It is left alone until the
gate reaches updates all the same: replay runs at start, before anything can
open a transaction, the zones held before then have no journal, and the
assignment is on the path of every zone that opens no transaction.

**Waiters.** `UpdateRequest.Resp` promises an outcome "once the update has
been applied, persisted and published". Eight senders wait on it: the wire DNS
UPDATE responder (`answerAfterApply`, and the parent-first submitter), the
management API (`queueApiZoneUpdate`), the DSYNC API, the DS engine, the CSYNC
publisher, the scanner's child update and the signal republisher. Only the
`ops_*` publishers (URI, address, SVCB, JWK, TLSA, KEY) send and forget. The
promise stays. The waiters' channels are collected on the zone and answered by
the publish that carries their change, with its error when the journal write
refuses the publish. Every path that drops a working set answers them too:
four refusals inside `publishWorkingSetLocked`, the unsignable and
unrepairable-chain refusals, and a refresh. On an idle zone the publish is in
the caller, so the answer is as prompt as today. On a busy zone it takes up to
a cadence. Most waiters give up after `UpdateApplyTimeout`, 10 s; the DSYNC API
and the CSYNC publisher after 5 s, which *is* the default cadence. All of them
wait **the larger of `UpdateApplyTimeout` and twice the zone's cadence**: a wait
equal to the cadence loses the race. A commit marker may carry a `Resp` with
the same bound, so a writer can learn that its transaction is published.

**A known limit until the waiters are on the zone (steps 1 and 2).** An
update's applier publishes and the updater answers the update's `Resp` straight
after. Under a hold that publish installs nothing, so the waiter is told
"applied" when its change is staged, before anything serves it. The only holds
in those steps are start-up holds of well under a second on auto zones that
have never published, have no journal and are written by the send-and-forget
publishers. An identity zone does allow updates, though, so a wire UPDATE that
arrives inside its hold is answered NOERROR early. Step 3 closes it. Doing it
sooner would put step 3's plumbing on the updater's path for every zone.
**Closed in step 3 (Amendment 3).**

**Observability.** `pendingChanges()` and `tdns-cli debug zone-txlog` exist
for exactly this: what is staged and not yet served. They gain the open
transactions and their age.

## What NOERROR promises

RFC 2136 section 3.5 wants a change committed to nonvolatile storage before the
response is sent, and allows a server to store only the update records, provided
a restart folds them into the zone. tdns keeps that today by answering an UPDATE
only after the publish, because the journal is written by the publish. Under the
gate that has a price on a busy zone: the answer waits for the next publish, so
a client that sends one UPDATE, waits for the answer and sends the next runs at
**one update per cadence**. A UDP client also retransmits in the meantime
(`nsupdate` after 3 s), and the copy arrives while the first is staged.

| | NOERROR means | Cost |
|---|---|---|
| **A** | applied, durable and served, as today | Nothing new to build. A serial client is throttled to one update per cadence on a busy zone; parallel sessions and multi-record UPDATE messages are not. That throttle is the churn protection doing its work |
| **B** | applied and durable, served within a cadence | A stage-time journal of update records, replayed into the working set at start, beside the per-publish delta journal. About 250–350 lines and a second durability path to keep right. The answer is prompt again and nothing accepted is ever lost (R2 goes away) |
| **C** | accepted | What July's §1.6 implied. Breaks section 3.5. Not proposed |

**Decided (2026-09-17): A for the first implementation.** It is correct, it is
what the code promises today, and `UpdateApplyTimeout` already covers twice the
default cadence. B is the follow-up if a bulk dynamic-update load turns up; the
design leaves room for it, since it changes when a waiter is answered and
nothing about the gate or the transactions.

## Every publisher

Names as of `8db21168`.

| Where | Today | Under this design |
|---|---|---|
| `ApplyZoneUpdateToZoneData` (ZONE-UPDATE: DNS UPDATE, API, internal publishers) | publishes per update | stage, ask the gate |
| `ApplyChildUpdateToZoneData` (CHILD-UPDATE) | publishes per update | stage, ask the gate |
| `StageBatch`, and `StageRRset`/`StageDelete`/`StageOwnerDelete` + `Publish` (tdns-mp's combiner) | publishes per call, returns the new serial | stage as a unit, ask the gate. A new serial only when the publish happened in the caller; tdns-mp only logs it |
| `ResignZone`, `SignZone`, `StripZoneRRSIGs`, `RenewZoneSignatures` | one publish per pass | stage, ask the gate, from the start. Immediate on a zone that is not Ready (rule 5); stopped by a hold like everything else |
| `regenerateCatalogZone` | publishes per member change | stage, ask the gate |
| `BumpSerial` / `BumpSerialOnly` (operator) | publishes | stays immediate: an explicit operator action. `Publish` stops being the same call |
| `requestPublish(false)` from `parseconfig.go` | the gate | unchanged |
| `initialLoadZone`, `applyRefreshReplacementLocked`, `applyOutboundSerialAfterRefresh`, `RepopulateDynamicRRs` | publish a load or refresh | unchanged in timing: the content and serial are a file's or an upstream's. See the next section for what they do about staged work |
| `ReplayPersistedDeltas` | publishes at start | unchanged: before anything can open a transaction |
| `commitTransportSignalLocked` | republishes, no serial change | unchanged, and like every publisher it installs nothing on a held zone |
| `handleCatalogCreate` | `CreateAutoZone`, then stages the version record and republishes: the catalog is visible as SOA and NS first | create held, stage in-process, commit in-process (`CommitTx`). A catalog does not sign. The commit bumps the template's serial once, on a zone nothing has seen |

`requestPublish(true)` goes to `publishSync` today. After this, the only
sources of an immediate publish of a Ready zone that is not idle are an urgent
transaction and the operator's bump. No automated path sets `urgent` without a
stated reason.

## A refresh must not drop what is staged

`applyRefreshReplacementLocked` replaces the working set wholesale
(`zd.workingSet = snapshotMapFromData(new_zd.Data)`). Today a staged change
waits for microseconds, so nothing is there to lose. Under the gate a change can
wait a cadence, and a refresh or reload arriving in that window would drop it
without a trace, waiters included.

- **No transaction open:** the refresh publishes what is staged first, then
  replaces.
- **A transaction open: the refresh is refused and retried.** Waiting would tie
  an inbound transfer to a local writer's hold. A hold on a published zone ends
  within its limit, so the refresh is late by that much at most, and a zone that
  has never published has nothing to refresh.

tdns-mp's combiner is already safe: its contributions are re-staged onto every
refresh by the pre-refresh callbacks.

## tdns-mp

- `SetupAgentAutoZone`, the only `CreateAutoZone` caller in tdns-mp, creates
  the identity zone held, publishes its records and commits. Every role that
  sets its identity up through it is covered.
- The combiner's `StageBatch` logs `NewSerial != OldSerial`; that line changes.
- With a `Resp` on its commit, an agent can hold its first hello until its
  identity is published. Today the hello leaves in the second the publishing
  starts, which is what sends the peer's lookup into the window.
- **tdns-mp must use the transaction before it re-pins onto a tdns where
  updates go through the gate.** Without one, the gate would publish the
  identity's first record at once and the rest a cadence later: the partial
  zone of #653, served for five seconds instead of one.

## Risks

| | Risk | How bad | What holds it |
|---|---|---|---|
| R1 | **A busy zone serves a change up to a cadence late**, and answers the UPDATE or API call that made it as late. A script that fires a second change and reads the zone at once, without waiting for the answer, reads the old data | Certain to be noticed; harmless to data | An idle zone publishes in the caller, so a single change behaves as today. Every external channel is a waiter already, so a client that waits for its answer never reads stale data. `publish-cadence` per zone. The guide says so |
| R2 | **A crash loses what was staged and not yet published.** Under option A that is never something a client was told had succeeded: every external channel is answered after the publish. What can be lost is the `ops_*` publishers' fire-and-forget records, which their owners rebuild at start | Low under A | Option A itself. Option B removes it altogether |
| R10 | **A serial DNS UPDATE client runs at one update per cadence** on a busy zone, and a UDP client retransmits while its first copy is staged; a retransmitted update with a prerequisite can fail where the first succeeded | Medium for bulk loaders, none for the occasional update | Multi-record UPDATE messages and parallel sessions are not throttled. Option B if it matters. The duplicate is an old problem made a little more likely; RFC 2136 updates are idempotent apart from prerequisites |
| R3 | **A refresh drops staged changes** if "publish staged first" is wrong or missed on one path (refresh, reload, first load, dynamic-RR repopulation) | High: silent data loss, and a waiter never answered | A test per path. Every working-set drop answers its waiters, so a miss is an error somebody sees |
| R4 | **A zone stuck unpublished.** Fail closed means a creator that never commits leaves its zone at SERVFAIL for good: for an agent, an identity that never appears. The same for a first content that cannot be signed and whose signing material never arrives | High for that daemon, and loud | ERROR log, the zone's status, a commit send that blocks, the commit's `Resp`. It fails at start, in front of whoever started it. An unsigned first content is retried by the next signing pass and by a repeated commit, and its error category does not stop either |
| R5 | **The test suite assumes a synchronous publish.** About 130 call sites in 40 test files apply an update, stage a batch or sign, and read the zone back (`ApplyZoneUpdateToZoneData` 35, `SignZone` 57, `Publish` 13, `StageBatch` 8, …) | Certain; a cost, not a hazard | The idle publish stays in the caller, which covers a test that makes one change. A test that makes several in a row sets the zone's cadence to zero; one package-level default in `TestMain` does it for all of them |
| R6 | **Locking.** A deferred publish runs in the publisher's goroutine: signing, the journal write and the waiters' answers all under `zd.mu` there. This tree has deadlocked before on paths that re-enter zone locking from a publish (`PublishDnskeyRRs`) | Medium | The deferred publish is the code `runPublisher` runs today for `parseconfig.go`. Waiters are answered with the non-blocking send `respond` already uses. `-race` on every step |
| R7 | **A signing pass no longer means "published" when it returns**, on a Ready zone that is busy. A caller that reads the snapshot straight after `SignZone` sees the previous one | Low to medium; needs a read of each caller | Not Ready and idle zones publish in the caller, which is every start-up and first-sign path. The rollover and resign callers are the ones to read |
| R8 | **tdns-mp re-pins onto the gate without the transaction** (see above) | High, and easy to do by accident | Order of work below: the transaction ships first, and tdns-mp adopts it before the gate reaches updates |
| R9 | One delta per publish is larger than one per change. The IXFR chain holds fewer, bigger links | Low | `ixfr-chain-max-records` already bounds it, with AXFR as the fallback |

## Size and order of work

Rough, from reading the code; not from a prototype. Non-test lines added or
changed.

| Piece | tdns `v2` | tests |
|---|---|---|
| Markers, `UpdateRequest` fields, the two `ZoneUpdater` cases | 80 | 100 |
| Hold state, `BeginTx`/`CommitTx`, the check in `publishWorkingSetLocked`, the limit, fail closed and its status | 180 | 300 |
| Held `CreateAutoZone`, a signed first snapshot or none, `handleCatalogCreate` | 110 | 250 |
| The gate's entry; the update and CHILD-UPDATE paths; `wsPersistDelta` | 90 | 200 |
| Waiters: collected on the zone, answered at the publish and at every drop site; one bound for all eight senders | 170 | 250 |
| Refresh: publish staged first, refuse and retry | 90 | 200 |
| `StageBatch`/`Publish`/`BumpSerial` apart; the catalog; four signing passes | 90 | 150 |
| `pendingChanges`, the API struct, `debug zone-txlog` | 70 | 50 |
| Guide: `publish-cadence` now governs updates; what an operator sees | 40 (docs) | |
| Existing tests adapted (R5) | | 100–300 |
| **tdns** | **about 850–1000** (option B: 250–350 more) | **about 1600–1900** |
| tdns-mp: `SetupAgentAutoZone` held and committed, the hello on the commit's `Resp`, the combiner's log line | 100–150 | 150–250 |

In four steps, each a PR that is green on its own:

1. **Transactions and held creation** (rows 1–3). Nothing changes for a zone
   that opens no transaction, so the blast radius is the zones that opt in.
   This is the half that closes #653. It brings one piece of row 5 with it, the
   list of commits waiting for their publish, and leaves one known limit for
   step 3 (an update's `Resp` under a hold; see "Waiters").
2. **tdns-mp adopts it** and re-pins. #653 can be verified on a fleet here.
3. **The gate for every update** (rows 4–6): the churn half, and the one with
   R1, R2, R3 and R5 in it. The hold is already enforced at the choke point by
   step 1, so a signing pass cannot publish through a hold even before step 4.
4. **The remaining publishers behind the gate** (row 7), observability, guide.

**Carried into later steps** from the reviews of step 1:

- **Step 2:** a creator configures its zone (`Notify`, `Downstreams`,
  `Options`) after held creation has registered it, as `SetupAgentAutoZone`
  does today, and the transfer path reads `Downstreams` without the zone's
  lock. A secondary that asks for a transfer during the set-up races that
  write. Either held creation takes a set-up callback that runs before the
  zone is registered, or the creator gets setters that lock.
- **Step 3:** `wsPersistErr` on the gate's path. A commit that publishes in the
  caller clears it after its own publish. A publish in `runPublisher` does not,
  so a refused journal write there is later read by an update's applier whose
  own publish succeeded, and reported as "not applied". Latent while the only
  holders have no journal; step 3 makes the gate's path the normal one. Clear
  it in `runPublisher` once the waiters have it. **Done in step 3 (Amendment
  3).**
- **Step 3:** the hold's limit is per transaction, so a writer that opens its
  next transaction before its last is released keeps a published zone held
  without end. Internal writers only, so a bug and not an attack. A cap on the
  hold's age, from its first begin, closes it. **Done in step 3 (Amendment 3).**
- **Step 4:** the operator's `BumpSerial` and `Publish` on a held zone return
  success with the serial unchanged and nothing that says why. The
  `BumperResponse` should say the zone is held. **Done in step 4 (Amendment
  4).**

Signing is "behind the gate from the start" in the sense that matters for
correctness from step 1: no pass publishes a held zone. Step 4 adds the rate
limit, which is the smaller matter of a pass and an update sharing a serial.

## Must not regress

- The journal is durable before visible; a refused persist drops the working
  set, restores the serial, and answers waiters with the error.
- `StageBatch` unwinds a failed callback without dropping other writers' staged
  work.
- `commitTransportSignalLocked` republishes without a serial bump.
- The operator's `BumpSerial` / `BumpSerialOnly` is immediate.
- A wire DNS UPDATE is answered NOERROR only once its change is durable (RFC
  2136 section 3.5), and SERVFAIL when that cannot be established in time.
- No snapshot means SERVFAIL; Ready gates transfers and NOTIFY.
- The combiner's contributions are re-staged on every refresh.
- `parseconfig.go`'s publish uses the gate.
- A signing zone's first Ready snapshot has a signed apex SOA.
- Wrapping every change in its own transaction does not bring per-record
  publishing back: without `urgent`, a commit asks the gate.

## Not in this design

- **The identity zone's negative TTL**: #697, merged (the SOA minimum, 3600 to
  60 s), and #699 for the two places that still make it an hour.
- **tdns-mp#84**: an inbound hello promotes a mechanism that has no address,
  and the peer is never discovered again.
- **#698**: `ImrQuery` answers a cached denial with the proof SOA as the answer
  RRset.
- **A zone that signs can hold an unsigned snapshot before it is Ready today**,
  and queries follow the snapshot. Read, not tested. This design closes it for
  a zone created held and leaves the load path as it is.

## Tests

- **One serial.** A secondary of a zone created held sees SERVFAIL, then one
  transfer of the complete zone. This is the producer's half of #653. The
  harness that reproduced #653 is the resolver's half (a double of the
  secondary, serving SERVFAIL, an intermediate serial and the full zone to a
  resolver) and drives no producer, so it is a model for the double and not the
  test. The producer is `SetupAgentAutoZone`-shaped and goes through the real
  joins: held creation, the signing and notify options, `SignZone`, the
  `Publish*RR` calls through a real `UpdateQ` with `ZoneUpdaterEngine` running,
  and `TX-COMMIT` through the same queue. tdns cannot import tdns-mp, so the
  producer is the test's own here, and step 2 runs the same test against the
  real one. The observer is a secondary double that records every serial it can
  transfer. Before the change it sees the zone as SOA and NS and then a serial
  per record; after, SERVFAIL and then one serial, complete and signed.
- **Signed or nothing.** On a held zone that signs, a signing pass during the
  hold installs no snapshot; the commit's snapshot is signed, records staged
  before the keys resolved included; a commit that cannot sign installs nothing,
  reports it on its `Resp` and in the zone's status, and the zone stays
  SERVFAIL. After such a commit, an update's own publish installs nothing
  either. A signing pass once the policy is bound installs one signed snapshot,
  flips Ready and sends one NOTIFY; so does a repeated commit. The refusal does
  not set `DnssecError` and does not spin the publisher.
- **Not a draft.** A change staged in-process (`StageRRset`, `StageBatch`) on a
  zone created held is in the first snapshot: staged before the working set is
  seeded, after it, and after a commit that could not sign.
- **Coalescing.** A burst of N updates to a Ready zone is one publish when
  idle plus at most one per cadence; an urgent transaction publishes at once; a
  plain one on a busy zone waits for the gate.
- **The hold.** Two transactions: nothing publishes until the second commits.
  Another writer's change staged during the hold goes out with the commit. A
  direct `publishLocked` caller does not get through it, and the publish a hold
  stopped leaves the serial, `lastPublish` and the `ws*` flags as they were.
  The publisher does not spin on a held zone. A commit's `Resp` is answered in
  the caller for a first content and for an urgent hold, and by the gate's
  publish otherwise. A zone that opens no transaction publishes as before.
- **The limit.** A lost commit on a published zone releases with a WARN. On a
  never-published zone it does not, and the zone reports the error.
- **Waiters.** Answered by the publish that carries their change; answered
  with the error when the journal refuses it; answered when a working set is
  dropped; answered at once on an idle zone.
- **Refresh.** A change staged before a refresh is served after it. A refresh
  that meets an open transaction is refused, and succeeds after the commit.
- **Journal.** A transaction is one delta; `wsPersistDelta` survives a replayed
  update staged after a fresh one.

## Amendment 1 (2026-09-21): the in-process begin refuses what the queued one refuses

"Transactions" says that `TX-BEGIN` is refused on a zone that may not originate
content, and names the in-process pair `BeginTx(flags) TxID` and
`CommitTx(id)`. As merged with step 1, `BeginTx` did not make that check, so a
mistaken in-process call on a secondary would hold its refresh publishes until
the hold's limit released them (the external review of #700, C2). `BeginTx` is
now `BeginTx(flags) (TxID, error)` and refuses such a zone as the queued marker
does; no transaction is opened. `CommitTx` is still never refused on those
grounds. Held creation opens its transaction below `BeginTx` and is unchanged.

## Amendment 2 (2026-09-21): step 1's review follow-ups

The findings of the reviews of #700 that neither #700 nor Amendment 1 took up.
No caller in tdns reaches any of them today.

- **`InstallInitialSnapshot` refuses any zone created held,** not only one that
  has no snapshot yet ("A stopped publish changes nothing"). Such a zone's
  `Data` is its creation template, SOA and NS; its content lives in its working
  set and its snapshots. Before the first snapshot, installing from `Data`
  would be the partial zone the transaction hides. After it, it would put the
  template back over the zone's content.
- **Nothing records that a publish is wanted.** "The hold is enforced at the
  choke point", "'Wanted' is not `publishQueued`" and "Hold state" describe a
  want kept in the hold state. As merged it was written and never read, because
  the commit that closes the hold publishes whatever is staged, and it is gone.
  What that bullet is for stays: a stopped publish clears `publishQueued`, and
  `runPublisher` stands down. The hold state counts the publishes it stopped.
- **A commit that was not published is told only of an error its own publish
  recorded.** The zone's reported error was the fallback reason, and it could
  be older than the commit and unrelated to it.
- **`handleCatalogCreate` builds its version record before it creates the
  zone,** so the one exit between the held creation and the commit is the
  commit's own, which cleans up. Before, a failure there would have left a
  registered zone holding a transaction nobody commits.

## Amendment 3 (2026-10-01): what step 3 settled

Step 3 (tdns #884) put every update behind the gate, moved the waiters onto
the zone, and took the refresh rule, the hold's age cap and the two items the
step-1 reviews carried to it. What it decided beyond, or differently from, the
text:

- **A replay publishes in the caller.** "An idle zone's publish stays in the
  caller" is the text's rule. A replay, the journal's at start-up and a
  merge's, publishes in the caller even on a busy zone: it is not churn, and
  what runs after it reads the zone back. Everything else staged on a busy zone
  waits for the gate, which publishes it at `lastPublish` + cadence, in one
  serial with one NOTIFY.
- **The post-publish actions follow the publish.** The zone updater's engine
  wrote the API-managed primary's zone file and queued the delegation sync,
  the CSYNC and the operator's signal edit straight after its apply. Under a
  deferred publish they would have run ahead of what is served. They now wait
  on the zone and run in the publisher's goroutine once the publish that
  carries the change has installed its snapshot, outside the zone's lock; a
  refused publish drops them with the change.
- **The updater answers only what it published in its own call.** A deferred
  publish, or one a hold stopped, leaves the `Resp` with the zone, which
  answers it from the carrying publish or from the refusal that drops the
  working set. The direct delegation backend reports a deferred child update
  to the engine the same way. The known limit of steps 1 and 2 ("Waiters") is
  closed.
- **Existing tests (R5).** The package's tests read a zone back after one
  change as if every publish were synchronous. Rather than adapting each, the
  package's `TestMain` sets the default cadence to zero, so no zone is busy
  there and the gate publishes in the caller; the gate's own tests set a
  cadence on their zones.
- **A refresh under a hold is refused with `ErrRefreshHeld`** before it touches
  the working set, as "A refresh must not drop what is staged" says. The retry
  is a short fixed wait, 5 s, not the SOA retry: the hold ends within its
  limit, and the SOA retry can be hours. The refusal sets no `RefreshError`,
  restores the zone's status, is not charged to the refresh counter, and is
  logged at Info. This replaces what #747 did for the case (the transfer
  staged under the hold, and the update refused instead; its test is removed)
  and settles both halves of #749: the transaction's change is kept and
  journalled, the transfer is not. The overlay design
  (`2026-09-24-journal-overlay-on-transfer.md`, §11, "A replacement is never
  journalled as a local change") said a zone-updater change is refused while a
  staged replacement cannot be published "including while a transaction holds
  the zone"; under a hold there is no staged replacement any more.
- **The hold's age cap is twice the hold's limit** (60 s with the default
  30 s), from the hold's first begin. On a published zone the cap releases
  every open transaction with a WARN, and what is staged publishes through the
  gate; on a zone that has never published it fails closed as the limit does,
  with `FirstPublishError`, and the commit still installs the first snapshot.
- **`wsPersistErr` is cleared by `runPublisher`** after its publish, once the
  waiters have it; and `wsPersistDelta` accumulates under coalescing, so a
  replayed update staged after a fresh change does not switch the journal off
  for the publish that carries both.
- **The one bound** is `max(UpdateApplyTimeout, 2 × cadence)` at every sender
  that waits on a `Resp`, as "Waiters" says; the scanner and the signal
  republisher keep their own base timeouts under the same `max`.
- **Not in step 3:** the open transactions and their age in `pendingChanges()`
  and `debug zone-txlog`, and the guide; both are step 4's, with the rest of
  observability.

What the reviews of the step-3 PR changed (tdns #884, before its merge):

- **The follow-up of a deferred update is registered with the stage,** under
  the lock the stage ran under, by `stageAndPublishLocked`. Registered in a
  second lock section, as first written, the gate's publisher could publish
  between the two and the follow-up would attach to a later publish, be
  dropped with a refusal, or never run.
- **The resolver's view of a changed delegation is dropped after the publish**
  that carries the change (#694), by the zone, on both update paths. Dropped at
  the stage, a lookup in the window before a deferred publish re-cached the old
  delegation for its TTL.
- **A refresh does not take a change the zone could not publish.** A local
  change refused at its publish and kept staged for a later pass (unsignable
  yet, chain not repairable) was overwritten by the replacement, without a
  trace. The refresh is refused (`ErrRefreshStaged`) and retried after the same
  short wait as under a hold; not at first load, where the transfer is the
  zone's first content.
- **The management API** was the eighth sender and waited `UpdateApplyTimeout`
  alone; it waits the one bound.

## Amendment 4 (2026-10-01): what step 4 settled

Step 4 (tdns #888) put the remaining publishers behind the gate, added the
transactions and the gate's state to what an operator can see, and wrote the
operator's page (`2026-10-01-publish-cadence-what-an-operator-sees.md`). With it
the design is implemented. What it decided beyond, or differently from, the
text:

- **Nothing waits on a signing pass.** The passes ask the gate and return; their
  callers (the resigner, the API's sign-zone and resign-zone, the key-state
  worker, the keystore and the rollovers that strip signatures) only log or
  check the error, and none reads the zone back right after. The renewal pass
  itself does, after its publish, to check what the publish owns and to
  schedule the next pass; when the publish is the gate's it does neither, and
  leaves the schedule unknown for the pass that follows the publish (the
  external review's C1). A pass on a busy
  zone goes out with the next publish, sharing its serial with whatever an
  update staged: the rate limit the text left to this step. Rule 5 holds: the
  first signing of a zone that signs finds no snapshot and publishes at once.
- **The catalog's zone file and dynamic config follow the publish** that carries
  a member change, registered with the stage under the zone's lock when the
  publish is the gate's, as the engine's file write does since step 3.
- **`StageBatch` reports a new serial only when its publish ran in the caller.**
  tdns-mp's combiner already read it that way (step 2's log line).
- **`Publish` is not `BumpSerial`.** `Publish` asks the gate for what is staged
  and bumps nothing of its own; with nothing staged there is nothing to
  publish; on a held zone it is stopped, which the hold counts, and the response
  says held. `BumpSerial` stays the operator's immediate publish; on a held zone
  its response says the zone is held instead of success with the serial
  unchanged (the item the step-1 reviews carried here), and the API passes that
  message on.
- **The package's default cadence is an exported variable**
  (`DefaultPublishCadence`), so a test package that reads a zone back right
  after a change can zero it, as this package's `TestMain` does; tdns-mp's
  tests need that on the re-pin. A per-zone `publish-cadence: 0` keeps its
  meaning, unset.
- **Observability.** `pendingChanges()`, the API's `zone-txlog` view and
  `tdns-cli <role> debug zone-txlog` show, besides the owners a pending publish
  changes: when a queued publish is due and the cadence; the senders waiting for
  it and the follow-ups it will run; whether the zone is held and since when,
  the cap and the publishes the hold stopped; each open transaction with its
  start, age and limit, overdue when the cap ran out on a never-published zone.
  A held zone with nothing staged shows its hold.
- **Not done, recorded:** tdns-mp's own automated `BumpSerialOnly` calls use the
  operator's immediate path from a program (four sites in the combiner); left as
  they are, to revisit if the fleet shows them as churn. The resigner's own
  scheduling is unchanged.

## Amendment 5 (2026-10-04): the gate's result, and the serial-less publishers

Two findings of the external final review of the merged design (tdns main
1e5ce607, v0.9-rc8), implemented in the follow-up PR. Neither changes a rule
above; both close a gap between what a rule promises and what the code
reported.

- **The gate's result is decided by the snapshot, not by the publish having
  run.** `publishOrQueueLocked` reported "published in the caller" whenever it
  ran the publish there, including when the publish was refused before the
  journal (a zone that cannot sign the change, an NSEC chain that cannot be
  repaired, a held zone's unsigned first content, an apex-less working set).
  The update applier read only the journal's error after that and reported the
  update as applied: NOERROR for a change neither served nor written, and the
  follow-ups (the resolver's delegation cache dropped, the file written) run
  for it. The deferred path answered its waiter with the zone's error, but
  dropped the follow-ups unconditionally, which is right only for a refusal
  that drops the working set. Now the gate reports one of four outcomes:
  published here, refused here, queued, held. A refusal in the caller is
  answered with the zone's error, exactly as the deferred path answers its
  waiter (`publishRefusalErrorLocked`, shared); the follow-ups stay registered
  when the refusal keeps the change staged (unsignable, unrepairable, unsigned
  first content), so the publish that later carries the change runs them, and
  go with a change the refusal dropped (the journal, a zone no longer live).
  `StageBatch` and `Publish` put a refusal in `Msg` with the serial unchanged;
  the renewal pass treats a refusal as it treats a queued publish (schedule
  unknown); the catalog persists its file and config only on a publish that
  installed a snapshot, else with the carrying publish. "What NOERROR
  promises" now holds on the caller's path as it did on the deferred one.
- **A serial-less publisher stays serial-less only on a bare working set.**
  The transport-signal pass at start-up and the dynamic-RR repopulation
  publish without a serial bump on purpose: derived state, recomputed at every
  start, and a bump for it would make every restart a transfer. That was safe
  while a working set never sat on another writer's change; under the gate it
  can, for up to a cadence, and the start-up pass runs inside the cadence of
  every zone's first load. A serial-less publish then installed the queued
  change at the served serial: refused by the journal and dropped (a waiter
  told, a fire-and-forget change lost), or installed where no secondary
  transfers it. Now both publishers note whether the working set existed
  before they seeded it. Bare, they publish serial-less as before. Not bare,
  they stage their records and ask the gate: the signal or the repopulated
  RRsets ride with the carrying publish, at that publish's serial. The
  refresh's own serial-less publish (a wholesale replacement at the upstream's
  serial) is unchanged: it is the designed one.
- Tests: an update refused in the caller is answered with the error, runs no
  follow-up, and the publish that later carries the kept change runs it; the
  same on the deferred path; a refused batch and a refused `Publish` say so;
  a signal commit and a repopulation over a queued change ride the gate and
  the change gets its own serial; on a bare working set the signal commit
  stays serial-less.
