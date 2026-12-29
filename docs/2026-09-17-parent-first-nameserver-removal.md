# Removing a nameserver: the parent first

**Written 2026-09-17.** #665, fix 2. Branch `fix/665-parent-first-removal`,
stacked on fix 1 (`fix/665-correct-parent-transaction`), which makes both
senders build a correct transaction for a withdrawal.

## The rule

Adding and removing delegation data go in opposite orders:

- **Add**: make the change in the zone first, then update the parent. The
  parent checks that the child already serves what it is asked to publish.
- **Remove**: update the parent first, then the zone. The parent must never
  refer resolvers to a nameserver the child has stopped listing.

Until now tdns-auth did everything zone-first and built the parent's
transaction from the zone afterwards. For a removal that is the wrong order
however the transaction is built.

## Scope

- **Removals of an NS record from the apex NS RRset.** Additions, and glue
  changes for nameservers that stay, keep the zone-first order.
- **A zone's own tdns-auth** (`parentsync`, not `parentsync-proxy`). A proxy
  learns of a change by transfer, after it is public, so it cannot go first.
  Fix 1 is all it gets: a correct transaction, and success or failure logged
  with the payload.
- **Both update channels**: the management API (the CLI) and DNS UPDATE.
- DS is out of scope. The parent-first transaction says nothing about it, and
  a DNSKEY change in the same update is synced as before.

## Child: three steps

`applyParentFirst` (`v2/delegation_parent_first.go`):

1. **Here first:** what the update adds to the delegation (new NS, their
   glue), and glue changes for nameservers that stay. These are zone-first
   changes, and the parent checks that the child serves them.
2. **The parent:** the delegation as it will be after the update, over a
   scheme whose answer is a verdict: UPDATE (rcode) or API (status plus
   read-back). NOTIFY is dropped from the plan, because the parent acts on it
   later by reading what the child serves. A parent offering only NOTIFY
   cannot take a parent-first removal.
3. **Here:** the update exactly as sent.

On refusal, step 1 is undone. Step 1 only adds records that the final state
contains and removes records it does not, so applying the original update in
step 3 on top of step 1 reaches the same end state, and undoing step 1 is
exact.

The transaction comes from `planDelegationChange`. It applies the update to
the current NS and glue RRsets with `rrsetAfterActions`, the RFC 2136
semantics the parent's own coherence check uses, rather than from the
update-path delta producer. That producer does not handle `delrrset` or
`delname` at a glue owner.

- **Confirmed:** step 3 runs with `ParentSyncDone`, so the ZoneUpdater queues
  no zone-first sync to resend it.
- **Not confirmed:** nothing is applied.
  - API: an error naming the parent's reason and `--force`.
  - DNS UPDATE: REFUSED with the reason in `EDEZoneUpdateNotApplied`. It has
    no override.
- **`--force` (API only):** step 3 runs without `ParentSyncDone`, so the
  ordinary zone-first sync follows.

## Timing

The parent's answer is bounded at 60 seconds. UPDATE is tried twice, one
second apart: enough for one BADKEY re-bootstrap. Someone is waiting on the
answer, so a REFUSED is not retried with the background sync's backoff.

Each UPDATE waits up to `updateReadTimeout` (15 s) for its answer, not the DNS
library's 2 s: a parent answers once the change is applied and published, and
may first validate the child's glue (`UpdateApplyTimeout` is 10 s).

An attempt that gets no answer is not one the parent did not apply (#1158). The
parent may have applied it and answered after the child stopped listening, and
a resend then deletes a record that is gone, which a tdns parent answers
NXRRSET (#843). So after an unanswered attempt, the answers are not taken at
their word (`sendUpdateAttempts`, `parentServesUpdate`):

- an NXRRSET to a resend, and running out of attempts with the last one
  unanswered, are settled by reading what the parent's nameservers serve. An
  attempt counts as unanswered when any one of the target's addresses gave no
  answer, even if another address then answered: the first may be the one that
  applied the change. If the parent serves what the UPDATE asked for (every
  record it adds, none it deletes), the change is confirmed;
- if it does not, the NXRRSET stands as a refusal, and an UPDATE that never got
  an answer is reported as failed;
- if the parent cannot be read, the outcome is unknown and is reported as such,
  not as a refusal.

A record missing from an answer reads as a record the parent deleted, so the
read is one that cannot be short or from the wrong server (`readBackQuery`). It
goes over TCP, since a delegation with many nameservers and glue does not fit a
UDP answer and the part that does not is simply absent. At or below the
delegation it counts only as a referral to the child zone: a server that hosts
the child as well as the parent answers there authoritatively, from the child's
own data, which says nothing about the parent's delegation. DS, which the parent
answers authoritatively, is the exception, and names elsewhere may be answered
either way. A truncated answer, an authoritative answer where only a referral
counts, or an empty NOERROR from a nameserver that is neither, makes that
nameserver unreadable, and the next one is asked. Owner names are compared
without regard to case.

A referral shows the delegation's NS RRset in full, in its authority section, but
only the glue the parent chooses to put in its additional section: a parent may
leave glue out, or serve it for a nameserver that is no longer in the NS set and
not show it. So a record seen there is there, and one not seen may still be
served. Such an answer can refute an UPDATE (a glue record it deletes is shown)
and confirm an add that removes nothing and whose every record it shows, but
never confirm a delete, nor an add that replaces records (the parent may hold
the old address as well and show only the new one), nor an add it shows in part
(the parent may already hold one of the records and never have applied the
UPDATE). An UPDATE for which nothing can be told from the answers, glue
alone, is reported as unknown. A parent applies an UPDATE whole or not at all,
so glue the UPDATE removes follows an NS record it deletes, seen gone from the
NS RRset, which the referral does show in full: that record was there before.
It does not follow an NS the UPDATE adds, or an NS RRset that a replacement
leaves, which the parent may have held before and never applied the UPDATE. So
an UPDATE in replace mode that also removes in-bailiwick glue is reported as
unknown unless the parent shows that glue, and the delta form, which deletes
the NS records, is not.

The read ends when the sender's context is cancelled, and a read cut short
confirms nothing. That includes the lookups that find the parent and its
nameservers when they are not known yet. A sender cancelled while it waits to
learn whether the UPDATE was applied returns an error that carries the
cancellation as well as why the UPDATE had failed.

The three steps run detached from the caller's cancellation. A client that
hangs up after step 1 must not leave the zone half-changed with nobody to undo
it.

Every update to a zone that syncs its own delegation is applied holding the
zone's delegation lock (`lockDelegationChanges`), not only the removals. An
update that arrives while a removal waits for the parent is applied after it.
Otherwise it would change the delegation the removal's transaction was computed
from, and its own sync to the parent would race the removal's.

On DNS UPDATE, every update to such a zone therefore runs in its own goroutine
and answers the client itself. The UPDATE engine is one goroutine for every
zone, so neither the parent round trip nor the wait for the lock may happen on
it. When the parent is served by the same server, the round trip's own UPDATE
would queue behind it and deadlock.

## Parent: every resulting nameserver served

`CheckDelegationNSCoherence` used to require the resulting NS set to *equal*
what the child's nameservers serve. A correctly ordered withdrawal is one the
child still serves, so every one was refused. The rule is now that every
nameserver in the resulting set must be served. Additions are checked exactly
as before, and glue checks are unchanged. Recorded as an amendment in
`2026-09-02-ddns-keystate-d3b-update-wiring.md`.

## Tests

`v2/delegation_parent_first_test.go` drives `ApiZoneUpdate` against a running
ZoneUpdater, with a stand-in parent. The stand-in runs the real endpoint
action builder and coherence check against what the child zone serves at the
moment it is asked, so the order itself is under test. Covered:

- confirmed removal;
- refused replacement, undone;
- accepted replacement;
- `--force`;
- additions unchanged;
- zones without `parentsync` unchanged;
- a DNS UPDATE refusal and its EDE;
- the plan filter;
- a delete the parent applies and answers late, past the old 2 s timeout, and
  the read-back of an unanswered attempt (`v2/delsync_readback_test.go`, against
  a stand-in parent that serves UPDATE over TCP and queries over UDP);
- the kept-nameserver glue split.

Also covered: an API update and a DNS UPDATE that arrive during the parent wait
are applied only after the removal.

Each piece was reverted in turn and at least one test fails for each. Not
covered by a test: the four-line hook in `UpdateResponder` that starts the
goroutine, which needs a fully validated SIG(0) UPDATE to reach.
