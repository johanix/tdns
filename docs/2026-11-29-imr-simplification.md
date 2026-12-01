# IMR simplification: what went, what stayed, what is left

**Date:** 2026-11-29
**Status:** implemented on branch `claude/imr-simplification`, based on
main at `bbc6836f`. Not merged; the merge gates are in §7.

## 1. Why

The resolver (`v2/imr`) and its cache and validator (`v2/cache`) grew
through incremental fixes, each correct where it landed. Many of them
fixed one copy of a mechanism that existed in several places: two
resolvers, three outer loops that resumed a walk left half done, five
denial writers, three positive-answer judges, six rules for when a cache
hit is usable, three DS-to-key matchers plus an imr-side copy of the
anchor validator, five fields holding one transport signal, and four
ways to wait for a background lookup. Each new fix had to find every
copy, and some missed one. Several confirmed bugs on main are a copy
that a fix never reached.

The goal was to find out whether a refactor would meaningfully simplify
the imr, to show it in code rather than argue it, and to keep every
resolution behaviour or declare each change.

## 2. Method

The two packages were mapped subsystem by subsystem, and the duplicated
mechanisms, the state model and the control flow were ranked into
fifteen candidate changes. Each was built on its own against main and
reviewed twice: once by trying to prove a loss of behaviour (a test that
passes on main and fails on the change), and once for real reduction
rather than moved code; every proven loss was fixed and its proof kept
as a test. The bugs claimed on main were reproduced separately with test
overlays, and the changes were stacked by theme to settle their
conflicts before this branch took the recommended subset.

## 3. The commits

Twelve commits, then this document. Each commit builds and passes
`make check-all`. Its message says what it removes, what it keeps,
every behaviour change, the tests it adds and the bugs on main it fixes.
This section summarises them; the messages have the detail.

| Commit | Subject | Production lines, net |
|---|---|---|
| `23a7e821` | golden tests pin every /imr report | 0 |
| `5c2658d1` | the RRSIG and DNSKEY validators check, store and fail in one place each | -378 |
| `4b724182` | one call sets a zone's state, and one store holds the trust anchors | -148 |
| `b9ecadcd` | the anchors are read once, and a fetched TTL-0 key validates its RRset | -1 |
| `b110eed2` | revalidate-ns asks with the one static NS query, and the second resolver goes | -382 |
| `129d312f` | the walk follows a referral to nameservers without addresses itself | -140 |
| `bd174365` | the validator asks the resolver for what it lacks | -17 |
| `5390cdde` | one writer serves every denial, from the cache entry that holds it | -236 |
| `d0962831` | one rule decides a cache hit, and one judges a positive answer | -147 |
| `d98f6e8f` | a server's transport signal is one value, built in one place | -257 |
| `63106d85` | one waiter waits for the background lookups a query needs | -104 |
| `91a2c263` | the unused AuthServer.SetAlpn goes | -6 |

### 3.1 Golden tests (`23a7e821`)

Tests only. TestAPIimrGolden runs 54 requests through `Config.APIimr`
and compares every response with a golden file; two more tests pin what
tdns-imr's shell and tdns-cli print for the imr reports. The golden
files do not change anywhere in the series, so no later commit changes
what tdns-cli, tdns-mp or the shell read from `/imr`.

### 3.2 The validator's two largest functions (`5c2658d1`)

`validateRRsetWithRRSIG` goes from 262 lines and cyclomatic 68 to 84/17,
`ValidateDNSKEYs` from 273/56 to 101/20. Gone: three of the five
signer-zone state checks, the second store of fetched keys, the
seeded-DS branch, two of the three EDE 9 exits, three of the four key
stores, and `ValidateDenial`'s unused first pass. Kept: every verdict,
the order in which signatures are tried, Bogus over Indeterminate, and
the moment each recheck clock starts.

**Declared:** a key learned through the signer-key fetch expires with
its RRset's capped TTL (before, it could outlive the signature over its
RRset); the root's DS anchor is tried before EDE 9, as for every other
zone; some log lines are merged. **Fixes:** a root KSK roll to a key the
DS anchor names, but that was absent at start-up, made the root DNSKEY
RRset Bogus, and every query got SERVFAIL until a restart.

### 3.3 Zone state and the trust-anchor store (`4b724182`)

`SetZoneState` replaces the Get-then-new-then-Set sites. One map in the
cache (`trust_anchor_store.go`) holds the anchors and replaces
`anchorZones`, `anchorDS` and the scans of the DNSKEY cache for flagged
keys. Also gone: the imr's two start-up validators, six key-store loops
(now `AddValidatedKeys`), three DS matchers (now `KeyMatchesDS`) and
`Imr.DnskeyCache`. Kept: a key that a DS anchor matches at start-up is
still promoted to an anchor key.

**Declared:** `ReferralChildState`'s fallback is Insecure as soon as any
anchor is loaded, so if activation never succeeds, signed data below a
stub or forward is served without AD instead of SERVFAIL (see §5);
start-up validation uses only the anchor's own DS, not a cached DS that
a referral may have replaced; the start-up match requires the Zone Key
flag; anchors belong to one cache. **Fixes:** two writers creating a
zone's entry at once lost a backoff (about 8 in 2000); the
large-algorithm DNSKEY bypass stopped once the seeded DS copy expired.
**Not carried:** the evaluated version also moved the recheck clock to
the write at the sites that create a zone as a struct literal; here
those sites keep main's timing (`markZoneState`).

### 3.4 Anchors read once; TTL-0 keys (`b9ecadcd`)

`New` reads the configured anchors once and `Start` activates them. The
second parse goes, with the Once that hid its duplicate notice, and a
`trustAnchors` type replaces seven grouping loops. Activation itself is
unchanged: it still matches, promotes and re-seeds the DS.

**Declared and fixed:** a key fetched from a DNSKEY RRset with TTL 0 now
validates the RRset it was fetched for; before, that RRset was
Indeterminate in any zone without an anchor. The anchors are logged
once. This commit is a bug fix plus preparation, not a cut (net -1): most
of the reduction measured for this theme needs the part held back in §5.

### 3.5 The second resolver goes (`b110eed2`)

`Imr.AuthDNSQuery` was a second resolver: 354 lines and cyclomatic 61,
the module's most complex function. It got every walk fix a second time,
and only the default-off revalidate-ns option used it. That option now
calls the static `AuthDNSQuery` (Do53, RD=0, TCP after truncation, the
question checked) and caches nothing before the verdict. The legacy
`Cache.Servers` slice goes too.

**Declared:** the revalidation reply no longer installs signals, chases
CNAMEs, or caches negatives, referrals or glue; an NXDOMAIN moves on to
the next server; the answer is logged only when verbose; `dump servers`
lists every zone; `Imr.AuthDNSQuery` leaves the API. **Fixes**, with
revalidate-ns on: a lame server's referral overwrote another zone's NS
entry, a Secure one included, and cached its glue; a lame NODATA
replaced the referral; the unvalidated answer stayed cached after an
error; `AuthServer.Addrs` was read without its lock.

### 3.6 The walk finishes its own job (`129d312f`)

A referral to nameservers without addresses used to end the walk half
done. Three outer loops resumed it, two `maxiter=12` loops (`imrQuery`,
`Responder`) and `chaseCNAME`'s 10 retries, and only for the first
glueless cut. Now the walk hands such a zone to `walkGluelessZone`,
which starts or joins one lookup per NS name and walks the zone each
time a nameserver gets an address, each leg under the caller's deadline
with a fresh query budget. Gone: `resolveNSAddresses`,
`serversForQuestion`, the three loops, and `ProcessAuthDNSResponse`'s
`(bool, error)` result. Kept: `imrQuery`'s soft error when no nameserver
gets an address, and one response on every path.

**Declared:** every walk follows glueless cuts in place, nested ones and
those met by the validator's fetches included; when the walk ends with
no data and no denial, `Responder` answers SERVFAIL (before, nothing);
`chaseCNAME` makes one walk. **Fixes:** a nested glueless cut was
dropped (SERVFAIL on the first lookup); `Responder` sent no reply when
its loop ran out; failures were resent up to 10 times; the validator's
fetcher got nothing across a glueless referral.

### 3.7 The validator asks the resolver (`bd174365`)

The validator received an `RRsetFetcher` through 24 functions, plus a
server map the cache chose through three hooks into the resolver's zone
table. That round trip is where #722 and #842 came from. Now the cache
has one `Resolver` (`Fetch`, `ConfiguredZone`, `AnsweredLocally`), and
`canFetch(ctx)` decides whether the validator may ask. Gone:
`RRsetFetcher`, `ParentZoneFinder`, `ValidateRRsetWithParentZone`,
`PrimeWithHints`, the cache's hooks and the imr's `Default*Fetcher`
functions. `Cache.ServersFor` moves, with the same rules, to
`Imr.ServersFor`; it stays exported for tdns-mp's ParentDS, which needs
the rcode and the NODATA that `Fetch` turns into an error.

**Declared:** priming asks `. NS` with force; an `Imr` not built by
`New` fetches nothing until `attachCacheHooks` is called; nine validator
methods lose their fetcher argument. **Fixes:** none on its own.

### 3.8 One denial writer (`5390cdde`)

A denial was written in five places, through one matrix with four AD
rules, and when no cache entry was found it copied the client's own
authority section into the reply. Now `writeDenial` serves every denial
from its cache entry. A fresh denial is read through `freshEntry`,
because a TTL-0 denial is stored already expired. Gone:
`serveNegativeResponse` with both fallbacks, the exported
`AppendSOAToMessage`, and five helpers. A denial from the cache is
served exactly as before.

**Declared:** a fresh TTL-0 denial carries its proof at TTL 0; nothing
from the query is echoed; CD without DO follows one rule; a TTL-0
compact denial read with DO and without CO is NOERROR with its proof, as
a longer TTL always was. **Fixes:** a denial with TTL 0 skipped
validation on the `Responder` path, so a Bogus one was served as
NXDOMAIN or NODATA instead of SERVFAIL; a Secure TTL-0 denial went out
with no SOA, no proof and no AD; the client's authority section was
echoed back.

### 3.9 One cache-hit rule, one answer judge (`d0962831`)

`classifyHit` decides, for every lookup, what a cached entry may do. It
replaces the rules of the four lookups that read the cache, and the
channel API's own copy. `judgeAnswer` is the one positive-answer judge,
for fresh and cached answers; `writeServfail` writes every SERVFAIL;
`ValidationState.Reusable` is the one reuse test. The channel API's
handler becomes an adapter over `Query`.

**Declared:** the channel API sets `ValidationState` and revalidates an
answer that is not Secure; `imrQuery`, the walk and the minimisation
probe accept an answer entry only if it holds data of the qtype; some
debug lines change. **Fixes:** the channel API dropped the validation
state and never revalidated.

### 3.10 One transport signal per server (`d98f6e8f`)

A server's signal lived in five fields that about nine entry functions
wrote, some one field at a time. It is now one immutable
`cache.ServerSignal`: `BuildSignal` builds it, `InstallSignal(guard,
sig)` installs it, `Signal()` reads it. `AddStub`'s signal code goes
from 124 lines to 39. Gone: eight exported methods, the `HeldSignal`
type, the exported `DialPorts`, and `AddServers`' signal merge.

**Declared:** a stub's `alpn:` list is canonicalised, so one with `tcp`
in it is no longer probed over TCP (§6); a stub whose transport string
does not parse shows ALPN `[do53]`; a transport string naming both
`tcp` and `do53-tcp` gives TCP the `tcp` entry's weight. **Fixes:** the
CLI dump read the signal fields without the lock.

### 3.11 One waiter (`63106d85`)

Four styles of waiting for signal, alias-hop and target lookups become
one waiter, `awaitLookups(ctx, busy, ready)`, over `cache.LookupEnds`.
`awaitTransportSignalsUntil` goes from 132/34 to 3/1. Only the waiter
changes; the five single-flight trackers are not merged.

**Declared:** any lookup end wakes every waiter, so on a busy resolver
the number of selections grows with waiters times ends; `ready` is asked
at every wait start; there is no inner strict-wait timer;
`DiscoveryTracker.Pending` becomes `InProgress` and `Ended`. **Fixes:**
none.

### 3.12 `AuthServer.SetAlpn` (`91a2c263`)

It had no caller left after §3.5 and §3.10, and it was the last way to
change part of a signal outside the one install path. `SetTransports`
stays; tests in the imr package use it.

## 4. Measured totals

From `git diff --numstat` against main, before this document, and an
AST counter over the non-test code of `v2/imr` and `v2/cache`.

**Production:** +2,456 / -4,272 = **-1,816 lines** in 40 files; code
-1,644, comments -130, blank lines -42. By package: imr -1,314, cache
-451, cli -33, v2 -18. **Tests:** Go tests +3,304 net (+3,907 / -603),
plus 1,265 lines of golden report files, mostly reproducers for bugs on
main and tests pinning behaviour nothing covered before. The size of the
diff is not the payoff.

| v2/imr + v2/cache | main | branch | change |
|---|---|---|---|
| Function lines | 17,548 | 15,419 | -2,129 (-12.1%) |
| Summed cyclomatic complexity | 4,817 | 4,369 | -448 (-9.3%) |
| Functions over 150 lines | 16 | 9 | -7 |
| Functions over cyclomatic 30 | 15 | 6 | -9 |

Seven of main's fifteen most complex functions leave that list:
`validateRRsetWithRRSIG` (262/68 to 84/17), `Imr.AuthDNSQuery` (354/61,
deleted), `ValidateDNSKEYs` (273/56 to 101/20), `Responder` (279/55 to
113/16), `IterativeDNSQueryWithLoopDetection` (179/38 to 118/22),
`awaitTransportSignalsUntil` (132/34 to 3/1) and `ProcessAuthDNSResponse`
(194/33 to 112/16).

The evaluation estimated about -2,000 lines for this subset without
building it. That estimate still counted two parts §5 holds back (no
promotion of start-up keys, about -155; one config pipeline, -45), and
it did not keep `Imr.ServersFor` (+23).

**Other modules.** tdns-mp needs two edits at its next re-pin: its
serving check moves from `Imr.AuthDNSQuery` to the static
`tdns.AuthDNSQuery`, and ParentDS changes one token, `imr.Cache.ServersFor`
to `imr.ServersFor`, keeping its rcode and NODATA handling.
tdns-transport needs no change.

## 5. Deliberately not included

- **The walk hands back the entry it stored**, so that one read-back
  rule replaces the rest. It waits for a ruling: should an empty
  non-authoritative NOERROR (no answer, no authority) send the walk on
  to the next server, or end it? Today it becomes a zero-record answer,
  which tdns-mp's ParentDS reads as "known, no DS". The variant that
  changes only the structure saves just 26 lines.
- **No promotion of start-up keys.** DNSKEYs that matched a DS anchor at
  start-up would no longer become permanent anchor keys. It waits for a
  ruling; the KSK-roll fix in §3.2 does not need it. It carries most of
  this theme's reduction (about 155 lines), and if it is refused, the
  restructuring in §3.4 stays as churn. **Rule on it together with** the
  `ReferralChildState` fallback in §3.3, which is on this branch: it is
  the verdict change the anchor review tied to this ruling, and it fails
  open when activation never succeeds. Accept that on its own, or take
  it out until the ruling.
- **One config pipeline.** Partial, and its payoff was judged low (-45).
  The two reload bugs it fixes have small fixes of their own.
- **The /imr API rebuilt as a table of report functions.** Mostly
  relocation (162 lines of code). Only its golden tests are here (§3.1),
  without the two tests that need its code.
- **Configuration kept out of learned state.** After its fixes it saved
  17 lines, and it needed a tdns-mp test change.
- **A shared DNS test kit with an in-process transport.** It would let
  the qmin tests run on macOS, but its saving was overstated and it
  conflicts with every production change. It waits until the rest is in.

## 6. Changes that need the owner's OK

Declared in the commit messages and gated on approval rather than on
tests: the `ReferralChildState` fail-open case (§3.3, §5); a stub with
`tcp` in its `alpn:` list no longer probed over TCP (§3.10); the channel
API's new behaviour (§3.9), where the alternative is to retire `Serve`,
`Request` and `RecursorCh`, which only tdns-imr's in-process `imr query`
uses; and resolver-wide wake-ups in the waiter (§3.11).

## 7. Open before merge

- **Qmin tests.** `TestQmin*` need 127.0.0.2 and skip on macOS, so they
  have never run on this branch, although §3.6 and §3.9 touch the qmin
  paths. Run them on Linux at the head.
- **Trust anchors.** Before §3.2 to §3.4 merge, an end-to-end test of
  real trust-anchor activations: forwarded root, stub root, island
  anchor and the root probe.
- **Signals.** Before §3.10 and §3.11 merge, an end-to-end OOTS test.
- **A race failure.** One of seventeen full `go test -race` runs of
  `v2/imr` failed before §3.10 was committed, and its output was not
  kept; the other sixteen, at that commit and at the head, passed. The
  first suspect is `TestTwoZonesShareOneLookup`, which is flaky on main
  under load. If CI shows a race failure in `v2/imr`, keep the output.
- **tdns-mp.** The two edits in §4 go into its next re-pin.

## 8. Bugs on main this branch does not fix

- **A validation bug in `Query` and `QueryFresh`** (high), the
  in-process query API. `Responder` is not affected. The fix is small
  and goes in its own PR, which describes it.
- **Backoff for a deadline-ended exchange.** `tryServer` books backoff
  for an exchange that ended only because the query's own deadline did,
  so a short client deadline marks healthy servers as failing.
  `probeForwardUpstream` and the core `DNSClient.exchange` have the same
  gap; one line each.
- **Races** on the priming record, on `Globals.ImrEngine` (read without
  waiting for ready) and on `ClientStats` (set after the resolver is
  published). The CLI server dump still reads `Addrs` and `Src` without
  the lock.
- **Reload drops.** A forward upstream's `ca-file` edit is ignored on
  reload, so the old CA stays trusted. A client-stats edit is neither
  applied nor reported as needing a restart.
- **A TTL-0 answer through Query** gets a zero Expiration and is
  validated twice; tdns-transport reads Expiration.
- **An empty non-authoritative NOERROR** becomes a zero-record answer.
  It waits for the ruling in §5.
- **Discovery trackers treat success as terminal.** A strict-privacy
  client gets SERVFAIL until a restart, even after the operator
  publishes a signal.
- **The embedded-referral path** in `dispatchClientQuery` now follows a
  glueless referral in place, but it still does not cache the NS RRset,
  so that bug is not claimed fixed.

## 9. Essential complexity, left alone

Inherent to DNS and DNSSEC, or a deliberate requirement; only the
duplicated plumbing around it was a target. NSEC and NSEC3 proofs;
signer bailiwick and the secure-holder rules; Indeterminate versus
Bogus, zone verdict lifetimes and the verdict-to-response rules;
trust-anchor semantics and the root probe; root NS refresh, readiness
and priming; RFC 2308 negative caching and compact denial; CNAME and
DNAME chain assembly; QNAME minimisation; referral judgement against
the zone of the servers asked; the fallback for nameservers without
glue, and routing precedence; the OOTS transport and trust rules and the
guarded signal installs; failure attribution scopes and per-query
hardening; forward budget slicing and quarantine; the reload contract;
data time versus elapsed time; the module seams.

Considered and rejected: moving all AuthServer state into the imr
(about 3,000 lines would move for little reduction); merging
forward-upstream health with server backoff (deliberately separate);
merging per-zone lameness, per-endpoint backoff and address-family
suspicion (three scopes for three kinds of evidence); an explicit
walk-state loop (only once the read-back rule in §5 is in); removing
the hook registries or unexporting `WaitReady` and `PrimingError`
(other modules use them).

## 10. Second wave

What remains complex is per-response and per-server code that no commit
here touched. Each target has evidence from the mapping; none has been
tried in code.

| Function | Lines / cyclomatic | Idea |
|---|---|---|
| `handleReferral` | 279 / 52 | split caching the referral from following it; drop qmin's adopt out-parameter |
| `askServers`, `tryServer` | 252 / 45, 201 / 30 | an explicit pass sequence and one exchange-outcome classifier |
| `ParseAdditionalForNSAddrs` | 238 / 47 | one switch, one glue loop, one Additional-section signal reader |
| `handleNegative` | 193 / 46 | derive rcode and context once; delete unreachable code |
| `forwardQuery` | 257 / 43 | mostly essential; a smaller target |
| `dispatchClientQuery`, `dispatchProbe` | 12 and 14 parameters | one reply classifier for the client, probe, own-zone and forward paths |

Open rulings would remove more (estimates, not measured): removing
revalidate-ns, about 200 lines; removing TSYNC from the resolver, as
the 2026-10-04 transport signal doc (§8) plans, about 130 imr lines
plus about 150 on the auth side; retiring the channel API, about 185;
dropping the #1073 re-exports no module uses and unexporting methods
with no outside caller, about 155; slog level switches in place of the
debug and verbose flags, about 145.

The two parts held back in §5 follow their rulings. One question stays
open: each zone's Indeterminate recheck clock starts at the write at
some sites and at the first read at others. Should they be unified?

## Amendment 2026-11-30

The sections above stand as written on 2026-11-29. This section adds
what changed on the branch since.

**The stub `alpn:` key is gone** (`4977f4e1`). A stub server's
transports come from `transport:` alone, with weights in the OOTS
syntax (`transport: "dot:100"`); a stub server without it is asked over
Do53. A configuration that still sets `alpn:` on a stub server is
refused, at the daemon's start, on a reload and in a config check, with
an error that names the zone, the server and `transport:` as the
replacement. This supersedes what §3.10 and §6 say about canonicalising
a stub's `alpn:` list: there is no such list left, so the declared
change that `tcp` in it is no longer probed over TCP has nothing to
apply to, and the §6 item for it falls away.

**Fixes made after review**, one commit each; the messages give the
scenario and the test.

- `0af23413` imr: AuthDNSQuery takes only the RRset at the name, class
  and type asked, with the RRSIGs over it. A reply that holds only
  another name's NS RRset is no answer, so NS revalidation no longer
  caches it under the zone.
- `c7cfdcf2` imr: a referral beside an answer section that does not
  answer is cached and followed by `handleReferral`, as any referral is;
  the same change #1223 makes on main. This supersedes the §8 item on
  the embedded-referral path: its NS RRset is now cached.
- `df8c300f` imr: a fresh denial is read back only from an entry of the
  kind fetched, NXDOMAIN or NODATA; an entry of the other kind stands in
  as the bare rcode fetched.
- `e2230db0` imr: a fresh answer takes its lifetime, verdict and
  wildcard proof only from an entry that holds the RRs and RRSIGs served
  (`RRsetCacheT.HoldsRRset`); otherwise it is judged on its own.
- `dc455d20` cache: `backfillDS` reads a fetched DS denial with TTL 0 as
  it is stored (`fetchedEntry`), so the zone is Insecure, not
  Indeterminate.
- `a3cce4b6` cache: `delegationEvidence` reads such a denial the same
  way, so a TTL-0 proof of an insecure delegation counts.
- `667af14a` cache: a DS trust anchor stores copies of its records and
  hands out copies.
- `da210cf4` cli: a verbose auth server entry prints every signal line
  from one snapshot of the signal.
- `5c0402cf` imr: `awaitLookups` asks ready again before it blocks.

**Unchanged:** the RFC 9461 fallback, where an SVCB with `alpn=` and no
`oots=` reads as weight 100 per ALPN identifier (source "alpn"), and
the signal's ALPN list (`ServerSignal.Alpn`, the ALPN lines of the
dumps and the alpn column of "imr stub list"), which names the
transports of the signal a server holds.

## Amendment 2026-12-01

**Ruling on the `ReferralChildState` fallback** (Johan, 2026-12-01):
main's semantics stay. The fallback is Insecure only once a trust
anchor key has been loaded, which is a configured DNSKEY anchor or a key
that a DS anchor has been matched to (`hasTrustAnchorKey`). Before that
it is Indeterminate. A DS anchor gets its key only from the start-up
activation. So if that activation fails, the fallback stays
Indeterminate until a restart, and signed data below a stub or forward
is SERVFAIL, as on main, rather than served without AD. This
supersedes the declared fallback in §3.3 and the fallback items in §5
and §6.

`HasTrustAnchors` still counts a configured anchor before its keys have
been loaded. It is the fail-closed question, whether a signed answer
that cannot be judged yet is SERVFAIL, and main's `hasTrustAnchors`
answers it the same way.

With this ruling, the fallback depends on the start-up key promotion
that §5 keeps. A DS anchor, such as the compiled-in root anchor, gets an
anchor key only through that promotion. If the §5 item that drops it is
ever accepted, the fallback needs another way to see that an activation
has completed. Otherwise every child of a stub or forward stays
Indeterminate.

**Main merged in, with #1223** (the merge of main 5204f0c8). #1223's
fixes now hold on this branch too, written with this branch's names, as
#1223's PR body describes. They settle the first five items in §8: the
`Query`/`QueryFresh` chain verdict, backoff for a deadline-ended
exchange, the races, the reload drops, and the TTL-0 answer through
`Query`. The empty non-authoritative NOERROR and the discovery trackers
still wait for rulings. The embedded-referral item was already
superseded on 2026-11-30 (`c7cfdcf2`).

One entry above changes with it. The 2026-11-30 note on `df8c300f` says
that an entry of the other kind stands in as the bare rcode fetched.
That now holds only when no trust anchor is at or above the name. Below
a trust anchor, a read-back that misses or finds an entry of the other
kind is SERVFAIL with EDE 5, unless CD is set (#1223, `1ec0cebc`).
