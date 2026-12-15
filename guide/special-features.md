# TDNS Special Features and Extensions

This document describes TDNS features that go beyond basic
authoritative and recursive DNS service.

## Contents

1. [**Automatic Delegation Synchronization**](#1-automatic-delegation-synchronization)
   -- Keeping parent zone delegation data in sync with child
   zone changes: the NOTIFY and UPDATE schemes, delegation
   backends, the agent-as-proxy path, the
   [DSYNC API scheme](#17-the-dsync-api-scheme-https-for-children-that-cannot-sign)
   for children that cannot sign a DNS message,
   [publishing a customer's bootstrap records](#18-secondary-publishing-a-customers-bootstrap-records-at-the-_signal-names)
   at the RFC 9615 `_signal` names, and
   [an agent fronting a parent zone](#19-agent-fronting-a-parent-zone-childsync-proxy)
   whose primary is DSYNC-unaware.
2. [**DNS Transport Signaling**](#2-dns-transport-signaling)
   -- Enabling resolvers to discover and use encrypted
   transports (DoT, DoQ, DoH) when communicating with
   authoritative servers.
3. [**Experimental Record Types**](#3-experimental-record-types)
   -- DSYNC, DELEG, TSYNC, and the records that tdns defines
   as infrastructure for other components (HSYNC3,
   HSYNCPARAM, JWK, CHUNK).
4. [**Post-Quantum Algorithm Support**](pq-dnssec.md)
   -- ML-DSA, SLH-DSA, Falcon, MAYO and SNOVA for both SIG(0)
   and DNSSEC, via the dnssec-algorithms registry on top of a
   forked miekg/dns. **(Moved to its own guide,
   [pq-dnssec.md](pq-dnssec.md).)**
5. [**Automatic Key Rollover**](key-rollover.md)
   -- The dedicated [key-rollover](key-rollover.md) guide and
   its [timing-equations](rollover-timing-equations.md)
   companion. The engine reuses the delegation-sync
   transports from §1 and the SIG(0) PQ support from §4.

For multi-provider DNSSEC see the
[tdns-mp Guide](../../tdns-mp/guide/README.md).


## 1. Automatic Delegation Synchronization

When a child zone's delegation data changes -- NS records,
glue addresses, or DS records -- the parent zone must be
updated to reflect the change. Traditionally this is a
manual process. TDNS automates it on both sides: tdns-agent
(or tdns-auth running as the child's primary) detects the
change and pushes it to the parent; tdns-auth on the parent
side receives the push, verifies it, and applies it to a
configurable delegation backend. tdns-agent can also act as
a **proxy** for a child whose primary is DSYNC-unaware
(BIND/Knot/NSD), forwarding the primary's CDS/CSYNC signals
to the parent on its behalf (section 1.6).

The mechanism is built on three components:

- The **DSYNC** record type (RFC 9859), published by the
  parent to advertise which synchronization schemes it
  supports and where to send updates.
- **SIG(0) key management**, used to authenticate DNS UPDATE
  messages sent from child to parent.
- A pluggable **delegation backend** on the parent side that
  decides where applied changes are persisted.

TDNS supports two synchronization schemes, and the same
parent zone can advertise both at once:

- **UPDATE** -- The child constructs a DNS UPDATE message,
  signs it with a SIG(0) key, and sends it to the parent's
  designated UPDATE receiver. The change is immediate and
  does not require any scanner on the parent.

- **NOTIFY** -- The child publishes CDS or CSYNC records at
  its zone apex and sends a generalized NOTIFY for the
  corresponding RRtype to the parent's NOTIFY target. The
  parent's scanner picks up the NOTIFY, queries the child
  for the advertised records, verifies them, and applies
  the resulting DS or delegation changes.


### 1.1 Parent: publishing DSYNC

A parent zone advertises its delegation-sync capabilities
by adding the zone option `childsync` (zone
option `OptChildSync`). When set, tdns-auth synthesises
the necessary DSYNC RRs at the well-known owner name
`_dsync.<zonename>` based on the global
`childsync.*` configuration:

```yaml
childsync:
   policies:
      default:
         bootstrap:
            mechanisms:     [ at-apex, via-ns ]
            require-dnssec: true
            manual:         false
   parent:
      schemes: [ notify, update ]      # and/or `api`, see 1.7
      notify:
         types:     [ CDS, CSYNC ]
         target:    notifications.{ZONENAME}
         port:      5354
         addresses: [ 127.0.0.1, "::1" ]
      update:
         types:     [ ANY ]
         target:    updates.{ZONENAME}
         port:      5354
         addresses: [ 127.0.0.1, "::1" ]
         keygen:
            algorithm: ED25519
```

A zone selects a policy with `delegationpolicy: <name>` (omit binds
`default`; an unknown name quarantines the zone). The publication
code (`PublishDsyncRRs`, in
[tdns/v2/ops_dsync.go](../v2/ops_dsync.go)) creates one
DSYNC RR per scheme, accompanied by A/AAAA glue for the
target FQDNs. For the UPDATE target it additionally
publishes an SVCB record in ServiceMode with TargetName "."
(draft-ietf-dnsop-delegation-mgmt-via-ddns-03 §"Publishing
Supported Bootstrap Methods"). It carries:

- a SIG(0) **bootstrap** SvcParam (key 65282, a private-use
  stand-in until IANA assigns one) **derived from the bound
  policy**. The value is one octet per method: 1 `at-apex`,
  2 `via-ns`, 3 `unsigned`, 4 `manual`; in a zone file or an
  nsupdate it reads `key65282="\001\002"`. A policy with
  `manual: true` advertises `manual` alone, as no automatic
  method runs; otherwise it advertises `at-apex` and
  `via-ns` when listed in mechanisms and `unsigned` when
  listed and `require-dnssec` is false. A policy that
  enables nothing gets no SVCB.
- the encrypted transports the UPDATE Receiver's listeners
  take: `alpn` `dot` for DoT, `doq` for DoQ and `h2` for DoH
  (with `dohpath`, the listener's path plus `{?dns}`). One
  `port` covers every alpn value, so: all of them on their
  default ports (853, 853, 443) publish no `port`; all on
  one other port publish that port; otherwise only the
  transports on their default ports are announced. The
  transports are read from `listeners:` at startup, as the
  listeners themselves are, so a change takes a restart.

The record is compared whole: a policy or listener change
republishes it, and an earlier version's record (the old
text encoding of key 65282 among them) is replaced.
Publication happens via the OnFirstLoad callback, so the
records appear on initial zone load without operator action
beyond enabling the zone option.

The parent also runs a SIG(0) key preparation step
(`ParentSig0KeyPrep`): it generates a keypair for the UPDATE
receiver's name (the `update.target`) if there is none, and
publishes its KEY there. The receiver signs its answers to
the children's UPDATEs with it (1.2).


### 1.2 Parent: the UPDATE receiver

When the `update` scheme is enabled, tdns-auth listens on
the addresses+ports declared above and routes inbound
UPDATE messages through `UpdateResponder` (see
[tdns/v2/updateresponder.go](../v2/updateresponder.go)).
SIG(0) verification runs ahead of the responder; if the
signature is missing, invalid, or signed by an unknown key,
the UPDATE is rejected before any policy is evaluated.

A child's validly self-signed bootstrap UPDATE is always
stored as **known** and queued for validation
(draft-ietf-dnsop-delegation-mgmt-via-ddns-03 §"Bootstrapping
the Child's Key"). The zone's bound `delegationpolicy` decides
how, or whether, it becomes **trusted**. The receiver selects
the validation method from the child's DNSSEC status, as the
parent's own zone data shows it:

- the parent holds a DS for the child: **at-apex**. The KEY
  RRset at the child's apex is fetched, with DNSSEC
  validation, from every nameserver in the delegation;
  every answer must be secure, all must be identical, and
  they must contain the offered key.
- no DS, and the child's nameservers publish signaling
  records: **via-ns**, RFC 9615
  §4.2 with KEY at `_sig0key.<child>._signal.<ns>`. Every
  signaling name must hold a DNSSEC-validated copy, and the
  apex KEY RRset from every nameserver must equal it. One
  validated KEY in one place is not enough.
- neither: **unsigned**, if the policy allows it, and only
  when every signaling name gives a secure denial or an
  insecure answer (a lookup failure rules it out). The apex
  KEY RRset is fetched over TCP from every nameserver,
  several rounds apart, and must be the same every time.
  NOT RECOMMENDED; a key it validates never supersedes one
  trusted another way.

"Every nameserver" is every NS name, not every address of
every NS name: a nameserver's addresses are asked in turn,
glue first, until one answers, and that answer is the
nameserver's. When the lookup of one address family fails,
the other is tried. at-apex and via-ns ask over UDP, and
again over TCP; a nameserver that answers over neither at
any address is skipped, as long as one nameserver answers.

A method the policy does not enable is not replaced by a
weaker one. The settings:

- `bootstrap.mechanisms` -- the methods this parent uses:
  `at-apex`, `via-ns`, `unsigned`. Empty means no automatic
  validation. `at-ns`, the name of `via-ns` before
  draft-ietf-dnsop-delegation-mgmt-via-ddns-03, is refused
  at load with a message naming `via-ns`.
- `bootstrap.require-dnssec` -- true (the default) rules out
  `unsigned`; listing `unsigned` with it is a config error.
- `bootstrap.retry` -- how many attempts, how far apart, the
  receiver makes when what the method needs is not there yet
  (the KEY not yet published, nameservers disagreeing). A
  bogus or otherwise impossible answer ends the attempts at
  once; either way the failure is recorded, and the child
  re-bootstraps. A nameserver that does not answer is never
  held against the key: it stays known and is tried again.
- `bootstrap.unsigned.rounds` / `.interval` -- the rounds of
  the unsigned method (default 3, 1h apart).
- `bootstrap.manual` -- no automatic validation: the key stays
  known until an operator trusts it (`truststore sig0 trust`).
- `bootstrap.known-keys.max` / `.lifetime` -- bounds on known
  keys (§"Denial of Service"): at most `max` per parent zone
  (default 1000; the oldest is evicted to make room), each
  for at most `lifetime` (default 168h).

The `DEL <child> ANY KEY` of a bootstrap UPDATE takes effect
only when the new key is promoted to trusted, by a method or
by an operator. The same pair signed by the child's trusted
key is the -03 rollover: the new key is trusted at once and
the child's other keys are deleted at once. A plain ADD and a
later specific DEL, each signed by a trusted key, still work.

Bootstrap UPDATEs are rate-limited per source address (IPv6
per /64; REFUSED with a private EDE when exceeded). A
bootstrap UPDATE re-sent while its key is already queued for
validation is answered NOERROR and changes nothing. A child
key sweep, every 10 minutes, resumes verifications a restart
interrupted, retries keys whose nameservers did not answer,
and evicts known keys past their lifetime. `truststore sig0
list` shows how each key came to be trusted (Method). The old
`allow-unvalidated-upload` is gone, and a config that still
sets it is told so at load.

A verified UPDATE for a delegated child zone becomes a
`CHILD-UPDATE` request (zone_updater.go) that is handed to
the parent's `DelegationBackend` (see 1.4).

**The receiver signs its answers**
(draft-ietf-dnsop-delegation-mgmt-via-ddns-03 §"Mutual
Authentication"). When the receiver's KEY is published at
its name, every answer to a delegation-management UPDATE
(a child's delegation or DS change, its KEY bootstrap or
roll, and its null UPDATE) carries a SIG(0) by that key,
signer name = the receiver's name, whatever the RCODE. The
signature covers the UPDATE it answers as well as the
answer (RFC 2931 §3.1), so a signed answer to one UPDATE
cannot be replayed as the answer to another. An answer
given before the UPDATE is classified (a frozen zone, a
prerequisite) is signed too. An update of the zone's own
data is not part of the mechanism and its answer is not
signed; neither is the answer to an UPDATE that carries a
TSIG, which gets a TSIG instead (a message has room for
one of the two). A receiver whose KEY is not published
signs nothing. For a receiver name in a zone this server
does not serve, publication cannot be seen, and an active
key for the name is taken as published.


### 1.3 Parent: the generalized-NOTIFY scanner

When the `notify` scheme is enabled, tdns-auth listens on
the configured addresses+ports and accepts NOTIFY messages
of the advertised types (CDS, CSYNC). `NotifyResponder`
([tdns/v2/notifyresponder.go](../v2/notifyresponder.go))
checks that the zone really advertises NOTIFY for the
incoming Qtype (via `advertisesDsyncNotify`) and then
enqueues a scan request on the scanner queue.

The scanner engine
([tdns/v2/scanner.go](../v2/scanner.go)) processes scan
requests asynchronously and also runs on a configurable
periodic interval:

```yaml
scanner:
   interval: 3600              # seconds
   at-apex:
      checks:   1              # only 1 is implemented; more refuses an unvalidated at-apex bootstrap
      interval: 600
```

What the scanner accepts from a child is decided by the
delegation policy bound to the parent zone
(`childsync.policies.*`, bound with `delegationpolicy:`), the
same policy that decides whether a child's SIG(0) key is
trusted:

- **`require-dnssec: true`**: every RRset copied from the
  child must validate Secure. For CSYNC that is the SOA, the
  CSYNC, the NS RRset and the glue (RFC 7477 §2). For the CDS
  of a child that has a DS, it is the CDS (RFC 7344 §6.2). A
  child with no DS bootstraps only through a mechanism the
  policy lists: `via-ns` (RFC 9615 signaling names, validated)
  or `at-apex` with a CDS that validates at the apex. A child
  the parent holds no DS for is not Secure at its apex, so
  under `require-dnssec` a first DS comes through `via-ns`,
  which needs nameservers outside the child, in signed zones.
- **`require-dnssec: false`**: the same paths without
  validation. `at-apex` accepts a CDS after one all-NS check
  (RFC 8078).

Each scan result says whether its data was `validated`,
`unvalidated` or `refused`, and why. `scanner.options` takes no
part: `at-apex`, `at-ns` and `no-dnssec-validation` there are
logged as ignored at startup (`at-ns` there is the policy's
`via-ns` mechanism).

For each scan the engine:

- Queries the child's authoritative nameservers
  (preferring TCP) for the relevant RRset (CDS or CSYNC).
- Requires that all NS for the child return the same
  RRset -- partial consistency is treated as a transient
  state and rejected. For a CSYNC, what must be the same
  is its `IMMEDIATE` flag and type bitmap, and the NS
  RRset and glue it names (RFC 9975). The SOA serial, the
  CSYNC serial field and the `USESOAMIN` flag may differ
  between nameservers, as they do for a zone that several
  providers sign.
- Authenticates the data under the parent zone's delegation
  policy, as above.
- For CDS: converts each CDS to its DS form (RFC 7344) and
  detects the algorithm-0 removal sentinel.
- For CSYNC: extracts the type bitmap, honours `IMMEDIATE`
  and `USESOAMIN` flags (RFC 7477), each nameserver's
  `USESOAMIN` against that nameserver's own SOA serial,
  and verifies that no nameserver's SOA serial changes
  during the scan to catch in-flight zone updates.
- Diffs the verified records against what the
  DelegationBackend already holds and emits adds/removes.

Successful scan results produce CHILD-UPDATE requests that
flow through the same backend pipeline as direct UPDATEs.


### 1.4 Parent: delegation backends

Once a CHILD-UPDATE has been authorized (either by SIG(0)
on the UPDATE path, or by the scanner on the NOTIFY path),
the change is applied through a pluggable **delegation
backend**. Each parent zone that accepts child updates
**must** declare which backend it uses; config-parse
rejects the zone otherwise. There is no silent default.

A backend has two axes: **where** the intended delegation
state is kept (`store: sqlite | direct | external-db`) and
**how** it reaches the parent zone (`writer: none | zonefile
| ddns`). The one-word `type:` names are shorthand for pairs
(`db`, `direct`, `zonefile`, `upstream`, `external-db`); the
axes, the writers and the shared-database store are
described in the [childsync-proxy guide](childsync-proxy.md).

Zones opt in by combining a zone-level switch with a
named backend reference:

```yaml
zones:
   example.com.:
      type:                primary
      options:             [ childsync, allow-child-updates ]
      delegationbackend:     files-example
```

Named backends live at the top level of the daemon's
config:

```yaml
delegationbackends:
   - name:           files-example
     type:           zonefile
     directory:      /var/lib/tdns/delegations/example.com
     notify-command: /usr/bin/notify-hook.sh

   - name: inline
     type: direct

   - name: tracking
     type: db
```

Three backend types are implemented:

- **`direct`** -- applies the update to the parent zone's
  in-memory tree and persists by rewriting the zone source
  file. The zone is marked dirty during the write and
  clean on success. If the zone has no source file (loaded
  via XFR, generated, etc.) the persist step is skipped
  silently; in-memory state is still updated. Best fit for
  small or medium parent zones managed as flat files.

- **`db`** -- writes to a SQLite table keyed on
  `(parent, child, owner, rrtype)`, with idempotent
  replace semantics. Does **not** touch the in-memory
  zone, so served data only reflects the change after a
  zone reload. Best fit when the database is the source
  of truth and the served zone is rebuilt from it.

- **`zonefile`** -- hybrid: writes to the database (for
  durable state) and emits per-delegation fragment files
  into `directory`, optionally executing `notify-command`
  after each write. Requires the `directory:` field. Best
  fit when an external provisioning pipeline assembles
  the parent zone from fragments.

The backend is also the canonical answer for "what does
the parent currently believe about this delegation?" The
NOTIFY scanner consults the backend when computing the
diff between newly-observed CDS/CSYNC and current state,
so backend state and served state stay reconcilable even
when they live in physically different stores.

Backend state can be inspected with the CLI:

```sh
tdns-cli auth delegation list   --zone example.com.
tdns-cli auth delegation show   --zone example.com. --child sub.example.com.
```


### 1.5 Child: pushing changes

On the child side, a zone with `parentsync`
enabled runs through `SetupZoneSync` (also wired via
OnFirstLoad). This:

- Calls `DelegationSyncSetup` to ensure the child has an
  active SIG(0) keypair, and arranges for the public KEY
  to be published according to the bootstrap method
  negotiated with the parent (below).
- Subscribes the zone to the engine that watches for
  changes in delegation-relevant RRsets (NS, glue, DNSKEY
  → DS) and dispatches them via `DelegationSyncher`.

`DelegationSyncher` consumes `DelegationSyncQ` and routes
each change to `SyncZoneDelegation`, which discovers the
parent's DSYNC RRset and sends either a SIG(0)-signed
UPDATE, a generalized NOTIFY(CDS/CSYNC), an HTTPS POST over
the API scheme ([1.7](#17-the-dsync-api-scheme-https-for-children-that-cannot-sign)),
or several -- driven by what the parent advertises and by
per-policy preference.
The same dispatch logic is reused by the auto-rollover
engine; see section 5 for the full picture.

#### Removing a nameserver: the parent first

Adding and removing a nameserver go in opposite orders. An
addition is made in the zone first and sent to the parent
after, and the parent checks that the child already serves it.
A removal goes to the parent **first**, and is applied to the
zone only once the parent has confirmed it, so the parent never
refers resolvers to a nameserver the child has stopped listing.

For a zone with `parentsync`, an update that takes a nameserver
out of the apex NS RRset (on either channel, see
[zone-updates.md](zone-updates.md)) therefore runs in three steps:

1. Anything the update adds to the delegation, and any glue change
   for a nameserver that stays, is applied to the zone.
2. The parent is sent the delegation as it will be after the
   update, over UPDATE or the API scheme. A NOTIFY cannot confirm
   anything: the parent acts on it later, by reading what the child
   serves. A parent that offers only NOTIFY cannot take a
   parent-first removal.
3. On confirmation, the update is applied as sent.

Other updates to the zone wait while a removal waits for the parent,
so nothing changes the delegation underneath it.

If the parent does not confirm, step 1 is undone and the update is
refused with the parent's reason. On the management API,
`--force` applies it anyway, and the ordinary sync to the parent
follows. A DNS UPDATE cannot carry that override, so there it is
REFUSED with the reason in `EDEZoneUpdateNotApplied`.

A parent running tdns accepts such a withdrawal: its coherence
check requires every nameserver in the resulting NS set to be
served by the child, not that the child serves nothing else.
Glue is still checked exactly.

#### Choosing a SIG(0) bootstrap method

Before the child can send a signed UPDATE, the parent has
to come to trust its SIG(0) key. Which route is used is
**negotiated, not configured on one side**: the parent
advertises what it will accept in the bootstrap SVCB
([1.1](#11-parent-publishing-dsync)), the child declares
what it is willing to rely on, and the strongest survivor
of the intersection wins — `at-apex` > `via-ns` >
`unsigned` > `manual`.

```yaml
parentsync:
   schemes: [ notify, update ]
   update:
      keygen:
         algorithm: ED25519
      bootstrap:
         methods: [ at-apex, via-ns ]
```

Five rules matter more than the list itself:

- **An empty intersection refuses.** It never silently
  degrades to a weaker method. A parent advertising only
  `unsigned` is therefore refused by the default child,
  which is the opt-in working as intended: this decision is
  what authorises everything the child later signs.
- **A parent advertising only `manual` still gets the
  bootstrap UPDATE**, unless the list is empty. Under manual
  the parent's operator decides, and the child's whole part
  is the self-signed UPDATE that puts its key in the queue
  (§"Manual Bootstrap"); the child then waits for the key
  to be trusted, as its null UPDATEs show (below).
- **An absent advertisement falls back to this list**, so a
  parent that publishes no bootstrap SVCB — every non-TDNS
  parent — is bootstrapped exactly as before. So does an
  SVCB the child cannot use: one in AliasMode or with a
  TargetName other than ".", which is ignored, and one
  whose key 65282 value is malformed (empty, 0 or 255, or a
  method twice), which rejects the RRset. Method numbers the
  child does not know are dropped from the set it acts on,
  and logged by number. A *failed* lookup is not the same
  thing and does not fall back: it is an error, and the
  bootstrap is retried rather than proceeding on a guess.
  The child logs the transports the record announces
  (`alpn`, `port`, `dohpath`) but sends over TCP.
- **An advertisement that cannot be authenticated is
  ignored**, and the configured list is used instead. The
  SVCB and the DSYNC record that named its target must both
  be DNSSEC-validated; `parentsync.update.allow-insecure`
  waives that for a lab, but nothing waives a **bogus**
  verdict — a failed chain of trust is never treated as an
  unsigned one.
- **`methods:` omitted means `[ at-apex, via-ns ]`**, and
  `via-ns` is then filtered out per zone when this server
  cannot satisfy it. It needs the child's KEY at
  `_sig0key.<child>._signal.<ns>`, which is possible only
  when the server is primary for a zone one of those signal
  names falls in. An agent proxying for a primary
  ([1.6](#16-agent-proxying-for-a-dsync-unaware-primary))
  never qualifies — those names live in the *nameserver's*
  zone, which a secondary does not control — so a proxy
  drops `via-ns` on every path, BADKEY recovery included.

The parent-side half of the same negotiation — how a zone's
policy decides what it advertises — is
[1.1](#11-parent-publishing-dsync).

#### After the bootstrap: null UPDATEs

The child learns what the parent holds about its key by
sending a **null UPDATE**: an UPDATE that changes nothing,
signed with that key
(draft-ietf-dnsop-delegation-mgmt-via-ddns-03 §"Rolling
the SIG(0) Key and Re-bootstrapping"). The RCODE is the
answer, and only the RCODE; an Extended DNS Error that
comes with it is logged as the parent's reason and never
acted on:

| RCODE    | The key is            | The child              |
|----------|-----------------------|------------------------|
| NOERROR  | trusted               | stops polling, syncs   |
| BADKEY   | unknown to the parent | bootstraps it again    |
| REFUSED  | known, not trusted    | polls; re-sends the bootstrap after 10, 20, 40, 80 min |

The polls start 5 s apart and double while the answer
stays the same, up to an hour; they stop when the key is
trusted or is no longer the zone's active key. Every
UPDATE (null UPDATEs, delegation syncs and bootstraps) is
signed afresh for each attempt, waits at most 5 s for an
answer, and is tried at most 5 times. FORMERR is not
retried; SERVFAIL and BADTIME are.

**The child authenticates the answers** to every UPDATE it
sends (§"Mutual Authentication"). It trusts the receiver's
key when the KEY RRset at the DSYNC UPDATE target and the
DSYNC RRset that named the target are both DNSSEC-secure,
or when its operator has trusted the receiver's KEY in the
truststore (`truststore sig0 add --child <target> --src
<file>`, then `truststore sig0 trust`). With a trusted key,
an answer that is unsigned, signed by another key, or not
signed over this UPDATE is **disregarded**: it counts as no
answer, and the UPDATE is retried as for a timeout. Before
it disregards one, the child fetches the KEY RRset once
more past its resolver's cache and checks again, so a
receiver that has rolled its key is not cut off. Only a
DNSSEC-secure answer that no KEY is published ends the
trust in a key. With no trusted key, once the lookup has
settled that (an unsigned parent, or a secure or insecure
answer that no KEY is published), the child acts on the
answer unauthenticated, as local policy allows
(§"Authenticating Responses"). A KEY lookup that fails, or a
**bogus** DNSSEC verdict on the DSYNC or the KEY, settles
nothing: the answer is disregarded unless the fresh lookup
settles it.
`parentsync.update.allow-insecure` plays no part here.

`tdns-cli zone parentsync inquire` sends one null UPDATE
and prints the answer, and whether it was authenticated. `roll-key` sends the new key in one
UPDATE that deletes the old one, signed with the old key.
If the answer is lost and the retry gets BADKEY, a null
UPDATE signed with the new key tells whether the parent
took the roll; only when it knows neither key is the new
key bootstrapped. A retired key is never uploaded again.

#### Report channel

```yaml
parentsync:
   update:
      report-channel: agent.example.net.
```

With `report-channel` set, every UPDATE the child sends
its parent carries an RFC 9567 Report-Channel EDNS option
naming that agent domain. It is put in the OPT before the
UPDATE is signed, so the SIG(0) covers it. A parent that
accepts a change (NOERROR) and later fails to apply it can
then report the failure there. It must be a domain name;
empty, the default, sends no option.


### 1.6 Agent: proxying for a DSYNC-unaware primary

The child side above assumes the child's primary speaks
DSYNC. Many do not: a stock BIND9, Knot, or NSD primary
will never discover the parent's DSYNC RRset and will never
push a DS or delegation change to the parent. But such a
primary *can* publish a CDS/CDNSKEY (RFC 7344) or CSYNC
(RFC 7477) in the zone -- the standard, vendor-neutral way
for a child to signal "please sync me."

tdns-agent bridges that gap. Configure it as a **secondary**
for the zone with the `parentsync-proxy` option. On
every incoming AXFR/IXFR the agent diffs the new zone
against the one it was serving and, when a
delegation-relevant RRset changed, forwards the matching
generalized NOTIFY to the parent's advertised NOTIFY
receiver on the primary's behalf. The parent's scanner then
queries the child and applies the change, exactly as for a
DSYNC-native child. The primary is never modified.

The change-to-NOTIFY mapping:

| Change in the transfer            | NOTIFY forwarded |
|-----------------------------------|------------------|
| CDS RRset changed                 | NOTIFY(CDS)      |
| DNSKEY RRset changed              | NOTIFY(CDS)      |
| CSYNC RRset changed               | NOTIFY(CSYNC)    |
| NS RRset or glue (A/AAAA) changed | NOTIFY(CSYNC)    |

A NOTIFY is a contentless "come re-scan me" signal, so the
proxy never reads or signs the CDS/CSYNC -- the parent reads
them itself. That is why the proxy needs no SIG(0) key and
why a `CDS 0 0 0 00` ("delete DS", RFC 8078) is handled like
any other CDS change. The trigger is content-edge-triggered,
so a change fires exactly once and a slow parent is never
re-NOTIFYd on subsequent refreshes.

The three delegation-sync roles, side by side:

- `childsync` -- I am the parent: publish a
  DSYNC RRset and receive UPDATE / NOTIFY from children
  (sections 1.1-1.4).
- `parentsync` -- I am the child and author my
  own zone: detect my delegation changes and push them up
  (section 1.5).
- `parentsync-proxy` -- I am a secondary for a
  DSYNC-unaware primary: forward the primary's CDS/CSYNC
  signals up on its behalf (this section).

The proxy forwards via whichever scheme the parent
advertises: NOTIFY (the parent re-scans the child), or a
signed DNS UPDATE (the agent sends the delegation records
directly, which also covers unsigned zones). The UPDATE
scheme needs a SIG(0) key the parent trusts -- the agent
generates it and the operator publishes its KEY at the
primary (a one-time bootstrap; `zone parentsync status`
prints the records). For the
full operator how-to -- configuration, the UPDATE
KEY-bootstrap, limitations, and verification -- see
[Agent as a DSYNC proxy](agent-dsync-proxy.md).


### 1.7 The DSYNC API scheme: HTTPS for children that cannot sign

The NOTIFY and UPDATE schemes above are both DNS, and the
UPDATE scheme needs the child to hold a SIG(0) key the
parent trusts. Many provisioning systems can POST JSON and
cannot sign a DNS message; today that means falling back to
a registrar web form.

The **API scheme** (`SchemeAPI`, DSYNC scheme 4) is for
those children. It is a fallback, not a preference: the
UPDATE scheme is the one to reach for when the child can
manage it.

#### What the parent publishes

Three records, in one update:

```
_dsync.example.      7200 IN DSYNC CDS   API 443 dsync-api.example.
_dsync.example.      7200 IN DSYNC CSYNC API 443 dsync-api.example.
dsync-api.example.   7200 IN URI   1 1 "https://dsync-api.example:443/dsync/v1"
dsync-api.example.   7200 IN TXT   "tdns-child-api-v1.0"
```

Unlike NOTIFY and UPDATE, **the DSYNC target here is not a
host you send DNS to** -- it is a name at which the service
description lives. The URI carries the endpoint and the TXT
says what dialect it speaks; the URI's own host resolves by
ordinary means. Address records at the target are therefore
optional, where the other two schemes require them.

The TXT is whitespace-separated tokens. The first is the
dialect identifier -- protocol and version in one opaque
string, matched literally -- and any that follow are
SVCB-style `key=value` parameters, all optional and ignored
if unrecognised. Several TXT records at the name is how a
parent advertises more than one dialect at once, which is
the version-migration story. A child that recognises none of
them does not use the endpoint and does not send its
credential there.

Parent configuration:

```yaml
childsync:
   schemes: [ notify, update, api ]
   api:
      types:    [ CDS, CSYNC ]
      target:   dsync-api.{ZONENAME}
      baseurl:  "https://{TARGET}:{PORT}/dsync/v1"
      port:     443
      dialect:  tdns-child-api-v1.0
      listen:   [ "0.0.0.0:443" ]
      cert:     /etc/tdns/dsync-api.crt
      key:      /etc/tdns/dsync-api.key
```

The listener is its **own socket, with its own router and
its own middleware** -- not a subtree of the management API.
A registrant's provisioning script is not a trusted
operator, and the surest guarantee that its credential
cannot reach operator endpoints is that those endpoints are
not on the socket it connects to. TLS is mandatory; tdns
refuses to serve this endpoint without a certificate.

Note the guard in [§1.1](#11-parent-publishing-dsync): an
existing DSYNC RRset is left alone, so adding `api` to a
zone that already publishes DSYNC does nothing until the
RRset is removed and republished.

#### Authentication: `<username, key>`, not a shared key

Requests authenticate with HTTP Basic over TLS. Not with a
single shared key, as the management API once did, and the reason
is authorization rather than authentication strength: a
shared key names nobody, and a policy that cannot name the
principal cannot be granular.

Credentials are issued by the operator, over the management
API:

```sh
tdns-cli auth dsync-api credential add    --zone example. --user child1.example.
tdns-cli auth dsync-api credential list   --zone example.
tdns-cli auth dsync-api credential disable --zone example. --user child1.example.
tdns-cli auth dsync-api credential delete --zone example. --user child1.example.
```

Client-certificate credentials are a second way in, not a replacement.
Mint the leaf with `tdns-cli cert csr` / `cert sign`, then:

```sh
tdns-cli auth dsync-api cert-credential add \
    --zone example. --mech tls-pkix --identity child1.example.
tdns-cli auth dsync-api cert-credential add \
    --zone example. --mech tls-pin --cert /path/to/child.crt \
    --principal child1.example.
```

`credential list` and `cert-credential list` show both kinds. The child
configures a nested `tls:` block instead of `username`/`key`. The parent
opts in with `childsync.api.client-auth`. Enabling or
disabling that block changes the TLS handshake and needs a process
restart; a config reload updates the middleware but not the
`CertificateRequest`.

`add` generates the key, prints it **once**, and stores only
a hash. There is no way to read it back; if it is lost,
delete the credential and issue another. Prefer `disable`
over `delete` when the question "who had access, and when"
might be asked later -- disabling stops the credential
working and keeps the record.

Usernames are normalised as domain names (case-folded, given
a trailing dot) even when they are not domain names, so
`bob` and `bob.` are one account rather than two.
Provisioning is out of band by definition: a child that
could bootstrap a credential in band could sign a DNS
message, and would use the UPDATE scheme.

#### Authorization: the same `updatepolicy.child`

This is the part that keeps the feature small. The
authenticated **principal** is substituted for the SIG(0)
signer name, and the zone's existing child update policy is
applied unchanged:

```yaml
zones:
   - name:    example.
     options: [ childsync, allow-child-updates ]
     delegationbackend: direct
     updatepolicy:
        child:
           type:    selfsub
           rrtypes: [ A, AAAA, NS, DS ]
```

Under that policy, principal `child1.example.` may change
`A/AAAA/NS/DS` at or below `child1.example.` and nowhere
else -- whether the change arrives as a SIG(0)-signed UPDATE
or as an authenticated POST. One policy, one meaning, two
transports.

The principal defaults to the username. A credential may
carry an explicit `--principal` when the account should have
a human-readable name (`acme-registrar` acting for
`child1.example.`).

#### The endpoints

```
GET  /dsync/v1/delegation/{child}    what the parent currently holds
POST /dsync/v1/delegation/{child}    declare the desired delegation
```

Declarative, not imperative: the child states what its
delegation should be and the parent computes the change.
That mirrors the UPDATE scheme's replace mode, is idempotent
under retry, and keeps the zone-update statement vocabulary
off an untrusted surface.

```json
{"child": "child1.example.",
 "rrsets": [
   {"owner": "child1.example.",     "type": "NS", "rrs": ["child1.example. 3600 IN NS ns1.child1.example."]},
   {"owner": "ns1.child1.example.", "type": "A",  "rrs": ["ns1.child1.example. 3600 IN A 192.0.2.1"]},
   {"owner": "child1.example.",     "type": "DS", "rrs": []}
 ]}
```

Each entry names owner *and* type explicitly, because glue
lives at the nameserver names while NS lives at the child --
a body keyed by type alone could not say which A records to
remove. An entry with an empty `rrs` **removes** that RRset;
an RRset **not mentioned is left alone**. That distinction
is what makes the endpoint safe for a client that manages
only DS: omitting NS must not wipe the delegation.

Changes are applied through the configured **delegation
backend** ([§1.4](#14-parent-delegation-backends)), like any
other child update. `200` means applied, persisted and being
served -- the same promise the UPDATE scheme makes.

| Status | Meaning |
|---|---|
| 200 | applied, durable, being served |
| 400 | malformed body, unparseable RRs, owner not below the child, unmanaged type |
| 401 | missing or bad credentials (no body: unknown user, wrong key, disabled and expired are indistinguishable by design) |
| 403 | authenticated, but `updatepolicy.child` refuses |
| 404 | no hosted parent zone for that child, or it does not offer this scheme |
| 409 | zone frozen |
| 503 | apply timed out, or the updater is unavailable |

The endpoint manages `NS`, `DS`, `A` and `AAAA`. That is
decided by the endpoint, not by
`updatepolicy.child.rrtypes`: a parent that allows TXT in
its child policy still does not want this endpoint used to
manage arbitrary text records at a delegation point. Both
gates apply.

#### Child side

```yaml
parentsync:
   schemes: [ notify, update, api ]     # preference order; api last
   api:
      cafile: /etc/tdns/dsync-api-ca.crt
      credentials:
         - parent:   example.
           username: child1.example.
           key:      "the key printed by credential add"
```

A child with no credential for a parent that offers only
`api` logs one clear line and stops. Retrying cannot make a
credential appear.

#### Why this scheme is stricter than the others

The credential is a **bearer token**, and that is the one
exposure the UPDATE scheme does not have. A child fooled
into sending a SIG(0)-signed update to the wrong server
leaks nothing: the message is signed, the wrong server
cannot use it, and the change simply does not happen. A
child fooled into POSTing here hands an attacker a working
credential.

So, on the child side:

- **The DSYNC, URI and TXT lookups must DNSSEC-validate.**
  This is a prerequisite, not a recommendation -- which
  means **the scheme requires a signed parent zone**, and is
  a real constraint on who can use the fallback.
- **https only**, with full certificate validation. Use
  `cafile` for a private CA (`tdns-cli cert ca` mints one);
  it *adds* roots rather than removing verification, and
  avoids installing that CA into the host's system trust
  store where it would gain authority over every TLS
  connection the host makes. There is no switch to disable
  verification.
- **Redirects are refused outright.** Go strips
  `Authorization` across hosts, so a cross-host redirect is
  a silent auth failure rather than a leak -- but a
  same-host redirect still carries the credential, and a
  redirect here means something is wrong either way.
- **A credential is scoped to one parent** and is never sent
  to another.

`parentsync.api.allow-insecure` relaxes the first
two of those -- plaintext endpoints *and* unvalidated
discovery, deliberately as a single switch, because they are
the same protection seen from two sides and an operator who
disables one while believing the other still holds has none.
It does not disable certificate validation. It is a lab
convenience and never a production setting.

### 1.8 Secondary: publishing a customer's bootstrap records at the `_signal` names

Everything above is about a child getting its delegation data
to its parent. This section is the other end of the same
problem: how a child that cannot yet be validated gets its
*first* trust anchor -- or its first SIG(0) key -- to a
parent that has no reason to believe it.

RFC 9615 answers that with a name in a zone the parent
already trusts. The child's bootstrap records are published
not in the child's zone but in the zone of each of the
child's **nameservers**, at
`_dsboot.<child>._signal.<ns>` -- so a parent can fetch them
over the child's own delegation and validate them under the
nameserver's keys, not the child's.
`draft-ietf-dnsop-delegation-mgmt-via-ddns` reuses the shape
for the SIG(0) bootstrap, at `_sig0key.<child>._signal.<ns>`.

Someone has to actually put the records there, and it is not
the child -- it is whoever operates the nameserver. tdns-auth
does that job on a **secondary** with the
`use-hsyncparam` option:

```yaml
zones:
   - name:      customer.example.
     type:      secondary
     primaries: [ { addr: 192.0.2.1:53, key: NOKEY } ]
     options:   [ use-hsyncparam ]
```

The instruction comes from the customer, in the HSYNCPARAM
record at their zone's apex
(`draft-leon-dnsop-signaling-zone-owner-intent`, §3). Two of
its keys are flags addressed to every provider serving the
zone: `pubkey` asks for the apex SIG(0) `KEY` at the
`_sig0key` name, `pubcds` for the apex `CDS`/`CDNSKEY` at the
`_dsboot` name. After each transfer, for each flag present,
the server re-owns the matching apex RRset to the signal name
under every apex NS of the customer zone and publishes it
into whichever zone **this server holds as primary**. An NS
served by somebody else is skipped. The write is
change-gated, so an unchanged re-transfer does nothing.

The alternative these flags replace is scanning: without an
explicit signal a provider would have to trawl its customer
zones for CDS-shaped content and guess that publication was
intended (RFC 9615 §3.1). The flag makes the intent the zone
owner's, stated once, in a record designed to carry it.

Why an option, given the customer already asked? Because
honouring the request writes records into a zone *you* are
authoritative for. That is the nameserver operator's
decision, so it is off by default. It changes nothing about
parsing or serving HSYNCPARAM, which is unconditional, and it
is unrelated to `multi-provider`: the role model those
records carry -- `servers`, `signers`, `auditors`, delegated
NS management -- belongs to
[tdns-mp](../../tdns-mp/guide/README.md), and tdns-auth reads
just these two flags. Configuration details are in
[config-tdns-auth.md](config-tdns-auth.md#use-hsyncparam).

The child side of the same mechanism needs no option: when a
tdns-auth child's own bootstrap ceremony selects the `via-ns`
method, publishing its KEY at the `_signal` name *is* the
intent, and the method is offered in the first place only
when at least one of the zone's nameservers is served here as
primary.

### 1.9 Agent: fronting a parent zone (`childsync-proxy`)

§1.6 is the child side seen from an agent. The parent side
has the same shape: a tdns-agent that is a **secondary of a
parent zone** whose primary is DSYNC-unaware (BIND, Knot, a
registry pipeline) carries the `childsync-proxy` option and
performs the parent's half of delegation sync on its behalf.
It advertises the DSYNC service in the parent zone, receives
the children's NOTIFY, UPDATE and API traffic, applies the
parent's policy with the parent's own code, and pushes every
approved change **to the parent primary** -- as a TSIG-signed
DNS UPDATE, or into a shared database a provisioning system
reads -- rather than into its own copy of the zone, which the
next transfer would replace.

The option implies `childsync`; acceptance is decoupled from
publication (a child's NOERROR means "recorded", as it already
does for the `db` and `zonefile` backends); and the store is
seeded from the served zone on first load so the scanner
never diffs against nothing. The operator guide is
[childsync-proxy.md](childsync-proxy.md); the design is
`docs/2026-09-08-childsync-proxy.md`.


## 2. DNS Transport Signaling

DNS has traditionally been limited to unencrypted UDP and TCP
(Do53). Modern transports -- DNS over TLS (DoT), DNS over
QUIC (DoQ), and DNS over HTTPS (DoH) -- provide integrity
protection and confidentiality. The challenge is discovery:
how does a resolver know that a particular authoritative
server supports DoQ?

TDNS implements transport signaling to solve this.

### 2.1 Authoritative Side: Publishing Transport Signals

When a zone has the `add-transport-signal` option enabled,
tdns-auth synthesizes SVCB records at `_dns.<nameserver>`
for each nameserver identity and includes them in the
Additional section of every response.

Configuration:

```yaml
service:
   name:        TDNS-AUTH
   identities:  [ ns1.example.com., ns2.example.com. ]
   transport:
      type:   svcb
      signal: "doq:30,dot:20,do53:1"
```

The `type` field selects the record type used for signaling:

- `svcb` -- Use SVCB records (recommended, standards-track)
- `tsync` -- Use TSYNC records (experimental alternative)
- `none` -- Disable transport signal synthesis

The `signal` field is a comma-separated list of
`protocol:weight` pairs. Higher weight means the server
prefers that transport. Supported protocols are `udp`, `tcp`,
`doq`, `dot` and `doh`; `do53:N` is the shorthand for `udp:N`
and `tcp:N`, and is published as the two.

The resulting SVCB record looks like:

```
_dns.ns1.example.com. 10800 IN SVCB 1 . local65280="doq:30,dot:20,do53:1"
```

The transport preference is carried in SVCB SvcParam key
65280 (a private-use key). The record is added to the
Additional section of responses, alongside the OPT record.
If the zone is DNSSEC-signed, the RRSIG for the SVCB is
included as well.

The signal is only added when:
- The zone has `add-transport-signal` in its options
- The signal is not already in the Answer section
- The client has not opted out via EDNS(0)

### 2.2 Resolver Side: Consuming Transport Signals

When tdns-imr receives a response with an SVCB (or TSYNC)
record in the Additional section, it:

1. Extracts the transport signal from the `_dns.<server>`
   owner name.
2. Parses the `protocol:weight` values from SvcParam key
   65280.
3. Updates the server's connection preferences in the
   referral cache.

   Cleartext is two tokens, `udp` and `tcp`, each 100 when
   absent. An older signal's `do53:N` is read as `udp:N` and
   `tcp:N`; an explicit `udp` or `tcp` wins over it. The `udp`
   weight caps the share of queries the resolver sends over
   UDP by its own choice: Do53 gets what the encrypted
   weights leave of 100, cut so that its share of first
   attempts is no more than the `udp` weight. The cap is on
   the share: `udp:20,dot:60` sends 20% of first attempts
   over UDP and 80% over DoT, and `udp:0,dot:50` sends every
   first attempt over DoT.
   Port 53 stays the last resort all the same. The `tcp`
   weight only caps the TCP the resolver would choose on its
   own, and tdns chooses none: TCP after a truncation, or
   forced for a large DNSKEY, ignores it, `tcp:0` included.
   A record's `port` applies to `udp` and `tcp` as to the
   other transports it names, but never to `do53`, which is
   ignored in a record with a port. The retry over TCP after
   a truncation goes to the address and port that truncated;
   forced TCP goes to the `tcp` port, or to port 53. Backoff,
   round-trip times and a zone's lameness (a REFUSED for the
   zone) are kept per address, port and transport, so an
   endpoint that refuses holds back only itself: not port
   53, and not a target's other addresses. A token the
   resolver does not know is kept in
   the record and not acted on.
4. Promotes the server's connection mode to "opportunistic",
   meaning the resolver will attempt encrypted transports
   on subsequent queries to that server.

This is entirely opportunistic -- if the encrypted transport
fails, the resolver falls back to Do53. No configuration
is needed on the resolver side for basic signal processing;
it is enabled by default.

### 2.3 Active Transport Discovery

By default, the IMR only processes transport signals that
arrive passively in the Additional section. Two options
enable active discovery:

- `query-for-transport` -- When a transport signal is
  observed in the Additional section, the IMR issues an
  explicit query for `_dns.<server>` to get the full
  signal record. This is opportunistic: only triggered
  when a signal is first seen.

- `always-query-for-transport` -- The IMR queries for
  transport signals whenever it discovers a new
  authoritative server, regardless of whether a signal
  was observed: from a referral's glue, and from the
  address lookup of a nameserver that came without glue.
  This is more aggressive and generates additional
  queries.

A query with strict privacy (the PRIVACY option, level
strict) looks for signals even when neither option is set.
It uses only servers with an encrypted transport. When no
server of the zone is known to have one, the IMR looks up
the signals of the servers it knows nothing about, and waits
for them. It waits up to `tuning.discovery.strict-wait`
(default 2s), and never past the query's own deadline. Only
then does the query fail, with SERVFAIL and an EDE naming the
zone. The lookups go out in cleartext and ask only about the
servers, never about the client's name. A lookup answered
with NXDOMAIN or NODATA is cached like any other negative
answer: until it expires, strict queries to that zone fail
at once, and the first one after it looks again.

The same rule holds for every zone the query passes on the
way. A delegation the IMR has cached is followed without a
query. A zone whose delegation is not cached is asked for
the client's name, so its servers must offer an encrypted
transport too. On a cold cache that starts at the root.
Where the root and TLD servers signal nothing, as on
today's Internet, strict queries fail with an EDE naming
the zone (`.` for the root) until ordinary queries have
cached the delegations above the zone.

Any query, strict or not, waits the same way when none of
its servers has a transport it may use: typically a server
whose only known transport, Do53, is in backoff, because it
answers only over encrypted transports and its signal is not
in yet. The query starts the signal lookups of the servers
it knows nothing about, or joins those already running, and
waits up to `tuning.discovery.strict-wait` before it gives
up. It does not wait on a cached denial of the signal, nor
on a lookup that failed and is cooling down. The same holds
when the query's own attempts used up its servers' only
transport, such as a Do53 query refused by a server that
answers only over encrypted transports: it waits once for
the signal, then tries again.

Additional options:

- `transport-signal-type` -- Selects which record type to
  query for: `svcb` (default) or `tsync`.
- `query-for-transport-tlsa` -- Also queries for TLSA
  records (port 853) when transport signals are found,
  enabling certificate verification for DoT/DoQ.

Configuration (in tdns-imr.yaml):

```yaml
imrengine:
   options:
      - query-for-transport
      - query-for-transport-tlsa
```

### 2.4 The TSYNC Record (Experimental)

TSYNC (type code 65284) is an experimental alternative to
SVCB for transport signaling. It carries the same transport
preference information but in a different format with
additional fields:

```
_dns.ns1.example.com. IN TSYNC . "transport=doq:30,dot:20" "v4=192.0.2.1" "v6=2001:db8::1"
```

Fields:
- **alias** -- FQDN for indirection (like CNAME target),
  or `.` for direct reference
- **transports** -- Transport signal in `protocol:weight`
  format
- **v4addr** -- Comma-separated IPv4 addresses
- **v6addr** -- Comma-separated IPv6 addresses

TSYNC embeds address hints directly in the record, while
SVCB relies on separate A/AAAA records or SvcParam
ipv4hint/ipv6hint. The IMR handles both formats
transparently.


## 3. Experimental Record Types

TDNS implements several record types beyond the standard set.
The dog tool (`dog`) can query and display all of them
natively -- dig cannot decode the private-use types.

Some of these record types are defined and parsed in tdns
but used only as infrastructure by other components -- most
notably tdns-mp (for multi-provider coordination) and
tdns-transport (for the JOSE-based message transport). They
are listed below for completeness; tdns itself does not act
on their semantics.

### DSYNC (RFC 9859)

Delegation synchronization record. Published by the parent
to advertise synchronization schemes for child zones. Now
standardized; see section 1 above.

### DELEG

Experimental record type for enhanced delegation information.
TDNS supports reading, parsing, and serving zones containing
DELEG records, and receiving them via zone transfer.

### TSYNC (type 65284)

Experimental transport signaling record. See section 2.4
above.

### HSYNC3 (type 65285)

Per-provider identity record for multi-provider coordination.
One record per provider in the zone. Defined and parsed in
tdns; used by [tdns-mp](../../tdns-mp/guide/README.md) to
discover peer agents and compute provider groups.

### HSYNCPARAM (type 65286)

Zone-wide policy record for signaling zone-owner intent to
DNS providers. Carries key=value pairs controlling NS
management, parent sync, signer authorization, and
publication of bootstrap records. Defined and parsed in
tdns. The role and NS-management keys are used by
[tdns-mp](../../tdns-mp/guide/README.md); the `pubkey` and
`pubcds` flags are acted on by tdns-auth itself, on a
secondary with `use-hsyncparam` (§1.8).

### JWK

JSON Web Key record (a direct DNS representation of RFC 7517
JWKs), used to publish the public encryption keys of agents
and other multi-provider components. Defined and parsed in
tdns; used by [tdns-mp](../../tdns-mp/guide/README.md) for
agent discovery and by
[tdns-transport](../../tdns-transport/) for the keys that
secure CHUNK payloads.

### CHUNK

Experimental record type that carries JWS(JWE(JWT)) payloads
in JOSE format -- a signed (RFC 7515) and encrypted
(RFC 7516) JWT (RFC 7519). Defined and parsed in tdns; the
actual transport implementation lives in
[tdns-transport](../../tdns-transport/) and the protocol
that uses it is implemented in
[tdns-mp](../../tdns-mp/guide/README.md).


## 4. Post-Quantum Algorithm Support

Post-quantum (PQ) DNSSEC and SIG(0) support has moved to its own guide:
**[pq-dnssec.md](pq-dnssec.md)**. It covers the three-layer architecture
(forked miekg/dns + the `dnssec-algorithms` module + generated
compile-time registration), the supported algorithms and their KSK/ZSK
suitability, per-platform builds, the `algs.list`-based registration
model, the `dns.Algorithm` interface, and PQ policy/rollover.

> The material that used to live here is superseded by that guide. In
> particular the old "blank import" registration model and the
> `dns.Algorithm` interface signature described in earlier revisions of
> this section are **out of date** — see pq-dnssec.md for the current
> `algs.list`/generator model and the correct interface.


## 5. Automatic Key Rollover

TDNS includes a fully automated KSK rollover engine that
reuses the delegation-sync mechanics from §1 (DSYNC
discovery, parallel UPDATE+NOTIFY dispatch, SIG(0)-signed
parent UPDATEs) and the PQ algorithm support from §4 (the
SIG(0) key the engine uses to sign parent UPDATEs can
itself be a PQ key, with no extra configuration).

Because the topic is large enough to need a dedicated
operator manual -- covering the policy YAML, the
`auto-rollover` CLI, the status output, DSYNC-aware
dispatch and verification, fast vs. slow cadences, worked
examples, and the failure model -- it lives in its own
document:

- [Automatic DNSSEC Key Rollovers](key-rollover.md) --
  the operator-facing guide.
- [Rollover Timing Equations](rollover-timing-equations.md)
  -- the canonical cache-flush invariants and timing
  math that the engine must satisfy.
