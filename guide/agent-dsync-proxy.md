# Operator guide: tdns-agent as a DSYNC proxy

This describes how to run tdns-agent as a SECONDARY that forwards
delegation-sync to the parent on behalf of a primary that is DSYNC-unaware
(BIND9, Knot, NSD, etc.). The agent forwards via whichever scheme the
parent advertises: a generalized NOTIFY (the parent re-scans the child), or
a signed DNS UPDATE (the agent sends the delegation records directly).

This proxy is one of the three delegation-sync roles; for how it fits with
the parent and self-syncing-child roles see
[Special Features §1.6](special-features.md). For the design rationale see
`../docs/2026-06-22-DONE-agent-dsync-proxy-for-clueless-primary-plan.md`.


## When to use this

Your zone's primary cannot speak DSYNC — it will never discover the
parent's DSYNC RRset, and it will never tell the parent to update the DS
or the delegation. But the primary CAN publish a CDS/CDNSKEY (RFC 7344)
and/or a CSYNC (RFC 7477) in the zone — that is the standard, vendor-
neutral way for a child to signal "please sync me."

Run tdns-agent as a secondary for that zone. On each incoming AXFR/IXFR it
watches for changes to the zone's CDS, CSYNC, NS+glue, or DNSKEY and, when
something changes, forwards the matching NOTIFY to the parent's DSYNC
NOTIFY receiver. The parent then re-scans the child and applies the change.
The primary stays exactly as it is.


## Requirements

- The PARENT publishes a DSYNC RRset (e.g. tdns-auth with
  `childsync`). The proxy uses whichever scheme it advertises:
  NOTIFY (for CDS/CSYNC) and/or UPDATE. When both are advertised, UPDATE is
  preferred (it lands the change in one round-trip and works for unsigned
  zones).
- For the NOTIFY scheme: the PRIMARY publishes CDS/CDNSKEY and/or CSYNC when
  it wants the parent updated (its own tooling). A tdns signer (tdns-auth,
  tdns-signer) publishes the CDS its keys call for on its own, for every zone
  whose keys it manages, whether or not it has `parentsync` (the DNSSEC
  policy's `cds:` setting). For the UPDATE scheme: the agent needs a SIG(0)
  key the parent trusts (see "UPDATE proxy" below).
- The AGENT is a secondary for the zone (transfers it from the primary)
  and can reach the parent's advertised target.


## Configuration

On the tdns-agent, configure the zone as a normal secondary and add the
`parentsync-proxy` option:

```yaml
zones:
   child.example.:
      type: secondary
      primaries:
         - addr: 192.0.2.10:53      # the DSYNC-unaware BIND/Knot primary
           key:  NOKEY              # no TSIG; trust this primary by address
      store: map
      options:
         - parentsync-proxy
```

Notes:

- `parentsync-proxy` is valid ONLY on a tdns-agent secondary zone. On
  any other app type, or on a primary zone, it is rejected with a config
  error (so a misconfiguration is loud, not silent).
- It is independent of `parentsync`. Use `parentsync-proxy`
  when the agent forwards on behalf of a clueless primary; use
  `parentsync` when the agent/auth IS the child syncing its own
  delegation.
- For the NOTIFY scheme no SIG(0) key is needed (a NOTIFY is a contentless
  "come re-scan me" signal). The UPDATE scheme DOES need a SIG(0) key — the
  agent generates it and you publish its public KEY at the primary (see
  "UPDATE proxy" below). The agent never authors anything else in the zone.
- The UPDATE form is REPLACE by default (delete the RRset, re-add the
  current members — idempotent and self-correcting). To use delta instead,
  set the `parent-update: delta` auth option under `authengine.options`.


## What triggers a NOTIFY

On each incoming transfer the agent diffs the new zone against the one it
was serving. The mapping from "what changed" to "what is forwarded":

| Change in the transfer            | NOTIFY sent to parent |
|-----------------------------------|-----------------------|
| CDS RRset changed                 | NOTIFY(CDS)           |
| DNSKEY RRset changed              | NOTIFY(CDS)           |
| CSYNC RRset changed               | NOTIFY(CSYNC)         |
| NS RRset or glue (A/AAAA) changed | NOTIFY(CSYNC)         |

The DNSKEY→NOTIFY(CDS) and NS/glue→NOTIFY(CSYNC) rows are intentional:
even if the primary changed keys or nameservers without (yet) republishing
the CDS/CSYNC, the agent nudges the parent to re-scan. A NOTIFY is cheap
and the parent decides for itself — it ignores a NOTIFY it has nothing to
do about.

Both can fire from one transfer (e.g. a CDS change and an NS change → both
NOTIFY(CDS) and NOTIFY(CSYNC)).


## What does NOT trigger a NOTIFY

- A bare SOA-serial bump with no change to CDS/CSYNC/NS/glue/DNSKEY. The
  trigger compares RRset CONTENT, not the serial.
- Re-transferring content the agent already forwarded. Because the agent
  diffs against what it is currently serving, a change fires exactly ONCE
  — on the transfer where it appears. A parent that is slow to absorb does
  NOT get re-NOTIFYd on every refresh; there is no NOTIFY storm.


## UPDATE proxy (parent advertises DSYNC UPDATE)

When the parent advertises the UPDATE scheme, the agent can send the
delegation records (NS + glue + DS) to the parent directly in a signed DNS
UPDATE, rather than asking it to re-scan. This is preferred over NOTIFY
when available, and — unlike NOTIFY — it works for an UNSIGNED zone too
(there is no CDS/CSYNC to scan, but the NS/glue can still be synced).

The DS it sends is what the zone's CDS asks for, when the primary publishes
one: that is the primary's statement of what the parent should hold. A
retired KSK is still published, and so is one whose DS is not due yet, so
the published keys are not that statement. Without a CDS, the DS is that of
the published SEP keys. The RFC 8078 delete CDS, exactly one record
`0 0 0 00`, withdraws the parent's DS. Any other CDS RRset holding an
algorithm-0 record is malformed, and leaves the parent's DS alone, as a parent
reading it would. The API scheme sends the same DS from the CDS (an empty DS
RRset for the delete), and no DS without one. At startup
the agent compares the parent's DS with the CDS, so a KSK change it missed
while it was down is caught.

The parent must trust the UPDATE. It does so by the SIG(0) key that signs
it: the agent signs AS the child, with a key whose public KEY is published
at the child apex (exactly how a DSYNC-native child is trusted). Since the
agent is only a secondary, it cannot publish that KEY itself — you publish
it once at the primary.

**Bootstrap, step by step:**

1. Enable `parentsync-proxy` on the zone (above) and start/reload the
   agent. If the parent advertises UPDATE and no KEY is published yet, the
   agent generates a SIG(0) keypair and records a warning on the zone.
2. Ask the agent what to publish:

   ```
   tdns-cli agent zone parentsync status -z child.example.
   ```

   The report lists the schemes in `parentsync.schemes` order, each usable
   or skipped with the reason, then the detail for each. In the waiting
   state the UPDATE part prints two records to add at the primary apex:
   the agent's **KEY** RR, and an **HSYNCPARAM** record with the `pubkey`
   flag. (The `pubkey` flag tells every provider of the zone to republish
   the apex KEY — so the bootstrap works even with multiple providers.)
3. Add those two records to the zone at the primary. They transfer in to the
   agent on the next refresh.
4. Once the agent sees its KEY at the apex, `parentsync status` reports READY,
   and the waiting warning on the zone clears with the transfer that brought
   the KEY in. The agent runs the self-signed SIG(0) ceremony with the parent
   once per zone, before the first proxied UPDATE, and then starts proxying.

**READY means "the agent can sign", not "the parent trusts it".** The ceremony
is a separate step and can be refused: the parent's advertised bootstrap
methods may not intersect the agent's `parentsync.update.bootstrap.methods`
(a proxy drops `via-ns` from that set, since RFC 9615 `_signal` names live in
the nameserver's zone). The UPDATE scheme is then skipped and the log says
why; NOTIFY may still apply. A parent that advertises `manual` alone does get
the ceremony: its operator then has to trust the key before the parent takes
the agent's UPDATEs.
Once the parent does trust the key, a later `BADKEY` re-runs the ceremony
automatically, with no operator action.

The UPDATE part of `parentsync status` reports one of three states:
`waiting-for-key` (publish the printed records), `ready` (operating), or
`foreign-key` (a KEY the agent does not own occupies the apex — remove it, or
UPDATE-proxy cannot work; NOTIFY may still apply). It is there only when
`update` is in `parentsync.schemes` and the parent advertises UPDATE; when the
parent does not, the UPDATE line says so and there is nothing to publish.
`zone proxy-key`, which printed the UPDATE part alone (with a fourth state,
`update-unsupported`, for a parent without UPDATE), is a deprecated alias.

On startup the agent also does a one-time parent-vs-child reconcile: if the
delegation drifted while the agent was down, it sends one UPDATE to fix it
— but it does NOT re-send on every restart when nothing changed.


## Limitations

- The agent must be able to reach the parent's advertised target.
- UPDATE-proxy for a zone served by multiple providers relies on the
  HSYNCPARAM `pubkey` flag to get the agent's KEY published across all
  providers; the primary must support adding that record.
- A `foreign-key` state (a KEY at the apex the agent does not own) disables
  the UPDATE proxy for that zone until resolved; NOTIFY may still apply.


## Verifying

- Change the CDS (or CSYNC, or NS/glue) at the primary, let the agent
  transfer the zone, and watch the agent log for either
  `parentsync-proxy: forwarded NOTIFY(...) to parent` (NOTIFY scheme)
  or `proxied ... UPDATE to parent ... (rcode NOERROR)` (UPDATE scheme).
- For the NOTIFY scheme on a tdns-auth parent, the incoming NOTIFY routes to
  the scanner (`CheckCDS` / `ProcessCSYNCNotify`), which queries the child
  and applies the change. For the UPDATE scheme the parent applies the
  records directly after validating the SIG(0) signature.
- `tdns-cli agent zone parentsync status -z <zone>` reports at any time which
  schemes can reach the parent and why the others cannot, the UPDATE-proxy
  state, whether the parent's delegation is in sync with the zone, and the
  zone's `delegation-sync-warning`.
