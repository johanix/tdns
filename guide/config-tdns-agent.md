# tdns-agent configuration

> **Partial.** Only the `parentsync:` block is documented here in full.
> Everything else the agent shares with `tdns-auth`, and is covered there; the
> gaps specific to this page are listed at the end.

`tdns-agent` is the single-provider agent for delegation synchronization. It
shares most of its configuration surface with `tdns-auth` — the same `service:`,
`listeners:`, `apiserver:`, `db:` and `log:` blocks, validated the same way — so
[tdns-auth configuration](config-tdns-auth.md) is the right starting point
today.

Two differences are worth knowing now:

- **The agent does not sign.** The `online-signing` and `inline-signing` zone
  options are rejected for `tdns-agent`, and a zone template's `dnssecpolicy:`
  is not inherited by agent zones.

- **The agent can proxy delegation sync** on behalf of a DSYNC-unaware primary
  (BIND, Knot, NSD) with the `parentsync-proxy` zone option. That path is
  already documented, as an operator how-to, in
  [Agent as a DSYNC proxy](agent-dsync-proxy.md).

- **The agent can front a parent zone** the same way, with the
  `childsync-proxy` zone option: a secondary of the parent that advertises
  and receives the childsync schemes and pushes approved changes to the
  parent primary. It takes the `childsync:` block as tdns-auth does, a
  `delegationbackend` whose store is not `direct`, and -- to push -- a TSIG
  key the primary accepts. The how-to is
  [Agent fronting a parent zone](childsync-proxy.md); `tdns-cli agent config
  check` reports the option on a non-secondary zone and an empty
  `childsync.schemes`.

## The `parentsync:` block

An agent is never a childsync zone, so it reads `parentsync:` and
nothing else of the pair: `childsync:` — including `childsync.policies:` — and
the per-zone `delegationpolicy:` reference that selects a policy all belong on
the tdns-auth parent
([special-features 1.1](special-features.md#11-parent-publishing-dsync)).

Carrying them anyway is harmless but not free of consequence. They are still
*parsed*, so the two failure modes still apply on an agent: an unknown token
under `childsync.policies:` makes the daemon refuse to start, and a zone whose
`delegationpolicy:` names a policy that does not exist is quarantined — for a
policy that would never have been consulted.

What the agent does read:

```yaml
parentsync:
   # Transports to try toward the parent, in preference order. The parent
   # must advertise the scheme in its DSYNC RRset for it to be used.
   schemes: [ notify, update ]
   update:
      keygen:
         algorithm: ED25519
      bootstrap:
         methods: [ at-apex, via-ns ]
      # allow-insecure: true   # lab only; see below
      # report-channel: agent.example.net.
```

| Key | Meaning |
|-----|---------|
| `parentsync.schemes` | which transports to try: `notify`, `update`, `api`. **Empty means nothing is ever forwarded** |
| `parentsync.update.keygen.algorithm` | algorithm for the SIG(0) keypair the agent signs UPDATEs with |
| `parentsync.update.bootstrap.methods` | SIG(0) bootstrap methods this agent will let a parent use; intersected with the parent's advertisement; a parent advertising `manual` alone still gets the bootstrap UPDATE. Omitted means `[ at-apex, via-ns ]`; `at-ns`, the old name of `via-ns`, is refused |
| `parentsync.update.allow-insecure` | act on a parent's SVCB bootstrap advertisement that is not DNSSEC-validated. **Lab only.** Never waives a *bogus* DNSSEC verdict. It does not touch the parent's answers to UPDATEs (below) |
| `parentsync.update.report-channel` | agent domain of an RFC 9567 error-reporting agent. When set, every UPDATE to the parent carries a Report-Channel EDNS option naming it, covered by the SIG(0). Empty (the default) sends none |
| `parentsync.api.*` | credentials for the HTTPS API scheme, one per parent |

The agent authenticates the parent's answers to every UPDATE it sends, as a
child on tdns-auth does (draft-ietf-dnsop-delegation-mgmt-via-ddns-03
§"Mutual Authentication"; [special-features 1.5](special-features.md#after-the-bootstrap-null-updates)):
when it trusts the parent UPDATE Receiver's key -- a DNSSEC-secure KEY RRset at
the DSYNC UPDATE target, named by a secure DSYNC RRset, or a KEY the operator
trusted with `truststore sig0 add --child <target>` and `trust` -- an answer
not signed by that key counts as no answer and the UPDATE is retried. With no
trusted key, once the KEY lookup has settled that, the answers are acted on
unauthenticated; a KEY lookup that fails leaves them disregarded. There is
nothing to configure.

As a parent (`childsync-proxy`) the agent signs its own answers to the
children's UPDATEs with the receiver key the proxy publishes at the parent
primary, once the served zone carries it.

`via-ns` is in the omitted default but is filtered out for every zone this agent
proxies for: it needs the child's KEY at `_sig0key.<child>._signal.<ns>`, and
those names live in the nameserver's zone. Listing it therefore costs a proxy
zone nothing.

**`parentsync.schemes` governs the proxy too, and this is the trap.** A zone with
`parentsync-proxy` sends to the parent *as the child*, so it walks the same
plan a parentsync zone does and reads the same setting. With `schemes:`
empty, every transport is skipped — and the zone is not quarantined. It loads,
serves, and forwards nothing, so the only symptom is silence.
`tdns-cli agent config check` fails on exactly this, and the config written by
`tdns-cli agent config mwe` sets the block for you.

`{ZONENAME}` substitution and the `childsync.*` subtree are documented with the
parent side, in [tdns-auth configuration](config-tdns-auth.md) and
[special-features 1.1](special-features.md#11-parent-publishing-dsync). The
method negotiation — how the agent's `methods:` list is intersected with what
the parent advertises, and why the default is `[ at-apex ]` alone — is in
[special-features 1.5](special-features.md#15-child-pushing-changes).

## Still to document

- The proxy configurations: which combinations of NOTIFY and signed DNS UPDATE
  are supported toward the parent, and how the agent chooses between them.
- `apiserver.agent` and `apiserver.combiner` sub-blocks for multi-app
  deployments.
