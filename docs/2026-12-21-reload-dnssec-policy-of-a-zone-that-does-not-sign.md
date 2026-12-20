# A config reload and the DNSSEC policy of a zone that does not sign (#1000)

Date: 2026-12-21. Code references are to `v2/` at 6dfb4055 unless noted.
This replaces the approach of #1082, which is not merged.

## The problem

A config reload that names a DNSSEC policy for a loaded zone with neither
online- nor inline-signing drops it. The refresh engine's reload branch calls
`syncZoneDnssecPolicyFromConfig`, which returns at once for a zone that does
not sign (`zone_policy_apply.go:400-402`), before any name is recorded. The
parser has already logged "DNSSEC policy accepted". Every tdns-mp signer zone
is such a zone until its signing role comes, so a signer that gets its policy
by a reload cannot start signing (`signing_role.go:114`, "names no DNSSEC
policy") until a restart, whose first load records the name
(`refreshengine.go:882`).

## Rulings (2026-12-20)

1. A reload that names a policy for a loaded zone that does not sign here
   records that name, so a signing role learned later can start signing.
2. Refuse loudly: a reload-time policy change that tdns does not apply is
   never silently dropped or logged as accepted. It gets one WARN naming the
   zone, the old and the new policy, and what the operator must do.
3. Nothing more. Under 200 changed non-test Go lines, under 400 test lines.
   Simple beats exact: no code for unlikely, convoluted corner cases.

## The fix

- `refreshengine.go` (reload branch): the gate before the sync becomes
  `zr.ConfigUpdate && !zd.recordReloadPolicy(kdb, zr.DnssecPolicy)`. For a zone
  that signs, `recordReloadPolicy` returns false and the sync runs as before.
- `recordReloadPolicy` (new): under `policyApplyMu` then `zd.mu` it re-reads
  signs/bound/name. With nothing bound it records the config's name (Info on a
  change). A bound zone keeps its pair and gets one WARN when the effective
  name differs. It resolves, binds, signs and persists nothing.
- One helper, `warnPolicyNotApplied`, for every change that is not applied.
- Two parse lines no longer claim an outcome.

The engine call comes after the error-state and dirty-primary gates
(`refreshengine.go:932-948`), so a name the parser blanked as unusable never
reaches it. Recording happens after the parse, and resolves nothing, so the
ConfLive publish window does not matter for it.

## Log lines (an empty name is shown as "none")

- Info, record: `DNSSEC policy name recorded; the zone does not sign here, so
  nothing is bound` zone, old, new. Only when the name changes.
- Warn, not applied: `DNSSEC policy change not applied` zone, old (kept), new
  (asked for), why, action.
- Parse: "DNSSEC policy accepted" becomes "DNSSEC policy named in the config";
  "DNSSEC policy is none, zone will not be signed" becomes "DNSSEC policy is
  none".
- `refuseIncompatiblePolicyChange` keeps its own WARN text (a lab rig greps it).

## Case table

W = the not-applied WARN; I = the record Info. All rows: stanza edit + reload.

| kind | row | change | behaviour | log |
|---|---|---|---|---|
| A signs | A1, A2, A2c, A2d, A4, A4g, A6 | any | unchanged: the sync | as before |
| A signs | A2a | P->Q, algorithm roll in flight | P kept (was Debug) | W why=a ZSK/KSK algorithm roll is in flight |
| A signs | A2b | P->Q, KSK rollover in flight | P kept (was Info) | W why=a KSK rollover is in flight: ... |
| A signs | A3 | P->none | keeps signing under P (was silent) | W new=none; action: name it again, or remove the signing option and restart |
| A signs | A5 | any, CLI override set | override wins, by design | silent |
| B unbound | B1 | none->P (the issue) | record P | I old=none new=P |
| B unbound | B2, B3 | P->Q, P->none | record Q / none | I |
| B unbound | B4 | P->P | unchanged | silent |
| B unbound | B9 | zone in error state, dirty primary | whole reload skipped before the call | existing |
| C bound | C1, C2, C6 | P->Q, P->none | binding kept | W why=not rebound at a reload; action: put it back, or restart |
| C bound | C3, C4 | P->P, override == bound | unchanged | silent |
| D pending first load | | any | unchanged | none |
| F new zone | | | unchanged: first load records it | |

A record and a later `StartSigning` or `BindPolicyWithoutSigning` leave the
zone in the state a first load with the policy leaves it in: name set, struct
nil, no keys. The signing role then binds and signs with no restart.

## Out of scope, and why

- Kind D, a reload reaching a zone whose first load is pending. Not a loaded
  zone (ruling 1). No WARN either (ruling 2): the pending branch skips the
  reload's merge for every field (`refreshengine.go:837`), and whether the
  reload's name is applied depends on how that first load ends
  (`firstLoadPolicyName`, `refreshengine.go:397-402`). A WARN would be false
  whenever the attempt succeeds. A separate issue if wanted.
- A CLI override that shadows a config change (A5, B5): the override is the
  operator's explicit word, so a config that differs is its steady state.
- Rebinding or unbinding a bound zone that does not sign (C1/C2): it would move
  a key owner's zone to new algorithms at a reload. Ruling 2 says refuse.
- A same-name definition edit on a bound zone that does not sign (C5): the next
  bind or a restart applies it.
- Resolving against the reload's own policies, or queueing refreshers after the
  ConfLive publish: nothing is resolved here; the window is pre-existing.
- Quick successive reloads, partial parses, removed zones re-registered by a
  warning: pre-existing for every refresher field; the fix touches no queueing
  and writes no zone error.
- Making the refusal a zone error, a status entry or a failed reload: ruling 2
  asks for one WARN; an error return skips the zone's refresh.
- Pre-existing gaps to file on their own: the same-name algorithm edit that the
  signing-zone classifier calls no change; the unlocked Debug read of Upstreams
  after the gate; lock-free readers of `DnssecPolicyName` in the API.
- The tdns-mp re-pin that brings this to the rig, and rig script updates.

## Accepted costs

- A3 and C WARNs repeat at every reload while the config differs from what is
  bound: the change is still not applied. Same-name reloads are silent.
- A zone that does not sign no longer reaches the sync on reload, so a daemon
  with no keystore no longer logs "nil zone or keydb" for it.
- The test for a zone that signs covers only the fast path; the re-check under
  the locks would need a hook in non-test code.

## Size

Non-test Go: about 100 changed lines. Tests: about 220 lines, one new file
(`v2/reload_policy_record_test.go`).
