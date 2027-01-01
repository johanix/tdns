# The summary report

**Date:** 2027-01-01
**Status:** implemented.

tdns-stats and tdns-console need a cheap snapshot of a daemon: memory, and
whether the zones it holds are well. Fetching `zone-sizes` or `list-zones`
and adding them up is the work this report exists to avoid.

## What it is

`POST /api/v1/stats` with `{"Command":"summary"}`, read-only, from
tdns-auth and from tdns-imr.

| | tdns-auth | tdns-imr |
| --- | --- | --- |
| `memory` | bytes the Go runtime has obtained from the OS | the same |
| `zones` | how many zones the server holds | absent |
| `zones_error` | how many of those `list-zones` would show as error | absent |
| `records` | the kept record counts of the published versions, added up | absent |
| `uptime` | absent | seconds since the daemon started |
| `cache_rrsets`, `cache_rrs` | absent | RRsets in the cache, and the records in them |
| `trust_anchors` | absent | loaded trust-anchor keys: name, algorithm, public key |
| `forward` | absent | forward zones and their upstreams, when any are configured |
| `inbound` | absent | listeners: address, port, protocol |
| `outbound` | absent | transports the resolver can use toward upstreams |

`summary` has no query numbers. Those come from `queries`.

A zone in error is one `zoneProvisioning` labels `error`: it is refusing
queries, or it has never loaded and something is wrong. A zone whose
record count is unknown adds nothing to `records`.

On tdns-imr, a negative cache entry counts as an RRset and adds no
records. A DS trust anchor whose DNSKEY has not been matched yet is not
listed: there is no public key to show. Cache size in bytes is left out.

An older daemon refuses `summary` as an unknown command. The client treats
that as "up, but no summary", not as down.

## CLI

- `tdns-cli auth stats summary`
- `tdns-cli imr stats summary`

`--json` prints the report as JSON.
