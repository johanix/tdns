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
| `cache_entries`, `cache_size`, `cache_limit` | absent | the cache, as `imr-dump-tuning` already reports it |

`summary` has no query numbers. Those come from `queries`.

A zone in error is one `zoneProvisioning` labels `error`: it is refusing
queries, or it has never loaded and something is wrong. A zone whose
record count is unknown adds nothing to `records`.

An older daemon refuses `summary` as an unknown command. The client treats
that as "up, but no summary", not as down.

## CLI

- `tdns-cli auth stats summary`
- `tdns-cli imr stats summary`

`--json` prints the report as JSON.
