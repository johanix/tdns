# Query statistics in tdns-auth

**Date:** 2026-12-27
**Status:** implemented: `off`, `basic` and changing things at run time in
#1430, `zones` in #1431, stacked on it. What section 7 asks for holds.

## 1. The requirement

An auth server's job is to answer queries, not to count them. So:

- collecting statistics can be turned off, and changed on a running
  server;
- turned off, it costs very close to nothing;
- turned on, it never makes a reply wait. If the two conflict, a count is
  lost, not a reply.

## 2. What there is today

tdns-auth has counted queries per transport since #1234 (#1228). The
totals are always on. Only the per-client rows have a switch,
`authengine.client-stats.enabled`, and it is read at startup.

Every query updates the same few shared words: about four atomic writes,
and one clock read. Cores that answer queries at the same time compete for
them.

## 3. Levels

| Level | Collects |
|---|---|
| `off` | nothing |
| `basic` | one set of counters for the whole server |
| `zones` | `basic`, and the same set for each configured zone |

The set of counters is 16 numbers:

- **queries by transport (6):** Do53/UDP, Do53/TCP, DoT, DoQ, DoH/2 and
  DoH/3. DoH/2 is every DoH query that did not come over HTTP/3, so it
  includes HTTP/1.1, as in today's reports;
- **replies by response code (8):** NOERROR, FORMERR, SERVFAIL, NXDOMAIN,
  NOTIMP, REFUSED, BADVERS and other. NODATA is a NOERROR;
- **no reply (1):** queries that were not answered, so that the response
  codes and this add up to the queries (decided 2026-12-27);
- **TC (1):** replies sent with the TC bit set.

They are separate counts, not combinations: the report says how many
queries came over DoT and how many were answered NXDOMAIN, not how many
NXDOMAINs went over DoT.

A query is what it is today: opcode QUERY with a question. NOTIFY and
UPDATE are not counted. A zone transfer is one query, with the response
code of its first message. A request whose TSIG fails is not counted on
Do53 and DoT, as today.

**`zones`.** A query is counted for the zone its name is in, also when that
zone's answer is an error. A query for a name in none of the server's
zones, most of them REFUSED, is counted in one shared "no zone" row, so the
rows add up to the server's own counters. So is a query that the server
answers without looking for a zone: one for `authoritative.arpa`, and those
that `debug-do53-queries-refused` refuses. Looking for the zone only to
count it would be work the reply does not need.
Names that are asked for are never stored, so queries for junk names
cannot use up memory.

**Not collected:** query types. They say what clients ask for rather than
how the server is doing, and would about double the set. They can be added
later without changing anything here.

## 4. Turning it on and off

```yaml
authengine:
   stats:
      level: basic   # off | basic | zones
```

- **Default:** `basic` (decided 2026-12-27, after `off` first). It costs
  less than the totals that were always counted before, and with it every
  server has its counters from the start. `off` is for those who want the
  last of the cost gone, and to rule the counters out when looking for a
  fault.
- **Reload:** applies the configured level only when it is not the one the
  previous load of the config had. A reload for some other reason leaves a
  level set at run time alone (decided 2026-12-27).
- **API:** the level is shown and set through `/stats`. This is the main way
  to change it: the most likely one to do so is tdns-console, so that
  nobody has to log in to the nameserver. Reading it is allowed for a
  `read-only` client; setting it needs `read-write`, as reload does.
- **Command:** `tdns-cli auth stats level [off|basic|zones]` does the same
  through the same API, and `--client-stats` for the per-client rows.
- **Not saved:** a level set at run time lasts until a restart, or a reload
  with another configured level. Both go back to the config.
- **Reading:** `tdns-cli auth stats queries [--by-zone] [-z zone] [--reset]`.
  The zones' rows are sent only when asked for, so that a program that polls
  the totals does not get 10,000 rows each time. A reset clears everything,
  also with `-z`.

Every report says which level is running, which one the config has, and
when the period started. A program can then show "not counted" instead of
0 when the level is `off`, and that a level is only temporary. The reply to
setting a level says the same, so the caller sees what it got.

The per-client switch is shown and set the same way, by the same roles, and
a reload treats it the same way.

Going to `off` frees the counters. Going from `basic` to `zones` starts a
new period, so that the zones and the total cover the same time.

**Per-client rows** stay a separate switch, off by default, but can also be
changed on a running server. They keep the split by PRIVACY level, which
needs a look through the EDNS options of every query and so has no place
in `basic`.

## 5. How it works

**Off.** One atomic pointer holds everything that is being collected,
per-client rows included. It is nil when nothing is. Each query loads it
once and, when it is nil, calls the handler as if there were no counters:
no clock read, no allocation, no wrapped writer, no write to shared
memory. The pointer is only written when the level changes, so every core
can keep its own cached copy.

**On.** Each set of counters is kept in 16 copies. A query picks one at
random and adds to it; reading adds the copies up. A copy is 16 numbers of
8 bytes, 128 bytes, so no two copies share a cache line. There are no
locks and no clock read. The report has the start of the period, but no
"last seen".

**Where the reply is seen.** The response code and the TC bit are read
from the reply by a wrapped writer. On Do53 it sits outside
`udpTruncate`, which sets TC, so that it sees the reply as it is sent, and
inside `TsigSigningHandler`. Before, the counter sat inside the truncation.
The wrapper needs
`Unwrap()`, which the transfer ACL and `requestWire` use to find the
connection, and the HTTP/3 check must be made on the writer before it is
wrapped.

**Finding the zone.** `DefaultQueryHandler` already looks up the zone. With
`zones` on it tells the wrapper which one it found, and at the other levels
it does not look for the wrapper. A DS query at a zone's
apex counts for the parent when the parent answers it. No second lookup of
the zone.

**Counting for a zone.** With `zones` a query is counted once, in its
zone's set or in the "no zone" one, and the server's totals are the sum of
them. The sets are found by zone name in a map that is read without locks.
A zone gets its set with its first query. A zone that is removed keeps it
until the next reset, so that the rows still add up; a zone that is
replaced, by a reload say, goes on with the one it had.

**Changing level or resetting** swaps the pointer. A query in progress may
then add to the old counters, and that count is lost. Today a reset waits
for such queries. That needs two more shared writes for every query, which
is not worth it.

**Memory.** About 2 kB for `basic`. `zones` adds 2 kB for each
zone that has had a query: at most 20 MB for 10,000 zones.

## 6. Measurements

A microbenchmark on an Apple M4 with a handler that does nothing, so these
are the costs of the counting alone. "8 cores" is the time between
finished queries with 8 cores working, so one query uses up to 8 times
that much CPU time.

| | 1 core | 8 cores | allocations |
|---|---|---|---|
| no counters | 1.9 ns | 0.33 ns | 0 |
| today's counters | 35 ns | 126 ns | 0 |
| prototype, `off` | 2.8 ns | 0.54 ns | 0 |
| prototype, `basic` | 20 ns | 20 ns | 1 (32 bytes) |

- `off` adds about 1 ns per query.
- Today's counters get slower with more cores: at worst about 1 µs of CPU
  per query when 8 cores do nothing else. A real server spends far more
  time between counts, so its cost is somewhere between 35 ns and that.
- For scale: 280k queries/s on 7 cores, from
  `2026-08-29-do53-udp-performance.md`, is about 25 µs of CPU per query.
- The prototype's allocation can be avoided on Do53, where the truncating
  writer is already allocated and has room for the two values.

The finished code, with the handler also noting the zone of each query
(`BenchmarkAuthStats`; same machine, a handler that does a little more than
in the table above):

| | 1 core | 8 cores | allocations |
|---|---|---|---|
| no counting code | 2.7 ns | 0.5 ns | 0 |
| `off` | 5.4 ns | 1.7 ns | 0 |
| `basic` | 23 ns | 18 ns | 1 (32 bytes) |
| `zones` | 36 ns | 21 ns | 1 (32 bytes) |

Noting the zone costs `off` between 1 and 2 ns: it has to look whether
queries are counted per zone. The benchmark has one zone; with many, finding
a zone's set costs more when it is no longer in the CPU's cache.

**On a real server** (2026-12-28). `dnsperf` against a tdns-auth on Linux
with one core and one socket, on machine L16 of
`2026-08-29-do53-udp-performance.md`. All five builds have that document's
change of 2026-12-28 (#1435), which grows the stack of a query's goroutine
once. Six builds of each with different code layouts, 36 interleaved rounds,
no query lost. The table shows the CPU time per query, and what it is more
than with no counting code (95% interval):

| | 10 zones | | 10,000 zones | |
|---|---|---|---|---|
| no counting code | 11.43 us | | 13.22 us | |
| the counters before this change, always on | 11.52 | +0.11 ± 0.08 | 13.37 | +0.14 ± 0.12 |
| `off` | 11.42 | 0.00 ± 0.08 | 13.23 | +0.02 ± 0.05 |
| `basic` | 11.53 | +0.12 ± 0.09 | 13.37 | +0.11 ± 0.07 |
| `zones` | 11.68 | +0.26 ± 0.08 | 13.50 | +0.28 ± 0.09 |

- `off` cannot be told apart from no counting code.
- `basic` costs what the counters before it did on one core, about 1%, and
  `zones` about 2%.
- The `off`, `basic` and `zones` rows are from the code with all three
  levels. The code with only `off` and `basic` gave the same for those two.
- Without #1435 `off` cost 1-2% more than no counting code. That was not
  the counting: any function added to the call chain made the copying of
  the stack dearer.

## 7. What must hold before it is merged

1. A benchmark in the tree: `off` allocates nothing and adds at most a few
   nanoseconds.
2. `dnsperf` against a real tdns-auth on Linux, as in the performance
   document, with interleaved runs of: no counting code, today's code,
   `off`, `basic` and `zones`. `off` cannot be told apart from no counting
   code. *(Holds, see section 6.)* Those runs drift by about 2%, so the benchmark covers anything
   smaller. #1428 must be fixed first: it makes a query cost more the
   more zones there are, and would hide the differences.
3. Tests that the level can be changed and the counters reset while
   queries are being answered, under the race detector, and that the rows
   of `zones` add up to the total.
4. Tests that a reload with the same configured level keeps one set at run
   time, and that a reload with another level applies it.

## 8. What changes for others

- `stats client-transports` has no totals unless the per-client rows are
  on. tdns-ops shows those totals and needs to read the new report.
- With the default `basic`, a server that is upgraded goes on counting its
  totals, but they are in another report (`stats queries`).
- The dashboard planned for tdns-stats takes its query load from the totals
  that are always counted today. With `off` there are none, so its `summary`
  report needs the level, and a graph should have a gap rather than zeros.
- tdns-console gets two more actions: the level and the per-client rows.
  It should say so when a server runs at another level than its config,
  since a restart will change it back.
