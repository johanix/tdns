# What an auth server's failed attempts were

**Date:** 2026-12-25
**Status:** implemented on branch `claude/auth-fail-details`.

## 1. Why

`stats auth-transports` shows how many of the resolver's attempts at each
auth server failed (FAIL), and nothing about what failed. On a resolver in
use, two servers had more than 5000 fails each and no answers, and the
report could not say for which zone, over which transport, or how they
failed. The log has a line per failed
exchange, but without the server's name or the zone.

Fails are rare. Of about 5000 servers held there, fewer than 40 had any
and about 15 had more than 5. So details can be kept per server, as long as a server
that fails all the time cannot fill the memory.

## 2. What is kept

Each server keeps its N latest distinct fails, the latest first. Two
failed attempts are the same fail when all of these are the same:

- the **zone** the server was asked for;
- the **transport** that was on the wire, as FAIL counts it;
- the **address** dialed, with the port when it is not the usual one.
  Without it, "IPv6 is broken and IPv4 works" cannot be seen;
- the **kind** of error: `timeout`, `refused`, `unreachable`, `reset`,
  `tls`, `wrong-reply` (a reply that does not answer the query) or
  `other`.

The error's text is not part of it: it can name the local port, so each
timeout would be a new fail.

For each fail the server keeps a count, how many of those were probes, the
time of the latest, and the latest one's error text, cut to 200 bytes and
with unprintable characters replaced, since a server can put text of its
own in it.

**Probes.** When every endpoint of a zone is in backoff, the resolver still
sends a query to one of them, at most one per client timeout
(`cache/backoff_probe.go`, #1217). Those count in FAIL when they fail, and
a dead zone that clients keep asking for collects them by the thousand.
The separate count tells them from ordinary queries.

**The query.** Each fail also keeps the latest attempt's query, overwritten
as the time is: the name and type the server was asked, the DNS client's
question that led to it, and the client's address. The two questions differ
when a CNAME was followed, or when the attempt was a lookup the resolver made
to answer the client. The server's fail alone does not lead back to the name
that was asked for: with two servers timing out, the log had the CNAME's
target, and the alias the client asked for was nowhere.

The query is not part of what makes two fails the same one. If it were, a
client asking for many names would push everything else out of the list.

A lookup without a client behind it has no client question ("internal"). So
have lookups that start from a context of their own, such as a transport
signal's, also when a client's query set them off. A question asked over the
API is shown as from "imr query".

The client's question and address tie a client to a name it looked up. They
are kept in memory and in this report only, never logged. The report is
bounded: one query per fail, N fails per server, gone with a reset or a
restart. A log would keep every one of them until it is rotated, and longer
where it is archived. Whoever may read the resolver's API can see them, and a
web page that shows the report should ask for a login.

## 3. Bounds

A fail seen before counts up and moves to the front. A new one, when the
list is full, drops the one seen longest ago. FAIL itself counts them all,
in the same locked step, so the report can say how many fails are not
itemised.

`imrengine.tuning.auth-fail-details` is N: default 10, at most 100, and 0
keeps no details. One knob rather than two: 0 is the off switch. A reload
applies it. A lower number holds in the report at once, and for what a
server keeps from its next fail.

With 0 a client's query costs one check of the setting, and a fail is
counted as before. Otherwise each client's query carries its question and
address along, a couple of small allocations, whether it fails or not. A fail costs a search of at most N
entries. A fail takes well under 1 kB, its names included, unless they are
unusually long. 5000 servers with 10 fails each, which is not expected,
would take a few tens of MB.

## 4. When they go

They are cleared with the counters (`--reset`).

When a server is evicted (`auth-server-slots`) its fails move to one list
that all evicted servers share, with the server's name on each. A server that
never answers is little used, so it is among the first to be evicted. Without
the list its fails, the ones worth reading, went first: on a small public
resolver, 151 of 201 fails were gone after 33 hours.

The list holds the 100 latest (`cache.MaxEvictedFails`), however many servers
are evicted: at well under 1 kB each, less than 100 kB. That resolver had
about 45 distinct fails in those 33 hours, evicted servers or not, so 100 is
some three days of them. It is a constant, not a knob. The same fail of the
same server is one entry, also when the server has come back and been evicted
again. A fail that a query still holding an evicted server records goes there
too. What the list has dropped is still counted, as not itemised. With
`auth-fail-details` 0 nothing is added and nothing shown.

## 5. API and CLI

`imr-auth-transports` takes `"fails": true`. The report then has
`fail_details` (N as it stands), and each row `fails` and
`fails_not_itemised`. Without it the report is as it was. A client tells a
resolver without this feature by the absence of `fail_details`. The evicted
servers' fails are in `evicted_fails`, each with its `server`. A selection by
server name or by zone applies to them.

`stats auth-transports --fails` lists them after the table.

The log line for a failed exchange now names the server and the zone.

HTTP/3 attempts that HTTP/2 was tried after are not in FAIL, which counts
the exchange as a whole, so they are not here either. DOH/3 counts them.

## 6. Not in this change

- Probing a long-dead endpoint less often. The probe count shows first
  whether it matters.
- A FAIL column per transport in the table: `--json` has the counts
  (`failed`).
