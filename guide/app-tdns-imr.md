# tdns-imr

A simple DNS IMR (Iterative Mode Resolver, i.e. a recursive DNS nameserver).

For the configuration file, see
[tdns-imr configuration](config-tdns-imr.md).

Features:

- **tdns-imr** does recursive lookups, caches intermediate referrals and final
  response (if any)

- incoming queries are first matched against the cache before initiating
  lookup via external queries

- supports modern DNS transports (DoT, DoH and DoQ) in addition to Do53 (UDP/TCP).

- sends at most 1232 bytes in a UDP answer, whatever size the client
  advertises: many networks drop the fragments of larger ones. A longer
  answer is truncated, and the client asks again over TCP.

- answers `_dns.resolver.arpa. SVCB` with the encrypted listeners it runs,
  so that a client that knows only its address finds them (DDR, RFC 9462);
  `resolver.arpa` is never forwarded or iterated. See
  [DDR](config-tdns-imr.md#discovery-of-designated-resolvers-ddr).

- besides full iteration, supports **stub zones** (iterate against named
  authoritative servers) and **forward zones** (hand the query to an upstream
  recursive resolver, per zone or for everything). See
  [Resolution modes](#resolution-modes-iteration-stubs-and-forwarding) below.

- consumes transport signals from authoritative nameservers — when an
  SVCB record at `_dns.<ns>` arrives in the Additional section (or via
  active discovery, see `query-for-transport` /
  `always-query-for-transport`), tdns-imr parses SvcParam key 65280,
  updates the server's transport preferences in the referral cache, and
  promotes the connection mode to "opportunistic" so subsequent queries
  attempt the preferred encrypted transport. TSYNC is supported as an
  alternative carrier. It records the DNSSEC validation state of each
  SVCB RRset a signal is read from: Secure, Insecure or Bogus when the
  RRSIG comes with it and the keys are at hand, and otherwise unknown
  until the lookup of `_dns.<ns>`. Through an AliasMode record it records
  every hop. `dump zone servers` shows it.

  A record whose TargetName is not `.` sends the transports it names to
  that host, at the record's port or theirs; `udp` and `tcp` go there like
  the others, and a `do53` in such a record is ignored. Such a record is honoured only
  when the RRset it came in validated Secure; otherwise it is ignored whole,
  with a debug line and the `ignored_redirects` counter of `stats
  auth-transports`, and an undecided one starts the lookup of `_dns.<ns>`.
  Records with TargetName `.` are honoured either way. The target's
  addresses are looked up in the background through every server's default
  endpoints; until they are known the transport stays on the nameserver
  itself. When every address of a target is backed off, the query goes on
  to the nameserver's other transports, ending at Do53 on port 53; a udp or
  tcp endpoint that has no usable address gives way to the nameserver itself
  on port 53. Backoff and RTT are kept per address, port and transport.
  `dump zone servers` shows the targets (`Signal targets`).

  A signal may name any port except those on the Fetch Standard's bad-port
  list (https://fetch.spec.whatwg.org/#port-blocking: SSH, SMTP and the
  like), which browsers refuse for HTTPS records too; 53, 853 and 443 are
  never refused. A record with such a port is used as one about the
  nameserver itself without a port: its transports go to the nameserver
  on their default ports, with a debug line.

  An AliasMode record at `_dns.<ns>` delegates the whole signal: tdns-imr
  takes the signal of the RRset the alias leads to, from the Additional
  section when it was injected beside the alias, and otherwise by looking up
  each hop in the background, at most three. A hop whose lookup failed is
  looked up again once 30 seconds have passed, when a response or a query
  next brings the alias. A target at the end of that path is honoured only
  when every RRset on it validated Secure; records
  with TargetName `.` are inherited whatever the state. An alias to `.`, a
  loop, or a longer path gives no signal.

  See section 2 of [TDNS Special Features](special-features.md) for the
  full picture.

## Resolution modes: iteration, stubs, and forwarding

For any given query the resolver answers from cache when it can, and otherwise
resolves in one of three ways.

**Iteration** is the default: walk the delegation tree from the closest known
zone cut (ultimately the root hints), following referrals, with RD=0 queries
to authoritative servers.

**A stub zone** (`imrengine.stubs:`) pre-seeds the resolver's knowledge of a
zone with named authoritative servers, so iteration for names in that zone
starts there instead of at the root. It is still iteration: RD=0, referrals
below the stub are followed, and the stub's servers must be authoritative.
Use it when a zone is not reachable through the public delegation tree — a
lab parent, a split-horizon internal zone.

**A forward zone** (`imrengine.forward:`) sends the query as a *recursive*
query (RD=1) to one or more upstream resolvers and treats the response as
final — for names under the forward zone, tdns-imr behaves like a stub
resolver toward its upstream. `zone: .` forwards everything. Use it when the
upstream should do the resolving: a central resolver behind a restrictive
firewall, a filtering resolver, or an encrypted-transport hop
(DoT/DoH/DoQ, with certificate verification) to a resolver you trust.

Which mode a query uses is decided per qname:

1. The **most specific** configured forward zone matching the qname wins.
2. A configured stub zone that is **more** specific than that forward zone
   overrides it — so a lab stub can punch a hole in a `zone: .` forward.
3. No forward match: iteration (seeded by any matching stub).

Zone cuts learned from referrals along the way never override a configured
forward zone.

Details of forwarding behaviour:

- **Upstream selection** is ordered failover: upstreams are tried in
  configured order and the first usable response wins. A response counts as
  usable when it is NOERROR or NXDOMAIN and parses as an answer or a
  well-formed negative; SERVFAIL/REFUSED, timeouts, and referral-shaped
  responses move on to the next upstream.
- **Forward-only**: when every upstream of the matching zone has failed, the
  client gets SERVFAIL. There is deliberately no fallback to iteration — an
  operator who confined a zone to an upstream does not want its queries
  leaking to the delegation tree when the upstream is down.
- **DNSSEC**: forwarded answers go through the resolver's own validation
  against its own trust anchors, exactly like iterated answers. Forwarded
  queries carry CD=1 so the upstream hands over data (and RRSIGs) its own
  validator would suppress — the local verdict stays independent. The chain
  is fetched lazily, bottom-up: validating an answer triggers a DNSKEY query
  for the signer zone, validating that DNSKEY triggers a DS query, and so on
  up to a trust anchor — each of these forwarded to the same upstream, so
  validation works even when the upstream is the only reachable resolver.
  There is no way in plain DNS to request the whole chain in one round trip
  (RFC 7901's CHAIN option exists but is essentially undeployed), so first
  contact with a zone costs a short burst of chain queries — typically
  answered from the upstream's cache in one round trip each — and the
  validated keys are cached here, so the burst is per zone per TTL, not per
  query. AD is set only on local validation. Per-zone `trust-ad: true`
  instead adopts the upstream's AD bit, for positives and negatives alike;
  because that bit would otherwise be spoofable, `trust-ad` requires every
  upstream of the zone to be encrypted and verified; one that is not is
  quarantined (see **Quarantine** below).
- **Transports**: each upstream has its own transport (`do53`, `tcp`, `dot`,
  `doh`, `doq`) and port. Encrypted upstreams verify the server certificate
  by default (`tls-server-name`, or the upstream IP in a SAN), with
  `insecure: true` as an explicit per-upstream opt-out for self-signed lab
  certificates. This is independent of — and stricter than — the transports
  the resolver's *listeners* offer.
- **Caching**: forwarded answers and negatives land in the same cache with
  their TTLs; repeat queries are answered from cache without touching the
  upstream. The PRIVACY EDNS(0) option is honored: under strict privacy
  unencrypted upstreams are skipped, and a forward zone with no encrypted
  upstream answers SERVFAIL with the corresponding EDE; under opportunistic
  privacy the encrypted upstreams are simply tried first. Quarantined
  upstreams count for neither: they are not dialled, so they cannot satisfy a
  privacy requirement.
- **Quarantine**: a misconfigured forward upstream does not stop the daemon.
  It is *quarantined* — kept in the table, reported, and never dialled — and
  the zone keeps answering on its remaining upstreams with reduced
  redundancy, marking `config status` DEGRADED with a
  `Config/ImrForwardUpstream` error naming it. When a zone has no usable
  upstream left, the zone itself is quarantined: names under it SERVFAIL and
  `config status` carries a `Config/ImrForwardZone` error. A quarantined zone
  deliberately does **not** fall back to iteration — forwarding is
  forward-only, and for a `zone: .` forward silently iterating would change
  the resolution path for every name. `imr forward list` and `imr forward
  status` mark the offending upstream and zone. Two config entries cannot be
  quarantined because they have no namespace to apply to and are dropped
  instead: an entry with no usable zone name, and a duplicate of a zone
  already configured (the first definition stands).
- **Startup and observability**: a forward zone covering the root skips the
  live `. NS` priming fetch (the hints are seeded offline), so a forward-all
  resolver starts and serves even when its upstream is down at boot. Every
  forward upstream is probed once at startup; an unreachable one is WARNed
  and marks `config status` DEGRADED with an `Upstream/ImrForward` error
  naming it, clearing on the first successful exchange. `tdns-cli imr config
  status` reports priming state, stub zones, and per-upstream reachability —
  and the same IMR block appears in `auth config status` / `agent config
  status` for the resolver embedded in those daemons. A priming failure in
  iterative mode, retried until the root answers, registers an
  `Upstream/ImrPriming` error, so a resolver that cannot reach the root yet is
  visible as DEGRADED. Its listeners are open meanwhile, and a query that the
  root does not answer in time gets SERVFAIL with EDE 14 (Not Ready) rather
  than no answer at all. `config status` also reports the
  process's open-descriptor count against its limit (and goroutine count),
  with a warning above 80% — the tdns#443 wedge was fd exhaustion starving
  outbound dials, and this makes that class of leak visible while it grows.
- **Reload**: `config reload`, `config reload-zones` and SIGHUP re-read the
  `stubs:` and `forward:` blocks and apply them without a restart; untouched
  zones keep their live counters and backoffs, and an invalid forward table is
  refused whole rather than half-applied — deliberately unlike startup, which
  quarantines and serves what is left. The asymmetry is the point: a reload
  has a good running configuration to preserve, and startup has none. One
  consequence to know: a daemon running with something quarantined is running
  a config a reload would refuse, so an unrelated edit cannot be reloaded
  until the quarantined upstream or zone is fixed or removed too. Repair
  first, then extend — or restart, which quarantines and starts. The rest of `imrengine:` still needs
  a restart, and a reload says which edited keys those were.
- **Limits**: upstream addresses are IP literals (no hostnames), and DoH
  queries to an upstream always go to `/dns-query`: there is no per-upstream
  path, and the `dohpath` SvcParam is not read (#674). The path this resolver
  itself serves DoH on is `listeners.doh-path`.

Configuration reference and examples for both `stubs:` and `forward:` are in
[tdns-imr configuration](config-tdns-imr.md).

## Daemon mode and interactive mode

**tdns-imr** runs in one of two modes, selected by the `--cli` flag.

```console
$ tdns-imr                       # daemon mode (the default)
tdns-imr: Starting in daemon mode, no CLI

$ tdns-imr --cli                 # interactive mode
```

Interactive mode is **not** a lightweight client. Startup is identical in both
modes: the resolver binds `listeners.addresses`, starts the validator and the
HTTP management API, and begins answering queries. `--cli` merely layers a shell
on top of that running resolver, so every command below inspects and manipulates
the live in-process cache.

The shell is a `go-prompt` REPL with completion. `exit` or `quit` terminates it
— and with it the daemon. A bare `query` with no arguments is also treated as
`quit`.

Other flags: `--config`, `-d`/`--debug`, `-v`/`--verbose`, `--version`,
`-H`/`--headers`, `-z`/`--zone`, `-Z`/`--pzone`. Sending `SIGHUP` triggers a
zone reload.

## Interactive commands

**Querying**

| Command | Effect |
|---------|--------|
| `query <name> <type>` | Resolve in-process and print the answer with its DNSSEC validation state. `-v` also prints the negative proof |

**Cache inspection** — `dump` on its own lists the RRset cache.

| Command | Effect |
|---------|--------|
| `dump suffix <suffix>` | Cached RRsets whose owner name ends in `<suffix>` |
| `dump zones` | All cached zones, with secure-delegation status |
| `dump zone servers <zone>` | Servers known for one zone, with each server's transport signal and the validation state of the RRsets it was read from (`Signal validation`) |
| `dump zone backoffs <zone>` | Lame-delegation backoffs for one zone |
| `dump servers` | Servers, grouped by zone |
| `dump auth-servers` | Authoritative-server table |
| `dump auth-servers servers` | The server entries |
| `dump auth-servers keys` | The cache keys |
| `dump auth-servers errors` | Servers currently in backoff |
| `dump keys` | Cache keys |
| `dump dnskeys` | Trust anchors and cached DS, with validation state |
| `dump tuning` | The effective `imrengine.tuning.*` values |
| `dump discovery` | Transport-signal and TLSA discovery state |

**Cache flushing**

| Command | Effect |
|---------|--------|
| `flush common <domain>` | Flush non-structural RRsets at and below `<domain>` |
| `flush all <domain>` | Flush all RRsets at and below `<domain>`. Refuses the root |

**Statistics**

| Command | Effect |
|---------|--------|
| `stats` | Large-KSK metrics, and lists the subcommands |
| `stats large-ksk` | DNSKEY-over-TCP counters for large algorithms |
| `stats auth-transports [zone] [-s name] [--pct] [--privacy] [--fails] [--sort label\|oots\|name\|total\|last]` | One row per auth server (only those of `[zone]` when given): answers per transport (`53/UDP`, `53/TCP`, `DOT`, `DOQ`, and `DOH/2` for DoH over HTTP/2), failures, truncations and last use, next to the transport signal as the server gave it (OOTS). A `DOH/3` column appears after `DOH/2` when some server was asked over HTTP/3: its DoH answers over HTTP/3, and after a slash its failed HTTP/3 attempts, a count with `--pct` too (`3%/2`). OOTS is laid out as webby's: a transport sent to another host (an SVCB target) shows as `REDIRECT: <host>`, and that host's own row as `TARGET:` and what is sent there (weights, ports, paths; `(from <nameserver>)` when the senders differ), with the answers it carried; when the report has no row for that host (a zone's report, or a `-s` that leaves it out), what is sent there follows it in parentheses, `REDIRECT: <host> (doh:100 path:...)`; a signal read through an alias starts `ALIAS: <name>`; `IGNORED: N unvalidated redirects` counts records whose target was left out for want of a Secure path, each time the signal was read. `--sort` orders the rows: `label` (default) by DNS labels from the TLD down, so that all `*.root-servers.net.` rows, all `*.gtld-servers.net.` rows and so on sit together; `oots` the servers that gave a signal first, then the rest, each in label order; `name` plain alphabetical; `total` busiest first; `last` most recently used first. `--pct` shows shares instead of counts, and what selection would give (EXPECTED); `--privacy` splits each server's answers by the client's PRIVACY level, with the resolver's own lookups as `internal` (`tdns-cli imr query` over the API counts as a client's, `none`); `--reset` starts a new period for every server. Beyond `imrengine.tuning.auth-server-slots` servers that no cached zone lists (default 512), the least recently used of them are evicted into one row, "(N evicted)". `--fails` lists the 100 latest fails of evicted servers under the servers' names. Alias `auth-servers`. `--fails` lists after the table what the failed attempts were: zone, transport, address, kind of error, count and the latest one's time, query, client question and client address, and error (`imrengine.tuning.auth-fail-details` distinct ones per server, default 10) |
| `stats transport-stats [zone]` | The same counters listed per zone, attempted/used/failed; a server serving several zones repeats under each. `suffix <name>` selects zones by suffix |
| `stats client-transports [-c addr] [--pct] [--privacy]` | Queries per client address and transport (off unless `imrengine.client-stats.enabled`; up to `imrengine.tuning.client-stats-slots` clients, default 128, the least recently seen evicted into a total). Columns as in auth-transports: 53/UDP, 53/TCP, DOT, DOQ, DOH/2, and DOH/3 for DoH queries over HTTP/3 when there are any; `--privacy` splits them by the PRIVACY level they carried. Alias `client-stats` |
| `stats summary` | Memory, uptime, cache RRsets and records, loaded trust anchors, forwarding when configured, inbound listeners, and outbound transports |

**Inspection and settings**

| Command | Effect |
|---------|--------|
| `show config` | Listen addresses, cache-primed flag, trust anchors, stub zones |
| `show options` | The configured `imrengine.options` |
| `set linewidth <n>` | Output truncation width |
| `set server transport --server <ns> --signal "doq:20,dot:100,udp:3,tcp:0"` | Override a server's transport signal at runtime (debug). `do53:N` is `udp:N` and `tcp:N`; absent `udp` and `tcp` are 100. `--reset` clears it |

**Zones**

`zone list` prints only, and `zone check <file>` is not yet implemented.

There is no interactive command to add, remove or reload trust anchors, and no
command to re-prime the cache. Trust anchors are display-only here (`show
config`, `dump dnskeys`); a cache reset exists only over the API. IMR debug
logging is configured with `imrengine.logging.enabled`, not toggled from the
shell.

## Relationship to `tdns-cli imr ...`

Three surfaces exist, and they are easy to confuse.

**The interactive shell** (above) acts on the tdns-imr process it is part of,
through in-process channels.

**`tdns-cli imr <cache-command>` does not work.** `tdns-cli` registers the same
command objects under `imr`, but their implementations reach for an in-process
resolver that `tdns-cli` does not have. `tdns-cli imr query` prints
*"No active channel to RecursorEngine. Terminating."* The `tdns-cli imr`
subcommands that do work are the API-based ones: `imr ping`, `imr daemon ...`,
`imr dsync-query`, `imr config status`, and the `imr forward ...` /
`imr stub ...` trees below.

**`tdns-cli {imr,auth imr,agent imr} forward|stub ...`** inspect and probe the
resolver's forward and stub zones over the `/imr` API — against tdns-imr
directly, or against the resolver embedded in tdns-auth / tdns-agent:

| Command | Effect |
|---------|--------|
| `forward list` | The configured forward zones and upstreams (transport, port, TLS settings) |
| `forward status` | Per-upstream reachability, query/failure counters, last success/error |
| `forward probe [zone]` | Re-run the startup probe now (a recursive SOA query for the forward zone, per upstream) and report per upstream with RTT. **Updates** the live reachability state, so probing confirms a recovery (clearing the DEGRADED error) or surfaces a newly dead upstream. Non-zero exit when any upstream fails |
| `stub list` | The configured stub zones and their servers (name, addrs, alpn) |
| `stub status` | Per-server transport counters (attempted/used/failed/truncated) and any active (address, transport) backoffs — the state that silently disabled stubs in the 2026-08-11 outage |
| `stub probe [zone]` | RD=0 SOA query for the stub zone to every (server, address, advertised transport) tuple; reports rcode, AA bit and RTT. **Strictly report-only**: nothing is recorded, so a probe can never put a stub server into backoff. Non-zero exit when any tuple fails to answer authoritatively |

**`tdns-cli agent imr ...` and `tdns-cli auth imr ...` are the real API-based
cache commands.** They POST to the `/imr` endpoint of a running **tdns-agent**
or **tdns-auth** — each of which embeds its own resolver — not to tdns-imr.

| Command | Wire command |
|---------|--------------|
| `query <qname> <qtype>` | `imr-query` |
| `flush <qname>` | `imr-flush` |
| `reset` | `imr-reset` (flush and re-prime, preserving root NS) |
| `show --id <agent>` | `imr-show` |
| `dump-tuning` | `imr-dump-tuning` |
| `dump-zone-backoffs [zone]` | `imr-dump-zone-backoffs` |

tdns-imr does serve the `/imr` endpoint itself, but no shipped CLI command is
wired to send these cache commands to it.
