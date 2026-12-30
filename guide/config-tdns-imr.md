# tdns-imr configuration

`tdns-imr` is the TDNS iterative/recursive resolver. For how to run it — daemon
mode versus the interactive shell — see [tdns-imr](app-tdns-imr.md).

Read [Configuration Guide](configuration.md) first for the conventions common to
every TDNS application.

## Two blocks: `listeners:` and `imrengine:`

WHERE the resolver listens lives under `listeners:` — the same schema as in
every tdns app (#446). Resolver BEHAVIOR lives under **`imrengine:`**, not
`imr:` (the only `imr.`-prefixed key is `imr.localconfig`, described at the
end of this page). The pre-#446 keys `imrengine.addresses/transports/
certfile/keyfile` are hard startup errors naming their new homes.

## Minimal working example

Three keys are validated as required (`listeners.addresses`,
`listeners.transports`, `log.file`). The management API needs nothing: its
local admin socket is on by default, and there is no API key.

```yaml
listeners:
   addresses:   [ 127.0.0.1:53, '[::1]:53' ]   # required
   transports:  [ do53 ]                       # required

log:
   file:   /var/log/tdns/tdns-imr.log          # required
   level:  info
```

`tdns-cli config mwe --role imr --command /usr/local/bin/tdns-imr` writes
such a config, with an API listener and its certificate, and adds the
resolver's entry to the CLI config. Its `service:` block holds only
`binary:`, the program that runs the config (tdns-imr needs no
`service.name`): `tdns-cli config add` makes it the entry's `command:`,
and the resolver warns at start when it is not the program running. See
[Generating a minimal working example](app-tdns-cli.md#generating-a-minimal-working-example).

Everything else defaults. Two caveats:

**`apiserver.addresses` is optional.** Omit it and the management API does
not listen on TCP, while the resolver runs normally and root on the host
reaches it over the local admin socket. If you do set it, the TCP API is
TLS 1.3, with `certfile`/`keyfile` or, with neither, a self-signed pair the
daemon writes at its first start; TLS clients need a certificate in its
access file (`<config dir>/tdns-imr-access.yaml`, which you create; see
[the access file](config-tdns-auth.md#network-clients-and-roles-the-access-file)).

**With no trust anchor configured, the compiled-in IANA root anchor is used
when the root is the IANA root.** DNSSEC validation is on —
`require-dnssec-validation` defaults to true. When none of the three anchor
settings below is set, `imrengine.root-hints` is unset and the root is neither
forwarded nor a stub zone, the resolver validates against the IANA root DS
records compiled into the binary (KSK-2017, key tag 20326, and KSK-2024, key
tag 38696), and logs that it does.

A root-hints file, a `zone: .` forward or a stub for `.` may lead to the IANA
root (a stub for `.` that names `b.root-servers.net`) or to a private one, and
the config cannot tell which. So with any of them and no anchor configured, the
resolver asks the root: it fetches the root's DNSKEY RRset and uses the
compiled-in anchor if a key in it matches one of the compiled-in DS records and
signs the set with a signature valid now. The choice is logged. Until it is
made, answers are indeterminate, and lookups that require validation (TLSA and
other security-sensitive ones, while `require-dnssec-validation` is true, the
default) fail. While the root cannot be reached, or its signature is not valid
by this host's clock, the fetch is repeated. A private root does not match, and
the resolver then uses no anchor at all, validates nothing (every signed answer
is indeterminate, and those lookups fail), and logs a warning saying so: the
IANA anchor would make every signed answer bogus. Configure the anchor for a
private root.
See below.

## Trust anchors

Three forms exist, and they are additive.

```yaml
imrengine:
   # inline DS records (preferred): one, or several, one per line
   trust-anchor-ds: |
      . IN DS 20326 8 2 E06D44B8...EC8D
      . IN DS 38696 8 2 683D2D0A...2B16

   # or inline DNSKEY records, the same way
   trust-anchor-dnskey:  ". IN DNSKEY 257 3 8 AwEAAaz/tAm8y..."

   # or an unbound-style file, one DS/DNSKEY per line
   trust-anchor-file:    /etc/tdns/root.key
```

`trust-anchor-ds` and `trust-anchor-dnskey` take a single record in quotes, or
several records as a YAML block scalar (`|`), one per line, in zone-file
syntax. Every record in `trust-anchor-ds` must be a DS, and every record in
`trust-anchor-dnskey` a DNSKEY; anything else is an error, and the resolver
then loads no anchor at all.

A DS anchor is matched to its zone's DNSKEY RRset at start. If the keys cannot
be fetched, or none of them matches the DS and signs the set, the fetch is
repeated after 5 s, 15 s and 30 s, and then every minute, until one does. The
compiled-in root anchor, when the root's keys choose it, is matched the same
way.

Inspect what the running resolver actually loaded with `show config` in the
interactive shell.

## Transports and listeners

| Key | Default | Meaning |
|-----|---------|---------|
| `listeners.addresses` | — | **required**. `addr:port` sockets to listen on |
| `listeners.transports` | — | **required**. Any of `do53`, `dot`, `doh`, `doq` |
| `listeners.certfile` / `keyfile` | — | required for `dot`/`doh`/`doq`. For clients to verify the endpoints they discover through `_dns.resolver.arpa`, the certificate carries the resolver's addresses as iPAddress subjectAltNames: see [DDR](#discovery-of-designated-resolvers-ddr) |
| `listeners.ports.{dot,doh,doq}` | 853/443/853 | per-transport listen ports (numbers) |
| `listeners.doh-path` | `/dns-query` | the one HTTP path the DoH listener answers on, matched exactly; every other path gets 404. Same rules as in the [tdns-auth reference](config-tdns-auth.md#the-listeners-and-authengine-blocks). It sets only what this resolver serves: DoH to forwarding upstreams still goes to `/dns-query` |
| `imrengine.active` | `true` | set `false` to disable the resolver entirely |
| `imrengine.root-hints` | compiled-in | path to a root hints file |
| `imrengine.require-dnssec-validation` | `true` | — |

`imrengine.options:` accepts `query-for-transport`,
`always-query-for-transport`, `query-for-transport-tlsa`,
`transport-signal-type` and `qname-minimisation`. `qname-minimisation` takes
no value. When it is set, a server above the zone that holds the name is asked for a
shortened form of the name, type A. The original name and type go only to a
server known to hold the name (RFC 9156). Absent, the resolver
sends the query as asked. It is left unset in the sample: a copied config then
matches the resolver tests, and an operator of a standalone tdns-imr opts in.

`prefer-doh-h3` takes `false`, which turns off the preference for HTTP/3.
By default a server whose transport signal offers DoH over both HTTP/2 and
HTTP/3 (alpn `h2,h3`) gets HTTP/3 first, and HTTP/2 when HTTP/3 fails. A
failed HTTP/3 is backed off on its own, under the backoff policy, by
address, port and HTTP/3, and never holds HTTP/2 back. With
`prefer-doh-h3:false` HTTP/2 is used wherever it is offered, and HTTP/3 only
for a server that offers DoH over HTTP/3 alone. A forward upstream speaks
DoH over HTTP/3 when it has `doh-h3: true`.

Transport-signal *processing* is always on: signals
that arrive in the Additional section are applied whether or not these options
are set; the options control whether the resolver goes looking for them. A
strict-privacy query goes looking regardless, for the servers it knows nothing
about, and waits up to `tuning.discovery.strict-wait` for the answers. So does
any query left with no transport it may use, such as one whose only server
answers only over encrypted transports and has not signalled them yet.

## Discovery of designated resolvers (DDR)

A client that knows only the resolver's address can ask it for
`_dns.resolver.arpa. SVCB` over plain DNS, and learn its encrypted
endpoints from the answer (RFC 9462). tdns-imr answers from the DoT, DoQ
and DoH listeners it actually runs, once they are up:

```
_dns.resolver.arpa. 300 IN SVCB 1 imr.example.net. alpn="doq" ipv4hint="192.0.2.53"
_dns.resolver.arpa. 300 IN SVCB 2 imr.example.net. alpn="dot" ipv4hint="192.0.2.53"
_dns.resolver.arpa. 300 IN SVCB 3 imr.example.net. alpn="h2" ipv4hint="192.0.2.53" dohpath="/dns-query{?dns}"
```

| Key | Default | Meaning |
|-----|---------|---------|
| `imrengine.ddr.target-name` | — | the TargetName of the records: the name in the resolver's certificate, which a client sends as SNI. Unset, the answer is NODATA |

```yaml
imrengine:
   ddr:
      target-name:  imr.example.net
```

- One record per transport and port, DoQ first (priority 1), then DoT (2),
  then DoH (3). The port is stated only when it is not the transport's
  default (853 for DoT and DoQ, 443 for DoH): a client that does not
  support the port key ignores every record that has one (RFC 9461
  section 4.2). The hints are the addresses each
  listener is bound on; a wildcard listener (`0.0.0.0`, `[::]`) gives none,
  and loopback and link-local addresses are left out beside others. A DoH
  record has `alpn=h2` and `listeners.doh-path` as its `dohpath`.
- The answer has no address records in the additional section: the
  target's A and AAAA are neither looked up nor taken from the cache. The
  question is about the resolver itself, which may have no name in the DNS,
  and its addresses are the hints above. A client that needs more resolves
  the target name itself. This departs on purpose from RFC 9462 section 4,
  which says the resolver SHOULD include those records.
- NODATA while `target-name` is unset, and while no encrypted listener runs
  (none configured, or the certificate did not load); the log says which.
  The resolver embedded in tdns-auth and tdns-agent runs no listeners, so
  it answers NODATA too.
- `target-name` is a host name: not `.`, nor `resolver.arpa` or a name below
  it (RFC 9462 section 4), nor an address, and no port, scheme or path
  (`imr.example.net`, not `imr.example.net:853`). The daemon and `config
  check` refuse anything else. A change takes a restart.
- `resolver.arpa` is a locally served zone: no question in it is ever
  forwarded or iterated, whatever forward or stub zone covers it, and every
  question there other than `_dns.resolver.arpa. SVCB` is answered NODATA
  (RFC 9462 section 6.4). A CNAME chain that leads into it ends at the
  first name there, with what a question for that name gets: the records
  above after the chain when it leads to `_dns.resolver.arpa.` and the
  question is for SVCB, NODATA otherwise. A forward zone at or below
  `resolver.arpa` is dropped at
  start (a reload refuses the config) and a stub zone there is left out;
  `config check` warns about either.
- The answer is for clients: DNS queries and the management API's
  resolve (`imr-resolve`). The resolver's own lookups, and the interactive
  shell's `query`, which runs as one, get NODATA.

**The certificate.** A client that discovers the endpoints this way checks
the certificate of each (verified discovery, RFC 9462 section 4.2): it must
chain to a trust anchor the client has, and carry the address the client
asked, the resolver's plain-DNS address, in an **iPAddress** subjectAltName
entry. The certificate is `listeners.certfile` (with `listeners.keyfile`),
the one the DoT, DoH and DoQ listeners serve. So for verified discovery that
certificate names the target-name as a DNS name **and** every address
clients reach the resolver on as an IP address; a certificate with DNS names
only, or a self-signed one, gets the endpoints used only opportunistically
(a private or local resolver address, the endpoint on that same address,
section 4.3) or not at all.

## Stub zones

Resolve a zone by asking named **authoritative** servers directly instead of
iterating from the root. The resolver still iterates (RD=0) and follows
referrals below the stub.

`servers:` is a list of objects, not a list of addresses; `addrs:` holds bare
IP literals (no port). An IPv6 address in brackets is read as the bare one.
An address with a port is left out, with a warning in the log: the
configuration cannot give a stub server a port of its own. Earlier builds
dialed an address written as `ip:port` at that port, despite this rule; a stub
whose addresses all carry a port now gets no answer (SERVFAIL).
`transport:` is optional: the transports to ask the server over, with their
weights written as in an OOTS signal, e.g. `"dot:100"` (DoT first, every
query) or `"doq:30,dot:70"`. Without it the server is asked over `do53`.
Do53 stays the last resort when the transports given fail, whatever
`transport:` says, `udp:0` included; only a query that asks for strict privacy
(the PRIVACY EDNS(0) option) goes without it.

```yaml
imrengine:
   stubs:
      - zone:  internal.example.
        servers:
           - name:      ns1.internal.example.
             addrs:     [ 192.0.2.53, 2001:db8::53 ]
             transport: "dot:100"
```

Both `zone` and `servers` are required in each entry. The old `alpn:` list on
a stub server is refused: the daemon does not start on such a config, and a
reload of one fails. Give each transport it lists weight 100 in `transport:`
instead: `alpn: [ dot ]` is `transport: "dot:100"`, which selects as the list
did.

## Forward zones

Send queries for names at or below `zone:` as **recursive** queries (RD=1) to
one or more upstream resolvers, in configured order — the first usable
response wins. `zone: .` forwards everything. Forwarding is forward-only: when
every upstream of the matching zone fails, the query fails with SERVFAIL;
there is no fallback to iteration.

```yaml
imrengine:
   forward:
      - zone:  foo.bar.
        upstreams:
           - addr:      192.0.2.1
             port:      8853
             transport: doq
             tls-server-name: dns.example.net
      - zone:  company.com.
        upstreams:
           - addr:      9.8.7.6
             port:      5355
             transport: tcp
      - zone:  .                    # forward everything else
        upstreams:
           - addr: 192.0.2.53       # do53, port 53
```

Selection: the most specific matching forward zone wins, and a **more**
specific stub zone wins over a forward zone (so a lab stub can punch a hole
in a `zone: .` forward). Zone cuts learned from referrals never override a
configured forward.

In a daemon that serves zones, such as tdns-auth, a question about a zone
the server serves comes before both: it is answered from the zone. A zone
with the option `modified-downstream`, whose published version is signed or
changed downstream of the server, is not answered from, and its questions go
to stubs, forwards or the root like any other
([zone options](config-tdns-auth.md#zone-options)).

Per upstream:

| Key | Default | Meaning |
|-----|---------|---------|
| `addr` | — | **required**. Bare IP literal (no hostname, no port) |
| `port` | per transport | `do53`/`tcp` 53, `dot`/`doq` 853, `doh` 443 |
| `transport` | `do53` | `do53` (UDP with TCP fallback), `tcp`, `dot`, `doh`, `doq` |
| `tls-server-name` | — | `dot`/`doh`/`doq` only: name the upstream's certificate is verified against (and sent as SNI). Unset: the certificate must carry the `addr` IP in a SAN |
| `insecure` | `false` | `dot`/`doh`/`doq` only: disable certificate verification (self-signed lab certificates) |

Per zone, `trust-ad: true` accepts the upstream's AD bit instead of validating
forwarded answers locally, for positive and negative answers alike. Because a
spoofed AD bit would be cached as secure and re-served with AD=1, `trust-ad`
**requires every upstream of the zone to be encrypted and verified**
(`dot`/`doh`/`doq`, without `insecure`) — the daemon refuses to start
otherwise. Use it toward a trusted, validating upstream.

The default (false) runs forwarded answers through the resolver's own DNSSEC
validation, against its own trust anchors, exactly like iteratively resolved
answers. Forwarded queries then carry CD=1, so a validating upstream hands
over the data (and RRSIGs) even when *its* validator would reject it — the
local verdict is independent of the upstream's. The chain queries (DNSKEY,
DS, per zone level up to a trust anchor) are forwarded to the same upstream;
they are issued on first contact with a zone and the validated keys are
cached, so the burst is per zone per TTL, not per query.

Stub and forward zones are reloadable: `tdns-cli config reload`, `tdns-cli
config reload-zones` and SIGHUP all re-read the `imrengine:` `stubs:` and
`forward:` blocks and apply them to the running resolver, and the reply names
what changed (`IMR zones: forward + internal.example.; stub - old.example.`).
A zone whose configuration is untouched keeps its live state — per-upstream
reachability counters, per-server transport counters and address backoffs —
so reloading one zone does not clear a DEGRADED that is still true, and the
cache is never discarded. A forward table that fails validation is refused
whole: the running one is left exactly as it was and the reply says so.

The rest of `imrengine:` is not reloadable — trust anchors, tuning, options,
root hints and logging are consumed once at startup. Editing one of those and
reloading reports it (`restart required for imrengine.tuning`) rather than
silently ignoring it. So does a reload that adds or removes a forward or stub
for `.` on a resolver with no anchor configured: it changes how the
compiled-in root anchor is chosen (at once, or from the root's keys), and the
anchor is loaded once, at startup.

Startup behaviour: when a forward zone covers the root, the live `. NS`
priming fetch is skipped — the hints are seeded offline and the cache is
marked primed, so a forward-all resolver starts (and serves) even when its
upstream is down at boot. Instead, every forward upstream is probed once at
startup with a recursive SOA query for the forward zone itself (an upstream
serving only that zone may legitimately refuse to resolve anything else), in
parallel with normal operation: an
unreachable upstream is WARNed in the log and aggregated into an
`Upstream/ImrForward` server error, which marks `config status` as DEGRADED
and names the upstream. The error clears as soon as any exchange against the
upstream succeeds. Inspect the resolver's state — priming, stub zones, and
per-upstream reachability — with `tdns-cli imr config status` (the same block
appears in `auth config status` / `agent config status` for the embedded
resolver those daemons carry).

When the root is iterated, the resolver opens its listeners at once and primes
the root in the background. A failed attempt is retried after 1 s, then after
twice as long each time, up to 30 s. A query that arrives before priming has
succeeded brings the next attempt forward, to no sooner than 5 s after the
last one ended, and waits for it, within `tuning.query-budget`. If the root
has still not answered by then, the query gets SERVFAIL with EDE 14 (Not
Ready). While priming fails, `config status` says why and shows DEGRADED, and
the log warns once every 30 s, or when the reason changes.

## Debug logging

Separate from `log.file`, and off by default.

```yaml
imrengine:
   logging:
      enabled:  true
      file:     /var/log/tdns/imr-debug.log   # this is the default when enabled
```

## Outbound address families

`outbound-address-families` says which IP versions the resolver sends its
queries to authoritative servers over: `ipv4`, `ipv6`, or both, which is the
default. What the resolver listens on is `listeners.addresses`, which binds
exactly the addresses listed.

```yaml
imrengine:
   outbound-address-families: [ ipv4 ]   # or [ ipv6 ], or [ ipv4, ipv6 ]
```

- **What leaving a family out does.** The resolver neither looks up nor uses
  addresses of that family. Glue and root hints of that family are dropped as
  they are read, and a nameserver's addresses are looked up only for the
  family in use. A nameserver whose glue is all of the family left out is
  looked up like one that came without glue.
- **When to use it.** On a host where one family does not work. A host can
  have an IPv6 address and a default route that lead nowhere, while IPv4
  works. With both families in use, such a resolver keeps sending AAAA
  lookups and IPv6 queries that can only fail, until the `address-family`
  tuning group below marks the family as suspect.
- **One family as a measurement.** With `[ ipv6 ]` the resolver reaches only
  what IPv6 alone reaches, which shows how much is lost without IPv4.
- **What it does not touch.** The listeners, as above. A forward zone's
  upstreams are used as configured. A stub zone's servers are not: an
  address of a family left out is dropped, with a log line.

An unknown value is an error: the resolver does not start, and
`config check` reports it. Changing the list takes a restart.

## Tuning

Every key under `imrengine.tuning:` is optional. The values below **are** the
defaults, so this block is only worth writing when you want to change one.
Inspect the effective values on a running resolver with `dump tuning` in the
interactive shell, or `tdns-cli agent imr dump-tuning` against an agent.

```yaml
imrengine:
   tuning:
      backoff:
         first-failure:     15s   # first backoff after a server failure
         max-failure:       1h    # ceiling; raised to first-failure if set lower
         multiplier:        3.0   # exponential growth factor
         jitter-fraction:   0.25  # must be in [0,1), else reset to the default
         routing-failure:   1h    # backoff after an unreachable-network error
         lame-delegation:   5m    # backoff after REFUSED/NOTAUTH (lame); RFC 9520 caps failure caching at 5m
      address-family:
         window-duration:   10m   # observation window for per-family failures
         failure-threshold: 5     # distinct failures before a family is suspect
         suspect-duration:  10m   # how long a family stays suspect
         probe-interval:    30s   # how often a suspect family is re-probed
      discovery:
         retry-after-failure: 30s # transport-signal discovery retry
         max-failures:        3   # give up discovery after this many
         strict-wait:         2s  # how long a query waits for new servers' signals (strict, or no usable transport)
      query-budget:              8s     # total wall-clock budget for one query
      upgrade-indirect-cache-hits: true # left unset in code; treated as true
      cache-size:                256    # MB the cached RRsets may take before the unused ones are evicted
      cache-max-ttl:             86400  # seconds; ceiling on cached lifetimes
      cache-min-ttl:             0      # seconds; floor on cached lifetimes (0 = none)
      zone-state-recheck:        30s    # how long an insecure or indeterminate zone verdict stands
      bogus-ttl:                 60     # seconds; how long a validation failure is cached (at most 300)
      nsec3-max-iterations:      10     # NSEC3 proofs above this are not judged (RFC 9276)
      qmin-max-iterations:       10     # probe rounds for one name (RFC 9156); at least 1
      qmin-one-label:            4      # of those rounds, how many add a single label
      auth-server-slots:         512    # auth servers no cached zone lists, held before eviction
      detailed-transport-stats:  false  # auth-transports report adds each signal's path and SVCB records
      auth-fail-details:         10     # distinct fails kept per auth server, the latest ones; 0: none
```

The `backoff` group holds a server's address back after a failure, and a
zone holds an address back after it answered SERVFAIL for the zone. When every
address of every server of a zone is held back, a query is sent all the same
to the one whose backoff ends first, at most once every 5 seconds per address,
and never while the last such query to it still waits for its answer.
If that query fails, or is answered SERVFAIL, the backoff stays as it was,
neither longer nor counted again; if it is answered otherwise, the backoff is
cleared. An address held back as lame for the zone (`lame-delegation`:
REFUSED, NOTAUTH or NOTIMP) is not probed this way. One on an address family
that is suspect is probed only when the family's own probe is due, and that
query is the family's probe as well. A DNSKEY query sent over TCP or an
encrypted transport (`dnssec.dnskey-query-transport`) probes the address over
that transport. When a server's transport signal sends DoT, DoQ or DoH to
another name, and every address of that name is held back, its addresses are
probed the same way.

The `address-family` group is what demotes a broken IPv6 (or IPv4) path: once
`failure-threshold` distinct failures are seen inside `window-duration`, that
family is treated as suspect for `suspect-duration` and re-probed every
`probe-interval`.

`cache-size` is how much memory, in MB, the cached RRsets may take. It is an
estimate of what the entries take, about 0.5 kB for an unsigned address and
0.8 kB for a signed one, so 256 MB holds some 300,000 to 500,000. The process
takes more, since Go's garbage collector lets the memory grow before it
collects: allow for three times the size on a resolver under full load. When the cache is full, an entry that has not
been asked for lately goes, whatever its TTL. Expired entries are removed as
new ones are stored. It is read at startup.

`cache-max-ttl` and `cache-min-ttl` are Unbound's knobs of the same names, with
the same units (seconds, not durations) and defaults. They bound how long
anything learned from the network stays in the cache, positive and negative
answers alike, and because the TTL a client is served is what remains of the
cached lifetime, clients see the bounded TTL too. Root hints and trust anchors
are configuration, not cached data, and are not bounded. When `cache-min-ttl`
exceeds `cache-max-ttl`, the maximum wins.

The lifetime they bound is the smallest TTL among the records an entry holds
and serves. A denial lives for its negative TTL, the smaller of the SOA's TTL
and its MINIMUM field (RFC 2308 section 5), and no longer than the records of
its proof. An entry the resolver has authenticated lives no longer than the
signatures that authenticated it allow (RFC 4035 section 5.3.3): their TTL and
Original TTL count as TTLs, so `cache-min-ttl` raises them like any other, but
the time left to their expiration is a bound that `cache-min-ttl` does not
override. The resolver does not serve AD for data whose signatures have
expired. `cache-max-ttl` still lowers the lifetime of such an entry.

`zone-state-recheck` is how long the resolver acts on a zone's Indeterminate or
Insecure DNSSEC verdict before it looks at the zone again. An Indeterminate zone,
one whose chain of trust could not be followed, has its chain followed afresh. An
Insecure zone, one delegated without a DS, has its parent asked for a DS the next
time a signature from the zone is checked, and a DS that validates makes the zone
secure. A zone whose parent starts publishing a DS therefore validates within
about this interval, with no flush and no restart. Only signed data prompts a
recheck, so a zone that stays unsigned costs nothing, while a signed zone still
delegated without a DS costs one DS query per interval for as long as it is in
use. Flushing a zone without keeping its structural records, or resetting the
cache, drops these verdicts at once.

`bogus-ttl` is Unbound's `val-bogus-ttl`, in seconds, with its default: how long
the resolver keeps an answer or a denial that failed DNSSEC validation, and the
DNSKEY or DS RRset that made it fail; a zone whose DS failed is held bogus for
as long. Until then the name is answered SERVFAIL from the cache, to a client
that did not set CD, and only then validated afresh, so a zone that fixes its
DS, removes it, or signs its records again validates within about this time.
It holds whatever the records' TTLs and `cache-min-ttl` say. RFC 9520 section
3.2 caps how long a resolution failure may be cached at five minutes, and a
value above 300 is lowered to that.

`nsec3-max-iterations` is the most NSEC3 hash iterations the validator computes
a proof for. RFC 9276 asks zones to use 0, and deployed zones rarely use more
than a few. A denial whose proof needs NSEC3 records above the limit is served
without AD, with EDE 27 (Unsupported NSEC3 Iterations Value), once the records'
signatures have validated; a zone cut such records would prove is not judged,
and the zone below it is treated as indeterminate. 0 is allowed.

`auth-server-slots` bounds what the resolver keeps per nameserver name: its
addresses, transport signal, backoffs, round-trip times and the counters that
`stats auth-transports` shows. It counts the servers that no cached zone
lists. Once it holds more of those than this, it evicts the least recently
used of them, and adds what they counted to one row of that report, "(N
evicted)". A server that a cached zone lists is never evicted, since the
zone's queries use it, and takes no slot: the resolver holds those as well,
and they go with their zones' NS RRsets. Nor is a server evicted within twice
`query-budget` of its last use, while a referral or an address lookup may
still be filling it in before the zone lists it; a burst of new names can take
the resolver over the slots for that long. A server evicted and met again
starts over, and learns its addresses and transport signal again, from the
cache where it holds them. A query that still uses an evicted server loses
none of its counts, and the addresses and signal a referral gives it reach the
server the zone lists; what it learns of backoffs, round-trip times and a
signal in a response is lost until it learns them again. A negative value is
refused; 0 is the default. Changing it takes a restart.

`detailed-transport-stats` adds to the `imr-auth-transports` report (the
JSON that `stats auth-transports --json` shows) what each server's transport
signal was read from: `signal_path`, each RRset on the path with its
validation state (secure, insecure, bogus or unknown), and `signal_records`,
every SVCB record of those RRsets as published, one entry per record, with
`signal_records_missing` when an RRset on the path is no longer in the cache.
A signal with no path lists the RRset at the server's own `_dns.` name. The
report marks itself `"details": true`. The records are read from the cache
when the report is made, and nothing is looked up or kept for them, so they
show what the cache holds then. Off, the default, the report is as it was. A
reload applies a change; no restart is needed. Either way, a server whose
signal was read through an alias has `signal_alias`, the owner each alias led
to, in the order followed.

`auth-fail-details` is how many distinct fails the resolver keeps per auth
server, the latest ones, for `stats auth-transports --fails`. Two failed
attempts are the same fail when the zone asked for, the transport, the address
and the kind of error (timeout, refused, unreachable, reset, tls, wrong-reply
or other) are the same: that only counts it up, and keeps the time and the
error text of the latest, with its query: the name and type asked, and the
client's question and address behind it. Those are never logged, but whoever
may read the API sees them. When a server has this many, a new fail replaces the
one seen longest ago. They are cleared with the counters (`--reset`). When
a server is evicted (`auth-server-slots`) its fails move to one list that all
evicted servers share, which holds the 100 latest. 0 keeps none; a negative value and one
above 100 are refused. A reload applies a change; no restart is needed.

## Test-harness switches

`imrengine.testing:` holds switches for black-box test harnesses, such as
`tests/deckard/`. None of them is for production, and `config check` warns
about any that is not at its production default. Leaving `priming` out, or
setting it to `true`, is that default and draws no warning.

```yaml
imrengine:
   testing:
      priming:       false
      faketime:      true           # the clock in $FAKETIME_TIMESTAMP_FILE
      # faketime-file: /tmp/.time   # or name the file
      root-refresh:  false
      anchor-prefetch: false
```

A change to any of them takes a restart.

**`priming: false`**
- **What it does.** It seeds the cache from `root-hints` as they stand and
  marks it primed, without asking the roots for their NS RRset.
- **Why a harness uses it.** A harness that starts its scripted servers only
  once the resolver accepts connections used to need this switch: the
  resolver opened its listeners only after priming had succeeded, and never
  became ready. The listeners open at once now, and the switch still spares
  the harness the priming query.
- **What still happens.** The root NS is still refreshed from the live roots
  before the hints' copy expires, unless `root-refresh` is false.

**`faketime`, a test clock**
- **What it does.** The resolver's data time becomes a clock read from a
  libfaketime timestamp file. Data time is what DNS data is measured against:
  a signature's validity, a cache entry's expiry, the TTL served from the
  cache.
  - The file holds `@YYYY-MM-DD HH:MM:SS`, in local time.
  - The clock is the file's time plus the real time since the resolver
    started.
  - The file is checked on every read, so a harness moves the clock by
    rewriting it.
  - Timeouts, RTTs and backoffs stay on real time.
- **Why a harness needs it.** Deckard fakes the time with libfaketime, which
  a Go binary ignores, and its DNSSEC scenarios are signed in 2007–2021.
- **Which file.** `faketime-file`, which turns the clock on by itself, or else
  `$FAKETIME_TIMESTAMP_FILE`, which Deckard sets.
- **When it stops the start.** No file, or one that does not parse. A file
  that later cannot be read leaves the last time in force.
- **What it turns off.** The root NS refresh, which waits in real time for an
  expiry in data time. `root-refresh: true` beside it stops the start.
- **Where it shows.** A warning at start and every hour, and a line in
  `config status`.

**`root-refresh: false`**
- **What it does.** It stops the refresh of the root NS before it expires.
  The test clock implies it.

**`anchor-prefetch: false`**
- **What it does.** It skips the start-up fetch of each anchored zone's NS
  and DNSKEY RRsets. The first query that needs those keys fetches them.
- **Why a harness uses it.** Deckard starts the resolver, waits until it
  accepts connections, and only then starts the scenario's servers. A fetch
  at start-up would go unanswered and back the only server off.

## large-algorithms

Not part of `imrengine:` — it lives in the shared top-level `dnssec:` block.

```yaml
dnssec:
   large-algorithms: [ RSASHA512 ]
```

When a referral's DS RRset names one of these algorithms, the resolver fetches
the child's DNSKEY over TCP from the outset rather than trying UDP and retrying
on truncation.

Entries are algorithm **names**, not codepoints — `[ 10, 8, 5 ]` is a decode
error (`expected type 'string', got unconvertible type 'int'`) that prevents
startup. A name this binary does not know is likewise a hard config error. See
[DNSSEC policies](config-tdns-auth.md#large-algorithms) for the full list of
accepted spellings, and inspect the counters with
`tdns-cli imr stats large-ksk`.

## imr.localconfig

The one `imr.`-prefixed key. It names a second config file, read after the main
one; a missing file is skipped silently.

```yaml
imr:
   localconfig:  /etc/tdns/tdns-imr-local.yaml
```

**The overlay does not override the main config file.** It can only *supply*
keys that the main file leaves unset. Any key the main file defines wins, even
though the overlay is read later.

```yaml
# tdns-imr.yaml                  # tdns-imr-local.yaml
imrengine:                       imrengine:
   root-hints: /etc/tdns/rh         root-hints: /tmp/other-hints    # IGNORED
                                    active: false                   # APPLIED
```

The overlay's `root-hints` is discarded, because the main file sets that key.
Its `active` is honoured, because the main file does not — so this resolver ends up
disabled, having never listened on either address.

This holds for every key: `root-hints` and `trust-anchor-ds` are both picked up from the overlay when the main file omits them, and both
ignored when it does not.

So `imr.localconfig` is useful for adding local settings, not for overriding
shared ones. If you need to override a key, change it in the main file.
