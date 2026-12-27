# Transport discovery as a tdns package, and in dog

**Date:** 2026-12-02
**Status:** implemented on branch `feature/transport-discovery`, based on
main at `c594c773`. Draft PR; the `+discover` option names in §5 are
proposals.

## 1. Why

The server side of DNS transport discovery is in tdns: tdns-imr answers
`_dns.resolver.arpa SVCB` (RFC 9462, #1238) and tdns-auth publishes the
oots transport signal at `_dns.<name>`. The client side was written into
tdns-traffic, in tdns-apps (its PRs 13 and 15): one question to a server,
the type decided by its answer, the signal read, the endpoints judged and
weighted. dog needs the same client, and two copies would drift. So the
client moves into tdns, and tdns-traffic will use it from there.

Two constraints shape the package:

- **It must stay light.** tdns-traffic is built with `CGO_ENABLED=0` and
  its library depends only on the johanix fork of miekg/dns. The v2 root
  package pulls in sqlite through cgo. So the package imports only
  `v2/core` and the dns fork.
- **One copy of the share rule.** tdns-imr draws a server's first
  transport from a weighted pool (`transportPool`), and its transport
  stats show the shares that pool implies (`ExpectedShares`).
  tdns-traffic reproduced the rule to send a server the mix a tdns
  resolver would. The rule now lives in the package, and imr calls it.

## 2. Where it lives

`v2/core/discovery`: a package of the core module, not a module of its own.

A module of its own (`v2/discovery`) would have been just as light. But
imr imports the share rule, and every module that builds imr against the
local tree replaces each tdns module by path. A new module means a new
replace line in each of them: about a dozen go.mod files in tdns
(v2, v2/cli, v2/debug, v2/externaldb and every app under cmdv2) and the
same in every repository that builds tdns-imr against a local tdns
(tdns-mp, tdns-apps' zonegen and others). Each would break at its next
re-pin until it got the line. As a package of the core module it needs no
go.mod change anywhere. tdns-apps will require `github.com/johanix/tdns/v2/core`,
which depends on circl, quic-go and the dns fork, and no cgo.

## 3. The package

```go
res, err := discovery.Discover(ctx, target, discovery.Config{...})
res.Print(os.Stdout)        // the report, within 72 columns
for _, e := range res.Usable() { ... }  // the endpoints, with shares
```

**The flow** is tdns-traffic's, unchanged:

1. The first question is a guess: `_dns.<name> SVCB` for a target with a
   name (a hostname, or `Config.ServerName`), else `_dns.resolver.arpa.
   SVCB`. RD set, UDP, then TCP if truncated or unanswered. A truncated
   answer that no complete TCP answer replaces gives its header only: its
   records are not used. A TCP answer with TC set is truncated too. A
   UDP answer cut in the middle of a record, which does not unpack, is
   still truncated (its TC bit is read first) and goes to TCP; only an
   answer without TC that does not unpack is malformed. A message counts
   only if it answers the query: QR set, the query's ID, and its question
   echoed (with no question, only under an error rcode). Anything else,
   such as the query echoed back, is no response: over UDP it goes to
   TCP, and its RA bit and records are not read.
2. The RA bit of the response, whatever its rcode, gives the type: set, a
   resolver; clear, an auth server. A resolver-style answer to
   `_dns.resolver.arpa.` proves a resolver whatever RA says (Quad9 answers
   with RA clear).
3. The right question for a resolver is `_dns.resolver.arpa.`, for an
   auth server `_dns.<name>`.
4. A positive answer whose style agrees with the type is used, whichever
   question it answered. Style is read from the data: ServiceMode records
   with oots are auth-style, records with alpn and no oots
   resolver-style. A resolver given by name that recursed for
   `_dns.<name>` gives the public record (RFC 9462 section 5).
5. A negative answer to the right question leaves udp; an auth server
   that said NOTAUTH or REFUSED first has the system resolver asked. What
   either answer held that was not used is listed in the report.
6. A negative or contradicting answer to the wrong question has the
   right question asked once. An auth server given by address is named
   by its PTR.
7. No response leaves udp, with a warning.

**SVCB to endpoints.** Resolver-style: alpn `dot`, `doq`, and `h2` only
with a `dohpath`; `port`, hints, `dohpath`; h3 and unknown alpns left
out. Auth-style: the oots tokens udp, tcp, dot, doq, doh, read
lowercased as imr reads them (do53 as udp and tcp, dropped from a record
with a target or port), records combined by imr's tie-break, a doh
without `dohpath` posted to `/dns-query` as imr does. A record is
auth-style only when its oots still offers a transport after that: an
oots value that names none of those tokens, or only do53 on a record
with a target, is no signal, as for imr, and a resolver-style record
beside it is then read by alpn. A transport too light to draw (`dot:1`)
still makes a signal: udp only. Both: a mandatory key not understood, or
not present, makes the record unusable, and an unusable record does not
decide the style; a CNAME chain in the answer is followed. Where the
answer leads on, by AliasMode or by a CNAME chain that ends at a name
with no SVCB in the answer, that name is asked once more, of the same
server: one step, whichever kind, and the report names it.

Addresses come from the additional section, then the hints, then a
lookup, each filtered by family before the next is tried; never a lookup
for resolver.arpa; the target's own address wins when offered. A "."
target is the record's owner (RFC 9460 section 2.5.2). In an auth-style
signal read at the name asked about, or reached by a CNAME alone, that is
the server itself. Reached through an AliasMode record, it names the
alias target's host, the owner at the end of the chain without its
`_dns.` label, and unless that host is the server itself the record is
one with that target: its addresses are looked up, its port goes with
it, do53 is dropped from it, and that host is its TLS name. This is how
tdns-imr reads it after #1265 (`svcbSignalSet.forServer`), which Johan
ruled right on 2026-12-07; until then both read "." after an alias as the
server itself. A tdns resolver honours a record with a target only on a
Secure path; discovery does not validate, and reports it as offered. In
a resolver-style signal read at the name asked about "." is the server
too; reached through an alias or a CNAME it is the name the record was
read at, and that name's addresses are looked up.

TLS name and DoH host: a resolver found by name is authenticated by that
name whatever the TargetName (RFC 9462 section 5), and that name is its
SNI and its DoH host (RFC 9461 sections 3 and 5). A resolver found
through resolver.arpa gets the TargetName as SNI and its own address as
the DoH host (RFC 9462 section 6.3). An auth server's endpoint gets the
TargetName, or the server's name for ".".

**The verdict** (RFC 9462), from a handshake that is not a query:
verified (chain verifies, and the certificate names the resolver's
address, or its name when found by name), opportunistic (private or local
resolver at its own address), or unverified. `Config.RootCAs` gives the
roots; nil is the system's. `Config.Strict` makes `Usable` drop the
unverified. `Endpoint.Leaf` keeps the certificate the verdict was made on.

**The shares.** `TransportPool` and `Shares` are imr's rule, moved:
each encrypted transport with a weight above 1 is in the pool with its
weight; udp has what is left of 100, capped so that its share is no more
than its own weight; tcp is never drawn; with `encryptedOnly` (imr's
privacy) only the encrypted transports are in it. A transport at several
addresses splits its part evenly among them without changing its part of
the whole: the weights, reduced by their common divisor, are scaled by the
smallest number that splits each transport's part evenly over its
addresses (the least common multiple of count/gcd(count, weight)), so
nothing is rounded. The
shares of a target add up to at most `MaxShareTotal` (2^20), so that they
fit in an int on a 32-bit platform and a weighted draw over them stays
small. Address counts whose multiple would pass that bound get each
transport's part of it rounded down instead, which moves a part of the
whole by a few millionths at most, and no endpoint gets less than 1.
`Percent` counts in big integers.

| Signal | udp | Encrypted |
|--------|-----|-----------|
| `doq:50` | 50% | doq 50% |
| `dot:30,doq:30` | 40% | dot 30%, doq 30% |
| `dot:80,doq:60` | 0% | dot 57%, doq 43% |
| `udp:20,dot:60` | 20% | dot 80% |
| `udp:0,dot:30` | 0% | dot 100% |
| `dot:1` | 100% | none |

**What the caller supplies.** Everything tdns-traffic took from globals is
a `Config` field: the port, the server name, the family (-4/-6), the
timeouts, the doh default path, the roots and strictness, and hooks:
`Prepare` (add an EDNS option to each query: tdns-traffic's `--privacy`),
`Pace` (before each send: its `--max-qps`), `LookupIP`,
`SystemResolver` and `LookupPTR`. The report's two flag hints
(`StrictFlag`, `NoNameHint`) name the caller's own options.

## 4. What changed in imr and core

- `v2/imr`: `transportPool` and `ExpectedShares` call the package; the
  pool type and its scale moved with them. Behaviour is unchanged, and
  the imr tests that pin selection against the shares pass as they were.
- `v2/core`: `ExpandDoHPath` turns a `dohpath` URI template into the
  path DoH posts to, and `WithDoHTemplate` posts there as it is: a
  template that expands to "/" posts to "/" (RFC 9461), where
  `WithDoHPath("/")` (main, #1268) keeps `/dns-query`, the default a typed
  URL without a path means. DoH can send another Host (`WithDoHHost`).
  dog needs both to query a discovered DoH endpoint: RFC 9461 lets a
  server put DoH elsewhere than `/dns-query`, and RFC 9462 section 6.3
  addresses a resolver found through resolver.arpa by its own address.
  Without the options DoH posts where it did. Two changes reach every DoH
  query, typed or discovered: DoH no longer follows a redirect (one to
  http: would carry the query in clear, past the TLS config and its pin;
  a 3xx is an error), and it speaks HTTP/2 when the server offers it
  (RFC 8484 section 5.2; net/http left it off for a transport with its
  own TLS config, so an HTTP/2-only server failed).

## 5. dog

Proposed names; Johan decides:

- `+discover`: discover `@server` (on `-p`, default 53) and print the
  report as `;;` comments. With a query, send it over the encrypted
  endpoint with the largest share (the first on a tie, which is the
  signal's own order), else udp.
- `+discover=udp|dot|doq|doh`: the same, sending over that transport.
- `+ddrstrict`: refuse a resolver's endpoints that are neither verified
  nor opportunistic.

`+cafile=` gives the verdict its roots, and refuses nothing by itself. The
query's own connection to a verified endpoint is pinned to the leaf the
verdict saw, so the verdict holds for the connection the query uses; any
other endpoint is used unverified, with dog's usual warning, unless
`+ddrstrict` refuses it. `+discover` is refused beside a transport flag or
any URL scheme, `udp://` and `dns://` too (it picks the transport), beside `+pin=`
(it verifies by RFC 9462), and for `+sigchase`, `+showpin` and
zone transfers. The long form is in `guide/app-dog.md`.

With `+tlsa` (added 2026-12-27) dog verifies the endpoint it chose, and only
that one, by the DNSSEC-validated TLSA record of the name `@server` was given
by, never of a name in the unvalidated answer, and sends nothing without a
match. It is done in `v2/dog`; this package knows nothing of it.

## 6. Left for later

- **`_dns.authoritative.arpa`.** An auth server given by address is named
  by its PTR today. The design for asking the server itself is being
  settled with the tdns-traffic work. Its place is marked in
  `nameByAddress`, before the PTR step; there is no code for it.
- **tdns-traffic switches to the package**, in tdns-apps, once this
  merges: it keeps its weighted round-robin and its endpoints, and
  replaces `discover.go`, `oots.go` and the share half of `targets.go`
  with calls to `Discover`, passing `--privacy` as `Prepare` and
  `--max-qps` as `Pace`. After review the package reads some answers
  differently from tdns-traffic #15: a truncated answer that no complete
  TCP answer replaces, CNAMEs (in the answer, and a CNAME-only answer
  followed one step), unusable records, oots values that offer nothing
  (unknown tokens, or do53 on a target), oots token case, the family
  filter, "." after an alias (in a resolver's signal, and in an auth
  server's as #1265 has it), a
  resolver's TLS name and DoH host when found by name, and shares split
  over addresses (section 3). The switch picks these up with the package.
- **The signal reading has two copies.** imr's `combineOOTSEndpoints`,
  `dropDo53WithEndpoint` and (#1265) `forServer` and the package's
  `ootsCombine`, `ootsOffer` and alias host are kept alike by hand; imr's
  also handles TLSA, validated targets and ALPN-only records. "." after
  an alias is where they drifted. Johan, 2026-12-07: once this PR is
  merged, imr moves onto the package's reading, so that one copy is left.
- **dog's endpoint choice** could later take an index into the report, if
  choosing by transport turns out not to be enough.

## 7. Tests

The package carries tdns-traffic's discovery tests, moved to `Config`:
SVCB reading, the oots tokens and combining, the shares, the address
choice, both verdicts, and the whole flow against a fake server (RA set
and clear, resolver.arpa proving a resolver, the wrong question then the
right one, a contradicting style, NOTAUTH/REFUSED to the system
resolver, PTR naming, no answer, a malformed answer, udp only, no usable
transport, AliasMode, a target without an address, the report's line
breaks). New: the pool table above, the verdict against `Config.RootCAs`
with a real handshake, the hooks, and core's DoH path and Host. After
review, a test per finding: truncation, the family filter, the TLS name
and DoH host of a resolver found by name, "." after an alias, an
unknown-only oots value, CNAMEs, an unusable record, token case, and the
shares split over addresses; then a CNAME-only answer, an oots that
offers nothing beside a resolver-style record, and a TCP answer with TC
set; then a UDP answer cut in the middle of a record; then a cut TCP
answer with TC set, a redirect, an HTTP/2-only server, a template that
expands to "/", and `+discover` beside `udp://`; then "." after an alias
naming the alias target's host; then shares past `MaxShareTotal`, large
shares in `Percent`, `WithDoHPath` after `WithDoHTemplate`, the smallest
exact scale, a message that does not answer the query, what the system
resolver's unused answer held, and a name too long for a report line.
Each fails on the code before the fix. The tests stub the address lookup, so none asks the
system resolver.

Live, against a tdns-imr running #1238 on a non-standard port, with its
test-CA certificates: see the PR.

## 8. Amendment 2026-12-09: one reader for every signal

The reading layer of §3 ("SVCB to endpoints") is now an exported reader,
which tdns-imr is to move onto as well (the DoH design of 2026-12-09, its
reading rules R1–R10, and the evaluation of the two parsers, differences
D1–D10; both live outside the repository until they are committed). It has
two layers:

- **The generic SVCB layer** (`ReadSVCB`, `SVCBSet`, `SVCBRecord`): one
  owner's SVCB RRset by RFC 9460 alone. AliasMode and ServiceMode,
  mandatory keys understood and present (the caller says which it
  understands), "." as the owner, port, hints, alpn as written, dohpath,
  and the target's addresses in the additional section. No oots or alpn
  policy. Other SVCB readers in tdns are to move onto it once it has a
  package of its own.
- **The transport signal reader** (`ReadSignal`, `Signal`,
  `SignalEndpoint`, `SignalOptions`): R1–R10 on top. Its options are what
  depends on the caller: the host an alias led from, whether records with
  a target are refused (tdns-imr refuses them off a Secure path; discovery
  reports them), udp's port at the server itself, and the DoH path for a
  record without one. It returns the combined signal (one endpoint per
  transport, R8) for an auth server, and every record's transports in
  SvcPriority order for a resolver.

What changed in what discovery and dog report:

- **doh's HTTP versions** are read (h2, h3) and shown on the endpoint
  line, after the path. doh offered over h3 alone is reported ("doh over
  h3 only") and not used: discovery's callers have no HTTP/3 client.
- **An HTTP alpn without a dohpath** makes the whole record ignored (R5),
  not only its h2 (D8).
- **An RRset with oots** ignores its records without oots (R10), even
  when the oots offers nothing; an oots record's alpn is never read as
  transports (D1). A record a client must reject (a mandatory key, R5) is
  as if it were not there, and does not count for this.
- **An auth server whose RRset has no oots** has its alpn records read as
  RFC 9461 has them, each transport at weight 100 with the absence
  defaults, and used (D7). The report says "alpn signal".
- **Ports on the bad-port list** (the WHATWG Fetch list, moved here from
  imr) send the record's transports to the server itself on the default
  ports, and the report says so (D4).
- **The keys a signal understands** as mandatory are the union of both
  readers': the hints, dohpath and tdns's private TLSA key too (D3).
- **"." after an alias** names the alias target's host in alpn records
  too, as imr reads them; before, only in oots records.

**Step 1c, same day:** tdns-imr reads its signals through `ReadSignal` too,
and its own parser is gone (`combineOOTSEndpoints`, `forServer` and the rest
of section 6's list). The imr keeps what is its own: where signals arrive,
the alias walk with the validation state of each hop, the endpoint model,
and TLSA. It passes `RefuseTargets` unless the signal's path validated
Secure, and installs the dohpath and HTTP versions doh was read with. It
has no HTTP/3 client, so doh offered over h3 alone is not installed.
