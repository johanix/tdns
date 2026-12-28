# DOG

**DOG** is a DNS query tool: an independent Go reimplementation of *dig* (from
the BIND distribution), aiming to be as close to CLI-identical to dig as
possible. It is not a fork of dig, nor of the Rust tool of the same name.

dog has no configuration file.

What dog adds over dig is support for the parts of DNS that TDNS implements and
that dig does not know about:

- the **experimental record types** TDNS defines (DSYNC, DELEG, HSYNC3,
  HSYNCPARAM, CHUNK, JWK, and the obsolete HSYNC/HSYNC2/TSYNC/MSIGNER/NOTIFY),
  usable as query types and printed in presentation format;
- the **post-quantum DNSSEC algorithms** TDNS registers (codepoints 199–214:
  ML-DSA, SLH-DSA, Falcon, MAYO, SNOVA, SQIsign, QR-UOV, CROSS), including
  actually *validating* RRSIGs made with them;
- **`+sigchase`**, a DNSSEC chain walk that reports a per-zone-cut verdict;
- **encrypted transports** — DoT, DoH and DoQ — alongside Do53 UDP and TCP.

On an error response, **DOG** reports the DNS rcode by name
(REFUSED, SERVFAIL, NOTAUTH, ...) rather than a bare numeric code --
for example, a transfer refused by a `downstreams:` ACL prints
"server returned REFUSED" instead of "rcode 5".

## dig compatibility

Arguments are case-insensitive and may appear in any order:

```console
$ dog @ns1.example.com www.example.com AAAA +dnssec +multi
```

- **`@server`** accepts `@host`, `@host:port`, `@[ipv6]`, `@[ipv6]:port`, and
  also URL forms — `dns://`, `udp://`, `tcp://`, `tls://`, `dot://`,
  `https://`, `doh://`, `quic://`, `doq://` — which select the transport
  directly. `udp://` is `dns://`: UDP, retried over TCP after truncation.
- **The query type** is any name dog knows, including the experimental types
  above. Default is `A`.
- **`IXFR=<serial>`** requests an IXFR from that serial. `AXFR`/`IXFR` run over
  Do53 (forced to TCP) and over **DoT** — add `+dot` (with `+cert=`/`+key=` for
  a cert-authenticated primary) to transfer over TLS (XoT, RFC 9103). See the
  [XoT guide](xot.md) for worked examples.
- **DNS classes are not supported.** There is no `IN`/`CH`/`HS` positional
  argument; queries are always class IN.

Flags: `-v`/`--verbose`, `-d`/`--debug`, `--version`, `--short`, `-p`/`--port`,
`-k`/`--trust-anchor <file>`, `-4`/`--ipv4`, `-6`/`--ipv6`,
`-x`/`--reverse <addr>` for a reverse lookup, and
`-y [algorithm:]name:secret` for TSIG
(dig-compatible; algorithm defaults to `hmac-sha256`, and TSIG works on Do53,
Do53-TCP and DoT only).

### `-x`

As in dig, `-x` takes an address in its usual form and asks for the PTR
record at its reverse name, so there is no need to spell out the
`in-addr.arpa` or `ip6.arpa` name:

```console
$ dog -x 192.0.2.1                  # PTR 1.2.0.192.in-addr.arpa.
$ dog -x 2001:db8::1 +short         # PTR 1.0.0.0...8.b.d.0.1.0.0.2.ip6.arpa.
$ dog -x 192.0.2 SOA                # SOA 2.0.192.in-addr.arpa.
$ dog -x 192.0.2 AXFR @ns1.example.com
```

- An **IPv4 address** becomes its octets reversed under `in-addr.arpa`. One to
  three octets name the reverse zone above it, which is what to give `SOA`,
  `NS` or `AXFR`.
- An **IPv6 address** becomes its 32 nibbles reversed under `ip6.arpa`. An
  IPv4-mapped address (`::ffff:192.0.2.1`) is written as IPv6 and so goes under
  `ip6.arpa`, as in dig.
- A **`%zone`** (`fe80::1%en0`) is dropped: dog asks about the address as
  written. dig 9.20 on macOS writes the interface's index into the address
  instead (`fe80::1%en0` becomes `fe80:10::1` when `en0` is interface 16) and
  so asks about a different address.
- The type defaults to **PTR**; a type given as well replaces it, and holds for
  every name on the command line.
- `-x` can be **repeated**, and a name can be given beside it: each `-x` name
  asks for PTR and each other name for A unless a type is given
  (`dog -x 192.0.2.1 www.example.com` sends one PTR and one A query). The `-x`
  queries go first.
- dig reverses any dotted string at all; dog refuses an argument that is not an
  address (a name, an octet over 255 or with a leading zero, an address with a
  port), so a typo is an error rather than a query for a name that does not
  exist. An RFC 2317 name such as `0/25.2.0.192.in-addr.arpa` can be
  given as a name.

### `-4` and `-6`

As in dig, `-4` makes dog use IPv4 only and `-6` IPv6 only:

```console
$ dog -6 @ns1.example.com www.example.com AAAA
$ dog -4 @ns1.example.com www.example.com AAAA
```

- A server given by **name** is resolved for that family only, so a name with
  both an A and an AAAA record is queried at the address `-4` or `-6` picks.
- With **no `@server`**, dog takes the first nameserver of that family in
  `/etc/resolv.conf`. If there is none, it says so and sends nothing.
- A server given as an **address of the other family** (`-4 @2001:db8::53`) is
  refused up front, naming the flag and the server.
- `-4` and `-6` together is an error (dig's "only one of -4 and -6 allowed"),
  not "the last one wins".
- The restriction holds for **everything** the run sends, not just the query:
  every transport (Do53 over UDP and TCP, DoT, DoH, DoQ), the TCP retry after a
  truncated answer, zone transfers, the `+sigchase` walk, the `+tlsa` lookup
  and `+showpin`.

## `+options`

| Option | Effect |
|--------|--------|
| `+DNSSEC`, `+DO` | Set the DO (DNSSEC OK) bit |
| `+CD` | Set the CD (Checking Disabled) bit |
| `+ADFLAG`, `+AD` | Set the AD bit on the outgoing query. dig sets it by default; dog does not |
| `+NOADFLAG`, `+NOAD` | Clear it again. Last one wins |
| `+RECURSE`, `+REC`, `+RDFLAG` | Set the RD (Recursion Desired) bit. This is the default |
| `+NORECURSE`, `+NOREC`, `+NORDFLAG` | Clear RD: ask a cache or an authoritative server a non-recursive question. dig spells it both ways — `+recurse` is its own back-formation from "recursion", `+rdflag` names the header bit |
| `+COMPACT`, `+CO` | Set the CO bit (compact denial of existence) |
| `+DELEG`, `+DE` | Set the DE (Delegation Extension) EDNS bit |
| `+BUFSIZE=N`, `+BUFSIZ=N` | EDNS(0) UDP payload size. Default 1232, as dig's; per RFC 6891 a value below 512 is raised to 512 |
| `+PRIVACY`, `+PR[=strict\|opportunistic\|none]` | Add the PRIVACY EDNS(0) option. Bare `+PR` is strict: the resolver must reach the authoritative servers over an encrypted transport or fail with SERVFAIL + EDE. `opportunistic` asks it to prefer one but accepts cleartext |
| `+MULTI` | Multi-line RR output |
| `+WIDTH=N` | Right margin for `+MULTI` |
| `+SHORT` | Print only the answer RDATA (same as `--short`) |
| `+SIGCHASE`, `+SIGCHA`, `+SC` | Walk and validate the DNSSEC chain |
| `+ALGCHASE`, `+ALGCHA`, `+AC` | As `+sigchase`, annotating each algorithm number with its name |
| `+ZONEMD`, `+ZMD` | After an AXFR, verify the zone's apex ZONEMD (RFC 8976) against what arrived. Exits non-zero if it does not verify. Refused for IXFR, which returns a difference rather than a zone |
| `+IGNORESERIAL`, `+IGNSER` | With `+ZONEMD`: digest against the serial each ZONEMD names rather than the SOA's. A diagnostic for a zone digested before its serial moved, not a laxer check |
| `+TCP` | Force Do53 over TCP |
| `+TLS`, `+DOT` | DoT (default port 853) |
| `+HTTPS`, `+DOH` | DoH (default port 443) |
| `+H3` | DoH over HTTP/3: QUIC, on UDP at the DoH port |
| `+QUIC`, `+DOQ` | DoQ (default port 853) |
| `+TIME=T`, `+TIMEOUT=T` | Per-attempt timeout in seconds. dig's range: below 1 is raised to 1, above 65535 is refused rather than silently shortened |
| `+TRIES=A` | Total attempts. Default 1, where dig's default is 3 |
| `+RETRY=T` | Retries *after* the first, i.e. `tries = T+1` |
| `+cert=<file>`, `+key=<file>` | Present a client certificate (XoT / mutual DoT); needs an encrypted transport |
| `+cafile=<file>` | Verify the server cert against a PEM CA bundle (encrypted transport) |
| `+pin=<spki-b64>` | Verify the server cert by SPKI pin (encrypted transport) |
| `+tlsa` | DANE-verify the server cert against `_port._tcp.<server>`, `_udp` for DoQ and HTTP/3 (encrypted transport, or `+discover`) |
| `+showpin` | Print the server cert's SPKI pin (for use with `+pin=`/`pins:`) |
| `+discover` | Ask `@server` which transports it offers and print what it finds; with a query, send it over the encrypted endpoint with the largest share. See [Transport discovery](#transport-discovery) |
| `+discover=udp\|dot\|doq\|doh\|h3` | The same, but send the query over that transport: `doh` is DoH over HTTP/2, `h3` DoH over HTTP/3 at an endpoint that offers `h3` |
| `+discover=list` | Ask `@server` only, list what it says about itself with the records it answered, and send no query. See [Transport discovery](#transport-discovery) |
| `+ddrstrict` | With `+discover`: refuse a resolver's endpoints that are neither verified nor opportunistic (RFC 9462). `+cafile=` gives the roots they are verified against |
| `+OPCODE=QUERY\|NOTIFY\|UPDATE` | Set the opcode (numeric 0/4/5 also accepted) |
| `+OOTS`, `+OOTS=opt_in` | EDNS(0) transport-signaling option. Presence-only in the -03 draft: `opt_in` and `1` are the only accepted arguments, and `+oots=opt_out` is rejected |
| `+ER=<agent.domain>` | EDNS(0) Error Reporting, RFC 9567 |

Anything else is rejected as an unknown option.

A truncated UDP response is retried over TCP automatically. `+time=` and
`+tries=` cover that second query as well as the first, and `+time=` also
bounds the `+sigchase` chain walker. Only a transport failure is retried: a
response that came back — SERVFAIL, NXDOMAIN, or one whose TSIG did not
verify — is an answer, and asking again cannot change it.

## Transport discovery

`+discover` asks the server which transports it offers, the way
tdns-traffic and a tdns resolver read it (package `v2/core/discovery`):

```
dog @192.0.2.1 +discover
dog @ns1.example.com +discover
dog @192.0.2.1 www.example.com AAAA +discover
dog @192.0.2.1 www.example.com AAAA +discover=doh +cafile=ca.pem
dog @192.0.2.1 www.example.com AAAA +discover=h3
dog @192.0.2.1 +discover=list
```

The questions go over plain DNS to `@server` on `-p` (default 53). The kind
of server is decided by its answer, not by how it was written:

- **The RA bit** of the first answer says resolver (set) or auth server
  (clear). A resolver-style answer to `_dns.resolver.arpa.` proves a resolver
  whatever RA says, since only a resolver answers that name.
- **A resolver** is asked `_dns.resolver.arpa. SVCB` (RFC 9462, DDR); one
  given by name may answer `_dns.<name> SVCB` with the public record (RFC 9462
  section 5). Its endpoints are alpn `dot`, `doq`, and `h2` or `h3` with a
  `dohpath` (DoH; one offered over `h3` alone is reported and not used: discovery
  needs `h2`, and `+discover=h3` picks among endpoints that offer both), and each gets a verdict from a TLS
  handshake: **verified** (the chain
  verifies and the certificate names the resolver's address, or its name when
  it was found by name), **opportunistic** (a private or local resolver
  designating its own address) or **unverified**.
- **An auth server** is asked `_dns.<name> SVCB`, and its signal is the oots
  SvcParam, or, in an RRset where no record has oots, alpn as a resolver's is
  read, each transport at weight 100 (an "alpn signal"). One given by address
  is asked `_dns.authoritative.arpa. SVCB` first, and its answer, the
  server's own signal, is used as such, with the address asked as the TLS
  name and DoH host, even where the answer's hints send the queries to
  another address; failing that, it is named by its PTR. `_dns.authoritative.arpa` is an
  experiment that tdns-auth answers, not a standard. NOTAUTH or REFUSED has the system resolver asked the
  same question. Its endpoints get the shares a tdns resolver would give
  them: each encrypted transport with a weight above 1 has that weight as its
  percentage, udp the rest, capped by its own weight.
- **No signal, or no answer**, leaves udp, with a warning. A port on the
  bad-port list sends a record's transports to the server itself on their
  default ports, and a record whose alpn names `h2` or `h3` with no
  `dohpath` is ignored whole; the report lists both.

The report comes first, as `;;` comments, within 72 columns behind them:

```
;; discover 192.0.2.1: resolver (RA set): ok: 3 endpoints
;;   asked _dns.resolver.arpa. SVCB: resolver-style signal
;;   dot 192.0.2.1:853 33% verified dns.example.net
;;   doq 192.0.2.1:853 33% verified dns.example.net
;;   doh 192.0.2.1:443 33% verified dns.example.net /dns-query{?dns} h2
;; query over dot 192.0.2.1:853 (verified)
```

With no name to query, that is all. With one, dog sends it over the endpoint
it chose: with `+discover=<transport>` the first usable one of that
transport, with `+discover=h3` the first usable DoH endpoint that offers
`h3`, queried over HTTP/3, else the encrypted one with the largest share, else udp. The TLS
name is the one the endpoint was found with, and a DoH query goes to the
endpoint's `dohpath` (an oots signal without one: `/dns-query`). A verified
endpoint's connection is pinned to the certificate the verdict was made on;
any other is used unverified, with a warning, unless `+ddrstrict` refuses it.

`+discover=list` asks `@server` only and sends no query: a resolver through
`_dns.resolver.arpa`, an auth server given by address through
`_dns.authoritative.arpa`, one given by name through `_dns.<name>`. There is
no PTR, no system resolver and no verdict handshake, so a resolver's
endpoints are listed, not judged. The report adds the records of the answer
it used:

```
;; discover 192.0.2.1: auth server (RA clear): listed: 4 endpoints
;;   asked _dns.resolver.arpa. SVCB: REFUSED
;;   asked _dns.authoritative.arpa. SVCB: auth-style signal
;;   records:
;;     _dns.authoritative.arpa. 3600 IN SVCB 1 . port="8853" oots="dot:20"
;;     ...
```

`+discover` picks the transport, so it is refused beside `+tcp`, `+dot`,
`+doh`, `+doq`, `+h3` (use `+discover=h3`) or a URL scheme, and it verifies by RFC 9462, so it is refused
beside `+pin=`. `+cafile=` gives the verdict its roots, and
that is all: it does not make dog refuse an endpoint that fails. That one
is used with a warning unless `+ddrstrict` refuses it, and with no signal
at all the query goes over udp. It is for queries: not for `+sigchase`, `+showpin` or zone transfers. `-4`/`-6` and
`+time=` apply to discovery too.

With `+tlsa` the endpoint the query goes over is verified by its TLSA record
instead, looked up and DNSSEC-validated as `+tlsa` does without discovery:

```
dog @dns.example.net www.example.com AAAA +discover +tlsa
```

The record is the one at `_<port>._tcp.<server>`, or `_udp` for DoQ and
HTTP/3, for the port discovery found and the name `@server` was given by. The
name in the discovery answer is not used: that answer is not validated, and
whoever forged it could name a zone of their own. So `@server` must be a name,
not an address. The query is not sent when the record is missing, does not
validate or does not match, or when discovery finds only udp. The endpoint is
reported as verified, with the name of the record; the others keep the verdict
of RFC 9462. A query is needed, and `+cafile=` and `+ddrstrict` are refused.

## DNSSEC chain validation

`+sigchase` does not take the ordinary query path: dog asks a recursive
resolver for the name, and for the DS and DNSKEY of each zone above it, and
verifies the chain itself. Every query sets DO and CD: with CD the resolver
returns the data it has whatever its own verdict, so dog's verdict is its own.

```console
$ dog www.iis.se A +sigchase
$ dog www.iis.se A +algchase          # same, with alg=214 (CROSSRSDPG128SMALL)
```

The output names the trust anchor used, then prints a tree: each zone cut from
the root down, then the answer, each with a verdict of secure, insecure,
indeterminate or bogus, and notes on how it was reached. The last line is the
worst of them.

- A zone cut is read from the parent's answer to the DS question: DS records, a
  proof (NSEC or NSEC3) that the delegation has no DS, or neither. A name that
  is no zone cut is noted on the zone above it, with what showed it.
- A zone is secure when its parent signed its DS RRset, a DS matches a key of
  the zone, and that key signed the zone's DNSKEY RRset. It is never better than
  the zone above it.
- A delegation the parent proves to have no DS, or whose DS records all name an
  algorithm or a digest type this dog cannot use, is insecure, and nothing below
  it is checked. `dog --version` lists the algorithms the binary can verify.
- The answer is secure when the zone that holds it signed it. An unsigned answer
  from a signed zone is bogus.
- A CNAME is verified and its target chased in turn, each in a section of its
  own. A CNAME synthesized from a DNAME is not followed.
- An NXDOMAIN or NODATA answer is secure when the NSEC or NSEC3 records that
  came with it, signed by the zone, prove it. An answer synthesized from a
  wildcard needs the same kind of proof that the name itself does not exist.
  A proof through an NSEC3 Opt-Out span, or one that needs more NSEC3
  iterations than the limit of 10, is insecure. A name proven not to exist
  ends the walk: nothing exists below it.

Trust anchors are taken, in order of priority, from `--trust-anchor <file>`, the
IMR config file, and finally the compiled-in root KSK DS. The first line of the
output says which.

## Post-quantum algorithms

dog is built with `CGO_ENABLED=1` so that the C-backed implementations
(liboqs, sqisign, qruov) are linked in and RRSIGs across the full algorithm
range can actually be verified, not merely displayed.

`dog --version` prints the table of algorithms the binary supports, with their
codepoints and whether each is usable for SIG(0), DNSSEC, KSK and ZSK.

## Experimental record types

The types dog can query and print are registered by the shared `tdns/v2/core`
package; see [NEW-RRTYPES.md](../NEW-RRTYPES.md) for what each one means.
Current types are **DSYNC** (RFC 9859 generalized notifications), **DELEG**,
**HSYNC3** and **HSYNCPARAM** (multi-provider enrollment and policy), **CHUNK**
(chunked payloads), and **JWK** (RFC 7517 keys). **HSYNC**, **HSYNC2**,
**TSYNC**, **MSIGNER** and the old private **NOTIFY** type are obsolete but
still registered, so dog will still parse and print them.
