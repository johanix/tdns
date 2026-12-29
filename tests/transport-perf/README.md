# What each DNS transport costs tdns-auth

Queries per second, and server CPU time per query, over UDP, TCP, DoT, DoQ and
DoH (HTTP/2 and HTTP/3), over one transport at a time and over a mix.

`load/` is the load client. It does all six transports, so that they are
compared with the same client. dnsperf has no DoQ and no HTTP/3.

## Running

Linux only. Needs Go, Python 3, openssl, `taskset` and a built tdns-auth.

```
(cd load && go build)
ulimit -n 65536
./run.py --auth ../../cmdv2/auth/tdns-auth --server-cpus 2 --load-cpus 4-19
```

That takes about 40 minutes. Name suites to run only those: `busy`,
`inflight`, `reuse`, `mix`. For more server CPUs, give each a UDP socket and
raise the connections and the queries in flight with them:

```
./run.py --auth ... --server-cpus 0,2,4,6 --sockets 4 --scale 4 \
    --load-cpus 8-19 busy mix
```

- `--load-cpus` must not include the server's CPUs, nor the other threads of
  the same cores.
- The client is a closed loop: a fixed number of queries is outstanding at any
  time. In a mix each query draws its transport by weight, so the shares hold
  whatever each transport costs.
- The cases of a suite are interleaved, in a new order each round, and the
  tables show medians over the rounds.
- `cpus` well under the number of server CPUs means that the server was not
  busy. Then only the CPU time per query says anything.

## Limits

- Server and client share one machine and talk over loopback: no packet loss,
  no round-trip time, no network card. What a slow or lossy path does to each
  transport is not measured.
- The server closes a TCP or DoT connection after 128 queries, the dns
  library's default. That is what "long-lived" means for those two.
- The certificate is ECDSA P-256. With RSA a full handshake costs more.
- The queries are for A records that exist, in unsigned zones.

## Results, 2026-12-29

The machine is L16 in `docs/2026-08-29-do53-udp-performance.md`. One server
core unless it says otherwise, 10 zones, one build, medians of five rounds
(three with four cores). Thousands of queries per second:

| | UDP | TCP | DoT | DoQ | DoH/2 | DoH/3 |
|---|---|---|---|---|---|---|
| 8 long-lived connections, 50 queries in flight on each | 84 | 83 | 88 | 70 | 28 | 46 |
| 40 long-lived connections, 10 in flight on each | 80 | 79 | 82 | 58 | 26 | 39 |
| 400 long-lived connections, one query at a time | 80 | 66 | 63 | 32 | 22 | 21 |
| 100 queries per connection, one at a time | 85 | 72 | 59 | 29 | 21 | 20 |
| 10 queries per connection, one at a time | 85 | 58 | 26 | 14 | 12 | 11 |
| 1 query per connection | 85 | 25 | 3.7 | 2.6 | 3.0 | 2.2 |
| four server cores: 32 long-lived connections, 50 in flight on each | 263 | 241 | 259 | 221 | 81 | 111 |

The same as server CPU time per query, relative to UDP:

| | UDP | TCP | DoT | DoQ | DoH/2 | DoH/3 |
|---|---|---|---|---|---|---|
| 8 long-lived connections, 50 queries in flight on each | 1 | 1.0 | 1.0 | 1.2 | 2.9 | 1.8 |
| 40 long-lived connections, 10 in flight on each | 1 | 1.0 | 1.0 | 1.4 | 3.1 | 2.1 |
| 400 long-lived connections, one query at a time | 1 | 1.2 | 1.3 | 2.5 | 3.7 | 3.9 |
| 100 queries per connection, one at a time | 1 | 1.2 | 1.5 | 2.9 | 4.1 | 4.2 |
| 10 queries per connection, one at a time | 1 | 1.5 | 3.3 | 6.0 | 6.9 | 7.9 |
| 1 query per connection | 1 | 3.4 | 23 | 33 | 29 | 38 |

Mixes, with 40 connections per transport, each kept for at most 128 queries:

| | share of the queries, UDP/TCP/DoT/DoQ/DoH2/DoH3 | thousands of qps | CPU, relative to UDP alone |
|---|---|---|---|
| mostly UDP | 90/3/3/2/1/1 | 65 | 1.2 |
| half encrypted | 45/5/15/15/10/10 | 39 | 2.0 |
| even | 1/6 each | 33 | 2.3 |
| all encrypted | 0/0/25/25/25/25 | 28 | 2.7 |

- How the connections are used decides more than the encryption does. DoT
  with many queries in flight costs no more than UDP: one read and one
  decryption bring in many queries.
- A full DoT handshake costs about 240 us of CPU, as much as 20 UDP queries.
  In a profile the hybrid post-quantum key exchange that Go uses by default
  is about half of it (X25519 28%, ML-KEM 23% of all CPU time), and the
  certificate's signature 10%.
- So resuming a TLS session saves little, about 10% on DoT: it saves the
  signature, not the key exchange.
- A mix costs more than its parts. From the transports alone, half encrypted
  should cost 1.5 times UDP; it cost 2.0. With the queries spread over six
  transports, fewer share a read or a packet.
- With a new connection per query, about 2% of the DoQ queries failed with
  CONNECTION_REFUSED: the server had more new connections waiting than it
  accepts.
- UDP lost queries in the runs with 400 in flight on one socket, 0.1% of them:
  the kernel's receive buffer holds about 220 such queries. The server core
  was busy all the same.
