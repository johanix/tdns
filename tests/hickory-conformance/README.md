# hickory-conformance/ — Hickory DNS's conformance tests against tdns-imr

[Hickory DNS](https://github.com/hickory-dns/hickory-dns) keeps a black-box
conformance suite under `conformance/`, started by Ferrous Systems as
`dnssec-tests`. Its framework, `dns-test`, builds a small DNS tree in
throwaway Docker networks — a root, TLDs and leaf zones on real name servers
(NSD here), signed or not — starts the resolver under test against it, and
queries it with `dig` and `delv`, watching the wire with `tshark`. The tests
(`conformance-tests`) are mostly DNSSEC: RFC 4035 and 6840 validation,
missing and corrupted records, NSEC/NSEC3 proofs, EDE codes, plus some
iteration and RFC 8906 behaviour.

Upstream, the resolver under test is chosen at run time from a fixed list
(Unbound, BIND, PowerDNS, Hickory). `dns-test-tdns-imr.patch` adds tdns-imr
to that list. Results and the analysis of every failure are in `RESULTS.md`.

| File | What |
|---|---|
| `dns-test-tdns-imr.patch` | adds `DNS_TEST_SUBJECT="tdns <repo>"` to dns-test: an image that builds tdns-imr from `<repo>`, and its config templates |
| `HICKORY_COMMIT` | the hickory-dns commit the patch is written against |
| `run.sh` | applies the patch if needed and runs the resolver and forwarder tests |
| `RESULTS.md` | the recorded runs |

## How Deckard and this suite differ

Deckard scripts every upstream reply, so it can stage broken servers: lame
delegations, bad glue, wrong answers. This suite uses real name servers
serving real zones, so it checks correct behaviour against correct servers,
DNSSEC above all, and what the resolver sends on the wire. The two overlap
little; this one complements `../deckard/`.

## What the patch does

All of it is in dns-test (`conformance/dns-test/src/`):

- `Implementation::Tdns { repo }` and `Image::Tdns { repo }`, parsed from
  `DNS_TEST_SUBJECT="tdns <repo>"`. Like Hickory's own image, dns-test
  `git clone`s `<repo>` into the Docker build context, so **only committed
  changes are tested**.
- `docker/tdns.Dockerfile`: builds tdns-imr with Go, without `algs.list`
  (classical algorithms only, no C libraries), into a Debian image with
  `tshark`.
- `templates/tdns-imr.resolver.yaml.jinja` and
  `templates/tdns-imr.forwarder.yaml.jinja`: root hints from
  `/etc/root.hints`, the trust anchor from `/etc/trusted-key.key` (one
  DNSKEY per line, which `trust-anchor-file` reads as is), IPv4 only,
  `cache-max-ttl: 60` as in dns-test's Unbound config, and
  `nsec3-max-iterations: 150` because some tests sign with RFC 5155's
  12-iteration example zone (as `../deckard/` does). The forwarder sends `.`
  to dns-test's resolver and validates locally.
- dns-test's EDE parsing: it knew seven codes and panicked on others, and
  could not read dig's `EDE: 27: (text)` form. The patch knows the whole
  registry and takes the leading digits.
- tdns-imr logs only to `log.file`, so the templates point it at the file
  dns-test reads as the resolver's stderr, and the process's own output goes
  to its stdout file.
- Readiness: dns-test waits for a log line. For tdns-imr it is
  `serving addr=0.0.0.0:53 net=udp`, which `imr_daemon.go` logs after priming,
  as the UDP listener starts.
- tdns-imr cannot be a name server, so the `name_server::` tests are not run.

`supports_ede()` is true for tdns-imr, so the EDE tests check the codes.

## Requirements

- Docker that runs Linux containers. The host need not be Linux: the suite
  runs on a Mac with Docker Desktop.
- A Rust toolchain (stable).
- A hickory-dns checkout at `HICKORY_COMMIT`:

  ```sh
  git clone https://github.com/hickory-dns/hickory-dns
  git -C hickory-dns checkout "$(cat HICKORY_COMMIT)"
  ```

## Running

```sh
HICKORY=~/hickory-dns ./run.sh                          # all resolver and forwarder tests
HICKORY=~/hickory-dns ./run.sh resolver::dnssec::rfc4035
HICKORY=~/hickory-dns ./run.sh resolver::dns -- --test-threads 2
```

- `TDNS_REPO` picks the tdns repository to build (default: this one), at its
  last commit.
- The first run builds three images: `dns-test-client`, `dns-test-unbound`
  (Unbound and NSD; NSD serves the zones) and `dns-test-tdns`. Later runs
  reuse Docker's cache. `DNS_TEST_SKIP_DOCKER_BUILD=1` skips the builds
  entirely, e.g. while iterating on a test with an unchanged tdns-imr.
- `--include-ignored` is always passed: `#[ignore]` in this suite marks what
  Hickory itself fails, and Unbound and BIND run those tests too.
- To compare with Unbound, run the same filter with
  `DNS_TEST_SUBJECT=unbound DNS_TEST_PEER=unbound cargo test -p
  conformance-tests --lib -- --include-ignored <filter>` from
  `$HICKORY/conformance`.
- A start-up failure prints the resolver's logs. To keep the containers for a look,
  call `dns_test::inspect(...)` in the test, or run it alone with
  `--nocapture` and read `/tmp/tdns-imr.stderr` in the resolver container.

## Upstreaming

The patch is written so it could be offered to hickory-dns as is. Until it
is, it lives here and is applied by `run.sh`.
