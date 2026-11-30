# Recorded runs

## 2026-11-29: first full run, resolver and forwarder tests

- **tdns-imr:** main at `5eef349`, built by `docker/tdns.Dockerfile`
  (classical algorithms only, no `algs.list`).
- **hickory-dns:** `97336fa` with `dns-test-tdns-imr.patch`.
- **Peer:** NSD 4.8 for every name server (`DNS_TEST_PEER=unbound`), and
  Hickory's `test-server` where a test stages a misbehaving server.
- **Host:** a Linux cloud sandbox, 4 vCPU, Docker 29. See "Sandbox
  deviations" below: the images were Ubuntu-based, not Debian-based.
- **Set:** `resolver::` and `forwarder::`, 186 tests, with
  `--include-ignored`. 11 minutes.

**Result: 170 of 186 pass.** Unbound 1.21, run as the subject in the same
sandbox, passes all 16 that tdns-imr fails.

| Area | Pass |
|---|---|
| `forwarder::` (DNS and DNSSEC) | 10 / 10 |
| `resolver::dnssec::` (RFC 4035, 6840, 6975, NSEC/NSEC3, missing records, bogus, EDE, regressions) | 128 / 133 |
| `resolver::dns::` (RFC 1035, 3597, 8020, 8906, 9156, scenarios) | 32 / 43 |

### The 16 failures

| Tests | What happens | Class |
|---|---|---|
| `rfc8906::extended::test_8_2_2`, `_8_2_5`, `_8_2_6`, `_8_2_9` (4) | A query with EDNS version 1 is answered normally (NOERROR). RFC 6891 §6.1.3: a responder that does not implement the version MUST answer BADVERS, with an OPT of the version it does implement. tdns has no BADVERS handling anywhere. | **tdns-imr bug**, #1215 |
| `regression::unresolvable_ns_returns_servfail`, `rfc1035::truncation::*` (2), `scenarios::no_soa::no_soa`, `scenarios::packet_loss::packet_loss_udp`, `dnssec::scenarios::no_soa::no_soa_insecure` (6) | These tests start the resolver *before* the root server. tdns-imr opens its listeners only after priming succeeds; priming retries at 5 s and 10 s, and dns-test gives up waiting after 10 s. With `imrengine.testing.priming: false` (an experiment, not in the template) 2 of the 6 pass, and the other 4 return SERVFAIL: the root trust-anchor probe at start-up got "connection refused" from the not-yet-running root, which puts the only root server into backoff (15 s), and then `prioritizeServers` finds "no usable (server, addr, transport) tuples" and sends nothing. | **tdns-imr behaviour**: listeners wait for priming (as under Deckard, S4), #1216; a zone whose servers are all backed off gets no query at all, #1217 |
| `dnssec::scenarios::ede::dnskey_missing` | The zone's ZSK is removed from its DNSKEY RRset, so the answer's RRSIG names a key that is not there. SERVFAIL as expected, but EDE 5 (DNSSEC Indeterminate); the test expects 6 (DNSSEC Bogus). There is a trust anchor and an intact chain down to the zone: RFC 4035 §4.3 calls a failure there Bogus, Indeterminate is for a name no trust anchor covers. | **tdns-imr: EDE code**, #1218 |
| `dnssec::scenarios::ede::rrsigs_missing`, `ede::unsupported_dnskey_algorithm` (2) | The RRSIG over the answer is removed, or claims algorithm 1. SERVFAIL as expected, with EDE 6 (Bogus) where the test expects the more specific 10 (RRSIGs Missing) and 1 (Unsupported DNSKEY Algorithm). | **tdns-imr: EDE precision**, #1219 |
| `rfc4035::section_3::section_3_1::section_3_1_4::on_clients_ds_query_it_queries_the_parent_zone` | With an empty cache and QNAME minimisation off, tdns-imr sends `DS hickory-dns.testing.` to the root, which refers it to `testing.`; the test fails on the first DS query it sees not going to `testing.`'s server. RFC 4035 §3.1.4.1 asks that DS queries go to the parent, not the child, and the root is an ancestor doing ordinary referral. **Passes with `qname-minimisation` on.** | Test stricter than the RFC, #1220 |
| `rfc8906::basic::test_8_1_4_unknown_opcodes`, `test_unknown_opcode_with_query` (2) | NOTIMP to an unknown opcode with RD copied from the query (miekg/dns's default accept function). RFC 1035 §4.1.1 says RD is copied into the response. Unbound does the same and the test exempts Unbound; Hickory does too and the test is `#[ignore]`d for it. | Expected difference, #1220 |

The same EDE 5 shows in eight more tests that pass, because they check only
for SERVFAIL: `bogus::ds_bad_tag`, `ds_bad_key_algo`, `ds_wrong_name`,
`no_rrsig_ksk`, `no_rrsig_dnskey::query_other_record`,
`bogus_zone_plus_ds_covered_dnskey`, `bogus_zone_plus_trust_anchor_dnskey`,
and the forwarder's `bogus::wrong_key`. In each the zone's DNSKEY RRset
cannot be authenticated from the DS or trust anchor above it (a DS whose tag,
algorithm or owner does not match, a DNSKEY RRset not signed by the key the
DS names, another party's keys), which RFC 4035 §4.3 calls Bogus: the code
should be 6 (or 9/10), not 5 (#1218).

### What the run showed besides failures

- `cache-max-ttl: 60` (as in dns-test's Unbound config) is shorter than the
  root refresh lead (1 minute), so `RefreshRoot` re-fetches the root NS every
  15 s and logs "the re-fetched root NS expires within the refresh lead" each
  time.
- The readiness line, `serving addr=... net=udp`, is logged just *before*
  `ListenAndServe` binds the socket. A line logged once the socket is bound
  (miekg/dns's `NotifyStartedFunc`) would make readiness exact.

### Harness changes the run needed

Both are in `dns-test-tdns-imr.patch`, and are worth upstreaming on their own:

- dns-test parsed only seven EDE codes and panicked (`todo!`) on any other.
  tdns-imr sends 5 and 27, among others. The patch knows the whole IANA
  registry (0–29) and returns an error, not a panic, for an unknown code.
- dig prints a code it has no name for as `EDE: 27: (text)`; dns-test split
  on the first space and failed to parse `27:`. The patch takes the leading
  digits.

### Template choices that change outcomes

- `nsec3-max-iterations: 150`. The RFC 5155 tests sign with that RFC's example
  zone, at 12 iterations. With tdns-imr's default of 10 (RFC 9276), tdns-imr
  treats those zones as insecure (EDE 27), and the five
  `missing_records::rfc_5155_appendix_b` tests fail; at 150 all five pass.
  `../deckard/` makes the same choice for the same zone.
- Priming on (the default). `testing.priming: false` would turn 2 of the
  start-up failures into passes, but it would also stop the suite from
  exercising priming at all.
- QNAME minimisation off (tdns-imr's default). On, the DS test above passes.

### Sandbox deviations

The sandbox could not reach `deb.debian.org`, GitHub's tarball downloads,
or (after a while) Docker Hub. So the images were built by hand, tagged as
dns-test tags them, and the run used `DNS_TEST_SKIP_DOCKER_BUILD=1`:

- Ubuntu 24.04 instead of Debian bookworm as the base of every image;
- Unbound 1.21.0 built from a git checkout instead of the release tarball;
- `test-server` built on the host and copied into an image, BIND 9.18 from
  Ubuntu;
- Ubuntu's tshark 4.2 prints `Capturing on 'eth0'` where Debian's prints
  `Capture started`, which dns-test waits for; dns-test was locally changed
  to accept either. **Not in the patch.**

Unbound passing every test tdns-imr fails, in the same images, is the check
that these deviations do not cause failures. On a host with ordinary network
access `run.sh` builds the upstream Debian images and needs none of this.
