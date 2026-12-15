# TDNS

TDNS is a set of DNS libraries written in Go together with
several applications built on those libraries.

The applications include an authoritative nameserver
(tdns-auth), a recursive nameserver (tdns-imr), a dig-like
query tool with support for experimental record types (dog),
a management CLI (tdns-cli) that also drives several
instances of one daemon, and a single-provider agent
(tdns-agent) for delegation synchronization.

For multi-provider DNSSEC coordination (RFC 8901), see the
companion [tdns-mp](../tdns-mp/) repository, which builds on
the libraries in this repository.

## Key Features

- DNSSEC online signing with automatic key management
- Automatic delegation synchronization via DNS UPDATE (RFC 9859)
- Experimental record types: DSYNC, DELEG, TSYNC
- Modern DNS transports: DoT, DoH, DoQ (in addition to Do53)
- DNS transport signaling between auth servers and resolvers
- DNS Catalog Zones (RFC 9432)
- SIG(0) key management for delegation UPDATEs
  (draft-ietf-dnsop-delegation-mgmt-via-ddns-03): bootstrap by a
  self-signed UPDATE, key state by null UPDATE, and mutual
  authentication, with the parent's UPDATE Receiver signing its
  answers (RFC 2931 §3.1)

## Documentation

See the [TDNS Guide](guide/README.md):

- [TDNS Applications](guide/applications.md) -- overview of
  all applications with links to detailed docs
- [Driving several instances of one daemon](guide/multi-instance-cli.md)
  -- tdns-cli's config, built from the daemons' own configs,
  and one command word per daemon instance
- [Special Features and Extensions](guide/special-features.md)
  -- delegation sync, transport signaling, experimental RR types
- [The tdns Keystore](guide/keystore.md) -- DNSSEC, SIG(0)
  and TSIG keys: inspection, lifecycle, and exporting keys
  to a reviewable directory that is restored at startup
- Future Work (coming soon)

For multi-provider DNSSEC, see the
[tdns-mp Guide](../tdns-mp/guide/README.md).

## Building

```sh
cd cmdv2
make
sudo make install
```

Requires Go 1.22+.
