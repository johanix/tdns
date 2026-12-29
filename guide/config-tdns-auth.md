# tdns-auth configuration

`tdns-auth` is the TDNS authoritative nameserver. This page starts from the
smallest config that runs and then covers, in turn: TSIG keys, the two address
ACLs, zone declarations and the template system, the `listeners:` and
`authengine:` blocks, and
DNSSEC policies.

Read [Configuration Guide](configuration.md) first for the conventions that
apply to every TDNS application (config file location, `include:`, the
"unknown config keys" warning, zone quarantining).

- [Minimal working example](#minimal-working-example)
- [TSIG configuration](#tsig-configuration)
- [ACL configuration](#acl-configuration)
- [Zone declarations](#zone-declarations)
- [Zone templates](#zone-templates)
- [The listeners and authengine blocks](#the-listeners-and-authengine-blocks)
- [The transport signal: service.transport](#the-transport-signal-servicetransport)
- [Zone sizes and a cap on incoming transfers](#zone-sizes-and-a-cap-on-incoming-transfers)
- [DNSSEC policies](#dnssec-policies)

## Minimal working example

`tdns-auth` validates five sections at startup and refuses to run if any
required key in them is missing: `service`, `listeners`, `apiserver`, `db` and
`log`. The following is the whole config for a server that listens on one IPv4
and one IPv6 address and serves a single zone as primary.

```yaml
service:
   name:    TDNS-AUTH                              # required
   binary:  /usr/local/libexec/tdns-auth           # the program that runs this config

listeners:
   addresses:   [ 127.0.0.1:5354, '[::1]:5354' ]   # required
   transports:  [ do53 ]                           # required

apiserver:
   addresses:  [ 127.0.0.1:8080 ]                  # or a socket only

db:
   file:  /var/lib/tdns/tdns-auth.db               # required; created on first run

log:
   file:   /var/log/tdns/tdns-auth.log             # required
   level:  info

zones:
   - name:      example.com.
     type:      primary
     zonefile:  /etc/tdns/zones/example.com.zone
     downstreams:                                  # who may AXFR from us
        - prefix:  "127.0.0.0/8"
          key:     NOKEY
        - prefix:  "::1/128"                        # single host — explicit mask required
          key:     NOKEY
```

Three things about this are easy to get wrong.

**The TCP management API is TLS 1.3, with no API key.** Leave out
`apiserver.certfile` and `keyfile` and the daemon writes its own self-signed
pair, `certs/tdns-auth-api.crt` and `.key` next to its config, at its first
start; clients verify it by its certificate pin. TLS clients authenticate
with a certificate of their own, whose pin is in the daemon's access file
(below). A config with `apikey:` or `usetls:` from before still starts: the
daemon warns that the line is no longer used.

**`transports: [ do53 ]` needs no certificate, but `dot`, `doh` and `doq` all
need `listeners.certfile`/`keyfile`.** If those are missing, the encrypted
listeners are quietly skipped while Do53 keeps working.

**Without `downstreams:` no one can transfer the zone.** An empty or absent
`downstreams:` ACL denies every AXFR/IXFR. This is deliberate — it closes the
old open-by-default behaviour — but it means a freshly configured primary will
refuse its own secondaries until you say otherwise. See
[ACL configuration](#acl-configuration).

Zones are usually kept in a separate file and pulled in with `include:`; see
[`auth-zones.sample.yaml`](../cmdv2/auth/auth-zones.sample.yaml).

**`service.binary` is the program that runs the config.** The daemon does
not run it: at start it logs a warning when it is not the program running
(or not an absolute path), and a note when it is not set; it never refuses
to start over it. `tdns-cli config add` makes it the entry's `command:`,
the program `daemon start` runs; without it, `config add` needs
`--command`. See
[Adding a daemon](multi-instance-cli.md#adding-a-daemon-config-add).

**Generating one.** `tdns-cli config mwe --role auth --command
/usr/local/libexec/tdns-auth` writes a complete
config of this kind to `/etc/tdns/tdns-auth.yaml`, with a certificate, a
signed and an unsigned example zone and their zone files, and adds the
daemon's entry to the CLI config. `--name test` writes
`tdns-auth-test.yaml` instead, for a second tdns-auth (with `--api-port`
and `--dns-port`), and `--dir` another directory. See
[Generating a minimal working example](app-tdns-cli.md#generating-a-minimal-working-example).

If zones come from *more than one* file — a hand-written set plus a generated
one, say — note that an ordinary include **replaces** the `zones:` list rather
than adding to it. Use `- {file: ..., merge: true}` to combine them; see
[Includes](configuration.md#conventions-common-to-all-tdns-applications).

## The local admin socket

```yaml
apiserver:
   socket:     /var/run/tdns/tdns-auth.sock
```

`apiserver.socket` serves the management API on a unix socket as well, with no
TLS and no API key. Whoever can open the socket is admin, so file permissions
are the authentication: the daemon creates the socket with mode 0600, creates a
missing directory with mode 0700, and refuses to serve it from a directory that
group or others can enter (or that is a symlink). The socket is served even
when `apiserver.addresses` is empty, and a socket the daemon cannot serve is
reported as a server error (`config status` shows the daemon as degraded)
rather than stopping it.

The socket is on by default, at a path named after the config file under
`/var/run/tdns`; `apiserver.socket` moves it, and `socket: none` turns it off
(and with it the only way to be admin).

`tdns-cli config add` needs the socket: run as root on the daemon's host,
it asks the running daemon to add your client certificate's pin to its
access file (below), checks one request over TCP, and writes one entry
with the daemon's address, its pins and `config-file:`. A stopped daemon
gets an entry with `config-file:` only, through which root reaches the
socket once the daemon runs; `tdns-cli config update <entry> --cert`
completes it then. After the daemon's API certificate changes,
`tdns-cli config update <entry> --repin` takes its new pins. See
`guide/multi-instance-cli.md`.

## Network clients and roles: the access file

The access file is always on. It is `<config dir>/<config name>-access.yaml`,
so `/etc/tdns/tdns-auth.yaml` has `/etc/tdns/tdns-auth-access.yaml`;
`apiserver.access-file` only moves it:

```yaml
apiserver:
   access-file: /srv/tdns/auth-access.yaml   # only to move it
```

**Without the file the daemon takes no TLS clients**: every TCP request
is refused, saying which file to create, and the local socket (root on the
daemon's host) is the only way in. This is a normal state, logged at INFO.
To take TLS clients, create the file once; empty is fine:

```
touch /etc/tdns/tdns-auth-access.yaml
```

The daemon writes the file by writing a new one beside it and renaming it,
so it must be able to write the file's directory. A daemon that runs as a
user of its own under systemd cannot write `/etc/tdns`, and should not:
put its access file in its state directory, and give the file to the
daemon's user. See [Running a tdns daemon under systemd](systemd.md).

No reload is needed: every TCP request checks the file (a `stat`), and a
file created, edited or removed since the last load is loaded again, so it
is in force at the next request. Neither the daemon nor tdns-cli ever
creates it, or changes the daemon config; the daemon only writes what is in
it, when `tdns-cli <daemon> client ...` or `config add` asks. Removing the
file takes TLS access away at the next request.

```yaml
clients:
   - name: anna
     pin: "<base64 SHA-256 of the client certificate's public key>"
     role: read-write    # read-only | read-write
     comment: "laptop"
   - name: nightly-report
     pin: "..."
     role: read-only
     disabled: true      # keeps the entry, refuses the client
```

- A client is a certificate, identified by its pin (the value `tdns-cli cert
  pin` prints). The pin covers the certificate's public key, so a renewed
  certificate with the same key keeps its pin. The client presents the
  certificate on the TLS connection; the daemon asks for one on every TCP API
  connection, and refuses a request without one.
- There are three roles, a ladder. **read-only** may do everything that only
  reports. **read-write** may also operate: zones, reloads, syncs, catalog,
  the resolver's flush and forwarders, and the key lifecycle as the zone
  machinery runs it (rollover, roll-key). **admin** may do everything,
  including reading or changing stored key material, the truststore,
  credentials and `stop`, and **exists only on the local socket**. An access
  file entry with `role: admin` is refused.
- One exception to "key material is admin": **read-write** may list, add and
  delete TSIG keys (`keystore tsig list`, `add`, `delete`), so that a
  provisioning application can manage its customers' keys. A key it adds is
  owned by its certificate (`cert:<name>`), and it may delete only keys it
  owns. It may not overwrite a key (`add --force`) or name a key's owner
  (`add --owner`), and `delete` also refuses a key from the config file or one
  that a zone still uses. An operator hands an existing key to a client with
  `keystore tsig setowner --name <key> --owner cert:<name>` on the local
  socket. Every other keystore command, and every SIG(0) and DNSSEC one, stays
  admin.
- Anything the daemon does not know a role for needs admin. The role of every
  command is in `v2/api_roles.go`.
- The file must be owned by the daemon's user (or root) and not be writable
  by group or others: whoever can write it can grant themselves access. The
  daemon refuses one that is, with the `chmod` or `chown` that fixes it.
  `touch` under umask 022 makes 0644, which passes: pins and roles are not
  secrets. A daemon that is not root loads a file of root's, but cannot
  write it: a write keeps the file's owner and group, and only root may give
  a file away. Give it the daemon's user and group (`chown tdns:tdns`).
- A file that is there but cannot be used at start-up leaves DNS and the
  socket running and closes the TCP API (503) until it is fixed. A file that
  does not load at a reload leaves the running policy as it was.
- `tdns-cli <daemon> ping` says who the daemon took you for, and `config
  status` shows the running policy, or the touch line when there is no file.
  `config check` validates the file with the daemon's own code.

## TSIG configuration

TSIG keys may be declared statically in the config file, or added at runtime to
the keystore. Both end up in the same place: the keystore lives in the SQLite
database named by `db.file`, and there is no separate keystore path to
configure.

Because it is one opaque database file, backing the keys up or moving them to a
new host needs its own tooling. See [The tdns Keystore](keystore.md) for the
full picture, including `bulk-export`/`bulk-import` and the `keystore.preload`
block that restores exported keys at startup.

```yaml
keys:
   tsig:
      - name:       xfr-key-2026.       # required
        algorithm:  hmac-sha256         # required
        secret:     "base64-secret=="   # required
        owner:      rollover-2026       # optional label
```

Supported algorithms are `hmac-sha1`, `hmac-sha224`, `hmac-sha256`,
`hmac-sha384` and `hmac-sha512`.

Keys declared here are synchronised into the keystore at startup as
`origin=config` rows, and the in-memory cache is then rebuilt from the
database. Keys added at runtime are stored with `origin=api`:

```console
$ tdns-cli auth keystore tsig add --name xfr-key-2026. \
      --algorithm hmac-sha256 --secret-file /root/newkey.b64
```

Prefer `--secret-file` over `--secret`: an inline secret is visible in your
shell history and in the process list.

`owner:` is a free-text provenance label shown by
`tdns-cli auth keystore tsig list`. It does **not** scope the key to a zone and
grants no authority of its own; it defaults to the key's origin.

Two names are reserved and may not be used as key names: **`NOKEY`** and
**`BLOCKED`**. Both are ACL sentinels, described next.

A key name referenced from a zone's `upstreams:`, `notify:`, `allow-notify:` or
`downstreams:` must resolve, either here or in the keystore. If it does not,
that zone is quarantined at config load:

```
Error[config]: downstreams: acl entry "192.0.2.0/24": unknown key "xfr-key-2026"
```

## ACL configuration

Two zone-level keys are address ACLs. They share a grammar and differ only in
what they guard:

| Key | Side | Guards | Empty means |
|-----|------|--------|-------------|
| `downstreams:` | primary | who may AXFR/IXFR **from** us | **deny everyone** |
| `allow-notify:` | secondary | who may send NOTIFY **to** us | accept unsigned NOTIFY from any configured primary's address |

Both are ordered lists of `{prefix, key}` entries. Note that `notify:` and
`upstreams:` are *not* ACLs — they are lists of destinations and sources, and
take `{addr, key}` entries where the address includes a port. Writing `addr:`
inside a `downstreams:` entry is the single most common mistake; it decodes to
an empty prefix and quarantines the zone with `bad ip-spec ""`.

### The prefix field

`prefix` is an ip-spec matched against the **source address** of the request. It
must carry an explicit boundary — a bare address such as `192.0.2.1` is rejected
with `add an explicit prefix length`; write a single host as an explicit `/32`
(or `/128`):

| Form | IPv4 | IPv6 |
|------|------|------|
| single host | `192.0.2.1/32` | `::1/128` |
| CIDR | `192.0.2.0/24` | `2001:db8::/32` |
| netmask | `192.0.2.0&255.255.255.0` | — |
| range | `192.0.2.10-192.0.2.20` | `2001:db8::10-2001:db8::20` |
| any | `0.0.0.0/0` | `::/0` |

`0.0.0.0/0` matches IPv4 sources only and `::/0` matches IPv6 sources only. To
allow both address families you need both entries — this catches people out on
dual-stack servers.

### The key field

`key` says what the matched source must present:

- **a TSIG key name** — the request must carry a valid TSIG signed with that key.
- **`NOKEY`** — the source is trusted by address alone. Unsigned requests are
  accepted, and a TSIG that happens to be present is not enforced.
- **`BLOCKED`** — deny. A matching `BLOCKED` entry supersedes every allow entry
  in the list, wherever it appears (NSD semantics).

### How matching works

Matching collects **every** non-`BLOCKED` entry whose prefix matches the source,
and the request is accepted if it satisfies **any one** of the collected keys.
Two consequences follow, and both are load-bearing.

**A `NOKEY` entry disables TSIG enforcement for every source it covers.** If
one entry names a key and a broader entry says `NOKEY`, a source matching both
is accepted unsigned. The `NOKEY` is checked first and wins:

```yaml
downstreams:
   - prefix: "192.0.2.0/24"
     key:    xfr-key-2026     # intended: TSIG required
   - prefix: "0.0.0.0/0"
     key:    NOKEY            # ...but this makes it optional for 192.0.2.0/24 too
```

If you want TSIG enforced, do not leave a `NOKEY` entry covering the same
addresses.

**Two named keys for one source accept either.** This is how you roll a TSIG key
without downtime: add the new key alongside the old, migrate the secondary, then
drop the old entry.

```yaml
downstreams:
   - prefix: "2001:db8:1::/48"
     key:    xfr-key-2026     # new key
   - prefix: "2001:db8:1::/48"
     key:    xfr-key-2025     # old key, still accepted during the overlap
   - prefix: "192.0.2.66/32"
     key:    BLOCKED          # denied even with a valid key
```

### Peers: describe a server once, reference it everywhere

A primary typically serves the same secondaries for hundreds of zones (and a
secondary pulls from the same primary for hundreds of zones). The top-level
`peers:` block describes each remote server ONCE — addresses, TSIG keys, and
TLS identity — and the four per-zone lists (`upstreams:`, `notify:`,
`downstreams:`, `allow-notify:`) reference it:

```yaml
peers:
   sec1:                              # identifier used in references
      addr: sec1.example.net:853      # dial target (when used as an upstream);
                                      #   also supplies name/prefix defaults
      prefixes: [ 198.51.100.7/32,    # inbound source addresses (defaults to
                  2001:db8::7/128 ]   #   addr's IP as a /32 or /128 literal)
      keys: [ xfr-key-2026,           # TSIG: outbound signs with the FIRST,
              xfr-key-2025 ]          #   inbound accepts ANY (one-place key
                                      #   rollover); `key: x` = `keys: [x]`
      tls-name: sec1.example.net      # peer cert identity (SAN check / TLSA base)
      ca-file: /etc/tdns/certs/tdns-ca.crt   # verify ITS client cert against these roots
      # pins: [ "spki-b64=" ]         #   and/or static SPKI pins
      # dane: true                    #   and/or DNSSEC-validated TLSA

zones:
   - name: example.net.
     type: primary
     downstreams:
        - peers: [ sec1 ]             # reference — expands to prefix x key
        - prefix: 192.0.2.0/24        # inline entries keep working unchanged
          key: NOKEY
```

Rules: an entry is a reference (`peers:`) or inline (`prefix:`/`key:` or
`addr:`/`key:`), never both; an unknown identifier quarantines the zone;
`NOKEY` must be the only element of `keys:`. In `downstreams:` a reference
expands to the prefix × key cross-product (the same shape as the manual
dual-key rollover pattern above), each entry carrying the peer's TLS
identity (`tls-name`/`ca-file`/`pins`/`dane`) for the transfer-time
certificate check below.

**Spelling aliases.** The canonical names are `upstreams:` (where a
secondary pulls from — BIND9 calls this `primaries:`, NSD `request-xfr:`)
and `downstreams:` (who may transfer from us — BIND9 `secondaries:`, NSD
`provide-xfr:`). All three spellings of each are accepted on input; using
two spellings of the same list in one zone or template is an error that
quarantines the zone. This guide uses `upstreams:`/`downstreams:`
throughout.

### Per-zone transfer authentication: downstream-auth

`downstream-auth:` on a zone (or, more usefully, a template) lists which
proof classes are acceptable for transferring THIS zone. The list is
policy; the credentials live in the `downstreams:` entries and the peers
they reference. Enforcement happens at transfer time — never at the TLS
handshake — so ordinary queries on every transport, and cert-less DoT
clients, are completely unaffected.

```yaml
templates:
   - name: served-strict
     type: primary
     downstream-auth: [ tsig, tls-pkix ]    # no cert+TSIG, no transfer
     downstreams:
        - peers: [ sec1, sec-legacy ]

zones:
   - name: example.com.                     # 1 of 500 identical declarations
     template: served-strict
     zonefile: /var/lib/tdns/example.com
   - name: internal.example.
     template: served-strict
     downstream-auth: [ any ]               # relaxes the template policy
```

The mechanism classes, weakest to strongest — each `tls-*` class escalates
ON TOP of the matched entry's address/TSIG requirements:

| Mechanism | The matched entry proved |
|---|---|
| `prefix` | source address only (entry key was `NOKEY`) |
| `tsig` | source address + valid TSIG |
| `tls-pin` | the above + client cert SPKI in the peer's `pins` |
| `tls-pkix` | the above + client cert chains to the peer's `ca-file` and carries its `name` as a SAN |
| `tls-dane` | the above + client cert matches the peer name's DNSSEC-validated TLSA |
| `any` | sentinel: unrestricted (for overriding a template's policy) |

Absent `downstream-auth` = unrestricted: any entry that matches by
address+TSIG authorizes, exactly as before the ladder existed.

Two consequences worth knowing:

- **The NOKEY footgun becomes a hard refusal.** Under
  `downstream-auth: [ tsig, ... ]`, a transfer that only satisfied a
  broad `NOKEY` entry maps to mechanism `prefix` — not in the list — and
  is refused even though an ACL entry matched.
- **A `tls-*`-only list makes the zone DoT-only for transfers** (the TLS
  mechanisms are only satisfiable on the DoT listener) while queries stay
  available on every transport.

Misconfiguration surfaces at load: unknown mechanism names quarantine the
zone; a listed mechanism that no entry can satisfy, an entry that can only
produce disallowed mechanisms (dead entry), and `tls-dane` without the IMR
each log a warning.

There is deliberately **no listener-level client-certificate policy** in
`listeners:`. The auth DoT listener always *requests* (never requires) a
client certificate, so a secondary that has one presents it and everyone
else is unaffected; verification happens per zone as above. To refuse
non-TLS traffic entirely, restrict `listeners.transports:`.

Provisioning the certificates — including the one-shot `tdns-cli cert
init` and upgrading existing self-signed certs — is covered in
[Certificate Provisioning](cert-provisioning.md). Complete worked setups for
all three `tls-*` modes (cert generation, primary **and** secondary config, and
`dog` test commands), plus the outbound `upstreams:` fields
(`transport:`/`tls-auth:`/`tls-name:`) a secondary uses to pull over XoT, are in
the [XoT guide](xot.md).

## Zone declarations

A zone is one entry in the top-level `zones:` list.

| Key | Type | Notes |
|-----|------|-------|
| `name` | string | **required**, FQDN with trailing dot |
| `type` | string | **required** unless inherited from a template: `primary` or `secondary` |
| `zonefile` | path | required for primary; optional persistence for secondary |
| `store` | string | `map` (default) or `xfr` |
| `template` | string | name of an entry in `templates:` |
| `upstreams` | list of `{addr, key}` entries and/or `- peers: [id]` refs | required for `secondary` (aliases: `primaries`, `request-xfr`) |
| `notify` | list of `{addr, key}` | NOTIFY destinations |
| `allow-notify` | list of `{prefix, key}` | inbound-NOTIFY ACL |
| `downstreams` | list of `{prefix, key}` | provide-xfr ACL |
| `options` | list of strings | see below |
| `dnssecpolicy` | string | names an entry in `dnssec.policies:`; `none` == unset |
| `delegationpolicy` | string | names an entry in `childsync.policies:`; omitted binds `default` |
| `multisigner` | string | names an entry in `multisigner:` |
| `updatepolicy` | block | DNS UPDATE authorization |
| `delegationbackend` | string | required if the zone accepts child updates |
| `ixfr-chain-max-records` | int | IXFR history: records, default 100000; see below |
| `ixfr-chain-max-deltas` | int | IXFR history: deltas, default 50; see below |

Note the spellings: **`dnssecpolicy`**, **`delegationpolicy`** and
**`multisigner`**, each one word. `dnssec_policy`, `dnssec-policy` and
`multi_signer` are not config keys; they decode to nothing and leave the zone
without a policy, which then makes `online-signing` fail validation.

The two policy references look alike and fail differently, deliberately:

- an unusable **`dnssecpolicy`** *degrades* — the zone is served unsigned, with
  the error recorded on the zone;
- an unresolvable **`delegationpolicy`** ***quarantines*** the zone. It governs
  how strictly a child's SIG(0) key is verified before the parent trusts it, so
  substituting a default for a name the operator got wrong is the wrong failure
  mode. **Omitting** it is not an error: that binds the `default` policy.

`tdns-cli auth config check` resolves both references offline, including through
a template, and names the template rather than only the zones it poisoned. See
[Delegation sync](special-features.md#1-automatic-delegation-synchronization) for what a
delegation policy contains.

### IXFR history

A primary keeps the differences between its recent versions, so that a
downstream that is a little behind gets an IXFR (RFC 1995) instead of the whole
zone. Two settings of the zone bound what is kept:

- `ixfr-chain-max-records` — the records removed or added, all deltas together.
  A changed record counts twice: once removed, once added.
- `ixfr-chain-max-deltas` — the deltas, one for each serial.

**0 or unset takes the default; negative in either keeps no history.** The
oldest deltas are dropped first. A single delta with more records than the limit
leaves no history at all, and every downstream then gets a full transfer until it
builds up again. A config reload changes the limits from the zone's next version
on. A record held costs roughly 200 bytes of memory, per zone.

A zone with many small changes reaches the delta limit long before the record
limit: a zone published once a minute keeps 50 minutes of history by default.

### store

Only two values are live. `map` is the general-purpose store and the default.
`xfr` holds the zone for transfer in and out only — it does **not** answer
normal queries. `slice` is deprecated: it logs a warning and falls back to
`map`. Any other value, including the `reg` mentioned in some older comments,
also falls back to `map`.

### Zone options

`options:` is a list of strings. An unrecognized option puts the zone in `ERROR`
state with `unknown config option: "..."`.

**Delegation synchronization**

| Option | Effect |
|--------|--------|
| `childsync` | Provide delegation sync toward child zones (accept child DS/NS/A/AAAA updates) |
| `parentsync` | Push this zone's DS/NS/A/AAAA changes to its parent |
| `parentsync-proxy` | Agent secondary proxies CDS/CSYNC NOTIFYs upstream for a DSYNC-unaware primary |

The previous spellings (`delegation-sync-parent`, `delegation-sync-child`,
`delegation-sync-proxy`) still parse as aliases of those three and log a
deprecation warning. Display (`zone list`, config output) uses only the new
names. `parentsync` and `parentsync-proxy` may not both be set on one zone.

**Zone modification**

| Option | Effect |
|--------|--------|
| `allow-updates` | Accept authenticated DNS UPDATE for any RRset |
| `allow-api-updates` | Accept zone changes over the management API (`tdns-cli auth zone update`). A separate gate from `allow-updates`, which covers DNS UPDATE only: opening one channel never opens the other |
| `allow-child-updates` | Accept DNS UPDATE of child delegation data only. Forced off when the child update-policy type is `none` or unset; the zone must also set `delegationbackend:` |
| `allow-edits` | Allow apex RRsets (NS, DNSKEY, CDS, CSYNC) to be modified dynamically |

A frozen zone refuses both update channels, whatever these options say.

**Conflict resolution**

| Option | Effect |
|--------|--------|
| `on-conflict-db-wins` | A record the delta journal changed beats the zone file's version of it; the file's losing records go to the `.rejected` artefact. The default |
| `on-conflict-zonefile-wins` | The zone file's version is served and the journal's losing instructions go to the artefact instead |

These decide who wins when the zone file has been replaced behind the server
and its content contests a record the journal changed. Naming **both is a
config error**, not a preference order; naming neither means
`on-conflict-db-wins`, which the parser materialises onto the zone so
`zone status` reports the policy in force rather than a blank. A primary that
accepts child updates is refused at startup if it combines
`on-conflict-db-wins` with a `delegationbackend:` other than `direct` — the two
settings describe the same deployment from opposite directions. See
[zone-updates.md](zone-updates.md) for the merge itself.

**DNSSEC**

| Option | Effect |
|--------|--------|
| `online-signing` | Sign responses on the fly |
| `inline-signing` | Maintain a signed copy of the zone |
| `dont-publish-key` | Do not publish the zone's SIG(0) KEY record |

Both signing options **require the zone to set `dnssecpolicy:`**. Without one,
the option is dropped and the zone goes to `ERROR` with "... is ignored because
the DNSSEC policy is not set". Neither is accepted by `tdns-agent`, which does
not sign.

**DNS behaviour**

| Option | Effect |
|--------|--------|
| `fold-case` | Case-insensitive owner-name matching |
| `black-lies` | Compact denial of existence (RFC 9824) for a zone signed here: synthesize and sign an NSEC for each negative answer rather than serving the zone's NSEC chain, and generate no chain. No effect on a zone this server does not sign. See "Negative answers" below |
| `add-transport-signal` | Synthesize SVCB transport-signal RRs into the Additional section |
| `publish-zonemd` | Maintain the apex ZONEMD RRset (RFC 8976). See below |
| `verify-zonemd` | Check a zone's apex ZONEMD before adopting it, on every load and inbound transfer. See below |

**Negative answers**

A negative answer to a query with DO set carries the proof that the name or
type does not exist. Where it comes from depends on the zone:

| Zone | Proof in a negative answer |
|------|----------------------------|
| signed here, with `black-lies` | a compact denial, synthesized and signed per answer; NOERROR for a missing name unless the query set CO |
| signed here, without `black-lies` | the NSEC chain the signer keeps for the zone, with its stored signatures |
| not signed here, with an NSEC chain (a secondary of a signed zone) | the chain it was given, with the signatures it came with |
| not signed here, signed but without an NSEC chain (NSEC3, or a compact-denial primary) | none: the rcode and the signed SOA, and one warning in the log per serial |
| unsigned | none: the same answer as without DO |

Proofs from a chain follow RFC 4035 section 3.1.3: a missing name gets
NXDOMAIN, whatever the CO flag says. When the chain lacks a record a proof
needs, a zone signed here answers SERVFAIL, and any other zone serves what it
holds and logs one warning per serial. `black-lies` can be set per zone or in
a template:

```yaml
zones:
   - name:            example.com.
     type:            primary
     zonefile:        /etc/tdns/zones/example.com
     dnssecpolicy:    default
     options:
        - online-signing
        - black-lies    # compact denials instead of the NSEC chain
```

**Zone-owner signaling**

| Option | Effect |
|--------|--------|
| `use-hsyncparam` | Act on a transferred zone's apex HSYNCPARAM record: republish its bootstrap records at the RFC 9615 `_signal` names. **Secondary only.** See below |

### `publish-zonemd`

The server computes the zone's message digest inside every publish, over the
snapshot that publish is about to install, and signs it with the rest of the
zone. `ZONEMD.Serial` therefore always equals the SOA serial being served, and
the digest always describes the zone the recipient just received -- over AXFR,
over IXFR, or from the zone file.

It works on unsigned zones too; it is not part of the DNSSEC policy.

Parameters go in a per-zone `zonemd:` block, which is only read when the option
is set:

```yaml
zones:
   - name:      example.com.
     zonefile:  /etc/tdns/zones/example.com.zone
     type:      primary
     options:   [ publish-zonemd ]
     zonemd:
        algorithms: [ 1 ]   # 1 = SHA-384 (default), 2 = SHA-512
        scheme:     1       # SIMPLE; the only scheme RFC 8976 defines
```

An empty block, or none, means SIMPLE/SHA-384 -- the mandatory-to-implement
algorithm and the one every published ZONEMD in the wild uses. Listing several
algorithms publishes one ZONEMD RR per algorithm. A block the server cannot
make sense of drops the OPTION rather than the zone: the zone keeps serving,
without a digest, and says so in `tdns-cli auth zone list`.

While the option is set the apex ZONEMD belongs to the server. A DNS UPDATE or
API update that tries to write it is refused, and `update delete <apex>` retains
it the way it retains SOA and NS.

**Cost, and the wire cache.** The digest is a single hash over every record in
the zone, and RFC 8976 offers no way to update one incrementally, so every
publish is O(zone). Two things bring that down.

`publish-cadence` coalesces a burst of updates into one publish, so the cost is
per-publish and not per-update; a large zone under continuous dynamic update
wants it raised.

And the server keeps each owner name's records in their canonical wire form, so
a publish re-renders only the names it changed. Rendering is the expensive half
of a digest — measured at 17x on a 10,000-record zone where one name changed —
and it is what `wire-cache-max-bytes` bounds:

```yaml
     zonemd:
        wire-cache-max-bytes: 67108864   # 0/unset = 64 MiB, negative = off
```

Same convention as `ixfr-chain-max-records`: **0 or unset takes the default,
negative disables caching entirely.**

The budget exists because the saving and the memory cost both scale with zone
size, so the zones that gain most are the ones that can least afford it — and
on a PQ-signed zone an RRSIG's RDATA is kilobytes rather than a hundred bytes.
A byte budget is self-selecting: an ordinary zone never reaches it and gets the
whole benefit, while a zone larger than the budget caches what fits and
re-renders the remainder, so the saving degrades in proportion rather than
disappearing.

**This is a PER-ZONE figure and does not bound the host's memory.** A server
with many large zones multiplies it; size the number accordingly, or set it
per-zone on the few zones that are large.

`tdns-cli auth zone zonemd status` reports both halves of the trade — what the
cache holds, what a full cache would need, and how long the last digest took —
so it can be tuned from measurements:

```
   wire cache:     41.2 MiB of 64.0 MiB budget, 812004 of 812004 owners
   last digest:    186ms, 812001 of 812004 owners reused
```

The cache is used by the publish path only. `zone zonemd verify` and the
`verify-zonemd` check below always rebuild from the records: a verification
that read cached bytes would be verifying the cache rather than the zone.

**Turning it off.** Removing the option removes the record: the next publish
takes the server's ZONEMD out and restitches the apex NSEC bitmap. Do it while
the server is running -- a config reload is enough. After a restart the server
can no longer tell its own ZONEMD from one you wrote by hand, so it leaves
whatever the zone file holds alone, and you would have to delete the record
from the file yourself.

A ZONEMD you wrote into the zone file of a zone that does not carry the option
is your record throughout: the server never rewrites or removes it.

**Secondaries.** `publish-zonemd` originates content, so `tdns-auth` strips it
from a secondary that mirrors an upstream zone, with the usual "secondary zone
may not originate content" message. An inline-signing secondary keeps it: it
re-signs what it receives, so any digest from upstream is already invalid for
what it serves.

### `verify-zonemd`

Check the apex ZONEMD before adopting a zone -- on every load from the zone
file and every inbound transfer. The check runs on the zone that has just
arrived and not yet been published, which is the last moment at which the
answer can still change what the server does.

The case it exists for is a secondary. A secondary cannot re-derive a digest it
was not given, so checking the one it *was* given is the only assurance it has
that what it is about to serve is what its primary published. It is not
stripped on a mirroring secondary, unlike `publish-zonemd`: verifying what you
received is not originating anything.

```yaml
zones:
   - name:      example.com.
     type:      secondary
     options:   [ verify-zonemd ]
     zonemd:
        on-verify-failure: refuse   # refuse (default) | warn
```

**What counts as a failure.** Only a digest that this build can check and that
does not describe the zone. Specifically:

| Zone state | Result |
|------------|--------|
| No apex ZONEMD | Adopted. The option says "check the digest if there is one" |
| Digest verifies | Adopted |
| Digest does not verify | Refused (or adopted with a loud log, under `warn`) |
| ZONEMD names a different serial than the SOA | Refused: RFC 8976 binds the digest to a serial |
| Scheme or hash algorithm not implemented here | Adopted, with a warning. Reserved and unknown codepoints are how a publisher says "not for you"; refusing would make every future algorithm an outage |
| Two ZONEMD RRs with the same scheme and algorithm | Refused: the pair is what names which digest was checked |

A refusal is not final. The server keeps serving what it already had, the
refresh engine records a `refresh` error, and the next refresh tries again --
so a primary that fixes its digest is picked up without intervention.

`on-verify-failure: warn` adopts the zone and logs at ERROR. It is for the
rollout, where the first thing to find out is whether your own primaries would
have passed.

**What it attests, and when.** The check runs at the moment a zone is adopted,
on the content that arrived. For a secondary that mirrors an upstream, that is
the whole story: the zone it serves is the zone it verified.

On a **primary** it is not a continuous attestation of what is being served.
Anything that changes the zone after adoption — a replayed delta journal, a
DDNS or API update, transport-signal synthesis — changes content the check
never saw. That is not a gap in the check; it is what those features do. A
primary with `publish-zonemd` recomputes its own digest on the next publish
anyway, which is the attestation that matters there; `verify-zonemd` on a
primary tells you only that the FILE it loaded was internally consistent.

### Checking a ZONEMD by hand

```bash
tdns-cli auth zone zonemd status -z example.com.
```

reports what the zone publishes and how it is configured, without recomputing
anything.

```bash
tdns-cli auth zone zonemd verify -z example.com.
```

digests the zone as served and compares, the way a recipient would. It exits
non-zero when the digest does not verify, so it works in a check script. Add
`--ignore-serial` to digest against the serial each ZONEMD *names* rather than
the SOA's -- a diagnostic for a zone digested before its serial moved, not a
laxer check.

To check somebody else's zone, `dog` verifies what it transfers:

```bash
dog @ns.example.com AXFR example.com. +tcp +zonemd
```

which also exits non-zero on a zone that fails. `+zonemd` needs an AXFR: an
IXFR returns a difference rather than a zone, and `dog` refuses instead of
digesting one.

**Outbound IXFR**

| Option | Effect |
|--------|--------|
| `ixfr-from-differences` | Diff a wholesale replacement of the zone (a reload of its file, or a full AXFR in) against the version it replaces, and keep the difference in the outbound IXFR history, so downstreams get an IXFR instead of the whole zone. BIND's option of the same name. **Off by default**, as in BIND |

Off is the default because the diff compares the whole zone on every
replacement. Without the option, a replacement starts a new IXFR history and
downstreams get a full transfer. Either way a reload whose content is what the
zone already serves publishes nothing: no new serial, no NOTIFY.

**Zone transfer (secondary zones only)**

| Option | Effect |
|--------|--------|
| `request-ixfr` | Ask an upstream for an incremental transfer (IXFR, RFC 1995) rather than a full one, and apply the delta onto the zone already held. **On by default**, so naming it turns nothing on |
| `no-request-ixfr` | Turn that default off: always ask for a full AXFR |

An option list holds enabled names, so absence cannot express "false" for a
default-on flag — hence a second name rather than a value. If both appear,
`no-request-ixfr` wins, because the safe direction is the one that only ever
asks for a full transfer. Any IXFR failure — a refused request, an unusable
delta, a step that would leave an RRset unsigned — falls back to a full AXFR
against the *same* upstream within the same refresh, so an enabled zone is
never left worse off than a disabled one. A full AXFR is also what a zone gets
when there is no delta to ask for in the first place: a forced retransfer, and
any refresh with no baseline to apply a delta onto (no incoming serial yet, or
nothing currently served).

Both are **ignored** on a primary, where nothing consults them, and on a
secondary that signs its own content (`online-signing` or `inline-signing`),
whose baseline is its own signatures — a delta computed against the primary's
copy names records such a zone does not hold. Either case is reported as a
config *warning*: the option does nothing, but the zone is healthy and keeps
serving.

### `use-hsyncparam`

A zone owner signals what they want their DNS providers to do with the HSYNC and
HSYNCPARAM records at their zone's apex
(`draft-leon-dnsop-signaling-zone-owner-intent`). HSYNCPARAM is one record per
zone carrying zone-wide policy as SVCB-shaped key/value pairs; two of its keys
are flags addressed at every provider serving the zone:

| Flag | Asks each provider to publish | At |
|------|-------------------------------|-----|
| `pubkey` | the zone's apex SIG(0) `KEY` | `_sig0key.<zone>._signal.<ns>` |
| `pubcds` | the zone's apex `CDS` and `CDNSKEY` | `_dsboot.<zone>._signal.<ns>` |

The point is *where* the record goes: not into the customer's zone, but into
**the nameserver's own zone**, owned by whoever operates that nameserver. A
parent or validator can then find the child's bootstrap data via the child's
nameservers and DNSSEC-validate it under those nameservers' keys, which is what
makes RFC 9615 bootstrapping and the SIG(0) bootstrap of
`draft-ietf-dnsop-delegation-mgmt-via-ddns` work for a child that cannot sign
yet. Without these flags a provider would have to *scan* customer zones for
conventional content to guess the same intent.

`use-hsyncparam` is your consent to play that role:

```yaml
zones:
   - name:      customer.example.
     type:      secondary
     primaries: [ { addr: 192.0.2.1:53, key: NOKEY } ]
     options:   [ use-hsyncparam ]
```

After each transfer of `customer.example.`, the server reads the apex
HSYNCPARAM. For each flag present it takes the matching apex RRset, re-owns it
to the signal name under each of the zone's apex NS names, and finds the local
zone that owns that name. **It publishes only into a zone this server holds as
primary** -- an NS whose zone is somebody else's, or which is not served here at
all, is skipped and logged at debug. The update is change-gated: a re-transfer
of unchanged data writes nothing.

**It is a secondary-only option**, because the whole mechanism is driven by an
inbound transfer of a zone somebody else owns. On a primary it is dropped with a
warning and the zone keeps serving; a primary provisioned from a template
refuses outright.

**Why an option at all**, when the flag is already the zone owner's explicit
request? Because acting on it writes records into a zone *you* are authoritative
for, on the strength of a third party's signaling. That is the operator's call,
not the customer's, so it is off by default. Turning it on does not make the
HSYNCPARAM visible or parseable -- the record is always parsed and always
served; the option only authorizes the publication.

Removing the option also **withdraws** what it published: after the next
refresh of the zone, every signal record this server put there on that zone's
behalf is deleted again. So are the records for a `pubkey`/`pubcds` flag the
customer drops from its HSYNCPARAM, for a nameserver it drops from its apex NS
RRset, and for the zone itself if you remove it from this server.

Only records **this server published** are ever deleted. tdns keeps a ledger of
what it wrote at which signal name, and that ledger -- not the content at the
name -- is what authorizes a delete, so a signal record you maintain by hand in
the same zone is never touched. The corollary is that the ledger lives in the
keystore: a rebuilt keystore has forgotten the publications made under the old
one, and those records stay where they are.

This is separate from `multi-provider`. The full HSYNC role model -- `servers`,
`signers`, `auditors`, delegated NS management, agent-to-agent synchronization
-- lives in `tdns-mp`; `tdns-auth` reads exactly these two flags.

**Zone files**

| Option | Effect |
|--------|--------|
| `allow-doubled-suffix` | Load names that end in the zone's name, or a name under it, twice, such as `test.test.` in zone `test.`. **Off by default**: the loader and `config check` refuse such a name, since almost every one is a name written out in full whose trailing dot is missing |

**Multi-provider and catalog**

| Option | Effect |
|--------|--------|
| `multi-provider` | Zone is served by several providers (RFC 8901); changes signing and rollover behaviour |
| `catalog-zone` | RFC 9432 catalog zone. Requires a `catalog:` config section |
| `catalog-member-auto-create` | Auto-create member zones from this catalog. Only valid on a zone that also has `catalog-zone` |
| `catalog-member-auto-delete` | Auto-delete member zones removed from this catalog. Same requirement |

**The server's own resolver**

| Option | Effect |
|--------|--------|
| `modified-downstream` | The copy of the zone held here is not the zone the world sees. The server's resolver never answers a question about the zone from it |

The resolver built into tdns-auth answers a question about a zone the server
serves from the zone itself, before any stub or forward: the server does not
ask anyone else about its own data. That is right when the copy here is the
zone the world sees. It is wrong when the zone is signed or changed downstream
of this server, in ways the server does not know of:

- the source of a multi-provider zone, which the providers' signers publish
  with their own DNSKEY, KEY and signatures;
- a primary behind a signer.

Such a copy has none of what is added downstream: answered from it, the
zone has no DNSKEY and no KEY RRset. A parent that holds such a copy of its
child, without the option, can then neither verify the child's SIG(0) key nor
confirm that a DS UPDATE leaves the child validating, and refuses the UPDATE.

With `modified-downstream`, the resolver asks about the zone as it would if
the server did not hold it: through a stub or forward that covers it, or by
iterating from the root and following the parent's delegation to the
published servers. The answers are validated through the parent's DS. The DS
itself is the parent's data, answered from the parent when the server serves
the parent too.

```yaml
zones:
   - name:      child.parent.example.
     type:      primary
     zonefile:  /etc/tdns/zones/child.parent.example
     options:   [ modified-downstream ]
```

A reload that turns the option on or off takes effect at once: the resolver
drops what it holds about the zone, which came from the source it no longer
uses. The option changes nothing about how the zone is served, transferred or
updated.

**Options you cannot set.** `dirty`, `frozen`, `automatic-zone`,
`api-managed-zone`, `multi-signer` and `dont-publish-jwk` are real zone options,
but the server sets them itself. Putting any of them in `options:` is rejected
as an unknown option. You will see them in `tdns-cli auth zone list` output.

## Zone templates

Templates are declared in the top-level `templates:` list. A template is an
ordinary zone declaration that carries a `name:` and is not itself served, so it
accepts every key a zone accepts.

```yaml
templates:
   - name:          signed-primary
     type:          primary
     store:         map
     options:       [ childsync, online-signing ]
     dnssecpolicy:  default
     downstreams:
        - prefix: "192.0.2.0/24"
          key:    NOKEY

zones:
   - name:      example.com.
     zonefile:  /etc/tdns/zones/example.com.zone
     template:  signed-primary       # type, store, options, policy, ACL inherited
```

`templates:` is a **list**, not a map keyed by template name. A mapping shape
fails the whole config load with `'templates': source data must be an array or
slice, got map`. A zone naming a template that does not exist is quarantined
with `template "..." does not exist`.

The merge is a **gap fill**: the zone's own value always wins, and the template
supplies only what the zone left unset. Four rules qualify that.

1. **`options:` is a union, not a gap fill.** Template options are appended to
   the zone's list. A zone can add options but cannot remove one the template
   supplies.

2. **`zonefile:` in a template is a `fmt.Sprintf` pattern**, `%`-substituted
   with the zone name — which includes its trailing dot. So
   `zonefile: /etc/tdns/zones/%szone` yields
   `/etc/tdns/zones/example.com.zone` for zone `example.com.`. A pattern that
   expands to a path containing `..` is rejected.

3. **`dnssecpolicy:` is gap-filled for tdns-auth but never for tdns-agent**,
   which does not sign.

4. **A field counts as "set" only if it is non-zero.** A zone therefore cannot
   override a template value back to an empty or zero value. If a template says
   `store: xfr`, a zone cannot revert to the default by writing `store: ""` —
   it must name the other value explicitly. The same applies to any `false`
   the template set to `true`.

`name:` and `template:` are never copied from a template. A template may itself
set `template:` to inherit from another; cycles are detected and rejected.

### Templates for zones added through the API

A template with `dynamiczones: true` may be named by `tdns-cli auth zone add
--template <name>` (and `zone modify --template`), for the zone types listed in
`dynamiczones.dynamic.allowed`. `dynamiczones.dynamic.default-template` names
the template an add uses when it names none, per zone type:

```yaml
dynamiczones:
   dynamic:
      allowed:  [ secondary ]
      storage:  persistent
      default-template:
         secondary:  hub-secondary

templates:
   - name:          hub-secondary
     type:          secondary        # required for an API secondary's template
     dynamiczones:  true
     downstreams:
        - prefix: "192.0.2.0/24"
          key:    xfr-key-2026
     notify:
        - addr:   "192.0.2.53:53"
          key:    xfr-key-2026
```

- A **primary** takes its whole configuration from its template.
- A **secondary** takes only its outbound settings: `downstreams`,
  `downstream-auth`, `notify`, `allow-notify`, `notify-retries` and
  `notify-retry-interval`. Its primaries, key, options and transfer source are
  the caller's; a template's `primaries:` are never used.
- For both, the template **owns** those outbound settings. They are not stored
  with the zone, but expanded from the template when the zone is added, at every
  restart and on every `config reload` / `config reload-zones`. Edit the
  template and reload, and every zone stamped from it follows. If the template
  no longer expands on a reload, the zones keep what they had and show a
  `template-warning`.
- `zone modify --clear-template` removes a zone's template and the outbound
  settings it gave. The default template's name is recorded with each zone it
  was applied to, so changing the default does not move existing zones; use
  `zone modify --template` for that.

## The listeners and authengine blocks

What used to be one `dnsengine:` block is two since #446: `listeners:` is
WHERE the server's DNS service listens (the same schema in every tdns app),
and `authengine:` is the authoritative-serving BEHAVIOR. The old keys are
hard startup errors carrying this key-for-key mapping.

```yaml
listeners:
   addresses:   [ 127.0.0.1:5354, '[::1]:5354' ]
   transports:  [ do53, dot, doh, doq ]
   ports:
      dot:   [ 853 ]
      doh:   [ 443 ]
      doq:   [ 853 ]
   # doh-path:  /dns-query      # the one path DoH answers on; this is the default
   certfile:  /etc/tdns/certs/server.crt
   keyfile:   /etc/tdns/certs/server.key
   # The embedded resolver is internal; a loopback-only debug window into
   # its cache (dog @127.0.0.1:5959 name type +norec, ANY for all RRsets):
   # imr-debug-address: 127.0.0.1:5959

authengine:
   outbound-soa-serial:  keep
   options:
      - minimal-responses
```

| Key | Default | Meaning |
|-----|---------|---------|
| `listeners.addresses` | — | **required**. Do53 listen sockets, each `addr:port`. The host part is reused for the encrypted transports |
| `listeners.transports` | — | **required**. Any of `do53`, `dot`, `doh`, `doq`. `do53` is added even if omitted |
| `listeners.certfile` / `keyfile` | — | required for `dot`/`doh`/`doq`; if absent those listeners do not start |
| `listeners.ports.dot` | `853` | listen ports for DoT (numbers, not strings) |
| `listeners.ports.doh` | `443` | listen ports for DoH |
| `listeners.ports.doq` | `853` | listen ports for DoQ (only 853 is truly supported) |
| `listeners.ports.doh-h3` | — | the DoH ports that also answer HTTP/3 on UDP at the same port number. Their HTTP/2 responses carry `Alt-Svc`, and the transport signal lists `h3` beside `h2` when the published `doh` port is among them. Each must be a `doh` port, and not one DoQ or Do53 uses. The signal follows this list, as it follows the rest of the configuration, not whether the UDP socket bound: a port that fails to bind is recorded as a port error and gets no `Alt-Svc`, and a client that fails HTTP/3 there falls back to HTTP/2. Changing it needs a restart, and the signal's `h3` changes with that restart, not with a reload. None by default |
| `listeners.doh-path` | `/dns-query` | the one HTTP path the DoH listeners answer on, matched exactly; every other path gets 404. It starts with `/` and has no query, fragment, percent-encoding, or empty or dot segments; an invalid path stops the daemon at startup. The record of the transport signal that carries doh publishes it as its `dohpath` (with `{?dns}`); a client given only a host and no signal needs the full URI template, e.g. `https://ns.example/dns-query{?dns}`. Changing it needs a restart, and the published `dohpath` changes with that restart, not with a reload |
| `listeners.udp-sockets` | `1` | how many UDP sockets to open per Do53 address, so the kernel can spread datagrams across that many readers. Only useful where the kernel load-balances (below); elsewhere it falls back to one socket and logs why |
| `listeners.imr-debug-address` | — | loopback-only DNS window into the embedded resolver's cache; non-loopback is a hard error |
| `authengine.outbound-soa-serial` | `keep` | `keep`, `unixtime` or `persist` |
| `authengine.notify-retries` | `5` | how many times an unanswered NOTIFY is sent again (RFC 1996 §3.6). `0` sends once. Any reply ends the tries, REFUSED included. A zone's own `notify-retries` overrides it. Read at startup |
| `authengine.notify-retry-interval` | `10s` | the wait before the first resend; each later one waits twice as long (10s, 20s, 40s, 80s, 160s). A zone's own `notify-retry-interval` overrides it |
| `authengine.options` | — | server-wide options, below |
| `authengine.stats.level` | `basic` | what the server counts about the queries it gets: `off` is nothing, and costs a query next to nothing. `basic` is queries per transport (Do53 over UDP and TCP, DoT, DoQ, DoH/2, DoH/3), replies per response code, queries not answered, and replies with the TC bit (`tdns-cli auth stats queries`). `zones` is the same, and for each zone (`--by-zone`, or `-z` for the zones named), with the queries for no zone of the server on a row of their own; it takes about 2 kB of memory for each zone that has had a query. Queries only: NOTIFY and UPDATE are not counted, and a zone transfer is one query. Can be changed on a running server, below |
| `authengine.client-stats.enabled` | `false` | counters per client address and transport (`tdns-cli auth stats client-transports`), whatever `stats.level` is. For demonstrations, not production: the rows record client addresses. Can be changed on a running server, below |
| `authengine.tuning.client-stats-slots` | `8` | how many rows: one each for the first that many client addresses seen, at most 64, kept until a `--reset` or a change of these keys. Later clients count under "other clients". The same knob as `imrengine.tuning.client-stats-slots` (default 128 there) |

`tdns-cli auth stats level` shows what the server counts, and
`tdns-cli auth stats level basic` changes it without a restart. So does
`--client-stats` (or `--client-stats=false`) for the counters per client. The
change goes through the management API and needs a `read-write` client. It is
not saved: it lasts until a restart, or a reload with another value in the
config. A reload for some other reason leaves it alone.

`ports.do53` does not exist. Do53 always listens on the ports embedded in
`addresses`.

**`udp-sockets` depends on the kernel, and the server tells you which you got.**
Several sockets only help where the kernel hands each arriving datagram to one
member of the group:

| Platform | Distributes? | Mechanism |
|----------|--------------|-----------|
| Linux | yes | `SO_REUSEPORT` |
| FreeBSD | yes | `SO_REUSEPORT_LB` |
| NetBSD | only with the out-of-tree patch that adds `SO_REUSEPORT_LB` | detected at run time |
| macOS, OpenBSD, others | no | one socket receives everything |

Where it will not distribute, the server serves from a single socket and logs
the reason rather than failing — so the setting is safe to leave in a config
shared across platforms. On those platforms, **use several listen addresses
instead**: that gives one socket each and needs nothing from the kernel.

The profiler used to measure any of this is `service.pprof-address`, which is
unset by default and **must bind to loopback** — a non-loopback value is a
config error and the daemon will not start. pprof is unauthenticated and serves
goroutine stacks, heap contents and the command line, so on a nameserver it is
a route to private keys and TSIG secrets. Use `127.0.0.1:6060`, and forward a
port over ssh to profile a remote host.

`outbound-soa-serial` controls the SOA serial advertised to secondaries.
`keep` sends the inbound serial unchanged. `unixtime` uses the load time, and
never moves the serial backwards. `persist` is kept as an equivalent name for
`keep`: what it used to add now applies to every mode.

In every mode, a zone that tdns originates content for (a primary, or an
inline-signing secondary) records each serial it publishes. After a restart it
comes back past the highest one, so it never publishes again a serial a
secondary may already hold, with other content. A restart when nothing was
published since the zone file was written lifts nothing. A zone file whose
serial is newer is kept, so the RFC 1982 procedure for changing a serial scheme
works as before. `zone journal status` shows the serial a restart comes back
past.

These `options:` values are recognized:

- **`minimal-responses`** — omit the authority NS RRset and apex glue from
  positive answers, BIND-style. Referrals and NXDOMAIN/NODATA are unaffected.
  Absence means false; `minimal-responses:false` disables it explicitly.
- **`allow-any-queries`** — answer an ANY query with every RRset at the name,
  its NSEC included, with their signatures under DO. Without it an ANY query
  gets a single RRset, the one with the lowest type code (RFC 8482 section
  4.1). Absence means false, and so does an invalid value;
  `allow-any-queries:false` disables it explicitly.
- **`parent-update:delta`** or **`parent-update:replace`** — how delegation
  updates are applied to the parent. `delta` is the default and applies even
  when no `options:` block is present.
- **`debug-do53-queries-refused`** — for testing resolvers against a server
  whose zones can be read only over an encrypted transport. Over Do53, every
  QUERY is refused with REFUSED and EDE 18 (Prohibited), except an SVCB query
  for a name whose first label is `_dns` and a DNSKEY query: those are what a
  resolver needs to find and validate the server's transport signal. NOTIFY,
  UPDATE and the other opcodes are handled as usual, and DoT, DoQ and DoH are
  unchanged. It is meant for a leaf server, such as a secondary at the edge:
  its own transfers from its primary are unaffected, but AXFR, IXFR and SOA
  queries sent to it over Do53 are refused like any other. It breaks RFC
  requirements on purpose. The daemon refuses to start with it unless
  `listeners.transports` has dot, doq or doh and the certificate loads, and
  stops if none of those transports starts. It logs a WARN at every start;
  `config check` warns, and `config status` (verbose) shows a line. A reload
  that changes it takes effect at the next start. Absence means false, and
  so does an invalid value. tdns-agent refuses it.

## The transport signal: service.transport

`service.transport` tells resolvers which transports the server offers, so
that they can move off Do53. tdns-auth writes the signal at
`_dns.<identity>` for each name in `service.identities`, in that name's home
zone, and adds signals to the responses of every zone with the
`add-transport-signal` option. *Where the signal comes from*, below, gives
the rules.

```yaml
service:
   transport:
      type:    svcb
      signal:  "doq:20,dot:10,doh:5"
      ports:
         dot:  1234
         doh:  8443
      targets:
         doq:  doq.example.net.
```

| Key | Default | Meaning |
|-----|---------|---------|
| `type` | `none` | `svcb` publishes an SVCB record with the `oots` SvcParam, `tsync` a TSYNC record, `none` nothing. An unknown value is warned about and read as `none` |
| `signal` | — | comma-separated `transport:weight` pairs, from `udp`, `tcp`, `dot`, `doq` and `doh`, weights 0 to 100. An absent `udp` or `tcp` is 100 and an absent encrypted transport 0. `do53:N` is accepted as the shorthand for `udp:N` and `tcp:N`, and an explicit `udp` or `tcp` wins over it |
| `ports` | — | the port published for a transport that is not on its standard port (53 for `udp` and `tcp`, 853 for `dot` and `doq`, 443 for `doh`). Only with `type: svcb` |
| `targets` | — | the host that serves a transport, when it is not the nameserver itself: `udp`, `tcp`, `dot` and `doq`. Only with `type: svcb` |
| `authoritative-arpa` | `true` | answer `_dns.authoritative.arpa SVCB` with the signal, for a client that knows the server only by its address. See *The signal for a client with only an address*, below. `false` answers those names as before |

`udp` is cleartext DNS over UDP, retried over TCP after truncation; `tcp` is
cleartext DNS over TCP. The `tcp` weight caps only the TCP a resolver would
choose on its own: a retry after truncation, or a resolver forcing TCP (as
tdns-imr does for a large DNSKEY), ignores it, `tcp:0` included.

**What is published.** Without `ports` there is one record, with only what
the signal names. `do53` is published as `udp` and `tcp`, and an absent `udp`
or `tcp` is not written out, since absent means 100:

```
_dns.ns1.example. 10800 IN SVCB 1 . oots="doh:5,doq:20,dot:10"
```

With the `ports` above, each transport that has a port gets a record of its
own. One record without a port carries the rest, and is left out when nothing
is left for it:

```
_dns.ns1.example. 10800 IN SVCB 1 . oots="doq:20"
_dns.ns1.example. 10800 IN SVCB 1 . port=1234 oots="dot:10"
_dns.ns1.example. 10800 IN SVCB 1 . port=8443 oots="doh:5"
```

Every transport is in at most one record. A record's port applies to every
transport it names (RFC 9461), which is why a transport on its own port gets
its own record. A `udp` or `tcp` with a port that the signal does not name is
stated at its default: `port=5353 oots="udp:100"`. That holds with no
`signal` at all, so `ports.udp: 5353` alone publishes that one record.

A resolver sends the TCP retry after a truncation to the address and port
that truncated, so serve TCP on a `udp` port too. TCP the resolver forces goes
to the `tcp` port, or to port 53 when `tcp` has none.

A transport with a target gets a record of its own too, with the target as
its TargetName and its port, if it has one, beside it. With the `targets`
above, `doq` moves to `doq.example.net` on port 853. Nothing is left for a
record at `.` without a port, so there is none:

```
_dns.ns1.example. 10800 IN SVCB 1 . port=1234 oots="dot:10"
_dns.ns1.example. 10800 IN SVCB 1 doq.example.net. oots="doq:20"
_dns.ns1.example. 10800 IN SVCB 1 . port=8443 oots="doh:5"
```

A `udp` or `tcp` with a target serves cleartext there, and the TCP retry after
a truncation goes to the same host and port, so serve TCP there too. As with a
port, no `signal` is needed: `targets.udp: dns.example.net` alone publishes
`SVCB 1 dns.example.net. oots="udp:100"`.

The resolver looks the target's addresses up itself; tdns-auth does not add
them to the response.

**Checks at load.** Each of these is an error, and the daemon does not start:

- `signal` does not parse, or names a token other than `udp`, `tcp`, `dot`,
  `doq`, `doh` and `do53`;
- a key of `ports` other than `udp`, `tcp`, `dot`, `doq` or `doh`. `do53` is
  not a key: it is the shorthand for the two on port 53;
- a key for `dot`, `doq` or `doh` whose transport has no weight in `signal`.
  `udp` and `tcp` need none: cleartext is the last resort whatever its weight;
- port 0, or a value above 65535. A transport's standard port counts as absent;
- two transports on one socket: no two of `tcp`, `dot` and `doh` on one port,
  and not `udp` and `doq`. `udp` takes its port on TCP as well, for the retry,
  so `dot` or `doh` on `udp`'s port is refused too. A transport left on its
  standard port counts, so `dot` on 443 clashes with `doh`, and `dot` on 53
  with `tcp`. `udp` and `tcp` on one port is the natural case;
- `ports` with `type: tsync` or `none`.
- a key of `targets` other than `udp`, `tcp`, `dot` or `doq`, or one for
  `dot` or `doq` whose transport has no weight in `signal`. A `doh` target is
  refused: DoH on another host needs a path, which the signal does not carry;
- a target that is an address or not a domain name. `.` is the nameserver
  itself and counts as absent;
- `targets` with `type: tsync` or `none`.

A socket is a host and a port, so the socket rules apply per endpoint: a
transport with a target is on another host and shares no socket with this
one. `dot` on another host may use port 443 beside a local `doh`, and a
targeted transport's port is not checked against this daemon's listeners.

A published port that is not listened on for its transport is a warning, not
an error: `listeners.ports` for `dot`, `doq` and `doh`, the ports of
`listeners.addresses` for `udp` and `tcp`. A front end may publish a port the
daemon does not listen on itself.

**Publishing a port opens no socket.** List the port under `listeners.ports`
as well.

**Older resolvers.** A resolver that does not read the `port` key dials the
standard port, fails where nothing listens there, backs off and falls back to
Do53. Turn `ports` on once the resolvers that matter to you read it.

**Targets need a signed signal.** A resolver honours a target only when the
signal validates. When the signal goes out unsigned (its home zone is not
signed), the start-up pass logs a warning, and the transports moved to a
target are not offered there.
A resolver that predates targets reads a record with a target as if it were
about the nameserver itself, so turn `targets` on only once every resolver
that matters to you skips such records.

**Where the signal comes from.** A response carries signals composed from
zone data, the zone's own and that of the zones this server serves, never
from who the server is. Three rules:

1. **A signal provisioned in a zone is served as it is.** An SVCB RRset that
   an operator or a customer writes at `_dns.<nameserver>`, in either mode,
   is zone content. It answers a direct query. It is added to the Additional
   section of a zone's responses for every NS name whose `_dns` RRset is in
   a zone served here: ns1, ns2 and ns3 alike. No identity and no address is
   checked.
   - An AliasMode record (SvcPriority 0) points at another name's signal,
     such as a provider's. When the target is in a zone served here and has
     an SVCB RRset there, that signal is added with the alias. Otherwise the
     alias goes alone, and the resolver follows it.
   - A ServiceMode record whose TargetName is not `.` names the host that
     serves the transports it lists. Its target is not followed. tdns-imr
     does not act on such a record yet.
2. **A signal is synthesized from `service.transport` only for an
   identity.** For each name in `service.identities`, tdns-auth writes
   `_dns.<name>` into the name's home zone: the most specific zone served
   here that holds the name, a co-hosted child rather than its parent.
   - It writes only where it is that zone's primary and signer: no one else
     signs it. An unsigned zone of its own counts.
   - It writes only where nothing else is at that owner. Records there that
     it did not store itself are left as they are, even when they are
     identical to what the configuration gives, and it logs that it left
     them alone.
   - It withdraws a signal it stored for a name that is no longer an
     identity, again only where it is the zone's primary and signer. With
     `service.transport.type: none` it withdraws every signal it stored. It
     remembers what it stored there, so the same records, loaded again
     from a zone file written before the withdrawal, are withdrawn again.
   - An identity below a zone cut to a child not served here gets no
     signal, and tdns-auth warns: its home is the child's server.
   - A listen address decides nothing. Behind NAT, anycast or a load
     balancer, list the name in `service.identities`.
3. **tdns-auth never writes into a customer zone**, whatever is or is not
   there. Listing a name in `service.identities` says its home zone is the
   operator's own; every other zone is a customer zone. A customer zone
   whose NS is one of the identities gets the signal from the identity's
   home zone, by rule 1.

An `_dns.<name>` below a zone cut to a child that is not served here is
occluded data in the parent, and is never served.

**From synthesized to provisioned.** Synthesis for identities is a stopgap;
the direction is signals provisioned in the zones. `tdns-cli auth config
transport-signal` prints the `_dns.<name>` SVCB RRset that tdns-auth
synthesizes from its current `service.transport`, for every name in
`service.identities`, in zone-file format:

```
; _dns.ns1.example.net.: synthesized in example.net. now; paste these records into the zone, then run transport-signal --release ns1.example.net.; the name may then leave service.identities
_dns.ns1.example.net.	10800	IN	SVCB	1 . oots="doq:20"
_dns.ns1.example.net.	10800	IN	SVCB	1 . port="1234" oots="dot:10"
```

(for `signal: "doq:20,dot:10"` with `dot` on port 1234)

The records are exactly what synthesis writes, ports and targets included.
Give a name (`tdns-cli auth config transport-signal ns3.example.net.`) for
that name alone, an identity or not.

The loop is: print the records, paste them into the zone that holds the
name, release the name, and then the name may leave `service.identities`:

```
tdns-cli auth config transport-signal --release ns1.example.net.
```

tdns-auth keeps a record of the signal it stored at each name, in its KeyDB
so that it outlasts a restart. The pasted records are the same bytes, so
until the release tdns-auth still takes them for its own: it would rewrite
them when `service.transport` changes and withdraw them once the name leaves
`service.identities`. The release drops that record. From then on the
records are provisioned: tdns-auth serves them as they are, synthesizes
nothing there (rule 2), never rewrites them and never withdraws them. The
release prints the state after it, and the comment line says "provisioned
... as below". If the KeyDB cannot drop the record, the release says so: it
then holds only until a restart, so run it again.

Release only once the records are in the zone's source, its zone file. A
signal tdns-auth no longer owns is not carried over a reload, so released
records that are only in memory are gone at the next reload. A release with
nothing at the name is refused, since synthesis would only start over. So
is a release while a change at the name is waiting to be published, such as
a withdrawal held back by the publish cadence: run it again after the next
publish. A name tdns-auth never synthesized a signal for needs no release.

A later change to `service.transport` does not reach provisioned records:
run the command again and replace them.

When the zone loads, tdns-auth warns about a transport named in two records
of one RRset (a resolver uses one endpoint per transport) and about an `oots`
weight above 100 (resolvers read it as 100).

**Older tdns nodes.** `udp` and `tcp` are new tokens. A tdns node older than
the lossless `oots` codec (the dns fork's `v1.1.72-johanix.6`) drops them when
it re-packs the record, which breaks its RRSIG. Publish them only where every
tdns secondary, signer and resolver runs this version or later.

**The signal for a client with only an address.** A client that knows the
server only by its address has no name to ask `_dns.<name>` under. It can
ask the server itself for `_dns.authoritative.arpa SVCB`, as RFC 9462 has a
client ask a resolver for `_dns.resolver.arpa SVCB`. tdns-auth answers with
its own signal:

- the records it serves at `_dns.<identity>`, for the first name in
  `service.identities` whose `_dns` owner is in a zone it serves, provisioned
  or synthesized, with the owner changed and nothing else;
- otherwise the records laid out from `service.transport`, as above, with
  the DoH path and h3 the listeners started with.

```
_dns.authoritative.arpa. 10800 IN SVCB 1 . alpn="h2" port="8443" dohpath="/dns-query{?dns}" oots="doh:5"
```

`authoritative.arpa` is served locally, before any zone, also by a server
that serves no zones: every other name and type under it gets NODATA. The
answer is authoritative, has RA clear, and is never signed, not even when
the query carries a KeyState option, so a client takes it as a hint. Without
`type: svcb` the answer is NODATA. This is an experiment: no client
verifies an endpoint found this way, and no special-use name is
registered. `authoritative-arpa: false` turns it off, and those names are
then answered as before.

## Zone sizes and a cap on incoming transfers

A secondary loads what its primary sends, into the memory of the process
that serves every other zone. `service.maxtransferrecords` caps the records
a zone may be given by its incoming transfers, AXFR and IXFR alike, for every
zone:

```yaml
service:
   maxtransferrecords: 2000000   # 0, the default, is no cap
```

A transfer that passes the cap is stopped at once. One that came in under it
is refused all the same if the zone it would leave has more records than the
cap: an IXFR that grows the zone past it, or a transfer that the records the
server carries over (its own keys, say) would take past it. Either way the
zone keeps the copy it serves, at its serial; a zone with no copy yet stays
without data. Lowering the cap below a zone's size refuses its next
transfer, until the primary sends a zone that fits.

The refusal is the zone's refresh error, and a WARN names the zone, the
upstream, the serial and the count reached. That serial is not transferred
again: a refresh or a NOTIFY that finds the primary still at it does nothing,
until the primary has a newer serial or the cap is raised above the one that
refused. An IXFR answered with a difference sequence over the cap is followed
by an AXFR, as any unusable delta is, since a delta measures a change and not
the zone; an IXFR whose result is over the cap is not, as the AXFR would leave
the same zone. While there is a cap, a zone with no count asks for an AXFR
rather than an IXFR, which counts it. A reload changes the cap for the next
transfer. Refusals are kept in memory and forgotten at a restart.

`tdns-cli auth stats zone-sizes` lists each zone's serial and record count,
largest first, and the transfers the cap refused (`--json` for the report as
the API gives it). The count is of what arrived, every record including
signatures and the SOA, from a transfer, an IXFR's changes, the zone file,
and the records a refresh carries over. It is kept as the records arrive,
never recounted; signatures this server makes and changes made by DNS UPDATE
are not in it.

## DNSSEC policies

All DNSSEC configuration lives under one top-level `dnssec:` block with six
sub-keys: `completeness`, `large-algorithms`, `split-algorithms`, `templates`,
`policies` and `kasp`.

A zone selects one policy by name with `dnssecpolicy: <name>`. If the config
defines no policies at all, a built-in `default` policy is injected (ED25519,
`ksk-zsk` mode, `forever` key lifetimes, no rollover).

### Policy keys

```yaml
dnssec:
   policies:
      example:
         algorithm:  ED25519       # default algorithm for both roles
         mode:       ksk-zsk       # ksk-zsk (default) | csk
         ksk:
            algorithm:  ED25519    # optional per-role override
            lifetime:   90d
         zsk:
            lifetime:   30d
         csk:
            lifetime:   none
         sigvalidity:              # per-RRTYPE, not per key role
            default:  14d          # REQUIRED, must be > 0
            dnskey:   30d          # defaults to `default`
            ds:       14d          # defaults to `default`
         rollover:
            method:        multi-ds       # none (default) | multi-ds | double-signature
            num-ds:        3
            parent-agent:  127.0.0.1:5354 # required when method != none
         ttls:
            dnskey:      2h
            # max-served: 5m
         clamping:
            enabled:  true
            margin:   1h           # REQUIRED when enabled
         cds:        true          # publish a CDS of the zone's own (default true)
         cdnskey:    true          # publish the CDNSKEY with the CDS (default true)
```

`sigvalidity` is a **policy-level block keyed by RRtype**, with `default`
required. It is not a per-key-role setting: there is no `sigvalidity` under
`ksk:` or `zsk:`, and those sub-blocks carry only `lifetime` and `algorithm`.

`mode` selects the key scheme: `ksk-zsk` (the default when omitted) uses
separate Key-Signing and Zone-Signing keys; `csk` uses a single Combined-Signing
Key for both roles. An invalid value is rejected at config load.

`cds` decides whether a zone signed here publishes a CDS before anything asks
for one. By default (`true`) every zone whose keys tdns manages, under
`rollover.method: none`, serves the CDS its keys call for from its first
signing on, and keeps it in step as keys go to standby, are rolled or retire,
with or without `parentsync`: a parent that polls, or a `parentsync-proxy`
agent downstream, reads only what the zone serves. `cds: false` is for a zone
you sign but do not want a parent to act on yet. It only stops that first
publish: a CDS the zone does serve (published by hand, or by delegation sync)
is still kept in step with the keys, and a zone with `parentsync` publishes
anyway, because its parent learns of KSK changes through the CDS. Telling the
parent is a separate matter, and only a `parentsync` zone does it.

`cdnskey` decides whether every CDS tdns publishes comes with the CDNSKEY for
the same keys, in the same update. RFC 7344 asks for both, and a parent that
applies RFC 9975 treats a CDS without a matching CDNSKEY as inconsistent. The
default (`true`) publishes both. `cdnskey: false` publishes the CDS alone, for a
parent known to read only CDS. A CDS naming a key tdns holds no copy of also goes
out alone, and the log says so. For a zone whose CDS the DS engine keeps in step
with its keys, a change of the setting reaches the served CDNSKEY within a key
state worker tick; under `rollover.method: multi-ds`, with the rollover's next
CDS.

Durations accept Go duration strings plus a `d` (days) or `w` (weeks) suffix on
a plain integer: `14d`, `2w`, `90m`. Key lifetimes additionally accept
`forever` and `none`.

### Policy templates

`dnssec.templates:` holds partial policies. A policy sets `template: <name>` to
inherit the fields it does not specify itself.

```yaml
dnssec:
   templates:
      base:
         algorithm:  ED25519
         sigvalidity:
            default:  14d
            dnskey:   30d
         rollover:
            method:        multi-ds
            num-ds:        3
            parent-agent:  127.0.0.1:5354
   policies:
      from-template:
         template:  base
         ksk:
            lifetime:  90d
         zsk:
            lifetime:  30d
```

Unlike the *zone* template merge, which is shallow, the policy merge is a
**deep** merge: a policy that sets only some leaves of a nested block (`ksk`,
`zsk`, `rollover`, `ttls`, `sigvalidity`, `clamping`) inherits the remaining
leaves of that block from the template. The policy's own values always win.

The same zero-value caveat applies: a policy cannot override a template value
back to `""`, `0` or `false`, because those read as "unset". A template that
sets `clamping.enabled: true` cannot be switched off by a policy that inherits
from it. `cds` and `cdnskey` are the exceptions: an explicit `false` or `true`
in the policy wins over the template.

Templates are not usable policies. A zone cannot reference one, and an unknown
template name quarantines just that policy.

### split-algorithms

A policy whose KSK and ZSK algorithms differ is **rejected at config load**
unless that exact pair is allowlisted. This fails closed, so an accidental
mismatch is caught rather than silently deployed.

```yaml
dnssec:
   split-algorithms:
      RSASHA512: [ ED25519, ECDSAP256SHA256 ]
```

The map is keyed by **KSK** algorithm name; the value lists the ZSK algorithms
that KSK may pair with. Policies using the same algorithm for both roles always
work and need no entry. An algorithm name this binary does not know is skipped
with a warning — which means the pair it would have permitted stays forbidden.

### large-algorithms

Algorithms whose DNSKEY and RRSIG payloads are large for UDP.

```yaml
dnssec:
   large-algorithms: [ RSASHA512, MLDSA87, FALCON1024 ]
```

Listing an algorithm here makes the internal resolver fetch a child zone's
DNSKEY over TCP from the outset — rather than trying UDP and retrying on
truncation — whenever a referral's DS RRset uses it, and makes the signer emit
bulk-signing warnings. Entries are algorithm **names**, not codepoints, because
the non-standardized PQ codepoints are assigned per deployment.

Names must match **exactly** (case-insensitively); an unknown name is a hard
config error and the server refuses to start. The accepted post-quantum
spellings are compact and uppercase — `MLDSA44`, `MLDSA65`, `MLDSA87`,
`SLHDSA128S`, `FALCON512`, `FALCON1024`, `MAYO1`, `MAYO2`, `MAYO3`, `MAYO5`,
`SNOVA24_5_4`, `SNOVA37_17_2`, `SNOVA25_8_3`, `SQISIGN1`, `QRUOV_Q31_L3`,
`CROSSRSDPG128SMALL` — not the hyphenated spec forms (`ML-DSA-44`).

> Name-prefix globs such as `MLDSA*` are **not** supported on this branch; they
> are a hard "unknown algorithm" error. Prefix matching against the algorithm
> metadata registry is implemented on `feature/large-alg-prefix-matching` and
> this section will be updated when that lands.

Which PQ names resolve depends on how the binary was built — an algorithm needs
a real, linked implementation, not merely registered metadata.

### completeness and kasp

`dnssec.completeness:` is deployment-wide and takes `strict` (default) or
`relaxed`. It governs whether a ZSK algorithm rollover keeps the old-algorithm
key signing through the drain window. An unknown value is a hard config error.

`dnssec.kasp:` configures the key-state worker:

| Key | Default |
|-----|---------|
| `propagation-delay` | `1h` |
| `check-interval` | `1m` |
| `standby-zsk-count` | `1` |
| `standby-ksk-count` | `0` |

For the rollover machinery these policies drive, see
[Automatic DNSSEC Rollovers](key-rollover.md) and
[Rollover Timing Equations](rollover-timing-equations.md).

### The re-signer: `resignerengine:`

The re-signer keeps signatures from ageing out. It looks at the zones it has to
keep signed on a schedule, renews the signatures that are due, and replaces a
zone's signatures when its keys change.

| Key | Default | Range | Meaning |
|-----|---------|-------|---------|
| `interval` | `60` | `60`..`3600`, clamped | Seconds between looks; the least time between two of them. |
| `workers` | `3` | `1`..`64` | How many zones are renewed at the same time. |

The zones are handed to a pool of `workers` workers, and the re-signer goes back
to its schedule without waiting for them. A zone is worked on by one worker at a
time and is never handed to a second one while it is in flight.

A zone that is slow keeps its worker and nothing else: a large zone, one signed
with an expensive algorithm, or one whose lock a long refresh holds. With `N`
workers, `N-1` slow zones at once leave one worker, and every other zone is
still renewed on the re-signer's schedule. `N` slow zones at once use every
worker, and the other zones wait, in order, until one of them finishes. Raise
`workers` if that can happen to you. A signer with very many zones to renew at
once, on a host with idle cores, may also want more workers to put those cores
to work; measure before settling on a number.

More workers are not free. They share one keystore handle, so they queue there,
and the NOTIFYs of the zones they publish go out side by side. How much a
larger pool gains depends on how much of a renewal is signing and how much is
resolving keys, and that is deployment-specific; the default of `3` is a safe
place to start, not a measured optimum.

`workers` accepts `1` to `64`. `0`, or leaving it out, means `3`. A value above
`64` is clamped to `64`, and a value below `0` is ignored (`3` is used), each
with a warning in the log at startup. The log line `ResignerEngine starting`
shows the number in use.

Both keys are read when the daemon starts. A change to either needs a restart;
`tdns-cli daemon reload` does not apply it.
