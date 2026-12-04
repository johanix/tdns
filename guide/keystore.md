# The tdns Keystore

Every private key a tdns daemon holds lives in one place: the keystore. It is
not a file you configure separately and not a directory of `.private` files —
it is a set of tables inside the SQLite database named by `db.file`.

This page is the complete description: what the keystore holds, how to look at
it and change it, and — the part that matters most in practice — how to get key
material *out* of it into a durable, reviewable form and back in again.

## What it holds

Three independent classes of key. They share a database and a command tree and
nothing else.

| Class | What it is | Used for |
|---|---|---|
| **DNSSEC** | KSK/ZSK/CSK private keys, one set per signed zone | online signing, key rollover |
| **SIG(0)** | per-zone private keys for signing DNS UPDATE | delegation sync to the parent, child-initiated updates |
| **TSIG** | shared HMAC secrets, keyed by key *name* | authenticating zone transfers and NOTIFY |

DNSSEC and SIG(0) keys are asymmetric and zone-scoped: the owner name of the key
is the zone it belongs to. TSIG keys are symmetric and *not* zone-scoped — a
TSIG key has a name of its own and any number of zones may reference it.

## Where it lives

```yaml
db:
   file:  /var/lib/tdns/tdns-auth.db
```

That is the whole configuration. There is no `keystore.path`; the keystore is
tables inside that database, alongside the daemon's other persistent state.

Each daemon has its own. `tdns-auth`, `tdns-agent` and `tdns-scanner` each
initialise a keystore from their own `db.file`; `tdns-imr`, `tdns-cli` and `dog`
have none. Do not point two daemons at the same `db.file` — it is not a
supported way to share keys, and they will fight over more than the keystore.

**Nothing reads the keystore directly.** Every operation goes through the
daemon's management API, which is why the CLI needs a working
`tdns-cli.yaml` and the daemon needs to be running:

```
tdns-cli auth keystore <class> <command>          # tdns-auth's keystore
tdns-cli agent keystore <class> <command>         # tdns-agent's keystore
```

The secrets are stored in cleartext. The SQLite file is a convenience store,
not an HSM: admin access to the management API and the file's permissions are
the trust boundary, not encryption at rest. Treat `db.file` exactly as you
would treat a directory of private keys.

The same goes for admin access itself, which is the local admin socket's
alone (root on the daemon's host). It has always been able to read private
keys one at a time (`keystore <class> export`), but `bulk-export` reads the
whole keystore in a single call that needs no prior knowledge of what is in
there. That is not new authority, but it is a much shorter path.

A read-write client certificate may list, add and delete TSIG keys, but it
never reads a secret back, cannot overwrite a key, and deletes only keys it
owns (the ones it added, or ones an operator handed it with `setowner`). The
roles are in
[Network clients and roles](config-tdns-auth.md#network-clients-and-roles-the-access-file).

### Not the keystore: the truststore

`tdns-cli auth truststore sig0` is a different store with a confusingly similar
name. The keystore holds **our own private keys**; the truststore holds **other
people's public keys** — the child SIG(0) keys a parent has decided to trust for
delegation updates. Nothing in this page applies to it.

## Key states

DNSSEC and SIG(0) keys carry a state. It is the rollover engine's view of where
a key is in its life, and getting it wrong is the main way a restore can go
subtly bad (see [Durability](#durability-getting-keys-out-and-back) below).

| DNSSEC state | Meaning |
|---|---|
| `created` | exists in the keystore, not published anywhere |
| `published` | DNSKEY is in the zone; not yet signing |
| `ds-published` | the parent's DS for this key is visible |
| `standby` | published and ready, waiting to be promoted |
| `active` | signing |
| `retired` | no longer signing; signatures may still be cached |
| `removed` | fully withdrawn; kept only for audit until purged |

SIG(0) keys use a shorter ladder: `created`, `published`, `active`, `retired`.

TSIG keys have no state — a shared secret is either present or it is not.

For what drives keys between these states, see
[Automatic DNSSEC Rollovers](key-rollover.md).

## The command tree

Every command below is prefixed `tdns-cli auth keystore` (or `agent`).

### Looking

| Command | |
|---|---|
| `<class> list` | everything in that class. Private material is redacted |
| `dnssec policies` | the DNSSEC policies the daemon loaded, including any that failed to parse |
| `<class> algorithms` | the algorithms *this daemon binary* links — worth checking before generating a PQ key |
| `dnssec gen-ds --zone Z` | DS records computed from the zone's KSKs. Read-only |

`tsig list` deliberately never shows secrets. `tsig export <keyname>` is the one
command that does, because handing you the secret is its entire purpose (add
`--bind` or `--nsd` to get a complete key block instead of the bare secret).

### Creating

```
tdns-cli auth keystore dnssec generate --zone example. \
    --keytype KSK --state active --algorithm ED25519

tdns-cli auth keystore sig0 generate --zone example. \
    --state active --algorithm ED25519

tdns-cli auth keystore tsig generate --name xfr-key-2026. \
    --algorithm hmac-sha256
```

`--keytype` is `KSK`, `ZSK` or `CSK`. For a zone with `online-signing` and a
DNSSEC policy you normally do **not** call `generate` at all — the daemon
creates what the policy calls for on first load. Reach for it when
pre-provisioning keys deliberately, which is exactly what a restore does.

`import` / `add` bring in one existing key pair from BIND-convention files.
Point `--file` at either the `.key` or the `.private`; both are read, and the
key is added in state `created`. A key that is already in the keystore (same
zone and keyid) is not overwritten by accident, because a replacement resets
its state (an `active` key would go back to `created`):

- the same key and the same RR: reported `Unchanged`, nothing is written to
  the keystore and the key keeps its state; exit 0. "The same key" means the
  decoded key, not the PEM text (see [importing](#importing)). For a SIG(0)
  key the public copy in the truststore is put back if its row was deleted
  (the truststore delete command removes only that row); a row that is there
  is left as it is;
- anything different: refused, naming the stored state and what differs
  (`privatekey`, `keyrr`);
- `--force` replaces the key and resets its state, and says so. It also
  replaces an identical key: a deliberate reset. The stored `creator` is kept. `export` writes one key back out to such a
pair, the private half as PEM or, with `--format bind`, in bind's own format.
What each side accepts and writes is under [key formats](#key-formats). For
moving more than one key at a time, use the bulk commands below.

### Lifecycle

| Command | |
|---|---|
| `dnssec setstate` | move one key to another state by hand |
| `dnssec rollover` | one manual step: standby → active, active → retired |
| `dnssec auto-rollover …` | the rollover engine. See [key-rollover.md](key-rollover.md) |
| `dnssec ds-push`, `dnssec query-parent` | parent-side DS submission and polling |
| `dnssec policy`, `dnssec policy-cleanup` | policy utilities; drop a zone's retired keys and their RRSIGs |

### Removing

| Command | |
|---|---|
| `<class> delete` | one key, by keyid |
| `dnssec clear --zone Z` | **every** DNSSEC key for a zone. The daemon will regenerate per policy |
| `dnssec purge` | keys in `removed` state, keeping the 3 most recent per zone |
| `tsig purge` | unreferenced `api`-origin TSIG keys owned by `api` |

### Durability

| Command | |
|---|---|
| `<class> bulk-export --dest DIR` | write a selected subset out to a directory |
| `<class> bulk-import --src DIR` | read such a directory back in |
| `dnssec bulk-convert`, `sig0 bulk-convert` | build such a directory from bind9 key files, or for DNSSEC from Cascade's. Offline: no daemon |

Covered in full below.

## TSIG keys have an origin

A TSIG key reaches the keystore one of two ways, and the difference constrains
what you may later do to it.

Keys declared in the config file under `keys.tsig:` are synchronised into the
keystore at startup as `origin=config` rows. Keys created at runtime through the
CLI or API get `origin=api`. Those two are the only valid origins. See
[tdns-auth configuration](config-tdns-auth.md#tsig-configuration) for the config
side.

`tsig delete`, `tsig setowner` and `tsig purge` only act on `api`-origin keys.
A config-origin key is owned by the config file — deleting it from the keystore
would just bring it back on the next restart, so the CLI refuses instead of
pretending.

## Durability: getting keys out and back

The keystore is a SQLite file. That is fine for a running server and bad for
everything else:

- **It cannot be reviewed.** There is no way to see a zone's keys in a diff, a
  code review, or a config repo.
- **It cannot be versioned.** A lab or testbed rebuilt from a git repository
  gets its zone files and its config back but not its keys — so every committed
  DS record in every parent is wrong the moment the machine is rebuilt.
- **Losing it loses everything.** One file is the single point of unrecoverable
  loss for every key of every zone the server signs.

Bulk export/import plus startup pre-load is the answer to all three.

### Exporting

```
tdns-cli auth keystore dnssec bulk-export --dest /etc/tdns/keys/dnssec \
    --zones pq.example.
```

Selection is additive and repeatable:

- `--zone example.` — that name exactly.
- `--zones example.` — that name **and everything below it**. Matching is on
  label boundaries, so `--zones pq.example.` does not also pick up
  `notpq.example.`.
- neither — the whole class. That is the whole-keystore backup case; the command
  says so before it does it. A *blank* selector value is an error, not the same
  thing: `--zones "$SUBTREE"` with an unset variable fails rather than quietly
  exporting every key you have.
- `--zones .` is the root's subtree, i.e. everything. `--zone .` is the root
  zone alone.

For TSIG the flags are `--key` / `--keys`, with the same semantics — TSIG keys
are named rather than zone-scoped, so calling them zones would be a lie.

DNSSEC and SIG(0) exports also take `--format pem|bind|jwk`. `pem` is the
default; `bind` is for handing keys to bind9 or another tool that reads its key
files; `jwk` writes each private key as a DNSSEC JWK
(draft-schlyter-dnsop-dnssec-jwk). `bulk-import` and pre-load read `pem` and
`jwk` directories back. See
[key formats](#key-formats), including why re-exporting into a bind-format
directory is less forgiving than the merge described next.

**Re-exporting into the same directory merges.** Entries for keys this run did
not cover are left in place, so several narrow exports compose:

```
tdns-cli auth keystore dnssec bulk-export --dest /etc/tdns/keys --zones pq.example.
tdns-cli auth keystore dnssec bulk-export --dest /etc/tdns/keys --zone example.
tdns-cli auth keystore tsig   bulk-export --dest /etc/tdns/keys
```

leaves all three sets in one directory. Entries are sorted on write, so
re-exporting an unchanged keystore produces a byte-identical file — these
directories are meant to live in version control, where a reordered manifest is
noise that hides the real change.

### What an export directory looks like

```
/etc/tdns/keys/dnssec/
    manifest.yaml
    Kpq.example.+015+37134.key          # zone-file DNSKEY RR text
    Kpq.example.+015+37134.private      # PKCS#8 PEM as stored (bind format with --format bind)
    Kpq.example.+015+52388.key
    Kpq.example.+015+52388.private
```

With `--format jwk` each `.private` is replaced by a `.jwk` file holding the
key as a JWK; the `.key` file is written as before.

The manifest is not decoration, and an export directory without one is not
usable. A `K<name>+<alg>+<keyid>.{key,private}` pair records nothing about
**key state** and nothing about **when** the key reached it. Restore a key into
the wrong state and you either flatten a zone mid-rollover, or — for a published
key with no `published_at` — restart its propagation clock. So the manifest
carries the metadata the BIND file convention has nowhere to put:

```yaml
# tdns keystore export manifest (v1) -- generated, but safe to read.
# Restored by 'keystore <class> bulk-import' and by keystore.preload at startup.
version: 1
dnssec:
    - zone: pq.example.
      keyid: 37134
      flags: 257
      algorithm: ED25519
      state: active
      creator: api-request
      active_at: "2026-08-06T08:58:39Z"
      private_file: Kpq.example.+015+37134.private
      public_file: Kpq.example.+015+37134.key
sig0:
    - zone: example.
      keyid: 12345
      algorithm: ED25519
      state: active
      private_file: Kexample.+015+12345.private
      public_file: Kexample.+015+12345.key
tsig:
    - keyname: xfr-key-2026.
      algorithm: hmac-sha256.
      secret: PvVrW0nqbJ8AVYQfI3BVJMHZtSEKRAVmvGxnJ0VvX48=
      origin: config
      owner: rollover-2026
```

Worth knowing about the format:

- **One manifest can carry all three classes.** A manifest describes whatever is
  in its directory, so pointing several pre-load settings at one directory works,
  each reading only its own section.
- **TSIG keys have no key files.** The secret *is* the key material, so it lives
  inline. That is why the manifest is written mode 0600 — and why the whole
  directory should be 0700.
- **File names are recorded, not derived.** The read side never has to turn
  `MLDSA87` into `201` to find a file, so a key restores correctly even into a
  binary that does not link its algorithm.
- Optional fields are omitted rather than written empty, and a manifest from a
  newer format version is refused rather than half-understood.
- **A JWK export names `jwk_file` instead of `private_file`.** Such a manifest
  is written as version 2; one with PEM or bind files only stays version 1, so
  binaries that predate JWK still read it. The version follows the content: a
  directory re-exported as PEM goes back to version 1. Key state and timing
  stay in the manifest either way, because a JWK carries none.

### Importing

```
tdns-cli auth keystore dnssec bulk-import --src /etc/tdns/keys/dnssec
```

Each key gets one of four outcomes:

| Outcome | When |
|---|---|
| `imported` | not in the keystore — inserted |
| `unchanged` | present and the same — left alone |
| `conflict` | present and **different** — reported and **skipped** |
| `replaced` | present and different, with `--force` |

The conflict rule is the important one, and it is deliberate: **the running
keystore outranks a file on disk.** An export is a snapshot that may be
arbitrarily stale. If it were allowed to overwrite live rows, a forgotten export
directory would silently un-roll a rolled key, and the symptom — a suddenly
stale DS at the parent — would surface nowhere near the cause. So the default
refuses, names the fields that differ, and changes nothing.

`bulk-import` exits non-zero when anything conflicted, so a build script cannot
mistake a partial restore for a good one.

`--force` flips conflicts to overwrite. That is the recovery path, for when the
thing you are restoring *from* is the correct copy and the keystore is the wrong
one.

An import is all-or-nothing: one invalid key rolls the whole batch back.

**What "the same" means.** The private key is compared by what it decodes to,
not by its PEM text. One key can sit in the keystore as different texts: a bulk
import stores the PEM it is given, while a JWK import and the single-key import
write tdns's own encoding. OpenSSL's ML-DSA seed-plus-expanded form against the
seed-only form, CRLF line ends, a missing final newline, text before
`-----BEGIN`, 76-column lines, or an EC key with a compressed public point are
all the same key, and re-importing it in another encoding is `unchanged`. The
stored text is then left as it is. A different key under the same keyid is
still a `conflict` (`privatekey, keyrr`). If either side cannot be decoded by
this binary (its algorithm is not linked, or the row predates PEM storage), the
texts are compared, as before, so pre-load still restores and recognises keys
whose algorithm it does not link.

One case is not `unchanged` although the key is the same: an ML-DSA key stored
without its seed (expanded-only, or written by a tdns release before the seed
form) and offered with one. That is a `conflict` with the detail
`privatekey (stored without seed)`; `--force` stores the seeded key, which can
then be exported as JWK. The other way round (stored with seed, offered
without) is `unchanged`: the stored row is the better one.

`creator` is never a conflict. The creator already in the keystore wins and
the imported one is dropped; under `--force`, when other fields differ, the
stored creator is kept too, also when it is empty.

**What is checked.** The private key is stored verbatim and need not parse
(it is decoded only to compare it with a stored key, when it can be) — which is
what lets a key restore into a binary that has no implementation for its
algorithm (it will fail later, loudly, if the zone tries to sign with it). It is
checked for PKCS#8 PEM armour, though, because that is what the keystore column
holds; see [key formats](#key-formats) below. The public half *is* parsed, as a
cheap crypto-free consistency check: owner name must match the zone, flags and
keytag must match what the manifest claims. That catches a manifest that has
drifted from its own files.

A key that comes as a JWK (`jwk_file`) is the exception: it is parsed, in the
daemon, and must pass all of the draft's import rules, including the check
that the private key gives the public one. Its algorithm must therefore be
linked into the daemon. See [key formats](#key-formats).

### Key formats

Private keys are **PKCS#8 PEM** everywhere inside tdns — that is what the
keystore column holds, and what `export` and `bulk-export` write by default:

```
-----BEGIN PRIVATE KEY-----
MC4CAQAwBQYDK2VwBCIEIC6yHwqbCmGr+aAPEfQKDIqWBPfdFhy3erXHhdsPqeKT
-----END PRIVATE KEY-----
```

That holds for the post-quantum algorithms too. Go's standard library knows
the PKCS#8 encoding of RSA, ECDSA and Ed25519 only; every other algorithm
package registers a codec of its own with the `dnssec-algorithms/pkcs8`
registry, keyed by algorithm OID, and tdns falls through to it. The codec
ships with the algorithm, so a binary that can sign with an algorithm can also
store its keys. What goes inside the PEM is the codec's choice. For ML-DSA it
is RFC 9881's seed form, which OpenSSL 3.5 and later read; tdns reads all
three RFC 9881 forms, and the older layout its earlier releases wrote. For the
other PQ algorithms the layout is the codec's own, so do not expect another
tool's PKCS#8 reader to accept those keys. See
[Post-Quantum DNSSEC](pq-dnssec.md) for which binary links which algorithm.

The public half is *not* PEM. A `.key` file holds the record in zone-file
presentation format, per the BIND convention:

```
pq.example.	3600	IN	DNSKEY	257 3 15 aIufB25wu/A9nLOZOm7ZlAxkdQyeCqAQcH7wMCg8DVo=
```

TSIG has neither: the secret is base64, and it lives in the manifest.

**On the way out**, `export` and `bulk-export` take `--format pem|bind`. `pem`,
the default, writes the stored PEM unchanged. `bind` writes bind9's own
`Private-key-format: v1.3`, the format `dnssec-keygen` writes and bind reads:

```
Private-key-format: v1.3
Algorithm: 15 (ED25519)
PrivateKey: LrIfCpsKYav5oA8R9AoMipYE990WHLd6tceF2w+p4pM=
Activate: 20260806085839
```

- **Timing tags** come from the keystore's own timestamps: `Publish` from
  `published_at`, `Activate` from `active_at`, `Inactive` from `retired_at`. A
  tag appears only if the keystore recorded that time; nothing is invented.
  Only `dnssec bulk-export` has the timestamps to hand. A single-key `export`
  and every SIG(0) key get the key material alone.
- **The daemon does the conversion**, not the CLI. Serializing a PQ key needs
  the algorithm's implementation, and `tdns-cli` links none beyond the ones
  every binary has. An algorithm the daemon cannot render — not linked, or
  unable to marshal its private key — is refused with an error naming it, not
  written as an empty `.private`. So is a stored key whose type does not match
  the algorithm in its public RR.
- **`bulk-export --format bind` also writes a `.state` file** beside each
  DNSSEC key, so the directory is a complete bind key directory and
  `bulk-convert` can read each key's state back. bind tracks four records per
  key where tdns has one state, so the file is chosen to map back to the state
  it came from, not to reproduce what bind would have written. One state does
  not survive the round trip: `standby` has no bind equivalent, is written as
  `published`, and comes back as `published`. A `removed` key with no retired
  timestamp is refused, because its `.state` file would read back as
  `created`.
- **Re-exporting in bind format is less forgiving.** The `.private` and
  `.state` files now carry state and timestamps, so a key that has moved
  since the last export — or was exported there before in the other format —
  no longer matches the file already on disk, and the export stops rather than
  overwrite it. Export into a fresh directory, or move the old files aside.
- **TSIG has no `--format`.** A TSIG secret is not a private key and has no
  file to format.

`--format jwk` writes each private key as a JSON Web Key after
draft-schlyter-dnsop-dnssec-jwk, in `K<name>+<alg>+<keyid>.jwk` in place of
the `.private` file:

```json
{
  "kid": "Gdxx70GZ3hlwc4KUPbGUspKQ303dplPhuU7SslPV1ng",
  "kty": "OKP",
  "crv": "Ed25519",
  "x": "aIufB25wu_A9nLOZOm7ZlAxkdQyeCqAQcH7wMCg8DVo",
  "d": "LrIfCpsKYav5oA8R9AoMipYE990WHLd6tceF2w-p4pM",
  "dnskey": {
    "name": "pq.example.",
    "flags": 257,
    "protocol": 3,
    "algorithm": 15,
    "keytag": 37134
  }
}
```

- **Key material** uses the JWK key types: `RSA` (all CRT members), `EC`
  (P-256, P-384), `OKP` (Ed25519, Ed448) and `AKP` (ML-DSA-44, -65, -87).
  `kid` is the RFC 7638 thumbprint and `keytag` is always written; `alg`
  appears only on `AKP` keys, which need it. The DNSSEC algorithm comes from
  `algorithm`, since `RSA` alone cannot tell RSASHA256 from RSASHA512.
- **DNSSEC keys carry `"dnskey"`, SIG(0) keys `"sig0key"`**, never the other
  way round. A SIG(0) KEY has flags 256, and in `"dnskey"` it would import
  into any DNSSEC signer as a ZSK; a consumer that does not know `"sig0key"`
  finds no `"dnskey"` and rejects the key. `"sig0key"` is tdns's proposal and
  not (yet) in the draft. Which one is written follows the store the key is
  in; a row whose RR type does not match its store is refused.
- **ML-DSA exports the 32-byte seed** as `"priv"`. A key stored by a tdns
  release before the seed form, or imported in the expanded-only form, has no
  seed, and the seed cannot be recovered from the expanded key: export
  refuses it with a message that says so. Such a key still exports as `pem`
  or `bind`; to get a JWK, replace it with a new key through a rollover
  (keys generated now keep their seed).
- **ML-DSA-65 and ML-DSA-87 use algorithms 200 and 201**, the
  dnssec-algorithms registry's numbers, not IANA's. The JWK is written, but
  it only interoperates with peers that use the same numbers, so each such
  key gets a `WARNING` line on stderr; the export still succeeds.
- **Algorithms with no JWK form** are refused: DSA, the GOST algorithms and
  SM2SM3 (draft section 2.5), and the post-quantum families tdns registers
  beyond ML-DSA (SLH-DSA, Falcon, MAYO, SNOVA, SQIsign, QR-UOV, CROSS), for
  which no JOSE key type is defined. Export those as `pem` or `bind`.
- **`bulk-export --format jwk` fails the run** on a key it cannot write.
  `--skip-unsupported` leaves such keys out instead. It is loud about it: one
  `WARNING` line per key on stderr, naming zone, keyid, algorithm and reason,
  and a closing `WARNING: N key(s) NOT written by this run` line, also when
  no key was written at all. Files already in the export directory from an
  earlier export (a PEM or BIND file of the same key, say) are left as they
  are: the line speaks for this run, not for the directory. The exit status
  stays 0, since the skip was asked for. It
  is refused with any other format. A key whose private and
  public halves do not match is a broken row, not an unsupported one, and
  fails the run either way.
- **Every JWK is checked before it is written**: it is parsed back with the
  draft's import rules, including the check that the private key matches the
  public one, and must rebuild the stored DNSKEY or KEY and the stored private
  key.
- **Key state and timing are not in the JWK** (the draft carries none); in a
  bulk export they stay in the manifest, which names the file as `jwk_file`.
- **A JWK file is a cleartext private key**, mode 0600 like a `.private`
  file. The draft recommends JWE for private keys in transit; tdns does not
  encrypt exports (yet).

The manifest is written either way, but a `--format bind` directory is not one
`bulk-import` or pre-load will take as it is. Run `bulk-convert` on it first.
A `--format jwk` directory is: `bulk-import` and pre-load read each
`jwk_file`, as described below.

**On the way in** there are three paths, and they differ, deliberately:

- **`keystore <class> import`** (or `add`; one key) takes `--file` pointing at
  either half and reads both. The private half may be PKCS#8 PEM — a
  `PRIVATE KEY` block, nothing else — or bind's `Private-key-format` v1.2 or
  v1.3, converted to PEM on the way in. That is how you bring in a single key
  from `dnssec-keygen` or another tool. PKCS#1 (`RSA PRIVATE KEY`), SEC1
  (`EC PRIVATE KEY`) and encrypted PKCS#8 (`ENCRYPTED PRIVATE KEY`) are
  refused with an error naming the PEM block type; `openssl pkey` rewrites any
  of them as plain PKCS#8.
- **`bulk-import`** and pre-load accept PEM (and JWK files, below) only, and
  refuse anything else with
  a message pointing at `bulk-convert` for a directory of BIND-format keys, or
  the single-key `import` for one key. They store the blob verbatim,
  so accepting a BIND-format key would mean writing a non-PEM value into the
  PEM column — a mistake that would surface only later, as an unsignable zone.
- **`bulk-convert`** turns a directory of bind9 or Cascade key files into PEM
  plus a manifest, which the other two then read. See
  [converting keys from other signers](#converting-keys-from-other-signers).
- **JWK files** come in through the first two: `import` (or `add`) takes a
  `--file` ending in `.jwk`, and `bulk-import` and pre-load read the
  manifest's `jwk_file` entries. Either way the JWK goes to the daemon
  unparsed, and the daemon:
  - refuses a JWK of the other kind, naming the mismatch: `"sig0key"` into
    the DNSSEC keystore, or `"dnskey"` into the SIG(0) keystore. One with
    both parameters, or neither, is refused too;
  - refuses an algorithm it does not link: unlike a PEM key, a JWK has to be
    rebuilt as PKCS#8, and its private key checked, before it can be stored;
  - applies the draft's five import rules, the private/public check among
    them; any failure rejects the key, and in a bulk import the whole batch;
  - refuses a public-only JWK, since the keystore holds private keys;
  - refuses a JWK Set (`{"keys":[...]}`, a top-level `keys` array) with a
    message saying so: import takes one key per file, and bulk-import one
    `jwk_file` per key. A `keys` member that is not an array (`null`, say)
    is an unknown member of a single key and is ignored;
  - stores the key as PKCS#8 PEM (RFC 9881 seed form for ML-DSA, so the seed
    survives and the key can be exported as JWK again) plus the DNSKEY or KEY
    rebuilt from the JWK.

  The `.key` file beside a `.jwk` (or the manifest's `public_file`), when
  there is one, must be the key the JWK holds; its text is stored, TTL and
  all, so an export and re-import leaves the row unchanged. Without one the
  rebuilt RR gets TTL 3600, as a generated key does. State and owner follow
  the other formats: a single-key import is stored in state `created` and the
  key's owner must be `--zone` (the daemon checks it, since only the daemon
  reads the JWK), and a key already stored follows the `--force` rule under
  [creating](#creating); a bulk import takes state and timing from the manifest,
  with the same `imported`/`unchanged`/`conflict`/`replaced` outcomes. A
  manifest entry naming both `private_file` and `jwk_file` is refused.

`import` of a PEM or bind key and `bulk-convert` parse the private key, and
they do it in `tdns-cli`, which links only the algorithms every tdns binary has: the
classical ones, ED448 and ML-DSA-44. A key in any other PQ algorithm cannot go
through either. It has to arrive as PEM in an export directory, through
`bulk-import` or pre-load: those never parse the private key, which is what
lets them carry an algorithm the CLI does not know.

### Converting keys from other signers

`bulk-convert` builds an export directory out of key files another signer
wrote, so a zone can move to tdns with the keys it already has — and the DS at
the parent stays correct. It runs entirely in `tdns-cli`: no daemon, no API, no
keystore. That is the point: the directory is built and committed before the
server that will pre-load it exists.

Both sources are converted in two phases. Every key is read, parsed and
checked before anything is written, so one bad key refuses the whole run
rather than leaving a half-converted directory. Every private key is also
proved to belong to its public half, by signing with one and verifying with
the other.

#### From bind9

```
tdns-cli auth keystore dnssec bulk-convert --dir /etc/tdns/keys/dnssec
tdns-cli auth keystore sig0   bulk-convert --dir /etc/tdns/keys/sig0 --state active
```

For DNSSEC this is `--from bind`, the default. For SIG(0) it is the only source,
and `sig0 bulk-convert` has no `--from` flag at all.

`--dir` is converted **in place**. Each bind-format `.private` is rewritten as
PKCS#8 PEM, and the original is kept beside it as `.private.orig` unless you
pass `--no-backup`. That copy is still a private key; mind where it ends up.
The `.key` files are left alone, since they already hold the public RR in
exactly the form tdns exports. Then the manifest is written.

**State is never guessed.**

- A DNSSEC key takes its state from bind's `.state` file (bind 9.16 and later,
  `dnssec-policy` zones), mapped onto tdns's states, along with that file's
  timestamps.
- A DNSSEC key with no `.state` file takes the state you give with `--state`,
  and its timestamps from the `.private` file's timing tags.
- A SIG(0) key always needs `--state`: SIG(0) keys carry no KASP state, so a
  `.state` file beside one is ignored.
- With no state to be had, the key is refused. Guessing wrong is how a retired
  key gets published again.

**Re-running is safe.** A key that is already PEM and in the manifest is left
alone, and the manifest merges rather than replaces, so a directory can be
built up over several runs. A key that is PEM but missing from the manifest —
what an interrupted run leaves behind — is refused, not skipped. A directory
may hold DNSSEC and SIG(0) keys together; each run converts its own class and
skips the other.

This is also the way back from `bulk-export --format bind`. Every DNSSEC key
comes back in the state it left in, `standby` excepted. SIG(0) keys get no
`.state` file, so they all come back in whatever `--state` says.

#### From Cascade

```
tdns-cli auth keystore dnssec bulk-convert --from cascade \
    --state-file cascade-keys/example.state \
    --dest /etc/tdns/keys/dnssec
```

DNSSEC only, for zones signed by NLnet Labs' Cascade. Cascade leaves key
management to `dnst keyset`, which keeps one JSON state file per zone,
`<zone>.state` in Cascade's keys-dir, and a bind-format key pair for each
file-backed key.

- `--state-file` names one zone's state file. Repeat it to move several zones
  in one run.
- `--dest` is the export directory to write. Cascade's files are only ever
  read, so `--dest` cannot be a directory the run reads from. An existing
  export directory is merged into, as with `bulk-export`.
- `--keys-dir` says where the key files are, if not beside the state file.
  The state file names each key by its absolute path on the Cascade host, and
  only the file name is used, so a copy of the directory works as well as the
  original.

The state file decides each key's tdns state. A key that signs becomes
`active`; one that is published but not signing becomes `published`,
`standby` or `retired`, by where it is in its roll. A key not yet published
becomes `ds-published` if its DS is already at the parent, and is otherwise
not converted; nor is one that is already gone. A retired key is given the
time of conversion as its `retired_at`, since Cascade records none. The full
table is in the design document linked below.

Then the result is checked against what Cascade actually serves, and the run
is refused unless it matches. The keys tdns would publish must be exactly the
DNSKEY RRset in the state file. With no roll in progress, the active KSKs and
CSKs, together with any other signer's keys at the parent, must also be
exactly the keys Cascade has at the parent and in its DS set.

Also refused, unless you say otherwise:

- **A key roll in progress.** Wait for it to finish, or pass
  `--allow-roll-in-progress`. tdns does not continue Cascade's roll: the zone
  lands in states tdns keeps, and the DS check above is skipped.
- **Another signer's key in the DNSKEY RRset.** tdns-auth and tdns-signer
  publish only their own keys and would drop it. `--multi-signer` says the
  target is tdns-mpsigner, which takes such keys from its incoming zone.

A key held in an HSM (a `kmip://` reference) refuses the run outright: only
file-backed keys can be converted.

Configure pre-load before the zone's **first** start under tdns. A start
without it mints new keys, and pre-loading afterwards adds Cascade's keys
beside them rather than in their place. For the whole move — freezing
Cascade's rolls, matching the tdns policy to the keys, checking before the
cutover — see
[Moving a zone from Cascade to tdns](../docs/2026-09-16-cascade-key-migration.md#6-migration-procedure-and-risks).

### Pre-loading at startup

Having the key material in a directory is only half the problem. A signed zone
that comes up against an empty keystore mints its own keys, and by then it has
already published a DNSKEY set no parent's DS matches. Importing afterwards
means racing the signer and cleaning up after it.

```yaml
keystore:
   preload:
      dnssec:  /etc/tdns/keys/dnssec
      sig0:    /etc/tdns/keys/sig0
      tsig:    /etc/tdns/keys/tsig
```

Each directory is loaded at startup **before zones are parsed**, so a signed
zone finds its keys already present and adopts them. Correct by construction
rather than by winning a race.

Setting a directory is the whole switch — there is no separate enable flag, so
"enabled, but no directory" cannot be expressed. Classes left unset are not
touched.

TSIG keys are always restored as `origin=api`, whatever the manifest records.
A restored key is not owned by this host's config file, and the startup config
sync deletes `origin=config` rows that the local `keys.tsig:` does not declare —
so restoring one under its exported origin would delete it moments later. The
config file stays authoritative: if it declares the key, the sync reconciles
against it as usual.

If a class directory is configured on an app that has no keystore at all —
`tdns-imr`, or any daemon sharing a config file via `include:` — pre-load logs a
warning and carries on rather than refusing to start.

Pre-load is create-if-absent, exactly like `bulk-import` without `--force`.
On each boot you get one summary line per class:

```
[INFO/config] keystore pre-load complete class=dnssec dir=/etc/tdns/keys/dnssec \
              imported=6 unchanged=0 conflicts=0 replaced=0
```

and a WARN naming each key whose on-disk copy differs from the keystore's —
those are skipped, the keystore wins.

Some failures abort startup rather than warn: a configured directory that does
not exist, a manifest that cannot be read, a manifest that disagrees with its
own key files. A pre-load that half worked is the state this feature exists to
rule out. A directory readable beyond its owner gets a warning, not a refusal.

### overwrite-existing-keys

```yaml
keystore:
   preload:
      dnssec:  /etc/labconfig/master/tdns-auth/keys
      overwrite-existing-keys:  true
```

This inverts the conflict rule for every configured class: an on-disk key that
differs **replaces** the keystore's copy.

It exists for hosts that are rebuilt from a repository — a training lab master,
say, where the committed export *is* the source of truth and the keystore is
disposable. That case wants a build script with no manual reconcile step in the
middle, and without this it does not have one.

It is dangerous everywhere else, in a specific way. `bulk-import --force` is one
shot, aimed, at a moment you chose. This stays armed on **every restart**, so a
stale committed export can silently revert a key you rolled by hand months
later, during a restart that had nothing to do with keys and that nobody was
watching.

Two things make that survivable, and both are deliberate:

- every replacement is logged at WARN, naming the key and what changed;
- the setting itself is announced at WARN on **every** boot, before anything is
  touched — not only on the boots where it changes something — so the log always
  records which mode the host was in.

If you would rather not arm it, the alternative for a scripted build is to
delete the keystore file before first start. An empty keystore has nothing to
conflict with, so pre-load imports everything cleanly.

### Worked example: a host rebuilt from a repository

On a live server, once the keys exist:

```
tdns-cli auth keystore dnssec bulk-export --dest /etc/tdns/keys/dnssec --zones example.
tdns-cli auth keystore tsig   bulk-export --dest /etc/tdns/keys/tsig
```

Commit both directories alongside the zone files and the config, and point the
config at them:

```yaml
keystore:
   preload:
      dnssec:  /etc/tdns/keys/dnssec
      tsig:    /etc/tdns/keys/tsig
```

A rebuilt server now starts with the same keys it had before, which means every
DS record you committed next to them is still correct, and every TSIG-protected
transfer still authenticates. No manual step, and nothing to remember.

Re-export after anything that changes keys — a rollover, a new zone — and commit
the diff. The manifest is sorted and stable, so the diff shows exactly which
keys moved.

## See also

- [tdns-auth configuration](config-tdns-auth.md) — `db.file`, and declaring TSIG
  keys in the config file
- [Automatic DNSSEC Rollovers](key-rollover.md) — what moves DNSSEC keys between
  states
- [Post-Quantum DNSSEC](pq-dnssec.md) — which algorithms a given binary links,
  and what `keystore <class> algorithms` reports about each
- [Certificate Provisioning](cert-provisioning.md) — the *other* private-key
  store, for TLS. Unrelated to the keystore: `tdns-cli cert` keeps plain PEM
  files on disk
