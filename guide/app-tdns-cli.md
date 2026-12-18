# tdns-cli

The management CLI for the TDNS daemons. It talks to each daemon's
management API: as root on the daemon's host, over the daemon's local admin
socket; otherwise over TCP and TLS, where it verifies the daemon by the pins
of its certificate and presents your client certificate.

## Which daemon a command talks to

The first command word names the daemon, by its entry in the CLI config
(`/etc/tdns/tdns-cli.yaml`, or the file `--config` names):

- "**tdns-cli auth ...**": tdns-auth.

- "**tdns-cli agent ...**": tdns-agent.

- "**tdns-cli imr ...**": tdns-imr.

- "**tdns-cli scanner ...**": tdns-scanner, whose daemon is built from
  tdns-apps (`tdns-cli config add /etc/tdns/tdns-scanner.yaml`; see
  [the scanner](multi-instance-cli.md#the-scanner-tdns-scanner)).

- "**tdns-cli <instance> ...**": a further tdns-auth, tdns-agent or
  tdns-imr, under a command word of its own (`tdns-cli auth2 zone list`). A
  tdns-signer is one: an auth instance named `signer` (see
  [tdns-signer](app-tdns-signer.md)). See
  [Driving several instances of one daemon](multi-instance-cli.md).

`--tcp` uses TCP even where the local admin socket could be used.

## The CLI config

You do not have to write it by hand. As root on the daemon's host, `tdns-cli
config add /etc/tdns/tdns-auth.yaml` adds the entry for a daemon from the
daemon's own config file, and enrols your client certificate with it.
`config update` changes an entry (`--cert`, `--repin`, `--rename`), `config
check` checks every entry and prints the fix for each one it cannot use, and
`config list` lists them. `client init` makes your own client certificate;
`config add` makes one if you have none. See
[Driving several instances of one daemon](multi-instance-cli.md) for all of
it, also with one daemon of each type.

To start from nothing, `tdns-cli config mwe --role auth --command
/usr/local/libexec/tdns-auth` (or `agent`, or `imr`, each with the path of
its own program) generates a Minimal Working Example of a daemon and adds its entry:
see [Generating a minimal working example](#generating-a-minimal-working-example)
below.

## Generating a minimal working example

`tdns-cli config mwe --role R --command B [--dir D] [--api-port P] [--dns-port P]`
writes a config for one daemon of role R (`auth`, `agent` or `imr`) that
passes `config check` and starts, and adds its entry to the CLI config.
The file is `D/tdns-<role>.yaml`, and the entry is named after the role:

| Command | File | Entry |
|---|---|---|
| `config mwe --role auth --command /usr/local/libexec/tdns-auth` | `/etc/tdns/tdns-auth.yaml` | `auth` |
| `config mwe --role imr --command /usr/local/bin/tdns-imr --dir /var/tmp/lab` | `/var/tmp/lab/tdns-imr.yaml` | `imr` |

`--command` is required: the absolute path of the program B that runs the
daemon. Nothing is guessed for it. The daemon config gets it as
`service.binary` (in tdns-imr's config, alone in its `service:` block),
and the entry gets it as `command:`, which `daemon start` runs.

Everything the daemon config names is named after the file's stem
(`tdns-auth`): its certificate and key `D/certs/<stem>.crt` and `.key`,
its zone files in `D/zones/<stem>/`, its database `D/<stem>.db` and its
log `D/<stem>.log`. The MWEs of two roles in one directory share no file,
so each daemon has its own certificate and pin.

Nothing is written unless all of these hold:

- the tool has a generator for the role (the scanner has none);
- `--command` is given, and is an absolute path to an executable file;
- the CLI config has no entry named after the role: `config mwe` makes a
  role's first daemon, and never picks another name;
- the daemon config does not exist yet: no MWE is written over a config;
- the ports are free: no daemon config that an entry of the CLI config
  names, and no `tdns-*.yaml` in the directory, uses them. The defaults
  are 8989/5354 for auth, 8987/5356 for agent and 8080/5353 for imr;
  `--api-port` and `--dns-port` choose others. A daemon config, or a
  directory, that you may not read is not checked: a Note names it, as
  it names an include: file that is missing. A daemon config that does
  not decode, or an include: of it that does not, is refused.

The entry is complete, although the daemon does not run yet:

```yaml
apiservers:
   - name:              auth
     role:              auth
     baseurl:           https://127.0.0.1:8989/api/v1
     pins:              [ "<SPKI pin of the daemon's certificate>" ]
     config-file:       /etc/tdns/tdns-auth.yaml
     command:           /usr/local/libexec/tdns-auth
```

The pin is read from the certificate the MWE made for the daemon, and
`command:` is `--command`, the program `daemon start` runs: `config add`
takes it from the config's `service.binary`.

The daemon's access file (`D/<stem>-access.yaml`) is written too, with
your client entry commented out: network access is arranged, but stays
off until you enrol. The entry is named `operator` and has the pin of
your client certificate, which is made if you have none:

```yaml
clients:
#   - name:  operator
#     pin:   <SPKI pin of your client certificate>
#     role:  read-write
```

The command ends with the next steps: start the daemon (`--command`'s
program with `--config <file>`), then `tdns-cli config update <role> --cert`, which
enrols your certificate with the daemon, then `tdns-cli <role> config
check`.

As a user who cannot write the CLI config, `config mwe --dir` still
generates the files in a directory of your own. The entry is then not
added, and the command prints the `config add --name` command that adds
it, to run as root.

There is no `config mwe` under a daemon's own command word
(`tdns-cli auth config mwe`): it made a daemon config without an entry,
and is gone (2026-12-17). `config mwe --role R` replaces it.

## Commands for a daemon

Under `auth`, and the parts that apply under `agent`:

- "**zone**": generate NSEC chain, sign zone, freeze|thaw, reload, and
  runtime add|modify|delete of dynamic zones, etc. `zone update create`
  composes a DNS UPDATE message interactively before signing and sending it.

- "**ddns**": various commands to send DNS UPDATE messages.

- "**keystore**": commands to manage the [keystore](keystore.md) (i.e. the
  repository of private/public key pairs used to SIG(0) sign UPDATE
  messages, DNSSEC sign a zone, etc., plus the shared-secret TSIG
  keys used to authenticate zone transfers and NOTIFY). The commands
  include listing, adding and deleting both key pairs and TSIG keys.

- "**truststore**": commands to manage the truststore (i.e. the
  repository of public keys for child zones, used to validate SIG(0)
  signed DNS UPDATE messages, DNSSEC signed CSYNC and CDS RRsets, etc. The
  commands include support for managing the **trust state** of each key
  (as opposed to whether the key is *known* or *validated*).

- "**config**": reload the configuration, the zones or the
  TSIG keys, show the daemon's status, and `transport-signal`: print the
  `_dns` SVCB records tdns-auth synthesizes from `service.transport`, in
  zone-file format, to provision in the zone instead, and
  `transport-signal --release <name>`: hand the name's records over once
  they are in the zone (see
  [the transport signal](config-tdns-auth.md#the-transport-signal-servicetransport)).

- "**notify**": commands to issue various types of generalized
  NOTIFY messages.

- "**client**": who may use the daemon's management API over the network.
  The daemon changes its access file when asked (`add`, `list`, `disable`,
  `enable`, `set-role`); see
  [Network clients and roles](config-tdns-auth.md#network-clients-and-roles-the-access-file).

## Commands that need no daemon

- "**tdns-cli cert**": a minimal internal PKI for XoT and TLS provisioning
  (see [certificate provisioning](cert-provisioning.md)).

- "**tdns-cli util**": base32 conversion and record generation.

`tdns-cli show-cmds` lists the whole command tree, one line per command, and
every command takes `-h`, which describes the binary you run. The
[CLI reference](../reference/cli/) is generated from that help
(`make -C cmdv2/cli docs`) and can lag behind it.

## tdns-oldcli

The previous tdns-cli, which knows one instance of each daemon, ships in the
same package as `tdns-oldcli` for a while. It reads the same CLI config
and has the same daemon commands, but no instances, no `config` and `client`
commands and no `--tcp`. It goes once nothing needs it.
