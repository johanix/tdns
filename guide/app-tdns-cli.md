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

To start from nothing, `tdns-cli config mwe --role auth` (or `agent`, or
`imr`) generates a Minimal Working Example of a daemon and adds its entry:
see [Generating a minimal working example](#generating-a-minimal-working-example)
below.

## Generating a minimal working example

`tdns-cli config mwe --role R [--name N] [--dir D] [--api-port P]
[--dns-port P]` writes a config for one daemon of role R (`auth`, `agent`
or `imr`) that passes `config check`, and adds its entry to the CLI
config, as `config add --name` adds it:

| Command | File | Entry |
|---|---|---|
| `config mwe --role auth` | `/etc/tdns/tdns-auth.yaml` | `auth` |
| `config mwe --role auth --name test` | `/etc/tdns/tdns-auth-test.yaml` | `test` |
| `config mwe --role imr --dir /var/tmp/lab` | `/var/tmp/lab/tdns-imr.yaml` | `imr` |

Everything the daemon config names is named after the file's stem
(`tdns-auth-test`): its certificate and key `D/certs/<stem>.crt` and
`.key`, its zone files in `D/zones/<stem>/`, its database `D/<stem>.db`
and its log `D/<stem>.log`. Two MWEs in one directory share no file, so
each daemon has its own certificate and pin. A database of the stem that
an earlier daemon left is kept, and the output says so: the daemon
starts with the zones and keys it holds.

Nothing is written unless all of these hold:

- the tool has a generator for the role (the scanner has none);
- the entry's name, `--name` or else the role, is valid and is not an
  entry's, a role's or a command's. A name that is taken, whether given
  with `--name` or the role's, is refused with the same command and a
  free `--name`, the role with a digit (`--name auth2`). An entry under
  the role's old name (`tdns-auth`) is to be renamed instead, and the
  refusal says how, with `--name auth` as without it. A name ending in
  `-access` or in `cli` is refused too: `tdns-auth-access.yaml` is the
  access file of `tdns-auth.yaml`, and a `*cli.yaml` is taken for a CLI
  config. That refusal, and that of a `--name` that is not valid, also
  offer the same command with a free `--name`;
- the daemon config does not exist yet: no MWE is written over a config,
  or beside it. The refusal offers a free `--name` for another daemon of
  the role, also when the run had `--name` (the same command run twice).
  Without `--name`, and when no entry names the file, it also offers the
  `config add` that adds its entry, when `config add` takes the file
  (tried first without writing), to run as root when you may read the
  CLI config but not write it; when it would not, as for a file that
  is not a daemon config or one whose API address an entry uses, it
  gives `config add`'s reason instead, and when an entry reaches the
  file's daemon already by its address, it names that entry. The
  `--name` offered beside `config add` is not the name `config add`
  gives the entry, so the two commands work in either order. A daemon
  config that is a symbolic link to nothing is said to be one, and no
  `config add` is offered for it;
- neither the daemon config nor its access file is the CLI config: a
  `--config D/tdns-auth.yaml` or `--config D/tdns-auth-access.yaml`
  that is not there yet would have the run write the daemon's file
  where the CLI config goes. The refusal offers a free `--name`;
- the ports are free: no daemon config that an entry of the CLI config
  names, and no `tdns-*.yaml` in the directory, uses them. A second MWE
  of a role takes other ports with `--api-port` and `--dns-port`. The
  defaults are 8989/5354 for auth, 8987/5356 for agent and 8080/5353 for
  imr. When you may not read the CLI config, the `tdns-*.yaml` in its
  directory and in `/etc/tdns` stand in for the configs its entries name,
  and the output says that the entries were not checked;
- an access file of the stem that is there already, left by another
  daemon, loads as the daemon loads it. It is then kept, and the output
  says which clients it lets in at once (with none, the `config update
  --cert` that enrols you). One that is a symbolic link to nothing is
  refused;
- no certificate or key of the daemon, zone file of the MWE, or client
  certificate or key of yours is a symbolic link to nothing: it would
  pass for no file, and the run fail on it after other files are
  written;
- the directory `D`, those of the daemon's certificate and zone files,
  and that of your client certificate when it is still to be made, can
  be made and written: a `HOME` you cannot write in, or a directory on
  the way that is a symbolic link to nothing, is refused here, before
  any file is written;
- `config add` could add the entry, as far as running it as root does
  not change that: the CLI config's directory exists (its lock file goes
  beside it), the CLI config is not a symbolic link to nothing, and the
  entry goes into the file that holds the effective `apiservers:` list.
  That is the CLI config, or the `include:` file or `cli.localconfig`
  that holds the list, which the entry then goes into (as `config add
  --file` adds it). The check adds the entry there without writing and
  loads the CLI config as the CLI does. A list written inline (flow
  style, `apiservers: []`), which `config add` does not edit, is refused.

A refusal prints the command that passes these checks, and every other
check of the run, so that it works as printed: with `--name` for a free
name, and with `--api-port` and `--dns-port` when the ports it would
take are in use, as they are for a second daemon of a role. A free name
is one whose files are free too: no entry names its config (also through
a symbolic link, to the file or a directory above it, whether what it
points at is there yet or not, and in other letter case on a file system
that ignores case, as macOS does by default), neither its config nor its
access file is the CLI config, and no leftover of its stem (half a
certificate pair, an access file that does not load, a link to nothing)
is in the way. Of the free names, one with no leftover of its stem at
all is offered first, and one whose kept access file lets clients in
never is. It names the same CLI config as the run, with `--config` when
one was given, and `--dir` as typed. What no other name or port would
change, such as a client certificate that is not usable, a `--dir` that
cannot be made or a list written inline, is refused first, with no
command. When no free name is found, a refused name gets no command
either, and when no name would change that (the directory `D/certs`, or
`D/zones` for auth, cannot be made), the refusal says why.

The daemon's access file (`D/<stem>-access.yaml`) is written too, with
your client entry commented out: network access is arranged, but stays
off until you enrol. The entry is named `operator` and has the pin of
your client certificate, which is made if you have none (named as
`config add` names you, `user-host`):

```yaml
clients:
#   - name:  operator
#     pin:   <SPKI pin of your client certificate>
#     role:  read-write
```

The daemon does not run yet, so the entry has `config-file:` only. The
command ends with the next steps: start the daemon (its binary with
`--config <file>`), then `tdns-cli config update <name> --cert`, which
enrols your certificate and gives the entry the daemon's address and pins,
then `tdns-cli <name> config check`.

As a user who cannot write the CLI config, `config mwe --dir` still
generates the files in a directory of your own. The entry is then not
added, and the command prints the `config add --name` command that adds
it, to run as root, with `--file` when the list is in another file than
the CLI config. When another edit of the CLI config holds its lock
and the wait for it ends (Ctrl-C), the files stay too, and the same
command is printed, to retry once that edit is done. When the add fails
for another reason, the output gives `config add`'s reason and the same
command, to run once that is fixed; it says to run it as root only when
the reason is a permission root has and the run lacks.

The daemon config names, in its first lines, the command that generated
it and the `config check` of its entry, each with `--config` when the
run read another CLI config than the default. A relative `--config` or
`--dir` is written there as an absolute path, and so is a relative
`--config` in the access file's `config update` (which has no `--dir`),
so that the commands run from any directory. The commands printed on
the terminal keep `--config` and `--dir` as you typed them. A path that
YAML would misread written plain (a `--dir` with `: ` or ` #` in it) is
quoted in the daemon config.

`tdns-cli <entry> config mwe`, under a daemon's own command word, is the
older form. It writes `tdns-<role>.yaml` in `--dir` (or `<file>.mwe` beside
an existing one, which then shares that config's certificate, zones,
database and log) and adds no entry. A relative `--dir`, or an empty
one (the current directory), is written into its files as absolute
paths too, and so is a relative `config-file:` of an imr instance's
entry (`imr2 config mwe`), which names its file. A `.mwe` left by an
earlier run is replaced, and kept when the run fails. Under an
instance's command word (`signer`, an instance of auth) it is not run:
it names the command word of the instance's role instead (`tdns-cli
auth config mwe`, with `--config` when the run had one and `--dir` as
typed when given).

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
