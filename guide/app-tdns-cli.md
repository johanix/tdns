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

## tdns-cli-legacy

The previous tdns-cli, which knows one instance of each daemon, ships in the
same package as `tdns-cli-legacy` for a while. It reads the same CLI config
and has the same daemon commands, but no instances, no `config` and `client`
commands and no `--tcp`. It goes once nothing needs it.
