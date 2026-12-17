# Driving several instances of one daemon

One host can usefully run more than one instance of the same tdns daemon —
two `tdns-auth` processes serving different sets of zones, each with its own
config file, database, listen addresses and management API.

**`tdns-cli`** makes each instance a command word of its own:

```bash
tdns-cli auth    zone list      # the first tdns-auth
tdns-cli sectdns zone list      # a second tdns-auth
```

The other way to reach a second daemon is a second CLI config, named on
every invocation:

```bash
tdns-cli --config /etc/tdns-second/tdns-cli.yaml auth zone list
```

That works, but the flag is easy to forget, and forgetting it is silent: the
command runs against the *other* server and reports success. A command word
cannot be left out that way.

Everything else is the same tool. An instance's command tree is its role's:
`tdns-cli sectdns ...` has the commands of `tdns-cli auth ...`, with the few
exceptions listed below.

## Configuration

`tdns-cli` reads one CLI config, `/etc/tdns/tdns-cli.yaml` (`--config` names
another). Its `apiservers:` list names every daemon the CLI addresses, extra
instances included, so one file describes the whole host. A host with one
daemon of each type has the same file, built the same way, with no
instances in it.

A command for a daemon (`tdns-cli auth ...`) talks to it through its
entry: no entry, no communication. With no entry, every command that talks
to the daemon is refused, with the `config add` that makes the entry (for
an entry with an old name, the `config update --rename`). That includes
`daemon start`, `stop` and `restart`, before they start or stop anything,
and the `client` commands, before they reach the daemon. The explicit way
to a daemon the CLI config has no entry for is `--daemon-config <file>`,
which the `client` commands and `config reload` take. `<daemon> config
check` with no entry checks the role's default config file: it reads the
file and does not talk to the daemon.

### Adding a daemon: `config add`

You do not have to write the `apiservers:` entries by hand. Point `tdns-cli`
at the daemon's own config file, as root on the daemon's host, and it builds
one entry for that daemon:

```bash
tdns-cli config add /etc/tdns/tdns-auth.yaml                # the first tdns-auth
tdns-cli config add --name auth2 /etc/tdns/tdns-auth2.yaml  # a second one
```

For each file it:

- reads the `apiserver:` block (`addresses`, `socket` and `access-file`)
  and builds the base URL, always https; a wildcard listen address such as
  `0.0.0.0` becomes `127.0.0.1`, since that is where the CLI connects;
- works out which daemon it is for: `service.name` (`TDNS-AUTH`, `TDNS-AGENT`,
  `TDNS-SCANNER`), or, for `tdns-imr`, an `imrengine:` block with no
  `service.name` (its `service:` block, if any, holds only `binary:`), or
  failing both the file name. If it cannot tell it asks
  for `--role auth|agent|imr|scanner` rather than guessing. A `tdns-mp`
  daemon is refused (`service.name` decides over the file name here too);
- names the entry. **An entry's name is the command word that reaches
  it.** `--name` gives it. Without `--name`, `config add` asks for it at a
  terminal, with the type's name, `auth`, `agent` or `imr`, as the default
  while no entry has it (`tdns-cli auth ...`); it never makes a name up.
  Without a terminal (a script) it refuses, and prints the command with
  `--name`. A further `auth`, `agent` or `imr` daemon is an instance,
  `--name auth2`, reached as `tdns-cli auth2 ...`. A name that is a role,
  an existing entry, or an existing command is refused. The scanner has
  one entry, named `scanner`, and is not asked about; a second scanner is
  refused: the scanner has no instances (below). Every entry gets its
  `role:`;
- asks the daemon over its local admin socket whether it is running.

**A running daemon** takes TLS clients once its **access file** is there:
`<config dir>/<config name>-access.yaml`, or what `apiserver.access-file`
says. The daemon never creates it, and neither does tdns-cli; without it
`config add` stops before it does anything, naming the file:

```
Error: access file /etc/tdns/tdns-auth-access.yaml is missing, so
tdns-auth takes no TLS clients. Create it (empty is fine):
   touch /etc/tdns/tdns-auth-access.yaml
then run this again:
   tdns-cli config add /etc/tdns/tdns-auth.yaml
```

No reload is needed: the daemon reads the file when asked. Then the daemon
gets an entry that uses your client certificate:

1. your certificate is made if you have none, as `tdns-cli client init`
   does;
2. the daemon adds its pin to its access file, as `--client-name` (default
   `operator`), read-write. If the access file has that name with another
   pin, nothing is written, and the refusal gives both ways out: delete
   that entry from the access file, or add yours under another
   `--client-name`;
3. one request over TCP, with the certificate and the pins of the
   certificate the daemon serves, checks that it works;
4. only then is the entry written:

```yaml
   - name:        auth
     role:        auth
     baseurl:     https://127.0.0.1:8989/api/v1
     pins:        [ "<the SPKI pin of the daemon's certificate>" ]
     config-file: /etc/tdns/tdns-auth.yaml
     command:     /usr/local/libexec/tdns-auth
```

`command:` is the program `daemon start` runs for the entry, written out:
every local entry has one. No default path stands in for a missing
`command:`; `config check` calls such an entry incomplete.

`config add` takes `command:` from the daemon config's `service.binary`,
the absolute path of the program that runs it (`include:` files count):

```yaml
service:
   name:    TDNS-AUTH
   binary:  /usr/local/libexec/tdns-auth
```

- `service.binary`, and no `--command`: `command:` is `service.binary`.
- `service.binary` and `--command`: `--command` is written when its
  program opens the same file (as the system follows the path, symlinks
  and `..` included), so that it can carry arguments. Another program is
  refused, naming both; nothing is written.
- No `service.binary`, and no `--command`: refused, nothing written.
  The refusal prints the lines to add to the daemon config, and the same
  `config add` with `--command <path to the binary>`.
- No `service.binary`, and `--command`: the entry is written with
  `--command`, and `config add` prints the lines to add to the daemon
  config, with that program. It never edits the daemon config itself.

Either way the program must be the absolute path of an executable file,
as `daemon start` checks it, or nothing is written: a bare name would be
looked for in `$PATH`, wherever `daemon start` runs. A `service.binary`
that is not an absolute path is refused too. The daemon itself checks
`service.binary` at start: it logs a warning when it is not the program
running (or not an absolute path), and a note when it is not set. It
never refuses to start over it.

If the daemon refuses, or the request over TCP fails, nothing is written and
the output says why, with the command to run again. A pin the daemon added
before a failure stays (`client list` shows it); the next run reuses it.

**A stopped daemon** gets the same complete entry. Its pin is read from
its certificate file: `apiserver.certfile`, or the default pair
(`<config dir>/certs/<config name>-api.crt`) that a daemon with none
writes at its first start. Your client certificate is not enrolled yet:
the output names the command that enrols it once the daemon is up, and the
`touch` for its access file if that is missing:

```bash
tdns-cli config update auth --cert
```

A daemon that has never started, and names no `apiserver.certfile`, has no
certificate yet: `config add` refuses it and writes nothing. Start the
daemon, then run `config add` again. `config add` never makes the daemon's
API certificate.

A daemon with a socket and no TCP address gets an entry with no `baseurl:`
and no `pins:`, running or not: root reaches it through `config-file:`.

`config add` needs the daemon's local admin socket. A daemon config with
`socket: none`, or a socket it cannot open (not root), is refused.

**An entry for the daemon already there** (the same `config-file:`, or the
same address) is left alone, and the output names the `config update` that
would change it: `--cert` for an entry with no pins or no address yet,
`--repin` for one with pins, and `--rename` for one with an old name. Two
daemons on one address, or one daemon config with two addresses, are
refused.

It creates `/etc/tdns/tdns-cli.yaml` (mode 0600) if it does not exist, so the
whole file can be built from the daemons' own configs. If it does exist, the
new entry is spliced into the existing `apiservers:` list in the style of the
entries already there; comments and everything else in the file are left
alone. `--dry-run` asks the daemon whether it runs, and shows the entry and
the steps it would take, without enrolling or writing anything.

Before it writes, it loads the file with the new entry the way the CLI
loads it, and refuses if the list would not be exactly the old one plus the
new entry. That happens when `apiservers:` is also defined in an `include:`
file or in `cli.localconfig`, which replaces the list in the main file;
`--file` names the file that holds the list. An `apiservers:` written inline
(`[ ... ]`) is not edited; the error prints the entry to add by hand. Two
adds at once take turns.

A second daemon of any of the three types becomes an instance: `auth`,
`agent` and `imr` all have instance trees. The scanner has none (below).

### The scanner: `tdns-scanner`

`tdns-cli` drives `tdns-scanner`, the scanner daemon, as it drives the
others. The daemon itself is built and installed from tdns-apps; its
commands are in `tdns-cli`: `scanner ping`, `scanner daemon ...`, `scanner
scan cds`, `scanner status`, `scanner results` and `scanner delete`. It is
added the same way, as root on its host:

```bash
tdns-cli config add /etc/tdns/tdns-scanner.yaml
```

`service.name: TDNS-SCANNER`, or failing that the file name, makes it the
entry `scanner` (`role: scanner`), reached as `tdns-cli scanner ...`. With
no `scanner` entry every scanner command that talks to the daemon is
refused, with that `config add`. An entry named `tdns-scanner`, the
program's name, as entries were named before, is an old name: `config
update tdns-scanner --rename scanner`. The scanner has no instances: with a
`scanner` entry, `config add` refuses a second scanner's config, and
`config update scanner --rename` refuses any name but `scanner`: no command
would reach the entry under another name. For the same reason the first
scanner's `config add` takes no `--name` but `scanner`.

The scanner has no `client` or `config` subtree: there is no `tdns-cli
scanner client ...`. Only `config add` and `config update scanner --cert`
put a client into its access file, and only your own client certificate.
Any other client goes into that file by hand, and so does enabling your
own certificate when the access file has it disabled: `config add` then
names the file and the `disabled: true` to take out.

### Changing an entry: `config update`

`config add` never changes an entry that is there. `config update` changes
one, named by its `name:`:

```bash
tdns-cli config update auth2 --cert         # enrol your certificate, take the pins
tdns-cli config update auth2 --repin        # after the daemon's certificate changed
tdns-cli config update tdns-auth --rename auth   # an old name
```

Given no entry, or none of the three flags, it lists your entries with the
command for each, so the first refusal is the only one:

```
Error: config update needs an entry and --cert, --repin or
--rename.
Your entries in /etc/tdns/tdns-cli.yaml:
   auth   pinned   tdns-cli config update auth --repin
   auth2  no pins  tdns-cli config update auth2 --cert
```

**`--cert`** enrols your client certificate with the daemon and takes its
address and pins: for an entry of the API key era, or a `config-file:`-only
entry once its daemon is up, or one whose certificate the daemon no longer
knows. It takes steps 1 to 3 of `config add` (your certificate, its pin added
by the daemon as `--client-name`, one request over TCP), then rewrites the
entry where it stands: the daemon's TCP address if the entry had none, and
the daemon's pins. It needs the daemon's access file, as `config add` does.

**`--repin`** takes the pins of the certificate the daemon serves now, for
example after its API certificate was renewed. One request over TCP with
the new pins and your certificate, and the entry's pins are replaced; the old
ones go. An entry that has the daemon's pins already is left as it is.
tdns-cli names this command when the daemon's certificate does not match.

**`--rename`** gives the entry a new name, which is its command word. An
entry with an old name (`tdns-auth`, `tdns-imr`, `tdns-agent`,
`tdns-scanner`: the program's name, which entries had before their name was
their command word) is not used at all until it is renamed to its role
(`auth`, `imr`, `agent`, `scanner`). It needs no daemon, and goes with
`--cert` or `--repin` as well. Another name makes the entry an instance,
so it is refused for a role with no instance trees: the `scanner` entry
keeps that name.

Every edit drops the entry's lines of the API key era (`apikey:`,
`authmethod:`, `tlsauth:`, `rootca:`). `--cert` and `--repin` run as root on
the daemon's host, with the daemon running: they ask it over its local admin
socket. The daemon is the entry's `config-file:`. An entry without one is
incomplete, and refused as such, unless `--daemon-config <file>` names its
daemon (the line is then written). The daemon is never guessed. An entry
incomplete for anything else, a local entry with no `command:` among them,
is refused by every edit before the daemon is asked, with what to add:
config update never writes a broken entry. If anything before the write
fails, the entry is left as it was. Every other line of the file, comments
included, stays as it is, and the file is checked to load with only that
entry changed before it is written. `--dry-run` asks the daemon what it
serves and shows the entry as it would become.

### Checking: `config check`

`tdns-cli config check` checks every entry without asking any daemon, and
gives the command that fixes each one that cannot be used:

```console
$ tdns-cli config check
CLI config /etc/tdns/tdns-cli.yaml: 1 problem.

tdns-auth: the old name of the auth entry; an entry's name is
now its command word. Rename it:
   tdns-cli config update tdns-auth --rename auth --cert
```

It fails on an old name, on plain `http://` (the management API is TLS only),
on an https entry without pins, on a local entry with no `config-file:`
(incomplete: remove it, then `config add` it again) or no `command:`
(incomplete: add its `command:` line, which it prints), and on
one whose `command:` names a program that does not exist or is not an
executable file. It notes lines of the API key era and two daemons with one
certificate. A complete local entry whose daemon is on this host gets a
warning when `daemon start` could not start it: its daemon config is not
there or does not load. That is a warning, not a problem: the entry can
be used for everything else. And it gets a note when its daemon config
has no `service.binary`, with the line to add:

```
Note: /etc/tdns/tdns-auth2.yaml (entry auth2) has no service.binary;
      add binary: /usr/local/libexec/tdns-auth under service:
```

and a warning, naming both, when its `service.binary` is another program
than the entry's `command:` (symlinks resolved), or is not an absolute
path. An entry with a TCP address is on this host when the address is.
One reached over the local socket is when its daemon config or its socket
is here: one CLI config may list the daemons of several hosts, so the
others get a note, not a warning. So does an entry whose config this
user may not read: run `config check` as root to judge it. A CLI config
that still sets `common.command` gets a note that the CLI ignores it.

`config check --name <entry>` checks that entry alone, and asks its
daemon too, as `config list --check` does: it gives the details behind
the entry's verdict in `config list`, and the command that fixes it. The
two use one check, so they always agree:

```console
$ tdns-cli config check --name tdns-kdc
tdns-kdc: FAILURE: the entry is incomplete: it has no config-file:; it
was not asked.

API:            https://127.0.0.1:8990/api/v1
Daemon config:  none
Pins:           0

Remove it from the CLI config, then add it again on the daemon's host:
   tdns-cli config add <daemon-config.yaml>
```

`config add` always writes `config-file:`, so an entry without one is
incomplete, whatever else it has: it fails, and no daemon config is
guessed for it.

A daemon that does not answer gets `connection refused` and, for an
entry a command tree reaches, the `daemon start` that starts it; one
whose certificate is not the pinned one gets the `--repin` that takes
its new pin. The exit status is non-zero when the entry fails.

### Listing: `config list`

```console
$ tdns-cli config list --check
CLI config /etc/tdns/tdns-cli.yaml: 4 entries, 1 failure.

NAME      KIND              VERDICT
auth      auth              ok
auth2     instance of auth  ok
imr       imr               ok
tdns-kdc  other             fail

Why an entry is not ok, and how to fix it:
   tdns-cli config check --name <entry>
```

The verdict on the whole config comes first, then one line per entry: its
name (the command word that reaches it, when one does), what kind of entry
it is, and its verdict. An entry of a role the tool does not drive is
`ignored`. When an entry is not ok, the list ends with the
`config check --name` that says why, and how to fix it. Without `--check`
the verdicts are `config check`'s, from the config alone; `--check` asks
every daemon as well, and exits non-zero if any entry fails.

With `--verbose` (`-v`), a second line under each entry shows the API it
talks to (its address, or the local socket) and its daemon config, or for
an entry that is not ok, its own `config check --name`:

```console
$ tdns-cli config list -v
...
auth      auth              ok
   https://127.0.0.1:8989/api/v1  /etc/tdns/tdns-auth.yaml
...
tdns-kdc  other             fail, for details:
   tdns-cli config check --name tdns-kdc
```

(This is the CLI's own config. `tdns-cli auth config check` is the other
`config`: it checks a *daemon's* config.)

### The file format

An extra instance is one more `apiservers:` entry, whose name is not its
role's:

```yaml
apiservers:
   - name:              auth
     role:              auth
     baseurl:           https://127.0.0.1:8989/api/v1
     pins:              [ "<the first server's certificate pin>" ]
     config-file:       /etc/tdns/tdns-auth.yaml

   - name:              sectdns
     role:              auth
     baseurl:           https://127.0.0.1:8990/api/v1
     pins:              [ "<the second server's certificate pin>" ]
     config-file:       /etc/tdns/sec-tdns-auth.yaml
```

| key | meaning |
|---|---|
| `name` | the command word **and** the API-client name. `name: sectdns` gives you `tdns-cli sectdns ...` |
| `role` | the daemon type: `auth`, `agent`, `imr` or `scanner`; for an instance, which command tree to build: `auth`, `agent` or `imr`. |
| `config-file` | the daemon's own config: root reaches its local admin socket through it, and `config check` reads it (see below) |
| `pins` | the SPKI pins of the daemon's API certificate, by which the CLI verifies it over TCP |
| `command` | the daemon's program, with any arguments: all that `daemon start` and `restart` run. Required in a local entry; `config add` writes it from the daemon config's `service.binary` (see "Starting a daemon") |

An entry named after its role (`auth`, `role: auth`, or no `role:`) is that
role's entry, reached through its built-in command tree. Any other name with
a `role:` is an extra instance. There is no compatibility with the names of
before (`tdns-auth`): `config check` fails on them and prints the rename.

There is no limit of two. Any number of entries may carry `role: auth`, each
getting its own command word, and likewise `role: agent` for a second
`tdns-agent` (see "Agent instances" below) and `role: imr` for a second
`tdns-imr` (see "imr instances").

### Starting a daemon

`<entry> daemon start` and `daemon restart` run the entry's `command:`,
with `--config <its config-file:>` (and `--debug` and `-v`, when the CLI
was given them). No other program is picked for an entry: not where
`make install` puts a role's binary, not by the name of its config file
or its `service.name`, and not from the CLI config's `common.command`.
`config add` writes `command:` from the daemon config's `service.binary`
(see "Adding a daemon"), so an entry as `config add` writes it starts
its daemon with nothing added:

```yaml
   - name:              auth2
     role:              auth
     config-file:       /etc/tdns/tdns-auth2.yaml
     command:           /usr/local/libexec/tdns-auth
```

`command:` may carry arguments of its own, `--config` among them, and a
path with blanks in it is quoted, as a shell quotes it. A `tdns-signer`
instance (`tdns-auth` built as a second binary; see
[tdns-signer](app-tdns-signer.md)) is an `auth` entry whose `command:`
names `tdns-signer`.

An entry with no `command:` is incomplete. Both commands refuse it
before they ask, stop or start anything, the daemon running or not, and
say what to add to the entry, which keeps its name and pins: the
daemon config's `service.binary` when it has one, else a placeholder:

```
Error: entry "auth2" is incomplete: it has no command:. Add its command:
to it in the CLI config, the program that runs its daemon; the entry
keeps its name and pins:
   command: <path to the binary>
```

Both commands also check the program and the config file before they
stop or start anything: a program that does not exist, or is not an
executable file, or a config file (`config-file:`, or the `--config` of
`command:`) that is not there or cannot be read, or that does not load
as the daemon loads it (an `include:` file gone or unreadable, YAML
that does not parse), or whose own top-level `log:` block the daemon
refuses (none, an empty `log.file`, a `log.file` with `..`), is
refused with the running daemon left alone:

```
Error: entry "auth2" cannot start its daemon: the program of its
command:
   /usr/local/libexec/tdns-auth
does not exist.
Fix: install the daemon there, or correct the entry's command:
(and service.binary in its daemon config).
Nothing was stopped.
```

A main file whose `log:` block is only in an `include:` file is refused
too: the daemon sets up its logging from the main file's own `log:`
block, before it reads any `include:`. Move the block into the main
file. The config file is read as the path is given, the `--config` the
daemon gets: through a symlinked directory and `..`, that is the file
the kernel opens. `daemon start` asks the daemon first: one that
answers is left alone, as its help says, and the program and the config
file are checked only when nothing runs. `restart --update` installs a
newer `$TMPDIR/<binary>` (named as the program of `command:`:
`tdns-signer` for the signer) over it, and checks it first too.

**Upgrading an entry with no `command:`, or a CLI config that sets
`common.command`.** Entries used to fall back to their role's binary,
picked by the name of their config file, and before that to
`common.command`. Neither is read any more. `config check` fails an
entry with no `command:` (remove it, then `config add` it again, which
writes one), and notes a `common.command` that is still there: remove
it. Before you add an entry again, give its daemon config
`service.binary`, the program that runs it (or give `config add`
`--command`): each daemon its own program, so that an `imr` restart
never starts `tdns-auth`.

### Both configs can live in /etc/tdns

Because each instance names its own daemon config file, a second instance no
longer needs a parallel `/etc` tree:

```
/etc/tdns/tdns-auth.yaml         # instance 1
/etc/tdns/sec-tdns-auth.yaml     # instance 2
/etc/tdns/tdns-cli.yaml          # one CLI config describing both
```

The two daemons must still differ in everything that cannot be shared:
`db.file`, `log.file`, `listeners.addresses` (ports!), `apiserver.addresses`
and the API certificate, `dynamiczones.configfile` and `.zonedirectory`, and any
`include:` targets. A copied config that misses one of those fails at start-up
— except for one case worth knowing about, below.

### One sharp edge: listeners.udp-sockets

If **both** instances set `listeners.udp-sockets` greater than 1 on a platform
with a load-balancing reuseport option (Linux, FreeBSD, and NetBSD with the
out-of-tree `SO_REUSEPORT_LB` patch), and both listen on the same address, the
kernel will form **one load-balance group across both daemons** and split
incoming queries between them. There is no error: roughly half the queries
reach the wrong server.

With the default `udp-sockets: 1` the bind is a plain one and an address
collision fails loudly, which is what you want. Only raise it on an instance
whose listen addresses are its own.

## What each command talks to

Every command resolves its target from the command word it was reached
through. `tdns-cli sectdns zone list` asks the `sectdns` server; the
first tdns-auth is not contacted.

`--debug` prints the resolution, which is the quickest way to confirm a new
entry is wired the way you meant:

```console
$ tdns-cli --debug sectdns zone list
InitApiClients: setting up API clients for: auth sectdns
Using API client for "sectdns":
BaseUrl: https://127.0.0.1:8990/api/v1
```

### config check

`config check` reads the config file named by that instance's `config-file:`
key:

```console
$ tdns-cli auth config check
Checking auth config: /etc/tdns/tdns-auth.yaml

$ tdns-cli sectdns config check
Checking sectdns config: /etc/tdns/sec-tdns-auth.yaml
```

Without `config-file:` the check falls back to the compiled-in default
(`/etc/tdns/tdns-auth.yaml`) — which for a second instance is the wrong file.
Set it.

## imr instances

A second `tdns-imr` (a resolver, not an authoritative server) is wired with
`role: imr`:

```yaml
   - name:              imr2
     role:              imr
     baseurl:           https://127.0.0.1:8081/api/v1
     pins:              [ "<the second resolver's certificate pin>" ]
     config-file:       /etc/tdns/tdns-imr2.yaml
```

A resolver offers the CLI less than an authoritative server does, so an imr
instance has only what talks to the daemon's management API:

```
tdns-cli imr2 ping | daemon | client | config (check, mwe, reload, status)
tdns-cli imr2 query <name> <type>
tdns-cli imr2 flush (common | all) <domain>
tdns-cli imr2 forward (list | probe | status)
tdns-cli imr2 stub (list | probe | status)
tdns-cli imr2 stats (auth-transports | client-transports | transport-stats)
```

and not the commands that only describe the process they run in, which for
`tdns-cli` is never the resolver: `show` and `set` (they are for
`tdns-imr --cli`), `stats large-ksk`, `dsync-query` (it starts a resolver of
its own inside the CLI), and `zone` (placeholders). `tdns-cli imr ...` has them
as before; they report on the CLI process and say so.

`imr2 config check` reads `imr2`'s own `config-file:` by default. `imr2 flush`,
`query` and the `stats` commands go to `imr2`'s daemon: they used to pass the
literal role `imr`, so a second resolver's cache would have been flushed by
asking the first.

## What an instance tree does not include

Two subtrees are deliberately absent from an instance:

- **`report`** and **`notify`**. Neither talks to a management API — they are
  wire-protocol tools that build a report about a zone or send a NOTIFY
  message to an address you give them. There is no "which instance" for them
  to be scoped to, so they stay on the first daemon's tree only.

Everything else `tdns-cli auth` offers is available on an instance, including
`zone`, `keystore`, `truststore`, `config`, `daemon`, `db`, `debug`, `catalog`,
`ddns`, `del`, `dsync-api`, `imr`, `client`, `scanner`, `stats` and `ping`.
An instance stops with `daemon stop`, as `auth` does: tdns-cli has no
top-level `stop`.

## Agent instances

A second `tdns-agent` is wired the same way, with `role: agent`:

```yaml
   - name:              agent2
     role:              agent
     baseurl:           https://127.0.0.1:8988/api/v1
     pins:              [ "<the second agent's certificate pin>" ]
     config-file:       /etc/tdns/tdns-agent2.yaml
```

`tdns-cli agent2 ...` then offers exactly what `tdns-cli agent ...` does:
`zone` (including `dsync` and `parentsync`), `client`, `config`, `daemon`,
`db`, `debug`, `imr`, `keystore`, `truststore` and `ping`. Nothing is left
out: every subtree of the agent's tree talks to the agent's management API.

Two things differ from an auth instance, both because an agent instance is an
agent. `config` has no `transport-signal` (the agent does not synthesize one),
and `config check` checks the file as a tdns-agent config. The first is decided
when the command tree is built, from the tree's kind, not from the name you
chose.

The rest of this guide (the config-file layout, the reserved names, running
two daemons side by side) applies unchanged.

## Choosing instance names

The name becomes a top-level command word, so it must not collide with an
existing one. `tdns-cli` refuses a collision at start-up rather than
shadowing the built-in command, and says so:

```console
$ tdns-cli auth zone list
tdns-cli: apiservers entry "imr": name collides with a built-in role -- entry ignored (choose another name)
```

(for an entry named `imr` with `role: auth`).

The refused entry loses its subcommand; the rest of the CLI is unaffected.
The same happens for an entry naming an unknown `role:`, or one with no
`name`.

Reserved for an instance: `auth`, `agent`, `imr`, `scanner` (each is its
role's entry's name), the old names `tdns-auth`, `tdns-agent`, `tdns-imr`,
`tdns-scanner`, and the top-level commands `cert`, `client`, `config`,
`util`, `version`, `show-cmds`, `completion` and `help`.

Nor may an entry take the name of any other entry. Two entries of one name
would be one API client, the later silently replacing the earlier, so a
command meant for one daemon would reach the other: the first one counts,
and the later one is ignored, saying why.

## Verifying the daemon, and being known by a certificate

**tdns-cli verifies the daemon on every https entry, by its pins and
nothing else.** `config add` pins the certificate the running daemon serves,
as the daemon itself reports it, so there is nothing to do:

```yaml
   - name:        auth
     baseurl:     https://127.0.0.1:8989/api/v1
     pins:        [ "<the SPKI pin of the daemon's certificate>" ]
```

A pin is the SPKI SHA-256 of the daemon's certificate, so it covers the
certificate's public key: a renewed certificate with the same key keeps its
pin. No CA and no name check, and a list, so a new certificate can be added
before the daemon changes to it. An https entry without pins is refused,
with the `config update --cert` that gives it some, and so is a plain
`http://` entry: the management API is TLS 1.3 only. There are no API keys.

**Your own certificate** is made once:

```bash
tdns-cli client init
```

It writes a self-signed certificate (ECDSA P-384, unless `--algorithm`
names another) and its key (mode 0600) to
`~/.config/tdns/certs/client.crt` and `client.key` (for root,
`/etc/tdns/certs/client.crt` and `.key`), and prints its pin and the line
that enrolls it on a daemon (`config add` does both for a daemon on the same
host). Every TCP connection presents it; a top-level `client:` block
(`cert:`, `key:`) names other files.

**On the daemon's host**, as root, `tdns-cli <daemon> client ...` has the
daemon change its access file:

```bash
tdns-cli auth client add anna --pin <pin> --role read-write
tdns-cli auth client list            # what the daemon runs, and its server pins
tdns-cli auth client disable anna    # revoked, entry kept
tdns-cli auth client set-role anna read-only
```

The daemon writes the file, so the commands need it running: each one goes
to its local admin socket, found through its daemon config (`--daemon-config
<file>`, else the role's entry's `config-file:`). With neither the flag nor
an entry they are refused, as every command that talks to a daemon is. The
daemon checks every change with its own validator (a file it would refuse is
not written), writes it atomically with the previous file kept as `.prev`,
and puts it in force at once (`--dry-run` shows the result and changes
nothing; `--no-reload` is ignored). With `--daemon-config` they need no CLI
config. The daemon never creates the file: without it the commands stop with
the `touch` that creates it, and the same command to run again. A stopped
daemon's file can still be edited by hand and checked with `config check`.
Roles and the rules behind them: `guide/config-tdns-auth.md`, "Network
clients and roles".

## Running two tdns-auth daemons

The CLI side is only half of it; the daemons themselves need distinct
identities. Two things are worth knowing:

- **There is no pidfile.** On NetBSD, `rc.subr` identifies a daemon by
  matching `$procname` against the running command, so two instances of one
  binary are indistinguishable to it and either script's `stop` matches both.
  Run the second instance through a differently-named symlink to the same
  binary, with `command` and `procname` both pointing at the symlink. Make the
  symlink in `start_precmd` so a package upgrade cannot leave it dangling.

- **The API certificate is per-instance.** Each daemon must serve a
  certificate of its own: the CLI tells daemons apart by their pins, so one
  certificate for both removes the only thing stopping a misdirected command
  from being accepted. Leaving `certfile:` and `keyfile:` out gives each
  daemon its own default pair; `config list` warns about two daemons with one
  pin.

## A daemon on another host: `config remote`

An entry for a daemon on another host is made in three steps, each on the
host it needs. Each prints the next command, complete, to paste on the other
host; only public data crosses (this host's client pin one way, the daemon's
address and pins the other).

```console
cli$ tdns-cli config remote prep
Your remote client certificate: /etc/tdns/certs/remote-op.crt
Pin: nV4owCuFUtfVLj2iaR5Hw+N6VSyISXJFGtiZiGc/Cw4=

On the daemon's host, as root, run:
   tdns-cli config remote create <daemon-config.yaml> \
      --pin nV4owCuFUtfVLj2iaR5Hw+N6VSyISXJFGtiZiGc/Cw4=

daemon# tdns-cli config remote create /etc/tdns/tdns-auth.yaml \
      --pin nV4owCuFUtfVLj2iaR5Hw+N6VSyISXJFGtiZiGc/Cw4=
Added remote-op (read-write) to /etc/tdns/tdns-auth-access.yaml.

On the CLI host, run:
   tdns-cli config remote add --role auth \
      --baseurl https://192.0.2.10:8989/api/v1 \
      --pin cxjUjSf63veTiF4QwhG2j6aIbxo/m/QvZg0qZJPtRPs=

cli$ tdns-cli config remote add --role auth \
      --baseurl https://192.0.2.10:8989/api/v1 \
      --pin cxjUjSf63veTiF4QwhG2j6aIbxo/m/QvZg0qZJPtRPs=
Name for the entry of 192.0.2.10:8989 [auth]:
Created /etc/tdns/tdns-cli.yaml with the new entry "auth".
Verify with:  tdns-cli auth ping
```

- `prep` makes this host's **remote-op pair**, `remote-op.crt` and
  `remote-op.key`, next to your own client pair (`/etc/tdns/certs` for root,
  `~/.config/tdns/certs` for anyone else): a second identity, kept apart from
  the one your local daemons know. It never replaces the pair; run again, it
  prints the pin again.
- `create` needs the daemon running, and listening on an API address outside
  loopback. With a wildcard address (`0.0.0.0`, `::`) or several, `--host`
  names the address, or a name for it, that the CLI host reaches the daemon
  by. The client is `remote-op`, read-write, unless `--user` names another;
  a name another pin holds is refused, with the first free `remote-op-<n>`.
  A pin that is enrolled already, under any name, is used as it is.
- `add` makes one request over TLS with the remote-op pair and the pins,
  and writes the entry only if that works. If not, it says why (no
  connection, a pin that does not match, or a client the daemon does not
  know) and writes nothing.

The entry has a marker, and its own client pair; no `config-file:` and no
`command:`:

```yaml
   - name:     auth
     role:     auth
     remote:   true
     baseurl:  https://192.0.2.10:8989/api/v1
     pins:     [ "cxjUjSf63veTiF4QwhG2j6aIbxo/m/QvZg0qZJPtRPs=" ]
     client:
        cert:  /etc/tdns/certs/remote-op.crt
        key:   /etc/tdns/certs/remote-op.key
```

Every command that goes over the API works with it (`ping`, `daemon status`,
`config reload`, the zone commands). The ones that need the daemon's host
refuse it by name: `daemon start` and `restart`, the `client` commands, and
those that read the daemon's config (`auth config check` without a file).
`daemon stop` goes to the daemon, which refuses it: stop needs admin, which
only its local admin socket has, so no network client can stop it.
`config list` shows it as a remote instance of its role; with `-v`, its
address, and `remote` where a local entry shows its daemon config; `config check --name` pings it with its own
pair. `config update` only renames it (`--rename`); its pins come from
`config remote create` on the daemon's host.

A remote entry that lacks any of the above, or whose pair is not there, is
incomplete; so is one with `remote: true` and a `config-file:`, or a local
entry with a `client:` block. `config check` says so, with the fix of its
kind: `config remote prep` (and the steps after it) for a remote entry,
`config add <daemon-config.yaml>` for a local one.

## Downstream CLIs

A CLI built on this package for its own daemons, such as tdns-mp's
`tdns-mpcli`, gets the same `config add|list|check|update` and `client init`
by registering its roles as data, in its package's `init()`, before any
command is built. There is no hook:

```go
func init() {
	cli.DefaultCliConfigFile = "/etc/tdns/tdns-mpcli.yaml"
	cli.ToolRoles = []string{"signer", "combiner", "agent", "auditor"}
	for _, r := range cli.ToolRoles {
		cli.RegisterRole(r, r) // the role's own entry is named after it
		cli.RegisterRoleDaemon(r, cli.RoleDaemon{
			DefaultConfig: "/etc/tdns/tdns-mp" + r + ".yaml",
			Words:         []string{"mp" + r}, // TDNS-MPSIGNER, tdns-mpsigner.yaml
		})
	}
	cli.RegisterInstanceRole("signer", NewSignerTree) // each role with instances
}
```

- **The daemon record** (`RoleDaemon`) is the daemon behind a role: its
  default config file, and the words that name it in `service.name` and
  in its file name. It names no program: `daemon start` and `restart` run
  only an entry's `command:`, which `config add` takes from the daemon
  config's `service.binary`. `RoleDaemon.Binary` is ignored, and kept
  only so that a tool that still sets it builds; drop it. tdns registers
  `auth`, `agent`, `imr` and `scanner`. A later record for the same role
  replaces the earlier one: here tdns-mp's agent replaces tdns's, and
  `config add` then refuses a tdns-agent by name rather than file it under
  `agent`.
- **A role the tool drives with no record is an error** wherever its default
  config is needed or its daemon must be recognised, and the error names the
  role and the tool: the advice to run `config add`, `config add` itself,
  `config list`, `config check`, `<daemon> config check`, the `client`
  commands, and the fix printed for an entry with no `config-file:`, which
  is the error instead of a command. Nothing falls back to another daemon's
  config.
- **`ToolRoles`** are the roles the tool drives, the first one first in its
  advice. Unset, it is every registered role: those with a record, then
  those with only `RegisterRole` or `RegisterInstanceRole` (tdns-cli: auth,
  agent, imr, scanner). `config add` takes only these roles and recognises
  only their daemons, and refusals list only these roles. An entry or instance
  of another registered role is not this tool's: `config list` shows it as
  `ignored`, `config check --name` says `tdns-mpcli does not drive auth`,
  `config check` notes it,
  `config update` refuses it, and the wiring passes over it without a
  warning. Such a role's own entry still gets its API client.
- **The role's own entry.** `config add` names a daemon config after its role
  when it is the role's default config, or its file name less `tdns-` is one
  of the role's words: `tdns-mpsigner.yaml` becomes `signer`,
  `tdns-mpsigner2.yaml` the instance `mpsigner2`. It also takes a role's
  default config as that role's daemon, whatever it is called, so the
  advice's `config add <default>` needs no `--role`.
- **Text.** Every command the advice prints starts with the CLI as it was
  run, `$0` (`ToolName`): a binary renamed `foobar`, or run as
  `/usr/local/bin/foobar`, says so, and the commands run as printed. So a
  downstream CLI needs no name of its own. The advice names the default
  config of the role at hand, or of the tool's first role. Help, usage and
  role lists are built from `$0` and `ToolRoles` when the command is built;
  `gen-docs` takes the base name of `$0`.
- **Old names.** tdns registers `tdns-auth`, `tdns-agent`, `tdns-imr` and
  `tdns-scanner` as old names of `auth`, `agent`, `imr` and `scanner`
  (`RegisterOldEntryName`). A downstream CLI whose `agent` is another
  daemon cancels tdns's with `RegisterOldEntryName("tdns-agent", "")`.

tdns-cli drives no tdns-mp daemon, so it still refuses one by name. A tool
that drives some of them refuses the others by name.

## Moving to this tdns-cli

### From the previous tdns-cli

The previous `tdns-cli`, which knew one instance of each daemon, ships in the
same package as `tdns-oldcli` for a while (from source: `make -C
cmdv2/oldcli install`). It reads the same CLI config and has the same
daemon commands, but no instance command words, no `config` and `client`
commands and no `--tcp`. It goes once nothing needs it.

The CLI config stays where it is. Two things behave differently:

- An entry with an old name (`tdns-auth`, `tdns-agent`, `tdns-imr`,
  `tdns-scanner`) is still ignored, but every run now warns about it, with
  the `config update --rename` that fixes it.
- A missing CLI config is an error that names the `config add` that creates
  it.

To bring an existing file up to date:

1. Create each daemon's access file (`touch
   /etc/tdns/tdns-auth-access.yaml`).
2. As root on the daemons' host, run `tdns-cli config check`. It prints the
   command that fixes each entry that cannot be used: `config update
   <entry> --rename <role>` for an old name, `--cert` to enrol your client
   certificate and take the daemon's pins. Or build the file afresh with
   `tdns-cli config add /etc/tdns/tdns-auth.yaml`, then once for each further
   daemon or instance.
3. Check it with `tdns-cli config list --check`, or one entry with
   `tdns-cli config check --name <entry>`.

### From tdns-ncli

`tdns-ncli` was this tool's name while it was tried out beside the previous
`tdns-cli`. That name is gone, and no link is left behind. As root, on each
host that ran it:

1. **The CLI config.** Nothing reads `/etc/tdns/tdns-ncli.yaml` any more. If
   it holds the entries you use, it becomes `/etc/tdns/tdns-cli.yaml`; keep
   the old file if it had anything else:

   ```sh
   if [ -e /etc/tdns/tdns-cli.yaml ]; then
       mv /etc/tdns/tdns-cli.yaml /etc/tdns/tdns-cli.yaml.old
   fi
   mv /etc/tdns/tdns-ncli.yaml /etc/tdns/tdns-cli.yaml
   ```

2. **Root's client certificate.** Its default pair is now
   `/etc/tdns/certs/client.crt` and `.key`; it was `tdns-ncli-client.crt`
   and `.key`. Unless a `client:` block in the CLI config names the pair,
   move it. The pin stays the same, so no daemon's access file changes:

   ```sh
   mv /etc/tdns/certs/tdns-ncli-client.crt /etc/tdns/certs/client.crt
   mv /etc/tdns/certs/tdns-ncli-client.key /etc/tdns/certs/client.key
   ```

   Until it is moved, root's commands over TCP fail with "no usable client
   certificate". Move it before running `client init` or `config add`:
   either would make a new pair, with a new pin, at the new path.

3. **The binary.** `make install` does not remove an old
   `/usr/local/bin/tdns-ncli`; remove it by hand.
