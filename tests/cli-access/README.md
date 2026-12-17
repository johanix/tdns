# cli-access: the management API's access changes, end to end

Real `tdns-cli` (and `tdns-oldcli`) commands against real tdns daemons run as
root, on two hosts, for the stack that changes how the CLI reaches the
daemons: the local admin socket (#1165), the access file and its roles
(#1167), and the CLI's pins and client certificates (#1168). Design:
`docs/2026-11-20-api-pinning-mtls-roles-design.md` on those branches.

## Scenarios, by PR

Each line is one scenario and the case IDs that check it. A suite runs
against one build; #1165 is verdicted on the socket suite alone.

### #1165, the local socket: `run.sh verify socket`

| Scenario | Cases |
|---|---|
| Root gets admin over the socket with no key (tdns-auth and tdns-imr; an admin command; stop) | S1a S1b S1c S12 |
| The socket is 0600 root's in a 0700 directory | S2 |
| The socket file is gone after a stop over the socket, and after SIGTERM | S12b S12c |
| A non-root user cannot open the socket and gets an error naming it, not a silent fall-back to TCP | S3a S3b |
| TCP without a key, or with a wrong one, gets 403 (loopback and from the CLI host, both daemons) | S4a–S4e (S4f is the control: with the key it answers) |
| Nothing sent over TCP passes as a socket request (spoofed headers, absolute-form URL) | S5a S5b S5c |
| `config status -v` shows the socket | S6a S6b |
| `config add` picks the socket entry for root, the TCP entry with `--tcp` or as non-root, and the entries work. From #1168 6afcc580 (a build with `tdns-cli --tcp`): it writes the TCP entry with `config-file:` for everyone; root's ping over it goes over the socket, and over TCP with `--tcp` | S7a–S7e, S7f (#1168) |
| From #1184 (config add sets up the client certificate): as root a certificate entry with no key, its pin enrolled in a new access file, one `access-file:` line added to the daemon config, reloaded; the same pair is not enrolled twice; tdns-imr (no TLS) is refused; a non-root user is refused with the `client add` line as the fix, and once root runs it, config add gives the user a working certificate entry. The seeded config is put back after | S7a–S7g (#1184) |
| From #1198 ee2d40b6, the first enrolment: the daemon runs a config with no access file; `access-file:` is added, naming a file not there yet, and reloaded (no file made); `client list` says the file does not exist yet and that `client add` creates it; the first add creates it, 0600 root's: `client add`, or from #1200 `config add`, whose certificate entry then works over TCP; from #1202 also `config update --cert` on a key entry, from the same state. The seeded config is put back after | E1–E4 |
| A stale socket file is replaced at start | S8 |
| A socket that cannot be served (a regular file in the way, a directory open to others) leaves the daemon running and shows as a server error (`config status -v`) | S9a S9b |
| A relative or too-long socket path is refused, the daemon keeps running, `config add` warns | S10a S10b S10c |
| A daemon with no `apiserver.addresses` still serves the socket (tdns-auth, tdns-imr) | S11a S11b S11c S11d |
| A socket-only config needs the key but no certfile/keyfile (no `addresses` line, or `addresses: []`); with addresses it needs both (from #1182: with addresses and neither, the daemon writes its default pair) | S13a–S13d |
| A socket entry sends no key, whatever its authmethod says | S14 |
| `config add` refuses a TCP entry (`--tcp`, or non-root) when the daemon config has no key; root still gets the socket entry (from #1168 6afcc580: root is refused too, as it gets the TCP entry; so it stays with #1184, as the daemon requires the key) | S15a–S15c |
| `config check`: a socket-only config with a relative or too-long socket path fails, with addresses it warns; no certificate is needed without addresses; tdns-imr needs the key in every case | S16a–S16e |

### #1167, access roles: `run.sh verify roles`

| Scenario | Cases |
|---|---|
| The daemon runs the access file: the key is read-write | R0 R2a |
| A read-only client can read and gets 403 on writes and on stop | R1a R1b R1c |
| The key (read-write) operates, and gets 403 on admin commands (stop, reload-tsig); so does a read-write certificate | R2b–R2e |
| Admin works only over the socket; loopback TCP is not the socket | R3a R3b R3c |
| A certificate is the identity: unknown or disabled is refused even with a valid key | R4a R4b |
| A body over 64 MiB gets 413 below admin | R5 |
| `keyauth: false` turns the key off; certificates keep working | R6a R6b |
| A broken access file at a reload changes nothing | R7a R7b |
| A broken access file at start leaves DNS and the socket running, with TCP answering 503 (key or certificate), until a reload over the socket fixes it | R8a–R8e |
| `access-file` without `socket` is refused. From #1168 6afcc580 no `socket` line is the default socket, which the daemon serves; `socket: none` with an access file is refused | R9, R9b (#1168) |
| The access file is managed by a local tdns-cli | in the pins suite (P3a–P3h): the `client` commands ship in #1168 |

### #1168, client pins: `run.sh verify pins`

| Scenario | Cases |
|---|---|
| The right SPKI pin on the server cert is accepted, a wrong one is refused (and gets no key) | P1a P1b P1c |
| `tlsauth: pkix` works; an https entry that verifies nothing is refused | P1d P1e |
| A client certificate works with `authmethod: certificate`, and only such entries present it | P2a–P2d |
| An unknown client certificate is refused, even with a valid key | P2e P2f |
| A local tdns-cli manages the access file: list, set-role, disable, enable, keyauth; admin refused; no change from a remote host | P3a–P3h |
| `config add` writes the daemon's pin | P4 |
| Root's TCP entry with `config-file:` goes over the daemon's socket (admin), and over TCP with `--tcp` (read-write); `--tcp` on a `unix://` entry is refused | P8a P8b P8c |
| It stays on TCP when the entry's address is not one the daemon config lists, or when the daemon on the socket runs another config (said); the daemon refuses a socket request naming another config (412) | P8d P8e P8f |
| `config add` pins a known entry that has no pin (drops `rootca:`, changes nothing else); run again it changes nothing | P9a P9b |
| Every daemon serves a socket by default, named after its config path, gone after a stop; `socket: none` serves none and root's entry uses TCP (from #1184 a new entry for it is refused: no socket, no access file) | P10a P10b P10c |
| #1182: with neither `certfile` nor `keyfile`, `config check` says the daemon will write `{confdir}/certs/{name}-api.crt`; `config add` before the first start makes the pair (key 0600) and pins it; the daemon uses it and writes none; the entry works; a restart keeps the pair; half a pair is refused and not rewritten; a `certfile:` the config names that is missing is refused by `config add` | P11a–P11g |
| `http://` to a non-loopback host warns once; loopback stays quiet | P5a P5b |
| `config list` warns about duplicate pins | P6 |
| tdns-oldcli works with tdns-cli's CLI config | P7, in the simple suite (this one needs the key) |

An `INFO` line is an observation, not an assertion (for example the socket
file that outlives a stop, which the design notes as cosmetic).

### #1210, the simple setup: `run.sh verify simple`

#1210 always reads the access file (a missing one means no TLS clients) and
has no API keys. Its TCP API is TLS 1.3 with pins only, and an entry is
named after its command word. The other three suites are built around the
key, so this suite runs on configs of its own (`simple-auth.yaml`,
`simple-imr.yaml`, under `$RIG/simple`), with the default socket and the
default access file. The cases kept from the other suites keep their names
and use certificates instead of the key. A1–A3, A5 and B18–B21 are items of
the gap list for #1210 (2026-11-27). On the CLI host, `simple-cli.sh` writes
the CLI configs and runs a tdns-auth of that host's own for B19, so `ship`
copies tdns-auth there too.

| Scenario | Cases |
|---|---|
| With no access file, both daemons start; the daemon logs INFO (not ERROR), and TCP gets 403 with the `touch` line | S0 A0a A0b |
| `config add` with no access file is refused with `touch <file>` and the command to run again. After the `touch`, it writes the entry `auth` (https, the daemon's pin, `config-file:`; from #1358 `command:` too) and enrols root read-write. Root gets the socket, and TLS with `--tcp`. The same holds for tdns-imr (entry `imr`, TLS) | C1a–C1d I1a I1b |
| #1358: `config add` with no `--name` and no terminal is refused, before anything else, and writes nothing. The command it prints gives `--name auth` while no entry has that name, and `--name <name>` once one has. With `--name auth2`, a second tdns-auth that is stopped gets the complete entry, its pin read from the certfile its config names | N1 N2a N2b |
| A stopped daemon: tdns-imr after its first start, and a copy of its config that has never started (neither names a certfile). Before #1358 each gets an entry with `config-file:` only. From #1358 the first gets the complete entry, pinned to the default pair it wrote, and the second is refused with nothing written. From #1363 the tdns-imr config, which has no `service.binary`, is refused without `--command`, with nothing written | C3a C3b C3c |
| Root gets admin over the socket (`config reload-tsig`, `daemon stop`), and `client add`/`disable` work over it | S1c S12 C2 |
| The socket is 0600 root's in a 0700 directory, and its file is gone after a stop or SIGTERM | S2 S12b S12c |
| A non-root user cannot open the socket: an error naming it, no fall-back to TCP, no request at the daemon | S3a S3b |
| TLS 1.2 fails the handshake (loopback and from the CLI host); TLS 1.3 completes it | A5a A5b A5c |
| Nothing sent over TCP passes as the socket: a read-write certificate with spoofing headers asking for an admin command gets 403 (B21) | S5a S5b S5c |
| A remote operator over TCP: read-only reads and is refused writes, read-write writes and is refused admin; `client` commands and `config update --cert` from the CLI host are refused, so is the daemon's `/access` route sent straight over TCP, and the access file is unchanged (B20) | R1a–R1c B20a–B20e |
| tdns-oldcli reads tdns-cli's CLI config: from the CLI host, with the read-write certificate entry B20c uses, its ping works the same | P7 |
| A certificate is the identity: an unknown, a disabled or no certificate gets 403, and tdns-cli's refusal names the pin | R4a R4b |
| A read-write certificate over loopback TCP is not admin; a body over 64 MiB gets 413 | R3c R5 |
| The CLI verifies the daemon: the right pin works, and a wrong pin is refused before any request is sent | P1a P1b P1c |
| A non-root operator on the daemon host: `client init --name op-user` writes `~/.config/tdns/certs` (a name of its own: from #1362 the default, `operator`, is root's already), root runs the printed `client add` (read-only). `config add` as that user is refused (it needs the socket, as on main). With the entry written by hand (`config-file:` included), reads work over TLS, writes are refused, and the socket is never used (B18) | B18a–B18e |
| On the CLI host, root runs a tdns-auth with the daemon host's config path. An entry naming the daemon host's address goes there over TLS, admin included (403). It never uses this host's socket, and that daemon sees no request (its log does record socket requests: B19c). A stale address on this host (loopback, an unlisted port) uses this host's socket, with a warning giving `--repin`. The daemon host's address with nothing listening gives a TCP error (B19) | B19a–B19d |
| A stale socket is replaced at start. One that cannot be served (a regular file, an open directory, a relative or too-long path) leaves the daemon serving and shows as a server error; `config add` is refused without a socket | S8 S9a S9b S10a–S10c |
| With no `apiserver.addresses`, the socket is still served (tdns-auth, tdns-imr), and non-root `config add` is refused | S11a–S11d |
| A socket-only config needs no certificate; with addresses and none, the daemon writes its default pair | S13a–S13c |
| A broken access file at start: DNS and the socket run, `config status` says it cannot be used, and TCP gets 503 (loopback, CLI host). Once fixed, the next request is answered, with no reload | R8a–R8e |
| A1: a group-writable file, while a policy is in force: the policy stays, and the log and `config status` give `chmod go-w`. After `chmod go-w` it loads at the next request. Group-writable at start gives 503, cured the same way | A1a–A1d |
| A3, the open question: a broken file with a policy in force. The next request keeps that policy (no 503), and the log says NOT loaded. A reload says "NOT reloaded" (R7), and the repaired file loads at the next request. With no policy before, a broken file gives 503 | A3a A3c A3d R7a R7b |
| A2: with the file removed, the next request gets 403 with the `touch` line; an empty file gives 403 for an unknown pin; `config update auth --cert` enrols root again | A2a–A2c |

### #1358, `config add` asks for the entry's name

From #1358 `config add` writes complete entries and never makes up a name:
without `--name` it asks at a terminal, and elsewhere refuses. The suites
run it with no terminal, so every `config add` in them names its entry. A
stopped daemon gets the complete entry (`role:`, `config-file:`,
`command:`, `baseurl:`, `pins:`), its pin read from its certificate file;
one that has never started and names no certfile is refused.

`lib.sh` tells such a build by the help of `--name` (`askname`), and the
cases whose outcome #1358 changes expect the new one there:

- The simple suite (#1210 on) always gives `--name`, which every #1210
  build takes. N1, N2a, N2b, C3a and C3b are above; C1a looks for the
  command to run again with `--name auth` in it.
- The socket and pins suites are of the API key era: before #1210 the
  role's first entry is `tdns-auth`, and `--name auth` is refused. They
  give `--name auth` (or `imr`) only on an askname build (`addname`), and
  expect the entry `auth` there (`authentry`). On such a build a stopped
  daemon's entry is complete (S7s, S15a, S15b), `config add` again names
  `config update auth --repin` (S7c), a daemon before its first start is
  refused and gets its entry once it has started (P11b, P11d), and a
  certfile that is missing is refused (P11g). These suites expect API
  keys, a plain-http tdns-imr and the entry names before #1210, so other
  cases in them fail on any #1210 build, main included; that is not
  addressed here.

From #1363 `config add` takes the entry's `command:` from the daemon
config's `service.binary`, or from `--command` when it has none, and
refuses a daemon config with neither, writing nothing. `lib.sh` tells
such a build by the help of `--command` (`needbin`):

- The tdns-auth configs (`tdns-auth.yaml`, `simple-auth.yaml`, and the
  suites' variants of them) carry `service.binary`, the rig's program.
  An older build ignores the key, with an unknown-key warning in the
  daemon's log.
- The tdns-imr configs cannot: an older `config add` knows a tdns-imr
  config by its having no `service:` block. Their `config add` gets
  `--command` with the rig's tdns-imr on a needbin build (`addcmd`):
  I1a, C3a, C3b, S7-add-root and S7g.
- C3c, on a needbin build only, checks the refusal itself.

## Shape

Two hosts on one network, both with root:

- **the daemon host** runs tdns-auth (TLS API on 8991, DNS on 5391) and
  tdns-imr (plain-http API on 8992, DNS on 5392) as root, each with its
  socket in `/var/run/tdns/<daemon>.sock`. tdns-cli runs here as root (over
  the socket) and as an ordinary user, `cliacc` (over loopback TCP with the
  key). `run.sh` runs here, as root, and drives the other host.
- **the CLI host** runs tdns-cli and tdns-oldcli as `cliacc`, over the
  network: every pin and client-certificate case runs from here, never over
  loopback.

The certificate clients that tdns-cli of a build cannot be (before #1168),
and the requests it would never send (no key, spoofed headers, a 64 MiB
body), are sent by `raw.sh` with `openssl s_client`.

Files: `tdns-auth.yaml`, `tdns-imr.yaml` (the daemons), `access.yaml` (the
roles suite's access file), `ncli-*.yaml` (the CLI
configs: root and the user on the daemon host, the user on the CLI host),
`lib.sh`, `ncli.sh`, `raw.sh`, `suites/*.sh`, `setup.sh`, `run.sh`,
`build-arm.sh`.

## Running it

1. **Build** the commit under test on a build host, with make (never on
   either rig host):

        sh tests/cli-access/build-arm.sh /path/to/checkout /path/to/arm-1165 pr1165-<sha>

   and copy the arm directory to the daemon host.

2. **Daemon host, as root:** copy this directory there from a commit, with
   its revision in a `REVISION` file (a run without one says it is not a
   verdict):

        git archive --prefix=cli-access/ <rev>:tests/cli-access | tar xf -
        echo <rev> > cli-access/REVISION

   then

        sh cli-access/run.sh use /path/to/arm-1165      # installs into /var/tmp/cli-access/bin
        sh cli-access/setup.sh <daemon-addr>             # the address the CLI host reaches
        export CLI_SSH='ssh -o BatchMode=yes root@<cli-host>'
        cd /var/tmp/cli-access/src
        sh run.sh ship                                   # rig, client binaries, certs, configs
        sh run.sh verify socket                          # roles, pins, or all

   `setup.sh` creates the user `cliacc` if missing, mints the CA and
   certificates (no key material is committed) and writes the configs with
   the address and pins filled in. A new build needs `use` and `ship` again,
   not `setup.sh`. `CLI_SSH` must work without a password; without it the
   CLI-host cases are SKIP and the result is not a verdict.

3. **Read** the last line: `PASS`, `FAIL` or `INCOMPLETE` (something was
   skipped), with the counts. `verify` exits 0 only when everything passed
   and nothing was skipped. Each run keeps its evidence in
   `/var/tmp/cli-access/runs/<time>-<suites>-<tag>/`: `results.txt` (one
   line per assertion, a FAIL followed by its evidence), one `.out` file per
   command, and the daemons' logs.

`run.sh status` shows the build and the daemons; `run.sh clean` stops them
and removes the state and the sockets (binaries, `src/` and `runs/` stay).

Nothing outside `/var/tmp/cli-access/`, `/var/run/tdns/tdns-{auth,imr}.sock`
and `/var/run/cli-access-rig/` is written, except the `cliacc` user. The
rig's daemons are found by their `--config /var/tmp/cli-access/...`
argument, so other tdns daemons on the host are left alone; if another
daemon already answers on `/var/run/tdns/tdns-auth.sock` (or the imr one),
`verify` stops before it starts anything.
