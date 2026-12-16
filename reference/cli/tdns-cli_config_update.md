## tdns-cli config update

Enrol your client certificate for an entry, take its daemon's new pins, or rename it

### Synopsis

Changes one apiservers: entry, named by its name:. For --cert and
--repin run it as root on the daemon's host, with the daemon running: it
asks it over its local admin socket. The daemon is the entry's
config-file:, or --daemon-config <file> for an entry without one (the
line is then written).

  tdns-cli config update auth --cert
  tdns-cli config update auth2 --repin
  tdns-cli config update tdns-auth --rename auth

--cert: as config add: your certificate (made if you have none), its pin
added by the daemon to its access file as --client-name, one request over
TCP. Then the entry gets the daemon's address if it had none, and the
daemon's pins.

--repin: the pins of the certificate the daemon serves now. One request
over TCP with them, then they replace the entry's pins.

--rename: the entry's new name, which is its command word. An entry with
an old name (tdns-auth, tdns-agent, tdns-imr, tdns-scanner) is renamed
to its role (auth, agent, imr, scanner). Needs no daemon; it goes with
--cert or --repin too.

Every edit drops the entry's lines of the API key era (apikey:,
authmethod:, tlsauth:, rootca:). If anything before the write fails, the
entry is left as it was. Every other line of the file, comments
included, stays as it is.

```
tdns-cli config update <entry> (--cert | --repin | --rename <name>) [flags]
```

### Options

```
      --cert                   enrol your client certificate and take the daemon's address and pins
      --client-name string     with --cert: your name in the daemon's access file (default: user-host, as client init)
      --daemon-config string   the entry's daemon config, for an entry without config-file:
      --dry-run                show the entry as it would become; enrol nothing, change nothing
      --file string            file that holds the entry, if the apiservers: list is not in the CLI config itself
  -h, --help                   help for update
      --rename string          the entry's new name (and command word)
      --repin                  replace the entry's pins with the ones the daemon serves now
```

### Options inherited from parent commands

```
      --config string   config file (default is /etc/tdns/tdns-cli.yaml)
  -d, --debug           debug output
  -H, --headers         show headers
  -Z, --pzone string    parent zone name
      --tcp             reach daemons over TCP even where their local admin socket can be used
  -v, --verbose         verbose output
      --version         print version and supported algorithms, then exit
  -z, --zone string     zone name
```

### SEE ALSO

* [tdns-cli config](tdns-cli_config.md)	 - Maintain the CLI's own list of daemons and instances

