## tdns-cli config mwe

Generate a minimal working example of a daemon, and add its entry

### Synopsis

Generate a Minimal Working Example of one daemon, and add its entry to
the CLI config. Roles with an MWE: auth, agent or imr.

The daemon config goes to <dir>/tdns-<role>.yaml. Its certificate and
key (<dir>/certs/<stem>.crt and .key), its zones (<dir>/zones/<stem>/),
its database and its log are named after the file's stem (tdns-auth),
so the MWEs of two roles in one directory share no file.

Nothing is written unless all of these hold: the role has a generator;
the CLI config has no entry named after the role; the daemon config
does not exist yet; and no daemon config of the CLI config, or in
<dir>, uses the ports.

The entry is named after the role, and is complete although the daemon
does not run yet: its config file, its role, the command that starts
it, its TCP API's address and the pin of its certificate.

The daemon's access file is written with your client entry commented
out, named operator and with the pin of your client certificate, which
is made if you have none: network access is arranged, but off until you
enrol.

When the CLI config cannot be written (as a user other than root, say),
the files stay and the config add command that adds the entry is
printed.

Default ports (--api-port and --dns-port choose others):
   role       API    DNS
   auth      8989   5354
   agent     8987   5356
   imr       8080   5353

```
tdns-cli config mwe --role <role> [flags]
```

### Options

```
      --api-port int   port of the daemon's TCP management API (default: the role's)
      --dir string     directory for the daemon config and its files (default "/etc/tdns")
      --dns-port int   port of the daemon's DNS listeners (default: the role's)
  -h, --help           help for mwe
      --role string    the daemon's role: auth, agent or imr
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

