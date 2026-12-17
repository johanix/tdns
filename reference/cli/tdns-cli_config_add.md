## tdns-cli config add

Add the daemon described by a daemon config file to the CLI config

### Synopsis

Reads the config of a daemon tdns-cli drives (auth, agent, imr or
scanner) and adds one apiservers: entry for that daemon to the CLI
config. Run it as root on the daemon's host: it asks the daemon over its
local admin socket.

  tdns-cli config add --name auth2 /etc/tdns/tdns-auth2.yaml

The daemon type comes from service.name (or, for tdns-imr, from having
an imrengine: block and no service: block), and failing that from the
file name; --role overrides it. An entry's name is the command word that
reaches it. The first daemon of a type is named after the type by
default ("auth", "agent", "imr", "scanner": tdns-cli auth ...). Any
further one needs a name of its own, given with --name or asked for
(below): --name auth2 is reached as "tdns-cli auth2 ...".

A running daemon takes TLS clients once its access file is there:
<config dir>/<config name>-access.yaml, or apiserver.access-file. The
daemon never creates it; if it is missing, config add says how (touch).
Your client certificate is made if you have none (as client init does),
the daemon adds its pin to its access file as --client-name (read-write),
and one request over TCP checks it. Only then is the entry written.

The entry is always complete: its name, role:, config-file:, command:
(the program daemon start runs), and for a daemon with a TCP address
its baseurl: and pins:. A stopped daemon's pins are read from its
certificate file (apiserver.certfile, or the pair the daemon wrote when
it first started); once it is up, "config update <entry> --cert" enrols
your client certificate. A daemon with no apiserver.certfile that has
never started has no certificate yet: start it first.

Without --name, config add asks for the entry's name, with the role's
name as the default when no entry has it. It asks only at a terminal;
elsewhere it refuses, and prints the command with --name.

An entry for the daemon that is already there is left alone; "config
update" changes it. The CLI config is created, mode 0600, if it does not
exist.

```
tdns-cli config add <daemon-config.yaml> [flags]
```

### Options

```
      --client-name string   your name in the daemon's access file (default: user-host, as client init)
      --command string       the program daemon start runs for the entry (written as its command:)
      --dry-run              show what would be done; enrol nothing, change nothing
      --file string          file to add the entry to, if the apiservers: list is not in the CLI config itself (an include or cli.localconfig)
  -h, --help                 help for add
      --name string          name (and command word) for the entry (default: asked for at a terminal)
      --role string          daemon type: auth, agent, imr or scanner (default: detect from the daemon config)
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

