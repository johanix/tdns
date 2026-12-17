## tdns-cli config

Maintain the CLI's own list of daemons and instances

### Synopsis

Maintain the CLI's own config: the apiservers: list that says which daemons
(and which instances of a daemon) this CLI addresses.

This is not "<daemon> config check", which checks a daemon's config.

```
tdns-cli config [flags]
```

### Options

```
  -h, --help   help for config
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

* [tdns-cli](tdns-cli.md)	 - tdns-cli manages the TDNS daemons, several instances of one included
* [tdns-cli config add](tdns-cli_config_add.md)	 - Add the daemon described by a daemon config file to the CLI config
* [tdns-cli config check](tdns-cli_config_check.md)	 - Check that every entry of the CLI config can be used
* [tdns-cli config list](tdns-cli_config_list.md)	 - List the daemons and instances in the CLI config
* [tdns-cli config mwe](tdns-cli_config_mwe.md)	 - Generate a minimal working example of a daemon, and add its entry
* [tdns-cli config show-cmds](tdns-cli_config_show-cmds.md)	 - List the whole command tree below this command, one line per command
* [tdns-cli config update](tdns-cli_config_update.md)	 - Enrol your client certificate for an entry, take its daemon's new pins, or rename it

