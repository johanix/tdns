## tdns-cli config list

List the daemons and instances in the CLI config

### Synopsis

Lists every apiservers: entry of the CLI config: its name, the command word
that reaches it, what kind of entry it is, its API address, the daemon config it
refers to, and whether tdns-cli can use it. An entry that is ignored says why.

With --check each API is also pinged, and the exit status is non-zero if any
of them does not answer.

```
tdns-cli config list [flags]
```

### Options

```
      --check              ping each entry's API and report whether it answers
  -h, --help               help for list
      --timeout duration   with --check: how long to wait for each answer (default 5s)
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

