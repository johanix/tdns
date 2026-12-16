## tdns-cli config check

Check that every entry of the CLI config can be used

### Synopsis

Checks every apiservers: entry of the CLI config without asking any
daemon: its name (an old name such as tdns-auth must be renamed: an
entry's name is now its command word), its role, its address (https, or
the local socket through config-file:) and its pins. Each problem comes
with the command that fixes it. The exit status is non-zero if there is
any. An entry whose daemon is on this host (its TCP address, or its
daemon config or socket) gets a warning when daemon start could not
start it: its launch binary (command:, else the role's default) is
missing or not executable, or its config is another role's or is not
there. Every entry, on this host or another, gets a warning when
common.command, which it would have run before, no longer starts it.
config list --check asks the daemons as well.

```
tdns-cli config check [flags]
```

### Options

```
  -h, --help   help for check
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

