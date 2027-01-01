## tdns-cli auth stats level

Show or set what this auth server collects statistics about

### Synopsis

Show what the server collects, or change it while the server runs.

  off     nothing
  basic   queries per transport, replies per response code, and replies with
          the TC bit, for the whole server ("stats queries")
  zones   the same, and for each zone ("stats queries --by-zone")

A new level starts its counters from zero.

--client-stats turns the counters per client address on ("stats
client-transports"), and --client-stats=false off. The two are independent.

A change is not saved. It lasts until the server restarts, or its config is
reloaded with another value: authengine.stats.level and
authengine.client-stats.enabled.

```
tdns-cli auth stats level [off|basic|zones] [flags]
```

### Options

```
      --client-stats   Turn the counters per client address on, or off with =false
  -h, --help           help for level
      --json           Print the reply as JSON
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

* [tdns-cli auth stats](tdns-cli_auth_stats.md)	 - Show the query counters, NOTIFY record, zone sizes and summary of tdns-auth

