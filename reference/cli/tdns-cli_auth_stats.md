## tdns-cli auth stats

Show the query counters, NOTIFY record, zone sizes and summary of tdns-auth

```
tdns-cli auth stats [flags]
```

### Options

```
  -h, --help   help for stats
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

* [tdns-cli auth](tdns-cli_auth.md)	 - Interact with tdns-auth (authoritative) via API
* [tdns-cli auth stats client-transports](tdns-cli_auth_stats_client-transports.md)	 - Show which transports clients use to reach this auth server
* [tdns-cli auth stats level](tdns-cli_auth_stats_level.md)	 - Show or set what this auth server collects statistics about
* [tdns-cli auth stats notify-received](tdns-cli_auth_stats_notify-received.md)	 - Show which NOTIFYs each zone accepted and which it refused
* [tdns-cli auth stats queries](tdns-cli_auth_stats_queries.md)	 - Show how many queries this auth server got and how it answered
* [tdns-cli auth stats summary](tdns-cli_auth_stats_summary.md)	 - Show memory, zone counts and records of tdns-auth
* [tdns-cli auth stats zone-sizes](tdns-cli_auth_stats_zone-sizes.md)	 - Show each zone's record count and the transfers the cap refused

