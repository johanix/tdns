## tdns-cli auth stats notify-received

Show which NOTIFYs each zone accepted and which it refused

### Synopsis

Show, per zone, the NOTIFY(SOA)s this server received: the last one it
accepted, how many it accepted, and the refused ones by source address, with
the reason (acl, tsig or other) and the refusal as logged.

A secondary refuses a NOTIFY that comes from an address its allow-notify does
not permit, which by default is any address that is not one of its primaries:
a primary with more than one address, or one that sends over the other address
family, or a signer in front of it. This is where that shows.

Only zones that received a NOTIFY are shown, and at most 16 refused sources
per zone (the one seen least recently goes first). NOTIFYs for zones this
server does not have are not kept. The record is in memory and starts again
when the server restarts.

-z selects zones, and may be given more than once.

```
tdns-cli auth stats notify-received [flags]
```

### Options

```
  -h, --help           help for notify-received
      --json           Print the report as JSON
  -z, --zone strings   Show only this zone; may be repeated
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
```

### SEE ALSO

* [tdns-cli auth stats](tdns-cli_auth_stats.md)	 - Show the query counters, NOTIFY record, zone sizes and summary of tdns-auth

