## tdns-cli auth stats zone-sizes

Show each zone's record count and the transfers the cap refused

### Synopsis

Show, per zone, the serial the server serves, how many records that version
has, and the last incoming transfer that service.maxtransferrecords refused.

The count is what arrived: every record of a transfer or of the zone file,
signatures and the SOA included. It is kept, not recounted: a transfer sets
it, an incremental one moves it, and a refresh adds the records it carries
over. Records this server adds itself (its own signatures) and changes made by
DNS UPDATE are not in it. A zone whose content came some other way shows "-".

A transfer that passes the cap is stopped, and one that would leave the zone
with more records than the cap (an IXFR that grows it, say) is refused; the
zone keeps serving the copy it has. The serial it offered is not transferred
again until the primary has a newer one, or the cap is raised. The record of
refusals is in memory and starts again when the server restarts.

Zones are listed largest first. -z selects zones, and may be given more than
once.

```
tdns-cli auth stats zone-sizes [flags]
```

### Options

```
  -h, --help           help for zone-sizes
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

