## tdns-cli auth stats queries

Show how many queries this auth server got and how it answered

### Synopsis

Show how many queries arrived over each transport, and how many replies had
each response code, since the counting started or the counters were last reset.
doh/3 is DoH over HTTP/3, and doh/2 every other DoH query. NODATA is a
NOERROR. TC is the replies with the TC bit set, which tell the client to ask
again over TCP. "no reply" is the queries that were not answered.

Queries only: NOTIFY and UPDATE are not counted. A zone transfer is one query.

--by-zone shows the same for each zone that has had a query, busiest first, and
-z for the zones named. Both need the level zones. A query counts for the zone
its name is in, whatever the answer, and a query for a zone's DS for the parent
zone when this server has it. "(no zone)" is the queries for names in none of
the server's zones, most of them REFUSED, and those answered without looking
for a zone: for authoritative.arpa, and all that debug-do53-queries-refused
refuses.

Nothing is counted when the level is off: see "stats level".

```
tdns-cli auth stats queries [flags]
```

### Options

```
      --by-zone            Show each zone's counters
  -h, --help               help for queries
      --json               Print the report as JSON
      --reset              Clear all the counters after showing them, of the zones not shown too
  -z, --zone stringArray   Show only this zone's counters; may be repeated, or a list with commas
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

