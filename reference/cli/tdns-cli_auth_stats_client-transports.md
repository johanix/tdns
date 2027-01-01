## tdns-cli auth stats client-transports

Show which transports clients use to reach this auth server

### Synopsis

Show how many queries arrived over each transport (53/UDP and 53/TCP
for Do53, DOT, DOQ, and DOH/2 for DoH over HTTP/2), since the counting started
or the counters were last reset. DOH/3, after DOH/2 and shown when some query
came over HTTP/3, is the DoH queries over HTTP/3 (DOH/2 counts the rest).
Queries only: NOTIFY and UPDATE are not counted; zone transfers are.

They are counted only when client-stats is on: authengine.client-stats.enabled,
or "stats level --client-stats" on a running server. There are rows only for
the first clients seen, as many as authengine.tuning.client-stats-slots says
(default 8). A client seen after the rows are taken is counted under
"(other clients)". This is for showing how different resolvers reach the
server, not for production traffic: "stats queries" has the server's own
counters.

--pct shows each transport's share of the row's queries instead of a count.
--privacy shows one row per PRIVACY level a client's queries carried.

-c selects held client rows by address or prefix, and may be given more than
once. With -c only those rows are shown, and TOTAL adds up only them: the
queries of clients without a row cannot be selected and are left out. Without
-c, every held row, "(other clients)" and a TOTAL of every query are shown.
--reset starts a new period after showing the counters -- ALL of them, every
row freed, whatever -c selected.

No query names are recorded.

```
tdns-cli auth stats client-transports [flags]
```

### Options

```
  -c, --client strings   Show only the held client rows of this address or prefix (TOTAL then adds only those); may be repeated
  -h, --help             help for client-transports
      --json             Print the report as JSON
      --pct              Show each transport's share of the row's queries instead of counts
      --privacy          One row per PRIVACY level a client's queries carried (none, opp., strict)
      --reset            Clear ALL counters after showing them
      --sort string      Sort by addr, total or last (default "addr")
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

