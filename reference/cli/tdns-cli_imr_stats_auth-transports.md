## tdns-cli imr stats auth-transports

Show which transports this resolver uses to reach each auth server

### Synopsis

Show, per authoritative server, how many of the resolver's queries were
answered over each transport (53/UDP and 53/TCP for Do53, DOT, DOQ, and
DOH/2 for DoH over HTTP/2), how many attempts failed (FAIL), how many Do53/UDP
answers were truncated and retried over TCP (TC), and when the server last
answered -- next to the transport signal the server gave (OOTS), so that the
two can be compared. DOH/3, after DOH/2 and shown when some server was asked
over HTTP/3, is how many DoH answers came over HTTP/3 (DOH/2 counts the rest),
and after a slash how many HTTP/3 attempts failed (HTTP/2 may have answered
those), a count with --pct too: "3%/2".

OOTS is the signal as the server gave it: only the transports it named, with
their weights. "none" means it gave none. "alpn:" is an SVCB with an ALPN list
and no weights (each counts as 100), and "set:" an operator's override (imr set
server transport). A stub's row shows its configured signal. Cleartext is udp
and tcp, apart; an older signal's do53:N is shown as what it means, udp:N
tcp:N, and an explicit udp or tcp wins over it. A weight of 1 is marked
(ignored): selection uses only weights above 1. Nor are the udp and tcp
weights shares: Do53 gets what the encrypted weights leave of 100, and tcp
only caps the TCP the resolver would choose on its own, which is none (TCP
after truncation, or forced, ignores it). A port the signal assigns follows
that transport (dot:30 port:1234), udp and tcp included. A record's port
applies to every transport the record names; an older signal's do53 never
takes one. The retry over TCP after truncation goes to the address and port
that truncated, and forced TCP to the tcp port, or 53 when there is none.

The OOTS column is laid out as webby's. A transport the signal sends to
another host (an SVCB record's target) is not in the nameserver's cell: the
cell ends "REDIRECT: <host>", and that host's own row says "TARGET:" and what
is sent there, with weights, ports and paths, once when the nameservers that
send there agree and else each "(from <nameserver>)". When the report has no
row for that host (a zone's report, or a -s that leaves it out), what is
sent there follows it in parentheses: "REDIRECT: <host> (doh:100 path:...)".
The answers sent there are counted in that host's row. A signal read
through an alias (_dns.<ns> SVCB 0 <owner>) starts "ALIAS:" and the names it
led to; the "." in the records there is the last one's host, so what they
send is on its TARGET row, or in parentheses after it when it has none.
"IGNORED: N unvalidated redirects" counts the records with a target left out
because the path to them did not validate Secure, each time the signal was
read.

--pct shows each transport's share of the row's answers instead of a count,
and adds EXPECTED: the shares selection gives a query without PRIVACY (with
--privacy, at the row's level). Without PRIVACY, each encrypted transport gets
its weight as a percentage and Do53 the rest; with PRIVACY (opportunistic or
strict) only the encrypted transports are drawn, in proportion to their
weights. A server's shares still differ from EXPECTED when:
  - its zone has several nameservers. Each server's pick for a query competes
    with the others' on round-trip time, so a pick of a slower transport tends
    to lose the query to another server: the shares lean to the faster ones;
  - few names are asked for. A name always gets the same pick at a server;
  - queries fail and fall back, and when answers come from the cache (they
    send no query).

--privacy shows one row per class of query under each server: "none", "opp."
and "strict" for a client's PRIVACY level, and "internal" for the resolver's
own lookups (DNSKEY and DS for validation, nameserver addresses, transport
signals, priming, and lookups by the scanner, the DSYNC code and the in-process
"imr query"). "tdns-cli imr query", sent over the API, counts as a client's
query without PRIVACY: "none". FAIL and TC are the server's, on its first row.

Each server is one row, however many zones it serves (ZONES); [zone] shows only
the servers of that zone. The per-zone listing of the same counters, attempted
and failed per transport included, is "transport-stats". A stub zone's server
is counted apart from the same name found by resolution, and is marked (stub).

Once the resolver holds more servers that no cached zone lists than
imrengine.tuning.auth-server-slots (default 512), it evicts the least recently
used of them, and keeps what they counted in one row, "(N evicted)", which
TOTAL includes. A server a cached zone lists takes no slot and is not
evicted, nor is one used within twice the query budget, so the servers held
may exceed the slots. [zone] and -s leave that row out.

-s selects servers by name, and may be given more than once: a name selects
that server and every server below it. With none, all servers are shown.
--reset clears the counters after showing them -- ALL of them, every server
and the evicted row, whatever [zone] and -s selected, including those
transport-stats shows -- so the next run covers a new period.

--fails lists, after the table, what the failed attempts were: per server the
latest distinct fails, the latest first, each with the zone asked for, the
transport, the address, the kind of error (timeout, refused, unreachable,
reset, tls, wrong-reply or other), how many there were (COUNT), when the
latest was, what it asked (QUERY), the DNS client's question that led to it
and that client's address (FOR, "internal" when no client's query did), and
its error. PROBES is how many of COUNT were the resolver's own
probes: when every server of a zone is held back after failures, it still
sends a query to one of them now and then. The resolver keeps
imrengine.tuning.auth-fail-details of them per server (default 10, 0 for
none), and the fails in none of them are counted on a line of their own. Of
the servers it has evicted it keeps the 100 latest fails, for all of them
together, marked "(evicted)" after the others. The
HTTP/3 attempts that HTTP/2 was tried after are not in FAIL, nor here.

--sort orders the rows (the TOTAL row is always last):
  label   by the server's DNS labels from the right, TLD first, so that all
          *.root-servers.net. rows are together, and so are all
          *.gtld-servers.net. rows (the default)
  oots    the servers that gave an OOTS signal (anything but "none" in the
          OOTS column) first, then the rest; label order within each group
  name    by name, plain alphabetical
  total   the busiest server first (ties by name)
  last    the most recently used server first (ties by name)
--sort orders the table only; --json prints the rows as the resolver sends them.

```
tdns-cli imr stats auth-transports [zone] [flags]
```

### Options

```
      --fails            List what the failed attempts were: zone, transport, address and error
  -h, --help             help for auth-transports
      --json             Print the report as JSON
      --pct              Show each transport's share of the row's answers instead of counts, and what selection would give (EXPECTED)
      --privacy          One row per class of query: a client's PRIVACY level (none, opp., strict) or internal
      --reset            Clear ALL auth-server counters after showing them
  -s, --server strings   Server name, selecting it and every server below it; may be repeated
      --sort string      Sort the rows by label (DNS labels from the TLD down), oots (servers with an OOTS signal first), name, total or last (default "label")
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

* [tdns-cli imr stats](tdns-cli_imr_stats.md)	 - Show IMR statistics

