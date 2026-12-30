# What the resolver's cache keeps, and how much

Date: 2026-12-29. Status: implemented.

## Before

The RRset cache held 50,000 entries. When it was full, each new entry
evicted the one closest to its expiry, found by reading the whole cache.

- Storing took longer the fuller the cache, and once it was full every
  answer not in the cache cost a read of all of it.
- What went was wrong. Popular names tend to have short TTLs, so they went
  before names asked for once with a TTL of a day.
- 50,000 entries are 25 to 40 MB, small for a resolver.
- An expired entry stayed until it was asked for again (#127).

## Now

- **The limit is memory**: `imrengine.tuning.cache-size`, in MB, 256 by
  default. It is compared with an estimate of what each entry takes: its
  records' length on the wire, plus constants fitted to the Go heap.
  `TestEntrySize` holds the estimate to the heap. The process takes more,
  because of how Go's garbage collector works: about 500 MB with nothing but
  a full cache of 256 MB, and 800 MB in a resolver kept at its limit (below).
- **SIEVE picks what goes** (Zhang et al., NSDI 2024). Entries are queued in
  the order they were first stored. A hand walks from the oldest to the
  newest, and round again. It spares an entry used since it last passed and
  evicts the first that was not. A hit sets a flag and moves nothing, so
  reading the cache takes no lock it did not take before. The hand moves on
  past what it spares only as other entries are used too: names asked for
  once push out each other, and the hand need not come round again. So an
  entry that was popular and no longer is can stay until it expires.
- **Expired entries go as new ones come.** Each new entry has a second hand
  look at the next two in the queue, and remove those that expired more than
  a minute ago. A cache that nothing is added to does not shrink; nor does
  it grow.
- **A zone is used when its servers are.** The resolver goes by a zone's
  server map, which goes with the zone's NS RRset. Finding the closest zone
  for a query marks the NS RRset used, so a busy zone keeps its servers.

A simulation chose between the policies: 1,000 queries a second for 2
million names by popularity, 50,000 entries, with and without 10,000 names a
second asked for once. Hit rate in percent:

| Policy                  | Alone | With one-time names |
|-------------------------|------:|--------------------:|
| Closest to expiry (old) |   8.8 |                 3.9 |
| LRU                     |  64.8 |                42.2 |
| SIEVE                   |  67.2 |                62.6 |
| S3-FIFO                 |  67.8 |                63.3 |
| No limit                |  75.0 |                   - |

S3-FIFO does no better to speak of, and needs three queues.

## Measured

`tdns-imr` on one core, forwarding to a local `tdns-auth`, with the cache
filled by a minute of names asked for once. It evicts an entry for each new
one all through the measurement.

|                              | Before | After  |
|------------------------------|-------:|-------:|
| Answers in the cache, qps    | 88,800 | 89,200 |
| Not in the cache (UDP), qps  |     12 | 14,500 |

Memory levelled off at 800 MB.

## Two reads that grew with the cache

- `FindClosestKnownZone` read every zone known, for each query sent. It now
  looks up the name, then its parent, and so on up to the root.
- The sweep that bounds the auth servers no zone lists
  (`auth-server-slots`) reads every zone's server map. It now waits for more
  changes when very many servers are held, so its cost per new server stays
  about the same. The resolver can hold up to a sixteenth more servers than
  before for that.

## Also fixed

A `Get` of an expired entry could remove the one that had just replaced it
(#1384). It now removes the entry only if it is still an expired one.

## Not done

- `cache-size` is read at startup, as the other tuning is.
- The zones' validation states (`ZoneMap`) have no limit, as before.
- Applying a nameserver's transport signal still reads every zone's server
  map (`installTransportRRset`), as before.
