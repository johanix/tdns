# The NOTIFY record, and allow-notify through the zone API

**Written 2026-12-06.** Two related features for tdns-auth as a secondary.
Line references are to main at `fbb0687a`.

**Status:** implemented on `claude/notify-received`.

## The problem

A secondary often refuses its primary's NOTIFYs because they come from an
address other than the configured primary: a multi-homed primary, a primary
that sends over IPv6 while it is configured by its IPv4 address, or a signer
in front of the primary. tdns-auth refused them correctly, but said so only in
its log (`NOTIFY(SOA) refused ... reason=source X not permitted by
allow-notify`, `v2/notifyresponder.go:302`). Whoever provisions the zone over
the API could not see the refusal, and could not fix it either: the zone API
had no way to set a zone's allow-notify.

## Part 1: the NOTIFY record

tdns-auth keeps, in memory, per zone that has received a NOTIFY(SOA):

- the last NOTIFY it accepted (time, source address, the SOA serial it
  carried, if any) and how many it has accepted;
- the NOTIFYs it refused, grouped by source address: how many, the first and
  last time, a reason code, the refusal text as logged, and the serial the
  last one carried.

At most 16 refused sources are kept per zone; a new source evicts the one seen
least recently. The record starts again at restart, and its `since` says when
it started. A deleted API zone's record is dropped with it.

Every refusal of a NOTIFY(SOA) for a zone the server holds is recorded, with
one of three reasons:

| reason  | when |
|---------|------|
| `acl`   | the source is not permitted by allow-notify: not a primary (the default), not listed, or BLOCKED |
| `tsig`  | the allow-notify requires a key and the NOTIFY is unsigned, its MAC does not verify, or it is signed with another key |
| `other` | anything else: the zone is in an error state, the server is shutting down, the source address could not be read |

A NOTIFY for a zone the server does not hold is not recorded, nor one for a
name inside a zone. NOTIFY(CDS) and NOTIFY(CSYNC) are a parent's business and
are in the delegation sync log already; NOTIFY(DNSKEY) is not recorded.

### The stats command

```
POST /api/v1/stats
{"Command": "notify-received"}
{"Command": "notify-received", "zones": ["example.com.", "example.net."]}
```

`zones` (FQDNs) is optional and only filters what is returned. The read-only
role may use it, as it may `client-transports`. An unknown stats command
is still an error, so a client can tell a daemon without this command from one
with nothing to report.

```json
{
  "AppName": "tdns-auth", "Time": "2026-12-06T10:16:00Z",
  "Error": false, "ErrorMsg": "",
  "notify_received": {
    "since": "2026-12-06T10:00:00Z",
    "zones": [
      {
        "zone": "example.com.",
        "accepted": {"time": "2026-12-06T10:15:02Z", "source": "192.0.2.1",
                     "serial": 2026120601},
        "accepted_count": 12,
        "refused": [
          {"source": "2001:db8::1", "count": 3,
           "first": "2026-12-06T10:01:00Z", "last": "2026-12-06T10:15:01Z",
           "reason": "acl",
           "detail": "source 2001:db8::1 not permitted by allow-notify",
           "serial": 2026120601}
        ]
      }
    ]
  }
}
```

Zones are sorted by name and only zones that received a NOTIFY are listed;
`zones` is `[]`, not `null`, when there are none. Refused sources come most
recently seen first.

### The CLI

`tdns-cli auth stats notify-received [-z zone]...` (and the same under
`tdns-ncli`) prints the verdict first, then the zones that refused NOTIFYs,
then the rest, in lines of at most 72 columns:

```
1 zone has refused NOTIFYs (2 zones received any)
Since 2026-12-06 10:00:00 (kept in memory, reset at restart)

example.com.
  refused 3 from 2001:db8::1 (acl), last 2026-12-06 10:15:01,
    first 2026-12-06 10:01:00, serial 2026120601
    source 2001:db8::1 not permitted by allow-notify
  accepted 12, last 2026-12-06 10:15:02 from 192.0.2.1,
    serial 2026120601

example.net.
  accepted 4, last 2026-12-06 10:14:00 from 198.51.100.53
```

`--json` prints the report as the API returns it.

## Part 2: allow-notify through the zone API

The zone API's `add` and `modify` take an `allow_notify` list for an API
secondary:

```json
{"Command": "add", "Zone": "example.com.",
 "Primaries": [{"addr": "192.0.2.1:53", "key": "NOKEY"}],
 "allow_notify": [{"Prefix": "192.0.2.1/32", "Key": "NOKEY"},
                  {"Prefix": "2001:db8::1/128", "Key": "NOKEY"}]}

{"Command": "modify", "Zone": "example.com.", "allow_notify": []}
```

| `allow_notify` | on add | on modify |
|----------------|--------|-----------|
| absent (or `null`) | the default: the template's allow-notify or, with none, accept from the primaries | keep what the zone has |
| `[]` | the default | clear the zone's own list, back to the default |
| a list | replaces the default, the template's allow-notify included | replaces the zone's list |

Each entry is validated as the config file's allow-notify is (`ValidateACL`):
an explicit prefix (one address is written /32 or /128; a bare address is
refused and the error says what to write), and a key that is `NOKEY`,
`BLOCKED`, a TSIG key the server has, or the inline TSIG key of the same
request. Peer references are config-file syntax and are refused. A refused
list changes nothing. A primary takes no allow_notify.

The list is the zone's own, beside the template's rather than in it
(`ZoneData.AllowNotifyOverride`). A template re-expansion at reload replaces
the template's part and leaves the zone's own list alone; a modify that sets or
clears the zone's template keeps it too. It is persisted in the dynamic config
as `allow-notify-override:` for every API zone that has one, with or without a
template, and restored at boot. It is not read from the static config, and a
template cannot carry it. A TSIG key it names counts as in use, so the keystore
will not delete it.

`list-dynamic` reports the list the zone decides with in `AllowNotify` (the
zone's own when it has one, else the template's or its own config), and the
zone's own list alone in `AllowNotifyOverride`.

Roles: `add` and `modify` need read-write, as before. The API owner rules
(`docs/2026-11-23-tdns-api-ownership-design.md`) are recorded but not yet
enforced; when they are, allow_notify comes under modify's "own zone only".
