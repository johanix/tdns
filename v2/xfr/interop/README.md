# xfr interop rig: v2/xfr as primary, BIND 9 and NSD as secondaries

Run from `v2/xfr`:

```
XFR_INTEROP=1 go test -count=1 -v -timeout 30m ./interop/
```

Without `XFR_INTEROP=1` every test is skipped, so `make check-all` needs no
nameserver.

The tests start `named` and `nsd` themselves, unprivileged, on 127.0.0.1 high
ports (the primary also listens on ::1 for one case), with every file under the
test's temporary directory, and stop exactly those processes. They are found on
`PATH`, then in `/opt/local/sbin`; `XFR_INTEROP_NAMED` and `XFR_INTEROP_NSD`
name other binaries. Written against BIND 9.20.20 and NSD 4.13.0.

Every case compares an AXFR from the secondary with what was published.

| file | cases |
|---|---|
| `cases_test.go` | first load, IXFR deltas, removals, the same serial again, large changes, IXFR asked over UDP |
| `refused_test.go` | wrong and unknown TSIG keys, unsigned, sources outside the ACL, hmac-sha512 |
| `history_test.go` | a secondary behind the IXFR history, the byte budget, the 512-version cap |
| `runtime_test.go` | restart of either side, AddZone and RemoveZone while running, bursts |
| `names_test.go` | uncommon names and RR types |
| `scale_test.go` | time and memory on large zones |
| `bugs_test.go` | reproductions of library bugs (fail until fixed) |

## Expected failures

- `TestDuplicateSpellingLostByIXFR/with_IXFR`: the same record published in two
  spellings, then in one, is deleted from the secondary.
- `TestRRsetPast64000Bytes`: a zone with an RRset over 64000 bytes is accepted
  by Publish and can never be transferred.
- `TestNotifyKeyOfTwoTargetsOnOneAddress`: two NOTIFY targets on one address
  with different keys are both signed with the first key.

## Large zones

`XFR_INTEROP_SIZES` is a comma separated list of zone sizes in records, default
`100000`; `0` runs none. 1M records takes about 4 minutes and 9 GB:

```
XFR_INTEROP=1 XFR_INTEROP_SIZES=1000000 go test -count=1 -v -timeout 40m -run TestScale ./interop/
```

Peak RSS of a process never falls, so run one size at a time when reading it.
`TestSendCost` reports what `SendZone` costs per record with no network.

With the race detector, leaving the measurements out:

```
XFR_INTEROP=1 XFR_INTEROP_SIZES=0 go test -count=1 -race -timeout 30m ./interop/
```
