/*
 * Copyright (c) 2024 Johan Stenstam, johani@johani.org
 */
package tdns

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"net"
	"os"
	"path"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

var lg = Logger("zones")

// ErrZoneNotReady is returned by GetOwner/GetRRset when the zone data
// has not been loaded yet (zd.Ready == false). Callers that need to
// handle initial-load gracefully can check with errors.Is.
var ErrZoneNotReady = errors.New("zone data is not yet ready")

// Refresh reloads the zone: from its file for a primary, from an upstream for a
// secondary. ctx bounds the whole operation -- primary resolution, the SOA
// probe, and the transfer itself -- so a shutdown or a cancelled request stops
// in-flight work instead of running to completion against a dead engine.
// persistedZoneFilePath is where this zone's copy lives on disk, or "" when it
// has none. The derivation is the one zoneDataToZoneConf already uses, and it
// must stay that way: an API-managed zone never sets zd.Zonefile itself --
// WriteDynamicZoneFile derives <zonedirectory>/<zone>.zone internally and does
// not write the path back -- so keying only on the field would miss precisely
// the zones that are persisted through the API.
func (zd *ZoneData) persistedZoneFilePath(conf *Config) string {
	if zd == nil {
		return ""
	}
	if zd.Zonefile != "" {
		return zd.Zonefile
	}
	if conf != nil && conf.ShouldPersistZone(zd) {
		return GetDynamicZoneFilePath(zd.ZoneName, conf.DynamicZones.ZoneDirectory)
	}
	return ""
}

// adoptPersistedCopyAtFirstBind loads a secondary's persisted zone file before
// its first transfer is attempted.
//
// Only at first bind. Once a snapshot is published the file is not consulted
// again: a later failed refresh must not roll the zone back to disk, because
// the file can be older than what is in memory.
//
// Deliberately silent about its outcome. The file copy is a floor, not a
// result: whatever happens next -- transfer succeeds and replaces it, serial
// is unchanged and it stands, primary is unreachable and it keeps the zone
// answering -- is what Refresh reports. Reporting "updated" for a copy that
// came off our own disk would make the refresh engine write it straight back
// out again.
//
// The expire clock is NOT started here. Adopting a file is not evidence that
// the primary is alive; only a usable SOA is (see noteSuccessfulRefresh). A
// zone that loads from disk and never reaches its primary again is Option 3
// in the brief: it holds a copy whose confirmation timestamp comes from the
// database, or from load time when there is none.
func (zd *ZoneData) adoptPersistedCopyAtFirstBind(ctx context.Context, verbose, debug bool, dynamicRRs []*core.RRset, conf *Config) {
	if zd == nil || zd.publishedSnapshot() != nil {
		return
	}
	fname := zd.persistedZoneFilePath(conf)
	if fname == "" {
		return
	}
	if _, err := os.Stat(fname); err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			// A copy we cannot reach -- a directory we may not search, a path
			// through a file -- is a fault in this server's own storage, not a
			// missing copy, and ERROR like a copy that cannot be read (below).
			// At DEBUG it would go unreported whenever the transfer after it
			// backs off quietly.
			lg.Error("could not reach persisted zone copy at first bind, continuing to transfer",
				"zone", zd.ZoneName, "file", fname, "err", err)
			return
		}
		// No copy yet: a zone added through the API in this process has not
		// written one, and a config-declared secondary may never have
		// transferred. Nothing to adopt, and not an error.
		lg.Debug("no persisted copy to adopt at first bind", "zone", zd.ZoneName, "file", fname)
		return
	}

	// FetchFromFile takes no path argument -- it reads zd.Zonefile directly.
	// Deriving the path without assigning it would stat "" on exactly the
	// zones this exists for.
	if zd.Zonefile == "" {
		zd.Zonefile = fname
	}

	if _, err := zd.FetchFromFile(ctx, verbose, debug, false, dynamicRRs); err != nil {
		// Not fatal, and not this function's business to report: the transfer
		// below is still the zone's primary route to data, and it may well
		// succeed. A zone that can neither load nor transfer surfaces through
		// the transfer's own error.
		//
		// Except a copy that cannot be read: that is a fault in this server's
		// own storage, whatever the transfer does next, and ERROR. FetchFromFile
		// leaves a read failure to its caller to log, and on the refresh path
		// that is noteRefreshFailure; here it is this line.
		var se *refreshStageError
		if errors.As(err, &se) && se.stage == refreshStageFile {
			lg.Error("could not read persisted zone copy at first bind, continuing to transfer",
				"zone", zd.ZoneName, "file", fname, "err", err)
			return
		}
		lg.Warn("could not adopt persisted zone copy at first bind, continuing to transfer",
			"zone", zd.ZoneName, "file", fname, "err", err)
		return
	}
	lg.Info("adopted persisted zone copy at first bind",
		"zone", zd.ZoneName, "file", fname, "serial", zd.IncomingSerial)
	// Also a signing secondary's: its file carries the serial it served, not
	// the primary's.
	zd.relayCopyUnconfirmed.Store(Globals.App.Type == AppTypeAgent && !zoneMayOriginateContent(zd) ||
		Globals.App.Type == AppTypeAuth && zoneMayOriginateContent(zd))

	// The copy is in memory, so its serial is known and the recorded
	// confirmation can be matched against it. Only on this path: a copy that
	// arrives by transfer is stamped fresh by DoTransfer instead.
	zd.restoreRefreshStateAtFirstBind()
}

// relayCopyNeedsTransfer reports whether a tdns-agent relay still serves a
// copy no installed transfer has replaced: the one it adopted from disk at
// first bind, or the one it wrote itself before a change ended its origination
// (markRelayCopyIfOriginationEnded). Such a copy is replaced by a forced
// transfer at the first usable SOA, whatever the serials say, and only a
// transfer whose publish installed it confirms the copy.
//
// A relay serves what it received at the serial it received it with (#1157),
// but a copy written by an agent from before #1157 carries a serial the agent
// counted itself, which names none of the upstream's versions. Compared with
// the upstream's serial it misleads every way. Ahead, DoTransfer never asks
// for a transfer, and the relay misses every upstream change until the
// upstream's serial passes it. Behind, an IXFR from it applies a delta to the
// wrong base. Equal, the copy looks current, and a transfer at that serial is
// discarded as unchanged. A forced transfer is a full one, never discarded.
//
// The cost is one full transfer per relayed zone after each start, also for a
// copy that did carry the upstream's serial: nothing in a copy says which
// agent wrote it. The caller asks only after a usable SOA: the placeholder 0
// that comes without one is no serial, and forces nothing.
//
// The same holds for a tdns-auth signing secondary's saved copy, whose serial
// is the one it served. Its first load is forced anyway, so this matters when
// that transfer failed.
func (zd *ZoneData) relayCopyNeedsTransfer() bool {
	return zd.relayCopyUnconfirmed.Load()
}

func (zd *ZoneData) Refresh(ctx context.Context, verbose, debug, force bool, conf *Config) (bool, error) {
	return zd.refresh(ctx, verbose, debug, force, conf, nil)
}

// followResolvedPrimaries re-resolves the zone's configured primaries and, if
// any resolve, makes them its upstreams (D1). A reload replaces PrimariesConf
// and Upstreams under zd.mu, and the TSIG reference count reads them under it,
// so this reads and writes them under zd.mu too. The lookups run without the
// lock. If a reload replaced the primaries during the lookup, the result
// describes the old ones and is dropped: the reload set fresh upstreams, and
// the next refresh resolves the new list. The caller must not hold zd.mu.
func (zd *ZoneData) followResolvedPrimaries(ctx context.Context, imr *Imr) {
	zd.mu.Lock()
	primaries := zd.PrimariesConf
	zd.mu.Unlock()
	if len(primaries) == 0 {
		return
	}
	res := resolvePrimaries(ctx, imr, primaries)
	if len(res.Resolved) == 0 {
		lg.Warn("zone refresh: no primary resolved this cycle, will retry next refresh", "zone", zd.ZoneName, "unresolved", res.Unresolved)
		return
	}
	zd.setUpstreamsFor(primaries, res.Resolved)
}

// setUpstreamsFor makes resolved the zone's upstreams if primaries, the list
// they were resolved from, is still the zone's PrimariesConf: the same list,
// not merely equal contents, since a reload installs a fresh copy. It takes
// zd.mu and reports whether it wrote.
func (zd *ZoneData) setUpstreamsFor(primaries, resolved []PeerConf) bool {
	zd.mu.Lock()
	defer zd.mu.Unlock()
	if len(primaries) == 0 || len(zd.PrimariesConf) != len(primaries) || &zd.PrimariesConf[0] != &primaries[0] {
		return false
	}
	zd.Upstreams = resolved
	return true
}

// refresh is Refresh with the pool's transfer gate threaded in. A nil gate is
// ungated; see transferGate for why the cap sits around the transfer rather
// than around this call.
func (zd *ZoneData) refresh(ctx context.Context, verbose, debug, force bool, conf *Config, gate *transferGate) (bool, error) {
	var updated bool

	// Before anything this refresh reads: a relay-copy mark made after this
	// point must outlive the refresh (relayCopyMarks).
	marks := zd.relayCopyMarks.Load()

	// Collect dynamic RRs before refresh (they will be lost during refresh)
	dynamicRRs := zd.CollectDynamicRRs(conf)

	// zd.Logger.Printf("zd.Refresh(): refreshing zone %s (%s) force=%v.", zd.ZoneName,
	// 	ZoneTypeToString[zd.ZoneType], force)

	// Belt and braces: the zone name is canonicalised where the ZoneData is
	// built, but a zone that reached here by some other route must not serve
	// with a name its own owner map is not keyed by. See normalizeZoneName.
	zd.normalizeZoneName()

	switch zd.ZoneType {
	case Primary:
		// zd.Logger.Printf("zd.Refresh(): Should reload zone %s from file %s", zd.ZoneName, zd.ZoneFile)

		updated, err := zd.FetchFromFile(ctx, verbose, debug, force, dynamicRRs)
		if err != nil {
			return false, err
		}
		return updated, err

	case Secondary:
		// Before any network work: if this is the zone's first bind and a
		// persisted copy exists on disk, adopt it. A restart that coincides
		// with an unreachable primary then serves the copy it already has
		// instead of nothing at all -- which is the whole point of
		// `storage: persistent` for a secondary, and did not happen before,
		// because this branch only ever transferred.
		zd.adoptPersistedCopyAtFirstBind(ctx, verbose, debug, dynamicRRs, conf)

		// D1: re-resolve hostname primaries each refresh, so a transient
		// resolution failure self-heals and a changed primary address is
		// followed. Literal-IP primaries pass through unchanged (no lookup). If
		// nothing resolves this cycle (IMR not up yet at startup, or the name is
		// temporarily unreachable), keep the previous upstreams; DoTransfer then
		// surfaces a refresh error and we retry next cycle — never a permanent
		// quarantine.
		zd.followResolvedPrimaries(ctx, conf.Internal.ImrEngine)
		do_transfer, upstream_serial, usableSOA, err := zd.doTransfer(ctx, conf)
		if err != nil {
			return false, err
		}
		if usableSOA && !force && zd.relayCopyNeedsTransfer() {
			lg.Info("replacing an unconfirmed saved copy with a full transfer",
				"zone", zd.ZoneName, "incoming_serial", zd.IncomingSerial, "upstream_serial", upstream_serial)
			force = true
		}
		// A usable SOA that left the copy expired is an older serial from the
		// primaries (doTransfer): take their zone.
		if usableSOA && !force && zd.HasExpired() {
			lg.Warn("zone has expired and no upstream has a newer copy, taking theirs",
				"zone", zd.ZoneName, "incoming_serial", zd.IncomingSerial, "upstream_serial", upstream_serial)
			force = true
		}

		if do_transfer || force {
			if do_transfer {
				lg.Info("upstream serial has increased", "zone", zd.ZoneName, "old", zd.IncomingSerial, "new", upstream_serial)
			} else if force {
				lg.Debug("forced retransfer regardless of SOA serial", "zone", zd.ZoneName)
			}
			updated, err = zd.fetchFromUpstream(ctx, verbose, debug, force, dynamicRRs, conf, gate, marks)
			if err != nil {
				// DEBUG: the caller's noteRefreshFailure logs the one ERROR
				// for this refresh, with every upstream and its error.
				lg.Debug("FetchZone failed", "zone", zd.ZoneName, "upstream", firstUpstreamAddr(zd.Upstreams), "err", err)
				return false, err
			}
			// Re-stamp, now that IncomingSerial names the copy we actually
			// hold. DoTransfer stamped the serial we held at probe time, which
			// is the right answer if the transfer then fails -- we keep that
			// copy and the primary was alive. Once the transfer succeeds it is
			// the wrong answer: the row would describe a copy that no longer
			// exists, and the identity check at the next first bind would
			// discard a perfectly good confirmation and restart the whole
			// expire budget from load time.
			zd.noteSuccessfulRefresh(zd.IncomingSerial)
			return updated, nil // zone updated, no error
		}

		lg.Debug("upstream serial is unchanged", "zone", zd.ZoneName, "serial", zd.IncomingSerial)

	default:
		return false, fmt.Errorf("error: cannot refresh zone %s of unknown type %d", zd.ZoneName, zd.ZoneType)
	}

	return false, nil
}

// firstUpstreamAddr returns the first transfer target, or "" if none configured.
func firstUpstreamAddr(upstreams []PeerConf) string {
	if len(upstreams) == 0 {
		return ""
	}
	return upstreams[0].Addr
}

// Compile-time bounds for the two refresh deadlines, applied when
// service.probetimeout / service.transfertimeout are not configured.
//
// They are far apart, and the distance is the point (#502). The two bound
// different populations: a primary that is unreachable dies in the SOA probe
// and NEVER reaches a transfer, while a transfer only starts once a primary has
// just answered. So a single generous bound would make every dead upstream cost
// the budget that exists for a legitimate slow AXFR of a large zone -- which,
// at first load, is spent on the refresh engine's own goroutine with every
// other zone waiting behind it. That was the 2026-09-04 outage.
const (
	defaultProbeTimeout    = 5 * time.Second
	defaultTransferTimeout = 300 * time.Second
)

// probeTimeout bounds ONE SOA probe against ONE upstream. Signed-int read with
// a positive gate, as the refresh clamps do: a negative value in the config
// falls back to the default rather than wrapping.
func probeTimeout() time.Duration {
	if cfg := ConfLive().ProbeTimeout; cfg > 0 {
		return time.Duration(cfg) * time.Second
	}
	return defaultProbeTimeout
}

// transferTimeout bounds ONE inbound zone transfer from ONE upstream.
func transferTimeout() time.Duration {
	if cfg := ConfLive().TransferTimeout; cfg > 0 {
		return time.Duration(cfg) * time.Second
	}
	return defaultTransferTimeout
}

// A lost SOA probe is tried once more before the refresh gives up on it (#1010).
//
// Several zones refreshing at once from one listener -- a restart, a NOTIFY
// burst, a key roll -- can send it more datagrams in a moment than its UDP
// receive buffer holds, and the ones that do not fit are dropped without a word.
// The prober sees a probe that is never answered; until now that failed the
// refresh and the zone was served stale until the next one, minutes away. The
// buffer has drained long before a second probe a few seconds later, so the
// second probe is the cheap cure.
//
// The wait before the retry is short and jittered, and not the zone's SOA RETRY:
// that is how long a failed REFRESH waits for its next try, and it still
// applies to a probe that stays lost. The jitter keeps the probes that were lost
// together from being sent together again.
//
// The price is paid only by a refresh that was going to fail anyway: a UDP
// upstream that stays silent now takes two probe budgets and the wait to fail,
// where it took one. That is the same worker (or, at first load, the engine
// goroutine) for longer, by one probe budget plus the wait, per such zone.
//
// The policy is held behind an atomic pointer so that a test can change it while
// refresh workers of an earlier test are still winding down.
type probeRetryPolicy struct {
	retries int           // extra passes over the upstreams that did not answer
	delay   time.Duration // minimum wait before each; up to twice that is used
}

var probeRetry atomic.Pointer[probeRetryPolicy]

func currentProbeRetry() probeRetryPolicy {
	if p := probeRetry.Load(); p != nil {
		return *p
	}
	return probeRetryPolicy{retries: 1, delay: time.Second}
}

// wait is the delay before a retry pass: base plus up to the same again, drawn
// from the engine's jitter source.
func (p probeRetryPolicy) wait() time.Duration {
	if p.delay <= 0 {
		return 0
	}
	refreshJitterMu.Lock()
	defer refreshJitterMu.Unlock()
	return p.delay + time.Duration(refreshJitter.Int63n(int64(p.delay)))
}

// soaProbeUnanswered reports whether a failed SOA probe is one that a second
// try can cure: a UDP datagram that got no answer inside the probe's budget.
//
// Nothing else qualifies. A refused connection, a TSIG failure or a TLS failure
// gives the same answer again, and a stream that timed out is not a lost
// datagram: TCP retransmits for itself, so a second attempt would only make a
// dead peer cost the refresh a second budget for nothing.
//
// budgetSpent is whether the probe's own deadline had passed when the exchange
// returned. It is needed because exchangeCancellable closes the connection when
// that deadline fires, so the read usually fails with "use of closed network
// connection" rather than "i/o timeout" -- which says nothing by itself about
// whether the budget ran out or the socket was shut for another reason.
func soaProbeUnanswered(network string, err error, budgetSpent bool) bool {
	if network != "" && !strings.HasPrefix(network, "udp") {
		return false
	}
	switch refreshErrorKind(err) {
	case "timeout":
		return true
	case "closed":
		return budgetSpent
	}
	return false
}

// setUpstreamFailure records f, replacing an earlier entry for the same
// upstream: a probe that was retried is ONE failure of that upstream, the later
// attempt's, and not a line per attempt.
func setUpstreamFailure(failures []upstreamFailure, f upstreamFailure) []upstreamFailure {
	for i := range failures {
		if failures[i].addr == f.addr {
			failures[i] = f
			return failures
		}
	}
	return append(failures, f)
}

// Return shouldTransfer, new upstream serial, error
//
// The SOA probe iterates zd.Upstreams, advancing to the next address whenever
// the current one does not yield a usable SOA — a transport error OR a
// non-usable rcode (REFUSED/SERVFAIL/NXDOMAIN/empty). Different primaries are
// independent servers that may answer differently (e.g. per-primary ACLs), so
// one primary refusing does not mean the zone is unavailable from a sibling.
// A usable NOERROR+SOA with the serial we hold or a newer one is honoured
// (transfer decided on serial). One with an older serial is passed over for the
// next primary; it counts only when no primary does better and the copy gives
// way (it has expired, or its serial is not the primaries'), and then refresh()
// forces the transfer. If every primary answered but none gave a usable SOA, we
// back off quietly (no transfer, no error); only all-unreachable is a hard
// error.
//
// A pass that ends with no usable SOA, and with some upstream whose probe got no
// answer over UDP, is followed by a second pass over just those upstreams (see
// probeRetryPolicy). It comes after the whole first pass, so a quiet upstream
// never holds up a healthy sibling.
func (zd *ZoneData) DoTransfer(ctx context.Context, conf *Config) (bool, uint32, error) {
	transfer, serial, _, err := zd.doTransfer(ctx, conf)
	return transfer, serial, err
}

// doTransfer is DoTransfer that also reports whether a primary gave a usable
// SOA. Without one the serial is a placeholder 0, not a serial: every primary
// answering with an unusable rcode returns (false, 0, false, nil), and a
// genuine SOA can carry serial 0. When the primaries only have an older serial
// it is returned, but counts as usable only for a copy that gives way to it.
func (zd *ZoneData) doTransfer(ctx context.Context, conf *Config) (bool, uint32, bool, error) {
	if zd == nil {
		panic("DoTransfer: zd == nil")
	}

	if len(zd.Upstreams) == 0 {
		return false, 0, false, fmt.Errorf("DoTransfer: zone %s has no upstreams configured", zd.ZoneName)
	}

	// zd.Upstreams is mutated in place under zd.mu by the refresh engine, so
	// range over a copy rather than the live slice.
	zd.mu.Lock()
	upstreams := make([]PeerConf, len(zd.Upstreams))
	copy(upstreams, zd.Upstreams)
	zd.mu.Unlock()

	// The source to bind on the probes, resolved once for the zone. Read here
	// rather than in phase 1: it consults the zone and the KeyDB, not conf, so
	// it does not belong with the config reads, and it is the same call ZoneTransferIn
	// makes for the transfer that follows.
	//
	// The probe has to bind it too. Binding on the AXFR alone means a primary
	// that only permits the published address answers the transfer and refuses
	// -- or never sees -- the probe, and since every refresh begins with a probe
	// the zone then never transfers at all. See #409.
	probeSrcs, probeSrcTier := zd.EffectiveTransferSrcWithSource()

	// Phase 1 -- resolve everything that reads config, in one pass, with NO
	// network I/O. Each upstream's TLS and TSIG material is resolved together,
	// here, and the probes below use what this pass resolved: resolving it
	// inside the probe loop would hand an upstream material from whatever the
	// daemon holds when its turn comes, a probe or two of blocking later.
	// (Same shape as ProbeUpstreamSerials; this is the live path that
	// motivated it.)
	//
	// NOT under confMu. This runs on the refresh engine's goroutine at a zone's
	// first load, and that goroutine is the only one that drains RefreshZoneCh,
	// which a reload fills while it holds confMu (ParseZones sends one refresher
	// per zone and waits for room). An engine waiting here for the read lock
	// leaves the reload waiting for the engine with the lock held: neither
	// moves, and every other confMu user is stuck behind them (#1149).
	//
	// Nothing here is something a reload replaces. The upstreams are this
	// zone's own copy, passed in. The client certificate is this daemon's own,
	// read once at startup (DnsEngine). The TSIG store is one object for the
	// life of the process, its contents under its own lock
	// (ensureTsigKeyStore). What is given up is that all the upstreams' keys
	// come from one config generation; each probe and transfer is signed with
	// its own upstream's key, so nothing depends on it.
	type probePlan struct {
		up       PeerConf
		upstream string
		client   *dns.Client
		keyName  string
		tsigAlgo string
		err      error // config-resolution failure; this upstream is skipped
	}
	plans := make([]probePlan, 0, len(upstreams))

	for _, up := range upstreams {
		p := probePlan{up: up, upstream: up.Addr}
		if _, _, err := net.SplitHostPort(p.upstream); err != nil {
			// If error, assume no port was specified
			p.upstream = net.JoinHostPort(p.upstream, defaultPortForPeer(up))
			lg.Debug("DoTransfer: no port specified for upstream, using transport default", "zone", zd.ZoneName, "upstream", p.upstream)
		}
		p.client = new(dns.Client)
		// miekg tightens the socket deadlines to the EARLIER of the client's own
		// Timeout and the context's, and with Timeout unset that is its 2s
		// default -- so a configured probe budget LARGER than 2s would be
		// silently inert, and service.probetimeout would look like it did
		// nothing. Set it here; the per-attempt context in phase 2 still bounds
		// the dial and is what carries cancellation.
		p.client.Timeout = probeTimeout()
		// XoT peer: probe the SOA over the same verified-TLS channel the
		// transfer itself will use (same pin/dane/pkix gate).
		if tlsCfg, terr := conf.ClientTLSConfigForPeer(up); terr != nil {
			p.err = &peerConfigError{err: terr}
			plans = append(plans, p)
			continue
		} else if tlsCfg != nil {
			p.client.Net = "tcp-tls"
			p.client.TLSConfig = tlsCfg
		}
		provider, algo, serr := TsigMaterialForPeer(up.Key, conf)
		if serr != nil {
			p.err = &peerConfigError{err: serr}
			plans = append(plans, p)
			continue
		}
		p.client.TsigProvider = provider // nil for NOKEY => plain exchange (no MAC)
		if provider != nil {
			p.keyName, p.tsigAlgo = up.Key, algo
		}
		plans = append(plans, p)
	}

	// Phase 2 -- network only. Nothing here reads shared config.
	sawResponse := false
	var lastErr error
	// The addresses actually probed. An operator reading the zone's
	// RefreshError needs to know WHICH primaries were tried, not just how
	// many (#502).
	var tried []string
	// Each upstream's own error, for the one ERROR the refresh logs. lastErr
	// keeps only the last one.
	var failures []upstreamFailure
	// The serial of a primary that is behind the copy we hold.
	var olderSerial uint32
	sawOlder := false
	// The upstreams to probe in the pass that is running: all of them in the
	// first, and in a retry pass only those whose probe got no answer.
	pending := make([]int, len(plans))
	for i := range plans {
		pending[i] = i
	}
	retry := currentProbeRetry()
	for pass := 0; ; pass++ {
		// Upstreams whose probe in this pass got no answer, in a way a second try
		// can cure (soaProbeUnanswered).
		var unanswered []int
		for _, i := range pending {
			p := &plans[i]
			up, upstream := p.up, p.upstream

			if p.err != nil {
				lg.Error("DoTransfer: peer config setup failed, trying next upstream", "zone", zd.ZoneName, "upstream", upstream, "key", up.Key, "err", p.err)
				lastErr = fmt.Errorf("%s: %w", upstream, p.err)
				failures = append(failures, newUpstreamFailure(upstream, p.err))
				continue
			}
			// Nobody is waiting for this result any more; stop walking upstreams.
			if cerr := ctx.Err(); cerr != nil {
				return false, 0, false, fmt.Errorf("DoTransfer %s: %w", zd.ZoneName, cerr)
			}

			// Fresh message per attempt: TSIG signing adds an RR with a per-attempt
			// timestamp and this upstream's key. Stamped here, not during the
			// snapshot above: the probes are sequential and each can block until it
			// times out, so a timestamp taken in phase 1 could be outside the fudge
			// window by the time a later message is sent, and the peer would answer
			// BADTIME.
			m := new(dns.Msg)
			m.SetQuestion(zd.ZoneName, dns.TypeSOA)
			if p.keyName != "" {
				StampTsigForPeer(m, p.keyName, p.tsigAlgo)
			}
			c := p.client
			// Bind the source here, in phase 2, and not in the snapshot above: for
			// a hostname upstream the pick has to resolve it, and phase 1 does no
			// network I/O by design -- it runs on the engine's goroutine, and a
			// resolver timeout there would stall the engine's whole queue.
			if src := bindClientSrc(ctx, c, upstream, probeSrcs); src != nil {
				lg.Debug("DoTransfer: SOA probe binding source address",
					"zone", zd.ZoneName, "upstream", upstream, "src", src.String(),
					"net", c.Net, "from", probeSrcTier)
			} else if len(probeSrcs) > 0 {
				// Not an error -- an operator naming only one family must not
				// thereby break every upstream in the other -- but the probe then
				// leaves from whatever the route picks, which is exactly what
				// transfer-src is configured to prevent. Say so rather than
				// letting it be invisible until an ACL refuses.
				lg.Warn("DoTransfer: no configured transfer-src matches this upstream's family; probing unbound",
					"zone", zd.ZoneName, "upstream", upstream, "configured", probeSrcs, "from", probeSrcTier)
			}
			// Bound THIS attempt, not the walk. miekg's default is 2s per exchange,
			// which is tight for a slow-but-alive primary; this makes the budget
			// explicit and configurable without letting it grow into the transfer
			// budget. See the note on defaultProbeTimeout.
			probeCtx, cancelProbe := context.WithTimeout(ctx, probeTimeout())
			// exchangeCancellable, not ExchangeContext: the latter hands the context
			// to the dial and then only tightens the socket deadlines with it -- it
			// never watches ctx.Done() -- so a read already in flight runs to the
			// probe budget no matter what the caller does. That was tolerable while
			// the budget was miekg's 2s default; making it configurable (and 5s by
			// default, so a slow-but-alive primary is not cut off) would otherwise
			// have made every shutdown wait out an in-flight probe. This closes the
			// connection on cancellation instead, and it honours c.Dialer, so the
			// transfer-src binding below and the XoT client survive it (#409).
			r, _, err := exchangeCancellable(probeCtx, c, m, upstream)
			// Read before cancelProbe, which ends the context whatever happened.
			budgetSpent := errors.Is(probeCtx.Err(), context.DeadlineExceeded)
			cancelProbe()
			// Once per upstream, not once per attempt: it is the list of who was
			// asked, in the error an operator reads.
			if pass == 0 {
				tried = append(tried, upstream)
			}
			if err != nil {
				// A cancelled exchange is not a sick primary: every sibling would
				// fail the same way. Ask the PARENT context rather than the error --
				// the per-attempt deadline above also surfaces as DeadlineExceeded,
				// and THAT one means "this upstream did not answer in time, try the
				// next", which is the whole point of bounding the attempt instead of
				// the walk. Testing errors.Is(err, DeadlineExceeded) here would
				// abandon every remaining sibling the moment one primary went quiet.
				if cerr := ctx.Err(); cerr != nil {
					return false, 0, false, fmt.Errorf("DoTransfer %s: %w", zd.ZoneName, cerr)
				}
				// Transport failure (or a TSIG response-verify failure) — try the next sibling.
				lg.Warn("DoTransfer: SOA probe failed, trying next upstream", "zone", zd.ZoneName, "upstream", upstream, "err", err)
				// Wrapped with the address: this error becomes the zone's
				// RefreshError, and "i/o timeout" on its own tells an operator
				// nothing about WHICH primary is unreachable (#502).
				lastErr = fmt.Errorf("%s: %w", upstream, err)
				failures = setUpstreamFailure(failures, newUpstreamFailure(upstream, err))
				if soaProbeUnanswered(c.Net, err, budgetSpent) {
					unanswered = append(unanswered, i)
				}
				continue
			}
			sawResponse = true
			switch r.MsgHdr.Rcode {
			case dns.RcodeSuccess:
				if len(r.Answer) == 0 {
					lg.Debug("DoTransfer: NOERROR but empty answer section, trying next upstream", "zone", zd.ZoneName, "upstream", upstream)
					continue
				}
				if soa, ok := r.Answer[0].(*dns.SOA); ok {
					lg.Info("DoTransfer: serial check", "zone", zd.ZoneName, "upstream", upstream, "notify_serial", soa.Serial, "incoming_serial", zd.IncomingSerial, "current_serial", zd.CurrentSerial)
					// The serial we hold, or a newer one: this is the
					// RFC's proof the primary is alive, and the only thing
					// that advances the expire clock. The serial-unchanged
					// arm matters most -- it is the case that confirms
					// without transferring anything, and the one a
					// nil-error test cannot tell apart from
					// all-primaries-REFUSED.
					//
					// serialNewer, not `>`: SOA serials are mod-2^32 and
					// wrap (RFC 1982). A plain comparison reads the first
					// serial after a wrap as OLDER than the one we hold, so
					// the secondary stops transferring and serves stale data
					// until someone forces a retransfer. Every other serial
					// comparison in the tree already goes through this
					// helper; this one did not.
					newer := serialNewer(soa.Serial, zd.IncomingSerial)
					if newer || soa.Serial == zd.IncomingSerial {
						zd.noteSuccessfulRefresh(zd.IncomingSerial)
						return newer, soa.Serial, true, nil
					}
					// An older one confirms nothing: the primary lags its
					// siblings, or has gone back (restored from a backup,
					// say). Renewing on it would keep our copy served for
					// good, and never ask a sibling for a current one.
					lg.Info("DoTransfer: upstream serial is older than ours, trying next upstream",
						"zone", zd.ZoneName, "upstream", upstream, "upstream_serial", soa.Serial, "incoming_serial", zd.IncomingSerial)
					olderSerial, sawOlder = soa.Serial, true
					continue
				}
				// NOERROR but the first answer is not a SOA — try the next sibling.
				continue
			default:
				// REFUSED / SERVFAIL / NXDOMAIN / etc. This primary will not give a
				// usable SOA, but a sibling may (e.g. differing per-primary ACLs).
				lg.Debug("DoTransfer: non-usable SOA rcode, trying next upstream", "zone", zd.ZoneName, "upstream", upstream, "rcode", dns.RcodeToString[r.MsgHdr.Rcode])
				continue
			}
		}

		// Only a pass that found no usable SOA gets here (one that did returned),
		// so this is the point to ask whether a lost probe is worth another try.
		if len(unanswered) == 0 || pass >= retry.retries {
			break
		}
		delay := retry.wait()
		lg.Info("DoTransfer: SOA probe got no answer, retrying", "zone", zd.ZoneName,
			"upstreams", len(unanswered), "attempt", pass+2, "delay", delay.Round(time.Millisecond))
		timer := time.NewTimer(delay)
		select {
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
			return false, 0, false, fmt.Errorf("DoTransfer %s: %w", zd.ZoneName, ctx.Err())
		}
		pending = unanswered
	}

	if sawOlder {
		// No primary is current. A copy that has expired, or whose serial is
		// not the primaries' (relayCopyNeedsTransfer), gives way to what they
		// have, so that the zone is not left dark: that is reported as a usable
		// SOA, and refresh() forces the transfer.
		giveWay := zd.HasExpired() || zd.relayCopyNeedsTransfer()
		if !giveWay {
			lg.Warn("DoTransfer: no upstream has our serial or a newer one, keeping the copy until it expires",
				"zone", zd.ZoneName, "upstream_serial", olderSerial, "incoming_serial", zd.IncomingSerial)
		}
		return false, olderSerial, giveWay, nil
	}
	if sawResponse {
		// At least one primary answered, but none gave a usable SOA (e.g. all
		// REFUSED). Back off quietly — no transfer this cycle, not an error.
		return false, 0, false, nil
	}
	// No primary was even reachable.
	//
	// Counted from the snapshot taken under zd.mu at the top, not from
	// zd.Upstreams: the engine rewrites that slice in place on every refresh
	// that re-resolves a hostname primary, so reading it here races -- and would
	// report a count that does not match the addresses actually tried.
	//
	// DEBUG: the caller's noteRefreshFailure logs the one ERROR for this
	// refresh, and it names every upstream with its own error.
	lg.Debug("DoTransfer: SOA probe failed on all upstreams (unreachable)", "zone", zd.ZoneName,
		"count", len(upstreams), "upstreams", strings.Join(tried, ", "), "err", lastErr)
	return false, 0, false, &upstreamsFailedError{stage: refreshStageProbe, failures: failures,
		err: fmt.Errorf("SOA probe of %s failed: no response from any of %d upstream(s) [%s]: %w",
			zd.ZoneName, len(upstreams), strings.Join(tried, ", "), lastErr)}
}

// newTransferScratchZone builds the throwaway ZoneData an inbound AXFR is
// received into. The transfer must not write into the live zone until it has
// succeeded, so it lands here first and is flipped in afterwards.
//
// It is a PARTIAL copy, and that is the trap: anything ZoneTransferIn reads off
// its receiver has to be listed here, or the transfer silently runs without it.
// transfer-src was added to ZoneData and to the config, plumbed all the way
// through provisioning, persistence and reload -- and then dropped here, one
// line before the call that uses it. The feature was inert on every AXFR while
// looking correct everywhere an operator could inspect it.
//
// TransferSrc is resolved on the LIVE zone rather than copied raw: the live zone
// is the one holding both the per-zone value and the KeyDB carrying the global
// default, so this hands over an already-resolved list and the scratch zone does
// not need a KeyDB of its own.
//
// Anything added to ZoneTransferIn's reads of zd belongs in this function.
func newTransferScratchZone(zd *ZoneData) ZoneData {
	srcs, tier := zd.EffectiveTransferSrcWithSource()
	return ZoneData{
		ZoneName:        zd.ZoneName,
		ZoneType:        zd.ZoneType,
		ZoneStore:       zd.ZoneStore,
		IncomingSerial:  zd.IncomingSerial,
		CurrentSerial:   zd.CurrentSerial,
		Logger:          zd.Logger,
		Verbose:         zd.Verbose,
		Debug:           zd.Debug,
		Options:         zd.optionsForIncoming(),
		TransferSrc:     srcs,
		TransferSrcTier: tier,
		Ready:           true, // this is only used by the checks for changes to DNSKEYs, HSYNC, etc.
		// FoldCase:       zd.FoldCase, // Must be here, as this is an instruction to the zone reader
	}
}

// zoneFileLooksUntouched answers the cheap half of "did the file change?": has
// anything written to this file at all since tdns last looked at it?
//
// It is a CACHE, not a detector. It can only ever say "do not bother looking";
// every file it lets through is still judged on its ZONEMD digest, so no
// reformatted file is ever mistaken for a changed one. That asymmetry is what
// makes it compatible with the design's rejection of byte-level comparison:
// the objection there is to false POSITIVES from reordering, comments and
// whitespace, and the only error this can make is a false negative -- a file
// rewritten to exactly the same size with its mtime restored, which is not
// something an editor or a zone generator does.
//
// The alternative is not free. Deciding on content means parsing and digesting
// the whole zone, measured at ~9 seconds for a 1.1M-record zone (the digest
// being some 80% of it), and the refresh ticker calls that inline in the
// refresh engine, where every other zone waits behind it. Paying that once per
// refresh interval per zone to learn that nothing happened is a poor trade for
// closing a hole that takes deliberate effort to fall into -- and a restart, or
// `zone reload --force`, closes it anyway.
//
// A zero fileModTime means "not looked at in this process", which is every
// zone's first load.
func (zd *ZoneData) zoneFileLooksUntouched(fname string, st os.FileInfo) bool {
	if zd == nil || st == nil {
		return false
	}
	zd.mu.Lock()
	defer zd.mu.Unlock()
	if zd.fileModTime.IsZero() || zd.fileStatPath != path.Clean(fname) {
		return false
	}
	return zd.fileSize == st.Size() && zd.fileModTime.Equal(st.ModTime())
}

// recordZoneFileStat remembers the stat of the file just read or written.
//
// Recorded whether or not the file was ADOPTED, unlike the digest identity,
// which describes the file the zone is SERVING and so is recorded only when
// the file is adopted. Without that difference a merely reformatted file would
// be re-parsed on every refresh forever: its mtime differs, its content does
// not, and nothing would ever record that we had already looked.
func (zd *ZoneData) recordZoneFileStat(fname string, st os.FileInfo) {
	if zd == nil || st == nil {
		return
	}
	zd.mu.Lock()
	zd.fileStatPath = path.Clean(fname)
	zd.fileModTime = st.ModTime()
	zd.fileSize = st.Size()
	zd.mu.Unlock()
}

// forgetZoneFileStat drops the cached stat, so the next refresh reads the file
// again instead of trusting that nothing has happened to it.
//
// Called when a load could not finish dealing with the file it read. The
// recorded identity is deliberately left stale in that case so the next load
// sees the file as changed and retries; the cached stat would otherwise stop
// that next load from ever looking.
func (zd *ZoneData) forgetZoneFileStat() {
	if zd == nil {
		return
	}
	zd.mu.Lock()
	zd.fileStatPath = ""
	zd.fileModTime = time.Time{}
	zd.fileSize = 0
	zd.mu.Unlock()
}

// Return updated, error
func (zd *ZoneData) FetchFromFile(ctx context.Context, verbose, debug, force bool, dynamicRRs []*core.RRset) (bool, error) {

	// The cheap question first, and BEFORE the read: has anything touched the
	// file since we last looked? Taken before rather than after so that a file
	// replaced while we are reading it records the OLDER stat -- the next
	// refresh then re-reads, which is the safe direction to be wrong in.
	//
	// A stat we could not take is not a reason to skip; ReadZoneFile below
	// reports the real error with the real message.
	st, statErr := os.Stat(zd.Zonefile)
	if statErr != nil {
		st = nil
	}
	if !force && zd.zoneFileLooksUntouched(zd.Zonefile, st) {
		lg.Debug("zone file untouched since tdns last looked at it; not re-reading",
			"zone", zd.ZoneName, "file", zd.Zonefile)
		return false, nil
	}

	// log.Printf("Reading zone %s from file %s\n", zd.ZoneName, zd.Zonefile)
	// Capture prior status so an error or no-op (unchanged) file read of an
	// already-ready zone is restored to it, not left stuck in `loading`.
	// Parsing a large zone file is not instant, and neither is the publish +
	// callback work below. A cancelled refresh must not go on to apply data to
	// a daemon that is shutting down.
	if cerr := ctx.Err(); cerr != nil {
		return false, fmt.Errorf("FetchFromFile %s: %w", zd.ZoneName, cerr)
	}

	prevStatus := zd.GetStatus()
	zd.SetStatus(ZoneStatusLoading)

	new_zd := ZoneData{
		ZoneName:       zd.ZoneName,
		ZoneStore:      zd.ZoneStore,
		ZoneType:       zd.ZoneType,
		IncomingSerial: zd.IncomingSerial,
		CurrentSerial:  zd.CurrentSerial,
		Logger:         zd.Logger,
		Verbose:        zd.Verbose,
		Debug:          zd.Debug,
		Options:        zd.optionsForIncoming(),
		// FoldCase:       zd.FoldCase, // Must be here, as this is an instruction to the zone reader
	}

	// Parse the WHOLE file, always. The parser's own short-circuit answers "has
	// the SOA serial moved?", which is not the question this path has to
	// answer: a zone file can be edited, regenerated or restored from backup
	// without its serial moving, and the recorded content digest exists
	// precisely to catch that. Reaching the digest at all means parsing past
	// the SOA -- so parse unconditionally here and decide below, on content.
	//
	// This is the reload half of #362. With the serial deciding, a file whose
	// SOA serial matched the one last read was not read at all: an edit that
	// changed records without moving the serial past it simply did not load,
	// while `zone reload` reported success. --force did not help either -- it
	// parsed the file to validate it and then reported "not updated", so the
	// parse was thrown away.
	serialMoved, _, err := new_zd.ReadZoneFile(ctx, zd.Zonefile, true)
	if err != nil {
		// DEBUG: the caller logs the one ERROR -- noteRefreshFailure on the
		// refresh path, the first-bind adoption on its own.
		lg.Debug("ReadZoneFile failed", "zone", zd.ZoneName, "err", err)
		zd.SetStatus(prevStatus)
		return false, &refreshStageError{stage: refreshStageFile, err: err}
	}
	// A primary's proof of health (refreshConfirmed). Not a secondary's: this
	// is also how a secondary adopts its own copy off disk at first bind.
	if zd.ZoneType == Primary {
		zd.refreshRun.confirmations.Add(1)
	}

	// zd.Logger.Printf("FetchFromFile: Zone %s: zone file read, updated=%v delegation sync=%v", zd.ZoneName, updated, zd.Optoins["delegationsync"])

	// We have now looked at this file, whatever we go on to decide about it.
	zd.recordZoneFileStat(zd.Zonefile, st)

	// Is this the file tdns last read or wrote? Asked of the file just parsed,
	// against the identity recorded for the zone -- file against file, never
	// file against the in-memory zone, which carries freshly minted signatures
	// and would report every signed zone as modified.
	verdict := ZoneFileUnknown
	var prev *ZoneFileIdentity
	var verr error
	if zd.KeyDB != nil {
		verdict, prev, verr = zd.KeyDB.CompareZoneFileDigest(zd.ZoneName, new_zd.fileDigest)
		if verr != nil {
			// Not fatal, and not evidence of a change: a zone that cannot be
			// compared falls back to the serial below, which is what this path
			// did before the digest existed. reconcileZoneFileWithJournal
			// reports the failure once, further down.
			verdict = ZoneFileUnknown
		}
	}

	// A load that has published nothing must adopt the file whatever the
	// verdict says. "Unchanged" means the file is what the ZONE ALREADY HAS,
	// and a zone serving nothing has nothing -- the recorded identity is the
	// previous process's, and every restart of an untouched zone would
	// otherwise decline to load it at all.
	updated := force || zd.publishedSnapshot() == nil
	switch verdict {
	case ZoneFileChanged:
		updated = true
	case ZoneFileUnchanged:
		// The file's CONTENT is what the zone already has. Reordering,
		// re-commenting and reflowing all land here, and republishing for
		// those would churn the serial and NOTIFY every secondary over a
		// change that is not one. The refresh ticker calls this path on every
		// refresh interval, so that would be perpetual.
	default: // ZoneFileUnknown
		// No basis for a content comparison: nothing recorded for this zone
		// yet, no database, or the digest could not be computed. Fall back to
		// the serial.
		updated = updated || serialMoved
	}

	if !updated {
		zd.SetStatus(prevStatus)
		return false, nil // new zone not loaded, but not returning any error
	}

	// verify-zonemd, on the zone about to be adopted and not yet on the zone
	// being served. This is the last point at which a refusal still means
	// anything. See gateIncomingZonemd.
	if err := zd.gateIncomingZonemd(ctx, &new_zd, "the zone file"); err != nil {
		zd.SetStatus(prevStatus)
		// Drop the cached stat, for the same reason the failed-adoption path
		// below does: this file was considered and declined, so the next
		// refresh has to look at it again rather than skip it as untouched.
		// Without this a primary that fixes its digest is never picked up.
		zd.forgetZoneFileStat()
		return false, err
	}

	new_zd.Ready = true

	// Re-check before the hard flip: parsing the file may have taken a while,
	// and publishing a replacement (plus running the refresh callbacks) after
	// the engine has been cancelled applies data to a daemon on its way out.
	// Checked here rather than only up front so a long parse cannot slip
	// through the earlier gate.
	if cerr := ctx.Err(); cerr != nil {
		// Same reasoning as the gate after the callbacks below: the stat was
		// recorded by the read above, and we are not adopting the file, so
		// leaving it behind would make the next refresh skip a change that was
		// never applied. Narrower window than that gate, identical consequence.
		zd.forgetZoneFileStat()
		zd.SetStatus(prevStatus)
		return false, fmt.Errorf("FetchFromFile %s: %w", zd.ZoneName, cerr)
	}

	// Pre-refresh callbacks: analysis of old vs new zone data + modification of new_zd.
	// MP roles (agent, combiner, signer) register callbacks to detect HSYNC/DNSKEY/delegation
	// changes, add combiner contributions, populate MP data, etc. — all before the hard flip.
	for _, cb := range zd.OnZonePreRefresh {
		cb(zd, &new_zd)
	}

	// Last gate before the hard flip, after the callbacks have run. See the
	// matching comment on the upstream path.
	if cerr := ctx.Err(); cerr != nil {
		// Drop the cached stat recorded by the read above. We parsed the file
		// but are NOT adopting it, so leaving the stat behind would make the
		// next refresh see an unchanged file and skip it -- the zone would
		// silently never pick up this edit. Same reason the persist-failure
		// path below forgets it.
		zd.forgetZoneFileStat()
		zd.SetStatus(prevStatus)
		return false, fmt.Errorf("FetchFromFile %s: %w", zd.ZoneName, cerr)
	}

	// Publish replacement: working set from refreshed data + dynamic RRs.
	zd.mu.Lock()
	firstLoad := zd.FirstZoneLoad
	if err := zd.applyRefreshReplacementLocked(&new_zd, dynamicRRs, firstLoad, true); err != nil {
		zd.mu.Unlock()
		// Nothing was published: the error that path returns comes from
		// reading the published serial on a first load, before the working set
		// is swapped in, so the zone still serves exactly what it did before.
		//
		// Put the status back, as the two failure returns above already do.
		// Leaving it at `loading` reports a zone as mid-load forever, on the
		// strength of one failed database write.
		zd.SetStatus(prevStatus)
		// And drop the cached stat. It was recorded when the file was read,
		// which is right for a file we merely declined to adopt -- but this
		// file we tried to adopt and could not, so the next refresh has to look
		// again. Without this it would see an untouched file, skip it, and the
		// zone would never pick that file up at all. Same coupling as a failed
		// reconciliation, one step earlier.
		zd.forgetZoneFileStat()
		lg.Error("could not apply the refreshed zone; nothing was published", "zone", zd.ZoneName, "err", err)
		return false, err
	}
	// What the file holds at the transport signal's owners, for the record
	// of what the pass stored there: from the zone data parsed from the
	// file, before the refresh added anything to it, and only while the file
	// read (st) is still the one in place.
	zd.noteZoneFileAdopted(new_zd.Data, st)
	if firstLoad {
		zd.postRefreshOwed = true
	}
	zd.mu.Unlock()

	// Reconcile the journal with the file that was just adopted -- the same
	// function a first load reaches, from the verdict already in hand.
	//
	// Not on a first load, though: that path reconciles from
	// completeFirstZonePolicyAndLoad, AFTER the DNSSEC policy is bound.
	// Reconciling here would re-sign the RRsets it touches with no policy
	// bound, which sigLifetime turns into five-minute RRSIGs that nothing on
	// the normal path renews.
	//
	// Before the post-refresh callbacks, for the reason drainAndRunOnFirstLoad
	// runs after replay on the load path: a callback should see the zone's
	// actual content, not the file before the journal was applied to it.
	if !firstLoad {
		zd.reconcileZoneFileWithJournal(verdict, prev, verr)
	}

	// Post-refresh callbacks: queue sends and notifications that need the live
	// zone pointer. Deferred on a first load; see runPostRefreshCallbacks.
	zd.runPostRefreshCallbacks(firstLoad)

	return true, nil
}

// runPostRefreshCallbacks runs the OnZonePostRefresh callbacks for a refresh
// that has just published -- unless this was the zone's FIRST load.
//
// A first load publishes before the zone is Ready: applyRefreshReplacementLocked
// withholds Ready, and for a zone that signs its own content Ready arrives
// only with the publish that signs it, after the DNSSEC policy binds. A
// callback running here on a first load therefore ran against a zone whose
// GetOwner refuses with ErrZoneNotReady, while the callbacks of every later
// refresh run against a Ready zone. The asymmetry was the callbacks running on
// the wrong side of a deliberate deferral, not the deferral itself: Ready means
// "complete content", and a to-be-signed zone must not be readable before its
// first sign.
//
// So a first load records the debt instead (postRefreshOwed, set by the caller
// under the zd.mu it holds around the publish) and the first-load completion
// pays it the moment the zone is Ready, through runOwedPostRefreshCallbacks:
// after the policy sync, the sign and the journal replay, before OnFirstLoad.
// Every later refresh is unchanged, and a later refresh that runs the
// callbacks pays an outstanding debt too, so the same change is never applied
// twice.
//
// tdns's own post-refresh consumers are enqueue-only and idempotent
// (ProxyDelegationPostRefresh, ChildSyncProxyPostRefresh); running them a few
// steps later on the same goroutine changes nothing they depend on.
func (zd *ZoneData) runPostRefreshCallbacks(firstLoad bool) {
	if firstLoad {
		return
	}
	zd.mu.Lock()
	// A withheld zone is not Ready at any refresh: the same debt.
	if zd.withheld {
		zd.postRefreshOwed = true
		zd.mu.Unlock()
		return
	}
	zd.postRefreshOwed = false
	zd.mu.Unlock()
	for _, cb := range zd.OnZonePostRefresh {
		cb(zd)
	}
}

// runOwedPostRefreshCallbacks runs the post-refresh callbacks a first load
// deferred, if the zone is Ready, and reports whether it did. The flag clears
// on that run and on no other completion path: a first-load completion that
// leaves the zone not Ready -- a signing zone whose sign failed, which the
// ticker retries through finishFirstLoadPolicy -- leaves them owed for the
// retry that succeeds.
func (zd *ZoneData) runOwedPostRefreshCallbacks() bool {
	zd.mu.Lock()
	due := zd.postRefreshOwed && zd.Ready
	if due {
		zd.postRefreshOwed = false
	}
	zd.mu.Unlock()
	if !due {
		return false
	}
	lg.Debug("running the post-refresh callbacks deferred by the first load", "zone", zd.ZoneName)
	for _, cb := range zd.OnZonePostRefresh {
		cb(zd)
	}
	return true
}

// shouldDiscardUnchangedTransfer reports whether a completed transfer should be
// thrown away because it carries the serial we already have.
//
// The force exemption is the §9 forced-transfer contract: a forced transfer
// MUST apply whatever upstream has, including a serial equal to (or lower than)
// our own. Without it a forced retransfer of an already-current zone silently
// did nothing while reporting success — so `force` did not mean force.
//
// That matters beyond tidiness: a forced retransfer is the only remedy for a
// downstream wedged behind a secondary whose serial stepped backwards (see the
// migration section of the design doc), and the only escape hatch from a zone
// holding corrupt data under a current serial.
func shouldDiscardUnchangedTransfer(incomingSerial, currentSerial uint32, force bool) bool {
	return incomingSerial == currentSerial && !force
}

// shouldRequestIxfr is §4.1's attempt decision.
//
// A method rather than an expression inline in FetchFromUpstream because it is
// the whole of what decides between an incremental and a full transfer, and a
// test that can only observe the decision through its CONSEQUENCES cannot tell
// the arms apart: a primary with no delta history answers a full zone either
// way, so removing a clause here and re-running an end-to-end test changes
// nothing observable. Asking it directly is the only way those cases have
// teeth.
//
//   - requestIxfr()          the operator has not turned it off (F1)
//   - IncomingSerial != 0    we have a serial to ask from
//   - publishedSnapshot()    we have a baseline to apply onto
//   - !force                 a forced retransfer wants the WHOLE zone. An IXFR
//     from our own serial answers with a single SOA,
//     which is either read as a no-op -- defeating the
//     force, the one remedy for a wedged downstream --
//     or applied as a zone consisting of one record.
//
// A signing secondary is NO LONGER excluded here. The exclusion existed
// because a delta computed against the primary's copy cannot be applied
// verbatim onto re-signed data -- the delete section names RRSIGs we do not
// hold. What removes it is that the apply no longer works that way: the delta
// is staged and the publish re-signs exactly the owners it touched
// (wsSignOwners = ixfrChangedOwners, which starts from the touched set and adds
// whatever else differs from the base, zone_mutation.go), and restitchNsecLocked
// repairs the chain around those same names -- and further, since it diffs
// owner content rather than reading the touched set.
//
// Our signatures are therefore computed from what we are about to serve, never
// carried over from the delta. Note what that does NOT claim: a SIGNED
// upstream's delta names its own RRSIGs and NSECs in the delete section, those
// match nothing we hold, and the apply refuses -- so the increment only ever
// happens against an unsigned upstream, which is the bump-in-the-wire
// deployment this is for. The delta's signatures are not adopted because the
// apply never succeeds when they appear, not because a later pass discards
// them.
//
// Nor from a relay copy that is still unconfirmed (relayCopyNeedsTransfer):
// its serial need not name its content, and a delta from that serial would be
// applied to the wrong base. A full transfer replaces it instead.
func (zd *ZoneData) shouldRequestIxfr(force bool) bool {
	return zd.requestIxfr() &&
		zd.IncomingSerial != 0 &&
		zd.publishedSnapshot() != nil &&
		!zd.relayCopyUnconfirmed.Load() &&
		!force
}

// transferFromUpstream is one upstream's worth of transfer: a delta when the
// zone is eligible for one, a full AXFR otherwise -- and a full AXFR against
// the SAME upstream on any IXFR failure, before the caller moves on to the
// next primary.
//
// That fallback is the point. The upstream answered; we simply could not use
// what it said, which is a fact about us and the delta rather than about the
// primary. Advancing to the next primary would punish a server that did
// nothing wrong and, on a single-primary zone, turn a recoverable delta
// problem into a failed refresh.
//
// Reports upToDate when the primary answered "your serial is current": neither
// an error nor a zone body, and the one outcome ZoneTransferIn's (serial,
// error) signature cannot express.
func (zd *ZoneData) transferFromUpstream(ctx context.Context, up PeerConf, newZd *ZoneData, useIxfr bool, conf *Config) (bool, error) {
	upstream := up.Addr

	if useIxfr {
		outcome, rrs, err := zd.ixfrTransferIn(ctx, up, zd.IncomingSerial, conf)
		switch {
		case err != nil:
			lg.Info("ixfr: transfer failed, falling back to AXFR on the same upstream",
				"zone", zd.ZoneName, "upstream", upstream, "err", err)

		case outcome == ixfrUpToDate:
			// The primary's serial, which may be behind ours: the caller
			// judges it.
			newZd.IncomingSerial = rrs[0].(*dns.SOA).Serial
			return true, nil

		case outcome == ixfrFullZone:
			if aerr := zd.adoptFullZoneRRs(newZd, rrs); aerr != nil {
				lg.Info("ixfr: full-zone answer unusable, falling back to AXFR on the same upstream",
					"zone", zd.ZoneName, "upstream", upstream, "err", aerr)
				break
			}
			return false, nil

		case outcome == ixfrDelta:
			if aerr := zd.applyIxfrToScratch(newZd, rrs); aerr != nil {
				// Every refusal in the parse or the apply lands here, which is
				// the self-healing §1 promises: the worst case of a bug in the
				// delta path is this wasteful full transfer, never a corrupt
				// local zone.
				lg.Info("ixfr: delta unusable, falling back to AXFR on the same upstream",
					"zone", zd.ZoneName, "upstream", upstream, "err", aerr)
				break
			}
			// verify-zonemd, here rather than only at the caller's gate after
			// the upstream loop has closed. A digest that does not describe
			// the zone the delta produced is a doubt about the DELTA -- the
			// content moved and the copy we held carried a digest the delta
			// did not replace -- and every other such doubt takes the
			// same-upstream AXFR.
			//
			// Left to the outer gate it is unrecoverable rather than
			// wasteful: the refresh fails, the next probe still sees the new
			// serial, we ask for the same delta, and it is refused again. The
			// zone stops moving for good, when the full transfer sitting one
			// fallback away would have carried a consistent digest.
			if zerr := zd.gateIncomingZonemd(ctx, newZd, "the IXFR delta"); zerr != nil {
				lg.Info("ixfr: delta failed ZONEMD verification, falling back to AXFR on the same upstream",
					"zone", zd.ZoneName, "upstream", upstream, "err", zerr)
				break
			}
			return false, nil
		}
		// Fell through: start the AXFR from a clean scratch zone rather than
		// whatever a half-applied delta left behind.
		*newZd = newTransferScratchZone(zd)
	}

	// Not if the reason the delta path gave up was that we are shutting down.
	// FetchFromUpstream's loop checks this before each upstream for exactly
	// this reason; without it here, a cancellation landing mid-IXFR would go
	// on to start a whole fresh AXFR against the same peer.
	if cerr := ctx.Err(); cerr != nil {
		return false, fmt.Errorf("transfer of %s from %s: %w", zd.ZoneName, upstream, cerr)
	}

	lg.Info("transferring zone via AXFR", "zone", zd.ZoneName, "upstream", upstream)
	if _, err := newZd.ZoneTransferIn(ctx, up, zd.IncomingSerial, "axfr", conf); err != nil {
		return false, err
	}
	return false, nil
}

// gateZonemdUnlessAlreadyGated runs the inbound ZONEMD gate on a zone about to
// be adopted, unless it has been gated already.
//
// A delta-derived zone is gated inside transferFromUpstream, where a refusal
// can still reach the same-upstream AXFR. Everything else -- a full transfer,
// or a full-zone answer to an IXFR request -- is gated here.
func (zd *ZoneData) gateZonemdUnlessAlreadyGated(ctx context.Context, newZd *ZoneData) error {
	if newZd != nil && newZd.ixfrDerived {
		return nil
	}
	return zd.gateIncomingZonemd(ctx, newZd, "upstream")
}

// FetchFromUpstream pulls the zone from one of its configured primaries.
// Returns whether the zone was updated.
//
// force means the operator explicitly asked for a retransfer, so the zone is
// re-fetched and re-applied even when upstream's serial has not moved. See the
// unchanged-serial check below for why that matters -- and note that force also
// takes the delta path out of play entirely (shouldRequestIxfr), since an IXFR
// from our own serial would answer with a single SOA rather than the zone the
// operator asked for.
func (zd *ZoneData) FetchFromUpstream(ctx context.Context, verbose, debug, force bool, dynamicRRs []*core.RRset, conf *Config) (bool, error) {
	return zd.fetchFromUpstream(ctx, verbose, debug, force, dynamicRRs, conf, nil, zd.relayCopyMarks.Load())
}

// fetchFromUpstream is FetchFromUpstream with the pool's transfer gate. marks
// is relayCopyMarks when the caller's refresh began.
func (zd *ZoneData) fetchFromUpstream(ctx context.Context, verbose, debug, force bool, dynamicRRs []*core.RRset, conf *Config, gate *transferGate, marks uint64) (bool, error) {

	if len(zd.Upstreams) == 0 {
		return false, fmt.Errorf("FetchFromUpstream: zone %s has no upstreams configured", zd.ZoneName)
	}
	// Capture the prior status so a no-op (serial unchanged) or all-failed
	// refresh of an already-ready zone is restored to it, not left stuck in
	// `loading` until some later successful transfer flips it back.
	prevStatus := zd.GetStatus()
	zd.SetStatus(ZoneStatusLoading)

	// Iterate the resolved upstreams, advancing to the next on ANY failure —
	// a transport error, a REFUSED/NOTAUTH/SERVFAIL xfr rcode, or bad zone data.
	// allow-transfer ACLs commonly differ per primary, so one primary refusing
	// us says nothing about a sibling. A fresh new_zd per attempt keeps a failed
	// transfer from polluting the next try; the live zd.IncomingSerial is only
	// touched in the hard flip below, after a success.
	useIxfr := zd.shouldRequestIxfr(force)

	var new_zd ZoneData
	transferred := false
	var lastErr error
	var failures []upstreamFailure // each upstream's own error; lastErr keeps one
	// zd.Upstreams is mutated in place under zd.mu by the refresh engine, so
	// walk a copy rather than the live slice -- the same race DoTransfer and
	// ProbeUpstreamSerials already copy to avoid.
	zd.mu.Lock()
	upstreams := make([]PeerConf, len(zd.Upstreams))
	copy(upstreams, zd.Upstreams)
	zd.mu.Unlock()
	for _, up := range upstreams {
		// Stop the fallback walk once the caller has given up. Without this, a
		// shutdown that cancels mid-transfer would go on to start a FRESH AXFR
		// attempt against every remaining upstream -- each one dialling, each
		// one immediately cancelled -- which is the opposite of what
		// cancellation is for.
		if cerr := ctx.Err(); cerr != nil {
			// Restore the prior status: a cancelled refresh has not changed
			// anything, and leaving the zone in `loading` would misreport a
			// perfectly good zone for as long as the process lives.
			zd.SetStatus(prevStatus)
			return false, fmt.Errorf("AXFR of %s: %w", zd.ZoneName, cerr)
		}
		upstream := up.Addr
		new_zd = newTransferScratchZone(zd)
		// Bound THIS transfer. Separate from the probe budget and much larger:
		// reaching here means this primary answered the SOA probe, so what is
		// bounded is a slow or dribbling transfer, not an unreachable host.
		// miekg's Transfer bounds each ENVELOPE read, not the stream, so without
		// this a primary sending one envelope every 1.9s transfers forever.
		//
		// Per attempt rather than per walk, so a large zone still gets its full
		// budget from a sibling after the first primary stalls mid-stream. The
		// walk-level cost is therefore transfertimeout x upstreams -- paid by a
		// pool worker once the worker pool lands, and on the engine goroutine
		// only during first load, where the probe bound has already excluded the
		// unreachable hosts that made this urgent.
		// The transfer, and only the transfer, is what the pool's gate bounds:
		// the probe above is one query, this is bandwidth, parse CPU and roughly
		// twice the zone in memory. Acquired here rather than by the caller
		// because Refresh does probe and transfer in one call, so a caller-side
		// acquire would hold a transfer slot through every probe.
		if gerr := gate.acquire(ctx); gerr != nil {
			zd.SetStatus(prevStatus)
			return false, fmt.Errorf("AXFR of %s: %w", zd.ZoneName, gerr)
		}
		xfrCtx, cancelXfr := context.WithTimeout(ctx, transferTimeout())
		upToDate, err := zd.transferFromUpstream(xfrCtx, up, &new_zd, useIxfr, conf)
		cancelXfr()
		gate.release()
		// Only a forced transfer goes back to an older serial. A primary that
		// is behind us is not what the probe saw (another one answered it, or
		// this one has changed since), so it is passed over like one that
		// failed.
		if err == nil && !force && zd.publishedSnapshot() != nil && serialNewer(zd.IncomingSerial, new_zd.IncomingSerial) {
			err = fmt.Errorf("transfer of %s from %s: serial %d is older than %d, which we hold",
				zd.ZoneName, upstream, new_zd.IncomingSerial, zd.IncomingSerial)
		}
		if err != nil {
			lg.Warn("FetchFromUpstream: transfer from upstream failed, trying next", "zone", zd.ZoneName, "upstream", upstream, "err", err)
			lastErr = err
			failures = append(failures, newUpstreamFailure(upstream, err))
			continue
		}
		if upToDate {
			// The primary says our serial is current, so there is no zone body
			// to adopt. Rare by construction: the SOA probe already filtered
			// unchanged serials out and `force` never asks for a delta, so
			// this means the serial moved between probe and request. Same
			// observable result as an unchanged-serial transfer -- no swap,
			// prior status restored -- reached without one.
			lg.Debug("FetchFromUpstream: upstream reports we are up to date",
				"zone", zd.ZoneName, "upstream", upstream, "serial", zd.IncomingSerial)
			zd.SetStatus(prevStatus)
			return false, nil
		}
		transferred = true
		break
	}
	if !transferred {
		// Counted from the snapshot copied above, not from zd.Upstreams: the
		// engine rewrites that slice in place on every refresh that re-resolves
		// a hostname primary, so reading it here races -- and would report a
		// count that does not match the upstreams actually tried. Same reason
		// the loop walks the copy, and the same fix DoTransfer already carries.
		// Named, not counted. DoTransfer already reports the addresses it
		// probed, and an operator reading a zone's RefreshError after a
		// transfer failure needs the same thing here: "tried all 3 upstreams"
		// does not say WHICH, so the two failure modes gave different
		// diagnostic quality for the same zone.
		addrs := make([]string, 0, len(upstreams))
		for _, u := range upstreams {
			addrs = append(addrs, u.Addr)
		}
		tried := strings.Join(addrs, ", ")
		// DEBUG: the caller's noteRefreshFailure logs the one ERROR for this
		// refresh, and it names every upstream with its own error.
		lg.Debug("FetchFromUpstream: AXFR failed on all upstreams",
			"zone", zd.ZoneName, "upstreams", tried, "err", lastErr)
		zd.SetStatus(prevStatus) // still serving prior data; failure surfaces as RefreshError
		return false, &upstreamsFailedError{stage: refreshStageTransfer, failures: failures,
			err: fmt.Errorf("AXFR of %s failed: tried all %d upstream(s) [%s]: %w",
				zd.ZoneName, len(upstreams), tried, lastErr)}
	}

	// A forced transfer MUST apply whatever upstream has, including a serial
	// equal to (or lower than) our own. Without the force exemption here, a
	// forced retransfer of an already-current zone silently did nothing while
	// reporting success — so `force` did not mean force.
	//
	// This is load-bearing for the strict-passthrough migration: a forced
	// retransfer is the ONLY remedy for a downstream wedged behind a secondary
	// whose serial stepped backwards, and the only escape hatch from a zone
	// with corrupt-but-current-serial data. The lower-serial case already
	// worked, but only incidentally (DoTransfer returns do_transfer=false
	// without an error, and the caller's `do_transfer || force` lets it
	// through); it is now pinned by a regression test.
	if shouldDiscardUnchangedTransfer(new_zd.IncomingSerial, zd.IncomingSerial, force) {
		lg.Debug("FetchFromUpstream: upstream serial is unchanged", "zone", zd.ZoneName, "serial", zd.IncomingSerial)
		zd.SetStatus(prevStatus) // no-op refresh — nothing changed, restore prior status
		return false, nil
	}
	if new_zd.IncomingSerial == zd.IncomingSerial {
		lg.Info("FetchFromUpstream: forced retransfer, re-applying zone despite unchanged serial",
			"zone", zd.ZoneName, "serial", zd.IncomingSerial)
	}

	// verify-zonemd, on what upstream just sent and before it is adopted. The
	// case the option exists for: a secondary cannot re-derive a digest it was
	// not given, so checking the one it WAS given is the only assurance it has
	// that the zone it is about to serve is the zone its primary published.
	// Skipped for a delta-derived zone: transferFromUpstream already gated it,
	// where a refusal could still fall back to AXFR. Re-running here would
	// re-digest the whole zone for the same answer.
	if err := zd.gateZonemdUnlessAlreadyGated(ctx, &new_zd); err != nil {
		zd.SetStatus(prevStatus)
		return false, err
	}

	new_zd.Ready = true

	// Pre-refresh callbacks: analysis of old vs new zone data + modification of new_zd.
	for _, cb := range zd.OnZonePreRefresh {
		cb(zd, &new_zd)
	}

	// Last gate before the hard flip. The transfer and the pre-refresh
	// callbacks both take real time -- an AXFR of a large zone, then MP roles
	// doing HSYNC/DNSKEY analysis -- so cancellation can land after the earlier
	// checks passed. Publishing replacement data into a daemon that is shutting
	// down is exactly what the caller asked us not to do.
	if cerr := ctx.Err(); cerr != nil {
		zd.SetStatus(prevStatus)
		return false, fmt.Errorf("FetchFromUpstream %s: %w", zd.ZoneName, cerr)
	}

	// Publish replacement: working set from transferred data + dynamic RRs.
	zd.mu.Lock()
	firstLoad := zd.FirstZoneLoad
	before := zd.snapshot.Load()
	if err := zd.applyRefreshReplacementLocked(&new_zd, dynamicRRs, firstLoad, false); err != nil {
		zd.mu.Unlock()
		// Nothing was published: the zone serves what it did before, so its
		// status goes back too (a refresh refused by an open transaction is
		// not an error of the zone, and is retried shortly).
		zd.SetStatus(prevStatus)
		if refreshDeferred(err) {
			lg.Info("the refreshed zone was not applied; retrying shortly", "zone", zd.ZoneName, "reason", err)
		} else {
			lg.Error("could not apply the refreshed zone; nothing was published", "zone", zd.ZoneName, "err", err)
		}
		return false, err
	}
	// A nil return does not mean the transfer is served: the publish can drop
	// the replacement (the zone is no longer live) or refuse it, and the zone
	// then serves its previous copy. Only an installed snapshot confirms a
	// relay copy (relayCopyNeedsTransfer); until then every refresh forces a
	// full transfer again. Nor does a refresh that began before the last mark:
	// it may have applied an IXFR to the zone's own copy, or restored dynamic
	// records collected under the options that ended (relayCopyMarks).
	if zd.snapshot.Load() != before && zd.relayCopyMarks.Load() == marks {
		zd.relayCopyUnconfirmed.Store(false)
	}
	if firstLoad {
		zd.postRefreshOwed = true
	}
	zd.mu.Unlock()

	// Post-refresh callbacks: queue sends and notifications that need the live
	// zone pointer. Deferred on a first load; see runPostRefreshCallbacks.
	zd.runPostRefreshCallbacks(firstLoad)

	if ConfLive().ServiceDebug {
		fname, err := zd.ZoneFileName()
		if err != nil {
			lg.Error("ZoneFileName failed", "zone", zd.ZoneName, "err", err)
		} else {
			_, err := new_zd.WriteFile(fname)
			if err != nil {
				lg.Error("WriteFile failed", "zone", zd.ZoneName, "err", err)
			} else {
				// zd.Logger.Printf("FetchFromUpstream: Zone %s: zone file written to %s", zd.ZoneName, f)
			}
		}
	}

	return true, nil
}

// ZoneFileName returns the path to use for this zone's file. Only zones with zonefile: set
// (in config) are written to disk; autozones and secondaries without zonefile are not persisted.
func (zd *ZoneData) ZoneFileName() (string, error) {
	if zd.Zonefile == "" {
		return "", fmt.Errorf("zone has no zonefile (autozone or secondary not persisted); not written to disk")
	}
	fname := path.Clean(zd.Zonefile)
	dirname := path.Dir(fname)
	if _, err := os.Stat(dirname); os.IsNotExist(err) {
		if err := os.MkdirAll(dirname, 0755); err != nil {
			return "", fmt.Errorf("zoneFileName: failed to create missing directory %s: %v", dirname, err)
		}
	}
	return fname, nil
}

func (zd *ZoneData) WriteZone(tosource bool, force bool) (string, error) {
	var fname string
	var err error
	if tosource {
		fname = zd.Zonefile
	} else {
		fname, err = zd.ZoneFileName()
		if err != nil {
			return err.Error(), err
		}
	}
	if !zd.Option(OptDirty) && !force {
		return fmt.Sprintf("Zone %s not modified, writing to disk not needed", zd.ZoneName), nil
	}
	_, wroteSerial, err := zd.WriteFileWithSerial(fname)
	if err == nil {
		zd.mu.Lock()
		// The same question the dirty flag asks, captured once under the lock
		// and reused for the identity record below: is the file still what the
		// zone is serving?
		fileIsCurrent := zd.CurrentSerial == wroteSerial
		overlay := zd.isOverlayZoneLocked()
		// Clean only if the file caught up with what the zone is serving. A
		// publish can land WHILE this write runs: we then wrote serial 11 while
		// the zone moved to 12, and clearing the flag unconditionally would
		// report the zone as written out when the file is a serial behind.
		// The next `zone write` would answer "not modified, writing to disk not
		// needed" and decline to fix it. (No content is lost -- serial 12's
		// delta is bounded by serial, so it survives the drop below and replays
		// -- but the operator is told the file is current when it is not.)
		if fileIsCurrent {
			zd.setOptionLocked(OptDirty, false)
		}
		// The file now carries this serial, so that is what a future journal
		// anchors to. Without this the next change would chain from the serial
		// the file had BEFORE this write, and the load after that would refuse
		// the journal.
		if wroteSerial != 0 {
			zd.fileSerial = wroteSerial
		}
		zd.mu.Unlock()

		// The file we have just written is a file we have looked at, so the
		// next refresh can skip it. Without this every write-out would cost one
		// full parse and digest at the following refresh.
		if wst, werr := os.Stat(fname); werr == nil {
			zd.recordZoneFileStat(fname, wst)
		}

		// Record the file's new identity: this is the other end of the
		// comparison the next load makes. The digest is of the published
		// snapshot, which is exactly what WriteZoneToFile just serialised, so
		// reading this file back must reproduce it.
		//
		// Best-effort, and deliberately not fatal: the file is written and
		// being served, and the cost of a missing record is that the next load
		// reports "no basis for comparison" instead of "unchanged". Failing the
		// write here would turn a bookkeeping problem into an operational one.
		// Gated on the same condition, and for the same reason. ZoneDigestOfPublished
		// digests the snapshot published NOW, not the one WriteFileWithSerial
		// serialised, so it only describes this file while the two serials
		// agree. Recording it after a publish landed mid-write would store a
		// digest of serial 12 as the identity of a file holding serial 11 --
		// and the next load, finding a mismatch, would report the file as
		// CHANGED and merge the journal over a file nobody edited, lifting the
		// serial and possibly writing a .rejected artefact.
		//
		// wroteSerial != 0 for the same reason the fileSerial assignment above
		// refuses zero: recording serial 0 as the file's identity is worse than
		// recording nothing, which merely reads as "no basis for comparison".
		if zd.KeyDB != nil && fileIsCurrent && wroteSerial != 0 {
			if digest, derr := zd.ZoneDigestOfPublished(); derr != nil {
				lg.Warn("zone written but its digest could not be computed;"+
					" the next load will have no basis for comparison",
					"zone", zd.ZoneName, "error", derr)
			} else if !zd.serialStillIs(wroteSerial) {
				// fileIsCurrent was decided before the lock was dropped, and
				// ZoneDigestOfPublished digests whatever is published when it
				// runs. A publish landing in between leaves a digest of the
				// newer zone about to be recorded as the identity of the file
				// we wrote -- the very mismatch the gate above exists to
				// prevent, one step later. Recording nothing is safe: the next
				// load reads "no basis for comparison" and re-establishes it.
				lg.Warn("zone written but a publish landed before its identity could be"+
					" recorded; leaving the file unidentified rather than recording a"+
					" digest of different content",
					"zone", zd.ZoneName, "wrote_serial", wroteSerial)
			} else if rerr := zd.RecordZoneFileState(wroteSerial, digest); rerr != nil {
				lg.Warn("zone written but its file identity could not be recorded;"+
					" the next load will have no basis for comparison",
					"zone", zd.ZoneName, "error", rerr)
			}
		}

		// Phase 2: the changes are now IN the file, which is the source of
		// truth. The persisted deltas exist only to carry changes the file
		// does not yet have, so replaying them over this file on the next load
		// would apply everything a second time. Drop them.
		//
		// Order matters and is deliberate: the file write must succeed first.
		// Dropping the deltas before a failed write would lose the changes
		// entirely -- they would be neither in the file nor in the database.
		// This is also why freeze/sync/write-zone need no delta handling of
		// their own; they all reach the file through here.
		//
		// A failure to drop them is not fatal. The file is correct and being
		// served; the cost is that a restart replays changes the file already
		// contains. Adds are idempotent, deletes of absent records are
		// no-ops, so the replayed result matches -- but it is still wrong
		// enough to log loudly.
		//
		// Not on an overlay zone (journal_overlay.go). Its journal is not
		// relative to a file: it holds the zone's own records, applied to every
		// full transfer, and a load of this file applies it again. Dropping it
		// would take those records out at the next full transfer.
		if zd.KeyDB != nil && !overlay {
			// Bound the drop by the serial actually WRITTEN, not by a ceiling
			// read beforehand. A ceiling has a window: a publish can land in
			// the file after the ceiling is read, and its delta row then
			// survives the drop and fails the chain check on the next load.
			// "Is this change already in the file?" is answered by the file's
			// serial, and that has no window at all.
			if n, derr := zd.KeyDB.DeleteZoneDeltasThroughSerial(zd.ZoneName, wroteSerial); derr != nil {
				lg.Error("zone written to file but its persisted deltas could not be dropped;"+
					" a restart will replay changes the file already contains",
					"zone", zd.ZoneName, "file", fname, "error", derr)
			} else {
				// The signals of the pass's those deltas carried are in the
				// file now, which the record keeps (noteZoneFileWritten).
				zd.noteJournalDropped(wroteSerial)
				if n > 0 {
					lg.Info("zone written to file; persisted deltas dropped",
						"zone", zd.ZoneName, "file", fname, "rows", n)
				}
			}
		}
	}
	return fmt.Sprintf("Zone %s written to %s", zd.ZoneName, fname), err
}

// SetOption turns one option of the zone on or off. The zone gets a new
// options map with it set (setOptionLocked); the one it had is not written to.
func (zd *ZoneData) SetOption(option ZoneOption, value bool) {
	zd.mu.Lock()
	zd.setOptionLocked(option, value)
	zd.mu.Unlock()
}

// getOwnerFrom reads an owner from an ALREADY-PINNED snapshot. Response paths
// (QueryResponder, ZoneTransferOut) pin one snapshot at the top and read
// everything through the *From helpers, so every read in one response comes from
// the same serial — no intra-response tearing. snap==nil yields nil (the caller
// SERVFAILs / refuses).
//
// The key is folded: snapshot keys are canonical (see snapshotMapFromData), and
// a caller may hold a name in any spelling -- from the wire, from an API
// request, from a config file. Indexing with the raw name is what returned
// "no such name" for names the zone does in fact publish.
func getOwnerFrom(snap *zoneSnapshot, qname string) *OwnerData {
	if snap == nil {
		return nil
	}
	return snap.Data[core.CanonicalizeName(qname)]
}

// getRRsetFrom reads one RRset from a pinned snapshot.
func getRRsetFrom(snap *zoneSnapshot, qname string, rrtype uint16) *core.RRset {
	owner := getOwnerFrom(snap, qname)
	if owner == nil {
		return nil
	}
	if rrset, ok := owner.RRtypes.Get(rrtype); ok {
		return &rrset
	}
	return nil
}

// nameExistsFrom reports whether qname exists in a pinned snapshot.
func nameExistsFrom(snap *zoneSnapshot, qname string) bool {
	if snap == nil {
		return false
	}
	_, ok := snap.Data[core.CanonicalizeName(qname)]
	return ok
}

func (zd *ZoneData) NameExists(qname string) bool {
	if zd.ZoneStore != MapZone {
		return false
	}
	return nameExistsFrom(zd.publishedSnapshot(), qname)
}

func (zd *ZoneData) GetOwner(qname string) (*OwnerData, error) {
	if !zd.Ready {
		return nil, fmt.Errorf("getOwner: zone %s: %w", zd.ZoneName, ErrZoneNotReady)
	}
	if zd.ZoneStore != MapZone {
		return nil, fmt.Errorf("getOwner: only supported for MapZone, not %s",
			ZoneStoreToString[zd.ZoneStore])
	}
	return getOwnerFrom(zd.publishedSnapshot(), qname), nil
}

func (zd *ZoneData) GetRRset(qname string, rrtype uint16) (*core.RRset, error) {
	if zd == nil {
		return nil, fmt.Errorf("getRRset: zone data is nil, this should not happen")
	}
	owner, err := zd.GetOwner(qname)
	if err != nil {
		return nil, err
	}
	if owner == nil && zd.ZoneName != qname {
		return nil, nil // this can happen if qname does not exist in the zone
	}
	if owner == nil {
		// XXX: This can not happen, as there should always be data at the zone apez
		panic(fmt.Sprintf("GetRRset: owner data is nil for zone apex %s. This should not happen", zd.ZoneName))
	}
	// dump.P(owner)
	if rrset, exists := owner.RRtypes.Get(rrtype); exists {
		return &rrset, nil
	} else {
		return nil, nil
	}
}

func (zd *ZoneData) GetOwnerNames() ([]string, error) {
	if zd.ZoneStore != MapZone {
		return nil, fmt.Errorf("getOwnerNames: only supported for MapZone, not %s",
			ZoneStoreToString[zd.ZoneStore])
	}
	snap := zd.publishedSnapshot()
	if snap == nil || len(snap.Data) == 0 {
		return nil, nil
	}
	names := make([]string, 0, len(snap.Data))
	for name := range snap.Data {
		names = append(names, name)
	}
	sort.Strings(names)
	return names, nil
}

// XXX: Is qname the name of a zone cut for a child zone?
func (zd *ZoneData) IsChildDelegation(qname string) bool {
	lg.Debug("IsChildDelegation: checking delegation", "qname", qname, "zone", zd.ZoneName)
	owner, err := zd.GetOwner(qname)
	// GetOwner folds, so the apex is found; this test has to fold too or the
	// apex -- which has NS -- is reported as a child cut. UpdateResponder asks
	// this about the OWNERS inside an update, which come off the wire, so an
	// apex NS update spelled EXAMPLE.com. was classified as a child update and
	// judged against allow-child-updates instead of allow-updates.
	if err != nil || owner == nil || core.EqualNames(qname, zd.ZoneName) {
		return false
	}
	if _, exists := owner.RRtypes.Get(dns.TypeNS); !exists {
		return false
	}
	if len(owner.RRtypes.GetOnlyRRSet(dns.TypeNS).RRs) == 0 {
		return false
	}
	// zd.Logger.Printf("IsChildDelegation: %s is an existing child of %s",
	// 	qname, zd.ZoneName)
	return true
}

func (zd *ZoneData) GetSOA() (*dns.SOA, error) {
	// For new secondary zones that haven't been transferred yet, return synthetic SOA
	// This allows the refresh engine to proceed with the first transfer without error.
	// Primary zones must load from disk and should not use synthetic SOA.
	if !zd.Ready && zd.ZoneType == Secondary && zd.IncomingSerial == 0 {
		// Return synthetic SOA with serial 0 and default refresh interval
		// Serial 0 ensures the first transfer will always proceed (any real serial > 0)
		lg.Debug("GetSOA: new secondary zone not yet transferred, returning synthetic SOA with serial 0", "zone", zd.ZoneName)
		return &dns.SOA{
			Hdr: dns.RR_Header{
				Name:   zd.ZoneName,
				Rrtype: dns.TypeSOA,
				Class:  dns.ClassINET,
				Ttl:    86400,
			},
			Ns:      "invalid.",
			Mbox:    "hostmaster." + zd.ZoneName,
			Serial:  0,
			Refresh: 300,     // 5 minutes default
			Retry:   1800,    // 30 minutes
			Expire:  1209600, // 2 weeks
			Minttl:  86400,   // 1 day
		}, nil
	}

	// For all other cases (primary zones, ready zones, catalog zones), require real data.
	// GetSOA must never return (nil, nil): a nil SOA with no error is a landmine for
	// callers that read soa.* only in the err==nil branch (e.g. RefreshEngine). During a
	// concurrent reload the apex owner can be transiently absent — surface that as an
	// error, not a nil SOA.
	if snap := zd.publishedSnapshot(); snap != nil && snap.SOA != nil {
		return snap.SOA, nil
	}
	owner, err := zd.GetOwner(zd.ZoneName)
	if err != nil {
		return nil, err
	}
	if owner == nil {
		return nil, fmt.Errorf("GetSOA: zone %s: apex owner not found", zd.ZoneName)
	}
	soaSet := owner.RRtypes.GetOnlyRRSet(dns.TypeSOA)
	if len(soaSet.RRs) == 0 {
		return nil, fmt.Errorf("GetSOA: zone %s: no SOA record at apex", zd.ZoneName)
	}
	soa, ok := soaSet.RRs[0].(*dns.SOA)
	if !ok {
		return nil, fmt.Errorf("GetSOA: zone %s: apex SOA record is not a *dns.SOA (got %T)", zd.ZoneName, soaSet.RRs[0])
	}
	return soa, nil
}

func (zd *ZoneData) PrintOwners() {
	names, err := zd.GetOwnerNames()
	if err != nil {
		return
	}
	for _, key := range names {
		fmt.Printf("%s\n", key)
	}
}

func WildcardReplace(rrs []dns.RR, qname, origqname string) []dns.RR {
	res := []dns.RR{}
	for _, rr := range rrs {
		newrr := dns.Copy(rr)
		newrr.Header().Name = origqname
		res = append(res, newrr)
	}
	return res
}

func IsIxfr(rrs []dns.RR) bool {
	first_soa := false

	if len(rrs) < 3 {
		return false
	}

	if _, ok := rrs[0].(*dns.SOA); ok {
		first_soa = true
	}

	if _, ok := rrs[1].(*dns.SOA); ok {
		if first_soa {
			return true
		}
	}
	return false
}

// normalizeZoneName folds zd.ZoneName to canonical form.
//
// A zone name is an identifier the operator chose in a config file, not data
// that arrived over the wire, so there is nothing to preserve by keeping its
// capitalisation: the name a client sees in an answer is echoed from the
// question section, not from here.
//
// Keeping it canonical is what lets the rest of the server index by it. The
// owner map and the Zones registry are both keyed canonically; a zone declared
// as Example.COM. whose ZoneName stayed as written would look its own apex up
// with a key that is not in its own map.
//
// This used to be conditional on the fold-case zone option, which defaults off
// and is set in neither shipped sample config -- so in practice zone names were
// not folded at all, and a zone declared in mixed case could not be reached.
func (zd *ZoneData) normalizeZoneName() {
	if zd == nil {
		return
	}
	if canon := core.CanonicalizeName(zd.ZoneName); canon != zd.ZoneName {
		lg.Debug("normalizeZoneName: folding zone name", "from", zd.ZoneName, "to", canon)
		zd.ZoneName = canon
	}
}

// FindZone returns the closest enclosing zone this server is authoritative for:
// the zone that holds qname, or the zone above the child zone qname falls in.
// nil when there is none.
//
// Matching is case-insensitive throughout, because Zones is keyed canonically
// and Get folds what it is given.
//
// It did not used to be. The previous implementation walked the qname as
// written, and only if that found nothing walked a lowercased copy, telling the
// caller through a second return value which pass had succeeded so it could
// rewrite the qname to match. That rescued a mixed-case ZONE SUFFIX and nothing
// else: a query whose suffix matched the stored zone exactly but whose
// left-hand labels did not -- WWW.example.com. against example.com. -- took the
// first pass, kept its spelling, and went on to miss the exact-keyed owner
// lookup. The zone was found and the name inside it was not. See tdns#415.
//
// It never returns the root for a name below it; see FindZoneOrRoot for the
// callers that need it to.
func FindZone(qname string) *ZoneData {
	labels := strings.Split(qname, ".")
	for i := 0; i < len(labels)-1; i++ {
		if zd, ok := Zones.Get(strings.Join(labels[i:], ".")); ok {
			return zd
		}
	}
	lg.Debug("FindZone: no zone found", "qname", qname)
	return nil
}

// FindZoneOrRoot is FindZone for the paths that ANSWER for a name -- query,
// UPDATE and KeyState dispatch -- where a hosted root is the zone for any name
// no more specific hosted zone covers. Those paths handle zone cuts
// themselves: a name under a TLD delegation gets the root's referral, a TLD's
// DS the root's DS. Without the fallback, a server hosting only the root
// REFUSED every query below it.
//
// FindZone itself does not fall back, and should not: its other callers read
// it as "the co-hosted zone whose data holds this name" (transport signals,
// signal publication, CNAME targets), and the root, which delegates nearly
// everything, is the wrong answer to that question.
func FindZoneOrRoot(qname string) *ZoneData {
	if zd := FindZone(qname); zd != nil {
		return zd
	}
	if zd, ok := Zones.Get("."); ok {
		return zd
	}
	return nil
}

// FindParentZone is FindZone starting one label in, so a server that
// also serves the child does not resolve the child as its own parent.
func FindParentZone(qname string) *ZoneData {
	labels := strings.Split(qname, ".")
	for i := 1; i < len(labels); i++ {
		name := strings.Join(labels[i:], ".")
		if name == "" {
			name = "."
		}
		if zd, ok := Zones.Get(name); ok {
			return zd
		}
	}
	lg.Debug("FindParentZone: no parent zone found", "qname", qname)
	return nil
}

// EffectiveOutboundSoaSerial resolves the outbound serial mode actually in
// force for this zone, newest tier first:
//
//  1. the per-zone setting (zones: <z>: outbound-soa-serial, possibly
//     inherited from the zone's template via ExpandTemplate's gap-fill);
//  2. the server-global authengine.outbound-soa-serial (resolved onto the
//     KeyDB at parse time by applyOutboundSoaSerial);
//  3. OutboundSoaSerialKeep, the documented default.
//
// Every consumer of the mode MUST go through this rather than reading
// zd.KeyDB.OutboundSoaSerial directly, so the per-zone tier is honoured.
// Suppression for a non-originating tdns-auth secondary is deliberately NOT
// applied here — this answers "what mode is configured", not "may this zone
// act on it"; the callers pair it with the origination predicate.
// EffectiveTransferSrc returns the source addresses to bind when dialling this
// zone's upstreams, resolving the per-zone value over the server-global
// authengine.transfer-src. Empty means "let the kernel choose", which is the
// behaviour every zone had before this existed.
func (zd *ZoneData) EffectiveTransferSrc() []string {
	srcs, _ := zd.EffectiveTransferSrcWithSource()
	return srcs
}

// EffectiveTransferSrcWithSource is EffectiveTransferSrc plus the tier that
// supplied it ("zone", "global" or "default"), for display by `zone desc`. Both
// live in one function for the same reason as the outbound-serial pair below:
// so the precedence chain cannot be stated twice and silently diverge.
func (zd *ZoneData) EffectiveTransferSrcWithSource() (srcs []string, source string) {
	if len(zd.TransferSrc) > 0 {
		if zd.TransferSrcTier != "" {
			return zd.TransferSrc, zd.TransferSrcTier // already resolved upstream
		}
		return zd.TransferSrc, "zone" // per-zone, possibly via its template
	}
	if zd.KeyDB != nil {
		if srcs := zd.KeyDB.TransferSrcList(); len(srcs) > 0 {
			return srcs, "global" // authengine.transfer-src
		}
	}
	return nil, "default"
}

func (zd *ZoneData) EffectiveOutboundSoaSerial() string {
	mode, _ := zd.EffectiveOutboundSoaSerialWithSource()
	return mode
}

// EffectiveOutboundSoaSerialWithSource is EffectiveOutboundSoaSerial plus the
// tier that supplied the value ("zone", "global" or "default"), for display by
// `zone desc`. Both live here, in one function, so the precedence chain cannot
// be stated twice and silently diverge — which would make `zone desc` report a
// source that does not match the value actually in force.
func (zd *ZoneData) EffectiveOutboundSoaSerialWithSource() (mode, source string) {
	if zd.OutboundSoaSerial != "" {
		return zd.OutboundSoaSerial, "zone" // per-zone, possibly via its template
	}
	if zd.KeyDB != nil {
		if mode := zd.KeyDB.OutboundSoaSerialMode(); mode != "" {
			return mode, "global" // authengine.outbound-soa-serial
		}
	}
	return OutboundSoaSerialKeep, "default"
}

// nextOutboundSerial returns the next SOA serial that should be advertised
// to downstreams given zd.CurrentSerial and the effective outbound-soa-serial
// mode (per-zone, else server-global):
//   - "" / "keep" / "persist": prev + 1. Every mode records the published
//     serial in OutgoingSerials (recordPublishedSerialLocked, #655), so
//     "persist" no longer differs here.
//   - "unixtime": time.Now().Unix(), unless that would not advance the serial
//     (e.g. multiple bumps within the same wallclock second), in which case
//     fall back to prev + 1 to preserve monotonicity.
func nextOutboundSerial(zd *ZoneData) uint32 {
	// A mirroring secondary never rewrites its serial into timestamp space —
	// MUST-NOT-MODIFY is absolute, not keep-mode-only. (Reaching here at all on
	// such a zone means something staged a publish-with-bump on it, which the
	// other gates should have prevented; +1 is the conservative fallback.)
	if zoneMayOriginateContent(zd) && zd.EffectiveOutboundSoaSerial() == OutboundSoaSerialUnixtime {
		s := uint32(time.Now().Unix())
		if s > zd.CurrentSerial {
			return s
		}
	}
	return zd.CurrentSerial + 1
}

// BumpSerialOnly advances the SOA serial per the configured
// outbound-soa-serial mode and rewrites the apex SOA RR (and its
// RRSIG, when the zone is signed). Does not notify downstreams.
// Use when the caller will handle notification separately or when
// notification is not appropriate (e.g. inside a NOTIFY handler
// where triggering downstream NOTIFYs could cause side effects).
func (zd *ZoneData) BumpSerialOnly() (BumperResponse, error) {
	lg.Debug("BumpSerialOnly: bumping SOA serial", "zone", zd.ZoneName)
	return zd.publishSync()
}

func (zd *ZoneData) BumpSerial() (BumperResponse, error) {
	return zd.BumpSerialOnly()
}

func (zd *ZoneData) FetchChildDelegationData(childname string) (*ChildDelegationData, error) {
	lg.Debug("FetchChildDelegationData: fetching delegation data", "child", childname)
	if !zd.IsChildDelegation(childname) {
		return nil, fmt.Errorf("FetchChildDelegationData: %s is not a child of %s", childname, zd.ZoneName)
	}
	//	if zd.Children[childname] != nil {
	//		if zd.Children[childname].ParentSerial == zd.CurrentSerial || time.Since(zd.Children[childname].Timestamp) < 24*time.Hour {
	//			return nil
	//		}
	//	}
	cdd := ChildDelegationData{
		ChildName:    childname,
		ParentSerial: zd.CurrentSerial,
		Timestamp:    time.Now(),
		RRsets:       make(map[string]map[uint16]core.RRset),
		NS_rrs:       []dns.RR{},
		A_glue:       []dns.RR{},
		AAAA_glue:    []dns.RR{},
	}

	owner, err := zd.GetOwner(childname)
	if err != nil {
		return nil, fmt.Errorf("fetchChildDelegationData: error getting owner for %s: %v", childname, err)
	}

	cdd.RRsets[childname] = map[uint16]core.RRset{
		dns.TypeNS: owner.RRtypes.GetOnlyRRSet(dns.TypeNS),
		dns.TypeDS: owner.RRtypes.GetOnlyRRSet(dns.TypeDS),
	}

	cdd.NS_rrs = owner.RRtypes.GetOnlyRRSet(dns.TypeNS).RRs

	bns, err := BailiwickNS(childname, owner.RRtypes.GetOnlyRRSet(dns.TypeNS).RRs)
	if err != nil {
		return nil, fmt.Errorf("FetchChildDelegationData: error getting in bailiwick NS for %s: %v", childname, err)
	}

	for _, ns := range bns {
		nsowner, err := zd.GetOwner(ns)
		if err != nil {
			return nil, fmt.Errorf("fetchChildDelegationData: error getting owner for %s: %v", ns, err)
		}
		cdd.RRsets[ns] = map[uint16]core.RRset{
			dns.TypeA:    nsowner.RRtypes.GetOnlyRRSet(dns.TypeA),
			dns.TypeAAAA: nsowner.RRtypes.GetOnlyRRSet(dns.TypeAAAA),
		}
		cdd.A_glue = append(cdd.A_glue, nsowner.RRtypes.GetOnlyRRSet(dns.TypeA).RRs...)
		cdd.AAAA_glue = append(cdd.AAAA_glue, nsowner.RRtypes.GetOnlyRRSet(dns.TypeAAAA).RRs...)
	}

	zd.Children[childname] = &cdd
	return &cdd, nil
}

// multiProviderAgentAppTypes are the app types that run delegation sync for
// a multi-provider zone the way tdns-agent does. tdns-mp's agent runs under
// its own app type and registers it (key lifecycle ownership design §4.2:
// delegation-sync setup must run for the multi-provider agent).
var multiProviderAgentAppTypes = map[AppType]bool{AppTypeAgent: true}

// RegisterMultiProviderAgentAppType adds an app type to those SetupZoneSync
// treats as a multi-provider agent.
func RegisterMultiProviderAgentAppType(t AppType) { multiProviderAgentAppTypes[t] = true }

func multiProviderAgentApp(t AppType) bool { return multiProviderAgentAppTypes[t] }

func (zd *ZoneData) SetupZoneSync(delsyncq chan<- DelegationSyncRequest) error {
	wantsSync := wantsZoneSyncSetup(zd.OptionsSnapshot())

	// Dynamic parentsync=agent detection removed — handled by tdns-mp
	// MPPostRefresh (hsync_utils.go) and OnFirstLoad (start_agent.go).

	if !wantsSync {
		lg.Debug("SetupZoneSync: zone does not require delegation sync", "zone", zd.ZoneName)
		return nil
	}
	lg.Debug("SetupZoneSync: zone requests delegation sync", "zone", zd.ZoneName)

	// childsync-proxy: a tdns-agent acting as a SECONDARY for a PARENT zone
	// whose primary is DSYNC-unaware. Valid only for agent + secondary, and
	// loud otherwise, exactly as parentsync-proxy below.
	if zd.Option(OptChildSyncProxy) {
		if Globals.App.Type != AppTypeAgent || zd.ZoneType != Secondary {
			lg.Error("SetupZoneSync: childsync-proxy is only valid for a tdns-agent secondary zone",
				"zone", zd.ZoneName, "app", AppTypeToString[Globals.App.Type], "zonetype", ZoneTypeToString[zd.ZoneType])
			zd.SetError(ConfigError, "childsync-proxy is only valid for an agent secondary zone")
			return fmt.Errorf("childsync-proxy on zone %s requires a tdns-agent secondary zone", zd.ZoneName)
		}
		lg.Info("SetupZoneSync: childsync-proxy enabled (agent secondary)", "zone", zd.ZoneName)
	}

	// Is this a parent zone and should we then publish a DSYNC RRset?
	if zd.Option(OptChildSync) {
		// For the moment we receive both updates and notifies on the same address as the rest of
		// the DNS service. Doesn't have to be that way, but for now it is.

		// The _dsync owner is no longer read here: PublishDsyncRRs looks it up
		// itself, and reading it here only ever served the all-or-nothing guard
		// removed below.

		// PublishDsyncRRs is called unconditionally, and decides per scheme
		// what is missing.
		//
		// This used to skip the call entirely when any DSYNC record existed,
		// on the reasoning that an existing RRset is the operator's and should
		// not be rewritten. That reasoning is right and the guard was in the
		// wrong place: it is now inside PublishDsyncRRs, per scheme, so adding
		// a scheme to a zone that already publishes DSYNC actually publishes
		// it. With the guard here, that case did nothing at all -- no record,
		// no error, no warning -- and the documented remedy was to unpublish
		// the whole RRset and republish, which discards the operator's own
		// records.
		// Seed the delegation store from the served zone before anything
		// reads it, and before the DSYNC publication below can fail and
		// return: the two are independent, and an unseeded store is the
		// worse outcome. See delegation_adopt.go.
		zd.seedDelegationStore()

		// A childsync-proxy publishes nothing into its OWN copy of the zone.
		// That copy is replaced by the next transfer, so an update applied
		// here would be silently lost (design §3.1); and such a zone does not
		// originate content (childUpdatesLeaveTheZone), so the updater would
		// refuse it. The advertisement, receiver key included, reaches the
		// parent primary through the proxy reconciler (§5.3).
		if zd.Option(OptChildSyncProxy) {
			lg.Debug("SetupZoneSync: childsync-proxy zone; the advertisement is reconciled towards the parent primary, not published here",
				"zone", zd.ZoneName)
			// The refresh hook already ran once for the first transfer,
			// before the store was seeded above. Once more now, so the
			// first reconciliation of the children sees a seeded store.
			zd.ChildSyncProxyPostRefresh()
		} else {
			// An agent secondary with childsync but not childsync-proxy
			// publishes the advertisement into a copy the next transfer
			// replaces (design §3.1), and no origination gate stops it on
			// tdns-agent. The option gate cannot see this case; say it here.
			// Multi-provider zones are tdns-mp's and excluded, as in the
			// parentsync branch below.
			if Globals.App.Type == AppTypeAgent && zd.ZoneType == Secondary && !zd.Option(OptMultiProvider) {
				lg.Warn("SetupZoneSync: childsync on an agent secondary publishes the DSYNC advertisement into a copy"+
					" the next transfer replaces; set childsync-proxy instead", "zone", zd.ZoneName)
				zd.SetError(ConfigWarning, "childsync on an agent secondary publishes the DSYNC advertisement into a copy"+
					" the next transfer replaces; set childsync-proxy instead")
			}
			lg.Debug("SetupZoneSync: reconciling the DSYNC RRset", "zone", zd.ZoneName)
			if err := zd.PublishDsyncRRs(context.Background()); err != nil {
				lg.Error("PublishDsyncRRs failed", "zone", zd.ZoneName, "err", err)
				return err
			}

			// Figure out if there is a DSYNC RR with scheme UPDATE; if so, we need to ensure that
			// we generate a SIG(0) key pair for the target and publish the public key in the zone.
			//
			// An unset target means this parent does not offer the UPDATE scheme
			// — which used to be unusual and is now ordinary, since a parent may
			// offer only API. Without the guard the empty template expands to ".",
			// which is a syntactically valid domain name, and the zone would get a
			// SIG(0) keypair generated for the root.
			updateTarget := DsyncUpdateTargetName(zd.ZoneName)
			if updateTarget == "" {
				lg.Debug("SetupZoneSync: no DSYNC update target configured, skipping SIG(0) key prep", "zone", zd.ZoneName)
			} else if _, ok := dns.IsDomainName(updateTarget); !ok {
				lg.Error("SetupZoneSync: invalid DSYNC update target", "zone", zd.ZoneName, "target", updateTarget)
			} else {
				lg.Debug("SetupZoneSync: DSYNC update target", "zone", zd.ZoneName, "target", updateTarget)
				err := zd.ParentSig0KeyPrep(updateTarget, zd.KeyDB)
				if err != nil {
					lg.Error("ParentSig0KeyPrep failed", "target", updateTarget, "err", err)
					return err
				}
			}
		}
	}

	// If this is a child zone and we have the parentsync option set, we need to
	// ensure that there is a SIG(0) keypair and that the public key is published in the zone.
	// parentsync is valid for auth (standalone) or agent+multi-provider zones.
	// Combiner and signer roles don't do child delegation sync.
	if zd.Option(OptParentSync) &&
		((Globals.App.Type == AppTypeAuth && !zd.Option(OptMultiProvider)) ||
			(multiProviderAgentApp(Globals.App.Type) && zd.Option(OptMultiProvider))) {
		schemes := ParentSyncConfig().Schemes
		if len(schemes) == 0 {
			lg.Error("SetupZoneSync: zone has parentsync enabled but parentsync.schemes is not configured — delegation sync will not work", "zone", zd.ZoneName)
			zd.SetError(ConfigError, "parentsync enabled but parentsync.schemes is not configured")
			return fmt.Errorf("parentsync enabled but parentsync.schemes is not configured for zone %s", zd.ZoneName)
		}
		for _, scheme := range schemes {
			switch scheme {
			case "update":
				delsyncq <- DelegationSyncRequest{
					Command:  "DELEGATION-SYNC-SETUP",
					ZoneName: zd.ZoneName,
					ZoneData: zd,
					// Response:   make(chan DelegationSyncStatus),
				}

			case "notify":
				// CSYNC and CDS are published proactively when the zone is modified
				// (via zone_updater.go and delegation_sync.go).
			default:
			}
		}
	}

	// Delegation sync on refresh, at load: one compare with the parent for a
	// zone that syncs its own delegation. A first load compares nothing, as
	// there is no served zone yet, so without this a change made while the
	// server was down, or a sync that ran out of retries, would wait for the
	// next NS or glue change. It compares first, so an in-sync parent gets
	// nothing -- which matters, because this also runs when the configuration
	// of a loaded zone is reloaded.
	//
	// Gated on the child-mode predicate, not placed in the branch above: that
	// branch also admits a registered multi-provider agent app, and a request
	// queued there would reach every such agent, not only the one tdns-mp
	// elected. Queued after DELEGATION-SYNC-SETUP; with the UPDATE scheme a
	// sync that reaches the parent before the SIG(0) key is trusted is
	// refused, and the walk moves on or the retry covers it.
	if delsyncq != nil && zd.childDelegationSyncEnabled() {
		delsyncq <- DelegationSyncRequest{
			Command:  "REFRESH-SYNC-DELEGATION",
			ZoneName: zd.ZoneName,
			ZoneData: zd,
		}
	}

	// parentsync-proxy: a tdns-agent acting as a SECONDARY for a zone
	// whose primary is DSYNC-unaware (BIND/Knot). The agent inspects incoming
	// transfers for CDS/CSYNC (and NS/glue/DNSKEY) changes and forwards
	// NOTIFY(CDS/CSYNC) — and, when the parent advertises UPDATE and the agent's
	// KEY is published at the apex, DNS UPDATEs — to the parent on the primary's
	// behalf. Valid only for agent + secondary zones; reject other combinations
	// so a misconfiguration is loud rather than silently inert.
	if zd.Option(OptParentSyncProxy) {
		if Globals.App.Type != AppTypeAgent || zd.ZoneType != Secondary {
			lg.Error("SetupZoneSync: parentsync-proxy is only valid for a tdns-agent secondary zone",
				"zone", zd.ZoneName, "app", Globals.App.Type, "zonetype", zd.ZoneType)
			zd.SetError(ConfigError, "parentsync-proxy is only valid for an agent secondary zone")
			return fmt.Errorf("parentsync-proxy on zone %s requires a tdns-agent secondary zone", zd.ZoneName)
		}
		lg.Info("SetupZoneSync: parentsync-proxy enabled (agent secondary)", "zone", zd.ZoneName)
		// Run the UPDATE-proxy precondition check (§10.8) off the refresh path,
		// via the DelegationSyncher: it does DSYNC discovery (network) and may
		// generate a SIG(0) key, so it must not run inline here. The check is a
		// no-op for the NOTIFY proxy, which needs no key.
		if delsyncq != nil {
			delsyncq <- DelegationSyncRequest{
				Command:  "PROXY-UPDATE-SETUP",
				ZoneName: zd.ZoneName,
				ZoneData: zd,
			}
		}
	}

	return nil
}

// CollectDynamicRRs collects all dynamically generated RRsets for a zone that need to be
// repopulated after refresh. These RRs are stored outside ZoneData (in database or generated
// from config) and will be lost when the zone is reloaded.
//
// Returns a slice of RRsets that should be repopulated into the zone after refresh:
// - DNSKEY records (from DnssecKeyStore database, if online-signing enabled)
// - SIG(0) KEY records (from Sig0KeyStore database, if needed)
// - Transport signals (SVCB/TSYNC) - if Config provided and add-transport-signal enabled
func (zd *ZoneData) CollectDynamicRRs(conf *Config) []*core.RRset {
	var dynamicRRs []*core.RRset

	// One look at the options, for every question below: each zd.Option is a
	// look of its own, and a config update between two of them would answer
	// from the old set and the new at once.
	opts := zd.OptionsSnapshot()
	if (!opts[OptAllowUpdates] && !opts[OptOnlineSigning] && !opts[OptInlineSigning]) || zd.KeyDB == nil {
		return dynamicRRs
	}

	// 1. Collect DNSKEY records (if signing enabled)
	if opts[OptOnlineSigning] || opts[OptInlineSigning] {
		dak, err := zd.KeyDB.GetDnssecKeys(zd.ZoneName, DnskeyStateActive)
		if err != nil {
			lg.Error("CollectDynamicRRs: failed to get DNSSEC keys", "zone", zd.ZoneName, "err", err)
		} else if dak != nil {
			// The same set PublishDnskeyRRs serves, from the same helper, so
			// the snapshot here cannot drift from the served RRset.
			publishkeys, err := servedDnskeyRRs(zd.KeyDB, zd.ZoneName, dak)
			if err != nil {
				lg.Error("CollectDynamicRRs: failed to build the DNSKEY RRset from the keystore", "zone", zd.ZoneName, "err", err)
			}

			if len(publishkeys) > 0 {
				dynamicRRs = append(dynamicRRs, &core.RRset{
					Name:   zd.ZoneName,
					Class:  dns.ClassINET,
					RRtype: dns.TypeDNSKEY,
					RRs:    publishkeys,
				})
			}
		}
	}

	// 2. Collect SIG(0) KEY records (if they should be published)
	// A multi-provider zone this instance signs and whose key lifecycle is
	// owned serves the CDS of its DS set (key lifecycle ownership design
	// §4.1, arrow 1): the DS engine owns the content, and a transfer from
	// the combiner is where it would be lost.
	if cds := ownedZoneCDSIn(zd, opts); len(cds) > 0 {
		dynamicRRs = append(dynamicRRs, &core.RRset{
			Name:   zd.ZoneName,
			Class:  dns.ClassINET,
			RRtype: dns.TypeCDS,
			RRs:    cds,
		})
		// And the CDNSKEY that goes with it (#753). Without the keys it is
		// left out here; the DS engine's next run puts it in step.
		cdnskey, _, err := zd.cdnskeyFor(zd.KeyDB, cds)
		if err != nil {
			lg.Warn("CollectDynamicRRs: no CDNSKEY for the restored CDS", "zone", zd.ZoneName, "err", err)
		}
		if len(cdnskey) > 0 {
			dynamicRRs = append(dynamicRRs, &core.RRset{
				Name:   zd.ZoneName,
				Class:  dns.ClassINET,
				RRtype: dns.TypeCDNSKEY,
				RRs:    cdnskey,
			})
		}
	}

	if !opts[OptDontPublishKey] {
		sak, err := zd.KeyDB.GetSig0Keys(zd.ZoneName, Sig0StateActive)
		if err != nil {
			// Not an error if no SIG(0) keys exist
			lg.Debug("CollectDynamicRRs: no active SIG(0) keys for zone (or error)", "zone", zd.ZoneName, "err", err)
		} else if sak != nil && len(sak.Keys) > 0 {
			var keyRRs []dns.RR
			for _, pkc := range sak.Keys {
				if dns.IsSubDomain(zd.ZoneName, pkc.KeyRR.Header().Name) {
					keyRRs = append(keyRRs, &pkc.KeyRR)
				}
			}
			if len(keyRRs) > 0 {
				dynamicRRs = append(dynamicRRs, &core.RRset{
					Name:   zd.ZoneName,
					Class:  dns.ClassINET,
					RRtype: dns.TypeKEY,
					RRs:    keyRRs,
				})
			}
		}
	}

	// 3. Preserve stored transport-signal owner RRsets across a refresh replace.
	// A refresh rebuilds the working set from the freshly transferred zone data,
	// which does not include server-synthesized _dns.<ns> signals; carry them
	// over so they survive until the transport signal pass regenerates them. (The
	// synthesized-fallback map is carried separately in applyRefreshReplacementLocked.)
	// Only an SVCB RRset the pass itself stored is carried: an operator's RRset
	// at _dns.<ns> is in the fresh data, and carrying the old copy would merge
	// it back over the operator's edit (design 2026-11-14 section 5).
	if zd.addsTransportSignal() {
		snap := zd.publishedSnapshot()
		if snap == nil {
			return dynamicRRs
		}
		dynamicRRs = append(dynamicRRs, zd.carriedSignalSVCBs(snap, zd.refreshCarriesSignal)...)
		for owner, od := range snap.Data {
			if od == nil || !strings.HasPrefix(owner, "_dns.") {
				continue
			}
			if tsyncRRset, exists := od.RRtypes.Get(core.TypeTSYNC); exists && len(tsyncRRset.RRs) > 0 {
				tsyncClone := &core.RRset{
					Name:   owner,
					Class:  dns.ClassINET,
					RRtype: core.TypeTSYNC,
					RRs:    make([]dns.RR, len(tsyncRRset.RRs)),
					RRSIGs: make([]dns.RR, len(tsyncRRset.RRSIGs)),
				}
				for i, rr := range tsyncRRset.RRs {
					tsyncClone.RRs[i] = dns.Copy(rr)
				}
				for i, rr := range tsyncRRset.RRSIGs {
					tsyncClone.RRSIGs[i] = dns.Copy(rr)
				}
				dynamicRRs = append(dynamicRRs, tsyncClone)
			}
		}
	}

	return dynamicRRs
}

// withoutCollectedSig0Key is dynamicRRs without the SIG(0) KEY RRset
// CollectDynamicRRs put there (the only KEY RRset it collects). dynamicRRs
// itself, the caller's, is not changed.
func withoutCollectedSig0Key(dynamicRRs []*core.RRset) []*core.RRset {
	out := make([]*core.RRset, 0, len(dynamicRRs))
	for _, rrset := range dynamicRRs {
		if rrset != nil && rrset.RRtype == dns.TypeKEY {
			continue
		}
		out = append(out, rrset)
	}
	return out
}

// carriedSignalSVCBs is the transport signal a refresh carries over from
// snap: a copy of each SVCB RRset at a _dns. owner that carries carries
// (refreshCarriesSignal when CollectDynamicRRs collects, signalCarryNowLocked's
// rule when it takes them again).
func (zd *ZoneData) carriedSignalSVCBs(snap *zoneSnapshot, carries func(owner string, rrs []dns.RR) bool) []*core.RRset {
	if snap == nil {
		return nil
	}
	var out []*core.RRset
	for owner, od := range snap.Data {
		if od == nil || !strings.HasPrefix(owner, "_dns.") {
			continue
		}
		svcbRRset, exists := od.RRtypes.Get(dns.TypeSVCB)
		if !exists || len(svcbRRset.RRs) == 0 || !carries(owner, svcbRRset.RRs) {
			continue
		}
		svcbClone := &core.RRset{
			Name:   owner,
			Class:  dns.ClassINET,
			RRtype: dns.TypeSVCB,
			RRs:    make([]dns.RR, len(svcbRRset.RRs)),
			RRSIGs: make([]dns.RR, len(svcbRRset.RRSIGs)),
		}
		for i, rr := range svcbRRset.RRs {
			svcbClone.RRs[i] = dns.Copy(rr)
		}
		for i, rr := range svcbRRset.RRSIGs {
			svcbClone.RRSIGs[i] = dns.Copy(rr)
		}
		out = append(out, svcbClone)
	}
	return out
}

// signalCarryNowLocked replaces the transport signal CollectDynamicRRs
// collected with what the published zone holds now. CollectDynamicRRs runs
// before the refresh fetches, outside zd.mu, and the signal pass may run in
// between: a signal it withdrew would be put back, and one it stored or
// replaced would be lost or replaced by the old one (CodeRabbit on #1118).
// Here, under zd.mu and before the replacement is published, the published
// snapshot is the zone the pass last published. The SVCB RRsets collected
// are all the signal's (CollectDynamicRRs, section 3), and they are taken
// again only where CollectDynamicRRs would take them: an RRset the record
// knows for the pass's. When the record cannot be read now, an RRset is
// taken again only if collection took the same one, on what it knew then.
// Carrying it on the failed read alone, as collection does, would carry an
// RRset collection had found to be the operator's, and one the fresh data
// no longer holds would come back (CodeRabbit on #1145). When the zone no
// longer carries the signal, as an option change since collection can
// make it, none of the SVCB RRsets collected is carried: one the pass has
// withdrawn since would come back (CodeRabbit on #1145). The carried SVCB
// RRsets go ahead of the other dynamic RRsets, in the order
// CollectDynamicRRs collects them, so that only the fresh data at an owner
// keeps one out (repopulateWorkingSetLocked), not another RRset carried
// there (CodeRabbit on #1145). Caller holds zd.mu.
func (zd *ZoneData) signalCarryNowLocked(dynamicRRs []*core.RRset) []*core.RRset {
	opts := zd.optionsMap() // one map, so the three options are read together
	carries := zd.KeyDB != nil && zd.addsTransportSignal() &&
		(opts[OptAllowUpdates] || opts[OptOnlineSigning] || opts[OptInlineSigning])
	out := make([]*core.RRset, 0, len(dynamicRRs))
	collected := map[string]string{}
	for _, rs := range dynamicRRs {
		if rs == nil || rs.RRtype != dns.TypeSVCB {
			out = append(out, rs)
		} else if len(rs.RRs) > 0 {
			collected[core.CanonicalizeName(rs.Name)] = signalDigest(rs.RRs)
		}
	}
	if !carries {
		return out
	}
	again := func(owner string, rrs []dns.RR) bool {
		own, err := zd.signalStoredByPass(owner, rrs)
		if err == nil {
			return own
		}
		if d, ok := collected[core.CanonicalizeName(owner)]; ok && d == signalDigest(rrs) {
			lgDns.Warn("refresh: could not read the record of what the pass stored at the owner; its SVCB RRset is carried, as it was when the refresh collected it",
				"zone", zd.ZoneName, "owner", owner, "error", err)
			return true
		}
		lgDns.Warn("refresh: could not read the record of what the pass stored at the owner; its SVCB RRset, which the refresh did not collect, is not carried",
			"zone", zd.ZoneName, "owner", owner, "error", err)
		return false
	}
	return append(zd.carriedSignalSVCBs(zd.publishedSnapshot(), again), out...)
}

// repopulateWorkingSetLocked merges dynamic RRsets into the working set.
// Caller must hold zd.mu and have initialized zd.workingSet.
func (zd *ZoneData) repopulateWorkingSetLocked(dynamicRRs []*core.RRset) {
	dynamicRRs = zd.signalCarryNowLocked(dynamicRRs)
	if len(dynamicRRs) == 0 {
		return
	}

	for _, rrset := range dynamicRRs {
		if rrset == nil || len(rrset.RRs) == 0 {
			continue
		}

		owner := zd.stagedOwner(rrset.Name)
		if owner == nil {
			if zd.ZoneStore != MapZone {
				lg.Error("RepopulateDynamicRRs: failed to get/create owner", "owner", rrset.Name, "zone", zd.ZoneName)
				continue
			}
			owner = zd.getOrCreateWorkingOwner(rrset.Name)
		}

		existing, exists := owner.RRtypes.Get(rrset.RRtype)
		if rrset.RRtype == dns.TypeSVCB && ownerRRsetCount(owner) > 0 {
			// The only SVCB RRsets carried are the transport signal's
			// (CollectDynamicRRs, section 3). Records already in the fresh
			// data at that owner, of any type, are the operator's: the
			// carried copy is dropped, not merged into an SVCB RRset there
			// (design 2026-11-14 section 5) nor set beside a CNAME (RFC 1034
			// section 3.6.2), and the start-up pass leaves the operator's
			// records alone.
			lg.Debug("RepopulateDynamicRRs: the fresh data holds records at the signal owner; not carrying the old signal over them",
				"owner", rrset.Name, "zone", zd.ZoneName)
			continue
		}
		if exists {
			// Get returns an RRset whose RRs slice shares the published
			// snapshot's backing array; copy it before appending so a
			// spare-capacity append cannot mutate the live snapshot.
			merged := append([]dns.RR(nil), existing.RRs...)
			for _, newRR := range rrset.RRs {
				present := false
				for _, oldRR := range merged {
					if dns.IsDuplicate(newRR, oldRR) {
						present = true
						break
					}
				}
				if !present {
					merged = append(merged, newRR)
				}
			}
			existing.RRs = merged
			if len(rrset.RRSIGs) > 0 {
				existing.RRSIGs = rrset.RRSIGs
			}
			zd.stageRRsetLocked(rrset.Name, existing)
		} else {
			zd.stageRRsetLocked(rrset.Name, cloneRRset(*rrset))
		}
	}

	lg.Info("RepopulateDynamicRRs: repopulated dynamic RRsets", "count", len(dynamicRRs), "zone", zd.ZoneName)

	apexCdsRRs := 0
	if owner := zd.stagedOwner(zd.ZoneName); owner != nil {
		if rs, ok := owner.RRtypes.Get(dns.TypeCDS); ok {
			apexCdsRRs = len(rs.RRs)
		}
	}
	lgRollover.Debug("post-refresh apex CDS observation",
		"zone", zd.ZoneName, "apex_cds_rrs", apexCdsRRs)
}

// RepopulateDynamicRRs repopulates dynamically generated RRsets and publishes.
// Serial-less on a bare working set only; one that already carries another
// writer's unpublished change asks the gate instead, exactly as
// commitTransportSignalLocked does, and for the same reason.
func (zd *ZoneData) RepopulateDynamicRRs(dynamicRRs []*core.RRset) {
	if len(dynamicRRs) == 0 {
		return
	}
	zd.mu.Lock()
	defer zd.mu.Unlock()
	bare := zd.workingSet == nil
	zd.ensureWorkingSet()
	zd.repopulateWorkingSetLocked(dynamicRRs)
	if !bare {
		zd.publishOrQueueLocked(zd.generation.Load(), false)
		return
	}
	zd.publishWorkingSetLocked(zd.generation.Load(), false)
}

// registerForPeriodicResign puts a zone on the resigner's watchlist, so its
// signatures are renewed before they age out -- when the zone signs here at all.
// The checks are the whole of it: KeepRenewed cannot fail and does not wait.
//
// It used to be SetupZoneSigning, and it used to SIGN -- a full pass, inline,
// wherever it was called -- and then enqueue the zone, which the resigner could
// only read as "force-sign this now". Every updated refresh of a signed zone
// therefore signed it twice, and published twice, and notified twice.
//
// Nothing signs here any more, because by the time this runs something already
// has. A refresh signs its own content before the swap; a policy apply signs
// when it binds; a restart publishes unsigned and stays not Ready until the
// policy binds, and signOnceAfterPolicyBind signs it then. (That last one used
// to read "a restart signs at the refresh publish because the keys resolve even
// with the policy still unbound" -- which was tried, and signed a whole zone
// into five-minute signatures, because sigValiditySeconds of a nil policy is
// zero and sigLifetime substitutes five minutes for it.) What was missing was
// never the signing -- it was a zone quietly falling off the renewal list.
func (zd *ZoneData) registerForPeriodicResign() {
	if Globals.App.Type == AppTypeAgent {
		return // agents never sign
	}

	if !zd.signsItsOwnContent() {
		return // this zone should not be signed (at least not by us)
	}

	if zd.ZoneType != Primary && !zd.Option(OptInlineSigning) {
		return // non-primary zones require inline-signing to be signed
	}

	zd.KeepRenewed()
}

// reloadWouldLoseChanges reports whether re-reading the zone file would discard
// in-memory changes nothing else holds.
//
// "The zone is dirty" used to be the whole answer and a reload was refused on
// it alone. With the delta journal that is the wrong answer: dirty means
// memory differs from the file, which is the NORMAL state of a zone with
// journalled changes -- ReplayPersistedDeltas and MergeJournalOverNewFile both
// set the flag themselves, at every load. Refusing on it makes `zone reload`
// permanently unavailable to exactly the zones reconciliation exists for,
// which is the same "reload is not wired into the design" gap as #362.
//
// What the refusal protects is a change that only memory holds. The publish
// path refuses any change it could not journal (see publishWorkingSetLocked),
// so with a database and an active journal, dirty means "in the journal" and a
// reload merges rather than discards. Without them -- `journal: active: false`,
// or no keystore at all -- memory really is the only copy and the refusal
// still earns its keep.
func reloadWouldLoseChanges(zd *ZoneData) bool {
	if zd == nil {
		return false
	}
	// Under zd.mu. Options is a MAP, replaced wholesale by a config reload and
	// written into by the updater, WriteZone and both load paths, all under
	// that lock -- while this runs on the API goroutine and on the refresh
	// engine, neither of which holds it. An unguarded read is a concurrent map
	// access, which Go turns into a process-wide fatal error rather than a
	// stale answer.
	zd.mu.Lock()
	dirty := zd.Option(OptDirty)
	zd.mu.Unlock()
	if !dirty {
		return false
	}
	// After the unlock: the switch is a lock-free read, and nothing below
	// needs zd.mu.
	return zd.KeyDB == nil || !JournalActive()
}

func (zd *ZoneData) ReloadZone(refreshCh chan<- ZoneRefresher, force bool, wait bool, timeoutStr string) (string, error) {
	if reloadWouldLoseChanges(zd) {
		return "", fmt.Errorf("zone %s: the zone has changes that only memory holds, because the"+
			" delta journal is not recording them; a reload would discard them. Write them out"+
			" first with `zone sync`", zd.ZoneName)
	}

	// Re-read and re-parse the dnssec: block from the config file so this zone
	// is re-applied against the CURRENT policy definitions — an edited policy is
	// picked up without a separate `config reload`. Cheap; a parse error keeps
	// the previous policies. Updates the server-wide policy structs, but only
	// this zone is re-applied here — other zones converge when reloaded.
	confMu.Lock()
	if err := Conf.reloadDnssecFromFile(); err != nil {
		lg.Error("ReloadZone: failed to re-parse dnssec config, keeping previous policies", "zone", zd.ZoneName, "err", err)
	} else {
		// Publish only on success — on a parse error the old policies are kept,
		// so a republish would just re-snapshot the same state (matches
		// ReloadConfig).
		Conf.publishRuntimeConfig()
	}
	confMu.Unlock()

	var respch = make(chan RefresherResponse, 1)
	refreshCh <- ZoneRefresher{
		Name:     zd.ZoneName,
		Response: respch,
		Force:    force,
		Wait:     wait,
	}

	var resp RefresherResponse

	timeout := 2 * time.Second
	if wait {
		timeout = 10 * time.Second // default for --error mode
		if timeoutStr != "" {
			if d, err := time.ParseDuration(timeoutStr); err == nil {
				timeout = d
			}
		}
	}

	select {
	case resp = <-respch:
	case <-time.After(timeout):
		return fmt.Sprintf("Zone %s: timeout waiting for response from RefreshEngine", zd.ZoneName), fmt.Errorf("zone %s: timeout waiting for response from RefreshEngine", zd.ZoneName)
	}

	if resp.Error {
		lg.Error("ReloadZone: error from RefreshEngine", "err", resp.ErrorMsg)
		return "", fmt.Errorf("%s", resp.ErrorMsg)
	}

	if resp.Msg == "" {
		resp.Msg = fmt.Sprintf("Zone %s: reloaded", zd.ZoneName)
	}
	return resp.Msg, nil
}

type DelegationData struct {
	CurrentNS *core.RRset
	AddedNS   *core.RRset
	RemovedNS *core.RRset

	BailiwickNS []string
	A_glue      map[string]*core.RRset // map[nsname]
	AAAA_glue   map[string]*core.RRset // map[nsname]
	Actions     []dns.RR               // actions are DNS UPDATE actions that modify delegation data
	Time        time.Time
}

func (zd *ZoneData) DelegationData() (*DelegationData, error) {
	dd := DelegationData{
		Time:      time.Now(),
		AddedNS:   &core.RRset{},
		RemovedNS: &core.RRset{Name: zd.ZoneName},
		A_glue:    map[string]*core.RRset{},
		AAAA_glue: map[string]*core.RRset{},
	}

	rrset, err := zd.GetRRset(zd.ZoneName, dns.TypeNS)
	if err != nil {
		return nil, err
	}
	if len(rrset.RRs) == 0 {
		return nil, err
	}

	dd.CurrentNS = rrset

	// Get the in-bailiwick nameserver names
	dd.BailiwickNS, err = BailiwickNS(zd.ZoneName, dd.CurrentNS.RRs)
	if err != nil {
		return nil, err
	}

	for _, nsname := range dd.BailiwickNS {
		owner, err := zd.GetOwner(nsname)
		if err != nil {
			return nil, err
		}
		// XXX: Note that it *is* possible to have an nsname that isn't present in the zone.
		//      I.e. a broken config with an in-bailiwick NS w/o any address.
		if owner == nil {
			lg.Error("in-bailiwick NS without any address RRs", "zone", zd.ZoneName, "ns", nsname)
			continue
		}

		if rrset, exist := owner.RRtypes.Get(dns.TypeA); exist {
			if len(rrset.RRs) > 0 {
				dd.A_glue[nsname] = &rrset
			}
		}
		if rrset, exist := owner.RRtypes.Get(dns.TypeAAAA); exist {
			if len(rrset.RRs) > 0 {
				dd.AAAA_glue[nsname] = &rrset
			}
		}
	}
	return &dd, nil
}

func isValidIP(addr string) bool {
	ip := net.ParseIP(addr)
	return ip != nil
}

// autoZoneNegativeTTL is the SOA minimum of an auto zone, in seconds: how long a
// resolver holds a denial from it (RFC 2308 section 5), and the TTL of the NSEC
// records that prove one.
//
// The auto zones that are looked up are identity zones: important, rarely
// asked, and queried by peers while they are being published. A denial from one
// means "not yet" far more often than "never". At an hour, a peer that asked a
// moment before a record arrived was told for the hour that it did not exist
// (#653), thirty times longer than it would have cached the record itself, an
// SVCB with a TTL of two minutes. The records keep the zone's $TTL; only
// denials are short. A catalog zone is an auto zone too, and nothing resolves it.
const autoZoneNegativeTTL = 60

func (kdb *KeyDB) CreateAutoZone(zonename string, addrs []string, nsNames []string) (*ZoneData, error) {
	zd, _, err := kdb.createAutoZone(zonename, addrs, nsNames, false)
	return zd, err
}

// CreateAutoZoneHeld is CreateAutoZone for a zone whose first content is a
// transaction (zone_tx.go). The zone is registered, so queued changes find it,
// and it holds the returned transaction, so it has NO SNAPSHOT until that
// transaction commits: a query into it is SERVFAIL, which no resolver caches
// as a denial, a transfer is refused, and nothing is notified. The commit
// installs the first snapshot, and it is the complete zone; for a zone that
// signs its own content, the complete signed zone or none.
//
// CreateAutoZone, by contrast, publishes the zone as SOA and NS at once: an
// authoritative denial of everything the zone is about to hold, for as long as
// its creator takes to add it (#653).
//
// The creator sets its options, stages or queues its records, and commits the
// way it staged: CommitTx for a creator that stages in-process, TX-COMMIT
// through the update queue, behind its updates, for one that queues them. A
// creator that never commits leaves the zone unpublished: the hold of a zone
// that has never published fails closed.
func (kdb *KeyDB) CreateAutoZoneHeld(zonename string, addrs []string, nsNames []string) (*ZoneData, TxID, error) {
	return kdb.createAutoZone(zonename, addrs, nsNames, true)
}

func (kdb *KeyDB) createAutoZone(zonename string, addrs []string, nsNames []string, held bool) (*ZoneData, TxID, error) {
	if zonename == "" {
		return nil, "", fmt.Errorf("zonename cannot be empty")
	}
	if !dns.IsFqdn(zonename) {
		return nil, "", fmt.Errorf("zonename must be fully qualified (end with dot)")
	}

	lg.Info("CreateAutoZone", "zone", zonename, "held", held)

	// Create a fake zone for the sidecar identity just to be able to
	// to use to generate the TLSA.
	// Use "invalid." as the NS record for all autozones (RFC 9432 recommendation)
	tmpl := `
$ORIGIN {ZONENAME}
$TTL 3600
{ZONENAME}    IN SOA ns1.{ZONENAME} hostmaster.{ZONENAME} (
          {SERIAL}   ; serial
          3600       ; refresh (1 hour)
          1800       ; retry (30 minutes)
          1209600    ; expire (2 weeks)
          {MINIMUM}  ; minimum (autoZoneNegativeTTL)
          )
{ZONENAME}     IN NS  invalid.
`
	currentTime := fmt.Sprintf("%d", time.Now().Unix())
	zonedatastr := strings.ReplaceAll(tmpl, "{ZONENAME}", zonename)
	zonedatastr = strings.ReplaceAll(zonedatastr, "{SERIAL}", currentTime)
	zonedatastr = strings.ReplaceAll(zonedatastr, "{MINIMUM}", fmt.Sprintf("%d", autoZoneNegativeTTL))

	// Explicit nameserver hostnames (no glue): use for NS RRset only
	if len(nsNames) > 0 {
		lg.Debug("CreateAutoZone: using configured nameservers (no glue)", "nameservers", nsNames)
		nsLines := ""
		for _, n := range nsNames {
			nsLines += fmt.Sprintf("%s     IN NS  %s\n", zonename, dns.Fqdn(n))
		}
		zonedatastr = strings.ReplaceAll(zonedatastr, zonename+"     IN NS  invalid.\n", nsLines)
	} else if len(addrs) > 0 {
		// Add address records if addresses are provided (NS ns.{zone} + glue)
		lg.Debug("CreateAutoZone: adding address records", "addrs", addrs)

		// Update NS record to point to ns.{zonename} instead of invalid. when addresses are provided
		// This ensures the NS and glue records use the same owner name (no orphaned records)
		nsTarget := fmt.Sprintf("ns.%s", zonename)
		zonedatastr = strings.ReplaceAll(zonedatastr, "invalid.", nsTarget)

		for _, addr := range addrs {
			if !isValidIP(addr) {
				lg.Error("CreateAutoZone: invalid IP address", "addr", addr)
				return nil, "", fmt.Errorf("invalid IP address: %s", addr)
			}
			if strings.Contains(addr, ":") {
				// IPv6 address
				zonedatastr += fmt.Sprintf("ns.%s IN AAAA %s\n", zonename, addr)
			} else {
				// IPv4 address
				zonedatastr += fmt.Sprintf("ns.%s IN A %s\n", zonename, addr)
			}
		}
	}

	lg.Debug("CreateAutoZone: template zone data", "data", zonedatastr)

	zd := &ZoneData{
		ZoneName:  core.CanonicalizeName(zonename),
		ZoneStore: MapZone,
		Logger:    log.Default(),
		ZoneType:  Primary,
		Options:   map[ZoneOption]bool{OptAutomaticZone: true},
		KeyDB:     kdb,
	}

	lg.Debug("CreateAutoZone: reading zone data", "zone", zonename)
	_, _, err := zd.ReadZoneData(zonedatastr, false)
	if err != nil {
		return nil, "", fmt.Errorf("failed to read zone data: %v", err)
	}

	var txid TxID
	if held {
		// Held BEFORE it is registered, so that nothing can find the zone
		// without its hold. No InstallInitialSnapshot: that is the whole point.
		// The publisher is started here because InstallInitialSnapshot, which
		// otherwise does it, is not called.
		zd.mu.Lock()
		zd.tx.createdHeld = true
		txid = zd.beginTxAutoLocked(0)
		zd.tx.createTx = txid
		zd.Status = ZoneStatusPending
		zd.mu.Unlock()
		zd.startPublisher()
	} else {
		zd.InstallInitialSnapshot()
	}
	// no-refresh-hooks: a catalog PRIMARY, and this is a *KeyDB method with no
	// Config in scope to take the delegation-sync queue from. Both hooks gate
	// on options a primary cannot hold (use-hsyncparam is dropped on a primary,
	// parentsync-proxy is agent-secondary), so they would be permanent
	// no-ops. Revisit if a hook ever applies to a primary.
	Zones.Set(zonename, zd)

	return zd, txid, nil
}

// Extract the addresses we listen on from the listeners configuration. Exclude localhost and non-standard ports.
func (conf *Config) FindDnsEngineAddrs() ([]string, error) {
	addrs := []string{}
	lg.Debug("FindDnsEngineAddrs: listener addresses", "addresses", conf.Listeners.Addresses)
	for _, ns := range conf.Listeners.Addresses {
		addr, port, err := net.SplitHostPort(ns)
		if err != nil {
			// return nil, fmt.Errorf("FindDnsEngineAddrs: failed to split host and port from address '%s': %v", ns, err)
			// Assume error was missing port, so add it
			addr, port = ns, "53"
		}
		if port != "53" {
			continue
		}
		// if addr == "127.0.0.1" || addr == "::1" {
		// 	continue
		// }
		if addr == "" {
			continue
		}
		addrs = append(addrs, addr)
	}
	return addrs, nil
}

type HsyncStatus struct {
	Time         time.Time
	ZoneName     string
	Command      string
	Status       bool
	Error        bool
	ErrorMsg     string
	Msg          string
	HsyncAdds    []dns.RR // Changed from Adds
	HsyncRemoves []dns.RR // Changed from Removes
}
