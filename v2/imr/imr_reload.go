/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 *
 * Reloading the imrengine: stub and forward zones without a restart (#436).
 *
 * Before this, both were read exactly once: AddStub ran only inside the
 * !IsPrimed() branch of InitImrEngine and the forward table was built once
 * and never touched again, so adding an upstream -- or removing a stub that
 * pointed at a decommissioned server -- meant restarting the resolver and
 * throwing away its whole cache.
 *
 * Two properties make that safe to change:
 *
 *   - The table is IMMUTABLE once published. A reload validates and builds a
 *     complete new table and swaps one pointer; readers hold a snapshot for
 *     the duration of a query. Nothing mutates under a query in flight.
 *
 *   - Live state survives what did not change. A forward upstream whose
 *     configuration is untouched keeps its object -- its reachability
 *     counters, its unreachable flag, its DNS client -- and an untouched stub
 *     keeps its AuthServers, and with them their transport counters and
 *     address backoffs. Rebuilding everything on every reload would silently
 *     clear a DEGRADED that is still true, which teaches operators to
 *     distrust the flag.
 */

package imr

import (
	"context"
	"crypto/x509"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"sort"
	"strings"
	"time"

	cache "github.com/johanix/tdns/v2/cache"
	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

// imrZoneTable is the resolver's configured zone routing: the forward table
// and the configured stub zones, swapped as a unit.
//
// stubFP records, per stub zone, a fingerprint of the server list that was
// actually applied to the cache — which is what lets the next reload tell an
// edited stub from an untouched one.
type imrZoneTable struct {
	forwards []*ForwardZone    // most-specific first (BuildForwards sorts)
	stubs    []string          // canonical FQDNs, config order
	stubFP   map[string]string // stub zone -> fingerprint of the applied config
	// loadedAt is when this table was published. Reported by config status,
	// so "did my reload actually reach this daemon" is a question the
	// operator can answer without reading the log.
	loadedAt time.Time
}

var emptyZoneTable = &imrZoneTable{}

// zoneTable returns the currently published table, never nil. Nil-safe on the
// receiver so status/API readers can call it on an app with no resolver.
func (imr *Imr) zoneTable() *imrZoneTable {
	if imr == nil {
		return emptyZoneTable
	}
	if t := imr.zones.Load(); t != nil {
		return t
	}
	return emptyZoneTable
}

// ForwardZones returns the live forward table, most-specific first.
//
// Read-only, for the caller and for everything it hands the result to: the
// slice and the *ForwardZone values in it are shared with every other reader
// and with the next reload. (Per-upstream reachability state is mutated, but
// through ForwardUpstream's own mutex.)
func (imr *Imr) ForwardZones() []*ForwardZone { return imr.zoneTable().forwards }

// StubZones returns the CONFIGURED stub zones (canonical FQDNs). Deliberately
// not derived from the cache's ServerMap, which also accumulates zone cuts
// learned from referrals — those must not override a configured forward.
func (imr *Imr) StubZones() []string { return imr.zoneTable().stubs }

// ConfiguredZone reports whether name is the apex of a configured stub or
// forward zone. The cache's validator asks (cache.Resolver).
func (imr *Imr) ConfiguredZone(name string) bool {
	table := imr.zoneTable()
	for _, fz := range table.forwards {
		if core.EqualNames(fz.Zone, name) {
			return true
		}
	}
	return slices.ContainsFunc(table.stubs, func(z string) bool { return core.EqualNames(z, name) })
}

// attachCacheHooks attaches the resolver to its cache (cache.Resolver): the
// validator fetches what it lacks through it, and asks it which names are the
// apex of a configured zone and which questions the server answers from its
// own zones. Each reads the live zone table, or the live Zones map, on each
// call, so a reload needs nothing new.
func (imr *Imr) attachCacheHooks() {
	imr.Cache.Resolver = imr
}

// setZoneTable publishes a table directly. Init and tests only; a reload goes
// through ReloadZones, which reconciles rather than replaces.
func (imr *Imr) setZoneTable(forwards []*ForwardZone, stubs []string, stubFP map[string]string) {
	imr.zones.Store(&imrZoneTable{
		forwards: forwards, stubs: stubs, stubFP: stubFP, loadedAt: time.Now(),
	})
}

// ZoneReloadResult reports what an imrengine: reload actually changed, so
// the operator sees the effect rather than a bare "reloaded".
type ZoneReloadResult struct {
	ForwardsAdded   []string `json:"forwards_added,omitempty"`
	ForwardsRemoved []string `json:"forwards_removed,omitempty"`
	ForwardsChanged []string `json:"forwards_changed,omitempty"`
	StubsAdded      []string `json:"stubs_added,omitempty"`
	StubsRemoved    []string `json:"stubs_removed,omitempty"`
	StubsChanged    []string `json:"stubs_changed,omitempty"`
	// RestartRequired names imrengine: keys that changed in the config file
	// but are NOT reloadable — trust anchors, tuning, options. Reporting them
	// is the whole point: silently ignoring an edit is how an operator ends up
	// debugging a resolver that is not running the config they are reading.
	RestartRequired []string `json:"restart_required,omitempty"`
}

// Changed reports whether the reload altered the running zone routing.
func (r ZoneReloadResult) Changed() bool {
	return len(r.ForwardsAdded)+len(r.ForwardsRemoved)+len(r.ForwardsChanged)+
		len(r.StubsAdded)+len(r.StubsRemoved)+len(r.StubsChanged) > 0
}

// Summary renders the result as one operator-facing line, or "" when nothing
// changed and nothing needs a restart.
func (r ZoneReloadResult) Summary() string {
	var parts []string
	add := func(label string, zones []string) {
		if len(zones) > 0 {
			parts = append(parts, fmt.Sprintf("%s %s", label, strings.Join(zones, ", ")))
		}
	}
	add("forward +", r.ForwardsAdded)
	add("forward -", r.ForwardsRemoved)
	add("forward ~", r.ForwardsChanged)
	add("stub +", r.StubsAdded)
	add("stub -", r.StubsRemoved)
	add("stub ~", r.StubsChanged)
	add("restart required for", r.RestartRequired)
	if len(parts) == 0 {
		return ""
	}
	return "IMR zones: " + strings.Join(parts, "; ")
}

// ReloadZones swaps the resolver's stub and forward zones to match the
// supplied config, and reports the diff.
//
// Atomic on failure: the new forward table is built and validated before
// anything live is touched, so a config that BuildForwards rejects (an
// unparseable upstream, trust-ad over a plaintext upstream) leaves the
// running resolver exactly as it was — the same "refuse whole, change
// nothing" contract as the DNSSEC policy guardrail on the zone-reload path.
//
// Nil-safe: an application with no resolver reloads nothing and reports no
// error.
func (imr *Imr) ReloadZones(stubconf []StubConf, fwdconf []ForwardConf) (ZoneReloadResult, error) {
	var res ZoneReloadResult
	if imr == nil {
		return res, nil
	}

	// The reload path still refuses whole, which is the deliberate asymmetry
	// with startup (#475): here there IS a good running state to preserve, so
	// a config that would quarantine anything changes nothing at all. At
	// startup there is no such state, so the same input quarantines and the
	// daemon serves what is left.
	if imr.Cache == nil {
		return res, fmt.Errorf("IMR has no cache; cannot reload stub and forward zones")
	}
	newForwards, diags := buildImrForwards(fwdconf, imr.Cache.DebugLog())
	if err := forwardDiagsError(diags); err != nil {
		return res, fmt.Errorf("imrengine.forward: %v", err)
	}
	newStubs, newFP, newServers := canonicalStubs(imr.lgImr(), stubconf)

	// One reload at a time: two concurrent reloads would each diff against
	// the table the other is replacing, and the loser's cache-side stub work
	// would outlive the table that describes it.
	imr.reloadMu.Lock()
	defer imr.reloadMu.Unlock()

	old := imr.zoneTable()
	diffForwardZones(old.forwards, newForwards, &res)
	carryForwardUpstreams(old.forwards, newForwards)

	// Stubs the cache must gain or re-learn, applied BEFORE the swap so a
	// query that sees a new stub zone in the table already finds its servers.
	appliedFP := make(map[string]string, len(newFP))
	for _, zone := range newStubs {
		fp := newFP[zone]
		appliedFP[zone] = fp
		if prev, existed := old.stubFP[zone]; existed && prev == fp {
			continue // untouched: keep its AuthServers, counters and backoffs
		}
		if err := imr.Cache.AddStub(zone, newServers[zone]); err != nil {
			// A rejected stub is not a reason to abandon the rest of the
			// reload; report it and leave that zone's old servers in place.
			imr.lgImr().Error("stub zone reload failed, keeping previous servers", "zone", zone, "err", err)
			appliedFP[zone] = old.stubFP[zone]
			continue
		}
		if _, existed := old.stubFP[zone]; existed {
			res.StubsChanged = append(res.StubsChanged, zone)
		} else {
			res.StubsAdded = append(res.StubsAdded, zone)
		}
	}

	rootWasForwarded := imr.forwardZoneFor(".") != nil
	imr.setZoneTable(newForwards, newStubs, appliedFP)
	// RefreshRoot idles while "." is forwarded and primes when it no longer
	// is; the reload only tells it that the answer has changed.
	if (imr.forwardZoneFor(".") != nil) != rootWasForwarded {
		imr.notifyRootRefresh()
	}
	// After the swap: the aggregates describe the table that is now live.
	// Quarantine cannot survive a reload that refuses whole, but a reload
	// that succeeds can still clear one that startup set.
	imr.updateForwardQuarantineError()
	imr.updateForwardUpstreamError()

	// Removals AFTER the swap, so no query can route to a stub zone whose
	// servers have already been dropped. Dropping the ServerMap entry is not
	// destructive: it is cache, and ordinary iteration re-learns the
	// delegation on the next query — which is exactly what should happen once
	// the zone is no longer stubbed. RemoveStub also tells the cache the zone
	// is no stub any more, so a flush may drop what iteration learns there.
	for zone := range old.stubFP {
		if _, kept := appliedFP[zone]; kept {
			continue
		}
		res.StubsRemoved = append(res.StubsRemoved, zone)
		if zone == "." {
			// The root's server map is the priming state, not a delegation
			// the resolver can re-learn: removing it leaves a resolver that
			// cannot start a walk.
			imr.lgImr().Warn("stub zone for the root removed from config; keeping its server map (re-priming needs a restart)")
			continue
		}
		imr.Cache.RemoveStub(zone)
	}

	sort.Strings(res.StubsRemoved)
	// A dropped upstream must not keep an aggregate DEGRADED alive, and a
	// newly configured one starts unprobed rather than failing.
	imr.updateForwardUpstreamError()

	// Probe the zones this reload added or changed. Their upstreams have never
	// been probed, so until a query needed one, a dead upstream was in no
	// report: `config status` stayed clean and `forward status` showed an
	// upstream with no exchanges rather than an unreachable one. Start-up
	// probes for exactly this reason (ProbeForwardUpstreams), and the design
	// asks the reload to do the same (section 4 of
	// docs/2026-09-22-forwarding-and-priming.md).
	//
	// In the background, and on a context of its own: a reload must not wait
	// on a dead upstream's timeout, and the context of the caller that asked
	// for the reload ends with its API response.
	if probeZones := slices.Concat(res.ForwardsAdded, res.ForwardsChanged); len(probeZones) > 0 {
		probeCtx, cancel := context.WithTimeout(context.Background(), forwardReloadProbeBudget)
		go func(ctx context.Context, zones []string) {
			defer cancel()
			for _, zone := range zones {
				// A zone a later reload has removed is no longer there to
				// probe, which is not a failure of this one.
				if _, err := imr.ProbeForwardUpstreamsReport(ctx, zone); err != nil {
					imr.lgImr().Warn("probing a reloaded forward zone failed", "zone", zone, "err", err)
				}
			}
		}(probeCtx, probeZones)
	}

	if res.Changed() {
		imr.lgImr().Info("imrengine zones reloaded", "summary", res.Summary())
	}
	return res, nil
}

// canonicalStubs canonicalises the configured stub zones and fingerprints
// each one's server list. Lenient by design — the same config that booted
// must keep booting — so a duplicate zone (last wins), an empty server list
// or a zone in resolver.arpa (left out) is a WARN, not an error.
func canonicalStubs(lg *slog.Logger, stubs []StubConf) ([]string, map[string]string, map[string][]cache.AuthServer) {
	zones := make([]string, 0, len(stubs))
	fps := make(map[string]string, len(stubs))
	servers := make(map[string][]cache.AuthServer, len(stubs))
	for _, sc := range stubs {
		if sc.Zone == "" {
			lg.Warn("stub zone without a zone name, ignored")
			continue
		}
		zone := dns.Fqdn(core.CanonicalizeName(sc.Zone))
		if _, ok := dns.IsDomainName(zone); !ok {
			lg.Warn("stub zone is not a valid domain name, ignored", "zone", sc.Zone)
			continue
		}
		// resolver.arpa is answered by the resolver itself, and no question
		// in it is sent anywhere (RFC 9462, imr_ddr.go): a stub zone there
		// would never be used, and its servers are not probed.
		if InResolverArpa(zone) {
			lg.Warn("stub zone in resolver.arpa, ignored: the resolver answers resolver.arpa itself and never asks another server (RFC 9462)", "zone", zone)
			continue
		}
		if len(sc.Servers) == 0 {
			lg.Warn("stub zone has no servers; it will resolve nothing", "zone", zone)
		}
		if _, dup := fps[zone]; dup {
			lg.Warn("stub zone is configured more than once; the last entry wins", "zone", zone)
			zones = dropZone(zones, zone)
		}
		zones = append(zones, zone)
		fps[zone] = stubFingerprint(sc)
		servers[zone] = sc.Servers
	}
	return zones, fps, servers
}

// dropZone removes zone from the list, in place. Used only for the
// duplicate-stub case, where the later entry replaces the earlier one.
func dropZone(zones []string, zone string) []string {
	out := zones[:0]
	for _, z := range zones {
		if z != zone {
			out = append(out, z)
		}
	}
	return out
}

// stubFingerprint renders a stub zone's configured servers as a stable
// string. Only CONFIG fields go in: the point is to answer "did the operator
// edit this stub", not "has its runtime state moved".
func stubFingerprint(sc StubConf) string {
	parts := make([]string, 0, len(sc.Servers))
	for i := range sc.Servers {
		s := &sc.Servers[i]
		addrs := append([]string(nil), s.Addrs...)
		sort.Strings(addrs)
		parts = append(parts, fmt.Sprintf("%s|%s|%s|%v",
			core.CanonicalizeName(s.Name), strings.Join(addrs, ","),
			s.TransportSignal, s.ConnMode))
	}
	sort.Strings(parts)
	return strings.Join(parts, ";")
}

// upstreamKey is the CONFIGURATION identity of a forward upstream: two
// upstreams with the same key dial the same server the same way, so a reload
// can carry the live one across instead of building a replacement.
type upstreamKey struct {
	Addr          string
	Port          string
	TLSServerName string
	Transport     core.Transport
	Insecure      bool
	DoHH3         bool           // DoH over HTTP/3 (doh-h3): a client of its own
	CAPool        *x509.CertPool // the ca-file's pool: a new or rewritten file gives a new one
}

func (up *ForwardUpstream) key() upstreamKey {
	return upstreamKey{
		Addr:          up.Addr,
		Port:          up.Port,
		TLSServerName: up.TLSServerName,
		Transport:     up.Transport,
		Insecure:      up.Insecure,
		DoHH3:         up.DoHH3,
		CAPool:        up.caPool,
	}
}

// forwardZoneSignature is a zone's configuration in one string: what has to
// differ for the zone to count as CHANGED rather than untouched.
func forwardZoneSignature(fz *ForwardZone) string {
	keys := make([]string, 0, len(fz.Upstreams))
	for _, up := range fz.Upstreams {
		keys = append(keys, fmt.Sprintf("%v", up.key()))
	}
	return fmt.Sprintf("trust-ad=%v|%s", fz.TrustAD, strings.Join(keys, ";"))
}

// diffForwardZones records which forward zones were added, removed or edited.
func diffForwardZones(old, new []*ForwardZone, res *ZoneReloadResult) {
	oldSig := make(map[string]string, len(old))
	for _, fz := range old {
		oldSig[fz.Zone] = forwardZoneSignature(fz)
	}
	newSeen := make(map[string]bool, len(new))
	for _, fz := range new {
		newSeen[fz.Zone] = true
		sig, existed := oldSig[fz.Zone]
		switch {
		case !existed:
			res.ForwardsAdded = append(res.ForwardsAdded, fz.Zone)
		case sig != forwardZoneSignature(fz):
			res.ForwardsChanged = append(res.ForwardsChanged, fz.Zone)
		}
	}
	for _, fz := range old {
		if !newSeen[fz.Zone] {
			res.ForwardsRemoved = append(res.ForwardsRemoved, fz.Zone)
		}
	}
	sort.Strings(res.ForwardsRemoved)
}

// carryForwardUpstreams substitutes the LIVE upstream object wherever the new
// table configures one identically, so an untouched upstream keeps its
// reachability counters, its unreachable flag and its DNS client across a
// reload of an unrelated zone. Per zone, not global: the same resolver
// forwarded for two zones keeps two independent sets of counters, and this
// must not merge them.
func carryForwardUpstreams(old, new []*ForwardZone) {
	live := map[string]map[upstreamKey]*ForwardUpstream{}
	for _, fz := range old {
		byKey := make(map[upstreamKey]*ForwardUpstream, len(fz.Upstreams))
		for _, up := range fz.Upstreams {
			byKey[up.key()] = up
		}
		live[fz.Zone] = byKey
	}
	for _, fz := range new {
		byKey, ok := live[fz.Zone]
		if !ok {
			continue
		}
		for i, up := range fz.Upstreams {
			if prev, ok := byKey[up.key()]; ok {
				// Reachability carries; the config verdict does not.
				// upstreamKey has no TrustAD in it, so an upstream
				// quarantined because its zone had trust-ad keeps the same
				// key after `trust-ad:` is removed — carrying prev untouched
				// would carry a quarantine the new config no longer earns.
				prev.adoptQuarantineFrom(up)
				fz.Upstreams[i] = prev
			}
		}
	}
}

// --- config-side plumbing --------------------------------------------------

// RestartRequiredKeys names the imrengine: keys that differ between the
// config imr was built from and current, and that a reload cannot apply
// (imrRestartRequiredKeys).
func (imr *Imr) RestartRequiredKeys(current Config) []string {
	return imrRestartRequiredKeys(imr.bootConf, current)
}

// imrRestartRequiredKeys names the imrengine: keys that differ between the
// config the resolver was BUILT from and the config just parsed, and that a
// reload cannot apply.
//
// Everything the resolver snapshots at init belongs here: the tuning knobs
// are copied into Imr.Tuning and into the process-wide backoff policy, the
// trust anchors are read once by New (loadConfiguredTrustAnchors), root-hints
// priming has already happened, and the debug log file handle is open. Stubs
// and forwards are absent on purpose — those are what the reload DOES apply —
// except that a "." among them decides whether an anchorless config gets the
// compiled-in root anchor, and that is reported when it changes.
func imrRestartRequiredKeys(boot, current Config) []string {
	var keys []string
	check := func(key string, same bool) {
		if !same {
			keys = append(keys, "imrengine."+key)
		}
	}
	bothNil := func(a, b *bool) bool {
		if a == nil || b == nil {
			return a == b
		}
		return *a == *b
	}
	// Tuning is compared as the resolver would run it. InitImrEngine fills the
	// defaults in before it snapshots bootConf, while the reload decodes the
	// file raw, so an absent or partial tuning: block differed from the
	// snapshot on every defaulted knob and every reload asked for a restart.
	// t is a copy. Of its pointers, LoadTuningDefaults leaves
	// UpgradeIndirectCacheHits alone, and replaces a nil NSEC3MaxIterations
	// with a new one.
	effective := func(t TuningConf) TuningConf {
		LoadTuningDefaults(&t)
		return t
	}
	check("active", bothNil(boot.Active, current.Active))
	check("root-hints", boot.RootHints == current.RootHints)
	check("outbound-address-families", sameAddressFamilies(boot.OutboundAddressFamilies, current.OutboundAddressFamilies))
	check("options", sameOptions(boot, current))
	check("trust-anchor-ds", boot.TrustAnchorDS == current.TrustAnchorDS)
	check("trust-anchor-dnskey", boot.TrustAnchorDNSKEY == current.TrustAnchorDNSKEY)
	check("trust-anchor-file", boot.TrustAnchorFile == current.TrustAnchorFile)
	// The anchors are loaded once, and an anchorless config's depends on the
	// root: the compiled-in IANA anchor at once while no root-hints file, "."
	// forward or "." stub may lead elsewhere (RootAnchorFallback), and from the
	// keys that root serves once one may (RootAnchorProbe). Forwards and stubs
	// are reloadable, and a reload that adds or drops one for "." does not
	// load, unload or re-choose the anchor.
	bootDefault, _ := boot.RootAnchorFallback()
	curDefault, _ := current.RootAnchorFallback()
	if bootDefault != curDefault {
		inUse := map[bool]string{true: "in use", false: "decided from the root's keys"}
		keys = append(keys, fmt.Sprintf("the compiled-in root trust anchor (%s at start, %s for this config)",
			inUse[bootDefault], inUse[curDefault]))
	}
	// Where the anchor was chosen from the root's keys, the choice was about the
	// root that the servers named for "." led to at start. A reload applies a
	// changed stub or forward for "." at once, and the choice would stay: an
	// anchor kept for a root that has become a private one, or none kept for
	// one that has become the IANA root. Naming other servers for "." is
	// therefore a restart, which asks the new root again. Transports, weights
	// and names are not: they leave the root where it was.
	if bootProbe, _ := boot.RootAnchorProbe(); bootProbe {
		if curProbe, _ := current.RootAnchorProbe(); curProbe && boot.rootServers() != current.rootServers() {
			keys = append(keys, fmt.Sprintf("the root the compiled-in trust anchor was checked against (servers for \".\": %s at start, %s for this config)",
				boot.rootServers(), current.rootServers()))
		}
	}
	check("require-dnssec-validation", bothNil(boot.RequireDnssecValidation, current.RequireDnssecValidation))
	check("verbose", boot.Verbose == current.Verbose)
	check("debug", boot.Debug == current.Debug)
	check("logging", boot.Logging == current.Logging)
	check("tuning", imrTuningEqual(effective(boot.Tuning), effective(current.Tuning)))
	check("client-stats", boot.ClientStats == current.ClientStats)
	// The DDR answer is built when the listeners start (SetDDRListeners).
	check("ddr", boot.DDR.Target() == current.DDR.Target())
	check("testing", imrTestingEqual(boot.Testing, current.Testing))
	return keys
}

// sameOptions reports whether boot and current give the resolver the same
// options. The resolver runs on Options. A daemon's imrengine: block read
// raw from its file has only the strings (OptionsStrs), which root turns
// into Options, and the zone-reload path compares exactly such a block: the
// strings are compared while either config is raw, the options otherwise.
func sameOptions(boot, current Config) bool {
	raw := func(c Config) bool { return len(c.Options) == 0 && len(c.OptionsStrs) > 0 }
	if raw(boot) || raw(current) {
		return slices.Equal(boot.OptionsStrs, current.OptionsStrs)
	}
	return maps.Equal(boot.Options, current.Options)
}

// DetailedTransportStats reports whether the auth-transports report carries
// each signal's path and records (imrengine.tuning.detailed-transport-stats).
func (imr *Imr) DetailedTransportStats() bool {
	return imr != nil && imr.detailedTransportStats.Load()
}

// SetDetailedTransportStats turns those details on or off: at start from the
// config, and by a reload. Nothing is kept for them, so turning them on shows
// them for every signal the resolver holds.
func (imr *Imr) SetDetailedTransportStats(on bool) {
	if imr != nil {
		imr.detailedTransportStats.Store(on)
	}
}

// AuthFailDetails is how many distinct fails are kept per auth server
// (imrengine.tuning.auth-fail-details); 0: none.
func (imr *Imr) AuthFailDetails() int {
	if imr == nil {
		return 0
	}
	return int(imr.authFailDetails.Load())
}

// SetAuthFailDetails sets that number, nil for the default: at start from the
// config, and by a reload. A server's list is cut to a smaller number at its
// next fail, and in the report at once. An embedding program's value has not
// been through ValidateAuthFailDetails: one out of range is moved to the
// nearest that is allowed.
func (imr *Imr) SetAuthFailDetails(n *int) {
	if imr == nil {
		return
	}
	if n == nil {
		imr.authFailDetails.Store(cache.DefaultAuthFailDetails)
		return
	}
	imr.authFailDetails.Store(int64(min(max(*n, 0), cache.MaxAuthFailDetails)))
}

// imrTuningEqual compares two tuning blocks by value. Written out rather than
// reflect.DeepEqual'd so that adding a knob to TuningConf without teaching
// this function about it is a compile error, not a silently missed report.
// DetailedTransportStats and AuthFailDetails are left out: a reload applies
// them (Imr.SetDetailedTransportStats, Imr.SetAuthFailDetails), so a change
// needs no restart.
func imrTuningEqual(a, b TuningConf) bool {
	if a.Backoff != b.Backoff || a.AddressFamily != b.AddressFamily ||
		a.Discovery != b.Discovery || a.QueryBudget != b.QueryBudget ||
		a.CacheMaxTTL != b.CacheMaxTTL || a.CacheMinTTL != b.CacheMinTTL ||
		a.ZoneStateRecheck != b.ZoneStateRecheck || a.BogusTTL != b.BogusTTL ||
		a.ClientStatsSlots != b.ClientStatsSlots || a.AuthServerSlots != b.AuthServerSlots ||
		a.CacheSize != b.CacheSize {
		return false
	}
	if i, j := a.NSEC3MaxIterations, b.NSEC3MaxIterations; (i == nil) != (j == nil) || (i != nil && *i != *j) {
		return false
	}
	if i, j := a.QminMaxIterations, b.QminMaxIterations; (i == nil) != (j == nil) || (i != nil && *i != *j) {
		return false
	}
	if i, j := a.QminOneLabel, b.QminOneLabel; (i == nil) != (j == nil) || (i != nil && *i != *j) {
		return false
	}
	x, y := a.UpgradeIndirectCacheHits, b.UpgradeIndirectCacheHits
	if x == nil || y == nil {
		return x == y
	}
	return *x == *y
}
