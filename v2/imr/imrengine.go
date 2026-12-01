/*
 * Copyright (c) 2024 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package imr

import (
	"context"
	"errors"
	"fmt"
	"log"
	"log/slog"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	cache "github.com/johanix/tdns/v2/cache"
	core "github.com/johanix/tdns/v2/core"
	"github.com/johanix/tdns/v2/edns0"
	"github.com/miekg/dns"
)

type Imr struct {
	Cache       *cache.RRsetCacheT
	DnskeyCache *cache.DnskeyCacheT
	Options     map[Option]string
	LineWidth   int // used to truncate long lines in logging and output (eg. DNSKEYs and RRSIGs)
	Verbose     bool
	Debug       bool
	DebugLog    *log.Logger // non-nil when imr debug logging is enabled
	// RequireDnssecValidation: when true, security-sensitive lookups (TLSA, etc.) require
	// a secure DNSSEC validation state. Default true; set false in lab environments where
	// the full DNSSEC chain is not yet established.
	RequireDnssecValidation bool
	// Tuning is a snapshot of conf.Imr.Tuning taken at init time
	// with defaults applied via LoadTuningDefaults. Subsequent
	// work items read backoff / address-family / discovery /
	// query-budget knobs from here.
	Tuning TuningConf
	// FamilyTracker deprioritizes v4 or v6 tuples when the local host
	// appears to have lost connectivity over that family. Sourced from
	// Tuning.AddressFamily; see W8.
	FamilyTracker *cache.FamilyTracker
	// TransportSignalDiscovery and TLSADiscovery track the state of the
	// IMR's opportunistic side-channel discovery (SVCB/TSYNC transport
	// signals and TLSA pin records, respectively). Separate trackers so a
	// broken TLSA endpoint doesn't backoff transport-signal probing for
	// the same owner, and vice versa. Sourced from Tuning.Discovery;
	// see W9.
	TransportSignalDiscovery *cache.DiscoveryTracker
	TLSADiscovery            *cache.DiscoveryTracker
	// endpointAddrs holds the addresses of the targets transport signals
	// redirect to, and the lookups of them in flight (oots_endpoints.go).
	endpointAddrs endpointAddrTracker
	// signalAliasHops runs the lookups of the hops on alias paths of
	// transport signals, and holds the owners waiting for each
	// (oots_signal_state.go).
	signalAliasHops aliasHopTracker
	// zones holds the configured forward table and stub zones as one
	// immutable snapshot; ReloadZones swaps the pointer (#436). Read it
	// through ForwardZones()/StubZones(), never by reaching in: a query
	// must see one consistent table for its whole walk, and the reload
	// path relies on nothing else holding a mutable reference.
	zones atomic.Pointer[imrZoneTable]
	// reloadMu serializes ReloadZones with itself: the diff against the
	// running table and the cache-side stub work must not interleave with
	// another reload doing the same.
	reloadMu sync.Mutex
	// bootConf is the imrengine: config this Imr was BUILT from. Kept so a
	// reload can report which edited keys are not reloadable and need a
	// restart; deliberately never updated, since the running resolver keeps
	// running on these values until it is restarted.
	bootConf Config
	// PrimedVia and PrimedAt record how and when the cache was primed
	// ("hints+fetch" at start-up, or how RefreshRoot re-primed it), for the
	// config-status report. A resolver whose root is forwarded is not primed.
	// Written through notePrimed and read under primingMu: RefreshRoot
	// re-primes while the status is read.
	PrimedVia string
	PrimedAt  time.Time
	// rootWake wakes RefreshRoot when a reload changes whether "." is
	// forwarded (notifyRootRefresh). Buffered for one, so a send never blocks
	// and several collapse into one wake-up. Made on first use (rootWakeCh).
	rootWake     chan struct{}
	rootWakeOnce sync.Once
	// anchorNotice says once which root anchor an anchorless config gets
	// (parseTrustAnchorsFromConfig): New and Start both read the anchors.
	anchorNotice sync.Once
	// anchorKeysFetch replaces the network fetch of an anchor zone's DNSKEY
	// RRset (fetchAnchorKeys). Tests only: nil in every real resolver.
	anchorKeysFetch func(ctx context.Context, anchorName string) (*core.RRset, map[string]*cache.AuthServer, string, error)
	// errorRegistry is where the IMR reports the Config/ImrForward* and
	// Upstream/ImrForward server errors it owns (Options.Errors), set at
	// init. In the daemon it is the daemon-wide ServerErrorRegistry. New
	// never leaves it nil; an Imr built by hand may, and the users check.
	errorRegistry ErrorSink
	// pendingOwnZone is Options.PendingOwnZone. Nil: no own zones.
	pendingOwnZone func(zone string) bool
	// ownZones is Options.OwnZones. Nil: no own zones.
	ownZones OwnZones
	// fwdErrMu serializes updateForwardUpstreamError's scan of the
	// per-upstream failing flags with its registry write: without it, two
	// concurrent recomputes (a live query racing an on-demand probe) can
	// interleave scan and Set/Clear and leave the aggregate describing the
	// older of the two states.
	fwdErrMu sync.Mutex
	// dnssecPolicyMu guards largeAlgs and dnskeyTransport: both are read on
	// the query path (isLargeAlgorithm / dnskeyPolicy) and swapped by
	// RefreshDnssecPolicy on config reload.
	dnssecPolicyMu sync.RWMutex
	// largeAlgs is Options.LargeAlgorithms (conf.Internal.LargeAlgorithms
	// in the daemon) at init and refreshed on config reload via
	// RefreshDnssecPolicy.
	largeAlgs map[uint8]bool
	// dnskeyTransport is the DNSKEY-query transport policy,
	// Options.DNSKEYTransport at init and refreshed on config reload
	// via RefreshDnssecPolicy. The empty zero value behaves as
	// DNSKEYTransportUseDSSignal.
	dnskeyTransport DNSKEYTransportPolicy
	// nsAddrLookups tracks the background address lookups for out-of-
	// bailiwick nameservers (resolveZoneServersInBackground).
	nsAddrLookups nsAddrLookups
	// unusableServers are the unusable-server reports this resolver has
	// made, each repeated at most once an hour (noteServerProblem).
	unusableServers unusableServers
	// ready is closed once the resolver can resolve (Ready, markReady). Nil
	// in an Imr built by hand, which Ready counts as ready.
	ready     chan struct{}
	readyOnce sync.Once
	// stopped is closed when the context given to Start ends before the
	// resolver is Ready (WaitReady). Nil in an Imr built by hand.
	stopped chan struct{}
	// primingErr is the error of the last failed priming attempt while the
	// resolver is not ready (PrimingError), under primingMu, which guards
	// PrimedVia and PrimedAt too.
	primingMu  sync.Mutex
	primingErr error
	// logger and lookupLogger are Options.Logger and Options.LookupLogger;
	// read them through lgImr and lgDns (logging.go).
	logger       *slog.Logger
	lookupLogger *slog.Logger
	// qminProbeOwnDNSKEY is for tests only. It minimises the resolver's own
	// DNSKEY fetches like any other query (resolveMinimised), to show that
	// the query's cap alone bounds the validation path.
	qminProbeOwnDNSKEY bool
}

func (imr *Imr) isLargeAlgorithm(alg uint8) bool {
	imr.dnssecPolicyMu.RLock()
	defer imr.dnssecPolicyMu.RUnlock()
	return imr.largeAlgs != nil && imr.largeAlgs[alg]
}

// RefreshDnssecPolicy swaps the Imr's cached DNSSEC knobs after a config
// reload. Without this the process-singleton Imr keeps its init-time
// large-algorithm set and DNSKEY transport policy until restart. The map is
// installed by reference: callers pass the freshly built set from the parse
// and must not mutate it afterwards.
// A nil set is the default, as in Options.LargeAlgorithms.
func (imr *Imr) RefreshDnssecPolicy(largeAlgs map[uint8]bool, transport DNSKEYTransportPolicy) {
	if imr == nil {
		return
	}
	imr.dnssecPolicyMu.Lock()
	imr.largeAlgs = largeAlgorithmsOrDefault(largeAlgs)
	imr.dnskeyTransport = transport
	imr.dnssecPolicyMu.Unlock()
}

type Request struct {
	Qname      string
	Qtype      uint16
	Qclass     uint16
	ResponseCh chan Response
}

type Response struct {
	RRset     *core.RRset
	Validated bool // ValidationState == cache.ValidationStateSecure
	// ValidationState is the DNSSEC verdict behind Validated. Its zero value
	// means validation was not attempted (no answer, or an error before it
	// ran). Consumers that must tell an UNSIGNED zone apart from a FAILED
	// signature -- the parentsync zone deciding what "allow-insecure"
	// may waive -- read this; Bogus is an attack signal, Insecure is not.
	// For a denial it is the verdict on the proof of the denial.
	ValidationState cache.ValidationState
	// Denial is set when the answer is that the data does not exist:
	// cache.ContextNXDOMAIN (no such name) or cache.ContextNoErrNoAns (the
	// name exists, the type does not). Zero otherwise. A denial has no RRset:
	// the SOA that proves it is not an answer to the question.
	Denial cache.CacheContext
	// Expiration is when the cache stops serving what this response carries:
	// the expiration of the cache entry that holds the answer or the denial.
	// An entry held Secure lives no longer than its signatures allow, so a
	// caller that keeps what it was given, rather than asking again, knows
	// when to ask again. Zero when it is not known: an error, or an answer
	// not cached under the question.
	Expiration time.Time
	// ChainExpiration is when the first link of the CNAME chain this lookup
	// followed to the answer runs out: the earliest expiration among the
	// links, as the lookup cached or read them. Set only when the answer's
	// owner is not the question's and the chain the lookup followed ends at
	// it; zero otherwise. A caller that keeps an answer reached through a
	// chain keeps it no longer than this, without reading the chain again.
	ChainExpiration time.Time
	Error           bool
	ErrorMsg        string
	Msg             string
}

// expiresWith sets resp.Expiration from entry, the cache entry for the
// question, when entry holds what resp says: an answer for an answer, the
// same kind of denial for a denial.
func (resp *Response) expiresWith(entry *cache.CachedRRset) {
	if resp == nil || entry == nil || resp.Error {
		return
	}
	switch {
	case resp.Denial != 0:
		if entry.Context != resp.Denial {
			return
		}
	case resp.RRset == nil || entry.RRset == nil:
		return
	case entry.Context == cache.ContextNXDOMAIN || entry.Context == cache.ContextNoErrNoAns:
		return
	}
	resp.Expiration = entry.Expiration
}

// lookupEntry is the cache entry a lookup's response carries the expiration
// of, or nil when there is none to trust. hit is the entry the lookup read
// (a cache hit), entry the one now under the question, answer the RRset the
// response carries (nil for a denial), started when the lookup began. A hit
// is what was read: the entry under the question when it is the same RRset
// stored again (validation can shorten its life), the hit otherwise. A hit
// without an RRset (a bare denial) is always the hit: two nil RRsets are
// equal whichever entries hold them. Without a hit, the entry under the
// question counts only when it is this lookup's: for an answer, the entry
// that holds its RRset; for a denial, one stored since the lookup began.
// Another is another lookup's: a fresh lookup that overlaps this one stores
// an answer of its own, and a fresh denial that a CNAME gives is not cached
// under <qname, qtype> (cnameDeniesType), where an older denial of the same
// kind may still be.
func lookupEntry(entry, hit *cache.CachedRRset, answer *core.RRset, started time.Time) *cache.CachedRRset {
	if hit != nil {
		if entry != nil && entry.RRset != nil && entry.RRset == hit.RRset {
			return entry
		}
		return hit
	}
	if entry == nil {
		return nil
	}
	if answer != nil {
		if entry.RRset != answer {
			return nil
		}
		return entry
	}
	// Set keeps an entry's lifetime as Ttl seconds up to Expiration
	if entry.Expiration.Add(-time.Duration(entry.Ttl) * time.Second).Before(started) {
		return nil
	}
	return entry
}

// denied makes resp the answer "no such data": no RRset, the kind of denial,
// and the verdict on its proof. A fresh denial and a cached one both come
// here, so the first ask and every later one within the negative TTL get the
// same response (#698).
func (resp *Response) denied(kind cache.CacheContext, state cache.ValidationState) {
	resp.RRset = nil
	resp.Denial = kind
	resp.ValidationState = state
	resp.Validated = state == cache.ValidationStateSecure
	resp.Msg = cache.CacheContextToString[kind]
}

// The ImrEngine is a simple caching DNS recursor. It is not a fully fledged, all singing,
// all dancing recursive server. It is just intended to get the job done for the particular cases
// that we need to support.

// New builds an Imr from ic alone: the cache, the forward table, the stubs
// and the configured trust anchors. It sends nothing, so it does not fail on
// the network: Start primes the root and runs the rest, and Ready says when
// the resolver is up. It publishes nothing either: the caller keeps the result,
// and an application that wants a resolver needs no daemon Config. Query it
// with Query, QueryFresh and IterativeDNSQuery, all reentrant.
//
// A resolver with nothing to prime is Ready when New returns: one whose
// root is forwarded, and one under imrengine.testing.priming: false.
//
// The Imr is not the daemon's: New does not touch Globals.ImrEngine,
// conf.Internal or ImrReady, and enforces no singleton. That is
// tdns's (*Config).InitImrEngine's.
//
// Some of what ic configures is process-wide, and a second Imr in the process
// shares it: cache.SetBackoffPolicy, cache.SetTTLLimits,
// cache.SetZoneStateRecheck and cache.SetNSEC3MaxIterations are set from
// ic.Tuning, and the last one built wins; the data clock (ic.Testing) and the
// debug log hooks (ic.Logging) are set up once, by the first.
func New(ctx context.Context, ic Config, opts Options) (*Imr, error) {
	// Option strings are the daemon's to translate (Config.OptionsStrs).
	// Strings with no Options would be dropped without a word.
	if len(ic.OptionsStrs) > 0 && ic.Options == nil {
		return nil, fmt.Errorf("imrengine.options: the resolver does not read option strings (Config.OptionsStrs %q); set Config.Options", ic.OptionsStrs)
	}

	lg := opts.Logger
	if lg == nil {
		lg = slog.Default()
	}

	// The test clock, if one is asked for, before anything is cached: priming
	// stamps expirations in data time.
	if err := startDataClock(ctx, lg, ic.Testing); err != nil {
		return nil, fmt.Errorf("imrengine.testing: %w", err)
	}

	// 1. Create the cache
	rrcache := cache.NewRRsetCache(cacheLogger(opts.Logger), ic.Verbose, ic.Debug)
	rrcache.DebugLogger = slog.NewLogLogger(lg.Handler(), slog.LevelDebug)
	// The DNS clients log a line per exchange, such as a truncated answer
	// retried over TCP: at Debug, with the per-RRset lines.
	rrcache.DNSClient = cache.NewDNSClients(rrcache.DebugLog())

	// The address families in use, before anything adds a server address:
	// priming seeds the root hints'.
	v4, v6, err := ParseAddressFamilies(ic.OutboundAddressFamilies)
	if err != nil {
		return nil, fmt.Errorf("imrengine.outbound-address-families: %w", err)
	}
	rrcache.SetAddressFamilies(v4, v6)
	if !v4 || !v6 {
		lg.Info("address families limited by imrengine.outbound-address-families", "ipv4", v4, "ipv6", v6)
	}

	requireDnssec := true // default: enforce DNSSEC validation
	if ic.RequireDnssecValidation != nil {
		requireDnssec = *ic.RequireDnssecValidation
	}
	LoadTuningDefaults(&ic.Tuning)
	if err := validateQminTuning(&ic.Tuning); err != nil {
		return nil, err
	}
	cache.SetBackoffPolicy(cache.BackoffPolicy{
		FirstFailure:   ic.Tuning.Backoff.FirstFailure,
		MaxFailure:     ic.Tuning.Backoff.MaxFailure,
		Multiplier:     ic.Tuning.Backoff.Multiplier,
		JitterFraction: ic.Tuning.Backoff.JitterFraction,
		RoutingFailure: ic.Tuning.Backoff.RoutingFailure,
		LameDelegation: ic.Tuning.Backoff.LameDelegation,
	})
	cache.SetTTLLimits(cache.TTLLimits{
		Min: ic.Tuning.CacheMinTTL,
		Max: ic.Tuning.CacheMaxTTL,
	})
	cache.SetZoneStateRecheck(ic.Tuning.ZoneStateRecheck)
	cache.SetNSEC3MaxIterations(*ic.Tuning.NSEC3MaxIterations)
	var errs ErrorSink = noErrorSink{}
	if opts.Errors != nil {
		errs = opts.Errors
	}
	imr := &Imr{
		Cache:                   rrcache,
		DnskeyCache:             rrcache.DnskeyCache,
		Options:                 ic.Options,
		LineWidth:               130,
		Verbose:                 ic.Verbose,
		Debug:                   ic.Debug,
		RequireDnssecValidation: requireDnssec,
		Tuning:                  ic.Tuning,
		FamilyTracker: cache.NewFamilyTracker(
			ic.Tuning.AddressFamily.WindowDuration,
			ic.Tuning.AddressFamily.SuspectDuration,
			ic.Tuning.AddressFamily.ProbeInterval,
			ic.Tuning.AddressFamily.FailureThreshold,
		),
		TransportSignalDiscovery: cache.NewDiscoveryTracker(
			ic.Tuning.Discovery.RetryAfterFailure,
			ic.Tuning.Discovery.MaxFailures,
		),
		TLSADiscovery: cache.NewDiscoveryTracker(
			ic.Tuning.Discovery.RetryAfterFailure,
			ic.Tuning.Discovery.MaxFailures,
		),
		largeAlgs:       largeAlgorithmsOrDefault(opts.LargeAlgorithms),
		dnskeyTransport: opts.DNSKEYTransport,
		pendingOwnZone:  opts.PendingOwnZone,
		ownZones:        opts.OwnZones,
		logger:          opts.Logger,
		lookupLogger:    opts.LookupLogger,
	}
	imr.FamilyTracker.Logger = rrcache.Logger
	imr.attachCacheHooks()

	if ic.Logging.Enabled {
		imr.DebugLog = imrDebugLogger(lg, ic.Logging.File)
	}

	// Build the forward table before anything sends a query: PrimeWithHints
	// resolves the root NS through the iterative path, and with a "zone: ."
	// forward those priming queries must reach the upstream resolver rather
	// than the root servers.
	// Diags are reported, not fatal (#475): one misconfigured forward zone
	// used to stop the resolver entirely, even though every other forward
	// zone and the iterative path would have worked. The offending upstream
	// or zone is quarantined instead and the daemon starts.
	forwards, fwdDiags := buildImrForwards(ic.Forward, rrcache.DebugLog())
	for _, d := range fwdDiags {
		if d.Dropped {
			lg.Error("forward config entry dropped", "problem", d.String())
			continue
		}
		lg.Error("forward config quarantined", "problem", d.String())
	}
	stubZones, stubFP, _ := canonicalStubs(lg, ic.Stubs)
	// Published before priming: PrimeWithHints resolves through the
	// iterative path, and forwardZoneFor below has to see the table.
	// stubFP is filled in as the stubs are actually applied, further down.
	imr.setZoneTable(forwards, stubZones, map[string]string{})
	imr.bootConf = ic
	imr.errorRegistry = errs
	// After errorRegistry is set, or the aggregate has nowhere to go.
	imr.updateForwardQuarantineError()
	for _, fz := range forwards {
		ups := make([]string, 0, len(fz.Upstreams))
		for _, up := range fz.Upstreams {
			ups = append(ups, up.Label)
		}
		if q, why := fz.quarantineState(); q {
			lg.Error("adding forward zone QUARANTINED: names under it will SERVFAIL",
				"zone", fz.Zone, "reason", why)
			continue
		}
		lg.Info("adding forward zone", "zone", fz.Zone, "trust-ad", fz.TrustAD, "upstreams", strings.Join(ups, ", "))
	}

	// Trust anchors are configuration, and priming already validates what it
	// fetches: load them first. They used to be loaded only after
	// InitImrEngine returned, so priming validated ". NS" and ". DNSKEY"
	// against no anchor, cached the root NS as Indeterminate, and every start
	// logged "NS RRset failed to validate for trust anchor zone" -- until that
	// cached verdict expired. Only the offline half here; fetching and
	// validating the anchored zones' DNSKEYs still needs the primed cache and
	// stays in initializeImrTrustAnchors.
	imr.loadConfiguredTrustAnchors(ic)

	// Priming is the network's, and Start's (primeRetrying). Here only what
	// needs no priming is settled: a resolver with nothing to prime is ready.
	imr.ready = make(chan struct{})
	imr.stopped = make(chan struct{})
	if imr.forwardZoneFor(".") != nil {
		// The root is covered by a forward zone, so nothing is iterated: the
		// root NS is never used to send a query, and there is nothing to
		// prime. Not even the hints are read. They used to be seeded here,
		// only so that lookups which looked for a cached zone cut before
		// asking the forward would find one (#722); those look at the forward
		// first now. RefreshRoot primes if a reload removes the forward.
		lg.Info("root is covered by a forward zone: not priming, and not reading root-hints")
		warnUnreadableRootHints(lg, ic.RootHints)
		imr.markReady()
	} else if ic.Testing.SkipPriming() {
		// Test harnesses only (imrengine.testing.priming: false). The hints
		// are used as they stand, and nothing asks the root for its NS RRset.
		// RefreshRoot upgrades to the live roots when the hints' copy nears
		// expiry, as it does after re-priming from hints.
		if err := rrcache.PrimeFromHintsOnly(ic.RootHints); err != nil {
			return nil, fmt.Errorf("failed to seed RecursorCache from root hints: %v", err)
		}
		lg.Warn("imrengine.testing.priming is false: seeded from the root hints without priming;" +
			" a test-harness switch, not for production")
		imr.notePrimed("hints only (testing.priming: false)", time.Now())
		imr.markReady()
	}

	if len(ic.Stubs) > 0 {
		applied := make(map[string]string, len(ic.Stubs))
		for _, stub := range ic.Stubs {
			zone := dns.Fqdn(core.CanonicalizeName(stub.Zone))
			if _, ok := stubFP[zone]; !ok {
				continue // rejected by canonicalStubs, which said why
			}
			stubservers := []string{}
			for i := range stub.Servers {
				server := &stub.Servers[i]
				stubservers = append(stubservers, server.Name+" ("+strings.Join(server.Addrs, ", ")+")")
			}
			lg.Info("adding stub", "zone", zone, "servers", strings.Join(stubservers, ", "))
			if err := imr.Cache.AddStub(zone, stub.Servers); err != nil {
				lg.Error("failed to add stub zone", "zone", zone, "err", err)
				continue
			}
			applied[zone] = stubFP[zone]
		}
		// Record what was actually applied, so the first reload can tell an
		// untouched stub from an edited one.
		imr.setZoneTable(forwards, stubZones, applied)
	}

	return imr, nil
}

// warnUnreadableRootHints warns when the configured root-hints file cannot be
// read while the root is forwarded. It is not read now, but a reload that
// removes the "." forward primes from it. An empty path means the compiled-in
// hints.
func warnUnreadableRootHints(lg *slog.Logger, hintsfile string) {
	if hintsfile == "" {
		return
	}
	if _, err := os.Stat(hintsfile); err != nil {
		lg.Warn("root-hints cannot be read; it is not needed while the root is forwarded,"+
			" but a reload that removes the . forward will fail to prime", "root-hints", hintsfile, "err", err)
	}
}

// Start brings up an Imr built by New and keeps it going: it primes the
// root, retrying until that works (primeRetrying), and then fetches and
// validates the trust anchors' DNSKEY RRsets and keeps the root NS refreshed.
// It probes the forward upstreams at once. It reads the configuration New
// was given (bootConf), starts no listeners, and returns at once: the work runs
// in goroutines that end when ctx does. Ready and WaitReady say when the
// resolver is up; if ctx ends before that, WaitReady and Query fail at once.
func (imr *Imr) Start(ctx context.Context) {
	// Verify the forward upstreams are reachable, concurrently with normal
	// operation: failures WARN and mark `config status` DEGRADED, they do
	// not stop the resolver. They need no root.
	go imr.ProbeForwardUpstreams(ctx)

	go func(ctx context.Context) {
		if !imr.primeRetrying(ctx, imr.primeFromHints, primingRetryDelay) {
			close(imr.stopped)
			return
		}

		// Trust anchors: fetch and validate the anchored zones' DNSKEY RRsets.
		// This needs the primed cache and the network, and it used to run to
		// completion first, so a validating resolver whose upstream was down
		// waited out those fetches before it bound its listeners. It runs
		// beside them now, and beside the forward probe. The configured keys
		// themselves are in the cache already (loadConfiguredTrustAnchors, in
		// New): a query that arrives first has its DNSKEY RRset fetched and
		// validated against them on demand.
		go func(ctx context.Context) {
			if err := imr.initializeImrTrustAnchors(ctx, imr.bootConf); err != nil {
				imr.lgImr().Warn("trust anchor initialization failed", "err", err)
			}
		}(ctx)

		// Keep an iterated root NS alive: priming fetches it once, and without
		// this it expires on its TTL and cannot be re-fetched, because fetching
		// ". NS" needs a root server address. While "." is forwarded there is
		// nothing to keep, and this idles instead. It also primes a root that a
		// reload stops forwarding. See imr_root_refresh.go.
		//
		// Not under a test harness that says so (testing.root-refresh: false),
		// nor on the test clock: the refresh waits in real time for an expiry in
		// data time.
		if imr.bootConf.Testing.SkipRootRefresh() {
			imr.lgImr().Warn("imrengine.testing: the root NS is not refreshed; a test-harness setting, not for production")
			return
		}
		imr.RefreshRoot(ctx, imr.bootConf.RootHints)
	}(ctx)
}

// Priming needs an answer from a root server, and a resolver starts at the
// moment it is least likely to get one: the network not up yet, every resolver
// on it priming at once, or the root server on the same host not up yet. A
// failed priming used to end the daemon's resolver for good: the process stayed
// up with no resolver, the DelegationSyncher waited for it forever, and every DS
// change a parent had to check was refused as unverifiable -- one root timeout
// at boot cost a restart. So it is retried, as long as it takes.

const (
	primingFirstRetry = 5 * time.Second
	primingMaxRetry   = 2 * time.Minute
)

// primingRetryDelay is the wait before priming attempt attempt+2: 5s, doubling,
// capped at two minutes.
func primingRetryDelay(attempt int) time.Duration {
	d := primingFirstRetry
	for i := 0; i < attempt && d < primingMaxRetry; i++ {
		d *= 2
	}
	if d > primingMaxRetry {
		d = primingMaxRetry
	}
	return d
}

// primeRetrying runs prime until it succeeds or ctx is done, and reports
// whether the resolver is Ready. A resolver that is Ready already, with nothing
// to prime, is left as it is. While priming keeps failing, PrimingError has the
// latest reason, and so has the ErrorSink (`config status` shows DEGRADED);
// both are cleared once it works.
func (imr *Imr) primeRetrying(ctx context.Context, prime func(context.Context) error, delay func(attempt int) time.Duration) bool {
	select {
	case <-imr.Ready():
		return true
	default:
	}
	for attempt := 0; ; attempt++ {
		err := prime(ctx)
		if err == nil {
			if attempt > 0 {
				imr.errorRegistry.ClearImrPrimingError()
				imr.lgImr().Info("root primed after failed attempts", "attempts", attempt+1)
			}
			imr.markReady()
			return true
		}
		wait := delay(attempt)
		imr.primingMu.Lock()
		imr.primingErr = err
		imr.primingMu.Unlock()
		imr.errorRegistry.SetImrPrimingError(
			fmt.Sprintf("IMR root priming failed, not resolving yet; retrying in %s: %v", wait, err))
		imr.lgImr().Warn("root priming failed; will retry", "attempt", attempt+1, "retry-in", wait, "err", err)
		select {
		case <-ctx.Done():
			return false
		case <-time.After(wait):
		}
	}
}

// forgetRootServerFailures clears the backoff of every address of the root
// servers, so that the next attempt to reach the root starts as the first did.
// A routing error ("no route to host", "network is unreachable") holds an
// address back for an hour (BackoffConf.RoutingFailure), and server selection
// skips it until then, so an attempt that is made again because the network was
// not up yet would otherwise never ask the root.
func (imr *Imr) forgetRootServerFailures() {
	servers, _ := imr.Cache.ServerMapCopy(".")
	for _, server := range servers {
		server.ForgetAddressFailures()
	}
}

// primeFromHints is one priming attempt: the root hints, then a live ". NS".
// What an earlier attempt taught the root servers' backoff is forgotten first,
// so that every attempt starts as the first did: an attempt made while the
// network comes up fails with a routing error, which holds a server back for an
// hour (BackoffConf.RoutingFailure), and the attempts are retried for exactly
// that case.
func (imr *Imr) primeFromHints(ctx context.Context) error {
	imr.forgetRootServerFailures()
	if err := imr.Cache.PrimeWithHints(ctx, imr.bootConf.RootHints, imr.IterativeDNSQueryFetcher()); err != nil {
		return fmt.Errorf("failed to initialize RecursorCache w/ root hints: %v", err)
	}
	imr.notePrimed("hints+fetch", time.Now())
	return nil
}

// notePrimed records how and when the cache was primed, under primingMu.
func (imr *Imr) notePrimed(via string, at time.Time) {
	imr.primingMu.Lock()
	defer imr.primingMu.Unlock()
	imr.PrimedVia, imr.PrimedAt = via, at
}

// closedReady is what Ready returns for an Imr built by hand, not by New:
// there is no priming to wait for.
var closedReady = func() chan struct{} {
	c := make(chan struct{})
	close(c)
	return c
}()

// Ready returns a channel that is closed once the resolver can resolve: once
// Start has primed the root, or when New returns if there is nothing to
// prime. Until then Query and QueryFresh wait for it, and PrimingError says
// what keeps it. It is never closed if Start's context ends first; WaitReady
// says that too.
func (imr *Imr) Ready() <-chan struct{} {
	if imr.ready == nil {
		return closedReady
	}
	return imr.ready
}

// markReady closes Ready, once.
func (imr *Imr) markReady() {
	imr.readyOnce.Do(func() {
		imr.primingMu.Lock()
		imr.primingErr = nil
		imr.primingMu.Unlock()
		close(imr.ready)
	})
}

// PrimingError is why the resolver is not Ready yet: the error of the last
// priming attempt that failed. It is nil before an attempt has failed, and
// once the resolver is Ready.
func (imr *Imr) PrimingError() error {
	imr.primingMu.Lock()
	defer imr.primingMu.Unlock()
	return imr.primingErr
}

// WaitReady waits until the resolver is Ready, and then returns nil. It
// returns an error at once if the context given to Start ended before the
// resolver was ready, one that wraps PrimingError: nothing will make it ready.
// If ctx ends first, the error wraps ctx.Err() and names the priming error, if
// an attempt has failed.
func (imr *Imr) WaitReady(ctx context.Context) error {
	select {
	case <-imr.Ready():
		return nil
	default:
	}
	select {
	case <-imr.Ready():
		return nil
	case <-imr.stopped:
		return fmt.Errorf("resolver stopped before it was ready: %w", imr.PrimingError())
	case <-ctx.Done():
		if err := imr.PrimingError(); err != nil {
			return fmt.Errorf("resolver not ready (root priming: %v): %w", err, ctx.Err())
		}
		return fmt.Errorf("resolver not ready (root not primed yet): %w", ctx.Err())
	}
}

// Serve answers the requests that come on requests, each in a goroutine of its
// own, until ctx is done or requests is closed. It is the channel API beside
// Query, and the tdns daemon serves its RecursorCh with it. A request that
// comes before the resolver is Ready waits for it, as a Query does, and fails
// as a Query does when the resolver stopped before it was ready.
func (imr *Imr) Serve(ctx context.Context, requests <-chan Request) {
	for {
		select {
		case <-ctx.Done():
			return
		case rrq, ok := <-requests:
			if !ok {
				return
			}
			if rrq.ResponseCh == nil {
				imr.lgImr().Warn("received nil or invalid request (no response channel)")
				continue
			}
			// Each request runs in its own goroutine. Query is fully
			// reentrant; serialising callers behind the channel-read loop
			// served no purpose and stalled concurrent CLI / RPC invocations
			// behind any slow query.
			go imr.handleRecursorRequest(ctx, rrq)
		}
	}
}

// handleRecursorRequest answers a single request for Serve, on its own
// goroutine, once the resolver is Ready. Cache hits are answered directly;
// everything else falls through to Query.
//
// Defensive: a top-level recover ensures that any panic in this
// goroutine logs and reports an error to the caller rather than
// killing the whole process. tdns-auth and tdns-mp embed this
// engine and a panic here previously took down the server.
func (imr *Imr) handleRecursorRequest(ctx context.Context, rrq Request) {
	defer func() {
		if rec := recover(); rec != nil {
			imr.lgImr().Error("HandleRecursorRequest: PANIC recovered",
				"qname", rrq.Qname, "qtype", dns.TypeToString[rrq.Qtype],
				"panic", fmt.Sprintf("%v", rec))
			// Try to send an error response so the caller doesn't hang.
			// Non-blocking: if the response channel is full or closed, drop.
			if rrq.ResponseCh != nil {
				select {
				case rrq.ResponseCh <- Response{
					Error:    true,
					ErrorMsg: fmt.Sprintf("IMR recovered from panic: %v", rec),
				}:
				default:
				}
			}
		}
	}()

	imr.lgImr().Debug("received query", "qname", rrq.Qname, "qclass", dns.ClassToString[rrq.Qclass], "qtype", dns.TypeToString[rrq.Qtype])
	if imr.DebugLog != nil {
		imr.DebugLog.Printf("QUERY qname=%s qtype=%s", rrq.Qname, dns.TypeToString[rrq.Qtype])
	}

	// Bounded, ctx-aware send. We're a per-request goroutine now, so
	// a slow or abandoned consumer must not pin us forever. 2s is the
	// same ceiling the original engine-loop send used.
	sendResp := func(r Response) {
		select {
		case rrq.ResponseCh <- r:
		case <-ctx.Done():
			imr.lgImr().Warn("HandleRecursorRequest: ctx cancelled before response delivered", "qname", rrq.Qname, "qtype", dns.TypeToString[rrq.Qtype])
		case <-time.After(2 * time.Second):
			imr.lgImr().Warn("HandleRecursorRequest: timed out sending response", "qname", rrq.Qname, "qtype", dns.TypeToString[rrq.Qtype])
		}
	}

	// A request waits for the resolver to be Ready, within the query
	// budget, and fails as Query does when it stopped before it was ready
	// (Serve): the cache is not answered from before then either. The
	// lookup below inherits the deadline, so the wait and the lookup share
	// one budget, as in Query.
	qctx := ctx
	select {
	case <-imr.Ready():
	default:
		if budget := imr.Tuning.QueryBudget; budget > 0 {
			var cancel context.CancelFunc
			qctx, cancel = context.WithTimeout(ctx, budget)
			defer cancel()
		}
		if err := imr.WaitReady(qctx); err != nil {
			sendResp(buildImrResponse(nil, err))
			return
		}
	}

	var resp *Response

	crrset := imr.Cache.Get(rrq.Qname, rrq.Qtype)
	if crrset != nil {
		switch crrset.Context {
		case cache.ContextAnswer, cache.ContextNoErrNoAns, cache.ContextNXDOMAIN:
			imr.lgImr().Debug("cache hit", "qname", rrq.Qname, "qclass", dns.ClassToString[rrq.Qclass], "qtype", dns.TypeToString[rrq.Qtype], "context", cache.CacheContextToString[crrset.Context])
			if imr.DebugLog != nil {
				var rrs []string
				if crrset.RRset != nil {
					for _, rr := range crrset.RRset.RRs {
						rrs = append(rrs, rr.String())
					}
				}
				imr.DebugLog.Printf("CACHE-HIT qname=%s qtype=%s context=%s answer=%v",
					rrq.Qname, dns.TypeToString[rrq.Qtype],
					cache.CacheContextToString[crrset.Context], rrs)
			}
			resp = &Response{
				RRset:     crrset.RRset,
				Validated: crrset.State == cache.ValidationStateSecure,
			}
			if crrset.Context != cache.ContextAnswer {
				// The SOA that proves a denial is not the answer (#698).
				resp.denied(crrset.Context, crrset.State)
			}
			resp.expiresWith(crrset)
			sendResp(*resp)
			return
		case cache.ContextReferral, cache.ContextGlue, cache.ContextHint:
			if !imr.upgradeIndirectCacheHits() && crrset.RRset != nil && crrset.RRset.RRtype == rrq.Qtype {
				imr.lgImr().Debug("returning cached indirect data (UpgradeIndirectCacheHits=false)", "qname", rrq.Qname, "qtype", dns.TypeToString[rrq.Qtype], "context", cache.CacheContextToString[crrset.Context])
				resp = &Response{
					RRset:     crrset.RRset,
					Validated: crrset.State == cache.ValidationStateSecure,
				}
				resp.expiresWith(crrset)
				sendResp(*resp)
				return
			}
			imr.lgImr().Debug("cache hit but indirect context, issuing direct query", "qname", rrq.Qname, "qtype", dns.TypeToString[rrq.Qtype], "context", cache.CacheContextToString[crrset.Context])
			if imr.DebugLog != nil {
				imr.DebugLog.Printf("CACHE-INDIRECT qname=%s qtype=%s context=%s, issuing fresh query",
					rrq.Qname, dns.TypeToString[rrq.Qtype], cache.CacheContextToString[crrset.Context])
			}
		case cache.ContextPriming, cache.ContextFailure:
			imr.lgImr().Debug("cache hit but priming/failure, issuing direct query", "qname", rrq.Qname, "qtype", dns.TypeToString[rrq.Qtype], "context", cache.CacheContextToString[crrset.Context])
		default:
			imr.lgImr().Debug("cache hit with unknown context, issuing query", "qname", rrq.Qname, "qtype", dns.TypeToString[rrq.Qtype], "context", cache.CacheContextToString[crrset.Context])
		}
	} else if imr.DebugLog != nil {
		imr.DebugLog.Printf("CACHE-MISS qname=%s qtype=%s, issuing fresh query", rrq.Qname, dns.TypeToString[rrq.Qtype])
	}

	imr.lgImr().Debug("not in cache, querying", "qname", rrq.Qname, "qtype", dns.TypeToString[rrq.Qtype])
	resp, err := imr.Query(qctx, rrq.Qname, rrq.Qtype, rrq.Qclass)
	if err != nil {
		imr.lgImr().Error("ImrQuery failed",
			"qname", rrq.Qname, "qtype", dns.TypeToString[rrq.Qtype], "err", err)
	}
	sendResp(buildImrResponse(resp, err))
}

// buildImrResponse normalises an Query result tuple into a non-nil
// Response value. CRITICAL: tdns-auth and tdns-mp embed the IMR engine
// and previously crashed when this normalisation was inlined incorrectly:
// the old code dereferenced *resp after `err != nil` without first
// initialising resp, panicking on the deref and (with no recover()) taking
// down the whole process. The W2 context-cancel cascade made that trigger
// constantly. Lifted to a pure helper so the regression is testable
// without driving the full engine.
func buildImrResponse(resp *Response, err error) Response {
	if err != nil {
		return Response{Error: true, ErrorMsg: err.Error()}
	}
	if resp == nil {
		return Response{Error: true, ErrorMsg: "ImrEngine: no response from ImrQuery"}
	}
	return *resp
}

// upgradeIndirectCacheHits reports whether cache hits whose context
// is indirect (Glue, Referral, Hint) should trigger a fresh query
// to "upgrade" the data with DNSSEC signatures, or whether the
// cached data may be returned as-is. Legacy default is true
// (always upgrade); tdns-mp overrides to false in its default
// config because gossip workloads benefit from reduced query volume.
// ContextFailure and ContextPriming are NOT affected by this toggle
// — those are always re-queried regardless.
func (imr *Imr) upgradeIndirectCacheHits() bool {
	if imr == nil || imr.Tuning.UpgradeIndirectCacheHits == nil {
		return true
	}
	return *imr.Tuning.UpgradeIndirectCacheHits
}

// Query looks up <qname, qtype>, from the cache or by iteration, and validates
// what it finds. Before the resolver is Ready it waits for that (WaitReady),
// within ctx and the query budget (imrengine.tuning.query-budget), which the
// wait counts against.
func (imr *Imr) Query(ctx context.Context, qname string, qtype uint16, qclass uint16) (*Response, error) {
	return imr.queryWhenReady(ctx, qname, qtype, qclass, false)
}

// QueryFresh is Query without the cache for the answer itself: a cached
// answer or negative answer for <qname, qtype> is not served, and the
// iterative lookup is forced past it. Referrals, nameserver addresses and the
// DNSKEYs that validate the answer still come from the cache. What comes back
// is cached as usual, so a stale entry is replaced for every later reader.
//
// For a caller retrying a lookup whose earlier answer may since have changed.
// The parent's SIG(0) key verification is one (#677): a KEY published at a
// signal name moments after the first attempt would otherwise stay hidden
// behind that attempt's cached NXDOMAIN for the whole negative TTL, and every
// retry would read the same entry.
func (imr *Imr) QueryFresh(ctx context.Context, qname string, qtype uint16, qclass uint16) (*Response, error) {
	return imr.queryWhenReady(ctx, qname, qtype, qclass, true)
}

// queryWhenReady is Query and QueryFresh: imrQuery, once the resolver is
// Ready. Only they wait. The resolver's own lookups call imrQuery: priming
// itself can start some (a root server's transport signal, a nameserver
// address), and would otherwise wait for its own end.
func (imr *Imr) queryWhenReady(ctx context.Context, qname string, qtype uint16, qclass uint16, fresh bool) (*Response, error) {
	select {
	case <-imr.Ready():
	default:
		// The budget imrQuery applies is counted from here, as the deadline
		// it inherits.
		if budget := imr.Tuning.QueryBudget; budget > 0 {
			var cancel context.CancelFunc
			ctx, cancel = context.WithTimeout(ctx, budget)
			defer cancel()
		}
		if err := imr.WaitReady(ctx); err != nil {
			return nil, err
		}
	}
	return imr.imrQuery(ctx, qname, qtype, qclass, fresh)
}

func (imr *Imr) imrQuery(ctx context.Context, qname string, qtype uint16, qclass uint16, fresh bool) (*Response, error) {
	imr.lgImr().Debug("ImrQuery: not in cache, querying", "qname", qname, "qtype", dns.TypeToString[qtype])

	// Apply per-query wall-time budget at the top-level public entry,
	// not just at IterativeDNSQueryWithLoopDetection. Sub-queries made on
	// the parent ctx go back through this same Query; wrapping here
	// bounds the whole logical request. context.WithTimeout takes
	// min(parent.Deadline, now+budget), so nested Query calls
	// inherit the outermost deadline cleanly. Nameserver address lookups
	// (nsLookup) are the exception: they run on a detached context with
	// their own deadline, and a query that waits for one stops waiting
	// when its own budget runs out.
	if budget := imr.Tuning.QueryBudget; budget > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, budget)
		defer cancel()
	}
	// One set of minimisation counters for the whole request (design
	// section 6). The lookups below each start a walk of their own: the
	// referral loop, an NS address continuation, the validation of the
	// answer. Created here, they all count against the same name and
	// request. withQmin keeps a set already on ctx.
	if imr.qminOn() {
		ctx = imr.withQmin(ctx)
	}
	// What the lookups below run as: the resolver's own lookup, or a DNS
	// client's when the caller asked for that (AsClientQuery).
	lookupCtx := imrQueryContext(ctx)

	maxiter := 12

	resp := Response{
		Validated: false,
		Msg:       "ImrEngine: request to look up a RRset",
	}

	// hit is the entry the response was read from: a cache hit, or the one
	// the walk stored for a fresh answer (validateResponse).
	var hit *cache.CachedRRset

	// validateResponse attempts DNSSEC validation of the response RRset.
	validateResponse := func() {
		if resp.RRset == nil || len(resp.RRset.RRs) == 0 {
			return
		}
		// The entry under the question that holds this answer, whether the
		// walk just stored it (handleAnswer) or it is the cache hit, carries
		// its verdict: it stands unless it says "could not tell yet".
		// freshEntry, not Get: an answer with TTL 0 is stored already
		// expired, and the validator's Get dropped it and validated the
		// answer again.
		if c := imr.freshEntry(qname, qtype); c != nil && c.RRset == resp.RRset && core.EqualNames(c.RRset.Name, qname) {
			hit = c
			if verdictReusable(c.State) {
				resp.ValidationState = c.State
				resp.Validated = c.State == cache.ValidationStateSecure
				return
			}
		}
		// An answer owned by another name was reached through a CNAME chain
		// from qname, and is no better than its weakest link (chainVerdict).
		// The chain is read before the answer is validated: the validator's
		// Get drops data with TTL 0, stored already expired, from the end of
		// the chain.
		chained := !core.EqualNames(resp.RRset.Name, qname)
		linkState := cache.ValidationStateSecure
		if chained {
			linkState = imr.chainVerdict(ctx, qname, qtype, cache.ContextAnswer, resp.RRset.Name, linkState)
		}
		vstate, err := imr.Cache.ValidateRRsetWithParentZone(ctx, resp.RRset,
			imr.IterativeDNSQueryFetcher(), imr.ParentZone)
		if err != nil {
			imr.lgImr().Debug("ImrQuery: DNSSEC validation failed", "qname", qname, "qtype", dns.TypeToString[qtype], "err", err)
			return
		}
		if chained {
			vstate = weakerVerdict(vstate, linkState)
		}
		resp.ValidationState = vstate
		if vstate == cache.ValidationStateSecure {
			resp.Validated = true
			imr.lgImr().Debug("ImrQuery: DNSSEC validated", "qname", qname, "qtype", dns.TypeToString[qtype])
		}
	}

	// freshDenial answers a denial IterativeDNSQuery has just returned. It
	// has also cached it, with the verdict on its proof (handleNegative), and
	// that verdict is read back here, as the cache-hit branch reads it.
	// Peek, not Get: a denial whose SOA has TTL 0 is stored already expired,
	// and Get would drop it and report no verdict.
	//
	// A DS or DNSKEY question at a name that is a CNAME is denied by the link
	// itself, and nothing is cached under <qname, qtype> (cnameDeniesType).
	// Its verdict is the link's.
	freshDenial := func(kind cache.CacheContext) {
		var state cache.ValidationState
		if c := imr.Cache.Peek(qname, qtype); c != nil && c.Context == kind {
			state = c.State
		} else if kind == cache.ContextNoErrNoAns && cnameDeniesType(lookupCtx, qtype) {
			if l := imr.Cache.Peek(qname, dns.TypeCNAME); l != nil && l.Context == cache.ContextAnswer {
				state = l.State
			}
		} else {
			// Nothing under <qname, qtype>: a denial at the end of a CNAME
			// chain from qname. Its verdict and the links' make the
			// answer's (chainVerdict).
			state = imr.chainVerdict(ctx, qname, qtype, kind, "", state)
		}
		resp.denied(kind, state)
	}

	// Every return below says when what it carries expires: the entry the
	// answer or the denial is cached in, read after validation, which can
	// shorten its life to its signatures' (lookupEntry). Peek, not Get: an
	// entry with TTL 0 is stored already expired and still says when.
	started := cache.Now()
	// The CNAME links followed from qname are recorded as the lookup follows
	// them (recordChainLink), and the response carries the first to expire.
	ctx, chain := withChainRecorder(ctx, qname)
	lookupCtx = imrQueryContext(ctx)
	defer func() {
		resp.expiresWith(lookupEntry(imr.Cache.Peek(qname, qtype), hit, resp.RRset, started))
		if resp.RRset != nil && !core.EqualNames(resp.RRset.Name, qname) {
			resp.ChainExpiration = chain.expiryTo(resp.RRset.Name)
		}
	}()

	//	dump.P(imr)

	var crrset *cache.CachedRRset
	if !fresh {
		crrset = imr.Cache.Get(qname, qtype)
	}
	if crrset != nil {
		// Only use cached answer if it's a direct answer or negative response.
		// Don't use referrals, glue, hints, priming, or failures - issue a direct query instead
		// to get DNSSEC signatures and upgrade the quality of the data.
		switch crrset.Context {
		case cache.ContextNoErrNoAns, cache.ContextNXDOMAIN:
			// A negative entry's RRset is the SOA that proves the denial, not
			// an answer to the question (#518 fixed the same thing in
			// IterativeDNSQuery). The entry's state is the verdict on the
			// whole proof. Validating the SOA alone replaced it with the
			// SOA's own verdict: a Bogus denial in a signed zone came back
			// Secure.
			imr.lgImr().Debug("ImrQuery: cache hit", "qname", qname, "qtype", dns.TypeToString[qtype], "context", cache.CacheContextToString[crrset.Context])
			hit = crrset
			resp.denied(crrset.Context, crrset.State)
			return &resp, nil
		case cache.ContextAnswer:
			imr.lgImr().Debug("ImrQuery: cache hit", "qname", qname, "qtype", dns.TypeToString[qtype], "context", cache.CacheContextToString[crrset.Context])
			hit = crrset
			resp.RRset = crrset.RRset
			resp.ValidationState = crrset.State
			if crrset.State == cache.ValidationStateSecure {
				resp.Validated = true
			} else {
				validateResponse()
			}
			return &resp, nil
		case cache.ContextReferral, cache.ContextGlue, cache.ContextHint:
			// Indirect contexts. By default we re-query to get DNSSEC
			// signatures; with UpgradeIndirectCacheHits=false we return
			// the cached data instead -- saves query volume when the
			// cached glue/referral already answers the question.
			if !imr.upgradeIndirectCacheHits() && crrset.RRset != nil && crrset.RRset.RRtype == qtype {
				imr.lgImr().Debug("ImrQuery: returning cached indirect data (UpgradeIndirectCacheHits=false)", "qname", qname, "qtype", dns.TypeToString[qtype], "context", cache.CacheContextToString[crrset.Context])
				hit = crrset
				resp.RRset = crrset.RRset
				// Every path that yields an RRset reports its verdict; here it is
				// whatever the cache holds for the indirect data (usually none).
				resp.ValidationState = crrset.State
				resp.Validated = crrset.State == cache.ValidationStateSecure
				return &resp, nil
			}
			imr.lgImr().Debug("ImrQuery: cache hit but indirect context, issuing direct query", "qname", qname, "qtype", dns.TypeToString[qtype], "context", cache.CacheContextToString[crrset.Context])
		case cache.ContextPriming, cache.ContextFailure:
			imr.lgImr().Debug("ImrQuery: cache hit but priming/failure, issuing direct query", "qname", qname, "qtype", dns.TypeToString[qtype], "context", cache.CacheContextToString[crrset.Context])
		default:
			imr.lgImr().Debug("ImrQuery: cache hit with unknown context, issuing query", "qname", qname, "qtype", dns.TypeToString[qtype], "context", cache.CacheContextToString[crrset.Context])
		}
	}

	for {
		if maxiter <= 0 {
			imr.lgImr().Warn("ImrQuery: max iterations reached, giving up")
			resp.Error = true
			resp.ErrorMsg = "max iterations reached, giving up"
			return &resp, fmt.Errorf("max iterations reached, giving up")
		} else {
			maxiter--
		}
		bestmatch, authservers, serverless, err := imr.serversForQuestion(qname, qtype)
		if err != nil {
			resp.Error = true
			resp.ErrorMsg = fmt.Sprintf("Error finding the zone cut: %v", err)
			return &resp, err
		}
		imr.lgImr().Debug("ImrQuery: best zone match", "qname", qname, "bestmatch", bestmatch, "serverless", serverless)
		// ss := servers

		switch {
		case len(authservers) == 0 && !serverless:
			// Use helper function to resolve NS addresses
			done, err := imr.resolveNSAddresses(ctx, bestmatch, qname, qtype, authservers, func(authservers map[string]*cache.AuthServer) (bool, error) {
				rrset, rcode, context, _, err := imr.IterativeDNSQueryInZone(lookupCtx, qname, qtype, authservers, bestmatch, fresh, edns0.PrivacyNone) // privacy is a client signal, and ImrQuery has none to pass on
				if err != nil {
					imr.lgImr().Error("IterativeDNSQuery failed", "err", err)
					// return false, nil // Continue trying
					return false, err
				}
				if rrset != nil {
					imr.lgImr().Debug("ImrQuery: received response from IterativeDNSQuery", "count", len(rrset.RRs))
					resp.RRset = rrset
					return true, nil // Success, stop trying
				}
				if rcode == dns.RcodeNameError {
					imr.lgImr().Debug("ImrQuery: received NXDOMAIN, no point in continuing", "qname", qname)
					freshDenial(cache.ContextNXDOMAIN)
					return true, nil // Success (negative response), stop trying
				}
				switch context {
				case cache.ContextReferral:
					return false, nil // Continue trying
				case cache.ContextNoErrNoAns:
					freshDenial(cache.ContextNoErrNoAns)
					return true, nil // Success (negative response), stop trying
				}
				return false, nil // Continue trying
			})
			if err != nil {
				resp.Error = true
				resp.ErrorMsg = err.Error()
				return &resp, err
			}
			if done {
				validateResponse()
				return &resp, nil
			}
			// If we get here, we tried all responses without finding a usable address
			imr.lgImr().Warn("ImrQuery: failed to resolve query using any nameserver address", "qname", qname, "qtype", dns.TypeToString[qtype])
			resp.Error = true
			resp.ErrorMsg = fmt.Sprintf("Failed to resolve query %q, %s, using any nameserver address", qname, dns.TypeToString[qtype])
			return &resp, nil

		case len(authservers) < 4:
			// ss = servers
		default:
			// ss = servers[:3]
			// ss = append(servers, "...")
		}

		imr.lgImr().Debug("ImrQuery: sending query to auth servers", "qname", qname, "qtype", dns.TypeToString[qtype], "count", len(authservers))

		rrset, rcode, context, _, err := imr.IterativeDNSQueryInZone(lookupCtx, qname, qtype, authservers, bestmatch, fresh, edns0.PrivacyNone) // privacy is a client signal, and ImrQuery has none to pass on
		// log.Printf("Recursor: response from AuthDNSQuery: rcode: %d, err: %v", rrset, rcode, err)
		if err != nil {
			resp.Error = true
			resp.ErrorMsg = fmt.Sprintf("Error from IterativeDNSQuery: %v", err)
			return &resp, err
		}

		if rrset != nil {
			imr.lgImr().Debug("ImrQuery: received response from IterativeDNSQuery", "count", len(rrset.RRs))
			resp.RRset = rrset
			validateResponse()
			return &resp, nil
		}
		if rcode == dns.RcodeNameError {
			imr.lgImr().Debug("ImrQuery: received NXDOMAIN, no point in continuing", "qname", qname)
			freshDenial(cache.ContextNXDOMAIN)
			return &resp, nil
		}
		switch context {
		case cache.ContextReferral:
			continue // if all is good we will now hit the new referral and get further
		case cache.ContextNoErrNoAns:
			freshDenial(cache.ContextNoErrNoAns)
			return &resp, nil
		}
	}
}

// resolveNSAddresses resolves the addresses of bestmatch's nameservers when
// the zone's server map has none. It calls onResponse each time a nameserver
// gets an address, with authservers holding every server that has one so far,
// and stops when onResponse is done. Returns true if a response was handled,
// false if no usable address was found, and an error if something went wrong.
//
// The lookups run at once, one per nameserver name (nsLookup): a name whose
// lookup is already running, typically started by the referral that brought
// the query here, is joined rather than looked up a second time, and a name
// whose shared server already has addresses needs no lookup at all. A lookup
// goes on after this returns, and stores what it finds in the zone's map.
func (imr *Imr) resolveNSAddresses(ctx context.Context, bestmatch string, qname string, qtype uint16,
	authservers map[string]*cache.AuthServer,
	onResponse func(authservers map[string]*cache.AuthServer) (bool, error)) (bool, error) {

	imr.lgImr().Debug("resolveNSAddresses: no server addresses", "zone", bestmatch, "qname", qname)
	cnsrrset := imr.Cache.Get(bestmatch, dns.TypeNS)
	if cnsrrset == nil || cnsrrset.RRset == nil {
		imr.lgImr().Warn("resolveNSAddresses: no nameservers either, giving up", "zone", bestmatch)
		return false, fmt.Errorf("no nameservers for zone %q", bestmatch)
	}

	imr.lgImr().Debug("resolveNSAddresses: have nameserver names", "zone", bestmatch, "count", len(cnsrrset.RRset.RRs))

	// Each nameserver's shared server is sent here once its lookup has ended
	// (or at once, if it needs none). Buffered for all of them, so a sender
	// never blocks on a receiver that has returned.
	resolved := make(chan *cache.AuthServer, len(cnsrrset.RRset.RRs))
	want := 0
	for _, rr := range cnsrrset.RRset.RRs {
		ns, ok := rr.(*dns.NS)
		if !ok {
			continue
		}
		want++
		srv := imr.Cache.GetOrCreateAuthServer(ns.Ns)
		if len(srv.GetAddrs()) > 0 {
			resolved <- srv
			continue
		}
		go func(ctx context.Context, srv *cache.AuthServer, done <-chan struct{}) {
			select {
			case <-done:
				resolved <- srv
			case <-ctx.Done():
			}
		}(ctx, srv, imr.nsLookup(ctx, ns.Ns, bestmatch))
	}

	for i := 0; i < want; i++ {
		var srv *cache.AuthServer
		select {
		case <-ctx.Done():
			return false, ctx.Err()
		case srv = <-resolved:
		}
		if len(srv.GetAddrs()) == 0 {
			continue
		}

		// Add it to authservers, and to the zone's cached server map:
		// authservers is the caller's copy (#682).
		authservers[cache.ServerKey(srv.Name)] = srv
		imr.storeZoneServers(bestmatch, authservers)

		// Call the callback to handle the response
		done, err := onResponse(authservers)
		if err != nil {
			return false, err
		}
		if done {
			return true, nil
		}
	}

	// If we get here, we tried all responses without finding a usable address
	imr.lgImr().Warn("resolveNSAddresses: failed to resolve query using any nameserver address", "qname", qname, "qtype", dns.TypeToString[qtype])
	return false, nil
}

// serversForQuestion is where imrQuery and Responder send <qname, qtype>.
// A question about a zone this server is authoritative for goes to that zone,
// with no servers: IterativeDNSQuery answers it from the zone (#842). A
// forwarded question goes to its forward zone, named in zone, with no servers
// either: IterativeDNSQuery forwards it. serverless reports both, and for
// neither is a zone cut looked for. Any other question goes to the closest
// cached zone cut that holds it, with that zone's servers, which may be none
// yet (resolveNSAddresses).
//
// The cut came first once. With no servers there, resolveNSAddresses needs the
// cut's NS RRset, and for a forwarded root whose root NS had expired that was
// `no nameservers for zone ""` before the forward was consulted (#722).
func (imr *Imr) serversForQuestion(qname string, qtype uint16) (zone string, servers map[string]*cache.AuthServer, serverless bool, err error) {
	if z := imr.ownZoneFor(qname, qtype); z != nil {
		return z.Apex(), nil, true, nil
	}
	if fz := imr.forwardZoneForQuestion(qname, qtype); fz != nil {
		return fz.Zone, nil, true, nil
	}
	// For, not the bare name: a DS is asked of the parent's servers.
	zone, servers, err = imr.Cache.FindClosestKnownZoneFor(qname, qtype)
	return zone, servers, false, err
}

// setPrivacyStatus tells a client that asked for privacy what it actually got:
// the answer came over an encrypted transport, over cleartext, or out of the
// cache (in which case the resolver asserts nothing about the transport the
// data originally arrived over -- see edns0.PrivacyCached).
//
// The status is only attached when the query carried the PRIVACY option, at
// any level. A client that never asked gets an unchanged response; there is no
// point spending bytes telling it about a mechanism it does not implement.
//
// The OPT is created with the query's DO bit rather than a hardcoded false:
// the response OPT must mirror DO (RFC 3225 §3), and the flag-bit code this
// replaced quietly cleared it whenever it was the thing that built the OPT.
func (imr *Imr) setPrivacyStatus(m *dns.Msg, msgoptions *edns0.MsgOptions, status edns0.PrivacyStatus) {
	if m == nil || msgoptions == nil || !msgoptions.HasPrivacy {
		return
	}
	if m.IsEdns0() == nil {
		m.SetEdns0(dns.DefaultMsgSize, msgoptions.DO)
	}
	if err := edns0.AddPrivacyStatusToMessage(m, status); err != nil {
		imr.lgImr().Error("failed to attach PRIVACY option to response", "err", err, "status", status.String())
	}
}

// privacyStatusFor maps the transport an answer actually arrived over onto the
// response-direction PRIVACY status.
func privacyStatusFor(transport core.Transport) edns0.PrivacyStatus {
	if core.IsEncryptedTransport(transport) {
		return edns0.PrivacyEncrypted
	}
	return edns0.PrivacyCleartext
}

// privacyUnavailableZone is the zone a strict-privacy failure belongs to: the
// one the error names (PrivacyUnavailableError), else fallback. The responder
// passes the zone it started from, which is right only when the walk never
// left it: a referral followed on the way made the EDE name the parent (#776).
func privacyUnavailableZone(err error, fallback string) string {
	var pe *PrivacyUnavailableError
	if errors.As(err, &pe) && pe.Zone != "" {
		return pe.Zone
	}
	return fallback
}

// attachPrivacyUnavailableEDE turns a strict-privacy dead end into the
// response the client asked for: SERVFAIL carrying EDE
// EDEPrivacyRequestedUnavailable, naming the zone whose servers offered no
// encrypted transport.
//
// Shared by both paths that can hit that dead end -- the direct query and the
// one that first has to resolve NS addresses. Without it the second path
// answered a bare SERVFAIL, indistinguishable from any other failure, for a
// client that had explicitly asked to be told why.
func attachPrivacyUnavailableEDE(m, r *dns.Msg, zone string, msgoptions *edns0.MsgOptions) {
	m.SetRcode(r, dns.RcodeServerFailure)
	// An EDE has nowhere to live in a response to a query that carried no OPT.
	if r.IsEdns0() == nil {
		return
	}
	// Wording covers both ways to reach this: no encrypted transport was
	// available at all, and every encrypted transport that was available
	// failed. "Only unencrypted transport available" was true of the first and
	// a lie about the second -- DoT was tried, it just never answered.
	edeText := "Strict privacy requested but no answer was obtainable over an encrypted transport"
	if zone != "" {
		edeText += fmt.Sprintf(" for zone %s", zone)
	}
	edns0.AttachEDEToResponseWithText(m, edns0.EDEPrivacyRequestedUnavailable, edeText, msgoptions.DO)
}

func (imr *Imr) Responder(ctx context.Context, w dns.ResponseWriter, r *dns.Msg, qname string, qtype uint16, msgoptions *edns0.MsgOptions) {
	// A client's query: the answers it causes are counted under its privacy
	// level (see trafficClass), except those of the resolver's own lookups
	// inside it, which mark themselves.
	ctx = withClientQuery(ctx)
	// One set of minimisation counters for the client's request, shared by
	// every lookup below (design section 6), as in imrQuery.
	if imr.qminOn() {
		ctx = imr.withQmin(ctx)
	}
	m := new(dns.Msg)
	m.RecursionAvailable = true

	// A response to an EDNS query carries an OPT (RFC 6891 §6.1.1). Attached
	// HERE, once, at the only point every exit from this function shares:
	// there are more than a dozen w.WriteMsg(m) below, on cache hits, on
	// negative answers, on SERVFAIL, and each would otherwise have to
	// remember.
	//
	// They did not. imr answered DO-bit queries with ADDITIONAL: 0 and no OPT
	// at all, and got one only where something else happened to build it --
	// an EDE, a PRIVACY status, a KeyState -- which is why the DNSKEY probe
	// carried an OPT and the DS, NS and SOA probes beside it did not. A client
	// that asked with EDNS and is answered without it has been told the server
	// does not speak EDNS, so a strict resolver downgrades to plain DNS,
	// drops the DO bit, and stops validating.
	//
	// EnsureResponseOPT is a no-op when the query carried no OPT (a plain-DNS
	// query gets a plain-DNS reply) and when m already has one, so the later
	// EDE and PRIVACY paths keep working unchanged: they find this OPT and
	// append their options to it rather than building a second.
	//
	// The authoritative responder has called this since it was written; only
	// the recursive one never did.
	edns0.EnsureResponseOPT(m, r, dns.DefaultMsgSize)

	// RFC 9824 section 5.1: a responder implementing the signalling scheme
	// "will set the Compact Answers OK EDNS header flag" in responses to
	// queries that carried it, and for nonexistent names "will additionally
	// set the response code field to NXDOMAIN". Two separate acts: the flag
	// says this responder speaks CO, the rcode is what CO then buys. Echoed
	// here, once, so every exit below carries it -- a client that gets NOERROR
	// back from a CO-speaking resolver knows it means NODATA and not an
	// untranslated compact denial.
	if msgoptions.CO {
		edns0.SetCO(m)
	}

	crrset := imr.Cache.Get(qname, qtype)
	if crrset != nil {
		// Strict privacy: cached data that arrived over an unencrypted
		// transport cannot be served, so drop the hit and re-query. An
		// opportunistic client accepted cleartext and keeps the cache hit.
		if msgoptions.Privacy == edns0.PrivacyStrict && !core.IsEncryptedTransport(crrset.Transport) {
			imr.lgImr().Debug("ImrResponder: strict privacy requested but cached data came over unencrypted transport, skipping cache", "qname", qname, "qtype", dns.TypeToString[qtype], "transport", core.TransportToString[crrset.Transport])
			crrset = nil // Force query over encrypted transport
		}
	}
	// qname is a CNAME and the whole chain is in the cache: answer from its
	// links (serveChain). A chain that is not complete in the cache falls
	// through to be resolved.
	if crrset == nil && followsCNAME(ctx, qtype) && imr.serveChain(ctx, w, r, m, qname, qtype, msgoptions, edns0.PrivacyCached, 0) == chainServed {
		return
	}
	// Optional fast return for indirect cache hits. By default
	// Responder falls through to a full iterative query for
	// Referral/Glue/Hint entries (to get DNSSEC signatures). With
	// UpgradeIndirectCacheHits=false, return the cached data if it
	// answers the question — same trade-off as Query's branch.
	if crrset != nil && !imr.upgradeIndirectCacheHits() &&
		(crrset.Context == cache.ContextReferral ||
			crrset.Context == cache.ContextGlue ||
			crrset.Context == cache.ContextHint) &&
		crrset.RRset != nil && crrset.RRset.RRtype == qtype {
		imr.lgImr().Debug("ImrResponder: returning cached indirect data (UpgradeIndirectCacheHits=false)", "qname", qname, "qtype", dns.TypeToString[qtype], "context", cache.CacheContextToString[crrset.Context])
		imr.serveCachedPositive(ctx, w, r, m, qname, qtype, crrset, msgoptions)
		return
	}
	// DS records are exclusively published at the parent zone, so a
	// cached DS entry with ContextReferral (the canonical path: we
	// learned it from the parent's referral in handleReferral) IS the
	// authoritative answer. Serve it directly rather than asking the
	// parent again for what it already told us. (This branch predates
	// the iterative loop below asking the parent at all: it used to
	// take the qname's OWN servers, e.g. net.'s for `net DS`, and hand
	// the client their NODATA for a DS sitting in cache as secure.)
	if crrset != nil && qtype == dns.TypeDS && crrset.Context == cache.ContextReferral &&
		crrset.RRset != nil && crrset.RRset.RRtype == dns.TypeDS && len(crrset.RRset.RRs) > 0 {
		imr.serveCachedPositive(ctx, w, r, m, qname, qtype, crrset, msgoptions)
		return
	}
	if crrset != nil {
		switch {
		case crrset.Rcode == uint8(dns.RcodeNameError) && crrset.Context == cache.ContextNXDOMAIN:
			crrset = imr.revalidateDenial(ctx, crrset, msgoptions)
			if servfail, ede := imr.denialServfail(crrset, msgoptions); servfail {
				writeDenialServfail(w, r, m, ede)
				return
			}
			m.SetRcode(r, negativeRcode(crrset, msgoptions))
			negStart := len(m.Ns)
			if !appendNegAuthorityToMessage(m, crrset.NegAuthority, msgoptions) && crrset.RRset != nil {
				AppendSOAToMessage(crrset.RRset, msgoptions, m)
			}
			// Served straight from the entry, so the proof carries the
			// entry's remaining lifetime like any other cached record.
			applyRemainingTTL(m.Ns, negStart, crrset.RemainingTTL(cache.Now()))
			// if dnssec_ok && len(crrset.NegAuthority) > 0 && imr.Cache.ValidateNegativeResponse(ctx, qname, qtype, crrset.NegAuthority, imr.IterativeDNSQueryFetcher()) {
			//	m.AuthenticatedData = true
			// } else if crrset.Validated {
			//	m.AuthenticatedData = true
			// }
			m.AuthenticatedData = negativeAD(crrset, r, msgoptions)
			attachNegativeEDE(m, msgoptions, crrset, r)
			imr.setPrivacyStatus(m, msgoptions, edns0.PrivacyCached)
			w.WriteMsg(m)
			return
		// No qtype exclusion. This case once read `&& qtype != dns.TypeSOA`,
		// which sent exactly the SOA queries down the fall-through path below:
		// out of this switch, into a fresh iterative resolution, and back into
		// the cache from there -- where the negative entry's proof SOA was
		// handed back as though it were an answer. SOA is also the qtype a
		// validator uses to locate a zone apex, so the one qtype excluded here
		// was the one whose wrong answer made a client conclude that an
		// ordinary name was a zone cut.
		//
		// Whether an entry is negative is carried by its Context, which is
		// tested here. The qtype says nothing about it: a SOA query for a name
		// that HAS one is cached as ContextAnswer and handled by the case
		// below.
		case crrset.Rcode == uint8(dns.RcodeSuccess) && crrset.Context == cache.ContextNoErrNoAns:
			crrset = imr.revalidateDenial(ctx, crrset, msgoptions)
			if servfail, ede := imr.denialServfail(crrset, msgoptions); servfail {
				writeDenialServfail(w, r, m, ede)
				return
			}
			m.SetRcode(r, dns.RcodeSuccess)
			negStart := len(m.Ns)
			if !appendNegAuthorityToMessage(m, crrset.NegAuthority, msgoptions) && crrset.RRset != nil {
				AppendSOAToMessage(crrset.RRset, msgoptions, m)
			}
			// Served straight from the entry, so the proof carries the
			// entry's remaining lifetime like any other cached record.
			applyRemainingTTL(m.Ns, negStart, crrset.RemainingTTL(cache.Now()))
			// if dnssec_ok && len(crrset.NegAuthority) > 0 && imr.Cache.ValidateNegativeResponse(ctx, qname, qtype, crrset.NegAuthority, imr.IterativeDNSQueryFetcher()) {
			//	m.AuthenticatedData = true
			// } else if crrset.Validated {
			//	m.AuthenticatedData = true
			// }
			m.AuthenticatedData = negativeAD(crrset, r, msgoptions)
			attachNegativeEDE(m, msgoptions, crrset, r)
			imr.setPrivacyStatus(m, msgoptions, edns0.PrivacyCached)
			w.WriteMsg(m)
			return
		case crrset.Rcode == uint8(dns.RcodeSuccess) && crrset.Context == cache.ContextAnswer &&
			crrset.RRset != nil && crrset.RRset.RRtype == qtype:
			// Same verdict-to-response rule as a fresh answer
			// (ProcessAuthDNSResponse, dispositionFor).
			imr.serveCachedPositive(ctx, w, r, m, qname, qtype, crrset, msgoptions)
			return
		}
	}

	m.SetRcode(r, dns.RcodeServerFailure)
	if msgoptions.RD {
		imr.lgImr().Debug("ImrResponder: not in cache, querying", "qname", qname, "qtype", dns.TypeToString[qtype])
		maxiter := 12

		for {
			if maxiter <= 0 {
				imr.lgImr().Warn("ImrResponder: max iterations reached, giving up")
				return
			} else {
				maxiter--
			}
			// For, not the bare name: a DS is PARENT-side data, and asking the
			// qname's own servers for it got REFUSED from a child that is not
			// also the parent, and a SERVFAIL for the client (#150). A
			// forwarded question has no servers here, and needs none; nor
			// does one this server answers from its own zone.
			bestmatch, authservers, serverless, err := imr.serversForQuestion(qname, qtype)
			if err != nil {
				// resp.Error = true
				// resp.ErrorMsg = fmt.Sprintf("Error from FindClosestKnownZone: %v", err)
				// m.SetRcode(r, dns.RcodeServerFailure)
				w.WriteMsg(m)
				return
			}
			imr.lgImr().Debug("ImrResponder: best zone match", "qname", qname, "bestmatch", bestmatch, "serverless", serverless)

			switch {
			case len(authservers) == 0 && !serverless:
				// Use helper function to resolve NS addresses
				// Note: The callback is called after processing each A/AAAA response.
				// We try the query for each address we discover, similar to the original code.
				// A strict-privacy dead end hit inside the callback is
				// remembered rather than returned: a later address may still
				// produce an answer, and only if none does is this the reason
				// the query failed. Losing it made the responder answer a bare
				// SERVFAIL here while the direct path below answered with the
				// EDE, for the same failure.
				var privacyErr error
				done, err := imr.resolveNSAddresses(ctx, bestmatch, qname, qtype, authservers, func(authservers map[string]*cache.AuthServer) (bool, error) {
					// Try querying with the current set of authservers
					rrset, rcode, context, transport, err := imr.IterativeDNSQueryInZone(ctx, qname, qtype, authservers, bestmatch, false, msgoptions.Privacy)
					if err != nil {
						if errors.Is(err, ErrPrivacyUnavailable) {
							privacyErr = err
						}
						imr.lgImr().Error("IterativeDNSQuery failed", "err", err)
						return false, nil // Continue trying with next address
					}
					done, err := imr.ProcessAuthDNSResponse(ctx, qname, qtype, rrset, rcode, context, msgoptions, m, w, r, transport)
					if err != nil {
						return true, err // Error occurred, stop trying
					}
					if done {
						return true, nil // Success, stop trying
					}
					return false, nil // Continue trying with next address
				})
				if err != nil {
					if errors.Is(err, ErrPrivacyUnavailable) {
						attachPrivacyUnavailableEDE(m, r, privacyUnavailableZone(err, bestmatch), msgoptions)
					} else {
						m.SetRcode(r, dns.RcodeServerFailure)
					}
					w.WriteMsg(m)
					return
				}
				if done {
					return
				}
				// If we get here, we tried all responses without finding a usable address
				imr.lgImr().Warn("ImrResponder: failed to resolve query using any nameserver address", "qname", qname, "qtype", dns.TypeToString[qtype])
				if privacyErr != nil {
					attachPrivacyUnavailableEDE(m, r, privacyUnavailableZone(privacyErr, bestmatch), msgoptions)
				} else {
					m.SetRcode(r, dns.RcodeServerFailure)
				}
				w.WriteMsg(m)
				return
			}

			imr.lgImr().Debug("ImrResponder: sending query to authservers", "qname", qname, "qtype", dns.TypeToString[qtype], "count", len(authservers), "zone", bestmatch)
			rrset, rcode, context, transport, err := imr.IterativeDNSQueryInZone(ctx, qname, qtype, authservers, bestmatch, false, msgoptions.Privacy)
			// log.Printf("Recursor: response from AuthDNSQuery: rcode: %d, err: %v", rrset, rcode, err)
			if err != nil {
				// Strict privacy was requested and no encrypted transport was
				// available: SERVFAIL + EDE, rather than quietly leaking the
				// query in cleartext.
				if errors.Is(err, ErrPrivacyUnavailable) {
					attachPrivacyUnavailableEDE(m, r, privacyUnavailableZone(err, bestmatch), msgoptions)
					w.WriteMsg(m)
					return
				}
				w.WriteMsg(m)
				return
			}
			done, err := imr.ProcessAuthDNSResponse(ctx, qname, qtype, rrset, rcode, context, msgoptions, m, w, r, transport)
			if err != nil {
				return
			}
			if done {
				return
			}
			continue
		}
	} else {
		imr.lgImr().Debug("not in cache and RD bit is not set, refusing", "qname", qname, "qtype", dns.TypeToString[qtype])
		m.SetRcode(r, dns.RcodeRefused)
		m.Ns = append(m.Ns, &dns.TXT{
			Hdr: dns.RR_Header{Name: qname, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 3600},
			Txt: []string{"not in cache, and RD bit not set"},
		})
		w.WriteMsg(m)
		return
	}
}

// returns true if we have a response (i.e. we're done), false if we have an error
// all errors are treated as "done"
func (imr *Imr) ProcessAuthDNSResponse(ctx context.Context, qname string, qtype uint16, rrset *core.RRset, rcode int, context cache.CacheContext, msgoptions *edns0.MsgOptions, m *dns.Msg, w dns.ResponseWriter, r *dns.Msg, transport core.Transport) (bool, error) {
	imr.lgImr().Debug("ProcessAuthDNSResponse", "qname", qname, "rcode", rcode, "context", context, "DO", msgoptions.DO, "CD", msgoptions.CD)
	// qname is a CNAME, and what came back is the data or the denial at the
	// chain's last name: the answer is the chain, built from its cached links
	// (serveChain). This query has just fetched them, so an entry that has
	// expired since -- a record with TTL 0 is stored already expired -- still
	// counts (freshChainGrace). An RRset owned by qname itself is its own
	// answer.
	//
	// When the chain cannot be put together, or data owned by another name
	// came back with no chain to it, the answer is a SERVFAIL: the data alone
	// would answer a different name than the one asked.
	if followsCNAME(ctx, qtype) && (rrset == nil || len(rrset.RRs) == 0 || !core.EqualNames(rrset.Name, qname)) {
		outcome := imr.serveChain(ctx, w, r, m, qname, qtype, msgoptions, privacyStatusFor(transport), imr.freshChainGrace())
		if outcome == chainServed {
			return true, nil
		}
		if outcome == chainIncomplete || (rrset != nil && len(rrset.RRs) > 0) {
			imr.lgImr().Debug("ProcessAuthDNSResponse: a CNAME chain was followed but cannot be answered from its links",
				"qname", qname, "qtype", dns.TypeToString[qtype])
			m.Answer, m.Ns = nil, nil
			m.SetRcode(r, dns.RcodeServerFailure)
			w.WriteMsg(m)
			return true, nil
		}
	}
	m.SetRcode(r, rcode)
	if rrset != nil {
		imr.lgImr().Debug("ProcessAuthDNSResponse: received response from IterativeDNSQuery", "count", len(rrset.RRs))
		// The TTL on the wire is what is LEFT of the entry's lifetime.
		//
		// This RRset may have come off the wire moments ago or out of the
		// cache consult inside IterativeDNSQuery, and there is no flag here
		// that says which -- so ask the cache, which knows either way. Fresh
		// data was cached before it was returned, so its entry is seconds old
		// and the remaining lifetime is the full TTL; cached data gets what
		// actually remains. A miss (evicted underneath us) falls back to the
		// records as they are.
		//
		// Without this a downstream cache re-armed to the full TTL on every
		// fetch, so nothing this resolver served ever expired.
		//
		// Keyed on rrset.Name rather than the qname: after a CNAME chase the
		// records being served are the target's, cached under the target's
		// name, and that is the entry whose lifetime they carry. The two
		// coincide for an ordinary answer, wildcard expansions included --
		// the owner off the wire IS the qname. A key that misses falls back
		// to the stored TTLs, which is what this path did for every answer
		// before.
		//
		// Read with freshEntry, not Get: an answer with TTL 0, or one its
		// proof gives a lifetime of 0, is stored already expired, and is
		// still the answer to the query that fetched it. Its verdict and the
		// proof kept with it are read from the same entry, below.
		entry := imr.freshEntry(rrset.Name, rrset.RRtype)
		if c := entry; c != nil {
			m.Answer = c.ServeRRs(rrset.RRs, cache.Now())
			if msgoptions.DO {
				m.Answer = append(m.Answer, c.ServeRRs(rrset.RRSIGs, cache.Now())...)
			}
		} else {
			m.Answer = rrset.RRs
			if msgoptions.DO {
				m.Answer = append(m.Answer, rrset.RRSIGs...)
			}
		}
		// The PRIVACY status is attached on the paths that actually SERVE this
		// answer, below, not here. Validation runs between the two, and a
		// failure turns m into a SERVFAIL whose Answer is cleared -- but the
		// OPT lives in Extra and survives that, so a status attached up here
		// rode out on a response carrying no answer at all. SERVFAIL is
		// status-less by design: there is no served data whose privacy could
		// be reported, and the EDE is the signal.
		//
		// What is reported is the transport the answer actually arrived over.
		// One imprecision: IterativeDNSQuery reports the recorded transport
		// for data it served from its own cache (a CNAME hop, say), so such an
		// answer is reported as encrypted/cleartext rather than as
		// PrivacyCached. Under strict privacy that is still accurate -- cached
		// data that arrived over cleartext is not served at all -- and
		// reporting the recorded transport is never a claim of MORE privacy
		// than the data got. Only Responder's own cache short-circuits,
		// above, can say "from cache" without qualification.
		//
		// The verdict is the validation's, whatever the client asked for: DO
		// decides what the answer carries, not whether it is judged. handleAnswer
		// has normally just validated this RRset and cached the verdict; reuse
		// it unless it is one that says "could not tell yet".
		vstate := cache.ValidationStateNone
		var edeCode uint16
		var edeText string
		if imr.Cache != nil {
			if c := entry; c != nil && verdictReusable(c.State) {
				vstate, edeCode, edeText = c.State, c.EDECode, c.EDEText
			} else {
				// With the proof kept for an answer synthesized from a
				// wildcard.
				var proof []*core.RRset
				if entry != nil {
					proof = entry.WildcardProof
				}
				v, err := imr.Cache.ValidateAnswer(ctx, rrset, proof, imr.IterativeDNSQueryFetcher())
				vstate, edeCode, edeText = v.State, v.EDECode, v.EDEText
				if err != nil && !msgoptions.CD {
					imr.lgImr().Error("failed to validate RRset", "qname", qname, "qtype", dns.TypeToString[qtype], "err", err)
					m.Answer = nil
					m.Ns = nil
					m.SetRcode(r, dns.RcodeServerFailure)
					if r.IsEdns0() != nil {
						edns0.AttachEDEToResponse(m, edns0.EDEDNSSECBogus)
					}
					w.WriteMsg(m)
					return false, err
				}
			}
		}
		disp, ede := imr.dispositionFor(vstate, edeCode, len(rrset.RRSIGs) > 0, msgoptions)
		switch disp {
		case answerServeSecure:
			m.AuthenticatedData = adWanted(r, msgoptions)
		case answerServfail:
			m.Answer = nil
			m.Ns = nil
			m.SetRcode(r, dns.RcodeServerFailure)
			if vstate == cache.ValidationStateBogus && edeCode == 0 {
				// Record the verdict on the entry, and take its more specific EDE.
				if code, text := imr.Cache.MarkRRsetBogus(qname, qtype, rrset, msgoptions.DO); code != 0 {
					ede, edeText = code, text
				}
			}
			if r.IsEdns0() != nil {
				if edeText != "" {
					edns0.AttachEDEToResponseWithText(m, ede, edeText, msgoptions.DO)
				} else {
					edns0.AttachEDEToResponse(m, ede)
				}
			}
			w.WriteMsg(m)
			return true, nil
		}
		appendWildcardProof(m, entry, msgoptions)
		attachAnswerEDE(m, r, vstate, edeCode, edeText, msgoptions)
		imr.setPrivacyStatus(m, msgoptions, privacyStatusFor(transport))
		w.WriteMsg(m)
		return true, nil
	}
	// A negative answer was fetched over a transport just as a positive one
	// was, so it carries the same status. Omitting it here was a hole a client
	// could not read as anything but "the resolver ignored my request": the
	// cached-negative paths in Responder do attach PrivacyCached, and the
	// migration note tells a strict client to treat a missing status as a
	// resolver that did not honor the option.
	//
	// The SERVFAIL paths above stay status-less on purpose -- there the EDE is
	// the signal, and there is no transport whose privacy could be reported.
	switch context {
	case cache.ContextNXDOMAIN:
		// handleNegative has just cached this denial, and the entry is what
		// says whether it is a compact one. Read ONCE and handed to
		// serveNegativeResponse: two independent Gets could disagree if the
		// entry were evicted between them, and the rcode and the proof would
		// then come from different answers. Read with freshDenial, not Get:
		// a denial with TTL 0 is stored already expired, and is still the
		// answer to this query. A miss has no verdict, and below a trust
		// anchor it is SERVFAIL (freshDenialServfail). Elsewhere, and with
		// CD, it is the NXDOMAIN the context stands for and nothing else:
		// with no entry, serveNegativeResponse would build the authority
		// section from the client's own query.
		cached := imr.freshDenial(qname, qtype, context)
		if servfail, ede := imr.freshDenialServfail(qname, cached, msgoptions); servfail {
			writeDenialServfail(w, r, m, ede)
			return true, nil
		}
		rc := dns.RcodeNameError
		if cached != nil {
			rc = negativeRcode(cached, msgoptions)
		}
		m.SetRcode(r, rc)
		if cached != nil {
			imr.serveNegativeResponse(ctx, qname, qtype, msgoptions, m, r, cached)
		}
		imr.setPrivacyStatus(m, msgoptions, privacyStatusFor(transport))
		w.WriteMsg(m)
		return true, nil
	case cache.ContextReferral:
		// continue // if all is good we will now hit the new referral and get further
		return false, nil
	case cache.ContextNoErrNoAns:
		cached := imr.freshDenial(qname, qtype, context)
		if servfail, ede := imr.freshDenialServfail(qname, cached, msgoptions); servfail {
			writeDenialServfail(w, r, m, ede)
			return true, nil
		}
		m.SetRcode(r, dns.RcodeSuccess)
		if cached != nil {
			imr.serveNegativeResponse(ctx, qname, qtype, msgoptions, m, r, cached)
		}
		imr.setPrivacyStatus(m, msgoptions, privacyStatusFor(transport))
		w.WriteMsg(m)
		return true, nil
	}
	return false, nil
}

// freshEntry reads the cache entry for <name, t> that the query being answered
// has just made or read. An entry that expired less than one query budget ago
// still counts (freshChainGrace), as for the links of a CNAME chain: a record
// with TTL 0 is stored already expired.
func (imr *Imr) freshEntry(name string, t uint16) *cache.CachedRRset {
	c := imr.Cache.Peek(name, t)
	if c != nil && c.Expiration.Before(cache.Now().Add(-imr.freshChainGrace())) {
		return nil
	}
	return c
}

// freshDenial reads back, through freshEntry, the denial of kind for <qname,
// qtype> that the query being answered has just stored (handleNegative) or
// read. It is nil when the entry is gone, or is not a denial of that kind:
// another query has stored something else there since, which says nothing
// about the denial this one fetched.
//
// The read can miss. A denial with TTL 0 is stored already expired, and a
// concurrent query's Get for the same name drops it. In a full cache a
// concurrent query's new entry evicts the entry that expires first, which can
// be this one, whatever its TTL.
func (imr *Imr) freshDenial(qname string, qtype uint16, kind cache.CacheContext) *cache.CachedRRset {
	if testHookFreshDenial != nil {
		testHookFreshDenial(qname, qtype)
	}
	if c := imr.freshEntry(qname, qtype); c != nil && c.Context == kind {
		return c
	}
	return nil
}

// testHookFreshDenial, when set, runs in freshDenial before the denial is
// read back. A test removes or replaces the entry there, in the window in
// which another query's Get or store can.
var testHookFreshDenial func(qname string, qtype uint16)

// negativeRcode is the rcode a cached negative entry is served with to THIS
// client.
//
// An RFC 9824 compact denial proves that a name does not exist with an NSEC
// owned by the name itself. Read by a validator that knows NXNAME, that NSEC
// means NXDOMAIN; read by one that does not, it says the name exists, and an
// NXDOMAIN beside it is a contradiction the validator rejects. So the entry is
// cached as what the proof means, and the rcode follows the client:
//
//	no DO       NXDOMAIN  the NSEC is not sent, so nothing contradicts it
//	DO, no CO   NOERROR   the NSEC goes to a validator that reads it as existence
//	DO and CO   NXDOMAIN  the client said it reads NXNAME
//
// That is the rule the authoritative side applies in addCDEResponse, for the
// same reason. Every other entry is served with the rcode it was cached with.
func negativeRcode(c *cache.CachedRRset, msgoptions *edns0.MsgOptions) int {
	if c.CompactDenial && msgoptions.DO && !msgoptions.CO {
		return dns.RcodeSuccess
	}
	return int(c.Rcode)
}

func AppendSOAToMessage(soa *core.RRset, msgoptions *edns0.MsgOptions, m *dns.Msg) {
	if soa == nil || m == nil {
		return
	}
	for _, rr := range soa.RRs {
		if rr == nil {
			continue
		}
		m.Ns = append(m.Ns, dns.Copy(rr))
	}
	if msgoptions.DO {
		for _, sig := range soa.RRSIGs {
			if sig == nil {
				continue
			}
			m.Ns = append(m.Ns, dns.Copy(sig))
		}
	}
}

func appendNegAuthorityToMessage(m *dns.Msg, neg []*core.RRset, msgoptions *edns0.MsgOptions) bool {
	if m == nil || len(neg) == 0 {
		return false
	}
	var appended bool
	for _, set := range neg {
		if set == nil {
			continue
		}
		// Without DO the client gets the SOA and nothing else. The NSEC and
		// NSEC3 in a cached proof are DNSSEC records like the RRSIGs beside
		// them, and a client that did not set DO is not to be sent any of
		// them (RFC 3225 §3). Gating the signatures alone, as this did, sent
		// the NSEC to every client on every cache hit.
		if !msgoptions.DO && set.RRtype != dns.TypeSOA {
			continue
		}
		for _, rr := range set.RRs {
			if rr == nil {
				continue
			}
			m.Ns = append(m.Ns, dns.Copy(rr))
			appended = true
		}
		if msgoptions.DO {
			for _, sig := range set.RRSIGs {
				if sig == nil {
					continue
				}
				m.Ns = append(m.Ns, dns.Copy(sig))
				appended = true
			}
		}
	}
	return appended
}

func buildNegAuthorityFromMsg(src *dns.Msg) []*core.RRset {
	if src == nil || len(src.Ns) == 0 {
		return nil
	}
	type key struct {
		name   string
		rrtype uint16
	}
	var order []key
	sets := make(map[key]*core.RRset)
	get := func(name string, rrtype uint16) *core.RRset {
		k := key{dns.CanonicalName(name), rrtype}
		if rs, ok := sets[k]; ok {
			return rs
		}
		rs := &core.RRset{Name: k.name, Class: dns.ClassINET, RRtype: rrtype}
		sets[k] = rs
		order = append(order, k)
		return rs
	}
	for _, raw := range src.Ns {
		if raw == nil {
			continue
		}
		switch rr := raw.(type) {
		case *dns.RRSIG:
			set := get(rr.Header().Name, rr.TypeCovered)
			set.RRSIGs = append(set.RRSIGs, dns.Copy(rr))
		default:
			set := get(raw.Header().Name, raw.Header().Rrtype)
			set.RRs = append(set.RRs, dns.Copy(raw))
		}
	}
	var out []*core.RRset
	for _, k := range order {
		if rs := sets[k]; rs != nil && (len(rs.RRs) > 0 || len(rs.RRSIGs) > 0) {
			out = append(out, rs)
		}
	}
	return out
}

// applyRemainingTTL rewrites the TTL of the records a serve helper just
// appended to a message section, from index start onward.
//
// AppendSOAToMessage and appendNegAuthorityToMessage both dns.Copy what they
// append, so this edits the message and never the cache. A negative proof is
// cached data like any other: served with its original TTL on every hit, it
// re-arms a downstream cache's negative entry forever.
func applyRemainingTTL(sect []dns.RR, start int, ttl uint32) {
	for i := start; i < len(sect); i++ {
		if sect[i] != nil {
			sect[i].Header().Ttl = ttl
		}
	}
}

func (imr *Imr) serveNegativeResponse(ctx context.Context, qname string, qtype uint16, msgoptions *edns0.MsgOptions, resp *dns.Msg, src *dns.Msg, cached *cache.CachedRRset) bool {
	if resp == nil {
		return false
	}

	// CD without DO: the SOA and nothing else, as before. CD WITH DO still
	// gets the proof -- CD means "do not validate on my behalf" (RFC 4035
	// section 3.2.2), not "do not send me the records", and stripping them
	// here made this path disagree with the cached-answer path in
	// Responder, which never consulted CD. On a compact denial the
	// disagreement was not cosmetic: negativeRcode downgrades to NOERROR
	// precisely BECAUSE the client is about to see the owner=qname NSEC, so
	// dropping that NSEC left a +cd +dnssec client with NOERROR and no proof
	// at all for a name that does not exist.
	if msgoptions.CD && !msgoptions.DO {
		if cached != nil && cached.RRset != nil {
			start := len(resp.Ns)
			AppendSOAToMessage(cached.RRset, msgoptions, resp)
			applyRemainingTTL(resp.Ns, start, cached.RemainingTTL(cache.Now()))
			return true
		}
		appendSOAFromMsg(src, msgoptions, resp)
		return true
	}

	if !msgoptions.DO {
		if cached != nil && cached.RRset != nil {
			start := len(resp.Ns)
			AppendSOAToMessage(cached.RRset, msgoptions, resp)
			applyRemainingTTL(resp.Ns, start, cached.RemainingTTL(cache.Now()))
			resp.AuthenticatedData = negativeAD(cached, src, msgoptions)
			attachNegativeEDE(resp, msgoptions, cached, src)
			return true
		}
		attachNegativeEDE(resp, msgoptions, cached, src)
		appendSOAFromMsg(src, msgoptions, resp)
		return true
	}

	var neg []*core.RRset
	if cached != nil && len(cached.NegAuthority) > 0 {
		neg = cached.NegAuthority
		start := len(resp.Ns)
		if appendNegAuthorityToMessage(resp, neg, msgoptions) {
			applyRemainingTTL(resp.Ns, start, cached.RemainingTTL(cache.Now()))
			if cached.State == cache.ValidationStateSecure && msgoptions.DO {
				resp.AuthenticatedData = true
			}
			attachNegativeEDE(resp, msgoptions, cached, src)
			return true
		}
	}
	if cached != nil && cached.RRset != nil {
		start := len(resp.Ns)
		AppendSOAToMessage(cached.RRset, msgoptions, resp)
		applyRemainingTTL(resp.Ns, start, cached.RemainingTTL(cache.Now()))
		if cached.State == cache.ValidationStateSecure {
			resp.AuthenticatedData = true
		}
		attachNegativeEDE(resp, msgoptions, cached, src)
		return true
	}
	neg = buildNegAuthorityFromMsg(src)
	if len(neg) > 0 && appendNegAuthorityToMessage(resp, neg, msgoptions) {
		// if msgoptions.DO && imr.Cache.ValidateNegativeResponse(ctx, qname, qtype, neg, imr.IterativeDNSQueryFetcher()) {
		//	resp.AuthenticatedData = true
		//}
		if cached != nil {
			resp.AuthenticatedData = cached.State == cache.ValidationStateSecure
		}
		attachNegativeEDE(resp, msgoptions, cached, src)
		return true
	}
	attachNegativeEDE(resp, msgoptions, cached, src)
	appendSOAFromMsg(src, msgoptions, resp)
	return true
}

func attachNegativeEDE(resp *dns.Msg, msgoptions *edns0.MsgOptions, cached *cache.CachedRRset, req *dns.Msg) {
	if resp == nil || cached == nil || cached.EDECode == 0 {
		return
	}
	// Only attach EDE if the original request had EDNS0
	if req != nil && req.IsEdns0() != nil {
		edns0.AttachEDEToResponseWithText(resp, cached.EDECode, cached.EDEText, msgoptions.DO)
	}
}

func appendSOAFromMsg(r *dns.Msg, msgoptions *edns0.MsgOptions, m *dns.Msg) {
	if r == nil || len(r.Ns) == 0 {
		return
	}
	var soaRRset *core.RRset
	for _, rr := range r.Ns {
		switch rr.Header().Rrtype {
		case dns.TypeSOA:
			if soaRRset == nil {
				soaRRset = &core.RRset{Name: rr.Header().Name, RRtype: dns.TypeSOA}
			}
			soaRRset.RRs = append(soaRRset.RRs, rr)
		case dns.TypeRRSIG:
			if sig, ok := rr.(*dns.RRSIG); ok && sig.TypeCovered == dns.TypeSOA {
				if soaRRset == nil {
					soaRRset = &core.RRset{Name: rr.Header().Name, RRtype: dns.TypeSOA}
				}
				soaRRset.RRSIGs = append(soaRRset.RRSIGs, rr)
			}
		}
	}
	if soaRRset != nil {
		AppendSOAToMessage(soaRRset, msgoptions, m)
	}
}

// parseTrustAnchorsFromConfig parses trust anchors from config and file into maps keyed by zone name.
// Returns maps of DS and DNSKEY trust anchors.
//
// trust-anchor-ds and trust-anchor-dnskey may each hold several records, one
// per line (a YAML block scalar), and trust-anchor-file any number. When the
// config names no anchor at all, the compiled-in IANA root anchor is used if
// the root is the IANA root as far as the config can tell (RootAnchorFallback).
// Where the config may lead to another root (a root-hints file, a forward or a
// stub for "."), nothing is returned: initializeImrTrustAnchors decides, from
// the keys that root serves (rootAnchorByProbe).
//
// New (loadConfiguredTrustAnchors) and Start (initializeImrTrustAnchors)
// both read the anchors through here, so they cannot disagree about them.
func (imr *Imr) parseTrustAnchorsFromConfig(ic Config) (map[string][]*dns.DS, map[string][]*dns.DNSKEY, error) {
	dsByName := map[string][]*dns.DS{}
	dnskeysByName := map[string][]*dns.DNSKEY{}

	taDS := strings.TrimSpace(ic.TrustAnchorDS)
	taDNSKEY := strings.TrimSpace(ic.TrustAnchorDNSKEY)
	taFile := strings.TrimSpace(ic.TrustAnchorFile)

	if !ic.AnchorConfigured() {
		use, why := ic.RootAnchorFallback()
		if !use {
			// Not decided here: whether the root is the IANA root is a fact
			// about the keys it serves, not about how the config reaches it.
			// initializeImrTrustAnchors fetches them and uses the compiled-in
			// anchor if a key among them matches it and signs the set with a
			// signature valid now (rootAnchorByProbe).
			imr.anchorNotice.Do(func() {
				imr.lgImr().Info("no trust anchor configured, and the root may not be the IANA root:"+
					" the compiled-in IANA root anchor is used if the root serves a key that matches it"+
					" and signs its DNSKEY RRset with a signature valid now, which is checked once the root"+
					" has been fetched", "reason", why)
			})
			return dsByName, dnskeysByName, nil
		}
		dss, keys, err := rootAnchorSource()
		if err != nil {
			return nil, nil, err
		}
		for _, ds := range dss {
			name := anchorZone(ds.Hdr.Name)
			dsByName[name] = append(dsByName[name], ds)
		}
		for _, k := range keys {
			name := anchorZone(k.Hdr.Name)
			dnskeysByName[name] = append(dnskeysByName[name], k)
		}
		imr.anchorNotice.Do(func() {
			tags := make([]string, 0, len(dss))
			for _, ds := range dss {
				tags = append(tags, fmt.Sprint(ds.KeyTag))
			}
			imr.lgImr().Info("no trust anchor configured: using the compiled-in IANA root trust anchor",
				"zone", ".", "keytags", strings.Join(tags, ","))
		})
		return dsByName, dnskeysByName, nil
	}

	// If DNSKEY TAs are provided, add them directly
	if taDNSKEY != "" {
		keys, err := ParseInlineDNSKEYAnchors(taDNSKEY)
		if err != nil {
			return nil, nil, fmt.Errorf("failed to parse trust-anchor-dnskey: %v", err)
		}
		for _, dk := range keys {
			name := anchorZone(dk.Hdr.Name)
			dnskeysByName[name] = append(dnskeysByName[name], dk)
		}
	}

	// If DS TAs are provided, remember them for matching after fetching the DNSKEY RRset
	if taDS != "" {
		dss, err := ParseInlineDSAnchors(taDS)
		if err != nil {
			return nil, nil, fmt.Errorf("failed to parse trust-anchor-ds: %v", err)
		}
		for _, ds := range dss {
			name := anchorZone(ds.Hdr.Name)
			dsByName[name] = append(dsByName[name], ds)
			imr.lgImr().Info("configured DS trust anchor", "zone", name, "keytag", ds.KeyTag, "digesttype", ds.DigestType)
		}
	}

	// If trust-anchor-file is provided, read and parse all RRs via
	// the shared parser in cache/trustanchor.go. dog +sigchase uses
	// the same parser, so any format quirks are handled in one place.
	if taFile != "" {
		fileDS, fileKeys, err := cache.LoadTrustAnchorsFromFile(taFile, func(format string, args ...any) {
			imr.lgImr().Warn(fmt.Sprintf("trust-anchor-file %s: "+format, append([]any{taFile}, args...)...))
		})
		if err != nil {
			return nil, nil, fmt.Errorf("failed to read trust-anchor-file %q: %v", taFile, err)
		}
		for _, ds := range fileDS {
			name := anchorZone(ds.Hdr.Name)
			dsByName[name] = append(dsByName[name], ds)
		}
		for _, k := range fileKeys {
			name := anchorZone(k.Hdr.Name)
			dnskeysByName[name] = append(dnskeysByName[name], k)
		}
	}

	return dsByName, dnskeysByName, nil
}

// addDirectDNSKEYTrustAnchors adds direct DNSKEY trust anchors to the cache.
func (imr *Imr) addDirectDNSKEYTrustAnchors(dnskeysByName map[string][]*dns.DNSKEY) {
	for name, list := range dnskeysByName {
		imr.lgImr().Info("zone has DNSKEY trust anchors", "zone", name)
		exp := cache.Now().Add(365 * 24 * time.Hour)
		for _, dk := range list {
			imr.lgImr().Info("adding DNSKEY trust anchor", "zone", name, "keyid", dk.KeyTag())
			imr.DnskeyCache.Set(name, dk.KeyTag(), &cache.CachedDnskeyRRset{
				Name:        name,
				Keyid:       dk.KeyTag(),
				State:       cache.ValidationStateSecure,
				TrustAnchor: true,
				Dnskey:      *dk,
				Expiration:  exp,
			})
			imr.lgImr().Info("added DNSKEY trust anchor", "zone", name, "keyid", dk.KeyTag(), "expires", exp)
		}
		imr.markAnchorZoneSecure(name, "DNSKEY")
	}
}

// markAnchorZoneSecure records a trust anchor's zone as vouched for
// (RRsetCacheT.AddTrustAnchorZone) and enters it in the ZoneMap as Secure.
// The anchor says the zone is signed: data in it that does not validate is
// Bogus, whether or not the zone's DNSKEY RRset has been fetched yet. Without
// the entry, data the validator found no Secure key for was served as
// unvalidated.
func (imr *Imr) markAnchorZoneSecure(name, kind string) {
	imr.Cache.AddTrustAnchorZone(name)
	z, exists := imr.Cache.ZoneMap.Get(name)
	if !exists {
		z = &cache.Zone{ZoneName: name}
	}
	z.SetState(cache.ValidationStateSecure)
	imr.Cache.ZoneMap.Set(name, z)
	imr.lgImr().Debug("zone added to ZoneMap as secure via trust anchor", "zone", name, "anchor", kind)
}

// seedDSRRsetFromTrustAnchors seeds the DS RRset from trust anchors into the cache.
func (imr *Imr) seedDSRRsetFromTrustAnchors(anchorName string, dslist []*dns.DS) {
	var rrds []dns.RR
	var minTTL uint32
	for i, ds := range dslist {
		rrds = append(rrds, ds)
		if i == 0 || ds.Hdr.Ttl < minTTL {
			minTTL = ds.Hdr.Ttl
		}
	}
	// Fallback TTL if not present in TA (e.g., config without TTL)
	if minTTL == 0 {
		minTTL = 86400
	}
	dsRRset := &core.RRset{
		Name:   anchorName,
		Class:  dns.ClassINET,
		RRtype: dns.TypeDS,
		RRs:    rrds,
		// No RRSIGs for TA-seeded DS; considered trusted
	}
	imr.Cache.Set(anchorName, dns.TypeDS, &cache.CachedRRset{
		Name:       anchorName,
		RRtype:     dns.TypeDS,
		RRset:      dsRRset,
		Context:    cache.ContextPriming,
		State:      cache.ValidationStateSecure,
		Expiration: cache.Now().Add(time.Duration(minTTL) * time.Second),
	})
	imr.lgImr().Debug("seeded validated DS RRset from trust anchors", "zone", anchorName, "count", len(rrds), "ttl", minTTL)
	imr.Cache.AddTrustAnchorDS(anchorName, dslist)
	imr.markAnchorZoneSecure(anchorName, "DS")
}

// matchDSTrustAnchorsToDNSKEYs matches DS trust anchors to DNSKEYs in the fetched RRset.
func (imr *Imr) matchDSTrustAnchorsToDNSKEYs(anchorName string, dslist []*dns.DS, rrset *core.RRset, exp time.Time) {
	for _, rr := range rrset.RRs {
		dk, ok := rr.(*dns.DNSKEY)
		if !ok {
			continue
		}
		keyid := dk.KeyTag()
		for _, ds := range dslist {
			// RFC 4035 section 5.2: key tag and algorithm, then the digest.
			// The digest covers the key's algorithm field but not the DS's,
			// so a DS naming another algorithm would otherwise still match.
			if ds.KeyTag != keyid || ds.Algorithm != dk.Algorithm {
				continue
			}
			computed := dk.ToDS(ds.DigestType)
			if computed == nil {
				continue
			}
			if strings.EqualFold(computed.Digest, ds.Digest) {
				// This DNSKEY matches the DS trust anchor, so it's validated
				// Add it to DnskeyCache immediately so it can be used to validate the DNSKEY RRset's signatures
				cdr := cache.CachedDnskeyRRset{
					Name:        dns.Fqdn(dk.Hdr.Name),
					Keyid:       keyid,
					TrustAnchor: true,
					State:       cache.ValidationStateSecure,
					Dnskey:      *dk,
					Expiration:  exp,
				}
				imr.DnskeyCache.Set(cdr.Name, cdr.Keyid, &cdr)
				imr.lgImr().Info("DS matched DNSKEY", "zone", cdr.Name, "keyid", cdr.Keyid, "expires", exp)
			}
		}
	}
}

// validateDNSKEYRRsetUsingSeededDS attempts to validate a DNSKEY RRset using seeded DS trust anchors.
// Returns true if validation succeeded, false otherwise.
func (imr *Imr) validateDNSKEYRRsetUsingSeededDS(anchorName string, rrset *core.RRset, verbose bool) bool {
	name := dns.Fqdn(anchorName)
	seededDS := imr.Cache.Get(anchorName, dns.TypeDS)
	if seededDS == nil || seededDS.State != cache.ValidationStateSecure || seededDS.RRset == nil {
		return false
	}
	for _, rr := range seededDS.RRset.RRs {
		ds, ok := rr.(*dns.DS)
		if !ok {
			continue
		}
		valid, _ := cache.ValidateDNSKEYRRsetUsingDSWithLogger(imr.Cache.Logger, rrset, ds, name, verbose)
		if valid {
			imr.lgImr().Debug("DNSKEY RRset validated using DS trust anchor", "zone", anchorName, "keytag", ds.KeyTag)
			return true
		}
	}
	return false
}

// validateDNSKEYRRsetUsingDirectTA attempts to validate a DNSKEY RRset using direct DNSKEY trust anchors.
// Returns true if validation succeeded, false otherwise.
func (imr *Imr) validateDNSKEYRRsetUsingDirectTA(anchorName string, rrset *core.RRset, verbose bool) bool {
	name := dns.Fqdn(anchorName)
	dkc := imr.DnskeyCache
	for item := range dkc.Map.IterBuffered() {
		if core.EqualNames(item.Val.Name, name) && item.Val.TrustAnchor && item.Val.State == cache.ValidationStateSecure {
			valid, _ := cache.ValidateDNSKEYRRsetSignatureWithLogger(imr.Cache.Logger, rrset, item.Val.Keyid, name, &item.Val.Dnskey, verbose)
			if valid {
				imr.lgImr().Debug("DNSKEY RRset validated using direct DNSKEY trust anchor", "zone", anchorName, "keytag", item.Val.Keyid)
				return true
			}
		}
	}
	return false
}

// createOrUpdateCachedDNSKEYRRset creates a new CachedRRset or updates an existing one with validated state.
func (imr *Imr) createOrUpdateCachedDNSKEYRRset(anchorName string, rrset *core.RRset, crr *cache.CachedRRset, vstate cache.ValidationState) *cache.CachedRRset {
	if crr == nil {
		// Create new cached RRset if it doesn't exist (shouldn't happen, but be safe)
		minTTL := cache.GetMinTTL(rrset.RRs)
		if minTTL <= 0 {
			minTTL = 86400 * time.Second
		}
		return &cache.CachedRRset{
			Name:       anchorName,
			RRtype:     dns.TypeDNSKEY,
			Rcode:      uint8(dns.RcodeSuccess),
			RRset:      rrset,
			Context:    cache.ContextPriming,
			State:      vstate,
			Expiration: cache.Now().Add(minTTL),
		}
	}
	// Update existing cached RRset
	crr.State = vstate
	return crr
}

// validateAndCacheDNSKEYRRset validates the DNSKEY RRset using trust anchors directly,
// bypassing the normal validation chain which may fail for indeterminate zones.
// It uses helper functions to validate against DS TAs and direct DNSKEY TAs.
func (imr *Imr) validateAndCacheDNSKEYRRset(ctx context.Context, anchorName string, rrset *core.RRset) error {
	// Check if the DNSKEY RRset is already validated in cache (from IterativeDNSQuery)
	crr := imr.Cache.Get(anchorName, dns.TypeDNSKEY)
	var vstate cache.ValidationState
	if crr != nil && crr.State == cache.ValidationStateSecure {
		// Already validated, use the cached state
		imr.lgImr().Debug("DNSKEY RRset already validated in cache", "zone", anchorName)
		// vstate not needed here as we're using cached state
	} else {
		// Not validated yet, validate using trust anchors directly
		// This bypasses the normal validation chain which may fail for indeterminate zones
		verbose := imr.Debug
		validated := false

		// First, try validation using seeded DS trust anchors
		if imr.validateDNSKEYRRsetUsingSeededDS(anchorName, rrset, verbose) {
			validated = true
		}

		// If DS validation didn't work, try direct DNSKEY trust anchors
		if !validated {
			if imr.validateDNSKEYRRsetUsingDirectTA(anchorName, rrset, verbose) {
				validated = true
			}
		}

		if !validated {
			imr.lgImr().Error("DNSKEY RRset failed to validate using trust anchors", "zone", anchorName)
			return fmt.Errorf("failed to validate %q DNSKEY RRset using trust anchors", anchorName)
		}

		vstate = cache.ValidationStateSecure
		// Update cached RRset with validated state
		crr = imr.createOrUpdateCachedDNSKEYRRset(anchorName, rrset, crr, vstate)
		imr.Cache.Set(anchorName, dns.TypeDNSKEY, crr)
	}
	return nil
}

// updateDNSKEYCacheFromRRset updates the DNSKEY cache from a validated RRset, preserving trust anchor flags.
func (imr *Imr) updateDNSKEYCacheFromRRset(anchorName string, rrset *core.RRset, exp time.Time, dnskeysByName map[string][]*dns.DNSKEY) {
	// Since the DNSKEY RRset validated, mark all contained DNSKEYs as validated in DnskeyCache.
	// IMPORTANT: Preserve TrustAnchor flag if a DNSKEY was already marked as a trust anchor.
	// Check both the cache and the dnskeysByName map to determine if a DNSKEY is a trust anchor.
	trustAnchorKeys := map[uint16]bool{}
	if dnskeyList, exists := dnskeysByName[anchorName]; exists {
		for _, dk := range dnskeyList {
			trustAnchorKeys[dk.KeyTag()] = true
		}
	}

	for _, rr := range rrset.RRs {
		if dk, ok := rr.(*dns.DNSKEY); ok {
			keyid := dk.KeyTag()
			// Check if this DNSKEY was already in the cache as a trust anchor
			existing := imr.DnskeyCache.Get(anchorName, keyid)
			trustAnchor := false
			if existing != nil {
				trustAnchor = existing.TrustAnchor
			}
			// Also check if this DNSKEY was in the original trust anchor list
			if !trustAnchor && trustAnchorKeys[keyid] {
				trustAnchor = true
			}
			cdr := cache.CachedDnskeyRRset{
				Name:        anchorName,
				Keyid:       keyid,
				State:       cache.ValidationStateSecure,
				TrustAnchor: trustAnchor, // Preserve trust anchor flag
				Dnskey:      *dk,
				Expiration:  exp,
			}
			imr.DnskeyCache.Set(anchorName, keyid, &cdr)
			// Log what the store kept, not what was asked for: for a trust
			// anchor the two differ, and logging the request is how a
			// 15-minute anchor went unnoticed.
			stored := cdr.Expiration
			if k := imr.DnskeyCache.Get(anchorName, keyid); k != nil {
				stored = k.Expiration
			}
			if trustAnchor {
				imr.lgImr().Info("cached DNSKEY", "zone", cdr.Name, "keyid", cdr.Keyid, "trustAnchor", true, "expires", stored)
			} else {
				imr.lgImr().Info("cached DNSKEY", "zone", cdr.Name, "keyid", cdr.Keyid, "expires", stored)
			}
		}
	}
}

// validateNSRRsetForAnchor validates the NS RRset for a trust anchor zone.
// serversZone is the zone serverMap serves (IterativeDNSQueryInZone).
func (imr *Imr) validateNSRRsetForAnchor(ctx context.Context, anchorName string, serverMap map[string]*cache.AuthServer, serversZone string) {
	// Fetch and validate the NS RRset for the anchor zone (non-fatal - continue even if it fails)
	nsRRset, _, _, _, err := imr.IterativeDNSQueryInZone(withOwnTraffic(ctx), anchorName, dns.TypeNS, serverMap, serversZone, true, edns0.PrivacyNone) // privacy is a client signal; trust-anchor init is our own traffic
	if err != nil {
		imr.lgImr().Warn("failed to fetch NS RRset for trust anchor zone", "zone", anchorName, "err", err)
		return
	}
	if nsRRset == nil || len(nsRRset.RRs) == 0 {
		imr.lgImr().Warn("no NS RRset found for trust anchor zone", "zone", anchorName)
		return
	}
	// An anchor name that is a CNAME is answered with the NS RRset at the end
	// of its chain, owned by another name: that is not the zone's.
	if !core.EqualNames(nsRRset.Name, anchorName) {
		imr.lgImr().Warn("trust anchor zone name is a CNAME, its NS RRset not validated", "zone", anchorName, "owner", nsRRset.Name)
		return
	}
	// Check if the NS RRset is already validated in cache (from IterativeDNSQuery)
	nsCrr := imr.Cache.Get(anchorName, dns.TypeNS)
	var nsVstate cache.ValidationState
	if nsCrr != nil && nsCrr.State == cache.ValidationStateSecure {
		// Already validated, use the cached state
		imr.lgImr().Debug("NS RRset already validated in cache", "zone", anchorName)
		// nsVstate not needed here as we're using cached state
	} else {
		// Not validated yet, validate it now
		nsVstate, err = imr.Cache.ValidateRRsetWithParentZone(ctx, nsRRset, imr.IterativeDNSQueryFetcher(), imr.ParentZone)
		if err != nil {
			imr.lgImr().Warn("failed to validate NS RRset for trust anchor zone", "zone", anchorName, "err", err)
			return
		}
		if nsVstate != cache.ValidationStateSecure {
			imr.lgImr().Warn("NS RRset failed to validate for trust anchor zone", "zone", anchorName, "vstate", cache.ValidationStateToString[nsVstate])
			return
		}
		// Update cached NS RRset with validated state
		if nsCrr == nil {
			// Create new cached RRset if it doesn't exist (shouldn't happen, but be safe)
			minTTL := cache.GetMinTTL(nsRRset.RRs)
			if minTTL <= 0 {
				minTTL = 86400 * time.Second
			}
			nsCrr = &cache.CachedRRset{
				Name:       anchorName,
				RRtype:     dns.TypeNS,
				Rcode:      uint8(dns.RcodeSuccess),
				RRset:      nsRRset,
				Context:    cache.ContextPriming,
				State:      nsVstate,
				Expiration: cache.Now().Add(minTTL),
			}
		} else {
			// Update existing cached RRset
			nsCrr.State = nsVstate
		}
		imr.Cache.Set(anchorName, dns.TypeNS, nsCrr)
	}
}

// fetchAnchorKeys fetches the DNSKEY RRset of an anchor zone, from the servers
// the resolver would ask for it: the zone's own, or the root's when none are
// known yet. It returns them with the server map used and the zone that map
// serves (both nil and "" when the zone is forwarded or hosted here, which
// need no servers).
//
// processTrustAnchorZone fetches the keys it validates this way, and so does
// the root probe (rootAnchorByProbe), which asks the root exactly as
// resolution will.
func (imr *Imr) fetchAnchorKeys(ctx context.Context, anchorName string) (*core.RRset, map[string]*cache.AuthServer, string, error) {
	if imr.anchorKeysFetch != nil {
		return imr.anchorKeysFetch(ctx, anchorName)
	}
	var serverMap map[string]*cache.AuthServer
	var serversZone string // the zone serverMap serves
	if imr.ownZoneFor(anchorName, dns.TypeDNSKEY) == nil && imr.forwardZoneForQuestion(anchorName, dns.TypeDNSKEY) == nil {
		var ok bool
		serversZone = anchorName
		serverMap, ok = imr.Cache.ServerMapCopy(anchorName)
		if !ok || len(serverMap) == 0 {
			// fallback to root servers if we do not have a server mapping for this name yet
			serversZone = "."
			serverMap, ok = imr.Cache.ServerMapCopy(".")
			if !ok || len(serverMap) == 0 {
				return nil, nil, "", fmt.Errorf("no known servers for %q to fetch DNSKEY", anchorName)
			}
		}
	}
	rrset, _, _, _, err := imr.IterativeDNSQueryInZone(withOwnTraffic(ctx), anchorName, dns.TypeDNSKEY, serverMap, serversZone, true, edns0.PrivacyNone) // privacy is a client signal; trust-anchor init is our own traffic
	if err != nil {
		return nil, nil, "", fmt.Errorf("failed to fetch %s DNSKEY: %v", anchorName, err)
	}
	if rrset == nil || len(rrset.RRs) == 0 {
		return nil, nil, "", noAnchorKeysError{zone: anchorName}
	}
	return rrset, serverMap, serversZone, nil
}

// processTrustAnchorZone processes a single trust anchor zone: fetches, validates, and caches DNSKEY and NS RRsets.
func (imr *Imr) processTrustAnchorZone(ctx context.Context, anchorName string, dsByName map[string][]*dns.DS, dnskeysByName map[string][]*dns.DNSKEY) error {
	imr.lgImr().Info("processing trust anchor zone", "zone", anchorName)

	// Seed DS RRset from trust anchors (if provided) into cache as validated,
	// so DNSKEY validation can find a validated DS RRset.
	if dslist := dsByName[anchorName]; len(dslist) > 0 {
		imr.seedDSRRsetFromTrustAnchors(anchorName, dslist)
	}

	// Fetch the DNSKEY RRset for the anchor. A forwarded anchor zone needs no
	// servers: IterativeDNSQuery forwards the query. Without the check, a
	// forwarded root whose root server map was gone failed here (#722). Nor
	// does an anchor zone this server is authoritative for, which
	// IterativeDNSQuery answers from the zone (#842). Otherwise use the
	// current known servers.
	rrset, serverMap, serversZone, err := imr.fetchAnchorKeys(ctx, anchorName)
	if err != nil {
		return err
	}

	minTTL := cache.GetMinTTL(rrset.RRs)
	exp := cache.Now().Add(minTTL)

	// If DS present, match and add corresponding DNSKEY(s) to the TA store (trusted)
	if dslist := dsByName[anchorName]; len(dslist) > 0 {
		imr.matchDSTrustAnchorsToDNSKEYs(anchorName, dslist, rrset, exp)
	}

	// Validate and cache the DNSKEY RRset
	if err := imr.validateAndCacheDNSKEYRRset(ctx, anchorName, rrset); err != nil {
		return err
	}

	// Update DNSKEY cache from validated RRset, preserving trust anchor flags
	imr.updateDNSKEYCacheFromRRset(anchorName, rrset, exp, dnskeysByName)

	// Add zone to ZoneMap as secure when DNSKEY RRset validates (DS trust anchor validated)
	z, exists := imr.Cache.ZoneMap.Get(anchorName)
	if !exists {
		z = &cache.Zone{
			ZoneName: anchorName,
			State:    cache.ValidationStateIndeterminate,
		}
	}
	z.SetState(cache.ValidationStateSecure)
	imr.Cache.ZoneMap.Set(anchorName, z)
	imr.lgImr().Debug("zone added to ZoneMap as secure via DS trust anchor", "zone", anchorName)

	// Validate NS RRset (non-fatal). Not for a forwarded anchor zone: that
	// validates a delegation the resolver never uses, and for a forwarded root
	// it sent a forced ". NS" through the forward and cached the upstream's
	// short-lived copy (#722).
	if imr.forwardZoneForQuestion(anchorName, dns.TypeNS) == nil {
		imr.validateNSRRsetForAnchor(ctx, anchorName, serverMap, serversZone)
	}

	return nil
}

// initializeImrTrustAnchors loads trust anchors from config:
//   - DS/DNSKEY strings (one RR or several, one per line)
//   - trust-anchor-file (multiple lines)
//   - with none of those, the compiled-in IANA root anchor, if the root is the
//     IANA root (RootAnchorFallback), or, where the config may lead to another
//     root, if the root serves a key that matches it and signs the DNSKEY
//     RRset with a signature valid now (rootAnchorByProbe)
//
// For each anchored name, it loads direct DNSKEY TAs (trusted), matches DS→DNSKEY(s),
// validates the anchored DNSKEY RRset and then validates the NS RRset for that name.
func (imr *Imr) initializeImrTrustAnchors(ctx context.Context, ic Config) error {
	// Parse trust anchors from config and file, or the compiled-in default
	dsByName, dnskeysByName, err := imr.parseTrustAnchorsFromConfig(ic)
	if err != nil {
		return err
	}
	// No anchor configured and a root that may not be the IANA root: the
	// compiled-in anchor is used if that root serves a key that matches it and
	// signs its DNSKEY RRset with a signature valid now. Until then, lookups run
	// without it. rootAnchorByProbe tries again while the root cannot be reached
	// or its signature is outside its validity period, and stops for good when
	// no key matches or the signature does not verify. A stub or a forward for "."
	// that leads to a real root is still the real root, and its keys are
	// validated by the anchor like any other.
	if len(dsByName) == 0 && len(dnskeysByName) == 0 {
		if probe, why := ic.RootAnchorProbe(); probe {
			for _, ds := range imr.rootAnchorByProbe(ctx, why) {
				name := anchorZone(ds.Hdr.Name)
				dsByName[name] = append(dsByName[name], ds)
			}
		}
	}
	// No anchor configured, and the compiled-in one not used: nothing to do.
	if len(dsByName) == 0 && len(dnskeysByName) == 0 {
		return nil
	}

	// Add direct DNSKEY trust anchors to cache first
	imr.addDirectDNSKEYTrustAnchors(dnskeysByName)

	// Collect all anchor names (from both DS and DNSKEY trust anchors)
	seenNames := map[string]bool{}
	for name := range dnskeysByName {
		seenNames[name] = true
	}
	for name := range dsByName {
		seenNames[name] = true
	}

	// Process zones in deterministic order: root first, then others sorted
	anchorNames := make([]string, 0, len(seenNames))
	hasRoot := false
	for name := range seenNames {
		if name == "." {
			hasRoot = true
		} else {
			anchorNames = append(anchorNames, name)
		}
	}
	sort.Strings(anchorNames)
	if hasRoot {
		anchorNames = append([]string{"."}, anchorNames...)
	}
	imr.lgImr().Info("processing trust anchor zones", "count", len(anchorNames), "names", anchorNames)

	// Process each trust anchor zone. One that fails does not stop the others:
	// every anchor zone is Secure from the moment it was loaded, and one whose
	// DNSKEY RRset was not fetched here has it fetched on demand.
	var errs []error
	for _, anchorName := range anchorNames {
		// An anchor zone this server hosts is its own trust point once it
		// answers (holdOwnZoneKeys). The resolver starts before the zones
		// load, and fetching the keys of one that has not loaded yet asked
		// the forward about the server's own zone (#842). The anchor itself
		// is in place already, for any question that comes first.
		if imr.pendingOwnZone != nil && imr.pendingOwnZone(anchorName) {
			imr.lgImr().Info("trust anchor zone is hosted here and not loaded yet: its keys will come from the zone", "zone", anchorName)
			if dslist := dsByName[anchorName]; len(dslist) > 0 {
				imr.seedDSRRsetFromTrustAnchors(anchorName, dslist)
			}
			continue
		}
		if err := imr.processTrustAnchorZone(ctx, anchorName, dsByName, dnskeysByName); err != nil {
			errs = append(errs, fmt.Errorf("trust anchor %s: %w", anchorName, err))
		}
	}
	return errors.Join(errs...)
}
