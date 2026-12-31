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
	"maps"
	"os"
	"slices"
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
	Cache     *cache.RRsetCacheT
	Options   map[Option]string
	LineWidth int // used to truncate long lines in logging and output (eg. DNSKEYs and RRSIGs)
	Verbose   bool
	Debug     bool
	DebugLog  *log.Logger // non-nil when imr debug logging is enabled
	// RequireDnssecValidation: when true, security-sensitive lookups (TLSA, etc.) require
	// a secure DNSSEC validation state. Default true; set false in lab environments where
	// the full DNSSEC chain is not yet established.
	RequireDnssecValidation bool
	// Tuning is a snapshot of conf.Imr.Tuning taken at init time
	// with defaults applied via LoadTuningDefaults. Subsequent
	// work items read backoff / address-family / discovery /
	// query-budget knobs from here.
	Tuning TuningConf
	// detailedTransportStats is Tuning.DetailedTransportStats as it stands:
	// set at New and by a reload, which leaves Tuning as it was at start.
	detailedTransportStats atomic.Bool
	// authFailDetails is Tuning.AuthFailDetails as it stands, likewise.
	authFailDetails atomic.Int64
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
	// anchors are the trust anchors New read from the config, and anchorsErr
	// why it could not (loadConfiguredTrustAnchors); Start activates them
	// (activateTrustAnchors).
	anchors    trustAnchors
	anchorsErr error
	// anchorKeysFetch replaces the network fetch of an anchor zone's DNSKEY
	// RRset (fetchAnchorKeys). Tests only: nil in every real resolver.
	anchorKeysFetch func(ctx context.Context, anchorName string) (*core.RRset, map[string]*cache.AuthServer, string, error)
	anchorSelectMu  sync.Mutex
	anchorProbeDone bool
	// errorRegistry is where the IMR reports the Config/ImrForward* and
	// Upstream/ImrForward server errors it owns (Options.Errors), set at
	// init. In the daemon it is the daemon-wide ServerErrorRegistry. New
	// never leaves it nil; an Imr built by hand may, and the users check.
	errorRegistry ErrorSink
	// pendingOwnZone is Options.PendingOwnZone. Nil: no own zones.
	pendingOwnZone func(zone string) bool
	// ownZones is Options.OwnZones. Nil: no own zones.
	ownZones OwnZones
	// ddr is the answer to _dns.resolver.arpa SVCB, nil while DDR is off or
	// no encrypted listener runs (SetDDRListeners, imr_ddr.go).
	ddr atomic.Pointer[ddrAnswer]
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
	// primeWake wakes the priming retry when a query waits for the resolver
	// to be Ready (untilReady, primeRetrying). Buffered for one, so a send
	// never blocks and several collapse into one wake-up. Nil in an Imr
	// built by hand, which has no priming to wake.
	primeWake chan struct{}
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
	resp.setVerdict(state)
	resp.Msg = cache.CacheContextToString[kind]
}

// setVerdict makes state resp's verdict. Validated follows it, so the two
// cannot disagree.
func (resp *Response) setVerdict(state cache.ValidationState) {
	resp.ValidationState = state
	resp.Validated = state == cache.ValidationStateSecure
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
// cache.SetZoneStateRecheck, cache.SetBogusTTL and
// cache.SetNSEC3MaxIterations are set from ic.Tuning, and the last one built
// wins; the data clock (ic.Testing) and the debug log hooks (ic.Logging) are
// set up once, by the first.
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
	if err := ic.DDR.Validate(); err != nil {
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
	cache.SetBogusTTL(ic.Tuning.BogusTTL)
	cache.SetNSEC3MaxIterations(*ic.Tuning.NSEC3MaxIterations)
	rrcache.SetAuthServerSlots(ic.Tuning.AuthServerSlots)
	rrcache.SetCacheSize(ic.Tuning.CacheSize)
	// An auth server taken from the cache is held, unlisted, until it is
	// stored in a zone's map; an address lookup holds one longest, twice
	// the query budget (nsLookup). The cache keeps it that long.
	if budget := ic.Tuning.QueryBudget; budget > 0 {
		rrcache.SetAuthServerHold(2 * budget)
	} else {
		rrcache.SetAuthServerHold(2 * nsAddrLookupFallbackBudget)
	}
	var errs ErrorSink = noErrorSink{}
	if opts.Errors != nil {
		errs = opts.Errors
	}
	imr := &Imr{
		Cache:                   rrcache,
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
	imr.detailedTransportStats.Store(ic.Tuning.DetailedTransportStats)
	imr.SetAuthFailDetails(ic.Tuning.AuthFailDetails)
	imr.attachCacheHooks()

	if ic.Logging.Enabled {
		imr.DebugLog = imrDebugLogger(lg, ic.Logging.File)
	}

	// Build the forward table before anything sends a query: priming
	// (primeFromHints) resolves the root NS through the iterative path, and with a "zone: ."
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
	// Published before priming: primeFromHints resolves through the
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
	// is Start's (activateTrustAnchors).
	imr.loadConfiguredTrustAnchors(ic)

	// Priming is the network's, and Start's (primeRetrying). Here only what
	// needs no priming is settled: a resolver with nothing to prime is ready.
	imr.ready = make(chan struct{})
	imr.stopped = make(chan struct{})
	imr.primeWake = make(chan struct{}, 1)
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
// validates the trust anchors' DNSKEY RRsets, again until a DS anchor's keys
// have been matched (activateTrustAnchorsRetrying), and keeps the root NS
// refreshed. It probes the forward upstreams at once. It reads the
// configuration New was given (bootConf), starts no listeners, and returns at
// once: the work runs in goroutines that end when ctx does. Ready and WaitReady
// say when the resolver is up; if ctx ends before that, WaitReady and Query
// fail at once.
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
		//
		// Not under a test harness that says so (testing.anchor-prefetch:
		// false): the harness's servers are not listening yet, and the fetch
		// would back the only one off. The on-demand path above still runs.
		if imr.bootConf.Testing.SkipAnchorPrefetch() {
			imr.lgImr().Warn("imrengine.testing.anchor-prefetch is false: the anchored zones' keys are not fetched at start-up;" +
				" a test-harness switch, not for production")
		} else {
			go imr.activateTrustAnchorsRetrying(ctx, imr.bootConf)
		}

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
//
// The listeners are open meanwhile (#1216), and a client's query waits for the
// root within its budget (untilReady). The retry is kept short so that the
// resolver is up soon after the root answers, and a waiting query wakes it, so
// that the root is asked again soon rather than when the retry is due: a
// test harness that starts its root after the resolver, or a network that
// comes up late, costs the first query a few seconds, not a minute.

const (
	primingFirstRetry = time.Second
	primingMaxRetry   = 30 * time.Second
)

// primingWakeSpacing is the least time from the end of one priming attempt to
// the start of the next that a waiting query brings forward (primeRetrying).
// Without it, steady client load during a long outage made an attempt every
// second, each with its warning and an error from every root server tried. A
// variable so that a test can shorten it.
var primingWakeSpacing = 5 * time.Second

// primingRetryDelay is the wait before priming attempt attempt+2: 1s, doubling,
// capped at 30 seconds. A waiting query cuts it short (primeRetrying).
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
// both are cleared once it works. A query waiting for the resolver
// (untilReady) wakes the wait between attempts: the next one is made then,
// though never sooner than primingWakeSpacing after the last one ended, nor
// later than it was due. The warning is given once per primingMaxRetry, and
// whenever the error changes; a failure that repeats the last one's error
// within that time is logged at debug level.
func (imr *Imr) primeRetrying(ctx context.Context, prime func(context.Context) error, delay func(attempt int) time.Duration) bool {
	select {
	case <-imr.Ready():
		return true
	default:
	}
	var warned time.Time
	var warnedErr string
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
		ended := time.Now()
		wait := delay(attempt)
		imr.primingMu.Lock()
		imr.primingErr = err
		imr.primingMu.Unlock()
		imr.errorRegistry.SetImrPrimingError(
			fmt.Sprintf("IMR root priming failed, not resolving yet; retrying in %s: %v", wait, err))
		if text := err.Error(); text != warnedErr || ended.Sub(warned) >= primingMaxRetry {
			imr.lgImr().Warn("root priming failed; will retry", "attempt", attempt+1, "retry-in", wait, "err", err)
			warned, warnedErr = ended, text
		} else {
			imr.lgImr().Debug("root priming failed again; will retry", "attempt", attempt+1, "retry-in", wait, "err", err)
		}
		next := ended.Add(wait)
		select {
		case <-ctx.Done():
			return false
		case <-time.After(wait):
			continue
		case <-imr.primeWake:
			if woken := ended.Add(primingWakeSpacing); woken.Before(next) {
				next = woken
			}
		}
		select {
		case <-ctx.Done():
			return false
		case <-time.After(time.Until(next)):
		}
	}
}

// wakePriming wakes the priming retry, if it is waiting (primeRetrying). It
// never blocks.
func (imr *Imr) wakePriming() {
	select {
	case imr.primeWake <- struct{}{}:
	default:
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
	servers, err := imr.Cache.SeedFromHints(imr.bootConf.RootHints)
	if err == nil {
		// The query failing fails priming: an iterative resolver that cannot
		// reach any root server has nothing to iterate from.
		var rrset *core.RRset
		if rrset, err = imr.rootNSQuery(ctx, servers); err == nil && rrset == nil {
			err = errors.New("priming '. NS' query returned no data")
		}
	}
	if err != nil {
		return fmt.Errorf("failed to initialize RecursorCache w/ root hints: %v", err)
	}
	imr.Cache.SetPrimed(true)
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
// goroutine, with Query.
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
	// Query waits for the resolver to be Ready, within the query budget, and
	// fails when it stopped before it was ready: the cache is not answered
	// from before then either.
	resp, err := imr.Query(ctx, rrq.Qname, rrq.Qtype, rrq.Qclass)
	if err != nil {
		imr.lgImr().Error("ImrQuery failed",
			"qname", rrq.Qname, "qtype", dns.TypeToString[rrq.Qtype], "err", err)
	}
	// Bounded, ctx-aware send. We're a per-request goroutine now, so
	// a slow or abandoned consumer must not pin us forever. 2s is the
	// same ceiling the original engine-loop send used.
	select {
	case rrq.ResponseCh <- buildImrResponse(resp, err):
	case <-ctx.Done():
		imr.lgImr().Warn("HandleRecursorRequest: ctx cancelled before response delivered", "qname", rrq.Qname, "qtype", dns.TypeToString[rrq.Qtype])
	case <-time.After(2 * time.Second):
		imr.lgImr().Warn("HandleRecursorRequest: timed out sending response", "qname", rrq.Qname, "qtype", dns.TypeToString[rrq.Qtype])
	}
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

// parentSideDS reports whether c, cached for a DS question, is the DS the
// parent's referral carried (handleReferral).
func parentSideDS(c *cache.CachedRRset, qtype uint16) bool {
	return qtype == dns.TypeDS && c.Context == cache.ContextReferral &&
		c.RRset != nil && c.RRset.RRtype == dns.TypeDS && len(c.RRset.RRs) > 0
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
	// resolver.arpa is answered from the configuration alone (imr_ddr.go):
	// it needs no root, so it does not wait for one.
	if InResolverArpa(qname) {
		return imr.imrQuery(ctx, qname, qtype, qclass, fresh)
	}
	select {
	case <-imr.Ready():
	default:
		var cancel context.CancelFunc
		var err error
		ctx, cancel, err = imr.untilReady(ctx)
		defer cancel()
		if err != nil {
			return nil, err
		}
	}
	return imr.imrQuery(ctx, qname, qtype, qclass, fresh)
}

// untilReady is the wait of a query that comes before the resolver is Ready
// (queryWhenReady, Responder). It wakes the priming retry (wakePriming), so
// that the root is asked again now rather than when the retry is due, and
// waits for it within ctx and the query budget (imrengine.tuning.query-budget).
// It returns ctx bounded by that budget, for the rest of the query: the budget
// the query applies is counted from here, as the deadline it inherits. The
// error is WaitReady's.
func (imr *Imr) untilReady(ctx context.Context) (context.Context, context.CancelFunc, error) {
	cancel := context.CancelFunc(func() {})
	if budget := imr.Tuning.QueryBudget; budget > 0 {
		ctx, cancel = context.WithTimeout(ctx, budget)
	}
	imr.wakePriming()
	return ctx, cancel, imr.WaitReady(ctx)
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
	// question's, the walks of the zones it meets without glue
	// (walkGluelessZone), the validation of the answer. Created here, they
	// all count against the same name and request. withQmin keeps a set
	// already on ctx.
	if imr.qminOn() {
		ctx = imr.withQmin(ctx)
	}
	// What the lookups below run as: the resolver's own lookup, or a DNS
	// client's when the caller asked for that (AsClientQuery).
	lookupCtx := imrQueryContext(ctx)

	// resolver.arpa is answered locally, as Responder answers it, and for the
	// resolver's own lookups as the walk does (imr_ddr.go).
	if InResolverArpa(qname) {
		return imr.queryResolverArpa(lookupCtx, qname, qtype, qclass), nil
	}
	go imr.selectDeferredRootAnchor(context.WithoutCancel(ctx))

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
		// its verdict: it stands unless it says "could not tell yet"
		// (ValidationState.Reusable). freshEntry, not Get: an answer with
		// TTL 0 is stored already expired, and the validator's Get dropped it
		// and validated the answer again.
		if c := imr.freshEntry(qname, qtype); c != nil && c.RRset == resp.RRset && core.EqualNames(c.RRset.Name, qname) {
			hit = c
			if c.State.Reusable() {
				resp.setVerdict(c.State)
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
		vstate, err := imr.Cache.ValidateRRset(ctx, resp.RRset)
		if err != nil {
			imr.lgImr().Debug("ImrQuery: DNSSEC validation failed", "qname", qname, "qtype", dns.TypeToString[qtype], "err", err)
			return
		}
		if chained {
			vstate = weakerVerdict(vstate, linkState)
		}
		resp.setVerdict(vstate)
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

	// The cache, unless fresh (classifyHit). A denial's RRset is the SOA that
	// proves it, and its state the verdict on the whole proof: validating the
	// SOA alone made a Bogus denial in a signed zone Secure (#518). Indirect
	// data is served with whatever verdict the cache holds for it.
	var crrset *cache.CachedRRset
	if !fresh {
		crrset = imr.Cache.Get(qname, qtype)
	}
	switch kind := imr.classifyHit(crrset, qtype, edns0.PrivacyNone); kind {
	case hitDenial:
		hit = crrset
		resp.denied(crrset.Context, crrset.State)
		return &resp, nil
	case hitAnswer, hitIndirect:
		hit = crrset
		resp.RRset = crrset.RRset
		resp.setVerdict(crrset.State)
		if kind == hitAnswer && crrset.State != cache.ValidationStateSecure {
			validateResponse()
		}
		// A trust-ad chain into resolver.arpa, held cut there.
		imr.ddrChainEndForQuery(lookupCtx, &resp, qname, qtype, qclass)
		return &resp, nil
	case hitRequery:
		imr.lgImr().Debug("ImrQuery: cache hit that does not answer, querying", "qname", qname, "qtype", dns.TypeToString[qtype], "context", cache.CacheContextToString[crrset.Context])
	}

	// One walk answers the question. It starts from the closest cached zone
	// cut that holds it (for a DS, the parent's), or from the zone this server
	// answers from itself (#842), or forwards it (#722), and follows every
	// referral, those to a zone whose servers have no address yet included
	// (walkGluelessZone).
	rrset, rcode, context, _, err := imr.IterativeDNSQuery(lookupCtx, qname, qtype, nil, fresh, edns0.PrivacyNone) // privacy is a client signal, and ImrQuery has none to pass on
	if errors.Is(err, errNoServerAddress) {
		// No nameserver of a zone on the way got an address: an error
		// response, not an error. A caller that skips a name it cannot
		// resolve and goes on, as FetchParentData does, relies on that.
		imr.lgImr().Warn("ImrQuery: failed to resolve query using any nameserver address", "qname", qname, "qtype", dns.TypeToString[qtype], "err", err)
		resp.Error = true
		resp.ErrorMsg = fmt.Sprintf("Failed to resolve query %q, %s, using any nameserver address", qname, dns.TypeToString[qtype])
		return &resp, nil
	}
	if err != nil {
		resp.Error = true
		resp.ErrorMsg = fmt.Sprintf("Error from IterativeDNSQuery: %v", err)
		return &resp, err
	}
	switch {
	case rrset != nil:
		imr.lgImr().Debug("ImrQuery: received response from IterativeDNSQuery", "count", len(rrset.RRs))
		resp.RRset = rrset
		validateResponse()
	case rcode == dns.RcodeNameError:
		imr.lgImr().Debug("ImrQuery: received NXDOMAIN, no point in continuing", "qname", qname)
		freshDenial(cache.ContextNXDOMAIN)
	case context == cache.ContextNoErrNoAns:
		freshDenial(cache.ContextNoErrNoAns)
	default:
		resp.Error = true
		resp.ErrorMsg = fmt.Sprintf("no answer to %q %s (rcode %s, context %s)", qname, dns.TypeToString[qtype],
			dns.RcodeToString[rcode], cache.CacheContextToString[context])
		return &resp, errors.New(resp.ErrorMsg)
	}
	// A client's chain that ends at the DDR question gets the DDR answer
	// there, as Responder gives it.
	imr.ddrChainEndForQuery(lookupCtx, &resp, qname, qtype, qclass)
	return &resp, nil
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
// Without it the client got a bare SERVFAIL, indistinguishable from any other
// failure, although it had explicitly asked to be told why.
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

	// resolver.arpa is the resolver's own: answered here, never looked up
	// (RFC 9462, imr_ddr.go). It is built from the configuration alone, so
	// it needs no root and does not wait for one.
	if InResolverArpa(qname) {
		imr.answerResolverArpa(w, r, m, qname, qtype, msgoptions)
		return
	}

	// The listeners are open before the root is primed (#1216). A query that
	// comes first waits for it, as a Query does (untilReady), and is answered
	// SERVFAIL with EDE 14 (Not Ready) if the root has not answered within the
	// query budget: nothing is answered from before then, the cache included.
	select {
	case <-imr.Ready():
	default:
		var cancel context.CancelFunc
		var err error
		ctx, cancel, err = imr.untilReady(ctx)
		defer cancel()
		if err != nil {
			imr.lgImr().Debug("ImrResponder: not ready", "qname", qname, "qtype", dns.TypeToString[qtype], "err", err)
			m.SetRcode(r, dns.RcodeServerFailure)
			if r.IsEdns0() != nil {
				edns0.AttachEDEToResponseWithText(m, dns.ExtendedErrorCodeNotReady,
					"the resolver has not primed the root yet", msgoptions.DO)
			}
			w.WriteMsg(m)
			return
		}
	}
	go imr.selectDeferredRootAnchor(context.WithoutCancel(ctx))

	crrset := imr.Cache.Get(qname, qtype)
	kind := imr.classifyHit(crrset, qtype, msgoptions.Privacy)
	if crrset != nil {
		imr.lgImr().Debug("ImrResponder: cache", "qname", qname, "qtype", dns.TypeToString[qtype], "context", cache.CacheContextToString[crrset.Context],
			"transport", core.TransportToString[crrset.Transport], "privacy", msgoptions.Privacy, "hit", hitKindToString[kind])
	}
	switch {
	// qname is a CNAME and the whole chain is in the cache: answer from its
	// links (serveChain). So is a question for a CNAME made from a DNAME. A
	// chain that is not complete in the cache falls through to be resolved.
	case kind == hitNone && followsCNAME(ctx, qtype), kind == hitAnswer && crrset.SynthesizedFrom != "":
		if imr.serveChain(ctx, w, r, m, qname, qtype, msgoptions, edns0.PrivacyCached, 0) == chainServed {
			return
		}
	// Same verdict-to-response rule as a fresh answer (judgeAnswer). A DS is
	// published only at the parent, so a DS learned from the parent's referral
	// (handleReferral) IS the answer: asking the parent again is not needed,
	// and asking the qname's own servers, as this once did, got their NODATA
	// for a DS cached as secure. Responder alone serves it.
	//
	// It serves NOERROR, so an answer cached with another rcode (a CNAME to a
	// name that does not exist, NXDOMAIN under RFC 6604) is left to the walk
	// below, which returns the entry with its rcode.
	case (kind == hitAnswer && crrset.Rcode == uint8(dns.RcodeSuccess)) || kind == hitIndirect ||
		(kind == hitRequery && parentSideDS(crrset, qtype)):
		imr.serveCachedPositive(ctx, w, r, m, qname, qtype, crrset, msgoptions)
		return
	// A denial, of any qtype. SOA once went to a fresh resolution instead,
	// which handed the denial's proof SOA back as an answer; and SOA is the
	// qtype a validator uses to find a zone apex.
	case kind == hitDenial:
		imr.writeDenial(w, r, m, imr.revalidateDenial(ctx, crrset, msgoptions), msgoptions, edns0.PrivacyCached)
		return
	}

	m.SetRcode(r, dns.RcodeServerFailure)
	if !msgoptions.RD {
		imr.lgImr().Debug("not in cache and RD bit is not set, refusing", "qname", qname, "qtype", dns.TypeToString[qtype])
		m.SetRcode(r, dns.RcodeRefused)
		m.Ns = append(m.Ns, &dns.TXT{
			Hdr: dns.RR_Header{Name: qname, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 3600},
			Txt: []string{"not in cache, and RD bit not set"},
		})
		w.WriteMsg(m)
		return
	}
	imr.lgImr().Debug("ImrResponder: not in cache, querying", "qname", qname, "qtype", dns.TypeToString[qtype])
	// One walk, as in imrQuery. It starts from the closest cached zone cut
	// that holds the question: for a DS that is the parent's, as asking the
	// qname's own servers got REFUSED from a child that is not also the
	// parent, and a SERVFAIL for the client (#150).
	ctx = withBogusDenial(ctx, qname, qtype)
	rrset, rcode, context, transport, err := imr.IterativeDNSQuery(ctx, qname, qtype, nil, false, msgoptions.Privacy)
	if err != nil {
		// Strict privacy was requested and no encrypted transport was
		// available: SERVFAIL + EDE, rather than quietly leaking the query in
		// cleartext. The EDE names the zone the walk failed in, which the
		// error carries; an error that names none falls back to the closest
		// zone cut.
		//
		// A server's denial that failed validation is not taken, and the
		// SERVFAIL says why (attachBogusDenialEDE).
		if errors.Is(err, ErrPrivacyUnavailable) {
			fallback, _, _ := imr.Cache.FindClosestKnownZoneFor(qname, qtype)
			attachPrivacyUnavailableEDE(m, r, privacyUnavailableZone(err, fallback), msgoptions)
		} else {
			attachBogusDenialEDE(ctx, m, r)
		}
		w.WriteMsg(m)
		return
	}
	imr.ProcessAuthDNSResponse(ctx, qname, qtype, rrset, rcode, context, msgoptions, m, w, r, transport)
}

// ProcessAuthDNSResponse answers the client with what the walk returned: the
// data, a denial, or a SERVFAIL when it holds neither. It writes exactly one
// response on every path.
func (imr *Imr) ProcessAuthDNSResponse(ctx context.Context, qname string, qtype uint16, rrset *core.RRset, rcode int, context cache.CacheContext, msgoptions *edns0.MsgOptions, m *dns.Msg, w dns.ResponseWriter, r *dns.Msg, transport core.Transport) {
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
	//
	// The answer to a question for a CNAME made from a DNAME is built the same
	// way, with the DNAME (#1387).
	link := imr.freshEntry(qname, qtype)
	if (link != nil && link.SynthesizedFrom != "") ||
		(followsCNAME(ctx, qtype) && (rrset == nil || len(rrset.RRs) == 0 || !core.EqualNames(rrset.Name, qname))) {
		outcome := imr.serveChain(ctx, w, r, m, qname, qtype, msgoptions, privacyStatusFor(transport), imr.freshChainGrace())
		if outcome == chainServed {
			return
		}
		if outcome == chainIncomplete || (rrset != nil && len(rrset.RRs) > 0) {
			imr.lgImr().Debug("ProcessAuthDNSResponse: a CNAME chain was followed but cannot be answered from its links",
				"qname", qname, "qtype", dns.TypeToString[qtype])
			writeServfail(w, r, m, 0, "")
			return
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
		//
		// Only an entry that holds these RRs and RRSIGs is used. Another
		// query may have stored other records under the key since, and
		// their lifetime, verdict and proof are not this RRset's: it is
		// served with its own TTLs and judged on its own (judgeAnswer).
		// The entry as read is kept too, as judged: a Bogus verdict is
		// written over it only if it holds this RRset, and nowhere when it
		// holds other records (MarkRRsetBogus).
		judged := imr.freshEntry(rrset.Name, rrset.RRtype)
		entry := judged
		if entry != nil && !imr.Cache.HoldsRRset(entry, rrset) {
			entry = nil
		}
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
		// has normally just validated this RRset and cached the verdict
		// (judgeAnswer).
		v, _ := imr.judgeAnswer(ctx, qname, qtype, rrset, entry, judged, msgoptions, true)
		if v.disp == answerServfail {
			writeServfail(w, r, m, v.edeCode, v.edeText)
			return
		}
		imr.writeAnswer(w, r, m, entry, v, msgoptions, privacyStatusFor(transport))
		return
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
	if context == cache.ContextNXDOMAIN || context == cache.ContextNoErrNoAns {
		// handleNegative has just cached this denial, and the entry is read
		// back once (freshDenial) and handed to the one denial writer. A read
		// back that misses has no verdict: below a trust anchor it is SERVFAIL
		// with EDE 5 (freshDenialServfail), since nothing says the zone is
		// unsigned. Elsewhere, and with CD, it is the bare rcode of the kind
		// fetched, with no proof and no verdict beside it (bareDenial), and
		// nothing of the client's own query.
		//
		// A denial its own records disprove that the walk cached as its
		// answer is in hand, and is not read back (keptDenial).
		c := keptDenial(ctx, qname, qtype, context)
		if c == nil {
			c = imr.freshDenial(qname, qtype, context)
		}
		if c == nil {
			if servfail, ede, text := imr.freshDenialServfail(qname, nil, msgoptions); servfail {
				writeServfail(w, r, m, ede, text)
				return
			}
			c = bareDenial(qname, qtype, context)
		}
		imr.writeDenial(w, r, m, c, msgoptions, privacyStatusFor(transport))
		return
	}
	// No data and no denial: the walk ends in one or the other, or in an
	// error, which Responder has answered. A denial that failed validation
	// says why (attachBogusDenialEDE).
	m.SetRcode(r, dns.RcodeServerFailure)
	attachBogusDenialEDE(ctx, m, r)
	w.WriteMsg(m)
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
// read: a denial whose SOA has TTL 0 is stored already expired, and is still
// the answer to the query that fetched it. It is nil when the entry is gone,
// or is not a denial of that kind -- an answer or the other denial, stored by
// another query since, which says nothing about the denial this one fetched.
//
// The read can miss. A denial with TTL 0 is stored already expired, and a
// concurrent query's Get for the same name drops it. In a full cache a
// concurrent query's new entry evicts one not used lately, which can be this
// one, whatever its TTL. The caller decides what a miss is served as
// (freshDenialServfail, bareDenial).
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

// bareDenial stands in for a fresh denial of kind that could not be read back
// where freshDenialServfail lets it be served: the bare rcode of kind, with no
// proof and no verdict beside it.
func bareDenial(qname string, qtype uint16, kind cache.CacheContext) *cache.CachedRRset {
	rcode := uint8(dns.RcodeSuccess)
	if kind == cache.ContextNXDOMAIN {
		rcode = dns.RcodeNameError
	}
	return &cache.CachedRRset{Name: qname, RRtype: qtype, Rcode: rcode, Context: kind}
}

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
// same reason. A NODATA is NOERROR. Every other entry is served with the rcode
// it was cached with.
func negativeRcode(c *cache.CachedRRset, msgoptions *edns0.MsgOptions) int {
	if c.Context == cache.ContextNoErrNoAns || (c.CompactDenial && msgoptions.DO && !msgoptions.CO) {
		return dns.RcodeSuccess
	}
	return int(c.Rcode)
}

// writeDenial answers r with the denial c: one rule for a denial just fetched
// and one served from the cache, which addDenial also applies to a denial at
// the end of a CNAME chain (serveChain).
//
//   - A denial denialServfail refuses is a SERVFAIL with its EDE.
//   - Otherwise it is served (addDenial), with the PRIVACY status, which is
//     PrivacyCached on a cache hit and the transport on a fresh answer.
//
// The caller revalidates a cached denial held Indeterminate first
// (revalidateDenial).
func (imr *Imr) writeDenial(w dns.ResponseWriter, r, m *dns.Msg, c *cache.CachedRRset, msgoptions *edns0.MsgOptions, status edns0.PrivacyStatus) {
	if imr.servfailDenial(w, r, m, c, msgoptions) {
		return
	}
	addDenial(m, r, c, msgoptions)
	imr.setPrivacyStatus(m, msgoptions, status)
	w.WriteMsg(m)
}

// addDenial puts the denial c into m:
//
//   - the rcode negativeRcode gives this client (RFC 9824 follows DO and CO);
//   - its proof (denialProof), never a NSEC, NSEC3 or RRSIG to a client
//     without DO. CD with DO gets the proof: CD means "do not validate on my
//     behalf" (RFC 4035 section 3.2.2), not "do not send me the records", and
//     a compact denial's NOERROR is right only beside its NSEC;
//   - AD only for a Secure proof, and only when the client can take it
//     (negativeAD). CD changes nothing here, as for a positive answer: the
//     cached path always did this, and a fresh denial gave a CD client
//     without DO neither AD nor the EDE;
//   - the EDE that goes beside a denial (27, or 9 on a DNSKEY denial). Not
//     the EDE of a Bogus denial, served to a client that set CD: it says why
//     the denial failed, and goes out only with the SERVFAIL, as for a
//     positive answer (dispositionFor).
func addDenial(m, r *dns.Msg, c *cache.CachedRRset, msgoptions *edns0.MsgOptions) {
	m.SetRcode(r, negativeRcode(c, msgoptions))
	m.Ns = append(m.Ns, denialProof(c, msgoptions.DO, cache.Now())...)
	m.AuthenticatedData = negativeAD(c, r, msgoptions)
	if c.EDECode != 0 && c.State != cache.ValidationStateBogus && r.IsEdns0() != nil {
		edns0.AttachEDEToResponseWithText(m, c.EDECode, c.EDEText, msgoptions.DO)
	}
}

// denialProof is the proof served beside the denial c, copied, with the
// entry's remaining lifetime as its TTL like any other cached record: served
// with its original TTL on every hit, it re-armed a downstream cache's negative
// entry forever.
//
// With DO it is the authority section the denial came with, signatures and
// all. Without DO it is the SOA and nothing else: the NSEC and NSEC3 are DNSSEC
// records like the RRSIGs beside them, and a client that did not set DO is not
// to be sent any of them (RFC 3225 section 3). An entry without that section
// serves its SOA.
func denialProof(c *cache.CachedRRset, do bool, now time.Time) []dns.RR {
	var out []dns.RR
	for _, set := range c.NegAuthority {
		if set == nil || (!do && set.RRtype != dns.TypeSOA) {
			continue
		}
		out = append(out, c.ServeRRs(set.RRs, now)...)
		if do {
			out = append(out, c.ServeRRs(set.RRSIGs, now)...)
		}
	}
	if len(out) == 0 {
		out = c.ServeAnswer(now, do)
	}
	return out
}

// trustAnchors is a set of trust anchors grouped by zone: the DS and DNSKEY
// records that anchor each zone, under its canonical name (anchorZone). The
// caches fold case, so one zone spelled in two ways is one group.
type trustAnchors struct {
	ds   map[string][]*dns.DS
	keys map[string][]*dns.DNSKEY
}

func newTrustAnchors() trustAnchors {
	return trustAnchors{ds: map[string][]*dns.DS{}, keys: map[string][]*dns.DNSKEY{}}
}

// add files each record under the zone it anchors.
func (ta trustAnchors) add(dss []*dns.DS, keys []*dns.DNSKEY) {
	for _, ds := range dss {
		name := anchorZone(ds.Hdr.Name)
		ta.ds[name] = append(ta.ds[name], ds)
	}
	for _, k := range keys {
		name := anchorZone(k.Hdr.Name)
		ta.keys[name] = append(ta.keys[name], k)
	}
}

func (ta trustAnchors) empty() bool { return len(ta.ds) == 0 && len(ta.keys) == 0 }

// zones lists the anchored zones, the root first and the others sorted.
func (ta trustAnchors) zones() []string {
	names := slices.Collect(maps.Keys(ta.ds))
	for name := range ta.keys {
		if _, dup := ta.ds[name]; !dup {
			names = append(names, name)
		}
	}
	sort.Slice(names, func(i, j int) bool {
		return names[j] != "." && (names[i] == "." || names[i] < names[j])
	})
	return names
}

// parseTrustAnchorsFromConfig reads the trust anchors ic configures.
//
// trust-anchor-ds and trust-anchor-dnskey may each hold several records, one
// per line (a YAML block scalar), and trust-anchor-file any number. When the
// config names no anchor at all, the compiled-in IANA root anchor is used if
// the root is the IANA root as far as the config can tell (RootAnchorFallback).
// Where the config may lead to another root (a root-hints file, a forward or a
// stub for "."), nothing is returned: activateTrustAnchors decides, from the
// keys that root serves (rootAnchorByProbe).
//
// A resolver reads its anchors once, in New (loadConfiguredTrustAnchors), and
// Start activates what New read.
func (imr *Imr) parseTrustAnchorsFromConfig(ic Config) (trustAnchors, error) {
	ta := newTrustAnchors()
	if !ic.AnchorConfigured() {
		use, why := ic.RootAnchorFallback()
		if !use {
			// Not decided here: whether the root is the IANA root is a fact
			// about the keys it serves, not about how the config reaches it.
			// activateTrustAnchors fetches them and uses the compiled-in
			// anchor if a key among them matches it and signs the set with a
			// signature valid now (rootAnchorByProbe).
			imr.lgImr().Info("no trust anchor configured, and the root may not be the IANA root:"+
				" the compiled-in IANA root anchor is used if the root serves a key that matches it"+
				" and signs its DNSKEY RRset with a signature valid now, which is checked once the root"+
				" has been fetched", "reason", why)
			return ta, nil
		}
		dss, keys, err := rootAnchorSource()
		if err != nil {
			return trustAnchors{}, err
		}
		ta.add(dss, keys)
		tags := make([]string, 0, len(dss))
		for _, ds := range dss {
			tags = append(tags, fmt.Sprint(ds.KeyTag))
		}
		imr.lgImr().Info("no trust anchor configured: using the compiled-in IANA root trust anchor",
			"zone", ".", "keytags", strings.Join(tags, ","))
		return ta, nil
	}

	if s := strings.TrimSpace(ic.TrustAnchorDNSKEY); s != "" {
		keys, err := ParseInlineDNSKEYAnchors(s)
		if err != nil {
			return trustAnchors{}, fmt.Errorf("failed to parse trust-anchor-dnskey: %v", err)
		}
		ta.add(nil, keys)
	}
	if s := strings.TrimSpace(ic.TrustAnchorDS); s != "" {
		dss, err := ParseInlineDSAnchors(s)
		if err != nil {
			return trustAnchors{}, fmt.Errorf("failed to parse trust-anchor-ds: %v", err)
		}
		ta.add(dss, nil)
		for _, ds := range dss {
			imr.lgImr().Info("configured DS trust anchor", "zone", anchorZone(ds.Hdr.Name), "keytag", ds.KeyTag, "digesttype", ds.DigestType)
		}
	}
	// The parser dog +sigchase uses too (cache/trustanchor.go), so any format
	// quirks are handled in one place.
	if file := strings.TrimSpace(ic.TrustAnchorFile); file != "" {
		dss, keys, err := cache.LoadTrustAnchorsFromFile(file, func(format string, args ...any) {
			imr.lgImr().Warn(fmt.Sprintf("trust-anchor-file %s: "+format, append([]any{file}, args...)...))
		})
		if err != nil {
			return trustAnchors{}, fmt.Errorf("failed to read trust-anchor-file %q: %v", file, err)
		}
		ta.add(dss, keys)
	}
	return ta, nil
}

// installTrustAnchors puts the anchors in ta in force without touching the
// network: DNSKEY anchors into the DNSKEY cache, DS anchors as a seeded DS
// RRset, and each anchored zone Secure.
func (imr *Imr) installTrustAnchors(ta trustAnchors) {
	imr.addDirectDNSKEYTrustAnchors(ta.keys)
	for name, dslist := range ta.ds {
		imr.seedDSRRsetFromTrustAnchors(name, dslist)
	}
}

// addDirectDNSKEYTrustAnchors adds direct DNSKEY trust anchors to the cache.
func (imr *Imr) addDirectDNSKEYTrustAnchors(dnskeysByName map[string][]*dns.DNSKEY) {
	for name, list := range dnskeysByName {
		imr.lgImr().Info("zone has DNSKEY trust anchors", "zone", name)
		for _, dk := range list {
			imr.Cache.AddTrustAnchorKey(name, dk)
			imr.lgImr().Info("added DNSKEY trust anchor", "zone", name, "keyid", dk.KeyTag())
		}
		imr.markAnchorZoneSecure(name, "DNSKEY")
	}
}

// markAnchorZoneSecure enters a trust anchor's zone, its anchor already
// recorded (AddTrustAnchorKey, AddTrustAnchorDS), in the ZoneMap as Secure.
// The anchor says the zone is signed: data in it that does not validate is
// Bogus, whether or not the zone's DNSKEY RRset has been fetched yet. Without
// the entry, data the validator found no Secure key for was served as
// unvalidated.
func (imr *Imr) markAnchorZoneSecure(name, kind string) {
	imr.Cache.SetZoneState(name, cache.ValidationStateSecure)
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

// matchDSTrustAnchorsToDNSKEYs records each DNSKEY in the fetched RRset that
// one of the zone's DS trust anchors refers to as a trust anchor key. Only
// for an RRset that has validated against the anchor
// (validateAndCacheDNSKEYRRset): a trust anchor key is what makes
// ReferralChildState's fallback Insecure rather than Indeterminate, and a
// digest that matches says nothing of whether the RRset's signature
// verifies. Recorded before the check, a DNSKEY RRset served with its RRSIG
// stripped or expired left the key loaded although activation failed.
func (imr *Imr) matchDSTrustAnchorsToDNSKEYs(anchorName string, dslist []*dns.DS, rrset *core.RRset) {
	for _, rr := range rrset.RRs {
		dk, ok := rr.(*dns.DNSKEY)
		if !ok {
			continue
		}
		for _, ds := range dslist {
			if cache.KeyMatchesDS(dk, ds) {
				imr.Cache.AddTrustAnchorKey(anchorName, dk)
				imr.lgImr().Info("DS matched DNSKEY", "zone", anchorName, "keyid", dk.KeyTag())
				break
			}
		}
	}
}

// createOrUpdateCachedDNSKEYRRset returns crr, an entry that holds rrset,
// with state vstate, or with crr nil a new entry of rrset in that state.
// The new entry is an answer, as the fetch that got rrset cached it
// (handleAnswer): the keys come from the network, not the configuration,
// and cache-max-ttl bounds them as it bounds the entry they replace, which
// a priming entry escaped. crr loses the EDE of its earlier verdict, which
// vstate replaces: kept, a Bogus verdict's EDE on an entry made Secure had
// it answered SERVFAIL (dispositionFor).
func (imr *Imr) createOrUpdateCachedDNSKEYRRset(anchorName string, rrset *core.RRset, crr *cache.CachedRRset, vstate cache.ValidationState) *cache.CachedRRset {
	if crr == nil {
		// Nothing cached, or an entry of other keys (validateAndCacheDNSKEYRRset).
		minTTL := cache.GetMinTTL(rrset.RRs)
		if minTTL <= 0 {
			minTTL = 86400 * time.Second
		}
		return &cache.CachedRRset{
			Name:       anchorName,
			RRtype:     dns.TypeDNSKEY,
			Rcode:      uint8(dns.RcodeSuccess),
			RRset:      rrset,
			Context:    cache.ContextAnswer,
			State:      vstate,
			Expiration: cache.Now().Add(minTTL),
		}
	}
	crr.State, crr.EDECode, crr.EDEText = vstate, 0, ""
	return crr
}

// validateAndCacheDNSKEYRRset validates rrset, the DNSKEY RRset of anchorName
// just fetched (fetchAnchorKeys), with the zone's trust anchors directly,
// bypassing the normal validation chain which may fail for indeterminate
// zones, and caches it Secure. The caller then takes its keys as validated
// (matchDSTrustAnchorsToDNSKEYs, AddValidatedKeys), so an error means none
// of them may be.
//
// The fetch cached the RRset it returned with its verdict: Secure when it
// validated on the way, or where the resolver takes the source's word, a
// trust-ad forward's AD bit or a zone hosted here. That verdict is used only
// while the entry still holds rrset (HoldsRRset). Another lookup may have
// cached other keys there between the fetch and this check, and a Secure
// verdict on those says nothing of rrset: taken for it, as it once was,
// rrset's keys went into the trust store with no signature checked. An
// entry that holds other keys is likewise replaced by rrset once rrset
// validates, not marked Secure itself. So a trust-ad entry that another
// lookup rewrote beside the fetch, with the same keys and other signatures,
// no longer holds rrset either, and rrset, which a trust-ad forward may
// return without its RRSIGs, then fails to validate: the attempt fails,
// loading nothing, and the retry takes the next fetch
// (activateTrustAnchorsRetrying).
func (imr *Imr) validateAndCacheDNSKEYRRset(ctx context.Context, anchorName string, rrset *core.RRset) error {
	crr := imr.Cache.Get(anchorName, dns.TypeDNSKEY)
	holds := imr.Cache.HoldsRRset(crr, rrset)
	if holds && crr.State == cache.ValidationStateSecure {
		imr.lgImr().Debug("DNSKEY RRset already validated in cache", "zone", anchorName)
		return nil
	}
	if !imr.Cache.TrustAnchorValidates(anchorName, rrset) {
		imr.lgImr().Error("DNSKEY RRset failed to validate using trust anchors", "zone", anchorName)
		return fmt.Errorf("failed to validate %q DNSKEY RRset using trust anchors", anchorName)
	}
	imr.lgImr().Debug("DNSKEY RRset validated using trust anchor", "zone", anchorName)
	if !holds {
		crr = nil
	}
	imr.Cache.Set(anchorName, dns.TypeDNSKEY, imr.createOrUpdateCachedDNSKEYRRset(anchorName, rrset, crr, cache.ValidationStateSecure))
	return nil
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
	imr.validateAndCacheNSRRset(ctx, anchorName, nsRRset)
}

// validateAndCacheNSRRset validates nsRRset, the NS RRset of anchorName just
// fetched (validateNSRRsetForAnchor), and caches it Secure, as
// validateAndCacheDNSKEYRRset does the zone's DNSKEY RRset. The entry the
// fetch cached is taken as it is only while it still holds nsRRset
// (HoldsRRset): Secure, it needs nothing more. Another lookup may have cached
// other NS records there between the fetch and this check, and once nsRRset
// validated that entry was marked Secure, whatever records it held: they were
// served with AD although nothing had validated them. An entry that holds
// other records is replaced by nsRRset once nsRRset validates. The new entry
// is an answer, as the fetch cached it (handleAnswer): the records come from
// the network, not the configuration, and cache-max-ttl bounds them, which a
// priming entry escaped. The entry that holds nsRRset, made Secure, loses the
// EDE of its earlier verdict, as createOrUpdateCachedDNSKEYRRset's does.
//
// One difference from the DNSKEY path: ValidateRRset takes the verdict an
// entry already holds for nsRRset when it can be reused, Bogus and Insecure
// included, where TrustAnchorValidates judges the DNSKEY RRset afresh. An entry that holds nsRRset as Bogus or Insecure is therefore left
// as it is, EDE and all, until it expires, though nsRRset would validate now.
// That may follow a DS anchor's retry (#1229): an NS RRset judged Bogus
// before the anchor's keys were in stays Bogus, served without AD, until
// then.
func (imr *Imr) validateAndCacheNSRRset(ctx context.Context, anchorName string, nsRRset *core.RRset) {
	nsCrr := imr.Cache.Get(anchorName, dns.TypeNS)
	holds := imr.Cache.HoldsRRset(nsCrr, nsRRset)
	if holds && nsCrr.State == cache.ValidationStateSecure {
		imr.lgImr().Debug("NS RRset already validated in cache", "zone", anchorName)
		return
	}
	nsVstate, err := imr.Cache.ValidateRRset(ctx, nsRRset)
	if err != nil {
		imr.lgImr().Warn("failed to validate NS RRset for trust anchor zone", "zone", anchorName, "err", err)
		return
	}
	if nsVstate != cache.ValidationStateSecure {
		imr.lgImr().Warn("NS RRset failed to validate for trust anchor zone", "zone", anchorName, "vstate", cache.ValidationStateToString[nsVstate])
		return
	}
	if !holds {
		// Nothing cached, or an entry of other records.
		minTTL := cache.GetMinTTL(nsRRset.RRs)
		if minTTL <= 0 {
			minTTL = 86400 * time.Second
		}
		nsCrr = &cache.CachedRRset{
			Name:       anchorName,
			RRtype:     dns.TypeNS,
			Rcode:      uint8(dns.RcodeSuccess),
			RRset:      nsRRset,
			Context:    cache.ContextAnswer,
			State:      nsVstate,
			Expiration: cache.Now().Add(minTTL),
		}
	} else {
		nsCrr.State, nsCrr.EDECode, nsCrr.EDEText = nsVstate, 0, ""
	}
	imr.Cache.Set(anchorName, dns.TypeNS, nsCrr)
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
func (imr *Imr) processTrustAnchorZone(ctx context.Context, anchorName string, dsByName map[string][]*dns.DS) error {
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

	// Validate and cache the DNSKEY RRset. The DS anchor validates it by
	// itself (TrustAnchorValidates), with no key of the zone loaded.
	if err := imr.validateAndCacheDNSKEYRRset(ctx, anchorName, rrset); err != nil {
		return err
	}

	// Only then are the keys the DS anchor matches its trust anchor keys.
	if dslist := dsByName[anchorName]; len(dslist) > 0 {
		imr.matchDSTrustAnchorsToDNSKEYs(anchorName, dslist, rrset)
	}

	// Every key in the validated RRset is Secure; a trust anchor key keeps its
	// flag and lifetime. Log what the store kept, not what was asked for: for
	// a trust anchor the two differ, and logging the request is how a
	// 15-minute anchor went unnoticed.
	imr.Cache.AddValidatedKeys(rrset)
	for _, rr := range rrset.RRs {
		if dk, ok := rr.(*dns.DNSKEY); ok {
			if k := imr.Cache.DnskeyCache.Get(anchorName, dk.KeyTag()); k != nil {
				imr.lgImr().Info("cached DNSKEY", "zone", anchorName, "keyid", k.Keyid, "trustAnchor", k.TrustAnchor, "expires", k.Expiration)
			}
		}
	}

	// Add zone to ZoneMap as secure when DNSKEY RRset validates (DS trust anchor validated)
	imr.Cache.SetZoneState(anchorName, cache.ValidationStateSecure)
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

// initializeImrTrustAnchors is New's and Start's halves of the trust anchor
// set-up in one, for the anchors in ic: loadConfiguredTrustAnchors, then
// activateTrustAnchors. For SetUpTrustAnchors and tests.
func (imr *Imr) initializeImrTrustAnchors(ctx context.Context, ic Config) error {
	imr.loadConfiguredTrustAnchors(ic)
	return imr.activateTrustAnchors(ctx, ic)
}

func (imr *Imr) selectDeferredRootAnchor(ctx context.Context) {
	if imr == nil || imr.Cache == nil || !imr.bootConf.Testing.SkipAnchorPrefetch() || imr.anchorsErr != nil || imr.Cache.HasTrustAnchors() {
		return
	}
	probe, why := imr.bootConf.RootAnchorProbe()
	if !probe {
		return
	}
	imr.anchorSelectMu.Lock()
	if imr.anchorProbeDone || imr.Cache.HasTrustAnchors() {
		imr.anchorSelectMu.Unlock()
		return
	}
	imr.anchorProbeDone = true
	imr.anchorSelectMu.Unlock()
	ta := newTrustAnchors()
	ta.add(imr.rootAnchorByProbe(ctx, why), nil)
	if ctx.Err() != nil && ta.empty() {
		imr.anchorSelectMu.Lock()
		imr.anchorProbeDone = false
		imr.anchorSelectMu.Unlock()
		return
	}
	if !ta.empty() {
		imr.installTrustAnchors(ta)
	}
}

// activateTrustAnchors fetches and validates the DNSKEY RRset of each zone
// with an anchor New loaded (processTrustAnchorZone), the root first. With no
// anchor configured and a root that may not be the IANA root, the compiled-in
// anchor is used, and installed here, if that root serves a key that matches
// it and signs its DNSKEY RRset with a signature valid now. Until then, lookups
// run without it. rootAnchorByProbe tries again while the root cannot be
// reached or its signature is outside its validity period, and stops for good
// when no key matches or the signature does not verify. A stub or a forward
// for "." that leads to a real root is still the real root, and its keys are
// validated by the anchor like any other.
//
// One zone that fails does not stop the others: every anchor zone is Secure
// from the moment it was loaded, and one whose DNSKEY RRset was not fetched
// here has it fetched on demand. Start processes a DS anchor that failed again
// until its keys match (activateTrustAnchorsRetrying).
func (imr *Imr) activateTrustAnchors(ctx context.Context, ic Config) error {
	_, err := imr.activateTrustAnchorZones(ctx, ic)
	return err
}

// anchorKeysRetry is how long to wait between attempts to match a DS trust
// anchor to its zone's keys (activateTrustAnchorsRetrying), as the root probe
// waits for the root (rootProbeRetry). The last wait repeats, for as long as
// the resolver runs. A variable so that a test can shorten it.
var anchorKeysRetry = []time.Duration{5 * time.Second, 15 * time.Second, 30 * time.Second, time.Minute}

// activateTrustAnchorsRetrying is activateTrustAnchors for Start. A DS anchor
// whose zone failed (processTrustAnchorZone: its DNSKEY RRset could not be
// fetched, or no key in it matches the DS and validates the set) is processed
// again, after 5s, 15s, 30s and then every minute, until it succeeds or ctx
// ends (#1229).
//
// Until then the zone is Secure and its signed data still validates against
// the DS, but no trust anchor key is loaded for it. A delegation that nothing
// above it judges is then Indeterminate rather than Insecure
// (ReferralChildState, ruling F2), and with a trust anchor configured a signed
// answer from below it is SERVFAIL. One transient failure at start-up used to
// leave the resolver so until a restart. A zone with only DNSKEY anchors has
// its keys from the configuration, and is not retried.
func (imr *Imr) activateTrustAnchorsRetrying(ctx context.Context, ic Config) {
	pending, err := imr.activateTrustAnchorZones(ctx, ic)
	if err != nil {
		imr.lgImr().Warn("trust anchor initialization failed", "err", err)
	}
	for attempt := 0; len(pending) > 0; attempt++ {
		wait := anchorKeysRetry[min(attempt, len(anchorKeysRetry)-1)]
		imr.lgImr().Warn("DS trust anchor not matched to its zone's keys yet; until it is, no trust anchor key"+
			" is loaded for it and delegations nothing else judges stay indeterminate. Will retry",
			"zones", slices.Sorted(maps.Keys(pending)), "retry-in", wait)
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		for name := range pending {
			if err := imr.processTrustAnchorZone(ctx, name, pending); err != nil {
				if ctx.Err() != nil {
					return
				}
				imr.lgImr().Warn("DS trust anchor still not matched", "zone", name, "attempt", attempt+2, "err", err)
				continue
			}
			imr.lgImr().Info("DS trust anchor matched to its zone's keys after failed attempts", "zone", name, "attempts", attempt+2)
			delete(pending, name)
		}
	}
}

// activateTrustAnchorZones is activateTrustAnchors. It also returns the DS
// anchors of the zones that failed, by zone, for Start to retry.
func (imr *Imr) activateTrustAnchorZones(ctx context.Context, ic Config) (map[string][]*dns.DS, error) {
	if imr.anchorsErr != nil {
		return nil, imr.anchorsErr
	}
	ta := imr.anchors
	if ta.empty() {
		probe, why := ic.RootAnchorProbe()
		if !probe {
			return nil, nil
		}
		ta = newTrustAnchors()
		ta.add(imr.rootAnchorByProbe(ctx, why), nil)
		if ta.empty() {
			return nil, nil
		}
		imr.installTrustAnchors(ta)
	}
	names := ta.zones()
	imr.lgImr().Info("processing trust anchor zones", "count", len(names), "names", names)
	var errs []error
	failed := map[string][]*dns.DS{}
	for _, name := range names {
		// An anchor zone this server hosts is its own trust point once it
		// answers (holdOwnZoneKeys). The resolver starts before the zones
		// load, and fetching the keys of one that has not loaded yet asked
		// the forward about the server's own zone (#842). The anchor itself
		// is in place already, for any question that comes first.
		if imr.pendingOwnZone != nil && imr.pendingOwnZone(name) {
			imr.lgImr().Info("trust anchor zone is hosted here and not loaded yet: its keys will come from the zone", "zone", name)
			if dslist := ta.ds[name]; len(dslist) > 0 {
				imr.seedDSRRsetFromTrustAnchors(name, dslist)
			}
			continue
		}
		if err := imr.processTrustAnchorZone(ctx, name, ta.ds); err != nil {
			errs = append(errs, fmt.Errorf("trust anchor %s: %w", name, err))
			if dslist := ta.ds[name]; len(dslist) > 0 {
				failed[name] = dslist
			}
		}
	}
	return failed, errors.Join(errs...)
}
