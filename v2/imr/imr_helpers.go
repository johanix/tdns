/*
 * Copyright (c) 2024 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package imr

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	cache "github.com/johanix/tdns/v2/cache"
	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

const (
	transportQueryReasonObservation   = "opportunistic-signal"
	transportQueryReasonNewServer     = "new-auth-server"
	transportQueryReasonStrictPrivacy = "strict-privacy"
	// transportQueryReasonVerify is the verifying lookup for a signal record
	// with a target, which waits for a Secure verdict (R1).
	transportQueryReasonVerify = "verify-redirect"
	// transportQueryReasonNoUsableTransport is the lookup a query starts, or
	// joins, when none of its servers has a transport it may use now
	// (IterativeDNSQuery, #1065).
	transportQueryReasonNoUsableTransport = "no-usable-transport"
)

// detachedContext returns the context for fire-and-forget background work
// spawned during a query (NS revalidation, transport-signal and TLSA
// discovery, out-of-bailiwick nameserver addresses). The timeout bounds it, so
// a stuck background goroutine cannot leak forever.
//
// It is not derived from the query's context. The query's deferred cancel
// fires as soon as the foreground returns, and every in-flight DNS query in
// the background then failed with "context canceled": validation of an apex
// NS RRset, for one, never reached the signer's DNSKEYs.
//
// Nor does it keep the query's values. Those describe the query: a DS proof
// marks the context it asks its DS questions under, so that a referral met
// there is judged from the cache alone (cache.ReferralChildState). Background
// work that inherited the mark judged every referral of its own walk that way,
// and stored the verdicts.
func detachedContext(timeout time.Duration) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), timeout)
}

func (imr *Imr) TransportSignalRRType() uint16 {
	if imr == nil {
		return dns.TypeSVCB
	}
	if val, ok := imr.Options[OptTransportSignalType]; ok {
		switch strings.ToLower(val) {
		case "tsync":
			return core.TypeTSYNC
		}
	}
	return dns.TypeSVCB
}

// TransportSignalCached reports whether the cache holds owner's transport
// signal. A cached denial is not one (cachedTransportSignal).
func (imr *Imr) TransportSignalCached(owner string) bool {
	if owner == "" || imr == nil {
		return false
	}
	signal, _ := imr.cachedTransportSignal(owner)
	return signal != nil
}

// cachedTransportSignal reads what the cache holds for owner's transport
// signal: the signal itself, or a denial that there is one.
//
// A denial stands for "signals nothing" until its entry expires, and no
// lookup is made before then: RFC 2308 negative caching, with the lifetime
// the cache gives denials (#523). Nothing else may keep that verdict longer,
// or a zone that publishes a signal afterwards is never seen to (#776).
//
// Only an answer of the signal's own type is a signal: a denial's entry holds
// the SOA that proves it, in the place the signal would have.
func (imr *Imr) cachedTransportSignal(owner string) (signal *cache.CachedRRset, denied bool) {
	if imr.Cache == nil || owner == "" {
		return nil, false
	}
	rrtype := imr.TransportSignalRRType()
	c := imr.Cache.Get(owner, rrtype)
	if c == nil {
		return nil, false
	}
	switch c.Context {
	case cache.ContextAnswer:
		if c.RRset != nil && c.RRset.RRtype == rrtype && len(c.RRset.RRs) > 0 {
			return c, false
		}
	case cache.ContextNXDOMAIN, cache.ContextNoErrNoAns:
		return nil, true
	}
	return nil, false
}

// settleTransportSignalLookup records in the tracker how a lookup of owner's
// transport signal ended.
//
// A signal found is a success. A denial is not a failure: the zone has
// answered, and its cached denial says "no signal" for as long as it lives.
// The tracker forgets the owner, so the first query after the denial expires
// looks again at once. A denial with TTL 0 is not cached at all, and the next
// query looks again straight away. Recording a denial as a success was
// terminal (Query used to hand back a cached denial's SOA as the answer,
// #698), and as a failure it added the backoff meant for servers that do not
// answer; either way the verdict outlived the denial. Anything else is a
// failure, retried after the backoff.
func (imr *Imr) settleTransportSignalLookup(owner string, resp *Response, err error) {
	switch {
	case err == nil && resp != nil && resp.RRset != nil &&
		resp.RRset.RRtype == imr.TransportSignalRRType() && len(resp.RRset.RRs) > 0:
		imr.TransportSignalDiscovery.Succeed(owner)
	case err == nil && resp != nil && resp.Denial != 0:
		imr.TransportSignalDiscovery.Reset(owner)
	default:
		imr.TransportSignalDiscovery.Fail(owner, err)
	}
}

func (imr *Imr) maybeQueryTransportSignal(ctx context.Context, owner string, reason string) {
	if owner == "" || imr.Cache == nil || ctx == nil {
		return
	}
	// With transport signals turned off, a signal would not be used, so
	// none is looked up, whatever the discovery options say.
	if imr.Options[OptUseTransportSignals] == "false" {
		return
	}
	switch reason {
	case transportQueryReasonObservation:
		// Proceed if either option is enabled
		if imr.Options[OptQueryForTransport] == "true" || imr.Options[OptAlwaysQueryForTransport] == "true" {
			imr.launchTransportSignalQuery(ctx, owner, reason)
		}
	case transportQueryReasonNewServer:
		// Only proceed if always-query option is enabled
		if imr.Options[OptAlwaysQueryForTransport] == "true" {
			imr.launchTransportSignalQuery(ctx, owner, reason)
		}
	case transportQueryReasonVerify:
		// A redirect is honoured only once its path validates. Where the
		// Additional section could not tell, this lookup can, whether or not
		// the options ask for discovery. Only use-transport-signals: false
		// turns it off.
		if imr.Options[OptUseTransportSignals] != "false" {
			imr.launchTransportSignalQuery(ctx, owner, reason)
		}
	case transportQueryReasonStrictPrivacy, transportQueryReasonNoUsableTransport:
		// A strict query cannot use a server whose transports it does not
		// know, nor can any query whose servers have nothing else left (the
		// server's Do53 in backoff, say), so they look the transports up
		// whether or not the options ask for discovery. Only
		// use-transport-signals: false turns signals off.
		if imr.Options[OptUseTransportSignals] != "false" {
			imr.launchTransportSignalQuery(ctx, owner, reason)
		}
	default:
		// Proceed if either option is enabled
		if imr.Options[OptQueryForTransport] == "true" || imr.Options[OptAlwaysQueryForTransport] == "true" {
			imr.launchTransportSignalQuery(ctx, owner, reason)
		}
	}
}

func (imr *Imr) launchTransportSignalQuery(ctx context.Context, owner string, reason string) {
	if owner == "" || ctx == nil || imr.Cache == nil {
		return
	}
	if signal, denied := imr.cachedTransportSignal(owner); signal != nil || denied {
		// The cache holds owner's signal, so there is nothing to look up
		// at owner. When it is an alias the Additional section could not
		// follow to its end, a hop on its path may be missing from the
		// cache: the alias is followed again from the cache, which looks
		// such a hop up once signalAliasHopRetry has passed, rather than
		// only after owner's RRset expires.
		if reason == transportQueryReasonVerify && signal != nil {
			imr.refollowAliasOwner(aliasWalkFor(ctx), owner)
		}
		return
	}
	if !imr.TransportSignalDiscovery.Begin(owner) {
		return
	}
	go func() {
		queryCtx, cancel := transportSignalQueryContext(ctx)
		defer cancel()
		rrtype := imr.TransportSignalRRType()
		if imr.Cache.Debug {
			imr.Cache.Logger.Printf("Transport signal query (%s): querying %s %s", reason, owner, dns.TypeToString[rrtype])
		}
		resp, err := imr.imrQuery(queryCtx, owner, rrtype, dns.ClassINET, false)
		if imr.Cache.Debug && (err != nil || resp == nil || resp.RRset == nil || resp.RRset.RRtype != rrtype) {
			imr.Cache.Logger.Printf("Transport signal query (%s) found no signal for %s %s: %v", reason, owner, dns.TypeToString[rrtype], err)
		}
		imr.settleTransportSignalLookup(owner, resp, err)
	}()
}

// transportSignalQueryContext is the context of the transport-signal lookup
// that launchTransportSignalQuery starts for a query made on ctx: detached,
// with a deadline of its own, and marked as a signal lookup's. When ctx is
// part of an alias hop's lookup, so is the signal lookup (aliasWalkFor): the
// AliasMode record in its answer is followed through the cache only, and its
// next hop is left to the walk of an owner outside any hop lookup.
func transportSignalQueryContext(ctx context.Context) (context.Context, context.CancelFunc) {
	queryCtx, cancel := detachedContext(5 * time.Second)
	queryCtx = withTransportSignalLookup(queryCtx)
	if aliasWalkFor(ctx).cacheOnly {
		queryCtx = withSignalAliasHopLookup(queryCtx)
	}
	return queryCtx, cancel
}

// transportSignalLookupKey marks the context of a transport-signal lookup
// (launchTransportSignalQuery), and of everything that lookup asks on the way.
type transportSignalLookupKey struct{}

// withTransportSignalLookup marks ctx as a transport-signal lookup's.
func withTransportSignalLookup(ctx context.Context) context.Context {
	return context.WithValue(ctx, transportSignalLookupKey{}, true)
}

// inTransportSignalLookup reports whether ctx is a transport-signal lookup's.
func inTransportSignalLookup(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	in, _ := ctx.Value(transportSignalLookupKey{}).(bool)
	return in
}

// cachedSignal is what the cache holds at a server's transport-signal owner
// (applyCachedTransportSignal).
type cachedSignal struct {
	signal bool   // an RRset that gives a signal, installed where it was still needed
	denied bool   // a denial that there is one
	hop    string // the alias hop the RRset's path stopped at, whose lookup is in flight
}

// applyCachedTransportSignal applies the transport signal the cache holds at
// owner, and reports what the cache holds there: an RRset that gives a
// signal, a denial that there is one, or an AliasMode RRset whose path
// stopped at a hop whose lookup is in flight. An RRset that gives nothing,
// such as an alias that leads to no signal, is reported as nothing. With
// transport signals turned off it applies nothing and reports nothing.
//
// A signal reaches a server through the zone server maps it is listed in
// (installTransportRRset). A server that was in none when the answer
// came in, because the zone was met afterwards or its address lookup had not
// ended, missed it. It is applied to those servers, and to servers, the ones
// a caller holds, whether or not they are in a zone map yet: to each that
// still needs it when the install takes the server's lock (stillNeedsSignal),
// so that a signal installed after the cache was read is not overwritten.
//
// walk is how an AliasMode record in the signal is followed: the caller's
// (aliasWalkFor), so that a query that is part of an alias hop's lookup
// follows a cached alias through the cache only, as it does the one in an
// answer.
func (imr *Imr) applyCachedTransportSignal(walk aliasWalk, owner string, servers ...*cache.AuthServer) cachedSignal {
	if imr.Options[OptUseTransportSignals] == "false" {
		return cachedSignal{}
	}
	cached, denied := imr.cachedTransportSignal(owner)
	if cached != nil {
		found := imr.installTransportRRset(walk, owner, cached.RRset, cached.State, stillNeedsSignal, servers...)
		return cachedSignal{signal: found.signal, hop: found.hop}
	}
	return cachedSignal{denied: denied}
}

// testHookSignalLookupStarted, when set, runs in startSignalWaits between
// starting or joining a server's signal lookup and the wait's first look at
// whether it is still running. A test ends the lookup there, in the window a
// real one can end in.
var testHookSignalLookupStarted func(owner string)

// testHookSignalWaitWatching, when set, runs in signalWaits.running when the
// wait first finds a lookup it waits for running: of the signal at owner, or
// of its alias hop hop. A test ends the lookup there, once the wait is sure
// to see it end.
var testHookSignalWaitWatching func(owner, hop string)

// awaitTransportSignals learns the transports of the servers in serverMap
// that have signalled none, for a strict-privacy query that has no server it
// may use. It waits as awaitTransportSignalsUntil does, within the query's
// signal-wait budget, until a server can carry the query under strict
// privacy.
//
// Without it the first strict query to a zone just met through a referral
// always failed (#776). With always-query-for-transport the referral started
// the lookups, but nothing waited for them; without it nothing looked at all,
// and a strict query, which never goes out in cleartext, could not bring the
// signal in the Additional section either.
func (imr *Imr) awaitTransportSignals(ctx context.Context, qname string, serverMap map[string]*cache.AuthServer) bool {
	ctx, budget := signalWaitBudgetFor(ctx)
	return budget.run(ctx, imr.strictWait(), func(wctx context.Context) bool {
		return imr.awaitTransportSignalsUntil(wctx, serverMap, transportQueryReasonStrictPrivacy,
			func() bool { return hasStrictCandidate(serverMap, qname) })
	})
}

// awaitTransportSignalsUntil learns the transports of the servers in
// serverMap that have signalled none, for a query that has no server it may
// use. It starts or joins their lookups (startSignalWaits) and waits until
// ready says a server can carry the query, every lookup it waits for has
// ended, or ctx is done (awaitLookups). It reports what ready says then.
// The caller bounds ctx with the query's signal-wait budget.
func (imr *Imr) awaitTransportSignalsUntil(ctx context.Context, serverMap map[string]*cache.AuthServer, reason string, ready func() bool) bool {
	return imr.awaitLookups(ctx, imr.startSignalWaits(ctx, serverMap, reason).running, ready)
}

// signalWait is a server a wait for transport signals looks at, and the
// lookup it waits for: of its signal at owner, or, once that has ended, of
// the alias hop that the signal cached at owner stopped at.
type signalWait struct {
	server  *cache.AuthServer
	owner   string
	hop     string // "" while it waits for the lookup of the signal itself
	watched bool   // the wait has found this lookup running
}

// signalWaits is the servers a wait for transport signals looks at
// (startSignalWaits), each until what it waits for has ended.
type signalWaits struct {
	imr   *Imr
	walk  aliasWalk
	waits []signalWait
}

// startSignalWaits starts the _dns lookup of each server in serverMap that
// has signalled no transports, or joins the one already running, and returns
// the servers a wait is to look at. reason is the lookup's, for
// maybeQueryTransportSignal: strict-privacy and no-usable-transport start a
// lookup whatever the discovery options say, and only
// use-transport-signals: false turns them off; new-auth-server starts one
// only with always-query-for-transport (awaitRunningSignalLookups).
//
// A server that holds weights is not looked up again, whatever they say, but
// a lookup of its signal that is already running is waited for: the one
// verifying a redirect that came in an Additional section that could not
// validate it, say. With none running, such a server that still needs a
// signal (stillNeedsSignal), a stub's default weights or a signal whose path
// is undecided, takes the one the cache holds. Nor is a server looked up
// whose signal the cache holds a denial of, until the denial expires, or one
// whose lookup failed and is cooling down. For a zone that signals nothing,
// only the first query after each denial expires waits. A cached alias whose
// hop the cache does not hold gives no signal until the hop's lookup has
// found it: that lookup is waited for, and the alias followed again once it
// ends.
//
// A transport-signal lookup, and what it asks on the way, never waits here:
// it could be waiting for itself, or for a lookup that waits for it. Strict
// queries could not anyway: Query never asks for privacy.
func (imr *Imr) startSignalWaits(ctx context.Context, serverMap map[string]*cache.AuthServer, reason string) *signalWaits {
	sw := &signalWaits{imr: imr, walk: aliasWalkFor(ctx)}
	if imr.Cache == nil || imr.Options[OptUseTransportSignals] == "false" || inTransportSignalLookup(ctx) {
		return sw
	}
	for _, server := range serverMap {
		if server == nil {
			continue
		}
		owner := transportOwnerForNS(server.Name)
		if owner == "" {
			continue
		}
		wait := signalWait{server: server, owner: owner}
		if held := server.Signal(); len(held.Weights) > 0 {
			// The signal may have come with a redirect whose path the
			// Additional section could not validate, which waits for the
			// running lookup to verify it, and until then it may offer the
			// query no transport it can use. With none running, a server
			// that still needs a signal takes the one the cache holds
			// (running): that lookup may have ended, or the weights may be a
			// stub's defaults, which no signal set.
			if imr.TransportSignalDiscovery.InProgress(owner) || stillNeedsSignal(held) {
				sw.waits = append(sw.waits, wait)
			}
			continue
		}
		// A signal already in the cache that never reached this server, or
		// a cached denial: the server signals nothing, until it expires.
		switch c := imr.applyCachedTransportSignal(sw.walk, owner, server); {
		case c.hop != "":
			wait.hop = c.hop
			sw.waits = append(sw.waits, wait)
		case !c.signal && !c.denied:
			imr.maybeQueryTransportSignal(ctx, owner, reason)
			if testHookSignalLookupStarted != nil {
				testHookSignalLookupStarted(owner)
			}
			sw.waits = append(sw.waits, wait)
		}
	}
	return sw
}

// running takes in what the lookups the wait is for have found, and reports
// whether one is still running. A server whose lookup has ended takes the
// signal the cache holds (applyCachedTransportSignal): the lookup applied it
// to the servers in the zone server maps, and this one may be in none, or may
// still hold the signal the lookup was to verify, or the lookup may have
// ended before it was looked at. An alias in it whose hop is being looked up
// gives no signal yet, and the server waits for that lookup. Once the hop's
// lookup has ended, the alias is followed again, the hop read as that lookup
// left it (aliasWalk.fresh), and it may stop at the next hop.
func (sw *signalWaits) running() bool {
	busy := false
	waits := sw.waits[:0]
	for _, w := range sw.waits {
		if sw.inFlight(w) {
			if !w.watched && testHookSignalWaitWatching != nil {
				testHookSignalWaitWatching(w.owner, w.hop)
			}
			w.watched = true
			waits = append(waits, w)
			busy = true
			continue
		}
		walk := sw.walk
		if w.hop != "" {
			walk.fresh = w.hop
		}
		if c := sw.imr.applyCachedTransportSignal(walk, w.owner, w.server); c.hop != "" {
			waits = append(waits, signalWait{server: w.server, owner: w.owner, hop: c.hop})
			busy = true
		}
	}
	sw.waits = waits
	return busy
}

// inFlight reports whether the lookup w waits for is running.
func (sw *signalWaits) inFlight(w signalWait) bool {
	if w.hop != "" {
		return sw.imr.signalAliasHops.inFlight(w.hop)
	}
	return sw.imr.TransportSignalDiscovery.InProgress(w.owner)
}

// lookupEnds is a waiter's reading of the background lookups it may wait
// for: a channel per kind (transport signals, alias hops, redirect targets),
// each closed when a lookup of that kind next ends.
type lookupEnds [3]<-chan struct{}

// lookupEnds reads the ends of the background lookups a query may wait for.
func (imr *Imr) lookupEnds() lookupEnds {
	return lookupEnds{imr.TransportSignalDiscovery.Ended(), imr.signalAliasHops.ends.Next(), imr.endpointAddrs.ends.Next()}
}

// ended reports whether a lookup has ended since e was read.
func (e lookupEnds) ended() bool {
	for _, ch := range e {
		select {
		case <-ch:
			return true
		default:
		}
	}
	return false
}

// testHookLookupWaitBegins, when set, runs in awaitLookups the first time a
// wait blocks: ready has said no while a lookup it waits for is running. A
// test ends a lookup there, so that the wait is what sees it end.
var testHookLookupWaitBegins func()

// awaitLookups waits for the background lookups a query cannot go on
// without: of servers' transport signals, of the alias hops cached signals
// stopped at, and of redirect targets' addresses. It asks ready, and while
// ready says no and busy says a lookup the wait is for is running, waits
// until a lookup of one of those kinds ends, and asks again. It stops when
// ready says yes, nothing it waits for is running, or ctx is done, and
// reports what ready says then. Every caller bounds ctx with the query's
// signal-wait budget (signalWaitBudget.run).
//
// Whichever lookup ends first is looked at first: one that never ends does
// not hold up one that has made the query a tuple. The ends are read before
// busy and ready look, so a lookup that ends between two looks always shows.
// busy is asked before ready, to take in what the lookups that have ended
// found, and after it, to see a lookup ready itself started: a selection
// starts the lookup of a target whose retry mark has run out. When that
// second look finds nothing running, but a lookup was running at the first
// or one has ended since the ends were read, ready is asked again before the
// wait gives up: what busy took in may have made the query a tuple. When it
// finds a lookup still running, ready is asked again before the wait blocks,
// for the same reason: the end of the lookup busy took in may be told only
// later, and the lookup still running may take the whole budget. An alias
// hop's lookup is no longer running once its hop is cached, but tells its
// end only after its owners have been followed again, so a held server in no
// zone map gets the hop's signal from busy itself (#1130 F41). Once ready has
// said yes it is not asked again: the selection it made stands, and selecting
// again could lose a suspect family's probe. A ready that says no reserves
// nothing.
func (imr *Imr) awaitLookups(ctx context.Context, busy func() bool, ready func() bool) bool {
	blocked := false
	for {
		ends := imr.lookupEnds()
		wasBusy := busy()
		if ready() {
			return true
		}
		if !busy() {
			if !wasBusy && !ends.ended() {
				return false
			}
			if ctx.Err() != nil {
				return ready()
			}
			continue
		}
		if ready() {
			return true
		}
		if !blocked && testHookLookupWaitBegins != nil {
			testHookLookupWaitBegins()
		}
		blocked = true
		select {
		case <-ends[0]:
		case <-ends[1]:
		case <-ends[2]:
		case <-ctx.Done():
			return ready()
		}
	}
}

func (imr *Imr) maybeQueryTLSA(ctx context.Context, base string) {
	if imr.Cache == nil || ctx == nil || imr.Options[OptQueryForTransportTLSA] != "true" {
		return
	}
	base = dns.Fqdn(strings.TrimSpace(base))
	if base == "." || base == "" {
		return
	}
	targets := []string{
		dns.Fqdn(fmt.Sprintf("_853._udp.%s", base)),
		dns.Fqdn(fmt.Sprintf("_853._tcp.%s", base)),
	}
	for _, owner := range targets {
		if !imr.TLSADiscovery.Begin(owner) {
			continue
		}
		go func(owner string) {
			queryCtx, cancel := detachedContext(5 * time.Second)
			defer cancel()
			resp, err := imr.imrQuery(queryCtx, owner, dns.TypeTLSA, dns.ClassINET, false)
			if err != nil || resp == nil || resp.RRset == nil || len(resp.RRset.RRs) == 0 {
				imr.TLSADiscovery.Fail(owner, err)
				return
			}
			rr := resp.RRset
			// The verdict imrQuery gives, not one on rr alone: rr may be the
			// end of a CNAME chain from owner, whose links count too. No
			// verdict means the validation failed.
			vstate := resp.ValidationState
			if vstate == 0 {
				if len(rr.RRSIGs) > 0 {
					err = fmt.Errorf("TLSA RRset for %s did not validate", owner)
					imr.lgImr().Warn("maybeQueryTLSA: failed to validate TLSA RRset", "err", err)
					imr.TLSADiscovery.Fail(owner, err)
					return
				}
				vstate = cache.ValidationStateNone
			}
			// Kept no longer than the first link of that chain to run out
			// (Response.ChainExpiration; zero when there is no chain): the
			// verdict holds only while the chain does.
			baseHint := baseFromTLSAOwner(owner)
			imr.Cache.StoreTLSAForServerUntil(baseHint, owner, rr, vstate, resp.ChainExpiration)
			imr.TLSADiscovery.Succeed(owner)
		}(owner)
	}
}

func tlsaOwnersForServer(base string, server *cache.AuthServer) []string {
	base = dns.Fqdn(strings.TrimSpace(base))
	if base == "." || base == "" {
		return nil
	}
	owners := map[string]struct{}{}
	addOwner := func(proto string) {
		owner := dns.Fqdn(fmt.Sprintf("_853._%s.%s", proto, base))
		owners[owner] = struct{}{}
	}
	if server != nil {
		for _, t := range server.GetTransports() {
			switch t {
			case core.TransportDoT:
				addOwner("tcp")
			case core.TransportDoQ:
				addOwner("udp")
			}
		}
	}
	if len(owners) == 0 {
		addOwner("tcp")
	}
	var result []string
	for owner := range owners {
		result = append(result, owner)
	}
	sort.Strings(result)
	return result
}

func baseFromTLSAOwner(owner string) string {
	owner = dns.Fqdn(strings.TrimSpace(owner))
	if owner == "." || owner == "" {
		return ""
	}
	prefixes := []string{"_853._udp.", "_853._tcp."}
	canon := core.CanonicalizeName(owner)
	for _, prefix := range prefixes {
		if strings.HasPrefix(canon, prefix) {
			return owner[len(prefix):]
		}
	}
	return ""
}

func cloneRRs(rrs []dns.RR) []dns.RR {
	if len(rrs) == 0 {
		return nil
	}
	out := make([]dns.RR, 0, len(rrs))
	for _, rr := range rrs {
		if rr == nil {
			continue
		}
		out = append(out, dns.Copy(rr))
	}
	return out
}
