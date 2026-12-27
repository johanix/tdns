/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package imr

import (
	"context"
	"slices"
	"sync"
	"time"

	cache "github.com/johanix/tdns/v2/cache"
	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

// A referral's glue is used only for nameservers within the referring zone
// (imr_referral_glue.go), and a referral often carries none for a nameserver
// outside the delegated zone, so a zone whose nameservers are all
// out-of-bailiwick often arrives with no addresses for them.
// The functions here put those servers into the zone's cached server map once
// their addresses are known, so the next query into the zone starts with a
// server to send to (#682). Without them the map stayed empty for as long as
// the delegation was cached, and every query repeated the address lookups.

// storeZoneServers adds to zone's cached server map every server in servers
// that has addresses and is named in zone's cached NS RRset.
//
// The NS check keeps out a server resolved for a delegation that has since
// expired or changed. A configured stub or forward zone is left alone: its
// servers are the ones the operator named, and a server found by resolving its
// NS RRset must not route queries for it.
func (imr *Imr) storeZoneServers(zone string, servers map[string]*cache.AuthServer) {
	if imr == nil || imr.Cache == nil || zone == "" || len(servers) == 0 {
		return
	}
	if imr.ConfiguredZone(zone) {
		return
	}
	nsset := imr.Cache.Get(zone, dns.TypeNS)
	if nsset == nil || nsset.RRset == nil {
		return
	}
	named := make(map[string]bool, len(nsset.RRset.RRs))
	for _, rr := range nsset.RRset.RRs {
		if ns, ok := rr.(*dns.NS); ok {
			named[cache.ServerKey(ns.Ns)] = true
		}
	}
	store := map[string]*cache.AuthServer{}
	for name, srv := range servers {
		key := cache.ServerKey(name)
		if srv == nil || !named[key] || len(srv.GetAddrs()) == 0 {
			continue
		}
		store[key] = srv
	}
	if len(store) == 0 {
		return
	}
	if err := imr.Cache.AddServers(zone, store); err != nil {
		imr.lgDns().Debug("storeZoneServers: AddServers failed", "zone", zone, "err", err)
		return
	}
	imr.lgDns().Debug("storeZoneServers: stored servers", "zone", zone, "count", len(store))
}

// lookupServerAddrs resolves nsname's A and AAAA records, the two at once, and
// adds the addresses to srv.
func (imr *Imr) lookupServerAddrs(ctx context.Context, srv *cache.AuthServer, nsname string) {
	var wg sync.WaitGroup
	for _, atype := range imr.Cache.AddressTypes() {
		wg.Add(1)
		go func(ctx context.Context, atype uint16) {
			defer wg.Done()
			resp, err := imr.imrQuery(ctx, nsname, atype, dns.ClassINET, false)
			if err != nil || resp == nil || resp.RRset == nil {
				return
			}
			for _, addrRR := range resp.RRset.RRs {
				// AuthServer.Addrs stores BARE IPs (no port). Exchange
				// adds the port via JoinHostPort when dialing. Double-
				// porting here would produce e.g. "[1.2.3.4:53]:53" and
				// Dial would try to resolve "1.2.3.4:53" as a hostname.
				switch a := addrRR.(type) {
				case *dns.A:
					srv.AddAddr(a.A.String())
				case *dns.AAAA:
					srv.AddAddr(a.AAAA.String())
				}
			}
		}(ctx, atype)
	}
	wg.Wait()
}

// nsAddrLookups records the nameserver address lookups in flight. One lookup
// runs per nameserver name at a time, however many referrals and fallbacks
// want it: a second caller joins the running one instead of sending the same
// queries again.
type nsAddrLookups struct {
	mu      sync.Mutex
	running map[string]*nsAddrLookup // nameserver -> its lookup
}

// nsAddrLookup is one running lookup.
type nsAddrLookup struct {
	done  chan struct{}   // closed when the lookup has ended and stored its result
	zones map[string]bool // zones to add the server to when it has an address
}

// begin registers zone (if any) with nsname's lookup, and returns that lookup.
// start is true when there was none and the caller is to run it.
func (l *nsAddrLookups) begin(nsname, zone string) (lookup *nsAddrLookup, start bool) {
	key := cache.ServerKey(nsname)
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.running == nil {
		l.running = map[string]*nsAddrLookup{}
	}
	lookup, running := l.running[key]
	if !running {
		lookup = &nsAddrLookup{done: make(chan struct{}), zones: map[string]bool{}}
		l.running[key] = lookup
	}
	if zone != "" {
		lookup.zones[core.CanonicalizeName(zone)] = true
	}
	return lookup, !running
}

// end removes nsname's lookup and returns the zones registered with it. A
// caller that begins after this starts a new lookup.
func (l *nsAddrLookups) end(nsname string) []string {
	key := cache.ServerKey(nsname)
	l.mu.Lock()
	defer l.mu.Unlock()
	lookup := l.running[key]
	delete(l.running, key)
	if lookup == nil {
		return nil
	}
	zones := make([]string, 0, len(lookup.zones))
	for zone := range lookup.zones {
		zones = append(zones, zone)
	}
	return zones
}

// join registers zone with nsname's lookup if one is running, and reports
// whether one was. Unlike begin it never starts one.
func (l *nsAddrLookups) join(nsname, zone string) bool {
	key := cache.ServerKey(nsname)
	l.mu.Lock()
	defer l.mu.Unlock()
	lookup := l.running[key]
	if lookup == nil {
		return false
	}
	if zone != "" {
		lookup.zones[core.CanonicalizeName(zone)] = true
	}
	return true
}

// nsLookupChainKey carries, on a lookup's context, the nameservers whose
// lookups it is nested in: the lookup's own name last.
type nsLookupChainKey struct{}

// ended is the channel nsLookup returns when it starts nothing.
var ended = func() chan struct{} { c := make(chan struct{}); close(c); return c }()

// nsAddrLookupFallbackBudget is the per-lookup budget when the IMR's tuning
// has none: the query-budget default.
const nsAddrLookupFallbackBudget = 8 * time.Second

// nsLookup starts the address lookup for nsname, or joins the one already
// running, and registers zone to receive the server when it has an address.
// It does not wait: the returned channel is closed when the lookup has ended
// and its server is stored. The server is the shared instance for nsname.
//
// The lookup runs on a detached context, so a caller that stops waiting leaves
// it running, and its result is stored all the same. Its A and AAAA queries go
// out together, and each Query is bounded by one query budget; the
// context's deadline of twice the budget is only the outer cap.
//
// A lookup can come to need its own name: resolving ns1.example. may start at
// example., which is served by ns1.example. (a nameserver without glue), or by
// a zone that is served by names in example. (a cycle). Joining the running
// lookup would then wait on itself until its deadline. So a lookup's context
// carries the chain of names it is nested in, and nsLookup starts nothing and
// waits for nothing for a name already on ctx's chain. It still registers zone
// with the running lookup, which stores the server there when it ends. Two
// lookups that were started independently can still wait on each other; those
// waits end when the lookups' own queries run out of budget, and such a
// delegation has no address to find anyway.
//
// With always-query-for-transport, the lookup that starts also starts the
// lookup of the server's transport signal, as a referral does for a server it
// brings glue for (transportQueryReasonNewServer). A nameserver without glue
// was the one server the option never looked up (#1065). The signal can come
// in before the server is in any zone's server map, so the lookup applies it
// once it has stored the server.
func (imr *Imr) nsLookup(ctx context.Context, nsname, zone string) <-chan struct{} {
	key := cache.ServerKey(nsname)
	chain, _ := ctx.Value(nsLookupChainKey{}).([]string)
	if slices.Contains(chain, key) {
		imr.lgDns().Debug("nsLookup: nameserver is already being looked up on this chain",
			"ns", nsname, "zone", zone, "chain", chain)
		imr.nsAddrLookups.join(nsname, zone)
		return ended
	}
	lookup, start := imr.nsAddrLookups.begin(nsname, zone)
	if !start {
		return lookup.done
	}
	owner := transportOwnerForNS(nsname)
	imr.maybeQueryTransportSignal(ctx, owner, transportQueryReasonNewServer)
	budget := imr.Tuning.QueryBudget
	if budget <= 0 {
		budget = nsAddrLookupFallbackBudget
	}
	// The lookup's own context: detached, with its deadline, and carrying the
	// chain of names it is nested in with its own name added.
	lctx, cancel := detachedContext(2 * budget)
	lctx = context.WithValue(lctx, nsLookupChainKey{}, append(slices.Clone(chain), key))
	// The client's question it is for, for its fails' details.
	if c, ok := ctx.Value(clientQuestionKey{}).(clientQuestion); ok {
		lctx = context.WithValue(lctx, clientQuestionKey{}, c)
	}
	// A transport-signal lookup's address lookups are part of it: they must
	// not wait for signal lookups either (awaitTransportSignalsUntil).
	if inTransportSignalLookup(ctx) {
		lctx = withTransportSignalLookup(lctx)
	}
	// So are a target lookup's: they go to every server's default endpoint,
	// never through a redirected one (withDefaultEndpoints).
	if defaultEndpointsOnly(ctx) {
		lctx = withDefaultEndpoints(lctx)
	}
	// An alias hop's lookup's address lookups are part of it too: a cached alias
	// they apply is followed through the cache only (aliasWalkFor).
	if aliasWalkFor(ctx).cacheOnly {
		lctx = withSignalAliasHopLookup(lctx)
	}
	go func(ctx context.Context, cancel context.CancelFunc) {
		defer close(lookup.done)
		defer cancel()
		srv := imr.Cache.GetOrCreateAuthServer(nsname)
		srv.SetSrc("ns-lookup")
		imr.lookupServerAddrs(ctx, srv, nsname)
		zones := imr.nsAddrLookups.end(nsname)
		if len(srv.GetAddrs()) == 0 {
			imr.lgDns().Debug("nsLookup: no address for nameserver", "ns", nsname, "zones", zones)
			return
		}
		for _, z := range zones {
			imr.storeZoneServers(z, map[string]*cache.AuthServer{key: srv})
		}
		// srv may be an instance the cache evicted while the lookup ran
		// (serverAfterLookup). The signal reaches the instance the zones'
		// maps list all the same: installTransportRRset installs it on
		// every instance a zone's map lists, and the store above merged
		// any signal srv held into that one.
		if len(zones) > 0 && len(srv.GetTransportWeights()) == 0 {
			imr.applyCachedTransportSignal(aliasWalkFor(ctx), owner, srv)
		}
	}(lctx, cancel)
	return lookup.done
}

// serverAfterLookup is the instance to use for nsname in zone once its
// address lookup (nsLookup) has ended: the one zone's cached server map lists
// for the name, which is where the lookup stored what it found, or held when
// the map lists none. held is the instance the caller took before it waited.
// It is the same one, unless the cache evicted held while the lookup ran
// (cache/authserver_slots.go): then the lookup's store put the addresses on
// the instance the cache holds now, and held has none of them.
func (imr *Imr) serverAfterLookup(zone, nsname string, held *cache.AuthServer) *cache.AuthServer {
	if sm, ok := imr.Cache.ServerMap.Get(zone); ok {
		if srv := sm[cache.ServerKey(nsname)]; srv != nil {
			return srv
		}
	}
	return held
}

// resolveZoneServersInBackground resolves the addresses of nsnames, the
// out-of-bailiwick nameservers a referral to zone carried no addresses for,
// and adds each one that gets an address to zone's server map. It does not
// wait for them: the query that met the referral goes on without.
func (imr *Imr) resolveZoneServersInBackground(ctx context.Context, zone string, nsnames []string) {
	for _, nsname := range nsnames {
		imr.nsLookup(ctx, nsname, zone)
	}
}
