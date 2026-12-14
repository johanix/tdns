/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package cache

import (
	"slices"
	"sort"
	"time"

	core "github.com/johanix/tdns/v2/core"
)

// TrafficClass says on whose behalf a query to an auth server was sent: a
// client's, by the PRIVACY level its query carried, or the resolver's own
// (transport signals, DNSKEY and DS for validation, nameserver addresses,
// priming, and every lookup that is not a DNS client's). The client levels
// matter because they change the selection: a query with PRIVACY draws only
// among the encrypted transports.
type TrafficClass uint8

const (
	ClassNone          TrafficClass = iota // a client query without PRIVACY, or with PRIVACY none
	ClassOpportunistic                     // a client query with PRIVACY opportunistic
	ClassStrict                            // a client query with PRIVACY strict
	ClassInternal                          // the resolver's own lookups
	NumTrafficClasses
)

// TrafficClassNames names the classes, in their order.
var TrafficClassNames = [NumTrafficClasses]string{"none", "opportunistic", "strict", "internal"}

// String is the class's name, as TrafficClassNames has it.
func (c TrafficClass) String() string {
	if c < NumTrafficClasses {
		return TrafficClassNames[c]
	}
	return "unknown"
}

// SignalSourceConfig is the ReceivedSignal.Source of a stub's configured
// transports.
const SignalSourceConfig = "config"

// ReceivedSignal is a transport signal as it was given, before the absence
// defaults (do53 100, the others 0) that the weights used for selection carry:
// only the transports it named, with the weights it gave them. An explicit
// dot:0 and a signal that does not mention DoT are the same to selection, but
// not to someone checking what a server publishes.
type ReceivedSignal struct {
	Source  string                   // "oots" (SVCB oots or TSYNC weights), "alpn" (SVCB ALPN only: 100 each), SignalSourceConfig (a stub), "operator" (set server transport)
	Weights map[core.Transport]uint8 // the transports named, with their weights
	// Ports is the non-default port assigned to a transport this signal
	// named, udp (TransportDo53) and tcp (TransportDo53TCP) included. Absent
	// means that transport keeps its usual port.
	Ports map[core.Transport]uint16
	// Targets is the TargetName, other than ".", of the record each transport
	// was taken from (endpoint.go), udp and tcp included. Only a record whose
	// whole path validated Secure gives one; the do53 shorthand never does.
	Targets map[core.Transport]string
	// Via is where the signal arrived (SignalViaReferral, SignalViaResponse,
	// SignalViaLookup). Empty for a signal that did not come from an SVCB
	// RRset: a TSYNC, a stub's configuration, an operator's override.
	Via string
	// Path is the RRsets the signal was read from, each with its validation
	// state (signal_state.go): the _dns.<ns> RRset, then each AliasMode hop's
	// target in the order followed. Nil when Via is empty.
	Path []SignalHop
	// DoHPath is the dohpath URI template (RFC 9461 section 5) of the record
	// doh was taken from; "" when it had none, and DoH goes to /dns-query.
	DoHPath string
	// DoHHTTP are the HTTP versions that record offers doh over (h2, h3);
	// nil without doh.
	DoHHTTP []string
}

// PathState is the validation state of the whole path (SignalPathState).
// SignalStateUnknown for nil or a signal with no path.
func (r *ReceivedSignal) PathState() ValidationState {
	if r == nil {
		return SignalStateUnknown
	}
	return SignalPathState(r.Path)
}

// clone is a copy of r that shares nothing with it; nil for nil.
func (r *ReceivedSignal) clone() *ReceivedSignal {
	if r == nil {
		return nil
	}
	var path []SignalHop
	if r.Path != nil {
		path = append([]SignalHop(nil), r.Path...)
	}
	return &ReceivedSignal{Source: r.Source, Weights: copyMap(r.Weights), Ports: copyMap(r.Ports), Targets: copyMap(r.Targets),
		Via: r.Via, Path: path, DoHPath: r.DoHPath, DoHHTTP: slices.Clone(r.DoHHTTP)}
}

// AuthServerStats is one AuthServer instance's transport-usage counters, with
// what is needed to read them per server rather than per zone.
//
// The counters live on the instance, and there is one shared instance per
// nameserver name (AuthServerMap) whatever the number of zones it serves. So a
// per-zone listing repeats the same counters under every zone; this is the
// listing that shows each of them once. A stub zone's servers are the
// exception: each is a private instance (see AddStub), counted apart from the
// shared instance of the same name, and reported as its own entry.
type AuthServerStats struct {
	Name       string
	Src        string                   // "answer", "glue", "hint", "priming", "stub", ...
	Shared     bool                     // the AuthServerMap instance, shared by every zone the name serves
	Zones      []string                 // the zones whose ServerMap lists this instance, sorted
	Transports []core.Transport         // the transports selection considers
	Weights    map[core.Transport]uint8 // the weights selection uses, absence defaults included; nil without a signal
	Received   *ReceivedSignal          // the signal as given; nil when there was none
	TransportStats
}

// EvictedAuthServerStats is what the instances evicted from AuthServerMap in
// the counting period had counted, folded together (authserver_slots.go), and
// how many they were. It includes what queries still holding one counted
// after it was evicted.
type EvictedAuthServerStats struct {
	Servers uint64
	TransportStats
}

// AuthServerStats snapshots the transport-usage counters of every AuthServer
// instance, once each, and returns them sorted by name with the start of the
// counting period and the evicted instances' total. With reset, each
// instance's counters are cleared in the same step as its snapshot, the total
// too, and a new period starts: all of them, always -- the counters the
// per-zone listings show are the same ones.
func (rrcache *RRsetCacheT) AuthServerStats(reset bool) (time.Time, []AuthServerStats, EvictedAuthServerStats) {
	rrcache.statsMu.Lock()
	defer rrcache.statsMu.Unlock()

	type entry struct {
		as     *AuthServer
		shared bool
		zones  []string
	}
	byInstance := map[*AuthServer]*entry{}
	var order []*AuthServer
	add := func(as *AuthServer) *entry {
		e, ok := byInstance[as]
		if !ok {
			e = &entry{as: as}
			byInstance[as] = e
			order = append(order, as)
		}
		return e
	}
	// The shared instances first, so that one no zone lists any more (its
	// ServerMap entry expired) is still reported: its counters are still there.
	for item := range rrcache.AuthServerMap.IterBuffered() {
		if item.Val != nil {
			add(item.Val).shared = true
		}
	}
	for item := range rrcache.ServerMap.IterBuffered() {
		for _, as := range item.Val {
			if as != nil {
				e := add(as)
				e.zones = append(e.zones, item.Key)
			}
		}
	}

	since := rrcache.statsSince
	out := make([]AuthServerStats, 0, len(order))
	for _, as := range order {
		e := byInstance[as]
		sort.Strings(e.zones)
		sig := as.Signal()
		s := AuthServerStats{
			Name:       as.Name,
			Src:        as.GetSrc(),
			Shared:     e.shared,
			Zones:      e.zones,
			Transports: cloneSlice(sig.Transports),
			Weights:    copyMap(sig.Weights),
			Received:   sig.Received.clone(),
		}
		if reset {
			s.TransportStats = as.TakeTransportStats()
		} else {
			s.TransportStats = as.SnapshotTransportStats()
		}
		out = append(out, s)
	}
	evicted := EvictedAuthServerStats{Servers: rrcache.evictedServers}
	if reset {
		evicted.TransportStats = rrcache.evicted.TakeTransportStats()
		rrcache.evictedServers = 0
		rrcache.statsSince = time.Now()
	} else {
		evicted.TransportStats = rrcache.evicted.SnapshotTransportStats()
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].Shared && !out[j].Shared
	})
	return since, out, evicted
}
