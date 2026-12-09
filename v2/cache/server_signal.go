/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package cache

import (
	"cmp"
	"maps"
	"slices"

	core "github.com/johanix/tdns/v2/core"
)

// ServerSignal is the transport signal a server holds, as one value: the
// transports selection may choose and their names, the weights it draws
// with, the signal as received, and the endpoints the signal assigned.
// BuildSignal makes one; a server never changes the one it holds. An install
// replaces the whole value (AuthServer.InstallSignal) and a reader takes one
// snapshot (AuthServer.Signal), so a reader never pairs the weights of one
// signal with the transports of another. A snapshot is shared: read it, never
// write it.
type ServerSignal struct {
	// Transports is what selection may choose (core.SelectableTransport),
	// in the signal's order.
	Transports []core.Transport
	// Alpn is the names of Transports (core.TransportToString).
	Alpn []string
	// Weights is what selection draws with, the absence defaults included
	// for a weighted signal; nil when the server has none.
	Weights map[core.Transport]uint8
	// Received is the signal as received or configured, before the absence
	// defaults; nil when the server was given none.
	Received *ReceivedSignal
	// Endpoints is where the signal put each transport (endpoint.go): a
	// target other than the server's own name, a non-default port, or both.
	// A missing entry is the default endpoint. Nil when it assigned none.
	Endpoints map[core.Transport]Endpoint
}

// noSignal is what a server that was never given a signal holds: no
// transports, no weights. Signal returns it rather than nil.
var noSignal = &ServerSignal{}

// SignalSpec is a transport signal as decoded from where it came: a received
// oots or TSYNC weight map, a received ALPN list, a stub's configuration or
// an operator's override. BuildSignal turns it into what a server holds.
type SignalSpec struct {
	// Source is ReceivedSignal.Source. Empty for no received signal: a
	// server's defaults, a stub configured with no transports, an
	// operator's reset.
	Source string
	// Weights is a weighted signal: the transports it named, the do53
	// shorthand expanded, with their weights. Selection reads it with the
	// absence defaults (udp and tcp 100, the others 0).
	Weights map[core.Transport]uint8
	// List is a list signal: the transports it named in its order, each at
	// weight 100, with no absence defaults (a stub configured with no
	// transport string). A received ALPN list is not one: it is read as oots
	// with weight 100 (discovery.ReadSignal, R4). Read only when Weights is
	// nil. With neither, the signal is NewAuthServer's default.
	List []core.Transport
	// ByWeight orders a weighted signal's transports by weight, the highest
	// first, as an operator's string has always been read; otherwise they
	// are in transport order.
	ByWeight bool
	// Ports, Targets, Via and Path are stored with the signal as
	// ReceivedSignal has them. A port of 0 is dropped.
	Ports   map[core.Transport]uint16
	Targets map[core.Transport]string
	Via     string
	Path    []SignalHop
	// DoHPath is the dohpath URI template (RFC 9461 section 5) of the record
	// doh was taken from, "" for none: where DoH is POSTed, at the doh
	// endpoint (Endpoint.DoHPath).
	DoHPath string
	// DoHHTTP are the HTTP versions that record offers doh over, h2 and
	// h3 (the DoH design of 2026-12-09, R2 and R3). nil without doh.
	DoHHTTP []string
}

// BuildSignal is the one constructor of the signal a server holds. A
// transport selection does not choose on its own (core.SelectableTransport)
// keeps its weight but is not entered among the transports. Endpoints ride
// with the signal: one that assigns none clears whatever the previous one had
// assigned when it is installed.
func BuildSignal(spec SignalSpec) *ServerSignal {
	sig := &ServerSignal{}
	var named map[core.Transport]uint8
	var order []core.Transport
	switch {
	case spec.Weights != nil:
		named = maps.Clone(spec.Weights)
		sig.Weights = withTransportDefaults(spec.Weights)
		order = slices.Sorted(maps.Keys(sig.Weights))
		if spec.ByWeight {
			slices.SortStableFunc(order, func(a, b core.Transport) int {
				return cmp.Or(cmp.Compare(sig.Weights[b], sig.Weights[a]),
					cmp.Compare(core.TransportToSignalToken[a], core.TransportToSignalToken[b]))
			})
		}
	case spec.List != nil:
		named = map[core.Transport]uint8{}
		for _, t := range spec.List {
			if _, dup := named[t]; !dup {
				named[t] = 100
				order = append(order, t)
			}
		}
		sig.Weights = maps.Clone(named)
	default:
		sig.Transports = []core.Transport{core.TransportDo53}
		sig.Alpn = []string{core.TransportToString[core.TransportDo53]}
		return sig
	}
	for _, t := range order {
		if core.SelectableTransport(t) {
			sig.Transports = append(sig.Transports, t)
			sig.Alpn = append(sig.Alpn, core.TransportToString[t])
		}
	}
	if spec.Source != "" {
		sig.Received = &ReceivedSignal{Source: spec.Source, Weights: named, Ports: dialPorts(spec.Ports),
			Targets: maps.Clone(spec.Targets), Via: spec.Via, Path: slices.Clone(spec.Path), DoHPath: spec.DoHPath,
			DoHHTTP: slices.Clone(spec.DoHHTTP)}
		sig.Endpoints = endpointsFromReceived(sig.Received)
	}
	return sig
}

// withTransportDefaults is a copy of named with the absence defaults
// (core.ApplyTransportDefaults) for the transports it leaves out: udp and tcp
// 100, dot, doh and doq 0.
func withTransportDefaults(named map[core.Transport]uint8) map[core.Transport]uint8 {
	full := maps.Clone(named)
	for t, w := range map[core.Transport]uint8{core.TransportDo53: 100, core.TransportDo53TCP: 100,
		core.TransportDoT: 0, core.TransportDoH: 0, core.TransportDoQ: 0} {
		if _, ok := full[t]; !ok {
			full[t] = w
		}
	}
	return full
}

// ParseSignalString decodes a transport string an operator wrote (a stub's
// transport: key, an "imr set server transport" override) into a weighted
// signal read by weight: the do53 shorthand expanded, every name
// core.StringToTransport knows, operator aliases included. It returns the
// names it did not know apart; they are left out.
func ParseSignalString(source, s string) (SignalSpec, []string, error) {
	raw, err := core.ParseTransportStringRaw(s)
	if err != nil {
		return SignalSpec{}, nil, err
	}
	core.ExpandDo53Shorthand(raw)
	spec := SignalSpec{Source: source, Weights: map[core.Transport]uint8{}, ByWeight: true}
	var unknown []string
	for _, k := range slices.Sorted(maps.Keys(raw)) {
		t, err := core.StringToTransport(k)
		if err != nil {
			unknown = append(unknown, k)
			continue
		}
		spec.Weights[t] = raw[k]
	}
	return spec, unknown, nil
}

// Signal returns the signal the server holds, one snapshot of it: never nil,
// and never to be written. Thread-safe.
func (as *AuthServer) Signal() *ServerSignal {
	if as == nil {
		return noSignal
	}
	if sig := as.signal.Load(); sig != nil {
		return sig
	}
	return noSignal
}

// Configured reports whether the signal came from configuration: the
// transports a stub's configuration gave its server (its transport: key). A
// stub configured without one holds no configured signal.
func (s *ServerSignal) Configured() bool {
	return s.Received != nil && s.Received.Source == SignalSourceConfig
}

// InstallSignal makes sig the signal the server holds, when ok, called with
// the signal the server holds under the lock every install takes, says so; a
// nil ok always does. It reports whether sig was installed. An install
// decided on from something read earlier rechecks here, so that a signal
// installed in between is not overwritten. ok must not call the server's
// methods: the lock is held. sig is the server's from here on: the caller
// must not change it. Thread-safe.
func (as *AuthServer) InstallSignal(ok func(held *ServerSignal) bool, sig *ServerSignal) bool {
	if as == nil || sig == nil {
		return false
	}
	as.mu.Lock()
	defer as.mu.Unlock()
	if ok != nil && !ok(as.Signal()) {
		return false
	}
	as.signal.Store(sig)
	return true
}

// updateSignal installs a copy of the signal the server holds, changed by f:
// the setters that change one part of it.
func (as *AuthServer) updateSignal(f func(*ServerSignal)) {
	if as == nil {
		return
	}
	as.mu.Lock()
	defer as.mu.Unlock()
	sig := *as.Signal()
	f(&sig)
	as.signal.Store(&sig)
}
