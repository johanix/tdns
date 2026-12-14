/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package cache

import (
	"slices"
	"strconv"

	"github.com/miekg/dns"

	core "github.com/johanix/tdns/v2/core"
)

// Endpoint is where one transport of a nameserver is reached: a name and a
// port (docs/2026-11-14-transport-signal-alternative-endpoint.md, section 2).
// Target is "" for the nameserver itself, the name whose _dns. label owns the
// signal record (TargetName "."), and otherwise the name whose addresses the
// transport is sent to. Port 0 is the transport's default port at that name
// (853 for DoT and DoQ, 443 for DoH).
//
// A Target is stored only from a record whose whole path validated Secure
// (R1, R5); the resolver decides that before it installs the signal. udp
// (TransportDo53) and tcp (TransportDo53TCP) take an endpoint like any other
// transport; the do53 shorthand gives neither a port nor a target. Port 53 at
// the nameserver's own name stays the last resort for cleartext (the
// resolver's endpointFor).
//
// DoHPath, for doh only, is the dohpath URI template (RFC 9461 section 5)
// the signal gave: DoH is POSTed to the path it expands to
// (core.ExpandDoHPath) rather than /dns-query. "" for none.
//
// H3 and NoH2, for doh only, are the HTTP versions the signal offers it over
// (the DoH design of 2026-12-09, R2, R3): H3 that h3 is among them, NoH2 that
// h2 is not, so that the zero value is h2 alone, what DoH means without
// them.
type Endpoint struct {
	Target  string
	Port    uint16
	DoHPath string
	H3      bool
	NoH2    bool
}

// IsDefault reports whether ep is the transport's default endpoint: the
// nameserver's own name at the usual port, at the usual DoH path.
func (ep Endpoint) IsDefault() bool {
	return ep.Target == "" && ep.Port == 0 && ep.DoHPath == ""
}

// String renders ep as "target:port", with "." for the nameserver itself and
// no port for the default one.
func (ep Endpoint) String() string {
	target := ep.Target
	if target == "" {
		target = "."
	}
	if ep.Port == 0 {
		return target
	}
	return target + ":" + strconv.Itoa(int(ep.Port))
}

// endpointsFromReceived is the endpoints a signal assigns: its ports and its
// targets, by transport. Nil when it assigns none, so installing it clears
// the previous endpoints.
func endpointsFromReceived(received *ReceivedSignal) map[core.Transport]Endpoint {
	if received == nil {
		return nil
	}
	var out map[core.Transport]Endpoint
	set := func(t core.Transport, f func(*Endpoint)) {
		if out == nil {
			out = map[core.Transport]Endpoint{}
		}
		ep := out[t]
		f(&ep)
		out[t] = ep
	}
	for t, p := range received.Ports {
		if p != 0 {
			set(t, func(ep *Endpoint) { ep.Port = p })
		}
	}
	for t, target := range received.Targets {
		if target == "" || target == "." {
			continue
		}
		set(t, func(ep *Endpoint) { ep.Target = dns.Fqdn(target) })
	}
	if _, named := received.Weights[core.TransportDoH]; named {
		if received.DoHPath != "" {
			set(core.TransportDoH, func(ep *Endpoint) { ep.DoHPath = received.DoHPath })
		}
		if h3, h2 := slices.Contains(received.DoHHTTP, "h3"), slices.Contains(received.DoHHTTP, "h2"); h3 || (len(received.DoHHTTP) > 0 && !h2) {
			set(core.TransportDoH, func(ep *Endpoint) { ep.H3, ep.NoH2 = h3, !h2 })
		}
	}
	return out
}

// GetTransportEndpoint returns the endpoint the latest signal assigned to t;
// the zero Endpoint, the default one, when it assigned none. Thread-safe.
func (as *AuthServer) GetTransportEndpoint(t core.Transport) Endpoint {
	return as.Signal().Endpoints[t]
}

// SelfPort is the port t is dialed at on the server's own addresses: the
// endpoint's port when the signal left t at the server's own name, and 0, the
// transport's default, when it assigned none or sent t to a target (whose
// default endpoint is then the server's own address at the usual port).
// Thread-safe.
func (as *AuthServer) SelfPort(t core.Transport) uint16 {
	ep := as.GetTransportEndpoint(t)
	if ep.Target != "" {
		return 0
	}
	return ep.Port
}

// GetTransportEndpoints returns a copy of the endpoints the latest signal
// assigned. Thread-safe.
func (as *AuthServer) GetTransportEndpoints() map[core.Transport]Endpoint {
	return copyMap(as.Signal().Endpoints)
}

// AllowsAddrFamily reports whether addr is of an address family the resolver
// uses (imrengine.outbound-address-families): the test AddAddr applies to the
// server's own addresses, for an address of one of its endpoints.
func (as *AuthServer) AllowsAddrFamily(addr string) bool {
	if as == nil {
		return false
	}
	return as.families.allows(addr)
}

// IncrementRedirectedCounter records that a redirect target carried a
// query's answer for this server over t, the actual wire transport. The
// answer itself is counted on the target's own instance (tryServer).
func (as *AuthServer) IncrementRedirectedCounter(t core.Transport) {
	if as == nil {
		return
	}
	as.mu.Lock()
	defer as.mu.Unlock()
	if as.foldedInto != nil {
		as.foldedInto.IncrementRedirectedCounter(t)
		return
	}
	if as.RedirectedCounters == nil {
		as.RedirectedCounters = make(map[core.Transport]uint64)
	}
	as.RedirectedCounters[t]++
}

// AddIgnoredRedirects records n signal records with a target that were
// ignored for want of a Secure path.
func (as *AuthServer) AddIgnoredRedirects(n int) {
	if as == nil || n <= 0 {
		return
	}
	as.mu.Lock()
	defer as.mu.Unlock()
	if as.foldedInto != nil {
		as.foldedInto.AddIgnoredRedirects(n)
		return
	}
	as.IgnoredRedirects += uint64(n)
}
