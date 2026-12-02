/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package imr

import (
	"strings"

	cache "github.com/johanix/tdns/v2/cache"
	core "github.com/johanix/tdns/v2/core"
)

// The tests' ways of installing a signal on one server, each decoding it as
// the resolver does (ootsSignal, alpnSignal) and installing it through
// cache.BuildSignal and cache.AuthServer.InstallSignal.

// installTransportMap installs the received oots weights kvMap on server
// under guard, with the ports and targets its records assigned, where it
// arrived and the validation state of its path.
func installTransportMap(server *cache.AuthServer, kvMap map[string]uint8, ports map[core.Transport]uint16, targets map[core.Transport]string,
	via string, path []cache.SignalHop, guard signalGuard) bool {
	spec, ok := ootsSignal(kvMap)
	spec.Ports, spec.Targets, spec.Via, spec.Path = ports, targets, via, path
	return ok && server.InstallSignal(guard, cache.BuildSignal(spec))
}

// applyTransportMapToServer installs the received oots weights kvMap on
// server, as a received signal is installed.
func applyTransportMapToServer(server *cache.AuthServer, kvMap map[string]uint8) bool {
	return installTransportMap(server, kvMap, nil, nil, "", nil, notConfigured)
}

// applyTransportMapWithPorts is applyTransportMapToServer with the ports the
// oots rule assigned.
func applyTransportMapWithPorts(server *cache.AuthServer, kvMap map[string]uint8, ports map[core.Transport]uint16) bool {
	return installTransportMap(server, kvMap, ports, nil, "", nil, notConfigured)
}

// installAlpnSignal installs the received ALPN list tokens on server under
// guard, as installTransportMap installs oots weights.
func installAlpnSignal(server *cache.AuthServer, tokens []string, ports map[core.Transport]uint16, targets map[core.Transport]string,
	via string, path []cache.SignalHop, guard signalGuard) bool {
	spec, ok := alpnSignal(tokens)
	spec.Ports, spec.Targets, spec.Via, spec.Path = ports, targets, via, path
	return ok && server.InstallSignal(guard, cache.BuildSignal(spec))
}

// applyAlpnSignalToServer installs the received comma-separated ALPN list
// alpnCSV on server.
func applyAlpnSignalToServer(server *cache.AuthServer, alpnCSV string) bool {
	return installAlpnSignal(server, strings.Split(alpnCSV, ","), nil, nil, "", nil, notConfigured)
}

// applyTransportSignalToServer installs a received transport string, the
// transport= value of a TSYNC, on server.
func (imr *Imr) applyTransportSignalToServer(server *cache.AuthServer, s string) bool {
	return imr.installTransportString(server, s, notConfigured)
}

// applyTransportRRsetFromAnswer installs the transport signal rrset, an
// answer for qname, as a fresh answer is installed.
func (imr *Imr) applyTransportRRsetFromAnswer(qname string, rrset *core.RRset, vstate cache.ValidationState, also ...*cache.AuthServer) {
	imr.installTransportRRset(aliasWalk{}, qname, rrset, vstate, notConfigured, also...)
}

// applyTransportRRsetWalk is applyTransportRRsetFromAnswer with walk for how
// an AliasMode record is followed.
func (imr *Imr) applyTransportRRsetWalk(walk aliasWalk, qname string, rrset *core.RRset, vstate cache.ValidationState, also ...*cache.AuthServer) {
	imr.installTransportRRset(walk, qname, rrset, vstate, notConfigured, also...)
}

// combineOOTSRecords is combineOOTSEndpoints without the targets: the raw
// weights and the ports.
func combineOOTSRecords(recs []ootsRecord) (map[string]uint8, map[core.Transport]uint16) {
	raw, ports, _ := combineOOTSEndpoints(recs)
	return raw, ports
}
