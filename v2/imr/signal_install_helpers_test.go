/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package imr

import (
	"strings"

	cache "github.com/johanix/tdns/v2/cache"
	core "github.com/johanix/tdns/v2/core"
	"github.com/johanix/tdns/v2/core/discovery"
	"github.com/miekg/dns"
)

// The tests' ways of installing a signal on one server, each decoding it as
// the resolver does (ootsSignal, or the transport signal reader) and
// installing it through cache.BuildSignal and cache.AuthServer.InstallSignal.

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

// installAlpnSignal installs a signal read from alpn on server under guard,
// as the reader gives one (R4): each transport token listed at weight 100,
// with the absence defaults, and the source alpn.
func installAlpnSignal(server *cache.AuthServer, tokens []string, ports map[core.Transport]uint16, targets map[core.Transport]string,
	via string, path []cache.SignalHop, guard signalGuard) bool {
	raw := map[string]uint8{}
	for _, tok := range tokens {
		raw[strings.ToLower(strings.TrimSpace(tok))] = 100
	}
	spec, ok := ootsSignal(raw)
	spec.Source = discovery.SourceALPN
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

// ootsRecord is one signal record as a test gives it: parsed from text
// (ootsRecordOf), or written field by field, its oots weights raw (or alpn
// alone), its port, its target ("" for ".") and its SvcPriority (0 for 1).
type ootsRecord struct {
	rr       *dns.SVCB
	raw      map[string]uint8
	alpn     []string
	port     uint16
	target   string
	priority uint16
}

const testSignalOwner = "_dns.ns.example."

// svcb is the record, at owner.
func (r ootsRecord) svcb(owner string) *dns.SVCB {
	if r.rr != nil {
		rr := dns.Copy(r.rr).(*dns.SVCB)
		rr.Hdr.Name = owner
		return rr
	}
	rr := &dns.SVCB{Hdr: dns.RR_Header{Name: owner, Rrtype: dns.TypeSVCB, Class: dns.ClassINET, Ttl: 3600},
		Priority: max(r.priority, 1), Target: "."}
	if r.target != "" {
		rr.Target = dns.Fqdn(r.target)
	}
	if len(r.alpn) > 0 {
		rr.Value = append(rr.Value, &dns.SVCBAlpn{Alpn: r.alpn})
	}
	if r.port != 0 {
		rr.Value = append(rr.Value, &dns.SVCBPort{Port: r.port})
	}
	if len(r.raw) > 0 {
		var e []dns.SVCBOotsEntry
		for _, k := range []string{"udp", "tcp", "do53", "dot", "doq", "doh"} {
			if w, ok := r.raw[k]; ok {
				e = append(e, dns.SVCBOotsEntry{Proto: k, Weight: w})
			}
		}
		rr.Value = append(rr.Value, &dns.SVCBOots{Oots: e})
	}
	return rr
}

// ootsRecordOf is the record text as a test record.
func ootsRecordOf(t interface {
	Helper()
	Fatalf(string, ...any)
}, text string) ootsRecord {
	t.Helper()
	rr, err := dns.NewRR(text)
	if err != nil {
		t.Fatalf("%s: %v", text, err)
	}
	return ootsRecord{rr: rr.(*dns.SVCB)}
}

// combineOOTSEndpoints reads recs as one signal RRset, targets honoured, as
// installSVCBSignal reads a set on a Secure path (signalSpec): the weights by
// signal token, do53 read as udp and tcp, and the ports and targets.
func combineOOTSEndpoints(recs []ootsRecord) (map[string]uint8, map[core.Transport]uint16, map[core.Transport]string) {
	var rrs []dns.RR
	for _, r := range recs {
		rrs = append(rrs, r.svcb(testSignalOwner))
	}
	spec, _ := signalSpec(discovery.ReadSignal(testSignalOwner, rrs, nil, discovery.SignalOptions{}))
	raw := map[string]uint8{}
	for t, w := range spec.Weights {
		raw[core.TransportToSignalToken[t]] = w
	}
	return raw, spec.Ports, spec.Targets
}

// combineOOTSRecords is combineOOTSEndpoints without the targets: the
// weights and the ports.
func combineOOTSRecords(recs []ootsRecord) (map[string]uint8, map[core.Transport]uint16) {
	raw, ports, _ := combineOOTSEndpoints(recs)
	return raw, ports
}
