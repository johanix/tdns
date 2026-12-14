/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package discovery

/*
 * The transport signal reader: a server's _dns SVCB RRset read as the
 * transports it offers, with their weights and one endpoint each. tdns-imr,
 * dog and tdns-traffic all read signals through it, so they cannot drift
 * apart. The rules are R1 to R10 of the DoH design (2026-12-09):
 *
 *   - oots names the transports and their weights; in a record with oots,
 *     alpn never adds a transport and never removes one (R1).
 *   - For doh, the record's own alpn gives the HTTP versions, h2 and h3
 *     (R2); with neither, doh means h2 (R3).
 *   - A record without oots is read as RFC 9461 has it: dot and doq in
 *     alpn, and h2 or h3 with a dohpath as doh, each at weight 100 (R4);
 *     only when no record of the RRset has oots (R10).
 *   - A record whose alpn names an HTTP version and that has no dohpath is
 *     ignored as a whole (R5), as RFC 9460 section 2.4.3 has a client
 *     reject a record whose SvcParams contradict each other.
 *   - doh goes to the dohpath, a template without the dns variable
 *     accepted; with none, to /dns-query (R6).
 *   - A transport named in several records takes everything from the
 *     record that wins the tie-break: the lowest SvcPriority, then the
 *     lowest RDATA in canonical order (R8).
 *
 * The caller decides what depends on where the signal came from: the host
 * an alias led from, whether records with a target are honoured, udp's port
 * at the server itself, and the DoH path to use when a record gives none
 * (SignalOptions). Ports on the bad-port list are refused for every caller
 * (badports.go). The absence defaults (udp and tcp 100, the others 0), the
 * shares, and whether the client can use an HTTP version are the caller's
 * too.
 */

import (
	"fmt"
	"net"
	"slices"
	"sort"
	"strconv"
	"strings"

	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

// Where a signal was read from.
const (
	SourceOOTS = "oots" // the oots SvcParam
	SourceALPN = "alpn" // alpn, in an RRset with no oots (R4)
)

// The HTTP versions a DoH service is offered over, as alpn names them.
const (
	ALPNH2 = "h2"
	ALPNH3 = "h3"
)

// DefaultDoHPath is where doh goes when its record gives no dohpath (R6).
const DefaultDoHPath = "/dns-query"

// TLSAKey is tdns's private SvcParamKey for TLSA data in a transport
// signal, key65281. The signal reader leaves it alone, but understands it:
// a record that makes it mandatory is still usable.
const TLSAKey dns.SVCBKey = 65281

// SignalKey says whether a transport signal understands SvcParamKey k: a
// record that makes any other key mandatory is ignored (RFC 9460 section
// 8). no-default-alpn changes nothing for transports that have no default
// ALPN (RFC 9461 section 4.1); the hints are only hints.
func SignalKey(k dns.SVCBKey) bool {
	switch k {
	case dns.SVCB_MANDATORY, dns.SVCB_ALPN, dns.SVCB_NO_DEFAULT_ALPN,
		dns.SVCB_PORT, dns.SVCB_IPV4HINT, dns.SVCB_IPV6HINT,
		dns.SVCB_DOHPATH, dns.SVCB_OOTS, TLSAKey:
		return true
	}
	return false
}

// SignalOptions is what a caller decides when it reads a signal.
type SignalOptions struct {
	// AliasFrom is the host whose AliasMode record led to the owner, ""
	// when none did. A "." target is the record's owner (RFC 9460 section
	// 2.5.2), so after an alias it names the alias target's host: the
	// owner without its _dns. label. Unless that host is AliasFrom itself,
	// such a record is read as one with that target. A CNAME changes
	// nothing.
	AliasFrom string
	// RefuseTargets leaves out every record that sends its transports
	// anywhere but the server itself: a TargetName other than ".", or a
	// "." that names another host (AliasFrom). tdns-imr refuses them unless
	// the signal's path validated Secure.
	RefuseTargets bool
	// UDPPort is the port of udp and tcp at the server itself when the
	// record gives none: the port the server is asked on. 0 is 53.
	UDPPort int
	// DoHPath is where doh goes when its record has no dohpath; "" is
	// DefaultDoHPath.
	DoHPath string
}

// Signal is a transport signal, read.
type Signal struct {
	// Owner is where the records were read, fully qualified.
	Owner string
	// Records counts the ServiceMode records at the owner.
	Records int
	// Alias is the TargetName of an AliasMode record at the owner, ""
	// when there is none. With one there is no signal here: the
	// ServiceMode records beside it are not read (RFC 9460 section 2.4.1),
	// and the caller follows the alias if it will. A malformed record
	// beside it rejects the RRset, the alias too: Alias is then "".
	Alias string
	// Source is SourceOOTS or SourceALPN when a record offers a transport,
	// "" when none does.
	Source string
	// Endpoints are the transports of the signal, combined (R8): one per
	// transport, from the record that wins the tie-break, in transport
	// order. do53 is read as udp and tcp, an explicit udp or tcp winning
	// over it. This is how an authoritative server's signal is used.
	Endpoints []SignalEndpoint
	// ByRecord are the transports each record offers, the records in
	// SvcPriority order, not combined: the endpoints RFC 9460 has a client
	// try in turn. This is how a resolver's signal is used.
	ByRecord []SignalEndpoint
	// RefusedTargets counts the records SignalOptions.RefuseTargets left
	// out.
	RefusedTargets int
	// Ignored says what the records held that is not used, and why.
	Ignored []string
}

// SignalEndpoint is one transport a signal offers.
type SignalEndpoint struct {
	// Transport is the oots token: udp, tcp, dot, doq or doh.
	Transport string
	// Weight is the oots weight, at most 100; 100 for a transport read
	// from alpn (R4).
	Weight int
	// Port is where the transport is: the record's port, else the
	// transport's own port (853 for dot and doq, 443 for doh, 53 for udp
	// and tcp at a target), else, for udp and tcp at the server itself,
	// SignalOptions.UDPPort. DefaultPort says the record gave none, or one
	// on the bad-port list.
	Port        int
	DefaultPort bool
	// Target is the name the transport is at, fully qualified: the
	// record's TargetName, or for "." the owner, or after an alias the
	// alias target's host (SignalOptions.AliasFrom). Self says it is the
	// server itself: a "." that no alias sent elsewhere, or a record whose
	// port was refused. PortRefused says the latter: the endpoint is the
	// server itself wherever the records were read, through an alias or a
	// CNAME too.
	Target      string
	Self        bool
	PortRefused bool
	// Priority is the SvcPriority of the record the endpoint is from.
	Priority uint16
	// Hints are the record's address hints, and Extra the A and AAAA
	// records for Target in the additional section.
	Hints []net.IP
	Extra []net.IP
	// DoHPath is the dohpath URI template for doh, or the default (R6);
	// DefaultDoHPath says the record gave none.
	DoHPath        string
	DefaultDoHPath bool
	// HTTP are the HTTP versions doh is offered over, ALPNH2 and ALPNH3,
	// in that order (R2, R3).
	HTTP []string
}

// Weights are the transports of the combined signal and their weights.
func (s Signal) Weights() map[string]uint8 {
	out := map[string]uint8{}
	for _, e := range s.Endpoints {
		out[e.Transport] = uint8(e.Weight)
	}
	return out
}

// Endpoint is the combined signal's endpoint for transport, and whether
// there is one.
func (s Signal) Endpoint(transport string) (SignalEndpoint, bool) {
	for _, e := range s.Endpoints {
		if e.Transport == transport {
			return e, true
		}
	}
	return SignalEndpoint{}, false
}

// signalRecord is one record a signal is read from: what it offers, and
// where.
type signalRecord struct {
	rec    SVCBRecord
	order  []string         // its transports, do53 expanded, in the order listed
	raw    map[string]uint8 // their weights, do53 not yet expanded
	http   []string         // doh's HTTP versions
	target string
	self   bool
	forced bool // the port was refused: the server itself
	hints  []net.IP
	extra  []net.IP
	port   uint16
	rdata  []byte
}

// ReadSignal reads the transport signal among the SVCB records of owner in
// answer, by R1 to R10. extra is the additional section, for the targets'
// addresses; it may be nil.
func ReadSignal(owner string, answer, extra []dns.RR, opts SignalOptions) Signal {
	set := ReadSVCB(owner, answer, extra, SignalKey)
	sig := Signal{Owner: set.Owner, Records: len(set.Records), Alias: set.Alias}
	if len(set.Malformed) > 0 {
		// RFC 9460 section 2.2: a malformed record rejects the RRset, an
		// AliasMode record in it included.
		sig.Alias = ""
		sig.Ignored = dedup(append(set.Malformed, "malformed RRset rejected"))
		return sig
	}
	if set.Alias != "" {
		return sig
	}
	dotHost := ""
	if opts.AliasFrom != "" {
		if h := dnsHost(set.Owner); !core.EqualNames(h, opts.AliasFrom) {
			dotHost = h
		}
	}

	// The records a client does not reject (RFC 9460 sections 8 and
	// 2.4.3), and whether any of them has oots (R10).
	var accepted []SVCBRecord
	hasOOTS := false
	for _, r := range set.Records {
		if !r.Usable {
			sig.Ignored = append(sig.Ignored, r.Problems...)
			continue
		}
		if http := httpVersions(r.ALPN); len(http) > 0 && r.DoHPath == "" {
			sig.Ignored = append(sig.Ignored, http[0]+" without dohpath")
			continue
		}
		if ootsParam(r.RR) != nil {
			hasOOTS = true
		}
		accepted = append(accepted, r)
	}

	var recs []signalRecord
	for _, r := range accepted {
		sr, ok := readSignalRecord(r, hasOOTS, dotHost, extra, &sig.Ignored)
		if !ok {
			continue
		}
		if opts.RefuseTargets && !sr.self {
			sig.RefusedTargets++
			sig.Ignored = append(sig.Ignored, "target "+
				strings.TrimSuffix(sr.target, ".")+" refused")
			continue
		}
		if PortRefused(sr.port) {
			// The server itself on the default ports, as if the record
			// had TargetName "." and no port.
			sig.Ignored = append(sig.Ignored,
				fmt.Sprintf("port %d refused (bad port)", sr.port))
			sr.port, sr.target, sr.self, sr.forced = 0, set.Owner, true, true
			sr.hints, sr.extra = nil, nil
		}
		recs = append(recs, sr)
	}
	if len(recs) == 0 {
		sig.Ignored = dedup(sig.Ignored)
		return sig
	}
	sig.Source = SourceALPN
	if hasOOTS {
		sig.Source = SourceOOTS
	}

	slices.SortStableFunc(recs, func(a, b signalRecord) int {
		return int(a.rec.Priority) - int(b.rec.Priority)
	})
	for _, sr := range recs {
		raw := expandDo53(sr.raw)
		for _, k := range sr.order {
			sig.ByRecord = append(sig.ByRecord, sr.endpoint(k, raw[k], opts))
		}
	}

	in := make([]ootsRecord, len(recs))
	for i, sr := range recs {
		in[i] = ootsRecord{rec: i, raw: sr.raw, priority: sr.rec.Priority, rdata: sr.rdata}
	}
	weights, from := ootsCombine(in)
	for _, k := range sortedKinds(weights) {
		sig.Endpoints = append(sig.Endpoints, recs[from[k]].endpoint(k, weights[k], opts))
	}
	sig.Ignored = dedup(sig.Ignored)
	return sig
}

// readSignalRecord reads what one accepted record offers: by its oots when
// it has one (R1), by its alpn when no record of the RRset has oots (R4),
// else nothing (R10). What it leaves out goes to ignored. ok is false when
// it offers nothing.
func readSignalRecord(r SVCBRecord, hasOOTS bool, dotHost string, extra []dns.RR, ignored *[]string) (signalRecord, bool) {
	sr := signalRecord{rec: r, target: r.Target, self: r.Dot, hints: r.Hints,
		extra: r.Extra, port: r.Port, rdata: svcbRdata(r.RR)}
	if r.Dot && dotHost != "" {
		sr.target, sr.self, sr.extra = dotHost, false, addrsIn(extra, dotHost)
	}
	http := httpVersions(r.ALPN)
	o := ootsParam(r.RR)
	switch {
	case o != nil:
		raw, skipped := ootsWeights(o)
		*ignored = append(*ignored, skipped...)
		// do53 is the server's own port 53: a record that sends its
		// transports elsewhere, by a target or a port, cannot carry it.
		if _, ok := raw["do53"]; ok && (!sr.self || sr.port != 0) {
			delete(raw, "do53")
			*ignored = append(*ignored, "do53 with a target or port")
		}
		if len(raw) == 0 {
			return sr, false
		}
		sr.raw = raw
		sr.order = sortedKinds(expandDo53(raw))
		if _, ok := raw[KindDoH]; ok {
			sr.http = http
			if len(sr.http) == 0 {
				sr.http = []string{ALPNH2} // R3
			}
		}
	case hasOOTS:
		*ignored = append(*ignored, "record without oots")
		return sr, false
	case len(r.ALPN) == 0:
		*ignored = append(*ignored, "no alpn") // RFC 9461 section 4.1
		return sr, false
	default:
		sr.raw = map[string]uint8{}
		for _, a := range r.ALPN {
			kind := ""
			switch a {
			case "dot":
				kind = KindDoT
			case "doq":
				kind = KindDoQ
			case ALPNH2, ALPNH3:
				kind = KindDoH // R5 has made sure of the dohpath
			default:
				*ignored = append(*ignored, "alpn "+a)
				continue
			}
			if _, dup := sr.raw[kind]; !dup {
				sr.raw[kind] = 100
				sr.order = append(sr.order, kind)
			}
		}
		if len(sr.raw) == 0 {
			return sr, false
		}
		sr.http = http
	}
	return sr, true
}

// endpoint is the record's endpoint for kind, at weight w.
func (sr signalRecord) endpoint(kind string, w uint8, opts SignalOptions) SignalEndpoint {
	e := SignalEndpoint{Transport: kind, Weight: int(w), Port: int(sr.port),
		Target: sr.target, Self: sr.self, PortRefused: sr.forced,
		Priority: sr.rec.Priority, Hints: sr.hints, Extra: sr.extra}
	if e.Port == 0 {
		e.DefaultPort = true
		e.Port = defaultPort(kind)
		if sr.self && !isEncrypted(kind) && opts.UDPPort > 0 {
			e.Port = opts.UDPPort
		}
	}
	if kind == KindDoH {
		e.HTTP = slices.Clone(sr.http)
		e.DoHPath = sr.rec.DoHPath
		if e.DoHPath == "" {
			e.DefaultDoHPath = true
			e.DoHPath = opts.DoHPath
		}
		if e.DoHPath == "" {
			e.DoHPath = DefaultDoHPath
		}
	}
	return e
}

// httpVersions are the HTTP versions in an alpn list, ALPNH2 and ALPNH3, in
// that order. http/1.1 is not counted (the design's Q3 is open).
func httpVersions(alpn []string) []string {
	var out []string
	for _, v := range []string{ALPNH2, ALPNH3} {
		if slices.Contains(alpn, v) {
			out = append(out, v)
		}
	}
	return out
}

// ootsParam is rr's oots SvcParam, nil for none.
func ootsParam(rr *dns.SVCB) *dns.SVCBOots {
	for _, kv := range rr.Value {
		if o, ok := kv.(*dns.SVCBOots); ok {
			return o
		}
	}
	return nil
}

// expandDo53 is a record's weights with do53 read as udp and tcp, an
// explicit udp or tcp winning over it.
func expandDo53(raw map[string]uint8) map[string]uint8 {
	out := map[string]uint8{}
	for k, w := range raw {
		out[k] = w
	}
	if w, ok := out["do53"]; ok {
		delete(out, "do53")
		for _, k := range []string{KindUDP, KindTCP} {
			if _, explicit := out[k]; !explicit {
				out[k] = w
			}
		}
	}
	return out
}

// The oots tokens a signal acts on: udp, tcp, dot, doq, doh, and do53, the
// shorthand for udp and tcp (core.IsSignalToken). Others are skipped.
func ootsToken(tok string) bool { return core.IsSignalToken(tok) }

// ootsWeights reads an oots value: its tokens, lowercased (DoT is dot), and
// their weights, a weight above 100 read as 100, and the tokens it skipped,
// as they were spelled. The codec keeps every entry; leaving out the ones a
// signal does not act on is the reader's job.
func ootsWeights(v *dns.SVCBOots) (raw map[string]uint8, skipped []string) {
	raw = map[string]uint8{}
	for _, e := range v.Oots {
		tok := strings.ToLower(e.Proto)
		if !ootsToken(tok) {
			skipped = append(skipped, "oots token "+strconv.Quote(e.Proto))
			continue
		}
		raw[tok] = min(e.Weight, 100)
	}
	return raw, skipped
}

// dnsHost is name without a leading _dns. label, in any case: the host a
// transport signal's owner is for. A name without one is its own host.
func dnsHost(name string) string {
	name = dns.Fqdn(name)
	if len(name) > len("_dns.") && strings.EqualFold(name[:len("_dns.")], "_dns.") {
		return name[len("_dns."):]
	}
	return name
}

// sortedKinds lists the kinds of m in transport order: udp, tcp, dot, doq,
// doh, and do53 after them.
func sortedKinds[V any](m map[string]V) []string {
	var ks []string
	for k := range m {
		ks = append(ks, k)
	}
	sort.Slice(ks, func(i, j int) bool { return kindRank(ks[i]) < kindRank(ks[j]) })
	return ks
}

func kindRank(k string) int {
	if r, ok := kindOrder[k]; ok {
		return r
	}
	return len(kindOrder)
}

func dedup(s []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, x := range s {
		if !seen[x] {
			seen[x] = true
			out = append(out, x)
		}
	}
	return out
}
