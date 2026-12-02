/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package discovery

/*
 * The oots SvcParam (SvcParamKey 12): the transport signal of an
 * authoritative server. It is read the way tdns-imr reads it, so that what
 * discovery reports is the mix a tdns resolver would send: records are
 * combined as imr combineOOTSEndpoints does, and the shares are those of
 * TransportPool, without privacy.
 */

import (
	"bytes"
	"cmp"
	"slices"
	"sort"
	"strconv"
	"strings"

	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

// The transports an endpoint can be on, as the oots tokens name them: udp is
// UDP with a TCP retry after truncation (core.TransportDo53), tcp plain DNS
// over TCP (core.TransportDo53TCP).
const (
	KindUDP = "udp"
	KindTCP = "tcp"
	KindDoT = "dot"
	KindDoQ = "doq"
	KindDoH = "doh"
)

// kindOrder is the order endpoints of different transports are listed in.
var kindOrder = map[string]int{KindUDP: 0, KindTCP: 1, KindDoT: 2, KindDoQ: 3, KindDoH: 4}

// defaultPort is the port of a transport whose record names none.
func defaultPort(kind string) int {
	switch kind {
	case KindDoT, KindDoQ:
		return 853
	case KindDoH:
		return 443
	default:
		return 53
	}
}

// isEncrypted says whether a transport is one the shares are drawn over by
// weight.
func isEncrypted(kind string) bool {
	return kind == KindDoT || kind == KindDoQ || kind == KindDoH
}

// ootsTokens are the tokens of an oots value that discovery acts on, as
// tdns-imr does: udp, tcp, dot, doq, doh, and do53, the deprecated shorthand
// for udp and tcp (core.IsSignalToken). Others are skipped.
func ootsToken(tok string) bool { return core.IsSignalToken(tok) }

// ootsWeights reads an oots value: its tokens, lowercased as tdns-imr
// lowercases them (DoT is dot), and their weights, a weight above 100 read as
// 100, and the tokens it skipped, as they were spelled. The codec keeps every
// entry; leaving out the ones it does not act on is the consumer's job.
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

// ootsKnown says whether an oots value names a token discovery acts on: one
// that names none is no signal, as tdns-imr has it.
func ootsKnown(v *dns.SVCBOots) bool {
	raw, _ := ootsWeights(v)
	return len(raw) > 0
}

// ootsRecord is one ServiceMode record of an auth-style signal.
type ootsRecord struct {
	rec      int              // the record's index in readSignal
	raw      map[string]uint8 // its tokens and weights
	priority uint16
	rdata    []byte // for the tie-break
}

// svcbRdata is rr's RDATA in wire form, which is also its canonical form (RFC
// 4034 section 6.2 lowercases no SVCB field), as imr svcbRdata has it. nil
// when rr does not pack.
func svcbRdata(rr *dns.SVCB) []byte {
	bare := &dns.SVCB{
		Hdr:      dns.RR_Header{Name: ".", Rrtype: dns.TypeSVCB, Class: dns.ClassINET},
		Priority: rr.Priority,
		Target:   rr.Target,
		Value:    rr.Value,
	}
	buf := make([]byte, dns.Len(bare))
	off, err := dns.PackRR(bare, buf, 0, nil, false)
	if err != nil {
		return nil
	}
	return buf[11:off] // the root owner, type, class, TTL and RDLENGTH
}

// ootsCombine merges the records of a signal into one, as imr
// combineOOTSEndpoints does: a transport named in several records takes its
// weight and its endpoint from the record that wins the tie-break (the lower
// priority, then the lower RDATA in canonical order, so "." before a target
// on equal priority). do53 then reads as udp and tcp, an explicit udp or tcp
// winning over it; the caller has already dropped it from a record with a
// target or a port. weights holds the tokens named, without absence defaults;
// from says which record each one's endpoint is.
func ootsCombine(recs []ootsRecord) (weights map[string]uint8, from map[string]int) {
	ranked := slices.Clone(recs)
	slices.SortStableFunc(ranked, func(a, b ootsRecord) int {
		if a.priority != b.priority {
			return cmp.Compare(a.priority, b.priority)
		}
		if (a.rdata == nil) != (b.rdata == nil) {
			if a.rdata == nil {
				return 1
			}
			return -1
		}
		return bytes.Compare(a.rdata, b.rdata)
	})
	weights, from = map[string]uint8{}, map[string]int{}
	for _, r := range ranked {
		for k, w := range r.raw {
			if _, taken := weights[k]; !taken {
				weights[k], from[k] = w, r.rec
			}
		}
	}
	if w, ok := weights["do53"]; ok {
		src := from["do53"]
		delete(weights, "do53")
		delete(from, "do53")
		for _, k := range []string{KindUDP, KindTCP} {
			if _, explicit := weights[k]; !explicit {
				weights[k], from[k] = w, src
			}
		}
	}
	return weights, from
}

// ootsShares is TransportPool without privacy over a signal's weights, keyed
// by kind: enc holds the encrypted transports that are used, udp is udp's
// weight, -1 when the signal names none. An empty result means udp alone.
func ootsShares(enc map[string]uint8, udp int) map[string]int {
	weights := map[core.Transport]uint8{}
	for k, w := range enc {
		if t, err := core.StringToTransport(k); err == nil {
			weights[t] = w
		}
	}
	if udp >= 0 {
		weights[core.TransportDo53] = uint8(udp)
	}
	out := map[string]int{}
	for _, e := range TransportPool(nil, weights, false) {
		out[core.TransportToSignalToken[e.Transport]] = e.Weight
	}
	return out
}

// sortedKinds lists the kinds of m in the order endpoints are listed in.
func sortedKinds[V any](m map[string]V) []string {
	var ks []string
	for k := range m {
		ks = append(ks, k)
	}
	sort.Slice(ks, func(i, j int) bool { return kindOrder[ks[i]] < kindOrder[ks[j]] })
	return ks
}
