/*
 * Copyright (c) 2024 Johan Stenstam
 */

package imr

import (
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"

	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

// MarshalTransport converts a transport map back to a canonical string (sorted by key).
func MarshalTransport(transports map[string]uint8) string {
	if len(transports) == 0 {
		return ""
	}
	keys := make([]string, 0, len(transports))
	for k := range transports {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	for i, k := range keys {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(k)
		b.WriteByte(':')
		b.WriteString(strconv.Itoa(int(transports[k])))
	}
	return b.String()
}

// SVCBRecord is one ServiceMode record of a DNS server's SVCB RRset (RFC
// 9460, RFC 9461), as tdns publishes it: tdns-auth's transport signal at
// _dns.<ns name> (signalRRsetFor), and tdns-imr's answer at
// _dns.resolver.arpa (RFC 9462, imr_ddr.go). A zero field is a SvcParam left
// out.
type SVCBRecord struct {
	Priority uint16
	// Target is the TargetName; "" is ".", the owner's own host.
	Target string
	Alpn   []string
	Port   uint16
	// Hints go out as ipv4hint and ipv6hint, each family in the order given.
	// An IPv4-mapped IPv6 address is an IPv4 hint.
	Hints []netip.Addr
	// DoHPath is the dohpath URI template (RFC 9461 section 5).
	DoHPath string
	// Oots is the oots SvcParam (draft-johani-dnsop-svcb-oots).
	Oots *dns.SVCBOots
}

// RR is the record at owner with ttl. Its SvcParams are in key order, which is
// the order they are packed in, so that it prints as it goes on the wire.
func (r SVCBRecord) RR(owner string, ttl uint32) *dns.SVCB {
	target := r.Target
	if target == "" {
		target = "."
	}
	var v4, v6 []net.IP
	for _, a := range r.Hints {
		a = a.Unmap().WithZone("")
		if a.Is4() {
			v4 = append(v4, net.IP(a.AsSlice()))
		} else if a.Is6() {
			v6 = append(v6, net.IP(a.AsSlice()))
		}
	}
	var values []dns.SVCBKeyValue
	if len(r.Alpn) > 0 {
		values = append(values, &dns.SVCBAlpn{Alpn: slices.Clone(r.Alpn)})
	}
	if r.Port != 0 {
		values = append(values, &dns.SVCBPort{Port: r.Port})
	}
	if len(v4) > 0 {
		values = append(values, &dns.SVCBIPv4Hint{Hint: v4})
	}
	if len(v6) > 0 {
		values = append(values, &dns.SVCBIPv6Hint{Hint: v6})
	}
	if r.DoHPath != "" {
		values = append(values, &dns.SVCBDoHPath{Template: r.DoHPath})
	}
	if r.Oots != nil {
		values = append(values, r.Oots)
	}
	return &dns.SVCB{
		Hdr:      dns.RR_Header{Name: owner, Rrtype: dns.TypeSVCB, Class: dns.ClassINET, Ttl: ttl},
		Priority: r.Priority,
		Target:   target,
		Value:    values,
	}
}

// GetAlpn extracts the ALPN protocols from an SVCB RR (from SVCBAlpn param).
func GetAlpn(svcb *dns.SVCB) []string {
	var alpn []string
	if svcb == nil {
		return alpn
	}
	for _, kv := range svcb.Value {
		if a, ok := kv.(*dns.SVCBAlpn); ok {
			for _, v := range a.Alpn {
				alpn = append(alpn, strings.ToLower(v))
			}
		}
	}
	return alpn
}

// GetTransportParam fetches and parses the oots SvcParam from the SVCB RR, if present.
func GetTransportParam(svcb *dns.SVCB) (map[string]uint8, bool, error) {
	m, ok, err := GetTransportParamRaw(svcb)
	if ok && err == nil {
		core.ApplyTransportDefaults(m)
	}
	return m, ok, err
}

// GetTransportParamRaw is GetTransportParam without the absence defaults: the
// map holds only the transports the oots SvcParam names, as a record of what
// the server said. Selection wants the defaults; use GetTransportParam.
//
// Only signal tokens (core.IsSignalToken) are returned. An oots value that
// names none of them -- only `udp`, `tcp` or tokens not yet defined -- reports
// no oots at all (ok false), exactly as a record without the SvcParam: there is
// nothing in it to act on, and applying the absence defaults instead would
// replace whatever another record of the RRset said.
func GetTransportParamRaw(svcb *dns.SVCB) (map[string]uint8, bool, error) {
	if svcb == nil {
		return nil, false, fmt.Errorf("GetTransportParam: nil svcb")
	}
	for _, kv := range svcb.Value {
		if oots, ok := kv.(*dns.SVCBOots); ok {
			m := svcbOotsToRawMap(oots)
			if len(m) == 0 {
				return nil, false, nil
			}
			return m, true, nil
		}
	}
	return nil, false, nil
}

// hasOotsParam reports whether svcb carries an oots SvcParam at all, whether
// or not it names a signal token. A record with oots is an OOTS signal, and
// its oots takes precedence over its alpn, as it always has: when the oots
// names nothing selection acts on (GetTransportParamRaw reports it absent),
// the record is ignored whole, and its alpn is not read in its place. Ignoring
// a record it cannot honor, rather than applying something else from it, is
// what a resolver must do before new tokens are published (tdns #1043,
// section 8).
func hasOotsParam(svcb *dns.SVCB) bool {
	if svcb == nil {
		return false
	}
	for _, kv := range svcb.Value {
		if _, ok := kv.(*dns.SVCBOots); ok {
			return true
		}
	}
	return false
}

// svcbOotsToRawMap converts a parsed SVCBOots value into a weight map of the
// signal tokens it names, weights clamped to 100. It is the only reader of
// SVCBOots.Oots. The dns codec keeps every entry, known or not, and the weight
// octet as received, so that a record packs back to the bytes it was signed
// as; ignoring the other tokens and the clamp are done here.
func svcbOotsToRawMap(oots *dns.SVCBOots) map[string]uint8 {
	m := make(map[string]uint8)
	if oots == nil {
		return m
	}
	for _, e := range oots.Oots {
		k := strings.ToLower(e.Proto)
		if !core.IsSignalToken(k) {
			continue
		}
		w := e.Weight
		if w > 100 {
			w = 100
		}
		m[k] = w
	}
	return m
}

// ValidateExplicitServerSVCB validates an explicit SVCB RR for server use.
// If oots is present it must parse cleanly; absence of oots is accepted.
func ValidateExplicitServerSVCB(svcb *dns.SVCB) error {
	if svcb == nil {
		return fmt.Errorf("ValidateExplicitServerSVCB: nil svcb")
	}
	_, _, err := GetTransportParam(svcb)
	if err != nil {
		return fmt.Errorf("invalid transport value: %w", err)
	}
	return nil
}
