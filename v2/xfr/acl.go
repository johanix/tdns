package xfr

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/netip"
	"strings"

	edns0 "github.com/johanix/tdns/v2/edns0"
	"github.com/miekg/dns"
)

// BLOCKED is the ACL key-field sentinel meaning "deny this address-spec". It
// supersedes any allow entry (NSD semantics). It is a reserved name — a
// keys.tsig entry may not be named BLOCKED (see LoadTsigKeys).
const BLOCKED = "BLOCKED"

// AclEntry is one entry in an allow-notify: / downstreams: address ACL (NSD
// allow-notify / provide-xfr). Prefix is an ip-spec — a CIDR (1.2.3.4/24, or
// 1.2.3.4/32 for a single host), mask (1.2.3.4&255.255.255.0), range
// (1.2.3.4-1.2.3.25), or 0.0.0.0/0 / ::/0 for "any". A bare IP is rejected;
// write an explicit /32 (or /128). Key is a keys.tsig name (TSIG required), NOKEY
// (unsigned accepted), or BLOCKED (deny). The struct shape matches PeerConf
// ({addr, key}) so the config keeps one entry style.
type AclEntry struct {
	Prefix string `yaml:"prefix" mapstructure:"prefix"`
	Key    string `yaml:"key" mapstructure:"key"`
	// PeersRef holds the ids of a `- peers: [ id, ... ]` reference entry.
	// Consumed (and cleared) by expandAclList at parse time; a post-expansion
	// list never contains reference entries.
	PeersRef []string `yaml:"peers" mapstructure:"peers"`
	// TLSIdentity and PeerName are populated only by peer expansion in a
	// downstreams: list — the per-zone downstream-auth mechanisms tls-pin/
	// tls-pkix/tls-dane are satisfiable only through entries that carry an
	// identity. Inline entries yield prefix/tsig mechanisms only.
	TLSIdentity *TLSIdentity `yaml:"-" mapstructure:"-"`
	PeerName    string       `yaml:"-" mapstructure:"-"`
	// Legacy is set by stringToAclEntryHook when a bare-string allow-notify: /
	// downstreams: value is found (the pre-{prefix,key} shape). Not config: it
	// exists so a legacy list quarantines just that zone (ValidateACL rejects a
	// non-empty Legacy) instead of failing the whole config decode.
	Legacy string `yaml:"-" mapstructure:"-"`
}

// MatchACL applies an ordered ACL to a source IP, NSD-style: a matching BLOCKED
// entry denies (it supersedes any allow, regardless of order); otherwise the source
// is approved for the SET of keys named by EVERY matching non-BLOCKED entry (a key
// may be NOKEY = unsigned accepted). Returning the full set — not just the first
// match — is what lets two entries for one source name two different keys, so the
// server accepts EITHER during a dual-key rotation (add the new key alongside the
// old, migrate clients, then drop the old). Returns (allowed, approvedKeys); no
// match (incl. an empty ACL) -> (false, nil); callers layer their empty-ACL defaults
// on top (downstreams empty => deny; allow-notify empty => accept from primaries).
// A malformed prefix never matches; it is rejected at config time by ValidateACL.
func MatchACL(acl []AclEntry, ip netip.Addr) (allowed bool, approvedKeys []string) {
	for _, e := range acl { // BLOCKED supersedes — scan all first
		if e.Key == BLOCKED && IPSpecMatch(e.Prefix, ip) {
			return false, nil
		}
	}
	for _, e := range acl { // collect EVERY non-BLOCKED prefix match
		if e.Key == BLOCKED {
			continue
		}
		if IPSpecMatch(e.Prefix, ip) {
			approvedKeys = append(approvedKeys, e.Key)
		}
	}
	if len(approvedKeys) == 0 {
		return false, nil
	}
	return true, approvedKeys
}

// IPSpecMatch reports whether ip falls within the ip-spec. A spec that fails to
// parse (or an invalid ip) returns false.
func IPSpecMatch(spec string, ip netip.Addr) bool {
	pfx, lo, hi, isRange, err := parseIPSpec(spec)
	if err != nil || !ip.IsValid() {
		return false
	}
	// A link-local peer carries its zone (fe80::1%eth0); specs name addresses.
	a := ip.Unmap().WithZone("")
	if isRange {
		// Same-family comparison only; a v4 addr never falls in a v6 range.
		if a.Is4() != lo.Is4() {
			return false
		}
		return a.Compare(lo) >= 0 && a.Compare(hi) <= 0
	}
	return pfx.Contains(a)
}

// ValidateIPSpec returns an error if spec is not a valid ip-spec.
func ValidateIPSpec(spec string) error {
	_, _, _, _, err := parseIPSpec(spec)
	return err
}

// parseIPSpec parses an ip-spec into either a netip.Prefix (CIDR / mask) or a
// [lo, hi] netip.Addr range (isRange). lo/hi are Unmap'd and of the same family.
// A bare IP with no explicit boundary is rejected: a single host must be written
// as an explicit /32 or /128 CIDR. The string spellings a&m and a-b have no netip
// parser, so the splitting is by hand; the addresses and matching are netip.
func parseIPSpec(spec string) (pfx netip.Prefix, lo, hi netip.Addr, isRange bool, err error) {
	spec = strings.TrimSpace(spec)
	switch {
	case strings.Contains(spec, "/"): // CIDR (incl. 0.0.0.0/0, ::/0)
		p, e := netip.ParsePrefix(spec)
		if e != nil {
			return pfx, lo, hi, false, fmt.Errorf("bad CIDR %q: %w", spec, e)
		}
		// An IPv4-mapped prefix means the IPv4 one, sources being matched
		// unmapped. One reaching outside the mapped space would match nothing.
		if a := p.Addr(); a.Is4In6() {
			if p.Bits() < 96 {
				return pfx, lo, hi, false, fmt.Errorf("bad CIDR %q: an IPv4-mapped prefix shorter than /96", spec)
			}
			p = netip.PrefixFrom(a.Unmap(), p.Bits()-96)
		}
		return p.Masked(), lo, hi, false, nil

	case strings.Contains(spec, "&"): // mask: ip&netmask
		parts := strings.SplitN(spec, "&", 2)
		base, e1 := netip.ParseAddr(strings.TrimSpace(parts[0]))
		maskAddr, e2 := netip.ParseAddr(strings.TrimSpace(parts[1]))
		if e1 != nil || e2 != nil {
			return pfx, lo, hi, false, fmt.Errorf("bad masked spec %q", spec)
		}
		// Unmapped first: the family, the mask length and the prefix are then all
		// those of the IPv4 address.
		base, maskAddr = base.Unmap(), maskAddr.Unmap()
		// Reject a family mismatch before building the prefix: a v6 base with a v4
		// mask (or vice versa) would otherwise silently produce a wrong-scope prefix
		// (e.g. 2001:db8::&255.255.255.0 -> a /24 of the v6 address).
		if base.Is4() != maskAddr.Is4() {
			return pfx, lo, hi, false, fmt.Errorf("masked spec %q mixes IPv4 and IPv6", spec)
		}
		// Size returns (0, 0) for a non-canonical (non-contiguous) mask.
		ones, bits := net.IPMask(maskAddr.AsSlice()).Size()
		if bits == 0 {
			return pfx, lo, hi, false, fmt.Errorf("non-contiguous netmask in %q", spec)
		}
		p, e := base.Prefix(ones)
		if e != nil {
			return pfx, lo, hi, false, fmt.Errorf("bad masked spec %q: %w", spec, e)
		}
		return p, lo, hi, false, nil

	case strings.Contains(spec, "-"): // range: lo-hi
		parts := strings.SplitN(spec, "-", 2)
		loA, e1 := netip.ParseAddr(strings.TrimSpace(parts[0]))
		hiA, e2 := netip.ParseAddr(strings.TrimSpace(parts[1]))
		if e1 != nil || e2 != nil {
			return pfx, lo, hi, false, fmt.Errorf("bad range %q", spec)
		}
		loA, hiA = loA.Unmap().WithZone(""), hiA.Unmap().WithZone("")
		if loA.Is4() != hiA.Is4() {
			return pfx, lo, hi, false, fmt.Errorf("range %q mixes IPv4 and IPv6", spec)
		}
		if loA.Compare(hiA) > 0 {
			return pfx, lo, hi, false, fmt.Errorf("range %q: low > high", spec)
		}
		return pfx, loA, hiA, true, nil

	default: // no explicit boundary — reject a bare IP
		a, e := netip.ParseAddr(spec)
		if e != nil {
			return pfx, lo, hi, false, fmt.Errorf("bad ip-spec %q", spec)
		}
		// A single host must carry an explicit mask (/32 or /128); a bare address
		// under a field called "prefix" is ambiguous, so require the boundary.
		// BitLen is 32 for an (Unmap'd) IPv4 address and 128 for IPv6.
		a = a.Unmap()
		return pfx, lo, hi, false, fmt.Errorf(
			"bare address %q is not accepted; add an explicit prefix length, e.g. %q",
			spec, fmt.Sprintf("%s/%d", spec, a.BitLen()))
	}
}

// Transfer-auth mechanism classes, weakest to strongest. Each tls-* class
// escalates ON TOP of the matched entry's address/TSIG requirements — it
// never replaces them.
const (
	MechPrefix  = "prefix"   // address match alone (entry key was NOKEY)
	MechTsig    = "tsig"     // address match + valid TSIG
	MechTLSPin  = "tls-pin"  // + client cert SPKI in the entry's pins
	MechTLSPkix = "tls-pkix" // + client cert chains to the entry's CA (+ SAN name)
	MechTLSDane = "tls-dane" // + client cert matches the name's validated TLSA
	MechAny     = "any"      // sentinel: unrestricted (template override)
)

// CertCheck proves a client certificate for the tls-pin, tls-pkix and
// tls-dane mechanisms. A nil CertCheck leaves them unsatisfiable.
type CertCheck interface {
	PinMatches(leaf *x509.Certificate, pins []string) bool
	VerifyPKIX(leaf *x509.Certificate, presented []*x509.Certificate, caFile, name string) error
	VerifyDANE(ctx context.Context, leaf *x509.Certificate, name string) error
}

// AuthorizeTransfer is the complete inbound AXFR/IXFR authorization gate:
// the downstreams ACL (address + TSIG, semantics unchanged from matchACL /
// CheckInboundTSIG) plus the per-zone downstream-auth mechanism ladder.
// Returns nil when the transfer is authorized. certs may be nil; the tls-*
// mechanisms then fail closed.
func AuthorizeTransfer(ctx context.Context, w dns.ResponseWriter, r *dns.Msg, downstreams []AclEntry, mechs []string, certs CertCheck) error {
	src, ok := PeerIP(w.RemoteAddr().String())
	if !ok {
		return fmt.Errorf("unparseable source %q", w.RemoteAddr())
	}

	// BLOCKED supersedes any allow entry, wherever it appears.
	for _, e := range downstreams {
		if e.Key == BLOCKED && IPSpecMatch(e.Prefix, src) {
			return fmt.Errorf("source %s is BLOCKED by the downstreams ACL", src)
		}
	}

	// Collect the matched entries: prefix match + the entry's TSIG
	// requirement satisfied (NOKEY = unsigned accepted; a named key needs a
	// verified TSIG with that name — the dual-key overlap accepts any
	// matching entry).
	matched := matchedDownstreams(downstreams, src, w, r)
	if len(matched) == 0 {
		return fmt.Errorf("source %s not permitted by the downstreams ACL (no entry matched address+TSIG)", src)
	}

	allowed := mechs
	if len(allowed) == 0 {
		return nil // no ladder configured: any matched entry authorizes (pre-ladder behavior)
	}
	allowedSet := map[string]bool{}
	for _, m := range allowed {
		if m == MechAny {
			return nil // explicit "unrestricted" (template override)
		}
		allowedSet[m] = true
	}

	// The TLS mechanisms need the connection's client certificate (which the
	// listener requested but did NOT verify — verification happens here,
	// per matched entry).
	cs := connectionState(w)
	var leaf *x509.Certificate
	var presented []*x509.Certificate
	if cs != nil && len(cs.PeerCertificates) > 0 {
		leaf = cs.PeerCertificates[0]
		presented = cs.PeerCertificates[1:]
	}

	var tried []string
	for _, e := range matched {
		base := MechTsig
		if e.Key == NOKEY || e.Key == "" {
			base = MechPrefix
		}
		if allowedSet[base] {
			return nil
		}
		tried = append(tried, base)

		ti := e.TLSIdentity
		if ti == nil || leaf == nil || certs == nil {
			continue
		}
		if allowedSet[MechTLSPin] && len(ti.Pins) > 0 {
			if certs.PinMatches(leaf, ti.Pins) {
				return nil
			}
			tried = append(tried, "tls-pin(no match)")
		}
		if allowedSet[MechTLSPkix] && ti.CAFile != "" {
			if err := certs.VerifyPKIX(leaf, presented, ti.CAFile, ti.Name); err == nil {
				return nil
			} else {
				tried = append(tried, fmt.Sprintf("tls-pkix(%v)", err))
			}
		}
		if allowedSet[MechTLSDane] && ti.Dane && ti.Name != "" {
			if err := certs.VerifyDANE(ctx, leaf, ti.Name); err == nil {
				return nil
			} else {
				tried = append(tried, fmt.Sprintf("tls-dane(%v)", err))
			}
		}
	}
	return fmt.Errorf("no matched downstreams entry satisfies downstream-auth %v (evaluated: %v; client cert present: %v)",
		allowed, tried, leaf != nil)
}

// matchedDownstreams returns every non-BLOCKED entry whose prefix matches
// src AND whose TSIG requirement the request satisfies.
func matchedDownstreams(acl []AclEntry, src netip.Addr, w dns.ResponseWriter, r *dns.Msg) []AclEntry {
	ts := r.IsTsig()
	tsigOK := ts != nil && w.TsigStatus() == nil
	var out []AclEntry
	for _, e := range acl {
		if e.Key == BLOCKED || !IPSpecMatch(e.Prefix, src) {
			continue
		}
		if e.Key == NOKEY || e.Key == "" {
			out = append(out, e)
			continue
		}
		if tsigOK && dns.CanonicalName(ts.Hdr.Name) == dns.CanonicalName(e.Key) {
			out = append(out, e)
		}
	}
	return out
}

// connectionState extracts the TLS state via the miekg ConnectionStater
// interface (implemented by the fork's response writer for tcp-tls
// listeners). Response-writer WRAPPERS (TsigSignResponseWriter in
// production, recording writers in tests) hide the method — embedding the
// dns.ResponseWriter interface only promotes its own methods — so wrappers
// implement Unwrap() and this walks the chain. nil on non-TLS transports.
func connectionState(w dns.ResponseWriter) *tls.ConnectionState {
	for w != nil {
		if cs, ok := w.(interface{ ConnectionState() *tls.ConnectionState }); ok {
			return cs.ConnectionState()
		}
		u, ok := w.(interface{ Unwrap() dns.ResponseWriter })
		if !ok {
			return nil
		}
		w = u.Unwrap()
	}
	return nil
}

// AllowNotifyDecision resolves an allow-notify ACL for an inbound NOTIFY's
// source IP. An empty ACL accepts (unsigned) from any configured primary's IP —
// so operators needn't restate the primary list — and ignores everything else.
// A non-empty ACL is matched verbatim (MatchACL: BLOCKED/no-match => deny).
func AllowNotifyDecision(acl []AclEntry, upstreams []PeerConf, src netip.Addr) (allowed bool, approvedKeys []string) {
	if len(acl) == 0 {
		for _, p := range upstreams { // resolved primaries
			if pip, ok := PeerIP(p.Addr); ok && pip == src {
				return true, []string{NOKEY}
			}
		}
		return false, nil
	}
	return MatchACL(acl, src)
}

// AuthorizeNotify is the whole gate for an inbound NOTIFY: the allow-notify ACL,
// then the TSIG the matching entries require. A refusal comes with the rcode and
// EDE code to answer with.
func AuthorizeNotify(w dns.ResponseWriter, r *dns.Msg, acl []AclEntry, upstreams []PeerConf) (ok bool, rcode int, ede uint16, reason string) {
	src, parsed := PeerIP(w.RemoteAddr().String())
	if !parsed {
		return false, dns.RcodeRefused, edns0.EDENotifyNotPermitted, "unparseable source address"
	}
	allowed, approvedKeys := AllowNotifyDecision(acl, upstreams, src)
	if !allowed {
		return false, dns.RcodeRefused, edns0.EDENotifyNotPermitted,
			fmt.Sprintf("source %s not permitted by allow-notify", src)
	}
	if err := CheckInboundTSIG(w, r, approvedKeys); err != nil {
		ede := edns0.EDETsigValidationFailure
		if r.IsTsig() == nil {
			ede = edns0.EDETsigRequired
		}
		return false, dns.RcodeNotAuth, ede, err.Error()
	}
	return true, dns.RcodeSuccess, 0, ""
}
