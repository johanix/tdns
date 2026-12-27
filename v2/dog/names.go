/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package dog

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	"github.com/miekg/dns"
)

// buildQueries makes the list of questions from the -x addresses and the
// names given as arguments, -x ones first. A type given on the command line
// (explicit, non-zero) applies to every question. Without one, a -x name asks
// for PTR and any other name for A, as each dig lookup defaults on its own:
// "dog -x 192.0.2.1 www.example.com" is a PTR query and an A query.
func buildQueries(reverse, names []string, explicit uint16) ([]Query, error) {
	pick := func(def uint16) uint16 {
		if explicit != 0 {
			return explicit
		}
		return def
	}
	var qs []Query
	for _, addr := range reverse {
		name, err := reverseName(addr)
		if err != nil {
			return nil, err
		}
		qs = append(qs, Query{Name: name, Type: pick(dns.TypePTR)})
	}
	for _, name := range names {
		qs = append(qs, Query{Name: dns.Fqdn(name), Type: pick(dns.TypeA)})
	}
	return qs, nil
}

// reverseName is the name under in-addr.arpa or ip6.arpa that -x asks about,
// as dig -x builds it.
//
// An address with a colon is IPv6 and becomes its 32-nibble name under
// ip6.arpa. That includes an IPv4-mapped one (::ffff:192.0.2.1): dig takes
// the written form, not the address inside it.
//
// Otherwise it is IPv4, as one to four decimal octets. Four is an address;
// fewer name the reverse zone above it (-x 192.0.2 gives
// 2.0.192.in-addr.arpa.), which dig also does and which is what to give
// SOA, NS or AXFR. dig goes further and reverses any dotted string at all,
// for RFC 2317 names; dog refuses what is not an address, so a mistyped
// argument (a name, a stray zero) is an error rather than a question about
// a name that does not exist. RFC 2317 names can be typed as names.
func reverseName(addr string) (string, error) {
	if strings.Contains(addr, ":") {
		ip, err := netip.ParseAddr(addr)
		if err != nil || !ip.Is6() {
			return "", fmt.Errorf("-x %s: not an IPv4 or IPv6 address", addr)
		}
		// A zone (fe80::1%en0) names an interface on this host and has no
		// place in the reverse name, so dog drops it (As16 leaves it out)
		// and asks about the address as written. dig 9.20 on macOS does
		// not: for a known interface it writes the interface index into
		// the second 16-bit group (fe80::1%en0 becomes fe80:10::1 when en0
		// is interface 16) and asks about that other address.
		const hexdigits = "0123456789abcdef"
		b := ip.As16()
		var sb strings.Builder
		for i := len(b) - 1; i >= 0; i-- {
			sb.WriteByte(hexdigits[b[i]&0x0f])
			sb.WriteByte('.')
			sb.WriteByte(hexdigits[b[i]>>4])
			sb.WriteByte('.')
		}
		sb.WriteString("ip6.arpa.")
		return sb.String(), nil
	}

	octets := strings.Split(addr, ".")
	if len(octets) > 4 {
		return "", fmt.Errorf("-x %s: not an IPv4 or IPv6 address", addr)
	}
	labels := make([]string, 0, len(octets)+2)
	for i := len(octets) - 1; i >= 0; i-- {
		o := octets[i]
		n, err := strconv.Atoi(o)
		// Leading zeros are refused, as netip refuses them: "010" is 10 to
		// some parsers and 8 to others.
		if err != nil || n < 0 || n > 255 || o != strconv.Itoa(n) {
			return "", fmt.Errorf("-x %s: not an IPv4 or IPv6 address", addr)
		}
		labels = append(labels, o)
	}
	labels = append(labels, "in-addr", "arpa.")
	return strings.Join(labels, "."), nil
}
