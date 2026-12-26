/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package core

import (
	"bytes"
	"sort"
	"strings"

	"github.com/miekg/dns"
)

// CanonicalNameLess reports whether name a sorts before b in DNS canonical
// order (RFC 4034 §6.1): compare labels from the RIGHT, each as a
// case-insensitive octet string, with a shorter name sorting first when it is
// a suffix of the longer.
//
// Not a plain string comparison. For a zone `clean.example.` holding `alpha`,
// `bravo` and `ns` beneath it, a lexicographic sort puts the apex in the
// MIDDLE -- alpha, bravo, clean.example., ns -- because it compares from the
// left and the apex is a suffix, not a prefix. Canonical order puts the apex
// first, where the NSEC chain needs it.
//
// For a bulk sort use CanonicalSortKey instead: this allocates on every
// comparison, which an O(n log n) sort over a large zone feels.
func CanonicalNameLess(a, b string) bool {
	// CanonicalizeName, NOT strings.ToLower. RFC 4034 6.1 orders names as
	// OCTET strings with US-ASCII A-Z folded and nothing else; strings.ToLower
	// folds by Unicode, and gets this wrong twice over. See CanonicalSortKey.
	al := dns.SplitDomainName(CanonicalizeName(dns.Fqdn(a)))
	bl := dns.SplitDomainName(CanonicalizeName(dns.Fqdn(b)))

	for i, j := len(al)-1, len(bl)-1; i >= 0 && j >= 0; i, j = i-1, j-1 {
		if c := strings.Compare(al[i], bl[j]); c != 0 {
			return c < 0
		}
	}
	// One is a suffix of the other; the shorter (fewer labels) sorts first.
	return len(al) < len(bl)
}

// CanonicalSortKey renders a name as a byte string whose plain bytewise order
// IS canonical name order, so a bulk sort can compare precomputed keys with
// bytes.Compare instead of re-splitting both names on every comparison.
//
// CanonicalNameLess costs two Fqdn calls, two ToLower calls and two
// SplitDomainName allocations per comparison, and it is called O(n log n)
// times -- by the NSEC chain sort on every publish of a signed zone, and by
// the digest sort on every publish of a zonemd zone. Over a large zone that is
// the dominant cost of both.
//
// The encoding: labels lowercased and emitted right-to-left, each terminated
// by 0x00 0x00, with any 0x00 INSIDE a label escaped to 0x00 0x01. The escape
// is what makes the order exact rather than merely usual. A label may legally
// contain a zero octet, and without the escape such a label would collide with
// the separator and sort as though it were two labels -- a name ordering that
// is wrong in a way no test zone would ever show, and that would put the NSEC
// chain in an order no validator accepts.
//
// The terminator gives the "shorter name first" rule for free: `example.` is
// "example\x00\x00", `a.example.` is "example\x00\x00a\x00\x00", and a prefix
// sorts before what extends it.
func CanonicalSortKey(name string) []byte {
	// CanonicalizeName, NOT strings.ToLower. This key IS the canonical
	// order: it decides the NSEC chain and the order records are fed to the
	// ZONEMD digest, so getting it wrong produces a chain no validator accepts
	// and a digest that matches no other implementation. RFC 4034 6.1 folds
	// US-ASCII A-Z and leaves every other octet alone. strings.ToLower breaks
	// that in two separate ways:
	//
	//   U+212A KELVIN SIGN folds onto "k", so \u212a.example. and k.example. --
	//   two different names -- produce the SAME key and occupy one position.
	//
	//   A byte that is not valid UTF-8 is rewritten to U+FFFD, so ns\xff1. is
	//   ordered by three bytes it does not contain.
	//
	// The comment below is right that this is "wrong in a way no test zone
	// would ever show"; it was describing the zero-octet case and the folding
	// had the same property.
	labels := dns.SplitDomainName(CanonicalizeName(dns.Fqdn(name)))
	// One byte per character plus a two-byte terminator per label, which is
	// exact for the overwhelmingly common case of no zero octets.
	key := make([]byte, 0, len(name)+2*len(labels)+2)
	for i := len(labels) - 1; i >= 0; i-- {
		for j := 0; j < len(labels[i]); j++ {
			if c := labels[i][j]; c == 0x00 {
				key = append(key, 0x00, 0x01)
			} else {
				key = append(key, c)
			}
		}
		key = append(key, 0x00, 0x00)
	}
	return key
}

// SortCanonical sorts owner names into RFC 4034 §6.1 canonical order.
//
// Sorts (key, name) pairs rather than looking each key up in a map. The map
// spelling is the obvious one and costs about six allocations per name to the
// pair slice's one -- which for a zone with a million owners is the difference
// between the sort being noticeable and being the whole cost. Every publish of
// every signed zone pays this ordering for the NSEC chain, so it is worth the
// extra four lines.
func SortCanonical(names []string) {
	type keyed struct {
		key  []byte
		name string
	}
	tmp := make([]keyed, len(names))
	for i, n := range names {
		tmp[i] = keyed{CanonicalSortKey(n), n}
	}
	sort.Slice(tmp, func(i, j int) bool {
		return bytes.Compare(tmp[i].key, tmp[j].key) < 0
	})
	for i := range tmp {
		names[i] = tmp[i].name
	}
}
