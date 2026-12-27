/*
 * RFC 4034 §6.1 orders domain names as OCTET strings with US-ASCII A-Z folded
 * and every other octet left alone. That order is not a detail of presentation:
 * it IS the NSEC chain, and it is the order records are fed to the ZONEMD
 * digest. Fold it by any other rule and the chain is one no validator accepts
 * and the digest is one no other implementation computes.
 */
package core

import (
	"bytes"
	"math/rand"
	"sort"
	"strings"
	"testing"
)

// CanonicalSortKey replaces a pairwise comparator that the NSEC chain order
// depends on. The two must agree on EVERY pair, not on the pairs someone
// thought to write down -- a name ordering that is subtly wrong produces a
// chain no validator accepts, and no query against the signer reveals it.
func TestCanonicalSortKeyAgreesWithTheComparator(t *testing.T) {
	names := []string{
		"example.", "a.example.", "z.example.", "a.b.example.", "b.a.example.",
		"clean.example.", "alpha.clean.example.", "ns.clean.example.",
		"A.EXAMPLE.", "a.example",
		"*.example.", "_dns.ns.example.",
		"aa.example.", "ab.example.", "b.example.",
		"x.y.z.example.", "y.z.example.", "z.z.example.",
		".", "com.", "example.com.", "www.example.com.",
		// A zero octet inside a label: legal, and the case the escape exists
		// for. Without it this collides with the label separator.
		"a\x00b.example.", "a.b.example.",
		"\x00.example.", "\x01.example.",
	}
	for _, a := range names {
		for _, b := range names {
			want := CanonicalNameLess(a, b)
			got := bytes.Compare(CanonicalSortKey(a), CanonicalSortKey(b)) < 0
			if want != got {
				t.Errorf("%q vs %q: comparator says less=%v, key order says less=%v\n"+
					"  key(a)=%q\n  key(b)=%q", a, b, want, got,
					CanonicalSortKey(a), CanonicalSortKey(b))
			}
		}
	}
}

// ...and they must produce the same SORT, not merely agree pairwise: a
// comparator and a key can agree on every pair and still be sorted differently
// if the key order is not a total order.
func TestCanonicalSortKeyProducesTheSameOrderAsTheComparator(t *testing.T) {
	rng := rand.New(rand.NewSource(20260825))
	labels := []string{"a", "b", "z", "aa", "ab", "ns", "clean", "example", "x"}

	for round := 0; round < 200; round++ {
		n := 2 + rng.Intn(12)
		names := make([]string, 0, n)
		for i := 0; i < n; i++ {
			depth := 1 + rng.Intn(4)
			parts := make([]string, depth)
			for d := range parts {
				parts[d] = labels[rng.Intn(len(labels))]
			}
			names = append(names, strings.Join(parts, ".")+".")
		}

		byComparator := append([]string(nil), names...)
		sort.SliceStable(byComparator, func(i, j int) bool {
			return CanonicalNameLess(byComparator[i], byComparator[j])
		})

		byKey := append([]string(nil), names...)
		SortCanonical(byKey)

		for i := range byComparator {
			if byComparator[i] != byKey[i] {
				t.Fatalf("round %d: the two sorts disagree at position %d\n"+
					"  comparator: %v\n  key:        %v", round, i, byComparator, byKey)
			}
		}
	}
}

// The apex sorts first, which is the property the NSEC chain is built on and
// the one a lexicographic sort gets wrong.
func TestCanonicalSortKeyPutsTheApexFirst(t *testing.T) {
	names := []string{"ns.clean.example.", "alpha.clean.example.", "clean.example."}
	SortCanonical(names)
	if names[0] != "clean.example." {
		t.Errorf("the apex is not first: %v", names)
	}
}

func BenchmarkCanonicalOwnerLess(b *testing.B) {
	x, y := "alpha.bench.example.", "bravo.bench.example."
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		_ = CanonicalNameLess(x, y)
	}
}

func BenchmarkCanonicalSortKeyCompare(b *testing.B) {
	kx, ky := CanonicalSortKey("alpha.bench.example."), CanonicalSortKey("bravo.bench.example.")
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		_ = bytes.Compare(kx, ky) < 0
	}
}

// The realistic comparison: sorting a zone's owner names, which is what every
// publish of a signed zone does.
func benchmarkOwnerSort(b *testing.B, n int, useKeys bool) {
	base := make([]string, n)
	for i := range base {
		base[i] = strings.Repeat("x", i%7+1) + string(rune('a'+i%26)) +
			".sub.bench.example."
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		names := append([]string(nil), base...)
		if useKeys {
			SortCanonical(names)
		} else {
			sort.Slice(names, func(i, j int) bool {
				return CanonicalNameLess(names[i], names[j])
			})
		}
	}
}

func BenchmarkOwnerSortComparator10k(b *testing.B) { benchmarkOwnerSort(b, 10000, false) }
func BenchmarkOwnerSortKeys10k(b *testing.B)       { benchmarkOwnerSort(b, 10000, true) }

// TWO DISTINCT NAMES MUST NOT SHARE A POSITION. strings.ToLower folds by
// Unicode, and U+212A KELVIN SIGN folds onto "k" -- so it gave
// "K.example." and "k.example." the SAME sort key. In a chain that is two
// names at one position; in a digest it is a record ordered as though it were
// another record.
func TestCanonicalSortKeyFoldsOnlyASCII(t *testing.T) {
	kelvin, ascii := "K.example.", "k.example."

	if strings.ToLower(kelvin) != ascii {
		t.Skip("this Go version no longer folds U+212A onto k; the hazard is gone")
	}
	if bytes.Equal(CanonicalSortKey(kelvin), CanonicalSortKey(ascii)) {
		t.Errorf("CanonicalSortKey gives %q and %q the same key: two different "+
			"names occupy one position in the chain", kelvin, ascii)
	}
	if CanonicalNameLess(kelvin, ascii) == CanonicalNameLess(ascii, kelvin) {
		t.Errorf("CanonicalNameLess cannot order %q against %q: neither sorts "+
			"before the other, so their relative position depends on the sort",
			kelvin, ascii)
	}

	// ASCII case still folds, which is the rule these implement.
	if !bytes.Equal(CanonicalSortKey("WWW.EXAMPLE."), CanonicalSortKey("www.example.")) {
		t.Error("CanonicalSortKey stopped folding US-ASCII case")
	}
	if CanonicalNameLess("WWW.EXAMPLE.", "www.example.") ||
		CanonicalNameLess("www.example.", "WWW.EXAMPLE.") {
		t.Error("CanonicalNameLess orders one spelling of a name before another")
	}
}

// A name is a string of octets and not all of them are valid UTF-8.
// strings.ToLower rewrites any that are not into U+FFFD, so the key was built
// over three bytes the name does not contain -- and two names differing only in
// such an octet collapsed onto one key.
func TestCanonicalSortKeyPreservesRawOctets(t *testing.T) {
	fe, ff := "ns\xfe1.example.", "ns\xff1.example."

	if bytes.Equal(CanonicalSortKey(fe), CanonicalSortKey(ff)) {
		t.Error("two names differing by one octet produce the same sort key")
	}
	if !bytes.Contains(CanonicalSortKey(ff), []byte{0xff}) {
		t.Errorf("the 0xff octet is not in its own sort key: % x", CanonicalSortKey(ff))
	}
	if CanonicalNameLess(fe, ff) == CanonicalNameLess(ff, fe) {
		t.Error("CanonicalNameLess cannot order two names differing by one octet")
	}
}

// The comparator and the bulk key must agree, on exactly the inputs where
// folding is what decides. TestCanonicalSortKeyAgreesWithTheComparator covers ASCII;
// this is the same property over the two traps.
func TestCanonicalSortKeyAndComparatorAgreeOnFoldingTraps(t *testing.T) {
	names := []string{
		"example.", "k.example.", "K.example.", "K.example.",
		"ns\xfe1.example.", "ns\xff1.example.", "NS1.example.", "ns1.example.",
	}
	for _, a := range names {
		for _, b := range names {
			byKey := bytes.Compare(CanonicalSortKey(a), CanonicalSortKey(b)) < 0
			if byLess := CanonicalNameLess(a, b); byLess != byKey {
				t.Errorf("CanonicalNameLess(%q, %q) = %v but the sort keys say %v",
					a, b, byLess, byKey)
			}
		}
	}
}

// TestCanonicalOwnerLess pins the ordering rule a lexicographic sort gets
// wrong. RFC 4034 §6.1 compares labels from the RIGHT.
func TestCanonicalOwnerLess(t *testing.T) {
	for _, tc := range []struct {
		a, b string
		want bool
	}{
		// z.example. before a.b.example.: the rightmost differing label decides,
		// and "z" loses to "b" one level in. A string sort says the opposite.
		{"z.example.", "a.b.example.", false},
		{"a.b.example.", "z.example.", true},
		// A name sorts before its own subdomains.
		{"example.", "a.example.", true},
		// Case is irrelevant.
		{"A.example.", "b.example.", true},
		{"b.example.", "A.example.", false},
	} {
		if got := CanonicalNameLess(tc.a, tc.b); got != tc.want {
			t.Errorf("CanonicalNameLess(%q, %q) = %v, want %v", tc.a, tc.b, got, tc.want)
		}
	}
}
