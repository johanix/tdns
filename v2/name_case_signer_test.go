/*
 * Copyright (c) 2026 Johan Stenstam, johani@johani.org
 *
 * The keys the signer and keystore index by.
 */
package tdns

import (
	"strings"
	"testing"

	core "github.com/johanix/tdns/v2/core"
)

// The keystore's zone selector is compared as strings, so both sides have to be
// folded by the same function -- and it is a name, so that function is not
// strings.ToLower.
func TestKeystoreZoneSelectorFoldsOnlyASCII(t *testing.T) {
	sel, err := NewKeySelector([]string{"Example.COM."}, []string{"Sub.Example.COM."})
	if err != nil {
		t.Fatalf("NewKeySelector: %v", err)
	}
	for _, spelling := range []string{"example.com.", "EXAMPLE.COM.", "Example.COM", "example.com"} {
		if !sel.Matches(spelling) {
			t.Errorf("selector built from %q does not match %q", "Example.COM.", spelling)
		}
	}
	for _, spelling := range []string{"a.sub.example.com.", "A.SUB.EXAMPLE.COM."} {
		if !sel.Matches(spelling) {
			t.Errorf("subtree selector does not match %q", spelling)
		}
	}
	if sel.Matches("other.example.com.") {
		t.Error("an exact selector matched a different zone")
	}
	// Subtree matching is on label boundaries, which is what the doc promises.
	if sel.Matches("notsub.example.com.") {
		t.Error("subtree selector matched across a label boundary")
	}
	// And the entries really are canonical, since Matches compares strings.
	for _, e := range sel.Exact {
		if e != core.CanonicalizeName(e) {
			t.Errorf("selector entry %q is not canonical", e)
		}
	}

	// The ASCII cases above pass under strings.ToLower too, so they do not
	// show why the folder matters. This does: a selector naming the zone whose
	// first label is U+212A must not select the zone whose first label is "k".
	// Under Unicode folding it selected both -- and this selector decides which
	// PRIVATE KEYS a bulk export writes out.
	kelvin, ascii := "\u212a.example.", "k.example."
	if strings.ToLower(kelvin) != ascii {
		t.Skip("this Go version no longer folds U+212A onto k")
	}
	ksel, err := NewKeySelector([]string{kelvin}, nil)
	if err != nil {
		t.Fatalf("NewKeySelector: %v", err)
	}
	if !ksel.Matches(kelvin) {
		t.Error("the selector does not match the zone it names")
	}
	if ksel.Matches(ascii) {
		t.Errorf("a selector for %q also selects %q: two different zones, and "+
			"this selector decides which private keys get exported", kelvin, ascii)
	}
}

// Every TSIG writer and reader keys by tsigKeyKey. The bulk importer used to
// canonicalise inline with dns.CanonicalName while the insert path used
// core.CanonicalizeName, and a comment above the bulk one claimed they matched
// -- true when written, false the moment the other moved, and invisible: a SQL
// bind is not a map key, so the namecheck gate cannot see it either.
//
// One named function is the fix; this is the test that it stays one.
func TestTsigKeyKeyFoldsByTheDNSRule(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"xfr.dnslab.", "xfr.dnslab."},
		{"XFR.DNSLAB.", "xfr.dnslab."},
		{"Xfr.DnsLab", "xfr.dnslab."},   // absolutised, which dns.Fqdn supplies
		{"hmac-sha256", "hmac-sha256."}, // algorithms are names too
		{"HMAC-SHA256.", "hmac-sha256."},
	} {
		if got := tsigKeyKey(tc.in); got != tc.want {
			t.Errorf("tsigKeyKey(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	// The trailing dot is the half a "rename" to core.CanonicalizeName drops,
	// which is how 38 folds silently stopped resolving during this stage.
	if tsigKeyKey("hmac-sha256") != "hmac-sha256." {
		t.Error("tsigKeyKey no longer absolutises; every HMAC algorithm stops resolving")
	}

	// And the half dns.CanonicalName drops: two names differing only by an
	// octet that is not valid UTF-8 must stay two keys.
	if tsigKeyKey("ns\xfe1.example.") == tsigKeyKey("ns\xff1.example.") {
		t.Error("tsigKeyKey collapses two distinct key names onto one row")
	}
}
