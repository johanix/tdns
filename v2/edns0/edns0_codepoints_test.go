package edns0

import (
	"strings"
	"testing"

	"github.com/miekg/dns"
)

// Two local options sharing a code are indistinguishable on the wire: a
// receiver reads whichever one it happens to look for and parses the other's
// payload as though it were its own. That is what happened to KEYSTATE and
// PROVIDERSYNC, both at 65002, because PROVIDERSYNC was declared in its own
// file where nothing adding to the central table could see it.
//
// This is the test that makes keeping them in one block worth doing. A new
// option copy-pasted onto an existing code fails here rather than on the wire.
func TestLocalOptionCodesAreUnique(t *testing.T) {
	codes := map[uint16]string{}

	for name, code := range map[string]uint16{
		"OOTS":                 EDNS0_OOTS_OPTION_CODE,
		"KEYSTATE":             EDNS0_KEYSTATE_OPTION_CODE,
		"REPORT":               EDNS0_REPORT_OPTION_CODE,
		"CHUNK":                EDNS0_CHUNK_OPTION_CODE,
		"CHUNK_QUERY_ENDPOINT": EDNS0_CHUNK_QUERY_ENDPOINT_CODE,
		"PROVIDERSYNC":         EDNS0_PROVIDERSYNC_OPTION_CODE,
		"PRIVACY":              EDNS0_PRIVACY_OPTION_CODE,
	} {
		if prev, taken := codes[code]; taken {
			t.Errorf("option code %d is used by both %s and %s;"+
				" on the wire they are the same option", code, prev, name)
			continue
		}
		codes[code] = name
	}
}

// The codes must also sit in the private-use range. A local option outside it
// is squatting on space IANA may allocate to someone else, which breaks
// differently and later: the option keeps working until somebody else's
// software starts sending the same code for another purpose.
func TestLocalOptionCodesAreInPrivateUseRange(t *testing.T) {
	for name, code := range map[string]uint16{
		"OOTS":                 EDNS0_OOTS_OPTION_CODE,
		"KEYSTATE":             EDNS0_KEYSTATE_OPTION_CODE,
		"REPORT":               EDNS0_REPORT_OPTION_CODE,
		"CHUNK":                EDNS0_CHUNK_OPTION_CODE,
		"CHUNK_QUERY_ENDPOINT": EDNS0_CHUNK_QUERY_ENDPOINT_CODE,
		"PROVIDERSYNC":         EDNS0_PROVIDERSYNC_OPTION_CODE,
		"PRIVACY":              EDNS0_PRIVACY_OPTION_CODE,
	} {
		if code < localOptionCodeFirst || code > localOptionCodeLast {
			t.Errorf("%s uses code %d, outside the local/private-use range %d-%d",
				name, code, localOptionCodeFirst, localOptionCodeLast)
		}
	}
}

// TestEDECodeValues pins the numeric value of the private EDE codes.
//
// These go on the wire and are quoted verbatim in the drafts and design docs,
// so they are part of the interface, not an implementation detail. They are
// also unusually easy to break: the block is defined as `49152 + iota`, so
// prepending any constant to it renumbers every code silently. That is exactly
// what happened once, when the block still started at 513 — a standard RFC
// 8914 code was added at the head of the block, pushing EDESig0KeyNotKnown
// from its documented 513 to 514 and dragging the rest of the block with it.
// Every existing test asserted symbolically, so nothing caught it.
//
// The block moved from 513 to the Private Use range (49152-65535, RFC 8914
// section 5.2) for draft-ietf-dnsop-delegation-mgmt-via-ddns-03, in the same
// order: an old code N is 49152 + (N - 513).
//
// If this test fails, do not "fix" it by updating the numbers: check whether a
// constant was added to the head or the middle of the private block in
// edns0_ede.go.
func TestEDECodeValues(t *testing.T) {
	for _, tc := range []struct {
		name string
		got  uint16
		want uint16
	}{
		// Standard codes (RFC 8914 registry).
		{"EDEDNSSECIndeterminate", EDEDNSSECIndeterminate, 5},
		{"EDEDNSSECBogus", EDEDNSSECBogus, 6},
		{"EDEUnsupportedNSEC3Iterations", EDEUnsupportedNSEC3Iterations, 27},

		// The first code pins the base of the block: the first Private Use code.
		{"EDESig0KeyNotKnown", EDESig0KeyNotKnown, 49152},
		{"EDESig0KeyKnownButNotTrusted", EDESig0KeyKnownButNotTrusted, 49153},

		// Block anchors: these catch a shift introduced anywhere in the middle.
		{"EDEDelegationSyncNotSupported", EDEDelegationSyncNotSupported, 49154},
		{"EDEZoneFrozen", EDEZoneFrozen, 49155},
		{"EDETsigValidationFailure", EDETsigValidationFailure, 49162},
		{"EDESig0BadTime", EDESig0BadTime, 49166},
		{"EDESig0BadSignature", EDESig0BadSignature, 49167},
		{"EDESig0FormatError", EDESig0FormatError, 49168},
		{"EDEZoneUpdateRRtypeNotAllowed", EDEZoneUpdateRRtypeNotAllowed, 49169},
		{"EDEZoneUpdateOwnerOutsidePolicy", EDEZoneUpdateOwnerOutsidePolicy, 49170},

		// The remaining two draft-named bootstrap-state codes, appended at the
		// end of the block on 2026-09-02 (then 541 and 542).
		{"EDESig0KeyValidationFailed", EDESig0KeyValidationFailed, 49180},
		{"EDESig0ManualBootstrapRequired", EDESig0ManualBootstrapRequired, 49181},
		{"EDEDelegationIncoherent", EDEDelegationIncoherent, 49182},
		{"EDEDelegationUnverifiable", EDEDelegationUnverifiable, 49183},
		// 49184 (then 545) is the retired EDESig0UnvalidatedUploadNotAccepted:
		// its slot is kept empty so that the codes after it do not move.
		{"EDESig0KeyRetired", EDESig0KeyRetired, 49185},
		{"EDESig0ReBootstrapTooSoon", EDESig0ReBootstrapTooSoon, 49186},
		// Appended for draft-ietf-dnsop-delegation-mgmt-via-ddns-03.
		{"EDESig0Replayed", EDESig0Replayed, 49187},
		{"EDESig0AlgorithmNotAccepted", EDESig0AlgorithmNotAccepted, 49188},
		{"EDENullUpdateRateLimited", EDENullUpdateRateLimited, 49189},
		// Appended for the bootstrap bounds of -03 §"Denial of Service".
		{"EDEBootstrapRateLimited", EDEBootstrapRateLimited, 49190},

		// The standard code must keep its RFC 8914 value and must not be part
		// of the private sequence.
		{"EDEDNSSECBogus", EDEDNSSECBogus, 6},
		{"EDEDNSSECIndeterminate", EDEDNSSECIndeterminate, 5},
	} {
		if tc.got != tc.want {
			t.Errorf("%s = %d, want %d", tc.name, tc.got, tc.want)
		}
	}
}

// Every private code sits in the Private Use range of the registry (RFC 8914
// section 5.2), so that no IANA assignment can ever collide with one.
func TestPrivateEDECodesAreInPrivateUseRange(t *testing.T) {
	for code := range EDECodeToString {
		switch code {
		case EDEDNSSECIndeterminate, EDEDNSSECBogus, EDEUnsupportedNSEC3Iterations:
			continue // standard codes, by definition outside the range
		}
		if code < 49152 {
			t.Errorf("private EDE code %d (%q) is outside the Private Use range 49152-65535",
				code, EDECodeToString[code])
		}
	}
}

// The draft's three codes carry the draft's own words, so that a child
// operator reading the EXTRA-TEXT sees the state the draft names
// (draft-ietf-dnsop-delegation-mgmt-via-ddns-03 §"Interpretation of the
// Response"). tdns may add advice after them, never in place of them.
func TestDraftEDETextsUseTheDraftsWords(t *testing.T) {
	for code, want := range map[uint16]string{
		EDESig0KeyKnownButNotTrusted:   "SIG(0) key known but not yet trusted",
		EDESig0KeyValidationFailed:     "SIG(0) key known but validation failed",
		EDESig0ManualBootstrapRequired: "Automatic SIG(0) bootstrap not supported; manual bootstrap required",
	} {
		if got := EDECodeToString[code]; !strings.HasPrefix(got, want) {
			t.Errorf("EDE %d text = %q, want it to begin with %q", code, got, want)
		}
	}
}

// The EDE helpers attach to the OPT the response already has, and never make
// one: a response to a request without an OPT must not carry one (RFC 6891
// section 7), and the responder mirrors the request's OPT where there was one
// (EnsureResponseOPT).
func TestEDEHelpersDoNotCreateAnOPT(t *testing.T) {
	for name, attach := range map[string]func(*dns.Msg){
		"AttachEDEToResponse":         func(m *dns.Msg) { AttachEDEToResponse(m, EDEZoneFrozen) },
		"AttachEDEWithExtraText":      func(m *dns.Msg) { AttachEDEWithExtraText(m, EDEZoneFrozen, "x") },
		"AttachEDEToResponseWithText": func(m *dns.Msg) { AttachEDEToResponseWithText(m, EDEZoneFrozen, "x", true) },
	} {
		t.Run(name, func(t *testing.T) {
			req := new(dns.Msg)
			req.SetQuestion("example.", dns.TypeSOA)
			m := new(dns.Msg)
			m.SetReply(req)
			EnsureResponseOPT(m, req, dns.DefaultMsgSize)
			attach(m)
			if m.IsEdns0() != nil {
				t.Fatal("an OPT was added to the response to a request that carried none")
			}

			req.SetEdns0(1232, false)
			m = new(dns.Msg)
			m.SetReply(req)
			EnsureResponseOPT(m, req, dns.DefaultMsgSize)
			attach(m)
			opt := m.IsEdns0()
			if opt == nil {
				t.Fatal("the response to a request with an OPT has none")
			}
			if found, code, _ := ExtractEDEFromMsg(m); !found || code != EDEZoneFrozen {
				t.Errorf("EDE found=%v code=%d, want %d in the mirrored OPT", found, code, EDEZoneFrozen)
			}
			n := 0
			for _, rr := range m.Extra {
				if rr.Header().Rrtype == dns.TypeOPT {
					n++
				}
			}
			if n != 1 {
				t.Errorf("response carries %d OPT records, want 1", n)
			}
		})
	}
}

// The three draft-ietf-dnsop-delegation-mgmt-via-ddns-03 bootstrap-state
// EDEs must all render, since the UPDATE responder puts the string on the
// wire as EXTRA-TEXT.
func TestBootstrapStateEDEStrings(t *testing.T) {
	for _, code := range []uint16{EDESig0KeyKnownButNotTrusted, EDESig0KeyValidationFailed, EDESig0ManualBootstrapRequired} {
		if s, ok := EDECodeToString[code]; !ok || s == "" {
			t.Errorf("EDE %d has no string", code)
		}
	}
}
