package core

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/miekg/dns"
)

// An owner name is at most 255 octets on the wire, the root octet included.
// dns.IsDomainName does not count that last octet, so labels of 63, 63, 63
// and 62 passed it and needed 256 octets: import and export took the name,
// and ToDS on the DNSKEY returned nil because its owner buffer holds 255.
func TestDNSSECJWKOwnerWireLength(t *testing.T) {
	lab := func(n int) string { return strings.Repeat("a", n) }
	tooLong := lab(63) + "." + lab(63) + "." + lab(63) + "." + lab(62) + "." // 256 octets
	longest := lab(63) + "." + lab(63) + "." + lab(63) + "." + lab(61) + "." // 255 octets

	rr, priv := genDNSKEY(t, "example.com.", dns.ED25519, 256)

	t.Run("export refuses 256 octets", func(t *testing.T) {
		r := *rr
		r.Hdr.Name = tooLong
		if _, err := NewDNSSECJWK(&r, nil); !errors.Is(err, ErrDNSKEYName) {
			t.Fatalf("err = %v, want ErrDNSKEYName", err)
		}
	})

	t.Run("import refuses 256 octets", func(t *testing.T) {
		d, err := NewDNSSECJWK(rr, priv)
		if err != nil {
			t.Fatal(err)
		}
		b := editJSON(t, d, func(top, dk map[string]any) { dk["name"] = tooLong })
		if _, _, err := ParseDNSSECJWK(b); !errors.Is(err, ErrDNSKEYName) {
			t.Fatalf("err = %v, want ErrDNSKEYName", err)
		}
	})

	t.Run("255 octets still works end to end", func(t *testing.T) {
		r := *rr
		r.Hdr.Name = longest
		d, err := NewDNSSECJWK(&r, nil)
		if err != nil {
			t.Fatalf("the longest valid owner was refused: %v", err)
		}
		b, _ := json.Marshal(d)
		_, got, err := ParseDNSSECJWK(b)
		if err != nil || got.Hdr.Name != longest {
			t.Fatalf("does not round trip: %v", err)
		}
		if got.ToDS(dns.SHA256) == nil {
			t.Error("ToDS on the 255-octet owner returned nil")
		}
	})
}
