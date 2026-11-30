package core

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"testing"

	"github.com/miekg/dns"
)

// RFC 3110 section 2 writes an RSA exponent of 1 to 255 octets with a
// one-octet length. The three-octet form (00, then a 16-bit length) is only
// for longer ones. A DNSKEY in the long form with a short exponent would be
// rewritten in the short form on import: different RDATA, a different DS
// digest input, and a key tag that is blind to the change.
func TestDNSSECJWKRSAExtendedExponentLength(t *testing.T) {
	rr, priv := genDNSKEY(t, "example.com.", dns.RSASHA256, 2048)
	pk, err := base64.StdEncoding.DecodeString(rr.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	el := int(pk[0])
	if el == 0 || el > 255 {
		t.Fatalf("generated key does not use the short form: first octet %d", el)
	}

	t.Run("short form works and round trips", func(t *testing.T) {
		d, err := NewDNSSECJWK(rr, priv)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := json.Marshal(d)
		if _, got, err := ParseDNSSECJWK(b); err != nil || got.PublicKey != rr.PublicKey {
			t.Fatalf("round trip: %v", err)
		}
	})

	t.Run("long form for a short exponent is refused", func(t *testing.T) {
		long := append([]byte{0, byte(el >> 8), byte(el)}, pk[1:]...)
		r := *rr
		r.PublicKey = base64.StdEncoding.EncodeToString(long)
		if _, err := NewDNSSECJWK(&r, nil); !errors.Is(err, ErrDNSKEYPublicKey) {
			t.Fatalf("err = %v, want ErrDNSKEYPublicKey", err)
		}
		if _, err := jwkFromDNSKEYPublicKey(dns.RSASHA256, long); !errors.Is(err, ErrDNSKEYPublicKey) {
			t.Fatalf("jwkFromDNSKEYPublicKey: err = %v, want ErrDNSKEYPublicKey", err)
		}
	})

	t.Run("long form for a long exponent is still read", func(t *testing.T) {
		e := make([]byte, 256)
		e[0] = 1 // 2^2040, minimal, even; only the length form is under test
		n := pk[1+el:]
		long := append(append([]byte{0, 1, 0}, e...), n...)
		k, err := jwkFromDNSKEYPublicKey(dns.RSASHA256, long)
		if err != nil {
			t.Fatalf("a 256-octet exponent in the long form was refused: %v", err)
		}
		if len(k.E) != 256 {
			t.Fatalf("exponent has %d octets", len(k.E))
		}
	})
}

// A DNSSECJWK marshals the same way whether it is held by pointer or by
// value, or sits in a map: encoding/json does not call a pointer-receiver
// MarshalJSON on a value it cannot address, and then writes the Go field
// names instead of the JWK.
func TestDNSSECJWKMarshalValue(t *testing.T) {
	rr, priv := genDNSKEY(t, "example.com.", dns.ED25519, 256)
	d, err := NewDNSSECJWK(rr, priv)
	if err != nil {
		t.Fatal(err)
	}
	want, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}

	byValue, err := json.Marshal(*d)
	if err != nil {
		t.Fatalf("marshal of the value: %v", err)
	}
	if string(byValue) != string(want) {
		t.Errorf("value marshals differently:\n got %s\nwant %s", byValue, want)
	}
	if _, _, err := ParseDNSSECJWK(byValue); err != nil {
		t.Errorf("the value's JSON does not parse: %v", err)
	}

	inMap, err := json.Marshal(map[string]DNSSECJWK{"k": *d})
	if err != nil {
		t.Fatalf("marshal of a map value: %v", err)
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(inMap, &m); err != nil {
		t.Fatal(err)
	}
	if string(m["k"]) != string(want) {
		t.Errorf("map value marshals differently:\n got %s\nwant %s", m["k"], want)
	}

	// An incomplete value is refused the same way, not written as fields.
	if _, err := json.Marshal(DNSSECJWK{}); !errors.Is(err, ErrDNSKEYParamMissing) {
		t.Errorf("empty value: err = %v, want ErrDNSKEYParamMissing", err)
	}
}
