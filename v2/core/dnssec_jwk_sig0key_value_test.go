package core

import (
	"encoding/json"
	"errors"
	"testing"

	"github.com/miekg/dns"
)

// A SIG(0) JWK marshals by value, and in a map, as it does by pointer: the
// value receiver of DNSSECJWK.MarshalJSON must carry "sig0key" too, and a
// value that holds both parameters or neither is refused, not written as Go
// field names.
func TestSIG0JWKMarshalValue(t *testing.T) {
	key, priv := genSIG0Key(t, "child.example.com.", dns.ED25519, 256)
	d, err := NewSIG0JWK(key, priv)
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
	if _, got, err := ParseSIG0JWK(byValue); err != nil || !sameKEY(got, key) {
		t.Errorf("the value's JSON does not parse back to the KEY: %v", err)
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

	both := *d
	both.DNSKEY = &DNSKEYParam{Name: "child.example.com.", Flags: 256, Protocol: 3, Algorithm: dns.ED25519}
	if _, err := json.Marshal(both); !errors.Is(err, ErrBothKeyParams) {
		t.Errorf("value with both parameters: err = %v, want ErrBothKeyParams", err)
	}
}
