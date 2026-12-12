package xfr

import (
	"net/netip"
	"testing"
)

// A link-local peer arrives with its zone (fe80::1%eth0); an entry names the
// address.
func TestIPSpecMatchIgnoresTheZoneOfAnAddress(t *testing.T) {
	src := netip.MustParseAddr("fe80::1%eth0")
	for _, spec := range []string{
		"fe80::1/128",
		"fe80::/64",
		"fe80::1-fe80::2",
		"fe80::1%eth0-fe80::2%eth0",
		"fe80::1&ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
	} {
		if !IPSpecMatch(spec, src) {
			t.Errorf("%s does not match %s", spec, src)
		}
	}
}

// The IPv4-mapped spellings of an IPv4 address-spec mean that spec: a BLOCKED
// entry written so must block.
func TestMappedIPv4SpecsMatchIPv4Sources(t *testing.T) {
	src := netip.MustParseAddr("192.0.2.1")
	for _, spec := range []string{
		"::ffff:192.0.2.1/128",
		"::ffff:192.0.2.0/120",
		"::ffff:192.0.2.1&255.255.255.255",
		"::ffff:192.0.2.1&::ffff:255.255.255.0",
	} {
		if err := ValidateIPSpec(spec); err != nil {
			t.Errorf("%s: %v", spec, err)
		}
		acl := []AclEntry{{Prefix: "0.0.0.0/0", Key: NOKEY}, {Prefix: spec, Key: BLOCKED}}
		if allowed, _ := MatchACL(acl, src); allowed {
			t.Errorf("BLOCKED %s did not block %s", spec, src)
		}
		if IPSpecMatch(spec, netip.MustParseAddr("198.51.100.1")) {
			t.Errorf("%s matches an address outside it", spec)
		}
	}
	// A mapped address with a length that reaches outside the mapped space is
	// nothing the matcher can compare with: refused, not silently without effect.
	for _, spec := range []string{"::ffff:192.0.2.1/32", "::ffff:0:0/80"} {
		if err := ValidateIPSpec(spec); err == nil {
			t.Errorf("%s was accepted", spec)
		}
	}
}
