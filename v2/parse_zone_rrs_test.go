package tdns

import (
	"strings"
	"testing"

	"github.com/miekg/dns"
)

// parseZoneRRs reads a zone fragment into a flat RR slice for the digest.
func parseZoneRRs(t *testing.T, origin, text string) []dns.RR {
	t.Helper()
	var out []dns.RR
	zp := dns.NewZoneParser(strings.NewReader(text), origin, "")
	for rr, ok := zp.Next(); ok; rr, ok = zp.Next() {
		out = append(out, rr)
	}
	if err := zp.Err(); err != nil {
		t.Fatalf("parsing the test zone: %v", err)
	}
	return out
}
