/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package dog

import (
	"fmt"
	"strings"
	"testing"

	"github.com/miekg/dns"
)

// TestPrintSoaRRAnyMinimum: the server chooses the SOA's numbers, so +multi
// prints one of any length.
func TestPrintSoaRRAnyMinimum(t *testing.T) {
	for _, minimum := range []uint32{0, 3600, 12345678, 123456789, 4294967295} {
		rr, err := dns.NewRR(fmt.Sprintf("example. 3600 IN SOA ns.example. h.example. 4294967295 4294967295 4294967295 4294967295 %d", minimum))
		if err != nil {
			t.Fatal(err)
		}
		var b strings.Builder
		PrintSoaRR(&b, rr, 0, 78)
		if want := fmt.Sprintf(" %-10s ; Ncache TTL\n", fmt.Sprintf("%d )", minimum)); !strings.HasSuffix(b.String(), want) {
			t.Errorf("minimum %d: printed\n%s\nwant it to end in %q", minimum, b.String(), want)
		}
	}
}
