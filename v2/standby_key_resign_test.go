package tdns

import (
	"testing"

	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

// An empty RRset is a caller error, and SignRRset has always had the check for
// it. The five-minute-validity warning was added ABOVE that check and reads
// rrset.RRs[0], which turned the error return into an index-out-of-range panic
// in a server goroutine -- taking the whole daemon down (#565).
func TestSignRRsetRefusesAnEmptyRRsetRatherThanPanicking(t *testing.T) {
	zd, kdb, _ := rolledZone(t)
	_ = kdb

	for _, tc := range []struct {
		name  string
		rrset core.RRset
	}{
		{"no RRs at all", core.RRset{Name: zd.ZoneName, RRtype: dns.TypeCSYNC}},
		{"an empty RRs slice", core.RRset{Name: zd.ZoneName, RRtype: dns.TypeCSYNC, RRs: []dns.RR{}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// A panic here fails the test rather than the process, which is the
			// only difference between this and the field report.
			rrset := tc.rrset
			signed, err := zd.SignRRset(&rrset, zd.ZoneName, nil, true, nil)
			if err == nil {
				t.Fatal("signing an empty RRset reported success")
			}
			if signed {
				t.Error("reported that it signed an RRset with no records")
			}
		})
	}
}
