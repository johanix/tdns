/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */
package tdns

import (
	"context"
	"strings"
	"testing"

	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

// A TLSA for XoT DANE, a primary's or a downstream's in the tls-dane client
// certificate check, reached through a CNAME chain is no better than the
// chain's weakest link. Only the TLSA RRset at the end of the chain was
// validated, so a TLSA behind a stripped link was taken as Secure. With
// require-dnssec-validation on it is refused; through a chain whose every
// RRset is signed it is taken, validated.
func TestDaneTLSAThroughAStrippedCNAMELinkIsRefused(t *testing.T) {
	for _, tc := range []struct {
		name    string
		host    string
		refused bool
	}{
		{"a stripped link", "badtls." + sigChainZone, true},
		{"every link signed", "oktls." + sigChainZone, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			imr, _ := sigChainImr(t)
			imr.RequireDnssecValidation = true
			rrset, unvalidated, err := lookupTLSAValidatedIMR(context.Background(), imr, tc.host, "853")
			if tc.refused {
				if err == nil || !strings.Contains(err.Error(), "fail closed") || rrset != nil {
					t.Fatalf("%s: TLSA %v, unvalidated %v, err %v; want it refused, fail closed", tc.host, rrset, unvalidated, err)
				}
				return
			}
			if err != nil || rrset == nil || unvalidated {
				t.Fatalf("%s: TLSA %v, unvalidated %v, err %v; want the TLSA, validated", tc.host, rrset, unvalidated, err)
			}
			if rrset.RRtype != dns.TypeTLSA || !core.EqualNames(rrset.Name, "_853._tcp.good."+sigChainZone) {
				t.Errorf("%s: got %s %s; want the TLSA at the end of the chain",
					tc.host, rrset.Name, dns.TypeToString[rrset.RRtype])
			}
		})
	}
}
