package keylifecycle

import (
	"testing"
	"time"

	tdns "github.com/johanix/tdns/v2"
)

// TestEffectiveServedDnskeyTTL covers the W1/E13 resolution of the
// served DNSKEY TTL: min(pol.TTLS.DNSKEY, pol.TTLS.MaxServed) when
// both set, the single set value when one is set, observed from
// keystore otherwise. Returns (0, false) when nothing is known.
//
// Cannot test the LoadZoneSigningMaxTTL fallback without a KeyDB; that
// path is exercised by integration tests on the build server.
func TestEffectiveServedDnskeyTTLPolicyOnly(t *testing.T) {
	tests := []struct {
		name    string
		dnskey  uint32
		maxSrv  uint32
		wantTTL time.Duration
		wantOK  bool
	}{
		{
			name:    "DNSKEY set, max-served unset -> use DNSKEY",
			dnskey:  300,
			wantTTL: 300 * time.Second,
			wantOK:  true,
		},
		{
			name:    "max-served set, DNSKEY unset -> use max-served",
			maxSrv:  600,
			wantTTL: 600 * time.Second,
			wantOK:  true,
		},
		{
			name:    "both set, DNSKEY smaller -> min wins (DNSKEY)",
			dnskey:  300,
			maxSrv:  600,
			wantTTL: 300 * time.Second,
			wantOK:  true,
		},
		{
			name:    "both set, max-served smaller -> min wins (max-served)",
			dnskey:  900,
			maxSrv:  600,
			wantTTL: 600 * time.Second,
			wantOK:  true,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			pol := &tdns.DnssecPolicy{}
			pol.TTLS.DNSKEY = tc.dnskey
			pol.TTLS.MaxServed = tc.maxSrv
			// kdb=nil acceptable here because policy values cover all paths.
			ttl, ok := effectiveServedDnskeyTTL(nil, "test.example.", pol)
			if ttl != tc.wantTTL {
				t.Errorf("ttl: got %v, want %v", ttl, tc.wantTTL)
			}
			if ok != tc.wantOK {
				t.Errorf("ok: got %v, want %v", ok, tc.wantOK)
			}
		})
	}
}
