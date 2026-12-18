package tdns

import (
	"testing"

	"github.com/miekg/dns"
)

// Entry layer for the KSK algorithm rollover: the reconcile hand-off
// (KT-1), the change-policy gates (KT-2d), reload mid-roll (KT-9), the
// double-signature itself (KT-16), and the YAML routing predicate.

const ktAlgZone = "kskalg.example."

// KT-1: with an engine configured, a wrong-algorithm active KSK is neither
// retired nor refused by the reconcile, in both completeness modes.
func TestKT1ReconcileHandsKskMismatchToEngine(t *testing.T) {
	for _, mode := range []string{CompletenessStrict, CompletenessRelaxed} {
		t.Run(mode, func(t *testing.T) {
			withCompleteness(t, mode)
			kdb := newTestKeyDB(t)
			pol := ktMultiDSPolicy(dns.RSASHA256, dns.ED25519) // wants RSASHA256
			zd := &ZoneData{ZoneName: ktAlgZone, Options: map[ZoneOption]bool{OptOnlineSigning: true}, DnssecPolicy: pol}
			a := ktGenKSK(t, kdb, ktAlgZone, DnskeyStateActive, dns.ED25519) // has ED25519
			ktGenZSK(t, kdb, ktAlgZone, DnskeyStateActive, dns.ED25519)
			dak, err := kdb.GetDnssecKeys(ktAlgZone, DnskeyStateActive)
			if err != nil {
				t.Fatalf("GetDnssecKeys: %v", err)
			}
			changed, err := zd.ReconcileActiveKeyAlgorithms(kdb, dak)
			if err != nil {
				t.Fatalf("reconcile must hand the mismatch to the engine, not refuse: %v", err)
			}
			if changed {
				t.Fatal("reconcile must not touch keys on a KSK mismatch")
			}
			if st := ktKeyState(t, kdb, ktAlgZone, a); st != DnskeyStateActive {
				t.Fatalf("old-algorithm KSK %d is %s, want active", a, st)
			}
		})
	}
}

// The predicate that routes a YAML rebind through the engine.
func TestKskOnlyAlgChangeWithEngine(t *testing.T) {
	ksz := func(k, z uint8, m RolloverMethod) *DnssecPolicy {
		return &DnssecPolicy{Mode: DnssecPolicyModeKSKZSK, KSKAlgorithm: k, ZSKAlgorithm: z, Rollover: RolloverPolicy{Method: m}}
	}
	cases := []struct {
		name        string
		from, to    *DnssecPolicy
		wantCarried bool
	}{
		{"ksk change, engine", ksz(dns.ED25519, dns.ED25519, RolloverMethodNone), ksz(dns.RSASHA256, dns.ED25519, RolloverMethodMultiDS), true},
		{"ksk change, double-signature engine", ksz(dns.ED25519, dns.ED25519, RolloverMethodNone), ksz(dns.RSASHA256, dns.ED25519, RolloverMethodDoubleSignature), true},
		{"ksk change, no engine", ksz(dns.ED25519, dns.ED25519, RolloverMethodNone), ksz(dns.RSASHA256, dns.ED25519, RolloverMethodNone), false},
		{"both roles change", ksz(dns.ED25519, dns.ED25519, RolloverMethodNone), ksz(dns.RSASHA256, dns.RSASHA256, RolloverMethodMultiDS), false},
		{"zsk only", ksz(dns.ED25519, dns.ED25519, RolloverMethodNone), ksz(dns.ED25519, dns.RSASHA256, RolloverMethodMultiDS), false},
		{"csk", &DnssecPolicy{Mode: DnssecPolicyModeCSK, KSKAlgorithm: dns.ED25519}, &DnssecPolicy{Mode: DnssecPolicyModeCSK, KSKAlgorithm: dns.RSASHA256, Rollover: RolloverPolicy{Method: RolloverMethodMultiDS}}, false},
		{"nil", nil, ksz(dns.RSASHA256, dns.ED25519, RolloverMethodMultiDS), false},
	}
	for _, c := range cases {
		if got := kskOnlyAlgChangeWithEngine(c.from, c.to); got != c.wantCarried {
			t.Errorf("%s: carried=%v, want %v", c.name, got, c.wantCarried)
		}
	}
}
