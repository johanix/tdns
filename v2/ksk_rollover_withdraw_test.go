package tdns

import (
	"testing"
	"time"

	"github.com/miekg/dns"
)

// ktMultiDSPolicy is a KSK-ZSK policy with the multi-DS engine configured
// and a short clamping margin, so a withdraw-phase test can run its clock
// with a backdated retired_at.
func ktMultiDSPolicy(ksk, zsk uint8) *DnssecPolicy {
	return &DnssecPolicy{
		Name:         "mds",
		Mode:         DnssecPolicyModeKSKZSK,
		KSKAlgorithm: ksk,
		ZSKAlgorithm: zsk,
		KSK:          KeyLifetime{Lifetime: 30 * 86400},
		SigValidity:  PolicySigValidity{Default: 14 * 86400, DNSKEY: 14 * 86400, DS: 14 * 86400},
		Rollover: RolloverPolicy{
			Method:         RolloverMethodMultiDS,
			NumDS:          2,
			DsPublishDelay: 5 * time.Minute,
		},
		Clamping: ClampingPolicy{Margin: time.Minute},
	}
}

func ktGenKSK(t *testing.T, kdb *KeyDB, zone, state string, alg uint8) uint16 {
	t.Helper()
	pkc, _, err := kdb.GenerateKeypair(zone, "test", state, dns.TypeDNSKEY, alg, "KSK", nil)
	if err != nil {
		t.Fatalf("generate KSK (%s, %s): %v", state, dns.AlgorithmToString[alg], err)
	}
	return pkc.KeyId
}

func ktGenZSK(t *testing.T, kdb *KeyDB, zone, state string, alg uint8) uint16 {
	t.Helper()
	pkc, _, err := kdb.GenerateKeypair(zone, "test", state, dns.TypeDNSKEY, alg, "ZSK", nil)
	if err != nil {
		t.Fatalf("generate ZSK (%s, %s): %v", state, dns.AlgorithmToString[alg], err)
	}
	return pkc.KeyId
}

func ktKeyState(t *testing.T, kdb *KeyDB, zone string, keyid uint16) string {
	t.Helper()
	var st string
	if err := kdb.DB.QueryRow(`SELECT state FROM DnssecKeyStore WHERE zonename=? AND keyid=?`, zone, int(keyid)).Scan(&st); err != nil {
		t.Fatalf("state of %d: %v", keyid, err)
	}
	return st
}
