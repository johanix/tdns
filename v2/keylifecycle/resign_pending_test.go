package keylifecycle

import (
	"context"
	"testing"
	"time"

	tdns "github.com/johanix/tdns/v2"
	"github.com/miekg/dns"
)

// countStagedZsks returns how many ZSKs the maintainer has minted. A generated
// key is staged as PUBLISHED, not standby -- it has to propagate before it can
// become one -- so PUBLISHED is where the loop's output lands.
func countStagedZsks(t *testing.T, kdb *tdns.KeyDB, zoneName string) int {
	t.Helper()
	keys, err := tdns.GetDnssecKeysByState(kdb, zoneName, tdns.DnskeyStatePublished)
	if err != nil {
		t.Fatalf("GetDnssecKeysByState: %v", err)
	}
	return countKeysForMaintain(keys, 256, dns.ED25519, false)
}

// TestStandbyKeyGenerationStopsOnCancellation. Generating a keypair is
// unbounded work -- seconds each for a large RSA key, worse for the PQ
// algorithms -- and this loop mints one per missing standby key, for every
// signing zone on the server. Without a context check it went on minting them
// right through shutdown.
//
// Cancelled before the call rather than mid-flight: the contract is that the
// check is consulted at all, and a timing race would make the test flaky
// without making it stronger.
func TestStandbyKeyGenerationStopsOnCancellation(t *testing.T) {
	zd, kdb, _ := rolledZone(t)

	before := countStagedZsks(t, kdb, zd.ZoneName)
	if before != 0 {
		t.Fatalf("test setup: %d ZSKs already in the pipeline, so the maintainer would"+
			" return before it reached the generation loop", before)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	maintainStandbyKeysForType(ctx, kdb, zd.ZoneName, dns.ED25519, "ZSK", 256, 2, false)

	if got := countStagedZsks(t, kdb, zd.ZoneName); got != before {
		t.Errorf("generated %d keys after cancellation; shutdown waits out every one of them",
			got-before)
	}
}

// The other half: the check must stop generation on cancellation and nothing
// else. A guard that never lets the loop run would pass the test above.
func TestStandbyKeyGenerationStillRunsWhenLive(t *testing.T) {
	zd, kdb, _ := rolledZone(t)

	before := countStagedZsks(t, kdb, zd.ZoneName)
	maintainStandbyKeysForType(context.Background(), kdb, zd.ZoneName, dns.ED25519, "ZSK", 256, 1, false)

	if got := countStagedZsks(t, kdb, zd.ZoneName); got <= before {
		t.Errorf("standby ZSKs went %d -> %d; the zone is short of the configured count", before, got)
	}
}

// The per-zone walk takes the same check, and it is not made redundant by the
// one inside the generator: the rest of the loop body still runs. In relaxed
// mode that includes capStandbyZsksByCount, which DELETES surplus standby ZSKs.
// A shutdown should not get halfway through a deletion sweep across every zone
// on the server.
func TestStandbyMaintenanceStopsBetweenZonesOnCancellation(t *testing.T) {
	zd, kdb, _ := rolledZone(t)
	zd.DnssecPolicy.ZSKAlgorithm = dns.ED25519

	prev := tdns.Conf.Internal.Completeness
	tdns.Conf.Internal.Completeness = tdns.CompletenessRelaxed
	t.Cleanup(func() { tdns.Conf.Internal.Completeness = prev })

	// Two standby ZSKs against a cap of one: the surplus is what the cap
	// deletes, and what a cancelled walk must leave alone.
	for i := 0; i < 2; i++ {
		if _, _, err := kdb.GenerateKeypair(zd.ZoneName, "test", tdns.DnskeyStateStandby,
			dns.TypeDNSKEY, dns.ED25519, "ZSK", nil); err != nil {
			t.Fatalf("generate standby ZSK: %v", err)
		}
	}
	before := countStandbyZsks(t, kdb, zd.ZoneName)
	if before != 2 {
		t.Fatalf("test setup: %d standby ZSKs, want 2", before)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	maintainStandbyKeys(ctx, kdb, time.Minute, 1, 0)

	if got := countStandbyZsks(t, kdb, zd.ZoneName); got != before {
		t.Errorf("standby ZSKs went %d -> %d after cancellation; the walk carried on"+
			" into the relaxed-mode deletion sweep", before, got)
	}
}
