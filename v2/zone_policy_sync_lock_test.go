package tdns

import (
	"context"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// TestSyncZonePolicyResolvesUnderPolicyApplyMu is the regression for a config
// reload undoing a concurrent CLI policy-set: the sync used to resolve
// intent/applied before taking zd.policyApplyMu, so a CLI apply landing in
// between was overwritten by the reload's stale decision while the override row
// kept the CLI's policy.
//
// The test holds policyApplyMu, starts the config sync, lets a CLI apply
// "override" under the lock it already holds (as policy-reset does), and then
// releases the lock. With the resolve inside the lock the sync sees the new
// override and leaves "override" bound, applied and recorded; before, it had
// already decided on "base" and applied that over the CLI.
func TestSyncZonePolicyResolvesUnderPolicyApplyMu(t *testing.T) {
	kdb := newTestKeyDB(t)
	pol := kskzsk(dns.ED25519, dns.ED25519)
	withLivePolicies(t, map[string]DnssecPolicy{
		"base":     pol,
		"old":      pol,
		"override": pol,
	})

	zd := readySignedApexZone(t, algZone, dns.ED25519)
	zd.Options = map[ZoneOption]bool{OptOnlineSigning: true}
	zd.ZoneType = Primary
	zd.KeyDB = kdb
	if _, _, err := kdb.GenerateKeypair(algZone, "test", DnskeyStateActive, dns.TypeDNSKEY, dns.ED25519, "KSK", nil); err != nil {
		t.Fatalf("KSK: %v", err)
	}
	genZSK(t, kdb, DnskeyStateActive, dns.ED25519)
	// The zone was last applied under "old"; the reload's config names "base",
	// so the sync resolves (base, old) and heads for a compatible-rename apply.
	if err := SetZoneAppliedPolicy(kdb, algZone, "old", "config"); err != nil {
		t.Fatalf("SetZoneAppliedPolicy: %v", err)
	}
	zd.DnssecPolicyName = "old"
	zd.DnssecPolicy = &pol

	conf := &Config{}
	zd.policyApplyMu.Lock()
	done := make(chan error, 1)
	go func() {
		done <- syncZoneDnssecPolicyFromConfig(context.Background(), zd, kdb, conf, "base")
	}()
	// Let the sync goroutine park on policyApplyMu: before the fix it resolved
	// first and parked on the apply's own Lock; with the fix it parks before
	// resolving.
	time.Sleep(250 * time.Millisecond)

	// Under the lock, a CLI policy-set (same shape as policy-reset's locked
	// section) applies "override" and stores it as the override.
	if _, err := applyZonePolicyTransactionalLocked(context.Background(), zd, kdb, &pol, "override", PolicyApplySourceCommand); err != nil {
		zd.policyApplyMu.Unlock()
		t.Fatalf("CLI apply of override: %v", err)
	}
	zd.policyApplyMu.Unlock()

	if err := <-done; err != nil {
		t.Fatalf("sync: %v", err)
	}

	if name, source, ok, err := GetZoneAppliedPolicy(kdb, algZone); err != nil || !ok || name != "override" || source != string(PolicyApplySourceCommand) {
		t.Fatalf("applied after sync = (%q, %q, %v, %v), want (override, command, true, nil)", name, source, ok, err)
	}
	if ov, ok, err := GetZonePolicyOverride(kdb, algZone); err != nil || !ok || ov != "override" {
		t.Fatalf("override after sync = (%q, %v, %v), want (override, true, nil)", ov, ok, err)
	}
	zd.mu.Lock()
	bound := zd.DnssecPolicyName
	zd.mu.Unlock()
	if bound != "override" {
		t.Fatalf("binding after sync = %q, want override", bound)
	}
}
