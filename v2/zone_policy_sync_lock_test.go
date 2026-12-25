package tdns

import (
	"context"
	"runtime"
	"strings"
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
	// Wait until the sync goroutine is parked on policyApplyMu (whether at the
	// top of the sync, as after the fix, or at the apply's own policyApplyMu
	// Lock, as before it): only then can the CLI apply below stand in for the
	// interleaving the test guards against. A fixed sleep would not establish
	// that the goroutine had reached the lock.
	waitForSyncParkedOnPolicyApplyMu(t, done)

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

// waitForSyncParkedOnPolicyApplyMu returns once the sync goroutine started on
// done's channel is blocked in sync.(*Mutex).Lock inside
// syncZoneDnssecPolicyFromConfig (that mutex is zd.policyApplyMu), bounded by
// a deadline. It fails if the sync finishes while the test still holds the
// lock or never reaches it.
func waitForSyncParkedOnPolicyApplyMu(t *testing.T, done <-chan error) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	buf := make([]byte, 1<<20)
	for {
		select {
		case err := <-done:
			t.Fatalf("sync finished while the test held policyApplyMu: %v", err)
		default:
		}
		n := runtime.Stack(buf, true)
		for n == len(buf) {
			buf = make([]byte, 2*len(buf))
			n = runtime.Stack(buf, true)
		}
		for _, g := range strings.Split(string(buf[:n]), "\n\n") {
			if strings.Contains(g, ".syncZoneDnssecPolicyFromConfig(") &&
				strings.Contains(g, "Mutex).Lock(") {
				return
			}
		}
		if time.Now().After(deadline) {
			t.Fatal("sync goroutine never blocked on policyApplyMu")
		}
		time.Sleep(time.Millisecond)
	}
}
