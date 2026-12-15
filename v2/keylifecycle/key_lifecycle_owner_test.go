package keylifecycle

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	tdns "github.com/johanix/tdns/v2"
	"github.com/miekg/dns"
)

// S2: zone ownership (design §3.5, test plan §4.3). A registered owner that
// owns a multi-provider zone stops every tdns lifecycle path on it and turns
// every lifecycle verb into a refusal naming the owner's command.

// rolloverStamp sets one timestamp of the key's RolloverKeyState row.
func rolloverStamp(t *testing.T, kdb *tdns.KeyDB, zone string, keyid uint16, col string, at time.Time) {
	t.Helper()
	if _, err := kdb.DB.Exec(`UPDATE RolloverKeyState SET `+col+`=? WHERE zone=? AND keyid=?`, at.UTC().Format(time.RFC3339), zone, int(keyid)); err != nil {
		t.Fatal(err)
	}
}

func backdate(t *testing.T, kdb *tdns.KeyDB, zone string, keyid uint16, col string, at time.Time) {
	t.Helper()
	if _, err := kdb.DB.Exec(`UPDATE DnssecKeyStore SET `+col+`=? WHERE zonename=? AND keyid=?`, at.UTC().Format(time.RFC3339), zone, int(keyid)); err != nil {
		t.Fatal(err)
	}
}

// lifecyclePaths are the tdns paths §3.5 lists, each set up so that it WOULD
// write on the zone if it ran: the fixture is the thing the path acts on.
// run returns after the path, and check names what the path did when it was
// not skipped (for T2.2).
type lifecyclePath struct {
	name  string
	setup func(t *testing.T, kdb *tdns.KeyDB, zd *tdns.ZoneData) (check func(t *testing.T) bool)
	run   func(t *testing.T, kdb *tdns.KeyDB, zd *tdns.ZoneData)
}

func lifecyclePaths() []lifecyclePath {
	long := time.Now().Add(-48 * time.Hour)
	return []lifecyclePath{
		{"worker published->standby", func(t *testing.T, kdb *tdns.KeyDB, zd *tdns.ZoneData) func(*testing.T) bool {
			k := ktGenZSK(t, kdb, zd.ZoneName, tdns.DnskeyStatePublished, dns.ED25519)
			backdate(t, kdb, zd.ZoneName, k, "published_at", long)
			return func(t *testing.T) bool { return keyStateOf(t, kdb, zd.ZoneName, k) == tdns.DnskeyStateStandby }
		}, func(t *testing.T, kdb *tdns.KeyDB, zd *tdns.ZoneData) {
			transitionPublishedToStandby(kdb, time.Now(), time.Minute)
		}},
		{"worker retired->removed", func(t *testing.T, kdb *tdns.KeyDB, zd *tdns.ZoneData) func(*testing.T) bool {
			k := ktGenZSK(t, kdb, zd.ZoneName, tdns.DnskeyStateRetired, dns.ED25519)
			backdate(t, kdb, zd.ZoneName, k, "retired_at", long)
			return func(t *testing.T) bool { return keyStateOf(t, kdb, zd.ZoneName, k) == tdns.DnskeyStateRemoved }
		}, func(t *testing.T, kdb *tdns.KeyDB, zd *tdns.ZoneData) {
			transitionRetiredToRemoved(context.Background(), kdb, time.Now(), time.Minute)
		}},
		{"worker standby maintenance", func(t *testing.T, kdb *tdns.KeyDB, zd *tdns.ZoneData) func(*testing.T) bool {
			return func(t *testing.T) bool {
				ks, _ := tdns.GetDnssecKeysByState(kdb, zd.ZoneName, tdns.DnskeyStatePublished)
				return len(ks) > 0
			}
		}, func(t *testing.T, kdb *tdns.KeyDB, zd *tdns.ZoneData) {
			maintainStandbyKeys(context.Background(), kdb, time.Minute, 1, 0)
		}},
		{"rollover walk ds-published->published", func(t *testing.T, kdb *tdns.KeyDB, zd *tdns.ZoneData) func(*testing.T) bool {
			// the active KSK's lifetime is long past: the successor's DNSKEY is due
			a := activeKeytags(t, kdb, zd.ZoneName, true)[0]
			if err := RegisterBootstrapActiveKSK(kdb, zd.ZoneName, a, tdns.RolloverMethodMultiDS, dns.ED25519); err != nil {
				t.Fatal(err)
			}
			rolloverStamp(t, kdb, zd.ZoneName, a, "active_at", time.Now().Add(-60*24*time.Hour))
			k, _, err := GenerateKskRolloverCreated(kdb, zd.ZoneName, "test", dns.ED25519, tdns.RolloverMethodMultiDS)
			if err != nil {
				t.Fatal(err)
			}
			if err := tdns.UpdateDnssecKeyState(kdb, zd.ZoneName, k, tdns.DnskeyStateDsPublished); err != nil {
				t.Fatal(err)
			}
			rolloverStamp(t, kdb, zd.ZoneName, k, "ds_observed_at", long)
			zd.ParentDSTTLObserved = 3600
			return func(t *testing.T) bool { return keyStateOf(t, kdb, zd.ZoneName, k) != tdns.DnskeyStateDsPublished }
		}, func(t *testing.T, kdb *tdns.KeyDB, zd *tdns.ZoneData) {
			TransitionRolloverKskDsPublishedToPublished(context.Background(), &tdns.Conf, kdb, time.Now(), time.Minute)
		}},
		{"rollover walk published->standby", func(t *testing.T, kdb *tdns.KeyDB, zd *tdns.ZoneData) func(*testing.T) bool {
			k, _, err := GenerateKskRolloverCreated(kdb, zd.ZoneName, "test", dns.ED25519, tdns.RolloverMethodMultiDS)
			if err != nil {
				t.Fatal(err)
			}
			if err := tdns.UpdateDnssecKeyState(kdb, zd.ZoneName, k, tdns.DnskeyStatePublished); err != nil {
				t.Fatal(err)
			}
			rolloverStamp(t, kdb, zd.ZoneName, k, "published_at", long)
			rolloverStamp(t, kdb, zd.ZoneName, k, "ds_observed_at", long)
			zd.ParentDSTTLObserved = 3600
			return func(t *testing.T) bool { return keyStateOf(t, kdb, zd.ZoneName, k) == tdns.DnskeyStateStandby }
		}, func(t *testing.T, kdb *tdns.KeyDB, zd *tdns.ZoneData) {
			TransitionRolloverKskPublishedToStandby(context.Background(), &tdns.Conf, kdb, time.Now(), time.Minute)
		}},
		{"rollover tick", func(t *testing.T, kdb *tdns.KeyDB, zd *tdns.ZoneData) func(*testing.T) bool {
			return func(t *testing.T) bool { return len(keystoreWrites(t, kdb)) > 0 }
		}, func(t *testing.T, kdb *tdns.KeyDB, zd *tdns.ZoneData) {
			// the walks over every zone, and the tick entered directly for
			// this zone, as a caller with its own deps would
			ktInstallFakeParent(t)
			rolloverAutomatedForAllZones(context.Background(), &tdns.Conf, kdb, time.Minute, time.Now())
			promoteStandbyKskBootstrapAll(&tdns.Conf, kdb)
			rolloverZsksForAllZones(context.Background(), &tdns.Conf, kdb, time.Minute, time.Now())
			deps := ktDeps(zd, kdb, time.Now())
			deps.Imr = &tdns.Imr{}
			if err := RolloverAutomatedTick(context.Background(), deps); err != nil {
				t.Fatalf("tick: %v", err)
			}
		}},
		{"ensure: promotion", func(t *testing.T, kdb *tdns.KeyDB, zd *tdns.ZoneData) func(*testing.T) bool {
			// no active KSK, a published one: EnsureActiveDnssecKeys promotes it
			for _, k := range activeKeytags(t, kdb, zd.ZoneName, true) {
				if err := tdns.UpdateDnssecKeyState(kdb, zd.ZoneName, k, tdns.DnskeyStateRetired); err != nil {
					t.Fatal(err)
				}
			}
			k := ktGenKSK(t, kdb, zd.ZoneName, tdns.DnskeyStatePublished, dns.ED25519)
			return func(t *testing.T) bool { return keyStateOf(t, kdb, zd.ZoneName, k) == tdns.DnskeyStateActive }
		}, func(t *testing.T, kdb *tdns.KeyDB, zd *tdns.ZoneData) {
			zd.EnsureActiveDnssecKeys(kdb, false)
		}},
		{"ensure: minting", func(t *testing.T, kdb *tdns.KeyDB, zd *tdns.ZoneData) func(*testing.T) bool {
			for _, k := range activeKeytags(t, kdb, zd.ZoneName, false) {
				if err := tdns.UpdateDnssecKeyState(kdb, zd.ZoneName, k, tdns.DnskeyStateRetired); err != nil {
					t.Fatal(err)
				}
			}
			return func(t *testing.T) bool { return len(activeKeytags(t, kdb, zd.ZoneName, false)) > 0 }
		}, func(t *testing.T, kdb *tdns.KeyDB, zd *tdns.ZoneData) {
			zd.EnsureActiveDnssecKeys(kdb, false)
		}},
		{"ensure: algorithm reconcile", func(t *testing.T, kdb *tdns.KeyDB, zd *tdns.ZoneData) func(*testing.T) bool {
			// a published KSK of an algorithm the policy does not want: the
			// reconcile retires it
			k := ktGenKSK(t, kdb, zd.ZoneName, tdns.DnskeyStatePublished, dns.ECDSAP256SHA256)
			return func(t *testing.T) bool { return keyStateOf(t, kdb, zd.ZoneName, k) != tdns.DnskeyStatePublished }
		}, func(t *testing.T, kdb *tdns.KeyDB, zd *tdns.ZoneData) {
			zd.EnsureActiveDnssecKeys(kdb, false)
		}},
		{"first-load validation", func(t *testing.T, kdb *tdns.KeyDB, zd *tdns.ZoneData) func(*testing.T) bool {
			zd.DnssecPolicy.Clamping.Enabled = true
			zd.DnssecPolicy.Clamping.Margin = time.Minute // E5: below min(served DNSKEY TTL, sigvalidity.dnskey)
			return func(t *testing.T) bool {
				return zd.HasError(tdns.RolloverPolicyViolation) || zd.HasError(tdns.RolloverPolicyWarning)
			}
		}, func(t *testing.T, kdb *tdns.KeyDB, zd *tdns.ZoneData) {
			EvaluateRolloverPolicyInvariants(zd, zd.DnssecPolicy)
		}},
	}
}

// T2.1: every lifecycle path skips an owned zone and writes nothing; every
// lifecycle verb is refused, naming the owner's command.
func TestOwnedZoneIsLeftAlone(t *testing.T) {
	for _, p := range lifecyclePaths() {
		t.Run(p.name, func(t *testing.T) {
			kdb := newTestKeyDB(t)
			zd := ownerZone(t, kdb, "owned.example.")
			owner := &testOwner{owns: map[string]bool{zd.ZoneName: true}}
			installOwner(t, owner)
			check := p.setup(t, kdb, zd)
			resetKeystoreWrites(t, kdb)
			zd.ClearError(tdns.RolloverPolicyViolation)
			zd.ClearError(tdns.RolloverPolicyWarning)
			p.run(t, kdb, zd)
			if w := keystoreWrites(t, kdb); len(w) != 0 {
				t.Errorf("the path wrote to the keystore of an owned zone: %v", w)
			}
			if check(t) {
				t.Errorf("the path acted on the owned zone")
			}
			if len(owner.asked) == 0 {
				t.Errorf("the path never asked the owner")
			}
		})
	}
}

// The verbs §3.5 refuses, each through the function its API handler calls.
type lifecycleVerb struct {
	name string
	verb string // what the refusal must name the owner's command for
	call func(t *testing.T, kdb *tdns.KeyDB, zd *tdns.ZoneData) error
}

func lifecycleVerbs() []lifecycleVerb {
	ctx := context.Background()
	mgmt := func(sub string) func(*testing.T, *tdns.KeyDB, *tdns.ZoneData) error {
		return func(t *testing.T, kdb *tdns.KeyDB, zd *tdns.ZoneData) error {
			_, err := kdb.DnssecKeyMgmt(ctx, nil, tdns.KeystorePost{Command: "dnssec-mgmt", SubCommand: sub, Zone: zd.ZoneName, Keyname: zd.ZoneName, KeyType: "KSK", State: tdns.DnskeyStateStandby, Keyid: activeKeytagsOr0(t, kdb, zd.ZoneName)})
			return err
		}
	}
	return []lifecycleVerb{
		{"keystore rollover", "rollover", func(t *testing.T, kdb *tdns.KeyDB, zd *tdns.ZoneData) error {
			_, _, err := kdb.RolloverKey(zd.ZoneName, "KSK", nil)
			return err
		}},
		{"keystore API rollover", "rollover", mgmt("rollover")},
		{"keystore API clear", "clear", mgmt("clear")},
		{"keystore API policy-cleanup", "policy-cleanup", mgmt("policy-cleanup")},
		{"keystore API setstate without flags", "setstate", mgmt("setstate")},
		{"keystore API generate without flags", "generate", func(t *testing.T, kdb *tdns.KeyDB, zd *tdns.ZoneData) error {
			_, err := kdb.DnssecKeyMgmt(ctx, nil, tdns.KeystorePost{Command: "dnssec-mgmt", SubCommand: "generate", Zone: zd.ZoneName, KeyType: "KSK", Algorithm: dns.ED25519, State: tdns.DnskeyStateStandby})
			return err
		}},
		{"rollover asap (KSK)", "asap", func(t *testing.T, kdb *tdns.KeyDB, zd *tdns.ZoneData) error {
			return SetManualRolloverRequest(kdb, zd.ZoneName, time.Now(), time.Now())
		}},
		{"rollover asap (ZSK)", "asap", func(t *testing.T, kdb *tdns.KeyDB, zd *tdns.ZoneData) error {
			return SetZskManualRolloverRequest(kdb, zd.ZoneName, time.Now(), time.Now())
		}},
		{"rollover cancel: alg-roll abort", "cancel", func(t *testing.T, kdb *tdns.KeyDB, zd *tdns.ZoneData) error {
			_, err := AbortKskAlgRollover(ctx, &tdns.Conf, kdb, zd.ZoneName)
			return err
		}},
		{"rollover cancel (KSK manual request)", "cancel", func(t *testing.T, kdb *tdns.KeyDB, zd *tdns.ZoneData) error {
			return ClearManualRolloverRequest(kdb, zd.ZoneName)
		}},
		{"rollover cancel (ZSK manual request)", "cancel", func(t *testing.T, kdb *tdns.KeyDB, zd *tdns.ZoneData) error {
			return ClearZskManualRolloverRequest(kdb, zd.ZoneName)
		}},
		{"atomic rollover", "rollover", func(t *testing.T, kdb *tdns.KeyDB, zd *tdns.ZoneData) error {
			_, _, err := AtomicRollover(&tdns.Conf, kdb, zd.ZoneName)
			return err
		}},
		{"rollover reset", "reset", func(t *testing.T, kdb *tdns.KeyDB, zd *tdns.ZoneData) error {
			return ClearLastRolloverError(kdb, zd.ZoneName, 0)
		}},
		{"rollover unstick", "unstick", func(t *testing.T, kdb *tdns.KeyDB, zd *tdns.ZoneData) error {
			return UnstickRollover(kdb, zd.ZoneName)
		}},
		{"algorithm rollover spawn", "alg-rollover", func(t *testing.T, kdb *tdns.KeyDB, zd *tdns.ZoneData) error {
			_, err := SpawnKskAlgRollover(&tdns.Conf, kdb, zd.ZoneName, dns.ED25519, dns.ECDSAP256SHA256)
			return err
		}},
		{"zone policy-change", "policy-change", func(t *testing.T, kdb *tdns.KeyDB, zd *tdns.ZoneData) error {
			_, err := tdns.ChangeZonePolicy(ctx, zd, kdb, "other")
			return err
		}},
		{"zone policy-reset", "policy-reset", func(t *testing.T, kdb *tdns.KeyDB, zd *tdns.ZoneData) error {
			_, err := tdns.ResetZonePolicy(ctx, zd, kdb, true)
			return err
		}},
	}
}

func activeKeytagsOr0(t *testing.T, kdb *tdns.KeyDB, zone string) uint16 {
	t.Helper()
	if ks := activeKeytags(t, kdb, zone, true); len(ks) > 0 {
		return ks[0]
	}
	return 0
}

func TestOwnedZoneRefusesLifecycleVerbs(t *testing.T) {
	for _, v := range lifecycleVerbs() {
		t.Run(v.name, func(t *testing.T) {
			kdb := newTestKeyDB(t)
			zd := ownerZone(t, kdb, "owned.example.")
			owner := &testOwner{owns: map[string]bool{zd.ZoneName: true}}
			installOwner(t, owner)
			resetKeystoreWrites(t, kdb)
			err := v.call(t, kdb, zd)
			if err == nil {
				t.Fatalf("%s on an owned zone was not refused", v.name)
			}
			if !errors.Is(err, tdns.ErrZoneOwned) {
				t.Errorf("%s: the refusal is not ErrZoneOwned: %v", v.name, err)
			}
			if want := owner.Command(v.verb); !strings.Contains(err.Error(), want) {
				t.Errorf("%s: the refusal does not name the owner's command %q: %v", v.name, want, err)
			}
			if w := keystoreWrites(t, kdb); len(w) != 0 {
				t.Errorf("%s: the refused verb wrote: %v", v.name, w)
			}
		})
	}
}

// T2.2: with no owner registered the same paths behave as today: they act.
func TestNotOwnedZoneKeepsTodaysLifecycle(t *testing.T) {
	for _, p := range lifecyclePaths() {
		t.Run(p.name, func(t *testing.T) {
			kdb := newTestKeyDB(t)
			zd := ownerZone(t, kdb, "plain.example.")
			zd.Options[tdns.OptMultiProvider] = false // a tdns zone
			check := p.setup(t, kdb, zd)
			resetKeystoreWrites(t, kdb)
			zd.ClearError(tdns.RolloverPolicyViolation)
			zd.ClearError(tdns.RolloverPolicyWarning)
			p.run(t, kdb, zd)
			if !check(t) {
				t.Errorf("the path did not act on a zone nobody owns (writes: %v)", keystoreWrites(t, kdb))
			}
		})
	}
}
