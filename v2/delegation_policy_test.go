package tdns

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestCompileDelegationPolicyEmptyMechanismsStayEmpty(t *testing.T) {
	p, err := compileDelegationPolicy("locked-down", DelegationPolicyConf{
		Bootstrap: DelegationBootstrapConf{
			Mechanisms: []string{},
			Manual:     true,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Mechanisms) != 0 {
		t.Fatalf("empty mechanisms filled to %v; locked-down must not inherit [at-apex, via-ns]", p.Mechanisms)
	}
	if !p.Manual {
		t.Fatal("manual flag dropped")
	}
}

func TestBootstrapSVCBMethods(t *testing.T) {
	tests := []struct {
		name string
		p    DelegationPolicy
		want []string
	}{
		{"default", DefaultDelegationPolicy(), []string{"at-apex", "via-ns"}},
		// Under manual no automatic method runs, so manual is the one
		// advertised, whatever the mechanisms list. It used to be the
		// mechanisms and manual beside them.
		{"manual", DelegationPolicy{Mechanisms: []string{"at-apex", "via-ns"}, Manual: true}, []string{"manual"}},
		{"manual, unsigned listed", DelegationPolicy{Mechanisms: []string{"at-apex", "via-ns", "unsigned"}, Manual: true}, []string{"manual"}},
		// Every method the policy enables. It used to be "unsigned" instead of
		// the DNSSEC methods whenever require-dnssec was off.
		{"unsigned listed", DelegationPolicy{Mechanisms: []string{"unsigned", "via-ns", "at-apex"}}, []string{"at-apex", "via-ns", "unsigned"}},
		{"unsigned listed, DNSSEC required", DelegationPolicy{Mechanisms: []string{"at-apex", "unsigned"}, RequireDnssec: true}, []string{"at-apex"}},
		{"locked-down", DelegationPolicy{Mechanisms: []string{}, RequireDnssec: true, Manual: true}, []string{"manual"}},
		{"nothing", DelegationPolicy{}, nil},
		{"at-apex only", DelegationPolicy{Mechanisms: []string{"at-apex"}, RequireDnssec: true}, []string{"at-apex"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := tc.p.BootstrapSVCBMethods()
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("got %v, want %v", got, tc.want)
			}
		})
	}
}

func TestBindDelegationPolicyUnknownQuarantines(t *testing.T) {
	SetDelegationSyncConfig(ChildSyncConf{}, ParentSyncConf{})
	t.Cleanup(func() { SetDelegationSyncConfig(ChildSyncConf{}, ParentSyncConf{}) })
	_, err := bindDelegationPolicy(&ZoneConf{DelegationPolicy: "no-such"})
	if err == nil {
		t.Fatal("unknown policy must fail closed")
	}
}

func TestBindDelegationPolicyOmittedGetsDefault(t *testing.T) {
	SetDelegationSyncConfig(ChildSyncConf{}, ParentSyncConf{})
	t.Cleanup(func() { SetDelegationSyncConfig(ChildSyncConf{}, ParentSyncConf{}) })
	p, err := bindDelegationPolicy(&ZoneConf{})
	if err != nil {
		t.Fatal(err)
	}
	if p.Name != "default" || !p.RequireDnssec {
		t.Fatalf("omit did not bind default: %+v", p)
	}
}

func TestCompileDelegationPolicyRetryAndRequireDnssec(t *testing.T) {
	f := false
	p, err := compileDelegationPolicy("permissive", DelegationPolicyConf{
		Bootstrap: DelegationBootstrapConf{
			Mechanisms:    []string{"at-apex"},
			RequireDnssec: &f,
			Retry:         DelegationRetryConf{MaxAttempts: 3, Interval: 30 * time.Second},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if p.RequireDnssec {
		t.Fatal("explicit false require-dnssec became true")
	}
	if p.RetryMaxAttempts != 3 || p.RetryInterval != 30*time.Second {
		t.Fatalf("retry = %d/%s", p.RetryMaxAttempts, p.RetryInterval)
	}
}

func TestCompileDelegationPolicyUnknownMechanismFails(t *testing.T) {
	_, err := compileDelegationPolicy("typo", DelegationPolicyConf{
		Bootstrap: DelegationBootstrapConf{Mechanisms: []string{"at-apx"}},
	})
	if err == nil {
		t.Fatal("unknown mechanism must fail closed")
	}
}

func TestCompileChildBootstrapMethods(t *testing.T) {
	got, err := compileChildBootstrapMethods(nil)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, []string{"at-apex", "via-ns"}) {
		t.Fatalf("omit defaulted to %v, want both secure automatic methods", got)
	}
	empty, err := compileChildBootstrapMethods([]string{})
	if err != nil {
		t.Fatal(err)
	}
	if len(empty) != 0 {
		t.Fatalf("empty list filled to %v", empty)
	}
	if _, err := compileChildBootstrapMethods([]string{"at-apex", "nope"}); err == nil {
		t.Fatal("unknown child method must fail closed")
	}
}

func TestFindParentZoneSkipsTheChild(t *testing.T) {
	child := &ZoneData{ZoneName: "child.example."}
	parent := &ZoneData{
		ZoneName: "example.",
		DelegationPolicy: &DelegationPolicy{
			Name:       "manual",
			Mechanisms: []string{"at-apex"},
			Manual:     true,
		},
	}
	registerZones(t, child, parent)

	if got := FindZone("child.example."); got != child {
		t.Fatalf("FindZone returned %v, want the child", zoneName(got))
	}
	if got := FindParentZone("child.example."); got != parent {
		t.Fatalf("FindParentZone returned %v, want the parent", zoneName(got))
	}
	pol := parentDelegationPolicy("child.example.")
	if pol.Name != "manual" {
		t.Fatalf("parentDelegationPolicy used %q, want the parent's manual policy", pol.Name)
	}
}

func TestParentDelegationPolicyUnknownUsesCompiledDefault(t *testing.T) {
	if err := SetDelegationSyncConfig(ChildSyncConf{Policies: map[string]DelegationPolicyConf{
		"default": {Bootstrap: DelegationBootstrapConf{Mechanisms: []string{"via-ns"}}},
	}}, ParentSyncConf{}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = SetDelegationSyncConfig(ChildSyncConf{}, ParentSyncConf{}) })

	pol := parentDelegationPolicy("orphan.example.")
	if pol.Name != "default" || !reflect.DeepEqual(pol.Mechanisms, []string{"via-ns"}) {
		t.Fatalf("unknown parent must use compiled default, got %+v", pol)
	}
}

func TestRebindLiveDelegationPoliciesOnSetConfig(t *testing.T) {
	if err := SetDelegationSyncConfig(ChildSyncConf{Policies: map[string]DelegationPolicyConf{
		"default": {Bootstrap: DelegationBootstrapConf{Mechanisms: []string{"at-apex"}}},
	}}, ParentSyncConf{}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = SetDelegationSyncConfig(ChildSyncConf{}, ParentSyncConf{}) })

	p, _ := lookupDelegationPolicy("default")
	zd := &ZoneData{ZoneName: "rebind-t1.example.", DelegationPolicy: &p}
	Zones.Set(zd.ZoneName, zd)
	t.Cleanup(func() { Zones.Remove(zd.ZoneName) })

	if err := SetDelegationSyncConfig(ChildSyncConf{Policies: map[string]DelegationPolicyConf{
		"default": {Bootstrap: DelegationBootstrapConf{Mechanisms: []string{"via-ns"}}},
	}}, ParentSyncConf{}); err != nil {
		t.Fatal(err)
	}
	got := zd.boundDelegationPolicy()
	if len(got.Mechanisms) != 1 || got.Mechanisms[0] != "via-ns" {
		t.Fatalf("stale snapshot after SetDelegationSyncConfig: %+v", got)
	}
}

func zoneName(zd *ZoneData) string {
	if zd == nil {
		return "<nil>"
	}
	return zd.ZoneName
}

// The unsigned method is off by default and has to be asked for twice: listed
// in mechanisms, and require-dnssec turned off. Listed with require-dnssec
// on, it is a contradiction, refused at compile time rather than ignored.
func TestCompileDelegationPolicyUnsigned(t *testing.T) {
	f, tr := false, true
	if _, err := compileDelegationPolicy("contradiction", DelegationPolicyConf{
		Bootstrap: DelegationBootstrapConf{Mechanisms: []string{"at-apex", "unsigned"}, RequireDnssec: &tr},
	}); err == nil {
		t.Error("unsigned with require-dnssec: true compiled")
	}
	if _, err := compileDelegationPolicy("default-dnssec", DelegationPolicyConf{
		Bootstrap: DelegationBootstrapConf{Mechanisms: []string{"unsigned"}},
	}); err == nil {
		t.Error("unsigned compiled with require-dnssec left at its default, true")
	}

	p, err := compileDelegationPolicy("unsigned", DelegationPolicyConf{
		Bootstrap: DelegationBootstrapConf{Mechanisms: []string{"at-apex", "via-ns", "unsigned"}, RequireDnssec: &f},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !p.allowsUnsigned() {
		t.Error("unsigned listed with require-dnssec: false is not allowed")
	}
	if p.UnsignedRounds != 3 || p.UnsignedInterval != time.Hour {
		t.Errorf("unsigned rounds %d interval %v, want the defaults 3 and 1h", p.UnsignedRounds, p.UnsignedInterval)
	}
	if p.KnownKeysMax != 1000 || p.KnownKeysLifetime != 7*24*time.Hour {
		t.Errorf("known keys max %d lifetime %v, want the defaults 1000 and 168h", p.KnownKeysMax, p.KnownKeysLifetime)
	}

	if d := DefaultDelegationPolicy(); d.allowsUnsigned() || d.hasMechanism("unsigned") {
		t.Error("the default policy uses the unsigned method")
	}
}

// The knobs of the unsigned method and of the bound on known keys, and the
// defaults a non-positive value keeps.
func TestCompileDelegationPolicyBootstrapKnobs(t *testing.T) {
	f := false
	p, err := compileDelegationPolicy("knobs", DelegationPolicyConf{
		Bootstrap: DelegationBootstrapConf{
			Mechanisms:    []string{"unsigned"},
			RequireDnssec: &f,
			Unsigned:      DelegationUnsignedConf{Rounds: 5, Interval: 10 * time.Minute},
			KnownKeys:     DelegationKnownKeysConf{Max: 50, Lifetime: 48 * time.Hour},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if p.UnsignedRounds != 5 || p.UnsignedInterval != 10*time.Minute || p.KnownKeysMax != 50 || p.KnownKeysLifetime != 48*time.Hour {
		t.Errorf("knobs not compiled: %+v", p)
	}

	p, err = compileDelegationPolicy("negative", DelegationPolicyConf{
		Bootstrap: DelegationBootstrapConf{
			Mechanisms: []string{"at-apex"},
			Unsigned:   DelegationUnsignedConf{Rounds: -1, Interval: -time.Second},
			KnownKeys:  DelegationKnownKeysConf{Max: -1, Lifetime: -time.Second},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if p.UnsignedRounds != 3 || p.UnsignedInterval != time.Hour || p.KnownKeysMax != 1000 || p.KnownKeysLifetime != 7*24*time.Hour {
		t.Errorf("non-positive knobs did not keep the defaults: %+v", p)
	}
}

// draft-ietf-dnsop-delegation-mgmt-via-ddns-03 renamed the at-ns method
// via-ns. A clean break: a config that still says at-ns, as a parent
// mechanism or a child method, is refused, and the message names via-ns, so
// the operator knows what to write. It is never read as an alias.
func TestAtNsIsRefusedNamingViaNs(t *testing.T) {
	wantRename := func(t *testing.T, err error) {
		t.Helper()
		if err == nil {
			t.Fatal("at-ns was accepted")
		}
		if !strings.Contains(err.Error(), `"at-ns"`) || !strings.Contains(err.Error(), "via-ns") {
			t.Fatalf("the error %q does not name at-ns and via-ns", err)
		}
	}

	_, err := compileDelegationPolicy("default", DelegationPolicyConf{
		Bootstrap: DelegationBootstrapConf{Mechanisms: []string{"at-apex", "at-ns"}},
	})
	wantRename(t, err)
	_, err = compileChildBootstrapMethods([]string{"at-ns"})
	wantRename(t, err)

	// Through the config file, as a SIGHUP reads it: refused, and the
	// running policy stays.
	if err := SetDelegationSyncConfig(ChildSyncConf{}, ParentSyncConf{}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = SetDelegationSyncConfig(ChildSyncConf{}, ParentSyncConf{}) })
	path := filepath.Join(t.TempDir(), "tdns.yaml")
	for name, body := range map[string]string{
		"parent mechanism": `
childsync:
  policies:
    default:
      bootstrap:
        mechanisms: [ at-apex, at-ns ]
`,
		"child method": `
parentsync:
  update:
    bootstrap:
      methods: [ at-apex, at-ns ]
`,
	} {
		t.Run(name, func(t *testing.T) {
			if err := os.WriteFile(path, []byte(body), 0644); err != nil {
				t.Fatal(err)
			}
			conf := &Config{}
			conf.Internal.CfgFile = path
			wantRename(t, conf.reloadDelegationSyncFromFile())
			if p, _ := lookupDelegationPolicy("default"); !reflect.DeepEqual(p.Mechanisms, []string{"at-apex", "via-ns"}) {
				t.Fatalf("a refused config replaced the policy: %v", p.Mechanisms)
			}
		})
	}
}
