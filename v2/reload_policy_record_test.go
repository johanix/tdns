/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package tdns

import (
	"context"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// A config reload and the DNSSEC policy of a loaded zone that does not sign
// here (#1000). Every reload goes through a running RefreshEngine, on the app
// type that relays some zones and signs others (signing_role_test.go).

const (
	notApplied     = "DNSSEC policy change not applied"
	policyRecorded = "DNSSEC policy name recorded"
)

func twoPolicies(t *testing.T) {
	t.Helper()
	withLivePolicies(t, map[string]DnssecPolicy{
		"base":  kskzsk(dns.ED25519, dns.ED25519),
		"other": kskzsk(dns.ED25519, dns.ED25519),
	})
}

// wantLogged: the line msg is logged want times, each time with every field in
// fields.
func wantLogged(t *testing.T, logs, msg string, want int, fields ...string) {
	t.Helper()
	got := 0
	for _, line := range strings.Split(logs, "\n") {
		if strings.Contains(line, msg) {
			got++
			for _, f := range fields {
				if !strings.Contains(line, f) {
					t.Errorf("%q lacks %q: %s", msg, f, line)
				}
			}
		}
	}
	if got != want {
		t.Fatalf("%q logged %d times, want %d:\n%s", msg, got, want, logs)
	}
}

// The issue's sequence and its kin: the reload records the configured name and
// does nothing else, and a signing role learned afterwards signs under it, with
// no restart.
func TestAReloadRecordsThePolicyOfAZoneThatDoesNotSign(t *testing.T) {
	for _, tc := range []struct{ from, to string }{
		{"", "base"},      // added: the issue
		{"base", "other"}, // changed
		{"base", ""},      // removed
		{"base", "base"},  // the same
	} {
		t.Run(policyOrNone(tc.from)+"-to-"+policyOrNone(tc.to), func(t *testing.T) {
			kdb, _ := roleSetup(t)
			twoPolicies(t)
			z := startRelayedZoneWith(t, kdb, startRelayUpstream(t, 40), &relayedZone{policy: tc.from}, nil)

			logs := captureSubsystemLogs(t, map[string]slog.Level{"engine": slog.LevelInfo})
			z.policy = tc.to
			z.reloaded(t)

			z.zd.mu.Lock()
			name, bound := z.zd.DnssecPolicyName, z.zd.DnssecPolicy != nil
			z.zd.mu.Unlock()
			if name != tc.to || bound {
				t.Fatalf("after the reload: name %q bound %v, want %q and nothing bound", name, bound, tc.to)
			}
			if z.zd.signsItsOwnContent() {
				t.Fatal("the reload switched signing on")
			}
			if _, _, ok, err := GetZoneAppliedPolicy(kdb, ovZone); err != nil || ok {
				t.Fatalf("a last-applied record for a zone the reload did not sign: ok=%v err=%v", ok, err)
			}
			if tags := zoneActiveKeytags(t, kdb); len(tags) != 0 {
				t.Fatalf("the reload made keys: %v", tags)
			}
			changed := 0
			if tc.from != tc.to {
				changed = 1
			}
			wantLogged(t, logs.String(), policyRecorded, changed,
				"old="+policyOrNone(tc.from), "new="+policyOrNone(tc.to))
			wantLogged(t, logs.String(), notApplied, 0)

			err := z.zd.StartSigning(context.Background(), 0)
			if tc.to == "" {
				if err == nil || !strings.Contains(err.Error(), "names no DNSSEC policy") {
					t.Fatalf("StartSigning with the policy removed: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("StartSigning after the reload: %v", err)
			}
			if z.zd.DnssecPolicyName != tc.to || z.zd.DnssecPolicy == nil {
				t.Fatalf("binding after StartSigning: %q %v", z.zd.DnssecPolicyName, z.zd.DnssecPolicy)
			}
		})
	}
}

// A zone bound by BindPolicyWithoutSigning keeps its binding through a reload,
// whatever the configuration names: the name and the policy are a pair. A new
// name gets one warning, the same one gets none, and neither does a
// configuration the zone's policy override shadows, as it did at the bind.
func TestAReloadKeepsTheBindingOfAZoneThatDoesNotSign(t *testing.T) {
	for _, tc := range []struct {
		name, override, to string
		warn               []string
	}{
		{"changed", "", "other", []string{"old=base", "new=other"}},
		{"removed", "", "", []string{"old=base", "new=none"}},
		{"the same", "", "base", nil},
		{"overridden", "other", "base", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			kdb, _ := roleSetup(t)
			twoPolicies(t)
			z := startRoleZone(t, kdb, startRelayUpstream(t, 40), nil, nil)
			if tc.override != "" {
				if err := SetZonePolicyOverride(kdb, ovZone, tc.override); err != nil {
					t.Fatalf("SetZonePolicyOverride: %v", err)
				}
			}
			if err := z.zd.BindPolicyWithoutSigning(); err != nil {
				t.Fatalf("BindPolicyWithoutSigning: %v", err)
			}
			pol, name := z.zd.DnssecPolicy, z.zd.DnssecPolicyName

			logs := captureSubsystemLogs(t, map[string]slog.Level{"engine": slog.LevelInfo})
			z.policy = tc.to
			z.reloaded(t)

			z.zd.mu.Lock()
			gotPol, gotName := z.zd.DnssecPolicy, z.zd.DnssecPolicyName
			z.zd.mu.Unlock()
			if gotPol != pol || gotName != name {
				t.Fatalf("the reload changed the binding from %q to %q", name, gotName)
			}
			if _, _, ok, err := GetZoneAppliedPolicy(kdb, ovZone); err != nil || ok {
				t.Fatalf("a last-applied record for a zone the reload did not sign: ok=%v err=%v", ok, err)
			}
			want := 0
			if tc.warn != nil {
				want = 1
			}
			wantLogged(t, logs.String(), notApplied, want, tc.warn...)
			wantLogged(t, logs.String(), policyRecorded, 0)
		})
	}
}

// A zone that signs here and whose configuration no longer names its policy
// goes on signing under it, and the reload says so.
func TestASigningZoneSaysWhatAReloadDoesNotApply(t *testing.T) {
	for _, tc := range []struct {
		name, config string
		warn         []string
	}{
		{"removed", "", []string{"old=base", "new=none"}},
		{"the same", "base", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			kdb := newTestKeyDB(t)
			twoPolicies(t)
			zd := readySignedApexZone(t, algZone, dns.ED25519)
			zd.Options = map[ZoneOption]bool{OptOnlineSigning: true}
			zd.ZoneType = Primary
			zd.KeyDB = kdb
			if _, _, err := kdb.GenerateKeypair(algZone, "test", DnskeyStateActive, dns.TypeDNSKEY, dns.ED25519, "KSK", nil); err != nil {
				t.Fatalf("KSK: %v", err)
			}
			genZSK(t, kdb, DnskeyStateActive, dns.ED25519)
			conf := &Config{}
			if err := syncZoneDnssecPolicyFromConfig(context.Background(), zd, kdb, conf, "base"); err != nil {
				t.Fatalf("first sync: %v", err)
			}
			pol := zd.DnssecPolicy

			logs := captureSubsystemLogs(t, map[string]slog.Level{"engine": slog.LevelInfo})
			if err := syncZoneDnssecPolicyFromConfig(context.Background(), zd, kdb, conf, tc.config); err != nil {
				t.Fatalf("reload sync: %v", err)
			}
			if zd.DnssecPolicyName != "base" || zd.DnssecPolicy == nil {
				t.Fatalf("binding after the reload: %q %v", zd.DnssecPolicyName, zd.DnssecPolicy)
			}
			if tc.config == "" && zd.DnssecPolicy != pol {
				t.Fatal("the reload rebound a zone whose configuration names no policy")
			}
			want := 0
			if tc.warn != nil {
				want = 1
			}
			wantLogged(t, logs.String(), notApplied, want, tc.warn...)
		})
	}
}

// The engine leaves a zone that signs to the policy sync, which rebinds it to
// the policy its configuration now names. This is the fast path only: the
// re-check under the locks, for a zone that starts signing between the two
// looks, has no test, since reaching it would need a hook.
func TestAReloadLeavesAZoneThatSignsToTheSync(t *testing.T) {
	kdb, _ := roleSetup(t)
	twoPolicies(t)
	z := startRoleZone(t, kdb, startRelayUpstream(t, 40), nil, nil)
	if err := z.zd.StartSigning(context.Background(), 0); err != nil {
		t.Fatalf("StartSigning: %v", err)
	}
	logs := captureSubsystemLogs(t, map[string]slog.Level{"engine": slog.LevelInfo})
	z.policy = "other"
	z.reloaded(t)
	z.zd.mu.Lock()
	name, bound := z.zd.DnssecPolicyName, z.zd.DnssecPolicy != nil
	z.zd.mu.Unlock()
	if name != "other" || !bound {
		t.Fatalf("after the reload: name %q bound %v, want other, bound", name, bound)
	}
	wantLogged(t, logs.String(), policyRecorded, 0)
	wantLogged(t, logs.String(), notApplied, 0)
}

// A reload that reaches a zone whose first load is pending records the name
// too: a tdns-mp signer whose upstream has not served the zone yet when the
// policy comes. The first load, once the upstream is up, keeps it.
func TestAReloadRecordsThePolicyOfAZoneWhoseFirstLoadIsPending(t *testing.T) {
	kdb, _ := roleSetup(t)
	up := startRelayUpstream(t, 40)
	z := startRelayEngine(t, kdb, &relayUpstream{addr: "127.0.0.1:9"}, &relayedZone{}, nil) // nothing answers
	failedLoad := func() {
		t.Helper()
		zr := z.configRefresher()
		zr.Wait, zr.Response = true, make(chan RefresherResponse, 1)
		z.conf.Internal.RefreshZoneCh <- zr
		select {
		case resp := <-zr.Response:
			if !resp.Error {
				t.Fatal("the first load did not fail")
			}
		case <-time.After(10 * time.Second):
			t.Fatal("the refresh was not answered")
		}
	}
	failedLoad() // the configuration names no policy
	logs := captureSubsystemLogs(t, map[string]slog.Level{"engine": slog.LevelInfo})
	z.policy = "base"
	failedLoad() // the reload

	z.zd.mu.Lock()
	z.zd.PrimariesConf, z.zd.Upstreams = []PeerConf{{Addr: up.addr}}, []PeerConf{{Addr: up.addr}}
	z.zd.mu.Unlock()
	z.up = up
	z.conf.Internal.RefreshZoneCh <- ZoneRefresher{Name: ovZone, ZoneStore: MapZone} // its NOTIFY
	z.waitLoaded(t)

	wantLogged(t, logs.String(), policyRecorded, 1, "old=none", "new=base")
	if err := z.zd.StartSigning(context.Background(), 0); err != nil || z.zd.DnssecPolicyName != "base" {
		t.Fatalf("StartSigning after the first load: %v, policy %q", err, z.zd.DnssecPolicyName)
	}
}
