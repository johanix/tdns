/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 *
 * Regression test for #1365: a zone reload queued its refreshers before it
 * published the DNSSEC policies it had just read.
 *
 * The refresh engine drains the queue while the reload is still filling it,
 * and resolves each zone's policy from the published snapshot. The zones it
 * got to before the publish were bound under the old policies: an edit was
 * missed, a move to a new policy was not made, and a new zone that named a new
 * policy was quarantined. Only a second reload put them right.
 */

package tdns

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// reload1365Zones is more zones than the refresh channel holds (one) plus the
// one the engine is working on. ParseZones can then not return before the
// engine is done with the first two, so a publish after ParseZones is too late
// for those two in every run, not only in some.
var reload1365Zones = []string{
	"one.reload1365.example.", "two.reload1365.example.",
	"three.reload1365.example.", "four.reload1365.example.",
}

// reload1365Config is a config file with the policies given as name to
// signature validity, and every zone under zonePolicy, or no zones if that is
// "". tail is appended to the zones: block.
func reload1365Config(dir string, policies map[string]string, zonePolicy, tail string) string {
	var b strings.Builder
	b.WriteString("dnssec:\n  policies:\n")
	for name, validity := range policies {
		fmt.Fprintf(&b, "    %s:\n      mode: ksk-zsk\n      algorithm: ED25519\n      sigvalidity:\n        default: %s\n", name, validity)
	}
	b.WriteString("zones:\n")
	if zonePolicy != "" {
		for _, z := range reload1365Zones {
			fmt.Fprintf(&b, "  - name: %s\n    type: primary\n    store: map\n    zonefile: %s\n    options: [ online-signing ]\n    dnssecpolicy: %s\n",
				z, filepath.Join(dir, z), zonePolicy)
		}
	}
	return b.String() + tail
}

// TestReloadPublishesThePoliciesBeforeItQueuesTheZones runs the real
// ReloadZoneConfig against a running refresh engine. One reload is enough:
// every zone it queued is bound to the policy the config file names, as the
// file defines it.
func TestReloadPublishesThePoliciesBeforeItQueuesTheZones(t *testing.T) {
	const oldValidity, newValidity = "336h", "240h"
	onlyOld := map[string]string{"old": oldValidity}
	added := map[string]string{"old": oldValidity, "new": newValidity}

	for _, tc := range []struct {
		name       string
		zonesUnder string // the policy the zones have before the reload, "" for no zones
		policies   map[string]string
		wantPolicy string
		tail       string // more of the zones: block
		wantErr    bool
	}{
		{name: "an edited policy", zonesUnder: "old",
			policies: map[string]string{"old": newValidity}, wantPolicy: "old"},
		{name: "zones moved to a new policy", zonesUnder: "old", policies: added, wantPolicy: "new"},
		{name: "new zones under a new policy", policies: added, wantPolicy: "new"},
		// ParseZones gives up at the last zone, with the others queued already.
		{name: "a reload that fails after queueing the zones", policies: added, wantPolicy: "new",
			tail:    "  - name: bad.reload1365.example.\n    type: primary\n    store: map\n    zonefile: /nonexistent\n    transfer-src: [ not-an-address ]\n",
			wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			authApp(t)

			// What a reload replaces for the whole process; left as found.
			prevLive, prevSync := liveConfig.Load(), delegationSyncConf.Load()
			prevTemplates, prevNames := Templates, signalConfiguredZones.Load()
			t.Cleanup(func() {
				liveConfig.Store(prevLive)
				delegationSyncConf.Store(prevSync)
				Templates = prevTemplates
				signalConfiguredZones.Store(prevNames)
			})

			dir := t.TempDir()
			for _, z := range reload1365Zones {
				data := "$ORIGIN " + z + "\n@ 3600 IN SOA ns hostmaster 1 3600 600 86400 300\n@ 3600 IN NS ns\nns 3600 IN A 192.0.2.1\n"
				if err := os.WriteFile(filepath.Join(dir, z), []byte(data), 0o600); err != nil {
					t.Fatal(err)
				}
			}

			conf := &Config{}
			conf.Internal.CfgFile = filepath.Join(dir, "tdns-auth.yaml")
			conf.Internal.KeyDB = Conf.Internal.KeyDB
			conf.Internal.RefreshZoneCh = make(chan ZoneRefresher, 1)
			conf.Internal.BumpZoneCh = make(chan BumperData, 1)

			// Registered by the reload, removed here. Before the engine starts,
			// so that it runs after the engine has stopped.
			t.Cleanup(func() {
				for _, z := range append([]string{"bad.reload1365.example."}, reload1365Zones...) {
					if zd, ok := Zones.Get(z); ok {
						zd.stopPublisher()
					}
					Zones.Remove(z)
				}
			})

			// reload writes the config file, reloads, and waits until the
			// engine is done with every zone the reload queued.
			reload := func(cfg string) error {
				t.Helper()
				if err := os.WriteFile(conf.Internal.CfgFile, []byte(cfg), 0o600); err != nil {
					t.Fatal(err)
				}
				ctx, cancel := context.WithTimeout(context.Background(), deadlockBound)
				defer cancel()
				_, rerr := conf.ReloadZoneConfig(ctx)
				barrier := make(chan RefresherResponse, 1)
				select {
				case conf.Internal.RefreshZoneCh <- ZoneRefresher{Name: "barrier.reload1365.example.", Response: barrier}:
				case <-ctx.Done():
				}
				select {
				case <-barrier:
				case <-ctx.Done():
					t.Fatal("the refresh engine did not get through the zones the reload queued")
				}
				return rerr
			}
			// check that every zone is bound to policy, with that validity.
			check := func(when, policy, validity string) {
				t.Helper()
				want, err := time.ParseDuration(validity)
				if err != nil {
					t.Fatal(err)
				}
				for _, z := range reload1365Zones {
					zd, ok := Zones.Get(z)
					if !ok {
						t.Fatalf("%s: zone %s is not held", when, z)
					}
					zd.mu.Lock()
					name, pol, errMsg := zd.DnssecPolicyName, zd.DnssecPolicy, zd.ErrorMsg
					zd.mu.Unlock()
					if name != policy || pol == nil || pol.SigValidity.Default != uint32(want.Seconds()) {
						t.Errorf("%s: zone %s: bound to policy %q (%+v), want %q with signature validity %s",
							when, z, name, pol, policy, validity)
					}
					if zd.HasError(DnssecError) || zd.HasError(DnssecPolicyWarning) {
						t.Errorf("%s: zone %s: has a DNSSEC error: %s", when, z, errMsg)
					}
				}
			}

			// The running config: its policy is published before the engine
			// starts, as at a daemon's start.
			start := reload1365Config(dir, onlyOld, tc.zonesUnder, "")
			if err := os.WriteFile(conf.Internal.CfgFile, []byte(start), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := conf.reloadDnssecFromFile(); err != nil {
				t.Fatal(err)
			}
			conf.publishRuntimeConfig()
			runRefreshEngine(t, conf)
			if tc.zonesUnder != "" {
				if err := reload(start); err != nil {
					t.Fatalf("loading the zones: %v", err)
				}
				check("before the reload", tc.zonesUnder, oldValidity)
			}

			if err := reload(reload1365Config(dir, tc.policies, tc.wantPolicy, tc.tail)); (err != nil) != tc.wantErr {
				t.Fatalf("the reload returned %v, want an error: %v", err, tc.wantErr)
			}
			check("after the reload", tc.wantPolicy, newValidity)
		})
	}
}
