/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 *
 * Tests for the agent-specific config checks and the role plumbing shared by
 * the auth/agent `config check`.
 */
package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/johanix/tdns/v2"
	"github.com/spf13/viper"
)

// levelsFor returns the levels recorded under group for the given check name.
func levelsFor(rep *ccReport, group, check string) []ccLevel {
	var out []ccLevel
	for _, r := range rep.byGroup[group] {
		if r.check == check {
			out = append(out, r.level)
		}
	}
	return out
}

func hasLevel(rep *ccReport, group, check string, want ccLevel) bool {
	for _, l := range levelsFor(rep, group, check) {
		if l == want {
			return true
		}
	}
	return false
}

func TestRolePlumbing(t *testing.T) {
	tests := []struct {
		role        string
		wantCfg     string
		wantType    tdns.AppType
		wantHasPath bool
	}{
		{"auth", tdns.DefaultAuthCfgFile, tdns.AppTypeAuth, true},
		{"agent", tdns.DefaultAgentCfgFile, tdns.AppTypeAgent, false},
		{"imr", tdns.DefaultImrCfgFile, tdns.AppTypeImr, false},
		// tdns-scanner (built in tdns-apps): its config is checked as a
		// scanner's, not as a tdns-auth's, and it serves no /config/paths.
		{"scanner", tdns.DefaultScannerCfgFile, tdns.AppTypeScanner, false},
	}
	for _, tc := range tests {
		t.Run(tc.role, func(t *testing.T) {
			if got := cfgFileForRole(t, tc.role); got != tc.wantCfg {
				t.Errorf("defaultCfgFileForRole(%q) = %q, want %q", tc.role, got, tc.wantCfg)
			}
			if got := appTypeForRole(tc.role); got != tc.wantType {
				t.Errorf("appTypeForRole(%q) = %v, want %v", tc.role, got, tc.wantType)
			}
			if got := roleHasConfigPaths(tc.role); got != tc.wantHasPath {
				t.Errorf("roleHasConfigPaths(%q) = %v, want %v", tc.role, got, tc.wantHasPath)
			}
		})
	}
}

// A standalone tdns-agent cannot parse multi-provider:, so its presence must be
// reported rather than silently ignored.
func TestCheckAgentInertConfig_MultiProvider(t *testing.T) {
	t.Run("present", func(t *testing.T) {
		v := viper.New()
		v.Set("multi-provider", map[string]interface{}{"role": "agent"})
		rep := newCCReport()
		checkAgentInertConfig(&tdns.Config{}, v, rep)
		if !hasLevel(rep, "Agent-specific", "multi-provider", ccWARN) {
			t.Fatalf("expected a WARN for an inert multi-provider block, got %+v", rep.byGroup["Agent-specific"])
		}
	})

	t.Run("absent", func(t *testing.T) {
		rep := newCCReport()
		checkAgentInertConfig(&tdns.Config{}, viper.New(), rep)
		if len(levelsFor(rep, "Agent-specific", "multi-provider")) != 0 {
			t.Fatalf("expected no multi-provider finding, got %+v", rep.byGroup["Agent-specific"])
		}
	})
}

// The agent parses dnssec: but never signs; that is INFO, not a warning.
func TestCheckAgentInertConfig_DnssecIsInfo(t *testing.T) {
	cfg := &tdns.Config{}
	cfg.Dnssec.Policies = map[string]tdns.DnssecPolicyConf{"default": {}}
	rep := newCCReport()
	checkAgentInertConfig(cfg, viper.New(), rep)
	if !hasLevel(rep, "Agent-specific", "dnssec", ccINFO) {
		t.Fatalf("expected INFO for dnssec policies on agent, got %+v", rep.byGroup["Agent-specific"])
	}
	if fails, warns := rep.counts(); fails != 0 || warns != 0 {
		t.Fatalf("dnssec policies on an agent must not FAIL or WARN, got %d/%d", fails, warns)
	}
}

func TestCheckAgentZoneOptions(t *testing.T) {
	tests := []struct {
		name       string
		zone       tdns.ZoneConf
		schemes    []string
		wantLevel  ccLevel
		wantNoFind bool
	}{
		// New canonical names.
		{
			name:       "proxy on secondary is fine",
			zone:       tdns.ZoneConf{Name: "ok.example.", Type: "secondary", OptionsStrs: []string{"parentsync-proxy"}},
			schemes:    []string{"notify", "update"},
			wantNoFind: true,
		},
		{
			name:      "proxy on primary is quarantined",
			zone:      tdns.ZoneConf{Name: "bad.example.", Type: "primary", OptionsStrs: []string{"parentsync-proxy"}},
			schemes:   []string{"notify", "update"},
			wantLevel: ccFAIL,
		},
		{
			name:      "proxy without child schemes forwards nothing",
			zone:      tdns.ZoneConf{Name: "noschemes-proxy.example.", Type: "secondary", OptionsStrs: []string{"parentsync-proxy"}},
			schemes:   nil,
			wantLevel: ccFAIL,
		},
		{
			// On the agent the parentsync setup block only runs when
			// the zone also carries multi-provider; without it the option is
			// silently inert, which is a warning rather than a failure.
			name:      "child without multi-provider is inert",
			zone:      tdns.ZoneConf{Name: "inert.example.", Type: "secondary", OptionsStrs: []string{"parentsync"}},
			schemes:   []string{"notify"},
			wantLevel: ccWARN,
		},
		{
			name:      "child with multi-provider but no schemes is quarantined",
			zone:      tdns.ZoneConf{Name: "noschemes.example.", Type: "secondary", OptionsStrs: []string{"parentsync", "multi-provider"}},
			schemes:   nil,
			wantLevel: ccFAIL,
		},
		{
			name:       "child with multi-provider and schemes is fine",
			zone:       tdns.ZoneConf{Name: "good.example.", Type: "secondary", OptionsStrs: []string{"parentsync", "multi-provider"}},
			schemes:    []string{"notify", "update"},
			wantNoFind: true,
		},
		// Deprecated alias coverage — old spellings must still trigger the same findings.
		{
			name:       "deprecated alias proxy on secondary is fine",
			zone:       tdns.ZoneConf{Name: "ok-alias.example.", Type: "secondary", OptionsStrs: []string{"delegation-sync-proxy"}},
			schemes:    []string{"notify", "update"},
			wantNoFind: true,
		},
		{
			name:      "deprecated alias proxy on primary is quarantined",
			zone:      tdns.ZoneConf{Name: "bad-alias.example.", Type: "primary", OptionsStrs: []string{"delegation-sync-proxy"}},
			schemes:   []string{"notify", "update"},
			wantLevel: ccFAIL,
		},
		{
			name:      "deprecated alias child without multi-provider is inert",
			zone:      tdns.ZoneConf{Name: "inert-alias.example.", Type: "secondary", OptionsStrs: []string{"delegation-sync-child"}},
			schemes:   []string{"notify"},
			wantLevel: ccWARN,
		},
		{
			name:       "unrelated options are ignored",
			zone:       tdns.ZoneConf{Name: "plain.example.", Type: "secondary", OptionsStrs: []string{"fold-case"}},
			wantNoFind: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &tdns.Config{Zones: []tdns.ZoneConf{tc.zone}}
			cfg.ParentSync.Schemes = tc.schemes
			rep := newCCReport()
			checkAgentZoneOptions(cfg, rep)

			got := levelsFor(rep, "Agent-specific", tc.zone.Name)
			if tc.wantNoFind {
				if len(got) != 0 {
					t.Fatalf("expected no finding, got %+v", rep.byGroup["Agent-specific"])
				}
				return
			}
			if len(got) != 1 || got[0] != tc.wantLevel {
				t.Fatalf("expected one %v, got %v (%+v)", tc.wantLevel.label(), got, rep.byGroup["Agent-specific"])
			}
		})
	}
}

// A zone with no name must not produce a phantom finding.
func TestCheckAgentZoneOptions_SkipsUnnamedZone(t *testing.T) {
	cfg := &tdns.Config{Zones: []tdns.ZoneConf{{Type: "primary", OptionsStrs: []string{"parentsync-proxy"}}}}
	rep := newCCReport()
	checkAgentZoneOptions(cfg, rep)
	if fails, warns := rep.counts(); fails != 0 || warns != 0 {
		t.Fatalf("unnamed zone should be skipped, got %d FAIL / %d WARN", fails, warns)
	}
}

// SetupLogging reads the main config file before include: is resolved, so a
// log: block reachable only through an include is a startup failure even though
// the merged view looks complete.
func TestCheckLogSection(t *testing.T) {
	write := func(t *testing.T, dir, name, content string) string {
		t.Helper()
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}

	t.Run("log in main file passes", func(t *testing.T) {
		dir := t.TempDir()
		main := write(t, dir, "tdns-agent.yaml", "log:\n   file: /tmp/x.log\n")
		v := viper.New()
		v.SetConfigFile(main)
		if err := v.ReadInConfig(); err != nil {
			t.Fatal(err)
		}
		rep := newCCReport()
		checkLogSection(v, main, rep)
		if fails, _ := rep.counts(); fails != 0 {
			t.Fatalf("top-level log: must not FAIL, got %+v", rep.byGroup["Config file"])
		}
	})

	t.Run("log only in include fails", func(t *testing.T) {
		dir := t.TempDir()
		write(t, dir, "logging.yaml", "log:\n   file: /tmp/x.log\n")
		main := write(t, dir, "tdns-agent.yaml", "include:\n  - logging.yaml\nservice:\n   name: TDNS-AGENT\n")

		// Merged view (what loadConfigViper produces) does see log.file.
		v := viper.New()
		v.SetConfigFile(main)
		if err := v.ReadInConfig(); err != nil {
			t.Fatal(err)
		}
		v.SetConfigFile(filepath.Join(dir, "logging.yaml"))
		if err := v.MergeInConfig(); err != nil {
			t.Fatal(err)
		}
		if v.GetString("log.file") == "" {
			t.Fatal("test setup: merged view should see log.file")
		}

		rep := newCCReport()
		checkLogSection(v, main, rep)
		if !hasLevel(rep, "Config file", "log", ccFAIL) {
			t.Fatalf("expected FAIL for include-only log:, got %+v", rep.byGroup["Config file"])
		}
	})

	t.Run("no log anywhere is left to the required-field check", func(t *testing.T) {
		dir := t.TempDir()
		main := write(t, dir, "tdns-agent.yaml", "service:\n   name: TDNS-AGENT\n")
		v := viper.New()
		v.SetConfigFile(main)
		if err := v.ReadInConfig(); err != nil {
			t.Fatal(err)
		}
		rep := newCCReport()
		checkLogSection(v, main, rep)
		if fails, warns := rep.counts(); fails != 0 || warns != 0 {
			t.Fatalf("missing log: is the required-field check's job, got %d/%d", fails, warns)
		}
	})
}

// config check must predict every quarantine parseZoneOptions will impose --
// that is the whole point of it. parentsync + parentsync-proxy is one, and it
// is checked role-independently (checkZones), because parseZoneOptions runs
// for tdns-auth too (#493).
func TestCheckZonesFlagsParentSyncPlusProxy(t *testing.T) {
	for _, tc := range []struct {
		name string
		opts []string
		want bool
	}{
		{"both canonical", []string{"parentsync", "parentsync-proxy"}, true},
		{"both deprecated", []string{"delegation-sync-child", "delegation-sync-proxy"}, true},
		{"mixed spellings", []string{"delegation-sync-child", "parentsync-proxy"}, true},
		{"parentsync alone", []string{"parentsync"}, false},
		{"proxy alone", []string{"parentsync-proxy"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &tdns.Config{}
			cfg.Zones = []tdns.ZoneConf{{
				Name: "child.example.", Type: "secondary", OptionsStrs: tc.opts,
			}}
			rep := newCCReport()
			checkZones(cfg, rep, false, "auth")

			var got bool
			for _, f := range rep.byGroup["Zones"] {
				if f.level == ccFAIL && strings.Contains(f.msg, "mutually exclusive") {
					got = true
				}
			}
			if got != tc.want {
				t.Errorf("mutual-exclusion finding = %v, want %v (options %v)", got, tc.want, tc.opts)
			}
		})
	}
}

// A role with no daemon record has no default config: an error naming the
// role and the tool, never another daemon's config (tdns-auth.yaml once).
func TestRoleWithoutDaemonRecordHasNoDefaultConfig(t *testing.T) {
	withToolName(t, "other-cli")
	got, err := defaultCfgFileForRole("nosuchrole")
	if err == nil || !strings.Contains(err.Error(), `"nosuchrole"`) || !strings.Contains(err.Error(), "other-cli") {
		t.Fatalf("defaultCfgFileForRole(nosuchrole) = %q, %v; want an error naming the role and the tool", got, err)
	}
	if got != "" {
		t.Errorf("defaultCfgFileForRole(nosuchrole) = %q, want none", got)
	}
}
