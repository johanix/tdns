/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 *
 * The config generators (`tdns-cli <role> config mwe`) must write the current
 * childsync:/parentsync: schema.
 */
package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/johanix/tdns/v2"
)

// A generated config is where an operator starts. One written with the retired
// delegationsync: block loads with deprecation warnings, and adding a top-level
// parentsync: or childsync: to it gives a config the daemon refuses, because
// both spellings of one side are set.
func TestMweConfigsUseCurrentDelegationSyncSchema(t *testing.T) {
	dir := t.TempDir()
	ports := MwePorts{API: 8990, DNS: 5354}
	cases := []struct {
		role  string
		body  string
		check func(t *testing.T, cfg *tdns.Config)
	}{
		{
			role: "auth",
			body: newMweTemplate("auth", "", filepath.Join(dir, "tdns-auth.yaml"), ports).render(mweConfigTemplate),
			check: func(t *testing.T, cfg *tdns.Config) {
				if len(cfg.ChildSync.Schemes) == 0 {
					t.Error("childsync.schemes decoded empty")
				}
				if _, ok := cfg.ChildSync.Policies["default"]; !ok {
					t.Error("childsync.policies has no default policy")
				}
			},
		},
		{
			role: "agent",
			body: newMweTemplate("agent", "", filepath.Join(dir, "tdns-agent.yaml"), ports).render(agentMweConfigTemplate),
			check: func(t *testing.T, cfg *tdns.Config) {
				if len(cfg.ParentSync.Schemes) == 0 {
					t.Error("parentsync.schemes decoded empty")
				}
				if len(cfg.ParentSync.Update.Bootstrap.Methods) == 0 {
					t.Error("parentsync.update.bootstrap.methods decoded empty")
				}
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.role, func(t *testing.T) {
			path := filepath.Join(dir, "tdns-"+tc.role+".yaml")
			if err := os.WriteFile(path, []byte(tc.body), 0644); err != nil {
				t.Fatal(err)
			}
			// The same load and decode `config check` runs on this file.
			v, err := loadConfigViper(path, nil)
			if err != nil {
				t.Fatalf("load: %v", err)
			}
			if v.IsSet("delegationsync") {
				t.Fatalf("the %s config writes the deprecated delegationsync: block", tc.role)
			}
			var cfg tdns.Config
			if err := v.Unmarshal(&cfg); err != nil {
				t.Fatalf("unmarshal: %v", err)
			}
			tc.check(t, &cfg)
		})
	}
}

// MweFilesFor names every supporting file after the config's stem, also
// for the per-entry mwe's .mwe file next to an existing config.
func TestMweFilesFor(t *testing.T) {
	for _, path := range []string{"/etc/tdns/tdns-auth-test.yaml", "/etc/tdns/tdns-auth-test.yaml.mwe"} {
		got := MweFilesFor(path)
		want := MweFiles{Stem: "tdns-auth-test", Dir: "/etc/tdns",
			CertFile: "/etc/tdns/certs/tdns-auth-test.crt", KeyFile: "/etc/tdns/certs/tdns-auth-test.key",
			ZonesDir: "/etc/tdns/zones/tdns-auth-test", DBFile: "/etc/tdns/tdns-auth-test.db", LogFile: "/etc/tdns/tdns-auth-test.log"}
		if got != want {
			t.Errorf("MweFilesFor(%s) = %+v", path, got)
		}
	}
}

// A relative --dir is made absolute before the daemon config names its
// files with it: the daemon starts from another directory.
func TestMweRelativeDirIsAbsolute(t *testing.T) {
	base := t.TempDir()
	t.Chdir(base)
	runConfigMwe("auth", "lab")
	abs := filepath.Join(base, "lab")
	data, err := os.ReadFile(filepath.Join(abs, "tdns-auth.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	f := MweFilesFor(filepath.Join(abs, "tdns-auth.yaml"))
	for _, p := range []string{f.CertFile, f.KeyFile, f.DBFile} {
		if !strings.Contains(string(data), p) {
			t.Errorf("the config does not name %s:\n%s", p, data)
		}
	}
	for _, tc := range []struct{ role, dir, want string }{
		{"imr", "lab", filepath.Join(abs, "tdns-imr.yaml")},
		{"imr", abs, filepath.Join(abs, "tdns-imr.yaml")},
	} {
		if got, err := imrMwePath(tc.role, tc.dir, true); err != nil || got != tc.want {
			t.Errorf("imrMwePath(%s, %s) = %s, %v; want %s", tc.role, tc.dir, got, err, tc.want)
		}
	}
}
