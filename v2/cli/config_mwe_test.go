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
			body: newMweTemplate("auth", filepath.Join(dir, "tdns-auth.yaml"), "/usr/local/libexec/tdns-auth", ports).render(mweConfigTemplate),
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
			body: newMweTemplate("agent", filepath.Join(dir, "tdns-agent.yaml"), "/usr/local/libexec/tdns-agent", ports).render(agentMweConfigTemplate),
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

// Every generator writes --command as the config's service.binary, the
// program that runs it (Johan, 2026-12-17), quoted when YAML needs it:
// config add reads it back as the same path, and makes it the entry's
// command:. imr's config holds it alone in its service: block, and stays
// a tdns-imr config.
func TestMweGeneratorsWriteServiceBinary(t *testing.T) {
	saved := tdns.DefaultApiSocketDir
	t.Cleanup(func() { tdns.DefaultApiSocketDir = saved })
	tdns.DefaultApiSocketDir = ""
	for _, g := range []MweGenerator{AuthMweGenerator(), AgentMweGenerator(), ImrMweGenerator()} {
		for _, bin := range []string{"/usr/local/libexec/tdns-" + g.Role, "/opt/my tdns/#1: tdns-" + g.Role} {
			dir := t.TempDir()
			path := filepath.Join(dir, "tdns-"+g.Role+".yaml")
			if _, err := g.Generate(g.Role, path, bin, g.Ports); err != nil {
				t.Fatalf("%s: %v", g.Role, err)
			}
			v, err := tdns.ReadDaemonConfigView(path, false)
			if err != nil {
				t.Fatalf("%s: %v", g.Role, err)
			}
			if got := v.Service.Binary; got != bin {
				t.Errorf("%s: service.binary %q, want %q", g.Role, got, bin)
			}
			info, err := ReadDaemonApi(path, "")
			if err != nil || info.Role != g.Role || info.ServiceBinary != bin {
				t.Errorf("%s: read back as %+v, %v; want role %s, service.binary %q", g.Role, info, err, g.Role, bin)
			}
			if g.Role == "imr" && v.Service.Name != "" {
				t.Errorf("imr: service.name %q, want none", v.Service.Name)
			}
		}
	}
}
