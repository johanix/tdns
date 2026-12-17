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
			body: newMweTemplate("auth", "", filepath.Join(dir, "tdns-auth.yaml"), "/usr/local/libexec/tdns-auth", ports).render(mweConfigTemplate),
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
			body: newMweTemplate("agent", "", filepath.Join(dir, "tdns-agent.yaml"), "/usr/local/libexec/tdns-agent", ports).render(agentMweConfigTemplate),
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
	bin := filepath.Join(base, "bin", "tdns-auth")
	executable(t, bin, 0o755)
	runConfigMwe("auth", "lab", bin)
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
			if _, err := g.Generate(g.Role, "", path, bin, g.Ports); err != nil {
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

// The per-entry `<entry> config mwe` refuses as config mwe --role does,
// before anything is written: no --command, or one that is not an
// absolute path to an executable file. The refusal gives the same run
// with --command, --dir kept when it was given.
func TestEntryMweRefusesWithoutAUsableCommand(t *testing.T) {
	dir := t.TempDir()
	plain := filepath.Join(dir, "tdns-auth")
	writeFile(t, plain, "#!/bin/sh\n")
	good := filepath.Join(dir, "bin", "tdns-auth")
	executable(t, good, 0o755)
	for _, tc := range []struct{ command, want string }{
		{"", "--command is required: the path of the binary that runs the auth daemon"},
		{"bin/tdns-auth", "--command bin/tdns-auth is not an absolute path: give the path of the binary that runs the auth daemon"},
		{plain, "--command " + plain + " is not an executable file: give the path of the binary that runs the auth daemon"},
		{good, ""},
	} {
		if got := mweBinaryProblem("auth", tc.command); got != tc.want {
			t.Errorf("--command %q: %q, want %q", tc.command, got, tc.want)
		}
	}
	got := mweBinaryRefusal("", mweBinaryProblem("auth", ""), mweEntryRetry("auth2", "/srv/lab", true))
	want := "--command is required: the path of the binary that runs the auth\ndaemon. Nothing was written. Run it with --command:\n" +
		"   tdns-cli auth2 config mwe --dir /srv/lab \\\n      --command <path to the binary>"
	if got != want {
		t.Errorf("refusal:\n%s\nwant:\n%s", got, want)
	}
	checkWidth(t, "Error: "+got)
	got = mweBinaryRefusal(plain, mweBinaryProblem("auth", plain), mweEntryRetry("auth", "/etc/tdns", false))
	if !strings.Contains(strings.ReplaceAll(got, "\n", " "), "Nothing was written. Run it again with the right --command:") {
		t.Errorf("refusal of a --command given:\n%s", got)
	}
	if got := mweEntryRetry("imr", "/etc/tdns", false); got != "tdns-cli imr config mwe" {
		t.Errorf("retry without --dir: %q", got)
	}
}
