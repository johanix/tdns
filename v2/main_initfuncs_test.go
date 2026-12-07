/*
 * Copyright (c) Johan Stenstam, johani@johani.org
 */

package tdns

import (
	"context"
	"log"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	flag "github.com/spf13/pflag"
)

// TestMainInitFlagStep checks MainInit's flag step. A Cobra app (the CLI,
// whose auth report and KSK rollover commands call MainInit from inside a
// command, and imr) has parsed argv already: MainInit must register nothing
// on the global flag set, parse nothing, and read the config file it is
// given. Parsing the CLI's argv there stopped "auth report -z ..." at its
// first flag. A plain-flag daemon still takes --config from argv.
//
// The config files do not exist, so MainInit stops at SetupLogging, which
// fails on reading the file it chose, before it changes any other state.
func TestMainInitFlagStep(t *testing.T) {
	savedSet, savedArgs := flag.CommandLine, os.Args
	savedApp, savedDebug, savedVerbose := Globals.App, Globals.Debug, Globals.Verbose
	t.Cleanup(func() {
		flag.CommandLine, os.Args = savedSet, savedArgs
		Globals.App, Globals.Debug, Globals.Verbose = savedApp, savedDebug, savedVerbose
	})

	dir := t.TempDir()
	given := filepath.Join(dir, "given.yaml")
	fromArgv := filepath.Join(dir, "from-argv.yaml")
	cases := []struct {
		name      string
		appType   AppType
		args      []string
		wantParse bool
		wantCfg   string
	}{
		{"cli auth report", AppTypeCli,
			[]string{"tdns-cli", "auth", "report", "-z", "example.com", "-S", "alice",
				"-D", "text", "--target", "127.0.0.1", "--port", "5399"},
			false, given},
		{"cli ksk ds-push", AppTypeCli,
			[]string{"tdns-cli", "auth", "keystore", "dnssec", "ds-push", "-z", "example.com", "--dry-run"},
			false, given},
		{"imr", AppTypeImr, []string{"tdns-imr", "--cli"}, false, given},
		{"auth daemon", AppTypeAuth, []string{"tdns-auth", "--config", fromArgv}, true, fromArgv},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// A set of its own, which returns a bad flag as an error
			// rather than exiting the test binary.
			flag.CommandLine = flag.NewFlagSet(tc.args[0], flag.ContinueOnError)
			os.Args = tc.args
			Globals.App.Name, Globals.App.Type = tc.args[0], tc.appType

			var conf Config
			err := conf.MainInit(context.Background(), given)

			if got := flag.CommandLine.Parsed(); got != tc.wantParse {
				t.Errorf("global flag set parsed = %v, want %v", got, tc.wantParse)
			}
			if f := flag.CommandLine.Lookup("config"); (f != nil) != tc.wantParse {
				t.Errorf("--config registered on the global flag set = %v, want %v", f != nil, tc.wantParse)
			}
			if conf.Internal.CfgFile != tc.wantCfg {
				t.Errorf("config file = %q, want %q", conf.Internal.CfgFile, tc.wantCfg)
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantCfg) {
				t.Errorf("MainInit error = %v, want the read of %s to fail", err, tc.wantCfg)
			}
		})
	}
}

// TestValidateConfigCli checks the sections MainInit's config validation
// asks of the CLI config it is given: log: only. The daemon's sections
// (service:, db:, apiserver:, listeners:, authengine:) are not in a CLI
// config, and requiring them stopped auth report after the flag step. A
// daemon still needs them.
func TestValidateConfigCli(t *testing.T) {
	savedType := Globals.App.Type
	t.Cleanup(func() { Globals.App.Type = savedType })

	dir := t.TempDir()
	cfg := filepath.Join(dir, "tdns-cli.yaml")
	body := `apiservers:
   - name:     auth
     baseurl:  https://127.0.0.1:8989/api/v1
keys:
   tsig:
      - name:      alice.key.
        algorithm: hmac-sha256
        secret:    c2VjcmV0c2VjcmV0c2VjcmV0c2VjcmV0c2VjcmV0MTI=
log:
   file:     ` + filepath.Join(dir, "tdns-cli.log") + `
`
	if err := os.WriteFile(cfg, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}

	Globals.App.Type = AppTypeCli
	if err := ValidateConfig(nil, cfg); err != nil {
		t.Errorf("CLI config refused for the CLI: %v", err)
	}
	Globals.App.Type = AppTypeAuth
	if err := ValidateConfig(nil, cfg); err == nil || !strings.Contains(err.Error(), "missing required attributes") {
		t.Errorf("CLI config as a tdns-auth config: error = %v, want missing required attributes", err)
	}
}

// keepLogging puts back, when the test ends, what SetupLogging changes: the
// process's slog and log loggers and the level.
func keepLogging(t *testing.T) {
	t.Helper()
	def, out, flags := slog.Default(), log.Writer(), log.Flags()
	w, lvl := logWriter, defaultLevel.Level()
	t.Cleanup(func() {
		slog.SetDefault(def)
		log.SetOutput(out)
		log.SetFlags(flags)
		logWriter = w
		defaultLevel.Set(lvl)
	})
}

// cliConfigBody is a CLI config as the CLI roots read it: apiservers:,
// client:, keys: with the TSIG key auth report signs with, imrengine: and
// dnssec: for the IMR the CLI starts, log:, and, unless zones is empty,
// zones: as the CLI's schema has it, a list of names. A daemon's zones: is
// a list of zone configs.
func cliConfigBody(dir string, zones []string) string {
	body := `apiservers:
   - name:        auth
     role:        auth
     config-file: ` + filepath.Join(dir, "tdns-auth.yaml") + `
client:
   cert: ` + filepath.Join(dir, "client.crt") + `
   key:  ` + filepath.Join(dir, "client.key") + `
keys:
   tsig:
      - name:      alice.key.
        algorithm: hmac-sha256
        secret:    c2VjcmV0c2VjcmV0c2VjcmV0c2VjcmV0c2VjcmV0MTI=
imrengine:
   root-hints: ` + filepath.Join(dir, "root.hints") + `
dnssec:
   dnskey-query-transport: force_udp
log:
   file: ` + filepath.Join(dir, "tdns-cli.log") + `
`
	if len(zones) > 0 {
		body += "zones: [ " + strings.Join(zones, ", ") + " ]\n"
	}
	return body
}

// TestMainInitCliConfig runs MainInit as auth report and the KSK rollover
// commands run it: as the CLI, on a CLI config. The CLI's zones: is a list
// of names; decoded as a daemon's list of zone configs it refused the
// file, and the report stopped before it sent anything. For the CLI,
// MainInit decodes only the sections its CLI callers read (log:, keys:,
// imrengine:, dnssec:). The rest of the file is the CLI's own. Fails on
// 7c9cd60c for the config with zones:.
func TestMainInitCliConfig(t *testing.T) {
	keepLogging(t)
	savedApp, savedVerbose := Globals.App, Globals.Verbose
	prevLive := liveConfig.Load()
	t.Cleanup(func() {
		Globals.App, Globals.Verbose = savedApp, savedVerbose
		liveConfig.Store(prevLive)
	})

	for _, tc := range []struct {
		name  string
		zones []string
	}{
		{"zones as names", []string{"example.com.", "example.net."}},
		{"no zones", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			cfg := filepath.Join(dir, "tdns-cli.yaml")
			if err := os.WriteFile(cfg, []byte(cliConfigBody(dir, tc.zones)), 0o600); err != nil {
				t.Fatal(err)
			}
			Globals.App.Name, Globals.App.Type = "tdns-cli", AppTypeCli
			Globals.Verbose = false

			var conf Config
			if err := conf.MainInit(context.Background(), cfg); err != nil {
				t.Fatalf("MainInit on a CLI config: %v", err)
			}
			if len(conf.Keys.Tsig) != 1 || conf.Keys.Tsig[0].Name != "alice.key." {
				t.Errorf("keys.tsig = %+v, want the key alice.key.", conf.Keys.Tsig)
			}
			if want := filepath.Join(dir, "root.hints"); conf.Imr.RootHints != want {
				t.Errorf("imrengine.root-hints = %q, want %q", conf.Imr.RootHints, want)
			}
			if conf.Internal.DNSKEYTransport != DNSKEYTransportForceUDP {
				t.Errorf("dnssec.dnskey-query-transport = %q, want %q",
					conf.Internal.DNSKEYTransport, DNSKEYTransportForceUDP)
			}
			if len(conf.Zones) != 0 {
				t.Errorf("the CLI's zones: decoded as daemon zones: %+v", conf.Zones)
			}
			// config check's path: the same file, the same decode.
			if err := ValidateConfig(nil, cfg); err != nil {
				t.Errorf("ValidateConfig for the CLI: %v", err)
			}
		})
	}
}

// TestDecodeConfigDaemonUnchanged checks that a daemon still decodes the
// whole file: its zones: as zone configs, and a key it has no field for
// (here a CLI's apiservers:) reported as unused, as before. A list of
// names under zones: is still refused for a daemon.
func TestDecodeConfigDaemonUnchanged(t *testing.T) {
	savedType := Globals.App.Type
	t.Cleanup(func() { Globals.App.Type = savedType })

	dir := t.TempDir()
	daemonCfg := filepath.Join(dir, "tdns-auth.yaml")
	body := `apiservers:
   - name: auth
keys:
   tsig:
      - name:      alice.key.
        algorithm: hmac-sha256
        secret:    c2VjcmV0c2VjcmV0c2VjcmV0c2VjcmV0c2VjcmV0MTI=
log:
   file: ` + filepath.Join(dir, "tdns-auth.log") + `
zones:
   - name:  example.com.
     store: map
`
	if err := os.WriteFile(daemonCfg, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	namesCfg := filepath.Join(dir, "names.yaml")
	if err := os.WriteFile(namesCfg, []byte(cliConfigBody(dir, []string{"example.com."})), 0o600); err != nil {
		t.Fatal(err)
	}

	for _, at := range []AppType{AppTypeAuth, AppTypeAgent, AppTypeImr} {
		Globals.App.Type = at
		name := AppTypeToString[at]

		var conf Config
		md, _, _, err := decodeConfigFile(daemonCfg, &conf)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if len(conf.Zones) != 1 || conf.Zones[0].Name != "example.com." {
			t.Errorf("%s: zones = %+v, want the zone example.com.", name, conf.Zones)
		}
		if len(conf.Keys.Tsig) != 1 {
			t.Errorf("%s: keys.tsig = %+v, want one key", name, conf.Keys.Tsig)
		}
		if !slices.Contains(md.Unused, "apiservers") {
			t.Errorf("%s: unused keys = %v, want apiservers among them", name, md.Unused)
		}

		var names Config
		if _, _, _, err := decodeConfigFile(namesCfg, &names); err == nil {
			t.Errorf("%s: zones: as a list of names decoded for a daemon", name)
		}
	}
}
