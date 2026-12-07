/*
 * Copyright (c) Johan Stenstam, johani@johani.org
 */

package tdns

import (
	"context"
	"os"
	"path/filepath"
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
