/*
 * Copyright (c) Johan Stenstam, johani@johani.org
 */
package cli

import (
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	tdns "github.com/johanix/tdns/v2"
)

// withCliConfig makes a CLI config of its own the default, so that the
// printed commands carry no --config and what is read of it is the test's.
func withCliConfig(t *testing.T, body string) string {
	t.Helper()
	cfg := filepath.Join(t.TempDir(), "tdns-cli.yaml")
	writeFile(t, cfg, body)
	saved := DefaultCliConfigFile
	t.Cleanup(func() { DefaultCliConfigFile = saved })
	DefaultCliConfigFile = cfg
	return cfg
}

// pingServer is a daemon that answers ping over TLS, and its pin.
func pingServer(t *testing.T) (string, string) {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(tdns.PingResponse{Msg: "pong", Version: "v-test", BootTime: time.Now().Add(-time.Hour), Pings: 1, Pongs: 1})
	}))
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv.URL + "/api/v1", tdns.SPKISHA256(srv.Certificate())
}

// within72 fails the test for each line of out wider than 72 columns.
func within72(t *testing.T, what, out string) {
	t.Helper()
	for _, l := range strings.Split(out, "\n") {
		if len(l) > 72 {
			t.Errorf("%s: %d columns: %q", what, len(l), l)
		}
	}
}

// config list: the verdict on the CLI config first, then a line per entry
// with its verdict; under one that can be used its API and daemon config,
// under one that cannot the config check --name that says why. At most 72
// columns (Johan, 2026-12-16).
func TestConfigListLayout(t *testing.T) {
	withCleanRoleRegistry(t)
	cfg := withCliConfig(t, "")
	url, pin := pingServer(t)
	entries := []ApiDetails{
		{Name: "imr", Role: "imr", ConfigFile: "/etc/tdns/tdns-imr.yaml"},
		{Name: "up", BaseURL: url, Pins: []string{pin}},
		{Name: "tdns-reporter", BaseURL: "https://127.0.0.1:8992/api/v1"},
	}
	vs := entryVerdicts(toolTree(), cfg, entries)
	var sb strings.Builder
	printEntryList(&sb, cfg, vs)
	out := sb.String()
	want := "CLI config " + cfg + ": 3 entries, 1 failure.\n\n" +
		"NAME           KIND   VERDICT\n" +
		"imr            imr    ok\n" +
		"   local socket  /etc/tdns/tdns-imr.yaml\n" +
		"up             other  ok\n" +
		"   " + url + "\n" +
		"tdns-reporter  other  FAILURE, for details:\n" +
		"   " + ToolName + " config check --name tdns-reporter\n"
	if out != want {
		t.Errorf("config list:\n%s\nwant:\n%s", out, want)
	}
	within72(t, "config list", strings.ReplaceAll(out, cfg, "/etc/tdns/tdns-cli.yaml"))

	// With --check: the daemons are asked, and one that does not answer
	// fails too.
	entries = append(entries, ApiDetails{Name: "down", BaseURL: "https://127.0.0.1:1/api/v1", Pins: []string{pin}})
	vs = entryVerdicts(toolTree(), cfg, entries)
	askDaemons(cfg, vs, entries, testClientPair(t), 5*time.Second)
	sb.Reset()
	printEntryList(&sb, cfg, vs)
	if out := sb.String(); !strings.Contains(out, "up             other  ok\n") ||
		!strings.Contains(out, "down           other  FAILURE, for details:\n   "+ToolName+" config check --name down\n") {
		t.Errorf("config list --check:\n%s", out)
	}
}

// config check --name says, verdict first, what config list's verdict on
// the entry is and why, with the command that fixes a failure; one check,
// so the two agree on every entry.
func TestConfigCheckName(t *testing.T) {
	withCleanRoleRegistry(t)
	cfg := withCliConfig(t, "")
	url, pin := pingServer(t)
	entries := []ApiDetails{
		{Name: "up", BaseURL: url, Pins: []string{pin}},
		{Name: "down", BaseURL: "https://127.0.0.1:1/api/v1", Pins: []string{pin}},
		{Name: "tdns-kdc", BaseURL: "https://127.0.0.1:8990/api/v1"},
		{Name: "wrongpin", BaseURL: url, Pins: []string{pinOf("other")}},
	}
	cc := testClientPair(t)
	check := func(name string) (string, bool) {
		t.Helper()
		var sb strings.Builder
		failed, err := CheckCliEntry(&sb, toolTree(), cfg, entries, name, cc, 5*time.Second)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		within72(t, "config check --name "+name, sb.String())
		return sb.String(), failed
	}

	out, failed := check("up")
	if failed || !strings.HasPrefix(out, "up: ok (TLS") || !strings.Contains(out, "v-test.\n") ||
		!strings.Contains(out, "\nAPI:            "+url+"\n") ||
		!strings.Contains(out, "\nPins:           1, the daemon's certificate matches\n") {
		t.Errorf("up (failed %v):\n%s", failed, out)
	}

	out, failed = check("tdns-kdc")
	want := "tdns-kdc: FAILURE: no pin of its daemon's certificate, so the daemon\n" +
		"cannot be verified; it was not asked.\n\n" +
		"API:            https://127.0.0.1:8990/api/v1\n" +
		"Daemon config:  none named (no config-file:, and no role's default)\n" +
		"Pins:           0\n\n" +
		"As root on the daemon's host:\n" +
		"   " + ToolName + " config update tdns-kdc --cert \\\n" +
		"      --daemon-config /etc/tdns/tdns-kdc.yaml\n"
	if !failed || out != want {
		t.Errorf("tdns-kdc (failed %v):\n%s\nwant:\n%s", failed, out, want)
	}

	if out, failed = check("down"); !failed || !strings.HasPrefix(out, "down: FAILURE: connection refused; is the daemon running?\n") {
		t.Errorf("down (failed %v):\n%s", failed, out)
	}
	if out, failed = check("wrongpin"); !failed || !strings.Contains(unwrapCommands(out), "As root on the daemon's host:\n   "+ToolName+" config update wrongpin --repin") {
		t.Errorf("wrongpin (failed %v):\n%s", failed, out)
	}

	var sb strings.Builder
	if _, err := CheckCliEntry(&sb, toolTree(), cfg, entries, "nosuch", cc, time.Second); err == nil ||
		!strings.Contains(err.Error(), `no entry named "nosuch"`) || !strings.Contains(err.Error(), ToolName+" config list") {
		t.Errorf("nosuch: %v", err)
	}

	// config list --check and config check --name agree on every entry.
	vs := entryVerdicts(toolTree(), cfg, entries)
	askDaemons(cfg, vs, entries, cc, 5*time.Second)
	for _, v := range vs {
		out, failed := check(v.Name)
		if failed != v.failed() || !strings.HasPrefix(out, v.Name+": "+v.Verdict) {
			t.Errorf("%s: config list says %s, config check --name:\n%s", v.Name, v.Verdict, out)
		}
	}
}
