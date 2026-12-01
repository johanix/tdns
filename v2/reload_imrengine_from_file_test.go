/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 *
 * The imrengine: half of the zone-reload path (#436): what a SIGHUP re-reads,
 * and — more importantly — what it refuses to act on.
 */

package tdns

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	cache "github.com/johanix/tdns/v2/cache"
)

func writeImrConfig(t *testing.T, body string) *Config {
	t.Helper()
	dir := t.TempDir()
	cfg := filepath.Join(dir, "tdns-imr.yaml")
	if err := os.WriteFile(cfg, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	conf := &Config{}
	conf.Internal.CfgFile = cfg
	return conf
}

// TestReloadImrEngineFromFile_ReadsWithoutCommitting: the block comes back
// from the file whole, and conf.Imr is left alone until something applies it.
func TestReloadImrEngineFromFile_ReadsWithoutCommitting(t *testing.T) {
	conf := writeImrConfig(t, `imrengine:
   active: true
   stubs:
      - zone: internal.example.
        servers:
           - name: ns.internal.example.
             addrs: [ "192.0.2.5" ]
             alpn: [ "do53" ]
   forward:
      - zone: .
        upstreams:
           - addr: 192.0.2.1
             transport: do53
   tuning:
      query-budget: 8s
`)
	// What the resolver is running, which the read must not disturb.
	conf.Imr.Forward = []ImrForwardConf{fwdConf("running.example.", "192.0.2.99", 0)}
	conf.Imr.Stubs = []ImrStubConf{stubConf("running.example.", "ns.running.example.", "192.0.2.98")}

	block, err := conf.reloadImrEngineFromFile()
	if err != nil {
		t.Fatalf("reloadImrEngineFromFile: %v", err)
	}
	if block == nil {
		t.Fatal("no block returned")
	}
	// The whole block comes back, not just the two reloadable fields: the
	// caller needs tuning and the trust anchors to report what a reload
	// cannot apply.
	if block.Tuning.QueryBudget != 8*time.Second {
		t.Errorf("returned block did not carry the file's tuning: %+v", block.Tuning)
	}
	if len(block.Forward) != 1 || block.Forward[0].Zone != "." {
		t.Errorf("block forward zones = %+v, want the root from the file", block.Forward)
	}
	if len(block.Stubs) != 1 || block.Stubs[0].Zone != "internal.example." {
		t.Errorf("block stub zones = %+v, want internal.example. from the file", block.Stubs)
	}
	// Reading is not applying: a block that decodes can still be refused by
	// ReloadZones, so conf.Imr must still describe what is running.
	if len(conf.Imr.Forward) != 1 || conf.Imr.Forward[0].Zone != "running.example." {
		t.Errorf("the read committed to conf.Imr: %+v", conf.Imr.Forward)
	}
	if len(conf.Imr.Stubs) != 1 || conf.Imr.Stubs[0].Zone != "running.example." {
		t.Errorf("the read committed to conf.Imr: %+v", conf.Imr.Stubs)
	}
}

// TestReloadImrEngineFromFile_RejectsUnknownKey is the one that matters: a
// misspelled key must fail the re-read, NOT decode to an empty list.
//
// With a lenient decode, `forwrd:` is silently ignored, Forward comes back
// empty, and the reload that follows deletes every forward zone the resolver
// is running on — a typo, on a SIGHUP, taking out forwarding.
func TestReloadImrEngineFromFile_RejectsUnknownKey(t *testing.T) {
	conf := writeImrConfig(t, `imrengine:
   active: true
   forwrd:
      - zone: .
        upstreams:
           - addr: 192.0.2.1
`)
	live := []ImrForwardConf{fwdConf(".", "192.0.2.1", 0)}
	conf.Imr.Forward = live

	_, err := conf.reloadImrEngineFromFile()
	if err == nil {
		t.Fatalf("misspelled imrengine key accepted; forward zones would be silently deleted")
	}
	if !strings.Contains(err.Error(), "forwrd") {
		t.Errorf("error does not name the offending key: %v", err)
	}
	if len(conf.Imr.Forward) != 1 || conf.Imr.Forward[0].Zone != "." {
		t.Errorf("running forward config was modified by a failed re-read: %+v", conf.Imr.Forward)
	}
}

// TestReloadImrEngineFromFile_NoBlock: a config with no imrengine: block is a
// legitimate "no resolver zones", distinct from a mistyped one — and applying
// the empty block it returns is what clears the running zones.
func TestReloadImrEngineFromFile_NoBlock(t *testing.T) {
	imr := runningImr(t, ImrEngineConf{})
	conf := writeImrConfig(t, "zones:\n   - name: a.example.\n     type: primary\n")
	conf.Internal.ImrEngine = imr
	conf.Imr.Forward = []ImrForwardConf{fwdConf(".", "192.0.2.1", 0)}

	block, err := conf.reloadImrEngineFromFile()
	if err != nil {
		t.Fatalf("reloadImrEngineFromFile: %v", err)
	}
	if block == nil || len(block.Forward) != 0 {
		t.Fatalf("block = %+v, want an empty one", block)
	}
	res, err := conf.applyImrEngineReload()
	if err != nil {
		t.Fatalf("applyImrEngineReload: %v", err)
	}
	if len(res.ForwardsRemoved) != 1 || res.ForwardsRemoved[0] != "." {
		t.Errorf("ForwardsRemoved = %v, want [.]", res.ForwardsRemoved)
	}
	if len(conf.Imr.Forward) != 0 {
		t.Errorf("forward zones = %+v, want none once the block is gone from the file", conf.Imr.Forward)
	}
	if len(imr.ForwardZones()) != 0 {
		t.Errorf("running forward table = %+v, want empty", imr.ForwardZones())
	}
}

// runningImr returns a resolver with one forward zone, ".", booted from boot
// with that forward in it. The forward goes into the boot config too: whether
// the root is forwarded decides the default trust anchor, and a boot config
// without it would differ from a reloaded file that has it. With the root
// forwarded, NewImr does not prime.
func runningImr(t *testing.T, boot ImrEngineConf) *Imr {
	t.Helper()
	boot.Forward = []ImrForwardConf{fwdConf(".", "192.0.2.1", 0)}
	return newForwardTestImrWith(t, boot, ImrOptions{})
}

// TestApplyImrEngineReload_RejectsUnknownKey twins the SIGHUP test through the
// apply path that BOTH reload commands share.
//
// The full-config parse only WARNS about an unknown key, so on `config reload`
// a misspelled `forwrd:` reached this function as an empty forward list and
// deleted every forward zone the resolver was running on. The strict re-read
// has to live here, not only on the zone-reload path, or the fix covers one of
// the two commands the guide names.
func TestApplyImrEngineReload_RejectsUnknownKey(t *testing.T) {
	imr := runningImr(t, ImrEngineConf{})
	conf := writeImrConfig(t, `imrengine:
   active: true
   forwrd:
      - zone: .
        upstreams:
           - addr: 192.0.2.1
`)
	conf.Internal.ImrEngine = imr
	// What ParseConfig leaves behind on the full-reload path: the typo'd key
	// was skipped, so the forward list decoded to nothing.
	conf.Imr.Forward = nil

	res, err := conf.applyImrEngineReload()
	if err == nil {
		t.Fatalf("misspelled key accepted; result was %+v", res)
	}
	if zones := imr.ForwardZones(); len(zones) != 1 || zones[0].Zone != "." {
		t.Fatalf("forwarding was wiped by a typo: %+v", zones)
	}
}

// TestApplyImrEngineReload_ReportsRestartRequiredFromFile: the restart-required
// report must come from the FILE, not from conf.Imr.
//
// On the zone-reload path conf.Imr still holds the boot values for everything
// except stubs and forwards, so diffing against it compared the boot config
// with itself: edit query-budget, send SIGHUP, and the operator was told
// nothing while the resolver kept the old budget.
func TestApplyImrEngineReload_ReportsRestartRequiredFromFile(t *testing.T) {
	boot := ImrEngineConf{
		TrustAnchorFile: "/etc/tdns/anchors",
		Tuning:          ImrTuningConf{QueryBudget: 8 * time.Second},
	}
	imr := runningImr(t, boot)
	conf := writeImrConfig(t, `imrengine:
   trust-anchor-file: /etc/tdns/anchors
   tuning:
      query-budget: 30s
   forward:
      - zone: .
        upstreams:
           - addr: 192.0.2.1
`)
	conf.Internal.ImrEngine = imr
	// conf.Imr as SIGHUP leaves it: the boot values, untouched by this reload.
	conf.Imr = boot

	res, err := conf.applyImrEngineReload()
	if err != nil {
		t.Fatalf("applyImrEngineReload: %v", err)
	}
	if len(res.RestartRequired) != 1 || res.RestartRequired[0] != "imrengine.tuning" {
		t.Fatalf("RestartRequired = %v, want [imrengine.tuning]", res.RestartRequired)
	}
	if !strings.Contains(res.Summary(), "restart required for imrengine.tuning") {
		t.Errorf("summary does not carry the restart notice: %q", res.Summary())
	}
}

// imrRootForward forwards the root, which keeps a real InitImrEngine offline:
// a forwarded root is primed from the compiled-in hints only.
const imrRootForward = `imrengine:
   forward:
      - zone: .
        upstreams:
           - addr: 192.0.2.1
             transport: do53
`

// bootImrFromFile boots a resolver the way the daemon does: the config file
// through the decoder ParseConfig uses, then InitImrEngine, which applies the
// tuning defaults before it snapshots bootConf. A bootConf built by hand skips
// that step and so cannot see what the defaults do to the reload diff.
func bootImrFromFile(t *testing.T, body string) *Config {
	t.Helper()
	savedImr, savedPolicy := Globals.ImrEngine, cache.GetBackoffPolicy()
	t.Cleanup(func() {
		Globals.ImrEngine = savedImr
		cache.SetBackoffPolicy(savedPolicy)
	})
	conf := writeImrConfig(t, body)
	cfg := conf.Internal.CfgFile
	configMap, _, err := processConfigFile(cfg, filepath.Dir(cfg), 0, newMergeState())
	if err != nil {
		t.Fatalf("processConfigFile: %v", err)
	}
	if err := decodeConfigMap(configMap, conf, nil); err != nil {
		t.Fatalf("decodeConfigMap: %v", err)
	}
	conf.Internal.ServerErrors = NewServerErrorRegistry()
	if err := conf.InitImrEngine(context.Background()); err != nil {
		t.Fatalf("InitImrEngine: %v", err)
	}
	return conf
}

// TestApplyImrEngineReload_UnchangedFileReportsNothing: reloading the very
// file the resolver booted from must report no restart-required key.
//
// InitImrEngine fills the tuning defaults in before it snapshots bootConf,
// while the reload decodes the file raw. Compared by value, a file with no
// tuning: block -- or a partial one -- differed from the snapshot on every
// defaulted knob, and every reload told the operator to restart for an edit
// nobody made.
func TestApplyImrEngineReload_UnchangedFileReportsNothing(t *testing.T) {
	for _, tc := range []struct{ name, body string }{
		{"no tuning block", imrRootForward},
		{"partial tuning block", imrRootForward + `   tuning:
      query-budget: 12s
      backoff:
         first-failure: 30s
`},
		{"client-stats block", imrRootForward + "   client-stats:\n      enabled: true\n   tuning:\n      client-stats-slots: 100\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conf := bootImrFromFile(t, tc.body)
			res, err := conf.applyImrEngineReload()
			if err != nil {
				t.Fatalf("applyImrEngineReload: %v", err)
			}
			if len(res.RestartRequired) != 0 {
				t.Errorf("unchanged config reported as needing a restart: %v", res.RestartRequired)
			}
			if res.Summary() != "" {
				t.Errorf("unchanged config produced a reload summary: %q", res.Summary())
			}
		})
	}
}

// TestApplyImrEngineReload_TuningEditAfterRealBoot: comparing what the
// resolver would actually run must still catch a real edit -- including the
// removal of a non-default value, which falls back to the default.
func TestApplyImrEngineReload_TuningEditAfterRealBoot(t *testing.T) {
	booted := imrRootForward + "   tuning:\n      query-budget: 12s\n"
	for _, tc := range []struct{ name, body string }{
		{"query-budget changed", imrRootForward + "   tuning:\n      query-budget: 30s\n"},
		{"query-budget removed", imrRootForward},
		// The client counters' cap is a tuning knob too (tdns#1228).
		{"client-stats-slots changed", imrRootForward + "   tuning:\n      query-budget: 12s\n      client-stats-slots: 64\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conf := bootImrFromFile(t, booted)
			if err := os.WriteFile(conf.Internal.CfgFile, []byte(tc.body), 0o644); err != nil {
				t.Fatal(err)
			}
			res, err := conf.applyImrEngineReload()
			if err != nil {
				t.Fatalf("applyImrEngineReload: %v", err)
			}
			if len(res.RestartRequired) != 1 || res.RestartRequired[0] != "imrengine.tuning" {
				t.Fatalf("RestartRequired = %v, want [imrengine.tuning]", res.RestartRequired)
			}
		})
	}
}

// TestApplyImrEngineReload_ClientStatsEditNeedsRestart: the per-client
// counters are set up with the listeners, at start, so a reload cannot turn
// them on or off or resize them. The edit used to be neither applied nor
// reported: the reload said nothing and the resolver kept the counters it
// started with.
func TestApplyImrEngineReload_ClientStatsEditNeedsRestart(t *testing.T) {
	on := imrRootForward + "   client-stats:\n      enabled: true\n"
	for _, tc := range []struct{ name, boot, edited string }{
		{"turned on", imrRootForward, on},
		{"turned off", on, imrRootForward},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conf := bootImrFromFile(t, tc.boot)
			if err := os.WriteFile(conf.Internal.CfgFile, []byte(tc.edited), 0o644); err != nil {
				t.Fatal(err)
			}
			res, err := conf.applyImrEngineReload()
			if err != nil {
				t.Fatalf("applyImrEngineReload: %v", err)
			}
			if len(res.RestartRequired) != 1 || res.RestartRequired[0] != "imrengine.client-stats" {
				t.Fatalf("RestartRequired = %v, want [imrengine.client-stats]", res.RestartRequired)
			}
			if !strings.Contains(res.Summary(), "restart required for imrengine.client-stats") {
				t.Errorf("summary does not carry the restart notice: %q", res.Summary())
			}
		})
	}
}

// TestApplyImrEngineReload_ClientStatsSlots (tdns#1228): the zone-reload
// path refuses a negative client-stats-slots, as the start and a full reload
// do; and a retained imrengine.client-stats.max-clients, which the start
// ignored with a migration message, is ignored on a reload too, instead of
// failing the strict decode.
func TestApplyImrEngineReload_ClientStatsSlots(t *testing.T) {
	t.Run("negative refused", func(t *testing.T) {
		conf := bootImrFromFile(t, imrRootForward)
		body := imrRootForward + "   tuning:\n      client-stats-slots: -1\n"
		if err := os.WriteFile(conf.Internal.CfgFile, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := conf.applyImrEngineReload(); err == nil || !strings.Contains(err.Error(), "client-stats-slots") {
			t.Errorf("reload of a negative client-stats-slots: err %v, want a refusal naming it", err)
		}
	})
	// Spelled as the docs have it, and otherwise: the start matches the key
	// without regard to case, and so must the reload.
	for _, line := range []string{"   client-stats:\n      enabled: true\n      max-clients: 100\n", "   Client-Stats:\n      enabled: true\n      Max-Clients: 100\n"} {
		t.Run("old max-clients ignored: "+strings.Fields(line)[0], func(t *testing.T) {
			conf := bootImrFromFile(t, imrRootForward+line)
			res, err := conf.applyImrEngineReload()
			if err != nil {
				t.Fatalf("reload with the old max-clients line: %v", err)
			}
			if len(res.RestartRequired) != 0 {
				t.Errorf("unchanged file reported as needing a restart: %v", res.RestartRequired)
			}
		})
	}
}

// TestApplyImrEngineReload_RejectedTableLeavesConfigAlone: a block that
// DECODES cleanly can still be refused by ReloadZones — trust-ad over a
// plaintext upstream is the standing example — and when it is, conf.Imr must
// go on describing the zones the resolver is actually running.
//
// Committing at decode time, as the code used to, left conf.Imr advertising a
// forward zone that had been rejected: the resolver forwarded through the old
// table while the config struct described the new one.
func TestApplyImrEngineReload_RejectedTableLeavesConfigAlone(t *testing.T) {
	imr := runningImr(t, ImrEngineConf{})
	conf := writeImrConfig(t, `imrengine:
   forward:
      - zone: .
        upstreams:
           - addr: 192.0.2.1
      - zone: bad.example.
        trust-ad: true
        upstreams:
           - addr: 192.0.2.9
             transport: do53
`)
	conf.Internal.ImrEngine = imr
	// conf.Imr as the running resolver has it.
	running := []ImrForwardConf{fwdConf(".", "192.0.2.1", 0)}
	conf.Imr.Forward = running

	res, err := conf.applyImrEngineReload()
	if err == nil {
		t.Fatalf("trust-ad over a plaintext upstream was accepted: %+v", res)
	}
	if !strings.Contains(err.Error(), "trust-ad") {
		t.Errorf("error does not name the offending setting: %v", err)
	}
	if zones := imr.ForwardZones(); len(zones) != 1 || zones[0].Zone != "." {
		t.Fatalf("a refused table changed the running one: %+v", zones)
	}
	if len(conf.Imr.Forward) != 1 || conf.Imr.Forward[0].Zone != "." {
		t.Errorf("conf.Imr describes the rejected zones: %+v", conf.Imr.Forward)
	}
}
