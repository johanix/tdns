/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */
package cli

import (
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	tdns "github.com/johanix/tdns/v2"
	"github.com/johanix/tdns/v2/cache"
	core "github.com/johanix/tdns/v2/core"
	imrcore "github.com/johanix/tdns/v2/imr"
	"github.com/miekg/dns"
	"github.com/spf13/cobra"
)

var updateShellGolden = flag.Bool("update-shell-golden", false, "rewrite testdata/imr_shell_reports.golden")

// shellImr is the resolver as tdns-imr's own shell sees it: Conf.Internal
// holds the live cache.
func shellImr(t *testing.T) {
	t.Helper()
	rc := cache.NewRRsetCache(log.New(io.Discard, "", 0), false, false)
	fillReportCache(t, rc)
	savedCache, savedTuning, savedType := Conf.Internal.RRsetCache, Conf.Imr.Tuning, tdns.Globals.App.Type
	t.Cleanup(func() {
		Conf.Internal.RRsetCache, Conf.Imr.Tuning, tdns.Globals.App.Type = savedCache, savedTuning, savedType
	})
	Conf.Internal.RRsetCache = rc
	tdns.Globals.App.Type = tdns.AppTypeImr
	Conf.Imr.Tuning = tdns.ImrEngineConf{}.Tuning
	tdns.LoadImrTuningDefaults(&Conf.Imr.Tuning)
}

// fillReportCache gives rc zone-scoped backoffs in three zones and auth
// servers in two, one of them with a signal and counters.
func fillReportCache(t *testing.T, rc *cache.RRsetCacheT) {
	t.Helper()
	for zone, failures := range map[string][]struct {
		addr string
		t    core.Transport
	}{
		"example.":   {{"192.0.2.53", core.TransportDo53}, {"2001:db8::53", core.TransportDoT}, {"192.0.2.9", core.TransportDo53}},
		"a.example.": {{"198.51.100.1", core.TransportDo53}},
		"test.":      {{"203.0.113.7", core.TransportDoQ}},
		"quiet.":     nil, // a zone with no backoffs is not listed
	} {
		z := &cache.Zone{ZoneName: zone}
		for _, f := range failures {
			z.RecordZoneAddressFailureForRcode(f.addr, f.t, dns.RcodeRefused, false)
		}
		rc.ZoneMap.Set(zone, z)
	}

	ns1 := rc.GetOrCreateAuthServer("ns1.example.net.")
	if !imrcore.ApplyTransportSignal(ns1, map[string]uint8{"do53": 100, "dot": 50}) {
		t.Fatal("ApplyTransportSignal refused the signal")
	}
	ns1.IncrementTransportCounter(core.TransportDoT)
	ns1.IncrementUsedCounter(core.TransportDo53, cache.ClassNone)
	ns1.IncrementUsedCounter(core.TransportDoT, cache.ClassStrict)
	ns1.IncrementFailedCounter(core.TransportDoQ)
	ns1.IncrementTruncated()
	ns2 := rc.GetOrCreateAuthServer("ns2.example.net.")
	ns2.IncrementUsedCounter(core.TransportDo53TCP, cache.ClassNone)
	other := rc.GetOrCreateAuthServer("ns.other.org.")
	if err := rc.AddServers("example.net.", map[string]*cache.AuthServer{"ns1.example.net.": ns1, "ns2.example.net.": ns2}); err != nil {
		t.Fatalf("AddServers: %v", err)
	}
	if err := rc.AddServers("other.org.", map[string]*cache.AuthServer{"ns.other.org.": other}); err != nil {
		t.Fatalf("AddServers: %v", err)
	}
}

var shellRetryRE = regexp.MustCompile(`retry in [0-9.]+[smhd]`)

// The reports tdns-imr's shell prints from the live cache, pinned so that
// sourcing them from the same functions as the /imr API changes nothing a
// shell user sees.
func TestImrShellReportsGolden(t *testing.T) {
	shellImr(t)
	off := false

	run := func(c *cobra.Command, args ...string) func() {
		return func() { c.Run(c, args) }
	}
	cases := []struct {
		name string
		run  func()
	}{
		{"dump zone backoffs", run(dumpZoneBackoffsCmd)},
		{"dump zone backoffs EXAMPLE", run(dumpZoneBackoffsCmd, "EXAMPLE")},
		{"dump zone backoffs quiet.", run(dumpZoneBackoffsCmd, "quiet.")},
		{"dump tuning", run(dumpTuningCmd)},
		{"dump tuning explicit", func() {
			Conf.Imr.Tuning.UpgradeIndirectCacheHits = &off
			defer func() { Conf.Imr.Tuning.UpgradeIndirectCacheHits = nil }()
			dumpTuningCmd.Run(dumpTuningCmd, nil)
		}},
		{"stats transport-stats", run(imrStatsTransportStatsCmd)},
		{"stats transport-stats Example.Net", run(imrStatsTransportStatsCmd, "Example.Net")},
		{"stats transport-stats nonesuch", run(imrStatsTransportStatsCmd, "nonesuch.")},
		{"stats transport-stats suffix org", run(imrStatsTransportStatsSuffixCmd, "org")},
		{"stats transport-stats suffix nonesuch", run(imrStatsTransportStatsSuffixCmd, "nonesuch.")},
	}
	var got strings.Builder
	for _, tc := range cases {
		out := shellRetryRE.ReplaceAllString(captureStdout(t, tc.run), "retry in <d>")
		fmt.Fprintf(&got, "### %s\n%s\n", tc.name, out)
	}

	path := filepath.Join("testdata", "imr_shell_reports.golden")
	if *updateShellGolden {
		if err := os.WriteFile(path, []byte(got.String()), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v (run with -update-shell-golden to create it)", err)
	}
	if got.String() != string(want) {
		t.Errorf("shell output differs from %s:\n--- got\n%s--- want\n%s", path, got.String(), want)
	}
}
