/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package tdns

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/miekg/dns"
)

// An SVCB RRset that mixes an AliasMode record with ServiceMode ones is
// refused where tdns-auth authors the zone: a primary's zone file at load, and
// an UPDATE (TestAMixedSVCBRRsetIsRefused). It is not refused where the zone
// comes from someone else. RFC 9460 section 2.4.1 discourages the mix for the
// owner of the zone and tells a recipient to cope with it, so a secondary that
// received the set by transfer serves it, and must load its own saved copy of
// the zone at restart, or a secondary whose primary is down at that restart
// has lost the zone (#1110, the same shape as #1042).

const (
	mixedSVCBOwner = "_dns.ns.example."
	mixedSVCBAlias = mixedSVCBOwner + "\t300\tIN\tSVCB\t0 _dns.ns.provider.example."
	mixedSVCBSvc   = mixedSVCBOwner + "\t300\tIN\tSVCB\t1 . alpn=dot"
)

// mixedSVCBZoneText is a small zone holding the mixed RRset.
func mixedSVCBZoneText(serial string) string {
	return "example.\t3600\tIN\tSOA\tns.example. hostmaster.example. " + serial + " 7200 1800 604800 7200\n" +
		"example.\t3600\tIN\tNS\tns.example.\n" +
		"ns.example.\t3600\tIN\tA\t10.0.0.1\n" +
		mixedSVCBAlias + "\n" +
		mixedSVCBSvc + "\n"
}

// mixedSVCBPrimary is an upstream that serves the mixed RRset. tdns-auth
// refuses to be one when it reads the zone from a file, so the records go in
// after the load, as they would on a publisher that is not tdns.
func mixedSVCBPrimary(t *testing.T) (string, func()) {
	t.Helper()
	pzd := &ZoneData{
		ZoneName:    "example.",
		ZoneStore:   MapZone,
		ZoneType:    Primary,
		Logger:      discardLogger(),
		Ready:       true,
		Status:      ZoneStatusReady,
		Downstreams: []AclEntry{{Prefix: "127.0.0.0/8", Key: NOKEY}},
	}
	if _, _, err := pzd.ReadZoneData(ovUpstreamZone(2), true); err != nil {
		t.Fatalf("primary ReadZoneData: %v", err)
	}
	for _, rr := range []string{mixedSVCBAlias, mixedSVCBSvc} {
		pzd.SortFunc(mustRR(t, rr), true)
	}
	pzd.InstallInitialSnapshot()
	t.Cleanup(pzd.stopPublisher)
	return serveTestPrimary(t, pzd)
}

// A secondary receives the mix by transfer, writes its copy, and restarts with
// the primary gone. The zone must come back from the copy.
func TestSecondaryLoadsItsSavedMixedSVCBCopyWithThePrimaryDown(t *testing.T) {
	authApp(t)
	addr, stop := mixedSVCBPrimary(t)

	// The first run: the zone arrives by transfer and is served as it came.
	first := ixfrTestSecondary(t, ovUpstreamZone(1), addr, nil)
	ovTransferFrom(t, first, addr, true)
	if got := ovServed(t, first, mixedSVCBOwner, dns.TypeSVCB); len(got) != 2 {
		t.Fatalf("the secondary serves %d SVCB records after the transfer, want the 2 the primary sent: %v", len(got), got)
	}
	copyFile := filepath.Join(t.TempDir(), "example.zone")
	if _, err := first.WriteFile(copyFile); err != nil {
		t.Fatalf("writing the saved copy: %v", err)
	}
	if text, err := os.ReadFile(copyFile); err != nil || strings.Count(string(text), "SVCB") != 2 {
		t.Fatalf("the saved copy does not hold the two SVCB records (err=%v):\n%s", err, text)
	}

	// The restart: the primary is down, so the copy is all there is.
	stop()
	Zones.Remove("example.")
	logs := captureDnsLog(t)
	again := &ZoneData{
		ZoneName:      "example.",
		ZoneStore:     MapZone,
		ZoneType:      Secondary,
		Logger:        discardLogger(),
		Options:       map[ZoneOption]bool{},
		Upstreams:     []PeerConf{{Addr: addr}},
		Zonefile:      copyFile,
		FirstZoneLoad: true,
	}
	registerZones(t, again)
	t.Cleanup(again.stopPublisher)
	again.adoptPersistedCopyAtFirstBind(context.Background(), false, false,
		again.CollectDynamicRRs(&Config{}), &Config{})

	if again.publishedSnapshot() == nil {
		t.Fatal("the zone is lost: the secondary refused its own saved copy and its primary is down")
	}
	if got := ovServed(t, again, mixedSVCBOwner, dns.TypeSVCB); len(got) != 2 {
		t.Errorf("the restarted secondary serves %d SVCB records, want both: %v", len(got), got)
	}
	// The mix is worth saying, once, and the line names where it is.
	if !strings.Contains(logs.String(), "AliasMode") || !strings.Contains(logs.String(), mixedSVCBOwner) {
		t.Errorf("no warning names the owner of the mixed SVCB RRset:\n%s", logs)
	}
}

// The same file is refused for a primary, which wrote it, and loaded for a
// secondary, which did not.
func TestMixedSVCBFileLoadsOnlyAsASecondaryCopy(t *testing.T) {
	for _, c := range []struct {
		name string
		typ  ZoneType
		ok   bool
	}{
		{"primary", Primary, false},
		{"secondary", Secondary, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			zd := &ZoneData{ZoneName: "example.", ZoneStore: MapZone, ZoneType: c.typ, Logger: discardLogger()}
			_, _, err := zd.ReadZoneData(mixedSVCBZoneText("1"), true)
			if c.ok {
				if err != nil {
					t.Fatalf("a %s refused the mixed SVCB RRset: %v", c.name, err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), "AliasMode") {
				t.Fatalf("a %s loaded the mixed SVCB RRset: err=%v", c.name, err)
			}
		})
	}
}
