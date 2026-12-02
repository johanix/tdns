/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 *
 * Reloading stub and forward zones (#436). What these pin down is not just
 * "the new config took effect" but the two properties that make a live
 * reload worth having: an untouched zone keeps its live state, and a rejected
 * config changes nothing at all.
 */

package imr

import (
	"context"
	"crypto/tls"
	"encoding/pem"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	cache "github.com/johanix/tdns/v2/cache"
	core "github.com/johanix/tdns/v2/core"
	"github.com/johanix/tdns/v2/edns0"
	"github.com/miekg/dns"
)

func newReloadTestImr(t *testing.T) *Imr {
	t.Helper()
	lg := log.New(os.Stderr, "test", log.LstdFlags)
	imr := &Imr{
		Cache: cache.NewRRsetCache(lg, false, false),
	}
	imr.setZoneTable(nil, nil, map[string]string{})
	return imr
}

func fwdConf(zone, addr string, port uint16) ForwardConf {
	return ForwardConf{
		Zone:      zone,
		Upstreams: []UpstreamConf{{Addr: addr, Port: port}},
	}
}

func stubConf(zone, ns, addr string) StubConf {
	return StubConf{
		Zone:    zone,
		Servers: []cache.AuthServer{{Name: ns, Addrs: []string{addr}}},
	}
}

func findZone(imr *Imr, zone string) *ForwardZone {
	for _, fz := range imr.ForwardZones() {
		if fz.Zone == zone {
			return fz
		}
	}
	return nil
}

// TestReloadZonesForwardDiff: adding one forward zone must not disturb the
// other, and the diff must name what actually changed.
func TestReloadZonesForwardDiff(t *testing.T) {
	imr := newReloadTestImr(t)
	if _, err := imr.ReloadZones(nil, []ForwardConf{
		fwdConf("a.example.", "192.0.2.1", 0),
		fwdConf("b.example.", "192.0.2.2", 0),
	}); err != nil {
		t.Fatalf("initial ReloadZones: %v", err)
	}

	// The live object for a.example.'s upstream, with some accumulated state.
	before := findZone(imr, "a.example.").Upstreams[0]
	before.recordSuccess()

	res, err := imr.ReloadZones(nil, []ForwardConf{
		fwdConf("a.example.", "192.0.2.1", 0),    // untouched
		fwdConf("b.example.", "192.0.2.2", 5353), // edited: different port
		fwdConf("c.example.", "192.0.2.3", 0),    // added
	})
	if err != nil {
		t.Fatalf("ReloadZones: %v", err)
	}

	if got := res.ForwardsAdded; len(got) != 1 || got[0] != "c.example." {
		t.Errorf("ForwardsAdded = %v, want [c.example.]", got)
	}
	if got := res.ForwardsChanged; len(got) != 1 || got[0] != "b.example." {
		t.Errorf("ForwardsChanged = %v, want [b.example.]", got)
	}
	if len(res.ForwardsRemoved) != 0 {
		t.Errorf("ForwardsRemoved = %v, want none", res.ForwardsRemoved)
	}

	// The untouched upstream must be the SAME object: its reachability
	// counters and its DNS client survive a reload of its neighbours.
	after := findZone(imr, "a.example.").Upstreams[0]
	if after != before {
		t.Errorf("untouched upstream was rebuilt; its counters and client were lost")
	}
	if after.queries == 0 {
		t.Errorf("untouched upstream lost its query counter across the reload")
	}
	// The edited one must NOT be, or it would keep a client dialling the old port.
	if findZone(imr, "b.example.").Upstreams[0].Port != "5353" {
		t.Errorf("edited upstream kept its old port")
	}

	// Removal.
	res, err = imr.ReloadZones(nil, []ForwardConf{fwdConf("a.example.", "192.0.2.1", 0)})
	if err != nil {
		t.Fatalf("ReloadZones (removal): %v", err)
	}
	if got := res.ForwardsRemoved; len(got) != 2 || got[0] != "b.example." || got[1] != "c.example." {
		t.Errorf("ForwardsRemoved = %v, want [b.example. c.example.]", got)
	}
	if len(imr.ForwardZones()) != 1 {
		t.Errorf("forward table has %d zones after removal, want 1", len(imr.ForwardZones()))
	}
}

// TestReloadZonesRejectedConfigChangesNothing: a forward table that fails
// validation must leave the running one exactly as it was.
func TestReloadZonesRejectedConfigChangesNothing(t *testing.T) {
	imr := newReloadTestImr(t)
	if _, err := imr.ReloadZones(nil, []ForwardConf{fwdConf("a.example.", "192.0.2.1", 0)}); err != nil {
		t.Fatalf("initial ReloadZones: %v", err)
	}
	before := imr.ForwardZones()

	// trust-ad over a plaintext upstream: refused by BuildForwards.
	_, err := imr.ReloadZones(nil, []ForwardConf{
		fwdConf("a.example.", "192.0.2.1", 0),
		{Zone: "bad.example.", TrustAD: true, Upstreams: []UpstreamConf{{Addr: "192.0.2.9"}}},
	})
	if err == nil {
		t.Fatalf("ReloadZones accepted trust-ad over a plaintext upstream")
	}
	if len(imr.ForwardZones()) != 1 || imr.ForwardZones()[0] != before[0] {
		t.Errorf("a refused reload changed the running forward table")
	}
}

// TestReloadZonesAppliesCAFileEdits: a reload applies an edit to an
// upstream's ca-file as it does one to its address or tls-server-name: the
// zone is reported changed, and the upstream is rebuilt on the new anchor.
// The upstream was carried across the edit instead, with the client built
// for the old anchor, so the reload reported nothing and the resolver went
// on trusting the certificate the operator had just withdrawn. Rewriting the
// file in place is an edit too; reloading an untouched file is none.
//
// The upstream presents certificate B over DoT, verified: a query reaches it
// only while the ca-file holds B. A holds an unrelated certificate, and no
// ca-file means the system store, which trusts neither.
func TestReloadZonesAppliesCAFileEdits(t *testing.T) {
	certA, _ := newUpstreamTestCert(t)
	certB, _ := newUpstreamTestCert(t)
	addr, port, logr, stop := startTestUpstreamDoT(t, certB)
	defer stop()

	dir := t.TempDir()
	writeCA := func(t *testing.T, path string, cert tls.Certificate) {
		t.Helper()
		data := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]})
		if err := os.WriteFile(path, data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	a, b := filepath.Join(dir, "a.pem"), filepath.Join(dir, "b.pem")
	writeCA(t, a, certA)
	writeCA(t, b, certB)

	fwd := func(ca string) []ForwardConf {
		return []ForwardConf{{Zone: "fwd.example.", Upstreams: []UpstreamConf{
			{Addr: addr, Port: port, Transport: "dot", TLSServerName: "dns.test.example", CAFile: ca}}}}
	}
	newImr := func(t *testing.T, ca string) *Imr {
		t.Helper()
		imr := newReloadTestImr(t)
		imr.attachCacheHooks()
		if _, err := imr.ReloadZones(nil, fwd(ca)); err != nil {
			t.Fatalf("first reload: %v", err)
		}
		return imr
	}
	queries := 0
	verifies := func(imr *Imr) bool {
		queries++
		qname := fmt.Sprintf("q%d.fwd.example.", queries)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, _, _, _, _ = imr.IterativeDNSQuery(ctx, qname, dns.TypeA, map[string]*cache.AuthServer{}, false, edns0.PrivacyNone)
		return len(logr.find(qname, dns.TypeA)) > 0
	}
	reload := func(t *testing.T, imr *Imr, ca string, wantChanged bool) {
		t.Helper()
		res, err := imr.ReloadZones(nil, fwd(ca))
		if err != nil {
			t.Fatalf("reload: %v", err)
		}
		if got := slices.Equal(res.ForwardsChanged, []string{"fwd.example."}); got != wantChanged {
			t.Errorf("forwards changed = %v, want fwd.example. reported: %v", res.ForwardsChanged, wantChanged)
		}
	}

	for _, c := range []struct{ name, from, to string }{
		{"a.pem to b.pem", a, b},
		{"b.pem to a.pem", b, a},
		{"none to b.pem", "", b},
		{"b.pem to none", b, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			imr := newImr(t, c.from)
			if got := verifies(imr); got != (c.from == b) {
				t.Fatalf("before the reload: upstream verified = %v, want %v", got, c.from == b)
			}
			reload(t, imr, c.to, true)
			if got := verifies(imr); got != (c.to == b) {
				t.Errorf("after the reload: upstream verified = %v, want %v", got, c.to == b)
			}
		})
	}

	t.Run("the same file rewritten", func(t *testing.T) {
		rot := filepath.Join(dir, "rotated.pem")
		writeCA(t, rot, certA)
		imr := newImr(t, rot)
		// LoadCAPool sees a rewrite by its modification time; set one the
		// first write cannot have, however coarse the file system's clock.
		for i, cert := range []tls.Certificate{certB, certA} {
			writeCA(t, rot, cert)
			mtime := time.Now().Add(time.Duration(i+1) * time.Hour)
			if err := os.Chtimes(rot, mtime, mtime); err != nil {
				t.Fatal(err)
			}
			reload(t, imr, rot, true)
			if got, want := verifies(imr), i == 0; got != want {
				t.Errorf("after rewrite %d: upstream verified = %v, want %v", i+1, got, want)
			}
		}
	})

	t.Run("an untouched file", func(t *testing.T) {
		imr := newImr(t, b)
		before := findZone(imr, "fwd.example.").Upstreams[0]
		reload(t, imr, b, false)
		if findZone(imr, "fwd.example.").Upstreams[0] != before {
			t.Error("the upstream was rebuilt although its ca-file did not change")
		}
		if !verifies(imr) {
			t.Error("upstream no longer verified")
		}
	})
}

// TestReloadZonesStubs: added, edited, untouched and removed stubs, and what
// each does to the cache's server map.
func TestReloadZonesStubs(t *testing.T) {
	imr := newReloadTestImr(t)
	res, err := imr.ReloadZones([]StubConf{
		stubConf("keep.example.", "ns.keep.example.", "192.0.2.1"),
		stubConf("edit.example.", "ns.edit.example.", "192.0.2.2"),
		stubConf("drop.example.", "ns.drop.example.", "192.0.2.3"),
	}, nil)
	if err != nil {
		t.Fatalf("initial ReloadZones: %v", err)
	}
	if len(res.StubsAdded) != 3 {
		t.Fatalf("StubsAdded = %v, want three zones", res.StubsAdded)
	}

	// Live state on the untouched stub's server: a reload must not reset it.
	keep, ok := imr.Cache.ServerMapCopy("keep.example.")
	if !ok {
		t.Fatalf("stub keep.example. did not reach the server map")
	}
	keepServer := keep[cache.ServerKey("ns.keep.example.")]
	if keepServer == nil {
		t.Fatalf("stub server missing from the server map")
	}
	keepServer.IncrementTransportCounter(core.TransportDo53)

	res, err = imr.ReloadZones([]StubConf{
		stubConf("keep.example.", "ns.keep.example.", "192.0.2.1"),
		stubConf("edit.example.", "ns.edit.example.", "192.0.2.99"), // new address
		stubConf("new.example.", "ns.new.example.", "192.0.2.4"),
	}, nil)
	if err != nil {
		t.Fatalf("ReloadZones: %v", err)
	}
	if got := res.StubsAdded; len(got) != 1 || got[0] != "new.example." {
		t.Errorf("StubsAdded = %v, want [new.example.]", got)
	}
	if got := res.StubsChanged; len(got) != 1 || got[0] != "edit.example." {
		t.Errorf("StubsChanged = %v, want [edit.example.]", got)
	}
	if got := res.StubsRemoved; len(got) != 1 || got[0] != "drop.example." {
		t.Errorf("StubsRemoved = %v, want [drop.example.]", got)
	}

	// Untouched: same AuthServer instance, counter intact.
	keep2, _ := imr.Cache.ServerMapCopy("keep.example.")
	if keep2[cache.ServerKey("ns.keep.example.")] != keepServer {
		t.Errorf("untouched stub was rebuilt; its counters and backoffs were lost")
	}
	// Edited: the new address is live.
	edited, _ := imr.Cache.ServerMapCopy("edit.example.")
	if srv := edited[cache.ServerKey("ns.edit.example.")]; srv == nil || len(srv.Addrs) != 1 || srv.Addrs[0] != "192.0.2.99" {
		t.Errorf("edited stub did not pick up its new address: %+v", srv)
	}
	// Removed: gone from both the table and the server map.
	if _, still := imr.Cache.ServerMapCopy("drop.example."); still {
		t.Errorf("removed stub is still in the server map")
	}
	for _, z := range imr.StubZones() {
		if z == "drop.example." {
			t.Errorf("removed stub is still in the stub table")
		}
	}
}

// TestReloadZonesStubBeatsForward: the reloaded stub list must feed the
// forward decision, not just the status output.
func TestReloadZonesStubBeatsForward(t *testing.T) {
	imr := newReloadTestImr(t)
	if _, err := imr.ReloadZones(nil, []ForwardConf{fwdConf(".", "192.0.2.1", 0)}); err != nil {
		t.Fatalf("ReloadZones: %v", err)
	}
	if fz := imr.forwardZoneFor("host.internal.example."); fz == nil {
		t.Fatalf("root forward did not catch host.internal.example.")
	}
	if _, err := imr.ReloadZones(
		[]StubConf{stubConf("internal.example.", "ns.internal.example.", "192.0.2.5")},
		[]ForwardConf{fwdConf(".", "192.0.2.1", 0)},
	); err != nil {
		t.Fatalf("ReloadZones: %v", err)
	}
	if fz := imr.forwardZoneFor("host.internal.example."); fz != nil {
		t.Errorf("newly stubbed name is still forwarded to %s", fz.Zone)
	}
}

// TestImrRestartRequiredKeys: an edit the reload cannot apply must be
// reported, not silently ignored.
func TestImrRestartRequiredKeys(t *testing.T) {
	boot := Config{
		RootHints:       "/etc/tdns/root.hints",
		TrustAnchorFile: "/etc/tdns/anchors",
		Tuning:          TuningConf{QueryBudget: 10 * time.Second},
	}

	// Stubs and forwards are reloadable: changing them requires no restart.
	reloadable := boot
	reloadable.Stubs = []StubConf{stubConf("a.example.", "ns.a.example.", "192.0.2.1")}
	reloadable.Forward = []ForwardConf{fwdConf("b.example.", "192.0.2.2", 0)}
	if keys := imrRestartRequiredKeys(boot, reloadable); len(keys) != 0 {
		t.Errorf("stub/forward edits reported as needing a restart: %v", keys)
	}

	changed := boot
	changed.TrustAnchorFile = "/etc/tdns/anchors.new"
	changed.Tuning.QueryBudget = 30 * time.Second
	changed.ClientStats.Enabled = true
	changed.DDR.TargetName = "imr.example.net"
	keys := imrRestartRequiredKeys(boot, changed)
	want := map[string]bool{"imrengine.trust-anchor-file": true, "imrengine.tuning": true, "imrengine.client-stats": true, "imrengine.ddr": true}
	if len(keys) != len(want) {
		t.Fatalf("RestartRequired = %v, want %v", keys, want)
	}
	for _, k := range keys {
		if !want[k] {
			t.Errorf("unexpected key %q", k)
		}
	}
}

// The options are compared as the resolver runs them: an embedder's Options,
// or the strings while either config is a daemon's block read raw from its
// file, which has no Options yet.
func TestImrRestartRequiredKeysOptions(t *testing.T) {
	on := map[Option]string{OptQnameMinimisation: "true"}
	for _, tc := range []struct {
		name      string
		boot, cur Config
		restart   bool
	}{
		{"embedder, option turned off", Config{Options: on}, Config{Options: map[Option]string{}}, true},
		{"embedder, option value changed", Config{Options: on}, Config{Options: map[Option]string{OptQnameMinimisation: "false"}}, true},
		{"embedder, same options", Config{Options: on}, Config{Options: map[Option]string{OptQnameMinimisation: "true"}}, false},
		{"daemon, parsed at start, raw on reload, same strings",
			Config{OptionsStrs: []string{"qname-minimisation"}, Options: on}, Config{OptionsStrs: []string{"qname-minimisation"}}, false},
		{"daemon, raw strings changed", Config{OptionsStrs: []string{"qname-minimisation"}}, Config{OptionsStrs: []string{"revalidate-ns"}}, true},
		{"no options on either side", Config{Options: map[Option]string{}}, Config{}, false},
	} {
		if got := slices.Contains(imrRestartRequiredKeys(tc.boot, tc.cur), "imrengine.options"); got != tc.restart {
			t.Errorf("%s: options need a restart %v, want %v", tc.name, got, tc.restart)
		}
	}
}

// TestReloadZonesConcurrentWithReaders is the claim the whole design rests
// on: a reload swaps a table that readers hold snapshots of, so a query
// choosing a route while a reload lands must never observe a torn table.
// Meaningful under -race.
func TestReloadZonesConcurrentWithReaders(t *testing.T) {
	imr := newReloadTestImr(t)
	if _, err := imr.ReloadZones(nil, []ForwardConf{fwdConf(".", "192.0.2.1", 0)}); err != nil {
		t.Fatalf("initial ReloadZones: %v", err)
	}

	stop := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				// Both halves of the decision: the forward table and the
				// stub list that can veto it.
				_ = imr.forwardZoneFor("host.internal.example.")
				_ = imr.StubZones()
				_ = imr.StatusReport()
			}
		}()
	}

	for i := 0; i < 50; i++ {
		stubs := []StubConf{stubConf("internal.example.", "ns.internal.example.", "192.0.2.5")}
		if i%2 == 0 {
			stubs = nil
		}
		if _, err := imr.ReloadZones(stubs, []ForwardConf{
			fwdConf(".", "192.0.2.1", uint16(1000+i)),
		}); err != nil {
			t.Errorf("ReloadZones: %v", err)
			break
		}
	}
	close(stop)
	wg.Wait()
}

// TestStubZoneWithoutTrailingDot: a stub configured as "internal.example"
// must work exactly like "internal.example.".
//
// It did not. ServerMap canonicalises case but NOT absoluteness — a relative
// name and its FQDN are different keys — and AddStub used to be handed the
// raw config string. So the servers went in under "internal.example" while
// every lookup asks for "internal.example.", and the stub resolved nothing.
// The stub list, which HAS always been FQDN-ified, meanwhile still let that
// stub veto a forward zone covering the same names: the one thing the dead
// stub could still do was break forwarding.
func TestStubZoneWithoutTrailingDot(t *testing.T) {
	imr := newReloadTestImr(t)
	relative := StubConf{
		Zone:    "internal.example", // no trailing dot, as a config file may well say
		Servers: []cache.AuthServer{{Name: "ns.internal.example.", Addrs: []string{"192.0.2.5"}}},
	}
	if _, err := imr.ReloadZones([]StubConf{relative}, nil); err != nil {
		t.Fatalf("ReloadZones: %v", err)
	}
	sm, ok := imr.Cache.ServerMapCopy("internal.example.")
	if !ok || len(sm) != 1 {
		t.Fatalf("stub servers are not reachable under the FQDN: found=%v n=%d", ok, len(sm))
	}
	if zones := imr.StubZones(); len(zones) != 1 || zones[0] != "internal.example." {
		t.Errorf("StubZones = %v, want [internal.example.]", zones)
	}
}

// A zone the reload adds, or changes, gets its upstreams probed, as start-up
// probes the zones it starts with. Without it a dead upstream of a newly
// configured zone was in no report at all until a query needed it: the reload
// reported the zone added, and its upstream showed no exchanges rather than
// being unreachable. A zone the reload leaves alone is not re-probed: its
// state is live and still true.
func TestReloadProbesTheZonesItAddedOrChanged(t *testing.T) {
	probedSOA := func(t *testing.T, logr *upstreamLog, zone string) bool {
		t.Helper()
		return len(logr.find(zone, dns.TypeSOA)) > 0
	}

	t.Run("added", func(t *testing.T) {
		oldAddr, oldPort, oldLog, stopOld := startTestUpstream(t)
		defer stopOld()
		newAddr, newPort, newLog, stopNew := startTestUpstream(t)
		defer stopNew()

		imr := newReloadTestImr(t)
		if _, err := imr.ReloadZones(nil, []ForwardConf{fwdConf("fwd.example.", oldAddr, oldPort)}); err != nil {
			t.Fatalf("first reload: %v", err)
		}
		waitFor(t, 2*time.Second, "the first zone probed", func() bool {
			return probedSOA(t, oldLog, "fwd.example.")
		})

		res, err := imr.ReloadZones(nil, []ForwardConf{
			fwdConf("fwd.example.", oldAddr, oldPort), // untouched
			fwdConf("other.example.", newAddr, newPort),
		})
		if err != nil {
			t.Fatalf("second reload: %v", err)
		}
		if len(res.ForwardsAdded) != 1 || res.ForwardsAdded[0] != "other.example." {
			t.Fatalf("forwards added = %v, want [other.example.]", res.ForwardsAdded)
		}
		waitFor(t, 2*time.Second, "the added zone probed", func() bool {
			return probedSOA(t, newLog, "other.example.")
		})
		if n := len(oldLog.find("fwd.example.", dns.TypeSOA)); n != 1 {
			t.Errorf("the untouched zone was probed %d times, want 1 (at its own reload)", n)
		}
	})

	t.Run("changed", func(t *testing.T) {
		oldAddr, oldPort, _, stopOld := startTestUpstream(t)
		defer stopOld()
		newAddr, newPort, newLog, stopNew := startTestUpstream(t)
		defer stopNew()

		imr := newReloadTestImr(t)
		if _, err := imr.ReloadZones(nil, []ForwardConf{fwdConf("fwd.example.", oldAddr, oldPort)}); err != nil {
			t.Fatalf("first reload: %v", err)
		}
		res, err := imr.ReloadZones(nil, []ForwardConf{fwdConf("fwd.example.", newAddr, newPort)})
		if err != nil {
			t.Fatalf("second reload: %v", err)
		}
		if len(res.ForwardsChanged) != 1 {
			t.Fatalf("forwards changed = %v, want [fwd.example.]", res.ForwardsChanged)
		}
		waitFor(t, 2*time.Second, "the changed zone's new upstream probed", func() bool {
			return probedSOA(t, newLog, "fwd.example.")
		})
	})
}

// A resolver with no cache refuses a reload with its error, before anything
// reads the cache.
func TestReloadZonesWithoutACache(t *testing.T) {
	if _, err := (&Imr{}).ReloadZones(nil, nil); err == nil {
		t.Error("ReloadZones without a cache: no error")
	}
}
