/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package tdns

import (
	"context"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

// The zone API's allow_notify (ZonePost.AllowNotify): an API secondary's own
// allow-notify, which replaces the template's or the default, survives a
// template change and a restart, and is refused when it would not pass the
// config file's rules.

// notifyAllowed is whether the zone, as it is in Zones now, takes a NOTIFY
// from src.
func notifyAllowed(t *testing.T, zone, src string) bool {
	t.Helper()
	zd, ok := Zones.Get(zone)
	if !ok {
		t.Fatalf("zone %s not in Zones", zone)
	}
	ok, _ = zd.allowNotifyDecision(netip.MustParseAddr(src))
	return ok
}

// allowNotifyTemplate is hubTemplate with an allow-notify that is not the
// zone's primary, so the tests can tell the template's list from the default.
func allowNotifyTemplate() ZoneConf {
	tmpl := hubTemplate()
	tmpl.AllowNotify = []AclEntry{{Prefix: "198.51.100.10/32", Key: NOKEY}}
	return tmpl
}

// aclPtr is an allow_notify of entries; with none, a present, empty one.
func aclPtr(entries ...AclEntry) *[]AclEntry {
	if entries == nil {
		entries = []AclEntry{}
	}
	return &entries
}

// sameAcl compares the Prefix and Key of two lists.
func sameAcl(a, b []AclEntry) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].Prefix != b[i].Prefix || a[i].Key != b[i].Key {
			return false
		}
	}
	return true
}

// On add: absent gives the default (the template's allow-notify, or the
// primaries); a list replaces it, the template's included; an empty list is
// the default too.
func TestApiAllowNotifyOnAdd(t *testing.T) {
	resetZonesForTest()
	t.Cleanup(resetZonesForTest)
	conf, _ := newTestConfigForCores(t)
	withOpKey(t, conf)
	withTestTemplates(t, map[string]ZoneConf{"hub-out": allowNotifyTemplate()})
	ctx := context.Background()
	add := func(name, template string, acl *[]AclEntry) {
		t.Helper()
		in := secondaryIn(name)
		in.Template = template
		in.AllowNotify = acl
		if _, err := conf.ProvisionDynamicZone(ctx, in, true); err != nil {
			t.Fatalf("add %s: %v", name, err)
		}
	}

	add("plain.example.com", "", nil)
	if !notifyAllowed(t, "plain.example.com.", "198.51.100.1") || notifyAllowed(t, "plain.example.com.", "192.0.2.53") {
		t.Error("absent allow_notify, no template: want accept from the primary only")
	}

	add("own.example.com", "", aclPtr(AclEntry{Prefix: "192.0.2.53/32", Key: NOKEY}, AclEntry{Prefix: "2001:db8::53/128", Key: NOKEY}))
	if !notifyAllowed(t, "own.example.com.", "192.0.2.53") || !notifyAllowed(t, "own.example.com.", "2001:db8::53") {
		t.Error("the zone's own allow_notify does not admit its entries")
	}
	if notifyAllowed(t, "own.example.com.", "198.51.100.1") {
		t.Error("with an allow_notify that does not list the primary, the primary must be refused (it replaces the default)")
	}

	add("tmpl.example.com", "hub-out", nil)
	if !notifyAllowed(t, "tmpl.example.com.", "198.51.100.10") || notifyAllowed(t, "tmpl.example.com.", "192.0.2.53") {
		t.Error("absent allow_notify with a template: want the template's allow-notify")
	}

	add("both.example.com", "hub-out", aclPtr(AclEntry{Prefix: "192.0.2.53/32", Key: NOKEY}))
	if !notifyAllowed(t, "both.example.com.", "192.0.2.53") || notifyAllowed(t, "both.example.com.", "198.51.100.10") {
		t.Error("allow_notify must replace the template's allow-notify for this zone")
	}
	zd, _ := Zones.Get("both.example.com.")
	if len(zd.AllowNotify) != 1 || zd.AllowNotify[0].Prefix != "198.51.100.10/32" {
		t.Errorf("the template's list is still the zone's base: %+v", zd.AllowNotify)
	}

	add("empty.example.com", "", aclPtr())
	if zd, _ := Zones.Get("empty.example.com."); zd.AllowNotifyOverride != nil {
		t.Errorf("an empty allow_notify on add gave the zone a list: %+v", zd.AllowNotifyOverride)
	}
	if !notifyAllowed(t, "empty.example.com.", "198.51.100.1") {
		t.Error("an empty allow_notify on add must leave the default")
	}

	// allow-notify is a secondary's.
	prim := DynamicZoneInput{Name: "prim.example.com", Type: Primary, Template: "dyn-test",
		AllowNotify: aclPtr(AclEntry{Prefix: "192.0.2.53/32", Key: NOKEY})}
	if _, err := conf.ProvisionDynamicZone(ctx, prim, true); err == nil || !strings.Contains(err.Error(), "secondary zones only") {
		t.Errorf("allow_notify on a primary add: %v, want a refusal", err)
	}
}

// On modify: absent keeps what the zone has; a list replaces it; an empty
// list clears it back to the default. A template change, or a reload that
// re-expands the template, leaves the zone's own list alone.
func TestApiAllowNotifyOnModify(t *testing.T) {
	resetZonesForTest()
	t.Cleanup(resetZonesForTest)
	conf, _ := newTestConfigForCores(t)
	withOpKey(t, conf)
	withTestTemplates(t, map[string]ZoneConf{"hub-out": allowNotifyTemplate()})
	ctx := context.Background()
	const zone = "m.example.com."
	modify := func(in DynamicZoneInput) {
		t.Helper()
		in.Name = zone
		if _, err := conf.ModifyDynamicZone(ctx, in); err != nil {
			t.Fatalf("modify: %v", err)
		}
	}

	in := secondaryIn(zone)
	in.Template = "hub-out"
	if _, err := conf.ProvisionDynamicZone(ctx, in, true); err != nil {
		t.Fatalf("add: %v", err)
	}

	modify(DynamicZoneInput{AllowNotify: aclPtr(AclEntry{Prefix: "192.0.2.53/32", Key: NOKEY})})
	if !notifyAllowed(t, zone, "192.0.2.53") || notifyAllowed(t, zone, "198.51.100.10") {
		t.Error("modify with allow_notify must replace the template's list")
	}

	// Unrelated modifies keep it: a primary change, a template change.
	modify(DynamicZoneInput{Primaries: []PeerConf{{Addr: "198.51.100.2:53", Key: NOKEY}}})
	if !notifyAllowed(t, zone, "192.0.2.53") {
		t.Error("a modify that says nothing about allow_notify dropped the zone's list")
	}
	modify(DynamicZoneInput{ClearTemplate: true})
	if !notifyAllowed(t, zone, "192.0.2.53") {
		t.Error("clearing the template dropped the zone's own allow_notify, which is not the template's")
	}
	modify(DynamicZoneInput{Template: "hub-out"})
	if !notifyAllowed(t, zone, "192.0.2.53") || notifyAllowed(t, zone, "198.51.100.10") {
		t.Error("setting a template replaced the zone's own allow_notify")
	}

	// A reload re-expands the template; the zone's own list stays.
	edited := allowNotifyTemplate()
	edited.AllowNotify = []AclEntry{{Prefix: "198.51.100.11/32", Key: NOKEY}}
	Templates["hub-out"] = edited
	if res := conf.ReapplyDynamicZoneTemplates(); res.Failed != 0 {
		t.Fatalf("reapply: %+v", res)
	}
	if !notifyAllowed(t, zone, "192.0.2.53") || notifyAllowed(t, zone, "198.51.100.11") {
		t.Error("a template re-expansion overrode the zone's own allow_notify")
	}

	// Replaced by another list.
	modify(DynamicZoneInput{AllowNotify: aclPtr(AclEntry{Prefix: "203.0.113.0/24", Key: NOKEY})})
	if !notifyAllowed(t, zone, "203.0.113.9") || notifyAllowed(t, zone, "192.0.2.53") {
		t.Error("a second allow_notify must replace the first")
	}

	// Cleared: back to the template's list as it is now.
	modify(DynamicZoneInput{AllowNotify: aclPtr()})
	zd, _ := Zones.Get(zone)
	if zd.AllowNotifyOverride != nil {
		t.Errorf("cleared, yet the zone has %+v", zd.AllowNotifyOverride)
	}
	if !notifyAllowed(t, zone, "198.51.100.11") || notifyAllowed(t, zone, "203.0.113.9") {
		t.Error("an empty allow_notify must go back to the template's allow-notify")
	}

	// Without a template, cleared means the primaries again.
	modify(DynamicZoneInput{ClearTemplate: true, AllowNotify: aclPtr(AclEntry{Prefix: "192.0.2.53/32", Key: NOKEY})})
	modify(DynamicZoneInput{AllowNotify: aclPtr()})
	if !notifyAllowed(t, zone, "198.51.100.2") || notifyAllowed(t, zone, "192.0.2.53") {
		t.Error("an empty allow_notify on a zone without a template must go back to accept-from-primaries")
	}
}

// An allow_notify that the config file's rules would refuse is refused, with
// an error that says what is wrong, and changes nothing.
func TestApiAllowNotifyInvalidRefused(t *testing.T) {
	resetZonesForTest()
	t.Cleanup(resetZonesForTest)
	conf, _ := newTestConfigForCores(t)
	withOpKey(t, conf)
	ctx := context.Background()

	for _, tc := range []struct {
		name  string
		entry AclEntry
		want  string
	}{
		{"bare IPv4 address", AclEntry{Prefix: "192.0.2.1", Key: NOKEY}, `add an explicit prefix length, e.g. "192.0.2.1/32"`},
		{"bare IPv6 address", AclEntry{Prefix: "2001:db8::1", Key: NOKEY}, `"2001:db8::1/128"`},
		{"not an address", AclEntry{Prefix: "ns.example.com", Key: NOKEY}, "bad ip-spec"},
		{"bad CIDR", AclEntry{Prefix: "192.0.2.1/33", Key: NOKEY}, "bad CIDR"},
		{"unknown TSIG key", AclEntry{Prefix: "192.0.2.1/32", Key: "no-such-key."}, `unknown key "no-such-key."`},
		{"no key", AclEntry{Prefix: "192.0.2.1/32"}, "has no Key"},
		{"no prefix", AclEntry{Key: NOKEY}, "has no Prefix"},
		{"peer reference", AclEntry{PeersRef: []string{"hub"}}, "peer references are not accepted"},
		{"legacy form", AclEntry{Prefix: "192.0.2.1/32", Key: NOKEY, Legacy: "192.0.2.1"}, "legacy"},
	} {
		in := secondaryIn("bad.example.com")
		in.AllowNotify = aclPtr(tc.entry)
		_, err := conf.ProvisionDynamicZone(ctx, in, true)
		if err == nil || !strings.Contains(err.Error(), "allow_notify") || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s on add: %v, want an allow_notify error containing %q", tc.name, err, tc.want)
		}
		if _, ok := Zones.Get("bad.example.com."); ok {
			t.Fatalf("%s: the refused add registered the zone", tc.name)
		}
	}

	// Refused on modify too, and the zone keeps its list.
	in := secondaryIn("ok.example.com")
	in.AllowNotify = aclPtr(AclEntry{Prefix: "192.0.2.53/32", Key: NOKEY})
	if _, err := conf.ProvisionDynamicZone(ctx, in, true); err != nil {
		t.Fatalf("add: %v", err)
	}
	before, _ := Zones.Get("ok.example.com.")
	if _, err := conf.ModifyDynamicZone(ctx, DynamicZoneInput{Name: "ok.example.com", AllowNotify: aclPtr(AclEntry{Prefix: "192.0.2.54", Key: NOKEY})}); err == nil {
		t.Error("a bare address on modify was accepted")
	}
	if after, _ := Zones.Get("ok.example.com."); after != before || !notifyAllowed(t, "ok.example.com.", "192.0.2.53") {
		t.Error("a refused modify changed the zone")
	}

	// BLOCKED, NOKEY, a keystore key and the request's own inline key are
	// all fine.
	in = secondaryIn("keys.example.com")
	in.TsigName, in.TsigSecret = "inline-key.", "aW5saW5lLWtleS1zZWNyZXQ="
	in.AllowNotify = aclPtr(
		AclEntry{Prefix: "192.0.2.0/24", Key: BLOCKED},
		AclEntry{Prefix: "198.51.100.0/24", Key: opKey},
		AclEntry{Prefix: "203.0.113.1/32", Key: "inline-key."},
		AclEntry{Prefix: "203.0.113.2-203.0.113.9", Key: NOKEY},
	)
	if _, err := conf.ProvisionDynamicZone(ctx, in, true); err != nil {
		t.Errorf("valid allow_notify with BLOCKED, a keystore key and the inline key: %v", err)
	}
	// The zone's allow_notify holds its keys: the keystore may not drop
	// them while the zone names them.
	if !conf.tsigKeyReferencedByZone(opKey) {
		t.Error("a key named only in a zone's allow_notify is not counted as referenced")
	}
}

// The zone's own allow-notify is persisted, for a zone with a template too
// (whose outbound lists are not), and a restart gives it back.
func TestApiAllowNotifyPersistsAcrossRestart(t *testing.T) {
	resetZonesForTest()
	t.Cleanup(resetZonesForTest)
	conf, ch := newTestConfigForCores(t)
	withOpKey(t, conf)
	withTestTemplates(t, map[string]ZoneConf{"hub-out": allowNotifyTemplate()})
	dir := t.TempDir()
	conf.DynamicZones.ConfigFile = filepath.Join(dir, "dynamic-zones.yaml")
	conf.DynamicZones.ZoneDirectory = dir
	conf.DynamicZones.Dynamic.Storage = "persistent"
	ctx := context.Background()

	own := []AclEntry{{Prefix: "192.0.2.53/32", Key: NOKEY}, {Prefix: "2001:db8::/32", Key: opKey}}
	for _, z := range []struct{ name, template string }{{"plain.example.com", ""}, {"tmpl.example.com", "hub-out"}} {
		in := secondaryIn(z.name)
		in.Template = z.template
		in.AllowNotify = aclPtr(own...)
		if _, err := conf.ProvisionDynamicZone(ctx, in, true); err != nil {
			t.Fatalf("add %s: %v", z.name, err)
		}
	}
	if _, err := conf.ProvisionDynamicZone(ctx, secondaryIn("none.example.com"), true); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(conf.DynamicZones.ConfigFile)
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(data), "allow-notify-override:"); n != 2 {
		t.Errorf("allow-notify-override written %d times, want 2 (not for the zone without one):\n%s", n, data)
	}
	if strings.Contains(string(data), "198.51.100.10/32") {
		t.Errorf("the template's allow-notify was persisted:\n%s", data)
	}

	// Restart.
	for len(ch) > 0 {
		<-ch
	}
	resetZonesForTest()
	if err := conf.LoadDynamicZoneFiles(ctx); err != nil {
		t.Fatalf("LoadDynamicZoneFiles: %v", err)
	}
	got := map[string]ZoneRefresher{}
	for len(ch) > 0 {
		zr := <-ch
		got[zr.Name] = zr
	}
	for _, name := range []string{"plain.example.com.", "tmpl.example.com."} {
		zr, ok := got[name]
		if !ok {
			t.Fatalf("%s not loaded", name)
		}
		if !sameAcl(zr.AllowNotifyOverride, own) {
			t.Errorf("%s: loaded with allow-notify-override %+v, want %+v", name, zr.AllowNotifyOverride, own)
		}
	}
	if tz := got["tmpl.example.com."]; len(tz.AllowNotify) != 1 || tz.AllowNotify[0].Prefix != "198.51.100.10/32" {
		t.Errorf("tmpl.example.com.: base allow-notify %+v, want the template's", tz.AllowNotify)
	}
	if nz := got["none.example.com."]; nz.AllowNotifyOverride != nil {
		t.Errorf("none.example.com. came back with %+v", nz.AllowNotifyOverride)
	}

	// A persisted list that no longer validates quarantines the zone, as
	// a persisted allow-notify does.
	bad := strings.Replace(string(data), "192.0.2.53/32", "192.0.2.53", 1)
	if err := os.WriteFile(conf.DynamicZones.ConfigFile, []byte(bad), 0o644); err != nil {
		t.Fatal(err)
	}
	resetZonesForTest()
	if err := conf.LoadDynamicZoneFiles(ctx); err != nil {
		t.Fatal(err)
	}
	loaded := map[string]bool{}
	for len(ch) > 0 {
		loaded[(<-ch).Name] = true
	}
	if loaded["plain.example.com."] || !loaded["none.example.com."] {
		t.Errorf("loaded %v: want the zone with the broken list skipped and the others loaded", loaded)
	}
}

// The refresh engine gives a restored zone the allow-notify its refresher
// carries.
func TestARestoredDynamicZoneKeepsItsAllowNotify(t *testing.T) {
	authApp(t)
	conf := &Config{}
	conf.Internal.KeyDB = Conf.Internal.KeyDB
	conf.Internal.RefreshZoneCh = make(chan ZoneRefresher, 1)
	conf.Internal.BumpZoneCh = make(chan BumperData, 1)
	runRefreshEngine(t, conf)

	const zone = "allow-notify.refresh.example.com."
	t.Cleanup(func() { Zones.Remove(zone) })
	own := []AclEntry{{Prefix: "192.0.2.53/32", Key: NOKEY}}
	conf.Internal.RefreshZoneCh <- ZoneRefresher{Name: zone, ZoneType: Primary, ZoneStore: MapZone,
		Zonefile: t.TempDir() + "/absent.zone", ConfigUpdate: true, AllowNotifyOverride: own}

	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		if zd, ok := Zones.Get(zone); ok {
			zd.mu.Lock()
			got := zd.AllowNotifyOverride
			zd.mu.Unlock()
			if !reflect.DeepEqual(got, own) {
				t.Errorf("restored zone has allow-notify-override %+v, want %+v", got, own)
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("the config-bearing refresh created no zone")
		}
	}
}

// Over the zone API, as a provisioning client sends it: allow_notify on add
// and modify, absent / empty / a list, and list-dynamic reports the list the
// zone decides with.
func TestApiAllowNotifyOverTheZoneAPI(t *testing.T) {
	ownerTestConf(t)
	const zone = "api.example.com."
	list := func() ZoneConf {
		t.Helper()
		resp := postZone(t, ZonePost{Command: "list-dynamic"}, &certCaller)
		if resp.Error {
			t.Fatalf("list-dynamic: %s", resp.ErrorMsg)
		}
		return resp.Zones[zone]
	}

	var add ZonePost
	body := `{"Command":"add","Zone":"api.example.com.","Primaries":[{"addr":"192.0.2.1:53","key":"NOKEY"}],` +
		`"allow_notify":[{"Prefix":"192.0.2.53/32","Key":"NOKEY"},{"Prefix":"2001:db8::53/128","Key":"NOKEY"}]}`
	if err := json.Unmarshal([]byte(body), &add); err != nil {
		t.Fatal(err)
	}
	if resp := postZone(t, add, &certCaller); resp.Error {
		t.Fatalf("add: %s", resp.ErrorMsg)
	}
	zc := list()
	if len(zc.AllowNotify) != 2 || zc.AllowNotify[0].Prefix != "192.0.2.53/32" || len(zc.AllowNotifyOverride) != 2 {
		t.Errorf("list-dynamic after add: AllowNotify %+v, AllowNotifyOverride %+v", zc.AllowNotify, zc.AllowNotifyOverride)
	}

	// A modify without allow_notify keeps it.
	if resp := postZone(t, ZonePost{Command: "modify", Zone: zone, Primaries: []PeerConf{{Addr: "192.0.2.2:53", Key: NOKEY}}}, &certCaller); resp.Error {
		t.Fatalf("modify: %s", resp.ErrorMsg)
	}
	if zc := list(); len(zc.AllowNotify) != 2 {
		t.Errorf("a modify without allow_notify changed it: %+v", zc.AllowNotify)
	}

	// An invalid one is refused with a clear message.
	var bad ZonePost
	_ = json.Unmarshal([]byte(`{"Command":"modify","Zone":"api.example.com.","allow_notify":[{"Prefix":"192.0.2.53","Key":"NOKEY"}]}`), &bad)
	if resp := postZone(t, bad, &certCaller); !resp.Error || !strings.Contains(resp.ErrorMsg, "allow_notify") || !strings.Contains(resp.ErrorMsg, "/32") {
		t.Errorf("bare address: %+v", resp)
	}

	// "allow_notify": [] clears it.
	var clear ZonePost
	_ = json.Unmarshal([]byte(`{"Command":"modify","Zone":"api.example.com.","allow_notify":[]}`), &clear)
	if clear.AllowNotify == nil || len(*clear.AllowNotify) != 0 {
		t.Fatalf(`"allow_notify": [] decoded as %v`, clear.AllowNotify)
	}
	if resp := postZone(t, clear, &certCaller); resp.Error {
		t.Fatalf("clear: %s", resp.ErrorMsg)
	}
	if zc := list(); len(zc.AllowNotify) != 0 || len(zc.AllowNotifyOverride) != 0 {
		t.Errorf("after clearing: %+v %+v", zc.AllowNotify, zc.AllowNotifyOverride)
	}
	cf, err := Conf.loadDynamicConfigFile()
	if err != nil {
		t.Fatal(err)
	}
	for _, z := range cf.Zones {
		if z.Name == zone && len(z.AllowNotifyOverride) != 0 {
			t.Errorf("the cleared list is still persisted: %+v", z.AllowNotifyOverride)
		}
	}

	// Absent and null are both "say nothing".
	for _, raw := range []string{`{"Command":"modify"}`, `{"Command":"modify","allow_notify":null}`} {
		var zp ZonePost
		if err := json.Unmarshal([]byte(raw), &zp); err != nil || zp.AllowNotify != nil {
			t.Errorf("%s decoded as %v (%v), want nil", raw, zp.AllowNotify, err)
		}
	}
	// And nothing is sent when the client leaves it out.
	b, _ := json.Marshal(ZonePost{Command: "modify", Zone: zone})
	if strings.Contains(string(b), "allow_notify") {
		t.Errorf("an absent allow_notify is sent: %s", b)
	}
	b, _ = json.Marshal(ZonePost{Command: "modify", Zone: zone, AllowNotify: aclPtr()})
	if !strings.Contains(string(b), `"allow_notify":[]`) {
		t.Errorf("an empty allow_notify is not sent as []: %s", b)
	}
}
