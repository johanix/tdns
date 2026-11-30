/*
 * Copyright (c) Johan Stenstam, johani@johani.org
 */

package tdns

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

var (
	certCaller   = ApiIdentity{Name: "provisioner", Role: RoleReadWrite, Via: ApiViaCertificate}
	socketCaller = ApiIdentity{Name: "local", Role: RoleAdmin, Via: ApiViaSocket}
)

func TestApiIdentityApiOwner(t *testing.T) {
	for _, tc := range []struct {
		id   ApiIdentity
		want string
	}{
		{certCaller, "cert:provisioner"},
		{socketCaller, ApiOwnerApi},
		{ApiIdentity{Via: ApiViaCertificate}, ApiOwnerApi}, // no name, nothing to record
	} {
		if got := tc.id.ApiOwner(); got != tc.want {
			t.Errorf("%+v: %q, want %q", tc.id, got, tc.want)
		}
		ctx := context.WithValue(context.Background(), apiIdentityKey{}, tc.id)
		if got := CallerApiOwner(ctx); got != tc.want {
			t.Errorf("CallerApiOwner(%+v): %q, want %q", tc.id, got, tc.want)
		}
	}
	if got := CallerApiOwner(context.Background()); got != ApiOwnerApi {
		t.Errorf("a path inside the daemon records %q, want api", got)
	}
}

func TestApiOwnerValues(t *testing.T) {
	for _, tc := range []struct {
		in, want string
		ok       bool
	}{
		{"", ApiOwnerConfig, true},
		{"config", ApiOwnerConfig, true},
		{"cert:provisioner", "cert:provisioner", true},
		{"api", "", false},
		{"cert:", "", false},
		// A hand-written access file may name a client so; read back
		// as written (readCertApiOwner).
		{"cert:two words", "cert:two words", true},
		{"provisioner", "", false},
	} {
		got, err := StaticApiOwner(tc.in)
		if (err == nil) != tc.ok || got != tc.want {
			t.Errorf("StaticApiOwner(%q) = %q, %v; want %q, ok=%v", tc.in, got, err, tc.want, tc.ok)
		}
	}
	for _, tc := range []struct {
		in string
		ok bool
	}{
		{"api", true}, {"cert:provisioner", true},
		{"config", false}, {"", false}, {"cert:", false}, {"cert:a\tb", false}, {"cert:two words", false}, {"cert", false},
	} {
		if err := CheckSettableApiOwner(tc.in); (err == nil) != tc.ok {
			t.Errorf("CheckSettableApiOwner(%q) = %v, want ok=%v", tc.in, err, tc.ok)
		}
	}
	for _, tc := range []struct {
		in, want string
		ok       bool
	}{
		{"", ApiOwnerApi, true},
		{"api", ApiOwnerApi, true},
		{"cert:provisioner", "cert:provisioner", true},
		{"config", ApiOwnerApi, false}, // reported, and grants nothing
		{"cert:", ApiOwnerApi, false},
		// Recorded by a client a hand-written access file names so: kept,
		// or a rewrite would hand its zone to api.
		{"cert:batch client", "cert:batch client", true},
	} {
		got, err := dynamicApiOwner(tc.in)
		if (err == nil) != tc.ok || got != tc.want {
			t.Errorf("dynamicApiOwner(%q) = %q, %v; want %q, ok=%v", tc.in, got, err, tc.want, tc.ok)
		}
	}
}

// A config-file zone is the config's unless its own config hands it to a
// certificate client. A value the daemon does not accept quarantines the zone
// like any other invalid zone setting, and grants nothing. A reload that
// removes or breaks a grant takes it away.
func TestStaticZoneApiOwner(t *testing.T) {
	resetZonesForTest()
	t.Cleanup(resetZonesForTest)
	zone := func(name, owner string) ZoneConf {
		return ZoneConf{Name: name, Type: "primary", Store: "map", Zonefile: "/nonexistent", ApiOwner: owner}
	}
	conf := &Config{Zones: []ZoneConf{
		zone("plain.example.", ""),
		zone("explicit.example.", "config"),
		zone("granted.example.", "cert:provisioner"),
		zone("api.example.", "api"),
		zone("noname.example.", "cert:"),
		zone("junk.example.", "provisioner"),
	}}
	conf.Internal.RefreshZoneCh = make(chan ZoneRefresher, 32)

	_, broken, err := conf.ParseZones(context.Background(), false)
	if err != nil {
		t.Fatalf("ParseZones: %v", err)
	}
	isBroken := map[string]bool{}
	for _, z := range broken {
		isBroken[z] = true
	}
	for name, want := range map[string]string{
		"plain.example.":    ApiOwnerConfig,
		"explicit.example.": ApiOwnerConfig,
		"granted.example.":  "cert:provisioner",
		"api.example.":      ApiOwnerConfig,
		"noname.example.":   ApiOwnerConfig,
		"junk.example.":     ApiOwnerConfig,
	} {
		zd, ok := Zones.Get(name)
		if !ok {
			t.Fatalf("%s not registered", name)
		}
		if got := zd.EffectiveApiOwner(); got != want {
			t.Errorf("%s: API owner %q, want %q", name, got, want)
		}
		wantBroken := name == "api.example." || name == "noname.example." || name == "junk.example."
		if isBroken[name] != wantBroken {
			t.Errorf("%s: broken=%v, want %v", name, isBroken[name], wantBroken)
		}
		if wantBroken && (!zd.HasError(ConfigError) || !strings.Contains(zd.ErrorMsg, "api-owner")) {
			t.Errorf("%s: want a ConfigError naming api-owner, got %q", name, zd.ErrorMsg)
		}
	}

	conf.Zones = []ZoneConf{zone("granted.example.", "cert:")}
	if _, _, err := conf.ParseZones(context.Background(), true); err != nil {
		t.Fatalf("reload: %v", err)
	}
	zd, _ := Zones.Get("granted.example.")
	if got := zd.EffectiveApiOwner(); got != ApiOwnerConfig {
		t.Errorf("a grant the reload broke still in force: %q", got)
	}
	conf.Zones = []ZoneConf{zone("granted.example.", "cert:provisioner")}
	if _, _, err := conf.ParseZones(context.Background(), true); err != nil {
		t.Fatalf("reload: %v", err)
	}
	if got := zd.EffectiveApiOwner(); got != "cert:provisioner" || zd.HasError(ConfigError) {
		t.Errorf("a repaired grant: owner %q, error %q", got, zd.ErrorMsg)
	}
	conf.Zones = []ZoneConf{zone("granted.example.", "")}
	if _, _, err := conf.ParseZones(context.Background(), true); err != nil {
		t.Fatalf("reload: %v", err)
	}
	if got := zd.EffectiveApiOwner(); got != ApiOwnerConfig {
		t.Errorf("a grant the reload removed still in force: %q", got)
	}
}

// A grant on a template would hand over every zone stamped from it, the
// dynamic ones included.
func TestTemplateDoesNotHandOutApiOwner(t *testing.T) {
	tmpl := ZoneConf{Name: "t", Type: "secondary", ApiOwner: "cert:provisioner"}
	got, err := ExpandTemplate(ZoneConf{Name: "z.example.", Template: "t"}, &tmpl, AppTypeAuth)
	if err != nil {
		t.Fatal(err)
	}
	if got.ApiOwner != "" {
		t.Errorf("the zone took the template's api-owner: %q", got.ApiOwner)
	}
	if got.Type != "secondary" {
		t.Errorf("the rest of the template did not apply: %+v", got)
	}
}

// ownerTestConf points the global Conf, which the API handlers use, at a
// persistent dynamic config in a temporary directory and a keystore, and
// puts it back afterwards.
func ownerTestConf(t *testing.T) string {
	t.Helper()
	resetZonesForTest()
	t.Cleanup(resetZonesForTest)
	saved := Conf.DynamicZones
	prevCh, prevKdb, prevTsig, prevAccess := Conf.Internal.RefreshZoneCh, Conf.Internal.KeyDB, Conf.Internal.TsigKeyStore, Conf.Internal.ApiAccess
	t.Cleanup(func() {
		Conf.DynamicZones = saved
		Conf.Internal.RefreshZoneCh, Conf.Internal.KeyDB, Conf.Internal.TsigKeyStore, Conf.Internal.ApiAccess = prevCh, prevKdb, prevTsig, prevAccess
	})
	dir := t.TempDir()
	Conf.DynamicZones.ConfigFile = filepath.Join(dir, "dynamic-zones.yaml")
	Conf.DynamicZones.ZoneDirectory = dir
	Conf.DynamicZones.Dynamic.Allowed = ZoneTypeList{"secondary"}
	Conf.DynamicZones.Dynamic.Storage = "persistent"
	Conf.Internal.RefreshZoneCh = make(chan ZoneRefresher, 64)
	Conf.Internal.KeyDB = newTestKeyDB(t)
	Conf.Internal.TsigKeyStore = NewTsigKeyStore()
	Conf.Internal.ApiAccess = nil
	return dir
}

// postZone sends zp to the /zone handler as id (nil: no identity, as from a
// path inside the daemon).
func postZone(t *testing.T, zp ZonePost, id *ApiIdentity) ZoneResponse {
	t.Helper()
	body, err := json.Marshal(zp)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/zone", bytes.NewReader(body))
	if id != nil {
		req = req.WithContext(context.WithValue(req.Context(), apiIdentityKey{}, *id))
	}
	rec := httptest.NewRecorder()
	APIzone(&AppDetails{Name: "tdns-auth"}, Conf.Internal.RefreshZoneCh, Conf.Internal.KeyDB)(rec, req)
	var resp ZoneResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decoding response: %v\n%s", err, rec.Body.String())
	}
	return resp
}

// persistedOwners is the api-owner of each entry of the dynamic config.
func persistedOwners(t *testing.T) map[string]string {
	t.Helper()
	cf, err := Conf.loadDynamicConfigFile()
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, z := range cf.Zones {
		out[z.Name] = z.ApiOwner
	}
	return out
}

func secondaryAdd(zone string) ZonePost {
	return ZonePost{Command: "add", Zone: zone, Primaries: []PeerConf{{Addr: "192.0.2.1:53", Key: NOKEY}}}
}

// zone add records the caller's API owner: a certificate client's name, and
// "api" for the socket and a request without an identity. The
// owner is in the dynamic config and in both listings, and a modify keeps it.
func TestZoneAddRecordsTheCallersApiOwner(t *testing.T) {
	ownerTestConf(t)
	for zone, id := range map[string]*ApiIdentity{
		"cert.example.":   &certCaller,
		"socket.example.": &socketCaller,
		"none.example.":   nil,
	} {
		if resp := postZone(t, secondaryAdd(zone), id); resp.Error {
			t.Fatalf("add %s: %s", zone, resp.ErrorMsg)
		}
	}
	want := map[string]string{
		"cert.example.":   "cert:provisioner",
		"socket.example.": ApiOwnerApi,
		"none.example.":   ApiOwnerApi,
	}
	persisted := persistedOwners(t)
	for zone, owner := range want {
		zd, ok := Zones.Get(zone)
		if !ok {
			t.Fatalf("%s not registered", zone)
		}
		if got := zd.EffectiveApiOwner(); got != owner {
			t.Errorf("%s: API owner %q, want %q", zone, got, owner)
		}
		if persisted[zone] != owner {
			t.Errorf("%s: dynamic config has api-owner %q, want %q", zone, persisted[zone], owner)
		}
	}

	dyn := postZone(t, ZonePost{Command: "list-dynamic"}, &socketCaller)
	all := postZone(t, ZonePost{Command: "list-zones"}, &socketCaller)
	for zone, owner := range want {
		if got := dyn.Zones[zone].ApiOwner; got != owner {
			t.Errorf("list-dynamic %s: %q, want %q", zone, got, owner)
		}
		if got := all.Zones[zone].ApiOwner; got != owner {
			t.Errorf("list-zones %s: %q, want %q", zone, got, owner)
		}
	}

	mod := ZonePost{Command: "modify", Zone: "cert.example.", Primaries: []PeerConf{{Addr: "192.0.2.9:53", Key: NOKEY}}}
	if resp := postZone(t, mod, &socketCaller); resp.Error {
		t.Fatalf("modify: %s", resp.ErrorMsg)
	}
	zd, _ := Zones.Get("cert.example.")
	if got := zd.EffectiveApiOwner(); got != "cert:provisioner" {
		t.Errorf("a modify by the socket changed the API owner to %q", got)
	}
	if got := persistedOwners(t)["cert.example."]; got != "cert:provisioner" {
		t.Errorf("after the modify the dynamic config has %q", got)
	}
}

// An inline TSIG key that zone add puts into the keystore is the caller's.
// The same key named again by another caller is a no-op and keeps its owner.
func TestInlineTsigKeyTakesTheCallersApiOwner(t *testing.T) {
	ownerTestConf(t)
	add := func(zone string, id *ApiIdentity) {
		t.Helper()
		zp := secondaryAdd(zone)
		zp.TsigName, zp.TsigSecret = "inline-owner.", b64Secret16
		if resp := postZone(t, zp, id); resp.Error {
			t.Fatalf("add %s: %s", zone, resp.ErrorMsg)
		}
	}
	add("tsig1.example.", &certCaller)
	row, err := getTsigKeystoreByName(Conf.Internal.KeyDB, "inline-owner.")
	if err != nil {
		t.Fatal(err)
	}
	if row.Owner != "cert:provisioner" || row.Creator != "inline-zone" {
		t.Errorf("inline key: owner %q creator %q, want cert:provisioner and inline-zone", row.Owner, row.Creator)
	}
	add("tsig2.example.", &socketCaller)
	if row, _ := getTsigKeystoreByName(Conf.Internal.KeyDB, "inline-owner."); row.Owner != "cert:provisioner" {
		t.Errorf("an identical key named again took owner %q", row.Owner)
	}
}

// zone setowner: an API-created zone takes the new owner, in memory and in
// the dynamic config, and keeps it across a load of that config. A
// config-file zone, a catalog member and a bad value are refused; an owner
// the access file has no client for is set, with a warning.
func TestZoneSetOwner(t *testing.T) {
	if got := RequiredApiRole("/api/v1/zone", "setowner", "", false); got != RoleAdmin {
		t.Errorf("zone setowner needs %v, want admin", got)
	}
	ownerTestConf(t)
	if resp := postZone(t, secondaryAdd("dyn.example."), &socketCaller); resp.Error {
		t.Fatalf("add: %s", resp.ErrorMsg)
	}
	setowner := func(zone, owner string) ZoneResponse {
		t.Helper()
		return postZone(t, ZonePost{Command: "setowner", Zone: zone, ApiOwner: owner}, &socketCaller)
	}

	resp := setowner("dyn.example.", "cert:provisioner")
	if resp.Error {
		t.Fatalf("setowner: %s", resp.ErrorMsg)
	}
	if resp.Msg != "zone dyn.example.: API owner cert:provisioner (was api)" || len(resp.Warnings) != 0 {
		t.Errorf("setowner said %q, warnings %q", resp.Msg, resp.Warnings)
	}
	zd, _ := Zones.Get("dyn.example.")
	if got := zd.EffectiveApiOwner(); got != "cert:provisioner" {
		t.Errorf("in memory: %q", got)
	}
	if got := persistedOwners(t)["dyn.example."]; got != "cert:provisioner" {
		t.Errorf("in the dynamic config: %q", got)
	}
	if resp := setowner("dyn.example.", "cert:provisioner"); resp.Error || !strings.Contains(resp.Msg, "already") {
		t.Errorf("the same owner again: %q %q", resp.Msg, resp.ErrorMsg)
	}

	// Loaded again, as at a restart.
	resetZonesForTest()
	ch := make(chan ZoneRefresher, 8)
	Conf.Internal.RefreshZoneCh = ch
	if err := Conf.LoadDynamicZoneFiles(context.Background()); err != nil {
		t.Fatal(err)
	}
	if zr := <-ch; zr.Name != "dyn.example." || zr.ApiOwner != "cert:provisioner" {
		t.Errorf("loaded back: %s with API owner %q", zr.Name, zr.ApiOwner)
	}

	// Back to the operators, and an owner no client of the access file has.
	dyn := &ZoneData{ZoneName: "dyn2.example.", ZoneType: Secondary, Options: map[ZoneOption]bool{OptApiManagedZone: true}}
	Zones.Set("dyn2.example.", dyn)
	Conf.Internal.ApiAccess = &apiAccessHolder{}
	Conf.Internal.ApiAccess.p.Store(newAccessState("/access.yaml", &AccessFile{Clients: []AccessClient{
		{Name: "provisioner", Pin: "pin1", Role: "read-write"}}}, nil))
	if resp := setowner("dyn2.example.", "cert:provisioner"); resp.Error || len(resp.Warnings) != 0 {
		t.Errorf("an enrolled client: %q %q %q", resp.Msg, resp.ErrorMsg, resp.Warnings)
	}
	resp = setowner("dyn2.example.", "cert:nobody")
	if resp.Error || len(resp.Warnings) != 1 || !strings.Contains(resp.Warnings[0], `no client "nobody"`) {
		t.Errorf("an unknown client: %q %q %q", resp.Msg, resp.ErrorMsg, resp.Warnings)
	}
	if got := dyn.EffectiveApiOwner(); got != "cert:nobody" {
		t.Errorf("an unknown client is set anyway; owner %q", got)
	}
	if resp := setowner("dyn2.example.", "api"); resp.Error || dyn.EffectiveApiOwner() != ApiOwnerApi {
		t.Errorf("back to api: %q %q", resp.Msg, resp.ErrorMsg)
	}

	static := &ZoneData{ZoneName: "static.example.", ZoneType: Primary, Options: map[ZoneOption]bool{}}
	static.fromStaticConfig.Store(true)
	Zones.Set("static.example.", static)
	member := &ZoneData{ZoneName: "member.example.", ZoneType: Secondary, SourceCatalog: "cat.example.",
		Options: map[ZoneOption]bool{OptAutomaticZone: true}}
	Zones.Set("member.example.", member)
	for _, tc := range []struct{ zone, owner, want string }{
		{"static.example.", "cert:provisioner", "set api-owner: in its config"},
		{"member.example.", "cert:provisioner", "catalog zone cat.example."},
		{"dyn2.example.", "config", "use api or cert:<name>"},
		{"dyn2.example.", "cert:", "client name is empty"},
		{"nowhere.example.", "api", "not found"},
	} {
		resp := setowner(tc.zone, tc.owner)
		if !resp.Error || !strings.Contains(resp.ErrorMsg, tc.want) {
			t.Errorf("setowner %s %s: error=%v %q, want one containing %q", tc.zone, tc.owner, resp.Error, resp.ErrorMsg, tc.want)
		}
	}
	if got := static.EffectiveApiOwner(); got != ApiOwnerConfig {
		t.Errorf("a refused setowner changed the static zone's owner to %q", got)
	}
}

// setOwnerAtTheDynamicConfigLock starts a zone setowner of zone to owner
// while the caller holds dynamicConfigMutex, and returns once it waits for
// that lock: it holds templateApplyMu, so the lock it waits for is the
// other one. done gets what it returns.
func setOwnerAtTheDynamicConfigLock(t *testing.T, zone, owner string) (done <-chan error) {
	t.Helper()
	ch := make(chan error, 1)
	go func() {
		_, _, err := Conf.SetZoneApiOwner(zone, owner)
		ch <- err
	}()
	deadline := time.Now().Add(5 * time.Second)
	buf := make([]byte, 1<<20)
	for {
		select {
		case err := <-ch:
			t.Fatalf("setowner returned while the test held dynamicConfigMutex: %v", err)
		default:
		}
		if templateApplyMu.TryLock() {
			templateApplyMu.Unlock()
		} else {
			n := runtime.Stack(buf, true)
			for n == len(buf) {
				buf = make([]byte, 2*len(buf))
				n = runtime.Stack(buf, true)
			}
			for _, g := range strings.Split(string(buf[:n]), "\n\n") {
				if strings.Contains(g, ".SetZoneApiOwner(") && strings.Contains(g, "Mutex).Lock(") {
					return ch
				}
			}
		}
		if time.Now().After(deadline) {
			t.Fatal("setowner never waited for dynamicConfigMutex")
		}
		time.Sleep(time.Millisecond)
	}
}

// holdDynamicConfigLock takes dynamicConfigMutex for the test; the
// function it returns lets go of it, and runs at the end if the test has
// not called it.
func holdDynamicConfigLock(t *testing.T) (unlock func()) {
	t.Helper()
	dynamicConfigMutex.Lock()
	held := true
	unlock = func() {
		if held {
			held = false
			dynamicConfigMutex.Unlock()
		}
	}
	t.Cleanup(unlock)
	return unlock
}

// zone setowner gives the zone its new owner only under dynamicConfigMutex,
// the lock under which every writer of the dynamic config takes its
// snapshot of the zones: while another writer holds it, the zone keeps the
// owner it has. Once the lock is free the setowner completes.
func TestZoneSetOwnerWaitsForTheDynamicConfigLockBeforeStaging(t *testing.T) {
	ownerTestConf(t)
	if resp := postZone(t, secondaryAdd("dyn.example."), &socketCaller); resp.Error {
		t.Fatalf("add: %s", resp.ErrorMsg)
	}
	zd, _ := Zones.Get("dyn.example.")

	unlock := holdDynamicConfigLock(t)
	done := setOwnerAtTheDynamicConfigLock(t, "dyn.example.", "cert:provisioner")
	during := zd.EffectiveApiOwner()
	unlock()
	if during != ApiOwnerApi {
		t.Errorf("API owner %q while setowner waited for dynamicConfigMutex, want %q: staged before the lock", during, ApiOwnerApi)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("setowner, once the lock was free: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("setowner did not complete once the lock was free")
	}
	if got := zd.EffectiveApiOwner(); got != "cert:provisioner" {
		t.Errorf("in memory: %q", got)
	}
	if got := persistedOwners(t)["dyn.example."]; got != "cert:provisioner" {
		t.Errorf("in the dynamic config: %q", got)
	}
}

// A setowner whose write fails leaves the zone's owner as it was, in
// memory and in the dynamic config, also when another writer of the
// dynamic config (a catalog update, a refresh, an API add or delete) went
// first while the setowner waited for the lock. Had the new owner been
// staged before the lock, that writer would have put it on disk, and the
// setowner's rollback would have taken it back in memory only: reported
// as unchanged, and back at the next restart.
func TestAFailedSetOwnerLeavesTheZoneAndTheFileAsTheyWere(t *testing.T) {
	ownerTestConf(t)
	if resp := postZone(t, secondaryAdd("dyn.example."), &socketCaller); resp.Error {
		t.Fatalf("add: %s", resp.ErrorMsg)
	}
	zd, _ := Zones.Get("dyn.example.")
	if got := persistedOwners(t)["dyn.example."]; got != ApiOwnerApi {
		t.Fatalf("setup: the dynamic config has API owner %q, want %q", got, ApiOwnerApi)
	}
	t.Cleanup(func() {
		dynamicConfigMutex.Lock()
		dynamicConfigBroken = false
		dynamicConfigMutex.Unlock()
	})

	unlock := holdDynamicConfigLock(t)
	done := setOwnerAtTheDynamicConfigLock(t, "dyn.example.", "cert:provisioner")
	// The other writer, with the lock: it writes the zones as they are.
	// Then the setowner's own write fails.
	err := Conf.writeDynamicConfigFileLocked(Conf.getDynamicZonesFromZonesMap())
	dynamicConfigBroken = true
	unlock()
	if err != nil {
		t.Fatalf("the other writer: %v", err)
	}
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "API owner unchanged") {
			t.Fatalf("setowner with a failed write: %v, want API owner unchanged", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("setowner did not return once the lock was free")
	}
	if got := zd.EffectiveApiOwner(); got != ApiOwnerApi {
		t.Errorf("in memory: %q after a failed setowner, want %q", got, ApiOwnerApi)
	}
	if got := persistedOwners(t)["dyn.example."]; got != ApiOwnerApi {
		t.Errorf("the dynamic config has API owner %q after a failed setowner, want %q: a restart would bring it back", got, ApiOwnerApi)
	}
}

// A setowner whose write is in place but could not be synced to disk
// (errDynamicConfigNotSynced) stands, as an add or a modify does: the file
// names the new owner, and rolling it back in memory would leave the two
// apart. It is reported as done, with a warning that a crash could undo
// it, each line within 72 characters as the CLI prints it.
func TestASetOwnerNotSyncedToDiskStandsWithAWarning(t *testing.T) {
	ownerTestConf(t)
	if resp := postZone(t, secondaryAdd("dyn.example."), &socketCaller); resp.Error {
		t.Fatalf("add: %s", resp.ErrorMsg)
	}
	prev := syncDynamicConfigDir
	syncDynamicConfigDir = func(string) error { return errors.New("sync refused by the test") }
	t.Cleanup(func() { syncDynamicConfigDir = prev })

	resp := postZone(t, ZonePost{Command: "setowner", Zone: "dyn.example.", ApiOwner: "cert:provisioner"}, &socketCaller)
	if resp.Error {
		t.Fatalf("a setowner in place but not synced returned an error: %s", resp.ErrorMsg)
	}
	if resp.Msg != "zone dyn.example.: API owner cert:provisioner (was api)" {
		t.Errorf("setowner said %q", resp.Msg)
	}
	if len(resp.Warnings) != 1 || !strings.Contains(resp.Warnings[0], "a crash could bring back the old owner") {
		t.Errorf("warnings %q, want one that a crash could undo it", resp.Warnings)
	}
	for _, line := range append([]string{resp.Msg}, resp.Warnings...) {
		if len("warning: "+line) > 72 {
			t.Errorf("longer than 72 characters as printed: %q", line)
		}
	}
	zd, _ := Zones.Get("dyn.example.")
	if got := zd.EffectiveApiOwner(); got != "cert:provisioner" {
		t.Errorf("in memory: %q, want the new owner kept", got)
	}
	if got := persistedOwners(t)["dyn.example."]; got != "cert:provisioner" {
		t.Errorf("in the dynamic config: %q", got)
	}
}

// The same setowner again, after one whose write was not synced to disk,
// writes the dynamic config again instead of answering "already": it
// repeats the warning while the sync fails, and says so once it is synced.
// After that it is the no-op it always was, and writes nothing.
func TestASetOwnerAgainAfterANotSyncedOneWritesAgain(t *testing.T) {
	ownerTestConf(t)
	if resp := postZone(t, secondaryAdd("dyn.example."), &socketCaller); resp.Error {
		t.Fatalf("add: %s", resp.ErrorMsg)
	}
	failSync := true
	prev := syncDynamicConfigDir
	syncDynamicConfigDir = func(dir string) error {
		if failSync {
			return errors.New("sync refused by the test")
		}
		return prev(dir)
	}
	t.Cleanup(func() { syncDynamicConfigDir = prev })
	writes := func() uint64 {
		dynamicConfigMutex.Lock()
		defer dynamicConfigMutex.Unlock()
		return dynamicConfigWrites
	}
	setowner := func() ZoneResponse {
		t.Helper()
		resp := postZone(t, ZonePost{Command: "setowner", Zone: "dyn.example.", ApiOwner: "cert:provisioner"}, &socketCaller)
		if resp.Error {
			t.Fatalf("setowner: %s", resp.ErrorMsg)
		}
		return resp
	}
	notSynced := func(resp ZoneResponse) bool {
		return len(resp.Warnings) == 1 && strings.Contains(resp.Warnings[0], "a crash could bring back the old owner")
	}

	if resp := setowner(); !notSynced(resp) {
		t.Fatalf("the first setowner: %q %q, want a not-synced warning", resp.Msg, resp.Warnings)
	}
	before := writes()
	if resp := setowner(); !notSynced(resp) || resp.Msg != "zone dyn.example.: API owner already cert:provisioner" {
		t.Errorf("again, still not synced: %q %q, want the warning repeated", resp.Msg, resp.Warnings)
	}
	if writes() == before {
		t.Error("again, still not synced: the dynamic config was not written again")
	}

	failSync = false
	if resp := setowner(); len(resp.Warnings) != 0 || resp.Msg != "zone dyn.example.: API owner already cert:provisioner (now synced)" {
		t.Errorf("again, synced: %q %q", resp.Msg, resp.Warnings)
	}
	before = writes()
	if resp := setowner(); len(resp.Warnings) != 0 || resp.Msg != "zone dyn.example.: API owner already cert:provisioner" {
		t.Errorf("again, on disk: %q %q", resp.Msg, resp.Warnings)
	}
	if writes() != before {
		t.Error("again, on disk: the dynamic config was written")
	}
	if got := persistedOwners(t)["dyn.example."]; got != "cert:provisioner" {
		t.Errorf("in the dynamic config: %q", got)
	}
}

// zone setowner puts the new owner in force only once the dynamic config
// that names it is written. While it is written, the zone has the owner it
// had, for every reader of it (the application scope checks read it with
// no lock), so a write that fails takes back nothing anyone could have
// acted on.
func TestZoneSetOwnerIsInForceOnlyOnceWritten(t *testing.T) {
	ownerTestConf(t)
	if resp := postZone(t, secondaryAdd("dyn.example."), &socketCaller); resp.Error {
		t.Fatalf("add: %s", resp.ErrorMsg)
	}
	zd, _ := Zones.Get("dyn.example.")
	var during, written string
	failWrite := false
	testHookApiOwnerWriting = func(z *ZoneData, zones []ZoneConf) {
		during = z.EffectiveApiOwner()
		for _, zc := range zones {
			if zc.Name == "dyn.example." {
				written = zc.ApiOwner
			}
		}
		// Under dynamicConfigMutex, which guards it.
		dynamicConfigBroken = failWrite
	}
	t.Cleanup(func() {
		testHookApiOwnerWriting = nil
		dynamicConfigMutex.Lock()
		dynamicConfigBroken = false
		dynamicConfigMutex.Unlock()
	})

	if _, _, err := Conf.SetZoneApiOwner("dyn.example.", "cert:provisioner"); err != nil {
		t.Fatalf("setowner: %v", err)
	}
	if written != "cert:provisioner" {
		t.Errorf("the write named API owner %q, want cert:provisioner", written)
	}
	if during != ApiOwnerApi {
		t.Errorf("API owner %q while the dynamic config was written, want %q: in force before it is on disk", during, ApiOwnerApi)
	}
	if got := zd.EffectiveApiOwner(); got != "cert:provisioner" {
		t.Errorf("after the write: %q", got)
	}

	// A write that fails: the zone never had the owner it would have named.
	failWrite = true
	if _, _, err := Conf.SetZoneApiOwner("dyn.example.", "cert:other"); err == nil || !strings.Contains(err.Error(), "API owner unchanged") {
		t.Fatalf("setowner with a failed write: %v, want API owner unchanged", err)
	}
	if during != "cert:provisioner" {
		t.Errorf("API owner %q during a write that failed, want cert:provisioner", during)
	}
	if got := zd.EffectiveApiOwner(); got != "cert:provisioner" {
		t.Errorf("after a failed write: %q", got)
	}
	if got := persistedOwners(t)["dyn.example."]; got != "cert:provisioner" {
		t.Errorf("the dynamic config has API owner %q after a failed setowner", got)
	}
}

// A catalog member has its catalog zone's API owner, looked up when asked:
// a new owner of the catalog zone is the member's at once. It records none
// of its own in the dynamic config.
func TestCatalogMemberFollowsItsCatalogZone(t *testing.T) {
	resetZonesForTest()
	t.Cleanup(resetZonesForTest)
	cat := &ZoneData{ZoneName: "cat.example.", Options: map[ZoneOption]bool{OptCatalogZone: true}}
	cat.setApiOwner("cert:provisioner")
	Zones.Set("cat.example.", cat)
	member := &ZoneData{ZoneName: "m.example.", ZoneType: Secondary, SourceCatalog: "cat.example.",
		Options: map[ZoneOption]bool{OptAutomaticZone: true}}
	Zones.Set("m.example.", member)

	if got := member.EffectiveApiOwner(); got != "cert:provisioner" {
		t.Errorf("member: %q, want its catalog zone's", got)
	}
	cat.setApiOwner(ApiOwnerApi)
	if got := member.EffectiveApiOwner(); got != ApiOwnerApi {
		t.Errorf("after the catalog zone's change: %q", got)
	}
	if zc := zoneDataToZoneConf(member, "/tmp"); zc.ApiOwner != "" || zc.SourceCatalog != "cat.example." {
		t.Errorf("persisted member: api-owner %q, catalog %q", zc.ApiOwner, zc.SourceCatalog)
	}
	if owner, ok := ZoneApiOwner("m.example"); !ok || owner != ApiOwnerApi {
		t.Errorf("ZoneApiOwner: %q %v", owner, ok)
	}

	// A static catalog zone hands its members to the client it is granted to.
	cat.fromStaticConfig.Store(true)
	cat.setApiOwner("cert:other")
	if got := member.EffectiveApiOwner(); got != "cert:other" {
		t.Errorf("member of a granted static catalog: %q", got)
	}

	Zones.Remove("cat.example.")
	if got := member.EffectiveApiOwner(); got != ApiOwnerApi {
		t.Errorf("member of a catalog zone not served here: %q, want api", got)
	}
	// The config file took the member over: the config's.
	member.fromStaticConfig.Store(true)
	member.setApiOwner(ApiOwnerConfig)
	if got := member.EffectiveApiOwner(); got != ApiOwnerConfig {
		t.Errorf("a member the config took over: %q", got)
	}
	if _, ok := ZoneApiOwner("gone.example."); ok {
		t.Error("ZoneApiOwner found a zone that is not served")
	}
}

// The boot path: each entry's API owner and catalog reach the refresher
// (and so the zone the refresh engine builds). No api-owner is "api", a
// catalog member records none, and a value the daemon would not write is
// read as "api".
func TestLoadDynamicZoneFilesCarriesApiOwners(t *testing.T) {
	resetZonesForTest()
	t.Cleanup(resetZonesForTest)
	conf, ch := newTestConfigForCores(t)
	dir := t.TempDir()
	conf.DynamicZones.ConfigFile = filepath.Join(dir, "dynamic-zones.yaml")
	conf.DynamicZones.ZoneDirectory = dir
	entry := func(name, extra string) string {
		return "  - name: " + name + "\n    type: secondary\n    store: map\n" + extra +
			"    primaries:\n      - addr: 198.51.100.1:53\n        key: NOKEY\n"
	}
	yaml := "zones:\n" +
		entry("granted.example.", "    apimanaged: true\n    api-owner: cert:provisioner\n") +
		entry("old.example.", "    apimanaged: true\n") +
		entry("member.example.", "    sourcecatalog: cat.example.\n    api-owner: cert:provisioner\n") +
		entry("damaged.example.", "    apimanaged: true\n    api-owner: config\n")
	if err := os.WriteFile(conf.DynamicZones.ConfigFile, []byte(yaml), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := conf.LoadDynamicZoneFiles(context.Background()); err != nil {
		t.Fatal(err)
	}
	got := map[string]ZoneRefresher{}
	for len(ch) > 0 {
		zr := <-ch
		got[zr.Name] = zr
	}
	for name, want := range map[string][2]string{
		"granted.example.": {"cert:provisioner", ""},
		"old.example.":     {ApiOwnerApi, ""},
		"member.example.":  {"", "cat.example."},
		"damaged.example.": {ApiOwnerApi, ""},
	} {
		zr, ok := got[name]
		if !ok {
			t.Fatalf("%s not enqueued", name)
		}
		if zr.ApiOwner != want[0] || zr.SourceCatalog != want[1] {
			t.Errorf("%s: API owner %q catalog %q, want %q %q", name, zr.ApiOwner, zr.SourceCatalog, want[0], want[1])
		}
	}
}

// The zone the refresh engine builds from such a refresher has them.
func TestARestoredDynamicZoneKeepsItsApiOwnerAndCatalog(t *testing.T) {
	authApp(t)
	conf := &Config{}
	conf.Internal.KeyDB = Conf.Internal.KeyDB
	conf.Internal.RefreshZoneCh = make(chan ZoneRefresher, 2)
	conf.Internal.BumpZoneCh = make(chan BumperData, 1)
	runRefreshEngine(t, conf)

	const owned, member = "owned.refresh.example.", "member.refresh.example."
	t.Cleanup(func() { Zones.Remove(owned); Zones.Remove(member) })
	conf.Internal.RefreshZoneCh <- ZoneRefresher{Name: owned, ZoneType: Primary, ZoneStore: MapZone,
		Zonefile: t.TempDir() + "/absent.zone", ConfigUpdate: true, ApiOwner: "cert:provisioner"}
	conf.Internal.RefreshZoneCh <- ZoneRefresher{Name: member, ZoneType: Primary, ZoneStore: MapZone,
		Zonefile: t.TempDir() + "/absent.zone", ConfigUpdate: true, SourceCatalog: "cat.refresh.example.",
		Options: map[ZoneOption]bool{OptAutomaticZone: true}}

	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		zo, ok1 := Zones.Get(owned)
		zm, ok2 := Zones.Get(member)
		if ok1 && ok2 {
			if got := zo.recordedApiOwner(); got != "cert:provisioner" {
				t.Errorf("restored zone records API owner %q", got)
			}
			if zm.SourceCatalog != "cat.refresh.example." || zm.recordedApiOwner() != "" {
				t.Errorf("restored member: catalog %q, owner %q", zm.SourceCatalog, zm.recordedApiOwner())
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("the config-bearing refreshes created no zones")
		}
	}
}

// keystore tsig-mgmt add, generate and import give a new key the caller's
// API owner unless the request names one.
func TestKeystoreTsigOwnerDefaultsToTheCaller(t *testing.T) {
	kdb := newTestKeyDB(t)
	conf := &Config{}
	conf.Internal.KeyDB = kdb
	conf.Internal.TsigKeyStore = NewTsigKeyStore()
	handler := kdb.APIkeystore(conf)
	post := func(kp KeystorePost, id ApiIdentity) {
		t.Helper()
		body, _ := json.Marshal(kp)
		req := httptest.NewRequest(http.MethodPost, "/api/v1/keystore", bytes.NewReader(body))
		req = req.WithContext(context.WithValue(req.Context(), apiIdentityKey{}, id))
		rec := httptest.NewRecorder()
		handler(rec, req)
		var resp KeystoreResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil || resp.Error {
			t.Fatalf("%s: %v %s", kp.SubCommand, err, resp.ErrorMsg)
		}
	}
	tsig := func(sub, name, owner string) KeystorePost {
		return KeystorePost{Command: "tsig-mgmt", SubCommand: sub, TsigKeyname: name,
			TsigAlgorithm: "hmac-sha256", TsigSecret: b64Secret16, Owner: owner}
	}
	post(tsig("add", "added.", ""), certCaller)
	post(tsig("generate", "generated.", ""), socketCaller)
	post(tsig("add", "explicit.", "ops"), certCaller)
	post(KeystorePost{Command: "tsig-mgmt", SubCommand: "import", TsigImportFormat: "bind",
		TsigImportData: `key "imported." { algorithm hmac-sha256; secret "` + b64Secret16 + `"; };`}, certCaller)
	for name, want := range map[string]string{
		"added.":     "cert:provisioner",
		"generated.": ApiOwnerApi,
		"explicit.":  "ops",
		"imported.":  "cert:provisioner",
	} {
		row, err := getTsigKeystoreByName(kdb, name)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if row.Owner != want {
			t.Errorf("%s: owner %q, want %q", name, row.Owner, want)
		}
	}
}

// SIG(0) and DNSSEC key rows carry their zone's API owner, or "-" when the
// zone is not served here.
func TestKeystoreListsCarryTheZonesApiOwner(t *testing.T) {
	resetZonesForTest()
	t.Cleanup(resetZonesForTest)
	served := &ZoneData{ZoneName: "served.example.", Options: map[ZoneOption]bool{OptApiManagedZone: true}}
	served.setApiOwner("cert:provisioner")
	Zones.Set("served.example.", served)

	kdb := newTestKeyDB(t)
	tx, err := kdb.Begin("test")
	if err != nil {
		t.Fatal(err)
	}
	for _, zone := range []string{"served.example.", "gone.example."} {
		if _, err := tx.Exec(`INSERT INTO Sig0KeyStore (zonename, state, keyid, algorithm, creator, privatekey, keyrr) VALUES (?, ?, ?, ?, ?, ?, ?)`,
			zone, "active", 1, "ED25519", "test", "x", zone+" KEY 256 3 15 AAAA"); err != nil {
			t.Fatal(err)
		}
		if err := insertKeyRowTx(tx, KeyRow{Zone: zone, State: DnskeyStatePublished, Keyid: 2, Flags: 257,
			Algorithm: "ED25519", Creator: "test", PrivateKey: "x", KeyRR: zone + " DNSKEY 257 3 15 AAAA"}); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"served.example.": "cert:provisioner", "gone.example.": ApiOwnerNoZone}

	tx, _ = kdb.Begin("test")
	sig0, err := kdb.Sig0KeyMgmt(tx, KeystorePost{SubCommand: "list"})
	if err != nil {
		t.Fatal(err)
	}
	dnssec, err := kdb.DnssecKeyMgmt(context.Background(), tx, KeystorePost{SubCommand: "list"})
	if err != nil {
		t.Fatal(err)
	}
	tx.Rollback()
	if len(sig0.Sig0keys) != 2 || len(dnssec.Dnskeys) != 2 {
		t.Fatalf("listed %d SIG(0) and %d DNSSEC keys, want 2 of each", len(sig0.Sig0keys), len(dnssec.Dnskeys))
	}
	for _, k := range sig0.Sig0keys {
		if k.ApiOwner != want[k.Name] {
			t.Errorf("SIG(0) key of %s: API owner %q, want %q", k.Name, k.ApiOwner, want[k.Name])
		}
	}
	for _, k := range dnssec.Dnskeys {
		if k.ApiOwner != want[k.Name] {
			t.Errorf("DNSSEC key of %s: API owner %q, want %q", k.Name, k.ApiOwner, want[k.Name])
		}
	}
}

// The load's one rewrite in canonical form (repersistDynamicConfig) writes
// the file as it read it. The API serves while the zones load, so a write in
// between (a setowner, an add) must win: the load's rewrite is skipped, not
// written over it. Without a write in between, it is written.
func TestLoadRepersistNeverOverwritesALaterWrite(t *testing.T) {
	resetZonesForTest()
	t.Cleanup(resetZonesForTest)
	conf, _ := newTestConfigForCores(t)
	dir := t.TempDir()
	conf.DynamicZones.ConfigFile = filepath.Join(dir, "dynamic-zones.yaml")
	conf.DynamicZones.ZoneDirectory = dir
	entry := func(owner string) string {
		return "zones:\n  - name: dyn.example.\n    type: secondary\n    store: map\n    apimanaged: true\n" +
			"    api-owner: " + owner + "\n    primaries:\n      - addr: 198.51.100.1:53\n        key: NOKEY\n"
	}
	ownerOnDisk := func() string {
		cf, err := conf.loadDynamicConfigFile()
		if err != nil || len(cf.Zones) != 1 {
			t.Fatalf("reading the dynamic config: %v, %+v", err, cf)
		}
		return cf.Zones[0].ApiOwner
	}
	if err := os.WriteFile(conf.DynamicZones.ConfigFile, []byte(entry("api")), 0o644); err != nil {
		t.Fatal(err)
	}

	// The load reads the file; a setowner then writes it before the load's
	// rewrite runs.
	read, err := conf.loadDynamicConfigFile()
	if err != nil {
		t.Fatal(err)
	}
	later := *read
	later.Zones = append([]ZoneConf(nil), read.Zones...)
	later.Zones[0].ApiOwner = "cert:provisioner"
	if err := conf.writeDynamicConfigFile(later.Zones); err != nil {
		t.Fatal(err)
	}
	if wrote, err := conf.repersistDynamicConfig(read); err != nil || wrote {
		t.Fatalf("the load's rewrite after a later write: wrote=%v err=%v, want skipped", wrote, err)
	}
	if got := ownerOnDisk(); got != "cert:provisioner" {
		t.Errorf("API owner on disk %q, want the later write's cert:provisioner", got)
	}

	// Nothing written in between: the rewrite goes ahead.
	read, err = conf.loadDynamicConfigFile()
	if err != nil {
		t.Fatal(err)
	}
	read.Zones[0].ApiOwner = "cert:other"
	if wrote, err := conf.repersistDynamicConfig(read); err != nil || !wrote {
		t.Fatalf("the load's rewrite with no write in between: wrote=%v err=%v, want written", wrote, err)
	}
	if got := ownerOnDisk(); got != "cert:other" {
		t.Errorf("API owner on disk %q, want cert:other", got)
	}
}

// The same under concurrency: an API write started after the load read the
// file races the load's rewrite. Whichever takes the lock first, the file
// ends with the API write's owner: the rewrite either runs first and is
// overwritten, or runs second and sees the newer write and skips.
func TestLoadRepersistRacesAnApiWrite(t *testing.T) {
	resetZonesForTest()
	t.Cleanup(resetZonesForTest)
	conf, _ := newTestConfigForCores(t)
	dir := t.TempDir()
	conf.DynamicZones.ConfigFile = filepath.Join(dir, "dynamic-zones.yaml")
	conf.DynamicZones.ZoneDirectory = dir
	file := "zones:\n  - name: dyn.example.\n    type: secondary\n    store: map\n    apimanaged: true\n" +
		"    api-owner: api\n    primaries:\n      - addr: 198.51.100.1:53\n        key: NOKEY\n"
	for i := range 50 {
		if err := os.WriteFile(conf.DynamicZones.ConfigFile, []byte(file), 0o644); err != nil {
			t.Fatal(err)
		}
		read, err := conf.loadDynamicConfigFile()
		if err != nil {
			t.Fatal(err)
		}
		api := append([]ZoneConf(nil), read.Zones...)
		api[0].ApiOwner = "cert:provisioner"
		done := make(chan error, 2)
		go func() { done <- conf.writeDynamicConfigFile(api) }()
		go func() { _, err := conf.repersistDynamicConfig(read); done <- err }()
		for range 2 {
			if err := <-done; err != nil {
				t.Fatal(err)
			}
		}
		cf, err := conf.loadDynamicConfigFile()
		if err != nil || len(cf.Zones) != 1 || cf.Zones[0].ApiOwner != "cert:provisioner" {
			t.Fatalf("round %d: the file ends with %+v (%v), want the API write's cert:provisioner", i, cf, err)
		}
	}
}

// The legacy keys: migration rewrites the file from the load's snapshot
// too: an API write made since wins (it already dropped the keys: block),
// the keys are still migrated, and a load whose own migration wrote the file
// can still normalize it afterwards.
func TestTsigMigrationNeverOverwritesALaterWrite(t *testing.T) {
	resetZonesForTest()
	t.Cleanup(resetZonesForTest)
	conf, _ := newTestConfigForCores(t)
	conf.Internal.KeyDB = newTestKeyDB(t)
	conf.Internal.TsigKeyStore = NewTsigKeyStore()
	dir := t.TempDir()
	conf.DynamicZones.ConfigFile = filepath.Join(dir, "dynamic-zones.yaml")
	conf.DynamicZones.ZoneDirectory = dir
	file := "zones:\n  - name: dyn.example.\n    type: secondary\n    store: map\n    apimanaged: true\n" +
		"    api-owner: api\n    primaries:\n      - addr: 198.51.100.1:53\n        key: NOKEY\n" +
		"keys:\n  tsig:\n    - name: legacy.\n      algorithm: hmac-sha256\n      secret: " + b64Secret16 + "\n"
	reset := func() {
		if err := os.WriteFile(conf.DynamicZones.ConfigFile, []byte(file), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	onDisk := func() (string, string) {
		data, err := os.ReadFile(conf.DynamicZones.ConfigFile)
		if err != nil {
			t.Fatal(err)
		}
		cf, err := conf.loadDynamicConfigFile()
		if err != nil || len(cf.Zones) != 1 {
			t.Fatalf("reading the dynamic config: %v, %+v", err, cf)
		}
		return cf.Zones[0].ApiOwner, string(data)
	}

	reset()
	read, err := conf.loadDynamicConfigFile()
	if err != nil {
		t.Fatal(err)
	}
	api := append([]ZoneConf(nil), read.Zones...)
	api[0].ApiOwner = "cert:provisioner"
	if err := conf.writeDynamicConfigFile(api); err != nil {
		t.Fatal(err)
	}
	if err := conf.migrateDynamicConfigTsigKeys(read); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	owner, data := onDisk()
	if owner != "cert:provisioner" || strings.Contains(data, "\nkeys:") {
		t.Errorf("after a migration that followed an API write: owner %q, file:\n%s", owner, data)
	}
	if !conf.Internal.TsigKeyStore.Has("legacy.") {
		t.Error("the legacy key was not migrated")
	}

	// No write in between: the migration writes, and the load's own
	// normalization after it still goes ahead.
	reset()
	read, err = conf.loadDynamicConfigFile()
	if err != nil {
		t.Fatal(err)
	}
	if err := conf.migrateDynamicConfigTsigKeys(read); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	if _, data := onDisk(); strings.Contains(data, "\nkeys:") {
		t.Errorf("the migration did not drop the keys: block:\n%s", data)
	}
	read.Zones[0].ApiOwner = "cert:normalized"
	if wrote, err := conf.repersistDynamicConfig(read); err != nil || !wrote {
		t.Fatalf("the load's normalization after its own migration: wrote=%v err=%v, want written", wrote, err)
	}
	if owner, _ := onDisk(); owner != "cert:normalized" {
		t.Errorf("owner %q after the normalization, want cert:normalized", owner)
	}
}
