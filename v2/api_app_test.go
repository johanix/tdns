/*
 * Copyright (c) Johan Stenstam, johani@johani.org
 */

package tdns

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

var (
	// The application client "provisioner", and a second one. certCaller
	// (api_owner_test.go) has the same name but is no application client:
	// an operator, as every certificate client is without app-clients.
	appCaller   = ApiIdentity{Name: "provisioner", Role: RoleReadWrite, Via: ApiViaCertificate, App: true}
	otherApp    = ApiIdentity{Name: "other", Role: RoleReadWrite, Via: ApiViaCertificate, App: true}
	appRefusals = []string{"not a zone of API owner", "API owner is api", "API owner is config"}
)

func refusedForApp(msg string) bool {
	for _, r := range appRefusals {
		if strings.Contains(msg, r) {
			return true
		}
	}
	return false
}

// scopeZones sets up, on top of ownerTestConf, one zone of each kind an
// application client meets: its own (added by it), another application's,
// an operator's (api), a config-file zone (config), and a config-file zone
// granted to it. It returns their names by kind; "missing" is served by no
// one.
func scopeZones(t *testing.T) map[string]string {
	t.Helper()
	ownerTestConf(t)
	z := map[string]string{
		"own":     "own.example.",
		"other":   "other.example.",
		"api":     "ops.example.",
		"config":  "static.example.",
		"granted": "granted.example.",
		"missing": "missing.example.",
	}
	for kind, id := range map[string]*ApiIdentity{"own": &appCaller, "other": &otherApp, "api": &socketCaller} {
		if resp := postZone(t, secondaryAdd(z[kind]), id); resp.Error {
			t.Fatalf("add %s: %s", z[kind], resp.ErrorMsg)
		}
	}
	static := &ZoneData{ZoneName: z["config"], ZoneType: Primary, Options: map[ZoneOption]bool{}}
	static.fromStaticConfig.Store(true)
	Zones.Set(z["config"], static)
	granted := &ZoneData{ZoneName: z["granted"], ZoneType: Primary, Options: map[ZoneOption]bool{}}
	granted.fromStaticConfig.Store(true)
	granted.setApiOwner("cert:provisioner")
	Zones.Set(z["granted"], granted)
	return z
}

// sameModuloName says whether two refusals are the same text once each
// one's zone name is taken out.
func sameModuloName(a, an, b, bn string) bool {
	return strings.ReplaceAll(a, an, "ZONE") == strings.ReplaceAll(b, bn, "ZONE")
}

// The application table has an entry, explicit refusals included, for every
// route and command of the role table and for every command the handlers
// switch on, and none for anything else. So a new route or command is
// refused to application clients until someone decides otherwise, as it
// needs admin until someone decides its role (design R2).
func TestApiAppTableMatchesTheRoleTable(t *testing.T) {
	keys := func(m map[string]AppScope) []string {
		var out []string
		for k := range m {
			out = append(out, k)
		}
		sort.Strings(out)
		return out
	}
	for route, roles := range apiRouteRoles {
		app, ok := apiAppScopes[route]
		if !ok {
			t.Errorf("route %s has no entry in apiAppScopes: decide how application clients are scoped", route)
			continue
		}
		for cmd := range roles {
			if _, ok := app[cmd]; !ok {
				t.Errorf("route %s: command %q is in apiRouteRoles but not in apiAppScopes", route, cmd)
			}
		}
		for _, cmd := range keys(app) {
			if _, ok := roles[cmd]; !ok {
				t.Errorf("route %s: apiAppScopes lists %q, which apiRouteRoles does not have", route, cmd)
			}
		}
	}
	for route := range apiAppScopes {
		if _, ok := apiRouteRoles[route]; !ok {
			t.Errorf("apiAppScopes has %s, which apiRouteRoles does not", route)
		}
	}

	routes, funcs := parseApiRoutes(t)
	for route, handler := range routes {
		app := apiAppScopes[route]
		fd := funcs[handler]
		if app == nil || fd == nil {
			continue // reported above, or by the role table's test
		}
		cmds := commandsOf(fd)
		star, hasStar := app["*"]
		// "*" by subcommand is apiAppSubScopes', which
		// TestApiAppKeystoreTableMatchesTheHandlers holds to the handler.
		if hasStar && star != AppRefused && star != AppBySubCommand && len(cmds) > 0 {
			t.Errorf("route %s: \"*\" opens a handler with commands %v; list them instead", route, cmds)
		}
		for _, c := range cmds {
			if _, ok := app[c]; !ok && !(hasStar && (star == AppRefused || star == AppBySubCommand)) {
				t.Errorf("route %s: command %q (in %s) has no entry in apiAppScopes", route, c, handler)
			}
		}
	}

	// What design 4.5 refuses by name, and the one open command.
	for _, tc := range []struct{ route, cmd string }{
		{"/api/v1/config", "reload"}, {"/api/v1/config", "reload-zones"}, {"/api/v1/config", "transport-signal-release"},
		{"/api/v1/scanner/poll", "on"}, {"/api/v1/scanner/poll", "off"}, {"/api/v1/scanner/poll", "follow-config"},
		{"/api/v1/scanner", "scan"}, {"/api/v1/scanner/delete", ""},
		{"/api/v1/imr", "imr-flush"}, {"/api/v1/imr", "imr-reset"},
		{"/api/v1/keystore", "tsig-mgmt"}, {"/api/v1/truststore", "list"},
		{"/api/v1/dsync-api/credential", "issue"}, {"/api/v1/dsync-api/cert-credential", ""},
		{"/api/v1/zone", "setowner"}, {"/api/v1/zone", "no-such-command"}, {"/api/v1/no-such-route", ""},
		{"/api/v1/zone", unknownCommand},
	} {
		if got := ApiAppScopeOf(tc.route, tc.cmd, ""); got != AppRefused {
			t.Errorf("%s %q: %s, want refused", tc.route, tc.cmd, got)
		}
	}
	if got := ApiAppScopeOf("/api/v1/ping", "", ""); got != AppOpen {
		t.Errorf("ping: %s, want open", got)
	}
	if got := ApiAppScopeOf("/api/v1/zone", " UPDATE ", ""); got != AppOwnZone {
		t.Errorf("zone UPDATE: %s, want own zone (case and space do not matter)", got)
	}

	// Commands a handler answers before its switch are in both tables
	// (commandsOf sees the comparison): delegation sync-log, which no
	// zone scopes, is admin and refused to application clients.
	cmds := commandsOf(funcs["APIdelegation"])
	if i := sort.SearchStrings(cmds, "sync-log"); i == len(cmds) || cmds[i] != "sync-log" {
		t.Errorf("APIdelegation commands %v: the scan does not see sync-log", cmds)
	}
	if got := RequiredApiRole("/api/v1/delegation", "sync-log", "", false); got != RoleAdmin {
		t.Errorf("delegation sync-log needs %s, want admin", got)
	}
	if got := ApiAppScopeOf("/api/v1/delegation", "sync-log", ""); got != AppRefused {
		t.Errorf("delegation sync-log for an application client: %s, want refused", got)
	}
}

// Every command of the zone handler that acts on a named zone: an
// application client is refused another application's zone, an api zone
// and a config zone, each with its own text, and a zone that is not there
// with the same text as another application's. Its own zone, and a
// config-file zone granted to it, get past the check.
func TestAppClientZoneScope(t *testing.T) {
	z := scopeZones(t)
	me := "cert:provisioner"
	for cmd, scope := range apiAppScopes["/api/v1/zone"] {
		if scope != AppOwnZone || cmd == "delete" || cmd == "modify" {
			continue // delete and modify: TestAppClientZoneDelete, TestAppClientZoneModify
		}
		for kind, want := range map[string][]string{
			"other":   {"zone other.example.: not a zone of API owner " + me},
			"missing": {"zone missing.example.: not a zone of API owner " + me},
			"api":     {"API owner is api, not " + me, "zone setowner"},
			"config":  {"API owner is config, not " + me, "api-owner: " + me + " in the config"},
		} {
			resp := postZone(t, ZonePost{Command: cmd, Zone: z[kind]}, &appCaller)
			for _, w := range want {
				if !resp.Error || !strings.Contains(resp.ErrorMsg, w) {
					t.Errorf("%s on %s zone: error=%v %q, want it to say %q", cmd, kind, resp.Error, resp.ErrorMsg, w)
				}
			}
			if strings.Contains(resp.ErrorMsg, "cert:other") {
				t.Errorf("%s on %s zone: the refusal names the other owner: %q", cmd, kind, resp.ErrorMsg)
			}
		}
		other := postZone(t, ZonePost{Command: cmd, Zone: z["other"]}, &appCaller)
		missing := postZone(t, ZonePost{Command: cmd, Zone: z["missing"]}, &appCaller)
		if !sameModuloName(other.ErrorMsg, z["other"], missing.ErrorMsg, z["missing"]) {
			t.Errorf("%s: another's zone says %q, a missing one %q: an application can tell them apart", cmd, other.ErrorMsg, missing.ErrorMsg)
		}
	}

	// Past the check: the next thing update has to say is about the zone.
	for _, kind := range []string{"own", "granted"} {
		resp := postZone(t, ZonePost{Command: "update", Zone: z[kind], UpdateVerb: "addrr"}, &appCaller)
		if refusedForApp(resp.ErrorMsg) || !strings.Contains(resp.ErrorMsg, "allow updates via the management API") {
			t.Errorf("update of the %s zone: %q, want it past the API owner check", kind, resp.ErrorMsg)
		}
	}
	// An operator, by certificate or the socket: as before.
	for _, id := range []*ApiIdentity{&certCaller, &socketCaller} {
		for _, kind := range []string{"other", "api", "config"} {
			resp := postZone(t, ZonePost{Command: "update", Zone: z[kind], UpdateVerb: "addrr"}, id)
			if refusedForApp(resp.ErrorMsg) {
				t.Errorf("%s: update of the %s zone refused: %q", id.Via, kind, resp.ErrorMsg)
			}
		}
		if resp := postZone(t, ZonePost{Command: "update", Zone: z["missing"]}, id); !strings.Contains(resp.ErrorMsg, "is unknown") {
			t.Errorf("%s: a missing zone says %q, want the old text", id.Via, resp.ErrorMsg)
		}
	}
}

// list-zones and list-dynamic show an application client its own zones
// only: the ones it added, a config-file zone granted to it, and the
// members of a catalog zone of its own. An operator sees them all.
func TestAppClientListsAreFiltered(t *testing.T) {
	z := scopeZones(t)
	cat := &ZoneData{ZoneName: "cat.example.", Options: map[ZoneOption]bool{OptCatalogZone: true}}
	cat.setApiOwner("cert:provisioner")
	Zones.Set("cat.example.", cat)
	member := &ZoneData{ZoneName: "member.example.", ZoneType: Secondary, SourceCatalog: "cat.example.",
		Options: map[ZoneOption]bool{OptAutomaticZone: true}}
	Zones.Set("member.example.", member)

	names := func(zones map[string]ZoneConf) []string {
		var out []string
		for n := range zones {
			out = append(out, n)
		}
		sort.Strings(out)
		return out
	}
	got := names(postZone(t, ZonePost{Command: "list-zones"}, &appCaller).Zones)
	want := []string{"cat.example.", z["granted"], "member.example.", z["own"]}
	sort.Strings(want)
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Errorf("list-zones for the application: %v, want %v", got, want)
	}
	if got := names(postZone(t, ZonePost{Command: "list-dynamic"}, &appCaller).Zones); strings.Join(got, " ") != z["own"] {
		t.Errorf("list-dynamic for the application: %v, want [%s]", got, z["own"])
	}
	if got := names(postZone(t, ZonePost{Command: "list-zones"}, &otherApp).Zones); strings.Join(got, " ") != z["other"] {
		t.Errorf("list-zones for the other application: %v", got)
	}
	all := postZone(t, ZonePost{Command: "list-zones"}, &certCaller).Zones
	if len(all) != 7 {
		t.Errorf("list-zones for an operator: %v, want all 7 zones", names(all))
	}
	if dyn := postZone(t, ZonePost{Command: "list-dynamic"}, &socketCaller).Zones; len(dyn) < 3 {
		t.Errorf("list-dynamic for the socket: %v, want the 3 added zones", names(dyn))
	}

	// zone desc (list-zones of one zone): own zone only, the same answer
	// for a zone that is not there.
	if resp := postZone(t, ZonePost{Command: "list-zones", Zone: z["own"]}, &appCaller); resp.Error || len(resp.Zones) != 1 {
		t.Errorf("desc of the own zone: %q %v", resp.ErrorMsg, names(resp.Zones))
	}
	other := postZone(t, ZonePost{Command: "list-zones", Zone: z["other"]}, &appCaller)
	missing := postZone(t, ZonePost{Command: "list-zones", Zone: z["missing"]}, &appCaller)
	if !other.Error || len(other.Zones) != 0 || !sameModuloName(other.ErrorMsg, z["other"], missing.ErrorMsg, z["missing"]) {
		t.Errorf("desc of another's zone: %q, of a missing one %q; want the same refusal", other.ErrorMsg, missing.ErrorMsg)
	}
}

// insertLeftoverKeys puts a DNSSEC and a SIG(0) key of zone into the
// keystore, as a zone deleted with --keep-keys leaves them.
func insertLeftoverKeys(t *testing.T, kdb *KeyDB, zone string) {
	t.Helper()
	tx, err := kdb.Begin("test")
	if err != nil {
		t.Fatal(err)
	}
	// A failed insert ends the test with the transaction open, which
	// would hold up every later Begin; after the commit this does nothing.
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.Exec(`INSERT INTO Sig0KeyStore (zonename, state, keyid, algorithm, creator, privatekey, keyrr) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		zone, "active", 1, "ED25519", "test", "x", zone+" KEY 256 3 15 AAAA"); err != nil {
		t.Fatal(err)
	}
	if err := insertKeyRowTx(tx, KeyRow{Zone: zone, State: DnskeyStatePublished, Keyid: 2, Flags: 257,
		Algorithm: "ED25519", Creator: "test", PrivateKey: "x", KeyRR: zone + " DNSKEY 257 3 15 AAAA"}); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
}

// zone add by an application client: a new zone is its own; an existing one
// is refused as such; a name whose earlier zone left keys in the keystore is
// refused, saying how an operator clears it. An operator's add of that name
// goes through.
func TestAppClientZoneAdd(t *testing.T) {
	z := scopeZones(t)
	if resp := postZone(t, secondaryAdd("new.example."), &appCaller); resp.Error {
		t.Fatalf("add of a new zone: %s", resp.ErrorMsg)
	}
	if zd, _ := Zones.Get("new.example."); zd == nil || zd.EffectiveApiOwner() != "cert:provisioner" {
		t.Errorf("the added zone's API owner is not the application")
	}
	if resp := postZone(t, secondaryAdd(z["other"]), &appCaller); !resp.Error || !strings.Contains(resp.ErrorMsg, "already exists") {
		t.Errorf("add of an existing zone: %q, want already exists", resp.ErrorMsg)
	}

	insertLeftoverKeys(t, Conf.Internal.KeyDB, "kept.example.")
	resp := postZone(t, secondaryAdd("kept.example."), &appCaller)
	for _, w := range []string{"zone kept.example.: not added: 2 key(s) of an earlier zone remain", "zone setowner"} {
		if !resp.Error || !strings.Contains(resp.ErrorMsg, w) {
			t.Errorf("re-add with leftover keys: %q, want it to say %q", resp.ErrorMsg, w)
		}
	}
	if _, ok := Zones.Get("kept.example."); ok {
		t.Error("the refused re-add registered the zone")
	}
	if got := persistedOwners(t); got["kept.example."] != "" {
		t.Errorf("the refused re-add is in the dynamic config: %v", got)
	}
	if resp := postZone(t, secondaryAdd("kept.example."), &certCaller); resp.Error {
		t.Errorf("an operator's re-add with leftover keys: %s", resp.ErrorMsg)
	}
}

// zone delete by an application client: its own zone goes; another's, an
// api and a config zone stay, and a missing one says what another's says.
// --keep-keys is refused to it, with the zone left in place, and still works
// for an operator. A config-file zone granted to it is not deleted over the
// API.
func TestAppClientZoneDelete(t *testing.T) {
	z := scopeZones(t)
	del := func(zone string, keep bool, id *ApiIdentity) ZoneResponse {
		t.Helper()
		return postZone(t, ZonePost{Command: "delete", Zone: zone, KeepKeys: keep}, id)
	}
	for _, kind := range []string{"other", "api", "config"} {
		if resp := del(z[kind], false, &appCaller); !resp.Error || !refusedForApp(resp.ErrorMsg) {
			t.Errorf("delete of the %s zone: %q, want an API owner refusal", kind, resp.ErrorMsg)
		}
		if _, ok := Zones.Get(z[kind]); !ok {
			t.Errorf("the refused delete removed the %s zone", kind)
		}
	}
	other, missing := del(z["other"], false, &appCaller), del(z["missing"], false, &appCaller)
	if !sameModuloName(other.ErrorMsg, z["other"], missing.ErrorMsg, z["missing"]) {
		t.Errorf("delete: another's zone says %q, a missing one %q", other.ErrorMsg, missing.ErrorMsg)
	}
	if resp := del(z["granted"], false, &appCaller); !resp.Error || !strings.Contains(resp.ErrorMsg, "not API-managed") {
		t.Errorf("delete of a granted config-file zone: %q, want it refused as not API-managed", resp.ErrorMsg)
	}

	resp := del(z["own"], true, &appCaller)
	if !resp.Error || !strings.Contains(resp.ErrorMsg, "--keep-keys: not available to application clients") {
		t.Errorf("delete --keep-keys by the application: %q", resp.ErrorMsg)
	}
	if _, ok := Zones.Get(z["own"]); !ok {
		t.Error("the refused --keep-keys delete removed the zone")
	}
	if resp := del(z["own"], false, &appCaller); resp.Error {
		t.Errorf("delete of the own zone: %s", resp.ErrorMsg)
	}
	if _, ok := Zones.Get(z["own"]); ok {
		t.Error("the own zone is still there after its delete")
	}
	if resp := del(z["other"], true, &certCaller); resp.Error {
		t.Errorf("delete --keep-keys by an operator: %s", resp.ErrorMsg)
	}
}

// addTsigKey puts a TSIG key with the given API owner into the keystore
// and the live store.
func addTsigKey(t *testing.T, name, owner string) {
	t.Helper()
	kdb := Conf.Internal.KeyDB
	resp, err := kdb.TsigKeyMgmt(&Conf, nil, KeystorePost{SubCommand: "add", TsigKeyname: name,
		TsigAlgorithm: "hmac-sha256", TsigSecret: b64Secret16, Owner: owner, Creator: "test"})
	if err != nil {
		t.Fatal(err)
	}
	if err := ApplyTsigCacheDelta(Conf.Internal.TsigKeyStore, kdb, resp.TsigCacheDelta); err != nil {
		t.Fatal(err)
	}
}

// zone modify by an application client: its own zone only. A primary's TSIG
// key must be its own key or the inline one of the same request, for modify
// and add alike; an operator may name any key.
func TestAppClientZoneModify(t *testing.T) {
	z := scopeZones(t)
	addTsigKey(t, "mine.", "cert:provisioner")
	addTsigKey(t, "theirs.", "cert:other")
	modify := func(zone, key string, id *ApiIdentity) ZoneResponse {
		t.Helper()
		return postZone(t, ZonePost{Command: "modify", Zone: zone,
			Primaries: []PeerConf{{Addr: "192.0.2.7:53", Key: key}}}, id)
	}
	for _, kind := range []string{"other", "api", "config", "missing"} {
		if resp := modify(z[kind], NOKEY, &appCaller); !resp.Error || !refusedForApp(resp.ErrorMsg) {
			t.Errorf("modify of the %s zone: %q, want an API owner refusal", kind, resp.ErrorMsg)
		}
	}
	if resp := modify(z["own"], "mine.", &appCaller); resp.Error {
		t.Errorf("modify of the own zone with its own key: %s", resp.ErrorMsg)
	}
	for _, key := range []string{"theirs.", "nosuchkey."} {
		resp := modify(z["own"], key, &appCaller)
		if !resp.Error || !strings.Contains(resp.ErrorMsg, "TSIG key "+key+" is not a key of API owner cert:provisioner") {
			t.Errorf("modify with key %s: %q, want it refused", key, resp.ErrorMsg)
		}
	}
	inline := ZonePost{Command: "modify", Zone: z["own"], Primaries: []PeerConf{{Addr: "192.0.2.7:53", Key: NOKEY}},
		TsigName: "inline.", TsigSecret: b64Secret16}
	if resp := postZone(t, inline, &appCaller); resp.Error {
		t.Errorf("modify with an inline key: %s", resp.ErrorMsg)
	}
	// Its own inline key again, identical: still fine.
	if resp := postZone(t, inline, &appCaller); resp.Error {
		t.Errorf("modify with its own inline key again: %s", resp.ErrorMsg)
	}
	// Another owner's key given inline, identical secret and all: refused
	// (Johan, 2026-11-24), for add and modify; an operator's is a no-op.
	theirsInline := inline
	theirsInline.TsigName = "theirs."
	if resp := postZone(t, theirsInline, &appCaller); !resp.Error || !strings.Contains(resp.ErrorMsg, "TSIG key theirs. exists and is not a key of API owner cert:provisioner") {
		t.Errorf("modify with another's key inline: %q, want it refused", resp.ErrorMsg)
	}
	inlineAdd := secondaryAdd("inline-theirs.example.")
	inlineAdd.TsigName, inlineAdd.TsigSecret = "theirs.", b64Secret16
	if resp := postZone(t, inlineAdd, &appCaller); !resp.Error || !strings.Contains(resp.ErrorMsg, "exists and is not a key of API owner") {
		t.Errorf("add with another's key inline: %q, want it refused", resp.ErrorMsg)
	}
	if _, ok := Zones.Get("inline-theirs.example."); ok {
		t.Error("the refused add left its zone")
	}
	// Another secret gets the same refusal: the owner is checked before
	// the secrets are compared, so the answer does not tell whether a
	// guess matches. The client's own key, and an operator, still get
	// the collision.
	const otherSecret = "YWJjZGVmZ2hpamtsbW5vcA=="
	guess := theirsInline
	guess.TsigSecret = otherSecret
	if resp := postZone(t, guess, &appCaller); !resp.Error || !strings.Contains(resp.ErrorMsg, "TSIG key theirs. exists and is not a key of API owner cert:provisioner") {
		t.Errorf("modify with another's key inline, another secret: %q, want the same refusal", resp.ErrorMsg)
	}
	guessAdd := inlineAdd
	guessAdd.TsigSecret = otherSecret
	if resp := postZone(t, guessAdd, &appCaller); !resp.Error || !strings.Contains(resp.ErrorMsg, "TSIG key theirs. exists and is not a key of API owner cert:provisioner") {
		t.Errorf("add with another's key inline, another secret: %q, want the same refusal", resp.ErrorMsg)
	}
	ownGuess := inline
	ownGuess.TsigSecret = otherSecret
	if resp := postZone(t, ownGuess, &appCaller); !resp.Error || !strings.Contains(resp.ErrorMsg, "different secret") {
		t.Errorf("modify with its own inline key, another secret: %q, want the collision", resp.ErrorMsg)
	}
	if resp := postZone(t, guess, &certCaller); !resp.Error || !strings.Contains(resp.ErrorMsg, "different secret") {
		t.Errorf("an operator's modify with another's key, another secret: %q, want the collision", resp.ErrorMsg)
	}
	if resp := postZone(t, theirsInline, &certCaller); resp.Error {
		t.Errorf("an operator's modify with another's key inline: %s", resp.ErrorMsg)
	}
	add := secondaryAdd("withkey.example.")
	add.Primaries[0].Key = "theirs."
	if resp := postZone(t, add, &appCaller); !resp.Error || !strings.Contains(resp.ErrorMsg, "not a key of API owner") {
		t.Errorf("add with another's key: %q, want it refused", resp.ErrorMsg)
	}
	if resp := postZone(t, add, &certCaller); resp.Error {
		t.Errorf("an operator's add with any key: %s", resp.ErrorMsg)
	}
}

// zone update: own zone only, and an update with one RR outside the zone is
// refused whole, before anything is applied.
func TestAppClientZoneUpdateStaysInTheZone(t *testing.T) {
	z := scopeZones(t)
	zd, _ := Zones.Get(z["own"])
	zd.mu.Lock()
	zd.Options[OptAllowApiUpdates] = true
	zd.mu.Unlock()
	resp := postZone(t, ZonePost{Command: "update", Zone: z["own"], UpdateVerb: "addrr",
		UpdateRRs: []string{"www.own.example. 300 IN A 192.0.2.10", "www.other.example. 300 IN A 192.0.2.11"}}, &appCaller)
	if !resp.Error || !strings.Contains(resp.ErrorMsg, "www.other.example.") {
		t.Errorf("update with an RR of another zone: %q, want it refused naming it", resp.ErrorMsg)
	}

	// The application's own check, on what is about to be applied.
	in := []dns.RR{}
	for _, s := range []string{"own.example. 300 IN TXT \"apex\"", "a.b.own.example. 300 IN A 192.0.2.1"} {
		rr, _ := dns.NewRR(s)
		in = append(in, rr)
	}
	out, _ := dns.NewRR("own.example.other.example. 300 IN A 192.0.2.1")
	if err := appUpdateRefusal("provisioner", "own.example.", in); err != nil {
		t.Errorf("RRs at and below the apex: %v", err)
	}
	err := appUpdateRefusal("provisioner", "own.example.", append(in, out))
	if err == nil || !strings.Contains(err.Error(), "nothing was applied") {
		t.Errorf("one RR outside the zone: %v, want the whole update refused", err)
	}
	if err := appUpdateRefusal("", "own.example.", append(in, out)); err != nil {
		t.Errorf("no application client: %v", err)
	}
}

// postAs runs handler on a request with body (a JSON value, or nil) as id.
func postAs(t *testing.T, handler http.HandlerFunc, method, target string, body any, id *ApiIdentity) *httptest.ResponseRecorder {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			t.Fatal(err)
		}
	}
	req := httptest.NewRequest(method, target, &buf)
	if id != nil {
		req = req.WithContext(context.WithValue(req.Context(), apiIdentityKey{}, *id))
	}
	rec := httptest.NewRecorder()
	handler(rec, req)
	return rec
}

// parentsync, childsync, delegation and rollover act on the application
// client's own zone only; for each, its own zone gets past the check (to
// the handler's next answer), the others are refused, and a missing zone
// reads like another's.
func TestAppClientZoneSyncAndRolloverScope(t *testing.T) {
	z := scopeZones(t)
	app := &AppDetails{Name: "tdns-auth"}
	errMsg := func(rec *httptest.ResponseRecorder) string {
		var r struct {
			ErrorMsg  string
			ErrorMsg2 string `json:"error_msg"`
		}
		if json.Unmarshal(rec.Body.Bytes(), &r) == nil && r.ErrorMsg+r.ErrorMsg2 != "" {
			return r.ErrorMsg + r.ErrorMsg2
		}
		return rec.Body.String()
	}
	type call func(zone string, id *ApiIdentity) *httptest.ResponseRecorder
	for _, tc := range []struct {
		name    string
		call    call
		ownSays string // what the handler says past the check, about the own zone
	}{
		{"parentsync status", func(zone string, id *ApiIdentity) *httptest.ResponseRecorder {
			return postAs(t, APIzoneParentSyncWith(context.Background(), app, nil, Conf.Internal.KeyDB, nil), "POST", "/api/v1/zone/parentsync",
				ZoneParentSyncPost{Command: "status", Zone: zone}, id)
		}, "does not have parentsync"},
		{"childsync publish", func(zone string, id *ApiIdentity) *httptest.ResponseRecorder {
			return postAs(t, APIzoneChildSync(context.Background(), app), "POST", "/api/v1/zone/childsync",
				ZoneChildSyncPost{Command: "publish", Zone: zone}, id)
		}, "does not have the childsync option"},
		{"delegation status", func(zone string, id *ApiIdentity) *httptest.ResponseRecorder {
			return postAs(t, APIdelegation(nil), "POST", "/api/v1/delegation", DelegationPost{Command: "status", Zone: zone}, id)
		}, "delegation sync not available"},
		{"rollover status", func(zone string, id *ApiIdentity) *httptest.ResponseRecorder {
			return postAs(t, APIRolloverStatus(&Conf), "GET", "/api/v1/rollover/status?zone="+zone, nil, id)
		}, ""},
		{"rollover when", func(zone string, id *ApiIdentity) *httptest.ResponseRecorder {
			return postAs(t, APIRolloverWhen(&Conf), "GET", "/api/v1/rollover/when?zone="+zone, nil, id)
		}, ""},
		{"rollover asap", func(zone string, id *ApiIdentity) *httptest.ResponseRecorder {
			return postAs(t, APIRolloverAsap(&Conf), "POST", "/api/v1/rollover/asap", RolloverAsapRequest{Zone: zone}, id)
		}, "has no DNSSEC policy"},
		{"rollover unstick", func(zone string, id *ApiIdentity) *httptest.ResponseRecorder {
			return postAs(t, APIRolloverUnstick(&Conf), "POST", "/api/v1/rollover/unstick", RolloverUnstickRequest{Zone: zone}, id)
		}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			own := errMsg(tc.call(z["own"], &appCaller))
			if refusedForApp(own) || (tc.ownSays != "" && !strings.Contains(own, tc.ownSays)) {
				t.Errorf("own zone: %q, want it past the check (%q)", own, tc.ownSays)
			}
			for _, kind := range []string{"other", "api", "config", "missing"} {
				if got := errMsg(tc.call(z[kind], &appCaller)); !refusedForApp(got) {
					t.Errorf("%s zone: %q, want an API owner refusal", kind, got)
				}
				if got := errMsg(tc.call(z[kind], &certCaller)); refusedForApp(got) {
					t.Errorf("%s zone, for an operator: %q", kind, got)
				}
			}
			other, missing := errMsg(tc.call(z["other"], &appCaller)), errMsg(tc.call(z["missing"], &appCaller))
			if !sameModuloName(other, z["other"], missing, z["missing"]) {
				t.Errorf("another's zone says %q, a missing one %q", other, missing)
			}
		})
	}
}

// catalog: create makes a catalog zone of the caller's own; the commands on
// a catalog zone need it to be the caller's, and those on a member need the
// member and the catalog zone both to be. A config-file catalog zone granted
// to the application is not deleted over the API.
func TestAppClientCatalogScope(t *testing.T) {
	z := scopeZones(t)
	catalog := func(id *ApiIdentity, cp CatalogPost) string {
		t.Helper()
		rec := postAs(t, APICatalog(&AppDetails{Name: "tdns-auth"}), "POST", "/api/v1/catalog", cp, id)
		var resp CatalogResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("%s: %v %s", cp.Command, err, rec.Body.String())
		}
		return resp.ErrorMsg
	}
	if msg := catalog(&appCaller, CatalogPost{Command: "create", CatalogZone: "cat.example."}); msg != "" {
		t.Fatalf("create by the application: %s", msg)
	}
	if owner, _ := ZoneApiOwner("cat.example."); owner != "cert:provisioner" {
		t.Errorf("the created catalog zone has API owner %q", owner)
	}
	if msg := catalog(&otherApp, CatalogPost{Command: "create", CatalogZone: "ocat.example."}); msg != "" {
		t.Fatalf("create by the other application: %s", msg)
	}

	for _, tc := range []struct {
		cp      CatalogPost
		refused bool
		// added: the command must succeed and leave cp.Zone a member of
		// cp.CatalogZone, not only pass the ownership checks.
		added bool
	}{
		{CatalogPost{Command: "group-add", CatalogZone: "cat.example.", Group: "g1"}, false, false},
		{CatalogPost{Command: "group-add", CatalogZone: "ocat.example.", Group: "g1"}, true, false},
		{CatalogPost{Command: "group-add", CatalogZone: z["api"], Group: "g1"}, true, false},
		{CatalogPost{Command: "group-list", CatalogZone: "cat.example."}, false, false},
		{CatalogPost{Command: "group-list", CatalogZone: "ocat.example."}, true, false},
		{CatalogPost{Command: "zone-add", CatalogZone: "cat.example.", Zone: z["own"]}, false, true},
		{CatalogPost{Command: "zone-add", CatalogZone: "cat.example.", Zone: z["other"]}, true, false},
		{CatalogPost{Command: "zone-add", CatalogZone: "cat.example.", Zone: z["missing"]}, true, false},
		{CatalogPost{Command: "zone-add", CatalogZone: "ocat.example.", Zone: z["own"]}, true, false},
		{CatalogPost{Command: "zone-group-add", CatalogZone: "cat.example.", Zone: z["own"], Group: "g1"}, false, false},
		{CatalogPost{Command: "zone-group-add", CatalogZone: "cat.example.", Zone: z["api"], Group: "g1"}, true, false},
		{CatalogPost{Command: "zone-list", CatalogZone: "cat.example."}, false, false},
		{CatalogPost{Command: "zone-list", CatalogZone: "ocat.example."}, true, false},
		{CatalogPost{Command: "notify-list", CatalogZone: z["missing"]}, true, false},
		{CatalogPost{Command: "zone-delete", CatalogZone: "cat.example.", Zone: z["own"]}, false, false},
		// The catalog zone's owner may remove any member; adding needs both.
		{CatalogPost{Command: "zone-delete", CatalogZone: "cat.example.", Zone: z["other"]}, false, false},
		{CatalogPost{Command: "zone-delete", CatalogZone: "cat.example.", Zone: z["missing"]}, false, false},
		{CatalogPost{Command: "zone-group-delete", CatalogZone: "cat.example.", Zone: z["api"], Group: "g1"}, false, false},
		{CatalogPost{Command: "zone-delete", CatalogZone: "ocat.example.", Zone: z["own"]}, true, false},
		{CatalogPost{Command: "zone-group-delete", CatalogZone: "ocat.example.", Zone: z["own"], Group: "g1"}, true, false},
		{CatalogPost{Command: "delete", CatalogZone: "ocat.example."}, true, false},
		{CatalogPost{Command: "delete", CatalogZone: "cat.example."}, false, false},
	} {
		msg := catalog(&appCaller, tc.cp)
		if got := refusedForApp(msg); got != tc.refused {
			t.Errorf("%s %s %s: %q, want refused=%v", tc.cp.Command, tc.cp.CatalogZone, tc.cp.Zone, msg, tc.refused)
		}
		if !tc.added {
			continue
		}
		if msg != "" {
			t.Errorf("%s %s %s: %q, want it to succeed", tc.cp.Command, tc.cp.CatalogZone, tc.cp.Zone, msg)
		}
		if _, ok := GetOrCreateCatalogMembership(tc.cp.CatalogZone).GetMemberZones()[tc.cp.Zone]; !ok {
			t.Errorf("%s %s %s: not a member after it", tc.cp.Command, tc.cp.CatalogZone, tc.cp.Zone)
		}
	}
	if _, ok := Zones.Get("ocat.example."); !ok {
		t.Error("the refused delete removed the other application's catalog zone")
	}
	if msg := catalog(&certCaller, CatalogPost{Command: "group-add", CatalogZone: "ocat.example.", Group: "g2"}); msg != "" {
		t.Errorf("an operator's group-add: %s", msg)
	}

	// An operator puts its own zone into the application's catalog zone
	// (or did before a setowner handed the catalog over); the application
	// may take it out. The zone itself stays: only an automatic member the
	// catalog created goes with its entry.
	if msg := catalog(&appCaller, CatalogPost{Command: "create", CatalogZone: "cat3.example."}); msg != "" {
		t.Fatalf("create: %s", msg)
	}
	if msg := catalog(&certCaller, CatalogPost{Command: "zone-add", CatalogZone: "cat3.example.", Zone: z["api"]}); msg != "" {
		t.Fatalf("an operator's zone-add to the application's catalog: %s", msg)
	}
	if msg := catalog(&appCaller, CatalogPost{Command: "zone-delete", CatalogZone: "cat3.example.", Zone: z["api"]}); msg != "" {
		t.Errorf("the catalog owner removing an operator's member: %s", msg)
	}
	if _, ok := Zones.Get(z["api"]); !ok {
		t.Error("removing the member from the catalog deleted the operator's zone")
	}

	granted := &ZoneData{ZoneName: "scat.example.", Options: map[ZoneOption]bool{OptCatalogZone: true}}
	granted.fromStaticConfig.Store(true)
	granted.setApiOwner("cert:provisioner")
	Zones.Set("scat.example.", granted)
	if msg := catalog(&appCaller, CatalogPost{Command: "delete", CatalogZone: "scat.example."}); !strings.Contains(msg, "config-file zone and cannot be deleted") {
		t.Errorf("delete of a granted config-file catalog zone: %q", msg)
	}
	if _, ok := Zones.Get("scat.example."); !ok {
		t.Error("the granted config-file catalog zone was deleted")
	}
}

// writeAccess writes an access file of clients (name: role) with pins
// from pins.
func writeAccess(t *testing.T, path string, pins map[string]string, keyauth bool, clients ...[2]string) {
	t.Helper()
	if err := writeAccessClients(path, pins, keyauth, clients...); err != nil {
		t.Fatal(err)
	}
}

// writeAccessClients is writeAccess for a goroutine other than the test's,
// which may not call t.Fatal: it returns the error.
func writeAccessClients(path string, pins map[string]string, keyauth bool, clients ...[2]string) error {
	s := "keyauth: false\n"
	if keyauth {
		s = "keyauth: true\n"
	}
	s += "clients:\n"
	for _, c := range clients {
		s += "  - {name: " + c[0] + ", pin: " + pins[c[0]] + ", role: " + c[1] + "}\n"
	}
	return os.WriteFile(path, []byte(s), 0o600)
}

// End to end over TLS: a certificate client named in app-clients is an
// application client (ping says so); the middleware refuses it what the
// application table does not open, after the role check; the zone handler
// scopes what is open. An operator's certificate is as before, and taking
// a name out of app-clients makes it an operator again.
func TestAppClientsOverTheNetwork(t *testing.T) {
	z := scopeZones(t)
	certs, pins := clientCerts(t, "provisioner", "reader", "ops")
	access := "keyauth: true\nclients:\n" +
		"  - {name: provisioner, pin: " + pins["provisioner"] + ", role: read-write}\n" +
		"  - {name: reader, pin: " + pins["reader"] + ", role: read-only}\n" +
		"  - {name: ops, pin: " + pins["ops"] + ", role: read-write}\n"
	e := newAuthEnv(t, access, certs)
	e.conf.ApiServer.AppClients = []string{"provisioner", "reader", "ghost"}
	if msg := e.conf.reloadApiAccess(); !strings.Contains(msg, "app-clients provisioner reader ghost") {
		t.Fatalf("reload: %q", msg)
	}
	e.rtr.HandleFunc("/api/v1/zone", APIzone(&AppDetails{Name: "tdns-auth"}, Conf.Internal.RefreshZoneCh, Conf.Internal.KeyDB)).Methods("POST")

	for _, tc := range []struct {
		name, path, cert string
		body             string
		want             int
		wantBody         string
	}{
		{"ping is open", "/api/v1/ping", "provisioner", "", 200, "provisioner (read-write, application client) by certificate"},
		{"config status is refused", "/api/v1/config", "provisioner", `{"Command":"status"}`, 403, "config status: not available to application clients"},
		{"command status is refused", "/api/v1/command", "provisioner", `{"Command":"status"}`, 403, "command status: not available to application clients"},
		{"a route of an add-on is refused", "/api/v1/t-rw", "provisioner", "", 403, "t-rw: not available to application clients"},
		// By the role check, which comes first: such a command needs admin.
		{"an unreadable command is refused", "/api/v1/zone", "provisioner", `{"command":"list-zones"}{}`, 403, "needs admin"},
		{"the role comes first", "/api/v1/zone", "reader", `{"Command":"update","Zone":"own.example."}`, 403, "needs read-write; reader is read-only"},
		{"another's zone, in the handler", "/api/v1/zone", "provisioner", `{"Command":"get-name","Zone":"other.example."}`, 200, "not a zone of API owner cert:provisioner"},
		{"an operator: config status", "/api/v1/config", "ops", `{"Command":"status"}`, 200, ""},
		{"an operator: another's zone", "/api/v1/zone", "ops", `{"Command":"list-zones","Zone":"other.example."}`, 200, "other.example."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st, body := e.call(t, tc.path, tc.cert, tc.body)
			if st != tc.want || !strings.Contains(body, tc.wantBody) {
				t.Errorf("%d %q, want %d containing %q", st, body, tc.want, tc.wantBody)
			}
		})
	}
	_, body := e.call(t, "/api/v1/zone", "provisioner", `{"Command":"list-zones"}`)
	var resp ZoneResponse
	if err := json.Unmarshal([]byte(body), &resp); err != nil || len(resp.Zones) != 2 || resp.Zones[z["own"]].Name == "" {
		t.Errorf("list-zones over the network: %v %s, want the own and the granted zone", err, body)
	}
	if st, _ := e.callSocket(t, "/api/v1/config", `{"Command":"status"}`); st != 200 {
		t.Errorf("the socket: config status %d", st)
	}

	e.conf.ApiServer.AppClients = nil
	e.conf.reloadApiAccess()
	if st, body := e.call(t, "/api/v1/config", "provisioner", `{"Command":"status"}`); st != 200 {
		t.Errorf("out of app-clients, config status: %d %q, want 200 as an operator", st, body)
	}
}

// A server whose config names no application clients behaves as before:
// every certificate client is an operator.
func TestNoAppClientsNoChange(t *testing.T) {
	certs, pins := clientCerts(t, "provisioner")
	e := newAuthEnv(t, "clients:\n  - {name: provisioner, pin: "+pins["provisioner"]+", role: read-write}\n", certs)
	if st, body := e.call(t, "/api/v1/ping", "provisioner", ""); st != 200 || strings.Contains(body, "application") {
		t.Errorf("ping: %d %q", st, body)
	}
	if st, body := e.call(t, "/api/v1/config", "provisioner", `{"Command":"status"}`); st != 200 {
		t.Errorf("config status: %d %q", st, body)
	}
	if st, _ := e.call(t, "/api/v1/t-rw", "provisioner", ""); st != 200 {
		t.Errorf("an add-on's read-write route: %d", st)
	}
	if a := e.conf.apiAccessStatus(); a == nil || len(a.AppClients) != 0 {
		t.Errorf("config status access: %+v", a)
	}
}

// The reload's reply names each application client so that a name with a
// space in it, which the access file takes, reads apart from two names.
func TestReloadReplyKeepsAppClientNamesApart(t *testing.T) {
	certs, pins := clientCerts(t, "provisioner")
	e := newAuthEnv(t, "clients:\n  - {name: provisioner, pin: "+pins["provisioner"]+", role: read-write}\n", certs)
	e.conf.ApiServer.AppClients = []string{"batch client", "batch", "client"}
	if msg := e.conf.reloadApiAccess(); !strings.Contains(msg, "app-clients 'batch client' batch client.") {
		t.Errorf("reload: %q, want the names apart", msg)
	}
}

// app-clients goes into force with the access file, as one policy: a reload
// whose file does not load keeps the running list and says so; one that
// loads applies both; and a request never sees a list of one reload with a
// file of another.
func TestAppClientsSwapWithTheAccessFile(t *testing.T) {
	certs, pins := clientCerts(t, "anna")
	e := newAuthEnv(t, "-", certs)
	path := filepath.Join(t.TempDir(), "access.yaml")
	e.conf.ApiServer.AccessFile = path
	writeAccess(t, path, pins, false, [2]string{"anna", "read-only"})
	e.conf.ApiServer.AppClients = []string{"anna"}
	e.conf.reloadApiAccess()
	h := e.conf.Internal.ApiAccess
	if st := h.load(); !st.appClients["anna"] {
		t.Fatalf("anna is not an application client after the reload: %+v", st)
	}

	if err := os.WriteFile(path, []byte("clients:\n  - {name: anna, pin: x, role: read-only}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	e.conf.ApiServer.AppClients = nil
	msg := e.conf.reloadApiAccess()
	if !strings.Contains(msg, AccessFileNotReloaded) || !strings.Contains(msg, "app-clients is NOT applied either") {
		t.Errorf("reload with a broken file: %q", msg)
	}
	if st := h.load(); !st.appClients["anna"] || len(st.AppClients) != 1 {
		t.Errorf("the broken reload changed the application clients: %+v", st.AppClients)
	}
	writeAccess(t, path, pins, false, [2]string{"anna", "read-only"})
	e.conf.reloadApiAccess()
	if st := h.load(); st.appClients["anna"] {
		t.Errorf("the good reload did not apply the new list: %+v", st.AppClients)
	}

	// Two policies in turn: anna read-only and an application client, and
	// anna read-write and an operator. Every request sees one of them, and
	// the requests go on until each policy has been published by the
	// writer and seen by a request at least twice (seen counts the
	// changes a request saw), so that the check is not made against the
	// first policy alone.
	writeAccess(t, path, pins, false, [2]string{"anna", "read-write"})
	e.conf.ApiServer.AppClients = nil
	e.conf.reloadApiAccess()
	leaf, _ := x509.ParseCertificate(certs["anna"].Certificate[0])
	req := func() (ApiIdentity, int, string) {
		r := httptest.NewRequest(http.MethodPost, "/api/v1/ping", nil)
		r.TLS = &tls.ConnectionState{Version: tls.VersionTLS13, PeerCertificates: []*x509.Certificate{leaf}}
		return e.conf.authenticateApiRequest(r)
	}
	var stop, writerFailed atomic.Bool
	var published atomic.Int64
	var writerErr error // set before writerFailed, read after wg.Wait
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		fail := func(err error) {
			writerErr = err
			writerFailed.Store(true)
		}
		for i := 0; !stop.Load(); i++ {
			// The list first, then the file, put in place whole (a
			// rename): a request checks the file and may load it before
			// the reload does (refreshApiAccess), and must then find the
			// list that goes with it.
			accessMu.Lock()
			if i%2 == 0 {
				e.conf.ApiServer.AppClients = []string{"anna"}
			} else {
				e.conf.ApiServer.AppClients = nil
			}
			accessMu.Unlock()
			tmp := path + ".new"
			role := "read-write"
			if i%2 == 0 {
				role = "read-only"
			}
			if err := writeAccessClients(tmp, pins, false, [2]string{"anna", role}); err != nil {
				fail(err)
				return
			}
			if err := os.Rename(tmp, path); err != nil {
				fail(err)
				return
			}
			e.conf.reloadApiAccess()
			published.Add(1)
		}
	}()
	const wantSeen = 4 // read-only, read-write, read-only, read-write
	deadline := time.Now().Add(20 * time.Second)
	seen, lastApp := 0, false
	for i := 0; i < 2000 || seen < wantSeen; i++ {
		if writerFailed.Load() {
			break
		}
		id, status, msg := req()
		if status != 0 {
			t.Errorf("request %d refused (%d %q): every policy authenticates anna", i, status, msg)
			break
		}
		// Exactly one of the two policies: read-only and an application
		// client, or read-write and an operator. Anything else (admin, say)
		// is neither.
		if !(id.Role == RoleReadOnly && id.App) && !(id.Role == RoleReadWrite && !id.App) {
			t.Errorf("a request saw role %s with App=%v: a list and a file of different reloads, or neither policy", id.Role, id.App)
			break
		}
		if id.App != lastApp {
			seen++
			lastApp = id.App
		}
		if seen < wantSeen && time.Now().After(deadline) {
			t.Errorf("after %d requests and %d policies published, the requests saw %d policy changes, want %d",
				i+1, published.Load(), seen, wantSeen)
			break
		}
		if seen < wantSeen && i%100 == 99 {
			runtime.Gosched() // let the writer publish the next policy
		}
	}
	stop.Store(true)
	wg.Wait()
	if writerErr != nil {
		t.Fatalf("the writer stopped: %v", writerErr)
	}
}

// A config reload decodes the new apiserver: block into the running config
// under confMu, and puts the running one back when it refuses the new
// config (reloadConfig). A request that finds the access file changed
// meanwhile loads it, with apiserver.app-clients: it waits for the reload
// (confMu), so it never puts in force the list of a refused config.
func TestARequestDuringARefusedReloadKeepsTheRunningAppClients(t *testing.T) {
	certs, pins := clientCerts(t, "anna", "bob")
	e := newAuthEnv(t, "-", certs)
	path := filepath.Join(t.TempDir(), "access.yaml")
	e.conf.ApiServer.AccessFile = path
	writeAccess(t, path, pins, false, [2]string{"anna", "read-write"})
	e.conf.reloadApiAccess()
	leaf, _ := x509.ParseCertificate(certs["anna"].Certificate[0])
	req := func() ApiIdentity {
		r := httptest.NewRequest(http.MethodPost, "/api/v1/ping", nil)
		r.TLS = &tls.ConnectionState{Version: tls.VersionTLS13, PeerCertificates: []*x509.Certificate{leaf}}
		id, status, msg := e.conf.authenticateApiRequest(r)
		if status != 0 {
			t.Errorf("refused (%d %q): the access file has anna", status, msg)
		}
		return id
	}
	if req().App {
		t.Fatal("anna is an application client before the reload")
	}

	// As reloadConfig: the new block decoded into the running config under
	// confMu, then refused and the running block put back. Meanwhile the
	// access file changes (a client command, or an edit), so the next
	// request loads it. The new file is written before the lock, which a
	// failed write (t.Fatal) would leave held; it goes in place under it.
	tmp := path + ".new"
	writeAccess(t, tmp, pins, false, [2]string{"anna", "read-write"}, [2]string{"bob", "read-only"})
	confMu.Lock()
	running := e.conf.ApiServer
	e.conf.ApiServer.AppClients = []string{"anna"}
	if err := os.Rename(tmp, path); err != nil {
		confMu.Unlock()
		t.Fatal(err)
	}
	got := make(chan ApiIdentity, 1)
	go func() { got <- req() }()
	var id ApiIdentity
	answered := false
	select {
	case id = <-got: // it did not wait for the reload
		answered = true
	case <-time.After(200 * time.Millisecond):
	}
	e.conf.ApiServer = running
	confMu.Unlock()
	if !answered {
		id = <-got
	}
	if id.App {
		t.Error("a request during a refused reload made anna an application client: the refused config's app-clients went into force")
	}
	if st := e.conf.Internal.ApiAccess.load(); st == nil || len(st.Clients) != 2 || len(st.AppClients) != 0 {
		t.Errorf("the running policy: %+v, want the new file and no application clients", st)
	}
}

// A daemon with no access file in force has no application clients. When a
// reload brings an access file and app-clients together, and the file does
// not load, the reply says that app-clients is not applied either, and the
// running policy (none) stays as it was. The same after a start whose file
// did not load.
func TestAppClientsNoteWhenTheFirstAccessFileDoesNotLoad(t *testing.T) {
	certs, _ := clientCerts(t, "anna")
	e := newAuthEnv(t, "-", certs)
	h := e.conf.Internal.ApiAccess
	e.conf.ApiServer.AccessFile = filepath.Join(t.TempDir(), "absent.yaml")
	e.conf.ApiServer.AppClients = []string{"anna"}
	// A file that is not there is no TLS clients, application clients
	// included: nothing to apply them to.
	if msg := e.conf.reloadApiAccess(); !strings.Contains(msg, "No access file") {
		t.Errorf("a first access file that is not there, with app-clients: %q", msg)
	}
	if st := h.load(); st == nil || !st.Missing || len(st.AppClients) != 0 {
		t.Errorf("the running policy: %+v, want no file and no application clients", st)
	}
	e.conf.ApiServer.AppClients = nil
	if msg := e.conf.reloadApiAccess(); strings.Contains(msg, "app-clients") {
		t.Errorf("no app-clients configured or running, yet the reply says %q", msg)
	}

	// After a start whose file did not load: in force but closed (503),
	// with no application clients.
	broken := filepath.Join(t.TempDir(), "broken.yaml")
	if err := os.WriteFile(broken, []byte("clients:\n  - {name: anna, pin: x, role: read-only}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	e.conf.ApiServer.AccessFile = broken
	e.conf.initApiAccess()
	if st := h.load(); st == nil || st.Err == nil {
		t.Fatalf("a start with a broken file: %+v, want the policy closed", st)
	}
	e.conf.ApiServer.AppClients = []string{"anna"}
	if msg := e.conf.reloadApiAccess(); !strings.Contains(msg, "app-clients is NOT applied either") {
		t.Errorf("after a failed start, a reload with app-clients: %q", msg)
	}
}

// apiserver.app-clients names access-file clients: a name no client can
// have (empty) is a config error, and any name the access file takes is
// accepted, one that `client add` would refuse ("two words") included.
func TestAppClientsNamesAreChecked(t *testing.T) {
	a := ApiServerConf{AppClients: []string{"provisioner", ""}}
	if err := a.validateAccessSettings(); err == nil || !strings.Contains(err.Error(), "app-clients") {
		t.Errorf("an empty name: %v", err)
	}
	a.AppClients = []string{"provisioner", "two words"}
	if err := a.validateAccessSettings(); err != nil {
		t.Errorf("names the access file takes: %v", err)
	}
	if err := ValidateAccessFile(&AccessFile{Clients: []AccessClient{{Name: "two words",
		Pin: "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=", Role: "read-write"}}}); err != nil {
		t.Errorf("the access file refuses a name app-clients takes: %v", err)
	}
}

// A plain-text refusal reaches a CLI as an ApiRefusal, and prints as the
// verdict, then the daemon's words, no line over 72 columns after the
// "Error from <daemon>: " prefix.
func TestApiRefusalReport(t *testing.T) {
	ref := &ApiRefusal{Status: 403, Msg: "zone a-rather-long-zone-name.example.: API owner is config, not cert:provisioner\n  an operator grants it with api-owner: cert:provisioner in the config"}
	out := `Error from "tdns-auth": ` + ref.Report()
	lines := strings.Split(out, "\n")
	if lines[0] != `Error from "tdns-auth": refused (HTTP 403):` {
		t.Errorf("first line %q", lines[0])
	}
	for _, l := range lines {
		if len(l) > 72 {
			t.Errorf("line over 72 columns: %q", l)
		}
	}
	if !strings.Contains(out, "an operator grants it with api-owner: cert:provisioner") {
		t.Errorf("the hint is lost: %q", out)
	}
	if got := (&ApiRefusal{Status: 400}).Report(); got != "HTTP 400 from the daemon:\n  Bad Request" {
		t.Errorf("an empty 400: %q", got)
	}
}

// A refusal names the command once: "imr flush", not "imr imr-flush".
func TestApiCommandNameDropsTheRepeatedRouteName(t *testing.T) {
	for _, tc := range []struct{ route, cmd, want string }{
		{"/api/v1/imr", "imr-flush", "imr flush"},
		{"/api/v1/zone", "bump", "zone bump"},
		{"/api/v1/scanner/poll", "status", "scanner poll status"},
		{"/api/v1/config/paths", "", "config paths"},
	} {
		if got := apiCommandName(tc.route, tc.cmd, ""); got != tc.want {
			t.Errorf("apiCommandName(%q, %q) = %q, want %q", tc.route, tc.cmd, got, tc.want)
		}
	}
}

// The same refusal on the primary path (template-provisioned), which
// stages the inline key apart from the secondary path: an application's
// primary add whose inline key exists under another API owner is refused,
// identical secret and all, and leaves no zone.
func TestAppPrimaryAddRefusesAnotherOwnersInlineKey(t *testing.T) {
	resetZonesForTest()
	t.Cleanup(resetZonesForTest)
	conf, _ := newTestConfigForCores(t)
	conf.Internal.KeyDB = newTestKeyDB(t)
	conf.Internal.TsigKeyStore = NewTsigKeyStore()
	withTestTemplates(t, map[string]ZoneConf{"dyn-test": dynPrimaryTestTemplate(t.TempDir())})
	resp, err := conf.Internal.KeyDB.TsigKeyMgmt(conf, nil, KeystorePost{SubCommand: "add", TsigKeyname: "theirs.",
		TsigAlgorithm: "hmac-sha256", TsigSecret: b64Secret16, Owner: "cert:other", Creator: "test"})
	if err != nil {
		t.Fatal(err)
	}
	// In the key store too, where staging compares the secrets.
	if err := ApplyTsigCacheDelta(conf.Internal.TsigKeyStore, conf.Internal.KeyDB, resp.TsigCacheDelta); err != nil {
		t.Fatal(err)
	}
	// Another secret too: the same refusal, so the answer does not tell
	// whether a guess matches.
	for _, secret := range []string{b64Secret16, "YWJjZGVmZ2hpamtsbW5vcA=="} {
		_, err := conf.ProvisionDynamicZone(context.Background(), DynamicZoneInput{
			Name: "p2.example", Type: Primary, Template: "dyn-test",
			TsigName: "theirs.", TsigSecret: secret,
			AppClient: "provisioner", ApiOwner: "cert:provisioner",
		}, true)
		if err == nil || !strings.Contains(err.Error(), "TSIG key theirs. exists and is not a key of API owner cert:provisioner") {
			t.Errorf("an application's primary add with another's key inline, secret %s: %v, want it refused", secret, err)
		}
		if _, ok := Zones.Get("p2.example."); ok {
			t.Error("the refused primary add left its zone")
		}
	}
}

// A zone file that an application client's add did not make (an earlier
// zone's of the name, whose delete could not remove it) is not the new
// zone's: a primary would load it, a persistent secondary adopt it at its
// first bind. The add is refused and the file left as it is. An
// operator's add of the name uses it, as before.
func TestAppAddRefusesAZoneFileItDidNotMake(t *testing.T) {
	const old = "the former owner's records\n"
	leftover := func(t *testing.T, path string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(old), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	unchanged := func(t *testing.T, what, path string) {
		t.Helper()
		if b, err := os.ReadFile(path); err != nil || string(b) != old {
			t.Errorf("%s: the leftover file is now %q (%v)", what, b, err)
		}
	}
	const want = "not added: a zone file for it exists, which this add did not make"

	dir := ownerTestConf(t)
	path := GetDynamicZoneFilePath("left.example.", dir)
	leftover(t, path)
	if resp := postZone(t, secondaryAdd("left.example."), &appCaller); !resp.Error || !strings.Contains(resp.ErrorMsg, want) {
		t.Errorf("an application's secondary add over a leftover copy: %q, want %q", resp.ErrorMsg, want)
	}
	if _, ok := Zones.Get("left.example."); ok {
		t.Error("the refused secondary add registered the zone")
	}
	unchanged(t, "secondary", path)
	if resp := postZone(t, secondaryAdd("left.example."), &socketCaller); resp.Error {
		t.Errorf("an operator's secondary add over a leftover copy: %q", resp.ErrorMsg)
	}

	// An option a secondary may not have gets the add a warning
	// (normalizeOptionsForRole), which registers a zone that is not in
	// Zones yet (SetError). Set before the refusal, it left the zone
	// registered, and a retry once the file was gone got "already exists".
	prevApp := Globals.App.Type
	Globals.App.Type = AppTypeAuth
	t.Cleanup(func() { Globals.App.Type = prevApp })
	warnPath := GetDynamicZoneFilePath("warn.example.", dir)
	leftover(t, warnPath)
	warnAdd := secondaryAdd("warn.example.")
	warnAdd.Options = []string{"allow-updates"}
	if resp := postZone(t, warnAdd, &appCaller); !resp.Error || !strings.Contains(resp.ErrorMsg, want) {
		t.Errorf("an application's add with a warning, over a leftover copy: %q, want %q", resp.ErrorMsg, want)
	}
	if _, ok := Zones.Get("warn.example."); ok {
		t.Error("the refused secondary add with a warning registered the zone")
	}
	if err := os.Remove(warnPath); err != nil {
		t.Fatal(err)
	}
	if resp := postZone(t, warnAdd, &appCaller); resp.Error {
		t.Errorf("the application's add again, the file removed: %q", resp.ErrorMsg)
	}
	if wz, ok := Zones.Get("warn.example."); !ok {
		t.Error("the accepted add with a warning is not in Zones")
	} else {
		wz.mu.Lock()
		_, warned := wz.Errors[ConfigWarning]
		wz.mu.Unlock()
		if !warned {
			t.Error("the accepted add lost its normalization warning")
		}
	}

	resetZonesForTest()
	conf, _ := newTestConfigForCores(t)
	conf.Internal.KeyDB = newTestKeyDB(t)
	conf.Internal.TsigKeyStore = NewTsigKeyStore()
	tdir := t.TempDir()
	withTestTemplates(t, map[string]ZoneConf{"dyn-test": dynPrimaryTestTemplate(tdir)})
	path = filepath.Join(tdir, "p4.example.zone")
	leftover(t, path)
	_, err := conf.ProvisionDynamicZone(context.Background(), DynamicZoneInput{
		Name: "p4.example", Type: Primary, Template: "dyn-test",
		AppClient: "provisioner", ApiOwner: "cert:provisioner",
	}, true)
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("an application's primary add over a leftover zone file: %v, want %q", err, want)
	}
	if _, ok := Zones.Get("p4.example."); ok {
		t.Error("the refused primary add registered the zone")
	}
	unchanged(t, "primary", path)
	if _, err := conf.ProvisionDynamicZone(context.Background(), DynamicZoneInput{
		Name: "p4.example", Type: Primary, Template: "dyn-test", ApiOwner: ApiOwnerApi,
	}, true); err != nil {
		t.Errorf("an operator's primary add over a leftover zone file: %v", err)
	}
}

// An application's add checks its inline TSIG key again under
// templateApplyMu: another application's add that registers the same key
// name and secret after the first check, and before this add takes the
// lock, makes the key that application's, and this add is refused rather
// than attached to it (commitStagedTsigKey takes an identical existing key
// as it is). testHookAddLocking runs that other add in between, on the
// secondary path and on the primary path.
func TestAppAddRechecksTheInlineKeyUnderTheLock(t *testing.T) {
	t.Cleanup(func() { testHookAddLocking = nil })

	ownerTestConf(t)
	testHookAddLocking = func() {
		testHookAddLocking = nil
		theirs := secondaryAdd("theirs.example.")
		theirs.TsigName, theirs.TsigSecret = "race.", b64Secret16
		if resp := postZone(t, theirs, &otherApp); resp.Error {
			t.Fatalf("the other application's add: %s", resp.ErrorMsg)
		}
	}
	mine := secondaryAdd("mine.example.")
	mine.TsigName, mine.TsigSecret = "race.", b64Secret16
	resp := postZone(t, mine, &appCaller)
	if !resp.Error || !strings.Contains(resp.ErrorMsg, "TSIG key race. exists and is not a key of API owner cert:provisioner") {
		t.Errorf("a secondary add whose inline key another application registered meanwhile: %q, want it refused", resp.ErrorMsg)
	}
	if _, ok := Zones.Get("mine.example."); ok {
		t.Error("the refused secondary add left its zone")
	}
	if row, err := getTsigKeystoreByName(Conf.Internal.KeyDB, "race."); err != nil || tsigKeystoreEffectiveOwner(row) != "cert:other" {
		t.Errorf("the key: %+v, %v; want it the other application's", row, err)
	}

	resetZonesForTest()
	t.Cleanup(resetZonesForTest)
	conf, _ := newTestConfigForCores(t)
	conf.Internal.KeyDB = newTestKeyDB(t)
	conf.Internal.TsigKeyStore = NewTsigKeyStore()
	withTestTemplates(t, map[string]ZoneConf{"dyn-test": dynPrimaryTestTemplate(t.TempDir())})
	testHookAddLocking = func() {
		testHookAddLocking = nil
		r, err := conf.Internal.KeyDB.TsigKeyMgmt(conf, nil, KeystorePost{SubCommand: "add", TsigKeyname: "race.",
			TsigAlgorithm: "hmac-sha256", TsigSecret: b64Secret16, Owner: "cert:other", Creator: "inline-zone"})
		if err != nil {
			t.Fatal(err)
		}
		if err := ApplyTsigCacheDelta(conf.Internal.TsigKeyStore, conf.Internal.KeyDB, r.TsigCacheDelta); err != nil {
			t.Fatal(err)
		}
	}
	_, err := conf.ProvisionDynamicZone(context.Background(), DynamicZoneInput{
		Name: "p3.example", Type: Primary, Template: "dyn-test",
		TsigName: "race.", TsigSecret: b64Secret16,
		AppClient: "provisioner", ApiOwner: "cert:provisioner",
	}, true)
	if err == nil || !strings.Contains(err.Error(), "TSIG key race. exists and is not a key of API owner cert:provisioner") {
		t.Errorf("a primary add whose inline key another application registered meanwhile: %v, want it refused", err)
	}
	if _, ok := Zones.Get("p3.example."); ok {
		t.Error("the refused primary add left its zone")
	}
}

// An application client's update is applied to the zone instance it was
// authorized against, or not at all. While it waits in the update queue its
// zone may be deleted and another application add a zone of the same name:
// the update must not reach that zone. Nor a zone whose removal has
// started, nor one that is no longer the client's. An operator's update
// still goes to the zone of its name.
func TestAppUpdateGoesOnlyToTheZoneItWasAuthorizedFor(t *testing.T) {
	resetZonesForTest()
	t.Cleanup(resetZonesForTest)
	const name = "race.example."
	const zoneText = `race.example.	3600	IN	SOA	ns1.race.example. hostmaster.race.example. 1 7200 1800 604800 7200
race.example.	3600	IN	NS	ns1.race.example.
ns1.race.example.	3600	IN	A	192.0.2.1
`
	kdb := newTestKeyDB(t)
	kdb.UpdateQ = make(chan UpdateRequest, 4)
	// Each zone of the name at a serial of its own: the journal the KeyDB
	// keeps under the name must see the second zone's serials advance.
	serial := 0
	newZone := func(owner string) *ZoneData {
		serial += 100
		zd := testZone(t, name, strings.Replace(zoneText, " 1 7200", fmt.Sprintf(" %d 7200", serial), 1))
		zd.ZoneType = Primary
		zd.Options = map[ZoneOption]bool{OptAllowApiUpdates: true}
		zd.KeyDB = kdb
		zd.setApiOwner(owner)
		return zd
	}
	hasA := func(zd *ZoneData, ip string) bool {
		od, err := zd.GetOwner("www." + name)
		if err != nil || od == nil {
			return false
		}
		for _, rr := range od.RRtypes.GetOnlyRRSet(dns.TypeA).RRs {
			if a, ok := rr.(*dns.A); ok && a.A.String() == ip {
				return true
			}
		}
		return false
	}
	asApp := context.WithValue(context.Background(), apiIdentityKey{}, appCaller)
	// update sends one addrr through ApiZoneUpdate on zd, the zone the
	// handler resolved and checked, as id (nil: an operator), runs between
	// (the queue wait) once the update is queued, and then applies it.
	update := func(zd *ZoneData, ctx context.Context, ip string, between func()) error {
		t.Helper()
		done := make(chan error, 1)
		go func() {
			_, err := zd.ApiZoneUpdate(ctx, ZonePost{Command: "update", Zone: name, UpdateVerb: VerbAddRR,
				UpdateRRs: []string{"www." + name + " 3600 IN A " + ip}})
			done <- err
		}()
		var ur UpdateRequest
		select {
		case ur = <-kdb.UpdateQ:
		case err := <-done:
			t.Fatalf("the update was not queued: %v", err)
		case <-time.After(10 * time.Second):
			t.Fatal("the update was not queued")
		}
		between()
		kdb.applyUpdate(context.Background(), ur)
		select {
		case err := <-done:
			return err
		case <-time.After(10 * time.Second):
			t.Fatal("no answer to the update")
		}
		return nil
	}

	mine := newZone("cert:provisioner")
	Zones.Set(name, mine)
	if err := update(mine, asApp, "192.0.2.10", func() {}); err != nil || !hasA(mine, "192.0.2.10") {
		t.Fatalf("an update of the own zone: %v", err)
	}

	// Deleted while queued, and re-added by another application.
	theirs := newZone("cert:other")
	err := update(mine, asApp, "192.0.2.11", func() { Zones.Set(name, theirs) })
	if err == nil || !strings.Contains(err.Error(), "was removed or replaced while the update waited") {
		t.Errorf("an update whose zone another application has re-added: %v, want it refused", err)
	}
	if hasA(theirs, "192.0.2.11") || hasA(mine, "192.0.2.11") {
		t.Error("the refused update was applied")
	}

	// The same, at the check under zd.mu (applyZoneUpdate), which a
	// replacement after the updater resolved the zone meets.
	ur := UpdateRequest{Cmd: "ZONE-UPDATE", ZoneName: name, PreAuthorized: true, AppClient: "provisioner", AppZone: mine,
		Actions: []dns.RR{withdrawalRR(t, "www."+name+" 3600 IN A 192.0.2.12")}}
	if _, _, err := mine.applyZoneUpdate(ur, kdb, func() {}); err == nil || !strings.Contains(err.Error(), "was removed or replaced") {
		t.Errorf("the locked check, with the zone replaced: %v, want it refused", err)
	}

	// Its removal has started (RemoveDynamicZone marks it under zd.mu).
	Zones.Set(name, mine)
	err = update(mine, asApp, "192.0.2.13", func() {
		mine.mu.Lock()
		mine.signalPassRetired = true
		mine.mu.Unlock()
	})
	if err == nil || !strings.Contains(err.Error(), "was removed or replaced") || hasA(mine, "192.0.2.13") {
		t.Errorf("an update of a zone whose removal started: %v, want it refused", err)
	}
	mine.mu.Lock()
	mine.signalPassRetired = false
	mine.mu.Unlock()

	// Handed to another application meanwhile (zone setowner).
	err = update(mine, asApp, "192.0.2.14", func() { mine.setApiOwner("cert:other") })
	if err == nil || !strings.Contains(err.Error(), "not a zone of API owner cert:provisioner") || hasA(mine, "192.0.2.14") {
		t.Errorf("an update of a zone handed over meanwhile: %v, want it refused", err)
	}

	// An operator's update goes to the zone of its name, as before.
	Zones.Set(name, theirs)
	if err := update(mine, context.Background(), "192.0.2.15", func() {}); err != nil || !hasA(theirs, "192.0.2.15") {
		t.Errorf("an operator's update: %v, want it applied to the zone served under the name", err)
	}
}

// goroutineWaitsIn says whether a goroutine waits for a mutex in a call of
// fn and in none of the calls in not. The names are matched as parts of
// the stack trace's, which an inlined closure changes ("APICatalog.1").
func goroutineWaitsIn(fn string, not ...string) bool {
	buf := make([]byte, 1<<20)
	n := runtime.Stack(buf, true)
	for n == len(buf) {
		buf = make([]byte, 2*len(buf))
		n = runtime.Stack(buf, true)
	}
next:
	for _, g := range strings.Split(string(buf[:n]), "\n\n") {
		if !strings.Contains(g, fn) || !strings.Contains(g, "Mutex).Lock(") {
			continue
		}
		for _, o := range not {
			if strings.Contains(g, o) {
				continue next
			}
		}
		return true
	}
	return false
}

// awaitBlocked polls cond until it holds, and fails the test after five
// seconds, or as soon as done (a call that should still be waiting) has
// returned.
func awaitBlocked[T any](t *testing.T, what string, done <-chan T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		select {
		case v := <-done:
			t.Fatalf("%s: returned instead (%v)", what, v)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s: not after five seconds", what)
		}
		time.Sleep(time.Millisecond)
	}
}

// An application's inline TSIG key is refused when the keystore cannot say
// whether a key of that name exists: only "no such key" lets the add go on,
// since an identical key in the key store is taken as it is, whoever has
// it.
func TestAppInlineKeyRefusedWhenTheKeystoreCannotBeChecked(t *testing.T) {
	ownerTestConf(t)
	staged := &TsigDetails{Name: "k1.", Algorithm: "hmac-sha256.", Secret: b64Secret16}
	if err := Conf.appTsigKeyRefusal("provisioner", "dyn.example.", nil, staged); err != nil {
		t.Fatalf("a key that does not exist: %v", err)
	}
	if _, err := Conf.Internal.KeyDB.DB.Exec("DROP TABLE TsigKeystore"); err != nil {
		t.Fatal(err)
	}
	err := Conf.appTsigKeyRefusal("provisioner", "dyn.example.", nil, staged)
	if err == nil || !strings.Contains(err.Error(), "the keystore could not be checked") {
		t.Errorf("a keystore that cannot be read: %v, want the inline key refused", err)
	}
	if err := Conf.appTsigKeyRefusal("", "dyn.example.", nil, staged); err != nil {
		t.Errorf("an operator: %v", err)
	}
}

// An application client's rollover write holds templateApplyMu from its
// ownership check to its write under the rollover lock. A zone setowner
// that comes while the write waits for the rollover lock waits for the
// write, so the write is never made after the zone was handed over.
func TestAppRolloverWriteIsOrderedWithSetOwner(t *testing.T) {
	z := scopeZones(t)
	lock := AcquireRolloverLock(z["own"])
	lock.Lock()
	locked := true
	t.Cleanup(func() {
		if locked {
			lock.Unlock()
		}
	})

	cancelled := make(chan int, 1)
	go func() {
		rec := postAs(t, APIRolloverCancel(&Conf), "POST", "/api/v1/rollover/cancel",
			RolloverCancelRequest{Zone: z["own"], KeyType: "ZSK"}, &appCaller)
		cancelled <- rec.Code
	}()
	awaitBlocked(t, "the cancel waiting for the rollover lock", cancelled, func() bool {
		return goroutineWaitsIn(".APIRolloverCancel.", "resolveRolloverWriteRequest")
	})

	handed := make(chan error, 1)
	go func() {
		_, _, err := Conf.SetZoneApiOwner(z["own"], "cert:other")
		handed <- err
	}()
	awaitBlocked(t, "the setowner waiting for the cancel", handed, func() bool {
		return goroutineWaitsIn(".SetZoneApiOwner(")
	})
	if owner, _ := ZoneApiOwner(z["own"]); owner != "cert:provisioner" {
		t.Errorf("API owner %q while the application's cancel waited", owner)
	}

	lock.Unlock()
	locked = false
	select {
	case code := <-cancelled:
		if code != http.StatusOK {
			t.Errorf("the cancel, checked before the setowner: HTTP %d, want 200", code)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the cancel did not complete")
	}
	select {
	case err := <-handed:
		if err != nil {
			t.Fatalf("setowner: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the setowner did not complete after the cancel")
	}
	rec := postAs(t, APIRolloverCancel(&Conf), "POST", "/api/v1/rollover/cancel",
		RolloverCancelRequest{Zone: z["own"], KeyType: "ZSK"}, &appCaller)
	if rec.Code != http.StatusForbidden || !refusedForApp(rec.Body.String()) {
		t.Errorf("a cancel after the setowner: HTTP %d %q, want a refusal", rec.Code, rec.Body.String())
	}
}

// lockCheckingWriter records, at each write of a reply, which of the locks
// a rollover write holds are still held.
type lockCheckingWriter struct {
	*httptest.ResponseRecorder
	zone string
	held map[string]bool
}

func (w *lockCheckingWriter) check() {
	if templateApplyMu.TryLock() {
		templateApplyMu.Unlock()
	} else {
		w.held["templateApplyMu"] = true
	}
	if l := AcquireRolloverLock(w.zone); l.TryLock() {
		l.Unlock()
	} else {
		w.held["the rollover lock"] = true
	}
}

func (w *lockCheckingWriter) WriteHeader(status int) {
	w.check()
	w.ResponseRecorder.WriteHeader(status)
}

func (w *lockCheckingWriter) Write(b []byte) (int, error) {
	w.check()
	return w.ResponseRecorder.Write(b)
}

// A rollover write's reply, success or error, is written once the
// rollover lock, and an application client's templateApplyMu, are
// released: a client slow to read it holds up neither the rollover tick
// nor any command that waits for templateApplyMu.
func TestRolloverWriteRepliesAfterItsLocksAreReleased(t *testing.T) {
	z := scopeZones(t)
	own, _ := Zones.Get(z["own"])
	prevPol := own.DnssecPolicy
	own.DnssecPolicy = &DnssecPolicy{Name: "test"}
	t.Cleanup(func() { own.DnssecPolicy = prevPol })
	for _, tc := range []struct {
		name string
		h    http.HandlerFunc
		body any
	}{
		{"asap", APIRolloverAsap(&Conf), RolloverAsapRequest{Zone: z["own"], KeyType: "ZSK"}},
		{"cancel", APIRolloverCancel(&Conf), RolloverCancelRequest{Zone: z["own"], KeyType: "ZSK"}},
		{"cancel refused", APIRolloverCancel(&Conf), RolloverCancelRequest{Zone: z["own"], KeyType: "ZSK", AlgRoll: true}},
		{"reset", APIRolloverReset(&Conf), RolloverResetRequest{Zone: z["own"], KeyID: 4711}},
		{"unstick", APIRolloverUnstick(&Conf), RolloverUnstickRequest{Zone: z["own"]}},
	} {
		for _, id := range []*ApiIdentity{&appCaller, &certCaller} {
			who := map[bool]string{true: "an application", false: "an operator"}[id.App]
			var buf bytes.Buffer
			if err := json.NewEncoder(&buf).Encode(tc.body); err != nil {
				t.Fatal(err)
			}
			req := httptest.NewRequest("POST", "/api/v1/rollover", &buf)
			req = req.WithContext(context.WithValue(req.Context(), apiIdentityKey{}, *id))
			w := &lockCheckingWriter{ResponseRecorder: httptest.NewRecorder(), zone: z["own"], held: map[string]bool{}}
			tc.h(w, req)
			if w.Body.Len() == 0 {
				t.Errorf("%s by %s: no reply", tc.name, who)
			}
			for l := range w.held {
				t.Errorf("%s by %s: the reply (HTTP %d) was written with %s held", tc.name, who, w.Code, l)
			}
		}
	}
}

// An application client's zone update holds zd.mu from its last ownership
// check (appUpdateTargetRefusalLocked) until it is staged and published,
// and zone setowner gives the zone its new owner under zd.mu: a setowner
// that comes during the apply waits for it, so the update is never
// applied after the zone was handed over, and one checked after the
// setowner is refused.
func TestAppZoneUpdateIsOrderedWithSetOwner(t *testing.T) {
	z := scopeZones(t)
	zd, _ := Zones.Get(z["own"])
	ur := UpdateRequest{Cmd: "ZONE-UPDATE", ZoneName: z["own"], PreAuthorized: true,
		AppClient: "provisioner", AppZone: zd}

	// As applyZoneUpdate: the check, then the stage and the publish, in
	// one hold of zd.mu.
	zd.mu.Lock()
	locked := true
	t.Cleanup(func() {
		if locked {
			zd.mu.Unlock()
		}
	})
	if err := zd.appUpdateTargetRefusalLocked(ur); err != nil {
		t.Fatalf("the update of the own zone: %v", err)
	}
	handed := make(chan error, 1)
	go func() {
		_, _, err := Conf.SetZoneApiOwner(z["own"], "cert:other")
		handed <- err
	}()
	awaitBlocked(t, "the setowner waiting for the update", handed, func() bool {
		return goroutineWaitsIn(".SetZoneApiOwner(")
	})
	if owner := zd.EffectiveApiOwner(); owner != "cert:provisioner" {
		t.Errorf("API owner %q while the application's update was applied", owner)
	}
	zd.mu.Unlock()
	locked = false

	select {
	case err := <-handed:
		if err != nil {
			t.Fatalf("setowner: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the setowner did not complete after the update")
	}
	zd.mu.Lock()
	err := zd.appUpdateTargetRefusalLocked(ur)
	zd.mu.Unlock()
	if err == nil || !strings.Contains(err.Error(), "not a zone of API owner cert:provisioner") {
		t.Errorf("an update checked after the setowner: %v, want it refused", err)
	}
}

// A catalog member takes its owner from its catalog zone, and an
// application's update of a member is checked and published under the
// member's zd.mu, which a setowner of the catalog zone does not take to
// give it its owner. It takes and gives back each member's zd.mu once the
// owner is in force: an update checked for the old owner has published
// before the setowner returns, and one checked after it is refused.
func TestAppCatalogMemberUpdateIsOrderedWithSetOwner(t *testing.T) {
	scopeZones(t)
	cat := &ZoneData{ZoneName: "ocat.example.", ZoneType: Primary,
		Options: map[ZoneOption]bool{OptCatalogZone: true}}
	cat.setApiOwner("cert:provisioner")
	Zones.Set(cat.ZoneName, cat)
	member := &ZoneData{ZoneName: "omember.example.", ZoneType: Secondary, SourceCatalog: cat.ZoneName,
		Options: map[ZoneOption]bool{OptAutomaticZone: true}}
	Zones.Set(member.ZoneName, member)
	ur := UpdateRequest{Cmd: "ZONE-UPDATE", ZoneName: member.ZoneName, PreAuthorized: true,
		AppClient: "provisioner", AppZone: member}

	// As applyZoneUpdate: the check, then the stage and the publish, in
	// one hold of the member's zd.mu.
	member.mu.Lock()
	locked := true
	t.Cleanup(func() {
		if locked {
			member.mu.Unlock()
		}
	})
	if err := member.appUpdateTargetRefusalLocked(ur); err != nil {
		t.Fatalf("the update of a member of the own catalog zone: %v", err)
	}
	handed := make(chan error, 1)
	go func() {
		_, _, err := Conf.SetZoneApiOwner(cat.ZoneName, "cert:other")
		handed <- err
	}()
	awaitBlocked(t, "the catalog setowner waiting for the member's update", handed, func() bool {
		return goroutineWaitsIn(".SetZoneApiOwner(")
	})
	member.mu.Unlock()
	locked = false

	select {
	case err := <-handed:
		if err != nil {
			t.Fatalf("setowner: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the catalog setowner did not complete after the member's update")
	}
	member.mu.Lock()
	err := member.appUpdateTargetRefusalLocked(ur)
	member.mu.Unlock()
	if err == nil || !strings.Contains(err.Error(), "not a zone of API owner cert:provisioner") {
		t.Errorf("a member update checked after the setowner: %v, want it refused", err)
	}
}

// rollover/when reads a zone's keys by its name, so for an application
// client it answers only when the zone its ownership was checked on is
// still the one served under that name once the answer is computed: a
// zone of that name added meanwhile may be another's. An operator gets
// the answer as before.
func TestAppRolloverWhenRefusedWhenTheZoneIsReplaced(t *testing.T) {
	z := scopeZones(t)
	own, _ := Zones.Get(z["own"])
	theirs := &ZoneData{ZoneName: z["own"], ZoneType: Secondary, Options: map[ZoneOption]bool{}}
	theirs.setApiOwner("cert:other")
	t.Cleanup(func() { testHookRolloverWhenComputed = nil })
	for _, tc := range []struct {
		name string
		id   *ApiIdentity
		want int
	}{{"application", &appCaller, http.StatusForbidden}, {"operator", &certCaller, http.StatusOK}} {
		Zones.Set(z["own"], own)
		testHookRolloverWhenComputed = func() { Zones.Set(z["own"], theirs) }
		rec := postAs(t, APIRolloverWhen(&Conf), "GET", "/api/v1/rollover/when?zone="+z["own"], nil, tc.id)
		if rec.Code != tc.want {
			t.Errorf("%s, the zone replaced while the answer was computed: HTTP %d %q, want %d",
				tc.name, rec.Code, rec.Body.String(), tc.want)
		}
		if tc.want == http.StatusForbidden && !strings.Contains(rec.Body.String(), "was removed or replaced") {
			t.Errorf("%s: %q, want it to say the zone was replaced", tc.name, rec.Body.String())
		}
	}
}

// An application client's freeze and thaw check its ownership again under
// templateApplyMu, which zone setowner and a zone reload hold while they
// change a zone's owner: one that comes meanwhile waits, and is refused
// when the zone is no longer its own.
func TestAppFreezeAndThawAreOrderedWithAnOwnerChange(t *testing.T) {
	z := scopeZones(t)
	granted, _ := Zones.Get(z["granted"])
	granted.Options[OptAllowUpdates] = true
	held := false
	t.Cleanup(func() {
		if held {
			templateApplyMu.Unlock()
		}
	})
	for _, tc := range []struct {
		cmd    string
		frozen bool
	}{{"freeze", false}, {"thaw", true}} {
		granted.SetOption(OptFrozen, tc.frozen)
		granted.setApiOwner("cert:provisioner")
		// As a setowner or a reload that hands the zone over: the new
		// owner set under templateApplyMu.
		templateApplyMu.Lock()
		held = true
		done := make(chan ZoneResponse, 1)
		go func() {
			done <- postZone(t, ZonePost{Command: tc.cmd, Zone: z["granted"]}, &appCaller)
		}()
		awaitBlocked(t, tc.cmd+" waiting for the owner change", done, func() bool {
			return goroutineWaitsIn(".APIzone.")
		})
		granted.setApiOwner("cert:other")
		templateApplyMu.Unlock()
		held = false

		var resp ZoneResponse
		select {
		case resp = <-done:
		case <-time.After(5 * time.Second):
			t.Fatalf("%s did not complete after the owner change", tc.cmd)
		}
		if !resp.Error || !refusedForApp(resp.ErrorMsg) {
			t.Errorf("%s of a zone handed over meanwhile: error=%v %q %q, want a refusal",
				tc.cmd, resp.Error, resp.Msg, resp.ErrorMsg)
		}
		granted.mu.Lock()
		frozen := granted.Options[OptFrozen]
		granted.mu.Unlock()
		if frozen != tc.frozen {
			t.Errorf("%s refused, yet frozen is now %v", tc.cmd, frozen)
		}
	}
}

// A freeze or thaw that waits for templateApplyMu while a modify puts a new
// ZoneData in Zones is refused, even when the new one is the client's too:
// it would change, and for a dirty zone write, the ZoneData that is served
// no more, and the zone served under the name would keep its state.
func TestAppFreezeAndThawRefusedWhenTheZoneIsReplaced(t *testing.T) {
	z := scopeZones(t)
	held := false
	t.Cleanup(func() {
		if held {
			templateApplyMu.Unlock()
		}
	})
	for _, tc := range []struct {
		cmd    string
		frozen bool
	}{{"freeze", false}, {"thaw", true}} {
		zone := func() *ZoneData {
			zd := &ZoneData{ZoneName: z["granted"], ZoneType: Primary,
				Options: map[ZoneOption]bool{OptAllowUpdates: true, OptFrozen: tc.frozen}}
			zd.fromStaticConfig.Store(true)
			zd.setApiOwner("cert:provisioner")
			return zd
		}
		old, repl := zone(), zone()
		Zones.Set(z["granted"], old)
		// As a modify: the new ZoneData put in Zones under templateApplyMu.
		templateApplyMu.Lock()
		held = true
		done := make(chan ZoneResponse, 1)
		go func() {
			done <- postZone(t, ZonePost{Command: tc.cmd, Zone: z["granted"]}, &appCaller)
		}()
		awaitBlocked(t, tc.cmd+" waiting for the modify", done, func() bool {
			return goroutineWaitsIn(".APIzone.")
		})
		Zones.Set(z["granted"], repl)
		templateApplyMu.Unlock()
		held = false

		var resp ZoneResponse
		select {
		case resp = <-done:
		case <-time.After(5 * time.Second):
			t.Fatalf("%s did not complete after the modify", tc.cmd)
		}
		if !resp.Error || !strings.Contains(resp.ErrorMsg, "was removed or replaced") {
			t.Errorf("%s of a zone replaced meanwhile: error=%v %q %q, want a refusal",
				tc.cmd, resp.Error, resp.Msg, resp.ErrorMsg)
		}
		for name, zd := range map[string]*ZoneData{"replaced": old, "served": repl} {
			zd.mu.Lock()
			frozen := zd.Options[OptFrozen]
			zd.mu.Unlock()
			if frozen != tc.frozen {
				t.Errorf("%s refused, yet the %s ZoneData's frozen is now %v", tc.cmd, name, frozen)
			}
		}
	}
}

// An application client's policy-set, change-policy and policy-reset
// check its ownership again under templateApplyMu, as freeze does: one
// that comes while a setowner hands the zone over waits for it and is
// refused, so no policy is bound, signed under or persisted as the zone's
// override for the former owner. With the owner unchanged the command
// reaches the policy core as before, which refuses it on its own grounds
// here (no such policy, no config-base policy).
func TestAppPolicyCommandsAreOrderedWithAnOwnerChange(t *testing.T) {
	z := scopeZones(t)
	granted, _ := Zones.Get(z["granted"])
	held := false
	t.Cleanup(func() {
		if held {
			templateApplyMu.Unlock()
		}
	})
	for _, cmd := range []string{"policy-set", "change-policy", "policy-reset"} {
		zp := ZonePost{Command: cmd, Zone: z["granted"], Policy: "no-such-policy", Force: true}
		granted.setApiOwner("cert:provisioner")
		if resp := postZone(t, zp, &appCaller); !resp.Error || !strings.HasPrefix(resp.ErrorMsg, cmd+":") {
			t.Errorf("%s of the own zone: error=%v %q, want the policy core's own answer",
				cmd, resp.Error, resp.ErrorMsg)
		}

		// As a setowner: the new owner set under templateApplyMu.
		templateApplyMu.Lock()
		held = true
		done := make(chan ZoneResponse, 1)
		go func() {
			done <- postZone(t, zp, &appCaller)
		}()
		awaitBlocked(t, cmd+" waiting for the owner change", done, func() bool {
			return goroutineWaitsIn(".APIzone.")
		})
		granted.setApiOwner("cert:other")
		templateApplyMu.Unlock()
		held = false

		select {
		case resp := <-done:
			if !resp.Error || !refusedForApp(resp.ErrorMsg) {
				t.Errorf("%s of a zone handed over meanwhile: error=%v %q, want a refusal",
					cmd, resp.Error, resp.ErrorMsg)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%s did not complete after the owner change", cmd)
		}
	}
}

// zone setowner gives a zone its new owner on the same ZoneData, so a zone
// handed over while rollover/when computed its answer is still the one
// served under its name, and may hold its new owner's rollover state: the
// former owner is refused the answer. An operator gets it as before.
func TestAppRolloverWhenRefusedWhenTheZoneIsHandedOver(t *testing.T) {
	z := scopeZones(t)
	own, _ := Zones.Get(z["own"])
	t.Cleanup(func() { testHookRolloverWhenComputed = nil })
	for _, tc := range []struct {
		name string
		id   *ApiIdentity
		want int
	}{{"application", &appCaller, http.StatusForbidden}, {"operator", &certCaller, http.StatusOK}} {
		own.setApiOwner("cert:provisioner")
		testHookRolloverWhenComputed = func() { own.setApiOwner("cert:other") }
		rec := postAs(t, APIRolloverWhen(&Conf), "GET", "/api/v1/rollover/when?zone="+z["own"], nil, tc.id)
		if rec.Code != tc.want {
			t.Errorf("%s, the zone handed over while the answer was computed: HTTP %d %q, want %d",
				tc.name, rec.Code, rec.Body.String(), tc.want)
		}
		if tc.want == http.StatusForbidden && !refusedForApp(rec.Body.String()) {
			t.Errorf("%s: %q, want an ownership refusal", tc.name, rec.Body.String())
		}
	}
}

// zone desc reads the zone's policy records and NOTIFY state by its name,
// after a probe of its primaries that may take a while: an application
// client gets the description only while the zone is the one it was
// checked on, and still its own. An operator gets it as before.
func TestAppZoneDescRefusedWhenTheZoneChanges(t *testing.T) {
	z := scopeZones(t)
	granted, _ := Zones.Get(z["granted"])
	theirs := &ZoneData{ZoneName: z["granted"], ZoneType: Primary, Options: map[ZoneOption]bool{}}
	theirs.setApiOwner("cert:other")
	t.Cleanup(func() { testHookZoneDescRead = nil })
	for _, tc := range []struct {
		name   string
		change func()
		want   string
	}{
		{"replaced", func() { Zones.Set(z["granted"], theirs) }, "was removed or replaced"},
		{"handed over", func() { granted.setApiOwner("cert:other") }, "not a zone of API owner cert:provisioner"},
	} {
		for _, id := range []*ApiIdentity{&appCaller, &certCaller} {
			Zones.Set(z["granted"], granted)
			granted.setApiOwner("cert:provisioner")
			testHookZoneDescRead = tc.change
			resp := postZone(t, ZonePost{Command: "list-zones", Zone: z["granted"]}, id)
			switch {
			case id.App && (!resp.Error || len(resp.Zones) != 0 || !strings.Contains(resp.ErrorMsg, tc.want)):
				t.Errorf("desc, the zone %s meanwhile, for the application: error=%v %q %d zone(s), want %q",
					tc.name, resp.Error, resp.ErrorMsg, len(resp.Zones), tc.want)
			case !id.App && (resp.Error || len(resp.Zones) != 1):
				t.Errorf("desc, the zone %s meanwhile, for an operator: %q %d zone(s), want the description",
					tc.name, resp.ErrorMsg, len(resp.Zones))
			}
		}
	}
}

// Every answer to an application client's single-zone command that reads
// (some by the zone's name), or that an engine made after the hold, is
// checked again right before it is written: a zone replaced meanwhile, or
// handed over, gets a refusal in place of the answer. testHookAppRecheck
// stands for the change during the reads. An operator's answer is not
// checked: the hook does not run for it.
func TestAppAnswersAreCheckedAgainAfterTheReads(t *testing.T) {
	scopeZones(t)
	zd := appTestZone("read.example.", OptParentSync, OptChildSync, OptChildSyncProxy)
	zd.parent = "example."
	theirs := &ZoneData{ZoneName: zd.ZoneName, ZoneType: Primary, Options: map[ZoneOption]bool{}}
	theirs.setApiOwner("cert:other")
	t.Cleanup(func() { testHookAppRecheck = nil })
	app := &AppDetails{Name: "tdns-auth"}
	// recCall sends body to the handler h, which answers with typ's type,
	// and says whether the answer is an error, and its message. An error
	// carries nothing outside the refusal envelope (refusalPayload).
	recCall := func(h http.HandlerFunc, route string, body, typ any) func(*ApiIdentity) (bool, string) {
		return func(id *ApiIdentity) (bool, string) {
			raw := postAs(t, h, "POST", route, body, id).Body.Bytes()
			var r struct {
				Error    bool
				ErrorMsg string
			}
			_ = json.Unmarshal(raw, &r)
			if r.Error {
				if set := refusalPayload(t, raw, typ); len(set) > 0 {
					t.Errorf("%s: a refusal that still carries %v: %s", route, set, raw)
				}
			}
			return r.Error, r.ErrorMsg
		}
	}
	// zoneCall is recCall for the /zone handler: every ZoneResponse
	// field, Artefact and Instructions included, is checked.
	zoneCall := func(zp ZonePost) func(*ApiIdentity) (bool, string) {
		zp.Zone = zd.ZoneName
		return recCall(APIzone(app, Conf.Internal.RefreshZoneCh, Conf.Internal.KeyDB),
			"/api/v1/zone", zp, ZoneResponse{})
	}
	delsyncq := make(chan DelegationSyncRequest, 1)
	go func() {
		for req := range delsyncq {
			req.Response <- DelegationSyncStatus{ZoneName: req.ZoneName, Msg: "what the syncher found"}
		}
	}()
	t.Cleanup(func() { close(delsyncq) })
	for _, tc := range []struct {
		name string
		call func(*ApiIdentity) (bool, string)
	}{
		{"zone get-name", zoneCall(ZonePost{Command: "get-name", UpdateName: "read.example."})},
		{"zone show-nsec-chain", zoneCall(ZonePost{Command: "show-nsec-chain"})},
		{"zone journal status", zoneCall(ZonePost{Command: "journal", SubCommand: "status"})},
		{"zone journal list", zoneCall(ZonePost{Command: "journal", SubCommand: "list"})},
		{"parentsync status", recCall(APIzoneParentSyncWith(context.Background(), app, nil, Conf.Internal.KeyDB, nil),
			"/api/v1/zone/parentsync", ZoneParentSyncPost{Command: "status", Zone: zd.ZoneName}, ZoneParentSyncResponse{})},
		{"parentsync inquire", recCall(APIzoneParentSyncWith(context.Background(), app, nil, Conf.Internal.KeyDB, nil),
			"/api/v1/zone/parentsync", ZoneParentSyncPost{Command: "inquire", Zone: zd.ZoneName}, ZoneParentSyncResponse{})},
		{"childsync proxy-status", recCall(APIzoneChildSync(context.Background(), app),
			"/api/v1/zone/childsync", ZoneChildSyncPost{Command: "proxy-status", Zone: zd.ZoneName}, ZoneChildSyncResponse{})},
		{"delegation status", recCall(APIdelegation(delsyncq),
			"/api/v1/delegation", DelegationPost{Command: "status", Zone: zd.ZoneName}, DelegationResponse{})},
	} {
		for _, ch := range []struct {
			what   string
			change func()
			want   string
		}{
			{"handed over", func() { zd.setApiOwner("cert:other") }, "not a zone of API owner cert:provisioner"},
			{"replaced", func() { Zones.Set(zd.ZoneName, theirs) }, "was removed or replaced while the request ran"},
		} {
			Zones.Set(zd.ZoneName, zd)
			zd.setApiOwner("cert:provisioner")
			ran := 0
			testHookAppRecheck = func() { ran++; ch.change() }
			if refused, msg := tc.call(&appCaller); !refused || !strings.Contains(msg, ch.want) {
				t.Errorf("%s, the zone %s during the reads: error=%v %q, want an error saying %q",
					tc.name, ch.what, refused, msg, ch.want)
			}
			Zones.Set(zd.ZoneName, zd)
			zd.setApiOwner("cert:provisioner")
			ran = 0
			tc.call(&certCaller)
			if ran != 0 {
				t.Errorf("%s: an operator's answer was checked again", tc.name)
			}
		}
	}
}

// refusalPayload decodes raw, the JSON answer to a refused request, as a
// value of typ's type, and names the fields set beyond the envelope
// (AppName, Time, Zone, Error, ErrorMsg): what a refusal withholds. An
// empty map counts as not set.
func refusalPayload(t *testing.T, raw []byte, typ any) []string {
	t.Helper()
	v := reflect.New(reflect.TypeOf(typ))
	if err := json.Unmarshal(raw, v.Interface()); err != nil {
		t.Fatalf("answer %s: %v", raw, err)
	}
	var set []string
	e := v.Elem()
	for i := 0; i < e.NumField(); i++ {
		switch name := e.Type().Field(i).Name; name {
		case "AppName", "Time", "Zone", "Error", "ErrorMsg":
		default:
			f := e.Field(i)
			if f.Kind() == reflect.Map && f.Len() == 0 {
				continue
			}
			if !f.IsZero() {
				set = append(set, name)
			}
		}
	}
	return set
}

// A listing checks each application client's row again once it is made,
// as zone desc does: a zone handed over or replaced while its row was
// made is left out. An operator's listing is not checked.
func TestAppListRowsAreCheckedAgainAfterTheReads(t *testing.T) {
	z := scopeZones(t)
	own, _ := Zones.Get(z["own"])
	t.Cleanup(func() { testHookAppRecheck = nil })
	for _, cmd := range []string{"list-zones", "list-dynamic"} {
		own.setApiOwner("cert:provisioner")
		testHookAppRecheck = func() { own.setApiOwner("cert:other") }
		if zones := postZone(t, ZonePost{Command: cmd}, &appCaller).Zones; zones[z["own"]].Name != "" {
			t.Errorf("%s: the row of a zone handed over while it was made went to the application", cmd)
		}
		own.setApiOwner("cert:provisioner")
		if zones := postZone(t, ZonePost{Command: cmd}, &socketCaller).Zones; zones[z["own"]].Name == "" {
			t.Errorf("%s for an operator: the zone is missing", cmd)
		}
	}
}

// catalog create by an application client is checked as its zone add is:
// a name whose earlier zone left keys in the keystore (zone delete
// --keep-keys) is refused, as the new catalog zone would inherit them by
// its name, and through them their metadata. An operator's create of that
// name goes through.
func TestAppCatalogCreateRefusedForLeftoverKeys(t *testing.T) {
	scopeZones(t)
	insertLeftoverKeys(t, Conf.Internal.KeyDB, "kcat.example.")
	create := func(id *ApiIdentity) (int, string) {
		t.Helper()
		rec := postAs(t, APICatalog(&AppDetails{Name: "tdns-auth"}), "POST", "/api/v1/catalog",
			CatalogPost{Command: "create", CatalogZone: "kcat.example."}, id)
		var resp CatalogResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("create: %v %s", err, rec.Body.String())
		}
		return rec.Code, resp.ErrorMsg
	}
	code, msg := create(&appCaller)
	for _, w := range []string{"zone kcat.example.: not added: 2 key(s) of an earlier zone remain", "zone setowner"} {
		if code != http.StatusForbidden || !strings.Contains(msg, w) {
			t.Errorf("an application's create with leftover keys: HTTP %d %q, want 403 saying %q", code, msg, w)
		}
	}
	if _, ok := Zones.Get("kcat.example."); ok {
		t.Error("the refused create registered the zone")
	}
	if code, msg := create(&certCaller); msg != "" {
		t.Errorf("an operator's create with leftover keys: HTTP %d %q", code, msg)
	}
}

// catalog create by an application client is refused a zone file it did
// not make, as its zone add is (appZoneFileRefusal): the create writes
// the new catalog zone's file over it, and it may be an earlier zone's
// of the name, whose delete could not remove it. The file is left as it
// is. A create at an unused path goes through, and so does an
// operator's create over the file, as before.
func TestAppCatalogCreateRefusesAZoneFileItDidNotMake(t *testing.T) {
	dir := ownerTestConf(t)
	Conf.DynamicZones.CatalogZones.Allowed = true
	Conf.DynamicZones.CatalogZones.Storage = "persistent"
	create := func(name string, id *ApiIdentity) (int, string) {
		t.Helper()
		rec := postAs(t, APICatalog(&AppDetails{Name: "tdns-auth"}), "POST", "/api/v1/catalog",
			CatalogPost{Command: "create", CatalogZone: name}, id)
		var resp CatalogResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("create: %v %s", err, rec.Body.String())
		}
		return rec.Code, resp.ErrorMsg
	}
	const old = "the former owner's records\n"
	path := GetDynamicZoneFilePath("lcat.example.", dir)
	if err := os.WriteFile(path, []byte(old), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		forgetCatalogMembership("fresh.example.")
		forgetCatalogMembership("lcat.example.")
	})
	// In another case too: the file is named by the canonical name.
	const want = "not added: a zone file for it exists, which this add did not make"
	if code, msg := create("LCat.example.", &appCaller); code != http.StatusForbidden || !strings.Contains(msg, want) {
		t.Errorf("an application's create over a leftover file: HTTP %d %q, want 403 saying %q", code, msg, want)
	}
	if _, ok := Zones.Get("lcat.example."); ok {
		t.Error("the refused create registered the zone")
	}
	if b, err := os.ReadFile(path); err != nil || string(b) != old {
		t.Errorf("the refused create changed the leftover file: %q (%v)", b, err)
	}

	if code, msg := create("fresh.example.", &appCaller); msg != "" {
		t.Errorf("an application's create at an unused path: HTTP %d %q", code, msg)
	}
	if _, err := os.Stat(GetDynamicZoneFilePath("fresh.example.", dir)); err != nil {
		t.Errorf("the application's create wrote no zone file: %v", err)
	}
	if code, msg := create("lcat.example.", &socketCaller); msg != "" {
		t.Errorf("an operator's create over the leftover file: HTTP %d %q", code, msg)
	}
}

// A catalog zone's members follow its owner by its name. Members that a
// deleted catalog zone left served (an operator's, as their catalog zone
// is not served) would follow a new zone of that name: an application's
// catalog create or zone add of the name is refused while they remain,
// and they keep their owner. An operator's create goes through.
func TestAppAddRefusedWhileAnEarlierCatalogsMembersRemain(t *testing.T) {
	scopeZones(t)
	const cat = "gone.example."
	member := &ZoneData{ZoneName: "m1.example.", ZoneType: Secondary, SourceCatalog: "GONE.example.",
		Options: map[ZoneOption]bool{OptAutomaticZone: true}}
	Zones.Set(member.ZoneName, member)
	if got := member.EffectiveApiOwner(); got != ApiOwnerApi {
		t.Fatalf("the member of a catalog zone not served: API owner %q, want api", got)
	}
	create := func(id *ApiIdentity) (int, string) {
		t.Helper()
		rec := postAs(t, APICatalog(&AppDetails{Name: "tdns-auth"}), "POST", "/api/v1/catalog",
			CatalogPost{Command: "create", CatalogZone: cat}, id)
		var resp CatalogResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("create: %v %s", err, rec.Body.String())
		}
		return rec.Code, resp.ErrorMsg
	}
	want := "zone gone.example.: not added: 1 zone(s) of an earlier catalog zone of that name remain"
	if code, msg := create(&appCaller); code != http.StatusForbidden || !strings.Contains(msg, want) {
		t.Errorf("an application's catalog create of the name: HTTP %d %q, want 403 saying %q", code, msg, want)
	}
	if resp := postZone(t, secondaryAdd(cat), &appCaller); !resp.Error || !strings.Contains(resp.ErrorMsg, want) {
		t.Errorf("an application's zone add of the name: %q, want %q", resp.ErrorMsg, want)
	}
	if _, ok := Zones.Get(cat); ok {
		t.Error("a refused add registered the zone")
	}
	if got := member.EffectiveApiOwner(); got != ApiOwnerApi {
		t.Errorf("the member after the refused adds: API owner %q, want api", got)
	}
	if code, msg := create(&socketCaller); msg != "" {
		t.Errorf("an operator's create of the name: HTTP %d %q", code, msg)
	}
}

// appTestZone serves a config-file zone name granted to the application
// client, with opts set, as scopeZones's granted zone is.
func appTestZone(name string, opts ...ZoneOption) *ZoneData {
	zd := &ZoneData{ZoneName: name, ZoneType: Primary, Options: map[ZoneOption]bool{}}
	for _, o := range opts {
		zd.Options[o] = true
	}
	zd.fromStaticConfig.Store(true)
	zd.setApiOwner("cert:provisioner")
	Zones.Set(name, zd)
	return zd
}

// appCallDuringHandover runs call, the application client's request on
// zd, while the test holds templateApplyMu as a zone setowner does, and
// hands zd over to another client meanwhile. call must wait for the lock
// in a function named waitsIn; it returns what call answered.
func appCallDuringHandover(t *testing.T, what string, zd *ZoneData, waitsIn string, call func() string) string {
	t.Helper()
	zd.setApiOwner("cert:provisioner")
	templateApplyMu.Lock()
	held := true
	defer func() {
		if held {
			templateApplyMu.Unlock()
		}
	}()
	done := make(chan string, 1)
	go func() { done <- call() }()
	awaitBlocked(t, what+" waiting for the owner change", done, func() bool {
		return goroutineWaitsIn(waitsIn)
	})
	zd.setApiOwner("cert:other")
	templateApplyMu.Unlock()
	held = false
	select {
	case msg := <-done:
		return msg
	case <-time.After(5 * time.Second):
		t.Fatalf("%s did not complete after the owner change", what)
	}
	return ""
}

// lockComesFree says whether templateApplyMu can be taken within five
// seconds, and gives it back if so. Called while a handler waits for an
// answer only the caller can give, it says whether the handler waits with
// the lock released.
func lockComesFree() bool {
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if templateApplyMu.TryLock() {
			templateApplyMu.Unlock()
			return true
		}
		time.Sleep(time.Millisecond)
	}
	return false
}

// The /zone commands that change a zone in the handler check an
// application client's ownership again under templateApplyMu and hold it
// until they are done: one that comes while a setowner hands the zone over
// waits for it and is refused. An operator's command takes no lock and
// does not wait.
func TestAppZoneCommandsAreOrderedWithAnOwnerChange(t *testing.T) {
	scopeZones(t)
	zd := appTestZone("held.example.")
	for _, zp := range []ZonePost{
		{Command: "bump"},
		{Command: "sign-zone"},
		{Command: "resign-zone"},
		{Command: "write-zone"},
		{Command: "sync"},
		{Command: "journal", SubCommand: "truncate"},
		{Command: "journal", SubCommand: "purge"},
	} {
		zp.Zone = zd.ZoneName
		what := strings.TrimSpace(zp.Command + " " + zp.SubCommand)
		msg := appCallDuringHandover(t, what, zd, ".APIzone.", func() string {
			return postZone(t, zp, &appCaller).ErrorMsg
		})
		if !refusedForApp(msg) {
			t.Errorf("%s of a zone handed over meanwhile: %q, want a refusal", what, msg)
		}

		// An operator, while a setowner holds the lock: not held up.
		templateApplyMu.Lock()
		done := make(chan ZoneResponse, 1)
		go func() { done <- postZone(t, zp, &certCaller) }()
		select {
		case resp := <-done:
			if refusedForApp(resp.ErrorMsg) {
				t.Errorf("%s by an operator: %q", what, resp.ErrorMsg)
			}
		case <-time.After(5 * time.Second):
			templateApplyMu.Unlock()
			t.Fatalf("%s by an operator waited for templateApplyMu", what)
		}
		templateApplyMu.Unlock()
	}
}

// An application client's zone reload is queued under templateApplyMu: one
// that comes while a setowner hands the zone over waits for it, is refused,
// and queues nothing. With the owner unchanged it is queued, and the
// refresh engine's answer is awaited with the lock released. A full
// refresh queue is refused rather than waited for under the lock.
func TestAppZoneReloadIsQueuedUnderTheHold(t *testing.T) {
	scopeZones(t)
	zd := appTestZone("reload.example.")
	// A queue of its own: the adds of scopeZones queued theirs on the
	// other. ownerTestConf puts the old one back.
	refreshq := make(chan ZoneRefresher, 8)
	Conf.Internal.RefreshZoneCh = refreshq
	reload := ZonePost{Command: "reload", Zone: zd.ZoneName}

	msg := appCallDuringHandover(t, "reload", zd, ".APIzone.", func() string {
		return postZone(t, reload, &appCaller).ErrorMsg
	})
	if !refusedForApp(msg) {
		t.Errorf("reload of a zone handed over meanwhile: %q, want a refusal", msg)
	}
	if n := len(refreshq); n != 0 {
		t.Errorf("the refused reload queued %d refresh request(s)", n)
	}

	// The engine, for one request: done stops it, so that a request
	// the handler did not queue leaves no engine waiting.
	done := make(chan struct{})
	defer close(done)
	engine := func(answer func(ZoneRefresher)) {
		go func() {
			select {
			case req := <-refreshq:
				answer(req)
			case <-done:
			}
		}()
	}

	zd.setApiOwner("cert:provisioner")
	unlocked := make(chan bool, 1)
	engine(func(req ZoneRefresher) {
		// The handler cannot go on before this answers: templateApplyMu
		// must come free while it waits.
		unlocked <- lockComesFree()
		req.Response <- RefresherResponse{Zone: req.Name, Msg: "reloaded by the test"}
	})
	if resp := postZone(t, reload, &appCaller); resp.Error || resp.Msg != "reloaded by the test" {
		t.Fatalf("reload of the own zone: error=%v %q %q", resp.Error, resp.Msg, resp.ErrorMsg)
	}
	if !<-unlocked {
		t.Error("templateApplyMu was held while the reload waited for the refresh engine")
	}

	// The zone handed over while the engine reloads it: what the engine
	// says is about the new owner's zone, and the client is refused.
	engine(func(req ZoneRefresher) {
		zd.setApiOwner("cert:other")
		req.Response <- RefresherResponse{Zone: req.Name, Error: true, ErrorMsg: "the new owner's zone is broken"}
	})
	if resp := postZone(t, reload, &appCaller); !refusedForApp(resp.ErrorMsg) || strings.Contains(resp.ErrorMsg+resp.Msg, "new owner") {
		t.Errorf("reload of a zone handed over while it ran: %q %q, want a refusal alone", resp.ErrorMsg, resp.Msg)
	}
	zd.setApiOwner("cert:provisioner")

	Conf.Internal.RefreshZoneCh = make(chan ZoneRefresher) // nobody reads it
	if resp := postZone(t, reload, &appCaller); !resp.Error || !strings.Contains(resp.ErrorMsg, "refresh queue is full") {
		t.Errorf("reload with the refresh queue full: error=%v %q, want it refused", resp.Error, resp.ErrorMsg)
	}
}

// postAppParentSync sends req to h as the application client and returns
// the answer.
func postAppParentSync(t *testing.T, h http.HandlerFunc, req ZoneParentSyncPost) ZoneParentSyncResponse {
	t.Helper()
	var resp ZoneParentSyncResponse
	rec := postAs(t, h, "POST", "/api/v1/zone/parentsync", req, &appCaller)
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("parentsync %s: %v %s", req.Command, err, rec.Body.String())
	}
	return resp
}

// parentsync bootstrap and roll-key check an application client's
// ownership again under templateApplyMu: one that comes while a setowner
// hands the zone over waits for it and is refused. (The scheme and the
// action are invalid there, so that a command that is not refused does
// nothing.) They give the lock back before they ask the parent: the DSYNC
// lookup and each UPDATE run with it free, so zone add, modify, delete,
// setowner and the catalog commands do not wait for the network. And they
// check the zone again right before each send: a zone handed over before
// the send gets nothing sent, and a roll-key's new key that was never sent
// goes. One handed over during a roll-key's ADD gets no REMOVE: the parent
// trusts both keys, as after "roll-key add".
func TestAppParentSyncWritesAreOrderedWithAnOwnerChange(t *testing.T) {
	scopeZones(t)
	pz := appTestZone("psync.example.", OptParentSync)
	pz.parent = "example."
	ph := APIzoneParentSyncWith(context.Background(), &AppDetails{Name: "tdns-auth"}, nil, Conf.Internal.KeyDB, nil)
	for _, req := range []ZoneParentSyncPost{
		{Command: "bootstrap", Zone: pz.ZoneName, Scheme: "no-such-scheme"},
		{Command: "roll-key", Zone: pz.ZoneName, Action: "no-such-action"},
	} {
		msg := appCallDuringHandover(t, "parentsync "+req.Command, pz, ".APIzoneParentSyncWith.", func() string {
			var resp ZoneParentSyncResponse
			rec := postAs(t, ph, "POST", "/api/v1/zone/parentsync", req, &appCaller)
			_ = json.Unmarshal(rec.Body.Bytes(), &resp)
			return resp.ErrorMsg
		})
		if !refusedForApp(msg) {
			t.Errorf("parentsync %s of a zone handed over meanwhile: %q, want a refusal", req.Command, msg)
		}
	}

	ok := rolloverAnswer{rcode: dns.RcodeSuccess}
	rollZone := func(t *testing.T, answers ...rolloverAnswer) (*ZoneData, *KeyDB, *rolloverParent, http.HandlerFunc) {
		t.Helper()
		zd, kdb, fp := newRolloverZone(t, answers...)
		if zd.Options == nil {
			zd.Options = map[ZoneOption]bool{}
		}
		zd.Options[OptParentSync] = true
		zd.fromStaticConfig.Store(true)
		zd.setApiOwner("cert:provisioner")
		Zones.Set(zd.ZoneName, zd)
		t.Cleanup(func() { Zones.Remove(zd.ZoneName) })
		return zd, kdb, fp, APIzoneParentSyncWith(context.Background(), &AppDetails{Name: "tdns-auth"}, nil, kdb, nil)
	}
	rollReq := ZoneParentSyncPost{Command: "roll-key", Zone: "child.example.", Action: "complete", Algorithm: dns.ED25519}

	t.Run("roll-key, owner unchanged", func(t *testing.T) {
		_, _, fp, h := rollZone(t, ok, ok)
		var lookupFree bool
		rolloverLookupDSYNCTarget = func(ctx context.Context, zone string) (*DsyncTarget, error) {
			lookupFree = lockComesFree()
			return &DsyncTarget{Name: "updates.example.", Addresses: []string{"192.0.2.53:53"}}, nil
		}
		var updateFree []bool
		fp.during = func(*dns.Msg) { updateFree = append(updateFree, lockComesFree()) }
		if resp := postAppParentSync(t, h, rollReq); resp.Error {
			t.Fatalf("roll-key of the own zone: %s", resp.ErrorMsg)
		}
		if !lookupFree {
			t.Error("templateApplyMu was held while the parent's DSYNC target was looked up")
		}
		if len(updateFree) != 2 || !updateFree[0] || !updateFree[1] {
			t.Errorf("templateApplyMu free during the UPDATEs: %v, want [true true]", updateFree)
		}
	})

	t.Run("roll-key, handed over during the lookup", func(t *testing.T) {
		zd, kdb, fp, h := rollZone(t)
		before := rolloverKeyStates(t, kdb, zd.ZoneName)
		rolloverLookupDSYNCTarget = func(ctx context.Context, zone string) (*DsyncTarget, error) {
			zd.setApiOwner("cert:other")
			return &DsyncTarget{Name: "updates.example.", Addresses: []string{"192.0.2.53:53"}}, nil
		}
		if resp := postAppParentSync(t, h, rollReq); !refusedForApp(resp.ErrorMsg) {
			t.Errorf("roll-key of a zone handed over during the lookup: %q, want a refusal", resp.ErrorMsg)
		}
		if len(fp.sent) != 0 {
			t.Errorf("%d UPDATEs sent for a zone handed over", len(fp.sent))
		}
		if got := rolloverKeyStates(t, kdb, zd.ZoneName); !maps.Equal(got, before) {
			t.Errorf("keys after the refused roll-key = %v, want %v", got, before)
		}
	})

	t.Run("roll-key, handed over once the key is made", func(t *testing.T) {
		zd, kdb, fp, h := rollZone(t)
		before := rolloverKeyStates(t, kdb, zd.ZoneName)
		// As a setowner that gets the lock the moment the key is made.
		testHookSig0RolloverGenerating = func() { zd.setApiOwner("cert:other") }
		t.Cleanup(func() { testHookSig0RolloverGenerating = nil })
		if resp := postAppParentSync(t, h, rollReq); !refusedForApp(resp.ErrorMsg) {
			t.Errorf("roll-key of a zone handed over before its ADD: %q, want a refusal", resp.ErrorMsg)
		}
		if len(fp.sent) != 0 {
			t.Errorf("%d UPDATEs sent for a zone handed over", len(fp.sent))
		}
		if got := rolloverKeyStates(t, kdb, zd.ZoneName); !maps.Equal(got, before) {
			t.Errorf("keys after the refused roll-key = %v, want %v (the new key discarded)", got, before)
		}
	})

	t.Run("roll-key, handed over during the ADD", func(t *testing.T) {
		zd, kdb, fp, h := rollZone(t, ok)
		oldKey := activeSig0KeyTag(t, kdb, zd.ZoneName)
		fp.during = func(*dns.Msg) { zd.setApiOwner("cert:other") }
		if resp := postAppParentSync(t, h, rollReq); !refusedForApp(resp.ErrorMsg) {
			t.Errorf("roll-key of a zone handed over during its ADD: %q, want a refusal", resp.ErrorMsg)
		}
		if len(fp.sent) != 1 {
			t.Errorf("%d UPDATEs sent, want the ADD alone", len(fp.sent))
		}
		states := rolloverKeyStates(t, kdb, zd.ZoneName)
		created := 0
		for _, s := range states {
			if s == Sig0StateCreated {
				created++
			}
		}
		if states[oldKey] != Sig0StateActive || created != 1 || len(states) != 2 {
			t.Errorf("keys after the ADD alone = %v, want %d active and the new key created", states, oldKey)
		}
	})

	// bootstrapFixture's zone has its key, and its parent refuses the
	// ceremony: a bootstrap that is not refused here sends one UPDATE.
	t.Run("bootstrap", func(t *testing.T) {
		var updateFree atomic.Bool
		_, zd, _, updates := bootstrapFixture(t, func() { updateFree.Store(lockComesFree()) })
		zd.Options[OptParentSync] = true
		zd.setApiOwner("cert:provisioner")
		h := APIzoneParentSyncWith(context.Background(), &AppDetails{Name: "tdns-auth"}, nil, zd.KeyDB, nil)
		req := ZoneParentSyncPost{Command: "bootstrap", Zone: zd.ZoneName, Scheme: "update", Algorithm: dns.ED25519}
		t.Cleanup(func() { testHookParentExchangeReleased = nil })

		var releasedFree bool
		testHookParentExchangeReleased = func() {
			releasedFree = lockComesFree()
			zd.setApiOwner("cert:other")
		}
		if resp := postAppParentSync(t, h, req); !refusedForApp(resp.ErrorMsg) {
			t.Errorf("bootstrap of a zone handed over before the ceremony: %q, want a refusal", resp.ErrorMsg)
		}
		if !releasedFree {
			t.Error("templateApplyMu was not free once the bootstrap gave its hold back")
		}
		if n := updates.Load(); n != 0 {
			t.Errorf("%d UPDATEs reached the parent for a zone handed over", n)
		}

		testHookParentExchangeReleased = nil
		zd.setApiOwner("cert:provisioner")
		resp := postAppParentSync(t, h, req)
		if !resp.Error || refusedForApp(resp.ErrorMsg) {
			t.Errorf("test premise: bootstrap of the own zone: %q, want the parent's refusal", resp.ErrorMsg)
		}
		if n := updates.Load(); n != 1 {
			t.Fatalf("test premise: %d UPDATEs reached the parent, want the ceremony", n)
		}
		if !updateFree.Load() {
			t.Error("templateApplyMu was held while the ceremony was with the parent")
		}
	})
}

// childsync publish, unpublish and reconcile check an application
// client's ownership again under templateApplyMu and hold it until the
// update or the push is queued. reconcile stands for the three here: the
// zone is no childsync-proxy, so one that is not refused does nothing.
func TestAppChildSyncWritesAreOrderedWithAnOwnerChange(t *testing.T) {
	scopeZones(t)
	zd := appTestZone("csync.example.", OptChildSync)
	h := APIzoneChildSync(context.Background(), &AppDetails{Name: "tdns-auth"})
	msg := appCallDuringHandover(t, "childsync reconcile", zd, ".APIzoneChildSync.", func() string {
		var resp ZoneChildSyncResponse
		rec := postAs(t, h, "POST", "/api/v1/zone/childsync",
			ZoneChildSyncPost{Command: "reconcile", Zone: zd.ZoneName}, &appCaller)
		_ = json.Unmarshal(rec.Body.Bytes(), &resp)
		return resp.ErrorMsg
	})
	if !refusedForApp(msg) {
		t.Errorf("childsync reconcile of a zone handed over meanwhile: %q, want a refusal", msg)
	}
}

// An application client's delegation sync is queued under templateApplyMu,
// as a reload is: refused, with nothing queued, when a setowner hands the
// zone over while it waits; queued otherwise, with the syncher's answer
// awaited with the lock released.
func TestAppDelegationSyncIsQueuedUnderTheHold(t *testing.T) {
	scopeZones(t)
	zd := appTestZone("dsync.example.")
	delsyncq := make(chan DelegationSyncRequest, 1)
	h := APIdelegation(delsyncq)
	sync := func() DelegationResponse {
		var resp DelegationResponse
		rec := postAs(t, h, "POST", "/api/v1/delegation", DelegationPost{Command: "sync", Zone: zd.ZoneName}, &appCaller)
		_ = json.Unmarshal(rec.Body.Bytes(), &resp)
		return resp
	}

	msg := appCallDuringHandover(t, "delegation sync", zd, ".APIdelegation.", func() string {
		return sync().ErrorMsg
	})
	if !refusedForApp(msg) {
		t.Errorf("delegation sync of a zone handed over meanwhile: %q, want a refusal", msg)
	}
	if n := len(delsyncq); n != 0 {
		t.Errorf("the refused sync queued %d request(s)", n)
	}

	// The syncher, for one request: done stops it, so that a request
	// the handler did not queue leaves no syncher waiting.
	done := make(chan struct{})
	defer close(done)
	syncher := func(answer func(DelegationSyncRequest)) {
		go func() {
			select {
			case req := <-delsyncq:
				answer(req)
			case <-done:
			}
		}()
	}

	zd.setApiOwner("cert:provisioner")
	unlocked := make(chan bool, 1)
	client := make(chan string, 1)
	syncher(func(req DelegationSyncRequest) {
		unlocked <- lockComesFree()
		client <- req.AppClient
		req.Response <- DelegationSyncStatus{ZoneName: req.ZoneName, Msg: "synced by the test"}
	})
	if resp := sync(); resp.Error || resp.SyncStatus.Msg != "synced by the test" {
		t.Fatalf("delegation sync of the own zone: error=%v %q %q", resp.Error, resp.SyncStatus.Msg, resp.ErrorMsg)
	}
	if !<-unlocked {
		t.Error("templateApplyMu was held while the sync waited for the syncher")
	}
	// The syncher checks the zone again before it sends (appSyncRecheck).
	if got := <-client; got != "provisioner" {
		t.Errorf("the queued sync carries application client %q, want provisioner", got)
	}

	// The zone handed over while the syncher works on it: what it found
	// is about the new owner's zone, and the client is refused.
	syncher(func(req DelegationSyncRequest) {
		zd.setApiOwner("cert:other")
		req.Response <- DelegationSyncStatus{ZoneName: req.ZoneName, Msg: "the new owner's delegation"}
	})
	if resp := sync(); !refusedForApp(resp.ErrorMsg) || resp.SyncStatus.Msg != "" {
		t.Errorf("delegation sync of a zone handed over while it ran: %q %q, want a refusal alone", resp.ErrorMsg, resp.SyncStatus.Msg)
	}
}

// The syncher checks an application client's delegation sync again right
// before it sends a difference to the parent: the hold was released when
// the request was queued, and a zone handed over, replaced or removed
// while the request waited for its turn, or was compared, is sent nothing.
// The client gets the refusal, and the parent is marked as possibly
// lacking what the compare found. An operator's sync is sent as before.
func TestAppDelegationSyncSendsNothingForAZoneNoLongerItsOwn(t *testing.T) {
	scopeZones(t)
	zd := appTestZone("dsend.example.")
	theirs := &ZoneData{ZoneName: zd.ZoneName, ZoneType: Primary, Options: map[ZoneOption]bool{}}
	theirs.setApiOwner("cert:other")
	differs := DelegationSyncStatus{ZoneName: zd.ZoneName}
	q := make(chan DelegationSyncRequest, 1)
	for _, tc := range []struct {
		name   string
		app    string
		change func()
		want   string // "" for sent
	}{
		{"the own zone", "provisioner", func() {}, ""},
		{"handed over", "provisioner", func() { zd.setApiOwner("cert:other") }, "not a zone of API owner cert:provisioner"},
		{"replaced", "provisioner", func() { Zones.Set(zd.ZoneName, theirs) }, "was removed or replaced while the sync waited"},
		{"removed", "provisioner", func() { Zones.Remove(zd.ZoneName) }, "was removed or replaced while the sync waited"},
		{"an operator's, handed over", "", func() { zd.setApiOwner("cert:other") }, ""},
	} {
		Zones.Set(zd.ZoneName, zd)
		zd.setApiOwner("cert:provisioner")
		zd.delegationOutOfStep.Store(false)
		ds := DelegationSyncRequest{Command: "EXPLICIT-SYNC-DELEGATION", ZoneName: zd.ZoneName, ZoneData: zd,
			Response: make(chan DelegationSyncStatus, 1), AppClient: tc.app}
		sent := false
		done := handleExplicitSyncWith(context.Background(), nil, q, ds, func() DelegationSyncStatus {
			return zd.runExplicitSyncWith(
				func() (DelegationSyncStatus, error) { tc.change(); return differs, nil },
				appSyncRecheck(ds),
				func(DelegationSyncStatus) (string, uint8, UpdateResult, string, error) {
					sent = true
					return "sent", dns.RcodeSuccess, UpdateResult{}, "UPDATE", nil
				})
		})
		if done != nil {
			t.Errorf("%s: a sync someone waits on was retried", tc.name)
		}
		answer := <-ds.Response
		switch {
		case tc.want == "" && (!sent || answer.Error):
			t.Errorf("%s: sent %v, answer %q, want it sent", tc.name, sent, answer.ErrorMsg)
		case tc.want != "" && sent:
			t.Errorf("%s: the difference went to the parent", tc.name)
		case tc.want != "" && (!answer.Error || !strings.Contains(answer.ErrorMsg, tc.want)):
			t.Errorf("%s: answer error=%v %q, want %q", tc.name, answer.Error, answer.ErrorMsg, tc.want)
		case tc.want != "" && !zd.delegationOutOfStep.Load():
			t.Errorf("%s: the difference not sent, yet the parent is not marked out of step", tc.name)
		}
	}
	Zones.Set(zd.ZoneName, zd)
	zd.setApiOwner("cert:provisioner")
}

// A catalog command is checked and run under templateApplyMu, which zone
// setowner holds: one that comes while a setowner runs waits for it, and
// is checked against the owner it leaves.
func TestAppCatalogCommandIsCheckedUnderTheLock(t *testing.T) {
	z := scopeZones(t)
	catalog := func(id *ApiIdentity, cp CatalogPost) string {
		t.Helper()
		rec := postAs(t, APICatalog(&AppDetails{Name: "tdns-auth"}), "POST", "/api/v1/catalog", cp, id)
		var resp CatalogResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			return fmt.Sprintf("%v %s", err, rec.Body.String())
		}
		return resp.ErrorMsg
	}
	if msg := catalog(&appCaller, CatalogPost{Command: "create", CatalogZone: "cat.example."}); msg != "" {
		t.Fatalf("create: %s", msg)
	}
	cat, _ := Zones.Get("cat.example.")

	// A setowner of the catalog zone holds the lock.
	templateApplyMu.Lock()
	held := true
	t.Cleanup(func() {
		if held {
			templateApplyMu.Unlock()
		}
	})
	added := make(chan string, 1)
	go func() {
		added <- catalog(&appCaller, CatalogPost{Command: "zone-add", CatalogZone: "cat.example.", Zone: z["own"]})
	}()
	awaitBlocked(t, "the zone-add waiting for templateApplyMu", added, func() bool {
		return goroutineWaitsIn(".APICatalog.")
	})
	cat.setApiOwner(ApiOwnerApi)
	templateApplyMu.Unlock()
	held = false

	select {
	case msg := <-added:
		if !strings.Contains(msg, "API owner is api") {
			t.Errorf("a zone-add to a catalog zone handed over while it waited: %q, want a refusal", msg)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the zone-add did not complete")
	}
	if got := GetOrCreateCatalogMembership("cat.example.").GetMemberZones(); len(got) != 0 {
		t.Errorf("the refused zone-add left members %v", got)
	}
}

// A zone reload that takes a config-file zone's grant away (api-owner:)
// waits for an application's catalog command that was checked against the
// grant: the reload parses the zones under templateApplyMu, which the
// command holds from its check to its change. The command, a zone-add of
// the granted zone, is held after its check by the catalog membership's
// lock; the reload must not change the owner meanwhile, and the next
// command is checked against the owner the reload left.
func TestZoneReloadOwnerChangeWaitsForAnAppCatalogCommand(t *testing.T) {
	z := scopeZones(t)
	catalog := func(cp CatalogPost) string {
		rec := postAs(t, APICatalog(&AppDetails{Name: "tdns-auth"}), "POST", "/api/v1/catalog", cp, &appCaller)
		var resp CatalogResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			return fmt.Sprintf("%v %s", err, rec.Body.String())
		}
		return resp.ErrorMsg
	}
	if msg := catalog(CatalogPost{Command: "create", CatalogZone: "cat.example."}); msg != "" {
		t.Fatalf("create: %s", msg)
	}
	// The member this test adds would stay in the next test's catalog.
	t.Cleanup(func() { forgetCatalogMembership("cat.example.") })

	// The reload publishes a runtime-config snapshot, re-installs the
	// delegation-sync config and the configured zone names; leave them as
	// found. Its config has both config-file zones, the granted one no
	// longer granted.
	prevLive, prevSync, prevNames := liveConfig.Load(), delegationSyncConf.Load(), signalConfiguredZones.Load()
	t.Cleanup(func() {
		liveConfig.Store(prevLive)
		delegationSyncConf.Store(prevSync)
		signalConfiguredZones.Store(prevNames)
	})
	conf := &Config{}
	conf.Internal.KeyDB = Conf.Internal.KeyDB
	conf.Internal.RefreshZoneCh = make(chan ZoneRefresher, 16)
	conf.Internal.BumpZoneCh = make(chan BumperData, 1)
	for _, name := range []string{z["config"], z["granted"]} {
		conf.Zones = append(conf.Zones, ZoneConf{Name: name, Type: "primary", Store: "map", Zonefile: "/nonexistent"})
	}

	cm := GetOrCreateCatalogMembership("cat.example.")
	cm.mu.Lock()
	locked := true
	// The zone-add and the reload change what the cleanups above put
	// back. A failure below leaves them running: the membership is
	// released and they are joined first.
	var workers sync.WaitGroup
	t.Cleanup(func() {
		if locked {
			cm.mu.Unlock()
		}
		joined := make(chan struct{})
		go func() { workers.Wait(); close(joined) }()
		select {
		case <-joined:
		case <-time.After(10 * time.Second):
			t.Error("the zone-add or the reload did not finish; the shared state is restored under it")
		}
	})
	added := make(chan string, 1)
	workers.Add(1)
	go func() {
		defer workers.Done()
		added <- catalog(CatalogPost{Command: "zone-add", CatalogZone: "cat.example.", Zone: z["granted"]})
	}()
	awaitBlocked(t, "the zone-add, checked, waiting for the membership", added, func() bool {
		return goroutineWaitsIn(".AddMemberZone(")
	})

	reloaded := make(chan error, 1)
	workers.Add(1)
	go func() {
		defer workers.Done()
		_, err := conf.ReloadZoneConfig(context.Background())
		reloaded <- err
	}()
	awaitBlocked(t, "the reload waiting for templateApplyMu", reloaded, func() bool {
		return goroutineParkedOnMutexIn(".reloadZoneConfig(", "ReapplyDynamicZoneTemplates")
	})
	if owner, _ := ZoneApiOwner(z["granted"]); owner != "cert:provisioner" {
		t.Errorf("API owner %q while the application's zone-add, checked before the reload, waited", owner)
	}

	cm.mu.Unlock()
	locked = false
	select {
	case msg := <-added:
		if msg != "" {
			t.Errorf("the zone-add, checked before the reload: %q", msg)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the zone-add did not complete")
	}
	select {
	case err := <-reloaded:
		if err != nil {
			t.Fatalf("the reload: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the reload did not complete after the zone-add")
	}
	if owner, _ := ZoneApiOwner(z["granted"]); owner != ApiOwnerConfig {
		t.Errorf("API owner %q after the reload, want config", owner)
	}
	if msg := catalog(CatalogPost{Command: "zone-add", CatalogZone: "cat.example.", Zone: z["granted"]}); !refusedForApp(msg) {
		t.Errorf("a zone-add after the reload took the grant away: %q, want a refusal", msg)
	}
}

// goroutineParkedOnMutexIn says whether a goroutine is parked on a
// sync.Mutex (not an RWMutex such as confMu) in a call of fn, and in none
// of the calls in not.
func goroutineParkedOnMutexIn(fn string, not ...string) bool {
	buf := make([]byte, 1<<20)
	n := runtime.Stack(buf, true)
	for n == len(buf) {
		buf = make([]byte, 2*len(buf))
		n = runtime.Stack(buf, true)
	}
next:
	for _, g := range strings.Split(string(buf[:n]), "\n\n") {
		header, _, _ := strings.Cut(g, "\n")
		if !strings.Contains(header, "[sync.Mutex.Lock") || !strings.Contains(g, fn) {
			continue
		}
		for _, o := range not {
			if strings.Contains(g, o) {
				continue next
			}
		}
		return true
	}
	return false
}

// An application's update that removes a nameserver from a zone that syncs
// its own delegation asks the parent only if, once it holds the delegation
// lock, the zone is still its own: a zone handed over while the update
// waited (after the zone handler's check) is refused before anything is
// sent to the parent.
func TestAppNSRemovalAsksTheParentOnlyForItsOwnZone(t *testing.T) {
	zd := pfZoneWithUpdater(t, pfOptions())
	parent := newPfParent(t, zd)
	withParentConfirmer(t, parent.confirm)
	asApp := context.WithValue(context.Background(), apiIdentityKey{}, appCaller)

	zd.setApiOwner("cert:other")
	_, err := zd.ApiZoneUpdate(asApp, pfDelrrNS3())
	if err == nil || !refusedForApp(err.Error()) || !strings.Contains(err.Error(), "nothing was sent to the parent") {
		t.Fatalf("a removal from a zone handed over: %v, want it refused before the parent is asked", err)
	}
	if parent.calls != 0 {
		t.Errorf("the parent was asked %d time(s) for a zone that is no longer the client's", parent.calls)
	}
	if got := pfNS(t, zd); !pfSameNames(got, "ns1.child.test.", "ns3.child.test.") {
		t.Errorf("the zone's NS = %v, want both kept", got)
	}

	zd.setApiOwner("cert:provisioner")
	if _, err := zd.ApiZoneUpdate(asApp, pfDelrrNS3()); err != nil {
		t.Fatalf("a removal from the client's own zone: %v", err)
	}
	if parent.calls != 1 {
		t.Errorf("the parent was asked %d time(s) for the own zone, want 1", parent.calls)
	}
	if got := pfNS(t, zd); !pfSameNames(got, "ns1.child.test.") {
		t.Errorf("the zone's NS = %v, want [ns1]", got)
	}
}

// An application client's zone reload leaves the server-wide DNSSEC
// policies as they are: refused (its hold fails) or accepted, it does not
// re-read the dnssec: block, which is every zone's. An operator's reload
// re-reads it, as before.
func TestAppReloadLeavesTheServerWideDnssecPolicies(t *testing.T) {
	prevDnssec, prevCfg, prevPolicies := Conf.Dnssec, Conf.Internal.CfgFile, Conf.Internal.DnssecPolicies
	prevLarge, prevSplit, prevMode := Conf.Internal.LargeAlgorithms, Conf.Internal.SplitAlgorithms, Conf.Internal.Completeness
	prevLive := liveConfig.Load()
	t.Cleanup(func() {
		Conf.Dnssec, Conf.Internal.CfgFile, Conf.Internal.DnssecPolicies = prevDnssec, prevCfg, prevPolicies
		Conf.Internal.LargeAlgorithms, Conf.Internal.SplitAlgorithms, Conf.Internal.Completeness = prevLarge, prevSplit, prevMode
		liveConfig.Store(prevLive)
	})
	// No config file: the re-read re-parses Conf.Dnssec, which now has a
	// policy that is not in force.
	Conf.Internal.CfgFile = ""
	Conf.Dnssec.Policies = map[string]DnssecPolicyConf{"edited": {}}
	Conf.Internal.DnssecPolicies = map[string]DnssecPolicy{}
	reread := func() bool {
		_, ok := Conf.Internal.DnssecPolicies["edited"]
		return ok
	}

	zd := &ZoneData{ZoneName: "reload.example.", Options: map[ZoneOption]bool{}}
	refreshq := make(chan ZoneRefresher, 1)
	done := make(chan struct{})
	t.Cleanup(func() { close(done) })
	go func() {
		for {
			select {
			case req := <-refreshq:
				req.Response <- RefresherResponse{Msg: "reloaded"}
			case <-done:
				return
			}
		}
	}()
	refuse := func() (func(), error) { return nil, errors.New("refused by the test") }
	if _, err := zd.reloadZone(refreshq, false, false, "", refuse); err == nil {
		t.Fatal("the refused application reload succeeded")
	}
	if reread() {
		t.Error("a refused application reload re-read the server-wide DNSSEC policies")
	}
	accept := func() (func(), error) { return func() {}, nil }
	if _, err := zd.reloadZone(refreshq, false, false, "", accept); err != nil {
		t.Fatalf("the application reload: %v", err)
	}
	if reread() {
		t.Error("an application reload re-read the server-wide DNSSEC policies")
	}
	if _, err := zd.reloadZone(refreshq, false, false, "", nil); err != nil {
		t.Fatalf("the operator's reload: %v", err)
	}
	if !reread() {
		t.Error("an operator's reload did not re-read the DNSSEC policies")
	}
}

// Removing a member from a catalog zone that deletes the members it
// created (catalog-member-auto-delete) deletes the member zone only when
// the catalog created it. A member the config file has since taken over is
// the config file's (design 4.3): it stays served, and only its entry goes,
// whoever removes it. A member the catalog created still goes with it.
func TestCatalogZoneDeleteKeepsAConfigFileMember(t *testing.T) {
	scopeZones(t)
	catalog := func(id *ApiIdentity, cp CatalogPost) string {
		t.Helper()
		rec := postAs(t, APICatalog(&AppDetails{Name: "tdns-auth"}), "POST", "/api/v1/catalog", cp, id)
		var resp CatalogResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("%s: %v %s", cp.Command, err, rec.Body.String())
		}
		return resp.ErrorMsg
	}
	if msg := catalog(&appCaller, CatalogPost{Command: "create", CatalogZone: "cat.example."}); msg != "" {
		t.Fatalf("create: %s", msg)
	}
	cat, _ := Zones.Get("cat.example.")
	cat.mu.Lock()
	cat.Options[OptCatalogMemberAutoDelete] = true
	cat.mu.Unlock()
	member := func(name string, fromConfig bool) {
		t.Helper()
		zd := &ZoneData{ZoneName: name, ZoneType: Secondary, SourceCatalog: "cat.example.",
			Options: map[ZoneOption]bool{OptAutomaticZone: true}}
		if fromConfig {
			zd.fromStaticConfig.Store(true)
			zd.setApiOwner(ApiOwnerConfig)
		}
		Zones.Set(name, zd)
		if msg := catalog(&certCaller, CatalogPost{Command: "zone-add", CatalogZone: "cat.example.", Zone: name}); msg != "" {
			t.Fatalf("zone-add %s: %s", name, msg)
		}
	}
	member("taken.example.", true)
	member("auto.example.", false)

	if msg := catalog(&appCaller, CatalogPost{Command: "zone-delete", CatalogZone: "cat.example.", Zone: "taken.example."}); msg != "" {
		t.Fatalf("zone-delete of the config-file member: %s", msg)
	}
	if _, ok := Zones.Get("taken.example."); !ok {
		t.Error("removing its catalog entry deleted a zone the config file defines")
	}
	if _, ok := GetOrCreateCatalogMembership("cat.example.").GetMemberZones()["taken.example."]; ok {
		t.Error("the config-file member's entry is still in the catalog")
	}

	if msg := catalog(&appCaller, CatalogPost{Command: "zone-delete", CatalogZone: "cat.example.", Zone: "auto.example."}); msg != "" {
		t.Fatalf("zone-delete of the member the catalog created: %s", msg)
	}
	if _, ok := Zones.Get("auto.example."); ok {
		t.Error("the member the catalog created was not deleted with its entry")
	}
}
