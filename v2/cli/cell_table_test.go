/*
 * Copyright (c) Johan Stenstam, johani@johani.org
 */

package cli

import (
	"testing"

	tdns "github.com/johanix/tdns/v2"
)

// An API owner may hold a "|" (CheckAccessClientName allows it). The lists
// that show the owner keep it, as it is, in its own column, and the column
// after it stays where it is: columnize would otherwise split the cell on
// its "|".
func TestAnApiOwnerWithAPipeStaysInItsColumn(t *testing.T) {
	const owner = "cert:ops|west"
	check := func(list, got, want string) {
		t.Helper()
		if got != want {
			t.Errorf("%s:\n--- got ---\n%s--- want ---\n%s", list, got, want)
		}
	}

	check("zone list-dynamic", formatZoneListDynamic(map[string]tdns.ZoneConf{
		"a.example.": {Type: "secondary", Provisioning: "ready", ApiOwner: owner,
			Primaries: []tdns.PeerConf{{Addr: "192.0.2.1:53"}}},
		"b.example.": {Type: "secondary", Provisioning: "ready", ApiOwner: "api",
			Primaries: []tdns.PeerConf{{Addr: "192.0.2.2:53"}}},
	}), ""+
		"Zone        Type       State  API owner      Primary\n"+
		"a.example.  secondary  ready  cert:ops|west  192.0.2.1:53\n"+
		"b.example.  secondary  ready  api            192.0.2.2:53\n")

	// zone list -v: a zone's block is one cell, the owner line whole.
	zconf := parityZoneResponse().Zones["example."]
	zconf.ApiOwner = owner
	check("zone list -v", captureStdout(t, func() {
		VerboseListZone(tdns.ZoneResponse{Zones: map[string]tdns.ZoneConf{"example.": zconf}})
	}), zoneBaseDetail("example.", zconf))

	check("keystore sig0 list", formatSig0KeyList(map[string]tdns.Sig0Key{
		"a.example.::1111": {State: "active", Algorithm: "ED25519", ApiOwner: owner,
			Keystr: "a.example. 3600 IN KEY 512 3 15 AAAA"},
		"b.example.::2222": {State: "active", Algorithm: "ED25519",
			Keystr: "b.example. 3600 IN KEY 512 3 15 BBBB"},
	}, true), ""+
		"Signer      API owner      State   KeyID  Algorithm  KEY Record\n"+
		"a.example.  cert:ops|west  active  1111   ED25519    a.example. 3600 IN KEY 512 3 15 AAAA...\n"+
		"b.example.  -              active  2222   ED25519    b.example. 3600 IN KEY 512 3 15 BBBB...\n")

	check("keystore dnssec list", formatDnssecKeyList(map[string]tdns.DnssecKey{
		"a.example.::1111": {State: "active", Flags: 257, Algorithm: "ED25519", ApiOwner: owner,
			Keystr: "a.example. 3600 IN DNSKEY 257 3 15 AAAA", Pub: true, Sign: true},
		"b.example.::2222": {State: "active", Flags: 257, Algorithm: "ED25519", ApiOwner: "api",
			Keystr: "b.example. 3600 IN DNSKEY 257 3 15 BBBB", Pub: true, Sign: true},
	}, true), ""+
		"Known DNSSEC key pairs:\n"+
		"Signer      API owner      State   Pub  Sign  DS  KeyID  Flags  Algorithm  DNSKEY Record\n"+
		"a.example.  cert:ops|west  active  1    1     -   1111   257    ED25519    a.example. 3600 IN DNSKEY 257 3 15 AAAA...\n"+
		"b.example.  api            active  1    1     -   2222   257    ED25519    b.example. 3600 IN DNSKEY 257 3 15 BBBB...\n")

	check("keystore tsig list", formatTsigKeyList([]tdns.TsigKeyInfo{
		{Name: "k1.", Algorithm: "hmac-sha256", Origin: "api", Owner: owner, RefCount: 1, Created: "2026-12-01"},
		{Name: "k2.", Algorithm: "hmac-sha256", Origin: "api", Owner: "api", RefCount: 0, Created: "2026-12-01"},
	}, true)+"\n", ""+
		"Name  Algorithm    Origin  API owner      Refs  Created\n"+
		"k1.   hmac-sha256  api     cert:ops|west  1     2026-12-01\n"+
		"k2.   hmac-sha256  api     api            0     2026-12-01\n")
}
