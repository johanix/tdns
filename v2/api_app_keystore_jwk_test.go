/*
 * Copyright (c) Johan Stenstam, johani@johani.org
 *
 * The keystore's JWK paths (main #1090, #1091) for application clients:
 * their own keys, and nobody else's. Design:
 * docs/2026-11-23-tdns-api-ownership-design.md sections 4.6 and 4.7.
 */
package tdns

import (
	"errors"
	"sort"
	"strings"
	"testing"

	"github.com/miekg/dns"
)

// brokenJWK is not JSON: any look at it fails.
const brokenJWK = `{"dnskey": `

// appJWKFor is a private JWK of a new key in zone, of the kind kind
// ("sig0" or "dnssec") names, and the key's ID.
func appJWKFor(t *testing.T, kind, zone string) (string, uint16) {
	t.Helper()
	if kind == "sig0" {
		k := testBulkSig0Key(t, zone)
		j, err := JWKForExport(dns.TypeKEY, k.KeyRR, k.PrivateKey)
		if err != nil {
			t.Fatal(err)
		}
		return j, k.Keyid
	}
	k := testDnssecKey(t, zone, 256)
	j, err := JWKForExport(dns.TypeDNSKEY, k.KeyRR, k.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	return j, k.Keyid
}

// An application client's bulk import refuses a key of a zone that is not
// its own before it looks at anything about it, a JWK too: one it may not
// add is reported refused however broken it is, and the rest of the batch
// is imported (design 4.6).
func TestAppKeystoreJWKBulkImportRefusesFirst(t *testing.T) {
	z := keystoreScope(t)
	for _, kind := range []string{"sig0", "dnssec"} {
		table := map[string]string{"sig0": "Sig0KeyStore", "dnssec": "DnssecKeyStore"}[kind]
		before := keyCount(t, table, z["own"])
		j, id := appJWKFor(t, kind, z["own"])
		for id == zoneKeyID(t, kind, z["own"]) {
			j, id = appJWKFor(t, kind, z["own"])
		}
		kp := KeystorePost{Command: kind + "-mgmt", SubCommand: "bulk-import"}
		if kind == "sig0" {
			kp.BulkSig0Keys = []BulkSig0Key{
				{Zone: z["own"], Keyid: id, Algorithm: "ED25519", State: Sig0StateActive, JWK: j},
				{Zone: z["other"], Keyid: 4711, Algorithm: "ED25519", State: Sig0StateActive, JWK: brokenJWK},
			}
		} else {
			kp.BulkDnssecKeys = []BulkDnssecKey{
				{Zone: z["own"], Keyid: id, Flags: 256, Algorithm: "ED25519", State: DnskeyStateActive, JWK: j},
				{Zone: z["other"], Keyid: 4711, Flags: 256, Algorithm: "ED25519", State: DnskeyStateActive, JWK: brokenJWK},
			}
		}
		resp, _ := postKeystore(t, kp, &appCaller)
		if resp.Error || len(resp.BulkDispositions) != 2 {
			t.Fatalf("%s bulk-import: %q %+v, want the own key imported and the other refused", kind, resp.ErrorMsg, resp.BulkDispositions)
		}
		if d := resp.BulkDispositions[0]; d.Name != z["own"] || d.Status != BulkStatusImported {
			t.Errorf("%s bulk-import: the own zone's JWK: %s %s %s", kind, d.Name, d.Status, d.Detail)
		}
		if d := resp.BulkDispositions[1]; d.Name != z["other"] || d.Status != BulkStatusRefused ||
			d.Detail != "not a zone of API owner cert:provisioner" {
			t.Errorf("%s bulk-import: the other zone's JWK: %s %s %q", kind, d.Name, d.Status, d.Detail)
		}
		if n := keyCount(t, table, z["own"]); n != before+1 {
			t.Errorf("%s bulk-import: the own zone has %d key(s), want %d", kind, n, before+1)
		}
	}
}

// The JWK paths keep an application client to its own keys (design 4.6):
// a JWK add goes in only when the zone the JWK names is its own, whatever
// Zone says; an export in jwk format hands out its own keys only, logs each
// one, and hands out nothing when the request fails; and a bulk export's
// list of keys left out for having no JWK form names its own keys only.
func TestAppKeystoreJWKPathsOwnKeysOnly(t *testing.T) {
	z := keystoreScope(t)
	logbuf := captureApiLog(t)
	for _, kind := range []string{"sig0", "dnssec"} {
		cmd := kind + "-mgmt"
		table := map[string]string{"sig0": "Sig0KeyStore", "dnssec": "DnssecKeyStore"}[kind]

		// add: a JWK of another's zone is refused, with no Zone, with its
		// zone and with the client's own; one of its own zone goes in.
		other := keyCount(t, table, z["other"])
		for _, zone := range []string{"", z["other"], z["own"]} {
			j, _ := appJWKFor(t, kind, z["other"])
			resp, body := postKeystore(t, KeystorePost{Command: cmd, SubCommand: "add", Zone: zone, JWK: j, State: "created"}, &appCaller)
			if !resp.Error || (zone != z["own"] && !refusedForApp(resp.ErrorMsg)) {
				t.Errorf("%s add of a JWK of another's zone, Zone %q: %s", kind, zone, body)
			}
		}
		if n := keyCount(t, table, z["other"]); n != other {
			t.Errorf("%s add: refused JWKs left the other zone %d key(s), had %d", kind, n, other)
		}
		own := keyCount(t, table, z["own"])
		j, _ := appJWKFor(t, kind, z["own"])
		if resp, _ := postKeystore(t, KeystorePost{Command: cmd, SubCommand: "add", JWK: j, State: "created"}, &appCaller); resp.Error {
			t.Errorf("%s add of a JWK of its own zone: %s", kind, resp.ErrorMsg)
		}
		if n := keyCount(t, table, z["own"]); n != own+1 {
			t.Errorf("%s add: the own zone has %d key(s), want %d", kind, n, own+1)
		}

		// export: its own key as a JWK, logged; another's reads as not
		// found and carries no JWK.
		id := zoneKeyID(t, kind, z["granted"])
		logbuf.Reset()
		resp, _ := postKeystore(t, KeystorePost{Command: cmd, SubCommand: "export", KeyFormat: KeyFormatJWK, Zone: z["granted"], Keyid: id}, &appCaller)
		jwks := 0
		for _, k := range resp.Sig0keys {
			if k.JWK != "" {
				jwks++
			}
		}
		for _, k := range resp.Dnskeys {
			if k.JWK != "" {
				jwks++
			}
		}
		want := "kind=" + kind + " zone=" + z["granted"] + " keyid=" + itoa(int(id))
		if resp.Error || jwks != 1 || strings.Count(logbuf.String(), "private key exported") != 1 || !strings.Contains(logbuf.String(), want) {
			t.Errorf("%s jwk export of its own key: %q, %d JWK(s), log:\n%s", kind, resp.ErrorMsg, jwks, logbuf.String())
		}
		resp, body := postKeystore(t, KeystorePost{Command: cmd, SubCommand: "export", KeyFormat: KeyFormatJWK, Zone: z["other"], Keyid: zoneKeyID(t, kind, z["other"])}, &appCaller)
		if !resp.Error || !strings.Contains(resp.ErrorMsg, "not found") || strings.Contains(body, `"jwk":`) {
			t.Errorf("%s jwk export of another's key: %s", kind, body)
		}

		// bulk-export: its own keys, each a JWK, each logged.
		logbuf.Reset()
		resp, _ = postKeystore(t, KeystorePost{Command: cmd, SubCommand: "bulk-export", KeyFormat: KeyFormatJWK}, &appCaller)
		var got []string
		for _, k := range resp.BulkSig0Keys {
			if k.JWK != "" && k.PrivateKey == "" {
				got = append(got, k.Zone)
			}
		}
		for _, k := range resp.BulkDnssecKeys {
			if k.JWK != "" && k.PrivateKey == "" {
				got = append(got, k.Zone)
			}
		}
		sort.Strings(got)
		mine := []string{z["granted"], z["own"], z["own"]} // own: keystoreScope's and the add's
		if resp.Error || strings.Join(got, " ") != strings.Join(mine, " ") || strings.Count(logbuf.String(), "private key exported") != len(mine) {
			t.Errorf("%s jwk bulk-export: %q %v, want JWKs of %v, each logged:\n%s", kind, resp.ErrorMsg, got, mine, logbuf.String())
		}
	}

	// An export in jwk format whose commit fails hands out no JWK.
	prev := commitKeystoreTx
	commitKeystoreTx = func(tx *Tx) error {
		tx.Rollback()
		return errors.New("injected commit failure")
	}
	for _, kp := range []KeystorePost{
		{Command: "sig0-mgmt", SubCommand: "export", Zone: z["granted"], Keyid: zoneKeyID(t, "sig0", z["granted"])},
		{Command: "dnssec-mgmt", SubCommand: "export", Zone: z["granted"], Keyid: zoneKeyID(t, "dnssec", z["granted"])},
		{Command: "sig0-mgmt", SubCommand: "bulk-export"},
		{Command: "dnssec-mgmt", SubCommand: "bulk-export"},
	} {
		kp.KeyFormat = KeyFormatJWK
		if resp, body := postKeystore(t, kp, &appCaller); !resp.Error || strings.Contains(body, `"jwk":`) {
			t.Errorf("%s %s in jwk format, commit failing: %s", kp.Command, kp.SubCommand, body)
		}
	}
	commitKeystoreTx = prev

	// A key with no JWK form (an ML-DSA key stored without its seed) in
	// its own zone and in another's: the application is told of its own.
	kdb := Conf.Internal.KeyDB
	for _, zone := range []string{z["own"], z["other"]} {
		d := seedlessKeyIn(t, dns.TypeDNSKEY, zone)
		if _, err := kdb.BulkImportDnssec(nil, []BulkDnssecKey{{Zone: zone, Keyid: d.rr.KeyTag(), Flags: d.rr.Flags,
			Algorithm: "MLDSA44", State: DnskeyStateActive, PrivateKey: d.privPEM, KeyRR: d.keyRR}}, false); err != nil {
			t.Fatal(err)
		}
		s := seedlessKeyIn(t, dns.TypeKEY, zone)
		if _, err := kdb.BulkImportSig0(nil, []BulkSig0Key{{Zone: zone, Keyid: s.rr.KeyTag(),
			Algorithm: "MLDSA44", State: Sig0StateActive, PrivateKey: s.privPEM, KeyRR: s.keyRR}}, false); err != nil {
			t.Fatal(err)
		}
	}
	for _, cmd := range []string{"sig0-mgmt", "dnssec-mgmt"} {
		kp := KeystorePost{Command: cmd, SubCommand: "bulk-export", KeyFormat: KeyFormatJWK, SkipUnsupported: true}
		skipped := func(id *ApiIdentity) string {
			resp, _ := postKeystore(t, kp, id)
			if resp.Error {
				t.Errorf("%s jwk bulk-export, skipping, as %s: %s", cmd, id.Name, resp.ErrorMsg)
			}
			var zones []string
			for _, s := range resp.BulkSkipped {
				zones = append(zones, s.Zone)
			}
			sort.Strings(zones)
			return strings.Join(zones, " ")
		}
		if got := skipped(&appCaller); got != z["own"] {
			t.Errorf("%s jwk bulk-export: the application is told it skipped %q, want %q alone", cmd, got, z["own"])
		}
		if got, want := skipped(&socketCaller), strings.Join(sortedStrings(z["other"], z["own"]), " "); got != want {
			t.Errorf("%s jwk bulk-export on the socket skipped %q, want %q", cmd, got, want)
		}
	}
}

// seedlessKeyIn is an ML-DSA-44 key of zone stored without its seed, which
// has no JWK form (expandedOnlyMLDSA44, renamed).
func seedlessKeyIn(t *testing.T, rrtype uint16, zone string) jwkTestKey {
	t.Helper()
	k := expandedOnlyMLDSA44(t, rrtype)
	rr := *k.rr
	rr.Hdr.Name = zone
	return storeJWKTestKey(t, rrtype, &rr, k.priv)
}

func sortedStrings(s ...string) []string {
	sort.Strings(s)
	return s
}
