/*
 * Copyright (c) Johan Stenstam, johani@johani.org
 *
 * The keystore's JWK paths (main #1090, #1091) for application clients:
 * their own keys, and nobody else's. Design:
 * docs/2026-11-23-tdns-api-ownership-design.md sections 4.6 and 4.7.
 */
package tdns

import (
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
