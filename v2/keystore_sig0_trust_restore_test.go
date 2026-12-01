/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 *
 * Single-key import: a JWK with a "keys":null member is a key, not a Set,
 * and an identical SIG(0) re-import restores a TrustStore row that was
 * deleted.
 */

package tdns

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/miekg/dns"
)

// "keys" is an unknown member of a single-key JWK (RFC 7517 says to ignore
// it) unless it is an array: only an array makes the file a JWK Set. A null
// used to count as one, because it unmarshals into a nil slice without error.
func TestJWKWithAKeysMemberIsASetOnlyWhenItIsAnArray(t *testing.T) {
	k := storedJWKTestKey(t, dns.TypeDNSKEY, dns.ED25519, 256)
	j, err := JWKForExport(dns.TypeDNSKEY, k.keyRR, k.privPEM)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(j), &m); err != nil {
		t.Fatal(err)
	}
	with := func(v any) string {
		m["keys"] = v
		b, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	for name, v := range map[string]any{"null": nil, "a string": "x", "an object": map[string]any{}} {
		if _, err := ImportJWK(dns.TypeDNSKEY, with(v), ""); err != nil {
			t.Errorf(`"keys" as %s: a single-key JWK was refused: %v`, name, err)
		}
	}
	for name, v := range map[string]any{"an empty array": []any{}, "an array": []any{"x"}} {
		if _, err := ImportJWK(dns.TypeDNSKEY, with(v), ""); !errors.Is(err, ErrJWKSet) {
			t.Errorf(`"keys" as %s: err = %v, want ErrJWKSet`, name, err)
		}
	}
}

// An identical re-import writes nothing to the SIG(0) keystore, but the
// TrustStore delete command removes only the public copy, and the add this
// replaced put it back. A missing row is restored; an existing row is left
// as it is (it may carry a trust decision); a key its child retired stays
// refused. The private row and its state are never touched.
func TestSig0ReimportRestoresAMissingTrustStoreRow(t *testing.T) {
	a := storedJWKTestKey(t, dns.TypeKEY, dns.ED25519, 256)
	zone, keyid := a.rr.Hdr.Name, a.rr.KeyTag()
	jwk, err := JWKForExport(dns.TypeKEY, a.keyRR, a.privPEM)
	if err != nil {
		t.Fatal(err)
	}
	kdb := newTestKeyDB(t)
	add := func() (*KeystoreResponse, error) {
		return kdb.Sig0KeyMgmt(nil, KeystorePost{SubCommand: "add", Zone: zone, JWK: jwk, State: Sig0StateCreated})
	}
	trustRow := func() (found, trusted bool) {
		var n int
		if err := kdb.DB.QueryRow(`SELECT COUNT(*), COALESCE(MAX(trusted), 0) FROM Sig0TrustStore WHERE zonename=? AND keyid=?`,
			zone, int(keyid)).Scan(&n, &trusted); err != nil {
			t.Fatal(err)
		}
		return n == 1, trusted
	}
	dropTrustRow := func() {
		if _, err := kdb.DB.Exec(`DELETE FROM Sig0TrustStore WHERE zonename=? AND keyid=?`, zone, int(keyid)); err != nil {
			t.Fatal(err)
		}
	}

	if _, err := add(); err != nil {
		t.Fatalf("new key: %v", err)
	}
	if found, trusted := trustRow(); !found || !trusted {
		t.Fatalf("a new key must land in the TrustStore, trusted: found=%v trusted=%v", found, trusted)
	}
	setStoredState(t, kdb, "Sig0KeyStore", keyid, Sig0StateActive)
	before := readKeyStoreRow(t, kdb, "Sig0KeyStore", zone, keyid)

	// The operator deleted the public copy; the identical re-import restores it.
	dropTrustRow()
	resp, err := add()
	if err != nil || !strings.Contains(resp.Msg, "Unchanged") || !strings.Contains(resp.Msg, "Restored the public key in the TrustStore") {
		t.Fatalf("identical re-import after a TrustStore delete: %v %+v", err, resp)
	}
	if found, trusted := trustRow(); !found || !trusted {
		t.Errorf("TrustStore row not restored: found=%v trusted=%v", found, trusted)
	}
	if after := readKeyStoreRow(t, kdb, "Sig0KeyStore", zone, keyid); after != before {
		t.Errorf("the private row changed: before %+v, after %+v", before, after)
	}

	// A row that is there stays as it is, a trust decision included.
	if _, err := kdb.DB.Exec(`UPDATE Sig0TrustStore SET trusted=0 WHERE zonename=? AND keyid=?`, zone, int(keyid)); err != nil {
		t.Fatal(err)
	}
	resp, err = add()
	if err != nil || strings.Contains(resp.Msg, "Restored") {
		t.Fatalf("identical re-import with the row present: %v %+v", err, resp)
	}
	if found, trusted := trustRow(); !found || trusted {
		t.Errorf("an existing TrustStore row was rewritten: found=%v trusted=%v", found, trusted)
	}

	// A key its child retired is still refused, and nothing is restored.
	dropTrustRow()
	tx, err := kdb.Begin("test tombstone")
	if err != nil {
		t.Fatal(err)
	}
	if err := tombstoneSig0Key(tx, zone, &dns.KEY{DNSKEY: *a.rr}, "test"); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if _, err := add(); !errors.Is(err, ErrSig0KeyTombstoned) {
		t.Fatalf("re-import of a tombstoned key: err = %v, want ErrSig0KeyTombstoned", err)
	}
	if found, _ := trustRow(); found {
		t.Error("a tombstoned key was restored to the TrustStore")
	}
	if after := readKeyStoreRow(t, kdb, "Sig0KeyStore", zone, keyid); after != before {
		t.Errorf("the private row changed on a refused re-import: before %+v, after %+v", before, after)
	}
}

// A TrustStore row of a different KEY under the same owner and keyid is a
// conflict: the keystore would sign with one key while the TrustStore
// verifies with another. An identical re-import refuses it and changes
// nothing; --force replaces the keystore row and the TrustStore row together.
func TestSig0ReimportRefusesADifferentTrustStoreKey(t *testing.T) {
	a := storedJWKTestKey(t, dns.TypeKEY, dns.ED25519, 256)
	b := storedJWKTestKey(t, dns.TypeKEY, dns.ED25519, 256)
	zone, keyid := a.rr.Hdr.Name, a.rr.KeyTag()
	jwk, err := JWKForExport(dns.TypeKEY, a.keyRR, a.privPEM)
	if err != nil {
		t.Fatal(err)
	}
	kdb := newTestKeyDB(t)
	add := func(force bool) (*KeystoreResponse, error) {
		return kdb.Sig0KeyMgmt(nil, KeystorePost{SubCommand: "add", Zone: zone, JWK: jwk, State: Sig0StateCreated, Force: force})
	}
	trustKeyRR := func() string {
		var s string
		if err := kdb.DB.QueryRow(`SELECT keyrr FROM Sig0TrustStore WHERE zonename=? AND keyid=?`,
			zone, int(keyid)).Scan(&s); err != nil {
			t.Fatal(err)
		}
		return s
	}

	if _, err := add(false); err != nil {
		t.Fatalf("new key: %v", err)
	}
	setStoredState(t, kdb, "Sig0KeyStore", keyid, Sig0StateActive)
	before := readKeyStoreRow(t, kdb, "Sig0KeyStore", zone, keyid)

	// The TrustStore holds another key under the same zone and keyid.
	if _, err := kdb.DB.Exec(`UPDATE Sig0TrustStore SET keyrr=? WHERE zonename=? AND keyid=?`,
		b.keyRR, zone, int(keyid)); err != nil {
		t.Fatal(err)
	}
	if _, err := add(false); err == nil || !strings.Contains(err.Error(), "different KEY") {
		t.Fatalf("identical re-import over a different TrustStore key: err = %v, want a conflict", err)
	}
	if !sameKeyRRText(trustKeyRR(), b.keyRR) {
		t.Errorf("a refused import rewrote the TrustStore row: %s", trustKeyRR())
	}
	if after := readKeyStoreRow(t, kdb, "Sig0KeyStore", zone, keyid); after != before {
		t.Errorf("the private row changed on a refused import: before %+v, after %+v", before, after)
	}

	// --force replaces both, and the TrustStore ends up with the keystore's key.
	if _, err := add(true); err != nil {
		t.Fatalf("--force: %v", err)
	}
	if !sameKeyRRText(trustKeyRR(), a.keyRR) {
		t.Errorf("--force left the other key in the TrustStore: %s", trustKeyRR())
	}
}

// The same conflict on the path that writes a NEW keystore row: the
// TrustStore holds a different KEY under the same owner and keyid, and an
// unforced add must not replace it (the mirror add would, and verification
// would move to the new key). Nothing is written. --force replaces it. A row
// of the same key stays as it is, whatever its trust flags hold.
func TestSig0AddOfANewKeyDoesNotReplaceATrustStoreRow(t *testing.T) {
	a := storedJWKTestKey(t, dns.TypeKEY, dns.ED25519, 256)
	b := storedJWKTestKey(t, dns.TypeKEY, dns.ED25519, 256)
	zone, keyid := a.rr.Hdr.Name, a.rr.KeyTag()
	jwk, err := JWKForExport(dns.TypeKEY, a.keyRR, a.privPEM)
	if err != nil {
		t.Fatal(err)
	}
	kdb := newTestKeyDB(t)
	add := func(force bool) (*KeystoreResponse, error) {
		return kdb.Sig0KeyMgmt(nil, KeystorePost{SubCommand: "add", Zone: zone, JWK: jwk, State: Sig0StateCreated, Force: force})
	}
	putTrustRow := func(keyRR string, trusted int) {
		if _, err := kdb.DB.Exec(`INSERT OR REPLACE INTO Sig0TrustStore (zonename, keyid, validated, dnssecvalidated, trusted, source, keyrr)
VALUES (?, ?, 1, 0, ?, 'file', ?)`, zone, int(keyid), trusted, keyRR); err != nil {
			t.Fatal(err)
		}
	}
	trustRow := func() (keyRR string, trusted int) {
		if err := kdb.DB.QueryRow(`SELECT keyrr, trusted FROM Sig0TrustStore WHERE zonename=? AND keyid=?`,
			zone, int(keyid)).Scan(&keyRR, &trusted); err != nil {
			t.Fatal(err)
		}
		return keyRR, trusted
	}
	keystoreRows := func() (n int) {
		if err := kdb.DB.QueryRow(`SELECT COUNT(*) FROM Sig0KeyStore WHERE zonename=? AND keyid=?`,
			zone, int(keyid)).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	// A different key in the TrustStore: refused, nothing written.
	putTrustRow(b.keyRR, 1)
	if _, err := add(false); err == nil || !strings.Contains(err.Error(), "different KEY") {
		t.Fatalf("new key over a different TrustStore key: err = %v, want a conflict", err)
	}
	if n := keystoreRows(); n != 0 {
		t.Errorf("a refused add wrote %d keystore rows", n)
	}
	if got, _ := trustRow(); !sameKeyRRText(got, b.keyRR) {
		t.Errorf("a refused add rewrote the TrustStore row: %s", got)
	}

	// --force replaces it.
	if _, err := add(true); err != nil {
		t.Fatalf("--force: %v", err)
	}
	if n := keystoreRows(); n != 1 {
		t.Errorf("--force wrote %d keystore rows, want 1", n)
	}
	if got, _ := trustRow(); !sameKeyRRText(got, a.keyRR) {
		t.Errorf("--force left the other key in the TrustStore: %s", got)
	}

	// The same key, already in the TrustStore with a trust decision of the
	// operator's: the add writes the keystore row and leaves the row alone.
	if _, err := kdb.DB.Exec(`DELETE FROM Sig0KeyStore WHERE zonename=? AND keyid=?`, zone, int(keyid)); err != nil {
		t.Fatal(err)
	}
	putTrustRow(a.keyRR, 0)
	resp, err := add(false)
	if err != nil || !strings.Contains(resp.Msg, "left as it is") {
		t.Fatalf("new key over a TrustStore row of the same key: %v %+v", err, resp)
	}
	if n := keystoreRows(); n != 1 {
		t.Errorf("the add wrote %d keystore rows, want 1", n)
	}
	if got, trusted := trustRow(); !sameKeyRRText(got, a.keyRR) || trusted != 0 {
		t.Errorf("a TrustStore row of the same key was rewritten: %s trusted=%d", got, trusted)
	}
}
