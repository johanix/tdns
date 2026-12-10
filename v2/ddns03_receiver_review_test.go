/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */
package tdns

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/miekg/dns"
	"github.com/spf13/viper"
)

// A signature that expires between the time check and verification (the
// verifier checks the validity period too and says dns.ErrTime) is a time
// failure: BADTIME, not REFUSED for a signature that does not verify.
func TestAnExpiryDuringVerificationIsBadTime(t *testing.T) {
	orig := sig0Verify
	t.Cleanup(func() { sig0Verify = orig })
	sig0Verify = func(*dns.SIG, *dns.KEY, []byte) error { return dns.ErrTime }

	us := &UpdateStatus{Signers: []Sig0UpdateSigner{mkTestSigner("child.example.", 111, true)}}
	verifySigners(us, nil)
	if us.Validated || us.ValidationRcode != dns.RcodeBadTime {
		t.Errorf("validated %v rcode %s, want not validated and BADTIME", us.Validated, dns.RcodeToString[int(us.ValidationRcode)])
	}
}

// The replay floor only moves forward. A queued KEY update that carries an
// older inception, applied after a newer UPDATE recorded its own, must not
// lower it; neither may a late RecordSig0Inception.
func TestTheReplayFloorNeverMovesBack(t *testing.T) {
	_, kdb := r03Parent(t)
	key := r03ChildKey(t)
	r03StoreKey(t, kdb, key, true)
	const older, newer = 1765000100, 1765000200

	if err := kdb.RecordSig0Inception(key.Hdr.Name, key.KeyTag(), newer); err != nil {
		t.Fatalf("RecordSig0Inception: %v", err)
	}
	// The delayed apply of a KEY update accepted at the older inception.
	if _, err := kdb.Sig0TrustMgmt(nil, TruststorePost{
		Command: "child-sig0-mgmt", SubCommand: "add", Src: "child-update",
		Keyname: key.Hdr.Name, Keyid: int(key.KeyTag()), KeyRR: key.String(), Validated: true, Trusted: true,
		LastInception: older,
	}); err != nil {
		t.Fatalf("re-adding the key: %v", err)
	}
	if sk, err := kdb.FindSig0TrustedKey(key.Hdr.Name, key.KeyTag()); err != nil || sk == nil || sk.LastInception != newer {
		t.Fatalf("after a delayed apply with an older inception: %+v (err %v), want last inception %d", sk, err, newer)
	}
	if err := kdb.RecordSig0Inception(key.Hdr.Name, key.KeyTag(), older); err != nil {
		t.Fatalf("RecordSig0Inception: %v", err)
	}
	if sk, err := kdb.FindSig0TrustedKey(key.Hdr.Name, key.KeyTag()); err != nil || sk == nil || sk.LastInception != newer {
		t.Errorf("after recording an older inception: %+v (err %v), want last inception %d", sk, err, newer)
	}

	// A new row takes the inception it is stored with.
	other := &dns.KEY{DNSKEY: dns.DNSKEY{
		Hdr:   dns.RR_Header{Name: "newrow.example.", Rrtype: dns.TypeKEY, Class: dns.ClassINET, Ttl: 3600},
		Flags: 256, Protocol: 3, Algorithm: dns.ED25519,
	}}
	if _, err := other.Generate(256); err != nil {
		t.Fatalf("generating a key: %v", err)
	}
	if _, err := kdb.Sig0TrustMgmt(nil, TruststorePost{
		Command: "child-sig0-mgmt", SubCommand: "add", Src: "child-update",
		Keyname: other.Hdr.Name, Keyid: int(other.KeyTag()), KeyRR: other.String(),
		LastInception: older,
	}); err != nil {
		t.Fatalf("adding a new key: %v", err)
	}
	var last int64
	if err := kdb.DB.QueryRow(`SELECT last_inception FROM Sig0TrustStore WHERE zonename=? AND keyid=?`,
		other.Hdr.Name, other.KeyTag()).Scan(&last); err != nil || last != older {
		t.Errorf("a new row: last inception %d (err %v), want %d", last, err, older)
	}
}

// The null UPDATE allowance is charged to a child only for a verified
// signature by a key named as that child.
func TestValidatedSignerNamed(t *testing.T) {
	verified := mkTestSigner("other.example.", 1, true)
	verified.Validated = true
	bogus := mkTestSigner("victim.example.", 2, true) // not verified
	us := &UpdateStatus{ChildZone: "victim.example.", Signers: []Sig0UpdateSigner{bogus, verified}}
	if validatedSignerNamed(us, us.ChildZone) {
		t.Error("an unverified SIG naming the child, beside another key's verified one, charged the child")
	}
	if !validatedSignerNamed(us, "OTHER.example.") {
		t.Error("the verified signer is not found by its name (case-insensitive)")
	}
}

// A key from the configured SIG(0) key file replaces the keystore row's trust
// at every start, not its replay floor: the cache entry keeps the stored last
// inception, so FindSig0TrustedKey returns it rather than zero.
func TestAConfiguredKeyKeepsItsReplayFloor(t *testing.T) {
	kdb := newTestKeyDB(t)
	key := testBulkSig0Key(t, "configured.example.")
	cfg := filepath.Join(t.TempDir(), "sig0-trusted.yaml")
	if err := os.WriteFile(cfg, []byte(fmt.Sprintf("configured.example:\n  name: configured.example\n  key: %q\n", key.KeyRR)), 0644); err != nil {
		t.Fatal(err)
	}
	prev := viper.GetString("validator.sig0.trusted.file")
	viper.Set("validator.sig0.trusted.file", cfg)
	t.Cleanup(func() { viper.Set("validator.sig0.trusted.file", prev) })

	if err := kdb.LoadSig0ChildKeys(); err != nil {
		t.Fatalf("first load: %v", err)
	}
	const inc = 1765000300
	if err := kdb.RecordSig0Inception("configured.example.", uint16(key.Keyid), inc); err != nil {
		t.Fatalf("RecordSig0Inception: %v", err)
	}
	if err := kdb.LoadSig0ChildKeys(); err != nil { // the next start
		t.Fatalf("second load: %v", err)
	}
	sk, err := kdb.FindSig0TrustedKey("configured.example.", uint16(key.Keyid))
	if err != nil || sk == nil || sk.LastInception != inc {
		t.Errorf("after a reload: %+v (err %v), want last inception %d", sk, err, inc)
	}
}

// A configured key whose keystore row could not be written lives in the cache
// only. Recording an accepted UPDATE's inception for it must keep it usable
// (and raise its floor in the cache), not drop the only copy.
func TestRecordingAnInceptionKeepsARowlessConfiguredKey(t *testing.T) {
	kdb := newTestKeyDB(t)
	key := testBulkSig0Key(t, "rowless.example.")
	rr, err := dns.NewRR(key.KeyRR)
	if err != nil {
		t.Fatal(err)
	}
	mapkey := fmt.Sprintf("rowless.example.::%d", key.Keyid)
	kdb.TruststoreSig0Cache.Map.Set(mapkey, Sig0Key{
		Name: "rowless.example.", Keyid: uint16(key.Keyid), Validated: true, Trusted: true,
		Source: "file", Key: *rr.(*dns.KEY),
	})
	const inc = 1765000400
	if err := kdb.RecordSig0Inception("rowless.example.", uint16(key.Keyid), inc); err != nil {
		t.Fatalf("RecordSig0Inception: %v", err)
	}
	sk, err := kdb.FindSig0TrustedKey("rowless.example.", uint16(key.Keyid))
	if err != nil || sk == nil || !sk.Trusted || sk.LastInception != inc {
		t.Errorf("after recording: %+v (err %v), want the trusted key with last inception %d", sk, err, inc)
	}
}
