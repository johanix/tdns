/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */
package tdns

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/johanix/tdns/v2/edns0"
	"github.com/miekg/dns"
)

// ceremonyUpdateFrom builds the child's bootstrap ceremony, "DEL <child> ANY
// KEY" + "ADD <child> KEY", signed (as far as stubSig0Verify is concerned) by
// the key it adds.
func ceremonyUpdateFrom(t *testing.T, zone string, key *dns.KEY) *dns.Msg {
	t.Helper()
	add := dns.Copy(key)
	del := dns.Copy(key)
	del.Header().Class = dns.ClassANY
	del.Header().Ttl = 0

	m := new(dns.Msg)
	m.SetUpdate(zone)
	m.Ns = []dns.RR{del, add}
	sig := new(dns.SIG)
	sig.Hdr = dns.RR_Header{Name: ".", Rrtype: dns.TypeSIG, Class: dns.ClassANY}
	sig.RRSIG.KeyTag = key.KeyTag()
	sig.RRSIG.SignerName = key.Hdr.Name
	sig.RRSIG.Algorithm = key.Algorithm
	sig.RRSIG.Inception = uint32(time.Now().Add(-time.Minute).Unix())
	sig.RRSIG.Expiration = uint32(time.Now().Add(4 * time.Minute).Unix())
	m.Extra = []dns.RR{sig}
	return m
}

// rebootstrapParent is a parent under the default policy that holds the child's
// key untrusted; failed says whether a verification has already run out of
// attempts on it.
func rebootstrapParent(t *testing.T, failed bool) (*ZoneData, *dns.KEY) {
	t.Helper()
	kdb := newTestKeyDB(t)
	zd := cuParentZone(t)
	zd.KeyDB = kdb
	registerZones(t, zd)
	pol := compiledDefaultDelegationPolicy()
	zd.DelegationPolicy = &pol

	key := discoveredTestKey(t).Key
	// A verification of this key in an earlier test leaves a cooldown behind.
	clearChildKeyCooldown(t, key.Hdr.Name, key.KeyTag())
	if _, err := kdb.Sig0TrustMgmt(nil, TruststorePost{
		Command: "child-sig0-mgmt", SubCommand: "add", Src: "child-update",
		Keyname: key.Hdr.Name, Keyid: int(key.KeyTag()), KeyRR: key.String(), Validated: true,
	}); err != nil {
		t.Fatalf("storing the child's key: %v", err)
	}
	if failed {
		if _, err := kdb.Sig0TrustMgmt(nil, TruststorePost{
			Command: "child-sig0-mgmt", SubCommand: "validation-failed",
			Keyname: key.Hdr.Name, Keyid: int(key.KeyTag()), ValidationError: "5 attempts via [at-apex]: KEY not found",
		}); err != nil {
			t.Fatalf("recording the failure: %v", err)
		}
	}
	return zd, &key
}

// THE DEFECT, through the real update path. The parent told the child "validation
// failed; re-bootstrap after fixing the key's publication", the child did, and
// the parent refused the re-bootstrap with the same EDE: ValidateUpdate found the
// key in the TrustStore and never looked at what the update was. The storage
// half ("a re-upload replaces the row") had its own test, which called the
// truststore directly and so could not see that nothing ever reached it.
func TestAReBootstrapAfterAFailedVerificationStartsOver(t *testing.T) {
	zd, key := rebootstrapParent(t, true)
	stubSig0Verify(t)

	r := ceremonyUpdateFrom(t, zd.ZoneName, key)
	us := &UpdateStatus{Type: "TRUSTSTORE-UPDATE"}
	if err := zd.ValidateUpdate(context.Background(), r, nil, us); err != nil {
		t.Fatalf("ValidateUpdate: %v", err)
	}
	if err := zd.TrustUpdate(r, us); err != nil {
		t.Fatalf("the child re-bootstrapped as the parent told it to and was refused again (EDE %d): %v",
			us.RejectionEDE, err)
	}
	if us.SignatureType != "self-signed" {
		t.Errorf("SignatureType %q, want self-signed: the re-upload must take the first upload's path", us.SignatureType)
	}
	approved, updateZone, err := zd.ApproveTrustUpdate(zd.ZoneName, us, r)
	if err != nil || !approved {
		t.Fatalf("re-bootstrap not approved (approved=%v): %v", approved, err)
	}
	if updateZone {
		t.Error("an approved key upload asked for the parent zone to be written")
	}
}

// A restart in the middle of a verification leaves the row "in progress" with
// nothing running. The child's re-bootstrap has to be able to start it again.
func TestAReBootstrapOfARowLeftInProgressStartsOver(t *testing.T) {
	zd, key := rebootstrapParent(t, false)
	stubSig0Verify(t)

	r := ceremonyUpdateFrom(t, zd.ZoneName, key)
	us := &UpdateStatus{Type: "TRUSTSTORE-UPDATE"}
	if err := zd.ValidateUpdate(context.Background(), r, nil, us); err != nil {
		t.Fatalf("ValidateUpdate: %v", err)
	}
	if err := zd.TrustUpdate(r, us); err != nil {
		t.Fatalf("re-bootstrap of an abandoned in-progress row refused (EDE %d): %v", us.RejectionEDE, err)
	}
}

// While a verification of the key is running, a re-sent bootstrap UPDATE
// changes nothing and is answered NOERROR: the key is queued for validation
// already, and no second verification starts. It used to be refused as
// "known, not yet trusted", which tells the child nothing it can act on.
func TestAReBootstrapWhileVerifyingIsAnsweredNoerror(t *testing.T) {
	zd, key := rebootstrapParent(t, false)
	stubSig0Verify(t)
	id := childKeyVerificationID(key.Hdr.Name, key.KeyTag())
	childKeyVerifications.Store(id, struct{}{})
	t.Cleanup(func() { childKeyVerifications.Delete(id) })

	r := ceremonyUpdateFrom(t, zd.ZoneName, key)
	us := &UpdateStatus{Type: "TRUSTSTORE-UPDATE"}
	if err := zd.ValidateUpdate(context.Background(), r, nil, us); err != nil {
		t.Fatalf("ValidateUpdate: %v", err)
	}
	if err := zd.TrustUpdate(r, us); err != nil {
		t.Fatalf("a bootstrap UPDATE re-sent while its key is being verified was refused (EDE %d): %v",
			us.RejectionEDE, err)
	}
	if !us.BootstrapQueued || us.SignatureType != "self-signed" {
		t.Errorf("BootstrapQueued=%v SignatureType=%q, want queued and self-signed", us.BootstrapQueued, us.SignatureType)
	}
}

// Through the whole responder: NOERROR, and nothing reaches the ZoneUpdater,
// so the row the running verification is about to decide is left alone.
func TestAReSentBootstrapIsNotHandedToTheZoneUpdater(t *testing.T) {
	zd, kdb := r03Parent(t)
	stubSig0Verify(t)
	key := r03ChildKey(t)
	clearChildKeyCooldown(t, key.Hdr.Name, key.KeyTag())
	r03StoreKey(t, kdb, key, false)
	id := childKeyVerificationID(key.Hdr.Name, key.KeyTag())
	childKeyVerifications.Store(id, struct{}{})
	t.Cleanup(func() { childKeyVerifications.Delete(id) })

	del := dns.Copy(key)
	del.Header().Class, del.Header().Ttl = dns.ClassANY, 0
	ans, ur, _ := r03Respond(t, zd, r03Signed(t, zd.ZoneName, key, -time.Minute, 4*time.Minute, del, key))
	r03WantAnswer(t, "re-sent bootstrap UPDATE", ans, dns.RcodeSuccess, 0)
	if ur != nil {
		t.Errorf("a re-sent bootstrap UPDATE reached the ZoneUpdater: %+v", ur)
	}
}

// The re-send decision. Queued (NOERROR, nothing changes): the key is being
// verified, or its last verification ended without a verdict less than the
// cooldown ago. Too soon (EDESig0ReBootstrapTooSoon): the last verification
// FAILED less than the cooldown ago, so the child is re-bootstrapping as it
// was told to and has to wait. Otherwise a re-bootstrap that starts over.
func TestReBootstrapDecision(t *testing.T) {
	key := discoveredTestKey(t).Key
	r := ceremonyUpdateFrom(t, "example.", &key)
	sig := r.Extra[0].(*dns.SIG)
	clearChildKeyCooldown(t, key.Hdr.Name, key.KeyTag())
	known := &Sig0Key{Name: key.Hdr.Name, Keyid: key.KeyTag(), Key: key}
	failed := &Sig0Key{Name: key.Hdr.Name, Keyid: key.KeyTag(), Key: key, ValidationFailed: true}
	now := time.Now()

	check := func(what string, k *Sig0Key, wantReupload, wantTooSoon, wantQueued bool) {
		t.Helper()
		reupload, tooSoon, queued := reBootstrapDecision(r.Ns, sig, k, now)
		if (reupload != nil) != wantReupload || (tooSoon > 0) != wantTooSoon || queued != wantQueued {
			t.Errorf("%s: reupload=%v tooSoon=%v queued=%v, want %v %v %v",
				what, reupload != nil, tooSoon, queued, wantReupload, wantTooSoon, wantQueued)
		}
	}

	check("known, nothing running, no cooldown", known, true, false, false)
	check("failed, nothing running, no cooldown", failed, true, false, false)

	noteChildKeyVerificationEnded(key.Hdr.Name, key.KeyTag(), func() time.Time { return now.Add(-time.Minute) })
	check("known, cooling down after a verification without a verdict", known, false, false, true)
	check("failed, cooling down", failed, false, true, false)

	id := childKeyVerificationID(key.Hdr.Name, key.KeyTag())
	childKeyVerifications.Store(id, struct{}{})
	t.Cleanup(func() { childKeyVerifications.Delete(id) })
	check("known, being verified", known, false, false, true)
	check("failed, being verified", failed, false, false, true)
}

// Only the stored key re-uploading itself counts. A different key under the
// same name and tag, a trusted key, or an update that is not the ceremony all
// keep the old path.
func TestReBootstrapOfKnownKeyAcceptsOnlyTheStoredKeyReuploadingItself(t *testing.T) {
	key := discoveredTestKey(t).Key
	r := ceremonyUpdateFrom(t, "example.", &key)
	sig := r.Extra[0].(*dns.SIG)
	stored := &Sig0Key{Name: key.Hdr.Name, Keyid: key.KeyTag(), Key: key, ValidationFailed: true}

	if got := reBootstrapOfKnownKey(r.Ns, sig, stored); got == nil || got.Source != "child-key-upload" || got.ValidationFailed {
		t.Fatalf("the stored key re-uploading itself: %+v", got)
	}

	other := key
	other.PublicKey = "AAAA" + key.PublicKey[4:]
	if got := reBootstrapOfKnownKey(r.Ns, sig, &Sig0Key{Name: key.Hdr.Name, Keyid: key.KeyTag(), Key: other}); got != nil {
		t.Error("an upload was accepted as a re-bootstrap of a different stored key")
	}

	trusted := *stored
	trusted.Trusted = true
	if got := reBootstrapOfKnownKey(r.Ns, sig, &trusted); got != nil {
		t.Error("a trusted key's upload was treated as a re-bootstrap")
	}

	plain := mustRR(t, "child.example. 3600 IN NS ns2.child.example.")
	if got := reBootstrapOfKnownKey([]dns.RR{plain}, sig, stored); got != nil {
		t.Error("an update that is not the bootstrap ceremony was treated as a re-bootstrap")
	}
}

// One verification per key: a second trigger while the first is running starts
// nothing, and the key is free again once the first has exited.
func TestTriggerChildKeyVerificationRunsOnePerKey(t *testing.T) {
	kdb := newTestKeyDB(t)
	zd := cuParentZone(t)
	zd.KeyDB = kdb
	registerZones(t, zd)
	pol := compiledDefaultDelegationPolicy()
	pol.RetryMaxAttempts = 2
	pol.RetryInterval = time.Hour // the first verifier waits here until cancelled
	zd.DelegationPolicy = &pol

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	key := discoveredTestKey(t)

	first := kdb.TriggerChildKeyVerification(ctx, key.Name, zd.ZoneName, key.Keyid, key.Key.String())
	if first == nil {
		t.Fatal("no verification started")
	}
	if second := kdb.TriggerChildKeyVerification(ctx, key.Name, zd.ZoneName, key.Keyid, key.Key.String()); second != nil {
		cancel()
		<-second
		t.Error("a second verifier started for a key already being verified")
	}
	cancel()
	<-first
	if childKeyVerificationRunning(key.Name, key.Keyid) {
		t.Error("the key is still marked as being verified after its verifier exited")
	}
}

// A re-send for a key already queued makes the receiver store and verify
// nothing, so it takes no bootstrap UPDATE token: with the source's allowance
// spent it is still answered NOERROR, not refused as rate-limited.
func TestAQueuedResendUsesNoBootstrapToken(t *testing.T) {
	zd, kdb := r03Parent(t)
	stubSig0Verify(t)
	key := r03ChildKey(t)
	clearChildKeyCooldown(t, key.Hdr.Name, key.KeyTag())
	r03StoreKey(t, kdb, key, false)
	id := childKeyVerificationID(key.Hdr.Name, key.KeyTag())
	childKeyVerifications.Store(id, struct{}{})
	t.Cleanup(func() { childKeyVerifications.Delete(id) })
	now := time.Now()
	for bootstrapUpdates.allow(bootstrapSourceKey("127.0.0.1"), now) {
	}

	ans, ur, _ := r03Respond(t, zd, r03Signed(t, zd.ZoneName, key, -time.Minute, 4*time.Minute, ceremonyActions(key)...))
	r03WantAnswer(t, "re-sent bootstrap UPDATE with the source's allowance spent", ans, dns.RcodeSuccess, 0)
	if ur != nil {
		t.Error("a re-sent bootstrap UPDATE reached the ZoneUpdater")
	}
}

// The re-upload of a key whose row kept DnssecValidated (an operator
// untrusted a key at-apex had validated) is stored untrusted and verified
// like any bootstrap, and takes a token like one: its signature type,
// "by-dnssec-validated", let it past the source's limit.
func TestAReuploadThatKeptDnssecValidatedTakesABootstrapToken(t *testing.T) {
	zd, kdb := r03Parent(t)
	stubSig0Verify(t)
	key := r03ChildKey(t)
	clearChildKeyCooldown(t, key.Hdr.Name, key.KeyTag())
	r03StoreKey(t, kdb, key, false)
	if _, err := kdb.Exec(`UPDATE Sig0TrustStore SET dnssecvalidated=1, validation_failed=1 WHERE zonename=? AND keyid=?`,
		key.Hdr.Name, key.KeyTag()); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	for bootstrapUpdates.allow(bootstrapSourceKey("127.0.0.1"), now) {
	}

	ans, ur, _ := r03Respond(t, zd, r03Signed(t, zd.ZoneName, key, -time.Minute, 4*time.Minute, ceremonyActions(key)...))
	r03WantAnswer(t, "re-upload of a DNSSEC-validated key with the source's allowance spent", ans, dns.RcodeRefused, edns0.EDEBootstrapRateLimited)
	if ur != nil {
		t.Error("a rate-limited re-upload reached the ZoneUpdater")
	}
}

// A key queued from a plain ADD, re-sent as the ceremony with DEL ANY KEY:
// the DEL is kept on the key's row, to take effect at its promotion. A later
// re-send without it takes nothing back.
func TestAQueuedResendKeepsItsDelAnyKey(t *testing.T) {
	zd, kdb := r03Parent(t)
	stubSig0Verify(t)
	key := r03ChildKey(t)
	clearChildKeyCooldown(t, key.Hdr.Name, key.KeyTag())
	r03StoreKey(t, kdb, key, false)
	if replacesOthers(t, kdb, key) {
		t.Fatal("a plain ADD stored a DEL ANY KEY")
	}
	id := childKeyVerificationID(key.Hdr.Name, key.KeyTag())
	childKeyVerifications.Store(id, struct{}{})
	t.Cleanup(func() { childKeyVerifications.Delete(id) })

	ans, _, _ := r03Respond(t, zd, r03Signed(t, zd.ZoneName, key, -time.Minute, 4*time.Minute, ceremonyActions(key)...))
	r03WantAnswer(t, "re-sent bootstrap UPDATE with DEL ANY KEY", ans, dns.RcodeSuccess, 0)
	if !replacesOthers(t, kdb, key) {
		t.Error("the DEL ANY KEY of the re-sent bootstrap UPDATE was dropped")
	}

	ans, _, _ = r03Respond(t, zd, r03Signed(t, zd.ZoneName, key, -30*time.Second, 4*time.Minute, dns.Copy(key)))
	r03WantAnswer(t, "re-sent plain ADD", ans, dns.RcodeSuccess, 0)
	if !replacesOthers(t, kdb, key) {
		t.Error("a re-send without DEL ANY KEY took back the one sent earlier")
	}
}

// A queued key promoted, replaced or removed between the classification of a
// re-sent bootstrap UPDATE and the recording of its DEL ANY KEY: the DEL is
// not recorded, and errQueuedKeyChanged has the responder answer SERVFAIL,
// so the child sends the UPDATE again instead of being told NOERROR while its
// other keys stay trusted.
func TestAQueuedKeyThatChangedRefusesTheResentDel(t *testing.T) {
	other := numberedKey(t, cuChild, 7)
	for _, tc := range []struct {
		name   string
		change func(t *testing.T, kdb *KeyDB, key *dns.KEY)
	}{
		{"promoted", func(t *testing.T, kdb *KeyDB, key *dns.KEY) {
			if _, err := kdb.Exec(`UPDATE Sig0TrustStore SET trusted=1 WHERE zonename=? AND keyid=?`,
				key.Hdr.Name, key.KeyTag()); err != nil {
				t.Fatal(err)
			}
		}},
		{"replaced by another key", func(t *testing.T, kdb *KeyDB, key *dns.KEY) {
			if _, err := kdb.Exec(`UPDATE Sig0TrustStore SET keyrr=? WHERE zonename=? AND keyid=?`,
				other.String(), key.Hdr.Name, key.KeyTag()); err != nil {
				t.Fatal(err)
			}
		}},
		{"removed", func(t *testing.T, kdb *KeyDB, key *dns.KEY) {
			if _, err := kdb.Exec(`DELETE FROM Sig0TrustStore WHERE zonename=? AND keyid=?`,
				key.Hdr.Name, key.KeyTag()); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			kdb := newTestKeyDB(t)
			key := numberedKey(t, cuChild, 1)
			r03StoreKey(t, kdb, key, false)
			tc.change(t, kdb, key)
			if err := kdb.keepQueuedKeyDel(key.Hdr.Name, key.KeyTag(), key); !errors.Is(err, errQueuedKeyChanged) {
				t.Fatalf("keepQueuedKeyDel: %v, want errQueuedKeyChanged", err)
			}
			if tc.name != "removed" && replacesOthers(t, kdb, key) {
				t.Error("the DEL ANY KEY was recorded on a row that no longer holds the queued key")
			}
		})
	}
}
