/*
 * Copyright (c) 2026 Johan Stenstam, johani@johani.org
 */
package tdns

import (
	"strings"
	"testing"
	"time"
)

// revalidateNow runs "truststore sig0 revalidate" for vfChild's key keyid on
// a fresh transaction, as the API handler does.
func revalidateNow(t *testing.T, kdb *KeyDB, keyid uint16, trigger childKeyVerificationTrigger, wait time.Duration) (*TruststoreResponse, error) {
	t.Helper()
	tx, err := kdb.Begin("revalidate test")
	if err != nil {
		t.Fatal(err)
	}
	return kdb.revalidateChildKey(tx, vfChild, keyid, trigger, wait)
}

// A failed key is verified again at once, its failure cleared before the
// verification starts; the outcome is reported when it comes quickly (#1172).
func TestRevalidateAFailedKey(t *testing.T) {
	kdb := newTestKeyDB(t)
	keyid, keyRR := addVfChildKey(t, kdb, false)
	recordFailure(t, kdb, keyid, "at-ns: no KEY at the signal name")
	clearChildKeyCooldown(t, vfChild, keyid)
	noteChildKeyVerificationEnded(vfChild, keyid, time.Now) // the re-bootstrap cooldown does not apply

	var gotRR string
	trigger := func(child string, kid uint16, rr string) <-chan struct{} {
		gotRR = rr
		if sk := lookupChildKey(t, kdb, kid); sk.ValidationFailed {
			t.Error("the verification started with the old failure still recorded")
		}
		// What a verification that accepts the key writes.
		if _, err := kdb.Sig0TrustMgmt(nil, TruststorePost{
			Command: "child-sig0-mgmt", SubCommand: "verify", Keyname: child, Keyid: int(kid), DnssecValidated: true,
		}); err != nil {
			t.Error(err)
		}
		done := make(chan struct{})
		close(done)
		return done
	}
	resp, err := revalidateNow(t, kdb, keyid, trigger, time.Second)
	if err != nil || resp.Error {
		t.Fatalf("revalidate: %v / %+v", err, resp)
	}
	if gotRR != keyRR {
		t.Errorf("verified %q, want the stored key %q", gotRR, keyRR)
	}
	if !strings.Contains(resp.Msg, "verified and trusted") {
		t.Errorf("Msg %q does not report the outcome", resp.Msg)
	}
	if sk := lookupChildKey(t, kdb, keyid); !sk.Trusted || sk.ValidationFailed {
		t.Errorf("after revalidate: %+v", sk)
	}
}

// A verification that outlives the wait is reported as running; one that
// fails again leaves the failure recorded and says so.
func TestRevalidateReportsRunningAndFailedAgain(t *testing.T) {
	kdb := newTestKeyDB(t)
	keyid, _ := addVfChildKey(t, kdb, false)
	clearChildKeyCooldown(t, vfChild, keyid)

	never := make(chan struct{})
	t.Cleanup(func() { close(never) })
	resp, err := revalidateNow(t, kdb, keyid, func(string, uint16, string) <-chan struct{} { return never }, 10*time.Millisecond)
	if err != nil || resp.Error || !strings.Contains(resp.Msg, "still running") {
		t.Errorf("slow verification: %v / %+v", err, resp)
	}

	resp, err = revalidateNow(t, kdb, keyid, func(child string, kid uint16, _ string) <-chan struct{} {
		recordFailure(t, kdb, kid, "at-apex: unsigned")
		done := make(chan struct{})
		close(done)
		return done
	}, time.Second)
	if err != nil || resp.Error || !strings.Contains(resp.Msg, "still failed validation: at-apex: unsigned") {
		t.Errorf("failed again: %v / %+v", err, resp)
	}
}

// Refused: an unknown key, a trusted one, one already being verified, and a
// verification the trigger did not start. None of them starts a verification.
func TestRevalidateRefusals(t *testing.T) {
	kdb := newTestKeyDB(t)
	keyid, _ := addVfChildKey(t, kdb, false)
	clearChildKeyCooldown(t, vfChild, keyid)
	started := false
	trigger := func(string, uint16, string) <-chan struct{} { started = true; return nil }

	if resp, err := revalidateNow(t, kdb, keyid+1, trigger, time.Second); err == nil || !strings.Contains(resp.ErrorMsg, "no SIG(0) key") {
		t.Errorf("unknown key: %v / %+v", err, resp)
	}

	id := childKeyVerificationID(vfChild, keyid)
	childKeyVerifications.Store(id, struct{}{})
	resp, err := revalidateNow(t, kdb, keyid, trigger, time.Second)
	childKeyVerifications.Delete(id)
	if err == nil || !strings.Contains(resp.ErrorMsg, "already running") {
		t.Errorf("running verification: %v / %+v", err, resp)
	}
	if started {
		t.Fatal("a refused revalidate started a verification")
	}

	resp, err = revalidateNow(t, kdb, keyid, trigger, time.Second)
	if err != nil || !resp.Error || !strings.Contains(resp.ErrorMsg, "not started") {
		t.Errorf("trigger started nothing: %v / %+v", err, resp)
	}

	if _, err := kdb.Sig0TrustMgmt(nil, TruststorePost{
		Command: "child-sig0-mgmt", SubCommand: "trust", Keyname: vfChild, Keyid: int(keyid),
	}); err != nil {
		t.Fatal(err)
	}
	started = false
	if resp, err := revalidateNow(t, kdb, keyid, trigger, time.Second); err == nil || !strings.Contains(resp.ErrorMsg, "already trusted") {
		t.Errorf("trusted key: %v / %+v", err, resp)
	}
	if started {
		t.Error("revalidate of a trusted key started a verification")
	}
}

// A revalidate that starts no verification must not leave the key without its
// recorded failure: the key would read as known and untrusted, and nothing
// would be verifying it (#1173 review F1).
func TestRevalidateThatStartsNothingKeepsTheFailure(t *testing.T) {
	kdb := newTestKeyDB(t)
	keyid, _ := addVfChildKey(t, kdb, false)
	recordFailure(t, kdb, keyid, "at-ns: no KEY at the signal name")
	clearChildKeyCooldown(t, vfChild, keyid)
	before := lookupChildKey(t, kdb, keyid)
	if !before.ValidationFailed {
		t.Fatal("setup: the failure was not recorded")
	}
	readFailedAt := func() string {
		var failedAt string
		tx, err := kdb.Begin("read failed_at")
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		if err := tx.QueryRow(`SELECT validation_failed_at FROM Sig0TrustStore WHERE zonename=? AND keyid=?`, vfChild, keyid).Scan(&failedAt); err != nil {
			t.Fatal(err)
		}
		return failedAt
	}
	at := readFailedAt()

	// The delegation policy lists no mechanisms: the trigger starts nothing.
	resp, err := revalidateNow(t, kdb, keyid, func(string, uint16, string) <-chan struct{} { return nil }, time.Second)
	if err != nil || !resp.Error || !strings.Contains(resp.ErrorMsg, "not started") {
		t.Fatalf("nothing started: %v / %+v", err, resp)
	}
	if !strings.Contains(resp.ErrorMsg, "failure is kept") {
		t.Errorf("ErrorMsg %q does not say the failure is kept", resp.ErrorMsg)
	}
	sk := lookupChildKey(t, kdb, keyid)
	if !sk.ValidationFailed || sk.ValidationError != before.ValidationError || sk.Trusted {
		t.Errorf("the recorded failure was not put back: %+v (was %+v)", sk, before)
	}
	if got := readFailedAt(); got != at {
		t.Errorf("failure time changed from %q to %q", at, got)
	}
}

// A nil trigger because a verification started in the gap leaves the row to
// that verification: it owns the row, and its verdict must not be overwritten
// by the failure that was cleared.
func TestRevalidateLeavesTheRowToAVerificationStartedMeanwhile(t *testing.T) {
	kdb := newTestKeyDB(t)
	keyid, _ := addVfChildKey(t, kdb, false)
	recordFailure(t, kdb, keyid, "at-apex: unsigned")
	clearChildKeyCooldown(t, vfChild, keyid)

	id := childKeyVerificationID(vfChild, keyid)
	resp, err := revalidateNow(t, kdb, keyid, func(string, uint16, string) <-chan struct{} {
		childKeyVerifications.Store(id, struct{}{}) // started by someone else just now
		return nil
	}, time.Second)
	childKeyVerifications.Delete(id)
	if err != nil || !resp.Error || strings.Contains(resp.ErrorMsg, "failure is kept") {
		t.Fatalf("started meanwhile: %v / %+v", err, resp)
	}
	if sk := lookupChildKey(t, kdb, keyid); sk.ValidationFailed {
		t.Errorf("the old failure was written over a running verification's row: %+v", sk)
	}
}

// The text a refused re-bootstrap carries says how long to wait, never less
// than a second.
func TestReBootstrapTooSoonText(t *testing.T) {
	if got, want := reBootstrapTooSoonText(3*time.Minute+12*time.Second+400*time.Millisecond),
		"verification failed; retry in 3m12s"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
	if got := reBootstrapTooSoonText(10 * time.Millisecond); !strings.HasSuffix(got, "retry in 1s") {
		t.Errorf("%q", got)
	}
}
