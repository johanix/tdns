package tdns

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// The tests of child-key trust that do not depend on the receiver discovering
// a key in the DNS on its own. That discovery is gone
// (draft-ietf-dnsop-delegation-mgmt-via-ddns-03 check 2: an unknown signer is
// BADKEY, and the child bootstraps), and with it discovered_child_key_test.go;
// these were in that file and test things that remain: the trust rule, the
// verifier's shutdown, and the truststore API's src=dns add.

// The trust rule itself, pinned.
//
// A child KEY found where the policy allows and DNSSEC-validated there is
// SUFFICIENT for promotion to trusted. Nothing further is required, and
// nothing further should ever be added quietly: without this rule holding,
// both bootstrap mechanisms are impossible, because DNSSEC validation of the
// published KEY is the only evidence either of them produces.
//
// require-dnssec makes that evidence NECESSARY. This asserts the other half --
// that it is also enough.
func TestDnssecValidationIsSufficientForTrust(t *testing.T) {
	pol := DefaultDelegationPolicy()
	if !pol.RequireDnssec {
		t.Fatal("the default policy no longer requires DNSSEC; the necessary half is gone")
	}
	if len(pol.Mechanisms) == 0 {
		t.Fatal("the default policy has no mechanisms, so it never bootstraps at all")
	}

	for _, tc := range []struct {
		name          string
		verified      bool
		dnssec        bool
		requireDnssec bool
		wantAccepted  bool
		why           string
	}{
		{
			name: "found and DNSSEC-validated", verified: true, dnssec: true,
			requireDnssec: true, wantAccepted: true,
			why: "this is the whole of the at-apex and at-ns bootstrap: if it does not " +
				"promote, neither mechanism can ever complete",
		},
		{
			name: "found but not DNSSEC-validated, and required", verified: true, dnssec: false,
			requireDnssec: true, wantAccepted: false,
			why: "require-dnssec means the evidence is necessary",
		},
		{
			name: "found, not validated, not required", verified: true, dnssec: false,
			requireDnssec: false, wantAccepted: true,
			why: "an operator who turned require-dnssec off asked for exactly this",
		},
		{
			name: "not found where the policy looks", verified: false, dnssec: true,
			requireDnssec: true, wantAccepted: false,
			why: "mechanisms are the scope of the search; a key validated somewhere " +
				"the parent was not asked to look is not evidence for this parent",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			accepted := tc.verified && !(tc.requireDnssec && !tc.dnssec)
			if accepted != tc.wantAccepted {
				t.Fatalf("the rule this test encodes disagrees with itself; fix the test")
			}
			// And the rule as the code applies it, through the same predicate
			// imrChildKeyVerifier uses.
			got := childKeyAcceptable(tc.verified, tc.dnssec, DelegationPolicy{
				Mechanisms:    []string{"at-apex", "at-ns"},
				RequireDnssec: tc.requireDnssec,
			})
			if got != tc.wantAccepted {
				t.Errorf("accepted=%v, want %v: %s", got, tc.wantAccepted, tc.why)
			}
		})
	}
}

// signedUpdateFrom builds an UPDATE carrying a SIG(0) from the named signer,
// with an OPT record, as a delegation-management UPDATE must have
// (check 1). The signature bytes are not real -- stubSig0Verify decides the
// outcome -- because what is under test is what the receiver DOES with the
// verdict. Its times are inside the 5 minutes on each side of now that the
// receiver accepts (check 3).
func signedUpdateFrom(t *testing.T, zone, signer string, keyid uint16) *dns.Msg {
	t.Helper()
	m := new(dns.Msg)
	m.SetUpdate(zone)
	m.SetEdns0(1232, false)
	m.Ns = []dns.RR{mustRR(t, "child.example. 3600 IN NS ns2.child.example.")}
	sig := new(dns.SIG)
	sig.Hdr = dns.RR_Header{Name: ".", Rrtype: dns.TypeSIG, Class: dns.ClassANY}
	sig.RRSIG.KeyTag = keyid
	sig.RRSIG.SignerName = signer
	sig.RRSIG.Algorithm = dns.ED25519
	sig.RRSIG.Inception = uint32(time.Now().Add(-time.Minute).Unix())
	sig.RRSIG.Expiration = uint32(time.Now().Add(4 * time.Minute).Unix())
	m.Extra = append(m.Extra, sig)
	return m
}

// discoveredTestKey is a child SIG(0) key, as the truststore holds it.
func discoveredTestKey(t *testing.T) *Sig0Key {
	t.Helper()
	key := mustRR(t, "child.example. 3600 IN KEY 256 3 15 kR7NlEmXPWWDCFZmJqFhOJjHtBSKuLnCJHBTLzNJnUE=").(*dns.KEY)
	return &Sig0Key{
		Name:      "child.example.",
		Keyid:     key.KeyTag(),
		Validated: true,
		Source:    "dns",
		Key:       *key,
	}
}

// TestTheDiscoveredKeyVerifierExitsOnShutdown.
//
// A child-key verification is a goroutine that retries with exponential
// backoff -- five attempts ten seconds apart by default, doubling -- so by the
// time the process is asked to stop it is usually asleep, and it writes to the
// database on the way out. It has to notice.
//
// Driven through runChildKeyVerification with an injected verifier so the
// cancellation lands inside the retry wait, which is where the goroutine
// actually spends its life.
func TestTheDiscoveredKeyVerifierExitsOnShutdown(t *testing.T) {
	kdb := newTestKeyDB(t)

	pol := compiledDefaultDelegationPolicy()
	pol.RetryMaxAttempts = 5
	pol.RetryInterval = time.Hour // asleep until cancelled, or the test hangs

	attempted := make(chan struct{}, 1)
	verify := func(ctx context.Context) (bool, bool, error) {
		select {
		case attempted <- struct{}{}:
		default:
		}
		return false, false, errors.New("not yet")
	}

	ctx, cancel := context.WithCancel(context.Background())
	returned := make(chan bool, 1)
	go func() {
		returned <- kdb.runChildKeyVerification(ctx, "child.example.", 4711, pol, verify)
	}()

	select {
	case <-attempted:
	case <-time.After(5 * time.Second):
		t.Fatal("the verifier never made its first attempt")
	}
	cancel()

	select {
	case accepted := <-returned:
		if accepted {
			t.Error("a verifier abandoned at shutdown reported the key as accepted")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the verifier did not return after its context was cancelled; it would go on" +
			" sleeping through shutdown and then write to a closing database")
	}

	// A cancel is a shutdown, not a verdict: nothing may be recorded against
	// the key, or a child would be told that waiting will not help when
	// nothing was concluded.
	if sk, _ := kdb.FindSig0TrustedKey("child.example.", 4711); sk != nil && sk.ValidationFailed {
		t.Error("shutdown recorded a validation failure; the key was never judged")
	}
}

// TestAClientCannotAssertTrustForADnsDiscoveredKey.
//
// APItruststore decodes client JSON straight into a TruststorePost and hands it
// to Sig0TrustMgmt, so every field is attacker-chosen on that path. An
// authenticated client could POST src=dns with trusted=true and get a trusted
// row for any child name -- no lookup, no verification -- and from then on
// ApproveChildUpdate accepts that key's signature on delegation data.
//
// Discovery records that a key EXISTS. Promotion is the verify subcommand's
// job, after VerifyChildKey has actually found and validated it.
func TestAClientCannotAssertTrustForADnsDiscoveredKey(t *testing.T) {
	kdb := newTestKeyDB(t)
	key := mustRR(t, "victim.example. 3600 IN KEY 256 3 15 kR7NlEmXPWWDCFZmJqFhOJjHtBSKuLnCJHBTLzNJnUE=").(*dns.KEY)

	resp, err := kdb.Sig0TrustMgmt(nil, TruststorePost{
		Command:    "sig0",
		SubCommand: "add",
		Keyname:    "victim.example.",
		Keyid:      int(key.KeyTag()),
		Src:        "dns",
		KeyRR:      key.String(),
		// What an attacker would send.
		Trusted:         true,
		Validated:       true,
		DnssecValidated: true,
	})
	if err != nil || (resp != nil && resp.Error) {
		t.Fatalf("Sig0TrustMgmt: %v %+v", err, resp)
	}

	sk, err := kdb.FindSig0TrustedKey("victim.example.", key.KeyTag())
	if err != nil || sk == nil {
		t.Fatalf("no row was written: %v", err)
	}
	if sk.Trusted {
		t.Error("a client-supplied trusted flag was persisted for a DNS-discovered key;" +
			" anyone who can reach the truststore API can now sign delegation updates" +
			" for that child")
	}
}

// TestManualApprovalStillTrustsADiscoveredKey.
//
// The guard above refuses a client-asserted trusted flag on "add". This is the
// path it must NOT have broken: an operator looks at a discovered key and
// decides to trust it. That is the "trust" subcommand -- an UPDATE of a row
// that already exists, about a key someone has actually examined -- and it is a
// different thing from asserting trust for a key in the same breath as adding
// it.
func TestManualApprovalStillTrustsADiscoveredKey(t *testing.T) {
	kdb := newTestKeyDB(t)
	key := mustRR(t, "child.example. 3600 IN KEY 256 3 15 kR7NlEmXPWWDCFZmJqFhOJjHtBSKuLnCJHBTLzNJnUE=").(*dns.KEY)
	const name = "child.example."

	// Discovered and recorded, untrusted.
	if _, err := kdb.Sig0TrustMgmt(nil, TruststorePost{
		Command: "sig0", SubCommand: "add", Keyname: name, Keyid: int(key.KeyTag()),
		Src: "dns", KeyRR: key.String(),
	}); err != nil {
		t.Fatalf("add: %v", err)
	}
	if sk, _ := kdb.FindSig0TrustedKey(name, key.KeyTag()); sk == nil || sk.Trusted {
		t.Fatalf("fixture: expected an untrusted row, got %+v", sk)
	}

	// The operator approves it.
	if _, err := kdb.Sig0TrustMgmt(nil, TruststorePost{
		Command: "child-sig0-mgmt", SubCommand: "trust", Keyname: name, Keyid: int(key.KeyTag()),
	}); err != nil {
		t.Fatalf("trust: %v", err)
	}

	sk, err := kdb.FindSig0TrustedKey(name, key.KeyTag())
	if err != nil || sk == nil {
		t.Fatalf("the row went missing: %v", err)
	}
	if !sk.Trusted {
		t.Error("manual approval no longer trusts a key; the operator's deliberate decision" +
			" is the whole point of the trust subcommand and must keep working")
	}
}

// The success message must describe what was STORED. The row is always
// untrusted on this path; saying trusted=true to a caller who asked for it
// contradicts the row on the one field the branch overrides.
func TestTheAddMessageReportsTheStoredTrustState(t *testing.T) {
	kdb := newTestKeyDB(t)
	key := mustRR(t, "msg.example. 3600 IN KEY 256 3 15 kR7NlEmXPWWDCFZmJqFhOJjHtBSKuLnCJHBTLzNJnUE=").(*dns.KEY)
	resp, err := kdb.Sig0TrustMgmt(nil, TruststorePost{
		Command: "sig0", SubCommand: "add", Keyname: "msg.example.",
		Keyid: int(key.KeyTag()), Src: "dns", KeyRR: key.String(), Trusted: true,
	})
	if err != nil || resp == nil {
		t.Fatalf("Sig0TrustMgmt: %v", err)
	}
	if strings.Contains(resp.Msg, "trusted=true") {
		t.Errorf("message %q claims trusted=true; the row was stored untrusted", resp.Msg)
	}
}

// "manual: true" is the operator deciding: no automatic verification starts,
// whatever mechanisms the policy also lists.
func TestAManualPolicyStartsNoVerification(t *testing.T) {
	kdb := newTestKeyDB(t)
	zd := cuParentZone(t)
	zd.KeyDB = kdb
	registerZones(t, zd)
	key := discoveredTestKey(t)

	pol := DelegationPolicy{Name: "manual", Mechanisms: []string{"at-apex", "at-ns"}, Manual: true, RetryMaxAttempts: 1}
	zd.DelegationPolicy = &pol
	if done := kdb.TriggerChildKeyVerification(context.Background(), key.Name, zd.ZoneName, key.Keyid, key.Key.String()); done != nil {
		<-done
		t.Error("a manual policy started an automatic verification")
	}
}
