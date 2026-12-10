package tdns

import (
	"strings"
	"testing"

	"github.com/johanix/tdns/v2/edns0"
	"github.com/miekg/dns"
)

// #569: the two verification mechanisms fetch the same key under different
// owner names -- via-ns deliberately re-owns the child's apex KEY to the RFC 9615
// signal name, because that re-owning IS the mechanism. Comparing rendered RRs
// therefore never matched, so via-ns could not verify a key in any configuration
// and the log reported "key not found" about a record that was present and
// validating.
func TestMatchKeyRRComparesTheKeyNotTheRecordCarryingIt(t *testing.T) {
	apex := mustRR(t, childKeyRR)

	// What the producer publishes at the signal name: same key, re-owned.
	signal := dns.Copy(apex)
	signal.Header().Name = "_sig0key.child.parent.example._signal.ns1.provider.net."

	// And what a warm cache hands back: same key, less TTL left.
	aged := dns.Copy(apex)
	aged.Header().Ttl = apex.Header().Ttl / 2

	for _, tc := range []struct {
		name string
		have []dns.RR
	}{
		{"the child's own apex copy", []dns.RR{apex}},
		{"re-owned to the signal name (via-ns)", []dns.RR{signal}},
		{"served from a warm cache with a decremented TTL", []dns.RR{aged}},
		{"among other records", []dns.RR{aged, signal}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if !matchKeyRR(tc.have, childKeyRR) {
				t.Error("the offered key was not recognised; VerifyChildKey falls through to" +
					" foundUnvalidated and, with require-dnssec set, bootstrap can never complete")
			}
		})
	}
}

// The comparison must still be a comparison: a different key, or a different
// record type at the same name, is not a match.
func TestMatchKeyRRRejectsADifferentKey(t *testing.T) {
	apex := mustRR(t, childKeyRR).(*dns.KEY)

	other := dns.Copy(apex).(*dns.KEY)
	other.PublicKey = "AwEAAcMnWBKLuvG7VOZvqvT5kOxjuNGZkgJoRZWr6dsLPFCH+xLPnIzKq0aVAWjXCu8vGKhOFtgD1LHYQMFvXHOaSCUt"
	if matchKeyRR([]dns.RR{other}, childKeyRR) {
		t.Error("a different public key was accepted as the offered key")
	}

	notAKey := mustRR(t, "child.parent.example. 3600 IN TXT \"not a key\"")
	if matchKeyRR([]dns.RR{notAKey}, childKeyRR) {
		t.Error("a TXT record was accepted as a KEY")
	}

	if matchKeyRR([]dns.RR{apex}, "child.parent.example. 3600 IN TXT \"not a key\"") {
		t.Error("a non-KEY offered record matched something")
	}
}

// draft-ietf-dnsop-delegation-mgmt-via-ddns-03 §"Bootstrapping the Child's
// Key": a validly self-signed bootstrap UPDATE is stored as known and queued
// for validation, and the response is NOERROR. Under the DEFAULT policy too:
// the bootstrap UPDATE is the mechanism itself, and the policy decides only how
// the key is validated. (It used to be refused under the default policy, with
// its own EDE, #570; allow-unvalidated-upload is gone.)
func TestBootstrapUpdateIsQueuedUnderTheDefaultPolicy(t *testing.T) {
	zd := childKeyParent(t)
	zd.DelegationPolicy = nil // the default policy

	key := mustRR(t, childKeyRR).(*dns.KEY)
	r := bootstrapCeremonyMsg(zd, key)
	us := selfSignedBootstrapStatus(key)

	approved, updatezone, err := zd.ApproveTrustUpdate(zd.ZoneName, us, r)
	if err != nil {
		t.Fatalf("ApproveTrustUpdate returned an error: %v", err)
	}
	if !approved {
		t.Fatalf("a validly self-signed bootstrap UPDATE was refused under the default policy (EDE %d %s);"+
			" the draft has the receiver queue it for validation and answer NOERROR",
			us.RejectionEDE, edns0.EDECodeToString[us.RejectionEDE])
	}
	if updatezone {
		t.Error("a bootstrap UPDATE was approved as a change to the zone; the key belongs in the truststore only")
	}
}

// Only the key that made the verified signature is bootstrapped by it. An
// untrusted signer adding some other key is not a bootstrap.
func TestAnUntrustedSignerCannotBootstrapAnotherKey(t *testing.T) {
	zd := childKeyParent(t)

	key := mustRR(t, childKeyRR).(*dns.KEY)
	r := bootstrapCeremonyMsg(zd, key)
	other := dns.Copy(key).(*dns.KEY)
	other.PublicKey = "AwEAAcMnWBKLuvG7VOZvqvT5kOxjuNGZkgJoRZWr6dsLPFCH+xLPnIzKq0aVAWjXCu8vGKhOFtgD1LHYQMFvXHOaSCUt"
	us := selfSignedBootstrapStatus(other)

	approved, _, err := zd.ApproveTrustUpdate(zd.ZoneName, us, r)
	if err != nil {
		t.Fatalf("ApproveTrustUpdate returned an error: %v", err)
	}
	if approved {
		t.Fatal("a KEY added by an untrusted signer other than itself was approved")
	}
	if us.RejectionEDE != edns0.EDESig0KeyKnownButNotTrusted {
		t.Errorf("RejectionEDE = %d (%s), want EDESig0KeyKnownButNotTrusted",
			us.RejectionEDE, edns0.EDECodeToString[us.RejectionEDE])
	}
}

// A bootstrap UPDATE for a name that is not delegated is refused: "if the key
// is not queued (e.g., because the name is not delegated), the response is
// REFUSED". ValidateUpdate re-types any self-signed key upload as a
// TRUSTSTORE-UPDATE, so a ceremony for an in-zone name that an allow-updates
// zone admitted as a ZONE-UPDATE used to reach the truststore that way.
func TestBootstrapForANonDelegatedNameIsRefused(t *testing.T) {
	zd := childKeyParent(t)

	key := mustRR(t, "host.parent.example. 3600 IN KEY 256 3 15 kR7NlEmXPWWDCFZmJqFhOJjHtBSKuLnCJHBTLzNJnUE=").(*dns.KEY)
	r := bootstrapCeremonyMsg(zd, key)
	us := selfSignedBootstrapStatus(key)

	approved, _, err := zd.ApproveTrustUpdate(zd.ZoneName, us, r)
	if err != nil {
		t.Fatalf("ApproveTrustUpdate returned an error: %v", err)
	}
	if approved {
		t.Fatal("a bootstrap UPDATE for a name that is not a child delegation was approved")
	}
	if us.RejectionEDE != edns0.EDEZoneUpdateOwnerOutsidePolicy {
		t.Errorf("RejectionEDE = %d (%s), want EDEZoneUpdateOwnerOutsidePolicy",
			us.RejectionEDE, edns0.EDECodeToString[us.RejectionEDE])
	}
	if !strings.Contains(us.RejectionEDEText, "not a child delegation") {
		t.Errorf("RejectionEDEText = %q, want it to say the name is not a child delegation", us.RejectionEDEText)
	}
}

// A key of an algorithm on the deny list is not stored, whoever signs for it.
func TestTrustUpdateRefusesADeniedAlgorithm(t *testing.T) {
	zd := childKeyParent(t)

	key := mustRR(t, "child.parent.example. 3600 IN KEY 256 3 5 AwEAAcMnWBKLuvG7VOZvqvT5kOxjuNGZkgJoRZWr6dsLPFCH+xLPnIzKq0aVAWjXCu8vGKhOFtgD1LHYQMFvXHOaSCUt").(*dns.KEY)
	r := bootstrapCeremonyMsg(zd, key)
	us := selfSignedBootstrapStatus(key)

	approved, _, err := zd.ApproveTrustUpdate(zd.ZoneName, us, r)
	if err != nil {
		t.Fatalf("ApproveTrustUpdate returned an error: %v", err)
	}
	if approved {
		t.Fatal("a KEY of algorithm RSASHA1 (5) was approved")
	}
	if us.RejectionEDE != edns0.EDESig0AlgorithmNotAccepted {
		t.Errorf("RejectionEDE = %d (%s), want EDESig0AlgorithmNotAccepted",
			us.RejectionEDE, edns0.EDECodeToString[us.RejectionEDE])
	}
}

// bootstrapCeremonyMsg is the bootstrap UPDATE for key: DEL ANY KEY, ADD KEY.
func bootstrapCeremonyMsg(zd *ZoneData, key *dns.KEY) *dns.Msg {
	del := dns.Copy(key)
	del.Header().Class = dns.ClassANY
	del.Header().Ttl = 0
	r := new(dns.Msg)
	r.SetUpdate(zd.ZoneName)
	r.Ns = []dns.RR{del, key}
	return r
}

// selfSignedBootstrapStatus is the UpdateStatus ValidateUpdate and TrustUpdate
// leave for a bootstrap UPDATE whose self-signature by key verified.
func selfSignedBootstrapStatus(key *dns.KEY) *UpdateStatus {
	return &UpdateStatus{
		Type:            "TRUSTSTORE-UPDATE",
		SignerName:      key.Hdr.Name,
		ValidationRcode: dns.RcodeSuccess,
		Validated:       true,
		SignatureType:   "self-signed",
		Signers: []Sig0UpdateSigner{{
			Name: key.Hdr.Name, KeyId: key.KeyTag(), Validated: true,
			Sig0Key: &Sig0Key{Name: key.Hdr.Name, Keyid: key.KeyTag(), Key: *key, Source: "child-key-upload"},
		}},
	}
}
