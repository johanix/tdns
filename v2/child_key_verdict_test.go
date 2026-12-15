package tdns

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/johanix/tdns/v2/cache"
	core "github.com/johanix/tdns/v2/core"
	"github.com/johanix/tdns/v2/edns0"
	"github.com/miekg/dns"
)

// #677, fix 2 gave every KEY lookup its own verdict: a KEY that is not there
// yet is worth another attempt; one that is there and wrong is not. Its "one
// DNSSEC-validated KEY is enough" is gone with -03 (TestViaNsNeedsTheKeyAt
// EverySignalingName); the kinds of verdict remain, with silence as a third
// (errChildKeySilent).

const vdOtherProviderNS = "ns.other.net."

var vdOtherProviderName = signalOwnerName(signalPrefixSig0Key, cuChild, vdOtherProviderNS)

// twoProviderParent delegates child.example. to two providers and nothing
// inside the child, with no DS.
func twoProviderParent(t *testing.T) *ZoneData {
	t.Helper()
	return newMapZone(cuParent, Primary, map[string][]dns.RR{
		cuParent: {
			mustRR(t, "example. 3600 IN SOA ns.example. h.example. 1 3600 600 604800 300"),
			mustRR(t, "example. 3600 IN NS ns.example."),
		},
		cuChild: {
			mustRR(t, "child.example. 3600 IN NS ns.provider.net."),
			mustRR(t, "child.example. 3600 IN NS "+vdOtherProviderNS),
		},
	})
}

func strictBothMechanisms() DelegationPolicy {
	return DelegationPolicy{Name: "strict", Mechanisms: []string{"at-apex", "via-ns"}, RequireDnssec: true}
}

const vdOtherKey = "child.example. 3600 IN KEY 256 3 15 AAAAlEmXPWWDCFZmJqFhOJjHtBSKuLnCJHBTLzNJnUE="

// The #677 bootstrap before the provider publishes. The unsigned child has no
// DS and the provider's signaling name holds nothing yet, which another
// attempt may change. The verdict must not be final, and the key at the
// child's apex, unsigned, is not evidence under require-dnssec.
func TestAKeyNotYetAtTheSignalNameIsWorthAnotherAttempt(t *testing.T) {
	registerZones(t, cuParentZone(t))
	w := newKeyWorld(t)
	w.servesEverywhere(insecureApex(viaNsTestKey))

	method, reason := VerifyChildKey(context.Background(), cuChild, cuParent, viaNsTestKey, nil, strictBothMechanisms())
	if method != "" {
		t.Fatalf("accepted a key that validates nowhere, by %s", method)
	}
	if reason == nil || errors.Is(reason, errChildKeyFinal) {
		t.Errorf("reason %v; the signal name holds no KEY yet, and the next attempt may find it", reason)
	}
	for _, want := range []string{"no DNSSEC-validated signaling records yet", viaNsProviderName, "does not enable unsigned"} {
		if reason == nil || !strings.Contains(reason.Error(), want) {
			t.Errorf("reason %v lacks %q", reason, want)
		}
	}
	if apex, _ := w.asked(); len(apex) != 0 {
		t.Errorf("asked the apex at %v with no method selected", apex)
	}
}

// A delegation that names nothing to ask yet is not a verdict either: the
// next attempt reads it again.
func TestNoNameserverToAskIsWorthAnotherAttempt(t *testing.T) {
	registerZones(t, oneNSParent(t))
	w := newKeyWorld(t)
	w.servesEverywhere(insecureApex(viaNsTestKey))

	_, reason := VerifyChildKey(context.Background(), cuChild, cuParent, viaNsTestKey, nil, strictBothMechanisms())
	if reason == nil || errors.Is(reason, errChildKeyFinal) {
		t.Errorf("reason %v; want a failure that is not final", reason)
	}
}

// A bogus KEY at a signaling name is final: nothing another attempt could
// see changes it.
func TestABogusSignalingKeyIsFinal(t *testing.T) {
	registerZones(t, cuParentZone(t))
	w := newKeyWorld(t)
	w.servesEverywhere(insecureApex(viaNsTestKey))
	w.signals[viaNsProviderName] = keyAnswer{key: viaNsTestKey, state: cache.ValidationStateBogus}

	_, reason := VerifyChildKey(context.Background(), cuChild, cuParent, viaNsTestKey, nil, strictBothMechanisms())
	if !errors.Is(reason, errChildKeyFinal) {
		t.Errorf("reason %v is not final; the signaling name's KEY is bogus", reason)
	}
	if reason == nil || !strings.Contains(reason.Error(), "DNSSEC-bogus") {
		t.Errorf("reason %v does not say the signal name's KEY is bogus", reason)
	}
}

// A final verdict ends the attempts at once and is recorded with the reason.
func TestRunChildKeyVerificationStopsAtAFinalVerdict(t *testing.T) {
	kdb := newTestKeyDB(t)
	keyid, _ := addVfChildKey(t, kdb, false)
	pol := DelegationPolicy{Name: "t", Mechanisms: []string{"via-ns"}, RequireDnssec: true,
		RetryMaxAttempts: 3, RetryInterval: time.Millisecond}

	calls := 0
	ok := kdb.runChildKeyVerification(context.Background(), vfCandidate(t, keyid), pol,
		func(context.Context) (string, error) {
			calls++
			return "", &childKeyFinalError{msg: "via-ns: the KEY at x is DNSSEC-bogus"}
		})
	if ok || calls != 1 {
		t.Fatalf("ok=%v calls=%d, want false and 1: a final verdict must not wait out the retries", ok, calls)
	}
	sk := lookupChildKey(t, kdb, keyid)
	if !sk.ValidationFailed || !strings.Contains(sk.ValidationError, "1 attempt via") ||
		!strings.Contains(sk.ValidationError, "DNSSEC-bogus") {
		t.Errorf("recorded failed=%v %q, want the failure with its reason", sk.ValidationFailed, sk.ValidationError)
	}
	if ede := knownUntrustedKeyEDE(sk, false); ede != edns0.EDESig0KeyValidationFailed {
		t.Errorf("a null UPDATE would be answered EDE %d, want %d", ede, edns0.EDESig0KeyValidationFailed)
	}
}

// Attempts are spaced by the interval, not backed off.
func TestRunChildKeyVerificationSpacesAttemptsEvenly(t *testing.T) {
	kdb := newTestKeyDB(t)
	keyid, _ := addVfChildKey(t, kdb, false)
	const interval = 200 * time.Millisecond
	pol := DelegationPolicy{Name: "t", Mechanisms: []string{"via-ns"}, RequireDnssec: true,
		RetryMaxAttempts: 3, RetryInterval: interval}

	var at []time.Time
	kdb.runChildKeyVerification(context.Background(), vfCandidate(t, keyid), pol,
		func(context.Context) (string, error) {
			at = append(at, time.Now())
			return "", errors.New("no KEY yet")
		})
	if len(at) != 3 {
		t.Fatalf("%d attempts, want 3", len(at))
	}
	if gap := at[2].Sub(at[1]); gap >= interval*7/4 {
		t.Errorf("the second wait took %v with an interval of %v; attempts are backed off, not spaced", gap, interval)
	}
}

func clearChildKeyCooldown(t *testing.T, child string, keyid uint16) {
	t.Helper()
	id := childKeyVerificationID(child, keyid)
	childKeyVerificationsEnded.Delete(id)
	t.Cleanup(func() { childKeyVerificationsEnded.Delete(id) })
}

func TestChildKeyCoolingDown(t *testing.T) {
	const child, keyid = "cooling.example.", 4242
	clearChildKeyCooldown(t, child, keyid)
	now := time.Now()

	if childKeyCoolingDown(child, keyid, now) {
		t.Error("a key never verified is cooling down")
	}
	noteChildKeyVerificationEnded(child, keyid, func() time.Time { return now.Add(-time.Minute) })
	if !childKeyCoolingDown(child, keyid, now) {
		t.Error("a key verified a minute ago is not cooling down")
	}
	noteChildKeyVerificationEnded(child, keyid, func() time.Time { return now.Add(-childKeyReBootstrapCooldown) })
	if childKeyCoolingDown(child, keyid, now) {
		t.Error("a key whose cooldown has passed is still cooling down")
	}
	if _, ok := childKeyVerificationsEnded.Load(childKeyVerificationID(child, keyid)); ok {
		t.Error("an expired cooldown entry was kept")
	}
}

// The cooldown, through the real update path. A re-bootstrap straight after a
// failed verification is refused, starts nothing, and says when the next one
// will be taken (#1172: it used to get KEY-VALIDATION-FAILED, which asks for
// a re-bootstrap); once the cooldown has passed it starts over.
func TestAReBootstrapWithinTheCooldownIsRefused(t *testing.T) {
	zd, key := rebootstrapParent(t, true)
	stubSig0Verify(t)

	reBootstrap := func() (*UpdateStatus, error) {
		r := ceremonyUpdateFrom(t, zd.ZoneName, key)
		us := &UpdateStatus{Type: "TRUSTSTORE-UPDATE"}
		if err := zd.ValidateUpdate(context.Background(), r, nil, us); err != nil {
			t.Fatalf("ValidateUpdate: %v", err)
		}
		return us, zd.TrustUpdate(r, us)
	}

	noteChildKeyVerificationEnded(key.Hdr.Name, key.KeyTag(), time.Now)
	us, err := reBootstrap()
	if err == nil {
		t.Fatal("a re-bootstrap within the cooldown started a verification over")
	}
	if us.RejectionEDE != edns0.EDESig0ReBootstrapTooSoon {
		t.Errorf("EDE %d, want %d (re-bootstrap too soon)", us.RejectionEDE, edns0.EDESig0ReBootstrapTooSoon)
	}
	if !strings.Contains(us.RejectionEDEText, "retry in") {
		t.Errorf("EXTRA-TEXT %q does not say when to re-bootstrap", us.RejectionEDEText)
	}

	noteChildKeyVerificationEnded(key.Hdr.Name, key.KeyTag(),
		func() time.Time { return time.Now().Add(-childKeyReBootstrapCooldown - time.Second) })
	if _, err := reBootstrap(); err != nil {
		t.Errorf("a re-bootstrap after the cooldown was refused: %v", err)
	}
}

// The verifier stamps the end of its run, so the cooldown is measured from
// the verification the child is reacting to.
func TestAVerificationStartsTheCooldown(t *testing.T) {
	kdb := newTestKeyDB(t)
	zd := cuParentZone(t)
	zd.KeyDB = kdb
	registerZones(t, zd)
	pol := compiledDefaultDelegationPolicy()
	pol.RetryMaxAttempts = 1
	zd.DelegationPolicy = &pol
	key := discoveredTestKey(t)
	clearChildKeyCooldown(t, key.Name, key.Keyid)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	done := kdb.TriggerChildKeyVerification(ctx, key.Name, zd.ZoneName, key.Keyid, key.Key.String())
	if done == nil {
		t.Fatal("no verification started")
	}
	<-done
	if !childKeyCoolingDown(key.Name, key.Keyid, time.Now()) {
		t.Error("the key is not cooling down after its verification ended")
	}
}

// ImrQueryFresh does not serve the cached answer. A cached NXDOMAIN for the
// signal name is exactly what hid a freshly published KEY from every retry.
func TestImrQueryFreshSkipsTheCachedAnswer(t *testing.T) {
	const qname = "_sig0key.child.example._signal.ns.provider.net."
	imr := newTestImr(t)
	imr.Cache.Set(qname, dns.TypeKEY, &cache.CachedRRset{
		Name:       qname,
		RRtype:     dns.TypeKEY,
		Rcode:      uint8(dns.RcodeNameError),
		Context:    cache.ContextNXDOMAIN,
		State:      cache.ValidationStateSecure,
		Expiration: time.Now().Add(time.Hour),
		Transport:  core.TransportDo53,
	})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// The plain query serves the cached NXDOMAIN.
	if resp, err := imr.ImrQuery(ctx, qname, dns.TypeKEY, dns.ClassINET); err != nil || resp.Error {
		t.Fatalf("fixture: the cached NXDOMAIN was not served (err=%v resp=%+v)", err, resp)
	}
	// The fresh one goes to the network. This cache knows no servers, so it
	// can only fail; serving the cached entry would be a success.
	resp, err := imr.ImrQueryFresh(ctx, qname, dns.TypeKEY, dns.ClassINET)
	if err == nil && (resp == nil || !resp.Error) {
		t.Errorf("ImrQueryFresh served the cached NXDOMAIN (resp=%+v)", resp)
	}
}

// A verification that succeeds after the policy turned manual (a reload while
// it ran) does not promote the key: it stays known and untrusted, with no
// failure recorded, for the operator to trust.
func TestAVerificationDoesNotPromoteOnceThePolicyIsManual(t *testing.T) {
	kdb := newTestKeyDB(t)
	zd := cuParentZone(t)
	zd.KeyDB = kdb
	registerZones(t, zd)
	keyid, _ := addVfChildKey(t, kdb, false)
	started := DelegationPolicy{Name: "auto", Mechanisms: []string{"at-apex"}, RetryMaxAttempts: 1, RetryInterval: time.Millisecond}
	zd.DelegationPolicy = &DelegationPolicy{Name: "now-manual", Mechanisms: []string{"at-apex"}, Manual: true}

	ok := kdb.runChildKeyVerification(context.Background(), vfCandidate(t, keyid), started,
		func(context.Context) (string, error) { return sig0MethodAtApex, nil })
	if ok {
		t.Error("the key was promoted under a manual policy")
	}
	if sk := lookupChildKey(t, kdb, keyid); sk.Trusted || sk.ValidationFailed {
		t.Errorf("key after the verification: trusted=%v failed=%v, want known, untrusted, no failure", sk.Trusted, sk.ValidationFailed)
	}
}

// A KEY validated insecure while the parent holds a DS may be the resolver's
// verdict from before the DS was published, and the resolver looks at an
// insecure zone again only after cache.ZoneStateRecheck. When the attempts
// run out on that before then, one more is made after it: the default
// attempts end in about 20 s, the default recheck is 30 s.
func TestAnInsecureKeyWithADSIsAskedAgainAfterTheResolversRecheck(t *testing.T) {
	const recheck = 50 * time.Millisecond
	cache.SetZoneStateRecheck(recheck)
	t.Cleanup(func() { cache.SetZoneStateRecheck(0) })
	insecure := func() error {
		issues := &childKeyIssues{}
		issues.insecureWithDSf("the KEY from ns.provider.net. at 198.51.100.7:53 is insecure, although example. holds a DS for child.example.")
		return issues.err()
	}
	for _, tc := range []struct {
		name                    string
		then                    func() (string, error)
		wantTrusted, wantFailed bool
	}{
		{"secure once the resolver rechecked", func() (string, error) { return sig0MethodAtApex, nil }, true, false},
		{"still insecure: recorded, no further attempt", func() (string, error) { return "", insecure() }, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			kdb := newTestKeyDB(t)
			zd := cuParentZone(t)
			zd.KeyDB = kdb
			registerZones(t, zd)
			keyid, _ := addVfChildKey(t, kdb, false)
			pol := DelegationPolicy{Name: "auto", Mechanisms: []string{"at-apex"}, RetryMaxAttempts: 1, RetryInterval: time.Millisecond}
			zd.DelegationPolicy = &pol

			calls := 0
			start := time.Now()
			kdb.runChildKeyVerification(context.Background(), vfCandidate(t, keyid), pol,
				func(context.Context) (string, error) {
					calls++
					if calls == 1 {
						return "", insecure()
					}
					return tc.then()
				})
			if calls != 2 {
				t.Fatalf("%d attempts, want 2: the one the policy allows and one after the recheck", calls)
			}
			if took := time.Since(start); took < recheck {
				t.Errorf("the second attempt came %s after the first, before the resolver's recheck (%s)", took, recheck)
			}
			if sk := lookupChildKey(t, kdb, keyid); sk.Trusted != tc.wantTrusted || sk.ValidationFailed != tc.wantFailed {
				t.Errorf("key after the verification: trusted=%v failed=%v, want trusted=%v failed=%v",
					sk.Trusted, sk.ValidationFailed, tc.wantTrusted, tc.wantFailed)
			}
		})
	}
}

// A verification that fails after a reload changed the methods the policy
// enables records no failure: the failure is not the verdict of the policy in
// force, and a failed key is never verified again. The key stays known for
// the next verification. Under the same methods, a failure is recorded.
func TestAFailureUnderAPolicyThatChangedIsNotRecorded(t *testing.T) {
	started := DelegationPolicy{Name: "with-unsigned", Mechanisms: []string{"at-apex", "via-ns", "unsigned"},
		RetryMaxAttempts: 1, RetryInterval: time.Millisecond}
	for _, tc := range []struct {
		name       string
		now        DelegationPolicy
		wantFailed bool
	}{
		{"unsigned taken out", DelegationPolicy{Name: "without-unsigned", Mechanisms: []string{"at-apex", "via-ns"}, RequireDnssec: true}, false},
		{"now manual", DelegationPolicy{Name: "manual", Mechanisms: []string{"at-apex", "via-ns", "unsigned"}, Manual: true}, false},
		{"renamed, the same methods", DelegationPolicy{Name: "renamed", Mechanisms: []string{"unsigned", "via-ns", "at-apex"}}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			kdb := newTestKeyDB(t)
			zd := cuParentZone(t)
			zd.KeyDB = kdb
			registerZones(t, zd)
			keyid, _ := addVfChildKey(t, kdb, false)
			now := tc.now
			zd.DelegationPolicy = &now

			kdb.runChildKeyVerification(context.Background(), vfCandidate(t, keyid), started,
				func(context.Context) (string, error) {
					return "", errors.New("round 1 of 3: the KEY RRsets differ")
				})
			if sk := lookupChildKey(t, kdb, keyid); sk.Trusted || sk.ValidationFailed != tc.wantFailed {
				t.Errorf("key after the verification: trusted=%v failed=%v, want untrusted, failed=%v", sk.Trusted, sk.ValidationFailed, tc.wantFailed)
			}
		})
	}
}

// A verification that succeeds by a method the policy no longer enables (a
// reload took it out while the verification ran) does not promote the key: it
// stays known, with no failure recorded, and the next verification goes by
// the policy as it is.
func TestAVerificationDoesNotPromoteByAMethodThePolicyNoLongerEnables(t *testing.T) {
	kdb := newTestKeyDB(t)
	zd := cuParentZone(t)
	zd.KeyDB = kdb
	registerZones(t, zd)
	keyid, _ := addVfChildKey(t, kdb, false)
	started := DelegationPolicy{Name: "with-unsigned", Mechanisms: []string{"at-apex", "via-ns", "unsigned"},
		RetryMaxAttempts: 1, RetryInterval: time.Millisecond}
	zd.DelegationPolicy = &DelegationPolicy{Name: "without-unsigned", Mechanisms: []string{"at-apex", "via-ns"}, RequireDnssec: true}

	ok := kdb.runChildKeyVerification(context.Background(), vfCandidate(t, keyid), started,
		func(context.Context) (string, error) { return sig0MethodUnsigned, nil })
	if ok {
		t.Error("the key was promoted by a method the policy no longer enables")
	}
	if sk := lookupChildKey(t, kdb, keyid); sk.Trusted || sk.ValidationFailed {
		t.Errorf("key after the verification: trusted=%v failed=%v, want known, untrusted, no failure", sk.Trusted, sk.ValidationFailed)
	}
}
