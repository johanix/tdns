/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */
package tdns

import (
	"context"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/johanix/tdns/v2/cache"
	edns0 "github.com/johanix/tdns/v2/edns0"
	"github.com/miekg/dns"
)

// The validation methods of draft-ietf-dnsop-delegation-mgmt-via-ddns-03
// §"Bootstrapping the Child's Key" (at-apex, unsigned, and the selection
// between them and via-ns; via-ns itself is in child_key_via_ns_test.go), and
// the bounds on bootstrap work of §"Denial of Service".

// numberedKey is a well-formed KEY for owner, different for every i.
func numberedKey(t *testing.T, owner string, i int) *dns.KEY {
	t.Helper()
	raw := make([]byte, 32)
	raw[0], raw[1], raw[31] = byte(i), byte(i>>8), 0x5a
	return mustRR(t, fmt.Sprintf("%s 3600 IN KEY 256 3 15 %s", owner, base64.StdEncoding.EncodeToString(raw))).(*dns.KEY)
}

func unsignedPolicy() DelegationPolicy {
	return DelegationPolicy{Name: "unsigned", Mechanisms: []string{"at-apex", "via-ns", "unsigned"},
		UnsignedRounds: 3, UnsignedInterval: time.Millisecond}
}

// wantKind checks the kind of a refusal: errChildKeyFinal, errChildKeySilent,
// or nil for not yet.
func wantKind(t *testing.T, reason, want error) {
	t.Helper()
	if reason == nil {
		t.Fatal("no reason given for a refusal")
	}
	final, silent := errors.Is(reason, errChildKeyFinal), errors.Is(reason, errChildKeySilent)
	switch {
	case want == errChildKeyFinal && !final,
		want == errChildKeySilent && (!silent || final),
		want == nil && (final || silent):
		t.Errorf("reason %v: final=%v silent=%v, want %v", reason, final, silent, want)
	}
}

func sortedApex(apex []string) string {
	out := append([]string(nil), apex...)
	sort.Strings(out)
	return strings.Join(out, " ")
}

// at-apex asks every address of every nameserver in the parent's delegation,
// and accepts when every answer is DNSSEC-secure, signed by the child, the
// same, and holds the offered key. A DS selects it; no signaling name is
// asked.
func TestAtApexAcceptsAKeyEveryAddressServesSecurely(t *testing.T) {
	registerZones(t, dsParent(t))
	w := newKeyWorld(t)
	w.servesEverywhere(secureApex(viaNsTestKey))

	method, reason := VerifyChildKey(context.Background(), cuChild, cuParent, viaNsTestKey, nil, strictBothMechanisms())
	if method != sig0MethodAtApex || reason != nil {
		t.Fatalf("method %q reason %v, want at-apex and accepted", method, reason)
	}
	apex, signals := w.asked()
	if got, want := sortedApex(apex), sortedApex([]string{wInChildV4, wInChildV6, wProviderIP}); got != want {
		t.Errorf("asked %s at the apex, want every address of every nameserver: %s", got, want)
	}
	if len(signals) != 0 {
		t.Errorf("asked signaling names %v for a child with a DS", signals)
	}
}

// "A secure KEY RRset from a single nameserver is not sufficient": what one
// address can do to the verdict.
func TestAtApexVerdicts(t *testing.T) {
	for _, tc := range []struct {
		name    string
		breakIt func(w *keyWorld)
		want    error
		says    string
	}{
		{"one address does not answer", func(w *keyWorld) {
			w.apex[wInChildV6] = apexAnswer{silent: true}
		}, errChildKeySilent, "did not answer"},
		{"a nameserver has no address", func(w *keyWorld) {
			delete(w.addrs, "ns.provider.net.")
		}, errChildKeySilent, "no address to ask"},
		{"one address serves no KEY", func(w *keyWorld) {
			w.apex[wProviderIP] = secureApex()
		}, nil, "serves no KEY"},
		{"one address serves another KEY RRset", func(w *keyWorld) {
			w.apex[wProviderIP] = secureApex(viaNsTestKey, vdOtherKey)
		}, nil, "differ"},
		{"every address serves another key", func(w *keyWorld) {
			w.servesEverywhere(secureApex(vdOtherKey))
		}, nil, "does not contain the offered key"},
		{"validation is indeterminate at one address", func(w *keyWorld) {
			w.apex[wProviderIP] = apexAnswer{keys: []string{viaNsTestKey}, state: cache.ValidationStateIndeterminate}
		}, nil, "could not be validated"},
		{"one address serves it bogus", func(w *keyWorld) {
			w.apex[wProviderIP] = apexAnswer{keys: []string{viaNsTestKey}, state: cache.ValidationStateBogus}
		}, errChildKeyFinal, "DNSSEC-bogus"},
		{"one address serves it insecure", func(w *keyWorld) {
			w.apex[wProviderIP] = insecureApex(viaNsTestKey)
		}, errChildKeyFinal, "insecure, although"},
		{"one address serves it signed by another zone", func(w *keyWorld) {
			w.apex[wProviderIP] = apexAnswer{keys: []string{viaNsTestKey}, state: cache.ValidationStateSecure, signer: "provider.net."}
		}, errChildKeyFinal, "not signed by"},
		{"silence beside a bogus answer: the bogus answer decides", func(w *keyWorld) {
			w.apex[wInChildV6] = apexAnswer{silent: true}
			w.apex[wProviderIP] = apexAnswer{keys: []string{viaNsTestKey}, state: cache.ValidationStateBogus}
		}, errChildKeyFinal, "did not answer"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			registerZones(t, dsParent(t))
			w := newKeyWorld(t)
			w.servesEverywhere(secureApex(viaNsTestKey))
			tc.breakIt(w)

			method, reason := VerifyChildKey(context.Background(), cuChild, cuParent, viaNsTestKey, nil, strictBothMechanisms())
			if method != "" {
				t.Fatalf("accepted by %s", method)
			}
			wantKind(t, reason, tc.want)
			if !strings.Contains(reason.Error(), tc.says) {
				t.Errorf("reason %q does not say %q", reason, tc.says)
			}
		})
	}
}

// The selection for a child without a DS: via-ns when a signaling name holds
// a validated KEY; unsigned only when every signaling name gives a secure
// denial or an insecure answer ("any other outcome, including a lookup
// failure, rules the method out").
func TestTheMethodForAChildWithoutADS(t *testing.T) {
	for _, tc := range []struct {
		name       string
		signal     keyAnswer
		wantMethod string
		want       error
		says       string
	}{
		{name: "a secure denial at every signaling name", signal: keyAnswer{state: cache.ValidationStateSecure},
			wantMethod: sig0MethodUnsigned},
		{name: "an insecure denial", signal: keyAnswer{state: cache.ValidationStateInsecure},
			wantMethod: sig0MethodUnsigned},
		{name: "an insecure KEY", signal: keyAnswer{key: viaNsTestKey, state: cache.ValidationStateInsecure},
			wantMethod: sig0MethodUnsigned},
		{name: "a validated KEY selects via-ns", signal: keyAnswer{key: viaNsTestKey, state: cache.ValidationStateSecure},
			wantMethod: sig0MethodViaNs},
		{name: "a signaling lookup fails", signal: keyAnswer{err: errors.New("SERVFAIL")},
			want: errChildKeySilent, says: "SERVFAIL"},
		{name: "a denial that did not validate", signal: keyAnswer{},
			want: nil, says: "denial is not DNSSEC-validated"},
		{name: "a bogus denial", signal: keyAnswer{state: cache.ValidationStateBogus},
			want: nil, says: "denial is not DNSSEC-validated"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			registerZones(t, cuParentZone(t))
			w := newKeyWorld(t)
			w.servesEverywhere(insecureApex(viaNsTestKey))
			w.signals[viaNsProviderName] = tc.signal

			method, reason := VerifyChildKey(context.Background(), cuChild, cuParent, viaNsTestKey, nil, unsignedPolicy())
			if tc.wantMethod != "" {
				if method != tc.wantMethod || reason != nil {
					t.Errorf("method %q reason %v, want %s", method, reason, tc.wantMethod)
				}
				return
			}
			if method != "" {
				t.Fatalf("accepted by %s", method)
			}
			wantKind(t, reason, tc.want)
			if !strings.Contains(reason.Error(), tc.says) {
				t.Errorf("reason %q does not say %q", reason, tc.says)
			}
			if apex, _ := w.asked(); len(apex) != 0 {
				t.Errorf("asked the apex at %v when no method could be selected", apex)
			}
		})
	}
}

// Signaling records select via-ns; a policy that does not enable it does not
// get unsigned instead. Final: no further attempt changes the selection.
func TestSignalingRecordsRuleOutUnsigned(t *testing.T) {
	registerZones(t, cuParentZone(t))
	w := newKeyWorld(t)
	w.servesEverywhere(insecureApex(viaNsTestKey))
	w.signals[viaNsProviderName] = keyAnswer{key: viaNsTestKey, state: cache.ValidationStateSecure}
	pol := unsignedPolicy()
	pol.Mechanisms = []string{"at-apex", "unsigned"}

	method, reason := VerifyChildKey(context.Background(), cuChild, cuParent, viaNsTestKey, nil, pol)
	if method != "" {
		t.Fatalf("accepted by %s", method)
	}
	wantKind(t, reason, errChildKeyFinal)
	if !strings.Contains(reason.Error(), "via-ns") {
		t.Errorf("reason %q does not name the method signaling records select", reason)
	}
}

// unsigned asks every address of every nameserver, over TCP, in every round.
func TestUnsignedAsksEveryAddressInEveryRound(t *testing.T) {
	registerZones(t, cuParentZone(t))
	w := newKeyWorld(t)
	w.servesEverywhere(insecureApex(viaNsTestKey))

	method, reason := VerifyChildKey(context.Background(), cuChild, cuParent, viaNsTestKey, nil, unsignedPolicy())
	if method != sig0MethodUnsigned || reason != nil {
		t.Fatalf("method %q reason %v, want unsigned and accepted", method, reason)
	}
	for _, ip := range []string{wInChildV4, wInChildV6, wProviderIP} {
		if w.apexCalls[ip] != 3 {
			t.Errorf("%s asked %d times, want once in each of 3 rounds", ip, w.apexCalls[ip])
		}
	}
}

// "consistent over time and space": what one round can do to the verdict.
func TestUnsignedVerdicts(t *testing.T) {
	for _, tc := range []struct {
		name   string
		apexAt func(ip string, n int) apexAnswer
		want   error
		says   string
	}{
		{"the KEY RRset changes after the first round", func(ip string, n int) apexAnswer {
			if n == 1 {
				return insecureApex(viaNsTestKey)
			}
			return insecureApex(viaNsTestKey, vdOtherKey)
		}, nil, "changed since the first round"},
		{"a nameserver serves another RRset in the second round", func(ip string, n int) apexAnswer {
			if ip == wProviderIP && n == 2 {
				return insecureApex(vdOtherKey)
			}
			return insecureApex(viaNsTestKey)
		}, nil, "round 2 of 3"},
		{"a nameserver is silent in the last round", func(ip string, n int) apexAnswer {
			if ip == wProviderIP && n == 3 {
				return apexAnswer{silent: true}
			}
			return insecureApex(viaNsTestKey)
		}, errChildKeySilent, "round 3 of 3"},
		{"no nameserver serves the offered key", func(ip string, n int) apexAnswer {
			return insecureApex(vdOtherKey)
		}, nil, "does not contain the offered key"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			registerZones(t, cuParentZone(t))
			w := newKeyWorld(t)
			w.servesEverywhere(insecureApex(viaNsTestKey))
			w.apexAt = tc.apexAt

			method, reason := VerifyChildKey(context.Background(), cuChild, cuParent, viaNsTestKey, nil, unsignedPolicy())
			if method != "" {
				t.Fatalf("accepted by %s", method)
			}
			wantKind(t, reason, tc.want)
			if !strings.Contains(reason.Error(), tc.says) {
				t.Errorf("reason %q does not say %q", reason, tc.says)
			}
		})
	}
}

// A key the unsigned method validates never supersedes one trusted another
// way: refused, final, before any round is spent on it. A key the unsigned
// method trusted is no obstacle.
func TestUnsignedIsNotTriedBesideAKeyTrustedAnotherWay(t *testing.T) {
	registerZones(t, cuParentZone(t))
	kdb := newTestKeyDB(t)
	w := newKeyWorld(t)
	w.servesEverywhere(insecureApex(viaNsTestKey))
	old := numberedKey(t, cuChild, 7)
	addChildKey(t, kdb, cuChild, int(old.KeyTag()), old.String(), true, true) // method rollover
	offered := mustRR(t, viaNsTestKey).(*dns.KEY)

	method, reason := kdb.childKeyRequest(cuChild, cuParent, offered.KeyTag(), viaNsTestKey, unsignedPolicy(), nil).verify(context.Background())
	if method != "" || !errors.Is(reason, errUnsignedSupersedes) || !errors.Is(reason, errChildKeyFinal) {
		t.Fatalf("method %q reason %v, want a final refusal: the child holds a key trusted another way", method, reason)
	}
	if apex, _ := w.asked(); len(apex) != 0 {
		t.Errorf("spent rounds (asked %v) on a key that may not be promoted", apex)
	}

	if _, err := kdb.Exec(`UPDATE Sig0TrustStore SET method=? WHERE zonename=?`, sig0MethodUnsigned, cuChild); err != nil {
		t.Fatal(err)
	}
	method, reason = kdb.childKeyRequest(cuChild, cuParent, offered.KeyTag(), viaNsTestKey, unsignedPolicy(), nil).verify(context.Background())
	if method != sig0MethodUnsigned || reason != nil {
		t.Errorf("method %q reason %v beside a key the unsigned method trusted, want unsigned", method, reason)
	}
}

// A nameserver that does not answer is never held against the key: the
// attempts run out, nothing is recorded, the key stays known (and the sweep
// tries again).
func TestSilenceNeverRecordsAFailure(t *testing.T) {
	kdb := newTestKeyDB(t)
	keyid, _ := addVfChildKey(t, kdb, false)
	pol := DelegationPolicy{Name: "t", Mechanisms: []string{"at-apex"}, RetryMaxAttempts: 3, RetryInterval: time.Millisecond}

	calls := 0
	ok := kdb.runChildKeyVerification(context.Background(), vfChild, keyid, pol,
		func(context.Context) (string, error) {
			calls++
			return "", fmt.Errorf("at-apex: %w", &childKeySilentError{msg: "ns1 at 192.0.2.1:53 did not answer"})
		})
	if ok || calls != 3 {
		t.Fatalf("ok=%v calls=%d, want false and 3", ok, calls)
	}
	sk := lookupChildKey(t, kdb, keyid)
	if sk == nil || sk.Trusted || sk.ValidationFailed {
		t.Fatalf("after silence: %+v, want the key known, neither trusted nor failed", sk)
	}
	if ede := knownUntrustedKeyEDE(sk, false); ede != edns0.EDESig0KeyKnownButNotTrusted {
		t.Errorf("a null UPDATE would be answered EDE %d, want %d (known, not yet trusted)", ede, edns0.EDESig0KeyKnownButNotTrusted)
	}
}

// The unsigned method validated the key, and the child holds one trusted
// another way: the promotion is refused, and that is a final verdict,
// recorded.
func TestAnUnsignedPromotionBesideAStrongerKeyIsRecorded(t *testing.T) {
	kdb := newTestKeyDB(t)
	keyid, _ := addVfChildKey(t, kdb, false)
	other := numberedKey(t, vfChild, 9)
	addChildKey(t, kdb, vfChild, int(other.KeyTag()), other.String(), true, true)
	pol := DelegationPolicy{Name: "t", Mechanisms: []string{"unsigned"}, RetryMaxAttempts: 3, RetryInterval: time.Millisecond}

	calls := 0
	ok := kdb.runChildKeyVerification(context.Background(), vfChild, keyid, pol,
		func(context.Context) (string, error) { calls++; return sig0MethodUnsigned, nil })
	if ok || calls != 1 {
		t.Fatalf("ok=%v calls=%d, want false and 1", ok, calls)
	}
	sk := lookupChildKey(t, kdb, keyid)
	if sk.Trusted || !sk.ValidationFailed || !strings.Contains(sk.ValidationError, "may not supersede") {
		t.Errorf("after the refused promotion: trusted=%v failed=%v %q", sk.Trusted, sk.ValidationFailed, sk.ValidationError)
	}
}

// A key validated after it was evicted or deleted is not promoted, and the
// verification does not report success.
func TestAValidatedKeyNoLongerHeldIsNotPromoted(t *testing.T) {
	kdb := newTestKeyDB(t)
	pol := DelegationPolicy{Name: "t", Mechanisms: []string{"at-apex"}, RetryMaxAttempts: 1, RetryInterval: time.Millisecond}
	if kdb.runChildKeyVerification(context.Background(), vfChild, 4711, pol,
		func(context.Context) (string, error) { return sig0MethodAtApex, nil }) {
		t.Error("a key that is not held was reported promoted")
	}
	if sk, _ := kdb.FindSig0TrustedKey(vfChild, 4711); sk != nil {
		t.Errorf("a row appeared for a key that was not held: %+v", sk)
	}
}

// "manual: true" is the operator deciding: no automatic verification starts,
// and none under a policy without mechanisms.
func TestAManualPolicyStartsNoVerification(t *testing.T) {
	kdb := newTestKeyDB(t)
	zd := cuParentZone(t)
	zd.KeyDB = kdb
	registerZones(t, zd)
	key := discoveredTestKey(t)

	for _, pol := range []DelegationPolicy{
		{Name: "manual", Mechanisms: []string{"at-apex", "via-ns"}, Manual: true, RetryMaxAttempts: 1},
		{Name: "none", Mechanisms: []string{}, RetryMaxAttempts: 1},
	} {
		zd.DelegationPolicy = &pol
		if done := kdb.TriggerChildKeyVerification(context.Background(), key.Name, zd.ZoneName, key.Keyid, key.Key.String()); done != nil {
			<-done
			t.Errorf("policy %s started an automatic verification", pol.Name)
		}
	}
}

// sweepParent is example. under pol, with a database, for the child key
// sweep.
func sweepParent(t *testing.T, pol DelegationPolicy) (*ZoneData, *KeyDB) {
	t.Helper()
	kdb := newTestKeyDB(t)
	zd := cuParentZone(t)
	zd.KeyDB = kdb
	zd.DelegationPolicy = &pol
	registerZones(t, zd)
	return zd, kdb
}

// sweepKey stores a known key for child, first seen at since (zero: not
// recorded, as in a database from before the column).
func sweepKey(t *testing.T, kdb *KeyDB, child string, i int, since time.Time) *dns.KEY {
	t.Helper()
	key := numberedKey(t, child, i)
	addKnownChildKey(t, kdb, child, int(key.KeyTag()), key.String(), false)
	var unix int64
	if !since.IsZero() {
		unix = since.Unix()
	}
	if _, err := kdb.Exec(`UPDATE Sig0TrustStore SET known_since=? WHERE zonename=? AND keyid=?`, unix, child, key.KeyTag()); err != nil {
		t.Fatal(err)
	}
	clearChildKeyCooldown(t, child, key.KeyTag())
	return key
}

// recordingTrigger stands in for TriggerChildKeyVerification and records the
// children it was asked to verify.
type recordingTrigger struct {
	mu      sync.Mutex
	started []string
}

func (r *recordingTrigger) trigger(ctx context.Context, child, parent string, keyid uint16, keyRR string) <-chan struct{} {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.started = append(r.started, child)
	done := make(chan struct{})
	close(done)
	return done
}

// The sweep resumes the verification of known keys (after a restart, or a
// verification that ended in silence), leaves failed, verifying and cooling
// keys alone, and evicts keys held longer than the policy allows, failed or
// not.
func TestTheChildKeySweep(t *testing.T) {
	pol := compiledDefaultDelegationPolicy()
	pol.KnownKeysLifetime = time.Hour
	_, kdb := sweepParent(t, pol)
	now := time.Now()

	sweepKey(t, kdb, "fresh.example.", 1, now.Add(-10*time.Minute))
	sweepKey(t, kdb, "unstamped.example.", 2, time.Time{})
	sweepKey(t, kdb, "old.example.", 3, now.Add(-2*time.Hour))
	oldFailed := sweepKey(t, kdb, "oldfailed.example.", 4, now.Add(-2*time.Hour))
	failed := sweepKey(t, kdb, "failed.example.", 5, now.Add(-10*time.Minute))
	cooling := sweepKey(t, kdb, "cooling.example.", 6, now.Add(-10*time.Minute))
	running := sweepKey(t, kdb, "running.example.", 7, now.Add(-10*time.Minute))
	trusted := numberedKey(t, "trusted.example.", 8)
	addChildKey(t, kdb, "trusted.example.", int(trusted.KeyTag()), trusted.String(), true, true)

	for _, k := range []*dns.KEY{oldFailed, failed} {
		if _, err := kdb.Sig0TrustMgmt(nil, TruststorePost{Command: "child-sig0-mgmt", SubCommand: "validation-failed",
			Keyname: k.Hdr.Name, Keyid: int(k.KeyTag()), ValidationError: "gave up"}); err != nil {
			t.Fatal(err)
		}
	}
	noteChildKeyVerificationEnded(cooling.Hdr.Name, cooling.KeyTag(), func() time.Time { return now.Add(-time.Minute) })
	id := childKeyVerificationID(running.Hdr.Name, running.KeyTag())
	childKeyVerifications.Store(id, struct{}{})
	t.Cleanup(func() { childKeyVerifications.Delete(id) })

	rt := &recordingTrigger{}
	res, err := kdb.sweepChildKeysOnce(context.Background(), now, rt.trigger)
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(rt.started)
	if got := strings.Join(rt.started, " "); got != "fresh.example. unstamped.example." {
		t.Errorf("verifications started for %q, want the fresh and the unstamped key", got)
	}
	if res.started != 2 || res.evicted != 2 || res.stamped != 1 {
		t.Errorf("sweep %+v, want 2 started, 2 evicted, 1 stamped", res)
	}
	held := map[string]bool{}
	known, err := kdb.knownChildKeys()
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range known {
		held[k.name] = true
		if k.name == "unstamped.example." && k.knownSince.IsZero() {
			t.Error("the unstamped key's lifetime was not started")
		}
	}
	if held["old.example."] || held["oldfailed.example."] {
		t.Error("a known key past its lifetime was kept")
	}
	if !held["failed.example."] || !held["cooling.example."] || !held["running.example."] {
		t.Errorf("a known key within its lifetime was evicted: %v", held)
	}
	if _, ok := trustStoreEntry(t, kdb, "trusted.example.", trusted.KeyTag()); !ok {
		t.Error("the sweep evicted a trusted key")
	}
}

// Under a manual policy the sweep starts nothing -- the operator decides --
// and still evicts what has outlived its lifetime.
func TestTheChildKeySweepLeavesAManualPolicysKeysToTheOperator(t *testing.T) {
	pol := compiledDefaultDelegationPolicy()
	pol.Manual = true
	pol.KnownKeysLifetime = time.Hour
	_, kdb := sweepParent(t, pol)
	now := time.Now()
	sweepKey(t, kdb, "fresh.example.", 1, now.Add(-10*time.Minute))
	sweepKey(t, kdb, "old.example.", 2, now.Add(-2*time.Hour))

	rt := &recordingTrigger{}
	res, err := kdb.sweepChildKeysOnce(context.Background(), now, rt.trigger)
	if err != nil {
		t.Fatal(err)
	}
	if len(rt.started) != 0 || res.evicted != 1 {
		t.Errorf("started %v, sweep %+v; want nothing started and one eviction", rt.started, res)
	}
}

// One sweep starts at most childKeySweepBatch verifications; the rest wait for
// the next.
func TestTheChildKeySweepStartsABatchAtATime(t *testing.T) {
	_, kdb := sweepParent(t, compiledDefaultDelegationPolicy())
	now := time.Now()
	for i := 0; i < childKeySweepBatch+5; i++ {
		sweepKey(t, kdb, fmt.Sprintf("c%d.example.", i), i+1, now.Add(-time.Minute))
	}
	rt := &recordingTrigger{}
	res, err := kdb.sweepChildKeysOnce(context.Background(), now, rt.trigger)
	if err != nil {
		t.Fatal(err)
	}
	if res.started != childKeySweepBatch || res.deferred != 5 {
		t.Errorf("sweep %+v, want %d started and 5 deferred", res, childKeySweepBatch)
	}
}

func TestTheChildKeySweeperStopsWithItsContext(t *testing.T) {
	kdb := newTestKeyDB(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- kdb.ChildKeySweeper(ctx) }()
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("ChildKeySweeper did not return after its context was cancelled")
	}
}

// Known keys are bounded per parent zone, and the oldest makes room for a new
// one: "evicting old ones rather than refusing new ones, so that a child's own
// bootstrap cannot be blocked" (§"Denial of Service"). Trusted keys, and the
// known keys of other zones' children, are not counted and not evicted.
func TestKnownKeysAreBoundedPerParentZone(t *testing.T) {
	registerZones(t, cuParentZone(t), newMapZone("other.test.", Primary, map[string][]dns.RR{
		"other.test.": {mustRR(t, "other.test. 3600 IN SOA ns.other.test. h.other.test. 1 3600 600 604800 300")},
	}))
	kdb := newTestKeyDB(t)
	add := func(child, parent string, i int) *dns.KEY {
		t.Helper()
		key := numberedKey(t, child, i)
		if _, err := kdb.Sig0TrustMgmt(nil, TruststorePost{
			Command: "child-sig0-mgmt", SubCommand: "add", Src: "child-update",
			Keyname: child, Keyid: int(key.KeyTag()), KeyRR: key.String(), Validated: true,
			KnownKeysMax: 3, ParentZone: parent,
		}); err != nil {
			t.Fatalf("add %s: %v", child, err)
		}
		return key
	}
	trusted := numberedKey(t, "t.example.", 100)
	addChildKey(t, kdb, "t.example.", int(trusted.KeyTag()), trusted.String(), true, true)
	elsewhere := add("o.other.test.", "other.test.", 101)

	k1 := add("k1.example.", cuParent, 1)
	k2 := add("k2.example.", cuParent, 2)
	k3 := add("k3.example.", cuParent, 3)
	for _, k := range []*dns.KEY{k1, k2, k3} {
		if _, ok := trustStoreEntry(t, kdb, k.Hdr.Name, k.KeyTag()); !ok {
			t.Fatalf("%s evicted before the bound was reached", k.Hdr.Name)
		}
	}
	k4 := add("k4.example.", cuParent, 4)
	if _, ok := trustStoreEntry(t, kdb, k1.Hdr.Name, k1.KeyTag()); ok {
		t.Error("the oldest known key was kept past the bound")
	}
	for _, k := range []*dns.KEY{k2, k3, k4, trusted, elsewhere} {
		if _, ok := trustStoreEntry(t, kdb, k.Hdr.Name, k.KeyTag()); !ok {
			t.Errorf("%s was evicted", k.Hdr.Name)
		}
	}
	// A re-upload of a key already held replaces its own row, and makes no
	// room it does not need.
	add("k3.example.", cuParent, 3)
	for _, k := range []*dns.KEY{k2, k3, k4} {
		if _, ok := trustStoreEntry(t, kdb, k.Hdr.Name, k.KeyTag()); !ok {
			t.Errorf("re-uploading k3 evicted %s", k.Hdr.Name)
		}
	}
}

// The bound applies to what bootstrap UPDATEs store, through the ZoneUpdater,
// with the receiving zone's policy.
func TestTheZoneUpdaterBoundsKnownKeys(t *testing.T) {
	pol := compiledDefaultDelegationPolicy()
	pol.KnownKeysMax = 2
	pol.Manual = true // nothing verifies the keys meanwhile
	zd, kdb := sweepParent(t, pol)
	var keys []*dns.KEY
	for i, child := range []string{"k1.example.", "k2.example.", "k3.example."} {
		key := numberedKey(t, child, i+1)
		keys = append(keys, key)
		res := runTruststoreUpdate(t, kdb, UpdateRequest{Cmd: "TRUSTSTORE-UPDATE", ZoneName: zd.ZoneName,
			Actions: []dns.RR{key}, Validated: true})
		if !res.Applied {
			t.Fatalf("bootstrap of %s not applied: %v", child, res.Err)
		}
	}
	if _, ok := trustStoreEntry(t, kdb, keys[0].Hdr.Name, keys[0].KeyTag()); ok {
		t.Error("the oldest known key was kept past the policy's bound of 2")
	}
	for _, k := range keys[1:] {
		if _, ok := trustStoreEntry(t, kdb, k.Hdr.Name, k.KeyTag()); !ok {
			t.Errorf("%s was evicted", k.Hdr.Name)
		}
	}
}

// ceremonyActions is "DEL <child> ANY KEY" + "ADD <child> KEY".
func ceremonyActions(key *dns.KEY) []dns.RR {
	del := dns.Copy(key)
	del.Header().Class, del.Header().Ttl = dns.ClassANY, 0
	return []dns.RR{del, dns.Copy(key)}
}

func replacesOthers(t *testing.T, kdb *KeyDB, key *dns.KEY) bool {
	t.Helper()
	var v bool
	if err := kdb.QueryRow(`SELECT replaces_others FROM Sig0TrustStore WHERE zonename=? AND keyid=?`,
		key.Hdr.Name, key.KeyTag()).Scan(&v); err != nil {
		t.Fatalf("replaces_others of %d: %v", key.KeyTag(), err)
	}
	return v
}

// The bootstrap UPDATE through the ZoneUpdater: the new key is stored known,
// its DEL ANY KEY kept on its row, and the child's trusted key stays until
// the new one is promoted.
func TestABootstrapCeremonyDeletesNothingUntilPromotion(t *testing.T) {
	pol := compiledDefaultDelegationPolicy()
	pol.Manual = true
	zd, kdb := sweepParent(t, pol)
	old, nu := numberedKey(t, cuChild, 1), numberedKey(t, cuChild, 2)
	addChildKey(t, kdb, cuChild, int(old.KeyTag()), old.String(), true, true)

	res := runTruststoreUpdate(t, kdb, UpdateRequest{Cmd: "TRUSTSTORE-UPDATE", ZoneName: zd.ZoneName,
		Actions: ceremonyActions(nu), Validated: true})
	if !res.Applied {
		t.Fatalf("bootstrap UPDATE not applied: %v", res.Err)
	}
	if k, ok := trustStoreEntry(t, kdb, cuChild, old.KeyTag()); !ok || !k.Trusted {
		t.Fatal("the bootstrap UPDATE's DEL ANY KEY took the trusted key before the new key was validated")
	}
	if k, ok := trustStoreEntry(t, kdb, cuChild, nu.KeyTag()); !ok || k.Trusted {
		t.Fatalf("the new key: stored=%v trusted=%v, want stored known", ok, k.Trusted)
	}
	if !replacesOthers(t, kdb, nu) {
		t.Fatal("the bootstrap's DEL ANY KEY was not kept on the new key's row")
	}

	if _, err := kdb.Sig0TrustMgmt(nil, TruststorePost{Command: "child-sig0-mgmt", SubCommand: "trust",
		Keyname: cuChild, Keyid: int(nu.KeyTag())}); err != nil {
		t.Fatal(err)
	}
	if _, ok := trustStoreEntry(t, kdb, cuChild, old.KeyTag()); ok {
		t.Error("the old key survived the promotion of the key whose bootstrap deleted it")
	}
}

// The -03 rollover: the ceremony signed by the child's trusted key. The new
// key is trusted at once, as a rollover, and the child's other keys are
// deleted at once, tombstoned like any key the child deletes.
func TestATrustedCeremonyRollsTheKeyAtOnce(t *testing.T) {
	zd, kdb := sweepParent(t, compiledDefaultDelegationPolicy())
	old, nu := numberedKey(t, cuChild, 1), numberedKey(t, cuChild, 2)
	addChildKey(t, kdb, cuChild, int(old.KeyTag()), old.String(), true, true)

	res := runTruststoreUpdate(t, kdb, UpdateRequest{Cmd: "TRUSTSTORE-UPDATE", ZoneName: zd.ZoneName,
		Actions: ceremonyActions(nu), Validated: true, Trusted: true})
	if !res.Applied {
		t.Fatalf("rollover not applied: %v", res.Err)
	}
	k, ok := trustStoreEntry(t, kdb, cuChild, nu.KeyTag())
	if !ok || !k.Trusted || k.Method != sig0MethodRollover {
		t.Errorf("the new key: stored=%v trusted=%v method=%q, want trusted by rollover", ok, k.Trusted, k.Method)
	}
	if _, ok := trustStoreEntry(t, kdb, cuChild, old.KeyTag()); ok {
		t.Fatal("the rollover left the old key in place")
	}

	// Tombstoned: the old key does not come back by a bootstrap.
	res = runTruststoreUpdate(t, kdb, UpdateRequest{Cmd: "TRUSTSTORE-UPDATE", ZoneName: zd.ZoneName,
		Actions: []dns.RR{dns.Copy(old)}, Validated: true})
	if res.Applied {
		t.Error("the key the rollover retired was stored again")
	}
}

// The two-step roll is still accepted: a trusted ADD, and later a trusted
// specific DEL.
func TestTheTwoStepRollIsStillAccepted(t *testing.T) {
	zd, kdb := sweepParent(t, compiledDefaultDelegationPolicy())
	old, nu := numberedKey(t, cuChild, 1), numberedKey(t, cuChild, 2)
	addChildKey(t, kdb, cuChild, int(old.KeyTag()), old.String(), true, true)

	res := runTruststoreUpdate(t, kdb, UpdateRequest{Cmd: "TRUSTSTORE-UPDATE", ZoneName: zd.ZoneName,
		Actions: []dns.RR{dns.Copy(nu)}, Validated: true, Trusted: true})
	if !res.Applied {
		t.Fatalf("trusted ADD not applied: %v", res.Err)
	}
	if keys := listChildKeyids(t, kdb, cuChild); !keys[int(old.KeyTag())] || !keys[int(nu.KeyTag())] {
		t.Fatalf("after the trusted ADD: %v, want both keys", keys)
	}

	del := dns.Copy(old)
	del.Header().Class, del.Header().Ttl = dns.ClassNONE, 0
	res = runTruststoreUpdate(t, kdb, UpdateRequest{Cmd: "TRUSTSTORE-UPDATE", ZoneName: zd.ZoneName,
		Actions: []dns.RR{del}, Validated: true, Trusted: true})
	if !res.Applied {
		t.Fatalf("trusted DEL not applied: %v", res.Err)
	}
	keys := listChildKeyids(t, kdb, cuChild)
	if keys[int(old.KeyTag())] || !keys[int(nu.KeyTag())] {
		t.Errorf("after the trusted DEL: %v, want only the new key", keys)
	}
}

func TestBootstrapSourceKey(t *testing.T) {
	for _, tc := range []struct{ a, b string }{
		{"192.0.2.1", "192.0.2.1"},
		{"2001:db8:1:2::1", "2001:db8:1:2:ffff::7"},
		{"::ffff:192.0.2.1", "192.0.2.1"},
		{"", "not an address"},
	} {
		if ka, kb := bootstrapSourceKey(tc.a), bootstrapSourceKey(tc.b); ka != kb {
			t.Errorf("%q -> %q and %q -> %q, want one bucket", tc.a, ka, tc.b, kb)
		}
	}
	for _, tc := range []struct{ a, b string }{
		{"192.0.2.1", "192.0.2.2"},
		{"2001:db8:1:2::1", "2001:db8:1:3::1"},
	} {
		if bootstrapSourceKey(tc.a) == bootstrapSourceKey(tc.b) {
			t.Errorf("%q and %q share a bucket", tc.a, tc.b)
		}
	}
}

// Bootstrap UPDATEs are rate-limited per source address (§"Denial of
// Service"), counted once the self-signature has verified, and refused
// before anything is stored.
func TestBootstrapUpdatesAreRateLimitedPerSource(t *testing.T) {
	zd, _ := r03Parent(t)
	zd.DelegationPolicy = nil
	key := r03ChildKey(t)
	ceremony := func() *dns.Msg {
		return r03Signed(t, zd.ZoneName, key, -time.Minute, 4*time.Minute, ceremonyActions(key)...)
	}

	// Forged ones cost the source nothing.
	stubSig0Verify(t, key.KeyTag())
	for i := 0; i < 3; i++ {
		ans, _, _ := r03Respond(t, zd, ceremony())
		r03WantAnswer(t, "forged bootstrap UPDATE", ans, dns.RcodeRefused, edns0.EDESig0BadSignature)
	}

	stubSig0Verify(t)
	for i := 0; i < bootstrapUpdateBurst; i++ {
		ans, ur, _ := r03Respond(t, zd, ceremony())
		if ans.Rcode != dns.RcodeSuccess || ur == nil {
			t.Fatalf("bootstrap UPDATE %d of a burst of %d: rcode %s, handed on %v",
				i+1, bootstrapUpdateBurst, dns.RcodeToString[ans.Rcode], ur != nil)
		}
	}
	ans, ur, _ := r03Respond(t, zd, ceremony())
	r03WantAnswer(t, "bootstrap UPDATE past the burst", ans, dns.RcodeRefused, edns0.EDEBootstrapRateLimited)
	if ur != nil {
		t.Error("a rate-limited bootstrap UPDATE reached the ZoneUpdater")
	}

	// Another source has its own allowance.
	ans, ur, _ = r03RespondFrom(t, zd, ceremony(), "192.0.2.77")
	if ans.Rcode != dns.RcodeSuccess || ur == nil {
		t.Errorf("a bootstrap UPDATE from another source: rcode %s, handed on %v", dns.RcodeToString[ans.Rcode], ur != nil)
	}
}

// An existing database gains the columns of -03 bootstrap validation through
// dbMigrateSchema, with the values that say nothing about the rows already
// there: no method recorded, no pending DEL ANY KEY, first seen unknown.
func TestSig0TrustStoreMigrationAddsTheBootstrapColumns(t *testing.T) {
	f := filepath.Join(t.TempDir(), "old.db")
	db, err := sql.Open("sqlite3", f)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`CREATE TABLE Sig0TrustStore (
id INTEGER PRIMARY KEY, zonename TEXT, keyid INTEGER, validated INTEGER DEFAULT 0,
trusted INTEGER DEFAULT 0, dnssecvalidated INTEGER DEFAULT 0, source TEXT, keyrr TEXT, comment TEXT,
UNIQUE (zonename, keyid))`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO Sig0TrustStore (zonename, keyid, source, keyrr) VALUES ('old.example.', 1, 'child-update', 'x')`); err != nil {
		t.Fatal(err)
	}
	dbMigrateSchema(db)
	for _, col := range []string{"method", "replaces_others", "known_since"} {
		if !dbColumnExists(db, "Sig0TrustStore", col) {
			t.Fatalf("column %s missing after migration", col)
		}
	}
	var method string
	var replaces, since int64
	if err := db.QueryRow(`SELECT method, replaces_others, known_since FROM Sig0TrustStore WHERE zonename='old.example.'`).
		Scan(&method, &replaces, &since); err != nil {
		t.Fatal(err)
	}
	if method != "" || replaces != 0 || since != 0 {
		t.Errorf("pre-existing row: method=%q replaces_others=%d known_since=%d, want empty, 0, 0", method, replaces, since)
	}
}
