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
	core "github.com/johanix/tdns/v2/core"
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

// at-apex asks every nameserver in the parent's delegation, once, at the
// first of its addresses that answers, and accepts when every answer is
// DNSSEC-secure, signed by the child, the same, and holds the offered key. A
// DS selects it; no signaling name is asked.
func TestAtApexAcceptsAKeyEveryNameserverServesSecurely(t *testing.T) {
	registerZones(t, dsParent(t))
	w := newKeyWorld(t)
	w.servesEverywhere(secureApex(viaNsTestKey))

	method, reason := VerifyChildKey(context.Background(), cuChild, cuParent, viaNsTestKey, nil, strictBothMechanisms())
	if method != sig0MethodAtApex || reason != nil {
		t.Fatalf("method %q reason %v, want at-apex and accepted", method, reason)
	}
	apex, signals := w.asked()
	if got, want := sortedApex(apex), sortedApex([]string{wInChildV4, wProviderIP}); got != want {
		t.Errorf("asked %s at the apex, want each nameserver once, at its first address: %s", got, want)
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
		// Not final: the resolver may still hold the child as insecure
		// from before its DS was published.
		{"one address serves it insecure", func(w *keyWorld) {
			w.apex[wProviderIP] = insecureApex(viaNsTestKey)
		}, nil, "insecure, although"},
		{"one address serves it signed by another zone", func(w *keyWorld) {
			w.apex[wProviderIP] = apexAnswer{keys: []string{viaNsTestKey}, state: cache.ValidationStateSecure, signer: "provider.net."}
		}, errChildKeyFinal, "not signed by"},
		{"an unreachable address beside a bogus answer: the bogus answer decides", func(w *keyWorld) {
			w.apex[wInChildV6] = apexAnswer{silent: true}
			w.apex[wProviderIP] = apexAnswer{keys: []string{viaNsTestKey}, state: cache.ValidationStateBogus}
		}, errChildKeyFinal, "DNSSEC-bogus"},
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

// unsigned asks every nameserver, at the first of its addresses that
// answers, over TCP, in every round.
func TestUnsignedAsksEveryNameserverInEveryRound(t *testing.T) {
	registerZones(t, cuParentZone(t))
	w := newKeyWorld(t)
	w.servesEverywhere(insecureApex(viaNsTestKey))

	method, reason := VerifyChildKey(context.Background(), cuChild, cuParent, viaNsTestKey, nil, unsignedPolicy())
	if method != sig0MethodUnsigned || reason != nil {
		t.Fatalf("method %q reason %v, want unsigned and accepted", method, reason)
	}
	for _, ip := range []string{wInChildV4, wProviderIP} {
		if w.apexCalls[ip] != 3 {
			t.Errorf("%s asked %d times, want once in each of 3 rounds", ip, w.apexCalls[ip])
		}
		if got := strings.Join(w.transports[ip], " "); got != "tcp tcp tcp" {
			t.Errorf("%s asked over %q, want tcp in each of 3 rounds", ip, got)
		}
	}
	if n := w.apexCalls[wInChildV6]; n != 0 {
		t.Errorf("%s asked %d times, want never: the nameserver's first address answers", wInChildV6, n)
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
	ok := kdb.runChildKeyVerification(context.Background(), vfCandidate(t, keyid), pol,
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
	ok := kdb.runChildKeyVerification(context.Background(), vfCandidate(t, keyid), pol,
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
	if kdb.runChildKeyVerification(context.Background(), vfCandidate(t, 4711), pol,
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
	resetChildKeySweepNext()
	t.Cleanup(resetChildKeySweepNext)
	kdb := newTestKeyDB(t)
	zd := cuParentZone(t)
	zd.KeyDB = kdb
	zd.DelegationPolicy = &pol
	registerZones(t, zd)
	return zd, kdb
}

// resetChildKeySweepNext forgets where the last sweep left off: the cursor
// is the package's, and one test's sweep must not decide where another's
// starts.
func resetChildKeySweepNext() {
	childKeySweepNext.Lock()
	childKeySweepNext.id = ""
	childKeySweepNext.Unlock()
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

// The next sweep starts where the last one's batch ended: the keys it
// deferred go first. Otherwise the same oldest keys, silent, would take every
// batch, and a later key would never be tried.
func TestTheNextChildKeySweepStartsWithTheKeysTheLastDeferred(t *testing.T) {
	_, kdb := sweepParent(t, compiledDefaultDelegationPolicy())
	now := time.Now()
	var deferred []string
	for i := 0; i < childKeySweepBatch+5; i++ {
		child := fmt.Sprintf("c%d.example.", i)
		sweepKey(t, kdb, child, i+1, now.Add(-time.Minute))
		if i >= childKeySweepBatch {
			deferred = append(deferred, child)
		}
	}
	if _, err := kdb.sweepChildKeysOnce(context.Background(), now, (&recordingTrigger{}).trigger); err != nil {
		t.Fatal(err)
	}
	rt := &recordingTrigger{}
	res, err := kdb.sweepChildKeysOnce(context.Background(), now, rt.trigger)
	if err != nil {
		t.Fatal(err)
	}
	if res.started != childKeySweepBatch {
		t.Fatalf("second sweep %+v, want %d started", res, childKeySweepBatch)
	}
	if got, want := strings.Join(rt.started[:len(deferred)], " "), strings.Join(deferred, " "); got != want {
		t.Errorf("the second sweep started %q first, want the keys the first one deferred: %q", got, want)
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

// A key stored under another spelling of the child's name is another row
// (UNIQUE zonename, keyid is case-sensitive), and counts against the bound:
// excluding it as "the row the upsert replaces" let case variants of one key
// pile up past it.
func TestACaseVariantCountsAgainstTheKnownKeyBound(t *testing.T) {
	registerZones(t, cuParentZone(t))
	kdb := newTestKeyDB(t)
	key := numberedKey(t, "child.example.", 1)
	for _, name := range []string{"CHILD.example.", "child.example."} {
		if _, err := kdb.Sig0TrustMgmt(nil, TruststorePost{
			Command: "child-sig0-mgmt", SubCommand: "add", Src: "child-update",
			Keyname: name, Keyid: int(key.KeyTag()), KeyRR: key.String(), Validated: true,
			KnownKeysMax: 1, ParentZone: cuParent,
		}); err != nil {
			t.Fatalf("add %s: %v", name, err)
		}
	}
	var n int
	if err := kdb.QueryRow(`SELECT COUNT(*) FROM Sig0TrustStore WHERE source='child-update' AND trusted=0`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Errorf("%d known keys held, want 1: the bound is 1", n)
	}
}

// A key trusted another way stops an unsigned promotion whatever the case of
// the name it was stored under, as the rollover's deletion finds it: a key
// stored as Child.Example. was missed, and the promotion of an unsigned key
// for child.example. then deleted it. A row of another spelling with the same
// key tag is another row, and counts too.
func TestAStrongerKeyIsFoundWhateverTheCaseOfItsName(t *testing.T) {
	for _, tc := range []struct {
		name  string
		keyid func(stored *dns.KEY) uint16
	}{
		{"another key tag", func(*dns.KEY) uint16 { return 1 }},
		{"the same key tag", func(stored *dns.KEY) uint16 { return stored.KeyTag() }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			kdb := newTestKeyDB(t)
			stored := numberedKey(t, "Child.Example.", 2)
			addChildKey(t, kdb, "Child.Example.", int(stored.KeyTag()), stored.String(), true, true)
			if _, err := kdb.Exec(`UPDATE Sig0TrustStore SET method=? WHERE zonename=?`, sig0MethodAtApex, "Child.Example."); err != nil {
				t.Fatal(err)
			}
			other, method, found, err := strongerTrustedChildKey(kdb, "child.example.", tc.keyid(stored))
			if err != nil {
				t.Fatal(err)
			}
			if !found || other != stored.KeyTag() || method != sig0MethodAtApex {
				t.Errorf("found=%v keyid %d method %q, want key %d trusted by %s", found, other, method, stored.KeyTag(), sig0MethodAtApex)
			}
		})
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

// sameTagKeys is two different KEYs for owner under one key tag. The tag is
// a 16-bit sum over the RDATA, which swapping two 16-bit words of the public
// key leaves as it is.
func sameTagKeys(t *testing.T, owner string) (*dns.KEY, *dns.KEY) {
	t.Helper()
	raw := make([]byte, 32)
	for i := range raw {
		raw[i] = byte(7*i + 1)
	}
	a := mustRR(t, fmt.Sprintf("%s 3600 IN KEY 256 3 15 %s", owner, base64.StdEncoding.EncodeToString(raw))).(*dns.KEY)
	raw[0], raw[1], raw[2], raw[3] = raw[2], raw[3], raw[0], raw[1]
	b := mustRR(t, fmt.Sprintf("%s 3600 IN KEY 256 3 15 %s", owner, base64.StdEncoding.EncodeToString(raw))).(*dns.KEY)
	if a.KeyTag() != b.KeyTag() || a.PublicKey == b.PublicKey {
		t.Fatalf("keys %d and %d: want two keys under one tag", a.KeyTag(), b.KeyTag())
	}
	return a, b
}

// A verification's verdict is about the key it validated. The row is found by
// tag and can hold another key by the time the verdict is in: the first one
// evicted (anyone can fill the bound on known keys) and another bootstrapped
// under the same tag. That other key is neither promoted nor marked failed,
// and its DEL ANY KEY is not applied.
func TestAVerdictIsAboutTheKeyThatWasVerified(t *testing.T) {
	for _, tc := range []struct {
		name    string
		verdict func() (string, error)
	}{
		{"validated", func() (string, error) { return sig0MethodAtApex, nil }},
		{"failed", func() (string, error) {
			return "", &childKeyFinalError{msg: "at-apex: the KEY is DNSSEC-bogus"}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			kdb := newTestKeyDB(t)
			verified, other := sameTagKeys(t, vfChild)
			trusted := numberedKey(t, vfChild, 3)
			addChildKey(t, kdb, vfChild, int(trusted.KeyTag()), trusted.String(), true, true)
			addKnownChildKey(t, kdb, vfChild, int(verified.KeyTag()), verified.String(), false)
			pol := DelegationPolicy{Name: "t", Mechanisms: []string{"at-apex"}, RetryMaxAttempts: 1, RetryInterval: time.Millisecond}

			cand := childKeyCandidate{child: vfChild, keyid: verified.KeyTag(), keyRR: verified.String()}
			ok := kdb.runChildKeyVerification(context.Background(), cand, pol, func(context.Context) (string, error) {
				addKnownChildKey(t, kdb, vfChild, int(other.KeyTag()), other.String(), true)
				return tc.verdict()
			})
			if ok {
				t.Error("the verification reported the key promoted")
			}
			k, held := trustStoreEntry(t, kdb, vfChild, other.KeyTag())
			if !held || k.Trusted || k.ValidationFailed {
				t.Errorf("the key stored under the same tag meanwhile: held=%v trusted=%v failed=%v, want it known, untouched",
					held, k.Trusted, k.ValidationFailed)
			}
			if !replacesOthers(t, kdb, other) {
				t.Error("the DEL ANY KEY of the key stored meanwhile was used up")
			}
			if _, ok := trustStoreEntry(t, kdb, vfChild, trusted.KeyTag()); !ok {
				t.Error("the DEL ANY KEY of the key stored meanwhile removed the child's trusted key")
			}
		})
	}
}

// cuParentZoneDelegating is cuParentZone with child.example.'s owner holding
// rrs instead.
func cuParentZoneDelegating(t *testing.T, rrs ...string) *ZoneData {
	t.Helper()
	var child []dns.RR
	for _, s := range rrs {
		child = append(child, mustRR(t, s))
	}
	return newMapZone(cuParent, Primary, map[string][]dns.RR{
		cuParent: {
			mustRR(t, "example. 3600 IN SOA ns.example. h.example. 1 3600 600 604800 300"),
			mustRR(t, "example. 3600 IN NS ns.example."),
		},
		cuChild: child,
		"ns1.child.example.": {
			mustRR(t, "ns1.child.example. 3600 IN A 192.0.2.1"),
			mustRR(t, "ns1.child.example. 3600 IN AAAA 2001:db8::1"),
		},
	})
}

// The unsigned method's rounds are about the delegation it was selected for,
// and they run for hours. A DS published meanwhile makes the method at-apex;
// another NS set makes the rounds ask nameservers that are no longer the
// child's. Either ends the attempt as not yet, and the next attempt selects
// the method again.
func TestUnsignedRoundsEndWhenTheDelegationChanges(t *testing.T) {
	for _, tc := range []struct {
		name string
		now  []string
		says string
	}{
		{"a DS is published", []string{
			"child.example. 3600 IN NS ns1.child.example.",
			"child.example. 3600 IN NS ns.provider.net.",
			"child.example. 3600 IN DS 12345 15 2 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		}, "now holds a DS"},
		{"the NS set changes", []string{
			"child.example. 3600 IN NS ns1.child.example.",
			"child.example. 3600 IN NS ns.other.net.",
		}, "changed since the first round"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			registerZones(t, cuParentZone(t))
			changed := cuParentZoneDelegating(t, tc.now...)
			w := newKeyWorld(t)
			w.servesEverywhere(insecureApex(viaNsTestKey))
			var once sync.Once
			w.apexAt = func(ip string, n int) apexAnswer {
				// During the first round, after its delegation was read.
				once.Do(func() { Zones.Set(cuParent, changed) })
				return insecureApex(viaNsTestKey)
			}

			method, reason := VerifyChildKey(context.Background(), cuChild, cuParent, viaNsTestKey, nil, unsignedPolicy())
			if method != "" {
				t.Fatalf("accepted by %s", method)
			}
			wantKind(t, reason, nil)
			if !strings.Contains(reason.Error(), tc.says) || !strings.Contains(reason.Error(), "round 2 of 3") {
				t.Errorf("reason %q does not say %q in round 2", reason, tc.says)
			}
		})
	}
}

// A DS published during the last round's queries is seen before the key is
// promoted: the delegation is read once more after the last round.
func TestUnsignedSeesADSPublishedDuringTheLastRound(t *testing.T) {
	registerZones(t, cuParentZone(t))
	changed := cuParentZoneDelegating(t,
		"child.example. 3600 IN NS ns1.child.example.",
		"child.example. 3600 IN NS ns.provider.net.",
		"child.example. 3600 IN DS 12345 15 2 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	w := newKeyWorld(t)
	w.servesEverywhere(insecureApex(viaNsTestKey))
	var once sync.Once
	w.apexAt = func(ip string, n int) apexAnswer {
		once.Do(func() { Zones.Set(cuParent, changed) })
		return insecureApex(viaNsTestKey)
	}
	pol := unsignedPolicy()
	pol.UnsignedRounds = 1

	method, reason := VerifyChildKey(context.Background(), cuChild, cuParent, viaNsTestKey, nil, pol)
	if method != "" {
		t.Fatalf("accepted by %s", method)
	}
	wantKind(t, reason, nil)
	if !strings.Contains(reason.Error(), "now holds a DS") || !strings.Contains(reason.Error(), "after round 1 of 1") {
		t.Errorf("reason %q does not say that a DS was published after round 1", reason)
	}
}

// The parent's glue is part of the delegation the rounds are about: glue
// that changed while they ran, the NS names the same, means answers from
// addresses that are no longer the child's. Not yet. The same glue in
// another order is the same delegation.
func TestUnsignedSeesTheGlueChangeDuringTheRounds(t *testing.T) {
	for _, tc := range []struct {
		name   string
		glue   []string
		accept bool
	}{
		{"another address", []string{"ns1.child.example. 3600 IN A 192.0.2.99", "ns1.child.example. 3600 IN AAAA 2001:db8::1"}, false},
		{"the same addresses, reordered", []string{"ns1.child.example. 3600 IN AAAA 2001:db8::1", "ns1.child.example. 3600 IN A 192.0.2.1"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			registerZones(t, cuParentZone(t))
			var glue []dns.RR
			for _, rr := range tc.glue {
				glue = append(glue, mustRR(t, rr))
			}
			changed := newMapZone(cuParent, Primary, map[string][]dns.RR{
				cuParent: {
					mustRR(t, "example. 3600 IN SOA ns.example. h.example. 1 3600 600 604800 300"),
					mustRR(t, "example. 3600 IN NS ns.example."),
				},
				cuChild: {
					mustRR(t, "child.example. 3600 IN NS ns1.child.example."),
					mustRR(t, "child.example. 3600 IN NS ns.provider.net."),
				},
				"ns1.child.example.": glue,
			})
			w := newKeyWorld(t)
			w.servesEverywhere(insecureApex(viaNsTestKey))
			w.apex["192.0.2.99"] = insecureApex(viaNsTestKey)
			var once sync.Once
			w.apexAt = func(ip string, n int) apexAnswer {
				once.Do(func() { Zones.Set(cuParent, changed) })
				return insecureApex(viaNsTestKey)
			}
			pol := unsignedPolicy()
			pol.UnsignedRounds = 1

			method, reason := VerifyChildKey(context.Background(), cuChild, cuParent, viaNsTestKey, nil, pol)
			if tc.accept {
				if method != sig0MethodUnsigned || reason != nil {
					t.Fatalf("method %q reason %v, want unsigned and accepted", method, reason)
				}
				return
			}
			if method != "" {
				t.Fatalf("accepted by %s", method)
			}
			wantKind(t, reason, nil)
			if !strings.Contains(reason.Error(), "glue") {
				t.Errorf("reason %q does not say that the glue changed", reason)
			}
		})
	}
}

// The rollover's DEL ANY KEY takes the child's other keys whatever the case
// of the name they were stored under: names compare without case (RFC 4343),
// and a key the DEL left in place stayed authorised while the child was
// answered NOERROR.
func TestTheRolloverDeletesTheOtherKeysWhateverTheirCase(t *testing.T) {
	zd, kdb := sweepParent(t, compiledDefaultDelegationPolicy())
	old := numberedKey(t, cuChild, 1)
	addChildKey(t, kdb, cuChild, int(old.KeyTag()), old.String(), true, true)
	nu := numberedKey(t, "Child.Example.", 2)

	res := runTruststoreUpdate(t, kdb, UpdateRequest{Cmd: "TRUSTSTORE-UPDATE", ZoneName: zd.ZoneName,
		Actions: ceremonyActions(nu), Validated: true, Trusted: true})
	if !res.Applied {
		t.Fatalf("rollover not applied: %v", res.Err)
	}
	if _, ok := trustStoreEntry(t, kdb, cuChild, old.KeyTag()); ok {
		t.Error("the rollover's DEL ANY KEY left the old key, stored under another spelling of the name, in place")
	}
}

// A key whose delegating zone is not held here yet, or not loaded yet (a
// secondary waiting for its first transfer), is left for a later sweep:
// there is no policy to go by and no delegation to read. It used to be
// verified with no delegating zone, under the compiled default policy, and
// recorded as failed when the attempts ran out; and aged out under that
// policy's lifetime rather than its own.
func TestTheChildKeySweepWaitsForTheDelegatingZone(t *testing.T) {
	kdb := newTestKeyDB(t)
	now := time.Now()
	sweepKey(t, kdb, "fresh.example.", 1, now.Add(-10*time.Minute))
	sweepKey(t, kdb, "aged.example.", 2, now.Add(-30*24*time.Hour))

	sweep := func(what string, started, evicted, deferred int) {
		t.Helper()
		rt := &recordingTrigger{}
		res, err := kdb.sweepChildKeysOnce(context.Background(), now, rt.trigger)
		if err != nil {
			t.Fatal(err)
		}
		if len(rt.started) != started || res.evicted != evicted || res.deferred != deferred {
			t.Errorf("%s: started %v, sweep %+v; want %d started, %d evicted, %d deferred",
				what, rt.started, res, started, evicted, deferred)
		}
	}
	sweep("no delegating zone held", 0, 0, 2)

	zd := cuParentZone(t)
	zd.Ready = false
	registerZones(t, zd)
	sweep("the delegating zone not loaded", 0, 0, 2)

	zd.Ready = true
	sweep("the delegating zone loaded", 1, 1, 0)
}

// A delegating zone that is missing says nothing about the child: silence,
// never recorded against its key. A delegating zone that holds no delegation
// for the child is not yet.
func TestAMissingDelegatingZoneIsSilence(t *testing.T) {
	notLoaded := cuParentZone(t)
	notLoaded.Ready = false
	for _, tc := range []struct {
		name   string
		parent string
		zone   *ZoneData
		want   error
		says   string
	}{
		{"none known", "", nil, errChildKeySilent, "no delegating zone"},
		{"not held here", "elsewhere.test.", nil, errChildKeySilent, "not authoritative"},
		{"not loaded", cuParent, notLoaded, errChildKeySilent, "not yet ready"},
		{"no delegation for the child", cuParent, cuParentZoneDelegating(t), nil, "holds no NS delegation"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.zone != nil {
				Zones.Set(tc.parent, tc.zone)
				t.Cleanup(func() { Zones.Remove(tc.parent) })
			}
			w := newKeyWorld(t)
			w.servesEverywhere(secureApex(viaNsTestKey))

			method, reason := VerifyChildKey(context.Background(), cuChild, tc.parent, viaNsTestKey, nil, strictBothMechanisms())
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

// The limiter's sweep visits every bucket. While none is full (one request
// each from many sources, inside the refill) it removes nothing, and sweeping
// again at every new source made the work quadratic, under the limiter's
// lock. The next sweep waits until the buckets have doubled, and still drops
// the buckets that are full again.
func TestTheBootstrapLimiterSweepIsAmortised(t *testing.T) {
	l := &updateRateLimiter{buckets: map[string]*nullUpdateBucket{},
		burst: bootstrapUpdateBurst, refill: bootstrapUpdateRefill}
	now := time.Now()
	n := 4 * nullUpdateBucketsSwept
	for i := 0; i < n; i++ {
		if !l.allow(fmt.Sprintf("192.0.%d.%d", i/256, i%256), now) {
			t.Fatalf("source %d refused its first bootstrap UPDATE", i)
		}
	}
	if l.sweeps > 2 {
		t.Errorf("%d sweeps for %d sources, none of whose buckets is full; want at most 2", l.sweeps, n)
	}
	if !l.allow("198.51.100.1", now.Add(bootstrapUpdateRefill+time.Second)) {
		t.Fatal("a new source refused")
	}
	if len(l.buckets) != 1 {
		t.Errorf("%d buckets after the sweep, want only the new source's: every other one is full again", len(l.buckets))
	}
}

// The limiter holds a bounded number of sources. Past the bound a new
// source is refused and the sources held keep their allowance; at the bound
// a sweep runs at most once a second, and makes room once buckets are full
// again.
func TestTheLimiterHoldsABoundedNumberOfSources(t *testing.T) {
	l := &updateRateLimiter{buckets: map[string]*nullUpdateBucket{},
		burst: 2, refill: time.Minute, maxBuckets: 8}
	now := time.Now()
	for i := 0; i < 8; i++ {
		if !l.allow(fmt.Sprintf("192.0.2.%d", i), now) {
			t.Fatalf("source %d refused below the bound", i)
		}
	}
	if l.allow("198.51.100.1", now) {
		t.Error("a new source past the bound was allowed")
	}
	if len(l.buckets) != 8 {
		t.Errorf("%d buckets, want the bound, 8", len(l.buckets))
	}
	if !l.allow("192.0.2.0", now) {
		t.Error("a source the limiter holds lost its allowance")
	}
	sweeps := l.sweeps
	if l.allow("198.51.100.2", now.Add(500*time.Millisecond)) {
		t.Error("a new source allowed while every bucket is in use")
	}
	if l.sweeps != sweeps {
		t.Errorf("%d sweeps within a second at the bound, want none", l.sweeps-sweeps)
	}
	if !l.allow("198.51.100.1", now.Add(3*time.Minute)) {
		t.Error("a new source refused once the buckets were full again")
	}
	if len(l.buckets) != 1 {
		t.Errorf("%d buckets after the sweep, want only the new source's", len(l.buckets))
	}
}

// No nameserver address answering is silence, by via-ns and by unsigned
// alike: never a not-yet that the attempts run out on and record against the
// key.
func TestNoAnswerAtTheApexIsSilence(t *testing.T) {
	for _, tc := range []struct {
		name string
		pol  DelegationPolicy
	}{
		{"via-ns", viaNsOnly()},
		{"unsigned", unsignedPolicy()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			registerZones(t, cuParentZone(t))
			w := newKeyWorld(t)
			if tc.name == "via-ns" {
				w.signals[viaNsProviderName] = keyAnswer{key: viaNsTestKey, state: cache.ValidationStateSecure}
			}
			w.servesEverywhere(apexAnswer{silent: true})

			method, reason := VerifyChildKey(context.Background(), cuChild, cuParent, viaNsTestKey, nil, tc.pol)
			if method != "" {
				t.Fatalf("accepted by %s", method)
			}
			wantKind(t, reason, errChildKeySilent)
		})
	}
}

// A verification goes by the policy of the zone it was started for, also
// when it re-reads the policy at the end. That zone made manual meanwhile
// does not have its verification promote the key because another zone held
// here, enclosing the child more closely, is automatic.
func TestTheLivePolicyIsTheReceivingZones(t *testing.T) {
	kdb := newTestKeyDB(t)
	const child = "c.sub.example."
	auto := DelegationPolicy{Name: "auto", Mechanisms: []string{"at-apex", "via-ns"}, RequireDnssec: true,
		RetryMaxAttempts: 1, RetryInterval: time.Millisecond}
	manual := auto
	manual.Name, manual.Manual = "manual", true

	receiving := newMapZone("example.", Primary, map[string][]dns.RR{
		"example.": {
			mustRR(t, "example. 3600 IN SOA ns.example. h.example. 1 3600 600 604800 300"),
			mustRR(t, "example. 3600 IN NS ns.example."),
		},
		child: {mustRR(t, child+" 3600 IN NS ns.provider.net.")},
	})
	receiving.DelegationPolicy = &manual
	enclosing := newMapZone("sub.example.", Primary, map[string][]dns.RR{
		"sub.example.": {
			mustRR(t, "sub.example. 3600 IN SOA ns.example. h.example. 1 3600 600 604800 300"),
			mustRR(t, "sub.example. 3600 IN NS ns.example."),
		},
	})
	enclosing.DelegationPolicy = &auto
	registerZones(t, receiving, enclosing)

	key := numberedKey(t, child, 1)
	addKnownChildKey(t, kdb, child, int(key.KeyTag()), key.String(), false)
	cand := childKeyCandidate{child: child, parent: "example.", keyid: key.KeyTag(), keyRR: key.String()}
	if kdb.runChildKeyVerification(context.Background(), cand, auto,
		func(context.Context) (string, error) { return sig0MethodAtApex, nil }) {
		t.Error("promoted under the policy of a zone the verification was not started for")
	}
	if k, _ := trustStoreEntry(t, kdb, child, key.KeyTag()); k.Trusted {
		t.Error("the key is trusted, although the receiving zone is manual now")
	}
}

// aOnlyGlueParent is dsParent with A glue, and no AAAA glue, for the
// nameserver inside the child.
func aOnlyGlueParent(t *testing.T) *ZoneData {
	t.Helper()
	return newMapZone(cuParent, Primary, map[string][]dns.RR{
		cuParent: {
			mustRR(t, "example. 3600 IN SOA ns.example. h.example. 1 3600 600 604800 300"),
			mustRR(t, "example. 3600 IN NS ns.example."),
		},
		cuChild: {
			mustRR(t, "child.example. 3600 IN NS ns1.child.example."),
			mustRR(t, "child.example. 3600 IN NS ns.provider.net."),
			mustRR(t, "child.example. 3600 IN DS 12345 15 2 "+
				"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"),
		},
		"ns1.child.example.": {
			mustRR(t, "ns1.child.example. 3600 IN A 192.0.2.1"),
		},
	})
}

// The owner's rules for "all IP addresses" (2026-12-15), at-apex and via-ns:
// each address is asked over UDP, and again over TCP when UDP brings no
// response or a truncated one. An address that answers neither is
// unreachable, and the nameserver's next address is asked; a nameserver
// unreachable at every address is skipped. One that answers is held to what
// it answers. At least one nameserver must answer, or it is silence.
func TestTheAddressesAreAskedOverUDPThenTCP(t *testing.T) {
	t.Run("an address silent over UDP answers over TCP, and counts", func(t *testing.T) {
		registerZones(t, dsParent(t))
		w := newKeyWorld(t)
		w.servesEverywhere(secureApex(viaNsTestKey))
		w.apex[wProviderIP] = apexAnswer{keys: []string{viaNsTestKey}, state: cache.ValidationStateSecure, udpSilent: true}

		method, reason := VerifyChildKey(context.Background(), cuChild, cuParent, viaNsTestKey, nil, strictBothMechanisms())
		if method != sig0MethodAtApex || reason != nil {
			t.Fatalf("method %q reason %v, want at-apex and accepted", method, reason)
		}
		if got := strings.Join(w.transports[wProviderIP], " "); got != "udp tcp" {
			t.Errorf("%s asked over %q, want udp, then tcp", wProviderIP, got)
		}
		if got := strings.Join(w.transports[wInChildV4], " "); got != "udp" {
			t.Errorf("%s, which answers over UDP, asked over %q, want udp only", wInChildV4, got)
		}
	})
	t.Run("what an address answers over TCP is held against the key", func(t *testing.T) {
		registerZones(t, dsParent(t))
		w := newKeyWorld(t)
		w.servesEverywhere(secureApex(viaNsTestKey))
		w.apex[wProviderIP] = apexAnswer{keys: []string{viaNsTestKey, vdOtherKey}, state: cache.ValidationStateSecure, udpSilent: true}

		method, reason := VerifyChildKey(context.Background(), cuChild, cuParent, viaNsTestKey, nil, strictBothMechanisms())
		if method != "" {
			t.Fatalf("accepted by %s", method)
		}
		wantKind(t, reason, nil)
		if !strings.Contains(reason.Error(), "differ") {
			t.Errorf("reason %q does not say the RRsets differ", reason)
		}
	})
	t.Run("a truncated UDP answer is asked again over TCP", func(t *testing.T) {
		registerZones(t, dsParent(t))
		w := newKeyWorld(t)
		w.servesEverywhere(secureApex(viaNsTestKey))
		w.apex[wProviderIP] = apexAnswer{keys: []string{viaNsTestKey}, state: cache.ValidationStateSecure, udpTruncated: true}

		method, reason := VerifyChildKey(context.Background(), cuChild, cuParent, viaNsTestKey, nil, strictBothMechanisms())
		if method != sig0MethodAtApex || reason != nil {
			t.Fatalf("method %q reason %v, want at-apex and accepted", method, reason)
		}
		if got := strings.Join(w.transports[wProviderIP], " "); got != "udp tcp" {
			t.Errorf("%s asked over %q, want udp, then tcp", wProviderIP, got)
		}
	})
	for _, m := range []struct {
		name  string
		zone  func(*testing.T) *ZoneData
		pol   DelegationPolicy
		world func(*keyWorld)
		want  string
	}{
		{"at-apex", dsParent, strictBothMechanisms(), func(w *keyWorld) {
			w.servesEverywhere(secureApex(viaNsTestKey))
		}, sig0MethodAtApex},
		{"via-ns", cuParentZone, viaNsOnly(), func(w *keyWorld) {
			w.signals[viaNsProviderName] = keyAnswer{key: viaNsTestKey, state: cache.ValidationStateSecure}
			w.servesEverywhere(insecureApex(viaNsTestKey))
		}, sig0MethodViaNs},
	} {
		t.Run(m.name+": an address that answers neither is passed over for the next", func(t *testing.T) {
			registerZones(t, m.zone(t))
			w := newKeyWorld(t)
			m.world(w)
			w.apex[wInChildV4] = apexAnswer{silent: true}

			method, reason := VerifyChildKey(context.Background(), cuChild, cuParent, viaNsTestKey, nil, m.pol)
			if method != m.want || reason != nil {
				t.Fatalf("method %q reason %v, want %s and accepted", method, reason, m.want)
			}
			if got := strings.Join(w.transports[wInChildV4], " "); got != "udp tcp" {
				t.Errorf("the unreachable address was asked over %q, want udp, then tcp", got)
			}
			if len(w.transports[wInChildV6]) == 0 {
				t.Errorf("%s, the nameserver's next address, was not asked", wInChildV6)
			}
		})
		t.Run(m.name+": a nameserver that answers at no address is skipped while another answers", func(t *testing.T) {
			registerZones(t, m.zone(t))
			w := newKeyWorld(t)
			m.world(w)
			w.apex[wInChildV4] = apexAnswer{silent: true}
			w.apex[wInChildV6] = apexAnswer{silent: true}

			method, reason := VerifyChildKey(context.Background(), cuChild, cuParent, viaNsTestKey, nil, m.pol)
			if method != m.want || reason != nil {
				t.Fatalf("method %q reason %v, want %s and accepted", method, reason, m.want)
			}
			for _, ip := range []string{wInChildV4, wInChildV6} {
				if got := strings.Join(w.transports[ip], " "); got != "udp tcp" {
					t.Errorf("%s was asked over %q, want udp, then tcp", ip, got)
				}
			}
		})
		t.Run(m.name+": nothing answering is silence", func(t *testing.T) {
			registerZones(t, m.zone(t))
			w := newKeyWorld(t)
			m.world(w)
			for ip := range w.apex {
				w.apex[ip] = apexAnswer{silent: true}
			}

			method, reason := VerifyChildKey(context.Background(), cuChild, cuParent, viaNsTestKey, nil, m.pol)
			if method != "" {
				t.Fatalf("accepted by %s", method)
			}
			wantKind(t, reason, errChildKeySilent)
			if !strings.Contains(reason.Error(), "over UDP or TCP") {
				t.Errorf("reason %q does not say no address answered over UDP or TCP", reason)
			}
		})
	}
	t.Run("unsigned passes over a silent address for the next", func(t *testing.T) {
		registerZones(t, cuParentZone(t))
		w := newKeyWorld(t)
		w.servesEverywhere(insecureApex(viaNsTestKey))
		w.apex[wInChildV4] = apexAnswer{silent: true}

		method, reason := VerifyChildKey(context.Background(), cuChild, cuParent, viaNsTestKey, nil, unsignedPolicy())
		if method != sig0MethodUnsigned || reason != nil {
			t.Fatalf("method %q reason %v, want unsigned and accepted", method, reason)
		}
	})
	t.Run("unsigned asks over TCP only, and does not skip a silent nameserver", func(t *testing.T) {
		registerZones(t, cuParentZone(t))
		w := newKeyWorld(t)
		w.servesEverywhere(insecureApex(viaNsTestKey))
		w.apex[wInChildV4] = apexAnswer{silent: true}
		w.apex[wInChildV6] = apexAnswer{silent: true}

		method, reason := VerifyChildKey(context.Background(), cuChild, cuParent, viaNsTestKey, nil, unsignedPolicy())
		if method != "" {
			t.Fatalf("accepted by %s with a nameserver silent", method)
		}
		wantKind(t, reason, errChildKeySilent)
		for ip, transports := range w.transports {
			for _, tr := range transports {
				if tr != "tcp" {
					t.Errorf("unsigned asked %s over %s", ip, tr)
				}
			}
		}
	})
}

// The owner's rules for a nameserver's addresses (2026-12-15): the glue the
// parent holds is asked first, and an address family it holds no glue in is
// looked up only when no address before has answered. When the lookup of one
// family fails, the other is tried. There is no bound on how many addresses
// of a nameserver are asked: they are asked until one answers.
func TestANameserversAddressesAreAskedUntilOneAnswers(t *testing.T) {
	t.Run("A glue answers: AAAA not looked up", func(t *testing.T) {
		registerZones(t, aOnlyGlueParent(t))
		w := newKeyWorld(t)
		w.servesEverywhere(secureApex(viaNsTestKey))

		method, reason := VerifyChildKey(context.Background(), cuChild, cuParent, viaNsTestKey, nil, strictBothMechanisms())
		if method != sig0MethodAtApex || reason != nil {
			t.Fatalf("method %q reason %v, want at-apex and accepted", method, reason)
		}
		for _, l := range w.lookedUp {
			if strings.HasPrefix(l, "ns1.child.example./") {
				t.Errorf("looked up %s, for a nameserver whose A glue answers", l)
			}
		}
	})
	t.Run("A glue silent: AAAA looked up and asked", func(t *testing.T) {
		registerZones(t, aOnlyGlueParent(t))
		w := newKeyWorld(t)
		w.servesEverywhere(secureApex(viaNsTestKey))
		w.apex[wInChildV4] = apexAnswer{silent: true}

		method, reason := VerifyChildKey(context.Background(), cuChild, cuParent, viaNsTestKey, nil, strictBothMechanisms())
		if method != sig0MethodAtApex || reason != nil {
			t.Fatalf("method %q reason %v, want at-apex and accepted", method, reason)
		}
		if len(w.transports[wInChildV6]) == 0 {
			t.Errorf("%s, the AAAA of a nameserver whose A glue is silent, was not asked", wInChildV6)
		}
		for _, l := range w.lookedUp {
			if l == "ns1.child.example./A" {
				t.Error("looked up the A of a nameserver the parent holds A glue for")
			}
		}
	})
	t.Run("a failed lookup of one family: the other is tried", func(t *testing.T) {
		registerZones(t, dsParent(t))
		w := newKeyWorld(t)
		w.servesEverywhere(secureApex(viaNsTestKey))
		const providerV6 = "2001:db8::7"
		w.addrs["ns.provider.net."] = []string{wProviderIP, providerV6}
		w.apex[providerV6] = secureApex(viaNsTestKey)
		w.addrFail["ns.provider.net./A"] = true

		method, reason := VerifyChildKey(context.Background(), cuChild, cuParent, viaNsTestKey, nil, strictBothMechanisms())
		if method != sig0MethodAtApex || reason != nil {
			t.Fatalf("method %q reason %v, want at-apex and accepted: the other family has an address", method, reason)
		}
		if len(w.transports[providerV6]) == 0 {
			t.Errorf("%s, the provider's AAAA, was not asked after its A lookup failed", providerV6)
		}
	})
	t.Run("a failed lookup and the other family unreachable: silence, not skipped", func(t *testing.T) {
		registerZones(t, dsParent(t))
		w := newKeyWorld(t)
		w.servesEverywhere(secureApex(viaNsTestKey))
		w.addrFail["ns.provider.net./AAAA"] = true
		w.apex[wProviderIP] = apexAnswer{silent: true}

		_, reason := VerifyChildKey(context.Background(), cuChild, cuParent, viaNsTestKey, nil, strictBothMechanisms())
		wantKind(t, reason, errChildKeySilent)
		if !strings.Contains(reason.Error(), "ns.provider.net. did not answer at any address") {
			t.Errorf("reason %q does not say the provider answered at no address", reason)
		}
	})
	t.Run("both families fail", func(t *testing.T) {
		registerZones(t, dsParent(t))
		w := newKeyWorld(t)
		w.servesEverywhere(secureApex(viaNsTestKey))
		w.addrFail["ns.provider.net./A"] = true
		w.addrFail["ns.provider.net./AAAA"] = true

		_, reason := VerifyChildKey(context.Background(), cuChild, cuParent, viaNsTestKey, nil, strictBothMechanisms())
		wantKind(t, reason, errChildKeySilent)
		if !strings.Contains(reason.Error(), "ns.provider.net.: no address to ask: A: SERVFAIL; AAAA: SERVFAIL") {
			t.Errorf("reason %q does not say both lookups failed", reason)
		}
	})
	t.Run("no bound: twenty silent addresses, then one that answers", func(t *testing.T) {
		registerZones(t, dsParent(t))
		w := newKeyWorld(t)
		w.servesEverywhere(secureApex(viaNsTestKey))
		var addrs []string
		for i := 1; i <= 20; i++ {
			ip := fmt.Sprintf("198.51.100.%d", 100+i)
			addrs = append(addrs, ip)
			w.apex[ip] = apexAnswer{silent: true}
		}
		addrs = append(addrs, wProviderIP)
		w.addrs["ns.provider.net."] = addrs

		method, reason := VerifyChildKey(context.Background(), cuChild, cuParent, viaNsTestKey, nil, strictBothMechanisms())
		if method != sig0MethodAtApex || reason != nil {
			t.Fatalf("method %q reason %v, want at-apex and accepted: the 21st address answers", method, reason)
		}
		for _, ip := range addrs {
			if len(w.transports[ip]) == 0 {
				t.Errorf("%s was not asked", ip)
			}
		}
	})
}

// An IMR answer that carries an error is a failed lookup, not an empty one.
func TestAnAddressLookupWithAnErrorFails(t *testing.T) {
	if addrs, err := childKeyAddressesFrom(&ImrResponse{Error: true, ErrorMsg: "SERVFAIL"}, nil); err == nil || len(addrs) != 0 {
		t.Errorf("an answer with Error set: %v, %v; want a failed lookup", addrs, err)
	}
	a := mustRR(t, "ns.provider.net. 3600 IN A 198.51.100.7")
	addrs, err := childKeyAddressesFrom(&ImrResponse{RRset: &core.RRset{Name: "ns.provider.net.", RRtype: dns.TypeA, RRs: []dns.RR{a}}}, nil)
	if err != nil || len(addrs) != 1 || addrs[0] != wProviderIP {
		t.Errorf("an answer: %v, %v; want [%s]", addrs, err, wProviderIP)
	}
	if addrs, err := childKeyAddressesFrom(&ImrResponse{Denial: cache.ContextNoErrNoAns}, nil); err != nil || len(addrs) != 0 {
		t.Errorf("a denial: %v, %v; want no addresses and no failure", addrs, err)
	}
}
