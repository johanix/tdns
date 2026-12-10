package tdns

import (
	"context"
	"errors"
	"sort"
	"strings"
	"testing"

	"github.com/johanix/tdns/v2/cache"
	"github.com/miekg/dns"
)

// via-ns (mechanism via-ns): draft-ietf-dnsop-delegation-mgmt-via-ddns-03
// §"When Child Nameservers Are In DNSSEC-signed Zones", the steps of RFC 9615
// §4.2 with KEY and _sig0key.
//
// #677: the signal names used to come from the child's apex NS RRset, read
// through the IMR cache. A stale cached RRset sent every attempt to the old
// nameservers, so a KEY that was published, correct and validating at the
// provider's signal name failed its bootstrap. The names come from the
// parent's own delegation of the child, without the nameservers inside the
// child, which have no signaling name.

const viaNsTestKey = "child.example. 3600 IN KEY 256 3 15 kR7NlEmXPWWDCFZmJqFhOJjHtBSKuLnCJHBTLzNJnUE="

var viaNsProviderName = signalOwnerName(signalPrefixSig0Key, cuChild, "ns.provider.net.")

// installParent puts zd into Zones under its name for the rest of the test.
func installParent(t *testing.T, zd *ZoneData) {
	t.Helper()
	Zones.Set(zd.ZoneName, zd)
	t.Cleanup(func() { Zones.Remove(zd.ZoneName) })
}

// oneNSParent is cuParentZone before the child added its provider: example.
// delegates child.example. to ns1.child.example. only, with no DS.
func oneNSParent(t *testing.T) *ZoneData {
	t.Helper()
	return newMapZone(cuParent, Primary, map[string][]dns.RR{
		cuParent: {
			mustRR(t, "example. 3600 IN SOA ns.example. h.example. 1 3600 600 604800 300"),
			mustRR(t, "example. 3600 IN NS ns.example."),
		},
		cuChild: {
			mustRR(t, "child.example. 3600 IN NS ns1.child.example."),
		},
	})
}

// dsParent is cuParentZone with a DS for the child: a child already signed and
// chained, re-keying.
func dsParent(t *testing.T) *ZoneData {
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
	})
}

// oneNSParentNamed is zone delegating child.<zone> to ns1.child.<zone> only,
// with no DS.
func oneNSParentNamed(t *testing.T, zone string) *ZoneData {
	t.Helper()
	child := "child." + zone
	return newMapZone(zone, Primary, map[string][]dns.RR{
		zone: {
			mustRR(t, zone+" 3600 IN SOA ns."+zone+" h."+zone+" 1 3600 600 604800 300"),
			mustRR(t, zone+" 3600 IN NS ns."+zone),
		},
		child: {
			mustRR(t, child+" 3600 IN NS ns1."+child),
		},
	})
}

func viaNsOnly() DelegationPolicy {
	return DelegationPolicy{Name: "test-via-ns", Mechanisms: []string{"via-ns"}, RequireDnssec: true}
}

func sortedNames(names []string) []string {
	out := append([]string(nil), names...)
	sort.Strings(out)
	return out
}

// viaNsWorld is cuParentZone's child as via-ns validates it: the offered key
// at the provider's signaling name, DNSSEC-validated, and the same KEY RRset
// at the apex from every address of every nameserver.
func viaNsWorld(t *testing.T) *keyWorld {
	t.Helper()
	w := newKeyWorld(t)
	w.signals[viaNsProviderName] = keyAnswer{key: viaNsTestKey, state: cache.ValidationStateSecure}
	w.servesEverywhere(insecureApex(viaNsTestKey))
	return w
}

// The names asked come from the parent's delegation. The nameserver inside
// the child has no signaling name and is not asked at one, but it is asked at
// the apex like every other: every address of every nameserver, the glue the
// parent holds and what the IMR finds for the rest.
func TestViaNsAsksTheSignalNamesOfTheParentsDelegation(t *testing.T) {
	installParent(t, cuParentZone(t))
	w := viaNsWorld(t)

	// A nil IMR on purpose: the NS set must come from the parent's zone data.
	method, reason := VerifyChildKey(context.Background(), cuChild, cuParent, viaNsTestKey, nil, viaNsOnly())

	apex, signals := w.asked()
	if got := strings.Join(signals, " "); got != viaNsProviderName {
		t.Errorf("via-ns asked %q, want only the provider's signal name %q: the nameserver"+
			" inside the child has no signaling name", got, viaNsProviderName)
	}
	if want := []string{wInChildV4, wInChildV6, wProviderIP}; strings.Join(sortedNames(apex), " ") != strings.Join(sortedNames(want), " ") {
		t.Errorf("asked %v at the apex, want every address of every nameserver %v", apex, want)
	}
	if method != sig0MethodViaNs || reason != nil {
		t.Errorf("method %q reason %v, want via-ns and accepted", method, reason)
	}
}

// A DS selects at-apex, which a policy of via-ns alone does not enable: final,
// and no signaling name is asked. The KEY at a signaling name is not
// evidence for a child the parent holds a DS for.
func TestADSRulesOutViaNs(t *testing.T) {
	installParent(t, dsParent(t))
	w := viaNsWorld(t)

	method, reason := VerifyChildKey(context.Background(), cuChild, cuParent, viaNsTestKey, nil, viaNsOnly())
	if method != "" || !errors.Is(reason, errChildKeyFinal) {
		t.Fatalf("method %q reason %v, want a final refusal", method, reason)
	}
	if !strings.Contains(reason.Error(), "at-apex") {
		t.Errorf("reason %q does not name the method a DS selects", reason)
	}
	if _, signals := w.asked(); len(signals) != 0 {
		t.Errorf("asked signaling names %v for a child with a DS", signals)
	}
}

// The lab failure from #677, replayed. The child adds its provider to the
// parent's delegation after the first attempt. The next attempt must ask the
// provider's signal name, because the delegation is read at every attempt,
// not captured once.
func TestViaNsSeesADelegationChangeAtTheNextAttempt(t *testing.T) {
	installParent(t, oneNSParent(t))
	w := viaNsWorld(t)
	ctx := context.Background()

	method, reason := VerifyChildKey(ctx, cuChild, cuParent, viaNsTestKey, nil, viaNsOnly())
	if method != "" {
		t.Fatal("fixture: verified before the delegation names the provider")
	}
	if errors.Is(reason, errChildKeyFinal) {
		t.Errorf("reason %v is final; the delegation may yet name a nameserver with a signaling name", reason)
	}
	if _, signals := w.asked(); len(signals) != 0 {
		t.Fatalf("first attempt asked %v; the only NS is inside the child", signals)
	}

	// The delegation update lands: the same zone, now naming the provider too.
	installParent(t, cuParentZone(t))

	method, reason = VerifyChildKey(ctx, cuChild, cuParent, viaNsTestKey, nil, viaNsOnly())
	if method != sig0MethodViaNs {
		t.Errorf("method %q (reason %v) after the delegation gained the provider; the attempt"+
			" must read the delegation as it is now", method, reason)
	}
}

// One DNSSEC-validated KEY is NOT enough any more. #677's second fix made one
// validated KEY at any one place the policy looked sufficient; in a
// multi-provider delegation that let either provider publish a key of its own
// and take over. Every signaling name has to hold the validated copy.
func TestViaNsNeedsTheKeyAtEverySignalingName(t *testing.T) {
	installParent(t, twoProviderParent(t))
	w := viaNsWorld(t)

	// The other provider denies, securely, that there is a KEY.
	method, reason := VerifyChildKey(context.Background(), cuChild, cuParent, viaNsTestKey, nil, viaNsOnly())
	if method != "" {
		t.Fatal("accepted a key that one of two signaling names does not hold")
	}
	if errors.Is(reason, errChildKeyFinal) || errors.Is(reason, errChildKeySilent) {
		t.Errorf("reason %v; want not yet: the other provider may yet publish it", reason)
	}
	if !strings.Contains(reason.Error(), vdOtherProviderName) {
		t.Errorf("reason %q does not name the signaling name that lacks the key", reason)
	}

	// Published there too: accepted.
	w.signals[vdOtherProviderName] = keyAnswer{key: viaNsTestKey, state: cache.ValidationStateSecure}
	if method, reason := VerifyChildKey(context.Background(), cuChild, cuParent, viaNsTestKey, nil, viaNsOnly()); method != sig0MethodViaNs {
		t.Errorf("method %q reason %v once both signaling names hold the key", method, reason)
	}
}

// What one signaling name or one apex answer can do to the verdict, with the
// key validated everywhere else.
func TestViaNsVerdicts(t *testing.T) {
	for _, tc := range []struct {
		name    string
		breakIt func(w *keyWorld)
		want    error // errChildKeyFinal, errChildKeySilent, or nil for not yet
		says    string
	}{
		{"a signaling copy is bogus", func(w *keyWorld) {
			w.signals[vdOtherProviderName] = keyAnswer{key: viaNsTestKey, state: cache.ValidationStateBogus}
		}, errChildKeyFinal, "DNSSEC-bogus"},
		{"a signaling copy is in an unsigned zone", func(w *keyWorld) {
			w.signals[vdOtherProviderName] = keyAnswer{key: viaNsTestKey, state: cache.ValidationStateInsecure}
		}, errChildKeyFinal, "unsigned zone"},
		{"a signaling lookup fails", func(w *keyWorld) {
			w.signals[vdOtherProviderName] = keyAnswer{err: errors.New("SERVFAIL")}
		}, errChildKeySilent, "SERVFAIL"},
		{"the signaling copies differ", func(w *keyWorld) {
			w.signals[vdOtherProviderName] = keyAnswer{key: vdOtherKey, state: cache.ValidationStateSecure}
		}, nil, "differ"},
		{"the signaling copies hold another key", func(w *keyWorld) {
			w.signals[viaNsProviderName] = keyAnswer{key: vdOtherKey, state: cache.ValidationStateSecure}
			w.signals[vdOtherProviderName] = keyAnswer{key: vdOtherKey, state: cache.ValidationStateSecure}
			w.servesEverywhere(insecureApex(vdOtherKey))
		}, nil, "does not contain the offered key"},
		{"one nameserver serves another KEY RRset at the apex", func(w *keyWorld) {
			w.apex[wOtherIP] = insecureApex(vdOtherKey)
		}, nil, "is not the one at the signaling names"},
		{"one nameserver does not answer at the apex", func(w *keyWorld) {
			w.apex[wOtherIP] = apexAnswer{silent: true}
		}, errChildKeySilent, "did not answer"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			installParent(t, twoProviderParent(t))
			w := viaNsWorld(t)
			w.signals[vdOtherProviderName] = keyAnswer{key: viaNsTestKey, state: cache.ValidationStateSecure}
			tc.breakIt(w)

			method, reason := VerifyChildKey(context.Background(), cuChild, cuParent, viaNsTestKey, nil, viaNsOnly())
			if method != "" || reason == nil {
				t.Fatalf("method %q reason %v, want refused", method, reason)
			}
			final, silent := errors.Is(reason, errChildKeyFinal), errors.Is(reason, errChildKeySilent)
			switch {
			case tc.want == errChildKeyFinal && !final,
				tc.want == errChildKeySilent && (!silent || final),
				tc.want == nil && (final || silent):
				t.Errorf("reason %v: final=%v silent=%v, want %v", reason, final, silent, tc.want)
			}
			if !strings.Contains(reason.Error(), tc.says) {
				t.Errorf("reason %q does not say %q", reason, tc.says)
			}
		})
	}
}

// With no authoritative delegation, or none of its nameservers usable, there
// are no names to build, and the child's apex NS is not an acceptable
// substitute. Nothing is asked, and nothing is accepted.
func TestViaNsAsksNothingWithoutAnAuthoritativeDelegation(t *testing.T) {
	installParent(t, cuParentZone(t))
	installParent(t, oneNSParentNamed(t, "inside.example."))

	for _, tc := range []struct {
		name, child, parent string
	}{
		{"no delegating zone named", cuChild, ""},
		{"delegating zone not held here", cuChild, "elsewhere.example."},
		{"held zone does not delegate the child", "stranger.example.", cuParent},
		{"the child named as its own parent", cuChild, cuChild},
		{"every NS inside the child and no DS", "child.inside.example.", "inside.example."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := viaNsWorld(t)
			method, _ := VerifyChildKey(context.Background(), tc.child, tc.parent, viaNsTestKey, nil, viaNsOnly())
			if apex, signals := w.asked(); len(signals) != 0 || len(apex) != 0 {
				t.Errorf("asked signaling names %v and apex addresses %v with no authoritative delegation", signals, apex)
			}
			if method != "" {
				t.Error("verified a key without asking anything")
			}
		})
	}
}

// The policy and the delegation come from the same zone. An empty parent
// resolves to the closest enclosing zone held here for both; a named parent not
// held here keeps its name, so verification reports it rather than quietly
// using some other zone's delegation.
func TestChildKeyPolicyNamesTheZoneItsPolicyCameFrom(t *testing.T) {
	parent := cuParentZone(t)
	pol := DelegationPolicy{Name: "from-example", Mechanisms: []string{"via-ns"}, RequireDnssec: true}
	parent.DelegationPolicy = &pol
	installParent(t, parent)

	for _, tc := range []struct {
		name, parentIn, wantParent, wantPolicy string
	}{
		{"named and held", cuParent, cuParent, "from-example"},
		{"not named: the enclosing zone", "", cuParent, "from-example"},
		{"named, not held: default policy, name kept", "elsewhere.example.", "elsewhere.example.",
			compiledDefaultDelegationPolicy().Name},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gotPol, gotParent := childKeyPolicy(cuChild, tc.parentIn)
			if gotParent != tc.wantParent {
				t.Errorf("delegating zone %q, want %q", gotParent, tc.wantParent)
			}
			if gotPol.Name != tc.wantPolicy {
				t.Errorf("policy %q, want %q", gotPol.Name, tc.wantPolicy)
			}
		})
	}
}
