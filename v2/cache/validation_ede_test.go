/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */
package cache

import (
	"context"
	"crypto"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

// Why a validation failed is told with the verdict: a Bogus answer carries
// the RFC 8914 code that says why (#1218, #1219, #813), and an authenticated
// DS with no DNSKEY to match it makes the data below it Bogus, not
// Indeterminate (#1232).

// kidKey is a key of secKid that the resolver does not hold: only the DS
// sec.example. holds for kid can make it trusted.
func kidKey(t *testing.T, flags uint16) *zoneKey {
	t.Helper()
	k := &dns.DNSKEY{Hdr: dns.RR_Header{Name: secKid, Rrtype: dns.TypeDNSKEY, Class: dns.ClassINET, Ttl: 300},
		Flags: flags, Protocol: 3, Algorithm: dns.ED25519}
	p, err := generateSigningKey(k, 256)
	if err != nil {
		t.Fatal(err)
	}
	return &zoneKey{zone: secKid, key: k, priv: p.(crypto.Signer)}
}

// kidWithDS is a cache that holds sec.example. Secure, and ds, sec.example.'s DS
// for kid, as validated Secure. A fetch of kid's DNSKEY RRset gets dnskey; one
// that is nil gets no answer.
func kidWithDS(t *testing.T, ds *dns.DS, dnskey *core.RRset) *RRsetCacheT {
	t.Helper()
	return kidWithDSRRs(t, []dns.RR{ds}, dnskey)
}

// kidWithDSRRs is kidWithDS with ds as kid's DS RRset. With none, the cache
// holds no DS for kid, and a fetch of it gets no answer.
func kidWithDSRRs(t *testing.T, ds []dns.RR, dnskey *core.RRset) *RRsetCacheT {
	t.Helper()
	rrcache, _ := secCache(t)
	if len(ds) > 0 {
		rrcache.Set(secKid, dns.TypeDS, &CachedRRset{Name: secKid, RRtype: dns.TypeDS, Context: ContextAnswer,
			State: ValidationStateSecure, Expiration: time.Now().Add(5 * time.Minute),
			RRset: &core.RRset{Name: secKid, Class: dns.ClassINET, RRtype: dns.TypeDS, RRs: ds}})
	}
	withFetch(rrcache, func(_ context.Context, qname string, qtype uint16) (*core.RRset, error) {
		if dnskey != nil && core.EqualNames(qname, secKid) && qtype == dns.TypeDNSKEY {
			return dnskey, nil
		}
		return nil, errors.New("no answer")
	})
	return rrcache
}

// withoutKey is rrset with key's record taken out and its RRSIGs kept: a key
// removed from the RRset after it was signed.
func withoutKey(rrset *core.RRset, key *dns.DNSKEY) *core.RRset {
	out := &core.RRset{Name: rrset.Name, Class: rrset.Class, RRtype: rrset.RRtype, RRSIGs: rrset.RRSIGs}
	for _, rr := range rrset.RRs {
		if dk, ok := rr.(*dns.DNSKEY); !ok || dk.KeyTag() != key.KeyTag() {
			out.RRs = append(out.RRs, rr)
		}
	}
	return out
}

// withSigsOf is rrset with the RRSIGs of other: a signature made over other
// records.
func withSigsOf(rrset, other *core.RRset) *core.RRset {
	return &core.RRset{Name: rrset.Name, Class: rrset.Class, RRtype: rrset.RRtype, RRs: rrset.RRs, RRSIGs: other.RRSIGs}
}

// claimingAlgorithm is rrset with its RRSIGs claiming algorithm alg.
func claimingAlgorithm(rrset *core.RRset, alg uint8) *core.RRset {
	out := &core.RRset{Name: rrset.Name, Class: rrset.Class, RRtype: rrset.RRtype, RRs: rrset.RRs}
	for _, rr := range rrset.RRSIGs {
		sig := dns.Copy(rr).(*dns.RRSIG)
		sig.Algorithm = alg
		out.RRSIGs = append(out.RRSIGs, sig)
	}
	return out
}

// THE DEFECTS. kid is signed, and sec.example. holds an authenticated DS for it,
// so data in kid that does not validate is Bogus (RFC 4035 section 4.3), and
// the verdict carries the code that says why. Through kid's keys it came out
// Indeterminate (#1232), served with EDE 5 as if the chain could not be built
// (#1218, #813); and a failure of the answer's own signature carried no code,
// served as EDE 6 where RFC 8914 has a more specific one (#1219, #813).
// Indeterminate stays for a chain that cannot be built: a DNSKEY fetch that
// gets no answer.
func TestValidateAnswerSaysWhyItIsBogus(t *testing.T) {
	ksk, zsk := kidKey(t, 257), kidKey(t, 256)
	ds := ksk.key.ToDS(dns.SHA256)
	otherDS := kidKey(t, 257).key.ToDS(dns.SHA256)
	expired := [2]time.Time{time.Now().Add(-2 * time.Hour), time.Now().Add(-time.Hour)}
	notYet := [2]time.Time{time.Now().Add(time.Hour), time.Now().Add(2 * time.Hour)}

	keys := ksk.sign(t, ksk.key, zsk.key)
	www := func() dns.RR { return rrFrom(t, kidWWW+" 300 IN A 192.0.2.7") }
	byZSK := zsk.sign(t, www())

	cases := []struct {
		name   string
		ds     *dns.DS
		dnskey *core.RRset
		answer *core.RRset
		state  ValidationState
		ede    uint16
	}{
		{"no DNSKEY matches the DS (#1232)", otherDS, keys, byZSK, ValidationStateBogus, 9},
		{"the signature over the DNSKEY RRset has expired (#813)", ds,
			ksk.signAt(t, expired[0], expired[1], ksk.key, zsk.key), byZSK, ValidationStateBogus, 7},
		{"the signature over the DNSKEY RRset is not valid yet", ds,
			ksk.signAt(t, notYet[0], notYet[1], ksk.key, zsk.key), byZSK, ValidationStateBogus, 8},
		{"a key was removed from the DNSKEY RRset after it was signed (#1218)", ds,
			withoutKey(keys, zsk.key), byZSK, ValidationStateBogus, 6},
		{"the DNSKEY RRset has no RRSIGs", ds, unsigned(ksk.key, zsk.key), byZSK, ValidationStateBogus, 10},
		// A key the validated DNSKEY RRset does not hold yet is a gap in the
		// chain, as in a key rollover the cached RRset has not caught up with:
		// Indeterminate, validated again when served.
		{"the DNSKEY RRset holds no key with the answer's key tag", ds, ksk.sign(t, ksk.key), byZSK, ValidationStateIndeterminate, 0},
		{"the answer's signature has expired (#813)", ds, keys,
			zsk.signAt(t, expired[0], expired[1], www()), ValidationStateBogus, 7},
		{"the answer's signature is not valid yet", ds, keys,
			zsk.signAt(t, notYet[0], notYet[1], www()), ValidationStateBogus, 8},
		{"the answer's signature does not verify", ds, keys,
			withSigsOf(unsigned(www()), zsk.sign(t, rrFrom(t, kidWWW+" 300 IN A 192.0.2.8"))), ValidationStateBogus, 6},
		{"the DNSKEY fetch gets no answer", ds, nil, byZSK, ValidationStateIndeterminate, 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			rrcache := kidWithDS(t, c.ds, c.dnskey)
			v, err := rrcache.ValidateAnswer(context.Background(), c.answer, nil)
			if err != nil {
				t.Fatalf("ValidateAnswer: %v", err)
			}
			if v.State != c.state || v.EDECode != c.ede {
				t.Errorf("%s, EDE %d (%q); want %s, EDE %d",
					ValidationStateToString[v.State], v.EDECode, v.EDEText, ValidationStateToString[c.state], c.ede)
			}
		})
	}
}

// An RRSIG that claims an algorithm the resolver cannot verify is EDE 1,
// Unsupported DNSKEY Algorithm (#1219): the answer is Bogus either way, the
// code tells the operator why.
func TestValidateAnswerUnsupportedAlgorithmIsEDE1(t *testing.T) {
	SetAlgorithmSupported(func(alg uint8) bool { return alg != dns.RSAMD5 })
	t.Cleanup(func() { SetAlgorithmSupported(nil) })
	ksk, zsk := kidKey(t, 257), kidKey(t, 256)
	rrcache := kidWithDS(t, ksk.key.ToDS(dns.SHA256), ksk.sign(t, ksk.key, zsk.key))

	answer := claimingAlgorithm(zsk.sign(t, rrFrom(t, kidWWW+" 300 IN A 192.0.2.7")), dns.RSAMD5)
	v, err := rrcache.ValidateAnswer(context.Background(), answer, nil)
	if err != nil {
		t.Fatalf("ValidateAnswer: %v", err)
	}
	if v.State != ValidationStateBogus || v.EDECode != 1 {
		t.Errorf("%s, EDE %d (%q); want bogus, EDE 1", ValidationStateToString[v.State], v.EDECode, v.EDEText)
	}
}

// withAlgorithm is a copy of key that claims algorithm alg: the key as a zone
// that signs with alg publishes it. Its key tag is its own.
func withAlgorithm(key *dns.DNSKEY, alg uint8) *dns.DNSKEY {
	c := dns.Copy(key).(*dns.DNSKEY)
	c.Algorithm = alg
	return c
}

// signedAs is rrset with each of its RRSIGs claiming key's algorithm and key
// tag. They were made with another key, and do not verify by key.
func signedAs(rrset *core.RRset, key *dns.DNSKEY) *core.RRset {
	out := &core.RRset{Name: rrset.Name, Class: rrset.Class, RRtype: rrset.RRtype, RRs: rrset.RRs}
	for _, rr := range rrset.RRSIGs {
		sig := dns.Copy(rr).(*dns.RRSIG)
		sig.Algorithm, sig.KeyTag = key.Algorithm, key.KeyTag()
		out.RRSIGs = append(out.RRSIGs, sig)
	}
	return out
}

// A DNSKEY RRset whose signature by the key its DS or trust anchor names is
// made with an algorithm the resolver cannot verify is Bogus with EDE 1,
// Unsupported DNSKEY Algorithm, as a signature over data is. It was EDE 6,
// and a failure of the keys is served for every name in the zone. kid's DS
// RRset also holds a DS the resolver can use, for a key the RRset does not
// hold, so kid is no insecure delegation (RFC 4035 section 5.2). When a DS
// the resolver can use names a key in the RRset whose signature does not
// verify, that failure says more than one the resolver cannot check: EDE 6.
func TestADNSKEYRRsetSignedWithAnUnsupportedAlgorithmIsEDE1(t *testing.T) {
	SetAlgorithmSupported(func(alg uint8) bool { return alg != dns.ED448 })
	t.Cleanup(func() { SetAlgorithmSupported(nil) })
	ksk, zsk, other := kidKey(t, 257), kidKey(t, 256), kidKey(t, 257)
	kskX, zskX := withAlgorithm(ksk.key, dns.ED448), withAlgorithm(zsk.key, dns.ED448)
	keys := signedAs(ksk.sign(t, kskX, zskX), kskX)
	withOther := &core.RRset{Name: secKid, Class: dns.ClassINET, RRtype: dns.TypeDNSKEY,
		RRs:    []dns.RR{kskX, zskX, other.key},
		RRSIGs: append(slices.Clone(keys.RRSIGs), other.sign(t, kskX, zskX).RRSIGs...)}
	answer := signedAs(zsk.sign(t, rrFrom(t, kidWWW+" 300 IN A 192.0.2.7")), zskX)
	usable := kidKey(t, 257).key.ToDS(dns.SHA256)

	cases := []struct {
		name   string
		ds     []dns.RR
		anchor bool
		dnskey *core.RRset
		ede    uint16
	}{
		{"a DS names the key", []dns.RR{kskX.ToDS(dns.SHA256), usable}, false, keys, dns.ExtendedErrorCodeUnsupportedDNSKEYAlgorithm},
		{"a trust anchor key", nil, true, keys, dns.ExtendedErrorCodeUnsupportedDNSKEYAlgorithm},
		{"and a usable DS names a key whose signature does not verify",
			[]dns.RR{kskX.ToDS(dns.SHA256), other.key.ToDS(dns.SHA256)}, false, withOther, dns.ExtendedErrorCodeDNSBogus},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			rrcache := kidWithDSRRs(t, c.ds, c.dnskey)
			if c.anchor {
				rrcache.AddTrustAnchorKey(secKid, kskX)
			}
			v, err := rrcache.ValidateAnswer(context.Background(), answer, nil)
			if err != nil {
				t.Fatalf("ValidateAnswer: %v", err)
			}
			if v.State != ValidationStateBogus || v.EDECode != c.ede {
				t.Errorf("%s, EDE %d (%q); want bogus, EDE %d", ValidationStateToString[v.State], v.EDECode, v.EDEText, c.ede)
			}
		})
	}
}

// Unsigned data from a zone held Secure had its RRSIGs stripped: EDE 10, RRSIGs
// Missing (#1219).
func TestValidateAnswerStrippedRRSIGsIsEDE10(t *testing.T) {
	rrcache, k := secCache(t)
	seedDSDenial(t, rrcache, secWWW, k.sign(t, soaFor(t, secZone)),
		k.sign(t, rrFrom(t, secWWW+" 300 IN NSEC zzz."+secZone+" A RRSIG NSEC")))

	v, err := rrcache.ValidateAnswer(context.Background(), unsigned(rrFrom(t, secWWW+" 300 IN A 192.0.2.1")), nil)
	if err != nil {
		t.Fatalf("ValidateAnswer: %v", err)
	}
	if v.State != ValidationStateBogus || v.EDECode != 10 {
		t.Errorf("%s, EDE %d (%q); want bogus, EDE 10", ValidationStateToString[v.State], v.EDECode, v.EDEText)
	}
}

// A lone signature through keys that do not match the DS fails, and another
// signature that validates still makes the RRset Secure (#1232).
func TestAnotherSignatureValidatesPastADNSKEYThatMatchesNoDS(t *testing.T) {
	ksk, zsk := kidKey(t, 257), kidKey(t, 256)
	rrcache := kidWithDS(t, kidKey(t, 257).key.ToDS(dns.SHA256), ksk.sign(t, ksk.key, zsk.key))
	parent := newZoneKey(t, rrcache, secZone, false)

	www := rrFrom(t, kidWWW+" 300 IN A 192.0.2.7")
	answer := zsk.sign(t, www)
	answer.RRSIGs = append(answer.RRSIGs, parent.sign(t, www).RRSIGs...)
	v, err := rrcache.ValidateAnswer(context.Background(), answer, nil)
	if err != nil {
		t.Fatalf("ValidateAnswer: %v", err)
	}
	if v.State != ValidationStateSecure || v.EDECode != 0 {
		t.Errorf("%s, EDE %d; want secure: the second signature validates", ValidationStateToString[v.State], v.EDECode)
	}
}

// sigsNaming is a copy of the RRSIGs of rrset that name signer as their
// signer. They do not verify by any key of signer's.
func sigsNaming(rrset *core.RRset, signer string) []dns.RR {
	var sigs []dns.RR
	for _, rr := range rrset.RRSIGs {
		sig := dns.Copy(rr).(*dns.RRSIG)
		sig.SignerName = signer
		sigs = append(sigs, sig)
	}
	return sigs
}

// A signature by a signer whose zone is held Indeterminate is a gap in the
// chain, and the signatures after it are still tried: one that validates
// makes the RRset Secure, and a failure stands, here kid's keys that match no
// DS, EDE 9, whichever came first. The signer held Indeterminate ended the
// validation as Indeterminate, and the RRset was served EDE 5. The gap's
// signer is the owner itself, the one name below kid that can sign it.
func TestASignerHeldIndeterminateDoesNotEndTheValidation(t *testing.T) {
	ksk, zsk := kidKey(t, 257), kidKey(t, 256)
	keys := ksk.sign(t, ksk.key, zsk.key)
	www := rrFrom(t, kidWWW+" 300 IN A 192.0.2.7")
	byZSK := zsk.sign(t, www)
	gap := sigsNaming(byZSK, kidWWW)

	cases := []struct {
		name  string
		ds    *dns.DS
		sigs  []dns.RR
		state ValidationState
		ede   uint16
	}{
		{"keys that match no DS, then the gap", kidKey(t, 257).key.ToDS(dns.SHA256),
			slices.Concat(byZSK.RRSIGs, gap), ValidationStateBogus, dns.ExtendedErrorCodeDNSKEYMissing},
		{"the gap, then keys that match no DS", kidKey(t, 257).key.ToDS(dns.SHA256),
			slices.Concat(gap, byZSK.RRSIGs), ValidationStateBogus, dns.ExtendedErrorCodeDNSKEYMissing},
		{"the gap, then a signature that validates", ksk.key.ToDS(dns.SHA256),
			slices.Concat(gap, byZSK.RRSIGs), ValidationStateSecure, 0},
		{"the gap alone", ksk.key.ToDS(dns.SHA256), gap, ValidationStateIndeterminate, 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			rrcache := kidWithDS(t, c.ds, keys)
			rrcache.ZoneMap.Set(kidWWW, &Zone{ZoneName: kidWWW, State: ValidationStateIndeterminate})
			answer := unsigned(www)
			answer.RRSIGs = c.sigs
			v, err := rrcache.ValidateAnswer(context.Background(), answer, nil)
			if err != nil {
				t.Fatalf("ValidateAnswer: %v", err)
			}
			if v.State != c.state || v.EDECode != c.ede {
				t.Errorf("%s, EDE %d (%q); want %s, EDE %d",
					ValidationStateToString[v.State], v.EDECode, v.EDEText, ValidationStateToString[c.state], c.ede)
			}
		})
	}
}

// A signer found to be a gap in the chain has its other signatures passed
// over, and the Indeterminate mark fetchSignerKeys leaves on its new zone
// entry is not read: read, it starts the entry's recheck clock then, not at
// its first real read (markZoneState). kid's keys validate Indeterminate
// here, with no DS for kid cached and none to be fetched, and two RRSIGs by
// kid are over the answer.
func TestASignerFoundToBeAGapIsNotTriedAgain(t *testing.T) {
	ksk, zsk := kidKey(t, 257), kidKey(t, 256)
	answer := zsk.sign(t, rrFrom(t, kidWWW+" 300 IN A 192.0.2.7"))
	answer.RRSIGs = append(answer.RRSIGs, copiesOf(answer.RRSIGs[0], 1)...)
	rrcache := kidWithDSRRs(t, nil, ksk.sign(t, ksk.key, zsk.key))

	v, err := rrcache.ValidateAnswer(context.Background(), answer, nil)
	if err != nil || v.State != ValidationStateIndeterminate {
		t.Fatalf("ValidateAnswer: %s, error %v; want indeterminate", ValidationStateToString[v.State], err)
	}
	z, ok := rrcache.ZoneMap.Get(secKid)
	if !ok {
		t.Fatalf("%s has no zone entry after its keys validated indeterminate", secKid)
	}
	z.mu.Lock()
	state, since := z.State, z.stateSince
	z.mu.Unlock()
	if state != ValidationStateIndeterminate || !since.IsZero() {
		t.Errorf("%s is %s, its recheck clock started %v; want indeterminate, the clock not started: kid's second RRSIG was tried",
			secKid, ValidationStateToString[state], !since.IsZero())
	}
}

// When every signature over an RRset fails, a code they all give stands, a
// signature the resolver cannot check (EDE 1) gives way to one it could, and
// different codes make DNSSEC Bogus.
func TestValidateAnswerSaysWhyEverySignatureFailed(t *testing.T) {
	SetAlgorithmSupported(func(alg uint8) bool { return alg != dns.RSAMD5 })
	t.Cleanup(func() { SetAlgorithmSupported(nil) })
	ksk, zsk := kidKey(t, 257), kidKey(t, 256)
	expired := [2]time.Time{time.Now().Add(-2 * time.Hour), time.Now().Add(-time.Hour)}
	www := func() dns.RR { return rrFrom(t, kidWWW+" 300 IN A 192.0.2.7") }
	sigs := map[string][]dns.RR{
		"expired":     zsk.signAt(t, expired[0], expired[1], www()).RRSIGs,
		"algorithm 1": claimingAlgorithm(zsk.sign(t, www()), dns.RSAMD5).RRSIGs,
		"no verify":   zsk.sign(t, rrFrom(t, kidWWW+" 300 IN A 192.0.2.8")).RRSIGs,
	}
	cases := []struct {
		sigs []string
		ede  uint16
	}{
		{[]string{"expired", "expired"}, 7},
		{[]string{"algorithm 1", "expired"}, 7},
		{[]string{"expired", "algorithm 1"}, 7},
		{[]string{"algorithm 1", "algorithm 1"}, 1},
		{[]string{"expired", "no verify"}, 6},
	}
	for _, c := range cases {
		t.Run(strings.Join(c.sigs, ", "), func(t *testing.T) {
			rrcache := kidWithDS(t, ksk.key.ToDS(dns.SHA256), ksk.sign(t, ksk.key, zsk.key))
			answer := unsigned(www())
			for _, s := range c.sigs {
				answer.RRSIGs = append(answer.RRSIGs, sigs[s]...)
			}
			v, err := rrcache.ValidateAnswer(context.Background(), answer, nil)
			if err != nil {
				t.Fatalf("ValidateAnswer: %v", err)
			}
			if v.State != ValidationStateBogus || v.EDECode != c.ede {
				t.Errorf("%s, EDE %d (%q); want bogus, EDE %d", ValidationStateToString[v.State], v.EDECode, v.EDEText, c.ede)
			}
		})
	}
}

// An answer synthesized from a wildcard, whose own signature validates, is
// Bogus when an NSEC of its proof does not validate, for the reason the NSEC
// does not: an expired signature over it is EDE 7. That reason was dropped,
// and the answer was Bogus with no code, served as EDE 6. A proof over the
// NSEC3 iteration limit still makes the answer Insecure with EDE 27.
func TestAWildcardAnswerWhoseProofFailsSaysWhy(t *testing.T) {
	expired := [2]time.Time{time.Now().Add(-2 * time.Hour), time.Now().Add(-time.Hour)}
	notYet := [2]time.Time{time.Now().Add(time.Hour), time.Now().Add(2 * time.Hour)}
	cases := []struct {
		name      string
		authority func(t *testing.T, k *zoneKey) []*core.RRset
		state     ValidationState
		ede       uint16
	}{
		{"the signature over the NSEC has expired", func(t *testing.T, k *zoneKey) []*core.RRset {
			return []*core.RRset{k.sign(t, soaFor(t, secZone)), k.signAt(t, expired[0], expired[1], rrFrom(t, wcCover))}
		}, ValidationStateBogus, 7},
		{"the signature over the NSEC is not valid yet", func(t *testing.T, k *zoneKey) []*core.RRset {
			return []*core.RRset{k.sign(t, soaFor(t, secZone)), k.signAt(t, notYet[0], notYet[1], rrFrom(t, wcCover))}
		}, ValidationStateBogus, 8},
		{"the NSEC3 is over the iteration limit", func(t *testing.T, k *zoneKey) []*core.RRset {
			return []*core.RRset{k.sign(t, synthNSEC3(secZone, wcNC, true, 0, DefaultNSEC3MaxIterations+1, ""))}
		}, ValidationStateInsecure, edeUnsupportedNSEC3Iterations},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			rrcache, k := secCache(t)
			v, err := rrcache.ValidateAnswer(context.Background(), wcA(t, k), c.authority(t, k))
			if err != nil {
				t.Fatalf("ValidateAnswer: %v", err)
			}
			if v.State != c.state || v.EDECode != c.ede {
				t.Errorf("%s, EDE %d (%q); want %s, EDE %d", ValidationStateToString[v.State], v.EDECode, v.EDEText,
					ValidationStateToString[c.state], c.ede)
			}
		})
	}
}

// A denial whose SOA is signed and whose NSEC came without an RRSIG is Bogus
// with EDE 10, RRSIGs Missing: the NSEC is an RRset a signature was expected
// over (RFC 8914 section 4.11). The signed SOA made the denial count as
// signed, the unsigned NSEC was skipped, and the denial was Bogus with no
// code. A proof that its signed records make stands beside an unsigned NSEC.
func TestADenialWithAnUnsignedNSECSaysRRSIGsMissing(t *testing.T) {
	const qname = "b." + secZone
	apex := secZone + " 300 IN NSEC a." + secZone + " SOA NS RRSIG NSEC DNSKEY" // covers *.sec.example.
	cover := "a." + secZone + " 300 IN NSEC c." + secZone + " A RRSIG NSEC"     // covers b.sec.example.
	stray := "x." + secZone + " 300 IN NSEC z." + secZone + " A RRSIG NSEC"
	cases := []struct {
		name      string
		authority func(t *testing.T, k *zoneKey) []*core.RRset
		state     ValidationState
		ede       uint16
	}{
		{"the only NSEC has no RRSIG", func(t *testing.T, k *zoneKey) []*core.RRset {
			return []*core.RRset{k.sign(t, soaFor(t, secZone)), unsigned(rrFrom(t, cover))}
		}, ValidationStateBogus, 10},
		{"the NSEC that covers the name has no RRSIG", func(t *testing.T, k *zoneKey) []*core.RRset {
			return []*core.RRset{k.sign(t, soaFor(t, secZone)), k.sign(t, rrFrom(t, apex)), unsigned(rrFrom(t, cover))}
		}, ValidationStateBogus, 10},
		{"a proof that validates, beside an unsigned NSEC", func(t *testing.T, k *zoneKey) []*core.RRset {
			return []*core.RRset{k.sign(t, soaFor(t, secZone)), k.sign(t, rrFrom(t, apex)), k.sign(t, rrFrom(t, cover)),
				unsigned(rrFrom(t, stray))}
		}, ValidationStateSecure, 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			rrcache, k := secCache(t)
			v, _ := rrcache.ValidateDenial(context.Background(), qname, dns.TypeA, dns.RcodeNameError, c.authority(t, k))
			if v.State != c.state || v.EDECode != c.ede {
				t.Errorf("%s, EDE %d (%q); want %s, EDE %d", ValidationStateToString[v.State], v.EDECode, v.EDEText,
					ValidationStateToString[c.state], c.ede)
			}
		})
	}
}

// A signed NSEC at the name, or an NSEC3 that matches it, that shows it
// exists, or that lists the type asked for or a CNAME, disproves the
// denial, and that is why the denial is Bogus: DNSSEC Bogus, with that
// record named. It was Bogus with no code, and beside an unrelated unsigned
// NSEC or NSEC3 of the zone with EDE 10, RRSIGs Missing, for a record whose
// signature would change nothing. The server's answer fails, and the error
// says so (Disproved).
func TestADenialThatASignedNSECDisprovesSaysSo(t *testing.T) {
	const qname = "a." + secZone
	lists := func(types string) dns.RR {
		return rrFrom(t, qname+" 300 IN NSEC c."+secZone+" "+types+" RRSIG NSEC")
	}
	matches := func(types ...uint16) dns.RR { return synthNSEC3(secZone, qname, false, 0, 0, "", types...) }
	n3 := synthNSEC3(secZone, qname, false, 0, 0, "").Hdr.Name
	stray := rrFrom(t, "x."+secZone+" 300 IN NSEC z."+secZone+" A RRSIG NSEC")
	stray3 := synthNSEC3(secZone, "x."+secZone, false, 0, 0, "", dns.TypeA, dns.TypeRRSIG)
	cases := []struct {
		name   string
		rcode  uint8
		rr     dns.RR
		stray  dns.RR
		naming string
	}{
		{"the NSEC at the name lists the type", dns.RcodeSuccess, lists("A"), stray, "the NSEC at " + qname},
		{"the NSEC at the name lists a CNAME", dns.RcodeSuccess, lists("CNAME"), stray, "the NSEC at " + qname},
		{"the NSEC at the name shows that it exists", dns.RcodeNameError, lists("TXT"), stray, "the NSEC at " + qname},
		{"the NSEC3 matching the name lists the type", dns.RcodeSuccess, matches(dns.TypeA, dns.TypeRRSIG), stray3, "the NSEC3 at " + n3},
		{"the NSEC3 matching the name lists a CNAME", dns.RcodeSuccess, matches(dns.TypeCNAME, dns.TypeRRSIG), stray3, "the NSEC3 at " + n3},
		{"the NSEC3 matching the name shows that it exists", dns.RcodeNameError, matches(dns.TypeTXT, dns.TypeRRSIG), stray3, "the NSEC3 at " + n3},
	}
	for _, c := range cases {
		for _, withStray := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/unsigned record beside it %v", c.name, withStray), func(t *testing.T) {
				rrcache, k := secCache(t)
				auth := []*core.RRset{k.sign(t, soaFor(t, secZone)), k.sign(t, c.rr)}
				if withStray {
					auth = append(auth, unsigned(c.stray))
				}
				v, err := rrcache.ValidateDenial(context.Background(), qname, dns.TypeA, c.rcode, auth)
				if v.State != ValidationStateBogus || v.EDECode != dns.ExtendedErrorCodeDNSBogus || !strings.Contains(v.EDEText, c.naming) || !v.Disproved {
					t.Errorf("%s, EDE %d (%q), disproved %v; want bogus, EDE 6, naming %s, disproved",
						ValidationStateToString[v.State], v.EDECode, v.EDEText, v.Disproved, c.naming)
				}
				// The server's answer fails: the error has the next server
				// asked (handleNegative).
				if err == nil {
					t.Errorf("no error with the disproved denial; want one")
				}
			})
		}
	}
}

// An NSEC3 that matches the name and disproves nothing leaves the denial as
// it was: the zone cut seen from the zone above, for a type other than DS,
// and an RFC 9824 compact denial, NXNAME, which says that the name does not
// exist (nsec3Disproof).
func TestAnNSEC3MatchThatDisprovesNothingIsNotDisproved(t *testing.T) {
	const qname = "a." + secZone
	cases := []struct {
		name  string
		types []uint16
	}{
		{"the zone cut, without DS", []uint16{dns.TypeNS, dns.TypeRRSIG}},
		{"the zone cut, with DS", []uint16{dns.TypeNS, dns.TypeDS, dns.TypeRRSIG}},
		{"a compact denial", []uint16{dns.TypeRRSIG, dns.TypeNSEC3, dns.TypeNXNAME}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			rrcache, k := secCache(t)
			auth := []*core.RRset{k.sign(t, soaFor(t, secZone)), k.sign(t, synthNSEC3(secZone, qname, false, 0, 0, "", c.types...))}
			v, _ := rrcache.ValidateDenial(context.Background(), qname, dns.TypeA, dns.RcodeNameError, auth)
			if v.Disproved || v.EDECode == dns.ExtendedErrorCodeDNSBogus {
				t.Errorf("%s, EDE %d (%q), disproved %v; want it not disproved",
					ValidationStateToString[v.State], v.EDECode, v.EDEText, v.Disproved)
			}
		})
	}
}
