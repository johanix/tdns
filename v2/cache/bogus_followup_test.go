/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */
package cache

import (
	"context"
	"testing"
	"time"

	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

// copiesOf is n copies of sig that do not verify: each claims another
// expiration than the one it was made with.
func copiesOf(sig dns.RR, n int) []dns.RR {
	var out []dns.RR
	for i := range n {
		c := dns.Copy(sig).(*dns.RRSIG)
		c.Expiration += uint32(i + 1)
		out = append(out, c)
	}
	return out
}

// An answer whose signer's keys fail validation costs one verification for
// each DS of the signer's zone, however many RRSIGs are over the answer, and
// however many are over the keys. Telling which EDE to serve verified every
// RRSIG over the DNSKEY RRset by every key a DS named, and since #1232 makes
// a failed key a failure that is not final, each RRSIG over the answer had
// the keys fetched and validated again: M x N verifications, on a path a
// zone's owner controls (KeyTrap, CVE-2023-50387). The EDE is now the one
// the validation's own checks found, and the keys are validated once per
// validation.
func TestKeysThatFailCostOneVerificationPerDS(t *testing.T) {
	ksk, zsk := kidKey(t, 257), kidKey(t, 256)
	keys := ksk.sign(t, ksk.key, zsk.key)
	keys.RRSIGs = copiesOf(keys.RRSIGs[0], 50) // none verifies

	answer := zsk.sign(t, rrFrom(t, kidWWW+" 300 IN A 192.0.2.7"))
	answer.RRSIGs = append(answer.RRSIGs, copiesOf(answer.RRSIGs[0], 49)...)

	rrcache := kidWithDS(t, ksk.key.ToDS(dns.SHA256), keys)
	before := signatureVerifications.Load()
	v, err := rrcache.ValidateAnswer(context.Background(), answer, nil)
	n := signatureVerifications.Load() - before
	if err != nil {
		t.Fatalf("ValidateAnswer: %v", err)
	}
	if v.State != ValidationStateBogus || v.EDECode != dns.ExtendedErrorCodeDNSBogus {
		t.Errorf("%s, EDE %d (%q); want bogus, EDE 6", ValidationStateToString[v.State], v.EDECode, v.EDEText)
	}
	if n != 1 {
		t.Errorf("%d signature verifications for 50 RRSIGs over the answer and 50 over the keys; want 1, by the key the DS names", n)
	}
}

// The reason a DNSKEY RRset is Bogus is the first RRSIG by the key its DS
// names, as the validation checks it: one that does not verify is EDE 6, even
// when a later RRSIG by the same key would verify and has expired.
func TestTheDNSKEYReasonIsTheValidationsOwn(t *testing.T) {
	ksk, zsk := kidKey(t, 257), kidKey(t, 256)
	expired := [2]time.Time{time.Now().Add(-2 * time.Hour), time.Now().Add(-time.Hour)}
	byKSK := ksk.signAt(t, expired[0], expired[1], ksk.key, zsk.key)

	for _, c := range []struct {
		name string
		sigs []dns.RR
		ede  uint16
	}{
		{"expired", byKSK.RRSIGs, dns.ExtendedErrorCodeSignatureExpired},
		{"one that does not verify, then expired", append(copiesOf(byKSK.RRSIGs[0], 1), byKSK.RRSIGs...), dns.ExtendedErrorCodeDNSBogus},
	} {
		t.Run(c.name, func(t *testing.T) {
			keys := &core.RRset{Name: secKid, Class: dns.ClassINET, RRtype: dns.TypeDNSKEY, RRs: byKSK.RRs, RRSIGs: c.sigs}
			rrcache := kidWithDS(t, ksk.key.ToDS(dns.SHA256), keys)
			v, err := rrcache.ValidateAnswer(context.Background(), zsk.sign(t, rrFrom(t, kidWWW+" 300 IN A 192.0.2.7")), nil)
			if err != nil {
				t.Fatalf("ValidateAnswer: %v", err)
			}
			if v.State != ValidationStateBogus || v.EDECode != c.ede {
				t.Errorf("%s, EDE %d (%q); want bogus, EDE %d", ValidationStateToString[v.State], v.EDECode, v.EDEText, c.ede)
			}
		})
	}
}

// An entry held Bogus lives for BogusTTL, 60 s by default, whatever its TTL,
// and cache-min-ttl does not raise it. A Bogus verdict is reused while the
// entry lives, and an answer that failed was SERVFAIL for its whole TTL, an
// hour here, even after its zone had fixed its DS. Other entries keep their
// TTL. A verdict that makes an entry Bogus (SetVerdict) shortens it the same
// way.
func TestABogusEntryLivesForBogusTTL(t *testing.T) {
	useFaketime(t, faketime2010)
	t.Cleanup(func() { SetBogusTTL(0); SetTTLLimits(TTLLimits{}) })
	rrcache := negCache(t)
	store := func(state ValidationState) *CachedRRset {
		t.Helper()
		rrcache.Set(secWWW, dns.TypeA, &CachedRRset{Name: secWWW, RRtype: dns.TypeA, Context: ContextAnswer, State: state,
			RRset: rrsetOf(rrFrom(t, secWWW+" 3600 IN A 192.0.2.1"))})
		return rrcache.Peek(secWWW, dns.TypeA)
	}
	at := func(s int) time.Time { return faketime2010.Add(time.Duration(s) * time.Second) }

	cases := []struct {
		name   string
		set    func()
		state  ValidationState
		expiry time.Time
	}{
		{"bogus, by default", func() {}, ValidationStateBogus, at(DefaultBogusTTL)},
		{"bogus, bogus-ttl 10", func() { SetBogusTTL(10) }, ValidationStateBogus, at(10)},
		{"bogus, bogus-ttl 1000", func() { SetBogusTTL(1000) }, ValidationStateBogus, at(MaxBogusTTL)},
		{"bogus, cache-min-ttl 600", func() { SetTTLLimits(TTLLimits{Min: 600}) }, ValidationStateBogus, at(DefaultBogusTTL)},
		{"insecure", func() {}, ValidationStateInsecure, at(3600)},
		{"indeterminate", func() {}, ValidationStateIndeterminate, at(3600)},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			SetBogusTTL(0)
			SetTTLLimits(TTLLimits{})
			c.set()
			if got := store(c.state); got == nil || !near(got.Expiration, c.expiry, 2*time.Second) {
				t.Errorf("stored %s: %+v, want it to expire at about %v", ValidationStateToString[c.state], got, c.expiry)
			}
		})
	}

	SetBogusTTL(0)
	SetTTLLimits(TTLLimits{})
	judged := store(ValidationStateIndeterminate)
	if !rrcache.SetVerdict(judged, ValidationStateBogus, dns.ExtendedErrorCodeDNSKEYMissing, "") {
		t.Fatal("SetVerdict: not stored")
	}
	if got := rrcache.Peek(secWWW, dns.TypeA); !near(got.Expiration, at(DefaultBogusTTL), 2*time.Second) {
		t.Errorf("made Bogus: expires %v, want about %v", got.Expiration, at(DefaultBogusTTL))
	}
}

// A denial whose records fail because their signer's keys do not validate
// says so (DenialVerdict.SignerKeysBogus), and the resolver caches it; one
// whose own records fail does not, and the resolver asks the next server.
func TestADenialSaysWhetherItsSignersKeysFailed(t *testing.T) {
	ksk := kidKey(t, 257)
	const nx = "nx." + secKid
	soa := func() dns.RR { return soaFor(t, secKid) }
	nsec := func() dns.RR { return rrFrom(t, secKid+" 300 IN NSEC zzz."+secKid+" SOA NS RRSIG NSEC DNSKEY") }
	other := ksk.sign(t, rrFrom(t, secKid+" 300 IN NSEC yyy."+secKid+" SOA NS RRSIG NSEC DNSKEY"))

	cases := []struct {
		name string
		ds   *dns.DS
		auth []*core.RRset
		ede  uint16
		keys bool
	}{
		{"the DS matches no DNSKEY", kidKey(t, 257).key.ToDS(dns.SHA256),
			[]*core.RRset{ksk.sign(t, soa()), ksk.sign(t, nsec())}, dns.ExtendedErrorCodeDNSKEYMissing, true},
		{"the NSEC's signature does not verify", ksk.key.ToDS(dns.SHA256),
			[]*core.RRset{ksk.sign(t, soa()), withSigsOf(unsigned(nsec()), other)}, dns.ExtendedErrorCodeDNSBogus, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			rrcache := kidWithDS(t, c.ds, ksk.sign(t, ksk.key))
			v, err := rrcache.ValidateDenial(context.Background(), nx, dns.TypeA, dns.RcodeNameError, c.auth)
			if err == nil || v.State != ValidationStateBogus || v.EDECode != c.ede || v.SignerKeysBogus != c.keys {
				t.Errorf("%s, EDE %d, signer's keys bogus %v, error %v; want bogus, EDE %d, %v, an error",
					ValidationStateToString[v.State], v.EDECode, v.SignerKeysBogus, err, c.ede, c.keys)
			}
		})
	}
}

// A denial stripped of its RRSIGs below a zone held Secure is Bogus with EDE
// 10, RRSIGs Missing, as an answer stripped of them is (#1219).
func TestAStrippedDenialIsEDE10(t *testing.T) {
	rrcache, _ := secCache(t)
	v, err := rrcache.ValidateDenial(context.Background(), "nx."+secZone, dns.TypeA, dns.RcodeNameError,
		[]*core.RRset{unsigned(soaFor(t, secZone))})
	if err != nil || v.State != ValidationStateBogus || v.EDECode != dns.ExtendedErrorCodeRRSIGsMissing {
		t.Errorf("%s, EDE %d (%q), error %v; want bogus, EDE 10", ValidationStateToString[v.State], v.EDECode, v.EDEText, err)
	}
}

// ValidateRRsetVerdict says why a DS is Bogus, for the resolver to store it
// with a DS it learns from a referral: the zone below takes that EDE. It
// stored none, and the zone below was served EDE 6 where a DS fetched on its
// own gave the code that says why.
func TestValidateRRsetVerdictSaysWhyADSIsBogus(t *testing.T) {
	rrcache, k := secCache(t)
	expired := [2]time.Time{time.Now().Add(-2 * time.Hour), time.Now().Add(-time.Hour)}
	ds := k.signAt(t, expired[0], expired[1], kidKey(t, 257).key.ToDS(dns.SHA256))
	v, err := rrcache.ValidateRRsetVerdict(context.Background(), ds)
	if err != nil || v.State != ValidationStateBogus || v.EDECode != dns.ExtendedErrorCodeSignatureExpired {
		t.Errorf("%s, EDE %d (%q), error %v; want bogus, EDE 7", ValidationStateToString[v.State], v.EDECode, v.EDEText, err)
	}
}
