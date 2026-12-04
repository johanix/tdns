/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */
package cache

import (
	"context"
	"errors"
	"fmt"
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
	if !rrcache.SetVerdict(judged, ValidationStateBogus, dns.ExtendedErrorCodeDNSKEYMissing, "", false) {
		t.Fatal("SetVerdict: not stored")
	}
	if got := rrcache.Peek(secWWW, dns.TypeA); !near(got.Expiration, at(DefaultBogusTTL), 2*time.Second) {
		t.Errorf("made Bogus: expires %v, want about %v", got.Expiration, at(DefaultBogusTTL))
	}
}

// A zone held Bogus is held so for BogusTTL, and then reads as not known, as
// an Indeterminate zone does after ZoneStateRecheck. It read Bogus however
// old the state was. A state written by a struct literal starts its clock
// when it is first read, as the others do.
func TestAZoneHeldBogusLapsesAfterBogusTTL(t *testing.T) {
	t.Cleanup(func() { SetBogusTTL(0) })
	for _, ttl := range []uint32{0, 10} {
		SetBogusTTL(ttl)
		z := &Zone{ZoneName: secKid}
		z.SetState(ValidationStateBogus)
		z.stateSince = time.Now().Add(-bogusLifetime() + time.Second)
		if got := z.GetState(); got != ValidationStateBogus {
			t.Errorf("bogus-ttl %ds: a Bogus state 1s short of it reads %s, want bogus", BogusTTL(), ValidationStateToString[got])
		}
		z.stateSince = time.Now().Add(-bogusLifetime() - time.Second)
		if got := z.GetState(); got != ValidationStateNone {
			t.Errorf("bogus-ttl %ds: a Bogus state 1s past it reads %s, want none", BogusTTL(), ValidationStateToString[got])
		}
	}
	z := &Zone{ZoneName: secKid, State: ValidationStateBogus}
	if got := z.GetState(); got != ValidationStateBogus || z.stateSince.IsZero() {
		t.Errorf("a Bogus state written by a struct literal reads %s, its clock started %v; want bogus, its clock started",
			ValidationStateToString[got], !z.stateSince.IsZero())
	}
}

// THE DEFECT, through the validator. kid's DS failed validation, and kid took
// its state when its keys were validated (validateDNSKEYs). That state never
// lapsed, and unsigned data from kid was Bogus without a question asked, for
// as long as the process ran: when the parent removed kid's DS, which makes
// kid an insecure delegation, kid's data stayed Bogus. Once kid's state has
// stood for bogus-ttl its data is judged from sec.example. again, by what the
// parent says about kid's DS: Bogus while the Bogus DS is still cached, and
// Insecure once the DS question gets the parent's proof that there is none.
func TestAZoneHeldBogusIsJudgedOnItsOwnProofOnceTheStateLapses(t *testing.T) {
	rrcache, k := secCache(t)
	kid := newKidZone(t)
	ds := kid.dnskey.RRs[0].(*dns.DNSKEY).ToDS(dns.SHA256)
	ds.Hdr.Ttl = 300
	expired := [2]time.Time{time.Now().Add(-2 * time.Hour), time.Now().Add(-time.Hour)}
	rrcache.Set(secKid, dns.TypeDS, &CachedRRset{Name: secKid, RRtype: dns.TypeDS, Context: ContextAnswer,
		RRset: k.signAt(t, expired[0], expired[1], ds), State: ValidationStateBogus,
		EDECode: dns.ExtendedErrorCodeSignatureExpired})
	var dsQuestions int
	withFetch(rrcache, forwardedDSFetcher(t, rrcache, kid,
		[]*core.RRset{k.sign(t, soaFor(t, secZone)), kidInsecureNSEC(t, k)}, &dsQuestions))
	unsignedWWW := kidWWW + " 300 IN A 192.0.2.2"

	// A signed answer from kid has kid's keys fetched, and kid takes the
	// state of its DS.
	if got, _ := rrcache.ValidateRRset(context.Background(), kid.www.Clone()); got != ValidationStateBogus {
		t.Fatalf("kid's signed www: %s, want bogus", ValidationStateToString[got])
	}
	z, ok := rrcache.ZoneMap.Get(secKid)
	if !ok {
		t.Fatalf("%s has no zone entry after its keys were validated beneath a Bogus DS", secKid)
	}
	// Its clock started when the state was set, as the Bogus DS entry's
	// lifetime did, not when the state is first read: read before GetState.
	z.mu.Lock()
	clockStarted := !z.stateSince.IsZero()
	z.mu.Unlock()
	if !clockStarted {
		t.Errorf("%s was set bogus without its state clock started: it would lapse bogus-ttl after its first read, not after the DS entry", secKid)
	}
	if z.GetState() != ValidationStateBogus {
		t.Fatalf("%s is not held bogus after its keys were validated beneath a Bogus DS", secKid)
	}
	if state := validateUnsigned(t, rrcache, unsignedWWW, nil); state != ValidationStateBogus || dsQuestions != 0 {
		t.Fatalf("within bogus-ttl: unsigned data from kid is %s after %d DS question(s), want bogus after none",
			ValidationStateToString[state], dsQuestions)
	}

	// The state has stood for bogus-ttl, and lapses. A lapse alone proves
	// nothing: the Bogus DS cached beside it still answers the DS question.
	z.mu.Lock()
	z.stateSince = time.Now().Add(-bogusLifetime() - time.Second)
	z.mu.Unlock()
	if state := validateUnsigned(t, rrcache, unsignedWWW, nil); state != ValidationStateBogus || dsQuestions != 0 {
		t.Fatalf("the state lapsed, the Bogus DS still cached: unsigned data from kid is %s after %d DS question(s), want bogus after none",
			ValidationStateToString[state], dsQuestions)
	}

	// The Bogus DS expires too, and the parent has removed it since: asked
	// for kid's DS, it proves kid an insecure delegation.
	rrcache.RRsets.Remove(rrsetKey(secKid, dns.TypeDS))
	if state := validateUnsigned(t, rrcache, unsignedWWW, nil); state != ValidationStateInsecure || dsQuestions != 1 {
		t.Fatalf("the DS removed: unsigned data from kid is %s after %d DS question(s), want insecure after 1 -- kid stayed bogus for good",
			ValidationStateToString[state], dsQuestions)
	}
	if st := z.GetState(); st != ValidationStateInsecure {
		t.Errorf("%s is %s, want insecure", secKid, ValidationStateToString[st])
	}
}

// THE DEFECT. A zone takes the state of a Bogus DS entry when its keys are
// validated, and was held Bogus for bogus-ttl from each time that entry was
// read: the DS cached at 0 s and read at 59 s held kid until 119 s, with
// bogus-ttl 60, and unsigned data from kid was Bogus all that time without
// the parent asked about the DS. kid is held Bogus no longer than the DS entry
// lives now: here until 60 s, the DS read at 30 s. The hold is read from the
// zone, not waited out, so a stall of the test does not decide it.
func TestAZoneHeldBogusForADSLapsesWithTheDSEntry(t *testing.T) {
	start := time.Now().Truncate(time.Second)
	_, path := useFaketime(t, start)
	rrcache, k := secCache(t)
	kid := newKidZone(t)
	ds := kid.dnskey.RRs[0].(*dns.DNSKEY).ToDS(dns.SHA256)
	ds.Hdr.Ttl = 300
	expired := [2]time.Time{time.Now().Add(-2 * time.Hour), time.Now().Add(-time.Hour)}
	rrcache.Set(secKid, dns.TypeDS, &CachedRRset{Name: secKid, RRtype: dns.TypeDS, Context: ContextAnswer,
		RRset: k.signAt(t, expired[0], expired[1], ds), State: ValidationStateBogus,
		EDECode: dns.ExtendedErrorCodeSignatureExpired})
	var dsQuestions int
	withFetch(rrcache, forwardedDSFetcher(t, rrcache, kid,
		[]*core.RRset{k.sign(t, soaFor(t, secZone)), kidInsecureNSEC(t, k)}, &dsQuestions))
	c := rrcache.Peek(secKid, dns.TypeDS)
	if c == nil || !near(c.Expiration, start.Add(DefaultBogusTTL*time.Second), 2*time.Second) {
		t.Fatalf("the Bogus DS entry is %+v; want it to expire bogus-ttl after it was stored", c)
	}

	writeFaketime(t, path, start.Add(DefaultBogusTTL/2*time.Second))
	left := Until(c.Expiration)       // what the DS entry has left at validation
	dsExpires := time.Now().Add(left) // in elapsed time
	if got, _ := rrcache.ValidateRRset(context.Background(), kid.www.Clone()); got != ValidationStateBogus || dsQuestions != 0 {
		t.Fatalf("kid's signed www: %s after %d DS question(s), want bogus after none", ValidationStateToString[got], dsQuestions)
	}
	z, ok := rrcache.ZoneMap.Get(secKid)
	if !ok {
		t.Fatalf("%s has no zone entry after its keys were validated beneath a Bogus DS", secKid)
	}
	z.mu.Lock()
	since, until := z.stateSince, z.bogusUntil
	z.mu.Unlock()
	if until.IsZero() || until.After(dsExpires.Add(time.Second)) || until.Sub(since) > bogusLifetime()-10*time.Second {
		t.Fatalf("%s is held bogus for %v (until %v); want no later than its DS entry expires, %v: held bogus-ttl from the read",
			secKid, until.Sub(since), until, dsExpires)
	}
	// Nor much shorter: a hold that ran out at once would read as no state
	// on the next question, and every assertion above would still hold.
	if hold := until.Sub(since); hold < left-2*time.Second {
		t.Fatalf("%s is held bogus for %v; want about what its DS entry had left at validation, %v", secKid, hold, left)
	}
	// Its hold run out, kid reads as not known.
	z.mu.Lock()
	z.bogusUntil = time.Now().Add(-time.Millisecond)
	z.mu.Unlock()
	if st := z.GetState(); st != ValidationStateNone {
		t.Errorf("%s is %s once its hold has run out, want none", secKid, ValidationStateToString[st])
	}
}

// A DS fetched and validated Bogus by the validation that asks for it holds
// the zone Bogus for bogus-ttl, whatever its TTL. Bounded by its entry, a DS
// with TTL 0 held kid not at all: each unsigned answer from kid had the
// parent asked for the DS again, and was served EDE 10, RRSIGs Missing, for
// EDE 6. Nor is a hold still running cut short by the DS entry read from the
// cache moments later, which has only its TTL left: 5 s in the second case.
func TestAZoneHeldBogusForAFetchedDSIsHeldForBogusTTL(t *testing.T) {
	for _, c := range []struct {
		ttl         uint32
		dsQuestions int // for kid's www validated twice
	}{
		{0, 2}, // the entry is stored expired, and asked for again
		{5, 1}, // the second validation reads the entry
	} {
		t.Run(fmt.Sprintf("DS TTL %d", c.ttl), func(t *testing.T) {
			rrcache, k := secCache(t)
			kid := newKidZone(t)
			ds := kid.dnskey.RRs[0].(*dns.DNSKEY).ToDS(dns.SHA256)
			ds.Hdr.Ttl = c.ttl
			expired := [2]time.Time{time.Now().Add(-2 * time.Hour), time.Now().Add(-time.Hour)}
			bogusDS := k.signAt(t, expired[0], expired[1], ds)
			var dsQuestions int
			withFetch(rrcache, func(_ context.Context, qname string, qtype uint16) (*core.RRset, error) {
				switch {
				case core.EqualNames(qname, secKid) && qtype == dns.TypeDS:
					dsQuestions++
					return bogusDS.Clone(), nil
				case core.EqualNames(qname, secKid) && qtype == dns.TypeDNSKEY:
					return kid.dnskey, nil
				}
				return nil, errors.New("no answer")
			})

			fullHold := time.Now().Add(bogusLifetime() - 10*time.Second)
			for i := range 2 {
				if got, _ := rrcache.ValidateRRset(context.Background(), kid.www.Clone()); got != ValidationStateBogus {
					t.Fatalf("kid's signed www, validation %d: %s, want bogus", i+1, ValidationStateToString[got])
				}
				z, ok := rrcache.ZoneMap.Get(secKid)
				if !ok {
					t.Fatalf("%s has no zone entry after its keys were validated beneath a Bogus DS", secKid)
				}
				z.mu.Lock()
				until := z.bogusUntil
				z.mu.Unlock()
				if z.GetState() != ValidationStateBogus || until.Before(fullHold) {
					t.Fatalf("validation %d: %s is %s, held until %v; want bogus, held bogus-ttl from the fetch",
						i+1, secKid, ValidationStateToString[z.GetState()], until)
				}
			}
			if dsQuestions != c.dsQuestions {
				t.Fatalf("%d DS question(s) for two validations, want %d", dsQuestions, c.dsQuestions)
			}
			v, err := rrcache.ValidateAnswer(context.Background(), unsigned(rrFrom(t, kidWWW+" 300 IN A 192.0.2.2")), nil)
			if err != nil {
				t.Fatalf("ValidateAnswer: %v", err)
			}
			if v.State != ValidationStateBogus || v.EDECode != dns.ExtendedErrorCodeDNSBogus || dsQuestions != c.dsQuestions {
				t.Errorf("unsigned data from kid: %s, EDE %d, after %d more DS question(s); want bogus, EDE 6, after none",
					ValidationStateToString[v.State], v.EDECode, dsQuestions-c.dsQuestions)
			}
		})
	}
}

// holdBogus holds a zone Bogus until the DS deadline it is given, bogus-ttl
// at most, and for bogus-ttl without one. A hold still running that ends
// later is kept; one that has run out, or a state that is not Bogus, gives
// way to the new hold.
func TestHoldBogusKeepsALaterHold(t *testing.T) {
	held := func(z *Zone) time.Duration {
		z.mu.Lock()
		defer z.mu.Unlock()
		return time.Until(z.bogusUntil)
	}
	z := &Zone{ZoneName: secKid}
	z.SetState(ValidationStateSecure)
	z.holdBogus(Now().Add(time.Hour))
	if d := held(z); z.GetState() != ValidationStateBogus || d > bogusLifetime() || d < bogusLifetime()-10*time.Second {
		t.Fatalf("held until an hour from now: %s for %v; want bogus for bogus-ttl, %v", ValidationStateToString[z.GetState()], d, bogusLifetime())
	}
	z.holdBogus(Now().Add(time.Second))
	if d := held(z); d < bogusLifetime()-10*time.Second {
		t.Errorf("held until 1s from now during a hold of bogus-ttl: held for %v; want the later hold kept", d)
	}
	z.mu.Lock()
	z.bogusUntil = time.Now().Add(-time.Millisecond)
	z.mu.Unlock()
	if st := z.GetState(); st != ValidationStateNone {
		t.Fatalf("its hold run out: %s, want none", ValidationStateToString[st])
	}
	z.holdBogus(Now().Add(time.Minute / 2))
	if d := held(z); z.GetState() != ValidationStateBogus || d > time.Minute/2 || d < time.Minute/2-10*time.Second {
		t.Errorf("held until 30s from now once the last hold had run out: %s for %v; want bogus for 30s", ValidationStateToString[z.GetState()], d)
	}
	z.SetState(ValidationStateSecure)
	z.holdBogus(time.Time{})
	if d := held(z); z.GetState() != ValidationStateBogus || d > bogusLifetime() || d < bogusLifetime()-10*time.Second {
		t.Errorf("held with no DS deadline: %s for %v; want bogus for bogus-ttl, %v", ValidationStateToString[z.GetState()], d, bogusLifetime())
	}
}

// THE DEFECT. A zone held Bogus for a cached DS was held for what the entry
// had left when the validation read it, and the hold started when holdBogus
// had the zone's lock: a delay between the two, here the data clock moved
// on 31 s, was added to the hold, and the zone was held Bogus past the
// entry's expiry. What the entry has left is read under the lock now, with
// the clock the hold starts from: 30 s left at the read and 31 s gone by,
// the entry has expired, and the zone is not held at all. With 10 s gone by
// it is held for the 20 s left.
func TestAZoneHeldForADSIsHeldNoLongerThanTheEntryHasLeftWhenHeld(t *testing.T) {
	start := time.Now().Truncate(time.Second)
	_, path := useFaketime(t, start)
	dsExpires := start.Add(30 * time.Second) // the entry's expiry, in data time
	for _, c := range []struct {
		gone time.Duration // between the read of the entry and the hold
		want time.Duration // the hold; 0 for none
	}{
		{31 * time.Second, 0},
		{10 * time.Second, 20 * time.Second},
	} {
		t.Run(fmt.Sprintf("%v gone by", c.gone), func(t *testing.T) {
			writeFaketime(t, path, start)
			z := &Zone{ZoneName: secKid}
			z.SetState(ValidationStateSecure)
			writeFaketime(t, path, start.Add(c.gone))
			z.holdBogus(dsExpires)
			z.mu.Lock()
			since, until := z.stateSince, z.bogusUntil
			z.mu.Unlock()
			st := z.GetState()
			if c.want == 0 {
				if st != ValidationStateSecure {
					t.Errorf("the DS entry expired before the hold: %s, held %v; want the zone as it was, secure",
						ValidationStateToString[st], until.Sub(since))
				}
				return
			}
			if hold := until.Sub(since); st != ValidationStateBogus || hold > c.want || hold < c.want-2*time.Second {
				t.Errorf("%s, held %v; want bogus, held about %v", ValidationStateToString[st], hold, c.want)
			}
		})
	}
}

// A zone held Bogus for a DS entry read from the cache lapses when the
// entry expires in data time, the clock its expiry is read in, as well as
// when its hold runs out in elapsed time: a test clock moved past the
// entry's expiry ends the hold at once. The hold ran on for the elapsed
// time it had left. A hold of BogusTTL, for a DS the validation fetched,
// mirrors no entry, and a move of the clock does not end it; nor does one
// that does not reach the entry's expiry. No sleep: the clock is a file.
func TestAZoneHeldForADSLapsesWhenTheEntryExpiresInDataTime(t *testing.T) {
	start := time.Now().Truncate(time.Second)
	_, path := useFaketime(t, start)
	for _, c := range []struct {
		name      string
		dsExpires time.Time // zero: a DS the validation fetched
		moved     time.Duration
		want      ValidationState
	}{
		{"the clock moved past the entry's expiry", start.Add(30 * time.Second), time.Hour, ValidationStateNone},
		{"the clock moved, short of the entry's expiry", start.Add(30 * time.Second), 20 * time.Second, ValidationStateBogus},
		{"a hold of bogus-ttl, the clock moved", time.Time{}, time.Hour, ValidationStateBogus},
	} {
		t.Run(c.name, func(t *testing.T) {
			writeFaketime(t, path, start)
			z := &Zone{ZoneName: secKid}
			z.holdBogus(c.dsExpires)
			if st := z.GetState(); st != ValidationStateBogus {
				t.Fatalf("held: %s; want bogus", ValidationStateToString[st])
			}
			writeFaketime(t, path, start.Add(c.moved))
			if st := z.GetState(); st != c.want {
				t.Errorf("the clock moved on %v: %s; want %s", c.moved, ValidationStateToString[st], ValidationStateToString[c.want])
			}
			// A state set otherwise mirrors no DS entry.
			z.SetState(ValidationStateBogus)
			if st := z.GetState(); st != ValidationStateBogus {
				t.Errorf("set bogus after the hold: %s; want bogus", ValidationStateToString[st])
			}
		})
	}
}

// THE DEFECT. A Bogus hold whose DS entry has expired in data time no
// longer holds the zone (GetState), but holdBogus kept it, as a hold still
// running, when its elapsed-time end was later than the new hold's: the
// hold for the live DS entry was not made, and the zone read as none, its
// Bogus data validated again on each question, until the old hold ran out
// in elapsed time. Held for 30 s, the clock moved on 31 s, and held again
// for an entry with 10 s left, the zone is held Bogus for those 10 s, and
// lapses with that entry.
func TestAHoldWhoseDSEntryExpiredGivesWayToANewHold(t *testing.T) {
	start := time.Now().Truncate(time.Second)
	_, path := useFaketime(t, start)
	z := &Zone{ZoneName: secKid}
	z.holdBogus(start.Add(30 * time.Second))
	writeFaketime(t, path, start.Add(31*time.Second))
	if st := z.GetState(); st != ValidationStateNone {
		t.Fatalf("the DS entry expired: %s; want none", ValidationStateToString[st])
	}
	next := start.Add(41 * time.Second)
	z.holdBogus(next)
	z.mu.Lock()
	since, until, dsExpires := z.stateSince, z.bogusUntil, z.dsExpires
	z.mu.Unlock()
	if st := z.GetState(); st != ValidationStateBogus {
		t.Errorf("held again for a DS entry with 10s left: %s; want bogus", ValidationStateToString[st])
	}
	if hold := until.Sub(since); !dsExpires.Equal(next) || hold > 10*time.Second || hold < 8*time.Second {
		t.Errorf("held %v for a DS entry expiring %v; want about 10s, for the entry expiring %v", hold, dsExpires, next)
	}
	writeFaketime(t, path, next)
	if st := z.GetState(); st != ValidationStateNone {
		t.Errorf("the new DS entry expired: %s; want none", ValidationStateToString[st])
	}
}

// THE DEFECT. holdBogus kept a Bogus hold still running when its end, in
// elapsed time, was later than the new hold's, and did not count what its
// DS entry had left in data time: a test clock moved part way left the old
// entry the sooner to expire, yet its hold was kept, and the hold for the
// newer entry was not made. Held for an entry expiring at +30 s, the clock
// moved to +20 s, and held for one expiring at +45 s, the zone was left
// with the first hold: at +31 s it read as none, with the second entry
// still live, and unsigned data from it was judged from the zone above.
// The second hold is made now, and holds the zone until +45 s.
func TestAHoldForAnEntryThatExpiresFirstGivesWayToANewHold(t *testing.T) {
	start := time.Now().Truncate(time.Second)
	_, path := useFaketime(t, start)
	z := &Zone{ZoneName: secKid}
	z.holdBogus(start.Add(30 * time.Second))
	writeFaketime(t, path, start.Add(20*time.Second))
	if st := z.GetState(); st != ValidationStateBogus {
		t.Fatalf("held for a DS entry with 10s left: %s; want bogus", ValidationStateToString[st])
	}
	next := start.Add(45 * time.Second)
	z.holdBogus(next)
	z.mu.Lock()
	since, until, dsExpires := z.stateSince, z.bogusUntil, z.dsExpires
	z.mu.Unlock()
	if hold := until.Sub(since); !dsExpires.Equal(next) || hold > 25*time.Second || hold < 23*time.Second {
		t.Errorf("held %v for a DS entry expiring %v; want about 25s, for the entry expiring %v", hold, dsExpires, next)
	}
	writeFaketime(t, path, start.Add(31*time.Second))
	if st := z.GetState(); st != ValidationStateBogus {
		t.Errorf("the first DS entry expired, the second live: %s; want bogus", ValidationStateToString[st])
	}
	writeFaketime(t, path, next)
	if st := z.GetState(); st != ValidationStateNone {
		t.Errorf("the second DS entry expired: %s; want none", ValidationStateToString[st])
	}
}

// THE DEFECT. holdBogus read data time twice: for what the new hold's DS
// entry has left, and again for what the running hold's has. A clock moved
// between the reads judged the running hold at the later time. Held for an
// entry expiring at +50 s, then at +20 s for one expiring at +45 s, with
// the clock moved to +46 s between the reads, the running hold had 4 s
// left against the new one's 25 s, and gave way: the zone read as none at
// once, the new entry expired, while the first was live until +50 s. One
// reading judges both now, and the first hold, 30 s left, is kept.
func TestHoldBogusJudgesBothHoldsAtOneTime(t *testing.T) {
	start := time.Now().Truncate(time.Second)
	_, path := useFaketime(t, start)
	z := &Zone{ZoneName: secKid}
	first := start.Add(50 * time.Second)
	z.holdBogus(first)
	writeFaketime(t, path, start.Add(20*time.Second))
	testHookHoldBogusRead = func() { writeFaketime(t, path, start.Add(46*time.Second)) }
	t.Cleanup(func() { testHookHoldBogusRead = nil })
	z.holdBogus(start.Add(45 * time.Second))
	testHookHoldBogusRead = nil
	z.mu.Lock()
	dsExpires := z.dsExpires
	z.mu.Unlock()
	if !dsExpires.Equal(first) {
		t.Errorf("held for the DS entry expiring %v; want the first hold kept, for the entry expiring %v", dsExpires, first)
	}
	if st := z.GetState(); st != ValidationStateBogus {
		t.Errorf("at +46s, the first DS entry live: %s; want bogus", ValidationStateToString[st])
	}
}

// A zone the cache does not know is not entered for a DS entry that has
// expired: the hold holds nothing (Zone.holdBogus), and the entry was left
// in the zone map with no state.
func TestAZoneHeldForAnExpiredDSEntryIsNotEntered(t *testing.T) {
	start := time.Now().Truncate(time.Second)
	useFaketime(t, start)
	rrcache, _ := secCache(t)
	rrcache.holdZoneBogus(secKid, start.Add(-time.Second))
	if z, ok := rrcache.ZoneMap.Get(secKid); ok {
		t.Errorf("zone %s entered, %s; want it not entered", secKid, ValidationStateToString[z.GetState()])
	}
	rrcache.holdZoneBogus(secKid, start.Add(30*time.Second))
	if z, ok := rrcache.ZoneMap.Get(secKid); !ok || z.GetState() != ValidationStateBogus {
		t.Errorf("zone %s not held bogus for a DS entry with time left (known %v)", secKid, ok)
	}
}

// THE DEFECT. A denial that proves nothing -- it has no RRSIGs, or its
// records validate Insecure -- was Insecure outside a zone held Secure, a
// zone held Bogus included, where unsigned data is Bogus. kid is held Bogus,
// for a DS that failed validation, and a stripped NXDOMAIN or NODATA from it
// was served while its data was SERVFAIL. It is Bogus now, DNSSEC Bogus, as
// unsigned data from kid is. The last case has a signed NSEC that names
// ins.kid, a zone held Insecure, as its signer: it validates Insecure with no
// key looked at (signerZoneStops).
func TestADenialFromAZoneHeldBogusIsBogus(t *testing.T) {
	const nx = "nx." + secKid
	const insKid = "ins." + secKid
	nsec := rrFrom(t, "a."+insKid+" 300 IN NSEC zzz."+insKid+" A RRSIG NSEC")
	insSigned := unsigned(nsec)
	insSigned.RRSIGs = []dns.RR{&dns.RRSIG{
		Hdr:         dns.RR_Header{Name: nsec.Header().Name, Rrtype: dns.TypeRRSIG, Class: dns.ClassINET, Ttl: 300},
		TypeCovered: dns.TypeNSEC, Algorithm: dns.ED25519, Labels: uint8(dns.CountLabel(nsec.Header().Name)),
		OrigTtl: 300, KeyTag: 1, SignerName: insKid, Signature: "AAAA",
		Inception:  uint32(time.Now().Add(-time.Hour).Unix()),
		Expiration: uint32(time.Now().Add(time.Hour).Unix())}}

	cases := []struct {
		name  string
		rcode uint8
		auth  []*core.RRset
	}{
		{"a stripped NXDOMAIN", dns.RcodeNameError, []*core.RRset{unsigned(soaFor(t, secKid))}},
		{"a stripped NODATA", dns.RcodeSuccess, []*core.RRset{unsigned(soaFor(t, secKid))}},
		{"a denial whose records validate insecure", dns.RcodeNameError, []*core.RRset{unsigned(soaFor(t, secKid)), insSigned}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			rrcache, _ := secCache(t)
			rrcache.SetZoneState(secKid, ValidationStateBogus)
			rrcache.SetZoneState(insKid, ValidationStateInsecure)
			v, err := rrcache.ValidateDenial(context.Background(), nx, dns.TypeA, c.rcode, c.auth)
			if err != nil || v.State != ValidationStateBogus || v.EDECode != dns.ExtendedErrorCodeDNSBogus {
				t.Errorf("%s, EDE %d (%q), error %v; want bogus, EDE 6", ValidationStateToString[v.State], v.EDECode, v.EDEText, err)
			}
		})
	}
}

// THE DEFECT. Unsigned data, and an unsigned denial, are judged by the zone
// closestKnownZone chooses by its state, and the state was read again to
// decide. kid is held Bogus, and its state lapses between the two readings:
// the second read it as none. The data then had no verdict, and was served
// to a client that leaves validation to the resolver; the denial was
// Insecure, with no question asked of the zone above. The state the zone was
// chosen by decides now: Bogus, DNSSEC Bogus.
func TestAZoneStateThatLapsesOnceTheZoneIsChosenStillDecides(t *testing.T) {
	lapse := func(name string, zone *Zone) {
		if name != secKid {
			return
		}
		zone.mu.Lock()
		zone.stateSince = time.Now().Add(-bogusLifetime() - time.Second)
		zone.mu.Unlock()
	}
	t.Cleanup(func() { testHookZoneChosen = nil })
	cases := []struct {
		name  string
		judge func(t *testing.T, rrcache *RRsetCacheT) (ValidationState, uint16)
	}{
		{"unsigned data", func(t *testing.T, rrcache *RRsetCacheT) (ValidationState, uint16) {
			v, err := rrcache.ValidateAnswer(context.Background(), unsigned(rrFrom(t, kidWWW+" 300 IN A 192.0.2.2")), nil)
			if err != nil {
				t.Fatalf("ValidateAnswer: %v", err)
			}
			return v.State, v.EDECode
		}},
		{"an unsigned denial", func(t *testing.T, rrcache *RRsetCacheT) (ValidationState, uint16) {
			v, err := rrcache.ValidateDenial(context.Background(), "nx."+secKid, dns.TypeA, dns.RcodeNameError,
				[]*core.RRset{unsigned(soaFor(t, secKid))})
			if err != nil {
				t.Fatalf("ValidateDenial: %v", err)
			}
			return v.State, v.EDECode
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			rrcache, _ := secCache(t)
			withFetch(rrcache, (&fetchCounter{}).fetch)
			rrcache.SetZoneState(secKid, ValidationStateBogus)
			testHookZoneChosen = lapse
			state, ede := c.judge(t, rrcache)
			testHookZoneChosen = nil
			if state != ValidationStateBogus || ede != dns.ExtendedErrorCodeDNSBogus {
				t.Errorf("%s, EDE %d; want bogus, EDE 6: kid was chosen held bogus", ValidationStateToString[state], ede)
			}
		})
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

// A verdict reused from the cache says whether it was the signer's keys that
// failed, as the validation that reached it did. kid's SOA is validated on
// its own and cached as the resolver caches an answer, and a denial carrying
// the same SOA reuses its verdict: it said the denial's own records failed.
func TestAReusedVerdictSaysWhetherItsSignersKeysFailed(t *testing.T) {
	ksk := kidKey(t, 257)
	const nx = "nx." + secKid
	soa := ksk.sign(t, soaFor(t, secKid))
	nsec := ksk.sign(t, rrFrom(t, secKid+" 300 IN NSEC zzz."+secKid+" SOA NS RRSIG NSEC DNSKEY"))
	rrcache := kidWithDS(t, kidKey(t, 257).key.ToDS(dns.SHA256), ksk.sign(t, ksk.key))

	a, err := rrcache.ValidateAnswer(context.Background(), soa, nil)
	if err != nil || a.State != ValidationStateBogus || a.EDECode != dns.ExtendedErrorCodeDNSKEYMissing || !a.SignerKeysBogus {
		t.Fatalf("the SOA: %s, EDE %d, signer's keys bogus %v, error %v; want bogus, EDE 9, true",
			ValidationStateToString[a.State], a.EDECode, a.SignerKeysBogus, err)
	}
	rrcache.Set(secKid, dns.TypeSOA, &CachedRRset{Name: secKid, RRtype: dns.TypeSOA, Context: ContextAnswer, RRset: soa,
		State: a.State, EDECode: a.EDECode, EDEText: a.EDEText, SignerKeysBogus: a.SignerKeysBogus})

	v, err := rrcache.ValidateDenial(context.Background(), nx, dns.TypeA, dns.RcodeNameError, []*core.RRset{soa, nsec})
	if err == nil || v.State != ValidationStateBogus || v.EDECode != dns.ExtendedErrorCodeDNSKEYMissing || !v.SignerKeysBogus {
		t.Errorf("the denial: %s, EDE %d, signer's keys bogus %v, error %v; want bogus, EDE 9, true, an error",
			ValidationStateToString[v.State], v.EDECode, v.SignerKeysBogus, err)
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
