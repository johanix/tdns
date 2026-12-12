package xfr

import (
	"testing"

	"github.com/miekg/dns"
)

// A key provisioned for one algorithm must reject an inbound TSIG that names a
// different algorithm, even if the secret matches (RFC 8945 keys are algo-bound).
func TestProviderRejectsAlgorithmMismatch(t *testing.T) {
	var keys Keys
	keys.Set("k", Key{Algorithm: "hmac-sha256", Secret: "MTIzNDU2Nzg5MDEyMzQ1Ng=="})
	p := HmacProvider{Lookup: keys.lookup}

	mismatch := &dns.TSIG{Hdr: dns.RR_Header{Name: "k."}, Algorithm: dns.HmacSHA1}
	if _, err := p.hmac(mismatch); err != dns.ErrKeyAlg {
		t.Errorf("algorithm mismatch: got err=%v, want ErrKeyAlg", err)
	}
	match := &dns.TSIG{Hdr: dns.RR_Header{Name: "k."}, Algorithm: dns.HmacSHA256}
	if _, err := p.hmac(match); err != nil {
		t.Errorf("matching algorithm: unexpected err=%v", err)
	}
}

func TestKeysSetAndDelete(t *testing.T) {
	var keys Keys
	if _, _, err := keys.TsigForPeer("k."); err == nil {
		t.Error("a name with no key was not an error")
	}
	keys.Set("K", Key{Algorithm: dns.HmacSHA256, Secret: "MTIzNDU2Nzg5MDEyMzQ1Ng=="})
	if _, algorithm, err := keys.TsigForPeer("k."); err != nil || algorithm != dns.HmacSHA256 {
		t.Errorf("the key set: algorithm %q, %v", algorithm, err)
	}
	keys.Delete("k")
	if _, _, err := keys.TsigForPeer("k."); err == nil {
		t.Error("the key is still there")
	}
}

// For the race detector: keys change while they are being used.
func TestKeysChangeWhileInUse(t *testing.T) {
	var keys Keys
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range 100 {
			keys.Set("k.", Key{Algorithm: dns.HmacSHA256, Secret: "MTIzNDU2Nzg5MDEyMzQ1Ng=="})
			keys.Delete("k.")
		}
	}()
	for range 100 {
		_, _, _ = keys.TsigForPeer("k.")
	}
	<-done
}

// An empty secret would let a key name stand for no secret at all. What cannot
// sign does not replace a key that can.
func TestUnusableTsigSecretsAreRefused(t *testing.T) {
	good := Key{Algorithm: dns.HmacSHA256, Secret: "MTIzNDU2Nzg5MDEyMzQ1Ng=="}
	var keys Keys
	if err := keys.Set("k.", good); err != nil {
		t.Fatal(err)
	}
	for what, bad := range map[string]Key{
		"no secret":            {Algorithm: dns.HmacSHA256},
		"an empty secret":      {Algorithm: dns.HmacSHA256, Secret: "\n"},
		"not base64":           {Algorithm: dns.HmacSHA256, Secret: "!!"},
		"an unknown algorithm": {Algorithm: "hmac-none.", Secret: good.Secret},
	} {
		if err := keys.Set("k.", bad); err == nil {
			t.Errorf("%s: Set took it", what)
		}
		if algorithm, secret, _ := keys.lookup("k."); algorithm != good.Algorithm || secret != good.Secret {
			t.Errorf("%s: replaced the key", what)
			keys.Set("k.", good)
		}
		p := HmacProvider{Lookup: func(string) (string, string, bool) { return bad.Algorithm, bad.Secret, true }}
		if _, err := p.Generate([]byte("message"), &dns.TSIG{Algorithm: bad.Algorithm}); err == nil {
			t.Errorf("%s: signed with it", what)
		}
	}
}
