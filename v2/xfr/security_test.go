package xfr

import (
	"testing"

	"github.com/miekg/dns"
)

// A key provisioned for one algorithm must reject an inbound TSIG that names a
// different algorithm, even if the secret matches (RFC 8945 keys are algo-bound).
func TestProviderRejectsAlgorithmMismatch(t *testing.T) {
	keys := Keys{"k": {Algorithm: "hmac-sha256", Secret: "MTIzNDU2Nzg5MDEyMzQ1Ng=="}}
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
