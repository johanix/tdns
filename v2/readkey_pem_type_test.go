/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */
package tdns

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"testing"

	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
)

// A seed-form ML-DSA-44 key read back from PEM must be the CIRCL type
// the registered algorithm works on. Go 1.27's x509.ParsePKCS8PrivateKey
// reads that form itself and returns a *crypto/mldsa.PrivateKey, so
// PEMToPrivateKey asks the registry first.
func TestPEMToPrivateKeyMLDSA44IsTheRegisteredType(t *testing.T) {
	var seed [mldsa44.SeedSize]byte
	for i := range seed {
		seed[i] = byte(i)
	}
	_, sk := mldsa44.NewKeyFromSeed(&seed)
	pemStr, err := PrivateKeyToPEM(sk)
	if err != nil {
		t.Fatal(err)
	}
	got, err := PEMToPrivateKey(pemStr)
	if err != nil {
		t.Fatal(err)
	}
	p, ok := got.(*mldsa44.PrivateKey)
	if !ok {
		t.Fatalf("PEMToPrivateKey returned %T, want *mldsa44.PrivateKey", got)
	}
	gs := p.Seed()
	if len(gs) != mldsa44.SeedSize {
		t.Fatalf("seed not retained: %d octets", len(gs))
	}
	for i, b := range gs {
		if b != byte(i) {
			t.Fatalf("seed differs at %d: %x", i, gs)
		}
	}
}

// The algorithms the registry has no codec for still go to the
// standard parser.
func TestPEMToPrivateKeyStdlibAlgorithmsStillParse(t *testing.T) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pemStr, err := PrivateKeyToPEM(k)
	if err != nil {
		t.Fatal(err)
	}
	got, err := PEMToPrivateKey(pemStr)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := got.(*ecdsa.PrivateKey); !ok {
		t.Fatalf("PEMToPrivateKey returned %T, want *ecdsa.PrivateKey", got)
	}
}
