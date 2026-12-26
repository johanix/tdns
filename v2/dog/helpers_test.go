/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */
package dog

import (
	"crypto"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// The IANA root DS records.
const (
	rootDS20326 = ". IN DS 20326 8 2 E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D"
	rootDS38696 = ". IN DS 38696 8 2 683D2D0ACB8C9B712A1948B27F741219298D0A450D612C483AF444A4C0FB2B16"
)

func dsKeyTags(dss []*dns.DS) []uint16 {
	tags := make([]uint16, 0, len(dss))
	for _, ds := range dss {
		tags = append(tags, ds.KeyTag)
	}
	slices.Sort(tags)
	return tags
}

func mustRR(t *testing.T, s string) dns.RR {
	t.Helper()
	rr, err := dns.NewRR(s)
	if err != nil {
		t.Fatalf("parse %q: %v", s, err)
	}
	return rr
}

// fwdSecKey is a zone key with its private half.
type fwdSecKey struct {
	dnskey *dns.DNSKEY
	priv   crypto.Signer
}

func newFwdSecKey(t *testing.T, zone string) *fwdSecKey {
	t.Helper()
	k := &dns.DNSKEY{Hdr: dns.RR_Header{Name: zone, Rrtype: dns.TypeDNSKEY, Class: dns.ClassINET, Ttl: 300},
		Flags: 257, Protocol: 3, Algorithm: dns.ED25519}
	p, err := generateSigningKey(k, 256)
	if err != nil {
		t.Fatal(err)
	}
	return &fwdSecKey{dnskey: k, priv: p.(crypto.Signer)}
}

// sign returns rrs followed by their RRSIG, as a message section carries them.
func (k *fwdSecKey) sign(t *testing.T, rrs ...dns.RR) []dns.RR {
	t.Helper()
	sig := &dns.RRSIG{Hdr: dns.RR_Header{Ttl: rrs[0].Header().Ttl}, Algorithm: dns.ED25519, KeyTag: k.dnskey.KeyTag(), SignerName: k.dnskey.Hdr.Name,
		Inception: uint32(time.Now().Add(-time.Hour).Unix()), Expiration: uint32(time.Now().Add(time.Hour).Unix())}
	if err := sig.Sign(k.priv, rrs); err != nil {
		t.Fatal(err)
	}
	return append(append([]dns.RR{}, rrs...), sig)
}

// n3RR is an NSEC3 in zone, with no salt and iterations, matching name, or,
// with cover, covering it with an interval that holds its hash and no other.
func n3RR(zone, name string, cover bool, flags uint8, iterations uint16, types ...uint16) *dns.NSEC3 {
	h := dns.HashName(name, dns.SHA1, iterations, "")
	owner := h
	if cover {
		owner = refHashStep(h, -1)
	}
	return &dns.NSEC3{Hdr: dns.RR_Header{Name: owner + "." + zone, Rrtype: dns.TypeNSEC3, Class: dns.ClassINET, Ttl: 300},
		Hash: dns.SHA1, Flags: flags, Iterations: iterations, HashLength: 20, NextDomain: refHashStep(h, 1), TypeBitMap: types}
}

const refHashDigits = "0123456789ABCDEFGHIJKLMNOPQRSTUV"

// refHashStep is the base32hex hash one step after h, or before it for a
// negative step.
func refHashStep(h string, step int) string {
	b := []byte(h)
	for i := len(b) - 1; i >= 0; i-- {
		switch j := strings.IndexByte(refHashDigits, b[i]) + step; {
		case j >= len(refHashDigits):
			b[i] = refHashDigits[0]
		case j < 0:
			b[i] = refHashDigits[len(refHashDigits)-1]
		default:
			b[i] = refHashDigits[j]
			return string(b)
		}
	}
	return string(b)
}
