package core

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"math/big"
	"sync"
	"testing"
)

var (
	gkRSAOnce sync.Once
	gkRSAKey  *rsa.PrivateKey
)

// gkRSA is one 2048-bit RSA key for every test in this file.
func gkRSA(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	gkRSAOnce.Do(func() {
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			panic(err)
		}
		gkRSAKey = k
	})
	return gkRSAKey
}

// gkECDSA is one P-256 key for the tests that need a valid public point.
func gkECDSA(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// An RSA public exponent that is even is not a public key: the standard
// library refuses to use it, so PublicKey must say so instead of handing it
// out.
func TestJSONWebKeyRSAEvenExponent(t *testing.T) {
	rk := gkRSA(t)
	for _, tc := range []struct {
		name string
		e    []byte
		ok   bool
	}{
		{"65537", []byte{1, 0, 1}, true},
		{"3", []byte{3}, true},
		{"2", []byte{2}, false},
		{"65536", []byte{1, 0, 0}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			k := &JSONWebKey{Kty: JWKKtyRSA, N: rk.N.Bytes(), E: tc.e}
			pub, err := k.PublicKey()
			switch {
			case tc.ok && err != nil:
				t.Fatalf("PublicKey refused a valid exponent: %v", err)
			case tc.ok && pub.(*rsa.PublicKey).E != int(new(big.Int).SetBytes(tc.e).Int64()):
				t.Fatalf("exponent changed: %v", pub)
			case !tc.ok && !errors.Is(err, ErrJWKInvalidPublicKey):
				t.Fatalf("PublicKey on an even exponent: %v, want ErrJWKInvalidPublicKey", err)
			}
		})
	}
}

// Keys a caller built by hand can be incomplete or a typed nil. The
// constructors answer with an error; they do not panic.
func TestNewJSONWebKeyFromIncompleteGoKeys(t *testing.T) {
	cases := []struct {
		name string
		run  func() error
		want error
	}{
		{"rsa public without N", func() error {
			_, err := NewJSONWebKeyFromPublic(&rsa.PublicKey{E: 65537})
			return err
		}, ErrJWKInvalidPublicKey},
		{"typed-nil rsa public", func() error {
			_, err := NewJSONWebKeyFromPublic((*rsa.PublicKey)(nil))
			return err
		}, ErrJWKInvalidPublicKey},
		{"typed-nil ecdsa public", func() error {
			_, err := NewJSONWebKeyFromPublic((*ecdsa.PublicKey)(nil))
			return err
		}, ErrJWKInvalidPublicKey},
		{"ecdsa public without a curve", func() error {
			_, err := NewJSONWebKeyFromPublic(&ecdsa.PublicKey{})
			return err
		}, ErrJWKInvalidPublicKey},
		{"typed-nil ecdh public", func() error {
			_, err := NewJSONWebKeyFromPublic((*ecdh.PublicKey)(nil))
			return err
		}, ErrJWKInvalidPublicKey},
		{"typed-nil rsa private", func() error {
			_, err := NewJSONWebKeyFromPrivate((*rsa.PrivateKey)(nil))
			return err
		}, ErrJWKInvalidPrivateKey},
		{"typed-nil ecdsa private", func() error {
			_, err := NewJSONWebKeyFromPrivate((*ecdsa.PrivateKey)(nil))
			return err
		}, ErrJWKInvalidPrivateKey},
		{"typed-nil ecdh private", func() error {
			_, err := NewJSONWebKeyFromPrivate((*ecdh.PrivateKey)(nil))
			return err
		}, ErrJWKInvalidPrivateKey},
		{"empty rsa private", func() error {
			_, err := NewJSONWebKeyFromPrivate(&rsa.PrivateKey{})
			return err
		}, ErrJWKRSAOth},
		// A sign is lost in big.Int.Bytes, so a negative or zero value would
		// export as its magnitude: e = -65537 as "AQAB", a different key.
		{"rsa public with a negative exponent", func() error {
			_, err := NewJSONWebKeyFromPublic(&rsa.PublicKey{N: gkRSA(t).N, E: -65537})
			return err
		}, ErrJWKInvalidPublicKey},
		{"rsa public with a zero exponent", func() error {
			_, err := NewJSONWebKeyFromPublic(&rsa.PublicKey{N: gkRSA(t).N, E: 0})
			return err
		}, ErrJWKInvalidPublicKey},
		{"rsa public with a negative modulus", func() error {
			_, err := NewJSONWebKeyFromPublic(&rsa.PublicKey{N: new(big.Int).Neg(gkRSA(t).N), E: 65537})
			return err
		}, ErrJWKInvalidPublicKey},
		{"rsa public with a zero modulus", func() error {
			_, err := NewJSONWebKeyFromPublic(&rsa.PublicKey{N: new(big.Int), E: 65537})
			return err
		}, ErrJWKInvalidPublicKey},
		{"ecdsa public with a curve and no coordinates", func() error {
			_, err := NewJSONWebKeyFromPublic(&ecdsa.PublicKey{Curve: elliptic.P256()})
			return err
		}, ErrJWKInvalidPublicKey},
		{"ecdsa public without X", func() error {
			k := gkECDSA(t)
			_, err := NewJSONWebKeyFromPublic(&ecdsa.PublicKey{Curve: k.Curve, Y: k.Y})
			return err
		}, ErrJWKInvalidPublicKey},
		{"ecdsa public without Y", func() error {
			k := gkECDSA(t)
			_, err := NewJSONWebKeyFromPublic(&ecdsa.PublicKey{Curve: k.Curve, X: k.X})
			return err
		}, ErrJWKInvalidPublicKey},
		{"ecdsa private with a valid public point and no scalar", func() error {
			k := *gkECDSA(t)
			k.D = nil
			_, err := NewJSONWebKeyFromPrivate(&k)
			return err
		}, ErrJWKInvalidPrivateKey},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("panic: %v", r)
				}
			}()
			if err := tc.run(); !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
		})
	}
}

// A Go key whose parts do not fit together must not export. Without the
// check the JWK marshals and parses and only PrivateKey, at the importing
// end, finds it out.
func TestNewJSONWebKeyFromPrivateRefusesInconsistentKeys(t *testing.T) {
	rk := gkRSA(t)

	roundTrips := func(t *testing.T, priv any) {
		t.Helper()
		k, err := NewJSONWebKeyFromPrivate(priv)
		if err != nil {
			t.Fatalf("a consistent key was refused: %v", err)
		}
		if _, err := k.PrivateKey(); err != nil {
			t.Fatalf("the exported key does not restore: %v", err)
		}
	}
	refused := func(t *testing.T, priv any) {
		t.Helper()
		k, err := NewJSONWebKeyFromPrivate(priv)
		if !errors.Is(err, ErrJWKInvalidPrivateKey) {
			t.Fatalf("got %v (key %v), want ErrJWKInvalidPrivateKey", err, k != nil)
		}
	}

	t.Run("rsa with its CRT cache", func(t *testing.T) { roundTrips(t, rk) })
	t.Run("rsa without a CRT cache", func(t *testing.T) {
		c := *rk
		c.Precomputed = rsa.PrecomputedValues{}
		roundTrips(t, &c)
	})
	t.Run("rsa D edited after the cache was made", func(t *testing.T) {
		c := *rk
		c.D = big.NewInt(1)
		refused(t, &c)
	})
	t.Run("rsa D shifted by a multiple of p-1 and q-1 is still the same key", func(t *testing.T) {
		// d + lcm(p-1, q-1) inverts e just as well and gives the same dp and
		// dq, so it is a valid private exponent and must export.
		p1 := new(big.Int).Sub(rk.Primes[0], big.NewInt(1))
		q1 := new(big.Int).Sub(rk.Primes[1], big.NewInt(1))
		lambda := new(big.Int).Div(new(big.Int).Mul(p1, q1), new(big.Int).GCD(nil, nil, p1, q1))
		c := *rk
		c.D = new(big.Int).Add(rk.D, lambda)
		roundTrips(t, &c)
	})

	_, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	t.Run("ed25519", func(t *testing.T) { roundTrips(t, edPriv) })
	t.Run("ed25519 public half is not the seed's", func(t *testing.T) {
		bad := append(ed25519.PrivateKey(nil), edPriv...)
		bad[ed25519.PrivateKeySize-1] ^= 1
		refused(t, bad)
	})

	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	t.Run("ecdsa", func(t *testing.T) { roundTrips(t, ec) })
	t.Run("ecdsa public half is another key's", func(t *testing.T) {
		bad := *ec
		bad.PublicKey = other.PublicKey
		refused(t, &bad)
	})

	xk, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	t.Run("x25519", func(t *testing.T) { roundTrips(t, xk) })
}
