/*
 * Copyright (c) Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */
package tdns

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"net"
	"runtime"
	"strings"
	"testing"
	"time"
)

// checkCertAlgorithm runs every way this PKI makes a certificate with a key
// of algorithm alg: a CA and a leaf it issues, a self-signed leaf, and a CSR
// that the CA signs. Each certificate must parse back from its PEM, carry a
// key that keyIs accepts, have the pin of its own key, and serve a TLS 1.3
// handshake whose client verifies the server by that pin.
func checkCertAlgorithm(t *testing.T, alg CertAlgorithm, keyIs func(crypto.PublicKey) error) {
	t.Helper()
	name := "n." + string(alg) + ".test"
	check := func(what string, cert *x509.Certificate, certPEM []byte, key crypto.Signer) {
		t.Helper()
		back, err := ParseCertPEM(certPEM)
		if err != nil || !back.Equal(cert) {
			t.Fatalf("%s: %s does not parse back: %v", alg, what, err)
		}
		if err := keyIs(cert.PublicKey); err != nil {
			t.Fatalf("%s: %s: %v", alg, what, err)
		}
		if key != nil && !samePublicKey(key.Public(), cert.PublicKey) {
			t.Fatalf("%s: %s is not for its key", alg, what)
		}
		if got, want := SPKISHA256(cert), pinOfKey(t, cert.PublicKey); got != want {
			t.Fatalf("%s: %s has pin %s, its key %s", alg, what, got, want)
		}
		if _, rsaKey := cert.PublicKey.(*rsa.PublicKey); !rsaKey && cert.KeyUsage&x509.KeyUsageKeyEncipherment != 0 {
			t.Fatalf("%s: %s has keyEncipherment, which is for RSA keys only", alg, what)
		}
	}

	// A CA, and its key read back the way cert leaf and sign load it.
	ca, err := CreateCA(CAOptions{Name: "ca." + string(alg), Alg: alg})
	if err != nil {
		t.Fatalf("%s: CreateCA: %v", alg, err)
	}
	caKey, err := ParsePrivateKeyPEM(ca.KeyPEM)
	if err != nil {
		t.Fatalf("%s: the CA key does not load: %v", alg, err)
	}
	check("CA", ca.Cert, ca.CertPEM, caKey)
	roots := x509.NewCertPool()
	roots.AddCert(ca.Cert)

	// A leaf the CA issues.
	leaf, err := IssueLeaf(ca.Cert, caKey, LeafOptions{Name: name, DNSNames: []string{name},
		IPs: []net.IP{net.ParseIP("127.0.0.1")}, Server: true, Client: true, Alg: alg})
	if err != nil {
		t.Fatalf("%s: IssueLeaf: %v", alg, err)
	}
	leafKey, err := ParsePrivateKeyPEM(leaf.KeyPEM)
	if err != nil {
		t.Fatalf("%s: leaf key: %v", alg, err)
	}
	check("leaf", leaf.Cert, leaf.CertPEM, leafKey)
	if _, err := leaf.Cert.Verify(x509.VerifyOptions{Roots: roots, DNSName: name,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}); err != nil {
		t.Fatalf("%s: the leaf does not verify against its CA: %v", alg, err)
	}

	// A self-signed leaf: its own root.
	self, err := CreateSelfSignedLeaf(LeafOptions{Name: name, DNSNames: []string{name}, Server: true, Alg: alg})
	if err != nil {
		t.Fatalf("%s: CreateSelfSignedLeaf: %v", alg, err)
	}
	selfKey, err := ParsePrivateKeyPEM(self.KeyPEM)
	if err != nil {
		t.Fatalf("%s: self-signed key: %v", alg, err)
	}
	check("self-signed leaf", self.Cert, self.CertPEM, selfKey)
	if err := self.Cert.CheckSignature(self.Cert.SignatureAlgorithm, self.Cert.RawTBSCertificate, self.Cert.Signature); err != nil {
		t.Fatalf("%s: the self-signed leaf is not signed by its own key: %v", alg, err)
	}
	if d := time.Until(self.Cert.NotAfter); d < DefaultLeafValidity-2*time.Hour {
		t.Fatalf("%s: a self-signed leaf with no validity expires in %v, want the default %v", alg, d, DefaultLeafValidity)
	}

	// A CSR with a fresh key, signed by the CA.
	csrPEM, csrKeyPEM, err := CreateCSR(CSROptions{Name: name, DNSNames: []string{name}, Alg: alg})
	if err != nil {
		t.Fatalf("%s: CreateCSR: %v", alg, err)
	}
	csrKey, err := ParsePrivateKeyPEM(csrKeyPEM)
	if err != nil {
		t.Fatalf("%s: CSR key: %v", alg, err)
	}
	signed, err := SignCSR(ca.Cert, caKey, csrPEM, SignOptions{Server: true})
	if err != nil {
		t.Fatalf("%s: SignCSR: %v", alg, err)
	}
	check("signed CSR", signed.Cert, signed.CertPEM, csrKey)
	if _, err := signed.Cert.Verify(x509.VerifyOptions{Roots: roots, DNSName: name}); err != nil {
		t.Fatalf("%s: the signed CSR does not verify against its CA: %v", alg, err)
	}

	// TLS 1.3, server verified by pin: the self-signed leaf with the CA's
	// leaf as the client's certificate, and the signed CSR alone.
	pinnedHandshake(t, alg, self.CertPEM, self.KeyPEM, leaf.CertPEM, leaf.KeyPEM)
	pinnedHandshake(t, alg, signed.CertPEM, csrKeyPEM, nil, nil)
}

// pinnedHandshake runs a TLS 1.3 handshake whose client verifies the server
// by its pin, as the management API and XoT pin mode do, and fails the test
// unless it succeeds and a wrong pin is refused. With a client pair the
// server must see the client's certificate, by its pin.
func pinnedHandshake(t *testing.T, alg CertAlgorithm, srvCertPEM, srvKeyPEM, cliCertPEM, cliKeyPEM []byte) {
	t.Helper()
	srvLeaf, err := ParseCertPEM(srvCertPEM)
	if err != nil {
		t.Fatal(err)
	}
	pin := SPKISHA256(srvLeaf)
	if err := handshake(srvCertPEM, srvKeyPEM, cliCertPEM, cliKeyPEM, pin); err != nil {
		t.Fatalf("%s: TLS 1.3 handshake verified by pin: %v", alg, err)
	}
	wrong := base64.StdEncoding.EncodeToString(make([]byte, sha256.Size))
	if err := handshake(srvCertPEM, srvKeyPEM, cliCertPEM, cliKeyPEM, wrong); err == nil || !strings.Contains(err.Error(), "not one of") {
		t.Fatalf("%s: a handshake with the wrong pin: err = %v, want the pin refusal", alg, err)
	}
}

func handshake(srvCertPEM, srvKeyPEM, cliCertPEM, cliKeyPEM []byte, pin string) error {
	srvCert, err := tls.X509KeyPair(srvCertPEM, srvKeyPEM)
	if err != nil {
		return fmt.Errorf("server pair: %v", err)
	}
	cliConf := &tls.Config{
		MinVersion:         tls.VersionTLS13,
		InsecureSkipVerify: true,
		VerifyConnection:   func(cs tls.ConnectionState) error { return verifyServerPin(cs, []string{pin}) },
	}
	var wantClientPin string
	if cliCertPEM != nil {
		cliCert, err := tls.X509KeyPair(cliCertPEM, cliKeyPEM)
		if err != nil {
			return fmt.Errorf("client pair: %v", err)
		}
		cliConf.Certificates = []tls.Certificate{cliCert}
		leaf, err := x509.ParseCertificate(cliCert.Certificate[0])
		if err != nil {
			return err
		}
		wantClientPin = SPKISHA256(leaf)
	}
	srvConf := &tls.Config{
		Certificates: []tls.Certificate{srvCert},
		MinVersion:   tls.VersionTLS13,
		ClientAuth:   tls.RequestClientCert,
	}

	// Loopback TCP, not net.Pipe: a client that refuses the pin writes its
	// alert while the server may still be writing, and an unbuffered pipe
	// would hold both until the deadline.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer ln.Close()
	deadline := time.Now().Add(10 * time.Second)
	type result struct {
		cs  tls.ConnectionState
		err error
	}
	srvDone := make(chan result, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			srvDone <- result{err: err}
			return
		}
		defer conn.Close()
		conn.SetDeadline(deadline)
		s := tls.Server(conn, srvConf)
		err = s.Handshake()
		srvDone <- result{s.ConnectionState(), err}
	}()
	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		return err
	}
	defer conn.Close()
	conn.SetDeadline(deadline)
	c := tls.Client(conn, cliConf)
	cliErr := c.Handshake()
	conn.Close() // a refused handshake leaves the server waiting for more
	srv := <-srvDone
	if cliErr != nil {
		return cliErr
	}
	if srv.err != nil {
		return fmt.Errorf("server: %v", srv.err)
	}
	if v := c.ConnectionState().Version; v != tls.VersionTLS13 {
		return fmt.Errorf("negotiated %s, want TLS 1.3", tls.VersionName(v))
	}
	if wantClientPin != "" {
		if len(srv.cs.PeerCertificates) == 0 {
			return fmt.Errorf("the server saw no client certificate")
		}
		if got := SPKISHA256(srv.cs.PeerCertificates[0]); got != wantClientPin {
			return fmt.Errorf("the server saw a client certificate with pin %s, want %s", got, wantClientPin)
		}
	}
	return nil
}

func samePublicKey(a, b crypto.PublicKey) bool {
	k, ok := a.(interface{ Equal(crypto.PublicKey) bool })
	return ok && k.Equal(b)
}

// pinOfKey is the pin computed from the key itself, not from a certificate's
// raw SubjectPublicKeyInfo.
func pinOfKey(t *testing.T, pub crypto.PublicKey) string {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatalf("marshal public key: %v", err)
	}
	sum := sha256.Sum256(der)
	return base64.StdEncoding.EncodeToString(sum[:])
}

func TestPKI_ECDSAP384(t *testing.T) {
	checkCertAlgorithm(t, CertAlgECDSAP384, func(pub crypto.PublicKey) error {
		k, ok := pub.(*ecdsa.PublicKey)
		if !ok || k.Curve != elliptic.P384() {
			return fmt.Errorf("key is %T, want an ECDSA P-384 key", pub)
		}
		return nil
	})
}

// The classic algorithms go through the same checks, so the keyUsage change
// (keyEncipherment for RSA only) is covered for them too.
func TestPKI_ClassicAlgorithmsAllWays(t *testing.T) {
	for _, alg := range []CertAlgorithm{CertAlgEd25519, CertAlgECDSAP256, CertAlgRSA2048} {
		checkCertAlgorithm(t, alg, func(crypto.PublicKey) error { return nil })
	}
}

func TestPKI_AlgorithmList(t *testing.T) {
	got := CertAlgorithmList(" | ")
	want := "ed25519 | ecdsa-p256 | ecdsa-p384 | rsa2048 | ml-dsa-65 | ml-dsa-87"
	if got != want {
		t.Fatalf("CertAlgorithmList = %q, want %q", got, want)
	}
	for _, alg := range CertAlgorithms {
		_, err := generateKey(alg)
		if err != nil && !strings.Contains(err.Error(), "Go 1.27") {
			t.Errorf("%s: %v", alg, err)
		}
	}
	if _, err := generateKey("ml-dsa-44"); err == nil || !strings.Contains(err.Error(), "ecdsa-p384") {
		t.Errorf("an unknown algorithm: err = %v, want one listing the supported ones", err)
	}
}

// The refusal an older Go build gives for ML-DSA: here as a function, so it
// is checked with every Go (pki_mldsa_go126_test.go checks that such a build
// gives it).
func TestPKI_MLDSANeedsGo127Message(t *testing.T) {
	err := errMLDSANeedsGo127(CertAlgMLDSA65)
	for _, want := range []string{"ml-dsa-65", "needs a tdns-cli built with Go 1.27 or later", runtime.Version()} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("refusal %q does not say %q", err, want)
		}
	}
}
