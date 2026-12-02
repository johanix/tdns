/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package discovery

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"testing"
	"time"
)

func TestDDRVerdict(t *testing.T) {
	ip := net.ParseIP
	withSAN := &x509.Certificate{IPAddresses: []net.IP{ip("192.0.2.1"),
		ip("2001:db8::1")}}
	noSAN := &x509.Certificate{DNSNames: []string{"dns.example.net"}}
	for _, c := range []struct {
		name          string
		chainOK       bool
		leaf          *x509.Certificate
		resolver, end string
		want          Verdict
	}{
		{"chain and SAN", true, withSAN, "192.0.2.1", "192.0.2.1", Verified},
		{"SAN for v6", true, withSAN, "2001:db8::1", "192.0.2.7", Verified},
		{"no chain", false, withSAN, "192.0.2.1", "192.0.2.1", Unverified},
		{"chain, no SAN", true, noSAN, "192.0.2.1", "192.0.2.1", Unverified},
		{"private, same", false, nil, "10.0.0.1", "10.0.0.1", Opportunistic},
		{"loopback, same", false, noSAN, "127.0.0.1", "127.0.0.1", Opportunistic},
		{"ula, same", false, nil, "fd00::53", "fd00::53", Opportunistic},
		{"private, elsewhere", false, nil, "10.0.0.1", "10.0.0.2", Unverified},
		{"public, same", false, nil, "192.0.2.1", "192.0.2.1", Unverified},
	} {
		if got := ddrVerdict(c.chainOK, c.leaf, ip(c.resolver), ip(c.end)); got != c.want {
			t.Errorf("%s: %s, want %s", c.name, got, c.want)
		}
	}
}

// A resolver given by name: verified only with a chain that verifies and the
// name in a dNSName SAN. No opportunistic verdict by name.
func TestNameVerdict(t *testing.T) {
	named := &x509.Certificate{DNSNames: []string{"dns.example.net"}}
	wild := &x509.Certificate{DNSNames: []string{"*.example.net"}}
	ipOnly := &x509.Certificate{IPAddresses: []net.IP{net.ParseIP("10.0.0.1")}}
	for _, c := range []struct {
		desc    string
		chainOK bool
		leaf    *x509.Certificate
		name    string
		want    Verdict
	}{
		{"chain and name", true, named, "dns.example.net", Verified},
		{"trailing dot", true, named, "dns.example.net.", Verified},
		{"wildcard covers it", true, wild, "dns.example.net", Verified},
		{"other name", true, named, "other.example.org", Unverified},
		{"no chain", false, named, "dns.example.net", Unverified},
		{"IP SAN only", true, ipOnly, "dns.example.net", Unverified},
		{"no leaf", true, nil, "dns.example.net", Unverified},
		{"no name", true, named, "", Unverified},
	} {
		if got := nameVerdict(c.chainOK, c.leaf, c.name); got != c.want {
			t.Errorf("%s: %s, want %s", c.desc, got, c.want)
		}
	}
}

// testCA makes a CA and a server certificate it signed, for ips.
func testCA(t *testing.T, ips ...net.IP) (*x509.CertPool, tls.Certificate) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1),
		Subject:   pkix.Name{CommonName: "test CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(caDER)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(2),
		Subject:   pkix.Name{CommonName: "dns.example.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: ips, DNSNames: []string{"dns.example.test"},
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	return pool, tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// The verdict handshake verifies the chain against Config.RootCAs: with the
// CA that signed the certificate, a resolver whose certificate names its
// address is verified; with the system roots, the same endpoint is only
// opportunistic (loopback, same address), and the note says why.
func TestJudgeUsesRootCAs(t *testing.T) {
	lo := net.ParseIP("127.0.0.1")
	pool, cert := testCA(t, lo)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert}, NextProtos: []string{"dot"}})
	if err != nil {
		t.Skipf("cannot listen: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				_ = c.(*tls.Conn).Handshake()
				c.Close()
			}()
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	for _, c := range []struct {
		roots *x509.CertPool
		want  Verdict
		note  bool
	}{
		{pool, Verified, false},
		{nil, Opportunistic, true},
	} {
		r := &run{cfg: Config{RootCAs: c.roots, DialTimeout: 2 * time.Second},
			res: &Result{Addrs: []net.IP{lo}, JudgedBy: ByAddress}}
		e := Endpoint{Transport: KindDoT, IP: lo, Port: port}
		r.judge(context.Background(), &e)
		if e.Verdict != c.want || (e.Note != "") != c.note || e.Leaf == nil ||
			e.Leaf.Subject.CommonName != "dns.example.test" {
			t.Errorf("roots %v: verdict %s, note %q; want %s",
				c.roots != nil, e.Verdict, e.Note, c.want)
		}
	}
}
