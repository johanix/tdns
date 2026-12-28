/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package dog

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
	"slices"
	"strconv"
	"testing"
	"time"

	core "github.com/johanix/tdns/v2/core"
	"github.com/quic-go/quic-go"
)

func showpinTestCert(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(7),
		Subject:      pkix.Name{CommonName: "showpin.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// +showpin reaches the server the way the transport does: DoQ and DoH over
// HTTP/3 over QUIC, DoT and DoH over TCP, each with its own ALPN.
func TestPinDial(t *testing.T) {
	for _, c := range []struct {
		transport, h3 string
		quic          bool
		alpn          []string
	}{
		{"DoT", "", false, []string{"dot"}},
		{"Do53", "", false, []string{"dot"}},
		{"DoH", "", false, []string{"h2", "http/1.1"}},
		{"DoH", "true", true, []string{"h3"}},
		{"DoQ", "", true, []string{"doq"}},
	} {
		q, alpn := pinDial(map[string]string{"transport": c.transport, "h3": c.h3})
		if q != c.quic || !slices.Equal(alpn, c.alpn) {
			t.Errorf("%s h3=%q: quic %v alpn %v, want %v %v", c.transport, c.h3, q, alpn, c.quic, c.alpn)
		}
	}
}

// The TLSA record +showpin prints is owned by the service it reached: _udp
// over QUIC, where a DoQ client looks for _853._udp.<server>, and _tcp
// otherwise. +tlsa looks it up there. The pin does not change with the owner.
func TestShowpinTLSAOwner(t *testing.T) {
	leaf, err := x509.ParseCertificate(showpinTestCert(t).Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	var data string
	for _, c := range []struct {
		transport, h3 string
		port          uint16
		owner         string
	}{
		{"DoT", "", 853, "_853._tcp.ns.example."},
		{"DoQ", "", 853, "_853._udp.ns.example."},
		{"DoH", "", 443, "_443._tcp.ns.example."},
		{"DoH", "true", 443, "_443._udp.ns.example."},
	} {
		options := map[string]string{"transport": c.transport, "h3": c.h3}
		rr, err := showpinTLSA(options, "ns.example", c.port, leaf)
		if err != nil {
			t.Fatalf("%s h3=%q: %v", c.transport, c.h3, err)
		}
		if rr.Hdr.Name != c.owner {
			t.Errorf("%s h3=%q: owner %s, want %s", c.transport, c.h3, rr.Hdr.Name, c.owner)
		}
		if owner := daneTLSAOwner(options, "ns.example", strconv.Itoa(int(c.port))); owner != c.owner {
			t.Errorf("%s h3=%q: +tlsa looks up %s, want %s", c.transport, c.h3, owner, c.owner)
		}
		if data == "" {
			data = rr.Certificate
		} else if rr.Certificate != data {
			t.Errorf("%s h3=%q: association data %s, want %s", c.transport, c.h3, rr.Certificate, data)
		}
	}
}

// +h3 +showpin fetches the certificate of a DoH service on UDP alone, over
// QUIC with ALPN h3, and +showpin on DoH over TCP gets past a listener that
// offers h2 and http/1.1 only, as Go's does: offered dot, it refuses.
func TestShowpinFetchesTheCertificate(t *testing.T) {
	cert := showpinTestCert(t)
	ln, err := quic.ListenAddr("127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"h3"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept(context.Background())
			if err != nil {
				return
			}
			go func() { <-c.Context().Done() }()
		}
	}()
	certs, err := fetchServerCerts(context.Background(), map[string]string{"transport": "DoH", "h3": "true"}, core.FamilyAny, &tls.Config{InsecureSkipVerify: true}, ln.Addr().String())
	if err != nil || len(certs) == 0 || !certs[0].Equal(mustLeaf(t, cert)) {
		t.Fatalf("over QUIC: %d certificates, %v", len(certs), err)
	}

	tl, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"h2", "http/1.1"}})
	if err != nil {
		t.Fatal(err)
	}
	defer tl.Close()
	go func() {
		for {
			c, err := tl.Accept()
			if err != nil {
				return
			}
			go func() { _ = c.(*tls.Conn).Handshake(); c.Close() }()
		}
	}()
	certs, err = fetchServerCerts(context.Background(), map[string]string{"transport": "DoH"}, core.FamilyAny, &tls.Config{InsecureSkipVerify: true}, tl.Addr().String())
	if err != nil || len(certs) == 0 || !certs[0].Equal(mustLeaf(t, cert)) {
		t.Fatalf("DoH over TCP: %d certificates, %v", len(certs), err)
	}
	if _, err := fetchServerCerts(context.Background(), map[string]string{"transport": "DoT"}, core.FamilyAny, &tls.Config{InsecureSkipVerify: true}, tl.Addr().String()); err == nil {
		t.Error("ALPN dot got past a listener that offers h2 and http/1.1 only; the test proves nothing")
	}
}

func mustLeaf(t *testing.T, c tls.Certificate) *x509.Certificate {
	t.Helper()
	leaf, err := x509.ParseCertificate(c.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	return leaf
}
