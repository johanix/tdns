/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package doh3

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"net/http"
	"testing"
	"time"

	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
	"github.com/quic-go/quic-go/http3"
)

func selfSignedTLS(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "doh3-test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func dohAnswer(w http.ResponseWriter, req *http.Request) {
	body, _ := io.ReadAll(req.Body)
	q := new(dns.Msg)
	if err := q.Unpack(body); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	r := new(dns.Msg).SetReply(q)
	packed, _ := r.Pack()
	w.Header().Set("Content-Type", "application/dns-message")
	_, _ = w.Write(packed)
}

// startH3 runs an HTTP/3 DoH server on 127.0.0.1 and returns its host:port
// and the paths and Hosts it saw.
func startH3(t *testing.T) (string, chan [2]string) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	seen := make(chan [2]string, 4)
	srv := &http3.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			if req.ProtoMajor != 3 {
				http.Error(w, "HTTP/3 only", http.StatusHTTPVersionNotSupported)
				return
			}
			seen <- [2]string{req.URL.Path, req.Host}
			dohAnswer(w, req)
		}),
		TLSConfig: http3.ConfigureTLSConfig(&tls.Config{Certificates: []tls.Certificate{selfSignedTLS(t)}}),
	}
	go func() { _ = srv.Serve(pc) }()
	t.Cleanup(func() { _ = srv.Close(); _ = pc.Close() })
	return pc.LocalAddr().String(), seen
}

// WithHTTP3 makes DoH speak HTTP/3 to the address it is given, with the
// client's path and Host; the exchange reports the address it reached. A
// client without it speaks TCP, which an HTTP/3 server does not answer.
func TestDoHOverHTTP3(t *testing.T) {
	addr, seen := startH3(t)
	insecure := &tls.Config{InsecureSkipVerify: true}
	c := core.NewDNSClient(core.TransportDoH, "443", insecure, WithHTTP3(), core.WithTimeout(2e9),
		core.WithDoHPath("/q"), core.WithDoHHost("dns.test.example"))
	if !c.HTTP3 {
		t.Fatal("WithHTTP3 did not take")
	}
	m := new(dns.Msg)
	m.SetQuestion("h3.test.example.", dns.TypeA)
	r, _, xres, err := c.ExchangeWithResult(m, addr, false)
	if err != nil || r == nil || r.Id != m.Id {
		t.Fatalf("exchange over HTTP/3: %v, %v", r, err)
	}
	if got := <-seen; got != [2]string{"/q", "dns.test.example"} {
		t.Errorf("path and Host %q", got)
	}
	if xres.RemoteAddr != addr || xres.WireTransport != core.TransportDoH || !xres.HTTP3 {
		t.Errorf("result %+v, want %s over doh", xres, addr)
	}

	// The family is enforced on the QUIC dial too, and a dial that failed
	// reports no address: none was reached.
	v6 := core.NewDNSClient(core.TransportDoH, "443", insecure, WithHTTP3(), core.WithAddrFamily(core.FamilyIPv6), core.WithTimeout(1e9))
	if _, _, xres, err := v6.ExchangeWithResult(m, addr, false); err == nil || xres.RemoteAddr != "" {
		t.Errorf("an IPv6-only HTTP/3 client to an IPv4 address: %v, reached %q", err, xres.RemoteAddr)
	}

	// ForDoHEndpoint passes it on.
	base := core.NewDNSClient(core.TransportDoH, "443", insecure, core.WithTimeout(2e9))
	if ep := base.ForDoHEndpoint("", "", "", WithHTTP3()); ep == nil || !ep.HTTP3 || base.HTTP3 {
		t.Errorf("ForDoHEndpoint with WithHTTP3: %+v; base changed: %v", ep, base.HTTP3)
	}
	if _, _, err := base.Exchange(m, addr, false); err == nil {
		t.Error("a TCP DoH client reached an HTTP/3-only server")
	}
}
