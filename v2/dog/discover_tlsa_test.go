/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package dog

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/johanix/tdns/v2/core"
	"github.com/johanix/tdns/v2/core/discovery"
	"github.com/johanix/tdns/v2/xfr"
	"github.com/miekg/dns"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

// tlsaServer is a resolver on 127.0.0.1 with DoT and DoQ on one port and DoH
// and HTTP/3 on another; ports gives each, and do53. Its certificate over
// QUIC is not the one over TCP. Its signal, if any, names evil.example. The
// words in mode make it an auth server, or one that has TLS 1.2 over
// TCP and wants a client certificate; seen gets the host of each
// DoH request and "cert" for each client certificate.
func tlsaServer(t *testing.T, mode string, seen func(string)) (ports map[string]int, tcp, udp *x509.Certificate) {
	t.Helper()
	conf := func(alpn ...string) (*tls.Config, *x509.Certificate) {
		pair := showpinTestCert(t)
		leaf, err := x509.ParseCertificate(pair.Certificate[0])
		if err != nil {
			t.Fatal(err)
		}
		return &tls.Config{Certificates: []tls.Certificate{pair}, NextProtos: alpn}, leaf
	}
	tcpConf, tcp := conf("dot", "h2")
	udpConf, udp := conf("doq", "h3")
	if strings.Contains(mode, "wantscert") {
		tcpConf.MaxVersion, tcpConf.ClientAuth = tls.VersionTLS12, tls.RequireAnyClientCert
		tcpConf.VerifyPeerCertificate = func([][]byte, [][]*x509.Certificate) error { seen("cert"); return nil }
	}
	listen := func() (net.Listener, net.PacketConn, int) {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		pc, err := net.ListenPacket("udp", l.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = l.Close(); _ = pc.Close() })
		return l, pc, pc.LocalAddr().(*net.UDPAddr).Port
	}
	_, do53, plain := listen()
	dot, doq, dox := listen()
	h2, h3, doh := listen()
	ports = map[string]int{"do53": plain, "dot": dox, "doq": dox, "doh": doh, "h3": doh}
	answer := func(q *dns.Msg) *dns.Msg {
		m := new(dns.Msg).SetReply(q)
		m.RecursionAvailable = !strings.Contains(mode, "auth")
		owner, first := "_dns.resolver.arpa.", "h2" // and h2,h3 at the same port
		if !m.RecursionAvailable {
			owner, first = "_dns.localhost.", "h2,h3" // it has one doh endpoint an address
		}
		rr := owner + " 60 IN SVCB 1 evil.example. ipv4hint=127.0.0.1 port=%d alpn="
		if q.Question[0].Name == owner && !strings.Contains(mode, "nosignal") {
			m.Answer = []dns.RR{mustRR(t, fmt.Sprintf(rr+"dot,doq", dox)), mustRR(t, fmt.Sprintf(rr+first+` dohpath="/q{?dns}"`, doh)), mustRR(t, fmt.Sprintf(rr+`h2,h3 dohpath="/q{?dns}"`, doh))}
		}
		return m
	}
	reply := func(r io.Reader) []byte {
		body, _ := io.ReadAll(r)
		q := new(dns.Msg)
		_ = q.Unpack(body)
		packed, _ := answer(q).Pack()
		return packed
	}
	h := dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) { _ = w.WriteMsg(answer(q)) })
	web := http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		seen(req.Host)
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(reply(req.Body))
	})
	ql, err := quic.Listen(doq, udpConf, nil)
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = (&dns.Server{PacketConn: do53, Handler: h}).ActivateAndServe() }()
	go func() { _ = (&dns.Server{Listener: tls.NewListener(dot, tcpConf), Handler: h}).ActivateAndServe() }()
	go func() { _ = (&http.Server{Handler: web, TLSConfig: tcpConf.Clone()}).ServeTLS(h2, "", "") }()
	go func() { _ = (&http3.Server{Handler: web, TLSConfig: udpConf.Clone()}).Serve(h3) }()
	go func() {
		for c, err := ql.Accept(t.Context()); err == nil; c, err = ql.Accept(t.Context()) {
			go func() {
				if s, err := c.AcceptStream(t.Context()); err == nil {
					_, _ = io.CopyN(io.Discard, s, 2)
					packed := reply(s)
					_, _ = s.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(packed))), packed...))
					_ = s.Close()
				}
			}()
		}
	}()
	return ports, tcp, udp
}

// +discover with +tlsa verifies the endpoint it chose by the validated TLSA
// record of the name the user gave, for the endpoint's port and protocol. The
// name in the signal, whose records here all match, never counts; and
// without a match nothing is sent.
func TestDiscoverTLSA(t *testing.T) {
	for _, c := range []struct{ want, records, err string }{
		{"dot", "tcp udp", ""}, {"doq", "tcp udp", ""}, {"doh", "tcp udp", ""}, {"h3", "tcp udp", ""},
		{"any", "tcp udp", ""},
		{"dot", "swapped", "no validated TLSA record"},
		{"h3", "swapped", "no validated TLSA record"},
		{"dot", "udp", "not provably secure"},
		{"doq", "tcp", "not provably secure"},
		{"h3", "tcp", "not provably secure"},
		{"dot", "unsigned tcp", "not provably secure"},
		{"dot", "", "not provably secure"},
		{"any", "tcp udp nosignal", "discovery chose udp"},
		{"doh", "tcp udp auth", ""}, {"h3", "tcp udp auth", ""},
		{"dot", "tcp udp wantscert", ""},
		{"dot", "swapped wantscert", "no validated TLSA record"},
	} {
		t.Run(c.want+" "+c.records, func(t *testing.T) {
			var mu sync.Mutex
			var saw []string
			ports, tcp, udp := tlsaServer(t, c.records, func(s string) { mu.Lock(); saw = append(saw, s); mu.Unlock() })
			tr := newChaseTree(t)
			evil, zone := tr.zone("evil.example."), tr.addZone("localhost.", !strings.Contains(c.records, "unsigned"))
			add := func(z *treeZone, proto string, leaf *x509.Certificate) {
				for _, p := range []string{"dot", "doh"} {
					rr, err := xfr.NewTlsaRRProto(z.apex, uint16(ports[p]), proto, leaf)
					if err != nil {
						t.Fatal(err)
					}
					z.add(rr.String())
				}
			}
			add(evil, "tcp", tcp)
			add(evil, "udp", udp)
			if strings.Contains(c.records, "swapped") {
				add(zone, "tcp", udp)
				add(zone, "udp", tcp)
			}
			if strings.Contains(c.records, "tcp") {
				add(zone, "tcp", tcp)
			}
			if strings.Contains(c.records, "udp") {
				add(zone, "udp", udp)
			}
			anchors := filepath.Join(t.TempDir(), "anchors")
			if err := os.WriteFile(anchors, []byte(tr.anchors()[0].String()+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			var out, errOut strings.Builder
			arg := strings.TrimSuffix("+discover="+c.want, "=any")
			args := []string{"@localhost", "www.example", arg, "+tlsa", "+time=2"}
			if strings.Contains(c.records, "wantscert") {
				cert, key := writeTestPair(t)
				args = append(args, "+cert="+cert, "+key="+key)
			}
			r := &run{Request: Request{Args: args,
				Port: fmt.Sprint(ports["do53"]), IPv4Only: true, Resolver: "127.0.0.1", TrustAnchorFile: anchors},
				out: &out, errOut: &errOut, options: map[string]string{}, tlsaClient: tr}
			res, err := r.do(t.Context())
			if len(res) != 1 || res[0].Discovery == nil {
				t.Fatalf("results %+v, error %v, want what discovery found", res, err)
			}
			mu.Lock()
			defer mu.Unlock()
			var verified []discovery.Endpoint
			for _, e := range res[0].Discovery.Endpoints {
				if e.Verdict == discovery.Verified {
					verified = append(verified, e)
				}
			}
			if c.err != "" {
				if err == nil || !strings.Contains(err.Error(), c.err) || res[0].Msg != nil || len(verified) != 0 {
					t.Errorf("error %v, message %v, verified %+v; want %q and nothing sent", err, res[0].Msg, verified, c.err)
				}
				if len(saw) != 0 {
					t.Errorf("a server that is not verified got %q", saw)
				}
				return
			}
			leaf := tcp
			if c.want == "doq" || c.want == "h3" {
				leaf = udp
			}
			if err != nil || res[0].Msg == nil || len(verified) != 1 || verified[0].SNI != "localhost" || !bytes.Equal(verified[0].Leaf.Raw, leaf.Raw) {
				t.Fatalf("error %v, message %v, verified %+v", err, res[0].Msg, verified)
			}
			host := fmt.Sprintf("localhost:%d", ports["doh"])
			if strings.Contains(c.records, "auth") && !slices.Equal(saw, []string{host}) {
				t.Errorf("DoH host %q, want %s", saw, host)
			}
			if strings.Contains(c.records, "wantscert") && len(saw) == 0 {
				t.Error("no client certificate was given")
			}
			if !strings.Contains(out.String(), "(verified)") || strings.Contains(errOut.String(), "NOT verified") {
				t.Errorf("output:\n%s%s", out.String(), errOut.String())
			}
		})
	}
	_, err := Request{Args: []string{"@localhost", "+discover", "+tlsa"}}.Run(t.Context(), io.Discard, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "give a name to query") {
		t.Errorf("without a query: error %v", err)
	}
}

// writeTestPair writes a certificate and its key, for +cert and +key.
func writeTestPair(t *testing.T) (cert, key string) {
	t.Helper()
	pair := showpinTestCert(t)
	der, err := x509.MarshalPKCS8PrivateKey(pair.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, key = filepath.Join(t.TempDir(), "cert"), filepath.Join(t.TempDir(), "key")
	for file, b := range map[string]*pem.Block{cert: {Type: "CERTIFICATE", Bytes: pair.Certificate[0]}, key: {Type: "PRIVATE KEY", Bytes: der}} {
		if err := os.WriteFile(file, pem.EncodeToMemory(b), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return cert, key
}

// +time bounds the fetch of the certificate from a server that says nothing.
func TestFetchServerCertsTimeout(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	start := time.Now()
	_, err = fetchServerCerts(t.Context(), map[string]string{"transport": "DoT", "timeout": "1"}, core.FamilyAny, &tls.Config{InsecureSkipVerify: true}, l.Addr().String())
	if took := time.Since(start); err == nil || took > 3*time.Second {
		t.Errorf("error %v after %v, want a timeout after 1s", err, took)
	}
}
