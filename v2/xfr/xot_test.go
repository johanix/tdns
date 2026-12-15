package xfr

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"io"
	"log"
	"math/big"
	"net"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

// xotCert is a self-signed certificate for ns1.test and 127.0.0.1, its own CA.
func xotCert(t *testing.T) (tls.Certificate, *x509.Certificate) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "xot-test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		DNSNames:    []string{"ns1.test"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		BasicConstraintsValid: true, IsCA: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, leaf
}

// xotServer accepts TLS connections with cert, asking for a client certificate,
// and reports what each client presented.
func xotServer(t *testing.T, cert tls.Certificate) (string, <-chan []*x509.Certificate) {
	t.Helper()
	l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert},
		NextProtos: []string{"dot"}, ClientAuth: tls.RequestClientCert})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	clients := make(chan []*x509.Certificate, 16)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				if c.(*tls.Conn).Handshake() != nil {
					return
				}
				clients <- c.(*tls.Conn).ConnectionState().PeerCertificates
				_, _ = c.Write([]byte{0})
			}()
		}
	}()
	return l.Addr().String(), clients
}

// xotHandshake connects to addr with cfg, and returns once the server is through
// the handshake too.
func xotHandshake(t *testing.T, cfg *tls.Config, addr string) error {
	t.Helper()
	if cfg == nil {
		t.Fatal("no TLS config for a dot peer")
	}
	c, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", addr, cfg)
	if err != nil {
		return err
	}
	defer c.Close()
	_, err = c.Read(make([]byte, 1))
	return err
}

func dotPeer(addr, tlsAuth string) PeerConf {
	return PeerConf{Addr: addr, Key: NOKEY, Transport: TransportDoT, TLSAuth: tlsAuth, TLSName: "ns1.test"}
}

func pinPeer(addr string, pins ...string) PeerConf {
	p := dotPeer(addr, TLSAuthPin)
	p.Pins = pins
	return p
}

var unmatchedPin = base64.StdEncoding.EncodeToString(make([]byte, sha256.Size))

func tlsaOf(cert *x509.Certificate) *core.RRset {
	sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return &core.RRset{RRtype: dns.TypeTLSA, RRs: []dns.RR{&dns.TLSA{
		Hdr:   dns.RR_Header{Name: "_853._tcp.ns1.test.", Rrtype: dns.TypeTLSA, Class: dns.ClassINET},
		Usage: 3, Selector: 1, MatchingType: 1, Certificate: hex.EncodeToString(sum[:]),
	}}}
}

func answer(rrset *core.RRset, validated bool, err error) TLSALookup {
	return func(string, string) (*core.RRset, bool, error) { return rrset, validated, err }
}

func wantError(t *testing.T, what string, err error, text string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), text) {
		t.Errorf("%s: %v, want an error with %q", what, err, text)
	}
}

func TestClientTLSConfig(t *testing.T) {
	cfg, err := ClientTLSConfig(PeerConf{Addr: "192.0.2.1:53", TLSAuth: TLSAuthPin}, nil, nil, nil)
	if cfg != nil || err != nil {
		t.Errorf("do53: (%v, %v), want (nil, nil)", cfg, err)
	}
	for what, c := range map[string]struct{ addr, tlsName, sni string }{
		"a hostname":                {"ns1.test:853", "", "ns1.test"},
		"a hostname without a port": {"ns1.test", "", "ns1.test"},
		"tls-name over the address": {"ns1.test:853", "ns2.test", "ns2.test"},
		"an IP literal":             {"192.0.2.1:853", "", ""},
		"an IP literal with a name": {"[2001:db8::1]:853", "ns2.test", "ns2.test"},
	} {
		cfg, err := ClientTLSConfig(PeerConf{Addr: c.addr, Transport: TransportDoT, TLSAuth: TLSAuthPKIX, TLSName: c.tlsName}, nil, nil, nil)
		if err != nil {
			t.Errorf("%s: %v", what, err)
			continue
		}
		if cfg.ServerName != c.sni || cfg.MinVersion != tls.VersionTLS13 || !slices.Equal(cfg.NextProtos, []string{"dot"}) ||
			len(cfg.Certificates) != 0 || cfg.InsecureSkipVerify {
			t.Errorf("%s: SNI %q, min version %x, ALPN %v, %d certificates, skip verify %v",
				what, cfg.ServerName, cfg.MinVersion, cfg.NextProtos, len(cfg.Certificates), cfg.InsecureSkipVerify)
		}
	}
	_, err = ClientTLSConfig(dotPeer("192.0.2.1:853", "nope"), nil, nil, nil)
	wantError(t, "an unknown tls-auth", err, "unsupported tls-auth")
	_, err = ClientTLSConfig(PeerConf{Addr: "192.0.2.1:853", Transport: TransportDoT, TLSAuth: TLSAuthDANE}, nil, answer(nil, true, nil), nil)
	wantError(t, "dane without a name", err, "has no DNS name")
	_, err = ClientTLSConfig(dotPeer("192.0.2.1:853", TLSAuthDANE), nil, nil, nil)
	wantError(t, "dane without a lookup", err, "no TLSA lookup")
}

func TestClientTLSConfigPin(t *testing.T) {
	cert, leaf := xotCert(t)
	addr, _ := xotServer(t, cert)
	for what, c := range map[string]struct {
		pins []string
		ok   bool
	}{
		"the pin":           {[]string{SPKISHA256(leaf)}, true},
		"the second of two": {[]string{unmatchedPin, SPKISHA256(leaf)}, true},
		"another pin":       {[]string{unmatchedPin}, false},
		"no pin":            {nil, false},
	} {
		cfg, err := ClientTLSConfig(pinPeer(addr, c.pins...), nil, nil, nil)
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		err = xotHandshake(t, cfg, addr)
		if c.ok && err != nil {
			t.Errorf("%s: %v", what, err)
		}
		if !c.ok {
			wantError(t, what, err, "matches none of the")
		}
	}
}

func TestClientTLSConfigDANE(t *testing.T) {
	cert, leaf := xotCert(t)
	_, otherLeaf := xotCert(t)
	addr, _ := xotServer(t, cert)
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	gone := errors.New("the resolver is away")

	for what, c := range map[string]struct {
		rrset       *core.RRset
		validated   bool
		err         error
		wantErr     string
		unvalidated bool // the callback runs
	}{
		"validated":                 {tlsaOf(leaf), true, nil, "", false},
		"not validated":             {tlsaOf(leaf), false, nil, "", true},
		"another certificate's":     {tlsaOf(otherLeaf), true, nil, "no TLSA record", false},
		"no record":                 {&core.RRset{}, true, nil, "no TLSA record", false},
		"no RRset":                  {nil, true, nil, "no TLSA record", false},
		"the lookup failed":         {nil, false, gone, "the resolver is away", false},
		"a failed lookup's records": {tlsaOf(leaf), true, gone, "the resolver is away", false},
	} {
		var asked []string
		var called bool
		lookup := func(name, port string) (*core.RRset, bool, error) {
			asked = append(asked, name, port)
			return c.rrset, c.validated, c.err
		}
		cfg, err := ClientTLSConfig(dotPeer(addr, TLSAuthDANE), nil, lookup, func() { called = true })
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		err = xotHandshake(t, cfg, addr)
		if c.wantErr == "" && err != nil {
			t.Errorf("%s: %v", what, err)
		}
		if c.wantErr != "" {
			wantError(t, what, err, c.wantErr)
		}
		if want := []string{"ns1.test", port}; !slices.Equal(asked, want) {
			t.Errorf("%s: looked up %v, want %v", what, asked, want)
		}
		if called != c.unvalidated {
			t.Errorf("%s: the callback for an unvalidated TLSA ran: %v, want %v", what, called, c.unvalidated)
		}
	}

	// No callback is needed for an unvalidated RRset.
	cfg, err := ClientTLSConfig(dotPeer(addr, TLSAuthDANE), nil, answer(tlsaOf(leaf), false, nil), nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := xotHandshake(t, cfg, addr); err != nil {
		t.Errorf("not validated, no callback: %v", err)
	}
}

func TestClientTLSConfigPKIX(t *testing.T) {
	cert, leaf := xotCert(t)
	_, otherLeaf := xotCert(t)
	addr, _ := xotServer(t, cert)
	dir := t.TempDir()
	caFile := func(name string, data []byte) string {
		path := dir + "/" + name
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	ca := caFile("ca.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw}))
	wrongCA := caFile("wrong.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: otherLeaf.Raw}))

	for what, c := range map[string]struct {
		caFile, tlsName string
		wantErr         string
	}{
		"the issuer":         {ca, "ns1.test", ""},
		"another issuer":     {wrongCA, "ns1.test", "certificate"},
		"another name":       {ca, "ns2.test", "ns2.test"},
		"the system's roots": {"", "ns1.test", "certificate"},
	} {
		peer := dotPeer(addr, TLSAuthPKIX)
		peer.CAFile, peer.TLSName = c.caFile, c.tlsName
		cfg, err := ClientTLSConfig(peer, nil, nil, nil)
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		err = xotHandshake(t, cfg, addr)
		if c.wantErr == "" && err != nil {
			t.Errorf("%s: %v", what, err)
		}
		if c.wantErr != "" {
			wantError(t, what, err, c.wantErr)
		}
	}

	peer := dotPeer(addr, TLSAuthPKIX)
	peer.CAFile = dir + "/gone.pem"
	_, err := ClientTLSConfig(peer, nil, nil, nil)
	wantError(t, "a ca-file that is not there", err, "reading ca-file")
	peer.CAFile = caFile("junk.pem", []byte("junk"))
	_, err = ClientTLSConfig(peer, nil, nil, nil)
	wantError(t, "a ca-file with no certificate", err, "no usable certificates")
}

func TestKeysWithoutXoT(t *testing.T) {
	k := &Keys{}
	cfg, err := k.ClientTLSConfigForPeer(PeerConf{Addr: "192.0.2.1:53"})
	if cfg != nil || err != nil {
		t.Errorf("do53: (%v, %v), want (nil, nil)", cfg, err)
	}
	cfg, err = k.ClientTLSConfigForPeer(pinPeer("192.0.2.1:853", unmatchedPin))
	if cfg != nil {
		t.Errorf("dot: a TLS config, want none")
	}
	wantError(t, "dot", err, "needs a Security that provides TLS settings")
}

func TestKeysXoTClientCertificate(t *testing.T) {
	cert, leaf := xotCert(t)
	own, ownLeaf := xotCert(t)
	addr, clients := xotServer(t, cert)
	for what, c := range map[string]struct {
		own  *tls.Certificate
		want []byte
	}{
		"none":            {nil, nil},
		"the certificate": {&own, ownLeaf.Raw},
	} {
		k := &Keys{XoT: &XoTSettings{Certificate: c.own}}
		cfg, err := k.ClientTLSConfigForPeer(pinPeer(addr, SPKISHA256(leaf)))
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		if err := xotHandshake(t, cfg, addr); err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		var got []byte
		if certs := <-clients; len(certs) > 0 {
			got = certs[0].Raw
		}
		if !slices.Equal(got, c.want) {
			t.Errorf("%s: the peer got %d bytes of client certificate, want %d", what, len(got), len(c.want))
		}
	}
}

func TestKeysXoTDANE(t *testing.T) {
	cert, leaf := xotCert(t)
	addr, _ := xotServer(t, cert)

	for what, c := range map[string]struct {
		validated bool
		wantErr   string
	}{
		"validated":     {true, ""},
		"not validated": {false, "is not DNSSEC-validated"},
	} {
		k := &Keys{XoT: &XoTSettings{LookupTLSA: answer(tlsaOf(leaf), c.validated, nil)}}
		cfg, err := k.ClientTLSConfigForPeer(dotPeer(addr, TLSAuthDANE))
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		err = xotHandshake(t, cfg, addr)
		if c.wantErr == "" && err != nil {
			t.Errorf("%s: %v", what, err)
		}
		if c.wantErr != "" {
			wantError(t, what, err, c.wantErr)
		}
	}

	_, err := (&Keys{XoT: &XoTSettings{}}).ClientTLSConfigForPeer(dotPeer(addr, TLSAuthDANE))
	wantError(t, "no lookup", err, "no TLSA lookup")
}

// A program with a Keys and no more gets its SOA probe over XoT.
func TestKeysXoTProbe(t *testing.T) {
	cert, leaf := xotCert(t)
	l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"dot"}})
	if err != nil {
		t.Fatal(err)
	}
	soa := testRRs(t, testSOA(1))[0]
	started := make(chan struct{})
	srv := &dns.Server{Listener: l, Net: "tcp-tls", NotifyStartedFunc: func() { close(started) },
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
			m := new(dns.Msg)
			m.SetReply(r)
			m.Authoritative = true
			m.Answer = []dns.RR{soa}
			_ = w.WriteMsg(m)
		})}
	go func() { _ = srv.ActivateAndServe() }()
	<-started
	t.Cleanup(func() { _ = srv.Shutdown() })

	sec := &Keys{XoT: &XoTSettings{}}
	res := probe(t, Probe{Zone: testZone, Upstreams: []PeerConf{pinPeer(l.Addr().String(), SPKISHA256(leaf))},
		Security: sec, Timeout: time.Second})
	if res.SOA == nil {
		t.Errorf("no SOA: %v", res.LastErr)
	}
	res = probe(t, Probe{Zone: testZone, Upstreams: []PeerConf{pinPeer(l.Addr().String(), unmatchedPin)},
		Security: sec, Timeout: time.Second})
	if res.SOA != nil {
		t.Error("an SOA from a peer whose certificate matches no pin")
	}
	wantError(t, "another pin", res.LastErr, "matches none of the")
}

// TLS settings on an upstream that is not reached over TLS are refused: the
// zone would be pulled in the clear.
func TestAddZoneRefusesTLSSettingsWithoutDoT(t *testing.T) {
	for what, peer := range map[string]PeerConf{
		"no transport": {Addr: "192.0.2.1", TLSAuth: TLSAuthPin, Pins: []string{unmatchedPin}},
		"do53":         {Addr: "192.0.2.1", Transport: TransportDo53, TLSName: "ns.example."},
		"no tls-auth":  {Addr: "192.0.2.1", Transport: TransportDoT},
	} {
		s := NewServer(ServerConfig{Logger: log.New(io.Discard, "", 0)})
		_, err := s.AddZone(ZoneConfig{Name: testZone, Upstreams: []PeerConf{peer}})
		if err == nil || !strings.Contains(err.Error(), "upstream 192.0.2.1") {
			t.Errorf("%s: %v, want the upstream refused", what, err)
		}
	}
}
