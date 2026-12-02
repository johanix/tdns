/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */
package imr

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	cache "github.com/johanix/tdns/v2/cache"
	core "github.com/johanix/tdns/v2/core"
	"github.com/johanix/tdns/v2/edns0"
	"github.com/miekg/dns"
	"github.com/quic-go/quic-go"
)

func TestBuildForwardsDefaultsAndOrder(t *testing.T) {
	forwards, diags := BuildForwards([]ForwardConf{
		{Zone: ".", Upstreams: []UpstreamConf{{Addr: "192.0.2.3"}}},
		{Zone: "Foo.Bar", Upstreams: []UpstreamConf{
			{Addr: "192.0.2.1", Transport: "doq"},
			{Addr: "192.0.2.4", Transport: "doh"},
			{Addr: "192.0.2.5", Transport: "udp"},
			{Addr: "192.0.2.6", Transport: "tcp"},
		}},
		{Zone: "bar.", Upstreams: []UpstreamConf{{Addr: "192.0.2.2", Transport: "dot", Port: 8853}}},
	})
	if len(diags) != 0 {
		t.Fatalf("BuildForwards: unexpected diags: %v", diags)
	}
	// Most-specific first: foo.bar. (2 labels), bar. (1), . (0).
	if forwards[0].Zone != "foo.bar." || forwards[1].Zone != "bar." || forwards[2].Zone != "." {
		t.Fatalf("order = %s, %s, %s", forwards[0].Zone, forwards[1].Zone, forwards[2].Zone)
	}
	// Default ports per transport, configured port wins.
	wantPorts := []struct {
		up   *ForwardUpstream
		port string
		xp   core.Transport
	}{
		{forwards[2].Upstreams[0], "53", core.TransportDo53},
		{forwards[0].Upstreams[0], "853", core.TransportDoQ},
		{forwards[0].Upstreams[1], "443", core.TransportDoH},
		{forwards[0].Upstreams[2], "53", core.TransportDo53},
		{forwards[0].Upstreams[3], "53", core.TransportDo53TCP},
		{forwards[1].Upstreams[0], "8853", core.TransportDoT},
	}
	for i, w := range wantPorts {
		if w.up.Port != w.port || w.up.Transport != w.xp {
			t.Errorf("upstream %d: port=%s transport=%s, want %s/%s",
				i, w.up.Port, core.TransportToString[w.up.Transport], w.port, core.TransportToString[w.xp])
		}
	}

	// trust-ad demands an authenticated channel and must be accepted on one.
	if _, d := BuildForwards([]ForwardConf{
		{Zone: "ok.example.", TrustAD: true, Upstreams: []UpstreamConf{
			{Addr: "192.0.2.1", Transport: "dot", TLSServerName: "dns.example.com"},
			{Addr: "192.0.2.2", Transport: "doq"},
		}},
	}); len(d) != 0 {
		t.Errorf("trust-ad with verified encrypted upstreams rejected: %v", d)
	}

	// Every one of these used to abort the whole build, and with it the
	// daemon (#475). Each must now produce a diag AND leave the table in the
	// stated shape: a zone that cannot be named (or is a duplicate of one
	// already configured) is DROPPED, everything else is QUARANTINED so that
	// names under the zone SERVFAIL instead of falling back to iteration.
	bad := []struct {
		name string
		conf []ForwardConf
		// wantZones is the number of zones that reach the table.
		wantZones int
		// wantQuarantined is how many of them are quarantined.
		wantQuarantined int
		// wantUpQuarantined counts quarantined upstreams across the table.
		wantUpQuarantined int
	}{
		{"hostname addr", []ForwardConf{{Zone: ".", Upstreams: []UpstreamConf{{Addr: "dns.example.com"}}}}, 1, 1, 1},
		{"unknown transport", []ForwardConf{{Zone: ".", Upstreams: []UpstreamConf{{Addr: "192.0.2.1", Transport: "smtp"}}}}, 1, 1, 1},
		{"tls options on do53", []ForwardConf{{Zone: ".", Upstreams: []UpstreamConf{{Addr: "192.0.2.1", TLSServerName: "x.example."}}}}, 1, 1, 1},
		// The duplicate is dropped and the FIRST definition stands, serving.
		{"duplicate zone", []ForwardConf{
			{Zone: "foo.bar.", Upstreams: []UpstreamConf{{Addr: "192.0.2.1"}}},
			{Zone: "Foo.bar", Upstreams: []UpstreamConf{{Addr: "192.0.2.2"}}},
		}, 1, 0, 0},
		// Kept, not dropped: dropping it would hand the zone to iteration.
		{"no upstreams", []ForwardConf{{Zone: "foo.bar."}}, 1, 1, 0},
		{"no zone", []ForwardConf{{Upstreams: []UpstreamConf{{Addr: "192.0.2.1"}}}}, 0, 0, 0},
		// A spoofable AD bit must not be a Secure-cache oracle: trust-ad
		// over plaintext or unverified TLS is quarantined at build time.
		{"trust-ad on do53", []ForwardConf{{Zone: ".", TrustAD: true, Upstreams: []UpstreamConf{{Addr: "192.0.2.1"}}}}, 1, 1, 1},
		{"trust-ad on tcp", []ForwardConf{{Zone: ".", TrustAD: true, Upstreams: []UpstreamConf{{Addr: "192.0.2.1", Transport: "tcp"}}}}, 1, 1, 1},
		{"trust-ad with insecure dot", []ForwardConf{{Zone: ".", TrustAD: true, Upstreams: []UpstreamConf{{Addr: "192.0.2.1", Transport: "dot", Insecure: true}}}}, 1, 1, 1},
		// The one case that keeps serving: the dot upstream authenticates,
		// so only the plaintext one is quarantined and the zone survives
		// with reduced redundancy.
		{"trust-ad with one plaintext upstream", []ForwardConf{{Zone: ".", TrustAD: true, Upstreams: []UpstreamConf{
			{Addr: "192.0.2.1", Transport: "dot"},
			{Addr: "192.0.2.2"},
		}}}, 1, 0, 1},
	}
	for _, b := range bad {
		forwards, diags := BuildForwards(b.conf)
		if len(diags) == 0 {
			t.Errorf("%s: config accepted silently, want a diag", b.name)
		}
		if len(forwards) != b.wantZones {
			t.Errorf("%s: %d zone(s) in the table, want %d", b.name, len(forwards), b.wantZones)
			continue
		}
		gotZQ, gotUQ := 0, 0
		for _, fz := range forwards {
			if fz.isQuarantined() {
				gotZQ++
			}
			for _, up := range fz.Upstreams {
				if up.isQuarantined() {
					gotUQ++
				}
			}
		}
		if gotZQ != b.wantQuarantined {
			t.Errorf("%s: %d quarantined zone(s), want %d", b.name, gotZQ, b.wantQuarantined)
		}
		if gotUQ != b.wantUpQuarantined {
			t.Errorf("%s: %d quarantined upstream(s), want %d", b.name, gotUQ, b.wantUpQuarantined)
		}
	}
}

// The TLS settings of an encrypted upstream must reach the DNS client.
func TestForwardUpstreamTLSConfig(t *testing.T) {
	forwards, diags := BuildForwards([]ForwardConf{
		{Zone: "a.example.", Upstreams: []UpstreamConf{
			{Addr: "192.0.2.1", Transport: "doq", TLSServerName: "dns.example.com"},
			{Addr: "192.0.2.2", Transport: "dot", Insecure: true},
		}},
	})
	if len(diags) != 0 {
		t.Fatalf("BuildForwards: unexpected diags: %v", diags)
	}
	doq := forwards[0].Upstreams[0].Client.(*core.DNSClient)
	if doq.TLSConfig.ServerName != "dns.example.com" {
		t.Errorf("doq ServerName = %q", doq.TLSConfig.ServerName)
	}
	if doq.TLSConfig.InsecureSkipVerify {
		t.Error("doq upstream must verify by default")
	}
	if doq.TLSConfig.MinVersion < tls.VersionTLS13 {
		t.Errorf("doq MinVersion = %x, want TLS 1.3", doq.TLSConfig.MinVersion)
	}
	if len(doq.TLSConfig.NextProtos) != 1 || doq.TLSConfig.NextProtos[0] != "doq" {
		t.Errorf("doq NextProtos = %v", doq.TLSConfig.NextProtos)
	}
	dot := forwards[0].Upstreams[1].Client.(*core.DNSClient)
	if !dot.TLSConfig.InsecureSkipVerify {
		t.Error("insecure: true did not reach the DoT client")
	}
}

func TestForwardZoneFor(t *testing.T) {
	forwards, diags := BuildForwards([]ForwardConf{
		{Zone: ".", Upstreams: []UpstreamConf{{Addr: "192.0.2.1"}}},
		{Zone: "sub.foo.bar.", Upstreams: []UpstreamConf{{Addr: "192.0.2.2"}}},
		{Zone: "foo.bar.", Upstreams: []UpstreamConf{{Addr: "192.0.2.3"}}},
	})
	if len(diags) != 0 {
		t.Fatalf("BuildForwards: unexpected diags: %v", diags)
	}
	// foo.bar. is deliberately BOTH a stub and a forward zone: equal
	// specificity means the forward wins — a stub overrides only when it is
	// strictly more specific.
	imr := &Imr{}
	imr.setZoneTable(forwards, []string{"internal.example.", "deep.sub.foo.bar.", "foo.bar."}, nil)

	cases := []struct {
		qname string
		want  string // matched forward zone, "" for iterate
	}{
		{"www.example.com.", "."},          // root forward catches everything...
		{"WWW.Foo.Bar.", "foo.bar."},       // ...unless something more specific matches (case-insensitively)
		{"foo.bar.", "foo.bar."},           // same-zone stub + forward: forward wins
		{"x.sub.foo.bar.", "sub.foo.bar."}, // longest forward match wins
		{"host.internal.example.", ""},     // stub more specific than "." wins
		{"a.deep.sub.foo.bar.", ""},        // stub more specific than sub.foo.bar. wins
		{"internal.example.", ""},          // the stub apex itself
	}
	for _, c := range cases {
		fz := imr.forwardZoneFor(c.qname)
		got := ""
		if fz != nil {
			got = fz.Zone
		}
		if got != c.want {
			t.Errorf("forwardZoneFor(%q) = %q, want %q", c.qname, got, c.want)
		}
	}

	// Without forward zones, no allocation-visible work and no match.
	if fz := (&Imr{}).forwardZoneFor("www.example.com."); fz != nil {
		t.Errorf("empty forward table matched %s", fz.Zone)
	}
}

// ----- upstream resolver double, shared by the Do53/DoT/DoH/DoQ servers -----

type upstreamQuery struct {
	Qname string
	Qtype uint16
	RD    bool
	CD    bool
}

type upstreamLog struct {
	mu      sync.Mutex
	queries []upstreamQuery
}

func (l *upstreamLog) add(q upstreamQuery) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.queries = append(l.queries, q)
}

func (l *upstreamLog) find(qname string, qtype uint16) []upstreamQuery {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []upstreamQuery
	for _, q := range l.queries {
		if q.Qname == qname && q.Qtype == qtype {
			out = append(out, q)
		}
	}
	return out
}

// upstreamAnswer is the behaviour of the resolver double: a validating
// recursive that serves fwd.example. and a fake root. It REFUSES queries
// without RD, answers www.fwd.example. A with AD=1 and
// unsigned.fwd.example. A with AD=0, NXDOMAINs nx.fwd.example. (AD=1),
// answers ". NS" (so root priming works through a forward), and answers
// everything else NODATA+SOA (AD=1 under fwd.example.). nx0.fwd.example. and
// nodata0.fwd.example. are the same NXDOMAIN and NODATA with an SOA whose TTL
// and MINIMUM are 0.
func upstreamAnswer(logr *upstreamLog, r *dns.Msg) *dns.Msg {
	q := r.Question[0]
	logr.add(upstreamQuery{Qname: q.Name, Qtype: q.Qtype, RD: r.RecursionDesired, CD: r.CheckingDisabled})

	m := new(dns.Msg)
	m.SetReply(r)
	m.RecursionAvailable = true
	if !r.RecursionDesired {
		// A forwarded query MUST carry RD; this is what separates
		// forwarding from iteration in these tests.
		m.Rcode = dns.RcodeRefused
		return m
	}

	fwdSOA := &dns.SOA{
		Hdr: dns.RR_Header{Name: "fwd.example.", Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: 60},
		Ns:  "ns.fwd.example.", Mbox: "hostmaster.fwd.example.",
		Serial: 1, Refresh: 3600, Retry: 600, Expire: 86400, Minttl: 60,
	}
	rootSOA := &dns.SOA{
		Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: 60},
		Ns:  "ns.fake-root.", Mbox: "hostmaster.fake-root.",
		Serial: 1, Refresh: 3600, Retry: 600, Expire: 86400, Minttl: 60,
	}
	zeroSOA := dns.Copy(fwdSOA).(*dns.SOA)
	zeroSOA.Hdr.Ttl, zeroSOA.Minttl = 0, 0

	switch {
	case q.Name == "www.fwd.example." && q.Qtype == dns.TypeA:
		m.AuthenticatedData = true
		m.Answer = append(m.Answer, &dns.A{
			Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300},
			A:   net.IPv4(192, 0, 2, 77),
		})
	case q.Name == "unsigned.fwd.example." && q.Qtype == dns.TypeA:
		m.Answer = append(m.Answer, &dns.A{
			Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300},
			A:   net.IPv4(192, 0, 2, 78),
		})
	case q.Name == "nx.fwd.example.":
		m.AuthenticatedData = true
		m.Rcode = dns.RcodeNameError
		m.Ns = append(m.Ns, fwdSOA)
	case q.Name == "nx0.fwd.example.":
		m.AuthenticatedData = true
		m.Rcode = dns.RcodeNameError
		m.Ns = append(m.Ns, zeroSOA)
	case q.Name == "nodata0.fwd.example.":
		m.AuthenticatedData = true
		m.Ns = append(m.Ns, zeroSOA)
	case q.Name == "." && q.Qtype == dns.TypeNS:
		m.Answer = append(m.Answer, &dns.NS{
			Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeNS, Class: dns.ClassINET, Ttl: 300},
			Ns:  "ns.fake-root.",
		})
	default:
		if dns.IsSubDomain("fwd.example.", q.Name) {
			m.AuthenticatedData = true
			m.Ns = append(m.Ns, fwdSOA)
		} else {
			m.Ns = append(m.Ns, rootSOA)
		}
	}
	return m
}

func upstreamDNSHandler(logr *upstreamLog) dns.HandlerFunc {
	return func(w dns.ResponseWriter, r *dns.Msg) {
		_ = w.WriteMsg(upstreamAnswer(logr, r))
	}
}

func splitHostPort(t *testing.T, hostport string) (string, uint16) {
	t.Helper()
	host, portStr, err := net.SplitHostPort(hostport)
	if err != nil {
		t.Fatalf("SplitHostPort(%q): %v", hostport, err)
	}
	port, _ := strconv.Atoi(portStr)
	return host, uint16(port)
}

// startTestUpstream starts the double on 127.0.0.1 UDP.
func startTestUpstream(t *testing.T) (string, uint16, *upstreamLog, func()) {
	t.Helper()
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	host, port := splitHostPort(t, pc.LocalAddr().String())

	logr := &upstreamLog{}
	started := make(chan struct{})
	srv := &dns.Server{PacketConn: pc, Handler: upstreamDNSHandler(logr), NotifyStartedFunc: func() { close(started) }}
	go func() { _ = srv.ActivateAndServe() }()
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("test upstream did not start")
	}
	return host, port, logr, func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.ShutdownContext(ctx)
	}
}

// newUpstreamTestCert makes a self-signed certificate for
// "dns.test.example" and 127.0.0.1, and a pool trusting it.
func newUpstreamTestCert(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "dns.test.example"},
		DNSNames:              []string{"dns.test.example"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse certificate: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, pool
}

// trustUpstreamCert points every encrypted upstream client of fz at the test
// pool, keeping certificate verification ON — this is the test's stand-in
// for the host trust store, not a verification bypass.
func trustUpstreamCert(t *testing.T, fz *ForwardZone, pool *x509.CertPool) {
	t.Helper()
	for _, up := range fz.Upstreams {
		if c, ok := up.Client.(*core.DNSClient); ok && c.TLSConfig != nil {
			c.TLSConfig.RootCAs = pool
		}
	}
}

// startTestUpstreamDoT starts the double behind a TLS listener.
func startTestUpstreamDoT(t *testing.T, cert tls.Certificate) (string, uint16, *upstreamLog, func()) {
	t.Helper()
	l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatalf("tls listen: %v", err)
	}
	host, port := splitHostPort(t, l.Addr().String())

	logr := &upstreamLog{}
	started := make(chan struct{})
	srv := &dns.Server{Listener: l, Handler: upstreamDNSHandler(logr), NotifyStartedFunc: func() { close(started) }}
	go func() { _ = srv.ActivateAndServe() }()
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("DoT upstream double did not start")
	}
	return host, port, logr, func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.ShutdownContext(ctx)
	}
}

// startTestUpstreamDoH starts the double behind an HTTPS /dns-query endpoint.
// No ready-wait is needed: tls.Listen has already bound and is accepting (the
// kernel backlog queues connections until Serve picks them up); http.Server
// offers no NotifyStartedFunc equivalent. The DoQ double is in the same
// position with quic.ListenAddr.
func startTestUpstreamDoH(t *testing.T, cert tls.Certificate) (string, uint16, *upstreamLog, func()) {
	t.Helper()
	l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatalf("tls listen: %v", err)
	}
	host, port := splitHostPort(t, l.Addr().String())

	logr := &upstreamLog{}
	mux := http.NewServeMux()
	mux.HandleFunc("/dns-query", func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(io.LimitReader(r.Body, 65535))
		if err != nil {
			http.Error(w, "read", http.StatusBadRequest)
			return
		}
		q := new(dns.Msg)
		if err := q.Unpack(body); err != nil {
			http.Error(w, "unpack", http.StatusBadRequest)
			return
		}
		packed, err := upstreamAnswer(logr, q).Pack()
		if err != nil {
			http.Error(w, "pack", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(packed)
	})
	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(l) }()
	return host, port, logr, func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	}
}

// waitFixtureGoroutines joins a fixture's goroutines after its cleanup has
// cancelled and closed everything, and fails the test rather than leaving them
// running into whatever comes next. Cancelling is not the same as having
// stopped: the accept loops and the stream handlers each notice on their own
// schedule, and a fixture that returns before they do leaks its goroutines
// into the following test.
func waitFixtureGoroutines(t *testing.T, name string, wg *sync.WaitGroup) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Errorf("%s: goroutines still running 3s after shutdown", name)
	}
}

// startTestUpstreamDoQ starts the double behind a DoQ (RFC 9250) listener.
func startTestUpstreamDoQ(t *testing.T, cert tls.Certificate) (string, uint16, *upstreamLog, func()) {
	t.Helper()
	l, err := quic.ListenAddr("127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"doq"},
		MinVersion:   tls.VersionTLS13,
	}, nil)
	if err != nil {
		t.Fatalf("quic listen: %v", err)
	}
	host, port := splitHostPort(t, l.Addr().String())

	logr := &upstreamLog{}
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			conn, err := l.Accept(ctx)
			if err != nil {
				return
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				for {
					stream, err := conn.AcceptStream(ctx)
					if err != nil {
						return
					}
					wg.Add(1)
					go func() {
						defer wg.Done()
						defer stream.Close()
						var lenBuf [2]byte
						if _, err := io.ReadFull(stream, lenBuf[:]); err != nil {
							return
						}
						buf := make([]byte, binary.BigEndian.Uint16(lenBuf[:]))
						if _, err := io.ReadFull(stream, buf); err != nil {
							return
						}
						q := new(dns.Msg)
						if err := q.Unpack(buf); err != nil {
							return
						}
						packed, err := upstreamAnswer(logr, q).Pack()
						if err != nil {
							return
						}
						binary.BigEndian.PutUint16(lenBuf[:], uint16(len(packed)))
						_, _ = stream.Write(lenBuf[:])
						_, _ = stream.Write(packed)
					}()
				}
			}()
		}
	}()
	return host, port, logr, func() {
		cancel()
		_ = l.Close()
		waitFixtureGoroutines(t, "DoQ upstream", &wg)
	}
}

func newForwardTestImr(t *testing.T, conf []ForwardConf) *Imr {
	t.Helper()
	forwards, diags := BuildForwards(conf)
	if len(diags) != 0 {
		t.Fatalf("BuildForwards: unexpected diags: %v", diags)
	}
	lg := log.New(os.Stderr, "test", log.LstdFlags)
	imr := &Imr{
		Cache: cache.NewRRsetCache(lg, false, false),
	}
	imr.attachCacheHooks()
	imr.setZoneTable(forwards, nil, nil)
	return imr
}

// ----- end-to-end tests -----

// trust-ad over DoT with real certificate verification: the query must reach
// the upstream with RD=1 and CD=0, the upstream's AD bit must map onto the
// cache validation state for positives AND negatives, and AD=0 must map to
// Insecure. Also the DoT wire e2e.
func TestForwardQueryTrustAD(t *testing.T) {
	cert, pool := newUpstreamTestCert(t)
	addr, port, logr, stop := startTestUpstreamDoT(t, cert)
	defer stop()

	imr := newForwardTestImr(t, []ForwardConf{
		{Zone: "fwd.example.", TrustAD: true, Upstreams: []UpstreamConf{
			{Addr: addr, Port: port, Transport: "dot", TLSServerName: "dns.test.example"},
		}},
	})
	trustUpstreamCert(t, imr.ForwardZones()[0], pool)
	ctx := context.Background()

	// Positive answer, via the real entry point so the forward hook in
	// IterativeDNSQueryWithLoopDetection is exercised, not forwardQuery
	// directly. The empty serverMap must be irrelevant.
	rrset, rcode, cctx, transport, err := imr.IterativeDNSQuery(ctx, "www.fwd.example.", dns.TypeA, map[string]*cache.AuthServer{}, false, edns0.PrivacyNone)
	if err != nil {
		t.Fatalf("forwarded query over DoT: %v", err)
	}
	if rcode != dns.RcodeSuccess || cctx != cache.ContextAnswer || len(rrset.RRs) != 1 {
		t.Fatalf("rcode=%d context=%s rrs=%v", rcode, cache.CacheContextToString[cctx], rrset)
	}
	if transport != core.TransportDoT {
		t.Errorf("transport = %s", core.TransportToString[transport])
	}
	if a, ok := rrset.RRs[0].(*dns.A); !ok || a.A.String() != "192.0.2.77" {
		t.Errorf("answer = %v", rrset.RRs[0])
	}
	seen := logr.find("www.fwd.example.", dns.TypeA)
	if len(seen) == 0 {
		t.Fatal("upstream never saw the query")
	}
	if !seen[0].RD || seen[0].CD {
		t.Errorf("trust-ad query on the wire: RD=%v CD=%v, want RD=true CD=false", seen[0].RD, seen[0].CD)
	}
	crrset := imr.Cache.Get("www.fwd.example.", dns.TypeA)
	if crrset == nil || crrset.State != cache.ValidationStateSecure {
		t.Fatalf("trust-ad with upstream AD=1: cached = %+v, want state secure", crrset)
	}

	// AD=0 from the upstream must map to Insecure, never borrow Secure.
	if _, _, _, _, err := imr.IterativeDNSQuery(ctx, "unsigned.fwd.example.", dns.TypeA, map[string]*cache.AuthServer{}, false, edns0.PrivacyNone); err != nil {
		t.Fatalf("AD=0 query: %v", err)
	}
	if crrset := imr.Cache.Get("unsigned.fwd.example.", dns.TypeA); crrset == nil || crrset.State != cache.ValidationStateInsecure {
		t.Errorf("trust-ad with upstream AD=0: cached = %+v, want state insecure", crrset)
	}

	// Negatives: the upstream authenticated the denial (AD=1), so the
	// cached negative must be Secure too — trust-ad is not positives-only.
	rrset, rcode, cctx, _, err = imr.IterativeDNSQuery(ctx, "nx.fwd.example.", dns.TypeA, map[string]*cache.AuthServer{}, false, edns0.PrivacyNone)
	if err != nil {
		t.Fatalf("forwarded NXDOMAIN query: %v", err)
	}
	if rrset != nil || rcode != dns.RcodeNameError || cctx != cache.ContextNXDOMAIN {
		t.Fatalf("NXDOMAIN: rrset=%v rcode=%d context=%s", rrset, rcode, cache.CacheContextToString[cctx])
	}
	if crrset := imr.Cache.Get("nx.fwd.example.", dns.TypeA); crrset == nil || crrset.State != cache.ValidationStateSecure {
		t.Errorf("trust-ad NXDOMAIN with upstream AD=1: cached = %+v, want state secure", crrset)
	}

	rrset, rcode, cctx, _, err = imr.IterativeDNSQuery(ctx, "www.fwd.example.", dns.TypeMX, map[string]*cache.AuthServer{}, false, edns0.PrivacyNone)
	if err != nil {
		t.Fatalf("forwarded NODATA query: %v", err)
	}
	if rrset != nil || rcode != dns.RcodeSuccess || cctx != cache.ContextNoErrNoAns {
		t.Fatalf("NODATA: rrset=%v rcode=%d context=%s", rrset, rcode, cache.CacheContextToString[cctx])
	}
	if crrset := imr.Cache.Get("www.fwd.example.", dns.TypeMX); crrset == nil || crrset.State != cache.ValidationStateSecure {
		t.Errorf("trust-ad NODATA with upstream AD=1: cached = %+v, want state secure", crrset)
	}
}

// A forwarded denial with TTL 0 is cached already expired, and the upstream's
// AD bit was applied to it through Get, which drops an expired entry. The
// verdict went with it, and the denial was served with no SOA and AD clear.
// It is served as one with TTL 60 is: its SOA, with TTL 0, and AD.
func TestForwardTrustADDenialWithTTLZeroIsServedSecure(t *testing.T) {
	cert, pool := newUpstreamTestCert(t)
	addr, port, _, stop := startTestUpstreamDoT(t, cert)
	defer stop()

	for _, d := range []struct {
		name  string
		qname string
		qtype uint16
		rcode int
		ttl   uint32
	}{
		{"NXDOMAIN/TTL 60", "nx.fwd.example.", dns.TypeA, dns.RcodeNameError, 60},
		{"NODATA/TTL 60", "www.fwd.example.", dns.TypeMX, dns.RcodeSuccess, 60},
		{"NXDOMAIN/TTL 0", "nx0.fwd.example.", dns.TypeA, dns.RcodeNameError, 0},
		{"NODATA/TTL 0", "nodata0.fwd.example.", dns.TypeA, dns.RcodeSuccess, 0},
	} {
		for flags, q := range map[string]verdictQuery{"DO": {do: true}, "AD bit": {ad: true}} {
			t.Run(d.name+"/"+flags, func(t *testing.T) {
				imr := newForwardTestImr(t, []ForwardConf{
					{Zone: "fwd.example.", TrustAD: true, Upstreams: []UpstreamConf{
						{Addr: addr, Port: port, Transport: "dot", TLSServerName: "dns.test.example"},
					}},
				})
				trustUpstreamCert(t, imr.ForwardZones()[0], pool)
				imr.Cache.DnskeyCache = cache.NewDnskeyCache() // not the process-wide one

				m := askDenialImr(t, imr, d.qname, d.qtype, q)
				if m.Rcode != d.rcode {
					t.Errorf("rcode %s, want %s", dns.RcodeToString[m.Rcode], dns.RcodeToString[d.rcode])
				}
				if !m.AuthenticatedData {
					t.Error("AD clear; the upstream authenticated the denial")
				}
				if len(m.Ns) != 1 || m.Ns[0].Header().Rrtype != dns.TypeSOA {
					t.Fatalf("AUTHORITY %v, want the SOA", m.Ns)
				}
				if got := m.Ns[0].Header().Ttl; got > d.ttl {
					t.Errorf("SOA served with TTL %d, want at most %d", got, d.ttl)
				}
			})
		}
	}
}

// Without trust-ad, a forwarded answer goes through the normal local
// validation path: the query must carry CD=1 on the wire (local validation
// must see data the upstream's validator would filter), and neither the
// positive nor the negative cache entry may borrow the upstream's AD bit.
func TestForwardQueryValidatesLocally(t *testing.T) {
	addr, port, logr, stop := startTestUpstream(t)
	defer stop()

	imr := newForwardTestImr(t, []ForwardConf{
		{Zone: "fwd.example.", Upstreams: []UpstreamConf{{Addr: addr, Port: port}}},
	})
	ctx := context.Background()

	rrset, rcode, cctx, _, err := imr.IterativeDNSQuery(ctx, "www.fwd.example.", dns.TypeA, map[string]*cache.AuthServer{}, false, edns0.PrivacyNone)
	if err != nil {
		t.Fatalf("forwarded query: %v", err)
	}
	if rcode != dns.RcodeSuccess || cctx != cache.ContextAnswer || rrset == nil || len(rrset.RRs) != 1 {
		t.Fatalf("rcode=%d context=%s rrset=%v", rcode, cache.CacheContextToString[cctx], rrset)
	}
	seen := logr.find("www.fwd.example.", dns.TypeA)
	if len(seen) == 0 {
		t.Fatal("upstream never saw the query")
	}
	if !seen[0].RD || !seen[0].CD {
		t.Errorf("local-validation query on the wire: RD=%v CD=%v, want RD=true CD=true", seen[0].RD, seen[0].CD)
	}
	crrset := imr.Cache.Get("www.fwd.example.", dns.TypeA)
	if crrset == nil {
		t.Fatal("answer not cached")
	}
	if crrset.State == cache.ValidationStateSecure {
		t.Error("unsigned forwarded answer cached as secure: the upstream AD bit leaked through without trust-ad")
	}

	// The upstream marks its NODATA AD=1 too; without trust-ad that must
	// not become a Secure negative.
	if _, _, _, _, err := imr.IterativeDNSQuery(ctx, "www.fwd.example.", dns.TypeMX, map[string]*cache.AuthServer{}, false, edns0.PrivacyNone); err != nil {
		t.Fatalf("forwarded NODATA query: %v", err)
	}
	if crrset := imr.Cache.Get("www.fwd.example.", dns.TypeMX); crrset != nil && crrset.State == cache.ValidationStateSecure {
		t.Error("negative cached as secure from the upstream AD bit without trust-ad")
	}
}

// Forwarding over DoH: the wire is HTTPS POST /dns-query with certificate
// verification against the upstream's IP SAN.
func TestForwardQueryDoH(t *testing.T) {
	cert, pool := newUpstreamTestCert(t)
	addr, port, logr, stop := startTestUpstreamDoH(t, cert)
	defer stop()

	imr := newForwardTestImr(t, []ForwardConf{
		{Zone: "fwd.example.", Upstreams: []UpstreamConf{
			{Addr: addr, Port: port, Transport: "doh"},
		}},
	})
	trustUpstreamCert(t, imr.ForwardZones()[0], pool)

	rrset, rcode, _, transport, err := imr.IterativeDNSQuery(context.Background(), "www.fwd.example.", dns.TypeA, map[string]*cache.AuthServer{}, false, edns0.PrivacyNone)
	if err != nil {
		t.Fatalf("forwarded query over DoH: %v", err)
	}
	if rcode != dns.RcodeSuccess || rrset == nil || len(rrset.RRs) != 1 || transport != core.TransportDoH {
		t.Fatalf("DoH: rcode=%d transport=%s rrset=%v", rcode, core.TransportToString[transport], rrset)
	}
	if len(logr.find("www.fwd.example.", dns.TypeA)) == 0 {
		t.Fatal("DoH upstream never saw the query")
	}
}

// Forwarding over DoQ (RFC 9250): TLS 1.3, ALPN "doq", certificate verified
// against the configured tls-server-name.
func TestForwardQueryDoQ(t *testing.T) {
	cert, pool := newUpstreamTestCert(t)
	addr, port, logr, stop := startTestUpstreamDoQ(t, cert)
	defer stop()

	imr := newForwardTestImr(t, []ForwardConf{
		{Zone: "fwd.example.", Upstreams: []UpstreamConf{
			{Addr: addr, Port: port, Transport: "doq", TLSServerName: "dns.test.example"},
		}},
	})
	trustUpstreamCert(t, imr.ForwardZones()[0], pool)

	rrset, rcode, _, transport, err := imr.IterativeDNSQuery(context.Background(), "www.fwd.example.", dns.TypeA, map[string]*cache.AuthServer{}, false, edns0.PrivacyNone)
	if err != nil {
		t.Fatalf("forwarded query over DoQ: %v", err)
	}
	if rcode != dns.RcodeSuccess || rrset == nil || len(rrset.RRs) != 1 || transport != core.TransportDoQ {
		t.Fatalf("DoQ: rcode=%d transport=%s rrset=%v", rcode, core.TransportToString[transport], rrset)
	}
	if len(logr.find("www.fwd.example.", dns.TypeA)) == 0 {
		t.Fatal("DoQ upstream never saw the query")
	}
}

// A dead first upstream must not take the query down: the second upstream
// answers. And when every upstream is dead, the query must fail with an error
// naming the forward zone (forward-only, no fallback to iteration).
func TestForwardQueryFailover(t *testing.T) {
	addr, port, _, stop := startTestUpstream(t)
	defer stop()

	// 192.0.2.9 is TEST-NET: nothing answers. Use a sub-second timeout so
	// the failover test doesn't sit out the full 5s default.
	imr := newForwardTestImr(t, []ForwardConf{
		{Zone: "fwd.example.", Upstreams: []UpstreamConf{
			{Addr: "192.0.2.9", Port: 1},
			{Addr: addr, Port: port},
		}},
	})
	for _, up := range imr.ForwardZones()[0].Upstreams {
		c := up.Client.(*core.DNSClient)
		c.Timeout = 500 * time.Millisecond
		c.DNSClientUDP.Timeout = c.Timeout
		c.DNSClientTCP.Timeout = c.Timeout
	}

	rrset, rcode, _, _, err := imr.IterativeDNSQuery(context.Background(), "www.fwd.example.", dns.TypeA, map[string]*cache.AuthServer{}, false, edns0.PrivacyNone)
	if err != nil {
		t.Fatalf("failover query: %v", err)
	}
	if rcode != dns.RcodeSuccess || rrset == nil || len(rrset.RRs) != 1 {
		t.Fatalf("failover: rcode=%d rrset=%v", rcode, rrset)
	}

	dead := newForwardTestImr(t, []ForwardConf{
		{Zone: "fwd.example.", Upstreams: []UpstreamConf{{Addr: "192.0.2.9", Port: 1}}},
	})
	c := dead.ForwardZones()[0].Upstreams[0].Client.(*core.DNSClient)
	c.Timeout = 500 * time.Millisecond
	c.DNSClientUDP.Timeout = c.Timeout
	c.DNSClientTCP.Timeout = c.Timeout
	_, rcode, cctx, _, err := dead.IterativeDNSQuery(context.Background(), "www.fwd.example.", dns.TypeA, map[string]*cache.AuthServer{}, false, edns0.PrivacyNone)
	if err == nil {
		t.Fatal("all upstreams dead: want an error, got none")
	}
	if rcode != dns.RcodeServerFailure || cctx != cache.ContextFailure {
		t.Errorf("all upstreams dead: rcode=%d context=%s", rcode, cache.CacheContextToString[cctx])
	}
}

// With a "zone: ." forward, priming must not depend on the network at all:
// PrimeFromHintsOnly seeds the hints and marks the cache primed without the
// live ". NS" fetch, so a forward-all resolver starts (and serves) even when
// its upstream is down at boot. The upstream double must see NO query during
// priming, and ordinary queries must forward afterwards.
func TestForwardRootPrimingSkipsFetch(t *testing.T) {
	addr, port, logr, stop := startTestUpstream(t)
	defer stop()

	imr := newForwardTestImr(t, []ForwardConf{
		{Zone: ".", Upstreams: []UpstreamConf{{Addr: addr, Port: port}}},
	})

	if err := imr.Cache.PrimeFromHintsOnly(""); err != nil {
		t.Fatalf("PrimeFromHintsOnly: %v", err)
	}
	if !imr.Cache.IsPrimed() {
		t.Fatal("cache not primed")
	}
	if seen := logr.find(".", dns.TypeNS); len(seen) != 0 {
		t.Fatalf("hints-only priming sent a query to the upstream: %+v", seen)
	}
	// The hint-seeded root server map exists (FindClosestKnownZone stays
	// well-behaved) even though forwarding will outrank it.
	bestmatch, servers, err := imr.Cache.FindClosestKnownZone("www.example.com.")
	if err != nil || bestmatch != "." || len(servers) == 0 {
		t.Fatalf("root serverMap not seeded: match=%q servers=%d err=%v", bestmatch, len(servers), err)
	}

	rrset, rcode, _, _, err := imr.IterativeDNSQuery(context.Background(), "www.fwd.example.", dns.TypeA, servers, false, edns0.PrivacyNone)
	if err != nil {
		t.Fatalf("forwarded query after hints-only priming: %v", err)
	}
	if rcode != dns.RcodeSuccess || rrset == nil || len(rrset.RRs) != 1 {
		t.Fatalf("rcode=%d rrset=%v", rcode, rrset)
	}
}

// The startup probe: a dead upstream is WARNed and aggregated into the
// Upstream/ImrForward server error (config status DEGRADED), a live one is
// recorded reachable — and the resolver keeps serving either way. A later
// successful exchange against a failing upstream clears the error.
func TestProbeForwardUpstreams(t *testing.T) {
	addr, port, _, stop := startTestUpstream(t)
	defer stop()

	imr := newForwardTestImr(t, []ForwardConf{
		{Zone: "fwd.example.", Upstreams: []UpstreamConf{
			{Addr: "192.0.2.9", Port: 1},
			{Addr: addr, Port: port},
		}},
	})
	imr.errorRegistry = newTestErrorSink()
	for _, up := range imr.ForwardZones()[0].Upstreams {
		c := up.Client.(*core.DNSClient)
		c.Timeout = 500 * time.Millisecond
		c.DNSClientUDP.Timeout = c.Timeout
		c.DNSClientTCP.Timeout = c.Timeout
	}

	imr.ProbeForwardUpstreams(context.Background())

	st := imr.StatusReport()
	if len(st.ForwardZones) != 1 || len(st.ForwardZones[0].Upstreams) != 2 {
		t.Fatalf("status report shape: %+v", st)
	}
	deadUp, liveUp := st.ForwardZones[0].Upstreams[0], st.ForwardZones[0].Upstreams[1]
	if !deadUp.Unreachable || deadUp.Failures == 0 || deadUp.LastError == "" {
		t.Errorf("dead upstream not reported unreachable: %+v", deadUp)
	}
	if liveUp.Unreachable || liveUp.Queries == 0 || liveUp.LastSuccess.IsZero() {
		t.Errorf("live upstream not reported reachable: %+v", liveUp)
	}

	errs := imr.errorRegistry.List()
	if len(errs) != 1 || errs[0].Subtype != ErrSubImrForward {
		t.Fatalf("registry after probe = %+v, want one Upstream/ImrForward entry", errs)
	}
	if !strings.Contains(errs[0].Message, "192.0.2.9") {
		t.Errorf("aggregate error does not name the dead upstream: %s", errs[0].Message)
	}

	// The resolver still serves through the live upstream despite the error.
	rrset, rcode, _, _, err := imr.IterativeDNSQuery(context.Background(), "www.fwd.example.", dns.TypeA, map[string]*cache.AuthServer{}, false, edns0.PrivacyNone)
	if err != nil || rcode != dns.RcodeSuccess || rrset == nil {
		t.Fatalf("query while DEGRADED: rcode=%d rrset=%v err=%v", rcode, rrset, err)
	}

	// Recovery: a successful exchange against a failing upstream clears the
	// aggregate. Simulate by marking the live upstream failing, then letting
	// a real forwarded query (cache bypassed via force) succeed against it.
	//
	// Built as a NEW zone and published, rather than edited in place: the
	// table is immutable once published, and a test that reaches into the
	// snapshot to reorder it is exactly the pattern ForwardZones() documents
	// against.
	published := imr.ForwardZones()[0]
	live := published.Upstreams[1]
	live.recordFailure(time.Now(), fmt.Errorf("synthetic"))
	recovered := &ForwardZone{
		Zone:      published.Zone,
		Labels:    published.Labels,
		TrustAD:   published.TrustAD,
		Upstreams: []*ForwardUpstream{live}, // the dead one is dropped
	}
	imr.setZoneTable([]*ForwardZone{recovered}, nil, nil)
	imr.updateForwardUpstreamError()

	if _, _, _, _, err := imr.IterativeDNSQuery(context.Background(), "www.fwd.example.", dns.TypeA, map[string]*cache.AuthServer{}, true, edns0.PrivacyNone); err != nil {
		t.Fatalf("recovery query: %v", err)
	}
	if errs := imr.errorRegistry.List(); len(errs) != 0 {
		t.Errorf("registry not cleared after recovery: %+v", errs)
	}
}

// startSilentUpstream starts an upstream that receives queries and never
// answers them: the shape #435 is about.
func startSilentUpstream(t *testing.T) (string, uint16, func()) {
	t.Helper()
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	host, port := splitHostPort(t, pc.LocalAddr().String())
	started := make(chan struct{})
	srv := &dns.Server{
		PacketConn:        pc,
		Handler:           dns.HandlerFunc(func(dns.ResponseWriter, *dns.Msg) { time.Sleep(3 * time.Second) }),
		NotifyStartedFunc: func() { close(started) },
	}
	go func() { _ = srv.ActivateAndServe() }()
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("silent upstream did not start")
	}
	return host, port, func() {
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		_ = srv.ShutdownContext(ctx)
	}
}

// TestForwardQueryCancelIsNotAnUpstreamFailure: cancelling a forwarded query
// must return promptly AND leave the upstream's reachability state alone.
//
// Both halves matter. Before the exchange was cancellable the query ran to the
// client timeout; now that it can be interrupted, the error it returns must
// not be recorded as "this upstream is unreachable", or a shutdown would mark
// every upstream mid-exchange as failing and set a DEGRADED that outlives the
// shutdown which caused it.
func TestForwardQueryCancelIsNotAnUpstreamFailure(t *testing.T) {
	host, port, stop := startSilentUpstream(t)
	defer stop()

	imr := newForwardTestImr(t, []ForwardConf{
		{Zone: "fwd.example.", Upstreams: []UpstreamConf{{Addr: host, Port: port}}},
	})
	imr.errorRegistry = newTestErrorSink()
	up := imr.ForwardZones()[0].Upstreams[0]
	c := up.Client.(*core.DNSClient)
	c.Timeout = 5 * time.Second
	c.DNSClientUDP.Timeout = c.Timeout
	c.DNSClientTCP.Timeout = c.Timeout

	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(150 * time.Millisecond)
		cancel()
	}()

	start := time.Now()
	_, _, _, _, err := imr.forwardQuery(ctx, "www.fwd.example.", dns.TypeA, imr.ForwardZones()[0], false, edns0.PrivacyNone)
	elapsed := time.Since(start)

	if err == nil {
		t.Fatalf("forwardQuery succeeded against a silent upstream")
	}
	if !errors.Is(err, context.Canceled) {
		t.Errorf("error does not identify the cancel: %v", err)
	}
	if elapsed > 2*time.Second {
		t.Errorf("cancel took %s to take effect (client timeout is 5s)", elapsed)
	}

	up.mu.Lock()
	failures, failing := up.failures, up.failing
	up.mu.Unlock()
	if failures != 0 || failing {
		t.Errorf("abandoned exchange recorded as an upstream failure: failures=%d failing=%v", failures, failing)
	}
	if errs := imr.errorRegistry.List(); len(errs) != 0 {
		t.Errorf("abandoned exchange raised a server error: %+v", errs)
	}
}

// startSilentUpstreamDoQ accepts the QUIC connection and the stream, reads the
// query, and never answers.
func startSilentUpstreamDoQ(t *testing.T, cert tls.Certificate) (string, uint16, func()) {
	t.Helper()
	l, err := quic.ListenAddr("127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"doq"},
		MinVersion:   tls.VersionTLS13,
	}, nil)
	if err != nil {
		t.Fatalf("quic listen: %v", err)
	}
	host, port := splitHostPort(t, l.Addr().String())
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			conn, err := l.Accept(ctx)
			if err != nil {
				return
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				for {
					stream, err := conn.AcceptStream(ctx)
					if err != nil {
						return
					}
					// Read the query and go silent, holding the stream open.
					wg.Add(1)
					go func() {
						defer wg.Done()
						var lenBuf [2]byte
						if _, err := io.ReadFull(stream, lenBuf[:]); err != nil {
							return
						}
						_, _ = io.ReadFull(stream, make([]byte, binary.BigEndian.Uint16(lenBuf[:])))
						<-ctx.Done()
					}()
				}
			}()
		}
	}()
	return host, port, func() {
		cancel()
		_ = l.Close()
		waitFixtureGoroutines(t, "silent DoQ upstream", &wg)
	}
}

// TestExchangeDoQHonoursTimeout: a DoQ upstream that takes the query and never
// answers must not hang the caller forever.
//
// Nothing else bounds it. The stream reads take no deadline, and
// MaxIdleTimeout cannot help because KeepAlivePeriod (c.Timeout/2) keeps
// eliciting ACKs, so the connection is never idle. Only closing the connection
// when the exchange's own context expires ends it — which is why the watcher
// in exchangeDoQ watches the timeout-derived context, not just the caller's.
func TestExchangeDoQHonoursTimeout(t *testing.T) {
	cert, pool := newUpstreamTestCert(t)
	host, port, stop := startSilentUpstreamDoQ(t, cert)
	defer stop()

	c := core.NewDNSClient(core.TransportDoQ, fmt.Sprintf("%d", port), nil)
	c.TLSConfig.RootCAs = pool
	c.TLSConfig.ServerName = "dns.test.example"
	c.TLSConfig.InsecureSkipVerify = false
	c.Timeout = time.Second
	c.QUICConfig.MaxIdleTimeout = c.Timeout
	c.QUICConfig.KeepAlivePeriod = c.Timeout / 2

	m := new(dns.Msg)
	m.SetQuestion("www.fwd.example.", dns.TypeA)

	// In a goroutine with a hard outer bound: before the fix this call does
	// not return at all, and a plain synchronous call would hang the package
	// until the test binary's own timeout rather than failing.
	done := make(chan error, 1)
	start := time.Now()
	go func() {
		_, _, err := c.Exchange(m, host, false)
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatalf("silent DoQ upstream produced an answer")
		}
		if elapsed := time.Since(start); elapsed > 5*time.Second {
			t.Errorf("DoQ exchange took %s to give up; c.Timeout is 1s", elapsed)
		}
	case <-time.After(10 * time.Second):
		t.Fatalf("DoQ exchange never returned; c.Timeout is 1s")
	}
}

// TestExchangeDoQCancelIsNotLoggedAsFailure: cancelling a DoQ query must not
// look like the upstream failed.
//
// Cancelling closes the QUIC connection out from under the stream reads, so
// every cancelled DoQ query used to emit "DoQ failed to read response: use of
// closed network connection" at error level -- a fault report for a routine
// shutdown, and the kind of noise that buries a real one. A DEADLINE is a
// different thing (the upstream really is not answering) and still logs, which
// the second half of this test pins so the fix cannot go too far.
func TestExchangeDoQCancelIsNotLoggedAsFailure(t *testing.T) {
	cert, pool := newUpstreamTestCert(t)
	host, port, stop := startSilentUpstreamDoQ(t, cert)
	defer stop()

	newClient := func() *core.DNSClient {
		c := core.NewDNSClient(core.TransportDoQ, fmt.Sprintf("%d", port), nil)
		c.TLSConfig.RootCAs = pool
		c.TLSConfig.ServerName = "dns.test.example"
		c.TLSConfig.InsecureSkipVerify = false
		c.Timeout = time.Second
		c.QUICConfig.MaxIdleTimeout = c.Timeout
		c.QUICConfig.KeepAlivePeriod = c.Timeout / 2
		return c
	}
	m := new(dns.Msg)
	m.SetQuestion("www.fwd.example.", dns.TypeA)

	var buf bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&buf)
	defer log.SetOutput(prev)

	// Cancelled: silent.
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(150 * time.Millisecond)
		cancel()
	}()
	if _, _, err := newClient().ExchangeContext(ctx, m, host, false); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
	if got := buf.String(); strings.Contains(got, "DoQ failed") {
		t.Errorf("a cancelled DoQ query logged a transport failure:\n%s", got)
	}

	// Timed out: still logged, because that is the upstream's doing.
	buf.Reset()
	if _, _, err := newClient().Exchange(m, host, false); err == nil {
		t.Fatal("silent DoQ upstream produced an answer")
	}
	if got := buf.String(); !strings.Contains(got, "DoQ failed") {
		t.Errorf("a timed-out DoQ query logged nothing; the suppression is too broad:\n%s", got)
	}
}

// TestBuildForwardsCAFile covers the ca-file trust anchor on a forward
// upstream: it is parsed at build time, it lands in RootCAs, and the two
// configurations that cannot mean anything are refused.
//
// The positive case asserts RootCAs is non-nil rather than comparing pools.
// x509.CertPool has no comparison worth making, and the property under test is
// "this upstream stopped using the system store", which nil/non-nil says
// exactly. That the pool contains the right anchor is LoadCAPool's contract and
// is covered where that is tested.
func TestBuildForwardsCAFile(t *testing.T) {
	dir := t.TempDir()

	caFile := filepath.Join(dir, "test-ca.crt")
	if err := os.WriteFile(caFile, testCACertPEM(t), 0o644); err != nil {
		t.Fatalf("write ca-file: %v", err)
	}
	notPEM := filepath.Join(dir, "garbage.crt")
	if err := os.WriteFile(notPEM, []byte("this is not a certificate\n"), 0o644); err != nil {
		t.Fatalf("write garbage: %v", err)
	}

	forwards, diags := BuildForwards([]ForwardConf{
		{Zone: ".", Upstreams: []UpstreamConf{
			{Addr: "192.0.2.1", Transport: "dot", TLSServerName: "dns.example.", CAFile: caFile},
			{Addr: "192.0.2.2", Transport: "dot", TLSServerName: "dns.example."},
		}},
	})
	if len(diags) != 0 {
		t.Fatalf("BuildForwards with ca-file: unexpected diags: %v", diags)
	}
	withCA := forwards[0].Upstreams[0].Client.(*core.DNSClient)
	if withCA.TLSConfig == nil || withCA.TLSConfig.RootCAs == nil {
		t.Errorf("ca-file upstream: RootCAs is nil, want the configured anchor")
	}
	// The companion upstream is the control: no ca-file must still mean the
	// system store, which is what makes ca-file a per-upstream choice rather
	// than a global one.
	withoutCA := forwards[0].Upstreams[1].Client.(*core.DNSClient)
	if withoutCA.TLSConfig == nil || withoutCA.TLSConfig.RootCAs != nil {
		t.Errorf("upstream without ca-file: RootCAs = %v, want nil (system store)", withoutCA.TLSConfig.RootCAs)
	}

	bad := []struct {
		name string
		conf []ForwardConf
	}{
		{"ca-file on do53", []ForwardConf{{Zone: ".", Upstreams: []UpstreamConf{
			{Addr: "192.0.2.1", CAFile: caFile}}}}},
		{"ca-file with insecure", []ForwardConf{{Zone: ".", Upstreams: []UpstreamConf{
			{Addr: "192.0.2.1", Transport: "dot", CAFile: caFile, Insecure: true}}}}},
		{"ca-file that does not exist", []ForwardConf{{Zone: ".", Upstreams: []UpstreamConf{
			{Addr: "192.0.2.1", Transport: "dot", CAFile: filepath.Join(dir, "absent.crt")}}}}},
		{"ca-file with no certificate in it", []ForwardConf{{Zone: ".", Upstreams: []UpstreamConf{
			{Addr: "192.0.2.1", Transport: "dot", CAFile: notPEM}}}}},
	}
	for _, b := range bad {
		forwards, diags := BuildForwards(b.conf)
		if len(diags) == 0 {
			t.Errorf("%s: accepted silently, want a diag", b.name)
		}
		// The zone stays in the table with its only upstream quarantined,
		// so names under it SERVFAIL rather than reaching an unverified
		// upstream or falling back to iteration.
		if len(forwards) != 1 || !forwards[0].isQuarantined() {
			t.Errorf("%s: want 1 quarantined zone, got %d zone(s)", b.name, len(forwards))
		}
	}
}

// startBlackholeUpstream is a UDP socket that accepts packets and never
// answers. Not the same thing as an unreachable address: that one refuses, or
// gets an ICMP back, and fails in milliseconds. A blackhole makes the caller
// wait out its whole timeout, which is the failure mode #470 is about -- a
// firewall that DROPs rather than REJECTs.
func startBlackholeUpstream(t *testing.T) (string, uint16, func()) {
	t.Helper()
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	host, port := splitHostPort(t, pc.LocalAddr().String())
	return host, port, func() { _ = pc.Close() }
}

// A blackholed first upstream must not cost the second its chance (#470).
//
// The pre-fix behaviour: all upstreams shared the caller's deadline, the
// blackhole consumed it, and the second upstream was either never reached or
// reached with microseconds left. Measured in a lab before the fix: a first
// upstream that REFUSED failed over in 0s, while one that DROPPED produced
// SERVFAIL at 8s with a healthy second upstream configured.
func TestForwardBlackholedUpstreamDoesNotStarveTheNext(t *testing.T) {
	good, goodPort, _, stopGood := startTestUpstream(t)
	defer stopGood()
	bh, bhPort, stopBH := startBlackholeUpstream(t)
	defer stopBH()

	imr := newForwardTestImr(t, []ForwardConf{
		{Zone: "fwd.example.", Upstreams: []UpstreamConf{
			{Addr: bh, Port: bhPort},
			{Addr: good, Port: goodPort},
		}},
	})

	// A deadline is what makes this bite: without one the old code still got
	// to the second upstream eventually, just slowly.
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	start := time.Now()
	rrset, rcode, _, _, err := imr.IterativeDNSQuery(ctx, "www.fwd.example.", dns.TypeA,
		map[string]*cache.AuthServer{}, false, edns0.PrivacyNone)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("blackholed first upstream starved the second: %v (after %v)", err, elapsed)
	}
	if rcode != dns.RcodeSuccess || rrset == nil || len(rrset.RRs) != 1 {
		t.Fatalf("rcode=%d rrset=%v", rcode, rrset)
	}
	// The blackhole gets half the budget, so the answer must arrive well
	// inside the caller's deadline rather than at the edge of it.
	if elapsed > 2500*time.Millisecond {
		t.Errorf("answer took %v; the first upstream should have been capped at half the budget", elapsed)
	}
}

// #470's second half: an upstream that never got a usable slice of the budget
// is not an upstream that failed, and recording it as one marks healthy
// infrastructure unreachable and drags config status to DEGRADED.
//
// There are two ways to lose budget, they take different code paths, and only
// one of them was ever exercised -- so this covers both.
//
// Three upstreams and a 1.2s budget put each on its own path:
//
//	up0 blackhole  slice = 600ms   dialled, uses all of it -> slice timeout
//	up1 healthy    slice = 300ms   below the 500ms floor   -> never dialled
//	up2 healthy    slice = ~600ms  last, takes the remainder -> answers
//
// up1 is the floor skip: its queries counter must not move at all. up0 is the
// mid-flight case: it WAS dialled and it did time out, and one of those is not
// evidence of anything -- an attempt gets at least forwardMinAttempt, which is
// a floor rather than a promise. Both must come out not-failing.
//
// The arithmetic is what makes the paths distinct, so it is asserted rather
// than assumed: an earlier version of this test used a 900ms budget, which put
// the blackhole's first slice at 450ms -- under the floor. It never dialled,
// the mid-flight path was never taken, and the test passed in 0.00s while
// claiming to cover it.
func TestForwardStarvedUpstreamIsNotRecordedAsFailed(t *testing.T) {
	bh, bhPort, stopBH := startBlackholeUpstream(t)
	defer stopBH()
	starved, starvedPort, _, stopStarved := startTestUpstream(t)
	defer stopStarved()
	answering, answeringPort, _, stopAnswering := startTestUpstream(t)
	defer stopAnswering()

	imr := newForwardTestImr(t, []ForwardConf{
		{Zone: "fwd.example.", Upstreams: []UpstreamConf{
			{Addr: bh, Port: bhPort},
			{Addr: starved, Port: starvedPort},
			{Addr: answering, Port: answeringPort},
		}},
	})

	ctx, cancel := context.WithTimeout(context.Background(), 1200*time.Millisecond)
	defer cancel()
	start := time.Now()
	rrset, rcode, _, _, err := imr.IterativeDNSQuery(ctx, "www.fwd.example.", dns.TypeA,
		map[string]*cache.AuthServer{}, false, edns0.PrivacyNone)
	elapsed := time.Since(start)
	if err != nil || rcode != dns.RcodeSuccess || rrset == nil {
		t.Fatalf("the last upstream should have answered: rcode=%s err=%v (after %v)",
			dns.RcodeToString[rcode], err, elapsed)
	}

	// Keyed by PORT, not by Addr: all three listeners are on 127.0.0.1, so an
	// Addr comparison matches every one of them and silently reports whichever
	// happened to be last.
	byPort := map[string]*ForwardUpstream{}
	for _, up := range imr.ForwardZones()[0].Upstreams {
		byPort[up.Port] = up
	}

	// The floor skip. queries==0 is the assertion that matters: it is the
	// difference between "not recorded as failed" and "never dialled", and
	// only the second proves the budget check ran before the exchange.
	up := byPort[fmt.Sprint(starvedPort)]
	up.mu.Lock()
	q, failing, failures := up.queries, up.failing, up.failures
	up.mu.Unlock()
	if q != 0 {
		t.Errorf("the starved upstream was dialled (queries=%d); its %v slice was below the %v floor "+
			"and it should not have been", q, 300*time.Millisecond, forwardMinAttempt)
	}
	if failing || failures > 0 {
		t.Errorf("the starved upstream was recorded as failed (failing=%v failures=%d) after being "+
			"skipped for want of budget", failing, failures)
	}

	// The mid-flight case: dialled, cut off by its own slice, and NOT failing
	// on one occurrence. sliceTimeouts==1 is what proves the attempt happened
	// and was classified as a timeout rather than a failure.
	up = byPort[fmt.Sprint(bhPort)]
	up.mu.Lock()
	q, failing, failures, timeouts := up.queries, up.failing, up.failures, up.sliceTimeouts
	up.mu.Unlock()
	if q == 0 {
		t.Fatalf("the blackhole was never dialled, so the mid-flight slice-expiry path this test "+
			"exists to cover was not taken (budget too small for a %v first slice?)", forwardMinAttempt)
	}
	if timeouts != 1 {
		t.Errorf("blackhole sliceTimeouts=%d, want 1: it was dialled and answered nothing, which is "+
			"a slice timeout", timeouts)
	}
	if failing || failures > 0 {
		t.Errorf("the blackhole was recorded as failed (failing=%v failures=%d) after ONE attempt cut "+
			"short by its slice; a single truncated attempt is not evidence", failing, failures)
	}
}

// The run recordSliceTimeout counts is CONSECUTIVE, so anything else the
// upstream does breaks it (#498 re-review, C2).
//
// A success obviously does. A transport-level failure is the less obvious
// half: a refused connection says the upstream is REACHABLE and declining,
// which is not the "never answers" a run is evidence of, so letting it count
// toward one would put a true-sounding "3 times running" on a sequence that
// was nothing of the kind. Nothing is lost by resetting -- recordFailure has
// already marked the upstream failing, on stronger evidence than a run.
//
// Driven through the methods rather than through a query, because the point is
// the state machine and a network rig cannot schedule these sequences.
func TestSliceTimeoutRunIsBrokenByAnyOtherOutcome(t *testing.T) {
	for _, tc := range []struct {
		name      string
		interrupt func(up *ForwardUpstream, start time.Time)
	}{
		{"success", func(up *ForwardUpstream, _ time.Time) {
			up.recordSuccess()
		}},
		{"transport failure", func(up *ForwardUpstream, start time.Time) {
			up.recordFailure(start, fmt.Errorf("connection refused"))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			up := &ForwardUpstream{Label: "127.0.0.1:53/do53"}

			// One short of a verdict.
			start := time.Now()
			for i := 1; i < forwardSliceTimeoutsBeforeFailing; i++ {
				if up.recordSliceTimeout(start) {
					t.Fatalf("reported a transition after %d slice timeouts; the run needs %d",
						i, forwardSliceTimeoutsBeforeFailing)
				}
			}

			tc.interrupt(up, start)

			// The count starts over rather than finishing the old run, so this
			// timeout is the first of a new one and decides nothing.
			if up.recordSliceTimeout(time.Now()) {
				t.Errorf("a %s did not break the run: the next slice timeout completed it and "+
					"reported a transition", tc.name)
			}
			up.mu.Lock()
			got := up.sliceTimeouts
			up.mu.Unlock()
			if got != 1 {
				t.Errorf("sliceTimeouts=%d after a %s followed by one timeout, want 1", got, tc.name)
			}
		})
	}
}

// An upstream that is never dialled must not reach the outbound-query hooks
// either (#498 review, S1 -- one line earlier than the finding).
//
// The contract is "called before the IMR sends an iterative query to an
// authoritative server", and a non-nil return SKIPS that server. Both halves
// are wrong for an upstream the budget check is about to skip: an observer
// would record a query that never happens, and a policy hook would be asked to
// veto one. Out-of-tree hooks make this worse than a counting error, which is
// why the budget check now runs before the hooks rather than after them.
func TestForwardStarvedUpstreamDoesNotFireOutboundHook(t *testing.T) {
	bh, bhPort, stopBH := startBlackholeUpstream(t)
	defer stopBH()
	starved, starvedPort, _, stopStarved := startTestUpstream(t)
	defer stopStarved()
	answering, answeringPort, _, stopAnswering := startTestUpstream(t)
	defer stopAnswering()

	// The hook registry is a package global with no unregister, so restore it
	// rather than leaking a hook into every later test in the package.
	globalImrOutboundQueryHooksMutex.Lock()
	saved := globalImrOutboundQueryHooks
	globalImrOutboundQueryHooksMutex.Unlock()
	t.Cleanup(func() {
		globalImrOutboundQueryHooksMutex.Lock()
		globalImrOutboundQueryHooks = saved
		globalImrOutboundQueryHooksMutex.Unlock()
	})

	var mu sync.Mutex
	var asked []string
	if err := RegisterOutboundQueryHook(func(_ context.Context, _ string, _ uint16,
		serverName, _ string, _ core.Transport) error {
		mu.Lock()
		asked = append(asked, serverName)
		mu.Unlock()
		return nil
	}); err != nil {
		t.Fatalf("registering the hook: %v", err)
	}

	// Same shape as the test above: up0 dialled, up1 below the floor, up2 last.
	imr := newForwardTestImr(t, []ForwardConf{
		{Zone: "fwd.example.", Upstreams: []UpstreamConf{
			{Addr: bh, Port: bhPort},
			{Addr: starved, Port: starvedPort},
			{Addr: answering, Port: answeringPort},
		}},
	})

	ctx, cancel := context.WithTimeout(context.Background(), 1200*time.Millisecond)
	defer cancel()
	if _, rcode, _, _, err := imr.IterativeDNSQuery(ctx, "www.fwd.example.", dns.TypeA,
		map[string]*cache.AuthServer{}, false, edns0.PrivacyNone); err != nil || rcode != dns.RcodeSuccess {
		t.Fatalf("the last upstream should have answered: rcode=%s err=%v", dns.RcodeToString[rcode], err)
	}

	mu.Lock()
	got := append([]string(nil), asked...)
	mu.Unlock()

	seen := func(port uint16) bool {
		for _, label := range got {
			if strings.Contains(label, fmt.Sprint(port)) {
				return true
			}
		}
		return false
	}
	if seen(starvedPort) {
		t.Errorf("the outbound hook was fired for an upstream that was never dialled: %v", got)
	}
	if !seen(bhPort) || !seen(answeringPort) {
		t.Errorf("the outbound hook was not fired for the two upstreams that WERE dialled: %v", got)
	}
}

// ...and the other side of that judgement (#498 review, C1): an upstream that
// times out its slice EVERY time is a blackhole, and must eventually say so.
//
// Without this it is the one failure mode config status never reports. The
// query path deliberately skips recordFailure for a truncated attempt, so the
// upstream doing the damage stays green while every query hands it half the
// budget. The run is what distinguishes it from a slow upstream having a bad
// minute, and forwardSliceTimeoutsBeforeFailing is how long a run has to be.
func TestForwardRepeatedSliceTimeoutsMarkTheUpstreamFailing(t *testing.T) {
	bh, bhPort, stopBH := startBlackholeUpstream(t)
	defer stopBH()
	answering, answeringPort, _, stopAnswering := startTestUpstream(t)
	defer stopAnswering()

	imr := newForwardTestImr(t, []ForwardConf{
		{Zone: "fwd.example.", Upstreams: []UpstreamConf{
			{Addr: bh, Port: bhPort},
			{Addr: answering, Port: answeringPort},
		}},
	})

	// By port: both listeners are on 127.0.0.1, so Addr does not tell them
	// apart.
	var bhUp, goodUp *ForwardUpstream
	for _, up := range imr.ForwardZones()[0].Upstreams {
		if up.Port == fmt.Sprint(bhPort) {
			bhUp = up
		} else {
			goodUp = up
		}
	}
	if bhUp == nil || goodUp == nil {
		t.Fatalf("test rig: could not tell the two upstreams apart by port")
	}

	for i := 1; i <= forwardSliceTimeoutsBeforeFailing; i++ {
		ctx, cancel := context.WithTimeout(context.Background(), 1200*time.Millisecond)
		_, rcode, _, _, err := imr.IterativeDNSQuery(ctx, fmt.Sprintf("q%d.fwd.example.", i), dns.TypeA,
			map[string]*cache.AuthServer{}, false, edns0.PrivacyNone)
		cancel()
		if err != nil || rcode != dns.RcodeSuccess {
			t.Fatalf("query %d: the healthy upstream should still have answered: rcode=%s err=%v",
				i, dns.RcodeToString[rcode], err)
		}

		bhUp.mu.Lock()
		timeouts, failing := bhUp.sliceTimeouts, bhUp.failing
		bhUp.mu.Unlock()
		if timeouts != uint64(i) {
			t.Fatalf("query %d: blackhole sliceTimeouts=%d, want %d", i, timeouts, i)
		}
		want := i >= forwardSliceTimeoutsBeforeFailing
		if failing != want {
			t.Errorf("query %d: blackhole failing=%v, want %v (it flips on the %dth timeout in a row, "+
				"not before)", i, failing, want, forwardSliceTimeoutsBeforeFailing)
		}
	}

	// The upstream that has been answering all along is untouched: the run
	// belongs to the blackhole, and a success resets any run of its own.
	goodUp.mu.Lock()
	failing, timeouts := goodUp.failing, goodUp.sliceTimeouts
	goodUp.mu.Unlock()
	if failing || timeouts != 0 {
		t.Errorf("the answering upstream was marked failing=%v sliceTimeouts=%d by its neighbour's run",
			failing, timeouts)
	}
}

// pastDeadlineCtx is a context whose deadline has passed and whose timer has
// not fired yet, so Err() still says it is running: the moment at which a read
// given the same deadline has already timed out.
type pastDeadlineCtx struct {
	context.Context
	deadline time.Time
}

func (c pastDeadlineCtx) Deadline() (time.Time, bool) { return c.deadline, true }

// A context past its deadline has ended, whether its timer has fired or not.
// The forwarder told a slice timeout from a transport failure by Err() alone,
// and an attempt whose read timed out just before its context's timer fired
// counted as a failure: the blackhole's run of slice timeouts was reset, and
// TestForwardRepeatedSliceTimeoutsMarkTheUpstreamFailing failed now and then.
func TestCtxEndedReadsTheDeadlineNotOnlyErr(t *testing.T) {
	now := time.Now()
	running, cancelRunning := context.WithTimeout(context.Background(), time.Hour)
	defer cancelRunning()
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	for _, c := range []struct {
		name string
		ctx  context.Context
		want bool
	}{
		{"no deadline", context.Background(), false},
		{"deadline ahead", running, false},
		{"cancelled", cancelled, true},
		{"deadline passed, timer not fired", pastDeadlineCtx{context.Background(), now.Add(-time.Millisecond)}, true},
		{"deadline now, timer not fired", pastDeadlineCtx{context.Background(), now}, true},
	} {
		if got := ctxEnded(c.ctx, now); got != c.want {
			t.Errorf("%s: ctxEnded=%v, want %v", c.name, got, c.want)
		}
	}
}

// A UDP leg that the client's own timeout ended while the attempt was live is
// the upstream's failure, though the attempt's slice then cut short the TCP
// fallback after it. Read as a slice timeout, it counted toward a run of them
// instead of marking the upstream failing, and the UDP error was lost.
func TestForwardUDPTimeoutBeforeTheSliceEndedIsAFailure(t *testing.T) {
	// Over TCP the first upstream accepts and holds the connection unanswered
	// until the test ends, so its slice is what ends the TCP fallback.
	hold := make(chan struct{})
	defer close(hold)
	bad, badPort := startUDPBlackholeTCPUpstream(t, func() { <-hold })
	answering, answeringPort, _, stopAnswering := startTestUpstream(t)
	defer stopAnswering()

	imr := newForwardTestImr(t, []ForwardConf{
		{Zone: "fwd.example.", Upstreams: []UpstreamConf{
			{Addr: bad, Port: badPort},
			{Addr: answering, Port: answeringPort},
		}},
	})
	up := imr.ForwardZones()[0].Upstreams[0]
	if up.Port != fmt.Sprint(badPort) {
		t.Fatalf("test rig: first upstream has port %s, want %d", up.Port, badPort)
	}
	// The UDP leg times out well inside the first upstream's 1s slice. The
	// TCP leg keeps the client's default timeout, longer than the slice.
	up.Client.(*core.DNSClient).DNSClientUDP.Timeout = 100 * time.Millisecond

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, _, _, _, err := imr.IterativeDNSQuery(ctx, "www.fwd.example.", dns.TypeA,
		map[string]*cache.AuthServer{}, false, edns0.PrivacyNone)
	if ctx.Err() != nil {
		t.Fatalf("the caller's deadline ended the query (%v); the first upstream's slice should have "+
			"ended its TCP fallback while the caller still waited", err)
	}

	up.mu.Lock()
	failing, failures, timeouts, lastErr := up.failing, up.failures, up.sliceTimeouts, up.lastErrMsg
	up.mu.Unlock()
	if !failing || failures != 1 || timeouts != 0 {
		t.Errorf("upstream whose UDP leg timed out before its slice ended: failing=%v failures=%d "+
			"sliceTimeouts=%d, want true/1/0", failing, failures, timeouts)
	}
	if !strings.Contains(lastErr, "udp") {
		t.Errorf("upstream's last error is %q, want the UDP leg's error", lastErr)
	}
}

// A UDP leg that the client's own timeout ended while the caller still waited
// is the upstream's failure, though the caller's deadline then cut short the
// TCP fallback after it. Read as abandoned, it was not recorded at all.
func TestForwardUDPTimeoutBeforeTheDeadlineIsAFailure(t *testing.T) {
	ctx := newExpiringCtx()
	addr, port := startUDPBlackholeTCPUpstream(t, ctx.expire)
	imr := newForwardTestImr(t, []ForwardConf{
		{Zone: "fwd.example.", Upstreams: []UpstreamConf{{Addr: addr, Port: port}}},
	})
	fz := imr.ForwardZones()[0]
	up := fz.Upstreams[0]
	up.Client = core.NewDNSClient(core.TransportDo53, up.Port, nil, core.WithTimeout(100*time.Millisecond))

	_, _, _, _, err := imr.forwardQuery(ctx, "www.fwd.example.", dns.TypeA, fz, false, edns0.PrivacyNone)
	if ctx.Err() == nil {
		t.Fatalf("the TCP fallback never reached the upstream: %v", err)
	}

	up.mu.Lock()
	failing, failures, lastErr := up.failing, up.failures, up.lastErrMsg
	up.mu.Unlock()
	if !failing || failures != 1 {
		t.Errorf("upstream whose UDP leg timed out before the deadline: failing=%v failures=%d, want true/1",
			failing, failures)
	}
	if !strings.Contains(lastErr, "udp") {
		t.Errorf("upstream's last error is %q, want the UDP leg's error", lastErr)
	}
}
