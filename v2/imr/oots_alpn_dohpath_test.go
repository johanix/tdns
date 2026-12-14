/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package imr

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/johanix/tdns/v2/cache"
	core "github.com/johanix/tdns/v2/core"
	"github.com/johanix/tdns/v2/core/doh3"
	"github.com/miekg/dns"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

const dohFront = "doh.front.test."

// installSignal installs the signal records rrs give the server pathNS on a
// Secure path, and returns the server and whether it was installed.
func installSignal(t *testing.T, rrs ...string) (*cache.AuthServer, bool) {
	t.Helper()
	set := &svcbSignalSet{}
	for _, s := range rrs {
		set.add(mustRR(t, s).(*dns.SVCB))
	}
	set.via = cache.SignalViaLookup
	set.path = []cache.SignalHop{{Owner: pathOwner, State: cache.ValidationStateSecure}}
	server := cache.NewAuthServer(pathNS)
	res := newTestImr(t).installSVCBSignal(server, set, notConfigured)
	return server, res.installed
}

// An ALPN-only record names DoH by the HTTP version's ALPN, h2 or h3, with
// the URI template in dohpath (RFC 9461 section 5, the DoH design's R4): it
// reads as doh, at weight 100, and DoH goes to the record's target at the
// dohpath. The HTTP versions are kept with the signal.
func TestALPNH2WithDoHPathIsDoH(t *testing.T) {
	server, ok := installSignal(t,
		pathOwner+` 300 IN SVCB 1 `+dohFront+` alpn="h2,h3" dohpath="/`+pathNS+`dns-query{?dns}"`)
	if !ok {
		t.Fatal("no signal installed from alpn=h2,h3 with a dohpath")
	}
	if w := server.GetTransportWeights(); w[core.TransportDoH] != 100 {
		t.Errorf("weights %v: want doh 100", w)
	}
	ep := server.GetTransportEndpoint(core.TransportDoH)
	if ep.Target != dohFront || ep.DoHPath != "/"+pathNS+"dns-query{?dns}" {
		t.Errorf("DoH endpoint %+v: want %s with the record's dohpath", ep, dohFront)
	}
	if r := server.Signal().Received; r == nil || r.Source != "alpn" ||
		strings.Join(r.DoHHTTP, ",") != "h2,h3" {
		t.Errorf("received signal %+v: want source alpn, doh over h2 and h3", r)
	}
}

// h2 without a dohpath makes the record contradict itself, and it is
// ignored whole (R5): no signal. DoH over h3 alone is installed, with its
// versions: the DoH attempt takes HTTP/3 (dohVersionClient).
func TestALPNH2WithoutDoHPathOrH3IsNothing(t *testing.T) {
	if server, ok := installSignal(t, pathOwner+` 300 IN SVCB 1 `+dohFront+` alpn="h2"`); ok {
		t.Errorf("h2 without a dohpath: installed %v", server.GetTransportWeights())
	}
	server, ok := installSignal(t, pathOwner+` 300 IN SVCB 1 `+dohFront+` alpn="h3" dohpath="/q{?dns}"`)
	if !ok || server.GetTransportWeights()[core.TransportDoH] != 100 {
		t.Fatalf("h3 alone: installed %v", ok)
	}
	if ep := server.GetTransportEndpoint(core.TransportDoH); !ep.H3 || !ep.NoH2 {
		t.Errorf("h3 alone: endpoint %+v", ep)
	}
}

// doh in an oots record goes to the record's dohpath too, at the
// nameserver's own address when the TargetName is ".".
func TestOOTSDoHTakesTheDoHPath(t *testing.T) {
	server, ok := installSignal(t, pathOwner+` 300 IN SVCB 1 . oots="doh:50" dohpath="/mine{?dns}"`)
	if !ok {
		t.Fatal("no signal installed")
	}
	ep := server.GetTransportEndpoint(core.TransportDoH)
	if ep.Target != "" || ep.DoHPath != "/mine{?dns}" {
		t.Errorf("DoH endpoint %+v: want the server itself at /mine{?dns}", ep)
	}
	if ep := server.GetTransportEndpoint(core.TransportDoT); ep.DoHPath != "" {
		t.Errorf("DoT endpoint %+v carries a dohpath", ep)
	}
}

// A record that makes dohpath mandatory is used: tdns acts on it now.
func TestMandatoryDoHPathIsSupported(t *testing.T) {
	if _, ok := installSignal(t, pathOwner+` 300 IN SVCB 1 `+dohFront+` mandatory=dohpath alpn="h2" dohpath="/q{?dns}"`); !ok {
		t.Error("a record with mandatory=dohpath is ignored")
	}
}

// In a record with oots, alpn gives doh's HTTP versions and adds no
// transport (R1, R2); with no HTTP version, doh means h2 (R3). An RRset
// with oots ignores its records without oots (R10).
func TestOOTSRecordsALPNGivesDoHVersions(t *testing.T) {
	server, ok := installSignal(t,
		pathOwner+` 300 IN SVCB 1 . oots="doh:50" alpn="dot,h2,h3" dohpath="/q{?dns}"`,
		pathOwner+` 300 IN SVCB 2 . alpn="doq"`)
	r := server.Signal().Received
	if !ok || r == nil || r.Source != "oots" || len(r.Weights) != 1 || r.Weights[core.TransportDoH] != 50 ||
		strings.Join(r.DoHHTTP, ",") != "h2,h3" {
		t.Errorf("received %+v: want oots doh:50 over h2 and h3, and nothing else", r)
	}
	server, _ = installSignal(t, pathOwner+` 300 IN SVCB 1 . oots="doh:50,dot:20" alpn="dot"`)
	if r := server.Signal().Received; r == nil || strings.Join(r.DoHHTTP, ",") != "h2" || r.DoHPath != "" {
		t.Errorf("received %+v: want doh over h2 at the default path", r)
	}
}

// DoH at a target names the target and goes to the endpoint's dohpath; the
// other transports carry neither.
func TestTargetDialNamesTheDoHService(t *testing.T) {
	target := cache.NewAuthServer(dohFront)
	ep := cache.Endpoint{Target: dohFront, DoHPath: "/q{?dns}"}
	if d := targetDial(target, "192.0.2.80", ep, core.TransportDoH); d.dohHost != dohFront || d.dohPath != "/q{?dns}" || !d.redirect {
		t.Errorf("DoH dial %+v", d)
	}
	if d := targetDial(target, "192.0.2.80", cache.Endpoint{Target: dohFront}, core.TransportDoT); d.dohHost != "" || d.dohPath != "" {
		t.Errorf("DoT dial %+v carries DoH fields", d)
	}
}

// dohClientFor keeps the shared client for an attempt that names no DoH
// service, and otherwise gives one client per service, with the name as the
// server name and Host (and the port in Host when it is not the default).
func TestDoHClientFor(t *testing.T) {
	base := core.NewDNSClient(core.TransportDoH, "443", nil)
	if c := dohClientFor(base, endpointDial{addr: "192.0.2.80"}); c != core.DNSClienter(base) {
		t.Error("an attempt that names no DoH service got another client")
	}
	d := endpointDial{addr: "192.0.2.80", dohHost: dohFront, dohPath: "/q{?dns}"}
	cached, ok := dohClientFor(base, d).(*dohCachedClient)
	if !ok || cached.client() == base {
		t.Fatal("no client of its own for a named DoH service")
	}
	c := cached.client()
	if c.DoHHost != "doh.front.test" || c.TLSConfig.ServerName != "doh.front.test" || c.DoHPath != "/q" {
		t.Errorf("client host %q server name %q path %q", c.DoHHost, c.TLSConfig.ServerName, c.DoHPath)
	}
	if again := dohClientFor(base, d); again != core.DNSClienter(cached) {
		t.Error("a second attempt to the same service got a new client")
	}
	d.port = 8443
	if c, _ := dohClientFor(base, d).(*dohCachedClient); c == nil || c.client().DoHHost != "doh.front.test:8443" {
		t.Errorf("at port 8443: client %+v", c)
	}
	fake := core.NewFakeDNSClient(core.TransportDoH)
	if c := dohClientFor(fake, d); c != core.DNSClienter(fake) {
		t.Error("a client that is not a *core.DNSClient was replaced")
	}
}

// The DoH clients per endpoint are bounded: a nameserver that keeps giving
// new dohpath values does not add a client for each, for good. An endpoint
// still in use keeps its client while the others come and go.
func TestDoHClientForIsBounded(t *testing.T) {
	base := core.NewDNSClient(core.TransportDoH, "443", nil)
	hot := endpointDial{addr: "192.0.2.80", dohHost: dohFront, dohPath: "/hot{?dns}"}
	kept := dohClientFor(base, hot)
	for i := range maxDoHEndpointClients + 50 {
		dohClientFor(base, endpointDial{addr: "192.0.2.80", dohHost: dohFront, dohPath: fmt.Sprintf("/p%d{?dns}", i)})
		if c := dohClientFor(base, hot); c != kept {
			t.Fatalf("after %d other endpoints, the endpoint in use got a new client", i+1)
		}
	}
	if n := dohEndpointClients.len(); n > maxDoHEndpointClients {
		t.Errorf("%d DoH endpoint clients held, want at most %d", n, maxDoHEndpointClients)
	}
}

// A client dropped from the cache has its idle connections closed, and the
// next attempt to its endpoint gets a new client.
func TestDoHClientCacheClosesTheDroppedClient(t *testing.T) {
	closed := make(chan struct{}, 4)
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		body, err := io.ReadAll(req.Body)
		q := new(dns.Msg)
		if err != nil || q.Unpack(body) != nil {
			http.Error(w, "bad query", http.StatusBadRequest)
			return
		}
		r := new(dns.Msg)
		r.SetReply(q)
		out, _ := r.Pack()
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(out)
	}))
	ts.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateClosed {
			closed <- struct{}{}
		}
	}
	ts.StartTLS()
	defer ts.Close()
	addr := strings.TrimPrefix(ts.URL, "https://")

	base := core.NewDNSClient(core.TransportDoH, "443", nil)
	cc := newDoHClientCache(1)
	keyA := dohClientKey{base: base, path: "/a{?dns}"}
	a := cc.get(keyA, func() *core.DNSClient { return base.ForDoHEndpoint("", "", "/a{?dns}") })
	m := new(dns.Msg)
	m.SetQuestion("test.example.", dns.TypeA)
	if _, _, err := a.Exchange(m, addr, false); err != nil {
		t.Fatalf("exchange: %v", err)
	}
	cc.get(dohClientKey{base: base, path: "/b{?dns}"}, func() *core.DNSClient { return base.ForDoHEndpoint("", "", "/b{?dns}") })
	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Error("the dropped client's idle connection was not closed")
	}
	if n := cc.len(); n != 1 {
		t.Errorf("%d clients held, want 1", n)
	}
	if again := cc.get(keyA, func() *core.DNSClient { return base.ForDoHEndpoint("", "", "/a{?dns}") }); again == a {
		t.Error("the dropped client was handed out again")
	}
}

// A malformed record (a mandatory list naming mandatory itself) rejects its
// whole RRset, as RFC 9460 section 2.2 has it: no signal from the valid
// record beside it, and no alias followed from an AliasMode record beside
// it.
func TestMalformedRecordRejectsTheRRset(t *testing.T) {
	bad := &dns.SVCB{Hdr: dns.RR_Header{Name: pathOwner, Rrtype: dns.TypeSVCB, Class: dns.ClassINET, Ttl: 300},
		Priority: 2, Target: ".", Value: []dns.SVCBKeyValue{
			&dns.SVCBMandatory{Code: []dns.SVCBKey{dns.SVCB_MANDATORY}},
			&dns.SVCBOots{Oots: []dns.SVCBOotsEntry{{Proto: "doq", Weight: 20}}}}}
	set := &svcbSignalSet{}
	set.add(mustRR(t, pathOwner+` 300 IN SVCB 1 . oots="dot:30"`).(*dns.SVCB))
	set.add(bad)
	set.via = cache.SignalViaLookup
	set.path = []cache.SignalHop{{Owner: pathOwner, State: cache.ValidationStateSecure}}
	server := cache.NewAuthServer(pathNS)
	if res := newTestImr(t).installSVCBSignal(server, set, notConfigured); res.installed {
		t.Errorf("a signal was installed from a malformed RRset: %v", server.GetTransportWeights())
	}

	set = &svcbSignalSet{}
	set.add(mustRR(t, pathOwner+` 300 IN SVCB 0 alias.example.`).(*dns.SVCB))
	set.add(bad)
	if set.alias || aliasTargetOf(set.rrs) != "" || hasAliasMode(set.rrs) {
		t.Errorf("an alias beside a malformed record would be followed: alias %v, target %q", set.alias, aliasTargetOf(set.rrs))
	}
}

// The stub probe reaches a DoH endpoint as a query does: it names the
// service and POSTs to the signal's dohpath (dohClientFor), not to the base
// client's /dns-query.
func TestProbeStubServersUsesTheDoHPath(t *testing.T) {
	const zone = "stubdoh.example."
	paths := make(chan string, 4)
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		paths <- req.URL.Path
		body, err := io.ReadAll(req.Body)
		q := new(dns.Msg)
		if err != nil || q.Unpack(body) != nil {
			http.Error(w, "bad query", http.StatusBadRequest)
			return
		}
		r := new(dns.Msg)
		r.SetReply(q)
		r.Authoritative = true
		out, _ := r.Pack()
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(out)
	}))
	defer ts.Close()
	host, port, err := net.SplitHostPort(strings.TrimPrefix(ts.URL, "https://"))
	if err != nil {
		t.Fatal(err)
	}

	imr := newTestImr(t)
	for tr := range imr.Cache.DNSClient {
		delete(imr.Cache.DNSClient, tr)
	}
	imr.Cache.DNSClient[core.TransportDoH] = core.NewDNSClient(core.TransportDoH, "443", nil)
	if err := imr.Cache.AddStub(zone, []cache.AuthServer{{Name: pathNS, Addrs: []string{host}}}); err != nil {
		t.Fatalf("AddStub: %v", err)
	}
	imr.setZoneTable(nil, []string{zone}, nil)
	servers := imr.stubServers(zone)
	if len(servers) != 1 {
		t.Fatalf("stub servers %v", servers)
	}
	set := &svcbSignalSet{}
	set.add(mustRR(t, pathOwner+` 300 IN SVCB 1 . oots="doh:100" port=`+port+` dohpath="/probe{?dns}"`).(*dns.SVCB))
	set.via = cache.SignalViaLookup
	set.path = []cache.SignalHop{{Owner: pathOwner, State: cache.ValidationStateSecure}}
	if !imr.installSVCBSignal(servers[0], set, notConfigured).installed {
		t.Fatal("no signal installed on the stub's server")
	}

	results, err := imr.ProbeStubServers(context.Background(), zone)
	if err != nil || len(results) != 1 {
		t.Fatalf("ProbeStubServers: %v %+v", err, results)
	}
	if res := results[0]; !res.OK || res.Addr != net.JoinHostPort(host, port) {
		t.Errorf("probe %+v, want OK at %s", res, net.JoinHostPort(host, port))
	}
	select {
	case p := <-paths:
		if p != "/probe" {
			t.Errorf("the probe POSTed to %q, want /probe", p)
		}
	default:
		t.Error("the DoH server saw no request")
	}
}

// dohReplyAfter is a DoH handler that sends the response headers, signals
// headers, and sends the body only once release is closed: an exchange
// reading its response in the meantime.
func dohReplyAfter(headers chan<- struct{}, release <-chan struct{}) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		body, err := io.ReadAll(req.Body)
		q := new(dns.Msg)
		if err != nil || q.Unpack(body) != nil {
			http.Error(w, "bad query", http.StatusBadRequest)
			return
		}
		out, _ := new(dns.Msg).SetReply(q).Pack()
		w.Header().Set("Content-Type", "application/dns-message")
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		headers <- struct{}{}
		<-release
		_, _ = w.Write(out)
	}
}

// A client dropped from the cache while an exchange reads its response over
// HTTP/3 is not closed under it. quic-go releases the connection once it has
// the response headers, before the body is read, so CloseIdleConnections at
// the drop would close the QUIC connection and fail the exchange. Once the
// exchange ends, the connection is closed: nothing else would close it
// before QUIC's idle timeout.
func TestDoHClientCacheKeepsAnH3ExchangeInFlight(t *testing.T) {
	cert, _ := newUpstreamTestCert(t)
	headers, release := make(chan struct{}, 1), make(chan struct{})
	var once sync.Once
	t.Cleanup(func() { once.Do(func() { close(release) }) })
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	conns := make(chan *quic.Conn, 4)
	srv := &http3.Server{Handler: dohReplyAfter(headers, release),
		TLSConfig: http3.ConfigureTLSConfig(&tls.Config{Certificates: []tls.Certificate{cert}}),
		ConnContext: func(ctx context.Context, c *quic.Conn) context.Context {
			conns <- c
			return ctx
		}}
	go func() { _ = srv.Serve(pc) }()
	t.Cleanup(func() { _ = srv.Close(); _ = pc.Close() })

	base := core.NewDNSClient(core.TransportDoH, "443", &tls.Config{InsecureSkipVerify: true}, core.WithTimeout(10*time.Second))
	cc := newDoHClientCache(1)
	mk := func(path string) func() *core.DNSClient {
		return func() *core.DNSClient { return base.ForDoHEndpoint("", "", path, doh3.WithHTTP3()) }
	}
	a := cc.get(dohClientKey{base: base, path: "/a{?dns}", h3: true}, mk("/a{?dns}"))
	done := make(chan error, 1)
	go func() {
		m := new(dns.Msg)
		m.SetQuestion("test.example.", dns.TypeA)
		_, _, err := a.Exchange(m, pc.LocalAddr().String(), false)
		done <- err
	}()
	select {
	case <-headers:
	case <-time.After(5 * time.Second):
		t.Fatal("the HTTP/3 request never reached the server")
	}
	// Time for the client to take the headers and release the connection,
	// as quic-go does before the body is read.
	time.Sleep(200 * time.Millisecond)
	cc.get(dohClientKey{base: base, path: "/b{?dns}", h3: true}, mk("/b{?dns}"))
	once.Do(func() { close(release) })
	if err := <-done; err != nil {
		t.Fatalf("the exchange in flight when its client was dropped: %v", err)
	}
	conn := <-conns
	select {
	case <-conn.Context().Done():
	case <-time.After(5 * time.Second):
		t.Error("the dropped client's QUIC connection was left open after its last exchange")
	}
}
