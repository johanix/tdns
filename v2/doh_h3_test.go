/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 *
 * HTTP/3 on the DoH listeners (the DoH design of 2026-12-09, section 6),
 * per port (listeners.ports.doh-h3): served on UDP at the same port as
 * HTTP/2, announced by Alt-Svc, listed in the DDR record and in tdns-auth's
 * signal, and refused at port 0, at a port that is no DoH port, or where its
 * socket would clash with another listener's.
 */

package tdns

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

// A DoH port listed in listeners.ports.doh-h3 answers a POST over HTTP/3,
// and its HTTP/1.1 and HTTP/2 responses announce that with Alt-Svc. A port
// not listed has no Alt-Svc.
func TestDoHServesHTTP3WhenTurnedOn(t *testing.T) {
	conf := &Config{}
	conf.Listeners.Ports.DoHH3 = []uint16{0} // the test port, set by startTestDoHEngineConf
	e := startTestDoHEngineConf(t, "", conf)
	_, port, _ := net.SplitHostPort(strings.TrimPrefix(e.base, "https://"))

	q := new(dns.Msg)
	q.SetQuestion("h3.test.example.", dns.TypeA)
	wire, err := q.Pack()
	if err != nil {
		t.Fatal(err)
	}
	tr := &http3.Transport{TLSClientConfig: e.tls}
	defer tr.Close()
	c := &http.Client{Timeout: 5 * time.Second, Transport: tr}
	resp, err := c.Post(e.base+DefaultDoHPath, "application/dns-message", bytes.NewReader(wire))
	if err != nil {
		t.Fatalf("POST over HTTP/3: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.ProtoMajor != 3 || resp.StatusCode != http.StatusOK {
		t.Fatalf("HTTP/3 response %s %d", resp.Proto, resp.StatusCode)
	}
	r := new(dns.Msg)
	if err := r.Unpack(body); err != nil || r.Id != q.Id || !r.Response {
		t.Errorf("HTTP/3 answer %v (%v), want the reply to the query", r, err)
	}

	resp, err = e.client.Post(e.base+DefaultDoHPath, "application/dns-message", bytes.NewReader(wire))
	if err != nil {
		t.Fatalf("POST over TCP: %v", err)
	}
	resp.Body.Close()
	if got, want := resp.Header.Get("Alt-Svc"), `h3=":`+port+`"; ma=86400`; got != want {
		t.Errorf("Alt-Svc %q, want %q", got, want)
	}

	off := startTestDoHEngine(t, "")
	resp, err = off.client.Post(off.base+DefaultDoHPath, "application/dns-message", bytes.NewReader(wire))
	if err != nil {
		t.Fatalf("POST over TCP, h3 off: %v", err)
	}
	resp.Body.Close()
	if got := resp.Header.Get("Alt-Svc"); got != "" {
		t.Errorf("Alt-Svc %q with HTTP/3 off", got)
	}
}

// The DoH listeners bound go to DDR marked by whether they serve HTTP/3
// too (imr's ddrRecords lists h3 for those).
func TestDoHDDRListenersMarkH3(t *testing.T) {
	ls := appendDoHDDRListeners(nil,
		[]netip.AddrPort{netip.MustParseAddrPort("192.0.2.1:443"), netip.MustParseAddrPort("192.0.2.1:8443")},
		[]netip.AddrPort{netip.MustParseAddrPort("192.0.2.1:443")}, "/dns-query")
	if len(ls) != 2 || !ls[0].H3 || ls[1].H3 || ls[0].Transport != core.TransportDoH || ls[1].DoHPath != "/dns-query" {
		t.Fatalf("listeners %+v", ls)
	}
}

// tdns-auth's signal lists h3 in the doh record's alpn when
// listeners.ports.doh-h3 lists the port the record names (P1): 443 when it
// names none.
func TestPublishedDoHRecordListsH3(t *testing.T) {
	for _, c := range []struct {
		h3     []uint16
		ports  map[string]uint16
		listen []uint16
		want   string
	}{
		{[]uint16{443}, nil, nil, `alpn="dot,h2,h3"`},
		{nil, nil, nil, `alpn="dot,h2"`},
		{[]uint16{8443}, map[string]uint16{"doh": 8443}, []uint16{443, 8443}, `alpn="h2,h3"`},
		// h3 on another DoH port than the one published: no h3.
		{[]uint16{443}, map[string]uint16{"doh": 8443}, []uint16{443, 8443}, `alpn="h2"`},
		// The published port is not one the listeners serve: no h3.
		{[]uint16{8443}, map[string]uint16{"doh": 8443}, []uint16{443}, `alpn="h2"`},
	} {
		l := ListenersConf{Ports: ListenerPortsConf{DoH: c.listen, DoHH3: c.h3}}
		rs, err := signalRRsetFor(TransportConf{Type: "svcb", Signal: "dot:30,doh:10", Ports: c.ports}, l, pathNS)
		if err != nil {
			t.Fatal(err)
		}
		var doh string
		for _, rr := range rs.RRs {
			if s := rr.String(); strings.Contains(s, "dohpath") {
				doh = s
			}
		}
		if !strings.Contains(doh, c.want+" ") && !strings.HasSuffix(doh, c.want) {
			t.Errorf("h3 %v ports %v listen %v: doh record %q, want %s", c.h3, c.ports, c.listen, doh, c.want)
		}
	}
}

// listeners.ports.doh-h3 lists DoH ports only, and HTTP/3 takes a UDP
// socket at each: one that DoQ or Do53 already takes is refused. With DoH
// not served the sockets are not checked.
func TestDoHH3PortClash(t *testing.T) {
	base := ListenersConf{Addresses: []string{"127.0.0.1:53", "[::1]:53"}, Transports: []string{"do53", "doh", "doq"},
		Ports: ListenerPortsConf{DoH: []uint16{443, 8443}, DoQ: []uint16{853}, DoHH3: []uint16{443}}}
	if err := validateDoHH3(base, AppTypeAuth); err != nil {
		t.Errorf("no clash: %v", err)
	}
	c := base
	c.Ports.DoHH3 = []uint16{9443}
	if err := validateDoHH3(c, AppTypeAuth); err == nil || !strings.Contains(err.Error(), "not a DoH port") {
		t.Errorf("h3 on a port that is no DoH port: %v", err)
	}
	c = base
	c.Ports.DoQ = []uint16{443}
	if err := validateDoHH3(c, AppTypeAuth); err == nil || !strings.Contains(err.Error(), "DoQ") {
		t.Errorf("DoQ on the h3 port: %v", err)
	}
	c = base
	c.Ports.DoQ = []uint16{8443} // a DoH port without h3: no clash
	if err := validateDoHH3(c, AppTypeAuth); err != nil {
		t.Errorf("DoQ on a DoH port without h3: %v", err)
	}
	c = base
	c.Addresses = []string{"127.0.0.1:443"}
	if err := validateDoHH3(c, AppTypeAuth); err == nil || !strings.Contains(err.Error(), "Do53") {
		t.Errorf("Do53 on the h3 port: %v", err)
	}
	c = base
	c.Ports = ListenerPortsConf{DoQ: []uint16{443}}
	if err := validateDoHH3(c, AppTypeAuth); err != nil {
		t.Errorf("no h3 port: %v", err)
	}
	c = base
	c.Ports.DoQ, c.Transports = []uint16{443}, []string{"do53", "doq"}
	if err := validateDoHH3(c, AppTypeAuth); err != nil {
		t.Errorf("DoH not served: %v", err)
	}
	// The default ports count: h3 on DoH's default 443 is a DoH port, and
	// h3 on 853 beside DoQ's default 853 clashes.
	c = base
	c.Ports = ListenerPortsConf{DoHH3: []uint16{443}}
	if err := validateDoHH3(c, AppTypeAuth); err != nil {
		t.Errorf("h3 on the default DoH port: %v", err)
	}
	c.Ports = ListenerPortsConf{DoH: []uint16{853}, DoHH3: []uint16{853}}
	if err := validateDoHH3(c, AppTypeAuth); err == nil {
		t.Error("h3 on 853 beside DoQ's default 853 was not refused")
	}
	// Port 0 is refused though DoH lists it too: TCP and UDP would each be
	// given a free port of their own.
	c.Ports = ListenerPortsConf{DoH: []uint16{0}, DoHH3: []uint16{0}}
	if err := validateDoHH3(c, AppTypeAuth); err == nil || !strings.Contains(err.Error(), "port 0") {
		t.Errorf("h3 on port 0: %v", err)
	}
}

// Do53 takes a UDP socket at an address's port only where the daemon serves
// Do53 there: tdns-imr only with do53 in its transports, every other daemon
// always. The port is compared as a number, so 08443 is 8443.
func TestDoHH3Do53Clash(t *testing.T) {
	l := ListenersConf{Addresses: []string{"127.0.0.1:8443"}, Transports: []string{"doh"},
		Ports: ListenerPortsConf{DoH: []uint16{8443}, DoHH3: []uint16{8443}}}
	if err := validateDoHH3(l, AppTypeImr); err != nil {
		t.Errorf("tdns-imr without do53: %v", err)
	}
	for _, app := range []AppType{AppTypeAuth, AppTypeAgent} {
		if err := validateDoHH3(l, app); err == nil || !strings.Contains(err.Error(), "Do53") {
			t.Errorf("%v, which serves Do53 unlisted: %v", app, err)
		}
	}
	l.Transports = []string{"do53", "doh"}
	if err := validateDoHH3(l, AppTypeImr); err == nil || !strings.Contains(err.Error(), "Do53") {
		t.Errorf("tdns-imr with do53: %v", err)
	}
	for _, a := range []string{"127.0.0.1:08443", "[::1]:008443"} {
		l.Addresses = []string{a}
		if err := validateDoHH3(l, AppTypeImr); err == nil || !strings.Contains(err.Error(), "Do53") {
			t.Errorf("Do53 at %s: %v", a, err)
		}
	}
	// A service name is the port it resolves to, as Do53's bind resolves it.
	if p, err := net.LookupPort("udp", "domain"); err != nil || p != 53 {
		t.Logf("no udp service \"domain\" at 53 here (%d, %v): service name case skipped", p, err)
	} else {
		named := ListenersConf{Addresses: []string{"127.0.0.1:domain"}, Transports: []string{"do53", "doh"},
			Ports: ListenerPortsConf{DoH: []uint16{53}, DoHH3: []uint16{53}}}
		if err := validateDoHH3(named, AppTypeAuth); err == nil || !strings.Contains(err.Error(), "Do53") {
			t.Errorf("Do53 at 127.0.0.1:domain, h3 on 53: %v", err)
		}
	}
	// An address whose port does not resolve binds nothing to clash with.
	l.Addresses = []string{"127.0.0.1:no-such-service-here"}
	if err := validateDoHH3(l, AppTypeImr); err != nil {
		t.Errorf("Do53 at an unresolvable port: %v", err)
	}
}

// An HTTP/3 request stream that sends only part of its HEADERS frame is
// reset with H3_REQUEST_INCOMPLETE once dohH3HeaderTimeout has passed,
// though the client keeps the connection alive. http3.Server stops the
// connection's idle timer when the stream opens, so nothing else ends it.
func TestDoHH3BoundsTheRequestHeaders(t *testing.T) {
	old := dohH3HeaderTimeout
	dohH3HeaderTimeout = 300 * time.Millisecond
	t.Cleanup(func() { dohH3HeaderTimeout = old })
	conf := &Config{}
	conf.Listeners.Ports.DoHH3 = []uint16{0} // the test port, set by startTestDoHEngineConf
	e := startTestDoHEngineConf(t, "", conf)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	tlsConf := e.tls.Clone()
	tlsConf.NextProtos = []string{http3.NextProtoH3}
	before := dohEngineGoroutines()
	conn, err := quic.DialAddr(ctx, strings.TrimPrefix(e.base, "https://"), tlsConf,
		&quic.Config{KeepAlivePeriod: 50 * time.Millisecond})
	if err != nil {
		t.Fatalf("QUIC dial: %v", err)
	}
	defer conn.CloseWithError(0, "")
	str, err := conn.OpenStreamSync(ctx)
	if err != nil {
		t.Fatalf("open stream: %v", err)
	}
	// A HEADERS frame (type 0x01) of 64 bytes, of which 3 are sent.
	start := time.Now()
	if _, err := str.Write([]byte{0x01, 0x40, 0x40, 0, 0, 0}); err != nil {
		t.Fatalf("write: %v", err)
	}
	_ = str.SetReadDeadline(time.Now().Add(3 * time.Second))
	_, err = str.Read(make([]byte, 1))
	var se *quic.StreamError
	if !errors.As(err, &se) || se.ErrorCode != quic.StreamErrorCode(http3.ErrCodeRequestIncomplete) {
		t.Fatalf("read on a stream whose headers never came: %v, want a reset with H3_REQUEST_INCOMPLETE", err)
	}
	if d := time.Since(start); d < 250*time.Millisecond {
		t.Errorf("reset after %v, before the %v the headers have", d, dohH3HeaderTimeout)
	}
	// The connection's goroutines are counted by the shutdown check: they
	// are found by their creators' names, which this proves still match.
	if dohEngineGoroutines() <= before {
		t.Errorf("no goroutines counted for the HTTP/3 connection; the shutdown check would miss them")
	}
}

// Of several DoH ports, only those listeners.ports.doh-h3 lists serve
// HTTP/3 and announce it.
func TestDoHH3PortsOnlyThoseListed(t *testing.T) {
	conf := &Config{}
	conf.Listeners.Ports = ListenerPortsConf{DoH: []uint16{443, 8443}, DoHH3: []uint16{443}}
	got := dohH3Ports(conf, []string{"443", "8443"})
	if !got["443"] || got["8443"] || len(got) != 1 {
		t.Errorf("h3 ports %v, want 443 alone", got)
	}
	if !conf.Listeners.dohH3On(443) || conf.Listeners.dohH3On(8443) {
		t.Error("dohH3On does not follow listeners.ports.doh-h3")
	}
	conf.Listeners.Ports = ListenerPortsConf{DoH: []uint16{0}, DoHH3: []uint16{0}}
	if got := dohH3Ports(conf, []string{"0"}); len(got) != 0 {
		t.Errorf("h3 ports %v on port 0, want none", got)
	}
}

// At shutdown no DoH listener admits a request while another drains: with a
// request in flight on a TCP listener, an HTTP/3 listener beside it takes no
// new connection once the TCP listener has stopped accepting, and the TCP
// request still finishes. Shut down one after another, the HTTP/3 listener
// would serve until the TCP one had drained, and then cut off what it took.
func TestDoHShutdownStopsHTTP3BeforeTCPDrains(t *testing.T) {
	cert, pool := newUpstreamTestCert(t)
	clientTLS := &tls.Config{RootCAs: pool, ServerName: "dns.test.example"}

	started, release := make(chan struct{}), make(chan struct{})
	var releaseOnce sync.Once
	t.Cleanup(func() { releaseOnce.Do(func() { close(release) }) })
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		<-release
		_, _ = io.WriteString(w, "tcp")
	})}
	go func() { _ = srv.Serve(ln) }()

	s3, ok := serveDoHH3(context.Background(), &Config{}, "127.0.0.1:0", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "h3")
	}), cert)
	if !ok {
		t.Fatal("HTTP/3 listener did not start")
	}
	h3URL := "https://" + s3.pc.LocalAddr().String() + "/"
	h3Get := func() error {
		tr := &http3.Transport{TLSClientConfig: clientTLS}
		defer tr.Close()
		resp, err := (&http.Client{Timeout: time.Second, Transport: tr}).Get(h3URL)
		if err != nil {
			return err
		}
		resp.Body.Close()
		return nil
	}
	if err := h3Get(); err != nil {
		t.Fatalf("HTTP/3 before shutdown: %v", err)
	}

	tcpDone := make(chan error, 1)
	go func() {
		resp, err := (&http.Client{Timeout: 10 * time.Second}).Get("http://" + ln.Addr().String() + "/")
		if err == nil {
			body, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if string(body) != "tcp" {
				err = fmt.Errorf("body %q", body)
			}
		}
		tcpDone <- err
	}()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("the TCP request never reached its handler")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	shut := make(chan struct{})
	go func() {
		shutdownDoH(ctx, []*http.Server{srv}, []*dohH3Server{s3})
		close(shut)
	}()
	// The TCP listener stops accepting as its drain begins.
	for deadline := time.Now().Add(5 * time.Second); ; {
		c, err := net.DialTimeout("tcp", ln.Addr().String(), 200*time.Millisecond)
		if err != nil {
			break
		}
		c.Close()
		if time.Now().After(deadline) {
			t.Fatal("the TCP listener still accepts 5s into shutdown")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err := h3Get(); err == nil {
		t.Error("HTTP/3 took a request while the TCP listener drained")
	}

	releaseOnce.Do(func() { close(release) })
	if err := <-tcpDone; err != nil {
		t.Errorf("the TCP request in flight at shutdown: %v", err)
	}
	select {
	case <-shut:
	case <-time.After(5 * time.Second):
		t.Fatal("shutdownDoH did not return once the TCP request was done")
	}
}
