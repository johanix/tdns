/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 *
 * A query with an EDNS version above 0 gets BADVERS. RFC 6891 §6.1.3.
 */
package tdns

import (
	"context"
	"crypto/tls"
	"net"
	"testing"
	"time"

	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

const badversName = "www.badvers.example."

// ednsFlagUnknown is an EDNS header flag nothing defines (dig +ednsflags=0x80).
const ednsFlagUnknown = 0x0080

// badversQuery builds what dig +edns=<version> +noednsneg sends, with DO,
// an unknown EDNS flag and an unknown EDNS option as asked: the variants of
// RFC 8906 §8.2.2, §8.2.5, §8.2.6 and §8.2.9.
func badversQuery(version uint8, do, unknownFlag, unknownOption bool) *dns.Msg {
	q := new(dns.Msg)
	q.SetQuestion(badversName, dns.TypeA)
	q.RecursionDesired = true
	q.SetEdns0(1232, do)
	opt := q.IsEdns0()
	opt.SetVersion(version)
	if unknownFlag {
		opt.Hdr.Ttl |= ednsFlagUnknown
	}
	if unknownOption {
		opt.Option = append(opt.Option, &dns.EDNS0_LOCAL{Code: 100})
	}
	return q
}

// checkBadVers asserts m is the BADVERS response to q: the extended RCODE,
// the question and nothing else but an OPT of version 0 that carries DO back
// when q had it, and no other flag and no option.
func checkBadVers(t *testing.T, how string, q, m *dns.Msg) {
	t.Helper()
	if m == nil {
		t.Fatalf("%s: no response", how)
	}
	if m.Rcode != dns.RcodeBadVers {
		t.Errorf("%s: rcode %d (%s), want BADVERS (16)", how, m.Rcode, dns.RcodeToString[m.Rcode])
	}
	if m.Id != q.Id || !m.Response || m.Opcode != dns.OpcodeQuery {
		t.Errorf("%s: id %d response %v opcode %d, want a response to id %d", how, m.Id, m.Response, m.Opcode, q.Id)
	}
	if len(m.Question) != 1 || m.Question[0] != q.Question[0] {
		t.Errorf("%s: question %v, want %v", how, m.Question, q.Question)
	}
	if len(m.Answer) != 0 || len(m.Ns) != 0 {
		t.Errorf("%s: %d answer and %d authority records, want none", how, len(m.Answer), len(m.Ns))
	}
	if len(m.Extra) != 1 {
		t.Errorf("%s: %d additional records, want the OPT alone", how, len(m.Extra))
	}
	opt := m.IsEdns0()
	if opt == nil {
		t.Fatalf("%s: no OPT; BADVERS lives in the OPT", how)
	}
	if v := opt.Version(); v != 0 {
		t.Errorf("%s: response OPT version %d, want 0", how, v)
	}
	var wantFlags uint32
	if q.IsEdns0().Do() {
		wantFlags = 1 << 15
	}
	if flags := opt.Hdr.Ttl & 0xFFFF; flags != wantFlags {
		t.Errorf("%s: response EDNS flags %#04x, want %#04x (DO echoed, nothing else)", how, flags, wantFlags)
	}
	if len(opt.Option) != 0 {
		t.Errorf("%s: response OPT carries options %v, want none", how, opt.Option)
	}
}

// viaWire packs m and unpacks it again: what a client reads. The extended
// RCODE is split between the header and the OPT on the wire.
func viaWire(t *testing.T, m *dns.Msg) *dns.Msg {
	t.Helper()
	if m == nil {
		return nil
	}
	b, err := m.Pack()
	if err != nil {
		t.Fatalf("response does not pack: %v", err)
	}
	back := new(dns.Msg)
	if err := back.Unpack(b); err != nil {
		t.Fatalf("response does not unpack: %v", err)
	}
	return back
}

// The four EDNS version negotiation checks of RFC 8906 §8.2 that tdns-imr
// failed (#1215), and a version far above 1. Each used to be answered as a
// version 0 query: NOERROR, with the answer.
func TestImrHandlerAnswersBadVers(t *testing.T) {
	imr := newTestImr(t)
	seedAnswer(t, imr, badversName+" 300 IN A 192.0.2.53", 300*time.Second)
	handler := imr.createImrHandler(context.Background(), &Config{})

	for _, tc := range []struct {
		name                     string
		version                  uint8
		do, unknownFlag, unknown bool
	}{
		{"8.2.2 version 1", 1, false, false, false},
		{"8.2.5 version 1, unknown flag", 1, false, true, false},
		{"8.2.6 version 1, unknown option", 1, false, false, true},
		{"8.2.9 version 1, DO", 1, true, false, false},
		{"version 255", 255, false, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			q := badversQuery(tc.version, tc.do, tc.unknownFlag, tc.unknown)
			cw := &captureWriter{}
			handler(cw, q)
			if cw.got != nil && !cw.got.RecursionAvailable {
				t.Error("RA clear; this resolver sets it on its answers")
			}
			checkBadVers(t, tc.name, q, viaWire(t, cw.got))
		})
	}
}

// Version 0 is the version tdns speaks: an unknown flag and an unknown option
// beside it are ignored (RFC 6891 §6.1.4, §6.1.2), and the query is answered.
func TestImrHandlerAnswersEDNSVersionZero(t *testing.T) {
	imr := newTestImr(t)
	seedAnswer(t, imr, badversName+" 300 IN A 192.0.2.53", 300*time.Second)
	handler := imr.createImrHandler(context.Background(), &Config{})

	q := badversQuery(0, true, true, true)
	cw := &captureWriter{}
	handler(cw, q)
	m := viaWire(t, cw.got)
	if m == nil {
		t.Fatal("handler wrote no response")
	}
	if m.Rcode != dns.RcodeSuccess || len(m.Answer) != 1 {
		t.Fatalf("rcode %s, %d answers; want NOERROR and the cached A", dns.RcodeToString[m.Rcode], len(m.Answer))
	}
	if opt := m.IsEdns0(); opt == nil || opt.Version() != 0 {
		t.Errorf("response OPT %v, want one of version 0", opt)
	}
}

// freeUDPPort is a loopback UDP port nothing listens on (as far as a test can
// tell: it was free a moment ago).
func freeUDPPort(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, port, _ := net.SplitHostPort(pc.LocalAddr().String())
	pc.Close()
	return port
}

// The answer is the same on every transport tdns-imr serves: each engine
// hands the query to the handler the resolver's listeners get, and the
// BADVERS it writes has to survive each engine's own way of putting a
// response on the wire. Driven through the real engines on loopback.
func TestImrBadVersOnEveryTransport(t *testing.T) {
	imr := newTestImr(t)
	seedAnswer(t, imr, badversName+" 300 IN A 192.0.2.53", 300*time.Second)
	conf := &Config{}
	conf.Internal.ServerErrors = NewServerErrorRegistry()
	handler := imr.createImrHandler(context.Background(), conf)

	certFile, keyFile := writeTestCert(t, t.TempDir())
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	_, dotPort, _ := net.SplitHostPort(freeTCPAddr(t))
	_, dohPort, _ := net.SplitHostPort(freeTCPAddr(t))
	doqPort := freeUDPPort(t)
	addrs := []string{"127.0.0.1"}

	udp, tcp := serveDo53(t, newImrDo53Mux(handler))

	dohBefore := dohEngineGoroutines()
	ctx, cancel := context.WithCancel(context.Background())
	clients := map[core.Transport]*core.DNSClient{}
	t.Cleanup(func() {
		for _, c := range clients {
			if c.HTTPClient != nil {
				c.HTTPClient.CloseIdleConnections()
			}
		}
		cancel()
		// The DoH tests count the goroutines DnsDoHEngine started; wait
		// for this engine's to exit, so that none of them is counted there.
		deadline := time.Now().Add(3 * time.Second)
		for dohEngineGoroutines() > dohBefore && time.Now().Before(deadline) {
			time.Sleep(20 * time.Millisecond)
		}
	})
	if err := DnsDoTEngine(ctx, conf, addrs, []string{dotPort}, &cert, handler, false); err != nil {
		t.Fatalf("DnsDoTEngine: %v", err)
	}
	if err := DnsDoHEngine(ctx, conf, addrs, []string{dohPort}, "", certFile, keyFile, handler); err != nil {
		t.Fatalf("DnsDoHEngine: %v", err)
	}
	if err := DnsDoQEngine(ctx, conf, addrs, []string{doqPort}, &cert, handler); err != nil {
		t.Fatalf("DnsDoQEngine: %v", err)
	}

	for _, tc := range []struct {
		name      string
		transport core.Transport
		addr      string
	}{
		{"do53/udp", core.TransportDo53, udp},
		{"do53/tcp", core.TransportDo53TCP, tcp},
		{"dot", core.TransportDoT, net.JoinHostPort("127.0.0.1", dotPort)},
		{"doh", core.TransportDoH, net.JoinHostPort("127.0.0.1", dohPort)},
		{"doq", core.TransportDoQ, net.JoinHostPort("127.0.0.1", doqPort)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// nil TLS config: the client does not verify the test certificate.
			c := core.NewDNSClient(tc.transport, "", nil, core.WithTimeout(3*time.Second))
			c.DisableFallback = true
			clients[tc.transport] = c
			q := badversQuery(1, true, true, true)
			var m *dns.Msg
			var err error
			// The DoT, DoH and DoQ engines bind before they return but
			// serve from goroutines; give them a moment.
			for i := 0; i < 20; i++ {
				if m, _, err = c.Exchange(q, tc.addr, false); err == nil {
					break
				}
				time.Sleep(50 * time.Millisecond)
			}
			if err != nil {
				t.Fatalf("exchange with %s: %v", tc.addr, err)
			}
			checkBadVers(t, tc.name, q, m)
		})
	}
}
