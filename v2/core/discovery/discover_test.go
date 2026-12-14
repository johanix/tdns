/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 *
 * Pins the flow that decides the server type from the RA bit of its answer
 * and asks the question that suits it, and the report of what it found.
 */

package discovery

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

// fakeServer answers SVCB queries the way a test needs: with the RA bit set
// or clear, an rcode per name, and records per name. It counts the questions
// it was asked.
type fakeServer struct {
	ra        bool
	silent    bool
	truncated bool // sets TC over UDP
	tcp       bool // serves TCP as well, on the same port
	tcpTC     bool // sets TC over TCP as well
	udpCut    bool // over UDP sets TC and cuts the answer in its last record
	tcpCut    bool // the same over TCP
	udpEcho   bool // over UDP sends the query back, QR clear
	tcpEcho   bool // the same over TCP
	udpOtherQ bool // over UDP answers with another name in the question
	rcodes    map[string]int
	answers   map[string][]string
	extra     map[string][]string
	raw       map[string][]dns.RR // records built in code

	mu    sync.Mutex
	asked []string
}

func (f *fakeServer) count(qname string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, q := range f.asked {
		if q == qname {
			n++
		}
	}
	return n
}

func (f *fakeServer) total() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.asked)
}

// start serves f over UDP on addr, and returns its address.
func (f *fakeServer) start(t *testing.T, addr string) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		t.Skipf("cannot listen on %s: %v", addr, err)
	}
	h := dns.HandlerFunc(
		func(w dns.ResponseWriter, m *dns.Msg) {
			q := strings.ToLower(m.Question[0].Name)
			f.mu.Lock()
			f.asked = append(f.asked, q)
			f.mu.Unlock()
			if f.silent {
				return
			}
			_, overTCP := w.RemoteAddr().(*net.TCPAddr)
			if f.udpEcho && !overTCP || f.tcpEcho && overTCP {
				w.WriteMsg(m)
				return
			}
			r := new(dns.Msg).SetReply(m)
			r.RecursionAvailable = f.ra
			if f.udpOtherQ && !overTCP {
				r.Question[0].Name = "other.example.test."
			}
			r.Truncated = f.truncated && !overTCP || f.tcpTC && overTCP
			if rc, ok := f.rcodes[q]; ok {
				r.Rcode = rc
			}
			for _, l := range f.answers[q] {
				rr, err := dns.NewRR(l)
				if err != nil {
					t.Errorf("%s: %v", l, err)
					continue
				}
				r.Answer = append(r.Answer, rr)
			}
			r.Answer = append(r.Answer, f.raw[q]...)
			for _, l := range f.extra[q] {
				rr, err := dns.NewRR(l)
				if err != nil {
					t.Errorf("%s: %v", l, err)
					continue
				}
				r.Extra = append(r.Extra, rr)
			}
			if f.udpCut && !overTCP || f.tcpCut && overTCP {
				r.Truncated = true
				buf, err := r.Pack()
				if err != nil {
					t.Error(err)
					return
				}
				w.Write(buf[:len(buf)-5])
				return
			}
			w.WriteMsg(r)
		})
	serve(t, &dns.Server{PacketConn: pc, Handler: h}, pc, addr)
	if f.tcp {
		ln, err := net.Listen("tcp", pc.LocalAddr().String())
		if err != nil {
			t.Skipf("cannot listen on tcp %s: %v", pc.LocalAddr(), err)
		}
		serve(t, &dns.Server{Listener: ln, Handler: h}, ln, addr)
	}
	return pc.LocalAddr().String()
}

// serve starts srv and waits for it to start, so that cleanup never shuts
// down a server that has not started yet, which would leave it running. On
// a startup error it closes conn and fails.
func serve(t *testing.T, srv *dns.Server, conn io.Closer, addr string) {
	t.Helper()
	started := make(chan struct{})
	srv.NotifyStartedFunc = func() { close(started) }
	failed := make(chan error, 1)
	go func() { failed <- srv.ActivateAndServe() }()
	select {
	case <-started:
	case err := <-failed:
		conn.Close()
		t.Fatalf("fake server on %s: %v", addr, err)
	}
	t.Cleanup(func() { srv.Shutdown() })
}

func portOf(t *testing.T, addr string) int {
	_, p, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	var n int
	fmt.Sscan(p, &n)
	return n
}

// target starts f as the target at 127.0.0.1 and returns a config that asks
// it there. The system resolver, the PTR lookup and the address lookup of a
// named target are out of reach, so that no test asks a real server; a test
// that needs an address looked up sets LookupIP.
func (f *fakeServer) target(t *testing.T) Config {
	return Config{
		Port:           portOf(t, f.start(t, "127.0.0.1:0")),
		Timeout:        300 * time.Millisecond,
		SystemResolver: func() string { return "" },
		LookupPTR:      func(context.Context, net.IP) string { return "" },
		LookupIP: func(context.Context, string) ([]net.IP, error) {
			return nil, nil
		},
		StrictFlag: "--ddr-strict",
		NoNameHint: "give --server-name",
	}
}

// report runs Print and returns its lines, checking they fit.
func report(t *testing.T, d *Result) []string {
	t.Helper()
	var b strings.Builder
	d.Print(&b)
	lines := strings.Split(strings.TrimSuffix(b.String(), "\n"), "\n")
	for _, l := range lines {
		if len(l) > 72 {
			t.Errorf("line over 72 columns: %q", l)
		}
	}
	return lines
}

func epsString(d *Result) string {
	var s []string
	for _, e := range d.Endpoints {
		s = append(s, fmt.Sprintf("%s@%s:%d", e.Transport, e.IP, e.Port))
	}
	return strings.Join(s, " ")
}

func mustDiscover(t *testing.T, target string, cfg Config) *Result {
	t.Helper()
	d, err := Discover(context.Background(), target, cfg)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// RA set, asked as a resolver: the right question, a resolver-style answer,
// judged by address. A loopback resolver designating itself is
// opportunistic, even when the handshake fails. doh over h3 alone is
// reported and not used: discovery has no HTTP/3 client.
func TestDiscoverResolverByAddress(t *testing.T) {
	f := &fakeServer{ra: true, answers: map[string][]string{
		"_dns.resolver.arpa.": {"_dns.resolver.arpa. 60 IN SVCB 1 " +
			"dns.example.test. alpn=dot,h3 port=4 ipv4hint=127.0.0.1,192.0.2.1 " +
			"dohpath=/q{?dns}"},
	}}
	cfg := f.target(t)
	d := mustDiscover(t, "127.0.0.1", cfg)
	if d.Type != Resolver || d.JudgedBy != ByAddress || len(d.Endpoints) != 1 {
		t.Fatalf("discovery %+v", d)
	}
	e := d.Endpoints[0]
	if e.Transport != KindDoT || e.Port != 4 || e.IP.String() != "127.0.0.1" ||
		e.SNI != "dns.example.test" || e.Verdict != Opportunistic ||
		e.HTTPHost != "127.0.0.1" {
		t.Errorf("endpoint %+v", e)
	}
	if strings.Join(d.Ignored, ",") != "doh over h3 only" {
		t.Errorf("ignored %v, want doh over h3 only", d.Ignored)
	}
	if f.total() != 1 {
		t.Errorf("%d questions, want 1", f.total())
	}
	lines := report(t, d)
	if lines[0] != "discover 127.0.0.1: resolver (RA set): ok: 1 endpoint" ||
		lines[1] != "  asked _dns.resolver.arpa. SVCB: resolver-style signal" {
		t.Errorf("report:\n%s", strings.Join(lines, "\n"))
	}
}

// A resolver-style answer to _dns.resolver.arpa proves a resolver, whatever
// RA says: Quad9 answers it with RA clear. RA still decides every other
// answer.
func TestDiscoverResolverArpaProvesResolver(t *testing.T) {
	f := &fakeServer{ra: false, answers: map[string][]string{
		"_dns.resolver.arpa.": {"_dns.resolver.arpa. 60 IN SVCB 1 . " +
			"alpn=dot port=4"},
	}}
	cfg := f.target(t)
	d := mustDiscover(t, "127.0.0.1", cfg)
	if d.Type != Resolver || d.JudgedBy != ByAddress ||
		epsString(d) != "dot@127.0.0.1:4" || f.total() != 1 {
		t.Fatalf("discovery %+v after %d questions", d, f.total())
	}
	lines := report(t, d)
	if lines[0] != "discover 127.0.0.1: resolver (answers resolver.arpa): "+
		"ok: 1 endpoint" ||
		lines[1] != "  asked _dns.resolver.arpa. SVCB: resolver-style signal" {
		t.Errorf("report:\n%s", strings.Join(lines, "\n"))
	}

	// A negative answer to it, with RA clear, is still an auth server.
	g := &fakeServer{rcodes: map[string]int{"_dns.resolver.arpa.": dns.RcodeNameError}}
	if d = mustDiscover(t, "127.0.0.1", g.target(t)); d.Type != Auth {
		t.Errorf("NXDOMAIN with RA clear: %s", d.Type)
	}

	// From the system resolver it proves nothing about the target, which
	// stays an auth server; its alpn signal is read as oots (R4).
	o := "_dns.ns1.example.test."
	h := &fakeServer{rcodes: map[string]int{o: dns.RcodeRefused}}
	cfg = h.target(t)
	cfg.ServerName = "ns1.example.test"
	res := &fakeServer{ra: true, answers: map[string][]string{
		o: {o + " 60 IN SVCB 1 . alpn=dot"}}}
	resAddr := res.start(t, "127.0.0.1:0")
	cfg.SystemResolver = func() string { return resAddr }
	if d = mustDiscover(t, "127.0.0.1", cfg); d.Type != Auth ||
		epsString(d) != "dot@127.0.0.1:853" || d.JudgedBy != "" {
		t.Errorf("system resolver's answer: %+v", d)
	}
}

// RA set, asked by name: the wrong question, but the resolver recursed and
// gave the public record (RFC 9462 section 5). It is used, judged by name,
// and resolver.arpa is never asked. Strict refuses an unverified endpoint.
func TestDiscoverResolverByName(t *testing.T) {
	f := &fakeServer{ra: true, answers: map[string][]string{
		"_dns.dns.example.test.": {"_dns.dns.example.test. 60 IN SVCB 1 " +
			"dns.example.test. alpn=dot port=4 ipv4hint=127.0.0.1"},
	}}
	cfg := f.target(t)
	cfg.ServerName = "dns.example.test"
	cfg.Strict = true
	d := mustDiscover(t, "127.0.0.1", cfg)
	if d.JudgedBy != ByName || len(d.Endpoints) != 1 ||
		d.Endpoints[0].Verdict != Unverified {
		t.Fatalf("discovery %+v", d)
	}
	if f.count("_dns.resolver.arpa.") != 0 {
		t.Errorf("resolver.arpa asked although the answer matched")
	}
	if len(d.Usable()) != 0 {
		t.Errorf("strict kept %v", d.Usable())
	}
	lines := report(t, d)
	if lines[0] != "discover 127.0.0.1: resolver (RA set):" ||
		lines[1] != "  1 of 1 endpoint refused (--ddr-strict)" ||
		lines[3] != "  dot 127.0.0.1:4 100% unverified dns.example.test" {
		t.Errorf("report:\n%s", strings.Join(lines, "\n"))
	}
}

// RA set, the wrong question answered NXDOMAIN: resolver.arpa is asked once,
// and its answer used, judged by address.
func TestDiscoverResolverWrongThenRight(t *testing.T) {
	f := &fakeServer{ra: true,
		rcodes: map[string]int{"_dns.dns.example.test.": dns.RcodeNameError},
		answers: map[string][]string{
			"_dns.resolver.arpa.": {"_dns.resolver.arpa. 60 IN SVCB 1 . " +
				"alpn=dot port=4"},
		}}
	cfg := f.target(t)
	cfg.ServerName = "dns.example.test"
	d := mustDiscover(t, "127.0.0.1", cfg)
	if d.JudgedBy != ByAddress || epsString(d) != "dot@127.0.0.1:4" {
		t.Fatalf("discovery %+v", d)
	}
	want := []string{
		"asked _dns.dns.example.test. SVCB: NXDOMAIN",
		"asked _dns.resolver.arpa. SVCB: resolver-style signal",
	}
	if strings.Join(d.Asked, "|") != strings.Join(want, "|") {
		t.Errorf("asked %q", d.Asked)
	}
}

// RA set, the right question answered NXDOMAIN: no signal. The target stays
// with udp on the discovery port, with a warning.
func TestDiscoverResolverNoSignal(t *testing.T) {
	f := &fakeServer{ra: true,
		rcodes: map[string]int{"_dns.resolver.arpa.": dns.RcodeNameError}}
	cfg := f.target(t)
	d := mustDiscover(t, "127.0.0.1", cfg)
	if epsString(d) != fmt.Sprintf("udp@127.0.0.1:%d", cfg.Port) {
		t.Errorf("endpoints %s", epsString(d))
	}
	lines := report(t, d)
	want := []string{
		"discover 127.0.0.1: resolver (RA set): no transport signal",
		"  asked _dns.resolver.arpa. SVCB: NXDOMAIN",
		fmt.Sprintf("  udp 127.0.0.1:%d 100%%", cfg.Port),
		"resolver 127.0.0.1: no transport signal, staying with udp",
	}
	if strings.Join(lines, "\n") != strings.Join(want, "\n") {
		t.Errorf("report:\n%s\nwant:\n%s", strings.Join(lines, "\n"),
			strings.Join(want, "\n"))
	}
}

// RA set, asked by name, an auth-style answer: it contradicts the type, so
// the right question is asked once.
func TestDiscoverContradictingStyle(t *testing.T) {
	f := &fakeServer{ra: true, answers: map[string][]string{
		"_dns.dns.example.test.": {`_dns.dns.example.test. 60 IN SVCB 1 . oots="dot:50"`},
		"_dns.resolver.arpa.":    {"_dns.resolver.arpa. 60 IN SVCB 1 . alpn=dot port=4"},
	}}
	cfg := f.target(t)
	cfg.ServerName = "dns.example.test"
	d := mustDiscover(t, "127.0.0.1", cfg)
	if d.JudgedBy != ByAddress || epsString(d) != "dot@127.0.0.1:4" {
		t.Fatalf("discovery %+v", d)
	}
	if !strings.HasSuffix(d.Asked[0], "auth-style signal, contradicts the type") {
		t.Errorf("asked %q", d.Asked)
	}

	// The right question contradicting too: no more rounds.
	g := &fakeServer{ra: true, answers: map[string][]string{
		"_dns.resolver.arpa.": {`_dns.resolver.arpa. 60 IN SVCB 1 . oots="dot:50"`},
	}}
	d = mustDiscover(t, "127.0.0.1", g.target(t))
	if d.Type != Resolver || d.Outcome != "no transport signal" || g.total() != 1 {
		t.Errorf("discovery %+v after %d questions", d, g.total())
	}
}

// An auth server whose RRset has no oots has its alpn records read as RFC
// 9461 has them, each transport at weight 100 as if oots named it, with the
// usual absence defaults (R4): dot:100,doq:100 leaves udp nothing. h2 with a
// dohpath is doh. Its endpoints are not judged.
func TestDiscoverAuthALPNSignal(t *testing.T) {
	o := "_dns.ns1.example.test."
	g := &fakeServer{answers: map[string][]string{
		o: {o + " 60 IN SVCB 1 . alpn=dot,doq",
			o + " 60 IN SVCB 2 . alpn=h2,h3 dohpath=/q{?dns}"},
	}}
	cfg := g.target(t)
	cfg.ServerName = "ns1.example.test"
	d := mustDiscover(t, "127.0.0.1", cfg)
	lines := report(t, d)
	want := []string{
		"discover 127.0.0.1: auth server (RA clear): ok: 3 endpoints",
		"  asked _dns.ns1.example.test. SVCB: alpn signal",
		"  dot 127.0.0.1:853 33% weight 100 ns1.example.test",
		"  doq 127.0.0.1:853 33% weight 100 ns1.example.test",
		"  doh 127.0.0.1:443 33% weight 100 ns1.example.test /q{?dns} h2,h3",
	}
	if strings.Join(lines, "\n") != strings.Join(want, "\n") || g.total() != 1 ||
		d.JudgedBy != "" {
		t.Errorf("report:\n%s\nwant:\n%s", strings.Join(lines, "\n"),
			strings.Join(want, "\n"))
	}
}

// RA clear, asked by name: the right question, an oots signal. The shares
// are tdns-imr's: dot and doq 30% each, udp the 40% left, at the server's own
// address on the discovery port. tcp is never drawn.
func TestDiscoverAuthSignal(t *testing.T) {
	o := "_dns.ns1.example.test."
	f := &fakeServer{answers: map[string][]string{
		o: {o + ` 60 IN SVCB 1 . oots="tcp:30,dot:30,doq:30"`},
	}}
	cfg := f.target(t)
	cfg.ServerName = "ns1.example.test"
	d := mustDiscover(t, "127.0.0.1", cfg)
	lines := report(t, d)
	want := []string{
		"discover 127.0.0.1: auth server (RA clear): ok: 3 endpoints",
		"  asked _dns.ns1.example.test. SVCB: auth-style signal",
		fmt.Sprintf("  udp 127.0.0.1:%d 40%%", cfg.Port),
		"  dot 127.0.0.1:853 30% weight 30 ns1.example.test",
		"  doq 127.0.0.1:853 30% weight 30 ns1.example.test",
		"  ignored: tcp:30 (optional only)",
	}
	if strings.Join(lines, "\n") != strings.Join(want, "\n") {
		t.Errorf("report:\n%s\nwant:\n%s", strings.Join(lines, "\n"),
			strings.Join(want, "\n"))
	}
	if ct, err := d.Endpoints[1].CoreTransport(); err != nil || ct != core.TransportDoT {
		t.Errorf("dot endpoint: core transport %v, %v", ct, err)
	}
}

// An auth server answering NOTAUTH or REFUSED may not serve the zone its
// _dns name is in: the system resolver is asked. NXDOMAIN means there is no
// signal, and nobody else is asked.
func TestDiscoverAuthFallsBackToSystemResolver(t *testing.T) {
	o := "_dns.ns1.example.test."
	for _, c := range []struct {
		rcode   int
		signal  bool // the system resolver has one
		asked   int  // questions the system resolver got
		outcome string
	}{
		{dns.RcodeNotAuth, true, 1, ""},
		{dns.RcodeRefused, true, 1, ""},
		{dns.RcodeRefused, false, 1, "no transport signal"},
		{dns.RcodeNameError, true, 0, "no transport signal"},
		{dns.RcodeServerFailure, true, 0, "no transport signal"},
	} {
		f := &fakeServer{rcodes: map[string]int{o: c.rcode}}
		cfg := f.target(t)
		res := &fakeServer{ra: true, rcodes: map[string]int{o: dns.RcodeNameError}}
		if c.signal {
			res.rcodes = nil
			res.answers = map[string][]string{o: {o + ` 60 IN SVCB 1 . oots="dot:50"`}}
		}
		resAddr := res.start(t, "127.0.0.1:0")
		cfg.SystemResolver = func() string { return resAddr }
		cfg.ServerName = "ns1.example.test"
		d := mustDiscover(t, "127.0.0.1", cfg)
		name := dns.RcodeToString[c.rcode]
		if res.total() != c.asked || d.Outcome != c.outcome {
			t.Errorf("%s: system resolver asked %d times, outcome %q",
				name, res.total(), d.Outcome)
		}
		if c.outcome == "" && !strings.Contains(epsString(d), "dot@127.0.0.1:853") {
			t.Errorf("%s: endpoints %s", name, epsString(d))
		}
		if c.asked > 0 && !strings.HasPrefix(d.Asked[1],
			"asked "+o+" SVCB (system resolver): ") {
			t.Errorf("%s: asked %q", name, d.Asked)
		}
	}
}

// An auth server given as an address: the first question, the resolver's, is
// the wrong one. It is asked _dns.authoritative.arpa next; with no signal
// there, its PTR names it, and _dns.<name> is asked. With no PTR it stays
// with udp, and says to give a name.
func TestDiscoverAuthByAddress(t *testing.T) {
	o := "_dns.ns1.example.test."
	f := &fakeServer{
		rcodes:  map[string]int{"_dns.resolver.arpa.": dns.RcodeRefused},
		answers: map[string][]string{o: {o + ` 60 IN SVCB 1 . oots="doq:50"`}},
	}
	cfg := f.target(t)
	cfg.LookupPTR = func(_ context.Context, ip net.IP) string {
		if ip.String() == "127.0.0.1" {
			return "ns1.example.test."
		}
		return ""
	}
	d := mustDiscover(t, "127.0.0.1", cfg)
	if d.Type != Auth || d.Name != "ns1.example.test" ||
		!strings.Contains(epsString(d), "doq@127.0.0.1:853") {
		t.Fatalf("discovery %+v", d)
	}
	want := []string{
		"asked _dns.resolver.arpa. SVCB: REFUSED",
		"asked _dns.authoritative.arpa. SVCB: no SVCB",
		"asked PTR of 127.0.0.1 (system resolver): ns1.example.test",
		"asked _dns.ns1.example.test. SVCB: auth-style signal",
	}
	if strings.Join(d.Asked, "|") != strings.Join(want, "|") {
		t.Errorf("asked %q", d.Asked)
	}
	if d.Endpoints[1].SNI != "ns1.example.test" {
		t.Errorf("TLS name %q, want the PTR name", d.Endpoints[1].SNI)
	}

	cfg.LookupPTR = func(context.Context, net.IP) string { return "" }
	d = mustDiscover(t, "127.0.0.1", cfg)
	lines := report(t, d)
	want = []string{
		"discover 127.0.0.1: auth server (RA clear):",
		"  no name (no PTR); give --server-name",
		"  asked _dns.resolver.arpa. SVCB: REFUSED",
		"  asked _dns.authoritative.arpa. SVCB: no SVCB",
		"  asked PTR of 127.0.0.1 (system resolver): none",
		fmt.Sprintf("  udp 127.0.0.1:%d 100%%", cfg.Port),
		"auth server 127.0.0.1: no name (no PTR); give --server-name;",
		"  staying with udp",
	}
	if strings.Join(lines, "\n") != strings.Join(want, "\n") {
		t.Errorf("report:\n%s\nwant:\n%s", strings.Join(lines, "\n"),
			strings.Join(want, "\n"))
	}

	// Without a hint, the outcome is what was missing, no more.
	cfg.NoNameHint = ""
	if d = mustDiscover(t, "127.0.0.1", cfg); d.Outcome != "no name (no PTR)" {
		t.Errorf("outcome %q without a hint", d.Outcome)
	}
}

// No response at all, over UDP or TCP: the target misbehaves, and stays with
// udp.
func TestDiscoverNoAnswer(t *testing.T) {
	f := &fakeServer{silent: true}
	cfg := f.target(t)
	d := mustDiscover(t, "127.0.0.1", cfg)
	lines := report(t, d)
	want := []string{
		"discover 127.0.0.1: no answer to discovery",
		"  asked _dns.resolver.arpa. SVCB: no answer",
		fmt.Sprintf("  udp 127.0.0.1:%d 100%%", cfg.Port),
		"127.0.0.1: no answer to discovery, staying with udp",
	}
	if strings.Join(lines, "\n") != strings.Join(want, "\n") {
		t.Errorf("report:\n%s", strings.Join(lines, "\n"))
	}
}

// A malformed oots value fails the whole message on the fork, but the header
// still says what the server is.
func TestDiscoverMalformedAnswer(t *testing.T) {
	o := "_dns.ns1.example.test."
	f := &fakeServer{raw: map[string][]dns.RR{o: {&dns.SVCB{
		Hdr:      dns.RR_Header{Name: o, Rrtype: dns.TypeSVCB, Class: dns.ClassINET, Ttl: 60},
		Priority: 1, Target: ".",
		Value: []dns.SVCBKeyValue{&dns.SVCBLocal{KeyCode: dns.SVCB_OOTS,
			Data: []byte{0, 50}}}, // a zero-length token
	}}}}
	cfg := f.target(t)
	cfg.ServerName = "ns1.example.test"
	d := mustDiscover(t, "127.0.0.1", cfg)
	if d.Type != Auth || d.Outcome != "no transport signal" ||
		!strings.Contains(d.Asked[0], "malformed answer") {
		t.Errorf("discovery %+v", d)
	}
}

// A signal with no encrypted transport above weight 1 is udp alone: not a
// failure, and no warning.
func TestDiscoverAuthUDPOnly(t *testing.T) {
	for _, sig := range []string{"dot:1", "udp:0", "udp:50,doq:0"} {
		o := "_dns.ns1.example.test."
		f := &fakeServer{answers: map[string][]string{
			o: {o + ` 60 IN SVCB 1 . oots="` + sig + `"`}}}
		cfg := f.target(t)
		cfg.ServerName = "ns1.example.test"
		d := mustDiscover(t, "127.0.0.1", cfg)
		lines := report(t, d)
		if lines[0] != "discover 127.0.0.1: auth server (RA clear): signal: udp only" ||
			epsString(d) != fmt.Sprintf("udp@127.0.0.1:%d", cfg.Port) ||
			d.Warning() != "" {
			t.Errorf("%s:\n%s", sig, strings.Join(lines, "\n"))
		}
	}
}

// Encrypted transports offered, none usable from here (an IPv6-only target
// with -4): the target stays with udp, and says so.
func TestDiscoverAuthNoUsableTransport(t *testing.T) {
	o := "_dns.ns1.example.test."
	f := &fakeServer{answers: map[string][]string{
		o: {o + ` 60 IN SVCB 1 dot.example.test. oots="dot:50"`}},
		extra: map[string][]string{
			o: {"dot.example.test. 60 IN AAAA 2001:db8::53"}}}
	cfg := f.target(t)
	cfg.ServerName = "ns1.example.test"
	cfg.Family = core.FamilyIPv4
	d := mustDiscover(t, "127.0.0.1", cfg)
	if d.Outcome != "no usable transport in signal" ||
		!strings.Contains(strings.Join(d.Ignored, ","),
			"dot: no address for dot.example.test") {
		t.Errorf("discovery %+v", d)
	}
	if w := d.Warning(); w != "auth server 127.0.0.1: no usable transport "+
		"in signal, staying with udp" {
		t.Errorf("warning %q", w)
	}
}

// _dns.<name> for a named auth server, AliasMode followed once, and a "."
// target there that names the alias target's host (RFC 9460 section 2.5.2,
// as tdns-imr reads it): its address from the hints, its record port, and
// the TLS name that host. udp, which the signal does not name, stays at the
// server.
func TestDiscoverServerNameWithAlias(t *testing.T) {
	f := &fakeServer{answers: map[string][]string{
		"_dns.ns.example.test.": {
			"_dns.ns.example.test. 60 IN SVCB 0 alias.example.test."},
		"alias.example.test.": {
			`alias.example.test. 60 IN SVCB 1 . oots="doq:40" port=8853 ` +
				"ipv4hint=127.0.0.1"},
	}}
	cfg := f.target(t)
	cfg.ServerName = "ns.example.test"
	d := mustDiscover(t, "127.0.0.1", cfg)
	if d.Type != Auth || epsString(d) !=
		fmt.Sprintf("udp@127.0.0.1:%d doq@127.0.0.1:8853", cfg.Port) {
		t.Fatalf("discovery %+v", d)
	}
	if d.Endpoints[1].SNI != "alias.example.test" || d.Endpoints[1].Verdict != "" {
		t.Errorf("endpoint %+v", d.Endpoints[1])
	}
	if d.Asked[0] != "asked _dns.ns.example.test. SVCB: alias to alias.example.test" ||
		d.Asked[1] != "asked alias.example.test. SVCB (alias): auth-style signal" {
		t.Errorf("asked %q", d.Asked)
	}
}

// The testbed's vanity alias: _dns.<vanity> aliases to the provider's _dns
// owner, whose "." record names the provider's host, _dns. stripped. Its
// address is looked up, its port goes with it, and do53 is dropped from it
// as from any record with a target. An alias to the server's own name
// leaves "." the server itself, port and do53 and all.
func TestAliasDotNamesTheProviderHost(t *testing.T) {
	v, p := "_dns.ns2.vanity.test.", "_dns.ns2.provider.test."
	f := &fakeServer{answers: map[string][]string{
		v: {v + " 60 IN SVCB 0 " + p},
		p: {p + ` 60 IN SVCB 1 . oots="dot:30,do53:70" port=8853`},
	}}
	cfg := f.target(t)
	cfg.ServerName = "ns2.vanity.test"
	cfg.LookupIP = func(_ context.Context, name string) ([]net.IP, error) {
		if name == "ns2.provider.test." {
			return []net.IP{net.ParseIP("192.0.2.7")}, nil
		}
		return nil, nil
	}
	d := mustDiscover(t, "127.0.0.1", cfg)
	if d.Type != Auth || epsString(d) !=
		fmt.Sprintf("udp@127.0.0.1:%d dot@192.0.2.7:8853", cfg.Port) {
		t.Fatalf("discovery %s %+v", epsString(d), d)
	}
	if d.Endpoints[1].SNI != "ns2.provider.test" ||
		!slices.Contains(d.Ignored, "do53 with a target or port") {
		t.Errorf("endpoint %+v, ignored %q", d.Endpoints[1], d.Ignored)
	}

	// An alias to the server's own name: "." is the server, the port its.
	o := "_dns.ns.example.test."
	f = &fakeServer{answers: map[string][]string{
		o:                  {o + " 60 IN SVCB 0 ns.example.test."},
		"ns.example.test.": {`ns.example.test. 60 IN SVCB 1 . oots="dot:30,do53:70"`},
	}}
	cfg = f.target(t)
	cfg.ServerName = "ns.example.test"
	d = mustDiscover(t, "127.0.0.1", cfg)
	if d.Type != Auth || epsString(d) !=
		fmt.Sprintf("udp@127.0.0.1:%d dot@127.0.0.1:853", cfg.Port) ||
		d.Endpoints[1].SNI != "ns.example.test" {
		t.Errorf("alias to its own name: %s %+v", epsString(d), d)
	}
}

// A resolver.arpa endpoint's DoH host is the resolver's own address (RFC
// 9462 section 6.3), here an IPv6 one, and its path the dohpath template.
func TestDiscoveredDoHHostIsTheResolverAddress(t *testing.T) {
	f := &fakeServer{ra: true, answers: map[string][]string{
		"_dns.resolver.arpa.": {
			"_dns.resolver.arpa. 60 IN SVCB 1 . alpn=h2 port=4 " +
				"dohpath=/dns-query{?dns}",
			"_dns.resolver.arpa. 60 IN SVCB 2 . alpn=h2 " +
				"dohpath=/dns-query{?dns}"},
	}}
	cfg := Config{Port: portOf(t, f.start(t, "[::1]:0")),
		Timeout: 300 * time.Millisecond, DialTimeout: 300 * time.Millisecond,
		SystemResolver: func() string { return "" }}
	d := mustDiscover(t, "::1", cfg)
	if len(d.Endpoints) != 2 {
		t.Fatalf("endpoints %+v", d.Endpoints)
	}
	for i, port := range []int{4, 443} {
		e := d.Endpoints[i]
		if e.HTTPHost != "::1" || e.Port != port || e.SNI != "" ||
			e.DoHPath != "/dns-query{?dns}" || e.Addr() != fmt.Sprintf("[::1]:%d", port) {
			t.Errorf("endpoint %d: %+v", i, e)
		}
	}
}

// A named SVCB target with no address, of the family asked for, is not used.
// It used to fall back to the address discovery asked, which DNS never gave
// for it; only "." stands for the target.
func TestNamedTargetWithoutAddressIsLeftOut(t *testing.T) {
	f := &fakeServer{ra: true, answers: map[string][]string{
		"_dns.resolver.arpa.": {
			"_dns.resolver.arpa. 60 IN SVCB 1 v6only.example.test. " +
				"alpn=dot ipv6hint=2001:db8::53",
			"_dns.resolver.arpa. 60 IN SVCB 2 . alpn=dot port=4"},
	}}
	cfg := f.target(t)
	cfg.Family = core.FamilyIPv4
	d := mustDiscover(t, "127.0.0.1", cfg)
	if epsString(d) != "dot@127.0.0.1:4" {
		t.Errorf("endpoints %s, want only dot at 127.0.0.1:4", epsString(d))
	}
	if !strings.Contains(strings.Join(d.Ignored, ","),
		"no address for v6only.example.test") {
		t.Errorf("ignored %v, want it to name v6only.example.test",
			d.Ignored)
	}
}

// Every query is prepared and paced, the TCP retry after no answer over UDP
// included.
func TestQueriesArePreparedAndPaced(t *testing.T) {
	f := &fakeServer{silent: true}
	cfg := f.target(t)
	var prepared, paced int
	cfg.Prepare = func(m *dns.Msg) { prepared++ }
	cfg.Pace = func() { paced++ }
	mustDiscover(t, "127.0.0.1", cfg)
	if prepared != 1 || paced != 2 {
		t.Errorf("prepared %d, paced %d; want 1 and 2 (udp, then tcp)",
			prepared, paced)
	}
}

// A head too long for one line breaks after the type, never inside the
// summary; a question line breaks after the question.
func TestReportBreaksAfterTheType(t *testing.T) {
	d := &Result{Target: "ns1.long-name.example.com", Type: Auth,
		Why: "RA clear", UDPOnly: true,
		Asked: []string{"asked _dns.ns1.long-name.example.com. SVCB: " +
			"alias to _dns.ns1.provider.example.com"},
		Endpoints: []Endpoint{{Transport: KindUDP, IP: net.ParseIP("192.0.2.1"),
			Port: 53, Weight: 100, Share: 1}}}
	lines := report(t, d)
	want := []string{
		"discover ns1.long-name.example.com: auth server (RA clear):",
		"  signal: udp only",
		"  asked _dns.ns1.long-name.example.com. SVCB:",
		"      alias to _dns.ns1.provider.example.com",
		"  udp 192.0.2.1:53 100% weight 100",
	}
	if strings.Join(lines, "\n") != strings.Join(want, "\n") {
		t.Errorf("report:\n%s\nwant:\n%s", strings.Join(lines, "\n"),
			strings.Join(want, "\n"))
	}
}

// A name too long for a line is broken between its labels, so that no line
// of the report is wider than 72 columns (report checks each).
func TestReportBreaksALongName(t *testing.T) {
	name := strings.Repeat("a", 63) + ".example.test"
	d := &Result{Target: name, Type: Auth, Why: "RA clear", UDPOnly: true,
		Asked: []string{"asked _dns." + name + ". SVCB: NXDOMAIN"},
		Endpoints: []Endpoint{{Transport: KindUDP, IP: net.ParseIP("192.0.2.1"),
			Port: 53, Weight: 100, Share: 1}}}
	lines := report(t, d)
	joined := ""
	for _, l := range lines {
		joined += strings.TrimLeft(l, " ")
	}
	if !strings.Contains(joined, "discover"+name+":") ||
		!strings.Contains(joined, "_dns."+name+". SVCB:") {
		t.Errorf("report:\n%s", strings.Join(lines, "\n"))
	}
}

// A truncated UDP answer whose TCP retry fails is not used: its header still
// gives the type, its records do not count (RFC 2181 section 9).
func TestTruncatedAnswerIsNotUsed(t *testing.T) {
	f := &fakeServer{ra: true, truncated: true, answers: map[string][]string{
		"_dns.resolver.arpa.": {"_dns.resolver.arpa. 60 IN SVCB 1 . " +
			"alpn=dot port=4"},
	}}
	d := mustDiscover(t, "127.0.0.1", f.target(t))
	if d.Type != Resolver || d.Outcome != "no transport signal" ||
		!strings.Contains(d.Asked[0], "truncated, and TCP failed") {
		t.Errorf("discovery %+v", d)
	}
}

// The family filter applies to each source of addresses before the next is
// tried: an AAAA in the additional section does not hide an ipv4hint from
// -4, and an ipv6hint does not stop the lookup.
func TestFamilyFilterBeforeSource(t *testing.T) {
	f := &fakeServer{ra: true, answers: map[string][]string{
		"_dns.resolver.arpa.": {
			"_dns.resolver.arpa. 60 IN SVCB 1 a.example.test. alpn=dot " +
				"port=4 ipv4hint=127.0.0.1",
			"_dns.resolver.arpa. 60 IN SVCB 2 b.example.test. alpn=dot " +
				"port=2 ipv6hint=::1"},
	}, extra: map[string][]string{
		"_dns.resolver.arpa.": {"a.example.test. 60 IN AAAA ::1"},
	}}
	cfg := f.target(t)
	cfg.Family = core.FamilyIPv4
	cfg.DialTimeout = 300 * time.Millisecond
	cfg.LookupIP = func(_ context.Context, name string) ([]net.IP, error) {
		if name == "b.example.test." {
			return []net.IP{net.ParseIP("::1"), net.ParseIP("127.0.0.2")}, nil
		}
		return nil, fmt.Errorf("no such name %s", name)
	}
	d := mustDiscover(t, "127.0.0.1", cfg)
	if epsString(d) != "dot@127.0.0.1:4 dot@127.0.0.2:2" {
		t.Errorf("endpoints %s, want dot at 127.0.0.1:4 and 127.0.0.2:2",
			epsString(d))
	}
}

// A resolver found by name is authenticated by that name, whatever the
// TargetName, and that name is its DoH host (RFC 9461 sections 3 and 5, RFC
// 9462 section 5); the TargetName only gives the addresses.
func TestResolverByNameUsesItsNameForTLSAndDoH(t *testing.T) {
	o := "_dns.dns.example.test."
	f := &fakeServer{ra: true, answers: map[string][]string{
		o: {o + " 60 IN SVCB 1 edge.example.test. alpn=h2 port=4 " +
			"dohpath=/q{?dns} ipv4hint=127.0.0.1"},
	}}
	cfg := f.target(t)
	cfg.ServerName = "dns.example.test"
	d := mustDiscover(t, "127.0.0.1", cfg)
	if d.JudgedBy != ByName || len(d.Endpoints) != 1 {
		t.Fatalf("discovery %+v", d)
	}
	if e := d.Endpoints[0]; e.SNI != "dns.example.test" ||
		e.HTTPHost != "dns.example.test" || e.Addr() != "127.0.0.1:4" {
		t.Errorf("endpoint %+v", e)
	}
}

// In a resolver's signal reached through an alias, a "." target is the name
// the record was read at (RFC 9460 section 2.5.2), and its addresses are
// looked up; the TLS name stays the resolver's. In an auth server's signal
// reached through an alias, "." names the alias target's host, which is
// also its TLS name (TestAliasDotNamesTheProviderHost,
// TestDiscoverServerNameWithAlias).
func TestResolverAliasDotTargetIsLookedUp(t *testing.T) {
	o := "_dns.dns.example.test."
	f := &fakeServer{ra: true, answers: map[string][]string{
		o:                   {o + " 60 IN SVCB 0 svc.example.test."},
		"svc.example.test.": {"svc.example.test. 60 IN SVCB 1 . alpn=dot port=3"},
	}}
	cfg := f.target(t)
	cfg.ServerName = "dns.example.test"
	cfg.DialTimeout = 300 * time.Millisecond
	cfg.LookupIP = func(_ context.Context, name string) ([]net.IP, error) {
		if name == "svc.example.test." {
			return []net.IP{net.ParseIP("127.0.0.3")}, nil
		}
		return nil, fmt.Errorf("no such name %s", name)
	}
	d := mustDiscover(t, "127.0.0.1", cfg)
	if epsString(d) != "dot@127.0.0.3:3" || d.Endpoints[0].SNI != "dns.example.test" {
		t.Errorf("discovery %s %+v", epsString(d), d.Endpoints)
	}
	// A record whose port is refused (bad port) is the resolver itself on the
	// default port, through the alias too: svc's addresses are not used.
	f.answers["svc.example.test."] = []string{"svc.example.test. 60 IN SVCB 1 . alpn=dot port=25"}
	d = mustDiscover(t, "127.0.0.1", cfg)
	if epsString(d) != "dot@127.0.0.1:853" || d.Endpoints[0].SNI != "dns.example.test" ||
		!slices.Contains(d.Ignored, "port 25 refused (bad port)") {
		t.Errorf("refused port through an alias: %s %+v, ignored %q", epsString(d), d.Endpoints, d.Ignored)
	}
}

// An oots record that names no token discovery acts on is no signal, as for
// tdns-imr: the target stays with udp, and the report says what was skipped.
func TestUnknownOnlyOOTSIsNoSignal(t *testing.T) {
	o := "_dns.ns1.example.test."
	f := &fakeServer{answers: map[string][]string{
		o: {o + ` 60 IN SVCB 1 . oots="future:50"`}}}
	cfg := f.target(t)
	cfg.ServerName = "ns1.example.test"
	d := mustDiscover(t, "127.0.0.1", cfg)
	if d.UDPOnly || d.Outcome != "no transport signal" ||
		d.Asked[0] != "asked "+o+" SVCB: no usable SVCB" ||
		strings.Join(d.Ignored, ",") != `oots token "future"` {
		t.Errorf("discovery %+v", d)
	}
}

// When the system resolver's answer is not used either, what it held that was
// not used is reported too.
func TestSystemResolverIgnoredIsReported(t *testing.T) {
	o := "_dns.ns1.example.test."
	f := &fakeServer{rcodes: map[string]int{o: dns.RcodeRefused}}
	cfg := f.target(t)
	res := &fakeServer{ra: true, answers: map[string][]string{
		o: {o + ` 60 IN SVCB 1 . oots="future:50"`}}}
	resAddr := res.start(t, "127.0.0.1:0")
	cfg.SystemResolver = func() string { return resAddr }
	cfg.ServerName = "ns1.example.test"
	d := mustDiscover(t, "127.0.0.1", cfg)
	if res.total() != 1 || d.Outcome != "no transport signal" ||
		strings.Join(d.Ignored, ",") != `oots token "future"` {
		t.Errorf("asked %d times, discovery %+v", res.total(), d)
	}
}

// A server that answers _dns.<name> with only a CNAME, its target out of its
// zone, has the end of the chain asked next, as an alias is: one step. The
// signal there is the server's, and the report names the CNAME.
func TestCNAMEOnlyAnswerIsFollowed(t *testing.T) {
	o, p := "_dns.ns.example.test.", "_dns.provider.example.test."
	f := &fakeServer{answers: map[string][]string{
		o: {o + " 60 IN CNAME " + p},
		p: {p + ` 60 IN SVCB 1 . oots="doq:40" port=8853 ipv4hint=127.0.0.1`},
	}}
	cfg := f.target(t)
	cfg.ServerName = "ns.example.test"
	d := mustDiscover(t, "127.0.0.1", cfg)
	if d.Type != Auth || epsString(d) !=
		fmt.Sprintf("udp@127.0.0.1:%d doq@127.0.0.1:8853", cfg.Port) {
		t.Fatalf("discovery %s %+v", epsString(d), d)
	}
	if d.Endpoints[1].SNI != "ns.example.test" {
		t.Errorf("endpoint %+v", d.Endpoints[1])
	}
	if len(d.Asked) != 2 ||
		d.Asked[0] != "asked "+o+" SVCB: CNAME to _dns.provider.example.test" ||
		d.Asked[1] != "asked "+p+" SVCB (CNAME): auth-style signal" {
		t.Errorf("asked %q", d.Asked)
	}

	// A second CNAME-only answer is not followed.
	q := "_dns.other.example.test."
	f = &fakeServer{answers: map[string][]string{
		o: {o + " 60 IN CNAME " + p},
		p: {p + " 60 IN CNAME " + q},
	}}
	cfg = f.target(t)
	cfg.ServerName = "ns.example.test"
	d = mustDiscover(t, "127.0.0.1", cfg)
	if epsString(d) != fmt.Sprintf("udp@127.0.0.1:%d", cfg.Port) ||
		d.Outcome != "no transport signal" || len(d.Asked) != 2 || f.count(q) != 0 ||
		d.Asked[1] != "asked "+p+" SVCB (CNAME): CNAME again, to "+
			"_dns.other.example.test; not followed" {
		t.Errorf("discovery %s %q %q", epsString(d), d.Outcome, d.Asked)
	}
}

// A TCP answer with TC set is not used either (RFC 2181 section 9): the dns
// client returns it without an error. A complete TCP answer replaces a
// truncated UDP one.
func TestTruncatedTCPAnswerIsNotUsed(t *testing.T) {
	q := "_dns.resolver.arpa."
	ans := map[string][]string{q: {q + " 60 IN SVCB 1 . alpn=dot port=4"}}
	f := &fakeServer{ra: true, truncated: true, tcp: true, tcpTC: true, answers: ans}
	d := mustDiscover(t, "127.0.0.1", f.target(t))
	if d.Type != Resolver || d.Outcome != "no transport signal" ||
		d.Asked[0] != "asked "+q+" SVCB: truncated over TCP" || f.count(q) != 2 {
		t.Errorf("discovery %+v", d)
	}

	f = &fakeServer{ra: true, truncated: true, tcp: true, answers: ans}
	d = mustDiscover(t, "127.0.0.1", f.target(t))
	if epsString(d) != "dot@127.0.0.1:4" || f.count(q) != 2 {
		t.Errorf("complete TCP answer: %s %+v", epsString(d), d)
	}
}

// A truncated UDP answer cut in the middle of a record, which does not
// unpack, is retried over TCP like one that does: its TC bit is read before
// the records fail. With no TCP answer it is truncated, not malformed.
func TestCutUDPAnswerIsRetriedOverTCP(t *testing.T) {
	q := "_dns.resolver.arpa."
	ans := map[string][]string{q: {q + " 60 IN SVCB 1 . alpn=dot port=4"}}
	f := &fakeServer{ra: true, udpCut: true, tcp: true, answers: ans}
	d := mustDiscover(t, "127.0.0.1", f.target(t))
	if epsString(d) != "dot@127.0.0.1:4" || f.count(q) != 2 {
		t.Errorf("complete TCP answer: %s %+v", epsString(d), d)
	}

	f = &fakeServer{ra: true, udpCut: true, answers: ans}
	d = mustDiscover(t, "127.0.0.1", f.target(t))
	if d.Type != Resolver || d.Outcome != "no transport signal" ||
		!strings.HasPrefix(d.Asked[0], "asked "+q+" SVCB: truncated, and TCP failed") {
		t.Errorf("no TCP answer: %+v", d)
	}

	// A TCP answer cut the same way, with TC set, is truncated too.
	// (Messages that do not answer the query: TestNonAnswerIsNoResponse.)
	f = &fakeServer{ra: true, udpCut: true, tcp: true, tcpCut: true, answers: ans}
	d = mustDiscover(t, "127.0.0.1", f.target(t))
	if d.Type != Resolver || d.Outcome != "no transport signal" ||
		d.Asked[0] != "asked "+q+" SVCB: truncated over TCP" || f.count(q) != 2 {
		t.Errorf("cut TCP answer: %+v", d)
	}
}

// A message that does not answer the query, the query echoed back or a
// reply to another question, is no response: over UDP it sends discovery to
// TCP, and neither its RA bit nor its records are read. Over both, it is no
// response at all.
func TestNonAnswerIsNoResponse(t *testing.T) {
	q := "_dns.resolver.arpa."
	ans := map[string][]string{q: {q + " 60 IN SVCB 1 . alpn=dot port=4"}}
	for _, f := range []*fakeServer{
		{ra: true, udpEcho: true, tcp: true, answers: ans},
		{ra: true, udpOtherQ: true, tcp: true, answers: ans},
	} {
		d := mustDiscover(t, "127.0.0.1", f.target(t))
		if d.Type != Resolver || epsString(d) != "dot@127.0.0.1:4" || f.count(q) != 2 {
			t.Errorf("echo %v, other question %v: %s %+v",
				f.udpEcho, f.udpOtherQ, epsString(d), d)
		}
	}
	f := &fakeServer{ra: true, udpEcho: true, tcp: true, tcpEcho: true, answers: ans}
	addr := f.start(t, "127.0.0.1:0")
	d := &run{res: &Result{}}
	r, err := d.query(context.Background(), addr, q, dns.TypeSVCB)
	if r != nil || !errors.Is(err, errNotAnswer) || f.count(q) != 2 {
		t.Errorf("echoed over both: %v, %v, asked %d times", r, err, f.count(q))
	}
}

// An auth server given as an address that answers _dns.authoritative.arpa
// with its own signal: that signal is used, and its PTR is not asked. "."
// stands for the server asked, with its address as the TLS name, and a
// TargetName under authoritative.arpa is never looked up. The doh record's
// alpn gives the HTTP versions, h3 included.
func TestDiscoverAuthByAddressArpa(t *testing.T) {
	a := "_dns.authoritative.arpa."
	f := &fakeServer{
		rcodes: map[string]int{"_dns.resolver.arpa.": dns.RcodeRefused},
		answers: map[string][]string{a: {
			a + ` 60 IN SVCB 1 . port=8853 oots="dot:20"`,
			a + ` 60 IN SVCB 1 . port=8853 oots="doq:40"`,
			a + ` 60 IN SVCB 1 . alpn="h2,h3" port=8443 dohpath="/dns-query{?dns}" oots="doh:40"`,
		}},
	}
	cfg := f.target(t)
	cfg.LookupPTR = func(context.Context, net.IP) string {
		t.Error("PTR asked although authoritative.arpa answered")
		return ""
	}
	cfg.LookupIP = func(_ context.Context, name string) ([]net.IP, error) {
		if net.ParseIP(name) == nil {
			t.Errorf("looked up %s", name)
		}
		return []net.IP{net.ParseIP(name)}, nil
	}
	d := mustDiscover(t, "127.0.0.1", cfg)
	if d.Type != Auth || d.Name != "" || d.Outcome != "" {
		t.Fatalf("discovery %+v", d)
	}
	want := []string{
		"asked _dns.resolver.arpa. SVCB: REFUSED",
		"asked _dns.authoritative.arpa. SVCB: auth-style signal",
	}
	if strings.Join(d.Asked, "|") != strings.Join(want, "|") {
		t.Errorf("asked %q", d.Asked)
	}
	got := epsString(d)
	for _, w := range []string{"dot@127.0.0.1:8853", "doq@127.0.0.1:8853", "doh@127.0.0.1:8443"} {
		if !strings.Contains(got, w) {
			t.Errorf("endpoints %s, want %s", got, w)
		}
	}
	for _, e := range d.Endpoints {
		if e.SNI != "127.0.0.1" {
			t.Errorf("%s: TLS name %q, want the address asked", e.Transport, e.SNI)
		}
		if e.Transport == KindDoH && (e.DoHPath != "/dns-query{?dns}" ||
			strings.Join(e.HTTP, ",") != "h2,h3" || e.HTTPHost != "127.0.0.1") {
			t.Errorf("doh: path %q, HTTP %v, host %q", e.DoHPath, e.HTTP, e.HTTPHost)
		}
	}
	if len(d.Records) != 3 {
		t.Errorf("records %q, want the 3 of the answer", d.Records)
	}
}

// An auth server asked by address keeps that address as its name, for TLS
// and as the DoH host, when its authoritative.arpa answer's hints send the
// queries to another address: the hint says where to dial, not what the
// certificate must cover.
func TestDiscoverAuthByAddressArpaHintIsNotTheName(t *testing.T) {
	a := "_dns.authoritative.arpa."
	f := &fakeServer{
		rcodes: map[string]int{"_dns.resolver.arpa.": dns.RcodeRefused},
		answers: map[string][]string{a: {
			a + ` 60 IN SVCB 1 . alpn="h2" port=8443 dohpath="/dns-query{?dns}" oots="doh:40" ipv4hint=192.0.2.99`,
		}},
	}
	cfg := f.target(t)
	cfg.LookupPTR = func(context.Context, net.IP) string { return "" }
	d := mustDiscover(t, "127.0.0.1", cfg)
	var doh *Endpoint
	for i := range d.Endpoints {
		if d.Endpoints[i].Transport == KindDoH {
			doh = &d.Endpoints[i]
		}
	}
	if doh == nil {
		t.Fatalf("no doh endpoint: %s", epsString(d))
	}
	if !doh.IP.Equal(net.ParseIP("192.0.2.99")) {
		t.Errorf("doh dials %s, want the hint 192.0.2.99", doh.IP)
	}
	if doh.SNI != "127.0.0.1" || doh.HTTPHost != "127.0.0.1" {
		t.Errorf("doh TLS name %q, host %q; want the address asked, 127.0.0.1", doh.SNI, doh.HTTPHost)
	}
}

// List asks the target only. An auth server by address with no signal at
// authoritative.arpa stays with udp, without its PTR asked. With a signal,
// the report says "listed", and prints the answer's records. A resolver's
// endpoints are listed, not judged: no handshake is made.
func TestDiscoverList(t *testing.T) {
	a := "_dns.authoritative.arpa."
	f := &fakeServer{rcodes: map[string]int{
		"_dns.resolver.arpa.": dns.RcodeRefused, a: dns.RcodeRefused}}
	cfg := f.target(t)
	cfg.List = true
	cfg.LookupPTR = func(context.Context, net.IP) string {
		t.Error("PTR asked in List mode")
		return "ns1.example.test."
	}
	cfg.SystemResolver = func() string {
		t.Error("system resolver asked in List mode")
		return ""
	}
	d := mustDiscover(t, "127.0.0.1", cfg)
	if d.Outcome != "no signal for _dns.authoritative.arpa." {
		t.Errorf("outcome %q", d.Outcome)
	}

	f.rcodes = map[string]int{"_dns.resolver.arpa.": dns.RcodeRefused}
	f.answers = map[string][]string{a: {a + ` 60 IN SVCB 1 . port=8853 oots="doq:40"`}}
	d = mustDiscover(t, "127.0.0.1", cfg)
	lines := report(t, d)
	want := []string{
		"discover 127.0.0.1: auth server (RA clear): listed: 2 endpoints",
		"  asked _dns.resolver.arpa. SVCB: REFUSED",
		"  asked _dns.authoritative.arpa. SVCB: auth-style signal",
		"  records:",
		`    _dns.authoritative.arpa. 60 IN SVCB 1 . port="8853" oots="doq:40"`,
	}
	if len(lines) < len(want) || strings.Join(lines[:len(want)], "\n") != strings.Join(want, "\n") {
		t.Errorf("report:\n%s\nwant first:\n%s", strings.Join(lines, "\n"), strings.Join(want, "\n"))
	}

	r := "_dns.resolver.arpa."
	f = &fakeServer{ra: true, answers: map[string][]string{r: {
		r + ` 300 IN SVCB 1 res.example.test. alpn="dot" ipv4hint=127.0.0.1`}}}
	cfg = f.target(t)
	cfg.List = true
	d = mustDiscover(t, "127.0.0.1", cfg)
	if d.Type != Resolver || d.JudgedBy != "" || len(d.Endpoints) != 1 ||
		d.Endpoints[0].Verdict != "" || d.Summary() != "listed: 1 endpoint, not judged" {
		t.Errorf("resolver in List mode: %+v, summary %q", d, d.Summary())
	}
}

// A list of a signal that leaves udp alone still says what it listed.
func TestDiscoverListUDPOnly(t *testing.T) {
	a := "_dns.authoritative.arpa."
	f := &fakeServer{
		rcodes:  map[string]int{"_dns.resolver.arpa.": dns.RcodeRefused},
		answers: map[string][]string{a: {a + ` 60 IN SVCB 1 . oots="udp:100"`}},
	}
	cfg := f.target(t)
	cfg.List = true
	d := mustDiscover(t, "127.0.0.1", cfg)
	if !d.UDPOnly || d.Summary() != "listed: 1 endpoint" {
		t.Errorf("udp only %v, summary %q, want \"listed: 1 endpoint\"",
			d.UDPOnly, d.Summary())
	}
	cfg.List = false
	if d = mustDiscover(t, "127.0.0.1", cfg); d.Summary() != "signal: udp only" {
		t.Errorf("summary %q outside List mode, want \"signal: udp only\"",
			d.Summary())
	}
}

// A list looks nothing up: an endpoint named by a target the answer gave no
// address for is not listed, and its record is.
func TestDiscoverListLooksNothingUp(t *testing.T) {
	r := "_dns.resolver.arpa."
	f := &fakeServer{ra: true, answers: map[string][]string{r: {
		r + ` 300 IN SVCB 1 res.example.test. alpn="dot"`,
		r + ` 300 IN SVCB 2 res.example.test. alpn="h2" ipv4hint=127.0.0.1 dohpath="/dns-query{?dns}"`}}}
	cfg := f.target(t)
	cfg.List = true
	cfg.LookupIP = func(_ context.Context, name string) ([]net.IP, error) {
		t.Errorf("looked up %s in List mode", name)
		return []net.IP{net.ParseIP("127.0.0.1")}, nil
	}
	d := mustDiscover(t, "127.0.0.1", cfg)
	if got := epsString(d); strings.Contains(got, "dot@") || !strings.Contains(got, "doh@127.0.0.1") {
		t.Errorf("endpoints %s, want doh only", got)
	}
	if strings.Join(d.Ignored, "|") != "dot: res.example.test not looked up" {
		t.Errorf("ignored %q", d.Ignored)
	}
	if len(d.Records) != 2 {
		t.Errorf("records %q, want the 2 of the answer", d.Records)
	}
}

// The report makes the blanks between a record's fields one space and keeps
// those inside a quoted value, and every escaped character.
func TestReportKeepsQuotedBlanks(t *testing.T) {
	d := &Result{Target: "127.0.0.1", Type: Auth, Why: "RA clear",
		cfg: Config{List: true},
		Records: []string{
			"t.example.\t60\tIN\tTXT\t\"a  b\" \"c\\\"  d\"",
			"a\\ b.example.\t60\tIN\tSVCB\t1 .  alpn=\"h2\"\t",
		}}
	lines := report(t, d)
	want := []string{
		`    t.example. 60 IN TXT "a  b" "c\"  d"`,
		`    a\ b.example. 60 IN SVCB 1 . alpn="h2"`,
	}
	got := strings.Join(lines, "\n")
	for _, w := range want {
		if !strings.Contains(got, w+"\n") && !strings.HasSuffix(got, w) {
			t.Errorf("report:\n%s\nwant the line %q", got, w)
		}
	}
}
