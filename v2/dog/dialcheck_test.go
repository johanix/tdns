/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package dog

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

var errRefused = errors.New("refused by the check")

// checked is a context whose DialCheck lets only the addresses in allow
// through; asked gives those it was asked about.
func checked(allow ...string) (ctx context.Context, asked func() []string) {
	var mu sync.Mutex
	var seen []string
	ctx = core.WithDialCheck(context.Background(), func(a netip.AddrPort) error {
		mu.Lock()
		defer mu.Unlock()
		seen = append(seen, a.String())
		if slices.Contains(allow, a.String()) {
			return nil
		}
		return errRefused
	})
	return ctx, func() []string {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(seen)
	}
}

// Whatever dog is asked to do, an address that is refused is not contacted.
func TestRefusedAddressIsNotContacted(t *testing.T) {
	for _, args := range [][]string{
		{"www.example"},
		{"www.example", "+tries=3"},
		{"www.example", "+tcp"},
		{"www.example", "+dot"},
		{"www.example", "+doh"},
		{"www.example", "+h3"},
		{"www.example", "+doq"},
		{"www.example", "+sigchase"},
		{"www.example", "+sigchase", "+doq"},
		{"www.example", "+discover"},
		{"+discover=list"},
		{"+showpin", "+dot"},
		{"+showpin", "+doh"},
		{"+showpin", "+h3"},
		{"+showpin", "+doq"},
		{"example", "AXFR"},
		{"example", "AXFR", "+dot"},
		{"example", "IXFR=1"},
	} {
		for _, family := range []string{"", "-4"} {
			for _, host := range []string{"127.0.0.1", "localhost", "::ffff:127.0.0.1"} {
				t.Run(strings.Join(args, " ")+family+"@"+host, func(t *testing.T) {
					addr, contacted := silent(t)
					_, port, _ := net.SplitHostPort(addr)
					ctx, asked := checked()
					ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
					defer cancel()
					rq := Request{Args: append([]string{"@" + host}, args...), Port: port, IPv4Only: family == "-4",
						Resolver: "127.0.0.1"}
					_, err := rq.Run(ctx, io.Discard, io.Discard)
					// A chase says it in its verdict, and a list in its report.
					if err == nil && !slices.Contains(args, "+sigchase") && !slices.Contains(args, "+discover=list") {
						t.Error("no error")
					}
					// localhost may be [::1] first.
					got := asked()
					if len(got) == 0 || got[0] != addr && (host != "localhost" || got[0] != "[::1]:"+port) {
						t.Errorf("the check was asked about %q, want %s", got, addr)
					}
					select {
					case <-contacted:
						t.Error("the address was contacted")
					case <-time.After(20 * time.Millisecond):
					}
				})
			}
		}
	}
}

// +tlsa asks the system's resolver, and that goes through the check too.
func TestTLSAResolverIsChecked(t *testing.T) {
	ctx, asked := checked()
	rq := Request{Args: []string{"@dot.example", "www.example", "+dot", "+tlsa"}, Resolver: "127.0.0.9"}
	if _, err := rq.Run(ctx, io.Discard, io.Discard); err == nil {
		t.Error("no error")
	}
	if got := asked(); !slices.Contains(got, "127.0.0.9:53") {
		t.Errorf("the check was asked about %q", got)
	}
}

// Discovery of a server that is allowed can lead to addresses that are not:
// each is checked before its certificate is looked at, whatever its transport.
func TestDiscoveredAddressesAreChecked(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	h := dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		r := new(dns.Msg).SetReply(q)
		r.RecursionAvailable = true
		for _, s := range []string{
			`1 one.example. alpn=dot ipv4hint=127.0.0.2`,
			`2 two.example. alpn=doq ipv4hint=127.0.0.3`,
			`3 three.example. alpn=h2,h3 dohpath="/q{?dns}" ipv4hint=127.0.0.4`,
		} {
			rr, err := dns.NewRR("_dns.resolver.arpa. 60 IN SVCB " + s)
			if err != nil {
				t.Error(err)
			}
			if q.Question[0].Qtype == dns.TypeSVCB {
				r.Answer = append(r.Answer, rr)
			}
		}
		_ = w.WriteMsg(r)
	})
	started := make(chan struct{})
	s := &dns.Server{PacketConn: pc, Handler: h, NotifyStartedFunc: func() { close(started) }}
	go func() { _ = s.ActivateAndServe() }()
	<-started
	t.Cleanup(func() { _ = s.Shutdown() })

	addr := pc.LocalAddr().String()
	_, port, _ := net.SplitHostPort(addr)
	ctx, asked := checked(addr)
	rq := Request{Args: []string{"@127.0.0.1", "+discover"}, Port: port, Resolver: "127.0.0.1"}
	res, err := rq.Run(ctx, io.Discard, io.Discard)
	if err != nil || len(res) != 1 {
		t.Fatalf("results %+v, error %v", res, err)
	}
	got := asked()
	for _, want := range []string{"127.0.0.2:853", "127.0.0.3:853", "127.0.0.4:443"} {
		if !slices.Contains(got, want) {
			t.Errorf("the check was asked about %q, want %s among them", got, want)
		}
	}
	for _, e := range res[0].Discovery.Endpoints {
		if e.Leaf != nil || !strings.Contains(e.Note, errRefused.Error()) {
			t.Errorf("endpoint %+v, want it refused", e)
		}
	}
}

// An address that is let through is used as without a check, also for the TCP
// retry, which is a connection of its own.
func TestAllowedAddressAnswers(t *testing.T) {
	addr := answering(t)
	ctx, asked := checked(addr)
	res, err := Request{Args: []string{"@" + addr, "big.example"}}.Run(ctx, io.Discard, io.Discard)
	if err != nil || len(res) != 1 || res[0].Transport != "Do53-TCP" {
		t.Errorf("results %+v, error %v", res, err)
	}
	if got := asked(); !slices.Equal(got, []string{addr, addr}) {
		t.Errorf("the check was asked about %q, want %s twice", got, addr)
	}
}
