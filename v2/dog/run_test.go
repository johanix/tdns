/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package dog

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// answering starts a server on UDP and TCP, on one port, that answers every A
// query with 192.0.2.1; over UDP it truncates the answers for big.example. It
// does not answer for lost.example.
func answering(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", pc.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	h := dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		if q.Question[0].Name == "lost.example." {
			return
		}
		r := new(dns.Msg)
		r.SetReply(q)
		if _, udp := w.RemoteAddr().(*net.UDPAddr); udp && q.Question[0].Name == "big.example." {
			r.Truncated = true
		} else {
			r.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA,
				Class: dns.ClassINET, Ttl: 60}, A: net.ParseIP("192.0.2.1")}}
		}
		_ = w.WriteMsg(r)
	})
	for _, s := range []*dns.Server{{PacketConn: pc, Handler: h}, {Listener: l, Handler: h}} {
		started := make(chan struct{})
		s.NotifyStartedFunc = func() { close(started) }
		go func() { _ = s.ActivateAndServe() }()
		<-started
		t.Cleanup(func() { _ = s.Shutdown() })
	}
	return pc.LocalAddr().String()
}

// Run prints the answer and hands it over, one result for each query, and the
// same request can be run again.
func TestRunReturnsWhatItPrints(t *testing.T) {
	addr := answering(t)
	rq := Request{Args: []string{"@" + addr, "www.example", "big.example", "+dnssec"}}
	args := append([]string(nil), rq.Args...)
	for range 2 {
		var out, errOut strings.Builder
		res, err := rq.Run(context.Background(), &out, &errOut)
		if err != nil || errOut.Len() != 0 {
			t.Fatalf("Run: %v, stderr %q", err, errOut.String())
		}
		if len(res) != 2 {
			t.Fatalf("%d results, want 2", len(res))
		}
		for i, want := range []struct{ name, transport string }{{"www.example.", "Do53"}, {"big.example.", "Do53-TCP"}} {
			r := res[i]
			if r.Query != (Query{want.name, dns.TypeA}) || r.Transport != want.transport || r.RemoteAddr != addr {
				t.Errorf("result %d: %+v over %s from %s, want %+v from %s", i, r.Query, r.Transport, r.RemoteAddr, want, addr)
			}
			if r.Msg == nil || len(r.Msg.Answer) != 1 {
				t.Errorf("result %d: message %v, want one answer", i, r.Msg)
			}
		}
		for _, want := range []string{"www.example.", "192.0.2.1", "retrying over TCP", ";; SERVER: 127.0.0.1#"} {
			if !strings.Contains(out.String(), want) {
				t.Errorf("the output does not contain %q:\n%s", want, out.String())
			}
		}
	}
	if !reflect.DeepEqual(rq.Args, args) {
		t.Errorf("Run changed the arguments to %q", rq.Args)
	}
}

// A caller that knows the system's resolver names it: it is asked when the
// arguments name no server, unless -4 or -6 excludes it.
func TestRunAsksTheResolverGiven(t *testing.T) {
	_, port, err := net.SplitHostPort(answering(t))
	if err != nil {
		t.Fatal(err)
	}
	rq := Request{Args: []string{"www.example"}, Port: port, Resolver: "127.0.0.1"}
	res, err := rq.Run(context.Background(), io.Discard, io.Discard)
	if err != nil || len(res) != 1 || res[0].Server != "127.0.0.1" {
		t.Errorf("results %+v, error %v, want one from 127.0.0.1", res, err)
	}
	rq.IPv6Only = true
	if _, err := rq.Run(context.Background(), io.Discard, io.Discard); err == nil {
		t.Error("-6 with an IPv4 resolver: no error")
	}
	rq.IPv6Only = false
	for _, bad := range []string{"[::1]", "127.0.0.1:" + port, "localhost"} {
		rq.Resolver = bad
		if _, err := rq.Run(context.Background(), io.Discard, io.Discard); err == nil || !strings.Contains(err.Error(), "not an IP address") {
			t.Errorf("resolver %s: error %v, want it refused", bad, err)
		}
	}
}

// +discover without a name sends no query, and its result is what it found.
func TestRunReturnsTheDiscovery(t *testing.T) {
	host, port, err := net.SplitHostPort(answering(t))
	if err != nil {
		t.Fatal(err)
	}
	rq := Request{Args: []string{"@" + host, "+discover=list"}, Port: port}
	res, err := rq.Run(context.Background(), io.Discard, io.Discard)
	if err != nil || len(res) != 1 || res[0].Msg != nil || res[0].Discovery == nil || res[0].Discovery.Target != host {
		t.Errorf("results %+v, error %v, want what discovery found of %s", res, err, host)
	}
	// Nor is it lost when the query that follows fails.
	rq.Args = []string{"@" + host, "lost.example", "+discover=udp", "+time=1", "+tries=1"}
	res, err = rq.Run(context.Background(), io.Discard, io.Discard)
	if err == nil || len(res) != 1 || res[0].Msg != nil || res[0].Discovery == nil {
		t.Errorf("results %+v, error %v, want an error and what discovery found", res, err)
	}
}

// What dog refuses is an error to the caller too, and it has been printed.
func TestRunReportsErrors(t *testing.T) {
	for _, args := range [][]string{
		{"@127.0.0.1", "www.example", "+nosuchoption"},
		{"@127.0.0.1", "www.example", "+pin=AAAA"},
		{"@127.0.0.1", "www.example", "IXFR=abc"},
		{"@ftp://127.0.0.1", "www.example"},
	} {
		var out strings.Builder
		res, err := Request{Args: args}.Run(context.Background(), &out, &out)
		if err == nil || len(res) != 0 || !strings.Contains(out.String(), "Error: ") {
			t.Errorf("%q: %d results, error %v, output %q", args, len(res), err, out.String())
		}
	}
}

// silent accepts UDP and TCP on one port and never says anything. The channel
// gets a value for each query or connection.
func silent(t *testing.T) (string, <-chan struct{}) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", pc.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close(); l.Close() })
	seen := make(chan struct{}, 10)
	go func() {
		buf := make([]byte, 4096)
		for {
			if _, _, err := pc.ReadFrom(buf); err != nil {
				return
			}
			seen <- struct{}{}
		}
	}()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			t.Cleanup(func() { c.Close() })
			// The first bytes of the request: from here on dog waits.
			go func() {
				_, _ = io.ReadAtLeast(c, make([]byte, 4096), 1)
				seen <- struct{}{}
			}()
		}
	}()
	return pc.LocalAddr().String(), seen
}

// Cancelling the context stops a run that waits for the server, whatever it
// waits for, and does not spend the tries that are left.
func TestRunStopsWhenCancelled(t *testing.T) {
	for _, args := range [][]string{
		{"www.example", "+time=20", "+tries=5"},
		{"www.example", "+tcp", "+time=20", "+tries=5"},
		{"www.example", "+dot", "+time=20"},
		{"www.example", "+sigchase", "+time=20"},
		{"example", "AXFR"},
		{"example", "AXFR", "+dot"},
		{"+dot", "+showpin"},
	} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			addr, seen := silent(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			go func() {
				<-seen
				cancel()
			}()
			start := time.Now()
			_, err := Request{Args: append([]string{"@" + addr}, args...)}.Run(ctx, io.Discard, io.Discard)
			if !errors.Is(err, context.Canceled) {
				t.Errorf("error %v, want context.Canceled", err)
			}
			// Under the 2 s after which an AXFR gives up by itself.
			if d := time.Since(start); d > 1500*time.Millisecond {
				t.Errorf("stopped after %v", d)
			}
		})
	}
}

// The configuration of a tdns-imr on this host counts only when it is named:
// a caller that does not ask for its anchors must not get them.
func TestAnchorsOfTheImrOnlyWhenNamed(t *testing.T) {
	cfg := filepath.Join(t.TempDir(), "imr.yaml")
	text := "imrengine:\n   trust-anchor-ds: \". IN DS 4711 13 2 " + strings.Repeat("AB", 32) + "\"\n"
	if err := os.WriteFile(cfg, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	for named, want := range map[string]string{"": "compiled-in", cfg: "trust-anchor-ds"} {
		r := &run{Request: Request{ImrConfig: named}, errOut: io.Discard}
		if _, source := r.loadChaserAnchors(); !strings.HasPrefix(source, want) {
			t.Errorf("with ImrConfig %q the anchors are from %q, want %s", named, source, want)
		}
	}
}
