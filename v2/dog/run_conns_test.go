/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package dog

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

// dohServer answers DoH over HTTP/2 or HTTP/3 with an empty answer, and a query
// for slow.example not at all: that one goes to the channel. The func gives how many connections it has had, and how many are open.
func dohServer(t *testing.T, h3 bool) (string, <-chan struct{}, func() (had, open int32)) {
	t.Helper()
	var had, open atomic.Int32
	slow, done := make(chan struct{}, 100), make(chan struct{})
	handler := http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		body, _ := io.ReadAll(req.Body)
		q := new(dns.Msg)
		if err := q.Unpack(body); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if q.Question[0].Name == "slow.example." {
			slow <- struct{}{}
			select {
			case <-req.Context().Done():
			case <-done:
			}
			return
		}
		packed, _ := new(dns.Msg).SetReply(q).Pack()
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(packed)
	})
	srv := httptest.NewUnstartedServer(handler)
	srv.EnableHTTP2 = true
	srv.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		switch s {
		case http.StateNew:
			had.Add(1)
			open.Add(1)
		case http.StateClosed:
			open.Add(-1)
		}
	}
	srv.StartTLS()
	t.Cleanup(func() { close(done); srv.Close() })
	addr := srv.Listener.Addr().String()
	if h3 {
		pc, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		s := &http3.Server{Handler: handler, TLSConfig: http3.ConfigureTLSConfig(srv.TLS.Clone()),
			ConnContext: func(ctx context.Context, c *quic.Conn) context.Context {
				had.Add(1)
				open.Add(1)
				context.AfterFunc(c.Context(), func() { open.Add(-1) })
				return ctx
			}}
		go func() { _ = s.Serve(pc) }()
		t.Cleanup(func() { _ = s.Close(); _ = pc.Close() })
		addr = pc.LocalAddr().String()
	}
	return addr, slow, func() (int32, int32) { return had.Load(), open.Load() }
}

// TestRunLeavesNoConnection: a run closes the DoH connections it made, also
// when the query was cancelled or timed out.
func TestRunLeavesNoConnection(t *testing.T) {
	for _, h3 := range []bool{false, true} {
		for _, args := range [][]string{
			{"www.example", "www2.example"},
			{"www.example", "+sigchase"},
			{"slow.example", "+time=1"},
			{"slow.example", "+time=20"}, // cancelled
		} {
			cancelled := args[1] == "+time=20"
			if h3 {
				args = append(args, "+h3")
			}
			t.Run(strings.Join(args, " "), func(t *testing.T) {
				addr, slow, conns := dohServer(t, h3)
				for range 5 {
					ctx, cancel := context.WithCancel(t.Context())
					if cancelled {
						go func() { <-slow; cancel() }()
					}
					_, err := Request{Args: append([]string{"@https://" + addr}, args...)}.Run(ctx, io.Discard, io.Discard)
					cancel()
					if (err != nil) != (args[0] == "slow.example") {
						t.Fatalf("error %v", err)
					}
				}
				had, open := conns()
				for end := time.Now().Add(2 * time.Second); open != 0 && time.Now().Before(end); _, open = conns() {
					time.Sleep(10 * time.Millisecond)
				}
				if had == 0 || open != 0 {
					t.Errorf("%d of %d connections are open after the runs", open, had)
				}
			})
		}
	}
}

// TestClientsLogToErrOut: what the DNS client logs goes to errOut, not to the
// program's own log.
func TestClientsLogToErrOut(t *testing.T) {
	var program bytes.Buffer
	old := log.Writer()
	log.SetOutput(&program)
	defer log.SetOutput(old)
	addr, _ := silent(t)
	for _, extra := range []string{"+norec", "+sigchase"} {
		var errOut strings.Builder
		_, _ = Request{Args: []string{"@quic://" + addr, "www.example", "+time=1", extra}}.Run(t.Context(), io.Discard, &errOut)
		if !strings.Contains(errOut.String(), "\n;; *** DoQ failed to connect") {
			t.Errorf("%s: errOut is %q, without the client's message", extra, errOut.String())
		}
	}
	if program.Len() != 0 {
		t.Errorf("the program's log got %q", program.String())
	}
}

// TestTransferReportsItsTransport: a zone transfer runs over TCP also when no
// transport was asked for.
func TestTransferReportsItsTransport(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	soa, _ := dns.NewRR("example. 60 IN SOA ns.example. h.example. 1 2 3 4 5")
	srv := &dns.Server{Listener: l, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		r := new(dns.Msg).SetReply(q)
		r.Answer = []dns.RR{soa, soa}
		_ = w.WriteMsg(r)
	})}
	go func() { _ = srv.ActivateAndServe() }()
	t.Cleanup(func() { _ = srv.Shutdown() })
	res, err := Request{Args: []string{"@" + l.Addr().String(), "example", "AXFR"}}.Run(t.Context(), io.Discard, io.Discard)
	if err != nil || len(res) != 1 || res[0].Transport != "Do53-TCP" {
		t.Errorf("results %+v, error %v; want one over Do53-TCP", res, err)
	}
}

// TestRunStopsDuringTheServersLookup: a cancel while the server's name is
// looked up stops the run, whatever the transport.
func TestRunStopsDuringTheServersLookup(t *testing.T) {
	asked := make(chan struct{}, 100)
	old := net.DefaultResolver
	defer func() { net.DefaultResolver = old }()
	net.DefaultResolver = &net.Resolver{PreferGo: true,
		Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			asked <- struct{}{}
			<-ctx.Done()
			return nil, ctx.Err()
		}}
	for _, args := range [][]string{
		{"@quic://slow.example", "+showpin"},
		{"@https://slow.example", "+h3", "+showpin"},
		{"@quic://slow.example", "www.example"},
		{"@https://slow.example", "+h3", "www.example"},
		{"@quic://slow.example", "www.example", "+sigchase"},
		{"@slow.example", "example", "AXFR"},
	} {
		for _, v4 := range []bool{false, true} {
			for len(asked) > 0 {
				<-asked
			}
			ctx, cancel := context.WithCancel(t.Context())
			go func() { <-asked; cancel() }()
			start := time.Now()
			_, err := Request{Args: append(args, "+time=20"), IPv4Only: v4}.Run(ctx, io.Discard, io.Discard)
			if d := time.Since(start); !errors.Is(err, context.Canceled) || d > 1500*time.Millisecond {
				t.Errorf("%q, -4 %v: error %v after %v, want context.Canceled at once", args, v4, err, d)
			}
			cancel()
		}
	}
}
