/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package tdns

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	"github.com/miekg/dns"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

// use8K needs more stack than a new goroutine has.
//
//go:noinline
func use8K() {
	var b [8000]byte
	touch(&b[0])
}

// stackProbe is a DNS handler that counts for how many queries the stack moves
// while it is handled: a local variable has another address after the runtime
// has copied the stack to a larger one.
type stackProbe struct{ ran, moved atomic.Int32 }

func (p *stackProbe) handle(w dns.ResponseWriter, r *dns.Msg) {
	var local byte
	before := uintptr(unsafe.Pointer(&local))
	use8K()
	if uintptr(unsafe.Pointer(&local)) != before {
		p.moved.Add(1)
	}
	p.ran.Add(1)
	m := new(dns.Msg)
	m.SetReply(r)
	_ = w.WriteMsg(m)
}

const stackQueries = 100

// check fails the test if the stack moved for every query. The garbage
// collector may shrink a stack, which moves it too, but only now and then; a
// stack that is too small moves for every query. So one query of many without
// a move is enough.
func (p *stackProbe) check(t *testing.T) {
	t.Helper()
	ran, moved := p.ran.Load(), p.moved.Load()
	if ran != stackQueries {
		t.Fatalf("the handler ran %d times, want %d", ran, stackQueries)
	}
	if moved == ran {
		t.Error("the stack was grown again for every query that was handled")
	}
}

func TestDo53HandlerStackGrownOnce(t *testing.T) {
	var p stackProbe
	h := do53Handler(false, p.handle, nil)
	w, r := &fakeRW{remote: udpFrom("192.0.2.1")}, queryMsg()
	for range stackQueries {
		// As miekg/dns does it: a new goroutine for the query.
		done := make(chan struct{})
		go func() {
			defer close(done)
			h(w, r)
		}()
		<-done
	}
	p.check(t)
}

func TestDoQStackGrownOnce(t *testing.T) {
	var p stackProbe
	addr := doqTestListener(t, func(ctx context.Context, conn *quic.Conn) {
		handleDoQConnection(ctx, conn, p.handle)
	})
	conn := doqTestClientConn(t, addr)
	wire, err := queryMsg().Pack()
	if err != nil {
		t.Fatal(err)
	}
	for range stackQueries {
		s, err := conn.OpenStreamSync(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		_ = s.SetDeadline(time.Now().Add(5 * time.Second))
		_, _ = s.Write(append([]byte{0, byte(len(wire))}, wire...))
		_ = s.Close()
		if reply, err := io.ReadAll(s); err != nil || len(reply) < 2+len(wire) {
			t.Fatalf("reply of %d bytes (%v)", len(reply), err)
		}
	}
	p.check(t)
}

// HTTP/1.1 is not here: there a connection's requests share one goroutine.
func TestDoHStackGrownOnce(t *testing.T) {
	wire, err := queryMsg().Pack()
	if err != nil {
		t.Fatal(err)
	}
	var p stackProbe
	conf := &Config{}
	conf.Listeners.Ports.DoHH3 = []uint16{0} // the test port
	e := startTestDoHEngineHandler(t, "", conf, p.handle)
	h2 := &http.Transport{TLSClientConfig: e.tls, ForceAttemptHTTP2: true}
	defer h2.CloseIdleConnections()
	h3 := &http3.Transport{TLSClientConfig: e.tls}
	defer h3.Close()

	for major, tr := range map[int]http.RoundTripper{2: h2, 3: h3} {
		p.ran.Store(0)
		p.moved.Store(0)
		c := &http.Client{Timeout: 5 * time.Second, Transport: tr}
		for range stackQueries {
			resp, err := c.Post(e.base+DefaultDoHPath, "application/dns-message", bytes.NewReader(wire))
			if err != nil {
				t.Fatal(err)
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			if resp.ProtoMajor != major || resp.StatusCode != http.StatusOK {
				t.Fatalf("response %s %d, want HTTP/%d", resp.Proto, resp.StatusCode, major)
			}
		}
		t.Logf("HTTP/%d", major)
		p.check(t)
	}
}
