/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package imr

import (
	"context"
	"net"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/johanix/tdns/v2/cache"
	"github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

// expiringCtx is a context whose deadline arrives when expire is called:
// until then it is an hour away, and from then on the context is done with
// context.DeadlineExceeded. A test can put the deadline exactly between the
// two legs of one exchange.
type expiringCtx struct {
	context.Context
	mu       sync.Mutex
	deadline time.Time
	done     chan struct{}
}

func newExpiringCtx() *expiringCtx {
	return &expiringCtx{Context: context.Background(), deadline: time.Now().Add(time.Hour), done: make(chan struct{})}
}

func (c *expiringCtx) Deadline() (time.Time, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.deadline, true
}

func (c *expiringCtx) Done() <-chan struct{} { return c.done }

func (c *expiringCtx) Err() error {
	select {
	case <-c.done:
		return context.DeadlineExceeded
	default:
		return nil
	}
}

func (c *expiringCtx) expire() {
	c.mu.Lock()
	defer c.mu.Unlock()
	select {
	case <-c.done:
	default:
		c.deadline = time.Now()
		close(c.done)
	}
}

// startUDPBlackholeTCPUpstream listens on one 127.0.0.1 port. Over UDP it
// takes queries and never answers. Over TCP it calls onConnect for each
// connection it accepts and then closes it, unanswered.
func startUDPBlackholeTCPUpstream(t *testing.T, onConnect func()) (string, uint16) {
	t.Helper()
	var pc net.PacketConn
	var l net.Listener
	for i := 0; i < 10 && l == nil; i++ {
		var err error
		if pc, err = net.ListenPacket("udp", "127.0.0.1:0"); err != nil {
			t.Fatalf("listen udp: %v", err)
		}
		if l, err = net.Listen("tcp", pc.LocalAddr().String()); err != nil {
			pc.Close() // the port is taken over TCP: try another
			l = nil
		}
	}
	if l == nil {
		t.Fatal("no port free over both UDP and TCP")
	}
	t.Cleanup(func() { _ = pc.Close(); _ = l.Close() })
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			onConnect()
			_ = conn.Close()
		}
	}()
	return splitHostPort(t, pc.LocalAddr().String())
}

// tryServerAt sends one tryServer attempt under ctx to a server at addr,
// through a Do53 client to port built with opts, and returns the resolver
// and the server.
func tryServerAt(t *testing.T, ctx context.Context, addr string, port uint16, opts ...core.DNSClientOption) (*Imr, *cache.AuthServer) {
	t.Helper()
	imr := newTestImr(t)
	imr.Cache.DNSClient[core.TransportDo53] = core.NewDNSClient(core.TransportDo53, strconv.Itoa(int(port)), nil, opts...)
	server := cache.NewAuthServer("ns.example.")
	server.SetAddrs([]string{addr})
	q := new(dns.Msg)
	q.SetQuestion("example.", dns.TypeA)
	_, _, _, _, err := imr.tryServer(ctx, server, nil, addr, core.TransportDo53, q, "example.", dns.TypeA, false, cache.ClassNone, attemptSelection{})
	if err == nil {
		t.Fatal("exchange with a server that never answers succeeded")
	}
	return imr, server
}

// tryBlackholedServer is tryServerAt against a server whose address takes
// queries and never answers, and returns the server's address too.
func tryBlackholedServer(t *testing.T, ctx context.Context, opts ...core.DNSClientOption) (*Imr, *cache.AuthServer, string) {
	t.Helper()
	addr, port, stop := startBlackholeUpstream(t)
	t.Cleanup(stop)
	imr, server := tryServerAt(t, ctx, addr, port, opts...)
	return imr, server, addr
}

// An exchange the query's own deadline ended says nothing about the server.
// tryServer told that case from Err() alone, and a read that timed out at the
// deadline before the context's timer fired booked a backoff and an address
// family failure against the server: under a short query deadline, a
// healthy server was marked failing. pastDeadlineCtx holds that moment still:
// its deadline passes during the exchange and its Err() stays nil.
func TestTryServerDeadlineEndedExchangeBooksNoBackoff(t *testing.T) {
	ctx := pastDeadlineCtx{context.Background(), time.Now().Add(100 * time.Millisecond)}
	imr, server, addr := tryBlackholedServer(t, ctx)
	if !server.IsEndpointAddrAvailable(addr, 0, core.TransportDo53) {
		t.Error("an exchange the query's deadline ended put the server in backoff")
	}
	if v4, _ := imr.FamilyTracker.Snapshot(); v4.RecentFailures != 0 {
		t.Errorf("an exchange the query's deadline ended counted as %d address family failure(s)", v4.RecentFailures)
	}
}

// The client's own timeout, well inside the query's deadline, is a server that
// did not answer in time, and is booked against it.
func TestTryServerClientTimeoutBooksBackoff(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	imr, server, addr := tryBlackholedServer(t, ctx, core.WithTimeout(100*time.Millisecond), core.WithDisableFallback())
	if server.IsEndpointAddrAvailable(addr, 0, core.TransportDo53) {
		t.Error("a server that let the client time out was not put in backoff")
	}
	if v4, _ := imr.FamilyTracker.Snapshot(); v4.RecentFailures != 1 {
		t.Errorf("a server that let the client time out counted as %d address family failure(s), want 1", v4.RecentFailures)
	}
}

// A UDP leg that the client's own timeout ended while the query still had
// time is the server's failure, though the query's deadline then cut short
// the TCP fallback after it. Read as abandoned, a server that never answers
// was never booked: with the default 5s client timeout inside an 8s query
// budget, the deadline always ends that TCP leg, and the server kept its
// unprobed place ahead of slower, working ones.
func TestTryServerUDPTimeoutBeforeTheDeadlineBooksBackoff(t *testing.T) {
	ctx := newExpiringCtx()
	addr, port := startUDPBlackholeTCPUpstream(t, ctx.expire)
	imr, server := tryServerAt(t, ctx, addr, port, core.WithTimeout(100*time.Millisecond))
	if ctx.Err() == nil {
		t.Fatal("the TCP fallback never reached the server")
	}
	if server.IsEndpointAddrAvailable(addr, 0, core.TransportDo53) {
		t.Error("a server whose UDP leg timed out before the deadline was not put in backoff")
	}
	if v4, _ := imr.FamilyTracker.Snapshot(); v4.RecentFailures != 1 {
		t.Errorf("a server whose UDP leg timed out before the deadline counted as %d address family failure(s), want 1", v4.RecentFailures)
	}
}
