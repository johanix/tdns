/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 *
 * Cancellation behaviour of the context-aware exchange (#435). The shape
 * under test is the one that used to be impossible: an upstream that accepts
 * the query and never answers. Before ExchangeContext existed, such a server
 * held the caller for the full client timeout no matter what the caller's
 * context said, because dns.Client.ExchangeContext never watches ctx.Done().
 */

package core

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// hangingHandler accepts the query and never writes a reply.
func hangingHandler(hold time.Duration) dns.HandlerFunc {
	return dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		time.Sleep(hold)
	})
}

// assertCancelledFast runs exchange under a ctx cancelled after `after` and
// requires that it returned promptly, with an error identifying the cancel.
func assertCancelledFast(t *testing.T, after time.Duration, exchange func(ctx context.Context) error) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		time.Sleep(after)
		cancel()
	}()

	start := time.Now()
	err := exchange(ctx)
	elapsed := time.Since(start)

	if err == nil {
		t.Fatalf("exchange succeeded against a server that never replies")
	}
	if !errors.Is(err, context.Canceled) {
		t.Errorf("error does not identify the cancel: %v", err)
	}
	// The client timeout is 5s below; anything near it means the cancel was
	// only observed when the socket deadline fired.
	if elapsed > 2*time.Second {
		t.Errorf("cancel took %s to take effect (client timeout is 5s): %v", elapsed, err)
	}
}

// TestExchangeContext_CancelInterruptsUDP: the query is on the wire and the
// server is silent. Cancelling must return, not wait out the timeout.
func TestExchangeContext_CancelInterruptsUDP(t *testing.T) {
	port, cleanup := testServers(t, hangingHandler(3*time.Second), nil)
	defer cleanup()

	c := NewDNSClient(TransportDo53, port, nil)
	c.Timeout = 5 * time.Second
	c.DNSClientUDP.Timeout = c.Timeout
	c.DisableFallback = true // isolate the UDP leg from the TCP retry

	assertCancelledFast(t, 100*time.Millisecond, func(ctx context.Context) error {
		_, _, err := c.ExchangeContext(ctx, mustQuery("hang.example."), "127.0.0.1", false)
		return err
	})
}

// TestExchangeContext_CancelInterruptsTCP: same, over a TCP connection the
// server accepts and then holds open. This is the literal case from #435.
func TestExchangeContext_CancelInterruptsTCP(t *testing.T) {
	port, cleanup := testServers(t, nil, hangingHandler(3*time.Second))
	defer cleanup()

	c := NewDNSClient(TransportDo53TCP, port, nil)
	c.Timeout = 5 * time.Second
	c.DNSClientTCP.Timeout = c.Timeout

	assertCancelledFast(t, 100*time.Millisecond, func(ctx context.Context) error {
		_, _, err := c.ExchangeContext(ctx, mustQuery("hang.example."), "127.0.0.1", false)
		return err
	})
}

// TestExchangeContext_UncancelledStillWorks: the cancellable path must not
// change what a normal exchange does.
func TestExchangeContext_UncancelledStillWorks(t *testing.T) {
	const qname = "ok.example."
	answer := dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		m.Answer = []dns.RR{aRR(qname, "192.0.2.9")}
		_ = w.WriteMsg(m)
	})
	port, cleanup := testServers(t, answer, answer)
	defer cleanup()

	c := NewDNSClient(TransportDo53, port, nil)
	c.Timeout = 2 * time.Second
	c.DNSClientUDP.Timeout = c.Timeout
	c.DNSClientTCP.Timeout = c.Timeout

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	resp, _, err := c.ExchangeContext(ctx, mustQuery(qname), "127.0.0.1", false)
	if err != nil {
		t.Fatalf("ExchangeContext: %v", err)
	}
	if resp == nil || len(resp.Answer) != 1 {
		t.Fatalf("expected one answer, got %v", resp)
	}
}

// TestExchangeContext_AlreadyCancelled: a ctx that is already done must not
// put a packet on the wire at all.
func TestExchangeContext_AlreadyCancelled(t *testing.T) {
	var queries int
	count := dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		queries++
		m := new(dns.Msg)
		m.SetReply(r)
		_ = w.WriteMsg(m)
	})
	port, cleanup := testServers(t, count, count)
	defer cleanup()

	c := NewDNSClient(TransportDo53, port, nil)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	if _, _, err := c.ExchangeContext(ctx, mustQuery("nope.example."), "127.0.0.1", false); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
	if queries != 0 {
		t.Errorf("server saw %d queries; a cancelled ctx must send none", queries)
	}
}

// TestExchangeCtx_FallsBackForPlainClient: a DNSClienter with no
// ContextExchanger half still runs, and still honours a ctx that is already
// cancelled — which is the pre-#435 guarantee, kept.
func TestExchangeCtx_FallsBackForPlainClient(t *testing.T) {
	answer := new(dns.Msg)
	answer.SetQuestion("fake.example.", dns.TypeA)
	answer.Answer = []dns.RR{aRR("fake.example.", "192.0.2.10")}

	fake := NewFakeDNSClient(TransportDo53)
	fake.Responses[FakeKey{}] = FakeResponse{Msg: answer}

	if _, ok := interface{}(fake).(ContextExchanger); ok {
		t.Fatalf("FakeDNSClient implements ContextExchanger; this test no longer covers the fallback")
	}

	resp, _, err := ExchangeCtx(context.Background(), fake, mustQuery("fake.example."), "127.0.0.1", false)
	if err != nil || resp == nil {
		t.Fatalf("ExchangeCtx via fallback: resp=%v err=%v", resp, err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, err := ExchangeCtx(ctx, fake, mustQuery("fake.example."), "127.0.0.1", false); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled from the fallback path, got %v", err)
	}
}

// deadlineWithoutTimerCtx has a deadline and no timer: Err() stays nil after
// the deadline has passed. It holds still the moment between a read timing
// out at a context's deadline and the context's own timer marking it done.
type deadlineWithoutTimerCtx struct {
	context.Context
	deadline time.Time
}

func (c deadlineWithoutTimerCtx) Deadline() (time.Time, bool) { return c.deadline, true }

// TestExchangeContext_DeadlineEndedReportsTheDeadline: an exchange the
// caller's deadline cut short says so, even when the read timed out before
// the context's timer fired. Reported as a plain i/o timeout, it reads as a
// server that failed, when the server was only given no more time.
func TestExchangeContext_DeadlineEndedReportsTheDeadline(t *testing.T) {
	port, cleanup := testServers(t, hangingHandler(500*time.Millisecond), nil)
	defer cleanup()

	c := NewDNSClient(TransportDo53, port, nil)
	ctx := deadlineWithoutTimerCtx{context.Background(), time.Now().Add(100 * time.Millisecond)}
	_, _, err := c.ExchangeContext(ctx, mustQuery("hang.example."), "127.0.0.1", false)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("an exchange the caller's deadline ended returned %v, want the deadline", err)
	}
}

// TestExchangeContext_ClientTimeoutIsNotTheDeadline: the client's own
// timeout, well inside the caller's deadline, is a server that did not answer
// in time, and is not reported as the caller's context ending.
func TestExchangeContext_ClientTimeoutIsNotTheDeadline(t *testing.T) {
	port, cleanup := testServers(t, hangingHandler(500*time.Millisecond), nil)
	defer cleanup()

	c := NewDNSClient(TransportDo53, port, nil, WithTimeout(100*time.Millisecond), WithDisableFallback())
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	_, _, err := c.ExchangeContext(ctx, mustQuery("hang.example."), "127.0.0.1", false)
	if err == nil {
		t.Fatal("exchange succeeded against a server that never replies")
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		t.Errorf("the client's own timeout was reported as the caller's context ending: %v", err)
	}
}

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

// TestExchangeContext_UDPTimeoutBeforeTheDeadlineIsTheServers: with the TCP
// fallback on, a UDP leg that the client's own timeout ended while the caller
// still waited is the server's failure, though the caller's deadline then cut
// short the TCP leg after it. Reported as the deadline, a server that never
// answers was never booked: with the default 5s client timeout inside an 8s
// query budget, the deadline always ends that TCP leg.
func TestExchangeContext_UDPTimeoutBeforeTheDeadlineIsTheServers(t *testing.T) {
	ctx := newExpiringCtx()
	tcp := dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) { ctx.expire() })
	port, cleanup := testServers(t, hangingHandler(500*time.Millisecond), tcp)
	defer cleanup()

	c := NewDNSClient(TransportDo53, port, nil, WithTimeout(100*time.Millisecond))
	_, _, res, err := c.ExchangeContextWithResult(ctx, mustQuery("hang.example."), "127.0.0.1", false)
	if err == nil {
		t.Fatal("exchange succeeded against a server that never replies")
	}
	if ctx.Err() == nil {
		t.Fatalf("the TCP fallback never reached the server: %v", err)
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		t.Errorf("a UDP timeout before the deadline was reported as the deadline: %v", err)
	}
	if !res.FailedBeforeCtxEnded {
		t.Errorf("a UDP timeout before the deadline is not marked as the server's: %v", err)
	}
}
