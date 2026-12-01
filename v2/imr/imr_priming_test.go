/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */
package imr

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/johanix/tdns/v2/cache"
	"github.com/johanix/tdns/v2/core"
	"github.com/johanix/tdns/v2/edns0"
	"github.com/miekg/dns"
)

func primingErrorIn(sink *testErrorSink) string {
	for _, e := range sink.List() {
		if e.Category == ErrCatUpstream && e.Subtype == ErrSubImrPriming {
			return e.Message
		}
	}
	return ""
}

// unprimedImr is an Imr as New leaves one whose root has to be primed.
func unprimedImr(sink ErrorSink) *Imr {
	return &Imr{ready: make(chan struct{}), errorRegistry: sink}
}

func isReady(imr *Imr) bool {
	select {
	case <-imr.Ready():
		return true
	default:
		return false
	}
}

// A failed priming is retried, the failure is visible while it lasts, and it
// is gone once the resolver is up.
func TestPrimingIsRetriedUntilItSucceeds(t *testing.T) {
	sink := newTestErrorSink()
	imr := unprimedImr(sink)

	calls := 0
	var whileFailing string
	var errWhileFailing error
	prime := func(context.Context) error {
		calls++
		if calls == 2 {
			whileFailing = primingErrorIn(sink)
			errWhileFailing = imr.PrimingError()
		}
		if calls < 3 {
			return errors.New("priming: i/o timeout")
		}
		return nil
	}
	if !imr.primeRetrying(context.Background(), prime, func(int) time.Duration { return time.Millisecond }) {
		t.Fatal("primeRetrying gave up; want success at the third attempt")
	}
	if calls != 3 {
		t.Errorf("prime ran %d times, want 3", calls)
	}
	if !strings.Contains(whileFailing, "i/o timeout") {
		t.Errorf("while failing, the sink said %q; want the priming error", whileFailing)
	}
	if errWhileFailing == nil || !strings.Contains(errWhileFailing.Error(), "i/o timeout") {
		t.Errorf("while failing, PrimingError was %v; want the priming error", errWhileFailing)
	}
	if msg := primingErrorIn(sink); msg != "" {
		t.Errorf("after success the priming error is still registered: %q", msg)
	}
	if err := imr.PrimingError(); err != nil {
		t.Errorf("after success PrimingError is %v", err)
	}
	if !isReady(imr) {
		t.Error("primed, and not Ready")
	}
}

// Shutdown ends the retry, and leaves the failure visible.
func TestPrimingRetryStopsWithTheContext(t *testing.T) {
	sink := newTestErrorSink()
	imr := unprimedImr(sink)
	ctx, cancel := context.WithCancel(context.Background())

	calls := 0
	prime := func(context.Context) error {
		calls++
		cancel()
		return errors.New("root servers unreachable")
	}
	if imr.primeRetrying(ctx, prime, func(int) time.Duration { return time.Hour }) {
		t.Fatal("primeRetrying reported success")
	}
	if calls != 1 {
		t.Errorf("prime ran %d times after cancellation, want 1", calls)
	}
	if primingErrorIn(sink) == "" || imr.PrimingError() == nil {
		t.Error("gave up without the failure registered")
	}
	if isReady(imr) {
		t.Error("not primed, and Ready")
	}
}

// A resolver with nothing to prime is not primed again.
func TestPrimingIsSkippedWhenReady(t *testing.T) {
	imr := &Imr{} // built by hand: Ready
	if !imr.primeRetrying(context.Background(), func(context.Context) error {
		t.Error("primed a resolver that was Ready")
		return nil
	}, primingRetryDelay) {
		t.Error("primeRetrying reported a Ready resolver not ready")
	}
}

func TestPrimingRetryDelay(t *testing.T) {
	want := []time.Duration{time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second,
		16 * time.Second, 30 * time.Second, 30 * time.Second}
	for attempt, w := range want {
		if got := primingRetryDelay(attempt); got != w {
			t.Errorf("attempt %d: %v, want %v", attempt, got, w)
		}
	}
	if got := primingRetryDelay(1000); got != 30*time.Second {
		t.Errorf("attempt 1000: %v, want the 30-second cap", got)
	}
}

// notPrimedImr is a resolver built by hand whose root is still being primed,
// with what primeRetrying and Responder need.
func notPrimedImr(t *testing.T) *Imr {
	t.Helper()
	imr := newTestImr(t)
	imr.ready, imr.readyOnce = make(chan struct{}), sync.Once{}
	imr.primeWake = make(chan struct{}, 1)
	imr.errorRegistry = newTestErrorSink()
	return imr
}

// respondLater runs Responder for r in a goroutine, and returns the channel
// the response comes on.
func respondLater(imr *Imr, r *dns.Msg, opts *edns0.MsgOptions) <-chan *dns.Msg {
	done := make(chan *dns.Msg, 1)
	go func() {
		cw := &captureWriter{}
		imr.Responder(context.Background(), cw, r, r.Question[0].Name, r.Question[0].Qtype, opts)
		done <- cw.got
	}()
	return done
}

func notReadyEDE(m *dns.Msg) *dns.EDNS0_EDE {
	if opt := m.IsEdns0(); opt != nil {
		for _, o := range opt.Option {
			if e, ok := o.(*dns.EDNS0_EDE); ok && e.InfoCode == dns.ExtendedErrorCodeNotReady {
				return e
			}
		}
	}
	return nil
}

// The listeners are open before the root is primed (#1216). A client's query
// that comes first waits for it, and is answered once it is primed: here from
// the cache, which it was not answered from before.
func TestResponderWaitsForPriming(t *testing.T) {
	imr := notPrimedImr(t)
	imr.Tuning.QueryBudget = 5 * time.Second
	const qname = "cached.example."
	imr.Cache.Set(qname, dns.TypeA, &cache.CachedRRset{
		Name: qname, RRtype: dns.TypeA, Context: cache.ContextAnswer,
		RRset: &core.RRset{Name: qname, Class: dns.ClassINET, RRtype: dns.TypeA,
			RRs: []dns.RR{mustRR(t, qname+" 3600 IN A 192.0.2.7")}},
		Expiration: time.Now().Add(time.Hour),
	})

	r, opts := verdictQueryMsg(qname, dns.TypeA, true)
	done := respondLater(imr, r, opts)
	select {
	case m := <-done:
		t.Fatalf("answered before the root was primed:\n%v", m)
	case <-time.After(100 * time.Millisecond):
	}
	imr.markReady()
	select {
	case m := <-done:
		if m == nil || m.Rcode != dns.RcodeSuccess || len(m.Answer) != 1 {
			t.Errorf("once primed: %v; want the cached answer", m)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("not answered once primed")
	}
}

// A root that is not primed within the query's budget is answered SERVFAIL
// with EDE 14, Not Ready, for a client that sent EDNS, and a plain SERVFAIL,
// with no OPT, for one that did not. A resolver that stopped before it was
// ready answers so at once.
func TestResponderAnswersNotReadyUntilPrimed(t *testing.T) {
	for _, tc := range []struct {
		name    string
		edns    bool
		stopped bool
	}{
		{"edns", true, false},
		{"plain DNS", false, false},
		{"stopped", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			imr := notPrimedImr(t)
			imr.stopped = make(chan struct{})
			imr.Tuning.QueryBudget = 100 * time.Millisecond
			if tc.stopped {
				imr.Tuning.QueryBudget = time.Hour
				close(imr.stopped)
			}
			var m *dns.Msg
			r, opts := verdictQueryMsg("www.example.", dns.TypeA, tc.edns)
			select {
			case m = <-respondLater(imr, r, opts):
			case <-time.After(5 * time.Second):
				t.Fatal("not answered")
			}
			if m == nil || m.Rcode != dns.RcodeServerFailure || len(m.Answer) != 0 {
				t.Fatalf("got %v; want SERVFAIL", m)
			}
			ede := notReadyEDE(m)
			switch {
			case tc.edns && ede == nil:
				t.Errorf("no EDE 14 (Not Ready) in:\n%v", m)
			case !tc.edns && m.IsEdns0() != nil:
				t.Errorf("an OPT in the answer to a query without one:\n%v", m)
			}
		})
	}
}

// verdictQueryMsg is a recursive query for qname, with EDNS if edns is set,
// and the options Responder is given for it.
func verdictQueryMsg(qname string, qtype uint16, edns bool) (*dns.Msg, *edns0.MsgOptions) {
	r := new(dns.Msg)
	r.SetQuestion(qname, qtype)
	r.RecursionDesired = true
	if edns {
		r.SetEdns0(1232, false)
	}
	return r, &edns0.MsgOptions{RD: true}
}

// shortWakeSpacing sets primingWakeSpacing to d for the rest of the test.
func shortWakeSpacing(t *testing.T, d time.Duration) {
	t.Helper()
	prev := primingWakeSpacing
	primingWakeSpacing = d
	t.Cleanup(func() { primingWakeSpacing = prev })
}

// A query that waits for the root wakes the priming retry: the root is asked
// again soon, not when the retry is due, and the query is answered.
func TestAWaitingQueryWakesPriming(t *testing.T) {
	shortWakeSpacing(t, 50*time.Millisecond)
	imr := notPrimedImr(t)
	imr.Tuning.QueryBudget = 5 * time.Second
	const qname = "cached.example."
	imr.Cache.Set(qname, dns.TypeA, &cache.CachedRRset{
		Name: qname, RRtype: dns.TypeA, Context: cache.ContextAnswer,
		RRset: &core.RRset{Name: qname, Class: dns.ClassINET, RRtype: dns.TypeA,
			RRs: []dns.RR{mustRR(t, qname+" 3600 IN A 192.0.2.7")}},
		Expiration: time.Now().Add(time.Hour),
	})
	var calls atomic.Int32
	prime := func(context.Context) error {
		if calls.Add(1) == 1 {
			return errors.New("priming: connection refused")
		}
		return nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go imr.primeRetrying(ctx, prime, func(int) time.Duration { return time.Hour })
	for deadline := time.Now().Add(5 * time.Second); imr.PrimingError() == nil; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the first priming attempt did not fail")
		}
	}

	r, opts := verdictQueryMsg(qname, dns.TypeA, true)
	select {
	case m := <-respondLater(imr, r, opts):
		if m == nil || m.Rcode != dns.RcodeSuccess || len(m.Answer) != 1 {
			t.Errorf("got %v; want the cached answer once the woken attempt primed the root", m)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("not answered: the query did not wake the priming retry")
	}
	if n := calls.Load(); n != 2 {
		t.Errorf("primed %d times, want 2", n)
	}
}

// lockedBuffer is a bytes.Buffer that the priming goroutine and the test may
// use at once.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// Steady client load while the root stays unreachable: every query wakes the
// priming retry, but the attempts it brings forward come no sooner than
// primingWakeSpacing after the last one ended, and the same error is warned
// about once, not once an attempt. A new error is warned about at once.
func TestWokenPrimingAttemptsAreSpacedAndWarnedOnce(t *testing.T) {
	const spacing = 100 * time.Millisecond
	shortWakeSpacing(t, spacing)
	imr := notPrimedImr(t)
	var logged lockedBuffer
	imr.logger = slog.New(slog.NewTextHandler(&logged, &slog.HandlerOptions{Level: slog.LevelWarn}))
	var mu sync.Mutex
	var ends []time.Time
	var errText atomic.Value
	errText.Store("priming: network is unreachable")
	prime := func(context.Context) error {
		mu.Lock()
		defer mu.Unlock()
		ends = append(ends, time.Now())
		return errors.New(errText.Load().(string))
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		imr.primeRetrying(ctx, prime, func(int) time.Duration { return time.Hour })
	}()
	wakeFor := func(d time.Duration) {
		for until := time.Now().Add(d); time.Now().Before(until); time.Sleep(5 * time.Millisecond) {
			imr.wakePriming()
		}
	}
	wakeFor(spacing*5 + spacing/2)
	errText.Store("priming: i/o timeout")
	wakeFor(spacing * 2)
	cancel()
	<-done

	mu.Lock()
	defer mu.Unlock()
	if len(ends) < 4 || len(ends) > 8 {
		t.Errorf("%d attempts in %v of steady wake-ups %v apart; want one every %v or so", len(ends), spacing*15/2, 5*time.Millisecond, spacing)
	}
	for i := 1; i < len(ends); i++ {
		if gap := ends[i].Sub(ends[i-1]); gap < spacing {
			t.Errorf("attempt %d came %v after the one before; want at least %v", i+1, gap, spacing)
		}
	}
	out := logged.String()
	if n := strings.Count(out, "network is unreachable"); n != 1 {
		t.Errorf("the first error was warned about %d times, want once:\n%s", n, out)
	}
	if n := strings.Count(out, "i/o timeout"); n != 1 {
		t.Errorf("the changed error was warned about %d times, want once:\n%s", n, out)
	}
}

// An attempt starts as the first did: what an earlier one taught the root
// servers' backoff is forgotten. A routing error holds an address back for an
// hour, which is what an attempt made while the network comes up gets.
func TestPrimingForgetsTheRootServersFailures(t *testing.T) {
	restoreProcessWideTuning(t)
	imr, err := New(context.Background(), Config{}, Options{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := imr.Cache.PrimeFromHintsOnly(""); err != nil {
		t.Fatalf("seeding the hints: %v", err)
	}
	servers, _ := imr.Cache.ServerMapCopy(".")
	var server *cache.AuthServer
	var addr string
	for _, s := range servers {
		if addrs := s.GetAddrs(); len(addrs) > 0 {
			server, addr = s, addrs[0]
			break
		}
	}
	if server == nil {
		t.Fatal("no root server with an address in the hints")
	}
	server.RecordAddressFailure(addr, core.TransportDo53, errors.New("dial udp: connect: network is unreachable"))
	if server.IsAddrXportAvailable(addr, core.TransportDo53) {
		t.Fatal("a routing error did not back the address off")
	}

	// The attempt itself fails before it sends anything: the hints are gone.
	imr.bootConf.RootHints = filepath.Join(t.TempDir(), "no-such-hints")
	if err := imr.primeFromHints(context.Background()); err == nil {
		t.Fatal("primed with no root hints to read")
	}
	if !server.IsAddrXportAvailable(addr, core.TransportDo53) {
		t.Error("the attempt kept the earlier attempt's backoff")
	}
}

// New sends nothing, so a root that cannot be primed is not its error but
// Start's, retried and visible. Until it is primed, Query waits, within its
// context, and then says why it got no answer.
func TestNewSendsNothing(t *testing.T) {
	restoreProcessWideTuning(t)
	sink := newTestErrorSink()
	ic := Config{RootHints: filepath.Join(t.TempDir(), "no-such-hints")}
	imr, err := New(context.Background(), ic, Options{Errors: sink})
	if err != nil || imr == nil {
		t.Fatalf("New with no root hints to read: %v, %v; want an Imr, not yet Ready", imr, err)
	}
	if isReady(imr) {
		t.Fatal("Ready before Start primed the root")
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	imr.Start(ctx)
	deadline := time.Now().Add(5 * time.Second)
	for imr.PrimingError() == nil && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if err := imr.PrimingError(); err == nil || !strings.Contains(err.Error(), "no-such-hints") {
		t.Fatalf("PrimingError = %v; want the hints that cannot be read", err)
	}
	if !strings.Contains(primingErrorIn(sink), "no-such-hints") {
		t.Errorf("the sink says %q; want the priming error", primingErrorIn(sink))
	}

	qctx, qcancel := context.WithTimeout(ctx, 50*time.Millisecond)
	defer qcancel()
	resp, err := imr.Query(qctx, "www.example.", dns.TypeA, dns.ClassINET)
	if resp != nil || err == nil || !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), "no-such-hints") {
		t.Errorf("Query before priming: %+v, %v; want no answer, the deadline and the priming error", resp, err)
	}
}

// A resolver whose Start context ended before it was Ready will not become
// ready: WaitReady, Query and Serve's requests say so at once, with the
// priming error, instead of waiting out their deadlines.
func TestStoppedBeforeReadyFailsAtOnce(t *testing.T) {
	restoreProcessWideTuning(t)
	ic := Config{RootHints: filepath.Join(t.TempDir(), "no-such-hints")}
	imr, err := New(context.Background(), ic, Options{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	imr.Tuning.QueryBudget = time.Hour // only the stop can end the waits below

	ctx, cancel := context.WithCancel(context.Background())
	imr.Start(ctx)
	deadline := time.Now().Add(5 * time.Second)
	for imr.PrimingError() == nil && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if imr.PrimingError() == nil {
		t.Fatal("priming did not fail")
	}
	cancel()

	wctx, wcancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer wcancel()
	err = imr.WaitReady(wctx)
	if err == nil || errors.Is(err, context.DeadlineExceeded) || !errors.Is(err, imr.PrimingError()) ||
		!strings.Contains(err.Error(), "stopped before it was ready") {
		t.Fatalf("WaitReady once Start's context ended: %v; want the stop, wrapping the priming error", err)
	}

	start := time.Now()
	resp, err := imr.Query(context.Background(), "www.example.", dns.TypeA, dns.ClassINET)
	if resp != nil || err == nil || !strings.Contains(err.Error(), "stopped before it was ready") {
		t.Errorf("Query: %+v, %v; want the stop", resp, err)
	}
	if d := time.Since(start); d > time.Second {
		t.Errorf("Query took %v to fail; want at once", d)
	}

	requests := make(chan Request, 1)
	respch := make(chan Response, 1)
	requests <- Request{Qname: "www.example.", Qtype: dns.TypeA, Qclass: dns.ClassINET, ResponseCh: respch}
	sctx, scancel := context.WithCancel(context.Background())
	defer scancel()
	go imr.Serve(sctx, requests)
	select {
	case resp := <-respch:
		if !resp.Error || !strings.Contains(resp.ErrorMsg, "stopped before it was ready") {
			t.Errorf("Serve answered %+v; want the stop", resp)
		}
	case <-time.After(5 * time.Second):
		t.Error("Serve did not answer")
	}
}

// A Query that comes before the resolver is Ready waits for it, and is
// answered once it is.
func TestQueryWaitsForReady(t *testing.T) {
	restoreProcessWideTuning(t)
	addr, port, _, stop := startTestUpstream(t)
	defer stop()
	imr, err := New(context.Background(), Config{Forward: rootForward(addr, port)}, Options{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	// As if the root were still being primed.
	imr.ready, imr.readyOnce = make(chan struct{}), sync.Once{}

	type result struct {
		resp *Response
		err  error
	}
	answered := make(chan result, 1)
	go func() {
		resp, err := imr.Query(context.Background(), "www.fwd.example.", dns.TypeA, dns.ClassINET)
		answered <- result{resp, err}
	}()
	select {
	case r := <-answered:
		t.Fatalf("answered before the resolver was Ready: %+v, %v", r.resp, r.err)
	case <-time.After(50 * time.Millisecond):
	}
	imr.markReady()
	select {
	case r := <-answered:
		if r.err != nil || r.resp == nil || r.resp.RRset == nil {
			t.Errorf("once Ready: %+v, %v; want the upstream's answer", r.resp, r.err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("not answered once Ready")
	}
}

// Serve answers what comes on its channel, and returns when the channel is
// closed.
func TestServeAnswersItsRequests(t *testing.T) {
	restoreProcessWideTuning(t)
	addr, port, _, stop := startTestUpstream(t)
	defer stop()
	imr, err := New(context.Background(), Config{Forward: rootForward(addr, port)}, Options{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	requests := make(chan Request)
	served := make(chan struct{})
	go func() {
		defer close(served)
		imr.Serve(context.Background(), requests)
	}()
	respch := make(chan Response, 1)
	requests <- Request{Qname: "www.fwd.example.", Qtype: dns.TypeA, Qclass: dns.ClassINET, ResponseCh: respch}
	select {
	case resp := <-respch:
		if resp.Error || resp.RRset == nil {
			t.Errorf("Serve answered %+v; want the upstream's answer", resp)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Serve did not answer")
	}
	close(requests)
	select {
	case <-served:
	case <-time.After(5 * time.Second):
		t.Fatal("Serve did not return when its channel was closed")
	}
}

// A request Serve answers waits for the resolver to be Ready even when the
// cache already holds the answer, and is answered from the cache once it is.
func TestServeAnswersNoCacheHitBeforeReady(t *testing.T) {
	imr := newTestImr(t)
	const qname = "cached.example."
	imr.Cache.Set(qname, dns.TypeA, &cache.CachedRRset{
		Name: qname, RRtype: dns.TypeA, Context: cache.ContextAnswer,
		RRset: &core.RRset{Name: qname, Class: dns.ClassINET, RRtype: dns.TypeA,
			RRs: []dns.RR{mustRR(t, qname+" 3600 IN A 192.0.2.7")}},
	})
	// As if the root were still being primed.
	imr.ready, imr.readyOnce = make(chan struct{}), sync.Once{}

	respch := make(chan Response, 1)
	go imr.handleRecursorRequest(context.Background(), Request{
		Qname: qname, Qtype: dns.TypeA, Qclass: dns.ClassINET, ResponseCh: respch,
	})
	select {
	case resp := <-respch:
		t.Fatalf("answered before the resolver was Ready: %+v", resp)
	case <-time.After(50 * time.Millisecond):
	}
	imr.markReady()
	select {
	case resp := <-respch:
		if resp.Error || resp.RRset == nil || len(resp.RRset.RRs) != 1 {
			t.Errorf("once Ready: %+v; want the cached answer", resp)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("not answered once Ready")
	}
}
