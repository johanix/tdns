package xfr

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// #1007: the tracker's bookkeeping, apart from a real zone.

// fakeZone is a NotifyZone with nothing behind it.
type fakeZone struct {
	ZoneName    string
	downstreams []string
}

func (z *fakeZone) NotifyName() string                 { return z.ZoneName }
func (z *fakeZone) NotifySOA() dns.RR                  { return nil }
func (z *fakeZone) NotifyKeyFor(string) string         { return NOKEY }
func (z *fakeZone) NotifySources() ([]string, string)  { return nil, "" }
func (z *fakeZone) NotifyRetry() (*int, time.Duration) { return nil, 0 }
func (z *fakeZone) NotifyDownstreams() []string        { return z.downstreams }
func (z *fakeZone) NotifyPrecheck(uint16, []string) (int, error) {
	return dns.RcodeSuccess, nil
}

func soaRequest(zd *fakeZone, targets ...string) NotifyRequest {
	return NotifyRequest{ZoneName: zd.ZoneName, ZoneData: zd, RRtype: dns.TypeSOA, Targets: targets}
}

// startCountingSink runs a receiver that ignores the first drop NOTIFYs (no
// reply at all, as a lost packet looks to the sender) and answers the rest with
// rcode. network is "udp" or "tcp".
func startCountingSink(t *testing.T, network string, drop int32, rcode int) (string, *atomic.Int32) {
	t.Helper()
	var seen atomic.Int32
	handler := dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		if seen.Add(1) <= drop {
			return
		}
		m := new(dns.Msg)
		m.SetRcode(r, rcode)
		_ = w.WriteMsg(m)
	})
	ready := make(chan struct{})
	srv := &dns.Server{Handler: handler, NotifyStartedFunc: func() { close(ready) }}
	var addr string
	if network == "tcp" {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		srv.Listener, addr = l, l.Addr().String()
	} else {
		pc, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		srv.PacketConn, addr = pc, pc.LocalAddr().String()
	}
	go func() { _ = srv.ActivateAndServe() }()
	<-ready
	t.Cleanup(func() { _ = srv.Shutdown() })
	return addr, &seen
}

var errNoAnswer = errors.New("i/o timeout")

func soaKey(zone, target string) notifyKey {
	return notifyKey{zone: zone, target: target, rrtype: dns.TypeSOA}
}

// The wait doubles from the configured interval, up to an hour -- or up to the
// interval itself when that is set longer -- and a long retry list cannot
// overflow it.
func TestNotifyRetryWait(t *testing.T) {
	cases := []struct {
		interval time.Duration
		attempt  int
		want     time.Duration
	}{
		{10 * time.Second, 1, 10 * time.Second},
		{10 * time.Second, 2, 20 * time.Second},
		{10 * time.Second, 5, 160 * time.Second},
		{10 * time.Second, 100, time.Hour},
		{2 * time.Hour, 1, 2 * time.Hour},
		{2 * time.Hour, 5, 2 * time.Hour},
	}
	for _, c := range cases {
		if got := notifyRetryWait(c.interval, c.attempt); got != c.want {
			t.Errorf("notifyRetryWait(%s, %d) = %s, want %s", c.interval, c.attempt, got, c.want)
		}
	}
}

// A newer version that arrives while a send is in flight goes out with the
// ZoneData it came with, not the one the finished send used.
func TestSupersedingNotifyUsesTheNewZoneData(t *testing.T) {
	tr := NewNotifyTracker()
	key := soaKey("a.example.", "192.0.2.1:53")
	old, replacement := &fakeZone{ZoneName: "a.example."}, &fakeZone{ZoneName: "a.example."}
	if !tr.begin(key, old, true) {
		t.Fatal("the first version was not sent")
	}
	if tr.begin(key, replacement, true) {
		t.Fatal("a second send started while one was in flight")
	}
	again, zd := tr.done(key, NotifyAttempt{Rcode: dns.RcodeSuccess}, 5, time.Second, time.Now())
	if !again || zd != replacement {
		t.Errorf("done = (%v, %p), want (true, the replacement %p)", again, zd, replacement)
	}
}

// The schedule hands out resends in time order, and skips one that was moved.
func TestNotifyScheduleFindsTheEarliestResend(t *testing.T) {
	tr := NewNotifyTracker()
	now := time.Now()
	for i, target := range []string{"192.0.2.1:53", "192.0.2.2:53", "192.0.2.3:53"} {
		key := soaKey("a.example.", target)
		tr.begin(key, &fakeZone{ZoneName: "a.example."}, true)
		// 1 is due last, 2 first.
		tr.done(key, NotifyAttempt{Err: errNoAnswer}, 5, time.Duration(3-i)*time.Second, now)
	}
	next, ok := tr.nextDue()
	if !ok || !next.Equal(now.Add(time.Second)) {
		t.Fatalf("nextDue = %s, %v; want the 1s resend", next, ok)
	}
	got := tr.due(now.Add(2500 * time.Millisecond))
	if len(got) != 2 || got[0].key.target != "192.0.2.3:53" || got[1].key.target != "192.0.2.2:53" {
		t.Errorf("due after 2.5s = %v, want 192.0.2.3 then 192.0.2.2", got)
	}
	if got := tr.due(now.Add(2500 * time.Millisecond)); len(got) != 0 {
		t.Errorf("a resend was handed out twice: %v", got)
	}
	// The one left gets an answer before its time: its entry is stale.
	tr.mu.Lock()
	tr.targets[soaKey("a.example.", "192.0.2.1:53")].due = time.Time{}
	tr.mu.Unlock()
	if next, ok := tr.nextDue(); ok {
		t.Errorf("a cancelled resend is still scheduled for %s", next)
	}
}

// A target dropped from the zone's downstreams is forgotten; one with a send in
// flight is forgotten when the send returns.
func TestNotifyRetireForgetsRemovedTargets(t *testing.T) {
	tr := NewNotifyTracker()
	zd := &fakeZone{ZoneName: "a.example."}
	kept, removed, busy := soaKey("a.example.", "192.0.2.1:53"), soaKey("a.example.", "192.0.2.2:53"), soaKey("a.example.", "192.0.2.3:53")
	for _, key := range []notifyKey{kept, removed, busy} {
		tr.begin(key, zd, true)
	}
	tr.done(kept, NotifyAttempt{Rcode: dns.RcodeSuccess}, 5, time.Second, time.Now())
	tr.done(removed, NotifyAttempt{Err: errNoAnswer}, 5, time.Second, time.Now())

	tr.retire("A.example.", dns.TypeSOA, []string{kept.target})
	if got := len(tr.Status("a.example.")); got != 2 {
		t.Fatalf("after retiring, %d targets remain, want the kept and the busy one", got)
	}
	if next, ok := tr.nextDue(); ok {
		t.Errorf("a retired target still has a resend at %s", next)
	}
	tr.done(busy, NotifyAttempt{Rcode: dns.RcodeSuccess}, 5, time.Second, time.Now())
	if st := tr.Status("a.example."); len(st) != 1 || st[0].Target != kept.target {
		t.Errorf("after the busy send returned: %+v", st)
	}
}

// The state of a zone no longer served -- or served by a new ZoneData -- is
// released once at rest; a scheduled resend is left to run its course.
func TestNotifyPruneReleasesZonesNoLongerServed(t *testing.T) {
	tr := NewNotifyTracker()
	served, gone, readded := &fakeZone{ZoneName: "a.example.", downstreams: []string{"192.0.2.1:53"}}, &fakeZone{ZoneName: "b.example."}, &fakeZone{ZoneName: "c.example."}
	retrying := &fakeZone{ZoneName: "d.example."}
	for _, zd := range []*fakeZone{served, gone, readded, retrying} {
		key := soaKey(zd.ZoneName, "192.0.2.1:53")
		tr.begin(key, zd, true)
		a := NotifyAttempt{Rcode: dns.RcodeSuccess}
		if zd == retrying {
			a = NotifyAttempt{Err: errNoAnswer}
		}
		tr.done(key, a, 5, time.Minute, time.Now())
	}
	current := func(zone string) (NotifyZone, bool) {
		switch zone {
		case "a.example.":
			return served, true
		case "c.example.":
			return &fakeZone{ZoneName: zone}, true
		}
		return nil, false
	}
	if n := tr.prune(current); n != 2 {
		t.Errorf("pruned %d targets, want 2 (the deleted zone and the re-added one)", n)
	}
	for zone, want := range map[string]int{"a.example.": 1, "b.example.": 0, "c.example.": 0, "d.example.": 1} {
		if got := len(tr.Status(zone)); got != want {
			t.Errorf("%s: %d targets left, want %d", zone, got, want)
		}
	}
}

// zone desc shows what the target is doing now: a retry scheduled for a new
// version outranks having given up on an old one, and a NOTIFY that could not
// be signed says so.
func TestNotifyStatusStates(t *testing.T) {
	tr := NewNotifyTracker()
	zd := &fakeZone{ZoneName: "a.example."}
	key := soaKey("a.example.", "192.0.2.1:53")
	tr.begin(key, zd, true)
	tr.done(key, NotifyAttempt{Err: errNoAnswer}, 0, time.Second, time.Now())
	if st := tr.Status("a.example.")[0].State; st != "given up" {
		t.Fatalf("after the only try: %q", st)
	}
	tr.begin(key, zd, true)
	tr.done(key, NotifyAttempt{Err: errNoAnswer}, 5, time.Second, time.Now())
	if st := tr.Status("a.example.")[0].State; st != "retrying" {
		t.Errorf("a new version with a resend scheduled shows %q, want retrying", st)
	}
	tr.begin(key, zd, true)
	tr.done(key, NotifyAttempt{SetupErr: errors.New("no such key")}, 5, time.Second, time.Now())
	if st := tr.Status("a.example.")[0].State; st != "cannot sign" {
		t.Errorf("a NOTIFY that could not be signed shows %q", st)
	}
	tr.begin(key, zd, true)
	tr.done(key, NotifyAttempt{Rcode: dns.RcodeRefused}, 5, time.Second, time.Now())
	if s := tr.Status("a.example.")[0]; s.State != "rejected" || s.LastError != "REFUSED" || !s.NextAttempt.IsZero() {
		t.Errorf("a refused NOTIFY shows %q (%q, next %v), want rejected, REFUSED, no resend", s.State, s.LastError, s.NextAttempt)
	}
}

// A send cut off by the end of a Notifier run is due again, whatever the try
// before it found.
func TestNotifyReleasedAfterASetupFailureIsRetrying(t *testing.T) {
	tr := NewNotifyTracker()
	zd := &fakeZone{ZoneName: "a.example."}
	key := soaKey("a.example.", "192.0.2.1:53")
	tr.begin(key, zd, true)
	tr.done(key, NotifyAttempt{SetupErr: errors.New("no such key")}, 5, time.Second, time.Now())
	tr.begin(key, zd, true)
	tr.release()
	if s := tr.Status("a.example.")[0]; s.State != "retrying" || s.NextAttempt.IsZero() {
		t.Errorf("state %q, next %v", s.State, s.NextAttempt)
	}
}

// Requests are held per zone, also when the caller names it only by ZoneData.
func TestNotifyMarkKeepsZonesApart(t *testing.T) {
	tr := NewNotifyTracker()
	zones := []string{"a.example.", "b.example."}
	for _, zone := range zones {
		tr.Mark(NotifyRequest{ZoneData: &fakeZone{ZoneName: zone}, RRtype: dns.TypeSOA, Downstream: true})
	}
	for _, zone := range zones {
		if !tr.TracksDownstreams(zone) {
			t.Errorf("the request for %s is gone", zone)
		}
	}
}

// heldZone holds a send up where it reads the zone's notify sources.
type heldZone struct {
	fakeZone
	entered, release chan struct{}
}

func (z *heldZone) NotifySources() ([]string, string) {
	z.entered <- struct{}{}
	<-z.release
	return nil, ""
}

// What a run hands back to the tracker is no longer being sent: the next run
// would send it beside the old worker.
func TestRunNotifierWaitsForItsSends(t *testing.T) {
	zd := &heldZone{fakeZone: fakeZone{ZoneName: "a.example."}, entered: make(chan struct{}, 4), release: make(chan struct{})}
	addr, _ := startCountingSink(t, "udp", 0, dns.RcodeSuccess)
	q := make(chan NotifyRequest)
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = RunNotifier(context.Background(), NotifierConfig{Security: &Keys{}}, q)
	}()
	q <- NotifyRequest{ZoneName: zd.ZoneName, ZoneData: zd, RRtype: dns.TypeSOA, Targets: []string{addr}}
	<-zd.entered
	close(q)
	select {
	case <-done:
		t.Error("returned with a send under way")
	case <-time.After(200 * time.Millisecond):
	}
	close(zd.release)
	<-done
}

// A burst waits as queued jobs, not goroutines: no more than notifyMaxInFlight
// sends run at once, and a job a caller waits on goes ahead of the rest.
func TestNotifyDispatchIsBounded(t *testing.T) {
	prevTimeout := NotifyTimeout
	NotifyTimeout = 100 * time.Millisecond
	t.Cleanup(func() { NotifyTimeout = prevTimeout })
	addr, _ := startCountingSink(t, "udp", 1000, dns.RcodeSuccess)
	zd := &fakeZone{ZoneName: "example.test."}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	n := &notifier{ctx: ctx, sec: &Keys{}, tracker: NewNotifyTracker(), results: make(chan notifyResult, notifyMaxInFlight)}

	const burst = notifyMaxInFlight + 24
	for i := 0; i < burst; i++ {
		n.launch(notifyJob{zd: zd, rrtype: dns.TypeSOA, target: addr})
	}
	b := &notifyBatch{left: 1}
	n.launch(notifyJob{zd: zd, rrtype: dns.TypeDNSKEY, target: addr, batch: b})
	if n.running != notifyMaxInFlight || len(n.waiting) != burst-notifyMaxInFlight || len(n.urgent) != 1 {
		t.Fatalf("running %d, waiting %d, urgent %d", n.running, len(n.waiting), len(n.urgent))
	}
	// The first send to finish makes room for the waiting caller's job.
	n.finish(<-n.results)
	if len(n.urgent) != 0 || n.running != notifyMaxInFlight {
		t.Errorf("after one finished: running %d, urgent %d; the caller's job should have started", n.running, len(n.urgent))
	}
	for left := burst; left > 0; left-- {
		if n.running > notifyMaxInFlight {
			t.Fatalf("%d sends running at once", n.running)
		}
		n.finish(<-n.results)
	}
	if n.running != 0 || len(n.waiting) != 0 {
		t.Errorf("after the burst: running %d, waiting %d", n.running, len(n.waiting))
	}
}

// The last downstream removed: the publish's empty request retires the zone's
// downstream state, a scheduled resend included, and sends nothing.
func TestNotifyLastDownstreamRemovedRetiresTheTargets(t *testing.T) {
	tr := NewNotifyTracker()
	zd := &fakeZone{ZoneName: "a.example."}
	key := soaKey("a.example.", "192.0.2.1:53")
	tr.begin(key, zd, true)
	tr.done(key, NotifyAttempt{Err: errNoAnswer}, 5, time.Minute, time.Now())
	n := &notifier{ctx: context.Background(), sec: &Keys{}, tracker: tr, results: make(chan notifyResult, 1)}
	n.handle(NotifyRequest{ZoneName: zd.ZoneName, ZoneData: zd, RRtype: dns.TypeSOA}, true)
	if st := tr.Status("a.example."); len(st) != 0 {
		t.Errorf("after the last downstream was removed: %+v", st)
	}
	if n.running != 0 || len(n.waiting) != 0 {
		t.Errorf("an empty request started sends: running %d, waiting %d", n.running, len(n.waiting))
	}
}

// prune drops a downstream target the zone no longer has, scheduled resend
// included, and leaves state that did not come from the downstream set.
func TestNotifyPruneDropsRemovedDownstreams(t *testing.T) {
	tr := NewNotifyTracker()
	zd := &fakeZone{ZoneName: "a.example.", downstreams: []string{"192.0.2.1:53"}}
	kept, removed, other := soaKey("a.example.", "192.0.2.1:53"), soaKey("a.example.", "192.0.2.2:53"), soaKey("a.example.", "192.0.2.9:53")
	tr.begin(kept, zd, true)
	tr.begin(removed, zd, true)
	tr.begin(other, zd, false)
	for _, key := range []notifyKey{kept, removed, other} {
		tr.done(key, NotifyAttempt{Err: errNoAnswer}, 5, time.Minute, time.Now())
	}
	current := func(string) (NotifyZone, bool) { return zd, true }
	if n := tr.prune(current); n != 1 {
		t.Errorf("pruned %d targets, want the removed downstream only", n)
	}
	targets := map[string]bool{}
	for _, st := range tr.Status("a.example.") {
		targets[st.Target] = true
	}
	if !targets[kept.target] || targets[removed.target] || !targets[other.target] {
		t.Errorf("after pruning: %v", targets)
	}
}

// A job queued for a target that was retired while it waited is not sent.
func TestNotifyQueuedJobForARetiredTargetIsDropped(t *testing.T) {
	tr := NewNotifyTracker()
	zd := &fakeZone{ZoneName: "a.example."}
	key := soaKey("a.example.", "192.0.2.2:53")
	tr.begin(key, zd, true)
	tr.retire("a.example.", dns.TypeSOA, nil)
	n := &notifier{ctx: context.Background(), sec: &Keys{}, tracker: tr, results: make(chan notifyResult, 1)}
	if !n.dropStale(&notifyJob{zd: zd, rrtype: dns.TypeSOA, target: key.target}) {
		t.Fatal("a queued job for a retired target was not dropped")
	}
	if len(tr.Status("a.example.")) != 0 {
		t.Error("the retired target's state was kept")
	}
}

// A zone removed while its job waited, and another added under its name before
// the job's turn: what is sent is the added zone's NOTIFY, never the removed's.
func TestNotifyQueuedJobOfARemovedZoneGoesOutForTheAddedOne(t *testing.T) {
	tr := NewNotifyTracker()
	old := &fakeZone{ZoneName: "a.example."}
	added := &fakeZone{ZoneName: "a.example."}
	key := soaKey("a.example.", "192.0.2.2:53")
	if !tr.begin(key, old, true) {
		t.Fatal("setup: no job for the first zone")
	}
	job := notifyJob{zd: old, rrtype: dns.TypeSOA, target: key.target}
	tr.forget(old)
	if tr.begin(key, added, true) {
		t.Fatal("setup: the queued job should stand for the added zone's send")
	}
	n := &notifier{ctx: context.Background(), sec: &Keys{}, tracker: tr, results: make(chan notifyResult, 1)}
	if n.dropStale(&job) {
		t.Fatal("the added zone's NOTIFY was dropped with the removed zone's job")
	}
	if job.zd != added {
		t.Error("the job still sends the removed zone's NOTIFY")
	}
}

// A job whose waiting caller has gone is not sent, and the batch is still
// answered, as a failure.
func TestNotifyJobForAGoneCallerIsDropped(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	zd := &fakeZone{ZoneName: "a.example."}
	resp := make(chan NotifyResponse, 1)
	b := &notifyBatch{req: NotifyRequest{ZoneName: zd.ZoneName, ZoneData: zd, RRtype: dns.TypeCDS, Targets: []string{"192.0.2.1:53"}, Response: resp, Ctx: ctx}, left: 1}
	n := &notifier{ctx: context.Background(), sec: &Keys{}, tracker: NewNotifyTracker(), results: make(chan notifyResult, 1)}
	n.launch(notifyJob{zd: zd, rrtype: dns.TypeCDS, target: "192.0.2.1:53", batch: b})
	if n.running != 0 {
		t.Errorf("a job for a gone caller was sent")
	}
	select {
	case r := <-resp:
		if !r.Error {
			t.Errorf("the batch reported success: %+v", r)
		}
	case <-time.After(time.Second):
		t.Error("the batch was not answered")
	}
}

// The pending set keeps the latest request per zone and never blocks.
func TestNotifyMarkCoalescesPerZone(t *testing.T) {
	tr := NewNotifyTracker()
	zd := &fakeZone{ZoneName: "a.example."}
	tr.Mark(soaRequest(zd, "192.0.2.1:53"))
	tr.Mark(soaRequest(zd, "192.0.2.2:53"))
	tr.Mark(soaRequest(&fakeZone{ZoneName: "b.example."}, "192.0.2.3:53"))
	got := tr.TakePending()
	if len(got) != 2 {
		t.Fatalf("got %d pending requests, want one per zone", len(got))
	}
	for _, r := range got {
		if r.ZoneName == "a.example." && r.Targets[0] != "192.0.2.2:53" {
			t.Errorf("the pending request is not the latest: %v", r.Targets)
		}
	}
	if len(tr.TakePending()) != 0 {
		t.Error("taking the pending set did not empty it")
	}
}

// A negative server-wide notify-retries is ignored.
func TestNegativeServerNotifyRetriesAreIgnored(t *testing.T) {
	minus := -1
	tr := NewNotifyTracker()
	tr.setDefaults(&minus, "")
	if tr.retries != DefaultNotifyRetries {
		t.Errorf("server-wide -1 gave %d retries, want the default", tr.retries)
	}
}

func TestNotifyForgetDropsOnlyThatZonesState(t *testing.T) {
	old := &fakeZone{ZoneName: "example."}
	added := &fakeZone{ZoneName: "example."} // the same name, added again
	tracker := NewNotifyTracker()
	now := time.Now()

	tracker.begin(soaKey("example.", "192.0.2.1:53"), old, true) // waiting for a resend
	tracker.done(soaKey("example.", "192.0.2.1:53"), NotifyAttempt{Err: errNoAnswer}, 5, time.Second, now)
	tracker.begin(soaKey("example.", "192.0.2.2:53"), old, true) // on the wire
	tracker.begin(soaKey("example.", "192.0.2.3:53"), added, true)
	tracker.Mark(soaRequest(old, "192.0.2.1:53"))

	tracker.forget(old)

	if got := tracker.TakePending(); len(got) != 0 {
		t.Errorf("still pending: %v", got)
	}
	if due := tracker.due(now.Add(time.Hour)); len(due) != 0 {
		t.Errorf("still to be resent: %v", due)
	}
	if _, dropped := tracker.dropIfRetired(soaKey("example.", "192.0.2.2:53")); !dropped {
		t.Error("the send on the wire was not retired")
	}
	if got := tracker.Status("example."); len(got) != 1 || got[0].Target != "192.0.2.3:53" {
		t.Errorf("left: %v, want the added zone's target alone", got)
	}

	tracker.Mark(soaRequest(added, "192.0.2.3:53"))
	tracker.forget(old)
	if got := tracker.TakePending(); len(got) != 1 {
		t.Errorf("forgetting the old zone took the added zone's NOTIFY: %v", got)
	}
}

// blockingZone stops in NotifyPrecheck: the Notifier has then taken its request
// and not yet registered the targets.
type blockingZone struct {
	fakeZone
	entered, release chan struct{}
}

func (z *blockingZone) NotifyPrecheck(uint16, []string) (int, error) {
	close(z.entered)
	<-z.release
	return dns.RcodeSuccess, nil
}

// forget must not run in that gap: it would find nothing of the request, which
// would then be sent for a zone that is gone.
func TestNotifyForgetWaitsForADispatchUnderWay(t *testing.T) {
	addr, _ := startCountingSink(t, "udp", 0, dns.RcodeSuccess)
	tracker := NewNotifyTracker()
	z := &blockingZone{fakeZone{ZoneName: "example.", downstreams: []string{addr}}, make(chan struct{}), make(chan struct{})}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = RunNotifier(ctx, NotifierConfig{Tracker: tracker, Security: &Keys{}}, nil)
	}()
	defer func() { cancel(); <-done }()

	tracker.Mark(NotifyRequest{ZoneName: z.ZoneName, ZoneData: z, RRtype: dns.TypeSOA, Targets: []string{addr}, Downstream: true})
	<-z.entered
	forgot := make(chan struct{})
	go func() { tracker.forget(z); close(forgot) }()
	select {
	case <-forgot:
		t.Error("forget returned while the zone's request was on its way in")
	case <-time.After(200 * time.Millisecond):
	}
	close(z.release)
	<-forgot
	for _, s := range tracker.Status(z.ZoneName) {
		if s.State != "sending" {
			t.Errorf("NOTIFY state left after forget: %+v", s)
		}
	}
}

// uncomparableZone is a NotifyZone that == panics on: a value holding a slice.
type uncomparableZone struct {
	*fakeZone
	_ []byte
}

// Such a zone would panic in the tracker, so it is not taken into it.
func TestNotifyUncomparableZoneIsNotTracked(t *testing.T) {
	n := &notifier{ctx: context.Background(), sec: &Keys{}, tracker: NewNotifyTracker(), results: make(chan notifyResult, 1)}
	z := uncomparableZone{fakeZone: &fakeZone{ZoneName: "example."}}
	n.handle(NotifyRequest{ZoneName: z.ZoneName, ZoneData: z, RRtype: dns.TypeSOA, Targets: []string{"192.0.2.1:53"}}, true)
	n.tracker.prune(func(string) (NotifyZone, bool) { return z, true })
	if s := n.tracker.Status(z.ZoneName); len(s) != 0 || n.running != 0 {
		t.Errorf("tracked a zone that cannot be compared: %+v, %d on the wire", s, n.running)
	}
}

// What a run held when it ended is due again: the newer version that was
// waiting for it too, but not a target retired meanwhile.
func TestNotifyReleaseHandsBackWhatTheRunHeld(t *testing.T) {
	tr := NewNotifyTracker()
	zd := &fakeZone{ZoneName: "a.example."}
	cut := soaKey(zd.ZoneName, "192.0.2.1:53")
	superseded := soaKey(zd.ZoneName, "192.0.2.2:53")
	removed := soaKey(zd.ZoneName, "192.0.2.3:53")
	for _, key := range []notifyKey{cut, superseded, removed} {
		tr.begin(key, zd, true)
	}
	tr.begin(superseded, zd, true)
	tr.retire(zd.ZoneName, dns.TypeSOA, []string{cut.target, superseded.target})

	tr.release()

	got := tr.due(time.Now())
	if len(got) != 2 {
		t.Fatalf("due after release = %v, want the two targets still downstream", got)
	}
	for _, job := range got {
		if n := tr.targets[job.key].attempts; n != 1 {
			t.Errorf("%s: attempt %d, want 1: the cut-off send is not a try", job.key.target, n)
		}
	}
	if _, ok := tr.targets[removed]; ok {
		t.Error("a retired target outlived the run")
	}
}

// A tracker outlives a run of the Notifier: what was on the wire when one ended
// is sent by the next, without waiting for a new version.
func TestNotifyNextRunSendsWhatTheLastOneHeld(t *testing.T) {
	addr, seen := startCountingSink(t, "udp", 1, dns.RcodeSuccess)
	tracker := NewNotifyTracker()
	z := &fakeZone{ZoneName: "example.", downstreams: []string{addr}}
	run := func() (stop func()) {
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() {
			defer close(done)
			_ = RunNotifier(ctx, NotifierConfig{Tracker: tracker, Security: &Keys{}}, nil)
		}()
		return func() { cancel(); <-done }
	}
	until := func(what string, ok func() bool) {
		t.Helper()
		for end := time.Now().Add(3 * time.Second); !ok(); time.Sleep(10 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatalf("timed out waiting until %s: %+v", what, tracker.Status(z.ZoneName))
			}
		}
	}

	stop := run()
	tracker.Mark(NotifyRequest{ZoneName: z.ZoneName, ZoneData: z, RRtype: dns.TypeSOA, Targets: []string{addr}, Downstream: true})
	until("the sink has the first NOTIFY", func() bool { return seen.Load() == 1 })
	stop()

	defer run()()
	until("the NOTIFY is answered", func() bool {
		s := tracker.Status(z.ZoneName)
		return len(s) == 1 && s[0].State == "ok"
	})
}

type retryZone struct {
	fakeZone
	retries int
}

func (z *retryZone) NotifyRetry() (*int, time.Duration) { return &z.retries, 0 }

// A negative override is no setting; zero is one.
func TestNotifyPolicyIgnoresNegativeRetries(t *testing.T) {
	tracker := NewNotifyTracker()
	for own, want := range map[int]int{-1: DefaultNotifyRetries, 0: 0, 2: 2} {
		if got, _ := tracker.Policy(&retryZone{retries: own}); got != want {
			t.Errorf("own setting %d: %d retries, want %d", own, got, want)
		}
	}
}
