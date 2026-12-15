package xfr

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"sync"
	"syscall"
	"time"

	"github.com/miekg/dns"
)

// NotifyZone is a zone as the NOTIFY sender sees it. An implementation must be
// comparable, a pointer for instance: the tracker tells one zone's state from
// another's with ==, and keys maps by it. RunNotifier sends nothing it would
// have to track for one that is not.
type NotifyZone interface {
	// NotifyName is the canonical apex name.
	NotifyName() string
	// NotifySOA is a copy of the SOA being served, or nil when there is none.
	NotifySOA() dns.RR
	// NotifyKeyFor is the TSIG key name for a NOTIFY to target.
	NotifyKeyFor(target string) string
	// NotifySources are the addresses to send from, and where they come from.
	NotifySources() (addrs []string, tier string)
	// NotifyRetry are the zone's own resend settings; nil and 0 mean unset.
	NotifyRetry() (retries *int, interval time.Duration)
	// NotifyPrecheck refuses a request that cannot be sent at all.
	NotifyPrecheck(ntype uint16, targets []string) (rcode int, err error)
	// NotifyDownstreams are the zone's downstream NOTIFY targets.
	NotifyDownstreams() []string
}

// NotifierConfig is what RunNotifier needs beside the queue.
type NotifierConfig struct {
	Tracker  *NotifyTracker // nil: resend, but no pending set and no state to show
	Security Security
	// Retries and RetryInterval are the server-wide resend settings; nil and ""
	// keep the defaults.
	Retries       *int
	RetryInterval string
	// Current looks up the zone now served under a name. nil: never prune.
	Current func(zone string) (NotifyZone, bool)
}

// NotifyRequest asks the Notifier to NOTIFY a set of targets about a zone.
type NotifyRequest struct {
	ZoneName string
	ZoneData NotifyZone
	RRtype   uint16
	Targets  []string // []addr:port
	Urgent   bool
	Response chan NotifyResponse
	// Ctx, when set, is the waiting caller's context. A send for the request
	// still queued when it is done is not made: nobody is listening for it.
	Ctx context.Context
	// Downstream marks a publish's NOTIFY to the zone's downstreams, naming
	// the whole downstream set. The pending set holds only those; on the
	// queue, which a daemon without a tracker uses for them, it tells them
	// apart from the rest.
	Downstream bool
}

type NotifyResponse struct {
	Msg      string
	Rcode    int
	Error    bool
	ErrorMsg string
	// EDE carries any Extended DNS Errors returned by the parent's
	// NOTIFY response. On any-success-wins overall outcome, EDE is
	// populated from the first NOERROR target's response (typically
	// empty). On overall failure, EDE is populated from the most
	// recent failing target's response. The rollover engine's
	// parent-rejected category surfaces these for operator
	// diagnostics.
	EDE []dns.EDNS0_EDE
}

// NotifyTimeout bounds one NOTIFY exchange. A variable so a test can shorten
// it; nothing else changes it.
var NotifyTimeout = 5 * time.Second

// notifyMaxInFlight bounds the NOTIFY exchanges on the wire at once.
const notifyMaxInFlight = 16

// notifyPruneInterval is how often the Notifier releases the state of zones it
// no longer serves.
const notifyPruneInterval = 10 * time.Minute

// notifyResponseWait bounds how long an answer waits for a caller that has
// stopped listening; after that it is dropped.
var notifyResponseWait = time.Minute

// RunNotifier drains the NOTIFY queue and sends outbound NOTIFYs, signing each
// with the key its zone names for the target.
//
// It resends a NOTIFY that gets no answer (#1007, RFC 1996 §3.6), with a
// growing interval and a bounded number of tries, per target. The sends run
// beside the loop rather than in it: one exchange can wait out notifyTimeout,
// and a loop that waited on each in turn held every other zone's NOTIFY behind
// one unreachable downstream. See notifier_tracker.go for the per-target state.
//
// Requests come from two places. Downstream NOTIFY(SOA) for a publish arrives
// through the tracker's pending set (NotifyTracker.Mark), which coalesces a
// burst per zone and never drops one. Everything else -- NOTIFY(CDS/CSYNC) to a
// parent, NOTIFY(DNSKEY) to a multi-signer controller -- arrives on the queue.
//
// A request with a Response channel is sent once per target and answered with
// the any-success-wins aggregate, exactly as before. Its caller -- the KSK
// rollover's DS push -- waits on that answer with a deadline and retries on its
// own schedule, so resending here as well would retry twice and outlive the
// caller's deadline. A request without one has nobody to retry it, and is
// resent here.
func RunNotifier(ctx context.Context, cfg NotifierConfig, notifyreqQ <-chan NotifyRequest) error {

	lgDns.Info("NotifierEngine: starting")
	tracker := cfg.Tracker
	if tracker == nil {
		// A program that did not create one still resends; it only has no
		// pending set (its publishes use the queue) and no state to show.
		tracker = NewNotifyTracker()
	}
	tracker.setDefaults(cfg.Retries, cfg.RetryInterval)
	ctx, cancel := context.WithCancel(ctx)
	n := &notifier{
		ctx:     ctx,
		sec:     cfg.Security,
		tracker: tracker,
		results: make(chan notifyResult, notifyMaxInFlight),
	}
	timer := time.NewTimer(time.Hour)
	timer.Stop()
	prune := time.NewTicker(notifyPruneInterval)
	defer prune.Stop()
	// What this run holds when it ends goes back to the tracker, and what an
	// earlier run handed back is due already.
	defer tracker.release()
	// Before that, the sends under way are waited for: the next run would send
	// them beside the old worker. Cancelling does not interrupt one on the wire
	// (see SendNotify), so this can take NotifyTimeout.
	defer func() {
		cancel()
		n.workers.Wait()
	}()
	n.armTimer(timer)

	for {
		select {
		case <-ctx.Done():
			lgDns.Info("NotifierEngine: terminating due to context cancelled")
			return nil
		case nr, ok := <-notifyreqQ:
			if !ok {
				lgDns.Info("NotifierEngine: terminating due to notifyreqQ closed")
				return nil
			}
			n.handle(nr, nr.Downstream)
		case <-tracker.wake:
			tracker.dispatch.Lock() // see forget
			for _, nr := range tracker.TakePending() {
				n.handle(nr, true)
			}
			tracker.dispatch.Unlock()
		case r := <-n.results:
			n.finish(r)
		case <-timer.C:
			n.resendDue()
		case <-prune.C:
			if cfg.Current == nil {
				break
			}
			if gone := tracker.prune(cfg.Current); gone > 0 {
				lgDns.Debug("NotifierEngine: released the NOTIFY state of zones no longer served", "targets", gone)
			}
		}
		n.armTimer(timer)
	}
}

// notifier is the Notifier loop's own state. Only the loop goroutine touches
// it; the tracker it points at has its own lock.
type notifier struct {
	ctx     context.Context
	sec     Security
	tracker *NotifyTracker
	results chan notifyResult
	// running counts the sends on the wire. The rest wait in the two queues,
	// as jobs rather than goroutines, so a burst costs memory per job and no
	// more than notifyMaxInFlight goroutines. urgent holds the jobs a caller
	// waits on, which go first: that caller has a deadline. A tracked target
	// has at most one job queued or running (begin and due see to that), so
	// waiting never holds more jobs than there are targets.
	running int
	workers sync.WaitGroup
	urgent  []notifyJob
	waiting []notifyJob
}

// notifyJob is one NOTIFY to one target. batch is set for a request whose
// caller waits for the aggregate answer; nil for a tracked, resent one.
type notifyJob struct {
	zd     NotifyZone
	rrtype uint16
	target string
	batch  *notifyBatch
}

type notifyResult struct {
	job     notifyJob
	attempt NotifyAttempt
}

// notifyBatch collects the per-target outcomes of one request whose caller is
// waiting for the aggregate.
type notifyBatch struct {
	req  NotifyRequest
	left int
	agg  notifyAggregate
}

// handle starts a request's sends. downstream: it is a publish's NOTIFY to the
// zone's downstreams, from the pending set, naming the whole downstream set.
func (n *notifier) handle(nr NotifyRequest, downstream bool) {
	zd := nr.ZoneData
	if zd == nil {
		return
	}
	// A publish's request carries the zone's whole downstream set, so a
	// target missing from it has been removed: no more resends to it. An empty
	// set -- the last downstream removed -- retires them all, and there is
	// nothing to send.
	if downstream {
		n.tracker.retire(zd.NotifyName(), nr.RRtype, nr.Targets)
		if len(nr.Targets) == 0 {
			return
		}
	}
	lgDns.Info("NotifierEngine: will notify", "zone", zd.NotifyName(), "type", dns.TypeToString[nr.RRtype], "targets", len(nr.Targets))

	if rcode, err := zd.NotifyPrecheck(nr.RRtype, nr.Targets); err != nil {
		if nr.Response != nil {
			n.respond(nr, rcode, nil, err)
		} else {
			lgDns.Warn("NotifierEngine: not sending", "zone", zd.NotifyName(), "err", err)
		}
		return
	}

	if nr.Response != nil {
		b := &notifyBatch{req: nr, left: len(nr.Targets)}
		if b.left == 0 {
			// No target, so no job will finish the batch: answer now, as
			// SendNotify does, rather than leave the caller to its deadline.
			rcode, ede, err := b.agg.result(zd.NotifyName(), nr.RRtype, 0)
			n.respond(nr, rcode, ede, err)
			return
		}
		for _, dst := range nr.Targets {
			n.launch(notifyJob{zd: zd, rrtype: nr.RRtype, target: dst, batch: b})
		}
		return
	}
	// The tracker compares zones with == and keys maps by them. One that cannot
	// be compared would panic there, in the loop every zone's NOTIFY goes
	// through.
	if !reflect.ValueOf(zd).Comparable() {
		lgDns.Error("NotifierEngine: not sending: the NotifyZone is not comparable",
			"zone", zd.NotifyName(), "type", fmt.Sprintf("%T", zd))
		return
	}
	for _, dst := range nr.Targets {
		if n.tracker.begin(notifyKey{zone: zd.NotifyName(), target: dst, rrtype: nr.RRtype}, zd, downstream) {
			n.launch(notifyJob{zd: zd, rrtype: nr.RRtype, target: dst})
		}
	}
}

// launch queues one NOTIFY to send beside the loop; see notifier.running.
func (n *notifier) launch(job notifyJob) {
	if job.batch != nil {
		n.urgent = append(n.urgent, job)
	} else {
		n.waiting = append(n.waiting, job)
	}
	n.pump()
}

// pump starts queued sends while there is room on the wire. Each hands its
// outcome back on n.results.
func (n *notifier) pump() {
	for n.running < notifyMaxInFlight {
		var job notifyJob
		switch {
		case len(n.urgent) > 0:
			job, n.urgent = n.urgent[0], n.urgent[1:]
		case len(n.waiting) > 0:
			job, n.waiting = n.waiting[0], n.waiting[1:]
		default:
			return
		}
		if n.dropStale(&job) {
			continue
		}
		n.running++
		n.workers.Add(1)
		go func() {
			defer n.workers.Done()
			lgDns.Debug("NOTIFY: sending", "type", dns.TypeToString[job.rrtype], "zone", job.zd.NotifyName(), "target", job.target)
			a := NotifyOne(n.ctx, job.zd, n.sec, job.rrtype, job.target)
			select {
			case n.results <- notifyResult{job: job, attempt: a}:
			case <-n.ctx.Done():
			}
		}()
	}
}

// dropStale reports whether a queued job is no longer wanted, and settles it:
// a tracked target retired while its job waited (its state is dropped), or a
// waiting caller that has gone (its slot in the batch counts as failed, so the
// batch still completes). A tracked job still wanted is given the zone its
// target was last told about.
func (n *notifier) dropStale(job *notifyJob) bool {
	if b := job.batch; b != nil {
		ctx := b.req.Ctx
		if ctx == nil || ctx.Err() == nil {
			return false
		}
		n.settle(*job, NotifyAttempt{Err: fmt.Errorf("not sent: the caller stopped waiting: %w", ctx.Err())})
		return true
	}
	zd, dropped := n.tracker.dropIfRetired(notifyKey{zone: job.zd.NotifyName(), target: job.target, rrtype: job.rrtype})
	if zd != nil {
		job.zd = zd
	}
	return dropped
}

func (n *notifier) finish(r notifyResult) {
	n.running--
	defer n.pump()
	n.settle(r.job, r.attempt)
}

// settle records one job's outcome: in its batch, or in the tracker.
func (n *notifier) settle(job notifyJob, attempt NotifyAttempt) {
	if b := job.batch; b != nil {
		b.agg.add(job.zd.NotifyName(), job.target, job.rrtype, attempt)
		b.left--
		if b.left == 0 {
			rcode, ede, err := b.agg.result(job.zd.NotifyName(), job.rrtype, len(b.req.Targets))
			n.respond(b.req, rcode, ede, err)
		}
		return
	}
	retries, interval := n.tracker.Policy(job.zd)
	key := notifyKey{zone: job.zd.NotifyName(), target: job.target, rrtype: job.rrtype}
	// The newer version goes out with the ZoneData it came with, not the one
	// this send used: the zone may have been replaced in between.
	if again, zd := n.tracker.done(key, attempt, retries, interval, time.Now()); again {
		n.launch(notifyJob{zd: zd, rrtype: job.rrtype, target: job.target})
	}
}

// respond hands a waiting caller its answer. At once when the caller's channel
// has room; otherwise from its own goroutine, for at most notifyResponseWait:
// the caller may have stopped listening (its deadline passed), and neither the
// loop nor that goroutine may wait on it for ever.
func (n *notifier) respond(nr NotifyRequest, rcode int, ede []dns.EDNS0_EDE, err error) {
	resp := NotifyResponse{Rcode: rcode, EDE: ede}
	if err != nil {
		resp.Error = true
		resp.ErrorMsg = err.Error()
	} else {
		resp.Msg = "OK"
	}
	select {
	case nr.Response <- resp:
		return
	default:
	}
	go func() {
		wait := time.NewTimer(notifyResponseWait)
		defer wait.Stop()
		select {
		case nr.Response <- resp:
		case <-wait.C:
			lgDns.Warn("NotifierEngine: nobody took the NOTIFY response; dropped", "zone", nr.ZoneName)
		case <-n.ctx.Done():
			lgDns.Warn("NotifierEngine: context cancelled while sending NOTIFY response", "zone", nr.ZoneName)
		}
	}()
}

func (n *notifier) resendDue() {
	for _, job := range n.tracker.due(time.Now()) {
		n.launch(notifyJob{zd: job.zd, rrtype: job.key.rrtype, target: job.key.target})
	}
}

func (n *notifier) armTimer(timer *time.Timer) {
	if !timer.Stop() {
		select {
		case <-timer.C:
		default:
		}
	}
	if next, ok := n.tracker.nextDue(); ok {
		timer.Reset(max(time.Until(next), 0))
	}
}

// SendNotify sends NOTIFY to every target and aggregates with
// any-success-wins semantics. On a successful overall outcome (at
// least one target NOERROR), the returned rcode is NOERROR and EDE
// is populated from the first NOERROR target's response (typically
// empty). On overall failure, the returned rcode is the rcode of the
// most recent failing target's response (or SERVFAIL with err if
// every target's transport failed) and EDE comes from that target's
// response. err is non-nil only when no target produced a usable
// response at all (transport-level failure across the board).
//
// One attempt per target, in turn, and no resend: the Notifier does that, for
// the requests it owns. This is the synchronous form, for a caller that wants
// the answer in hand.
//
// ctx bounds the per-target loop, but does NOT interrupt a send already on the
// wire. On daemon shutdown the loop stops at the next iteration boundary --
// each target is preceded by a ctx.Err() check -- while whichever send is in
// flight runs to completion.
//
// The distinction is not pedantic and this comment used to get it wrong, by
// claiming the loop also exits "via ExchangeContext returning early".
// ExchangeContext hands the context to the dial and then uses only
// ctx.Deadline() to tighten the socket deadlines; it never watches ctx.Done().
// The client's Timeout (notifyTimeout) bounds the wait instead.
//
// Bounded and short, so it is a known cost rather than a hang. Interrupting it
// would mean closing the connection on cancellation, as SendUpdate does via
// exchangeCancellable in childsync_utils.go.
func SendNotify(ctx context.Context, zd NotifyZone, sec Security, ntype uint16, targets []string) (int, []dns.EDNS0_EDE, error) {
	if rcode, err := zd.NotifyPrecheck(ntype, targets); err != nil {
		return rcode, nil, err
	}

	var agg notifyAggregate
	for i, dst := range targets {
		// Honor cancellation between targets so daemon shutdown
		// doesn't block for len(targets)*Timeout.
		if err := ctx.Err(); err != nil {
			lgDns.Warn("NOTIFY: context cancelled, aborting remaining targets", "zone", zd.NotifyName(), "remaining", len(targets)-i, "err", err)
			break
		}
		lgDns.Info("NOTIFY: sending", "type", dns.TypeToString[ntype], "zone", zd.NotifyName(), "target", dst)
		agg.add(zd.NotifyName(), dst, ntype, NotifyOne(ctx, zd, sec, ntype, dst))
	}
	return agg.result(zd.NotifyName(), ntype, len(targets))
}

// NotifyAttempt is the outcome of one NOTIFY to one target.
type NotifyAttempt struct {
	Rcode int
	EDE   []dns.EDNS0_EDE
	// Err: no usable reply -- a timeout or a network error. Worth resending.
	Err error
	// SetupErr: the message could not be signed, so nothing was sent. A
	// configuration error; resending changes nothing.
	SetupErr error
	OverTCP  bool
}

// NotifyOne sends one NOTIFY to one target. An ICMP port unreachable on UDP
// (ECONNREFUSED on the connected socket) is answered with one immediate try over
// TCP, as BIND does: the receiver may listen on TCP alone, and a refusal is not
// a lost packet that waiting would cure.
func NotifyOne(ctx context.Context, zd NotifyZone, sec Security, ntype uint16, dst string) NotifyAttempt {
	a := NotifyOneOver(ctx, zd, sec, ntype, dst, "udp")
	if a.Err != nil && errors.Is(a.Err, syscall.ECONNREFUSED) {
		lgDns.Debug("NOTIFY: refused over UDP; retrying over TCP", "zone", zd.NotifyName(), "target", dst)
		a = NotifyOneOver(ctx, zd, sec, ntype, dst, "tcp")
		a.OverTCP = true
	}
	return a
}

// NotifyOneOver builds, signs and sends one NOTIFY over network. Built afresh
// for every attempt: a resend needs a new TSIG time stamp (a reused one goes
// stale and is refused as BADTIME) and the SOA as served now.
func NotifyOneOver(ctx context.Context, zd NotifyZone, sec Security, ntype uint16, dst, network string) NotifyAttempt {
	m := NotifyMsg(zd, ntype)

	// Sign the NOTIFY with the matching notify-peer's key (NOKEY => unsigned).
	provider, serr := SignForPeer(m, zd.NotifyKeyFor(dst), sec)
	if serr != nil {
		return NotifyAttempt{SetupErr: serr}
	}
	if network == "udp" {
		DropOversizedNotifySOA(m, zd.NotifyName())
	}
	c := &dns.Client{Net: network, Timeout: NotifyTimeout, TsigProvider: provider}
	bindNotifySrc(ctx, zd, c, dst)

	lgDns.Debug("sending NOTIFY message", "msg", m.String())

	res, _, err := c.ExchangeContext(ctx, m, dst)
	if err != nil {
		return NotifyAttempt{Err: err}
	}
	return NotifyAttempt{Rcode: res.Rcode, EDE: extractEDEFromMsg(res)}
}

// bindNotifySrc makes c send from the zone's notify sources, its effective
// transfer source (#1062). AXFR and the SOA
// probe bind it since #409; NOTIFY did not, so on a host with more than one
// address it left from whichever address the kernel chose, and a downstream
// whose allow-notify names the published address refused it. The downstream
// then caught up only at its next SOA refresh.
//
// The pick is bindClientSrc's, so it is the probe's: per address family, UDP
// or TCP as c.Net already says, and a family with no configured source leaves
// c unbound. No transfer-src at all leaves c as it was.
func bindNotifySrc(ctx context.Context, zd NotifyZone, c *dns.Client, dst string) {
	srcs, tier := zd.NotifySources()
	if len(srcs) == 0 {
		return
	}
	// A hostname target is resolved to learn its family. Bound that lookup by
	// the exchange's own budget, so a slow resolver cannot hold the send longer
	// than an unanswered NOTIFY would.
	bctx, cancel := context.WithTimeout(ctx, NotifyTimeout)
	defer cancel()
	if src := BindClientSrc(bctx, c, dst, srcs); src != nil {
		lgDns.Debug("NOTIFY: binding source address", "zone", zd.NotifyName(), "target", dst,
			"src", src.String(), "net", c.Net, "from", tier)
		return
	}
	// Not an error: naming only one family must not break every target in the
	// other. But the NOTIFY then leaves from the kernel's choice, which is what
	// transfer-src is there to prevent, so say so.
	lgDns.Warn("NOTIFY: no configured transfer-src matches this target's family; sending unbound",
		"zone", zd.NotifyName(), "target", dst, "configured", srcs, "from", tier)
}

// notifyAggregate folds per-target outcomes into SendNotify's any-success-wins
// answer. See SendNotify for the contract.
type notifyAggregate struct {
	successCount      int
	firstSuccessEDE   []dns.EDNS0_EDE
	lastFailRcode     int
	lastFailEDE       []dns.EDNS0_EDE
	haveLastFailRcode bool
	lastSetupErr      error
	attemptedTargets  int
}

func (g *notifyAggregate) add(zone, dst string, ntype uint16, a NotifyAttempt) {
	switch {
	case a.SetupErr != nil:
		lgDns.Error("NOTIFY: TSIG sign setup failed, skipping target", "zone", zone, "target", dst, "err", a.SetupErr)
		g.lastSetupErr = a.SetupErr
		return
	case a.Err != nil:
		g.attemptedTargets++
		lgDns.Warn("NOTIFY: dns.Exchange failed, trying next target", "target", dst, "type", dns.TypeToString[ntype], "err", a.Err)
		return
	}
	g.attemptedTargets++
	if a.Rcode != dns.RcodeSuccess {
		lgDns.Warn("NOTIFY: bad rcode from target", "target", dst, "rcode", dns.RcodeToString[a.Rcode])
		g.lastFailRcode = a.Rcode
		g.lastFailEDE = a.EDE
		g.haveLastFailRcode = true
		return
	}
	lgDns.Debug("NOTIFY: got NOERROR back", "target", dst)
	if g.successCount == 0 {
		g.firstSuccessEDE = a.EDE
	}
	g.successCount++
}

func (g *notifyAggregate) result(zone string, ntype uint16, total int) (int, []dns.EDNS0_EDE, error) {
	if g.successCount == 0 {
		if g.haveLastFailRcode {
			// Parent replied — just with a non-NOERROR rcode. Return
			// the rcode/EDE without an error: this is "parent
			// rejected" (parent-rejected category), not "transport
			// failed". The caller categorises from the rcode and
			// EDE; making this an error would force the rollover
			// engine into the transport bucket and lose the EDE
			// context that's the whole point of Phase 4 plumbing.
			return g.lastFailRcode, g.lastFailEDE, nil
		}
		// No target was attempted at all because every one's TSIG sign setup failed
		// (e.g. an unknown key): surface that real cause rather than a generic "no
		// response". If at least one target WAS attempted (signed) but failed
		// transport, fall through to the no-response error below.
		if g.attemptedTargets == 0 && g.lastSetupErr != nil {
			return dns.RcodeServerFailure, nil, fmt.Errorf("TSIG setup failed for NOTIFY target(s): %w", g.lastSetupErr)
		}
		// No response from any target at all → genuine transport
		// failure. err is non-nil only on this branch.
		return dns.RcodeServerFailure, nil, fmt.Errorf("error: no response from any NOTIFY target to NOTIFY(%q)", dns.TypeToString[ntype])
	}
	lgDns.Info("NOTIFY: successfully sent", "type", dns.TypeToString[ntype], "zone", zone, "succeeded", g.successCount, "total", total)
	return dns.RcodeSuccess, g.firstSuccessEDE, nil
}

// NotifyMsg builds the NOTIFY for ntype, unsigned.
//
// A NOTIFY(SOA) carries the SOA being served (RFC 1996 §3.7). It is optional
// in the RFC and required here: without it the receiver cannot tell whether it
// already holds that serial, so it always queries back, and BIND logs "no
// serial" for every NOTIFY. It is a copy (notifySOA), and goes in before the
// TSIG stamp, so the signature covers it. The other NOTIFY types carry
// nothing: their receiver fetches and validates the RRset itself.
func NotifyMsg(zd NotifyZone, ntype uint16) *dns.Msg {
	m := new(dns.Msg)
	m.SetNotify(zd.NotifyName())
	m.Question = []dns.Question{{Name: zd.NotifyName(), Qtype: ntype, Qclass: dns.ClassINET}}
	if ntype == dns.TypeSOA {
		if soa := zd.NotifySOA(); soa != nil {
			m.Answer = []dns.RR{soa}
		} else {
			lgDns.Debug("NOTIFY: no published SOA to include", "zone", zd.NotifyName())
		}
	}
	return m
}

// NotifyTsigMACRoom is the room left for a TSIG MAC when sizing a signed
// NOTIFY: the TSIG record is attached before sending but its MAC is computed
// as the message is packed, and SHA-512's is the largest.
const NotifyTsigMACRoom = 64

// DropOversizedNotifySOA leaves the SOA out of a NOTIFY that would not fit in
// the 512 octets a UDP message without EDNS may use (RFC 1035 §4.2.1). The SOA
// is only a hint, and a NOTIFY without it is still a NOTIFY. Called after the
// TSIG record is attached, so its size is counted; room for its MAC is added
// only when there is one.
func DropOversizedNotifySOA(m *dns.Msg, zone string) {
	if len(m.Answer) == 0 {
		return
	}
	size := m.Len()
	if m.IsTsig() != nil {
		size += NotifyTsigMACRoom
	}
	if size > dns.MinMsgSize {
		lgDns.Info("NOTIFY: leaving out the SOA, which would take the message past 512 octets",
			"zone", zone, "size", size)
		m.Answer = nil
	}
}

// extractEDEFromMsg pulls every EDNS0_EDE option out of a DNS message's
// OPT record and returns them as typed values. Returns nil when the
// message has no OPT or no EDEs.
func extractEDEFromMsg(msg *dns.Msg) []dns.EDNS0_EDE {
	if msg == nil {
		return nil
	}
	opt := msg.IsEdns0()
	if opt == nil {
		return nil
	}
	var out []dns.EDNS0_EDE
	for _, o := range opt.Option {
		if e, ok := o.(*dns.EDNS0_EDE); ok && e != nil {
			out = append(out, *e)
		}
	}
	return out
}
