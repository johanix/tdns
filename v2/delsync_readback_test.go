package tdns

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/johanix/tdns/v2/cache"
	imrcore "github.com/johanix/tdns/v2/imr"
	"github.com/miekg/dns"
)

// #1158: an UPDATE the parent applies, and answers after the sender's read
// timeout, is applied. The sender resent it, the parent answered the resend's
// delete NXRRSET (the record was gone), and the sender took that for a refusal.

// parentMode is what a fake parent does with UPDATEs.
type parentMode int

const (
	// parentLate applies the first UPDATE at once and answers it after
	// firstAnswerAfter. Every later UPDATE is applied and answered at once.
	parentLate parentMode = iota
	// parentFirstHangs receives the first UPDATE, applies nothing and never
	// answers. Every later UPDATE is applied and answered at once.
	parentFirstHangs
	// parentHangs receives every UPDATE, applies none and answers none.
	parentHangs
)

type lateParent struct {
	addr             string
	mode             parentMode
	firstAnswerAfter time.Duration

	mu      sync.Mutex
	ns      []dns.RR // the NS RRset it holds for child.example.
	updates int
	queries int
	// queryDelay is how long it waits before it answers a query.
	queryDelay time.Duration
	// onQuery, if set, is called when a query arrives, before it is answered.
	onQuery func()
	done    chan struct{}
}

// startLateParent serves UPDATE and queries over TCP and UDP on one address, the
// way a parent does. Its UDP answers are cut to the size a real server's would
// be, TC bit and all.
func startLateParent(t *testing.T, mode parentMode, firstAnswerAfter time.Duration, ns ...string) *lateParent {
	t.Helper()
	p := &lateParent{mode: mode, firstAnswerAfter: firstAnswerAfter, done: make(chan struct{})}
	for _, s := range ns {
		p.ns = append(p.ns, readbackNS(t, s))
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp: %v", err)
	}
	pc, err := net.ListenPacket("udp", ln.Addr().String())
	if err != nil {
		ln.Close()
		t.Fatalf("listen udp: %v", err)
	}
	p.addr = ln.Addr().String()

	var started sync.WaitGroup
	for _, srv := range []*dns.Server{
		{Listener: ln, Net: "tcp", MsgAcceptFunc: MsgAcceptFunc, Handler: dns.HandlerFunc(p.serve)},
		{PacketConn: pc, Net: "udp", MsgAcceptFunc: MsgAcceptFunc, Handler: dns.HandlerFunc(p.serve)},
	} {
		started.Add(1)
		srv.NotifyStartedFunc = started.Done
		go func() { _ = srv.ActivateAndServe() }()
		t.Cleanup(func() { _ = srv.Shutdown() })
	}
	started.Wait()
	// Closed before the servers shut down (cleanups run last-in first), so a
	// handler waiting to answer does not hold the shutdown.
	t.Cleanup(func() { close(p.done) })
	return p
}

func readbackNS(t *testing.T, s string) dns.RR {
	t.Helper()
	rr, err := dns.NewRR("child.example. 3600 IN NS " + s)
	if err != nil {
		t.Fatalf("NewRR(%s): %v", s, err)
	}
	return rr
}

func (p *lateParent) held() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	var out []string
	for _, rr := range p.ns {
		out = append(out, rr.(*dns.NS).Ns)
	}
	return out
}

func (p *lateParent) serve(w dns.ResponseWriter, r *dns.Msg) {
	m := new(dns.Msg)
	m.SetReply(r)
	if r.Opcode != dns.OpcodeUpdate {
		p.mu.Lock()
		p.queries++
		// A referral, as a parent answers for any name at or below a delegation.
		m.Ns = append(m.Ns, p.ns...)
		delay, hook := p.queryDelay, p.onQuery
		p.mu.Unlock()
		if hook != nil {
			hook()
		}
		if delay > 0 {
			select {
			case <-time.After(delay):
			case <-p.done:
				return
			}
		}
		if _, udp := w.RemoteAddr().(*net.UDPAddr); udp {
			size := dns.MinMsgSize
			if opt := r.IsEdns0(); opt != nil {
				size = int(opt.UDPSize())
			}
			m.Truncate(size)
		}
		_ = w.WriteMsg(m)
		return
	}

	p.mu.Lock()
	p.updates++
	n := p.updates
	hang := p.mode == parentHangs || (p.mode == parentFirstHangs && n == 1)
	if !hang {
		m.Rcode = p.applyLocked(r.Ns)
	}
	p.mu.Unlock()

	if hang {
		<-p.done
		return
	}
	if n == 1 && p.mode == parentLate {
		select {
		case <-time.After(p.firstAnswerAfter):
		case <-p.done:
			return
		}
	}
	_ = w.WriteMsg(m)
}

// applyLocked applies an UPDATE's NS records the way a tdns parent does: a
// delete of a record it does not hold refuses the whole UPDATE with NXRRSET
// (#843), and nothing in it is applied.
func (p *lateParent) applyLocked(update []dns.RR) int {
	held := func(rr dns.RR) bool { return recordIn(p.ns, rr) }
	for _, rr := range update {
		if rr.Header().Class == dns.ClassNONE && !held(rr) {
			return dns.RcodeNXRrset
		}
	}
	for _, rr := range update {
		switch rr.Header().Class {
		case dns.ClassNONE:
			var keep []dns.RR
			for _, have := range p.ns {
				if !sameRecord(have, rr) {
					keep = append(keep, have)
				}
			}
			p.ns = keep
		case dns.ClassINET:
			if !held(rr) {
				p.ns = append(p.ns, inClassIN(rr))
			}
		}
	}
	return dns.RcodeSuccess
}

func readBackChild(p *lateParent) *ZoneData {
	zd := &ZoneData{ZoneName: "child.example.", Logger: log.New(io.Discard, "", 0)}
	zd.SetParent("example.")
	zd.ParentServers = []string{p.addr}
	return zd
}

// deleteNS is the child's UPDATE deleting the given nameservers.
func deleteNS(t *testing.T, ns ...string) *dns.Msg {
	t.Helper()
	var removes []dns.RR
	for _, s := range ns {
		removes = append(removes, readbackNS(t, s))
	}
	m, err := CreateChildUpdate("example.", "child.example.", nil, removes)
	if err != nil {
		t.Fatalf("CreateChildUpdate: %v", err)
	}
	return m
}

func withReadTimeout(t *testing.T, d time.Duration) {
	t.Helper()
	prev := updateReadTimeout
	updateReadTimeout = d
	t.Cleanup(func() { updateReadTimeout = prev })
}

// The case of the issue, through the sender the parent-first delete uses: the
// parent applies the delete and answers 3 s later, past the library's 2 s
// default read timeout. The delete is confirmed, and the parent was sent it
// once.
func TestDeleteTheParentAnswersLateIsConfirmed(t *testing.T) {
	p := startLateParent(t, parentLate, 3*time.Second, "ns1.child.example.", "tmp.example.")

	const zone = "child.example."
	kdb := newTestKeyDB(t)
	generateSig0Key(t, kdb, zone, Sig0StateActive)
	zd := &ZoneData{ZoneName: zone, KeyDB: kdb, Logger: log.New(io.Discard, "", 0)}
	zd.SetParent("example.")
	zd.ParentServers = []string{p.addr}

	status := DelegationSyncStatus{NsRemoves: []dns.RR{readbackNS(t, "tmp.example.")}}
	msg, rcode, ur, err := zd.sendDelegationUpdate(context.Background(), kdb, status,
		&DsyncTarget{Name: "update.example.", Addresses: []string{p.addr}}, UpdateModeDelta,
		parentFirstUpdateAttempts, parentFirstUpdateDelay)
	if err != nil {
		t.Fatalf("a delete the parent applied was reported as not confirmed: %v", err)
	}
	if rcode != dns.RcodeSuccess || ur.Rcode != dns.RcodeSuccess {
		t.Errorf("rcode = %s, ur.Rcode = %s, want NOERROR", dns.RcodeToString[int(rcode)], dns.RcodeToString[ur.Rcode])
	}
	if got := p.held(); len(got) != 1 || got[0] != "ns1.child.example." {
		t.Errorf("the parent holds %v, want only ns1.child.example.", got)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.updates != 1 {
		t.Errorf("the parent was sent %d UPDATEs, want 1 (%s)", p.updates, msg)
	}
}

// With the read timeout short enough to fire, the parent's NXRRSET to the
// resend is the delete's own result: the parent serves the delegation the UPDATE
// asked for, so it is confirmed -- without taking the NXRRSET for a refusal.
func TestNXRRSETToAResendAfterATimeoutIsReadBack(t *testing.T) {
	withReadTimeout(t, 300*time.Millisecond)
	p := startLateParent(t, parentLate, 2*time.Second, "ns1.child.example.", "tmp.example.")
	zd := readBackChild(p)

	rcode, ur, err := zd.sendUpdateAttempts(context.Background(), deleteNS(t, "tmp.example."),
		"example.", []string{p.addr}, 2, time.Millisecond)
	if err != nil {
		t.Fatalf("a delete the parent applied was reported as failed: %v", err)
	}
	if rcode != dns.RcodeSuccess || ur.Rcode != dns.RcodeSuccess || ur.EDEFound {
		t.Errorf("rcode = %s, ur = %+v, want NOERROR with the NXRRSET dropped", dns.RcodeToString[rcode], ur)
	}
	if !ur.readBack {
		t.Error("the result does not say it was confirmed by reading the parent")
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.updates != 2 || p.queries == 0 {
		t.Errorf("updates = %d, queries = %d, want the resend and a read of the parent", p.updates, p.queries)
	}
}

// When every attempt goes unanswered, the UPDATE is not reported as failed
// before what the parent serves has been read.
func TestUnansweredAttemptsReadTheParentBeforeFailing(t *testing.T) {
	withReadTimeout(t, 300*time.Millisecond)

	t.Run("the parent applied it", func(t *testing.T) {
		p := startLateParent(t, parentLate, 2*time.Second, "ns1.child.example.", "tmp.example.")
		_, ur, err := readBackChild(p).sendUpdateAttempts(context.Background(), deleteNS(t, "tmp.example."),
			"example.", []string{p.addr}, 1, time.Millisecond)
		if err != nil || !ur.readBack {
			t.Fatalf("err = %v, readBack = %v, want the late apply confirmed", err, ur.readBack)
		}
	})

	t.Run("the parent did not apply it", func(t *testing.T) {
		p := startLateParent(t, parentHangs, 0, "ns1.child.example.", "tmp.example.")
		_, ur, err := readBackChild(p).sendUpdateAttempts(context.Background(), deleteNS(t, "tmp.example."),
			"example.", []string{p.addr}, 2, time.Millisecond)
		if !errors.Is(err, ErrUpdateUnreachable) || ur.readBack {
			t.Fatalf("err = %v, readBack = %v, want the unanswered UPDATE reported as failed", err, ur.readBack)
		}
	})
}

// An NXRRSET after an unanswered attempt is still a refusal when the parent does
// not serve what the UPDATE asked for. Two deletes, one of a record the parent
// never held: it refuses the whole UPDATE, the first attempt never arrived, and
// the other record is still there. "NXRRSET means the records are gone" would
// have called this applied.
func TestNXRRSETAfterATimeoutIsARefusalWhenTheParentStillHoldsTheRecord(t *testing.T) {
	withReadTimeout(t, 300*time.Millisecond)
	p := startLateParent(t, parentFirstHangs, 0, "ns1.child.example.", "tmp.example.")

	_, ur, err := readBackChild(p).sendUpdateAttempts(context.Background(), deleteNS(t, "tmp.example.", "never.example."),
		"example.", []string{p.addr}, 2, time.Millisecond)
	if err == nil || !strings.Contains(err.Error(), "NXRRSET") || ur.readBack {
		t.Fatalf("err = %v, readBack = %v, want the NXRRSET refusal", err, ur.readBack)
	}
	if got := p.held(); len(got) != 2 {
		t.Errorf("the parent holds %v, want both nameservers", got)
	}
}

// An NXRRSET with no attempt before it unanswered is the parent's answer and
// nothing else: no read of the parent, and the refusal stands.
func TestNXRRSETWithoutATimeoutIsARefusal(t *testing.T) {
	p := startLateParent(t, parentLate, 0, "ns1.child.example.")

	_, ur, err := readBackChild(p).sendUpdateAttempts(context.Background(), deleteNS(t, "tmp.example."),
		"example.", []string{p.addr}, 2, time.Millisecond)
	if err == nil || !strings.Contains(err.Error(), "NXRRSET") || ur.readBack {
		t.Fatalf("err = %v, readBack = %v, want the NXRRSET refusal", err, ur.readBack)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.queries != 0 {
		t.Errorf("the parent was read %d times for an answer that settled the matter", p.queries)
	}
}

// A parent that cannot be read leaves the outcome unknown, and says so; it does
// not turn the unanswered attempt into a refusal, nor into a success.
func TestUnreadableParentLeavesTheOutcomeUnknown(t *testing.T) {
	withReadTimeout(t, 300*time.Millisecond)
	p := startLateParent(t, parentLate, 2*time.Second, "ns1.child.example.", "tmp.example.")
	zd := readBackChild(p)
	dead, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	zd.ParentServers = []string{dead.LocalAddr().String()}
	dead.Close()

	_, ur, err := zd.sendUpdateAttempts(context.Background(), deleteNS(t, "tmp.example."),
		"example.", []string{p.addr}, 2, time.Millisecond)
	if !errors.Is(err, errUpdateOutcomeUnknown) || ur.readBack {
		t.Fatalf("err = %v, readBack = %v, want an unknown outcome", err, ur.readBack)
	}
}

func TestParentServesUpdate(t *testing.T) {
	p := startLateParent(t, parentLate, 0, "ns1.child.example.", "ns2.child.example.")
	zd := readBackChild(p)

	replace := func(ns ...string) []dns.RR {
		var set []dns.RR
		for _, s := range ns {
			set = append(set, readbackNS(t, s))
		}
		m, err := CreateChildReplaceUpdate("example.", "child.example.", set, nil, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		// The NS part of the replace: this compares the NS RRset. The glue deletes
		// the replace form adds for in-bailiwick names are read as glue is
		// (TestReadBackOfGlueIsOnlyWhatTheReferralShows).
		return nsPart(m.Ns)
	}
	for _, c := range []struct {
		name    string
		update  []dns.RR
		applied bool
	}{
		{"replace with what it holds", replace("ns1.child.example.", "ns2.child.example."), true},
		{"replace with a nameserver it lacks", replace("ns1.child.example.", "ns3.child.example."), false},
		{"replace with fewer", replace("ns1.child.example."), false},
		{"delete one it lacks", deleteNS(t, "ns3.child.example.").Ns, true},
		{"delete one it holds", deleteNS(t, "ns2.child.example.").Ns, false},
	} {
		applied, detail, err := zd.parentServesUpdate(context.Background(), c.update)
		if err != nil || applied != c.applied {
			t.Errorf("%s: applied = %v (%s), err = %v, want %v", c.name, applied, detail, err, c.applied)
		}
	}
}

// bigDelegation is a delegation too large for a 512-byte UDP answer, with the
// nameserver a test deletes last: what a truncated answer drops first.
func bigDelegation() (ns []string, last string) {
	for i := 0; i < 30; i++ {
		ns = append(ns, fmt.Sprintf("ns%02d.a-long-nameserver-label-for-the-test.child.example.", i))
	}
	last = "tmp.example."
	return append(ns, last), last
}

// nsPart keeps the NS records of an update section.
func nsPart(rrs []dns.RR) []dns.RR {
	var ns []dns.RR
	for _, rr := range rrs {
		if rr.Header().Rrtype == dns.TypeNS {
			ns = append(ns, rr)
		}
	}
	return ns
}

// A delegation that does not fit a UDP answer comes back from UDP without the
// records that did not fit, and a record missing from the answer is not a
// record the parent deleted. The read-back goes over TCP and sees all of it.
func TestReadBackOfADelegationLargerThanAUDPAnswer(t *testing.T) {
	ns, last := bigDelegation()

	t.Run("a record the parent still holds is not taken for deleted", func(t *testing.T) {
		p := startLateParent(t, parentHangs, 0, ns...)
		applied, detail, err := readBackChild(p).parentServesUpdate(context.Background(), deleteNS(t, last).Ns)
		if err != nil || applied {
			t.Fatalf("applied = %v (%s), err = %v, want the delete not applied: the parent holds %s", applied, detail, err, last)
		}
	})

	t.Run("a record the parent deleted is", func(t *testing.T) {
		p := startLateParent(t, parentHangs, 0, ns[:len(ns)-1]...)
		applied, detail, err := readBackChild(p).parentServesUpdate(context.Background(), deleteNS(t, last).Ns)
		if err != nil || !applied {
			t.Fatalf("applied = %v (%s), err = %v, want the delete applied", applied, detail, err)
		}
	})

	t.Run("a replace is compared with the whole delegation", func(t *testing.T) {
		p := startLateParent(t, parentHangs, 0, ns...)
		var set []dns.RR
		for _, s := range ns {
			set = append(set, readbackNS(t, s))
		}
		m, err := CreateChildReplaceUpdate("example.", "child.example.", set, nil, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		// The NS part of the replace: what is compared here is the delegation read
		// over TCP. The glue deletes the replace form adds for these in-bailiwick
		// names are read as glue is (TestReadBackOfGlueIsOnlyWhatTheReferralShows).
		applied, detail, err := readBackChild(p).parentServesUpdate(context.Background(), nsPart(m.Ns))
		if err != nil || !applied {
			t.Fatalf("applied = %v (%s), err = %v, want the whole delegation seen", applied, detail, err)
		}
	})
}

// startNotTheParent serves an empty NOERROR to every query, with no AA bit and
// no referral: what a nameserver that is not the parent's can answer.
func startNotTheParent(t *testing.T) string {
	t.Helper()
	return startAnswering(t, func(dns.Question, *dns.Msg) {})
}

// startAnswering serves queries over TCP and UDP on one address, each answered by
// answer filling in a reply that is otherwise empty.
func startAnswering(t *testing.T, answer func(q dns.Question, m *dns.Msg)) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp: %v", err)
	}
	pc, err := net.ListenPacket("udp", ln.Addr().String())
	if err != nil {
		ln.Close()
		t.Fatalf("listen udp: %v", err)
	}
	h := dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		answer(r.Question[0], m)
		_ = w.WriteMsg(m)
	})
	var started sync.WaitGroup
	for _, srv := range []*dns.Server{
		{Listener: ln, Net: "tcp", MsgAcceptFunc: MsgAcceptFunc, Handler: h},
		{PacketConn: pc, Net: "udp", MsgAcceptFunc: MsgAcceptFunc, Handler: h},
	} {
		started.Add(1)
		srv.NotifyStartedFunc = started.Done
		go func() { _ = srv.ActivateAndServe() }()
		t.Cleanup(func() { _ = srv.Shutdown() })
	}
	started.Wait()
	return ln.Addr().String()
}

// An empty NOERROR with no AA bit and no referral says nothing about what the
// parent serves. It must not confirm a delete, and a nameserver that gave one is
// passed over for the next.
func TestReadBackIgnoresAnAnswerThatIsNotTheParents(t *testing.T) {
	notParent := startNotTheParent(t)
	p := startLateParent(t, parentHangs, 0, "ns1.child.example.", "tmp.example.")

	t.Run("it alone leaves the outcome unknown", func(t *testing.T) {
		zd := readBackChild(p)
		zd.ParentServers = []string{notParent}
		applied, detail, err := zd.parentServesUpdate(context.Background(), deleteNS(t, "tmp.example.").Ns)
		if err == nil || applied {
			t.Fatalf("applied = %v (%s), err = %v, want the parent unreadable", applied, detail, err)
		}
	})

	t.Run("the parent's own answer after it decides", func(t *testing.T) {
		zd := readBackChild(p)
		zd.ParentServers = []string{notParent, p.addr}
		applied, detail, err := zd.parentServesUpdate(context.Background(), deleteNS(t, "tmp.example.").Ns)
		if err != nil || applied {
			t.Fatalf("applied = %v (%s), err = %v, want the delete not applied: the parent holds tmp.example.", applied, detail, err)
		}
	})
}

// A name has no case in DNS. A parent may serve the delegation under an owner
// written in mixed case, and the read-back must find it there: a referral
// dropped for its owner's spelling reads as a delegation without the record.
func TestReadBackMatchesOwnerNamesWhateverTheirCase(t *testing.T) {
	setOwner := func(p *lateParent) {
		p.mu.Lock()
		defer p.mu.Unlock()
		for _, rr := range p.ns {
			rr.Header().Name = "CHILD.Example."
		}
	}

	t.Run("a record the parent still holds is not taken for deleted", func(t *testing.T) {
		p := startLateParent(t, parentHangs, 0, "ns1.child.example.", "tmp.example.")
		setOwner(p)
		applied, detail, err := readBackChild(p).parentServesUpdate(context.Background(), deleteNS(t, "tmp.example.").Ns)
		if err != nil || applied {
			t.Fatalf("applied = %v (%s), err = %v, want the delete not applied: the parent holds tmp.example.", applied, detail, err)
		}
	})

	t.Run("a replace is compared with the delegation it finds", func(t *testing.T) {
		p := startLateParent(t, parentHangs, 0, "ns1.child.example.", "ns2.child.example.")
		setOwner(p)
		m, err := CreateChildReplaceUpdate("example.", "child.example.",
			[]dns.RR{readbackNS(t, "ns1.child.example."), readbackNS(t, "ns2.child.example.")}, nil, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		applied, detail, err := readBackChild(p).parentServesUpdate(context.Background(), nsPart(m.Ns))
		if err != nil || !applied {
			t.Fatalf("applied = %v (%s), err = %v, want the delegation found", applied, detail, err)
		}
	})
}

// A read-back is part of the operation its context cancels. One that is
// cancelled while it waits for the parent ends there, with the cancellation, and
// is neither a confirmation nor a refusal.
func TestReadBackStopsWhenItsContextIsCancelled(t *testing.T) {
	p := startLateParent(t, parentHangs, 0, "ns1.child.example.")
	p.mu.Lock()
	p.queryDelay = 600 * time.Millisecond
	p.mu.Unlock()

	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(150*time.Millisecond, cancel)
	start := time.Now()
	// The parent holds no tmp.example. and answers after 600 ms: read to the end,
	// that is a delete applied.
	applied, detail, err := readBackChild(p).parentServesUpdate(ctx, deleteNS(t, "tmp.example.").Ns)
	if !errors.Is(err, context.Canceled) || applied {
		t.Fatalf("applied = %v (%s), err = %v, want the cancellation", applied, detail, err)
	}
	if took := time.Since(start); took > 450*time.Millisecond {
		t.Errorf("the read-back took %v to notice the cancellation", took)
	}
}

// A sender that is cancelled while it waits to learn whether its UPDATE was
// applied has not learned it, and says so: the error carries the cancellation
// as well as why the UPDATE had failed. Either alone misleads, a plain failure
// for an operation that was cut short, or a cancellation that loses what failed.
func TestCancelledSenderReportsTheCancellationAndTheFailure(t *testing.T) {
	withReadTimeout(t, 300*time.Millisecond)

	t.Run("while it reads what the parent serves", func(t *testing.T) {
		p := startLateParent(t, parentHangs, 0, "ns1.child.example.", "tmp.example.")
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		p.mu.Lock()
		p.queryDelay = 600 * time.Millisecond
		p.onQuery = cancel // the read-back has begun when the first query comes
		p.mu.Unlock()

		_, ur, err := readBackChild(p).sendUpdateAttempts(ctx, deleteNS(t, "tmp.example."),
			"example.", []string{p.addr}, 1, time.Millisecond)
		if !errors.Is(err, context.Canceled) || !errors.Is(err, ErrUpdateUnreachable) || ur.readBack {
			t.Fatalf("err = %v, readBack = %v, want the cancellation and the unanswered UPDATE both in the error", err, ur.readBack)
		}
	})
}

// withCancellation puts the cancellation next to why the UPDATE had failed, once,
// and only when the sender was cancelled.
func TestWithCancellation(t *testing.T) {
	failure := errors.New("no answer")

	live := context.Background()
	if got := withCancellation(live, failure); got != failure {
		t.Errorf("a sender that was not cancelled: got %v, want the error unchanged", got)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	got := withCancellation(ctx, failure)
	if !errors.Is(got, context.Canceled) || !errors.Is(got, failure) {
		t.Errorf("a cancelled sender: got %v, want the cancellation and the failure", got)
	}
	carries := fmt.Errorf("abandoned: %w", context.Canceled)
	if got := withCancellation(ctx, carries); got != carries {
		t.Errorf("an error that already carries the cancellation: got %v, want it unchanged", got)
	}
}

// The lookups that find the parent's nameservers are part of the operation too.
// A sender that is cancelled does not start them, and does not go on to read
// from what they would have found.
func TestReadBackLookupsDoNotStartForACancelledSender(t *testing.T) {
	rrcache := cache.NewRRsetCache(log.New(io.Discard, "", 0), false, false)
	saved := Globals.ImrEngine
	Globals.ImrEngine = &Imr{Imr: &imrcore.Imr{Cache: rrcache}}
	t.Cleanup(func() { Globals.ImrEngine = saved })

	zd := &ZoneData{ZoneName: "child.example.", Logger: log.New(io.Discard, "", 0)}
	zd.SetParent("example.")

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	applied, _, err := zd.parentServesUpdate(ctx, deleteNS(t, "tmp.example.").Ns)
	if !errors.Is(err, context.Canceled) || applied {
		t.Fatalf("applied = %v, err = %v, want the cancellation", applied, err)
	}
	if len(zd.ParentNS) != 0 || len(zd.ParentServers) != 0 {
		t.Errorf("the lookups ran for a cancelled sender: ParentNS %v, ParentServers %v", zd.ParentNS, zd.ParentServers)
	}
}

// The lookup of the parent itself, when it is not known yet, is part of the
// operation as well. A sender that is cancelled while that lookup waits for a
// nameserver that does not answer stops there, with the cancellation, and the
// parent is left unresolved.
func TestParentLookupStopsWithACancelledSender(t *testing.T) {
	restoreProcessWideTuning(t)
	asked := make(chan struct{}, 1)
	release := make(chan struct{})
	addr := startAnswering(t, func(dns.Question, *dns.Msg) {
		select {
		case asked <- struct{}{}:
		default:
		}
		<-release
	})
	t.Cleanup(func() { close(release) }) // runs before the server's shutdown

	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil {
		t.Fatal(err)
	}
	imr, err := NewImr(context.Background(), ImrEngineConf{Forward: rootForward(host, uint16(port))}, ImrOptions{})
	if err != nil {
		t.Fatalf("NewImr: %v", err)
	}

	zd := &ZoneData{ZoneName: "child.example.", Logger: log.New(io.Discard, "", 0)} // no parent yet
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- zd.FetchParentDataContext(ctx, imr) }()

	select {
	case <-asked:
	case <-time.After(5 * time.Second):
		t.Fatal("the lookup of the parent never reached the nameserver")
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("err = %v, want the cancellation", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the lookup of the parent went on after its sender was cancelled")
	}
	if p := zd.GetParent(); p != "" {
		t.Errorf("a lookup that was cut short left the parent as %q", p)
	}
}

// startSilent receives every message, UPDATEs included, and never answers one.
func startSilent(t *testing.T) string {
	t.Helper()
	done := make(chan struct{})
	addr := startAnswering(t, func(dns.Question, *dns.Msg) { <-done })
	t.Cleanup(func() { close(done) }) // runs before the server's shutdown
	return addr
}

// A server that hosts the child zone as well as the parent's answers a query at
// the child's apex from the child's own zone, authoritatively. That is the
// child's NS set, not the parent's delegation, and it cannot say whether the
// parent applied an UPDATE. DS is the parent's own data at the cut and is read
// from it either way.
func TestReadBackDoesNotTakeTheChildZonesOwnAnswerForTheParents(t *testing.T) {
	childNS := readbackNS(t, "ns1.child.example.")
	ds, err := dns.NewRR("child.example. 3600 IN DS 12345 13 2 " + strings.Repeat("ab", 32))
	if err != nil {
		t.Fatal(err)
	}
	// Authoritative for the child: its apex NS set, and nothing else.
	bothZones := startAnswering(t, func(q dns.Question, m *dns.Msg) {
		m.Authoritative = true
		switch q.Qtype {
		case dns.TypeNS:
			m.Answer = []dns.RR{dns.Copy(childNS)}
		case dns.TypeDS:
			m.Answer = []dns.RR{dns.Copy(ds)}
		}
	})
	p := startLateParent(t, parentHangs, 0, "ns1.child.example.", "tmp.example.")

	t.Run("its NS answer alone leaves the outcome unknown", func(t *testing.T) {
		zd := readBackChild(p)
		zd.ParentServers = []string{bothZones}
		// The child's NS set lacks tmp.example., so taken for the parent's it says
		// the delete was applied; the parent still holds it.
		applied, detail, err := zd.parentServesUpdate(context.Background(), deleteNS(t, "tmp.example.").Ns)
		if err == nil || applied {
			t.Fatalf("applied = %v (%s), err = %v, want the parent unreadable", applied, detail, err)
		}
	})

	t.Run("the parent's own referral after it decides", func(t *testing.T) {
		zd := readBackChild(p)
		zd.ParentServers = []string{bothZones, p.addr}
		applied, detail, err := zd.parentServesUpdate(context.Background(), deleteNS(t, "tmp.example.").Ns)
		if err != nil || applied {
			t.Fatalf("applied = %v (%s), err = %v, want the delete not applied: the parent holds tmp.example.", applied, detail, err)
		}
	})

	t.Run("a DS at the cut is read from its authoritative answer", func(t *testing.T) {
		zd := readBackChild(p)
		zd.ParentServers = []string{bothZones}
		add, err := CreateChildUpdate("example.", "child.example.", []dns.RR{dns.Copy(ds)}, nil)
		if err != nil {
			t.Fatal(err)
		}
		remove, err := CreateChildUpdate("example.", "child.example.", nil, []dns.RR{dns.Copy(ds)}) // Remove rewrites the RR it is given, so each use gets its own copy
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range []struct {
			name    string
			update  []dns.RR
			applied bool
		}{
			{"add the DS it serves", add.Ns, true},
			{"delete the DS it serves", remove.Ns, false},
		} {
			applied, detail, err := zd.parentServesUpdate(context.Background(), c.update)
			if err != nil || applied != c.applied {
				t.Errorf("%s: applied = %v (%s), err = %v, want %v", c.name, applied, detail, err, c.applied)
			}
		}
	})
}

// startReferring serves what a parent that delegates child.example. serves for
// every query at or below it: a referral, with the delegation's NS RRset in the
// authority section and whatever glue it chooses to show in the additional
// section.
func startReferring(t *testing.T, ns []string, glue ...string) string {
	t.Helper()
	var nsrrs, extra []dns.RR
	for _, s := range ns {
		nsrrs = append(nsrrs, readbackNS(t, s))
	}
	for _, g := range glue {
		rr, err := dns.NewRR(g)
		if err != nil {
			t.Fatalf("NewRR(%s): %v", g, err)
		}
		extra = append(extra, rr)
	}
	return startAnswering(t, func(_ dns.Question, m *dns.Msg) {
		for _, rr := range nsrrs {
			m.Ns = append(m.Ns, dns.Copy(rr))
		}
		for _, rr := range extra {
			m.Extra = append(m.Extra, dns.Copy(rr))
		}
	})
}

// glueUpdate is the child's UPDATE replacing ns1.child.example.'s A RRset with
// adds, so deleting it when adds is empty.
func glueUpdate(t *testing.T, adds ...string) []dns.RR {
	t.Helper()
	m := new(dns.Msg)
	m.SetUpdate("example.")
	m.RemoveRRset([]dns.RR{&dns.A{Hdr: dns.RR_Header{Name: "ns1.child.example.", Rrtype: dns.TypeA, Class: dns.ClassANY, Ttl: 3600}}})
	for _, s := range adds {
		rr, err := dns.NewRR(s)
		if err != nil {
			t.Fatalf("NewRR(%s): %v", s, err)
		}
		m.Insert([]dns.RR{rr})
	}
	return m.Ns
}

// glueSwapUpdate is the child's UPDATE deleting one address of ns1.child.example.
// and adding another, each as the one record.
func glueSwapUpdate(t *testing.T, del, add string) []dns.RR {
	t.Helper()
	m := new(dns.Msg)
	m.SetUpdate("example.")
	m.Remove([]dns.RR{mustRR(t, del)})
	m.Insert([]dns.RR{mustRR(t, add)})
	return m.Ns
}

// nsAddOnly is the update section adding one NS record to the delegation.
func nsAddOnly(t *testing.T, ns string) []dns.RR {
	t.Helper()
	m := new(dns.Msg)
	m.SetUpdate("example.")
	m.Insert([]dns.RR{readbackNS(t, ns)})
	return m.Ns
}

// nsWithGlueReplacedUpdate is the child's UPDATE adding ns1.child.example. to
// the delegation and replacing its glue with glue1New.
func nsWithGlueReplacedUpdate(t *testing.T, glueNew string) []dns.RR {
	t.Helper()
	m := new(dns.Msg)
	m.SetUpdate("example.")
	m.Insert([]dns.RR{readbackNS(t, "ns1.child.example.")})
	return append(m.Ns, glueUpdate(t, glueNew)...)
}

// Glue sits in the additional section of a referral, and a parent may leave it
// out, or serve it for a nameserver that is no longer in the NS set and not show
// it. What the referral shows is there; what it does not show may be. The NS
// RRset in its authority section is the delegation in full. A delete confirmed
// by glue that is not shown stops the sender's retries on a delete the parent
// may not have applied, and an add refused for glue not shown is a refusal of
// an UPDATE the parent did apply.
func TestReadBackOfGlueIsOnlyWhatTheReferralShows(t *testing.T) {
	const glue1 = "ns1.child.example. 3600 IN A 192.0.2.1"
	const glue1New = "ns1.child.example. 3600 IN A 192.0.2.9"
	ds := mustRR(t, "child.example. 3600 IN DS 12345 13 2 "+strings.Repeat("ab", 32))
	addNSAndGlue, err := CreateChildUpdate("example.", "child.example.",
		[]dns.RR{readbackNS(t, "ns1.child.example."), mustRR(t, glue1)}, nil)
	if err != nil {
		t.Fatal(err)
	}
	addGlue, err := CreateChildUpdate("example.", "child.example.", []dns.RR{mustRR(t, glue1)}, nil)
	if err != nil {
		t.Fatal(err)
	}
	replaceNS, err := CreateChildReplaceUpdate("example.", "child.example.",
		[]dns.RR{readbackNS(t, "ns1.child.example.")}, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	addTwoGlue, err := CreateChildUpdate("example.", "child.example.",
		[]dns.RR{mustRR(t, glue1), mustRR(t, glue1New)}, nil)
	if err != nil {
		t.Fatal(err)
	}
	deleteDS, err := CreateChildUpdate("example.", "child.example.", nil, []dns.RR{ds})
	if err != nil {
		t.Fatal(err)
	}

	for _, c := range []struct {
		name    string
		parent  string
		update  []dns.RR
		applied bool
		unknown bool // the parent's answer cannot tell
	}{
		{"a glue delete the referral does not show cannot be confirmed",
			startReferring(t, []string{"ns1.child.example."}), glueUpdate(t), false, true},
		{"a glue delete the parent still shows is not applied",
			startReferring(t, []string{"ns1.child.example."}, glue1), glueUpdate(t), false, false},
		{"glue replaced, the parent shows the old address",
			startReferring(t, []string{"ns1.child.example."}, glue1), glueUpdate(t, glue1New), false, false},
		// The parent may hold the old address as well and show only one of them, so
		// the new address being shown does not say the old one is gone.
		{"glue replaced, only the new address shown, the old may be served too",
			startReferring(t, []string{"ns1.child.example."}, glue1New), glueUpdate(t, glue1New), false, true},
		{"one glue address swapped for another, only the new one shown",
			startReferring(t, []string{"ns1.child.example."}, glue1New), glueSwapUpdate(t, glue1, glue1New), false, true},
		{"one glue address swapped for another, the old one shown",
			startReferring(t, []string{"ns1.child.example."}, glue1), glueSwapUpdate(t, glue1, glue1New), false, false},
		// The NS the UPDATE adds may be one the parent held before, and the UPDATE
		// never applied: the NS shown carries nothing about the glue it replaces.
		{"an NS added with its glue replaced, the NS shown, glue not shown, cannot be confirmed",
			startReferring(t, []string{"ns1.child.example."}), nsWithGlueReplacedUpdate(t, glue1New), false, true},
		{"an NS added with its glue replaced, the NS and the old glue shown",
			startReferring(t, []string{"ns1.child.example."}, glue1), nsWithGlueReplacedUpdate(t, glue1New), false, false},
		// The replace form deletes the glue of an in-bailiwick NS and replaces the
		// NS RRset: an NS RRset that matches may have matched before.
		{"a replace of an in-bailiwick NS set, the NS shown, glue not shown, cannot be confirmed",
			startReferring(t, []string{"ns1.child.example."}), replaceNS.Ns, false, true},
		// An NS the UPDATE deletes, seen gone, was there before: that is a removal
		// seen, and the glue the UPDATE removes with it follows.
		{"an NS withdrawn and another added with its glue replaced, the withdrawn NS gone",
			startReferring(t, []string{"ns1.child.example."}),
			append(nsWithGlueReplacedUpdate(t, glue1New), deleteNS(t, "ns2.child.example.").Ns...), true, false},
		{"an NS withdrawn and another added with its glue replaced, the withdrawn NS still there",
			startReferring(t, []string{"ns1.child.example.", "ns2.child.example."}),
			append(nsWithGlueReplacedUpdate(t, glue1New), deleteNS(t, "ns2.child.example.").Ns...), false, false},
		{"glue added to an NS the parent shows, glue not shown",
			startReferring(t, []string{"ns1.child.example."}), addNSAndGlue.Ns, true, false},
		{"glue added alone, not shown, cannot be confirmed",
			startReferring(t, []string{"ns1.child.example."}), addGlue.Ns, false, true},
		// The parent may hold one of two added addresses already and never have
		// applied the UPDATE, and may leave the other out of what it shows.
		{"two glue addresses added alone, only one shown, cannot be confirmed",
			startReferring(t, []string{"ns1.child.example."}, glue1), addTwoGlue.Ns, false, true},
		{"two glue addresses added alone, only the other shown, cannot be confirmed",
			startReferring(t, []string{"ns1.child.example."}, glue1New), addTwoGlue.Ns, false, true},
		{"two glue addresses added alone, both shown",
			startReferring(t, []string{"ns1.child.example."}, glue1, glue1New), addTwoGlue.Ns, true, false},
		{"two glue addresses added with an NS the parent shows, only one glue shown",
			startReferring(t, []string{"ns1.child.example."}, glue1), append(nsAddOnly(t, "ns1.child.example."), addTwoGlue.Ns...), true, false},
		{"a withdrawn nameserver and its glue, the NS gone from the parent",
			startReferring(t, []string{"ns1.child.example."}), deleteNS(t, "ns2.child.example.").Ns, true, false},
		{"a withdrawn nameserver and its glue, the NS still there",
			startReferring(t, []string{"ns1.child.example.", "ns2.child.example."}), deleteNS(t, "ns2.child.example.").Ns, false, false},
		{"a DS delete answered by a referral cannot be confirmed",
			startReferring(t, []string{"ns1.child.example."}), deleteDS.Ns, false, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			zd := readBackChild(&lateParent{addr: c.parent})
			applied, detail, err := zd.parentServesUpdate(context.Background(), c.update)
			if applied != c.applied || (err != nil) != c.unknown {
				t.Fatalf("applied = %v (%s), err = %v, want applied = %v, unknown = %v", applied, detail, err, c.applied, c.unknown)
			}
		})
	}
}

// SendUpdate tries a target's addresses in turn. One that gives no answer may
// have applied the UPDATE, and an NXRRSET from the next is then the answer to a
// delete of a record already gone, which is no refusal. An NXRRSET that no
// unanswered exchange came before stays the refusal it is.
func TestNXRRSETFromAnotherAddressAfterATimeoutIsReadBack(t *testing.T) {
	t.Run("an address that did not answer came first", func(t *testing.T) {
		withReadTimeout(t, 300*time.Millisecond)
		silent := startSilent(t)
		// The parent holds no tmp.example.: as if the silent address had taken the
		// delete, and the next one is sent a delete of a record that is gone.
		p := startLateParent(t, parentLate, 0, "ns1.child.example.")

		rcode, ur, err := readBackChild(p).sendUpdateAttempts(context.Background(), deleteNS(t, "tmp.example."),
			"example.", []string{silent, p.addr}, 2, time.Millisecond)
		if err != nil {
			t.Fatalf("a delete the parent applied was reported as failed: %v", err)
		}
		if rcode != dns.RcodeSuccess || !ur.readBack {
			t.Errorf("rcode = %s, readBack = %v, want NOERROR confirmed by reading the parent", dns.RcodeToString[rcode], ur.readBack)
		}
	})

	t.Run("every address answered", func(t *testing.T) {
		p := startLateParent(t, parentLate, 0, "ns1.child.example.")

		_, ur, err := readBackChild(p).sendUpdateAttempts(context.Background(), deleteNS(t, "tmp.example."),
			"example.", []string{p.addr, p.addr}, 2, time.Millisecond)
		if err == nil || !strings.Contains(err.Error(), "NXRRSET") || ur.readBack {
			t.Fatalf("err = %v, readBack = %v, want the NXRRSET refusal", err, ur.readBack)
		}
		p.mu.Lock()
		defer p.mu.Unlock()
		if p.queries != 0 {
			t.Errorf("the parent was read %d times for an answer that settled the matter", p.queries)
		}
	})
}
