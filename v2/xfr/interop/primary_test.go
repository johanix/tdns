package interop

import (
	"bytes"
	"context"
	"fmt"
	"log"
	"log/slog"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/johanix/tdns/v2/xfr"
	"github.com/miekg/dns"
)

// syncBuffer collects what the library logs.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func (s *syncBuffer) Reset() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.b.Reset()
}

var libLog = &syncBuffer{}

func TestMain(m *testing.M) {
	l := slog.New(slog.NewTextHandler(libLog, nil))
	xfr.SetLoggers(l, l, l)
	os.Exit(m.Run())
}

// request is one AXFR or IXFR request the primary got, or one of any type whose
// TSIG did not verify, and what it sent back.
type request struct {
	Label  string // the listener it came in on: one per secondary
	Zone   string
	Qtype  uint16
	Serial uint32 // the client's, of an IXFR
	Tsig   string
	Rcode  int
	Msgs   int
	RRs    int
	SOAs   int
	Took   time.Duration // from the request until the last message was written
}

// Kind says what was sent: "delta" (a difference sequence), "full" (the whole
// zone), "soa" (one SOA), "none", or the rcode of a refusal.
func (r request) Kind() string {
	switch {
	case r.Rcode != dns.RcodeSuccess:
		return dns.RcodeToString[r.Rcode]
	case r.RRs == 0:
		return "none"
	case r.RRs == 1:
		return "soa"
	case r.SOAs >= 4:
		return "delta"
	}
	return "full"
}

// Steps is the number of difference sequences of a delta.
func (r request) Steps() int { return (r.SOAs - 2) / 2 }

func (r request) String() string {
	s := fmt.Sprintf("%s: %s %s", r.Label, dns.TypeToString[r.Qtype], r.Zone)
	if r.Qtype == dns.TypeIXFR {
		s += fmt.Sprintf(" from %d", r.Serial)
	}
	s += fmt.Sprintf(" tsig=%q -> %s, %d msgs, %d RRs", r.Tsig, r.Kind(), r.Msgs, r.RRs)
	if r.Kind() == "delta" {
		s += fmt.Sprintf(", %d steps", r.Steps())
	}
	return s
}

type recorder struct {
	mu   sync.Mutex
	reqs []request
	open int // transfers whose handler has not returned: not in reqs yet
	// hold, when set, keeps a transfer that starts after its first message,
	// until the channel is closed.
	hold chan struct{}
}

// lockSettled locks rec.mu once no transfer is under way. A request is recorded
// when its handler returns, which can be after the secondary has the zone. One
// still running after the wait is left out.
func (rec *recorder) lockSettled() {
	for end := time.Now().Add(30 * time.Second); ; time.Sleep(time.Millisecond) {
		rec.mu.Lock()
		if rec.open == 0 || time.Now().After(end) {
			return
		}
		rec.mu.Unlock()
	}
}

func (rec *recorder) mark() int {
	rec.lockSettled()
	defer rec.mu.Unlock()
	return len(rec.reqs)
}

// since returns the requests of label (all with "") recorded after mark.
func (rec *recorder) since(mark int, label string) []request {
	rec.lockSettled()
	defer rec.mu.Unlock()
	var out []request
	for _, r := range rec.reqs[mark:] {
		if label == "" || r.Label == label {
			out = append(out, r)
		}
	}
	return out
}

// recWriter counts what goes back to one transfer request.
type recWriter struct {
	dns.ResponseWriter
	req  *request
	hold chan struct{}
}

func (w *recWriter) Unwrap() dns.ResponseWriter { return w.ResponseWriter }

func (w *recWriter) WriteMsg(m *dns.Msg) error {
	w.req.Msgs++
	w.req.Rcode = m.Rcode
	w.req.RRs += len(m.Answer)
	for _, rr := range m.Answer {
		if rr.Header().Rrtype == dns.TypeSOA {
			w.req.SOAs++
		}
	}
	err := w.ResponseWriter.WriteMsg(m)
	if w.req.Msgs == 1 && w.hold != nil {
		<-w.hold
	}
	return err
}

func (w *recWriter) Write(b []byte) (int, error) {
	m := new(dns.Msg)
	if m.Unpack(b) == nil {
		w.req.Msgs++
		w.req.Rcode = m.Rcode
	}
	return w.ResponseWriter.Write(b)
}

func (rec *recorder) wrap(label string, h dns.Handler) dns.Handler {
	return dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		badTsig := r.IsTsig() != nil && w.TsigStatus() != nil
		if r.Opcode != dns.OpcodeQuery || len(r.Question) != 1 ||
			(r.Question[0].Qtype != dns.TypeAXFR && r.Question[0].Qtype != dns.TypeIXFR && !badTsig) {
			h.ServeDNS(w, r)
			return
		}
		req := request{Label: label, Zone: r.Question[0].Name, Qtype: r.Question[0].Qtype}
		for _, rr := range r.Ns {
			if soa, ok := rr.(*dns.SOA); ok {
				req.Serial = soa.Serial
			}
		}
		if t := r.IsTsig(); t != nil {
			req.Tsig = t.Hdr.Name
		}
		rec.mu.Lock()
		rec.open++
		hold := rec.hold
		rec.mu.Unlock()
		began := time.Now()
		h.ServeDNS(&recWriter{ResponseWriter: w, req: &req, hold: hold}, r)
		req.Took = time.Since(began)
		rec.mu.Lock()
		rec.reqs = append(rec.reqs, req)
		rec.open--
		rec.mu.Unlock()
	})
}

// --- the primary: a program that has nothing but xfr ---

type primary struct {
	t       *testing.T
	labels  []string
	addrs   map[string]string // label -> address, one listener per secondary
	keys    *xfr.Keys
	serials string // directory of xfr.FileSerials; "" for none

	srv     *xfr.Server
	rec     *recorder
	servers []*dns.Server
	cancel  context.CancelFunc
	done    chan error
}

// newPrimary starts a Server with one listener, UDP and TCP, per label. A label
// starting with "v6" listens on ::1, the others on 127.0.0.1.
func newPrimary(t *testing.T, serials string, labels ...string) *primary {
	t.Helper()
	libLog.Reset()
	p := &primary{t: t, labels: labels, addrs: map[string]string{}, keys: new(xfr.Keys), serials: serials, rec: &recorder{}}
	t.Cleanup(func() {
		p.stop()
		if t.Failed() {
			t.Logf("--- transfer requests ---")
			for _, r := range p.rec.since(0, "") {
				t.Logf("%s", r)
			}
			t.Logf("--- tail of the library's log ---\n%s", tail(libLog.String(), 40))
		}
	})
	p.start()
	return p
}

func listenPair(t *testing.T, addr string) (net.PacketConn, net.Listener) {
	t.Helper()
	var err error
	for range 50 {
		var l net.Listener
		var pc net.PacketConn
		if l, err = net.Listen("tcp", addr); err != nil {
			time.Sleep(50 * time.Millisecond)
			continue
		}
		if pc, err = net.ListenPacket("udp", l.Addr().String()); err != nil {
			l.Close()
			continue
		}
		return pc, l
	}
	t.Fatalf("listen %s: %v", addr, err)
	return nil, nil
}

// start makes a new Server on the listeners' addresses, with no zones.
func (p *primary) start() {
	t := p.t
	t.Helper()
	cfg := xfr.ServerConfig{Security: p.keys, Logger: log.New(libLog, "", log.Lmicroseconds)}
	if p.serials != "" {
		cfg.Serials = xfr.FileSerials{Dir: p.serials}
	}
	p.srv = xfr.NewServer(cfg)
	p.servers = nil
	for _, label := range p.labels {
		addr := p.addrs[label]
		if addr == "" {
			addr = "127.0.0.1:0"
			if strings.HasPrefix(label, "v6") {
				addr = "[::1]:0"
			}
		}
		pc, l := listenPair(t, addr)
		p.addrs[label] = l.Addr().String()
		for _, srv := range []*dns.Server{{PacketConn: pc}, {Listener: l}} {
			p.srv.Install(srv)
			srv.Handler = p.rec.wrap(label, srv.Handler)
			started := make(chan struct{})
			srv.NotifyStartedFunc = func() { close(started) }
			go func() { _ = srv.ActivateAndServe() }()
			<-started
			p.servers = append(p.servers, srv)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	p.cancel, p.done = cancel, make(chan error, 1)
	go func(srv *xfr.Server, done chan error) { done <- srv.Run(ctx) }(p.srv, p.done)
}

func (p *primary) stop() {
	if p.cancel == nil {
		return
	}
	p.cancel()
	<-p.done
	for _, s := range p.servers {
		_ = s.Shutdown()
	}
	p.cancel = nil
}

func (p *primary) setKey(k tsigKey) {
	p.t.Helper()
	if err := p.keys.Set(k.Name, k.xfrKey()); err != nil {
		p.t.Fatal(err)
	}
}

// secZone is zone as the secondary behind listener label is configured with it.
func (p *primary) secZone(label, zone string, key tsigKey) secZone {
	host, port, err := net.SplitHostPort(p.addrs[label])
	if err != nil {
		p.t.Fatal(err)
	}
	n, _ := strconv.Atoi(port)
	return secZone{Name: zone, Addr: host, Port: n, Key: key}
}

func (p *primary) addZone(conf xfr.ZoneConfig) *xfr.Served {
	p.t.Helper()
	z, err := p.srv.AddZone(conf)
	if err != nil {
		p.t.Fatal(err)
	}
	return z
}

// downstreams lets 127.0.0.1 transfer with any of the keys.
func downstreams(keys ...tsigKey) []xfr.AclEntry {
	var out []xfr.AclEntry
	for _, k := range keys {
		out = append(out, xfr.AclEntry{Prefix: "127.0.0.1/32", Key: k.Name})
	}
	return out
}

// notifyList names each secondary as a NOTIFY target, signed with key.
func notifyList(key tsigKey, secs ...*secondary) []xfr.PeerConf {
	var out []xfr.PeerConf
	for _, s := range secs {
		out = append(out, xfr.PeerConf{Addr: s.addr(), Key: key.Name})
	}
	return out
}

func publish(t *testing.T, z *xfr.Served, records []dns.RR) uint32 {
	t.Helper()
	serial, err := z.Publish(records)
	if err != nil {
		t.Fatal(err)
	}
	return serial
}
