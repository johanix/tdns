/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package core

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/quic-go/quic-go"
)

// What a test server does with a query.
type reaction int

const (
	answerIt reaction = iota
	ignoreIt
	hangUp // close the connection, with every query on it
)

// reuseServer is a DoT or DoQ server that counts its connections and does with
// the nth query of the cth connection, both from 1, what react says.
type reuseServer struct {
	addr  string
	conns atomic.Int32
	react func(c, n int) reaction
}

func startReuseServer(t *testing.T, tr Transport, react func(c, n int) reaction) *reuseServer {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	conf := &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	s := &reuseServer{react: react}
	if tr == TransportDoT {
		l, err := tls.Listen("tcp", "127.0.0.1:0", conf)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { l.Close() })
		s.addr = l.Addr().String()
		go func() {
			for {
				conn, err := l.Accept()
				if err != nil {
					return
				}
				go s.serveDoT(&dns.Conn{Conn: conn}, int(s.conns.Add(1)))
			}
		}()
		return s
	}
	conf.NextProtos = []string{"doq"}
	l, err := quic.ListenAddr("127.0.0.1:0", conf, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	s.addr = l.Addr().String()
	go func() {
		for {
			conn, err := l.Accept(context.Background())
			if err != nil {
				return
			}
			go s.serveDoQ(conn, int(s.conns.Add(1)))
		}
	}()
	return s
}

// answerTo is the answer to q: a TXT RR with the name asked for.
func answerTo(q *dns.Msg) *dns.Msg {
	r := new(dns.Msg).SetReply(q)
	name := q.Question[0].Name
	r.Answer = []dns.RR{&dns.TXT{Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeTXT, Class: dns.ClassINET}, Txt: []string{name}}}
	return r
}

// serveDoT answers each query after those that come within a few ms of it, so
// that the answers are out of order.
func (s *reuseServer) serveDoT(conn *dns.Conn, c int) {
	defer conn.Close()
	var mu sync.Mutex
	for n := 1; ; n++ {
		q, err := conn.ReadMsg()
		if err != nil {
			return
		}
		switch s.react(c, n) {
		case answerIt:
			time.AfterFunc(time.Duration(10-n%10)*time.Millisecond, func() {
				mu.Lock()
				defer mu.Unlock()
				_ = conn.WriteMsg(answerTo(q))
			})
		case hangUp:
			return
		}
	}
}

func (s *reuseServer) serveDoQ(conn *quic.Conn, c int) {
	defer conn.CloseWithError(0, "")
	for n := 1; ; n++ {
		stream, err := conn.AcceptStream(context.Background())
		if err != nil {
			return
		}
		switch s.react(c, n) {
		case answerIt:
			go func() {
				wire, err := io.ReadAll(stream)
				q := new(dns.Msg)
				if err != nil || len(wire) < 2 || q.Unpack(wire[2:]) != nil {
					return
				}
				packed, _ := answerTo(q).Pack()
				_, _ = stream.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(packed))), packed...))
				_ = stream.Close()
			}()
		case hangUp:
			return
		}
	}
}

// reuseClient is a client that keeps its connections and takes the answer it
// gets for name to be the one to name.
type reuseClient struct{ *DNSClient }

func newReuseClient(t *testing.T, tr Transport, timeout time.Duration) reuseClient {
	c := NewDNSClient(tr, "853", nil, WithTimeout(timeout), WithConnReuse())
	t.Cleanup(c.Close)
	return reuseClient{c}
}

func (c reuseClient) ask(ctx context.Context, s *reuseServer, name string) error {
	q := new(dns.Msg).SetQuestion(name, dns.TypeTXT)
	q.Id = 4711 // the same for all
	r, _, err := c.ExchangeContext(ctx, q, s.addr, false)
	if err != nil {
		return err
	}
	if r.Id != q.Id || len(r.Answer) != 1 || r.Answer[0].(*dns.TXT).Txt[0] != name {
		return fmt.Errorf("%s: wrong answer:\n%v", name, r)
	}
	return nil
}

// askMany asks n queries at once and reports those that fail.
func (c reuseClient) askMany(t *testing.T, s *reuseServer, n int) {
	t.Helper()
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() {
			if err := c.ask(t.Context(), s, fmt.Sprintf("q%d.example.", i)); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
}

func forReusing(t *testing.T, f func(t *testing.T, tr Transport)) {
	for _, tr := range []Transport{TransportDoT, TransportDoQ} {
		t.Run(TransportToString[tr], func(t *testing.T) { f(t, tr) })
	}
}

func always(r reaction) func(int, int) reaction { return func(int, int) reaction { return r } }

func TestConnReuse(t *testing.T) {
	forReusing(t, func(t *testing.T, tr Transport) {
		s := startReuseServer(t, tr, always(answerIt))
		c := newReuseClient(t, tr, 5*time.Second)
		c.askMany(t, s, 40)
		c.askMany(t, s, 40)
		if n := s.conns.Load(); n != 1 {
			t.Errorf("80 queries over %d connections, want 1", n)
		}
		// Past what one connection carries: of queries in all for DoT, at a
		// time for DoQ, which here is 40.
		c.askMany(t, s, 40)
		want := int32(1)
		if tr == TransportDoT {
			want = 2
		}
		if n := s.conns.Load(); n != want {
			t.Errorf("120 queries over %d connections, want %d", n, want)
		}
	})
}

// A server that closes a connection after some queries, with others on it, is
// one that works: every query gets its answer.
func TestConnReuseServerHangsUp(t *testing.T) {
	forReusing(t, func(t *testing.T, tr Transport) {
		s := startReuseServer(t, tr, func(c, n int) reaction {
			if c == 1 && n > 1 {
				return hangUp
			}
			return answerIt
		})
		c := newReuseClient(t, tr, 5*time.Second)
		if err := c.ask(t.Context(), s, "first.example."); err != nil {
			t.Fatal(err)
		}
		c.askMany(t, s, 20)
	})
}

// A connection that worked and has gone silent is given up in time for the
// query to be answered over another.
func TestConnReuseConnectionGoesSilent(t *testing.T) {
	forReusing(t, func(t *testing.T, tr Transport) {
		s := startReuseServer(t, tr, func(c, n int) reaction {
			if c == 1 && n > 1 {
				return ignoreIt
			}
			return answerIt
		})
		c := newReuseClient(t, tr, 2*time.Second)
		for _, name := range []string{"first.example.", "second.example.", "third.example."} {
			if err := c.ask(t.Context(), s, name); err != nil {
				t.Errorf("%s: %v", name, err)
			}
		}
		if n := s.conns.Load(); n != 3 { // the first, the second's own, a new one to keep
			t.Errorf("%d connections, want 3", n)
		}
	})
}

// A server that never answers is a timeout, the client's own and not the
// caller's, and is not asked twice.
func TestConnReuseServerNeverAnswers(t *testing.T) {
	forReusing(t, func(t *testing.T, tr Transport) {
		s := startReuseServer(t, tr, always(ignoreIt))
		c := newReuseClient(t, tr, 300*time.Millisecond)
		err := c.ask(t.Context(), s, "a.example.")
		if !IsTransientNetErr(err) || errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("error %v, want the client's timeout", err)
		}
		if n := s.conns.Load(); n != 1 {
			t.Errorf("%d connections, want 1", n)
		}
	})
}

// A query that is cancelled leaves the connection to the others.
func TestConnReuseCancelOne(t *testing.T) {
	forReusing(t, func(t *testing.T, tr Transport) {
		s := startReuseServer(t, tr, func(_, n int) reaction {
			if n == 2 {
				return ignoreIt
			}
			return answerIt
		})
		c := newReuseClient(t, tr, 5*time.Second)
		if err := c.ask(t.Context(), s, "a.example."); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		time.AfterFunc(50*time.Millisecond, cancel)
		if err := c.ask(ctx, s, "b.example."); !errors.Is(err, context.Canceled) {
			t.Errorf("error %v, want cancelled", err)
		}
		if err := c.ask(t.Context(), s, "c.example."); err != nil {
			t.Error(err)
		}
		if n := s.conns.Load(); n != 1 {
			t.Errorf("%d connections, want 1", n)
		}
	})
}

func TestConnReuseRefusedDial(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	c := newReuseClient(t, TransportDoT, time.Second)
	if err := c.ask(t.Context(), &reuseServer{addr: addr}, "a.example."); !IsTransientNetErr(err) {
		t.Errorf("error %v, want connection refused", err)
	}
	if n := len(c.pool.conns); n != 0 {
		t.Errorf("%d connections kept after a dial that failed", n)
	}
}

// fakeLink answers at once and says when it is closed.
type fakeLink struct {
	ctx context.Context
	end context.CancelFunc
}

func (l *fakeLink) roundTrip(context.Context, *dns.Msg) (*dns.Msg, error) { return new(dns.Msg), nil }
func (l *fakeLink) gone() context.Context                                 { return l.ctx }
func (l *fakeLink) remoteAddr() string                                    { return "" }
func (l *fakeLink) close()                                                { l.end() }

// The pool keeps no more connections than its maximum, those used last, and
// none longer than its idle time.
func TestConnPoolBounds(t *testing.T) {
	var mu sync.Mutex
	links := map[string]*fakeLink{}
	p := newConnPool(func(addr string) (connLink, error) {
		l := &fakeLink{}
		l.ctx, l.end = context.WithCancel(context.Background())
		mu.Lock()
		defer mu.Unlock()
		links[addr] = l
		return l, nil
	})
	p.max, p.idle = 2, 500*time.Millisecond
	for _, addr := range []string{"a", "b", "a", "c"} {
		if _, _, _, err := p.exchange(t.Context(), new(dns.Msg), addr); err != nil {
			t.Fatal(err)
		}
	}
	closed := func(addr string) <-chan struct{} {
		mu.Lock()
		defer mu.Unlock()
		return links[addr].ctx.Done()
	}
	<-closed("b") // the least recently used made room for c
	for _, addr := range []string{"a", "c"} {
		select {
		case <-closed(addr):
			t.Errorf("%s closed early", addr)
		default:
		}
	}
	<-closed("a")
	<-closed("c")
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.conns) != 0 || p.byUse.Len() != 0 {
		t.Errorf("%d connections kept past the idle time", len(p.conns))
	}
}

// A DoT query that is given up while another is being written returns at once,
// and the connection goes on for the other.
func TestDoTLinkGiveUpWaitingToWrite(t *testing.T) {
	near, far := net.Pipe() // a write waits for the read
	l := &dotLink{conn: &dns.Conn{Conn: near}, waiting: map[uint16]chan []byte{}, writing: make(chan struct{}, 1)}
	l.ctx, l.end = context.WithCancelCause(context.Background())
	defer l.close()
	go l.read()

	q := new(dns.Msg).SetQuestion("example.", dns.TypeA)
	first := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_, err := l.roundTrip(ctx, q)
		first <- err
	}()
	for len(l.writing) == 0 {
		time.Sleep(time.Millisecond)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := l.roundTrip(ctx, q); !errors.Is(err, context.DeadlineExceeded) || time.Since(start) > 5*time.Second {
		t.Errorf("the query that waited: %v after %v, want its deadline", err, time.Since(start))
	}
	server := &dns.Conn{Conn: far}
	m, err := server.ReadMsg()
	if err != nil {
		t.Fatal(err)
	}
	if err := server.WriteMsg(new(dns.Msg).SetReply(m)); err != nil {
		t.Fatal(err)
	}
	if err := <-first; err != nil {
		t.Errorf("the query being written: %v", err)
	}
}
