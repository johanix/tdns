/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package core

import (
	"container/list"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
	"github.com/quic-go/quic-go"
)

const (
	// poolIdle is how long a connection is kept with no query on it. Most
	// servers close theirs earlier, which ends it here too.
	poolIdle = 30 * time.Second
	// poolMaxConns is how many servers a client keeps a connection to. One
	// more, and the connection least recently used goes, once the queries on
	// it are answered: it is not a limit on the connections in use, for which
	// a query would have to wait.
	poolMaxConns = 500
	// poolMaxQueries is how many queries a DoT connection carries before
	// another takes its place: fewer than the 128 after which a server
	// built on miekg/dns closes it, with the queries it has not read yet.
	// A DoQ connection has no such limit, and carries as many at a time, the
	// streams a quic-go server allows.
	poolMaxQueries = 100
)

// WithConnReuse makes a DoT or DoQ client keep its connection to a server for
// the queries that follow, many at a time (RFC 7766 section 6.2.1, RFC 9250
// section 5.5.1), where it would otherwise make one per query. For a client
// that lives long and asks the same servers again. A query over a kept
// connection that turns out to be gone is sent once more, over one of its own.
// No effect on the other transports.
func WithConnReuse() DNSClientOption {
	return func(c *DNSClient) {
		switch c.Transport {
		case TransportDoT:
			c.pool = newConnPool(c.dialDoTLink)
		case TransportDoQ:
			c.pool = newConnPool(c.dialDoQLink)
			c.pool.streams = true
		}
	}
}

// exchangeReusing is an exchange over the connection kept to addr, or once,
// over a connection of its own: for a client that keeps none, for a query a
// kept connection failed, and for a message that must not share one. Those
// are anything but a query, which may not be sent twice; one with a TSIG,
// whose MAC covers the ID; and one whose addresses are to be checked before
// they are contacted (DialCheck).
func (c *DNSClient) exchangeReusing(ctx context.Context, msg *dns.Msg, addr string,
	once func(context.Context) (*dns.Msg, time.Duration, string, error)) (*dns.Msg, time.Duration, string, error) {
	if c.pool == nil || msg.Opcode != dns.OpcodeQuery || msg.IsTsig() != nil || HasDialCheck(ctx) {
		return once(ctx)
	}
	ctx, cancel := context.WithTimeout(ctx, c.Timeout)
	defer cancel()
	start := time.Now()
	r, remote, retry, err := c.pool.exchange(ctx, msg, addr)
	rtt := time.Since(start)
	if retry {
		r, rtt, remote, err = once(ctx)
	}
	if err != nil && errors.Is(ctx.Err(), context.DeadlineExceeded) {
		// A timeout to whoever reads the error, however it came about. Not
		// context.DeadlineExceeded, which would be the caller's (exchange).
		err = fmt.Errorf("%w: %v", os.ErrDeadlineExceeded, err)
	}
	return r, rtt, remote, err
}

// connLink is an open connection that carries many queries at a time.
type connLink interface {
	roundTrip(ctx context.Context, msg *dns.Msg) (*dns.Msg, error)
	// gone is done once the connection is.
	gone() context.Context
	remoteAddr() string
	close()
}

// connPool is the connections a client keeps, one to a server. It is for one
// client, whose connections all have the same TLS config.
type connPool struct {
	dial    func(addr string) (connLink, error)
	streams bool // DoQ
	idle    time.Duration
	max     int
	epoch   time.Time // what pooledConn.answered counts from

	mu     sync.Mutex
	closed bool
	conns  map[string]*list.Element // of byUse
	byUse  *list.List               // of *pooledConn, the latest used first
}

// pooledConn is a connection of a pool, from before it is dialled: the queries
// that arrive meanwhile wait for that dial.
type pooledConn struct {
	addr  string
	ready chan struct{} // closed when link or err is set
	link  connLink
	err   error
	// answered is when the last answer came, since the pool's epoch; 0 is never.
	answered atomic.Int64

	// Under the pool's mu:
	queries   int // given to it in all, also those given up unsent
	inFlight  int
	retired   bool // out of the pool; closed when inFlight is 0
	idleSince time.Time
	idleTimer *time.Timer
}

func newConnPool(dial func(addr string) (connLink, error)) *connPool {
	return &connPool{dial: dial, idle: poolIdle, max: poolMaxConns, epoch: time.Now(),
		conns: map[string]*list.Element{}, byUse: list.New()}
}

// exchange sends msg over the connection to addr. retry says that the query
// may be sent again: the connection has carried answers before, so the server
// is one that answers, and it is the connection that is gone.
func (p *connPool) exchange(ctx context.Context, msg *dns.Msg, addr string) (r *dns.Msg, remote string, retry bool, err error) {
	pc, err := p.acquire(addr)
	if err != nil {
		return nil, "", false, err
	}
	defer p.release(pc)
	select {
	case <-pc.ready:
	case <-ctx.Done():
		return nil, "", false, fmt.Errorf("connecting to %s: %w", addr, ctx.Err())
	}
	if pc.err != nil {
		return nil, "", false, pc.err
	}
	remote = pc.link.remoteAddr()

	// A connection can be gone without a sign of it: a server that was
	// restarted, a NAT that forgot. When a connection that has worked gives
	// no answer to anyone in half the time there is, the other half is for a
	// new one.
	sent := int64(time.Since(p.epoch))
	silent := func() bool { return pc.answered.Load() < sent }
	try, giveUp := context.WithCancel(ctx)
	defer giveUp()
	if deadline, ok := ctx.Deadline(); ok && pc.answered.Load() > 0 {
		t := time.AfterFunc(time.Until(deadline)/2, func() {
			if silent() {
				giveUp()
			}
		})
		defer t.Stop()
	}

	r, err = pc.link.roundTrip(try, msg)
	if err == nil {
		pc.answered.Store(int64(time.Since(p.epoch)))
		return r, remote, false, nil
	}
	gaveUp := try.Err() != nil && ctx.Err() == nil
	lost := pc.link.gone().Err() != nil || errors.Is(err, net.ErrClosed)
	if lost || gaveUp || silent() && errors.Is(ctx.Err(), context.DeadlineExceeded) {
		p.retire(pc)
	}
	return nil, remote, (lost || gaveUp) && ctx.Err() == nil && pc.answered.Load() > 0, err
}

// acquire is the connection for one more query to addr, and release gives it
// back.
func (p *connPool) acquire(addr string) (*pooledConn, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return nil, net.ErrClosed
	}
	if e, ok := p.conns[addr]; ok {
		pc := e.Value.(*pooledConn)
		carried := pc.queries
		if p.streams {
			carried = pc.inFlight
		}
		if carried < poolMaxQueries {
			pc.queries++
			pc.inFlight++
			p.byUse.MoveToFront(e)
			return pc, nil
		}
		p.retireLocked(pc)
	}
	if len(p.conns) >= p.max {
		p.retireLocked(p.byUse.Back().Value.(*pooledConn))
	}
	pc := &pooledConn{addr: addr, ready: make(chan struct{}), queries: 1, inFlight: 1}
	p.conns[addr] = p.byUse.PushFront(pc)
	// Not under the context of the query that is first: others wait for the
	// connection too.
	go func() {
		link, err := p.dial(addr)
		pc.link, pc.err = link, err
		if err != nil {
			p.retire(pc)
		}
		close(pc.ready)
		if err == nil {
			context.AfterFunc(link.gone(), func() { p.retire(pc) })
		}
	}()
	return pc, nil
}

func (p *connPool) release(pc *pooledConn) {
	p.mu.Lock()
	defer p.mu.Unlock()
	pc.inFlight--
	switch {
	case pc.inFlight > 0:
	case pc.retired:
		go pc.close()
	case pc.idleTimer == nil:
		pc.idleSince = time.Now()
		pc.idleTimer = time.AfterFunc(p.idle, func() {
			p.mu.Lock()
			defer p.mu.Unlock()
			// Not if it has been used while this waited for the lock.
			if pc.inFlight == 0 && time.Since(pc.idleSince) >= p.idle {
				p.retireLocked(pc)
			}
		})
	default:
		pc.idleSince = time.Now()
		pc.idleTimer.Reset(p.idle)
	}
}

// retire takes pc out of the pool: no more queries go over it, and it is
// closed after those it has.
func (p *connPool) retire(pc *pooledConn) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.retireLocked(pc)
}

func (p *connPool) retireLocked(pc *pooledConn) {
	if pc.retired {
		return
	}
	pc.retired = true
	p.byUse.Remove(p.conns[pc.addr])
	delete(p.conns, pc.addr)
	if pc.idleTimer != nil {
		pc.idleTimer.Stop()
	}
	if pc.inFlight == 0 {
		go pc.close()
	}
}

func (pc *pooledConn) close() {
	<-pc.ready
	if pc.link != nil {
		pc.link.close()
	}
}

func (p *connPool) close() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.closed = true
	for p.byUse.Len() > 0 {
		p.retireLocked(p.byUse.Front().Value.(*pooledConn))
	}
}

// dotLink is a DoT connection. Its answers come in any order, told apart by
// message ID. It gives each query an ID of its own: those of two callers may be
// the same. No ID is used twice in the queries a connection carries, so a late
// answer to a query that was given up is never taken for another's.
type dotLink struct {
	conn   *dns.Conn
	ctx    context.Context
	end    context.CancelCauseFunc
	writes chan []byte // to write, which alone writes

	mu      sync.Mutex
	nextID  uint16
	waiting map[uint16]chan []byte
}

func (c *DNSClient) dialDoTLink(addr string) (connLink, error) {
	conn, err := c.DNSClientTLS.Dial(addr)
	if err != nil {
		return nil, err
	}
	l := &dotLink{conn: conn, nextID: dns.Id(), waiting: map[uint16]chan []byte{}, writes: make(chan []byte)}
	l.ctx, l.end = context.WithCancelCause(context.Background())
	go l.read()
	go l.write(c.Timeout)
	return l, nil
}

func (l *dotLink) read() {
	for {
		buf, err := l.conn.ReadMsgHeader(nil)
		if err != nil {
			l.end(err)
			return
		}
		id := binary.BigEndian.Uint16(buf)
		l.mu.Lock()
		answer := l.waiting[id]
		delete(l.waiting, id)
		l.mu.Unlock()
		if answer != nil {
			answer <- buf
		}
	}
}

// write writes the queries, apart from those who wait for the answers: they can
// give up at any time, and what they asked is still written whole. Nothing can
// follow a query that was written in part.
func (l *dotLink) write(timeout time.Duration) {
	for {
		select {
		case query := <-l.writes:
			_ = l.conn.SetWriteDeadline(time.Now().Add(timeout))
			if _, err := l.conn.Write(query); err != nil {
				l.end(err)
				return
			}
		case <-l.ctx.Done():
			return
		}
	}
}

func (l *dotLink) roundTrip(ctx context.Context, msg *dns.Msg) (*dns.Msg, error) {
	answer := make(chan []byte, 1)
	l.mu.Lock()
	id := l.nextID
	l.nextID++
	l.waiting[id] = answer
	l.mu.Unlock()
	defer func() {
		l.mu.Lock()
		delete(l.waiting, id)
		l.mu.Unlock()
	}()

	query := *msg // the caller's keeps its ID
	query.Id = id
	packed, err := query.Pack()
	if err != nil {
		return nil, fmt.Errorf("failed to pack DNS message: %w", err)
	}
	select {
	case l.writes <- packed:
	case <-ctx.Done():
	case <-l.ctx.Done():
	}

	var buf []byte
	select {
	case buf = <-answer:
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-l.ctx.Done():
		select {
		case buf = <-answer: // it came before the end
		default:
			return nil, fmt.Errorf("connection to %s lost: %w", l.remoteAddr(), context.Cause(l.ctx))
		}
	}
	r := new(dns.Msg)
	if err := r.Unpack(buf); err != nil {
		return nil, fmt.Errorf("failed to unpack DNS response: %w", err)
	}
	r.Id = msg.Id
	return r, nil
}

func (l *dotLink) gone() context.Context { return l.ctx }
func (l *dotLink) remoteAddr() string    { return l.conn.RemoteAddr().String() }

func (l *dotLink) close() {
	l.end(net.ErrClosed)
	_ = l.conn.Close()
}

// doqLink is a DoQ connection: a stream to a query (RFC 9250 section 4.2).
type doqLink struct {
	client         *DNSClient
	conn           *quic.Conn
	closeTransport func()
}

func (c *DNSClient) dialDoQLink(addr string) (connLink, error) {
	ctx, cancel := context.WithTimeout(context.Background(), c.Timeout)
	defer cancel()
	// Nothing keeps it alive while it is idle, so that it ends by itself.
	conf := c.QUICConfig.Clone()
	conf.MaxIdleTimeout, conf.KeepAlivePeriod = poolIdle, 0
	conn, closeTransport, err := c.dialQUIC(ctx, addr, conf)
	if err != nil {
		return nil, fmt.Errorf("failed to connect to QUIC server: %w", err)
	}
	return &doqLink{c, conn, closeTransport}, nil
}

func (l *doqLink) roundTrip(ctx context.Context, msg *dns.Msg) (*dns.Msg, error) {
	return l.client.queryDoQ(ctx, l.conn, msg, false)
}

func (l *doqLink) gone() context.Context { return l.conn.Context() }
func (l *doqLink) remoteAddr() string    { return l.conn.RemoteAddr().String() }

func (l *doqLink) close() {
	_ = l.conn.CloseWithError(0, "")
	l.closeTransport()
}
