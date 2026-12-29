/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package core

import (
	"context"
	"io"
	"net"
	"sync"
)

// connSet is the open connections of a client that has not been closed.
type connSet struct {
	mu     sync.Mutex
	closed bool
	open   map[*trackedConn]struct{}
}

// trackedConn leaves its set when it is closed.
type trackedConn struct {
	net.Conn
	set *connSet
}

func (c *trackedConn) Close() error {
	c.set.mu.Lock()
	delete(c.set.open, c)
	c.set.mu.Unlock()
	return c.Conn.Close()
}

// add puts conn in the set, or closes it if the set has been closed.
func (s *connSet) add(conn net.Conn) (net.Conn, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		_ = conn.Close()
		return nil, net.ErrClosed
	}
	if s.open == nil {
		s.open = map[*trackedConn]struct{}{}
	}
	c := &trackedConn{conn, s}
	s.open[c] = struct{}{}
	return c, nil
}

func (s *connSet) close() {
	s.mu.Lock()
	open := s.open
	s.open, s.closed = nil, true
	s.mu.Unlock()
	for c := range open {
		_ = c.Conn.Close()
	}
}

// dialDoH is the dial of DoH over TCP.
func (c *DNSClient) dialDoH(ctx context.Context, network, addr string) (net.Conn, error) {
	conn, err := Dialer(0).DialContext(ctx, c.AddrFamily.Network(network), addr)
	if err != nil {
		return nil, err
	}
	return c.tcpConns.add(conn)
}

// Close closes the connections a DoH client has open. It keeps them for its
// next query, over HTTP/2 for as long as the server does, so whoever makes a
// client for a few queries closes it after them. So does a DoT or DoQ client
// with WithConnReuse; the others keep none. A closed client is not used again.
//
// http.Client.CloseIdleConnections is not enough: a query that was cancelled or
// timed out may still hold its connection for a moment after it has returned,
// and a connection whose dial outlived its query is not there yet. Neither
// would be closed later.
func (c *DNSClient) Close() {
	if c.pool != nil {
		c.pool.close()
	}
	if c.HTTPClient == nil {
		return
	}
	c.HTTPClient.CloseIdleConnections()
	c.tcpConns.close()
	if tr, ok := c.HTTPClient.Transport.(io.Closer); ok { // HTTP/3
		_ = tr.Close()
	}
}
