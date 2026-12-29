/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

func dialer(name string, port int, tlsConf *tls.Config) (func() (conn, error), error) {
	addr := net.JoinHostPort(*host, strconv.Itoa(port))
	withALPN := func(proto string) *tls.Config {
		c := tlsConf.Clone()
		c.NextProtos = []string{proto}
		return c
	}
	switch name {
	case "udp":
		return func() (conn, error) {
			c, err := net.Dial("udp", addr)
			if err != nil {
				return nil, err
			}
			return newIDConn(c, false), nil
		}, nil
	case "tcp":
		return func() (conn, error) {
			c, err := dialTCP(context.Background(), addr)
			if err != nil {
				return nil, err
			}
			return newIDConn(c, true), nil
		}, nil
	case "dot":
		conf := withALPN("dot")
		return func() (conn, error) {
			c, err := dialTCP(context.Background(), addr)
			if err != nil {
				return nil, err
			}
			tc := tls.Client(c, conf)
			ctx, cancel := context.WithTimeout(context.Background(), queryTimeout)
			defer cancel()
			if err := tc.HandshakeContext(ctx); err != nil {
				c.Close()
				return nil, err
			}
			return newIDConn(tc, true), nil
		}, nil
	case "doq":
		conf := withALPN("doq")
		return func() (conn, error) {
			ctx, cancel := context.WithTimeout(context.Background(), queryTimeout)
			defer cancel()
			c, err := quic.DialAddr(ctx, addr, conf, nil)
			if err != nil {
				return nil, err
			}
			return doqConn{c}, nil
		}, nil
	case "doh2":
		return func() (conn, error) {
			tr := &http.Transport{
				TLSClientConfig:   tlsConf.Clone(),
				ForceAttemptHTTP2: true,
				DialContext:       func(ctx context.Context, _, _ string) (net.Conn, error) { return dialTCP(ctx, addr) },
				MaxConnsPerHost:   1,
			}
			return &dohConn{&http.Client{Transport: tr, Timeout: queryTimeout}, "https://" + addr + *path, 2, tr.CloseIdleConnections, atomic.Bool{}}, nil
		}, nil
	case "doh3":
		return func() (conn, error) {
			tr := &http3.Transport{TLSClientConfig: tlsConf.Clone()}
			return &dohConn{&http.Client{Transport: tr, Timeout: queryTimeout}, "https://" + addr + *path, 3, func() { tr.Close() }, atomic.Bool{}}, nil
		}, nil
	}
	return nil, fmt.Errorf("unknown transport %q", name)
}

// dialTCP takes a random source address, as many short connections from one
// address run out of ports.
func dialTCP(ctx context.Context, addr string) (net.Conn, error) {
	d := net.Dialer{Timeout: queryTimeout}
	if *sources > 1 {
		d.LocalAddr = &net.TCPAddr{IP: net.IPv4(127, 0, 1, byte(1+rand.IntN(min(*sources, 250))))}
	}
	return d.DialContext(ctx, "tcp", addr)
}

// idConn is UDP, TCP or DoT: answers are matched to queries by ID.
type idConn struct {
	c      net.Conn
	stream bool // each message has its length first

	mu      sync.Mutex
	nextID  uint16
	waiting map[uint16]chan []byte
	err     error
}

func newIDConn(c net.Conn, stream bool) *idConn {
	ic := &idConn{c: c, stream: stream, waiting: map[uint16]chan []byte{}}
	go ic.read()
	return ic
}

func (ic *idConn) read() {
	var err error
	r := io.Reader(ic.c)
	if ic.stream {
		r = bufio.NewReaderSize(ic.c, 65535)
	}
	buf := make([]byte, 65535)
	for {
		var n int
		if ic.stream {
			var l [2]byte
			if _, err = io.ReadFull(r, l[:]); err == nil {
				n = int(binary.BigEndian.Uint16(l[:]))
				_, err = io.ReadFull(r, buf[:n])
			}
		} else {
			n, err = r.Read(buf)
		}
		if err != nil {
			break
		}
		if n < 12 {
			continue
		}
		id := binary.BigEndian.Uint16(buf)
		ic.mu.Lock()
		ch := ic.waiting[id]
		delete(ic.waiting, id)
		ic.mu.Unlock()
		if ch != nil {
			ch <- bytes.Clone(buf[:n])
		}
	}
	ic.mu.Lock()
	ic.err = err
	for _, ch := range ic.waiting {
		close(ch)
	}
	ic.waiting = nil
	ic.mu.Unlock()
}

func (ic *idConn) query(q []byte) ([]byte, error) {
	ch := make(chan []byte, 1)
	ic.mu.Lock()
	if ic.err != nil {
		ic.mu.Unlock()
		return nil, ic.err
	}
	for ic.nextID++; ic.waiting[ic.nextID] != nil; ic.nextID++ {
	}
	id := ic.nextID
	ic.waiting[id] = ch
	ic.mu.Unlock()
	binary.BigEndian.PutUint16(q, id)
	if ic.stream {
		q = append(binary.BigEndian.AppendUint16(make([]byte, 0, len(q)+2), uint16(len(q))), q...)
	}
	if _, err := ic.c.Write(q); err != nil {
		return nil, err
	}
	timeout := time.NewTimer(queryTimeout)
	defer timeout.Stop()
	select {
	case a, ok := <-ch:
		if !ok {
			return nil, errors.New("connection closed by the server")
		}
		return a, nil
	case <-timeout.C:
		ic.mu.Lock()
		delete(ic.waiting, id)
		ic.mu.Unlock()
		return nil, errors.New("timeout")
	}
}

func (ic *idConn) close() { ic.c.Close() }

func (ic *idConn) resumed() bool {
	c, ok := ic.c.(*tls.Conn)
	return ok && c.ConnectionState().DidResume
}

// doqConn has a stream for each query (RFC 9250), with ID 0.
type doqConn struct{ c *quic.Conn }

func (d doqConn) query(q []byte) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), queryTimeout)
	defer cancel()
	s, err := d.c.OpenStreamSync(ctx)
	if err != nil {
		return nil, err
	}
	_ = s.SetDeadline(time.Now().Add(queryTimeout))
	if _, err := s.Write(append(binary.BigEndian.AppendUint16(make([]byte, 0, len(q)+2), uint16(len(q))), q...)); err != nil {
		return nil, err
	}
	_ = s.Close()
	a, err := io.ReadAll(s)
	if err != nil || len(a) < 2 {
		return nil, fmt.Errorf("answer of %d bytes (%v)", len(a), err)
	}
	return a[2:], nil
}

func (d doqConn) close() { _ = d.c.CloseWithError(0, "") }

func (d doqConn) resumed() bool { return d.c.ConnectionState().TLS.DidResume }

// dohConn is a client of its own, so that it is one connection.
type dohConn struct {
	c     *http.Client
	url   string
	major int
	stop  func()

	didResume atomic.Bool
}

func (d *dohConn) query(q []byte) ([]byte, error) {
	resp, err := d.c.Post(d.url, "application/dns-message", bytes.NewReader(q))
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	d.didResume.Store(resp.TLS != nil && resp.TLS.DidResume)
	a, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK || resp.ProtoMajor != d.major {
		return nil, fmt.Errorf("%s status %d", resp.Proto, resp.StatusCode)
	}
	return a, nil
}

func (d *dohConn) close() { d.stop() }

func (d *dohConn) resumed() bool { return d.didResume.Load() }
