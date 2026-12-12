/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package imr

import (
	"context"
	"errors"
	"time"

	"github.com/johanix/tdns/v2/cache"
	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

// DoH over HTTP/3 toward authoritative servers (the DoH design of 2026-12-09,
// R9, and Q5 as decided on 2026-12-09):
//
//   - A server whose signal offers DoH over h3 gets h3 first, unless the
//     operator turned the preference off (prefer-doh-h3: false) and the
//     server offers h2 as well.
//   - An h3 attempt that fails is remembered in the server's per-endpoint
//     backoff, keyed by address, port and core.TransportDoH3, so it follows
//     the configured backoff policy and never holds h2 back. While it is in
//     backoff, h2 is used.
//   - When h3 fails and the server offers h2, the same attempt goes on over
//     h2. A server that offers h3 alone has no usable DoH while h3 fails or
//     is backed off, and the attempt fails, so that selection moves on.
//
// h2 and h3 share the record's port (R7): the HTTP/3 client dials UDP at the
// port the TCP one dials.

// h3FirstTimeout bounds an h3 attempt that h2 may follow, leaving the rest
// of the exchange's time to h2: a QUIC handshake toward a path that drops UDP
// would otherwise take all of it.
var h3FirstTimeout = core.DefaultClientTimeout / 2

// errDoHH3Unavailable is a DoH attempt to a server that offers DoH over h3
// alone while h3 is backed off.
var errDoHH3Unavailable = errors.New("DoH is offered over HTTP/3 alone, and HTTP/3 to this endpoint is backed off")

// preferDoHH3 says whether h3 is tried first where h2 is offered too.
func (imr *Imr) preferDoHH3() bool {
	return imr == nil || imr.Options == nil || imr.Options[OptPreferDoHH3] != "false"
}

// dohVersionClient is the client a DoH attempt to d goes through, by the
// HTTP versions the signal offers (d.dohH3, d.dohNoH2): h2 is the client the
// attempt goes through over h2 (dohClientFor), base the resolver's DoH
// client that the HTTP/3 one is made from.
func (imr *Imr) dohVersionClient(base, h2 core.DNSClienter, d endpointDial) core.DNSClienter {
	useH3 := d.dohH3 && (d.dohNoH2 || imr.preferDoHH3()) &&
		d.server.IsEndpointAddrAvailable(d.addr, d.keyPort, core.TransportDoH3)
	if useH3 {
		if h3 := dohH3ClientFor(base, d); h3 != nil {
			c := &h3FirstClient{h3: h3, server: d.server, addr: d.addr, port: d.keyPort}
			if !d.dohNoH2 {
				c.h2 = h2
			}
			return c
		}
	}
	if d.dohNoH2 {
		return failingClient{t: core.TransportDoH, err: errDoHH3Unavailable}
	}
	return h2
}

// h3FirstClient sends a DoH query over HTTP/3, and when that fails books the
// failure against h3 at the endpoint and, if the server offers h2, sends it
// again over h2.
type h3FirstClient struct {
	h3, h2 core.DNSClienter // h2 is nil when the server offers h3 alone
	server *cache.AuthServer
	addr   string
	port   uint16
}

func (c *h3FirstClient) TransportKind() core.Transport { return core.TransportDoH }

func (c *h3FirstClient) Exchange(msg *dns.Msg, server string, debug bool) (*dns.Msg, time.Duration, error) {
	r, rtt, _, err := c.ExchangeContextWithResult(context.Background(), msg, server, debug)
	return r, rtt, err
}

func (c *h3FirstClient) ExchangeWithResult(msg *dns.Msg, server string, debug bool) (*dns.Msg, time.Duration, core.ExchangeResult, error) {
	return c.ExchangeContextWithResult(context.Background(), msg, server, debug)
}

func (c *h3FirstClient) ExchangeContextWithResult(ctx context.Context, msg *dns.Msg, server string, debug bool) (*dns.Msg, time.Duration, core.ExchangeResult, error) {
	ctx3, cancel := ctx, context.CancelFunc(func() {})
	if c.h2 != nil {
		ctx3, cancel = context.WithTimeout(ctx, h3FirstTimeout)
	}
	r, rtt, xres, err := core.ExchangeCtxWithResult(ctx3, c.h3, msg, server, debug)
	cancel()
	if err == nil {
		// The answer is counted by tryServer, with its query's class
		// (xres.HTTP3).
		c.server.RecordEndpointAddrSuccess(c.addr, c.port, core.TransportDoH3)
		return r, rtt, xres, nil
	}
	if ctx.Err() != nil {
		// The query was given up, not h3: nothing to book against it.
		return r, rtt, xres, err
	}
	c.server.RecordEndpointAddrFailure(c.addr, c.port, core.TransportDoH3, err)
	c.server.IncrementH3Failed()
	if c.h2 == nil {
		return r, rtt, xres, err
	}
	r2, rtt2, xres2, err2 := core.ExchangeCtxWithResult(ctx, c.h2, msg, server, debug)
	return r2, rtt + rtt2, xres2, err2
}

// failingClient fails every exchange with err, sending nothing.
type failingClient struct {
	t   core.Transport
	err error
}

func (c failingClient) TransportKind() core.Transport { return c.t }

func (c failingClient) Exchange(*dns.Msg, string, bool) (*dns.Msg, time.Duration, error) {
	return nil, 0, c.err
}

func (c failingClient) ExchangeWithResult(*dns.Msg, string, bool) (*dns.Msg, time.Duration, core.ExchangeResult, error) {
	return nil, 0, core.ExchangeResult{WireTransport: c.t}, c.err
}
