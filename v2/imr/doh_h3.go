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
//     h2. A server that offers h3 alone has no usable DoH while h3 is backed
//     off: selection leaves it out, and no attempt is made (dohUsable). Its
//     failures over h3 are booked against h3 only (dohH3Only).
//
// h2 and h3 share the record's port (R7): the HTTP/3 client dials UDP at the
// port the TCP one dials.

// An attempt over h3 and h2 is one exchange, with one client timeout for
// both (h3FirstClient.timeout): an h3 attempt that h2 may follow gets half of
// it, and h2 what is left. A QUIC handshake toward a path that drops UDP
// would otherwise take all of it, and h2 after it its own full timeout: an
// exchange half as long again as the client timeout, which leaves the
// query's budget too little for another server.

// errDoHH3Unavailable is a DoH attempt to a server that offers DoH over h3
// alone while h3 is backed off.
var errDoHH3Unavailable = errors.New("DoH is offered over HTTP/3 alone, and HTTP/3 to this endpoint is backed off")

// dohUsable says whether a DoH attempt to d has an HTTP version to go over:
// any but h3 offered alone while h3 is backed off at the endpoint. Selection
// leaves such an endpoint out, and tryServer makes no attempt there: nothing
// would be sent, so nothing is booked against the server, its address
// family or its DoH (HTTP/2) backoff.
func dohUsable(d endpointDial) bool {
	return !d.dohNoH2 || d.server.IsEndpointAddrAvailable(d.addr, d.keyPort, core.TransportDoH3)
}

// dohH3Only says whether a DoH attempt to d goes over HTTP/3 alone, the
// signal offering DoH over h3 and not h2. Its failures are h3's, booked by
// h3FirstClient against h3 at the endpoint (core.TransportDoH3), and not
// against doh, whose backoff is h2's: a later signal that offers h2 as well
// then finds h2 free.
func dohH3Only(t core.Transport, d endpointDial) bool {
	return t == core.TransportDoH && d.dohNoH2
}

// preferDoHH3 says whether h3 is tried first where h2 is offered too.
func (imr *Imr) preferDoHH3() bool {
	return imr == nil || imr.Options == nil || imr.Options[OptPreferDoHH3] != "false"
}

// dohVersionClient is the client a DoH attempt to d goes through, by the
// HTTP versions the signal offers (d.dohH3, d.dohNoH2): h2 is the client the
// attempt goes through over h2 (dohClientFor), base the resolver's DoH
// client that the HTTP/3 one is made from.
func (imr *Imr) dohVersionClient(base, h2 core.DNSClienter, d endpointDial) core.DNSClienter {
	return imr.dohVersionClientBooking(base, h2, d, true)
}

// dohProbeClient is the client the stub probe reaches a DoH endpoint d
// through: the one a query would take (dohVersionClient), h3 first where the
// signal offers it and h2 after it, but one that books nothing on the
// server, h3's backoff and counters included. The probe only reports.
// failingClient (errDoHH3Unavailable) where a query would send nothing.
func (imr *Imr) dohProbeClient(base core.DNSClienter, d endpointDial) core.DNSClienter {
	return imr.dohVersionClientBooking(base, dohClientFor(base, d), d, false)
}

// dohVersionClientBooking is dohVersionClient; with book false, the client
// it gives records nothing on d.server.
func (imr *Imr) dohVersionClientBooking(base, h2 core.DNSClienter, d endpointDial, book bool) core.DNSClienter {
	useH3 := d.dohH3 && (d.dohNoH2 || imr.preferDoHH3()) &&
		d.server.IsEndpointAddrAvailable(d.addr, d.keyPort, core.TransportDoH3)
	if useH3 {
		if h3 := dohH3ClientFor(base, d); h3 != nil {
			c := &h3FirstClient{h3: h3, addr: d.addr, port: d.keyPort}
			if book {
				c.server = d.server
			}
			if bc, ok := base.(*core.DNSClient); ok {
				c.timeout = bc.Timeout
			}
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
	h3, h2 core.DNSClienter  // h2 is nil when the server offers h3 alone
	server *cache.AuthServer // nil: nothing is booked (the stub probe)
	addr   string
	port   uint16
	// timeout bounds the whole exchange, h3 and h2 after it: the resolver
	// DoH client's timeout, core.DefaultClientTimeout when it gives none.
	timeout time.Duration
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
	budget := c.timeout
	if budget <= 0 {
		budget = core.DefaultClientTimeout
	}
	// One deadline for the whole exchange: http.Client.Timeout bounds each
	// request alone, so h2 after a slow h3 would get its full timeout again.
	ctxAll, cancelAll := context.WithTimeout(ctx, budget)
	defer cancelAll()
	ctx3, cancel := ctxAll, context.CancelFunc(func() {})
	if c.h2 != nil {
		ctx3, cancel = context.WithTimeout(ctxAll, budget/2)
	}
	r, rtt, xres, err := core.ExchangeCtxWithResult(ctx3, c.h3, msg, server, debug)
	cancel()
	answered := false // h3 replied, to another question
	if err == nil {
		var qerr error
		if r != nil {
			qerr = replyMatchesQuery(r, msg)
		}
		// The answer is counted by tryServer, with its query's class
		// (xres.HTTP3). A reply to some other question is no answer, and
		// must not clear h3's backoff, or consecutive bad replies would
		// never back off further than the first. Where h2 is offered too
		// it is an h3 failure like any other, and h2 is tried after it
		// (below). Over h3 alone it goes back to tryServer, which discards
		// it and books it against h3 (replyMatchesQuery, xres.HTTP3): the
		// host answered, and the family tracker counts it as reached.
		if qerr == nil || c.h2 == nil {
			if r != nil && qerr == nil {
				c.server.RecordEndpointAddrSuccess(c.addr, c.port, core.TransportDoH3)
			}
			return r, rtt, xres, nil
		}
		// h3's failure whatever the caller's deadline: the reply came.
		err, answered = qerr, true
	} else if ctxEnded(ctx, time.Now()) {
		// The query was given up, not h3: nothing to book against it. The
		// caller's deadline is read from the clock too (ctxEnded), as
		// core.DNSClient's exchange reads it: an exchange can end at the
		// deadline before ctx's timer has marked it done. ctx is the
		// caller's and not ctx3: h3 running out of its own half of the
		// budget, while the query goes on, is h3's failure.
		return r, rtt, xres, err
	}
	c.server.RecordEndpointAddrFailure(c.addr, c.port, core.TransportDoH3, err)
	c.server.IncrementH3Failed()
	if c.h2 == nil {
		return r, rtt, xres, err
	}
	r2, rtt2, xres2, err2 := core.ExchangeCtxWithResult(ctxAll, c.h2, msg, server, debug)
	if err2 != nil && answered {
		// h2's failure is the exchange's error, but the host answered over
		// h3: the family tracker must not count it as unreached (hostReached).
		err2 = hostAnsweredError{err2}
	}
	return r2, rtt + rtt2, xres2, err2
}

// hostAnsweredError is an exchange's error where the host had answered
// first, with a reply that was no answer: h3's reply to another question,
// before h2 failed. It reads as the error it wraps, and says the host was
// reached (hostReached).
type hostAnsweredError struct{ err error }

func (e hostAnsweredError) Error() string { return e.err.Error() }
func (e hostAnsweredError) Unwrap() error { return e.err }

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
