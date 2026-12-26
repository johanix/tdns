/*
 * Copyright (c) 2024, 2025 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package core

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"strings"
	"time"

	"github.com/miekg/dns"
	"github.com/quic-go/quic-go"
)

// Transport represents the DNS transport protocol
type Transport uint8

const (
	TransportDo53 Transport = iota + 1
	TransportDoT
	TransportDoH
	TransportDoQ
	// TransportDo53TCP is an internal transport: plain DNS over TCP only.
	// Not selectable via config; used when parent DS signals a large algorithm.
	TransportDo53TCP
	// TransportDoH3 is not a transport but a key: DoH over HTTP/3, which the
	// resolver's per-endpoint backoff keeps apart from DoH over HTTP/2, so
	// that a failed HTTP/3 never holds HTTP/2 back (the DoH design of
	// 2026-12-09, Q5). Never selected, never a signal token: h2 and h3 are
	// versions of one transport, doh.
	TransportDoH3
)

var TransportToString = map[Transport]string{
	TransportDo53:    "do53",
	TransportDoT:     "dot",
	TransportDoH:     "doh",
	TransportDoQ:     "doq",
	TransportDo53TCP: "do53-tcp",
	TransportDoH3:    "doh3",
}

// StringToTransport converts a string transport name to Transport type
func StringToTransport(s string) (Transport, error) {
	switch s {
	case "do53", "Do53":
		return TransportDo53, nil
	case "udp", "UDP":
		// The oots token for TransportDo53: UDP, retried over TCP after
		// truncation.
		return TransportDo53, nil
	case "do53-tcp", "Do53-TCP":
		return TransportDo53TCP, nil
	case "tcp", "TCP":
		return TransportDo53TCP, nil
	case "dot", "DoT", "DoT-TCP":
		return TransportDoT, nil
	case "doh", "DoH", "DoH-TCP":
		return TransportDoH, nil
	case "doq", "DoQ", "DoQ-TCP":
		return TransportDoQ, nil
	default:
		return TransportDo53, fmt.Errorf("unknown transport: %s", s)
	}
}

// IsEncryptedTransport returns true if the transport is encrypted (doq, dot, doh), false for do53
func IsEncryptedTransport(t Transport) bool {
	return t == TransportDoT || t == TransportDoH || t == TransportDoQ
}

// DefaultClientTimeout bounds one exchange. Exported because the forwarding
// path divides it into per-upstream slices (#470): as two separate literals
// the budget and the thing it is a budget for could drift apart silently.
const DefaultClientTimeout = 5 * time.Second

// DNSClienter abstracts a single network exchange so callers can be tested
// with a fake. The concrete *DNSClient implements it.
//
// The two methods here take no context.Context, and the interface keeps it
// that way so every existing implementation (including out-of-tree ones)
// still satisfies it. Cancellation lives in the optional ContextExchanger
// half below, which *DNSClient does implement; callers holding a ctx should
// go through ExchangeCtx / ExchangeCtxWithResult rather than calling
// Exchange directly, so a client that can be interrupted is interrupted and
// one that cannot still runs.
type DNSClienter interface {
	Exchange(msg *dns.Msg, server string, debug bool) (*dns.Msg, time.Duration, error)
	ExchangeWithResult(msg *dns.Msg, server string, debug bool) (*dns.Msg, time.Duration, ExchangeResult, error)
	TransportKind() Transport
}

// ContextExchanger is the context-aware half of DNSClienter: an exchange that
// a cancelled ctx interrupts MID-FLIGHT, not merely between attempts. Without
// it a hung server holds a query for the full client timeout (5s default),
// which is what bounded how fast the forwarding path's ordered failover could
// move on, and what delayed shutdown and query-budget enforcement on the
// iterative path (#435).
//
// Kept separate from DNSClienter deliberately: adding a method to that
// interface would break every implementation that does not have one, and a
// fake with no sockets has nothing to interrupt.
type ContextExchanger interface {
	ExchangeContextWithResult(ctx context.Context, msg *dns.Msg, server string, debug bool) (*dns.Msg, time.Duration, ExchangeResult, error)
}

// ExchangeCtxWithResult runs one exchange under ctx: cancellable when the
// client implements ContextExchanger, and otherwise the plain call preceded
// by a ctx check (a cancel is then still observed between attempts, which is
// where it was observed before this existed).
func ExchangeCtxWithResult(ctx context.Context, c DNSClienter, msg *dns.Msg, server string, debug bool) (*dns.Msg, time.Duration, ExchangeResult, error) {
	if cc, ok := c.(ContextExchanger); ok {
		return cc.ExchangeContextWithResult(ctx, msg, server, debug)
	}
	if err := ctx.Err(); err != nil {
		return nil, 0, ExchangeResult{WireTransport: c.TransportKind()}, err
	}
	return c.ExchangeWithResult(msg, server, debug)
}

// ExchangeCtx is ExchangeCtxWithResult without the wire-transport detail.
func ExchangeCtx(ctx context.Context, c DNSClienter, msg *dns.Msg, server string, debug bool) (*dns.Msg, time.Duration, error) {
	r, rtt, _, err := ExchangeCtxWithResult(ctx, c, msg, server, debug)
	return r, rtt, err
}

// exchangeCancellable performs one dns.Client exchange that a cancelled ctx
// actually interrupts.
//
// client.ExchangeContext is not enough on its own, which is easy to miss: it
// passes the context to the dial and then uses only ctx.Deadline() to tighten
// the socket deadlines. It never watches ctx.Done(). A context that is
// cancellable but carries no deadline -- which is what a shutdown context is
// -- therefore leaves a read in progress running to the client's own timeout.
// Closing the connection is what actually stops it. (Same shape, and the same
// reasoning, as exchangeCancellable in v2/childsync_utils.go.)
//
// A context with no Done channel (context.Background, i.e. every caller of
// the plain Exchange) skips the watcher goroutine entirely, so the
// non-cancellable path costs exactly what it did before.
func exchangeCancellable(ctx context.Context, client *dns.Client, msg *dns.Msg, addr string) (*dns.Msg, time.Duration, string, error) {
	if HasDialCheck(ctx) && client.Dialer == nil {
		// A copy: the client may be in use by others.
		checked := *client
		checked.Dialer = Dialer(client.Timeout)
		client = &checked
	}
	conn, err := client.DialContext(ctx, addr)
	if err != nil {
		return nil, 0, "", err
	}
	defer conn.Close()
	// Taken from the connection, not from addr: addr may be a name.
	remote := conn.RemoteAddr().String()

	if done := ctx.Done(); done != nil {
		finished := make(chan struct{})
		defer close(finished)
		go func() {
			select {
			case <-done:
				// Unblocks a read that has already begun; the exchange
				// returns an error on a closed connection, which the caller
				// reads as abandoned via its own ctx.Err() check.
				conn.Close()
			case <-finished:
			}
		}()
	}

	r, rtt, err := client.ExchangeWithConnContext(ctx, msg, conn)
	return r, rtt, remote, err
}

// DNSClient represents a DNS client that supports multiple transport protocols
type DNSClient struct {
	Port            string
	Transport       Transport
	TLSConfig       *tls.Config
	HTTPClient      *http.Client
	QUICConfig      *quic.Config
	Timeout         time.Duration
	DNSClientUDP    *dns.Client
	DNSClientTCP    *dns.Client
	DNSClientTLS    *dns.Client
	DisableFallback bool
	ForceTCP        bool
	// AddrFamily restricts the IP family used to reach the server
	// (WithAddrFamily); FamilyAny, the zero value, is dual-stack.
	AddrFamily AddrFamily
	// DoHPath is where a DoH query is POSTed (WithDoHPath): a path as it
	// appears in the URL, optionally with ?query. Empty is /dns-query.
	DoHPath string
	// DoHHost is the Host DoH sends (WithDoHHost); "" is the server as
	// dialled.
	DoHHost string
	// dohPathExact sends DoHPath as it is, "/" too (WithDoHTemplate).
	dohPathExact bool
	// HTTP3 says the DoH client speaks HTTP/3 (WithHTTP3).
	HTTP3 bool
	// logger is where the client logs (WithLogger); nil is the log package's.
	logger *log.Logger
}

type DNSClientOption func(*DNSClient)

// WithLogger sets the logger the client logs through: the UDP-to-TCP
// fallbacks and the DoQ failures. Without it, the log package's.
func WithLogger(lg *log.Logger) DNSClientOption {
	return func(c *DNSClient) {
		c.logger = lg
	}
}

func (c *DNSClient) log() *log.Logger {
	if c.logger != nil {
		return c.logger
	}
	return log.Default()
}

func WithDisableFallback() DNSClientOption {
	return func(c *DNSClient) {
		c.DisableFallback = true
	}
}

func WithForceTCP() DNSClientOption {
	return func(c *DNSClient) {
		c.ForceTCP = true
	}
}

// WithTimeout sets the per-query timeout (dig's +time=).
//
// It reaches into the transport clients as well as the field, because options
// are applied AFTER NewDNSClient has already built the dns.Client, http.Client
// and quic.Config from DefaultClientTimeout. Setting c.Timeout alone would
// leave every actual transport on the default while the field claimed
// otherwise -- a timeout that reports as configured and does nothing.
//
// A non-positive duration is ignored rather than producing a client that times
// out instantly.
func WithTimeout(d time.Duration) DNSClientOption {
	return func(c *DNSClient) {
		if d <= 0 {
			return
		}
		c.Timeout = d
		if c.DNSClientUDP != nil {
			c.DNSClientUDP.Timeout = d
		}
		if c.DNSClientTCP != nil {
			c.DNSClientTCP.Timeout = d
		}
		if c.DNSClientTLS != nil {
			c.DNSClientTLS.Timeout = d
		}
		if c.HTTPClient != nil {
			c.HTTPClient.Timeout = d
		}
		if c.QUICConfig != nil {
			c.QUICConfig.MaxIdleTimeout = d
			c.QUICConfig.KeepAlivePeriod = d / 2
		}
	}
}

// defaultDoHPath is where a DoH query goes when no path was given: the
// path RFC 8484's examples use, and what most servers answer on.
const defaultDoHPath = "/dns-query"

// WithDoHPath sets the path a DoH query is POSTed to, for a server that
// answers somewhere other than /dns-query: RFC 8484 leaves the path to the
// server, and some resolvers serve each user on a path of their own.
// target is the path as it appears in the URL, percent-encoding and all,
// optionally followed by ?query, which is sent as given. "" or "/" keeps
// /dns-query, also after a WithDoHTemplate. No effect on the other
// transports.
func WithDoHPath(target string) DNSClientOption {
	return func(c *DNSClient) {
		c.DoHPath = target
		c.dohPathExact = false
	}
}

// dohURL is the URL exchangeDoH POSTs to: hostPort, which dialAddr has
// already joined, and c.DoHPath, or /dns-query when that has no path.
func (c *DNSClient) dohURL(hostPort string) string {
	path, query, _ := strings.Cut(c.DoHPath, "?")
	switch {
	case path == "" || path == "/" && !c.dohPathExact:
		path = defaultDoHPath
	case path[0] != '/':
		path = "/" + path
	}
	u := "https://" + hostPort + path
	if query != "" {
		u += "?" + query
	}
	return u
}

// urlErrCause strips the request URL from a net/http error. Its
// *url.Error quotes the whole URL, and a DoH path may be a per-user
// token (WithDoHPath) that does not belong in an error message.
func urlErrCause(err error) error {
	var uerr *url.Error
	if errors.As(err, &uerr) && uerr.Err != nil {
		return uerr.Err
	}
	return err
}

// WithTsigSecret enables TSIG on the underlying miekg clients (Do53 / Do53-TCP /
// DoT). A query signed with msg.SetTsig(keyname, algo, ...) is then MAC'd on
// send, and the response's TSIG is verified on receive, using the base64 secret
// looked up by keyname. keyname is canonicalised to an FQDN to match the wire
// key name. No effect on DoH/DoQ, which use non-dns.Client transports.
func WithTsigSecret(keyname, secret string) DNSClientOption {
	return func(c *DNSClient) {
		m := map[string]string{dns.Fqdn(keyname): secret}
		for _, cl := range []*dns.Client{c.DNSClientUDP, c.DNSClientTCP, c.DNSClientTLS} {
			if cl != nil {
				cl.TsigSecret = m
			}
		}
	}
}

// NewDNSClient creates a new DNS client with the specified transport
// XXX: Once we can do cert validation we should add a WithVerifyCertificates() option.
func NewDNSClient(transport Transport, port string, tlsConfig *tls.Config, opts ...DNSClientOption) *DNSClient {
	if tlsConfig == nil {
		switch transport {
		case TransportDoT, TransportDoH:
			tlsConfig = &tls.Config{
				InsecureSkipVerify: true,
				MinVersion:         tls.VersionTLS12,
			}
		case TransportDoQ:
			tlsConfig = &tls.Config{
				InsecureSkipVerify: true,
				NextProtos:         []string{"doq"},
				MinVersion:         tls.VersionTLS12,
			}
		default:
			tlsConfig = &tls.Config{
				MinVersion: tls.VersionTLS12,
			}
		}
	}

	client := &DNSClient{
		Transport: transport,
		Port:      port,
		TLSConfig: tlsConfig,
		Timeout:   DefaultClientTimeout,
	}

	// Initialize transport-specific configurations
	switch transport {
	case TransportDo53:
		client.DNSClientUDP = &dns.Client{Net: "udp", Timeout: client.Timeout}
		client.DNSClientTCP = &dns.Client{Net: "tcp", Timeout: client.Timeout}
	case TransportDo53TCP:
		client.DNSClientTCP = &dns.Client{Net: "tcp", Timeout: client.Timeout}
		client.ForceTCP = true
	case TransportDoT:
		client.DNSClientTLS = &dns.Client{
			Net:       "tcp-tls",
			TLSConfig: tlsConfig,
			Timeout:   client.Timeout,
		}
	case TransportDoH:
		// The client's own copy, shared with its transport so that a
		// change made through c.TLSConfig still applies: net/http adds
		// h2 and http/1.1 to the NextProtos of the config it is given,
		// and the caller's is left alone.
		client.TLSConfig = tlsConfig.Clone()
		client.HTTPClient = &http.Client{
			Transport: &http.Transport{
				TLSClientConfig: client.TLSConfig,
				// HTTP/2 is the minimum RECOMMENDED version for DoH
				// (RFC 8484 section 5.2), and some servers speak no
				// other. net/http leaves it off for a transport with
				// its own TLS config unless asked.
				ForceAttemptHTTP2: true,
				DialContext:       Dialer(0).DialContext,
			},
			// A DNS message is not sent on to another URL: a redirect
			// to http: would carry it in clear, past the TLS config
			// and any pin in it. A 3xx is the response, and an error.
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
			Timeout: client.Timeout,
		}
	case TransportDoQ:
		// Ensure TLS 1.3 for DoQ per RFC 9250
		if client.TLSConfig != nil && client.TLSConfig.MinVersion < tls.VersionTLS13 {
			client.TLSConfig.MinVersion = tls.VersionTLS13
		}
		client.QUICConfig = &quic.Config{
			MaxIdleTimeout:  client.Timeout,
			KeepAlivePeriod: client.Timeout / 2,
		}
	}

	for _, opt := range opts {
		opt(client)
	}

	return client
}

// TransportKind returns the transport this client was configured for.
// Satisfies the DNSClienter interface.
func (c *DNSClient) TransportKind() Transport { return c.Transport }

// ExchangeResult describes what actually happened on the wire for an Exchange:
// the transport that carried the returned response (Do53 vs Do53TCP after an
// internal fallback) and whether a Do53/UDP response was TC=1 truncated and
// retried over TCP. The IMR uses this to record accurate per-server
// transport-usage and truncation statistics; the plain Exchange wrapper below
// discards it so existing callers are unaffected.
type ExchangeResult struct {
	WireTransport Transport // transport that carried the returned response
	Truncated     bool      // a Do53/UDP response had TC=1 and was retried over TCP
	// RemoteAddr is the "ip:port" the exchange actually connected to, i.e.
	// the server AFTER name resolution. A name can have several addresses
	// and -4/-6 picks among them, so the name alone does not say which
	// server answered. Empty when no connection was made (a failed dial)
	// or the transport cannot report it.
	RemoteAddr string
	// FailedBeforeCtxEnded marks an error the server gave while ctx was
	// still live: a UDP leg that failed on its own, kept when the TCP
	// fallback after it failed too, even if ctx had ended by then. A caller
	// that tells an abandoned exchange from a failed one by ctx counts this
	// one as failed.
	FailedBeforeCtxEnded bool
	// HTTP3 says a DoH response came over HTTP/3 (a client with HTTP3).
	HTTP3 bool
}

// Exchange sends a DNS message and returns the response. Thin wrapper over
// ExchangeWithResult that discards the wire-transport/truncation detail.
func (c *DNSClient) Exchange(msg *dns.Msg, server string, debug bool) (*dns.Msg, time.Duration, error) {
	r, rtt, _, err := c.ExchangeWithResult(msg, server, debug)
	return r, rtt, err
}

// ExchangeWithResult is Exchange plus an ExchangeResult reporting the actual
// wire transport used and whether a TC=1 truncation drove a UDP->TCP upgrade.
// The (msg, rtt, err) return values are identical to Exchange's.
func (c *DNSClient) ExchangeWithResult(msg *dns.Msg, server string, debug bool) (*dns.Msg, time.Duration, ExchangeResult, error) {
	return c.exchange(context.Background(), msg, server, debug)
}

// ExchangeContext is Exchange bounded by ctx as well as by c.Timeout: a
// cancel interrupts a request already on the wire.
func (c *DNSClient) ExchangeContext(ctx context.Context, msg *dns.Msg, server string, debug bool) (*dns.Msg, time.Duration, error) {
	r, rtt, _, err := c.exchange(ctx, msg, server, debug)
	return r, rtt, err
}

// ExchangeContextWithResult satisfies ContextExchanger: ExchangeWithResult
// bounded by ctx. This is the one real implementation; the four exported
// exchange methods differ only in whether they carry a ctx and whether they
// hand back the ExchangeResult.
func (c *DNSClient) ExchangeContextWithResult(ctx context.Context, msg *dns.Msg, server string, debug bool) (*dns.Msg, time.Duration, ExchangeResult, error) {
	return c.exchange(ctx, msg, server, debug)
}

// exchange is the single implementation behind the four exported exchange
// methods. It reports a cancellation AS a cancellation: interrupting a read
// means closing the socket, so the transport error is "use of closed network
// connection", which callers would otherwise read as "this server is broken"
// and book a backoff against — punishing a server for our own shutdown.
func (c *DNSClient) exchange(ctx context.Context, msg *dns.Msg, server string, debug bool) (*dns.Msg, time.Duration, ExchangeResult, error) {
	r, rtt, res, err := c.exchangeInner(ctx, msg, server, debug)
	// A read the caller's deadline cut short can return before the context's
	// timer marks it done: it is the deadline all the same (ctxEnded). An
	// error the server gave before that is not (FailedBeforeCtxEnded).
	if err != nil && !res.FailedBeforeCtxEnded && ctxEnded(ctx, time.Now()) {
		cerr := ctx.Err()
		if cerr == nil {
			cerr = context.DeadlineExceeded
		}
		err = fmt.Errorf("%w: exchange with %s abandoned: %v", cerr, server, err)
	}
	return r, rtt, res, err
}

// ctxEnded reports whether ctx was done at now: cancelled, or past its
// deadline. A context is marked done by a timer of its own, which can fire
// after a socket deadline set from the same instant.
func ctxEnded(ctx context.Context, now time.Time) bool {
	if ctx.Err() != nil {
		return true
	}
	dl, ok := ctx.Deadline()
	return ok && !now.Before(dl)
}

// dialAddr is the host:port an exchange dials. server may already be
// host:port, which is how a signal port is passed in; that form is used
// as-is so the client's default port is not joined on again. A bare host,
// including a bare IPv6 address, is joined with port. SplitHostPort rejects
// a bare IPv4 (no port) and a bare IPv6 (too many colons), and accepts
// "ip:port" and "[ipv6]:port". A host in brackets with no port is the bare
// host: JoinHostPort adds the brackets an IPv6 address needs, and joined as
// it is, it was wrapped twice, "[[2001:db8::1]]:853", which Dial refuses
// (#1203).
func dialAddr(server, port string) string {
	if _, _, err := net.SplitHostPort(server); err == nil {
		return server
	}
	if n := len(server); n > 2 && server[0] == '[' && server[n-1] == ']' {
		server = server[1 : n-1]
	}
	return net.JoinHostPort(server, port)
}

func (c *DNSClient) exchangeInner(ctx context.Context, msg *dns.Msg, server string, debug bool) (*dns.Msg, time.Duration, ExchangeResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, 0, ExchangeResult{WireTransport: c.Transport}, err
	}
	port := c.Port
	if c.Transport == TransportDoH && port == "" {
		port = "443"
	}
	addr := dialAddr(server, port)
	if debug {
		c.log().Printf("*** Exchange: sending %s message to %s opcode: %s qname: %s rrtype: %s",
			TransportToString[c.Transport], addr,
			dns.OpcodeToString[msg.Opcode],
			msg.Question[0].Name, dns.TypeToString[msg.Question[0].Qtype])
	}

	switch c.Transport {
	case TransportDo53, TransportDo53TCP:
		if debug {
			c.log().Printf("*** Do53 sending message to %s opcode: %s qname: %s rrtype: %s",
				addr,
				dns.OpcodeToString[msg.Opcode],
				msg.Question[0].Name, dns.TypeToString[msg.Question[0].Qtype])
		}
		if c.ForceTCP {
			r, rtt, remote, err := exchangeCancellable(ctx, c.DNSClientTCP, msg, addr)
			return r, rtt, ExchangeResult{WireTransport: TransportDo53TCP, RemoteAddr: remote}, err
		}
		r, rtt, remote, err := exchangeCancellable(ctx, c.DNSClientUDP, msg, addr)
		if err == nil && r != nil && r.Truncated && !c.DisableFallback && c.DNSClientTCP != nil {
			c.log().Printf("Do53: UDP response from %s truncated (TC=1); retrying over TCP", addr)
			tr, trtt, tremote, terr := exchangeCancellable(ctx, c.DNSClientTCP, msg, addr)
			return tr, trtt, ExchangeResult{WireTransport: TransportDo53TCP, Truncated: true, RemoteAddr: tremote}, terr
		}
		// Timeout / transient-error fallback: a single dropped UDP packet
		// (or a network blocking UDP) makes the UDP exchange return a transient
		// error. Take one shot over TCP against the same address before giving
		// up. This consolidates what used to live in the IMR tryServer path.
		// (This is NOT a truncation — Truncated stays false.)
		if err != nil && !c.DisableFallback && c.DNSClientTCP != nil && IsTransientNetErr(err) {
			// A UDP failure while ctx is live is the server's, and stays so
			// if ctx ends during the TCP leg below.
			udpFailedLive := !ctxEnded(ctx, time.Now())
			if debug {
				c.log().Printf("Do53: UDP transient error from %s (%v); retrying over TCP", addr, err)
			}
			tr, trtt, tremote, terr := exchangeCancellable(ctx, c.DNSClientTCP, msg, addr)
			if terr == nil {
				return tr, trtt, ExchangeResult{WireTransport: TransportDo53TCP, RemoteAddr: tremote}, nil
			}
			// Prefer the original UDP error if TCP also fails (operators usually
			// want to know the primary-path symptom).
			return r, rtt, ExchangeResult{WireTransport: TransportDo53, RemoteAddr: remote, FailedBeforeCtxEnded: udpFailedLive}, err
		}
		return r, rtt, ExchangeResult{WireTransport: TransportDo53, RemoteAddr: remote}, err
	case TransportDoT:
		r, rtt, remote, err := exchangeCancellable(ctx, c.DNSClientTLS, msg, addr)
		return r, rtt, ExchangeResult{WireTransport: TransportDoT, RemoteAddr: remote}, err
	case TransportDoH:
		r, rtt, remote, err := c.exchangeDoH(ctx, msg, addr, debug)
		return r, rtt, ExchangeResult{WireTransport: TransportDoH, RemoteAddr: remote, HTTP3: c.HTTP3}, err
	case TransportDoQ:
		r, rtt, remote, err := c.exchangeDoQ(ctx, msg, addr, debug)
		return r, rtt, ExchangeResult{WireTransport: TransportDoQ, RemoteAddr: remote}, err
	default:
		return nil, 0, ExchangeResult{WireTransport: c.Transport}, fmt.Errorf("unsupported transport protocol: %d", c.Transport)
	}
}

// exchangeDoT handles DNS over TLS
// func (c *DNSClientNG) exchangeDoT(msg *dns.Msg, server string) (*dns.Msg, time.Duration, error) {
//	if Globals.Debug {
//		fmt.Printf("*** DoT sending message to %s opcode: %s qname: %s rrtype: %s\n", server, dns.OpcodeToString[msg.Opcode], msg.Question[0].Name, dns.TypeToString[msg.Question[0].Qtype])
//	}
//	return c.DNSClient.Exchange(msg, net.JoinHostPort(server, "853"))
// }

// exchangeDoH handles DNS over HTTPS. ctx bounds the whole request-response,
// including reading the body: net/http cancels an in-flight request when the
// request context is done, so this transport needs no connection-closing
// watcher of its own.
//
// The returned string is the "ip:port" of the connection that carried the
// request (see ExchangeResult.RemoteAddr), empty if none was made.
func (c *DNSClient) exchangeDoH(ctx context.Context, msg *dns.Msg, server string, debug bool) (*dns.Msg, time.Duration, string, error) {
	packed, err := msg.Pack()
	if err != nil {
		return nil, 0, "", fmt.Errorf("failed to pack DNS message: %v", err)
	}

	// server is already host:port: exchangeInner ran it through dialAddr,
	// which leaves a signal port alone and otherwise joins the DoH default.
	hostPort := server

	// Create HTTP request
	reqURL := c.dohURL(hostPort)
	if debug {
		c.log().Printf("*** DoH sending HTTPS POST to %s opcode: %s qname: %s rrtype: %s", reqURL, dns.OpcodeToString[msg.Opcode], msg.Question[0].Name, dns.TypeToString[msg.Question[0].Qtype])
	}

	// Ask net/http which connection it ended up using; the URL names a host,
	// not the address behind it.
	var remote string
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		GotConn: func(info httptrace.GotConnInfo) {
			if info.Conn != nil {
				remote = info.Conn.RemoteAddr().String()
			}
		},
	})

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, reqURL, bytes.NewReader(packed))
	if err != nil {
		return nil, 0, "", fmt.Errorf("failed to create HTTP request: %v", urlErrCause(err))
	}

	if c.DoHHost != "" {
		req.Host = c.DoHHost
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")

	// Send request
	// HTTP/3 reports its QUIC connection to the trace as well (GotConn),
	// so remote stays empty for an HTTP/3 dial that failed, as for TCP.
	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return nil, 0, remote, fmt.Errorf("HTTP request failed: %v", urlErrCause(err))
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, 0, remote, fmt.Errorf("HTTP request failed with status: %s", resp.Status)
	}

	// Read response (DNS messages cannot exceed 65535 bytes)
	body, err := io.ReadAll(io.LimitReader(resp.Body, 65535))
	if err != nil {
		return nil, 0, remote, fmt.Errorf("failed to read HTTP response: %v", err)
	}

	// Unpack DNS message
	response := new(dns.Msg)
	if err := response.Unpack(body); err != nil {
		return nil, 0, remote, fmt.Errorf("failed to unpack DNS response: %v", err)
	}

	return response, 0, remote, nil
}

// dialQUIC connects to server (host:port) over QUIC. The returned func releases
// whatever the dial opened beyond the connection itself, and is always safe to
// call once the error is nil.
//
// With no address family and no DialCheck it is quic.DialAddr, exactly as
// before. quic.DialAddr cannot be told which family to use, nor asked which
// address it resolved: it binds a dual-stack socket and resolves the name with
// "udp", so a restricted dial builds the socket and resolves the address itself, and then does what DialAddr does with them. One of those
// things is the TLS server name, which DialAddr infers from the host:port it is
// given and Transport.Dial, handed only an address, infers as the resolved IP;
// so it is set here, or a restricted query to a name would send no SNI and an
// unrestricted one would.
func (c *DNSClient) dialQUIC(ctx context.Context, server string) (*quic.Conn, func(), error) {
	if c.AddrFamily == FamilyAny && !HasDialCheck(ctx) {
		conn, err := quic.DialAddr(ctx, server, c.TLSConfig, c.QUICConfig)
		return conn, func() {}, err
	}
	raddr, err := ResolveQUIC(ctx, c.AddrFamily, server)
	if err != nil {
		return nil, nil, err
	}
	udpConn, err := net.ListenUDP(c.AddrFamily.Network("udp"), &net.UDPAddr{})
	if err != nil {
		return nil, nil, err
	}
	tr := &quic.Transport{Conn: udpConn}
	closeAll := func() {
		_ = tr.Close()
		// A Transport closes only a socket it created itself.
		_ = udpConn.Close()
	}
	tlsConf := c.TLSConfig.Clone()
	if tlsConf.ServerName == "" {
		if host, _, herr := net.SplitHostPort(server); herr == nil {
			tlsConf.ServerName = host
		}
	}
	conn, err := tr.Dial(ctx, raddr, tlsConf, c.QUICConfig)
	if err != nil {
		closeAll()
		return nil, nil, err
	}
	return conn, closeAll, nil
}

// exchangeDoQ handles DNS over QUIC. The dial and stream-open honour ctx
// directly; the stream reads below do not, so a cancel -- or the timeout --
// closes the QUIC connection out from under them, the same trick
// exchangeCancellable plays on a TCP socket and the only thing that
// interrupts a read already in progress.
func (c *DNSClient) exchangeDoQ(ctx context.Context, msg *dns.Msg, server string, debug bool) (resp *dns.Msg, rtt time.Duration, remote string, err error) {
	ctx, cancel := context.WithTimeout(ctx, c.Timeout)
	defer cancel()

	// logFailure reports a transport failure unless WE caused it. Cancelling
	// closes the connection out from under the reads below, so every cancelled
	// DoQ query used to emit "failed to read response: use of closed network
	// connection" at error level -- a fault message for a routine shutdown,
	// and exactly the kind of noise that buries a real one. A deadline still
	// logs: that is the upstream being slow, not us changing our mind.
	logFailure := func(format string, args ...any) {
		if errors.Is(ctx.Err(), context.Canceled) {
			return
		}
		c.log().Printf(format, args...)
	}

	if debug {
		c.log().Printf("*** DoQ sending message to %s opcode: %s qname: %s rrtype: %s", server, dns.OpcodeToString[msg.Opcode], msg.Question[0].Name, dns.TypeToString[msg.Question[0].Qtype])
	}

	// Connect to the QUIC server
	conn, closeTransport, err := c.dialQUIC(ctx, server)
	if err != nil {
		logFailure("*** DoQ failed to connect to QUIC server: %v", err)
		return nil, 0, remote, fmt.Errorf("failed to connect to QUIC server: %v", err)
	}
	// The peer as connected, not as named (see ExchangeResult.RemoteAddr).
	remote = conn.RemoteAddr().String()
	// Registered first so it runs last: the connection is closed before the
	// socket under it.
	defer closeTransport()
	defer conn.CloseWithError(0, "")

	// Watch the DERIVED ctx, so this covers the timeout as well as a cancel.
	// c.Timeout is otherwise not enforced on the read path at all: the reads
	// below take no deadline, and MaxIdleTimeout cannot save us because
	// KeepAlivePeriod (c.Timeout/2) keeps eliciting ACKs, so the connection
	// is never idle and an upstream that opens a stream and never answers
	// hangs this goroutine for good.
	//
	// Ordering matters and is subtle: close(finished) is deferred AFTER
	// cancel(), so it runs BEFORE it (LIFO) and the watcher exits through
	// the finished branch on a normal return rather than on our own cancel.
	// A double CloseWithError would be harmless anyway.
	finished := make(chan struct{})
	defer close(finished)
	go func() {
		select {
		case <-ctx.Done():
			_ = conn.CloseWithError(0, "context done")
		case <-finished:
		}
	}()

	// Open a new stream
	stream, err := conn.OpenStreamSync(ctx)
	if err != nil {
		logFailure("*** DoQ failed to open QUIC stream: %v", err)
		return nil, 0, remote, fmt.Errorf("failed to open QUIC stream: %v", err)
	}
	defer stream.Close()

	// Pack the DNS message
	packed, err := msg.Pack()
	if err != nil {
		c.log().Printf("*** DoQ failed to pack DNS message: %v", err)
		return nil, 0, remote, fmt.Errorf("failed to pack DNS message: %v", err)
	}

	// Write the length prefix (2 bytes) and the message
	lenBuf := make([]byte, 2)
	binary.BigEndian.PutUint16(lenBuf, uint16(len(packed)))
	if _, err := stream.Write(lenBuf); err != nil {
		logFailure("*** DoQ failed to write message length: %v", err)
		return nil, 0, remote, fmt.Errorf("failed to write message length: %v", err)
	}
	if _, err := stream.Write(packed); err != nil {
		logFailure("*** DoQ failed to write DNS message: %v", err)
		return nil, 0, remote, fmt.Errorf("failed to write DNS message: %v", err)
	}

	// RFC 9250 4.2: the client MUST mark the end of the query with a STREAM
	// FIN, and does so BEFORE it reads the response. A server that reads the
	// stream to its end (H root, for one) does not answer a query whose stream
	// is still open: it waits until the read below gives up and the deadline
	// closes the connection. tdns-auth answers after the length-prefixed
	// message alone, which is why a client that forgot this worked against it.
	// Close shuts only the write direction; the read direction stays open for
	// the response. The deferred Close above is then a no-op.
	if err := stream.Close(); err != nil {
		logFailure("*** DoQ failed to close the query stream: %v", err)
		return nil, 0, remote, fmt.Errorf("failed to close the query stream: %v", err)
	}

	// Read the response length
	if _, err := io.ReadFull(stream, lenBuf); err != nil {
		logFailure("*** DoQ failed to read response length: %v", err)
		return nil, 0, remote, fmt.Errorf("failed to read response length: %v", err)
	}
	respLen := binary.BigEndian.Uint16(lenBuf)
	if respLen == 0 {
		return nil, 0, remote, fmt.Errorf("DoQ response length is zero")
	}

	// Read the response
	respBuf := make([]byte, respLen)
	n, err := io.ReadFull(stream, respBuf)
	if err != nil {
		logFailure("*** DoQ failed to read response: %v", err)
		return nil, 0, remote, fmt.Errorf("failed to read response: %v", err)
	}
	if n != int(respLen) {
		return nil, 0, remote, fmt.Errorf("DoQ response length mismatch: expected %d, got %d", respLen, n)
	}

	if debug {
		c.log().Printf("*** DoQ received response length: %d. Now closing stream", respLen)
	}

	// Unpack the response
	response := new(dns.Msg)
	if err := response.Unpack(respBuf); err != nil {
		logFailure("*** DoQ failed to unpack response: %v", err)
		// stream.Close()
		return nil, 0, remote, fmt.Errorf("failed to unpack response: %v", err)
	}

	// Properly close the stream after we're done with it
	stream.CancelRead(0)
	// stream.Close()

	return response, 0, remote, nil
}
