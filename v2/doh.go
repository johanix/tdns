/*
 * Copyright (c) 2024 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package tdns

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	_ "github.com/mattn/go-sqlite3"
	"github.com/miekg/dns"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

// DefaultDoHPath is the path the DoH listeners answer on when
// listeners.doh-path is unset: the one RFC 8484 uses in its examples, and the
// one clients assume when given only a host.
const DefaultDoHPath = "/dns-query"

// validateDoHPath checks listeners.doh-path (#666). Empty means
// DefaultDoHPath. The listener compares the request path byte for byte, so
// the rules keep out what a client would rewrite before sending, which could
// then never match, and what would read as something else in a URI template:
//   - it starts with "/";
//   - no empty, "." or ".." segments, which clients normalise away (a
//     trailing "/" is kept by clients and is allowed);
//   - RFC 3986 path characters only, without percent-encoding: no query,
//     fragment, space or braces.
func validateDoHPath(path string) error {
	if path == "" {
		return nil
	}
	if path[0] != '/' {
		return fmt.Errorf("listeners.doh-path %q must start with \"/\"", path)
	}
	for i := 0; i < len(path); i++ {
		if !isDoHPathByte(path[i]) {
			return fmt.Errorf("listeners.doh-path %q: %q is not allowed; use letters, digits, \"/\" and -._~!$&'()*+,;=:@ (no query, fragment or percent-encoding)",
				path, string(path[i]))
		}
	}
	segments := strings.Split(path[1:], "/")
	for i, seg := range segments {
		switch {
		case seg == "" && i < len(segments)-1:
			return fmt.Errorf("listeners.doh-path %q has an empty segment (\"//\"), which clients collapse", path)
		case seg == "." || seg == "..":
			return fmt.Errorf("listeners.doh-path %q has a %q segment, which clients resolve away", path, seg)
		}
	}
	return nil
}

// isDoHPathByte is RFC 3986 pchar without pct-encoded, plus "/".
func isDoHPathByte(c byte) bool {
	switch {
	case 'a' <= c && c <= 'z', 'A' <= c && c <= 'Z', '0' <= c && c <= '9':
		return true
	}
	return strings.IndexByte("-._~!$&'()*+,;=:@/", c) >= 0
}

func DnsDoHEngine(ctx context.Context, conf *Config, dohaddrs, ports []string, path, certFile, keyFile string,
	ourDNSHandler func(w dns.ResponseWriter, r *dns.Msg)) error {
	_, _, err := dnsDoHEngine(ctx, conf, dohaddrs, ports, path, certFile, keyFile, ourDNSHandler)
	return err
}

// dnsDoHEngine is DnsDoHEngine, returning the addresses its TCP listeners
// bound and those of them that also serve HTTP/3 on UDP (the IMR's DDR answer
// lists them). HTTP/3 is served at the same port number as HTTP/2, with the
// same path and certificate, on the ports listeners.ports.doh-h3 lists
// (dohH3Ports), and an Alt-Svc header on the HTTP/2 and HTTP/1.1 responses
// there announces it (the DoH design of 2026-12-09, section 6).
func dnsDoHEngine(ctx context.Context, conf *Config, dohaddrs, ports []string, path, certFile, keyFile string,
	ourDNSHandler func(w dns.ResponseWriter, r *dns.Msg)) ([]netip.AddrPort, []netip.AddrPort, error) {

	// path comes from the caller's listeners: block, like ports. The config
	// loader has already refused a bad one; this is for any other caller.
	if err := validateDoHPath(path); err != nil {
		return nil, nil, err
	}
	if path == "" {
		path = DefaultDoHPath
	}
	// The certificate is loaded here, once, and the listeners serve with it.
	// Left to ServeTLS, it was loaded in each listener's goroutine after the
	// engine had returned, and a certificate that failed to load there left
	// DoH reported as started (debug-do53-queries-refused counts on it).
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, nil, fmt.Errorf("DnsDoHEngine: loading certfile/keyfile: %w", err)
	}
	lgDns.Info("DnsEngine: DoH addresses", "addrs", dohaddrs, "path", path)
	// The closure captures ourDNSHandler (a function parameter) and conf (a pointer).
	// Both are set once at startup before any HTTP requests are served, so there is
	// no data race despite the closure being invoked concurrently by the HTTP server.
	serveQuery := func(w http.ResponseWriter, r *http.Request) {
		var dnsQuery []byte
		var err error
		msg := new(dns.Msg)
		if r.Method == http.MethodPost {
			// ReadHeaderTimeout covers only the headers and IdleTimeout only
			// parked connections: without a deadline here, a client sending
			// its (at most 65535-byte) body one byte at a time holds the
			// handler and its HTTP/2 stream open indefinitely. Ten seconds
			// is generous for 64KB from any legitimate client. The error is
			// ignored deliberately: a transport that does not support
			// per-request deadlines just keeps the pre-deadline behaviour.
			rc := http.NewResponseController(w)
			_ = rc.SetReadDeadline(time.Now().Add(10 * time.Second))
			dnsQuery, err = io.ReadAll(io.LimitReader(r.Body, 65535))
			_ = rc.SetReadDeadline(time.Time{})
			if err != nil {
				http.Error(w, "Failed to read request body", http.StatusInternalServerError)
				return
			}
		} else if r.Method == http.MethodGet {
			base64msg := r.URL.Query().Get("dns")
			dnsQuery, err = base64.RawURLEncoding.DecodeString(base64msg)
			if err != nil {
				http.Error(w, "Failed to decode base64 message", http.StatusBadRequest)
				return
			}
		} else {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}
		err = msg.Unpack(dnsQuery)
		if err != nil {
			http.Error(w, "Failed to unpack DNS message", http.StatusBadRequest)
			return
		}

		if len(msg.Question) == 0 {
			lgDns.Warn("DoH: received message with no question section", "remote", r.RemoteAddr)
			http.Error(w, "DNS message has no question section", http.StatusBadRequest)
			return
		}

		// Create a response writer abstraction for DoH
		var buf bytes.Buffer
		rw := newDoHResponseWriter(&buf, r, msg)
		rw.wire = dnsQuery

		lgDns.Debug("DoH: received message", "opcode", dns.OpcodeToString[msg.Opcode], "qname", msg.Question[0].Name, "rrtype", dns.TypeToString[msg.Question[0].Qtype])

		// Call your internal handler to process DNS query
		ourDNSHandler(rw, msg)

		// raw, _ := resp.Pack()
		w.Header().Set("Content-Type", "application/dns-message")
		if _, err := w.Write(buf.Bytes()); err != nil {
			lgDns.Warn("DoH: error writing response", "err", err)
		}
	}

	// The servers get this handler, never http.DefaultServeMux. The default
	// mux is process-wide: whatever registers on it is served by every server
	// that leaves Handler nil. net/http/pprof registers /debug/pprof/ there
	// from its init(), and this package imports it for service.pprof-address,
	// so a nil Handler put the profiler on the public DoH port,
	// unauthenticated, whether or not pprof-address was set.
	//
	// One path, compared exactly, and not a ServeMux either: a mux pattern
	// ending in "/" matches everything below it, and the mux answers paths it
	// would clean with a redirect, so a configured path would not mean only
	// itself.
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor >= 2 { // an HTTP/1.1 connection's requests share a goroutine
			growStack()
		}
		if r.URL.Path != path {
			http.NotFound(w, r)
			return
		}
		serveQuery(w, r)
	})

	// ports comes from the caller's listeners: block (#444/#446).
	if len(ports) == 0 {
		ports = []string{"443"}
	}
	h3Ports := dohH3Ports(conf, ports)
	// Each listener binds here, before the engine returns, as in
	// DnsDoTEngine: a caller learns whether DoH came up.
	var servers []*http.Server
	var h3Servers []*dohH3Server
	var bound, boundH3 []netip.AddrPort
	for _, addr := range dohaddrs {
		for _, port := range ports {
			hostport := net.JoinHostPort(addr, port)
			ln, err := net.Listen("tcp", hostport)
			if err != nil {
				lgDns.Error("failed to setup DoH listener", "hostport", hostport, "err", err)
				if ctx.Err() == nil {
					conf.Internal.ServerErrors.SetTransportPortError("doh "+hostport, err)
				}
				continue
			}
			ap, apOK := listenerAddrPort(ln.Addr())
			if apOK {
				bound = append(bound, ap)
			}
			tcpHandler := http.Handler(handler)
			if h3Ports[port] {
				if s3, ok := serveDoHH3(ctx, conf, hostport, handler, cert); ok {
					h3Servers = append(h3Servers, s3)
					tcpHandler = withAltSvc(handler, port)
					if apOK {
						boundH3 = append(boundH3, ap)
					}
				}
			}
			srv := &http.Server{
				Addr:    hostport,
				Handler: tcpHandler,
				TLSConfig: &tls.Config{
					MinVersion:   tls.VersionTLS13,
					Certificates: []tls.Certificate{cert},
				},
				// DoH clients speak HTTP/2 or HTTP/1.1 keep-alive and hold
				// their TCP connections open as long as we let them; every
				// held connection is a file descriptor that never comes
				// back. Without these bounds an hour of ordinary DoH
				// traffic can exhaust the process fd limit, at which point
				// every OUTBOUND dial fails and a forwarding resolver
				// serves SERVFAIL for everything uncached, silently, until
				// restarted (#443). IdleTimeout reaps parked connections
				// and ReadHeaderTimeout bounds half-open handshakes.
				// Deliberately NO ReadTimeout/WriteTimeout: on HTTP/2 those
				// have historically acted as connection lifetimes rather
				// than per-request caps, which would force well-behaved
				// long-lived DoH clients to reconnect on a timer — and this
				// server is shared with the tdns-auth DoH listener.
				ReadHeaderTimeout: 10 * time.Second,
				IdleTimeout:       120 * time.Second,
			}
			servers = append(servers, srv)
			go func(s *http.Server, ln net.Listener, hp string) {
				lgDns.Info("DnsEngine: serving on DoH", "hostport", hp, "path", path)
				if err := s.ServeTLS(ln, "", ""); err != http.ErrServerClosed {
					lgDns.Error("failed to setup DoH server", "hostport", hp, "err", err)
					if ctx.Err() == nil {
						conf.Internal.ServerErrors.SetTransportPortError("doh "+hp, err)
					}
				}
				lgDns.Info("DnsEngine: done serving DoH", "hostport", hp)
			}(srv, ln, hostport)
		}
	}
	// Every listener failed, each with its own error recorded above.
	if len(servers) == 0 {
		for _, s3 := range h3Servers {
			_ = s3.shutdown(context.Background())
		}
		return nil, nil, fmt.Errorf("DnsDoHEngine: no DoH listener could be set up on %v, ports %v", dohaddrs, ports)
	}
	go func() {
		<-ctx.Done()
		lgDns.Info("DnsDoHEngine: shutting down DoH servers")
		// Use bounded shutdown context to avoid hanging forever
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		shutdownDoH(shutdownCtx, servers, h3Servers)
	}()
	return bound, boundH3, nil
}

// shutdownDoH stops the DoH listeners, all under the one deadline in ctx.
// No listener admits a request while another drains: every HTTP/3 listener
// stops accepting first, and then all of them drain together, each TCP
// listener's Shutdown closing its listener as it starts. One after another,
// a listener not yet reached would go on accepting requests while the ones
// before it drained, and then have its new requests cut off at the deadline.
func shutdownDoH(ctx context.Context, servers []*http.Server, h3Servers []*dohH3Server) {
	for _, s := range h3Servers {
		_ = s.stopAccepting()
	}
	var wg sync.WaitGroup
	for _, s := range servers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := s.Shutdown(ctx); err != nil {
				lgDns.Error("DnsDoHEngine: error during shutdown", "addr", s.Addr, "err", err)
			}
		}()
	}
	for _, s := range h3Servers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := s.shutdown(ctx); err != nil {
				lgDns.Error("DnsDoHEngine: error during HTTP/3 shutdown", "addr", s.Addr, "err", err)
			}
		}()
	}
	wg.Wait()
}

// dohAltSvcMaxAge is how long a client may remember that HTTP/3 is offered,
// in seconds: a day.
const dohAltSvcMaxAge = 86400

// withAltSvc is h with an Alt-Svc header on every response, announcing
// HTTP/3 at port, the same port number on UDP (RFC 9114 section 3.1.1).
func withAltSvc(h http.Handler, port string) http.Handler {
	alt := fmt.Sprintf(`h3=":%s"; ma=%d`, port, dohAltSvcMaxAge)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Alt-Svc", alt)
		h.ServeHTTP(w, r)
	})
}

// dohH3HeaderTimeout is how long an HTTP/3 request stream has to deliver
// its request headers, as ReadHeaderTimeout bounds them on the TCP listener.
// http3.Server has no such bound: it stops the connection's idle timer when a
// request stream opens, before the headers are read, so a client that sends
// part of a HEADERS frame and keeps the QUIC connection alive would hold the
// stream and its goroutine for as long as it liked. A var for the tests.
var dohH3HeaderTimeout = 10 * time.Second

// dohH3Server is one HTTP/3 listener on a UDP socket of its own. It accepts
// the connections and their streams itself and hands each to http3's
// RawServerConn, rather than leaving it all to http3.Server.Serve, for the one
// thing Serve cannot do: put a deadline on a request stream's headers
// (dohH3HeaderTimeout).
type dohH3Server struct {
	Addr string
	h3   *http3.Server // each connection's handler and idle timeout
	ln   *quic.EarlyListener
	pc   net.PacketConn

	ctx  context.Context // cancelled by stopAccepting: nothing new is accepted
	stop context.CancelFunc

	stopOnce sync.Once
	stopErr  error // closing ln, by stopAccepting

	mu    sync.Mutex
	live  map[*quic.Conn]struct{} // the connections being served
	conns sync.WaitGroup          // serveConn, one per connection
	reqs  sync.WaitGroup          // serveRequest, one per request
}

// serveDoHH3 serves HTTP/3 on UDP at hostport with handler and cert, the
// same handler and certificate as the TCP listener there. A port that does
// not bind is recorded as the TCP one's would be, and HTTP/2 there carries
// on without it: ok is false, and no Alt-Svc announces it.
func serveDoHH3(ctx context.Context, conf *Config, hostport string, handler http.Handler, cert tls.Certificate) (*dohH3Server, bool) {
	failed := func(err error) (*dohH3Server, bool) {
		lgDns.Error("failed to setup DoH HTTP/3 listener", "hostport", hostport, "err", err)
		if ctx.Err() == nil {
			conf.Internal.ServerErrors.SetTransportPortError("doh h3 "+hostport, err)
		}
		return nil, false
	}
	pc, err := net.ListenPacket("udp", hostport)
	if err != nil {
		return failed(err)
	}
	tlsConf := http3.ConfigureTLSConfig(&tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
	})
	// The QUIC settings http3.Server.Serve uses when given none.
	ln, err := quic.ListenEarly(pc, tlsConf, &quic.Config{Allow0RTT: true})
	if err != nil {
		pc.Close()
		return failed(err)
	}
	sctx, stop := context.WithCancel(context.Background())
	s := &dohH3Server{
		Addr: hostport,
		h3: &http3.Server{
			Handler: h3HeadersRead(handler),
			// As the TCP listener's IdleTimeout: a parked QUIC connection
			// holds state, if not a file descriptor.
			IdleTimeout: 120 * time.Second,
		},
		ln:   ln,
		pc:   pc,
		ctx:  sctx,
		stop: stop,
		live: map[*quic.Conn]struct{}{},
	}
	go s.serve(ctx, conf)
	return s, true
}

// h3HeadersRead is h with the deadline serveConn puts on a request stream's
// reads lifted: a handler runs only once the headers are in, and a POST body
// has a deadline of its own (serveQuery).
func h3HeadersRead(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = http.NewResponseController(w).SetReadDeadline(time.Time{})
		h.ServeHTTP(w, r)
	})
}

// serve accepts connections until shutdown, each served by serveConn.
func (s *dohH3Server) serve(ctx context.Context, conf *Config) {
	lgDns.Info("DnsEngine: serving on DoH over HTTP/3", "hostport", s.Addr)
	for {
		conn, err := s.ln.Accept(s.ctx)
		if err != nil {
			if s.ctx.Err() == nil && !errors.Is(err, quic.ErrServerClosed) {
				lgDns.Error("DoH HTTP/3 server stopped", "hostport", s.Addr, "err", err)
				if ctx.Err() == nil {
					conf.Internal.ServerErrors.SetTransportPortError("doh h3 "+s.Addr, err)
				}
			}
			break
		}
		if !s.begin(&s.conns, conn) {
			_ = conn.CloseWithError(quic.ApplicationErrorCode(http3.ErrCodeNoError), "")
			break
		}
		go s.serveConn(conn)
	}
	lgDns.Info("DnsEngine: done serving DoH over HTTP/3", "hostport", s.Addr)
}

// begin adds one to wg, and conn, if not nil, to the live connections,
// unless shutdown has begun: then it does neither and says false. Both happen
// under s.mu, which shutdown holds while it stops s, so nothing is added to
// a WaitGroup that shutdown is waiting on.
func (s *dohH3Server) begin(wg *sync.WaitGroup, conn *quic.Conn) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ctx.Err() != nil {
		return false
	}
	wg.Add(1)
	if conn != nil {
		s.live[conn] = struct{}{}
	}
	return true
}

// serveConn serves one connection: its control and QPACK streams, and each
// request stream, which gets dohH3HeaderTimeout to deliver its headers. It
// returns once the connection is closed, by the client, by the idle timeout
// or by shutdown.
func (s *dohH3Server) serveConn(conn *quic.Conn) {
	defer s.conns.Done()
	defer func() {
		s.mu.Lock()
		delete(s.live, conn)
		s.mu.Unlock()
	}()
	raw, err := s.h3.NewRawServerConn(conn)
	if err != nil {
		lgDns.Debug("DoH HTTP/3: connection not served", "hostport", s.Addr, "err", err)
		_ = conn.CloseWithError(quic.ApplicationErrorCode(http3.ErrCodeInternalError), "")
	} else {
		go s.serveUniStreams(conn, raw)
		for {
			str, err := conn.AcceptStream(s.ctx)
			if err != nil {
				break
			}
			if !s.begin(&s.reqs, nil) {
				str.CancelRead(quic.StreamErrorCode(http3.ErrCodeRequestRejected))
				str.CancelWrite(quic.StreamErrorCode(http3.ErrCodeRequestRejected))
				break
			}
			_ = str.SetReadDeadline(time.Now().Add(dohH3HeaderTimeout))
			go s.serveRequest(raw, str)
		}
	}
	// At shutdown the loop ends with the connection still open: shutdown
	// closes it once the requests are done.
	<-conn.Context().Done()
}

// serveUniStreams hands the connection's unidirectional streams, the
// client's control and QPACK streams, to raw, until the connection closes.
func (s *dohH3Server) serveUniStreams(conn *quic.Conn, raw *http3.RawServerConn) {
	for {
		str, err := conn.AcceptUniStream(context.Background())
		if err != nil {
			return
		}
		go raw.HandleUnidirectionalStream(str)
	}
}

// serveRequest handles one request stream. A stream whose headers miss their
// deadline is reset by raw with H3_REQUEST_INCOMPLETE.
func (s *dohH3Server) serveRequest(raw *http3.RawServerConn, str *quic.Stream) {
	defer s.reqs.Done()
	raw.HandleRequestStream(str)
}

// stopAccepting ends s's admission: no new connection, and no new request
// on the connections it has. The requests being handled go on; shutdown
// waits for them. shutdown begins with it, and shutdownDoH calls it first
// for every HTTP/3 listener, so that none admits a request while the TCP
// listeners drain.
func (s *dohH3Server) stopAccepting() error {
	s.stopOnce.Do(func() {
		s.mu.Lock()
		s.stop()
		s.mu.Unlock()
		s.stopErr = s.ln.Close()
	})
	return s.stopErr
}

// shutdown stops s: no new connection or request is accepted, the requests
// being handled get until ctx is done to finish, and then every connection
// is closed, and the socket.
func (s *dohH3Server) shutdown(ctx context.Context) error {
	err := s.stopAccepting()
	done := make(chan struct{})
	go func() {
		s.reqs.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-ctx.Done():
		if err == nil {
			err = ctx.Err()
		}
	}
	s.mu.Lock()
	for c := range s.live {
		_ = c.CloseWithError(quic.ApplicationErrorCode(http3.ErrCodeNoError), "")
	}
	s.mu.Unlock()
	s.conns.Wait()
	if cerr := s.pc.Close(); err == nil {
		err = cerr
	}
	return err
}

// dohResponseWriter answers one DoH request. It is not a miekg dns.Server
// connection, so two things a handler relies on have to be supplied here:
//   - the client's address. The checks that authorize by address -- inbound
//     NOTIFY (allow-notify) and transfers (downstreams) -- read RemoteAddr, and
//     a fixed loopback address let every DoH client pass an entry for 127.0.0.1;
//   - the TSIG status. Nothing verifies a TSIG here (see TsigStatus).
type dohResponseWriter struct {
	buf    *bytes.Buffer
	local  net.Addr
	remote net.Addr
	tsig   bool   // the request carried a TSIG RR
	wire   []byte // the request as received (requestWire)
	http3  bool   // the request came over HTTP/3 (overHTTP3)
}

// newDoHResponseWriter takes the client's address from the HTTP request: the
// peer of the DoH connection, never a header such as X-Forwarded-For, which
// would let any client name its own address. The listener's address comes from
// the request context. Either falls back to dummyAddr only when it cannot be
// read.
func newDoHResponseWriter(buf *bytes.Buffer, r *http.Request, msg *dns.Msg) *dohResponseWriter {
	w := &dohResponseWriter{buf: buf, local: dummyAddr{}, remote: dummyAddr{}, tsig: msg.IsTsig() != nil, http3: r.ProtoMajor == 3}
	if ap, err := netip.ParseAddrPort(r.RemoteAddr); err == nil {
		w.remote = dohPeerAddr{ap}
	}
	if la, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr); ok && la != nil {
		w.local = la
	}
	return w
}

// RawRequest returns the request as received, for SIG(0) verification
// (requestWire).
func (w *dohResponseWriter) RawRequest() []byte { return w.wire }

// HTTP3 says whether the request came over HTTP/3 (overHTTP3).
func (w *dohResponseWriter) HTTP3() bool { return w.http3 }

// overHTTP3 says whether w answers a DoH request that came over HTTP/3: the
// query counters count those apart, as DoH over HTTP/3 beside the rest.
func overHTTP3(w dns.ResponseWriter) bool {
	h, ok := w.(interface{ HTTP3() bool })
	return ok && h.HTTP3()
}

func (w *dohResponseWriter) WriteMsg(m *dns.Msg) error {
	raw, err := m.Pack()
	if err != nil {
		return err
	}
	_, err = w.buf.Write(raw)
	return err
}

func (w *dohResponseWriter) Close() error { return nil }

// TsigStatus fails closed. DoH is served by this buffer-backed writer, not a
// miekg dns.Server, so miekg's conn-level TSIG (verify-on-read, MAC-on-write)
// does not apply and nothing here has checked a TSIG's MAC. A nil status would
// tell every check that trusts it (checkInboundTSIG, the transfer ACL) that the
// MAC verified. A signed request therefore reports errTsigUnverified, and a
// TSIG-authenticated operation over DoH is refused rather than accepted
// unchecked. An unsigned request reports nil, as miekg does.
//
// TODO(tsig): supporting TSIG over DoH would mean dns.TsigVerify'ing the
// inbound message and dns.TsigGenerate'ing the reply (request-MAC prefixed) in
// this path. Deferred: encrypted transports usually authenticate peers via
// TLS/mTLS, and tdns replication (AXFR/NOTIFY) is Do53.
func (w *dohResponseWriter) TsigStatus() error {
	if w.tsig {
		return errTsigUnverified
	}
	return nil
}
func (w *dohResponseWriter) TsigTimersOnly(bool)       {}
func (w *dohResponseWriter) Hijack()                   {}
func (w *dohResponseWriter) LocalAddr() net.Addr       { return w.local }
func (w *dohResponseWriter) RemoteAddr() net.Addr      { return w.remote }
func (w *dohResponseWriter) Write([]byte) (int, error) { return 0, nil }
func (w *dohResponseWriter) WriteMsgWithTsig(*dns.Msg, string, bool) error {
	return errors.New("not implemented")
}

// dohPeerAddr is a DoH client's address: host and port of the HTTP connection.
// It is a type of its own rather than a *net.TCPAddr because DoH need not run
// on TCP (HTTP/3 does not). Its String is host:port, which peerIP reads like
// any other source address.
type dohPeerAddr struct{ ap netip.AddrPort }

func (a dohPeerAddr) Network() string { return "doh" }
func (a dohPeerAddr) String() string  { return a.ap.String() }

// dummyAddr stands in for an address the HTTP layer did not give us in a
// readable form. It is not an address anyone can match: authorization by
// address fails on it (peerIP cannot parse it).
type dummyAddr struct{}

func (dummyAddr) Network() string { return "doh" }
func (dummyAddr) String() string  { return "doh-unknown" }
