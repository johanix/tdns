package tdns

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const adminOnly = "/api/v1/command stop needs admin, which is available only on the daemon's local admin socket"

// A refusal by the access check has a plain-text body. The client must hand
// back the daemon's words as an error, not a body the caller then fails to
// decode as JSON ("invalid character '/' looking for beginning of value").
// A handler's own non-2xx reply with a JSON body still goes back as before.
func TestPlainTextRefusalIsAnError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/refused":
			http.Error(w, adminOnly, http.StatusForbidden)
		case "/json-error":
			w.WriteHeader(http.StatusBadRequest)
			json.NewEncoder(w).Encode(CommandResponse{Error: true, ErrorMsg: "bad"})
		default:
			json.NewEncoder(w).Encode(CommandResponse{Status: "ok"})
		}
	}))
	defer srv.Close()
	api := &ApiClient{BaseUrl: srv.URL, Client: srv.Client()}

	status, _, err := api.Post("/refused", []byte("{}"))
	if err == nil || status != http.StatusForbidden {
		t.Fatalf("refusal: status %d, err %v; want 403 and an error", status, err)
	}
	if !strings.Contains(err.Error(), "HTTP 403") || !strings.Contains(err.Error(), adminOnly) {
		t.Errorf("refusal error = %q, want the status and the daemon's message", err)
	}

	status, buf, err := api.Post("/json-error", []byte("{}"))
	if err != nil || status != http.StatusBadRequest || !json.Valid(buf) {
		t.Errorf("JSON error reply: status %d, err %v, body %q; want 400, no error, the JSON body", status, err, buf)
	}

	if _, _, err := api.Post("/ok", []byte("{}")); err != nil {
		t.Errorf("ok reply: err %v", err)
	}
}

// `daemon stop` against a daemon that refuses (stop needs admin) must report
// failure, so the CLI exits non-zero and restart does not go on to start.
// A daemon that is not running makes stop a no-op, not a failure.
func TestStopDaemonReportsARefusal(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, adminOnly, http.StatusForbidden)
	}))
	refusing := &ApiClient{BaseUrl: srv.URL, Client: srv.Client()}
	if err := refusing.StopDaemon(); err == nil {
		t.Error("StopDaemon on a refusal returned nil")
	}

	stopping := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(CommandResponse{Status: "stopping"})
	}))
	defer stopping.Close()
	ok := &ApiClient{BaseUrl: stopping.URL, Client: stopping.Client()}
	if err := ok.StopDaemon(); err != nil {
		t.Errorf("StopDaemon on an acknowledged stop: %v", err)
	}

	gone := srv.URL
	srv.Close()
	notRunning := &ApiClient{BaseUrl: gone, Client: &http.Client{}}
	if err := notRunning.StopDaemon(); err != nil {
		t.Errorf("StopDaemon with no daemon running: %v (want nil: stop is a no-op)", err)
	}

	// The local socket of a daemon that is not running: no socket file.
	// (StartDaemon asks the same daemonNotRunning before it starts one, and
	// while it waits for the new one to answer; see TestDaemonNotRunning.)
	noSocket := NewClientWithOptions("local", "unix://"+filepath.Join(shortTempDir(t), "absent.sock"), ClientOptions{})
	if err := noSocket.StopDaemon(); err != nil {
		t.Errorf("StopDaemon with no socket file: %v (want nil: stop is a no-op)", err)
	}
}

// What start, stop and restart treat as "no daemon there": a refused
// connection, or no socket file. A socket that is not ours to open is
// something else, and so is no error at all.
func TestDaemonNotRunning(t *testing.T) {
	dir := shortTempDir(t)
	status := func(baseurl string) error {
		_, _, err := NewClientWithOptions("local", baseurl, ClientOptions{}).UpdateDaemon(CommandPost{Command: "status"}, false)
		return err
	}

	if err := status("unix://" + filepath.Join(dir, "absent.sock")); !daemonNotRunning(err) {
		t.Errorf("no socket file: %v, want not running", err)
	}

	gone := httptest.NewServer(http.NotFoundHandler())
	url := gone.URL
	gone.Close()
	notRunning := &ApiClient{BaseUrl: url, Client: &http.Client{}}
	if _, _, err := notRunning.UpdateDaemon(CommandPost{Command: "status"}, false); !daemonNotRunning(err) {
		t.Errorf("refused TCP: %v, want not running", err)
	}

	if os.Geteuid() != 0 {
		locked := filepath.Join(dir, "locked.sock")
		ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: locked, Net: "unix"})
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		os.Chmod(locked, 0)
		if err := status("unix://" + locked); err == nil || daemonNotRunning(err) {
			t.Errorf("a socket we may not open: %v, want an error that is not \"not running\"", err)
		}
	}

	if daemonNotRunning(nil) {
		t.Error("no error counted as not running")
	}
}

// Post, Get, Put and Delete try each of api.Addresses in turn, as RequestNG
// does: an address that does not answer is skipped, and the first reply is
// the answer, a refusal included (the next address is not asked). With no
// Addresses the request goes to BaseUrl as it is.
func TestPostTriesEachAddress(t *testing.T) {
	var hits atomic.Int32
	live := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.URL.Path == "/api/refused" {
			http.Error(w, adminOnly, http.StatusForbidden)
			return
		}
		json.NewEncoder(w).Encode(CommandResponse{Status: "ok", Msg: r.Method + " " + r.URL.Path})
	}))
	defer live.Close()
	liveAddr := strings.TrimPrefix(live.URL, "http://")
	gone := httptest.NewServer(http.NotFoundHandler())
	dead := strings.TrimPrefix(gone.URL, "http://")
	gone.Close()

	api := &ApiClient{BaseUrl: "http://" + dead + "/api", Addresses: []string{dead, liveAddr}, Client: &http.Client{}}
	for _, tc := range []struct {
		method string
		call   func() (int, []byte, error)
	}{
		{"POST", func() (int, []byte, error) { return api.Post("/catalog", []byte("{}")) }},
		{"GET", func() (int, []byte, error) { return api.Get("/catalog") }},
		{"PUT", func() (int, []byte, error) { return api.Put("/catalog", []byte("{}")) }},
		{"DELETE", func() (int, []byte, error) { return api.Delete("/catalog") }},
	} {
		status, buf, err := tc.call()
		var cr CommandResponse
		if err != nil || status != http.StatusOK || json.Unmarshal(buf, &cr) != nil || cr.Msg != tc.method+" /api/catalog" {
			t.Errorf("%s with a dead first address: status %d, err %v, body %q; want the live address's answer", tc.method, status, err, buf)
		}
	}

	// A refusal is an answer: the address after it is not asked.
	hits.Store(0)
	refusing := &ApiClient{BaseUrl: live.URL + "/api", Addresses: []string{liveAddr, liveAddr}, Client: &http.Client{}}
	status, _, err := refusing.Post("/refused", []byte("{}"))
	var ref *ApiRefusal
	if status != http.StatusForbidden || !errors.As(err, &ref) || hits.Load() != 1 {
		t.Errorf("a refusal: status %d, err %v, %d request(s); want one 403 refusal", status, err, hits.Load())
	}

	// No address answers: the error says so, and which were tried.
	allDead := &ApiClient{BaseUrl: "http://" + dead + "/api", Addresses: []string{dead, dead}, Client: &http.Client{}}
	if _, _, err := allDead.Post("/catalog", []byte("{}")); err == nil || !daemonNotRunning(err) || !strings.Contains(err.Error(), "tried "+dead+", "+dead) {
		t.Errorf("every address dead: %v, want a refused connection naming both", err)
	}

	// No Addresses: BaseUrl.
	plain := &ApiClient{BaseUrl: live.URL + "/api", Client: &http.Client{}}
	if status, _, err := plain.Post("/catalog", []byte("{}")); err != nil || status != http.StatusOK {
		t.Errorf("no Addresses: status %d, err %v", status, err)
	}
}

// A request that may have reached the daemon, and got no reply, is not sent
// to the next address unless it changes nothing: two addresses can reach
// the same daemon, and a POST carried out before the connection broke
// would be carried out twice. A GET is sent again, and an address that
// refuses the connection is skipped for every method.
func TestSendDoesNotReplayAMutationThatGotNoReply(t *testing.T) {
	var hits atomic.Int32
	live := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		json.NewEncoder(w).Encode(CommandResponse{Status: "ok", Msg: r.Method + " " + r.URL.Path})
	}))
	defer live.Close()
	liveAddr := strings.TrimPrefix(live.URL, "http://")

	// Reads each request and hangs up without a reply.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var dropped atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				if _, err := http.ReadRequest(bufio.NewReader(c)); err == nil {
					dropped.Add(1)
				}
			}(c)
		}
	}()
	dropAddr := ln.Addr().String()

	api := &ApiClient{BaseUrl: "http://" + dropAddr + "/api", Addresses: []string{dropAddr, liveAddr}, Client: &http.Client{}}
	for _, tc := range []struct {
		method string
		call   func() (int, []byte, error)
	}{
		{"POST", func() (int, []byte, error) { return api.Post("/zone", []byte("{}")) }},
		{"PUT", func() (int, []byte, error) { return api.Put("/zone", []byte("{}")) }},
		{"DELETE", func() (int, []byte, error) { return api.Delete("/zone") }},
	} {
		hits.Store(0)
		if _, _, err := tc.call(); err == nil || hits.Load() != 0 {
			t.Errorf("%s with no reply from the first address: err %v, %d request(s) to the next; want the error and none", tc.method, err, hits.Load())
		}
	}
	if dropped.Load() != 3 {
		t.Errorf("the first address read %d request(s), want 3", dropped.Load())
	}

	hits.Store(0)
	status, buf, err := api.Get("/zone")
	var cr CommandResponse
	if err != nil || status != http.StatusOK || json.Unmarshal(buf, &cr) != nil || cr.Msg != "GET /api/zone" || hits.Load() != 1 {
		t.Errorf("GET with no reply from the first address: status %d, err %v, body %q; want the next address's answer", status, err, buf)
	}
}

// A client whose timeout runs out once it has a connection gets no reply,
// but the daemon may have the request: the POST does not go to the next
// address, over HTTP/1.1 or HTTP/2. In the third case the client's write
// of the request's HEADERS frame is held once the frame is on the wire,
// so the timeout returns before the HTTP/2 transport runs its WroteHeaders
// hook: a hook that runs that late cannot tell this request from one that
// was never sent. A first address that refuses the connection is still
// skipped, by the same clients.
func TestSendDoesNotReplayAMutationAfterATimeout(t *testing.T) {
	const timeout = 300 * time.Millisecond

	// The daemon: it takes each request, and does not answer /api/hang
	// until the test ends.
	stop := make(chan struct{})
	var got, proto atomic.Int32
	daemon := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got.Add(1)
		proto.Store(int32(r.ProtoMajor))
		if r.URL.Path == "/api/hang" {
			<-stop
			return
		}
		json.NewEncoder(w).Encode(CommandResponse{Status: "ok", Msg: r.Method + " " + r.URL.Path})
	})

	h1 := httptest.NewServer(daemon)
	t.Cleanup(h1.Close)
	h1Client := &http.Client{Timeout: timeout}

	h2 := httptest.NewUnstartedServer(daemon)
	h2.EnableHTTP2 = true
	h2.StartTLS()
	t.Cleanup(h2.Close)
	h2Client := h2.Client()
	h2Client.Timeout = timeout

	h2c := httptest.NewUnstartedServer(daemon)
	h2c.Config.Protocols = new(http.Protocols)
	h2c.Config.Protocols.SetHTTP1(true)
	h2c.Config.Protocols.SetUnencryptedHTTP2(true)
	h2c.Start()
	t.Cleanup(h2c.Close)
	h2cAddr := h2c.Listener.Addr().String()
	held, release := make(chan struct{}), make(chan struct{})
	var holdOnce sync.Once
	h2cTransport := &http.Transport{
		Protocols: new(http.Protocols),
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			var d net.Dialer
			c, err := d.DialContext(ctx, network, addr)
			if err != nil || addr != h2cAddr {
				return c, err
			}
			return &holdH2Headers{Conn: c, held: func() { holdOnce.Do(func() { close(held) }) }, release: release}, nil
		},
	}
	h2cTransport.Protocols.SetUnencryptedHTTP2(true)
	t.Cleanup(h2cTransport.CloseIdleConnections)
	h2cClient := &http.Client{Transport: h2cTransport, Timeout: timeout}

	// Before the servers close (cleanups run last added first): the
	// handlers that hang, and the held write, go on.
	t.Cleanup(func() {
		close(stop)
		close(release)
	})

	// The next address counts the connections made to it: any is a replay.
	next, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { next.Close() })
	var replays atomic.Int32
	go func() {
		for {
			c, err := next.Accept()
			if err != nil {
				return
			}
			replays.Add(1)
			c.Close()
		}
	}()
	gone, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dead := gone.Addr().String()
	gone.Close()

	for _, tc := range []struct {
		name   string
		srv    *httptest.Server
		client *http.Client
		proto  int32
	}{
		{"HTTP/1.1", h1, h1Client, 1},
		{"HTTP/2 over TLS", h2, h2Client, 2},
		{"HTTP/2 with the headers on the wire and the write held", h2c, h2cClient, 2},
	} {
		addr := tc.srv.Listener.Addr().String()
		scheme, _, _ := strings.Cut(tc.srv.URL, "://")
		got.Store(0)
		proto.Store(0)
		replays.Store(0)
		api := &ApiClient{BaseUrl: scheme + "://" + addr + "/api", Addresses: []string{addr, next.Addr().String()}, Client: tc.client}
		_, _, err := api.Post("/hang", []byte("{}"))
		if err == nil || got.Load() != 1 || proto.Load() != tc.proto {
			t.Errorf("%s: err %v, the daemon got %d request(s) over HTTP/%d; want a timeout after it got one over HTTP/%d", tc.name, err, got.Load(), proto.Load(), tc.proto)
		}
		if n := replays.Load(); n != 0 {
			t.Errorf("%s: the POST went to the next address (%d connection(s)) after the daemon got it", tc.name, n)
		}
	}
	select {
	case <-held:
	default:
		t.Error("the HEADERS write was never held: the HTTP/2 case did not test the window before WroteHeaders")
	}

	// A refused connection: nothing was sent, and the next address answers.
	for _, tc := range []struct {
		name   string
		srv    *httptest.Server
		client *http.Client
		proto  int32
	}{
		{"HTTP/1.1", h1, h1Client, 1},
		{"HTTP/2 over TLS", h2, h2Client, 2},
	} {
		scheme, _, _ := strings.Cut(tc.srv.URL, "://")
		proto.Store(0)
		api := &ApiClient{BaseUrl: scheme + "://" + dead + "/api", Addresses: []string{dead, tc.srv.Listener.Addr().String()}, Client: tc.client}
		status, buf, err := api.Post("/zone", []byte("{}"))
		var cr CommandResponse
		if err != nil || status != http.StatusOK || json.Unmarshal(buf, &cr) != nil || cr.Msg != "POST /api/zone" || proto.Load() != tc.proto {
			t.Errorf("%s with a refused first address: status %d, err %v, body %q, HTTP/%d; want the next address's answer", tc.name, status, err, buf, proto.Load())
		}
	}
}

// holdH2Headers passes each write of an HTTP/2 client connection on, and
// then holds a write that carried a HEADERS frame until release is closed.
// The frame is on the wire, and the transport, inside its write, has not
// yet run its WroteHeaders hook.
type holdH2Headers struct {
	net.Conn
	held    func()
	release <-chan struct{}
}

func (c *holdH2Headers) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	if err == nil && h2HeadersFrame(b) {
		c.held()
		<-c.release
	}
	return n, err
}

// h2HeadersFrame says whether b, written by an HTTP/2 client, holds a
// HEADERS frame (type 1). A connection's first write starts with the
// client preface.
func h2HeadersFrame(b []byte) bool {
	b = bytes.TrimPrefix(b, []byte("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"))
	for len(b) >= 9 {
		if b[3] == 0x1 {
			return true
		}
		n := 9 + (int(b[0])<<16 | int(b[1])<<8 | int(b[2]))
		if n > len(b) {
			break
		}
		b = b[n:]
	}
	return false
}
