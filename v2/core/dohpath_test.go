/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package core

import (
	"crypto/tls"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/miekg/dns"
)

func TestExpandDoHPath(t *testing.T) {
	for in, want := range map[string]string{
		"":                        "/dns-query",
		"/dns-query":              "/dns-query",
		"/dns-query{?dns}":        "/dns-query",
		"/q{?dns}":                "/q",
		"/x/{?dns,other}":         "/x/",
		"/resolve?a=1{&dns}":      "/resolve?a=1",
		"dns-query{?dns}":         "/dns-query",
		"/broken{?dns":            "/broken",
		"/a{?dns}/b{?dns}":        "/a/b",
		"/plain/path/no/template": "/plain/path/no/template",
	} {
		if got := ExpandDoHPath(in); got != want {
			t.Errorf("ExpandDoHPath(%q) = %q, want %q", in, got, want)
		}
	}
}

// dohAnswer answers the DoH query in req with an empty reply.
func dohAnswer(w http.ResponseWriter, req *http.Request) {
	body, _ := io.ReadAll(req.Body)
	q := new(dns.Msg)
	if err := q.Unpack(body); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	r := new(dns.Msg).SetReply(q)
	packed, _ := r.Pack()
	w.Header().Set("Content-Type", "application/dns-message")
	_, _ = w.Write(packed)
}

// dohQuery sends one DoH query to addr with opts.
func dohQuery(addr string, opts ...DNSClientOption) error {
	c := NewDNSClient(TransportDoH, "443", nil, opts...)
	m := new(dns.Msg)
	m.SetQuestion("test.example.", dns.TypeA)
	_, _, err := c.Exchange(m, addr, false)
	return err
}

// DoH posts to /dns-query unless WithDoHPath names another path, and sends
// the server it dials as the Host unless WithDoHHost names another. A
// template that expands to "/" (WithDoHTemplate) posts to "/", where
// WithDoHPath("/") keeps /dns-query. Whichever of the two comes last wins.
func TestDoHPathAndHost(t *testing.T) {
	type seen struct{ path, host string }
	got := make(chan seen, 1)
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		got <- seen{req.URL.Path, req.Host}
		dohAnswer(w, req)
	}))
	defer ts.Close()
	addr := strings.TrimPrefix(ts.URL, "https://")
	for _, c := range []struct {
		opts               []DNSClientOption
		wantPath, wantHost string
	}{
		{nil, "/dns-query", addr},
		{[]DNSClientOption{WithDoHPath(ExpandDoHPath("/q{?dns}")), WithDoHHost("dns.example.test")},
			"/q", "dns.example.test"},
		{[]DNSClientOption{WithDoHTemplate("/q{?dns}")}, "/q", addr},
		{[]DNSClientOption{WithDoHTemplate("/{?dns}")}, "/", addr},
		{[]DNSClientOption{WithDoHPath("/")}, "/dns-query", addr},
		{[]DNSClientOption{WithDoHTemplate("/q{?dns}"), WithDoHPath("/")}, "/dns-query", addr},
		{[]DNSClientOption{WithDoHPath("/"), WithDoHTemplate("/{?dns}")}, "/", addr},
	} {
		if err := dohQuery(addr, c.opts...); err != nil {
			t.Fatalf("exchange: %v", err)
		}
		g := <-got
		if g.path != c.wantPath || g.host != c.wantHost {
			t.Errorf("path %q, host %q; want %q, %q", g.path, g.host,
				c.wantPath, c.wantHost)
		}
	}
}

// A DoH redirect is not followed: one to http: would carry the query in
// clear. The 3xx is an error.
func TestDoHRedirectIsNotFollowed(t *testing.T) {
	hit := make(chan struct{}, 1)
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		hit <- struct{}{}
		dohAnswer(w, req)
	}))
	defer plain.Close()
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		http.Redirect(w, req, plain.URL+"/dns-query", http.StatusTemporaryRedirect)
	}))
	defer ts.Close()
	err := dohQuery(strings.TrimPrefix(ts.URL, "https://"))
	if err == nil || !strings.Contains(err.Error(), "307") {
		t.Errorf("exchange: %v, want the 307", err)
	}
	select {
	case <-hit:
		t.Errorf("the query was sent on to %s", plain.URL)
	default:
	}
}

// DoH speaks HTTP/2 to a server that takes nothing else (RFC 8484 section
// 5.2), with a TLS config of its own as well as the default one.
func TestDoHSpeaksHTTP2(t *testing.T) {
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.ProtoMajor != 2 {
			http.Error(w, "HTTP/2 only", http.StatusHTTPVersionNotSupported)
			return
		}
		dohAnswer(w, req)
	}))
	ts.EnableHTTP2 = true
	ts.StartTLS()
	defer ts.Close()
	addr := strings.TrimPrefix(ts.URL, "https://")
	if err := dohQuery(addr); err != nil {
		t.Errorf("default TLS config: %v", err)
	}
	own := &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}
	c := NewDNSClient(TransportDoH, "443", own)
	m := new(dns.Msg)
	m.SetQuestion("test.example.", dns.TypeA)
	if _, _, err := c.Exchange(m, addr, false); err != nil {
		t.Errorf("own TLS config: %v", err)
	}
	if own.NextProtos != nil {
		t.Errorf("the caller's TLS config was changed: NextProtos %q", own.NextProtos)
	}
}

// ForDoHEndpoint reaches a DoH service by name at the address it is given:
// the name goes out as the TLS server name and as the Host, and the query to
// the path the template expands to. The client it was made from is left
// alone.
func TestForDoHEndpoint(t *testing.T) {
	type seen struct{ path, host, sni string }
	got := make(chan seen, 1)
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		sni := ""
		if req.TLS != nil {
			sni = req.TLS.ServerName
		}
		got <- seen{req.URL.Path, req.Host, sni}
		dohAnswer(w, req)
	}))
	defer ts.Close()
	addr := strings.TrimPrefix(ts.URL, "https://")

	base := NewDNSClient(TransportDoH, "443", nil)
	c := base.ForDoHEndpoint("doh.example.test.", "doh.example.test", "/ns1.example.test/dns-query{?dns}")
	if c == nil {
		t.Fatal("ForDoHEndpoint returned nil for a DoH client")
	}
	m := new(dns.Msg)
	m.SetQuestion("test.example.", dns.TypeA)
	if _, _, err := c.Exchange(m, addr, false); err != nil {
		t.Fatalf("exchange: %v", err)
	}
	want := seen{"/ns1.example.test/dns-query", "doh.example.test", "doh.example.test"}
	if s := <-got; s != want {
		t.Errorf("sent %+v, want %+v", s, want)
	}
	if base.DoHHost != "" || base.DoHPath != "" || base.TLSConfig.ServerName != "" {
		t.Errorf("the base client changed: host %q path %q server name %q", base.DoHHost, base.DoHPath, base.TLSConfig.ServerName)
	}

	// Empty arguments keep what the base client does.
	if _, _, err := base.ForDoHEndpoint("", "", "").Exchange(m, addr, false); err != nil {
		t.Fatalf("exchange: %v", err)
	}
	if s := <-got; s.path != "/dns-query" || s.host != addr {
		t.Errorf("with no name or template: sent %+v, want /dns-query to %s", s, addr)
	}

	if NewDNSClient(TransportDoT, "853", nil).ForDoHEndpoint("x.test", "x.test", "/q") != nil {
		t.Error("ForDoHEndpoint made a client from a DoT one")
	}
}
