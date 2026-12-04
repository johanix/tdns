/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package core

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/miekg/dns"
)

// dohPathServer is a DoH server that answers only on one request target,
// path and query as sent, and 404s every other: a resolver that serves
// each user on a path of their own. It records the targets it was sent.
func dohPathServer(t *testing.T, target string) (addr string, got *[]string) {
	t.Helper()
	var seen []string
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		seen = append(seen, req.RequestURI)
		if req.RequestURI != target {
			http.NotFound(w, req)
			return
		}
		body, err := io.ReadAll(req.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		q := new(dns.Msg)
		if err := q.Unpack(body); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		r := new(dns.Msg)
		r.SetReply(q)
		r.Answer = append(r.Answer, &dns.A{
			Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
			A:   net.ParseIP("192.0.2.1"),
		})
		packed, _ := r.Pack()
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(packed)
	}))
	t.Cleanup(ts.Close)
	return ts.Listener.Addr().String(), &seen
}

// TestDoHPath: a DoH query goes to the path WithDoHPath names, query
// string and percent-encoding kept as given, and to /dns-query when no
// path was named. Before WithDoHPath every query went to /dns-query, so a
// resolver on a per-user path answered 404.
func TestDoHPath(t *testing.T) {
	for _, tc := range []struct {
		name   string
		opts   []DNSClientOption
		target string // what the server must see
	}{
		{"default", nil, "/dns-query"},
		{"empty", []DNSClientOption{WithDoHPath("")}, "/dns-query"},
		{"slash", []DNSClientOption{WithDoHPath("/")}, "/dns-query"},
		{"token path", []DNSClientOption{WithDoHPath("/u/abc123")}, "/u/abc123"},
		{"no leading slash", []DNSClientOption{WithDoHPath("abc123")}, "/abc123"},
		{"query kept", []DNSClientOption{WithDoHPath("/u/abc?dns=x&v=1")}, "/u/abc?dns=x&v=1"},
		{"slash with query", []DNSClientOption{WithDoHPath("/?v=1")}, "/dns-query?v=1"},
		{"encoding kept", []DNSClientOption{WithDoHPath("/a%2Fb")}, "/a%2Fb"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			addr, seen := dohPathServer(t, tc.target)
			c := NewDNSClient(TransportDoH, "", nil, tc.opts...)
			m := new(dns.Msg)
			m.SetQuestion("kth.se.", dns.TypeA)
			r, _, err := c.Exchange(m, addr, false)
			if err != nil {
				t.Fatalf("Exchange: %v (server saw %q)", err, *seen)
			}
			if len(r.Answer) != 1 {
				t.Fatalf("got %d answers, want 1", len(r.Answer))
			}
			if len(*seen) != 1 || (*seen)[0] != tc.target {
				t.Errorf("server saw %q, want [%q]", *seen, tc.target)
			}
		})
	}
}

// TestDoHPathWrongPathIs404 is the failure the option fixes: a server on
// a per-user path refuses /dns-query, and the error says so.
func TestDoHPathWrongPathIs404(t *testing.T) {
	addr, _ := dohPathServer(t, "/u/abc123")
	c := NewDNSClient(TransportDoH, "", nil)
	m := new(dns.Msg)
	m.SetQuestion("kth.se.", dns.TypeA)
	_, _, err := c.Exchange(m, addr, false)
	if err == nil || !strings.Contains(err.Error(), "404") {
		t.Fatalf("Exchange to /dns-query: err = %v, want a 404", err)
	}
}

// TestDoHErrorHidesPath: a failed request must not print the DoH path.
// net/http's *url.Error quotes the whole request URL, and the path may
// be a per-user token.
func TestDoHErrorHidesPath(t *testing.T) {
	ts := httptest.NewTLSServer(http.NotFoundHandler())
	addr := ts.Listener.Addr().String()
	ts.Close() // nothing listens now: the dial fails

	c := NewDNSClient(TransportDoH, "", nil, WithDoHPath("/u/secret?k=hidden"))
	m := new(dns.Msg)
	m.SetQuestion("kth.se.", dns.TypeA)
	_, _, err := c.Exchange(m, addr, false)
	if err == nil {
		t.Fatal("Exchange to a closed port succeeded")
	}
	for _, leak := range []string{"secret", "hidden", "https://"} {
		if strings.Contains(err.Error(), leak) {
			t.Errorf("error %q contains %q", err, leak)
		}
	}
	if !strings.Contains(err.Error(), "HTTP request failed") {
		t.Errorf("error %q lost its context", err)
	}
}
