/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package main

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"

	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

// TestParseServerDoHPath: the path (and query) of a server URL is kept,
// encoded as typed, for the DoH client; no path or "/" leaves it unset.
func TestParseServerDoHPath(t *testing.T) {
	for _, tc := range []struct{ arg, path string }{
		{"https://doh.example/u/abc123", "/u/abc123"},
		{"doh://doh.example:8443/u/abc123", "/u/abc123"},
		{"https://doh.example/u/abc?v=1", "/u/abc?v=1"},
		{"https://doh.example/a%2Fb", "/a%2Fb"},
		{"https://doh.example/?v=1", "?v=1"},
		{"https://doh.example/", ""},
		{"https://doh.example", ""},
		{"https://[2001:db8::5]:8443/u/abc123", "/u/abc123"},
	} {
		t.Run(tc.arg, func(t *testing.T) {
			opts, err := ParseServer(tc.arg, map[string]string{})
			if err != nil {
				t.Fatalf("ParseServer(%q): %v", tc.arg, err)
			}
			if opts["path"] != tc.path {
				t.Errorf("path = %q, want %q", opts["path"], tc.path)
			}
		})
	}
}

// TestParseServerDoHPathReplaced: dog keeps one options map across the
// argument loop, so a later @server without a path must clear the path
// an earlier one set, or the query goes to the earlier token path.
func TestParseServerDoHPathReplaced(t *testing.T) {
	opts, err := ParseServer("https://doh.example/u/abc", map[string]string{})
	if err != nil {
		t.Fatalf("first ParseServer: %v", err)
	}
	opts, err = ParseServer("https://doh.example/", opts)
	if err != nil {
		t.Fatalf("second ParseServer: %v", err)
	}
	if p, ok := opts["path"]; ok {
		t.Errorf("path = %q after a URL with no path, want it unset", p)
	}
	if got := dohPathOptions(opts); got != nil {
		t.Errorf("dohPathOptions = %d options, want none", len(got))
	}
}

// TestDoHQueryUsesURLPath is the bug: @https://host/<token> was POSTed
// to /dns-query and got 404. The server here answers only on the token
// path; the client is built from the URL the way dog builds it.
func TestDoHQueryUsesURLPath(t *testing.T) {
	const token = "/u/abc123"
	var seen []string
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		seen = append(seen, req.RequestURI)
		if req.URL.Path != token {
			http.NotFound(w, req)
			return
		}
		body, _ := io.ReadAll(req.Body)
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
	defer ts.Close()

	opts, err := ParseServer(ts.URL+token, map[string]string{})
	if err != nil {
		t.Fatalf("ParseServer: %v", err)
	}
	c := core.NewDNSClient(core.TransportDoH, opts["port"], nil, dohPathOptions(opts)...)
	m := new(dns.Msg)
	m.SetQuestion("kth.se.", dns.TypeA)
	r, _, err := c.Exchange(m, opts["server"], false)
	if err != nil {
		t.Fatalf("Exchange: %v (server saw %q)", err, seen)
	}
	if len(r.Answer) != 1 {
		t.Fatalf("got %d answers, want 1", len(r.Answer))
	}
	if len(seen) != 1 || seen[0] != token {
		t.Errorf("server saw %q, want [%q]", seen, token)
	}
}
