/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package core

import (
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

// DoH posts to /dns-query unless WithDoHPath names another path, and sends
// the server it dials as the Host unless WithDoHHost names another.
func TestDoHPathAndHost(t *testing.T) {
	var gotPath, gotHost string
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		gotPath, gotHost = req.URL.Path, req.Host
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
	} {
		c0 := NewDNSClient(TransportDoH, "443", nil, c.opts...)
		m := new(dns.Msg)
		m.SetQuestion("test.example.", dns.TypeA)
		if _, _, err := c0.Exchange(m, addr, false); err != nil {
			t.Fatalf("exchange: %v", err)
		}
		if gotPath != c.wantPath || gotHost != c.wantHost {
			t.Errorf("path %q, host %q; want %q, %q", gotPath, gotHost,
				c.wantPath, c.wantHost)
		}
	}
}
