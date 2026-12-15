/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package main

import (
	"net"
	"strings"
	"testing"

	"github.com/johanix/tdns/v2/core/discovery"
	"github.com/miekg/dns"
)

// Bare +discover sends over the encrypted endpoint with the largest share,
// the first on a tie; +discover=<transport> over the first of that
// transport, and +discover=h3 over the first doh endpoint that offers h3;
// with no encrypted endpoint, over udp.
func TestChooseEndpoint(t *testing.T) {
	ep := func(tr string, share int) discovery.Endpoint {
		return discovery.Endpoint{Transport: tr, IP: net.ParseIP("192.0.2.1"),
			Port: 853, Share: share}
	}
	auth := &discovery.Result{Type: discovery.Auth, Endpoints: []discovery.Endpoint{
		ep("udp", 4000), ep("dot", 3000), ep("doq", 6000), ep("doh", 6000)}}
	resolver := &discovery.Result{Type: discovery.Resolver, Endpoints: []discovery.Endpoint{
		ep("doh", 1), ep("dot", 1)}}
	udpOnly := &discovery.Result{Type: discovery.Auth, UDPOnly: true,
		Endpoints: []discovery.Endpoint{ep("udp", 100)}}
	doh := func(port int, http ...string) discovery.Endpoint {
		e := ep("doh", 1)
		e.Port, e.HTTP = port, http
		return e
	}
	withH3 := &discovery.Result{Type: discovery.Auth, Endpoints: []discovery.Endpoint{
		ep("dot", 1), doh(443, "h2"), doh(8443, "h2", "h3")}}
	for _, c := range []struct {
		res  *discovery.Result
		want string
		port int
		err  string
	}{
		{withH3, "h3", 8443, ""},
		{withH3, "doh", 443, ""},
		{auth, "h3", 0, "no usable doh endpoint that offers h3"},
	} {
		e, err := chooseEndpoint(c.res, c.want)
		switch {
		case c.err != "":
			if err == nil || !strings.Contains(err.Error(), c.err) {
				t.Errorf("%s: error %v, want %q", c.want, err, c.err)
			}
		case err != nil || e.Transport != "doh" || e.Port != c.port:
			t.Errorf("%s: %s port %d, %v; want doh port %d", c.want, e.Transport, e.Port, err, c.port)
		}
	}
	for _, c := range []struct {
		res        *discovery.Result
		want, got  string
		errorMatch string
	}{
		{auth, "any", "doq", ""},
		{auth, "dot", "dot", ""},
		{auth, "udp", "udp", ""},
		{resolver, "any", "doh", ""},
		{resolver, "doq", "", "no usable doq"},
		{resolver, "udp", "", "names no udp"},
		{udpOnly, "any", "udp", ""},
	} {
		e, err := chooseEndpoint(c.res, c.want)
		switch {
		case c.errorMatch != "":
			if err == nil || !strings.Contains(err.Error(), c.errorMatch) {
				t.Errorf("%s from %s: error %v, want %q", c.want, c.res.Type, err, c.errorMatch)
			}
		case err != nil || e.Transport != c.got:
			t.Errorf("%s from %s: %s, %v; want %s", c.want, c.res.Type, e.Transport, err, c.got)
		}
	}
}

func TestDoHHost(t *testing.T) {
	for _, c := range []struct {
		host string
		port int
		want string
	}{
		{"dns.example.net", 443, "dns.example.net"},
		{"dns.example.net", 5443, "dns.example.net:5443"},
		{"2001:db8::1", 443, "[2001:db8::1]"},
		{"2001:db8::1", 5443, "[2001:db8::1]:5443"},
	} {
		if got := dohHost(c.host, c.port); got != c.want {
			t.Errorf("dohHost(%s, %d) = %s, want %s", c.host, c.port, got, c.want)
		}
	}
}

// +discover picks the transport and verifies by RFC 9462; what would contend
// with that is refused, as is +ddrstrict alone.
func TestCheckDiscoverOptions(t *testing.T) {
	for _, c := range []struct {
		opts   map[string]string
		rrtype uint16
		bad    bool
	}{
		{map[string]string{"discover": "any", "transport": "Do53"}, dns.TypeA, false},
		{map[string]string{"discover": "dot"}, dns.TypeA, false},
		{map[string]string{"discover": "any", "transport": "DoT"}, dns.TypeA, true},
		{map[string]string{"discover": "any", "pins": "AAAA"}, dns.TypeA, true},
		{map[string]string{"discover": "any", "tlsa": "true"}, dns.TypeA, true},
		{map[string]string{"discover": "any", "sigchase": "true"}, dns.TypeA, true},
		{map[string]string{"discover": "any"}, dns.TypeAXFR, true},
		{map[string]string{"discover": "any", "opcode": "NOTIFY"}, dns.TypeSOA, true},
		{map[string]string{"ddrstrict": "true"}, dns.TypeA, true},
		{map[string]string{"discover": "any", "ddrstrict": "true", "cafile": "x"}, dns.TypeA, false},
		// +h3 sets the transport too: DoH over HTTP/3 is +discover=h3.
		{map[string]string{"discover": "any", "transport": "DoH", "h3": "true"}, dns.TypeA, true},
		{map[string]string{"discover": "h3"}, dns.TypeA, false},
		{map[string]string{"discover": "list"}, dns.TypeA, false},
	} {
		if err := checkDiscoverOptions(c.opts, c.rrtype); (err != nil) != c.bad {
			t.Errorf("%v %s: error %v, want refused %v", c.opts,
				dns.TypeToString[c.rrtype], err, c.bad)
		}
	}
}

// +discover refuses a server given as a URL, udp:// and dns:// too, since it
// picks the transport itself; a bare @host[:port] is taken.
func TestDiscoverRefusesURLScheme(t *testing.T) {
	for arg, ok := range map[string]bool{
		"udp://192.0.2.1":       false,
		"dns://192.0.2.1:5353":  false,
		"https://doh.example/q": false,
		"192.0.2.1":             true,
		"resolver.example:5353": true,
	} {
		opts, err := ParseServer(arg, map[string]string{"discover": ""})
		if err != nil {
			t.Fatalf("ParseServer(%q): %v", arg, err)
		}
		if err := checkDiscoverOptions(opts, dns.TypeA); (err == nil) != ok {
			t.Errorf("%s: %v", arg, err)
		}
	}
}

// The +discover text belongs in its own section: the URL schemes @server
// takes stay one unbroken list.
func TestHelpListsTheURLSchemes(t *testing.T) {
	want := "selects the transport directly: dns:// udp:// tcp:// tls:// dot:// https://\ndoh:// quic:// doq://."
	if !strings.Contains(rootCmd.Long, want) {
		t.Errorf("dog -h does not list the URL schemes as %q", want)
	}
	head, _, _ := strings.Cut(rootCmd.Long, "Transport discovery:")
	if strings.Contains(head, "+discover") {
		t.Error("dog -h describes +discover before its Transport discovery section")
	}
}
