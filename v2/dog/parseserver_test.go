/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */
package dog

import (
	"testing"

	core "github.com/johanix/tdns/v2/core"
)

// TestParseServerAddressForms pins down what @<server> means for every form
// dig and kdig accept. The bare-IPv6 rows are #441: url.URL.Port() splits at
// the last colon, so "2001:db8::5" used to yield port "5" -- the query went
// to the right address on an invented port, and the only symptom was
// "connection refused".
func TestParseServerAddressForms(t *testing.T) {
	tests := []struct {
		arg       string
		server    string
		port      string // "" = unset, so the caller applies the transport default
		transport string
	}{
		{arg: "::1", server: "::1", transport: "Do53"},
		{arg: "2001:db8::5", server: "2001:db8::5", transport: "Do53"},
		{arg: "[::1]", server: "::1", transport: "Do53"},
		{arg: "[2001:db8::5]:5354", server: "2001:db8::5", port: "5354", transport: "Do53"},
		{arg: "192.0.2.5", server: "192.0.2.5", transport: "Do53"},
		{arg: "192.0.2.5:5354", server: "192.0.2.5", port: "5354", transport: "Do53"},
		{arg: "ns.example.com", server: "ns.example.com", transport: "Do53"},
		{arg: "ns.example.com:5354", server: "ns.example.com", port: "5354", transport: "Do53"},
		{arg: "tls://192.0.2.5", server: "192.0.2.5", transport: "DoT"},
		{arg: "tls://[2001:db8::5]:8853", server: "2001:db8::5", port: "8853", transport: "DoT"},
		// Scheme'd bare IPv6. url.Parse takes a numeric last hextet as a
		// port and rejects a hex one outright, so both halves need
		// handling: the first row parsed to port "5", the second failed
		// with an "invalid port" the user never typed.
		{arg: "tls://2001:db8::5", server: "2001:db8::5", transport: "DoT"},
		{arg: "tls://2001:db8::beef", server: "2001:db8::beef", transport: "DoT"},
		{arg: "quic://::1", server: "::1", transport: "DoQ"},
		// udp:// is dns://: the oots token for UDP with a TCP retry.
		{arg: "udp://192.0.2.5:5354", server: "192.0.2.5", port: "5354", transport: "Do53"},
		{arg: "2001:db8::beef", server: "2001:db8::beef", transport: "Do53"},
	}

	for _, tc := range tests {
		t.Run(tc.arg, func(t *testing.T) {
			opts, err := ParseServer(tc.arg, map[string]string{})
			if err != nil {
				t.Fatalf("ParseServer(%q) returned error: %v", tc.arg, err)
			}
			if opts["server"] != tc.server {
				t.Errorf("server = %q, want %q", opts["server"], tc.server)
			}
			if opts["port"] != tc.port {
				t.Errorf("port = %q, want %q", opts["port"], tc.port)
			}
			if opts["transport"] != tc.transport {
				t.Errorf("transport = %q, want %q", opts["transport"], tc.transport)
			}
		})
	}
}

// TestParseServerRejectsGarbage keeps the error paths honest: a malformed
// address must fail loudly rather than resolve to something dialable.
func TestParseServerRejectsGarbage(t *testing.T) {
	for _, arg := range []string{"[not:an:ip]", "ns.example.com:53:54", "ftp://192.0.2.5"} {
		if opts, err := ParseServer(arg, map[string]string{}); err == nil {
			t.Errorf("ParseServer(%q) accepted it: %v", arg, opts)
		}
	}
}

// TestParseServerUDPSchemeWithTCPFlag: udp:// is dns://, so +tcp upgrades it
// to Do53-TCP whichever comes first on the command line, as it does for
// dns://. An encrypted scheme still conflicts with +tcp.
func TestParseServerUDPSchemeWithTCPFlag(t *testing.T) {
	for _, scheme := range []string{"dns", "udp"} {
		server := scheme + "://192.0.2.5"

		// +tcp first, then @server.
		opts, err := ProcessOptions(map[string]string{}, "+TCP", "+tcp")
		if err != nil {
			t.Fatalf("+tcp: %v", err)
		}
		opts, err = ParseServer(server, opts)
		if err != nil {
			t.Fatalf("+tcp @%s: %v", server, err)
		}
		if opts["transport"] != "Do53-TCP" {
			t.Errorf("+tcp @%s: transport = %q, want Do53-TCP", server, opts["transport"])
		}

		// @server first, then +tcp.
		opts, err = ParseServer(server, map[string]string{})
		if err != nil {
			t.Fatalf("@%s: %v", server, err)
		}
		opts, err = ProcessOptions(opts, "+TCP", "+tcp")
		if err != nil {
			t.Fatalf("@%s +tcp: %v", server, err)
		}
		if opts["transport"] != "Do53-TCP" {
			t.Errorf("@%s +tcp: transport = %q, want Do53-TCP", server, opts["transport"])
		}
	}

	opts, err := ProcessOptions(map[string]string{}, "+TCP", "+tcp")
	if err != nil {
		t.Fatalf("+tcp: %v", err)
	}
	if _, err := ParseServer("tls://192.0.2.5", opts); err == nil {
		t.Error("+tcp @tls://: accepted, want a conflict")
	}
}

// +h3 is DoH over HTTP/3: it implies DoH, beside +doh, and is refused beside
// another transport.
func TestH3Option(t *testing.T) {
	opts, err := ProcessOptions(map[string]string{}, "+H3", "+h3")
	if err != nil || opts["transport"] != "DoH" || opts["h3"] != "true" {
		t.Errorf("+h3: %v, %v", opts, err)
	}
	opts, err = ProcessOptions(map[string]string{"transport": "DoH"}, "+H3", "+h3")
	if err != nil || opts["h3"] != "true" {
		t.Errorf("+doh +h3: %v, %v", opts, err)
	}
	if _, err := ProcessOptions(map[string]string{"transport": "DoT"}, "+H3", "+h3"); err == nil {
		t.Error("+dot +h3 was accepted")
	}
	// In either order: +h3 then +doh is DoH over HTTP/3 too, and +h3 then
	// another transport is refused.
	opts, err = ProcessOptions(map[string]string{}, "+H3", "+h3")
	if err == nil {
		opts, err = ProcessOptions(opts, "+DOH", "+doh")
	}
	if err != nil || opts["transport"] != "DoH" || opts["h3"] != "true" {
		t.Errorf("+h3 +doh: %v, %v", opts, err)
	}
	opts, _ = ProcessOptions(map[string]string{}, "+H3", "+h3")
	if _, err := ProcessOptions(opts, "+DOT", "+dot"); err == nil {
		t.Error("+h3 +dot was accepted")
	}
}

// +sigchase's client takes +h3 as the query's does: a chase over DoH with
// +h3 goes over HTTP/3.
func TestChaserOptionsTakeH3(t *testing.T) {
	for _, h3 := range []bool{false, true} {
		options := map[string]string{"transport": "DoH"}
		if h3 {
			options["h3"] = "true"
		}
		c := core.NewDNSClient(core.TransportDoH, "443", nil, chaserOptions(options, core.FamilyAny)...)
		if c.HTTP3 != h3 {
			t.Errorf("+h3 %v: the chaser's client speaks HTTP/3: %v", h3, c.HTTP3)
		}
	}
}
