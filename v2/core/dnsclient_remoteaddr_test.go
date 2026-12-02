/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package core

import (
	"net"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func exchangeResultOf(t *testing.T, c *DNSClient, server string) (ExchangeResult, error) {
	t.Helper()
	m := new(dns.Msg)
	m.SetQuestion("test.example.", dns.TypeA)
	_, _, res, err := c.ExchangeWithResult(m, server, false)
	return res, err
}

// A query to a NAME must report the address it actually reached, on every
// transport. That is what dog prints as ";; SERVER:", and a name says nothing
// about which of its addresses answered.
func TestExchangeResultReportsTheAddressOfAName(t *testing.T) {
	if _, err := net.ResolveTCPAddr("tcp4", "localhost:1"); err != nil {
		t.Skipf("localhost has no IPv4 address: %v", err)
	}
	for _, tc := range []struct {
		name string
		tr   Transport
	}{
		{"Do53-UDP", TransportDo53},
		{"Do53-TCP", TransportDo53TCP},
		{"DoT", TransportDoT},
		{"DoH", TransportDoH},
		{"DoQ", TransportDoQ},
	} {
		t.Run(tc.name, func(t *testing.T) {
			literal := startServer(t, tc.tr, FamilyIPv4) // "127.0.0.1:port"
			_, port, err := net.SplitHostPort(literal)
			if err != nil {
				t.Fatalf("server address %q: %v", literal, err)
			}
			mk := func() *DNSClient {
				return NewDNSClient(tc.tr, "", nil, WithTimeout(2*time.Second), WithAddrFamily(FamilyIPv4))
			}
			for _, server := range []string{
				net.JoinHostPort("localhost", port), // a name
				literal,                             // an address
			} {
				res, err := exchangeResultOf(t, mk(), server)
				if err != nil {
					t.Fatalf("query to %s: %v", server, err)
				}
				if res.RemoteAddr != literal {
					t.Errorf("query to %s: RemoteAddr = %q, want %q", server, res.RemoteAddr, literal)
				}
			}
		})
	}
}

// When nothing was connected to there is no address to report, rather than
// the name that was asked for passed off as one.
func TestExchangeResultHasNoAddressWhenTheDialFails(t *testing.T) {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	server := l.Addr().String()
	_ = l.Close() // nothing listens there now

	c := NewDNSClient(TransportDo53TCP, "", nil, WithTimeout(2*time.Second))
	res, err := exchangeResultOf(t, c, server)
	if err == nil {
		t.Fatalf("query to closed port %s succeeded", server)
	}
	if res.RemoteAddr != "" {
		t.Errorf("RemoteAddr = %q after a failed dial, want empty", res.RemoteAddr)
	}
}
