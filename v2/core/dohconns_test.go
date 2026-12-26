/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package core

import (
	"errors"
	"net"
	"net/netip"
	"strings"
	"testing"

	"github.com/miekg/dns"
)

// TestCloseReachesALateDial: a connection whose dial ends after the client was
// closed is closed too, and one that was closed is no longer kept track of.
func TestCloseReachesALateDial(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	c := NewDNSClient(TransportDoH, "443", nil)
	conn, err := c.dialDoH(t.Context(), "tcp", l.Addr().String())
	if err != nil || len(c.tcpConns.open) != 1 {
		t.Fatalf("dial: %v, %d connections kept", err, len(c.tcpConns.open))
	}
	_ = conn.Close()
	if n := len(c.tcpConns.open); n != 0 {
		t.Errorf("%d connections kept after it was closed", n)
	}
	c.Close()
	if _, err := c.dialDoH(t.Context(), "tcp", l.Addr().String()); !errors.Is(err, net.ErrClosed) {
		t.Errorf("a dial after Close: %v, want net.ErrClosed", err)
	}
}

// A client's own Dialer would not ask the DialCheck, so the two are refused.
func TestDialCheckRefusesAnotherDialer(t *testing.T) {
	ctx := WithDialCheck(t.Context(), func(netip.AddrPort) error { return nil })
	_, _, _, err := exchangeCancellable(ctx, &dns.Client{Dialer: &net.Dialer{}}, new(dns.Msg), "127.0.0.1:1")
	if err == nil || !strings.Contains(err.Error(), "its own Dialer") {
		t.Errorf("error %v, want the client refused", err)
	}
}
