/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */
package cache

import (
	"bytes"
	"log"
	"slices"
	"strings"
	"testing"
)

// A server's addresses are bare IPs (#1203). An IPv6 address written in
// brackets is stored without them: kept in brackets, the client joined its
// port onto it as a host and dialed "[[2001:db8::1]]:853", which fails. It is
// the same address as the bare form, so it is not added twice.
func TestAddAddrStoresTheBareIP(t *testing.T) {
	as := NewAuthServer("ns.example.")
	as.AddAddr("[2001:db8::1]")
	if got, want := as.GetAddrs(), []string{"2001:db8::1"}; !slices.Equal(got, want) {
		t.Fatalf("AddAddr(%q): Addrs = %q, want %q", "[2001:db8::1]", got, want)
	}
	as.AddAddr("2001:db8::1")
	as.AddAddr("[192.0.2.1]")
	if got, want := as.GetAddrs(), []string{"2001:db8::1", "192.0.2.1"}; !slices.Equal(got, want) {
		t.Errorf("Addrs = %q, want %q", got, want)
	}
}

// An address that carries a port is refused: Addrs holds IPs, and a port
// joined onto one is a port the server's signal did not give. Dialed, a
// signal port would be joined on a second time.
func TestAddAddrRefusesAnAddressWithAPort(t *testing.T) {
	for _, addr := range []string{"192.0.2.1:53", "[2001:db8::1]:853", "ns.example:53"} {
		as := NewAuthServer("ns.example.")
		as.AddAddr(addr)
		if got := as.GetAddrs(); len(got) != 0 {
			t.Errorf("AddAddr(%q): Addrs = %q, want none", addr, got)
		}
	}
}

// SetAddrs stores what AddAddr would: bare IPs, brackets stripped, and no
// address that carries a port.
func TestSetAddrsStoresBareIPs(t *testing.T) {
	as := NewAuthServer("ns.example.")
	as.SetAddrs([]string{"[2001:db8::1]", "192.0.2.1:53", "192.0.2.1", "[2001:db8::2]:853"})
	if got, want := as.GetAddrs(), []string{"2001:db8::1", "192.0.2.1"}; !slices.Equal(got, want) {
		t.Errorf("Addrs = %q, want %q", got, want)
	}
}

// A stub's configured addresses are the one place an address reaches a
// server as the operator wrote it, not as an A or AAAA record renders it: a
// stub configured with "[2001:db8::53]" was dialed at "[[2001:db8::53]]:853"
// over DoT (#1203). It is stored bare, it counts as configured in its bare
// form, and the family policy sees it for the IPv6 address it is: in brackets
// its family could not be told, so an IPv4-only resolver kept it. An address
// with a port is left out, and AddStub says so.
func TestAddStubStoresBracketedAddressBare(t *testing.T) {
	var buf bytes.Buffer
	rrcache := NewRRsetCache(log.New(&buf, "", 0), false, false)
	servers := []AuthServer{{Name: "ns.stub.test.", Addrs: []string{"[2001:db8::53]", "192.0.2.53:53"}, TransportSignal: "dot:100"}}
	if err := rrcache.AddStub("stub.test.", servers); err != nil {
		t.Fatalf("AddStub: %v", err)
	}
	sm, ok := rrcache.ServerMapCopy("stub.test.")
	if !ok || sm[ServerKey("ns.stub.test.")] == nil {
		t.Fatalf("no server for the stub: %v", sm)
	}
	srv := sm[ServerKey("ns.stub.test.")]
	if got, want := srv.GetAddrs(), []string{"2001:db8::53"}; !slices.Equal(got, want) {
		t.Errorf("stub server Addrs = %q, want %q", got, want)
	}
	if !srv.IsConfiguredAddr("2001:db8::53") {
		t.Errorf("IsConfiguredAddr(%q) = false, want true", "2001:db8::53")
	}
	if out := buf.String(); !strings.Contains(out, "192.0.2.53:53") || !strings.Contains(out, "carries a port") {
		t.Errorf("AddStub did not say the address with a port is left out; log: %q", out)
	}

	v4only := NewRRsetCache(log.New(&buf, "", 0), false, false)
	v4only.SetAddressFamilies(true, false)
	if err := v4only.AddStub("stub.test.", []AuthServer{{Name: "ns.stub.test.", Addrs: []string{"[2001:db8::53]", "192.0.2.53"}}}); err != nil {
		t.Fatalf("AddStub: %v", err)
	}
	sm, _ = v4only.ServerMapCopy("stub.test.")
	if got, want := sm[ServerKey("ns.stub.test.")].GetAddrs(), []string{"192.0.2.53"}; !slices.Equal(got, want) {
		t.Errorf("IPv4-only stub server Addrs = %q, want %q", got, want)
	}
}

// JoinDialAddr is the other place on the dial path where a port is joined
// onto a server's address: tryServer dials JoinDialAddr(addr, port) for a
// transport whose signal gives a port. An address in brackets is joined as
// the bare one; kept in them it was wrapped twice, "[[2001:db8::1]]:8853",
// which SplitHostPort refuses, so the client wrapped it a third time (#1203).
func TestJoinDialAddrUnbrackets(t *testing.T) {
	for _, tc := range []struct {
		addr string
		port uint16
		want string
	}{
		{"192.0.2.1", 0, "192.0.2.1"},
		{"192.0.2.1", 5353, "192.0.2.1:5353"},
		{"2001:db8::1", 0, "2001:db8::1"},
		{"2001:db8::1", 8853, "[2001:db8::1]:8853"},
		{"[2001:db8::1]", 8853, "[2001:db8::1]:8853"},
		{"[2001:db8::1]", 0, "2001:db8::1"},
	} {
		if got := JoinDialAddr(tc.addr, tc.port); got != tc.want {
			t.Errorf("JoinDialAddr(%q, %d) = %q, want %q", tc.addr, tc.port, got, tc.want)
		}
	}
}
