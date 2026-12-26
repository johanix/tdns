/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package core

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"syscall"
	"time"
)

// DialCheck is asked before an address is contacted, over UDP, TCP or QUIC,
// and its error refuses the address. It is given what a name resolved to, at
// the moment of the connection, so a name that resolves differently a second
// time is checked again. An IPv4-mapped IPv6 address is given as the IPv4
// address it reaches.
type DialCheck func(addr netip.AddrPort) error

type dialCheckKey struct{}

// WithDialCheck puts every connection made under the returned context through
// check: those of a DNSClient, whatever its transport, and those of discovery.
// It is in the context rather than an option of the client because one run
// makes connections in several places, and one that was forgotten would go
// unchecked. The system's own name lookups are not checked.
func WithDialCheck(ctx context.Context, check DialCheck) context.Context {
	return context.WithValue(ctx, dialCheckKey{}, check)
}

// HasDialCheck says whether ctx has a DialCheck.
func HasDialCheck(ctx context.Context) bool {
	return dialCheck(ctx) != nil
}

func dialCheck(ctx context.Context) DialCheck {
	check, _ := ctx.Value(dialCheckKey{}).(DialCheck)
	return check
}

// CheckDial asks the DialCheck of ctx, if it has one, about addr.
func CheckDial(ctx context.Context, addr netip.AddrPort) error {
	check := dialCheck(ctx)
	if check == nil {
		return nil
	}
	return check(netip.AddrPortFrom(addr.Addr().Unmap(), addr.Port()))
}

// Dialer is a net.Dialer whose connections go through the DialCheck of the
// context they are made with: for each address a name has, before it is tried.
func Dialer(timeout time.Duration) *net.Dialer {
	return &net.Dialer{Timeout: timeout,
		ControlContext: func(ctx context.Context, _, address string, _ syscall.RawConn) error {
			if !HasDialCheck(ctx) {
				return nil
			}
			addr, err := netip.ParseAddrPort(address)
			if err != nil {
				return fmt.Errorf("cannot check the address %q: %v", address, err)
			}
			return CheckDial(ctx, addr)
		}}
}

// ResolveQUIC is the address a QUIC connection to hostPort goes to, over the
// family, once the DialCheck of ctx has let it through. quic.DialAddr given a
// name would resolve it out of sight of the check.
func ResolveQUIC(ctx context.Context, family AddrFamily, hostPort string) (*net.UDPAddr, error) {
	addr, err := net.ResolveUDPAddr(family.Network("udp"), hostPort)
	if err != nil {
		return nil, err
	}
	if err := CheckDial(ctx, addr.AddrPort()); err != nil {
		return nil, fmt.Errorf("dial udp %s: %w", addr, err)
	}
	return addr, nil
}
