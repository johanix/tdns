/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package core

import (
	"context"
	"net"
	"net/netip"
)

// ResolveUDPAddr is net.ResolveUDPAddr for hostPort over the family, but stops
// when ctx ends: net's takes no context, and waits as long as the system's
// resolver does. quic.DialAddr uses net's, so a QUIC dial to a name resolves it
// here first.
func ResolveUDPAddr(ctx context.Context, family AddrFamily, hostPort string) (*net.UDPAddr, error) {
	host, port, err := net.SplitHostPort(hostPort)
	if err != nil {
		return nil, err
	}
	if _, err := netip.ParseAddr(host); err == nil || host == "" {
		return net.ResolveUDPAddr(family.Network("udp"), hostPort) // nothing to look up
	}
	portNum, err := net.DefaultResolver.LookupPort(ctx, "udp", port)
	if err != nil {
		return nil, err
	}
	ips, err := net.DefaultResolver.LookupIP(ctx, family.Network("ip"), host)
	if err != nil {
		return nil, err
	}
	// As net does: the first IPv4 address, or the first one if there is none.
	ip := ips[0]
	for _, a := range ips {
		if a.To4() != nil {
			ip = a
			break
		}
	}
	return &net.UDPAddr{IP: ip, Port: portNum}, nil
}
