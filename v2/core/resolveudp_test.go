/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package core

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// silentResolver makes every name lookup of the test wait until its context
// ends, as when the system's resolver does not answer. The channel gets a value
// when a lookup has begun.
func silentResolver(t *testing.T) <-chan struct{} {
	t.Helper()
	asked := make(chan struct{}, 100)
	old := net.DefaultResolver
	net.DefaultResolver = &net.Resolver{PreferGo: true,
		Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			asked <- struct{}{}
			<-ctx.Done()
			return nil, ctx.Err()
		}}
	t.Cleanup(func() { net.DefaultResolver = old })
	return asked
}

// TestDoQLookupStopsWhenCancelled: a cancel during the lookup of the server's
// name ends a DoQ exchange, whatever the family.
func TestDoQLookupStopsWhenCancelled(t *testing.T) {
	for _, fam := range []AddrFamily{FamilyAny, FamilyIPv4, FamilyIPv6} {
		asked := silentResolver(t) // its own: a lookup may dial more than once
		ctx, cancel := context.WithCancel(t.Context())
		go func() { <-asked; cancel() }()
		m := new(dns.Msg)
		m.SetQuestion("www.example.", dns.TypeA)
		c := NewDNSClient(TransportDoQ, "853", nil, WithAddrFamily(fam), WithTimeout(30*time.Second))
		start := time.Now()
		_, _, err := c.ExchangeContext(ctx, m, "slow.example.", false)
		if err == nil || !errors.Is(ctx.Err(), context.Canceled) {
			t.Errorf("%s: error %v, context %v; want an error after the cancel", fam, err, ctx.Err())
		}
		if d := time.Since(start); d > 2*time.Second {
			t.Errorf("%s: returned %s after it was cancelled", fam, d)
		}
		cancel()
	}
}

// TestResolveUDPAddrIsNets: the address is the one net.ResolveUDPAddr gives.
func TestResolveUDPAddrIsNets(t *testing.T) {
	for _, hostPort := range []string{"localhost:853", "192.0.2.1:853", "[2001:db8::1]:853", "[::ffff:192.0.2.1]:853",
		"[fe80::1%lo0]:853", "192.0.2.1", "192.0.2.1:none", ":853"} {
		for _, fam := range []AddrFamily{FamilyAny, FamilyIPv4, FamilyIPv6} {
			want, wantErr := net.ResolveUDPAddr(fam.Network("udp"), hostPort)
			got, err := ResolveUDPAddr(t.Context(), fam, hostPort)
			if (err == nil) != (wantErr == nil) || err == nil && got.String() != want.String() {
				t.Errorf("%s over %s: %v, %v; net gives %v, %v", hostPort, fam, got, err, want, wantErr)
			}
		}
	}
}
