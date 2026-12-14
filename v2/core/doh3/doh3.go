/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

// Package doh3 gives a core DoH client HTTP/3 (WithHTTP3). It is a package
// of its own so that core, and the packages that import core and never speak
// DoH over HTTP/3, such as discovery, do not pull in the HTTP/3 stack.
package doh3

import (
	"context"
	"crypto/tls"
	"net"

	core "github.com/johanix/tdns/v2/core"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

// WithHTTP3 makes a DoH client speak HTTP/3 (RFC 9114) over QUIC, to the
// same address and port it would reach over TCP, rather than HTTP/2 or
// HTTP/1.1 over TLS. A DoH service that offers h3 in its signal's alpn
// takes it there (the DoH design of 2026-12-09, R2, R7, R9). The client's TLS
// config, its address family (core.WithAddrFamily), timeout, path and Host
// apply as before. No effect on the other transports.
func WithHTTP3() core.DNSClientOption {
	return func(c *core.DNSClient) {
		if c.Transport != core.TransportDoH || c.HTTPClient == nil {
			return
		}
		var tlsConf *tls.Config
		if c.TLSConfig != nil {
			tlsConf = c.TLSConfig.Clone()
			tlsConf.NextProtos = nil // http3 sets h3
			if tlsConf.MinVersion < tls.VersionTLS13 {
				tlsConf.MinVersion = tls.VersionTLS13 // QUIC is TLS 1.3 only
			}
		}
		tr := &http3.Transport{TLSClientConfig: tlsConf}
		// The family is read when the connection is made, so that
		// core.WithAddrFamily may come before or after this option.
		tr.Dial = func(ctx context.Context, addr string, tc *tls.Config, qc *quic.Config) (*quic.Conn, error) {
			if c.AddrFamily != core.FamilyAny {
				raddr, err := net.ResolveUDPAddr(c.AddrFamily.Network("udp"), addr)
				if err != nil {
					return nil, err
				}
				addr = raddr.String()
			}
			return quic.DialAddrEarly(ctx, addr, tc, qc)
		}
		c.HTTPClient.Transport = tr
		c.HTTP3 = true
	}
}
