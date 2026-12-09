/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package core

import (
	"crypto/tls"
	"strings"
)

// ExpandDoHPath turns a dohpath URI template (RFC 9461 section 5, such as
// "/dns-query{?dns}") into the path a POST goes to, for WithDoHPath: every
// {...} expression is dropped, since a POST carries the query in its body
// and no variable is filled in. "" is /dns-query, and the path always starts
// with "/".
func ExpandDoHPath(tmpl string) string {
	if tmpl == "" {
		tmpl = defaultDoHPath
	}
	var b strings.Builder
	for {
		i := strings.IndexByte(tmpl, '{')
		if i < 0 {
			b.WriteString(tmpl)
			break
		}
		b.WriteString(tmpl[:i])
		j := strings.IndexByte(tmpl[i:], '}')
		if j < 0 {
			break // unterminated: drop the rest
		}
		tmpl = tmpl[i+j+1:]
	}
	p := b.String()
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	return p
}

// WithDoHTemplate makes DoH POST to the path a dohpath URI template
// expands to (ExpandDoHPath), sent as it is: a template that expands to "/"
// sends to "/" (RFC 9461 section 5), where WithDoHPath("/") would keep
// /dns-query, the default a typed URL with no path means. No effect on the
// other transports.
func WithDoHTemplate(tmpl string) DNSClientOption {
	return func(c *DNSClient) {
		c.DoHPath = ExpandDoHPath(tmpl)
		c.dohPathExact = true
	}
}

// ForDoHEndpoint is a DoH client like c for a DoH service reached by name, as
// a transport signal names one (RFC 9461 section 5): it sends serverName as
// the TLS server name (SNI), hostHeader as the Host of its requests, and
// POSTs to the path the dohpath URI template tmpl expands to
// (ExpandDoHPath). "" for any of them keeps what c does. The address dialed
// is still the one each exchange is given. A service behind a shared front,
// such as a CDN, answers only for the name it is reached by, and only at the
// path its signal gave. more are applied last, such as WithHTTP3. c itself
// is left alone. nil when c is not a DoH client.
func (c *DNSClient) ForDoHEndpoint(serverName, hostHeader, tmpl string, more ...DNSClientOption) *DNSClient {
	if c == nil || c.Transport != TransportDoH {
		return nil
	}
	var tlsConf *tls.Config
	if c.TLSConfig != nil {
		tlsConf = c.TLSConfig.Clone()
	} else {
		tlsConf = &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}
	}
	if serverName = strings.TrimSuffix(serverName, "."); serverName != "" {
		tlsConf.ServerName = serverName
	}
	opts := []DNSClientOption{WithTimeout(c.Timeout), WithAddrFamily(c.AddrFamily)}
	if c.logger != nil {
		opts = append(opts, WithLogger(c.logger))
	}
	out := NewDNSClient(TransportDoH, c.Port, tlsConf, opts...)
	out.DoHPath, out.dohPathExact, out.DoHHost = c.DoHPath, c.dohPathExact, c.DoHHost
	if hostHeader != "" {
		WithDoHHost(hostHeader)(out)
	}
	if tmpl != "" {
		WithDoHTemplate(tmpl)(out)
	}
	for _, opt := range more {
		opt(out)
	}
	return out
}

// WithDoHHost makes DoH send host, as host or host:port, as the Host of its
// requests rather than the server it dials. For a server dialled by address
// whose URI names it otherwise: a resolver found through resolver.arpa is
// addressed by its own address (RFC 9462 section 6.3), an endpoint found by
// name by that name. No effect on the other transports.
func WithDoHHost(host string) DNSClientOption {
	return func(c *DNSClient) {
		c.DoHHost = host
	}
}
