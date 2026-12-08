/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package core

import "strings"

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
