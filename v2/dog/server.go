/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package dog

import (
	"fmt"
	"net"
	"net/url"
	"os"
	"strings"

	core "github.com/johanix/tdns/v2/core"
)

// Default ports for each transport
var defaultPorts = map[string]string{
	"Do53":     "53",
	"Do53-TCP": "53",
	"DoT":      "853",
	"DoH":      "443",
	"DoQ":      "853",
}

// ParseServer parses a server specification like "tls://1.2.3.4:853" or "quic://1.2.3.4"
// and returns the host, port, and transport. If no scheme is specified, defaults to Do53.
// If no port is specified, uses the default port for the transport.
func ParseServer(serverArg string, options map[string]string) (map[string]string, error) {
	var u *url.URL
	var err error
	var transport string
	// Try to parse as URL if it contains "://"
	if strings.Contains(serverArg, "://") {
		u, err = url.Parse(serverArg)
		if err != nil {
			// A scheme'd bare IPv6 literal ("dot://2001:db8::5") fails to
			// parse for the same reason the bare form dialled the wrong
			// port (#441): the trailing hextet reads as a port. Retry with
			// the authority bracketed before giving up.
			if fixed, ok := bracketBareIPv6URL(serverArg); ok {
				u, err = url.Parse(fixed)
			}
		}
		if err != nil {
			return nil, fmt.Errorf("Invalid server URL: %v", err)
		}
	} else {
		// If no scheme, treat as host[:port]
		u = &url.URL{
			Scheme: "dns",
			Host:   serverArg,
		}
	}

	// Map scheme to transport
	scheme := strings.ToLower(u.Scheme)
	if strings.Contains(serverArg, "://") {
		// Given, not the default: +discover refuses even udp://.
		options["urlscheme"] = scheme
	}
	switch scheme {
	case "dns", "do53", "udp":
		transport = "Do53"
	case "tcp":
		transport = "Do53-TCP"
	case "tls", "dot":
		transport = "DoT"
	case "https", "doh":
		transport = "DoH"
	case "quic", "doq":
		transport = "DoQ"
	default:
		return nil, fmt.Errorf("unsupported scheme: %s", scheme)
	}

	// Only signal error if there are two explicit transport specifications that conflict
	// A transport is explicit if it comes from a flag or a non-default URI scheme.
	// udp:// is dns:// (see the help text), so +tcp upgrades it in either order.
	if existingTransport, exists := options["transport"]; exists {
		if scheme != "dns" && scheme != "udp" && existingTransport != transport {
			return nil, fmt.Errorf("Conflicting transport specifications: %s (from flag) vs %s (from URI)", existingTransport, transport)
		}
		// If we have a flag-specified transport, keep it
		transport = existingTransport
	}
	options["transport"] = transport

	// Extract host and port
	host := u.Host
	port := ""
	// bareIP records that u.Host turned out to be an unbracketed IP literal,
	// so the u.Port() fallback below must not run: url.URL.Port() splits at
	// the LAST colon, so on "2001:db8::5" it returns "5" and dog would dial
	// port 5 (#441).
	bareIP := false

	// Check if host contains a colon (could be IPv6 or host:port)
	if strings.Contains(host, ":") {
		// Check if it's an IPv6 address in brackets with port (e.g., [::1]:5354)
		if strings.HasPrefix(host, "[") && strings.Contains(host, "]:") {
			// IPv6 with port: [::1]:5354
			var portErr error
			host, port, portErr = net.SplitHostPort(host)
			if portErr != nil {
				return nil, fmt.Errorf("%s is not in host:port format: %v", u.Host, portErr)
			}
		} else if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
			// Bare bracketed IPv6 without port (e.g., [::1])
			// Strip the brackets and validate as IPv6
			host = strings.Trim(host, "[]")
			if net.ParseIP(host) == nil {
				return nil, fmt.Errorf("%s is not a valid IPv6 address", u.Host)
			}
			// port remains empty
		} else if net.ParseIP(host) != nil {
			// Valid IP address (IPv4 or IPv6) without port - use as-is
			// net.ParseIP handles both IPv4 and IPv6 correctly
			// No need to split, it's just the IP address
			bareIP = true
		} else {
			// Try to split as host:port (for hostnames with ports)
			var portErr error
			host, port, portErr = net.SplitHostPort(host)
			if portErr != nil {
				return nil, fmt.Errorf("%s is not in host:port format: %v", u.Host, portErr)
			}
		}
	}
	options["server"] = host
	switch {
	case port != "":
		options["port"] = port
	case bareIP:
		// No port was given: leave it unset so the caller applies the
		// transport's default. Asking u.Port() here is what dialled
		// @2001:db8::5 on port 5 (#441).
	case u.Port() != "":
		options["port"] = u.Port()
	}

	// A DoH query goes to the URL's path (and query), not /dns-query: a
	// resolver may serve each user on a path of their own. Kept encoded,
	// as typed. The other transports have no path and ignore it. Every
	// @server sets or clears it: options outlives the argument loop, and
	// a later @server without a path must not inherit an earlier one's.
	target := u.EscapedPath()
	if target == "/" {
		target = ""
	}
	if u.RawQuery != "" {
		target += "?" + u.RawQuery
	}
	if target != "" {
		options["path"] = target
	} else {
		delete(options, "path")
	}

	if strings.HasSuffix(options["server"], "/") {
		options["server"] = options["server"][:len(options["server"])-1]
	}

	// Basic validation
	if options["server"] == "" {
		return nil, fmt.Errorf("empty host specified")
	}

	return options, nil
}

// bracketBareIPv6URL rewrites "<scheme>://<bare-ipv6>[/path]" as
// "<scheme>://[<bare-ipv6>][/path]" when the authority is an unbracketed IPv6
// literal, and reports whether it rewrote anything. url.Parse rejects the
// unbracketed form outright ("invalid port \":5\" after host"), which reads as
// a complaint about a port the user never typed.
func bracketBareIPv6URL(arg string) (string, bool) {
	scheme, rest, found := strings.Cut(arg, "://")
	if !found {
		return "", false
	}
	host, tail := rest, ""
	if i := strings.IndexAny(rest, "/?#"); i >= 0 {
		host, tail = rest[:i], rest[i:]
	}
	ip := net.ParseIP(host)
	if ip == nil || ip.To4() != nil { // not an IPv6 literal: nothing to bracket
		return "", false
	}
	return scheme + "://[" + host + "]" + tail, true
}

func ParseResolvConf() (string, error) {
	return ParseResolvConfFamily(core.FamilyAny)
}

// ParseResolvConfFamily is ParseResolvConf for -4 / -6: the first nameserver in
// /etc/resolv.conf that is an address of the family. FamilyAny takes the first
// one, as ParseResolvConf always has.
func ParseResolvConfFamily(fam core.AddrFamily) (string, error) {
	// Read /etc/resolv.conf to get the default nameserver
	content, err := os.ReadFile("/etc/resolv.conf")
	if err != nil {
		return "", fmt.Errorf("unable to read /etc/resolv.conf: %w", err)
	}
	return pickNameserver(string(content), fam)
}

// pickNameserver is the parsing half of ParseResolvConfFamily, on the file's
// text so a test can feed it any resolv.conf.
func pickNameserver(content string, fam core.AddrFamily) (string, error) {
	sawNameserver := false
	for _, line := range strings.Split(content, "\n") {
		if !strings.HasPrefix(strings.TrimSpace(line), "nameserver") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 2 {
			continue
		}
		sawNameserver = true
		if fam == core.FamilyAny {
			return fields[1], nil
		}
		// A nameserver that is a name rather than an address cannot be placed
		// in a family without resolving it, and resolv.conf takes addresses
		// only, so it does not count.
		if allowed, literal := fam.Allows(fields[1]); literal && allowed {
			return fields[1], nil
		}
	}
	if !sawNameserver {
		return "", fmt.Errorf("no nameserver entry found in /etc/resolv.conf")
	}
	return "", fmt.Errorf("no %s nameserver found in /etc/resolv.conf (needed by %s); name one with @server", fam, fam.Flag())
}

// addrFamilyFromFlags turns -4 and -6 into the family every connection of this
// run is restricted to. Giving both is an error, as in dig ("only one of -4 and
// -6 allowed"): neither "the last one wins" nor "both, so no restriction" is
// what a script that passed both meant, and a silent guess would send queries
// over a family the caller had just excluded.
func addrFamilyFromFlags(v4, v6 bool) (core.AddrFamily, error) {
	switch {
	case v4 && v6:
		return core.FamilyAny, fmt.Errorf("only one of -4 and -6 allowed")
	case v4:
		return core.FamilyIPv4, nil
	case v6:
		return core.FamilyIPv6, nil
	}
	return core.FamilyAny, nil
}

// familyOptions is the client option that carries -4/-6, or nil when neither
// was given.
//
// Like timeoutOptions it is shared because dog builds several clients (the
// query, its TCP retry after truncation, the +sigchase client, the +tlsa
// resolver client) from separate option lists. A -6 that reached the first and
// not the retry is a query that stays on IPv6 until the response is large
// enough to need TCP, and then leaves over IPv4.
func familyOptions(fam core.AddrFamily) []core.DNSClientOption {
	if fam == core.FamilyAny {
		return nil
	}
	return []core.DNSClientOption{core.WithAddrFamily(fam)}
}

// checkServerFamily refuses a server that is an address literal of the family
// the run excludes (-4 with @2001:db8::53). dig reaches the same end by finding
// no address of the right family; saying so up front names the flag and the
// server instead of leaving "no suitable address found" from the dialler. A
// name is not checked: it is resolved for the family when it is dialled.
func checkServerFamily(fam core.AddrFamily, host string) error {
	allowed, literal := fam.Allows(host)
	if !literal || allowed {
		return nil
	}
	other := core.FamilyIPv6
	if fam == core.FamilyIPv6 {
		other = core.FamilyIPv4
	}
	return fmt.Errorf("%s given, but server %s is an %s address", fam.Flag(), host, other)
}
