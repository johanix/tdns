/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package tdns

import (
	"fmt"
	"net"
	"slices"
	"strconv"
)

// HTTP/3 for the DoH listeners, per port: listeners.ports.doh-h3 lists the
// DoH ports that also answer HTTP/3 on UDP at the same port number, with the
// same path and certificate (the DoH design of 2026-12-09, section 6; Q6,
// decided 2026-12-09: per port). Only those ports announce h3, by Alt-Svc on
// their HTTP/2 responses and in the DoH record of tdns-imr's DDR answer and
// of tdns-auth's transport signal: once a browser has seen h3 announced it
// tries HTTP/3 first, so h3 goes only on ports where UDP gets through.

// dohPorts are the ports the DoH listeners use: listeners.ports.doh, or 443.
func (l ListenersConf) dohPorts() []uint16 {
	if len(l.Ports.DoH) == 0 {
		return []uint16{443}
	}
	return l.Ports.DoH
}

// doqPorts are the ports the DoQ listeners use: listeners.ports.doq, or 853.
func (l ListenersConf) doqPorts() []uint16 {
	if len(l.Ports.DoQ) == 0 {
		return []uint16{853}
	}
	return l.Ports.DoQ
}

// dohH3On says whether the DoH listeners serve HTTP/3 at port: it is a DoH
// port, and listed in listeners.ports.doh-h3.
func (l ListenersConf) dohH3On(port uint16) bool {
	return slices.Contains(l.Ports.DoHH3, port) && slices.Contains(l.dohPorts(), port)
}

// dohH3Ports are the ports among ports, as the DoH engine takes them, that
// serve HTTP/3 too (listeners.ports.doh-h3). Never port 0, which
// validateDoHH3 refuses: TCP and UDP would each be given a port of their own.
func dohH3Ports(conf *Config, ports []string) map[string]bool {
	out := map[string]bool{}
	if conf == nil {
		return out
	}
	for _, p := range ports {
		if n, err := strconv.ParseUint(p, 10, 16); err == nil && n != 0 && slices.Contains(conf.Listeners.Ports.DoHH3, uint16(n)) {
			out[p] = true
		}
	}
	return out
}

// servesDo53 says whether app serves Do53 at listeners.addresses: tdns-imr
// only with do53 in listeners.transports (StartImrEngineListeners), every
// other daemon always, listed or not (DnsEngine).
func (l ListenersConf) servesDo53(app AppType) bool {
	return app != AppTypeImr || CaseFoldContains(l.Transports, "do53")
}

// validateDoHH3 refuses listeners.ports.doh-h3 when a port in it is 0 or
// not a DoH port, and, with DoH served, when its UDP socket would clash with
// another listener's of app: DoQ at the same port, or Do53 at an address's
// port, where app serves Do53. Each listener binds every one of
// listeners.addresses, so a shared port number is a shared socket, however
// the address writes it.
//
// Port 0 asks the system for a free port, and HTTP/2 and HTTP/3 bind TCP and
// UDP apart, so each would get a port of its own: Alt-Svc would announce
// h3=":0", and DDR would mark the TCP port as serving HTTP/3.
func validateDoHH3(l ListenersConf, app AppType) error {
	for _, p := range l.Ports.DoHH3 {
		if p == 0 {
			return fmt.Errorf("listeners.ports.doh-h3: port 0 cannot serve HTTP/3; TCP and UDP would each get a different free port, so name the port")
		}
		if !slices.Contains(l.dohPorts(), p) {
			return fmt.Errorf("listeners.ports.doh-h3: port %d is not a DoH port; add it to listeners.ports.doh (DoH ports now: %v)", p, l.dohPorts())
		}
		if !CaseFoldContains(l.Transports, "doh") {
			continue
		}
		if CaseFoldContains(l.Transports, "doq") && slices.Contains(l.doqPorts(), p) {
			return fmt.Errorf("listeners.ports.doh-h3: DoH over HTTP/3 and DoQ both want UDP port %d; give one of them another port", p)
		}
		if !l.servesDo53(app) {
			continue
		}
		for _, a := range l.Addresses {
			if ap, ok := addressPort(a); ok && ap == p {
				return fmt.Errorf("listeners.ports.doh-h3: DoH over HTTP/3 and Do53 at %s both want UDP port %d; give one of them another port", a, p)
			}
		}
	}
	return nil
}

// addressPort is the UDP port a listeners.addresses entry binds, as the Do53
// listener's ListenPacket resolves it: a number, so "08443" is 8443, or a
// service name, so "domain" is 53. ok is false when the entry has no port
// that resolves; Do53 cannot bind there either.
func addressPort(a string) (port uint16, ok bool) {
	_, ps, err := net.SplitHostPort(a)
	if err != nil {
		return 0, false
	}
	n, err := net.LookupPort("udp", ps)
	if err != nil {
		return 0, false
	}
	return uint16(n), true
}
