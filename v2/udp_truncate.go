/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package tdns

import (
	edns0 "github.com/johanix/tdns/v2/edns0"
	"github.com/miekg/dns"
)

// truncatingResponseWriter truncates oversized UDP responses to the client's
// advertised EDNS buffer size (RFC 6891) before delegating to the inner writer.
// Only WriteMsg is overridden; every other dns.ResponseWriter method is promoted
// from the embedded writer unchanged.
type truncatingResponseWriter struct {
	dns.ResponseWriter
	udp     bool
	bufsize uint16
}

// Unwrap exposes the wrapped writer, for connectionState and requestWire.
func (w *truncatingResponseWriter) Unwrap() dns.ResponseWriter { return w.ResponseWriter }

func (w *truncatingResponseWriter) WriteMsg(m *dns.Msg) error {
	if w.udp && m.Len() > int(w.bufsize) {
		m.Truncate(int(w.bufsize))
	}
	return w.ResponseWriter.WriteMsg(m)
}

// udpTruncate wraps next so Do53-over-UDP responses that exceed the requester's
// advertised EDNS UDP payload size are truncated and marked TC. TCP (and any
// non-UDP transport on this mux) passes responses through unchanged.
//
// Install only on the Do53 mux — not on createAuthDnsHandler, which is also
// used unwrapped by DoH and DoQ (QUIC must never be truncated).
func udpTruncate(next func(dns.ResponseWriter, *dns.Msg)) func(dns.ResponseWriter, *dns.Msg) {
	return udpTruncateAt(dns.MaxMsgSize, next)
}

// udpTruncateAt is udpTruncate, for responses of at most limit bytes over UDP
// however much more the requester advertised.
func udpTruncateAt(limit uint16, next func(dns.ResponseWriter, *dns.Msg)) func(dns.ResponseWriter, *dns.Msg) {
	return func(w dns.ResponseWriter, r *dns.Msg) {
		// Defensive: a nil RemoteAddr should never happen for a real Do53
		// request, but treat "unknown transport" as non-UDP and never truncate
		// rather than panic (a panic here would only reach the handler's
		// recover() as a SERVFAIL).
		udp := false
		if ra := w.RemoteAddr(); ra != nil {
			udp = ra.Network() == "udp"
		}
		bufsize := min(edns0.RequestUDPSize(r), limit)
		// TsigSigningHandler wraps us and appends the response TSIG AFTER we
		// truncate, so reserve room for it or the final wire would overshoot
		// bufsize. The response TSIG mirrors the request's key + algorithm, so
		// the request TSIG's length is a good proxy.
		if r != nil {
			if tsig := r.IsTsig(); tsig != nil {
				if tl := uint16(dns.Len(tsig)); bufsize > tl {
					bufsize -= tl
				} else {
					bufsize = 0
				}
			}
		}

		w = &truncatingResponseWriter{
			ResponseWriter: w,
			udp:            udp,
			bufsize:        bufsize,
		}
		next(w, r)
	}
}

// imrMaxUDPSize is the largest answer the IMR sends over UDP: what a packet
// carries unfragmented over any IPv6 link (1280 octets less the headers).
const imrMaxUDPSize = 1232

// newImrDo53Mux returns the mux for an IMR Do53 (UDP+TCP) listener: handler
// on ".", behind udpTruncateAt: an answer that would be fragmented is
// truncated, since many clients advertise 4096 on networks that drop
// fragments. Used by the IMR service listener and by the
// imr-debug-address window.
//
// Do53 only. DoT, DoH and DoQ take the unwrapped handler: a DoQ connection's
// remote address is UDP too, so udpTruncate there would truncate QUIC
// answers. The auth side builds its own Do53 mux (do53.go) because
// TsigSigningHandler must wrap outside the truncation.
func newImrDo53Mux(handler func(dns.ResponseWriter, *dns.Msg)) *dns.ServeMux {
	mux := dns.NewServeMux()
	mux.HandleFunc(".", udpTruncateAt(imrMaxUDPSize, handler))
	return mux
}
