// Package xfr is zone transfer for a program that embeds DNS service: AXFR and
// IXFR in both directions, NOTIFY in both directions, and the SOA queries that
// go with them. It signs nothing and keeps no DNSSEC keys.
//
// tdns/v2 runs the same transfer code: its ZoneData embeds Zone. Server and
// Served (server.go) are for programs that have no nameserver of their own;
// tdns/v2 does not use them.
package xfr

import "log"

import "log/slog"

var (
	lg       = slog.Default()
	lgDns    = slog.Default()
	lgConfig = slog.Default()
)

// SetLoggers sets where the package logs: general for the refresh and transfer
// engines, dnsLog for the protocol exchanges, config for rejected settings.
// Call it before using the package.
func SetLoggers(general, dnsLog, config *slog.Logger) {
	lg, lgDns, lgConfig = general, dnsLog, config
}

// loggerOr is l, or the standard logger when l is nil: who calls the one-shot
// functions need not set one.
func loggerOr(l *log.Logger) *log.Logger {
	if l == nil {
		return log.Default()
	}
	return l
}
