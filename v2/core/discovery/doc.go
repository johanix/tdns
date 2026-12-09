/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

// Package discovery is the client side of DNS transport discovery: it asks a
// server which transports it offers, and says how a client should spread its
// queries over them.
//
// A resolver says so through _dns.resolver.arpa SVCB (RFC 9462, DDR) or, given
// by name, through _dns.<name> SVCB (RFC 9462 section 5); its endpoints get an
// RFC 9462 verdict: verified, opportunistic or unverified. An authoritative
// server says so through _dns.<name> SVCB with the oots SvcParam (the tdns
// transport signal); its endpoints get the shares a tdns resolver would give
// them (TransportPool, the rule tdns-imr draws by). Which kind of server it
// is, is decided from its answer: the RA bit, and the data.
//
// The signal itself is read by ReadSignal, on the generic SVCB layer
// ReadSVCB: discovery, and so dog and tdns-traffic, read signals through it,
// and tdns-imr is to move onto it, so that they all read a signal the same
// way.
//
// The package is light on purpose. It imports only v2/core and the dns
// library, so that a tool built with CGO_ENABLED=0 (tdns-traffic) can use it,
// as can dog. It asks over plain DNS, and handshakes with a resolver's
// encrypted endpoints only to judge them; sending queries over what it found
// is the caller's business.
//
// The design note is docs/2026-12-02-transport-discovery.md.
package discovery
