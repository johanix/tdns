/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

// Package imr is the tdns iterative, validating resolver, to run in an
// application's own process. New builds it and sends nothing; Start primes
// the root and keeps it going; WaitReady, or Ready, says when it can resolve;
// Query looks a name up and validates what it finds, and Serve answers
// requests that come on a channel. Example shows them in order.
//
// # Requiring it
//
// imr is a package of the module github.com/johanix/tdns/v2, as are core,
// cache, edns0, algorithms and xfr. The module is not tagged: require a commit
// of github.com/johanix/tdns, REV, with
//
//	go get github.com/johanix/tdns/v2@REV
//
// Only what imr imports is built into your program: not the tdns daemons, nor
// their database and config libraries.
//
// The module builds against a fork of github.com/miekg/dns. Copy the replace
// line for github.com/miekg/dns from v2/go.mod at REV into your own go.mod: a
// replace directive does not carry over to a module that requires this one,
// and without it algorithms does not compile (dns.Algorithm and
// dns.RegisterAlgorithm are undefined).
//
// With both in place, Example compiles in your module as it stands.
//
// These packages used to be modules of their own. A program that requires
// them as such first drops those lines, and any replace for them, from its
// go.mod: with both, an import is ambiguous. Then run go mod tidy.
package imr
