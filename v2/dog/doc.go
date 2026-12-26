/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

// Package dog is the dog query tool, for programs that want it without the
// rest of tdns. A Request is one run of it; ParseLine makes one from a command
// line, and Options and Rules say what its +options are and which exclude each
// other. Package dogjson turns the results into JSON.
//
// The only file of its own accord a run reads is /etc/resolv.conf, when the
// request has no Resolver. It contacts no address that a core.DialCheck in its
// context refuses. The system looks up the names of servers by itself, outside
// that check.
//
// It does not depend on the package tdns/v2, which brings the servers and
// their database with it; TestNoServerDependencies holds it to that.
package dog
