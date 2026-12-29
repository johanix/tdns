/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package tdns

import "github.com/miekg/dns"

// A query over UDP, DoQ, or DoH on HTTP/2 or HTTP/3 is handled in a goroutine
// of its own, which starts with a small stack. The runtime grows a stack by copying it to one twice
// the size, and answering a query needed several such copies: a third of
// the server's CPU on Do53 (docs/2026-08-29-do53-udp-performance.md).
// growStack makes the stack large enough in one step, while there is next to
// nothing on it to copy. DoT does not call it: there a connection's queries
// share one goroutine, whose stack stays grown from one to the next, and
// growing it for each query only costs time.

// queryStackBytes is what growStack uses of the stack. It makes the runtime
// go to a 16 KB stack, which measured best: 8 KB is too small for the
// handler chain, and 32 KB costs more to set up and gains nothing.
const queryStackBytes = 12000

// growStackFirst wraps next to run on a stack that is already grown.
func growStackFirst(next func(dns.ResponseWriter, *dns.Msg)) func(dns.ResponseWriter, *dns.Msg) {
	return func(w dns.ResponseWriter, r *dns.Msg) {
		growStack()
		next(w, r)
	}
}

// growStack has a frame of queryStackBytes, so calling it grows the stack to
// hold that. The stack stays grown when it returns, unless the garbage
// collector happens to shrink it.
//
//go:noinline
func growStack() {
	var b [queryStackBytes]byte
	touch(&b[0])
}

// touch keeps the compiler from dropping growStack's array.
//
//go:noinline
func touch(p *byte) { *p = 1 }
