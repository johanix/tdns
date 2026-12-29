/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package tdns

import "github.com/miekg/dns"

// miekg/dns handles each UDP query in a goroutine of its own, which starts
// with a small stack. The runtime grows a stack by copying it to one twice
// the size, and answering a query needed several such copies: a third of
// the server's CPU (docs/2026-08-29-do53-udp-performance.md).
// growStackFirst makes the stack large enough in one step, while there is
// next to nothing on it to copy.

// do53StackBytes is what growStack uses of the stack. It makes the runtime
// go to a 16 KB stack, which measured best: 8 KB is too small for the
// handler chain, and 32 KB costs more to set up and gains nothing.
const do53StackBytes = 12000

// growStackFirst wraps next to run on a stack that is already grown.
func growStackFirst(next func(dns.ResponseWriter, *dns.Msg)) func(dns.ResponseWriter, *dns.Msg) {
	return func(w dns.ResponseWriter, r *dns.Msg) {
		growStack()
		next(w, r)
	}
}

// growStack has a frame of do53StackBytes, so calling it grows the stack to
// hold that. The stack stays grown when it returns, unless the garbage
// collector happens to shrink it.
//
//go:noinline
func growStack() {
	var b [do53StackBytes]byte
	touch(&b[0])
}

// touch keeps the compiler from dropping growStack's array.
//
//go:noinline
func touch(p *byte) { *p = 1 }
