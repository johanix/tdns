/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package tdns

import (
	"testing"
	"unsafe"

	"github.com/miekg/dns"
)

// use8K needs more stack than a new goroutine has.
//
//go:noinline
func use8K() {
	var b [8000]byte
	touch(&b[0])
}

// TestDo53HandlerStackGrownOnce checks that the stack does not move while a
// Do53 query is handled: a local variable has another address after the
// runtime has copied the stack to a larger one. The garbage collector may
// shrink a stack, which moves it too, but only now and then; a stack that is
// too small moves for every query. So one query of many without a move is
// enough.
func TestDo53HandlerStackGrownOnce(t *testing.T) {
	const queries = 100
	ran, moved := 0, 0
	auth := func(dns.ResponseWriter, *dns.Msg) {
		var local byte
		before := uintptr(unsafe.Pointer(&local))
		use8K()
		if uintptr(unsafe.Pointer(&local)) != before {
			moved++
		}
		ran++
	}
	h := do53Handler(false, auth, nil)
	w, r := &fakeRW{remote: udpFrom("192.0.2.1")}, queryMsg()

	for range queries {
		// As miekg/dns does it: a new goroutine for the query.
		done := make(chan struct{})
		go func() {
			defer close(done)
			h(w, r)
		}()
		<-done
	}

	if ran != queries {
		t.Fatalf("the auth handler ran %d times, want %d", ran, queries)
	}
	if moved == queries {
		t.Error("the stack was grown again for every query that was handled")
	}
}
