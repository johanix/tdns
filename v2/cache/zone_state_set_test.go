/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */
package cache

import (
	"fmt"
	"log"
	"os"
	"sync"
	"testing"

	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

// Two writers create a zone's entry at once: one through SetIfAbsent, which
// then books a lameness backoff on the entry it got, the other through
// SetZoneState. The backoff must survive: SetZoneState updates the entry it
// finds and never replaces it. Writers that did Get, then new, then Set lost
// the backoff whenever their Get missed the other's entry.
func TestSetZoneStateKeepsConcurrentEntry(t *testing.T) {
	rrcache := NewRRsetCache(log.New(os.Stderr, "test ", 0), false, false)
	const n = 2000
	lost := 0
	for i := 0; i < n; i++ {
		name := fmt.Sprintf("z%d.example.", i)
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			rrcache.ZoneMap.SetIfAbsent(name, &Zone{ZoneName: name, State: ValidationStateInsecure})
			if z, ok := rrcache.ZoneMap.Get(name); ok {
				z.RecordZoneEndpointFailureForRcode("192.0.2.1", 0, core.TransportDo53, dns.RcodeRefused, false)
			}
		}()
		go func() {
			defer wg.Done()
			rrcache.SetZoneState(name, ValidationStateSecure)
		}()
		wg.Wait()
		z, _ := rrcache.ZoneMap.Get(name)
		if z.IsZoneEndpointAvailable("192.0.2.1", 0, core.TransportDo53) {
			lost++
		}
	}
	if lost > 0 {
		t.Errorf("lameness backoff lost in %d of %d concurrent creations", lost, n)
	}
}

// SetZoneState updates an existing entry in place and creates a missing one
// with the state given.
func TestSetZoneStateCreatesOrUpdates(t *testing.T) {
	rrcache := NewRRsetCache(log.New(os.Stderr, "test ", 0), false, false)
	rrcache.SetZoneState("new.example.", ValidationStateIndeterminate)
	z, ok := rrcache.ZoneMap.Get("new.example.")
	if !ok || z.GetState() != ValidationStateIndeterminate || z.ZoneName != "new.example." {
		t.Fatalf("created entry: %+v (present %v), want new.example. Indeterminate", z, ok)
	}
	z.RecordZoneEndpointFailureForRcode("192.0.2.1", 0, core.TransportDo53, dns.RcodeRefused, false)
	rrcache.SetZoneState("new.example.", ValidationStateSecure)
	z2, _ := rrcache.ZoneMap.Get("new.example.")
	if z2 != z {
		t.Fatal("SetZoneState replaced the existing entry")
	}
	if z2.GetState() != ValidationStateSecure {
		t.Errorf("state %s, want Secure", ValidationStateToString[z2.GetState()])
	}
	if z2.IsZoneEndpointAvailable("192.0.2.1", 0, core.TransportDo53) {
		t.Error("the entry's backoff was lost")
	}
}
