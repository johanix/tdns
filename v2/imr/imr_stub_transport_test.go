/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package imr

import (
	"fmt"
	"io"
	"log"
	"maps"
	"slices"
	"testing"

	cache "github.com/johanix/tdns/v2/cache"
	core "github.com/johanix/tdns/v2/core"
	"github.com/johanix/tdns/v2/edns0"
)

// A stub server's alpn: [ dot ] is refused, and the error names
// transport: "dot:100" in its place (rejectStubAlpn). That value selects as
// the list did. DoT is every query's first transport, so no query goes out in
// clear text by the resolver's choice. Do53 follows DoT as the last resort, as
// it followed the list, except for a query that asks for strict privacy, which
// is given DoT alone. Zero weights for udp and tcp change none of it: no
// transport: value takes Do53 out of the fallback, which is why the error
// offers none.
func TestStubDoTTransportSelectsAsAlpnDot(t *testing.T) {
	const zone = "stub.example."
	c := cache.NewRRsetCache(log.New(io.Discard, "", 0), false, false)
	if err := c.AddStub(zone, []cache.AuthServer{
		{Name: "dot." + zone, Addrs: []string{"192.0.2.1"}, TransportSignal: "dot:100"},
		{Name: "zero." + zone, Addrs: []string{"192.0.2.2"}, TransportSignal: "dot:100,udp:0,tcp:0"},
	}); err != nil {
		t.Fatalf("AddStub: %v", err)
	}
	sm, _ := c.ServerMap.Get(zone)
	dot, zero := sm[cache.ServerKey("dot."+zone)], sm[cache.ServerKey("zero."+zone)]
	if dot == nil || zero == nil {
		t.Fatalf("the stub's servers are not in its server map: %v", sm)
	}
	// The signal alpn: [ dot ] gave its server before the key went (the alpn
	// branch of AddStub): DoT alone at 100, without the absence defaults.
	alpnDot := cache.NewAuthServer("alpn." + zone)
	alpnDot.InstallSignal(nil, cache.BuildSignal(cache.SignalSpec{Source: cache.SignalSourceConfig,
		List: []core.Transport{core.TransportDoT}}))

	sig := dot.Signal()
	for _, privacy := range []edns0.PrivacyLevel{edns0.PrivacyNone, edns0.PrivacyOpportunistic, edns0.PrivacyStrict} {
		// Every first pick is DoT: no share for a cleartext transport.
		if got, want := ExpectedShares(sig.Transports, sig.Weights, privacy), map[core.Transport]uint8{core.TransportDoT: 100}; !maps.Equal(got, want) {
			t.Errorf("%s: dot:100 gives first picks %v, want %v", privacy, got, want)
		}
		want := []core.Transport{core.TransportDoT, core.TransportDo53}
		if privacy == edns0.PrivacyStrict {
			want = []core.Transport{core.TransportDoT}
		}
		for i := range 256 {
			qname := fmt.Sprintf("q%d.%s", i, zone)
			got := candidateTransports(dot, qname, privacy)
			if !slices.Equal(got, want) {
				t.Fatalf("%s: %s: dot:100 selects %v, want %v", privacy, qname, got, want)
			}
			if old := candidateTransports(alpnDot, qname, privacy); !slices.Equal(old, got) {
				t.Fatalf("%s: %s: dot:100 selects %v, alpn: [ dot ] selected %v", privacy, qname, got, old)
			}
			if z := candidateTransports(zero, qname, privacy); !slices.Equal(z, got) {
				t.Fatalf("%s: %s: dot:100,udp:0,tcp:0 selects %v, dot:100 %v", privacy, qname, z, got)
			}
		}
	}
}
