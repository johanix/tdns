/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package cache

import (
	"io"
	"log"
	"reflect"
	"slices"
	"sort"
	"sync"
	"testing"

	core "github.com/johanix/tdns/v2/core"
)

// A weighted signal gets the absence defaults for selection, keeps what it
// named apart, lists the transports selection may choose in transport order,
// and carries the endpoints its ports and targets assign: a port of 0 and a
// target of "." assign none.
func TestBuildSignalWeighted(t *testing.T) {
	sig := BuildSignal(SignalSpec{
		Source:  "oots",
		Weights: map[core.Transport]uint8{core.TransportDoT: 30, core.TransportDo53TCP: 0},
		Ports:   map[core.Transport]uint16{core.TransportDoT: 1234, core.TransportDoQ: 0},
		Targets: map[core.Transport]string{core.TransportDoT: "dot.example", core.TransportDo53: "."},
		Via:     SignalViaLookup,
	})
	wantWeights := map[core.Transport]uint8{core.TransportDo53: 100, core.TransportDo53TCP: 0,
		core.TransportDoT: 30, core.TransportDoH: 0, core.TransportDoQ: 0}
	if !reflect.DeepEqual(sig.Weights, wantWeights) {
		t.Errorf("weights %v, want %v", sig.Weights, wantWeights)
	}
	if want := []core.Transport{core.TransportDo53, core.TransportDoT, core.TransportDoH, core.TransportDoQ}; !slices.Equal(sig.Transports, want) {
		t.Errorf("transports %v, want %v (transport order, no Do53TCP)", sig.Transports, want)
	}
	if want := []string{"do53", "dot", "doh", "doq"}; !slices.Equal(sig.Alpn, want) {
		t.Errorf("alpn %v, want %v", sig.Alpn, want)
	}
	if want := map[core.Transport]uint8{core.TransportDoT: 30, core.TransportDo53TCP: 0}; sig.Received == nil ||
		!reflect.DeepEqual(sig.Received.Weights, want) || sig.Received.Source != "oots" || sig.Received.Via != SignalViaLookup {
		t.Errorf("received %+v, want only what was named (%v), from oots via lookup", sig.Received, want)
	}
	if want := map[core.Transport]uint16{core.TransportDoT: 1234}; !reflect.DeepEqual(sig.Received.Ports, want) {
		t.Errorf("received ports %v, want %v", sig.Received.Ports, want)
	}
	if want := map[core.Transport]Endpoint{core.TransportDoT: {Target: "dot.example.", Port: 1234}}; !reflect.DeepEqual(sig.Endpoints, want) {
		t.Errorf("endpoints %v, want %v", sig.Endpoints, want)
	}
}

// A list signal keeps its order, takes each transport once at 100, and gets
// no absence defaults.
func TestBuildSignalList(t *testing.T) {
	sig := BuildSignal(SignalSpec{Source: "alpn",
		List: []core.Transport{core.TransportDoQ, core.TransportDo53, core.TransportDo53TCP, core.TransportDoQ}})
	if want := []core.Transport{core.TransportDoQ, core.TransportDo53}; !slices.Equal(sig.Transports, want) {
		t.Errorf("transports %v, want %v", sig.Transports, want)
	}
	if want := []string{"doq", "do53"}; !slices.Equal(sig.Alpn, want) {
		t.Errorf("alpn %v, want %v", sig.Alpn, want)
	}
	want := map[core.Transport]uint8{core.TransportDoQ: 100, core.TransportDo53: 100, core.TransportDo53TCP: 100}
	if !reflect.DeepEqual(sig.Weights, want) || !reflect.DeepEqual(sig.Received.Weights, want) {
		t.Errorf("weights %v, received %v, want both %v", sig.Weights, sig.Received.Weights, want)
	}
	if sig.Endpoints != nil {
		t.Errorf("endpoints %v, want none", sig.Endpoints)
	}
}

// With neither weights nor a list the signal is NewAuthServer's default, and
// without a source nothing counts as received.
func TestBuildSignalDefault(t *testing.T) {
	def := BuildSignal(SignalSpec{})
	if !slices.Equal(def.Transports, []core.Transport{core.TransportDo53}) || !slices.Equal(def.Alpn, []string{"do53"}) ||
		def.Weights != nil || def.Received != nil || def.Endpoints != nil {
		t.Errorf("default signal %+v, want do53 only, no weights, nothing received", def)
	}
	if as := NewAuthServer("ns.example."); !reflect.DeepEqual(as.Signal(), def) {
		t.Errorf("NewAuthServer holds %+v, want %+v", as.Signal(), def)
	}
	stub := BuildSignal(SignalSpec{List: []core.Transport{core.TransportDo53}})
	if stub.Received != nil || stub.Configured() || !reflect.DeepEqual(stub.Weights, map[core.Transport]uint8{core.TransportDo53: 100}) {
		t.Errorf("unsourced list %+v, want do53 at 100 and nothing received", stub)
	}
	var none *AuthServer
	if sig := none.Signal(); sig == nil || sig.Transports != nil {
		t.Errorf("a nil server holds %+v, want the empty signal", sig)
	}
}

// oldOperatorSignal is the weight-descending builder AddStub and the CLI
// override each had before BuildSignal, kept as the oracle that the shared
// one reads an operator's string as they did.
func oldOperatorSignal(t *testing.T, s string) ([]core.Transport, []string, map[core.Transport]uint8, map[core.Transport]uint8) {
	t.Helper()
	kvMap, err := core.ParseTransportString(s)
	if err != nil {
		t.Fatalf("%q: %v", s, err)
	}
	type pair struct {
		k string
		w uint8
	}
	var pairs []pair
	weights := map[core.Transport]uint8{}
	for k, v := range kvMap {
		tr, err := core.StringToTransport(k)
		if err != nil {
			continue
		}
		pairs = append(pairs, pair{k: k, w: v})
		weights[tr] = v
	}
	sort.SliceStable(pairs, func(i, j int) bool {
		return pairs[i].w > pairs[j].w || (pairs[i].w == pairs[j].w && pairs[i].k < pairs[j].k)
	})
	var transports []core.Transport
	var alpn []string
	for _, p := range pairs {
		tr, _ := core.StringToTransport(p.k)
		if !core.SelectableTransport(tr) {
			continue
		}
		transports = append(transports, tr)
		alpn = append(alpn, core.TransportToString[tr])
	}
	raw, _ := core.ParseTransportStringRaw(s)
	core.ExpandDo53Shorthand(raw)
	received := map[core.Transport]uint8{}
	for k, v := range raw {
		if tr, err := core.StringToTransport(k); err == nil {
			received[tr] = v
		}
	}
	return transports, alpn, weights, received
}

func TestParseSignalStringReadsAsBefore(t *testing.T) {
	for _, s := range []string{"doq:30,dot:70", "do53:50,dot:50", "udp:20,tcp:0,doq:20,dot:100", "dot:100", "do53:0",
		"doh:10,doq:10,dot:10", "DoT:40, udp:40", "foo:10,dot:5"} {
		spec, _, err := ParseSignalString("operator", s)
		if err != nil {
			t.Fatalf("%q: %v", s, err)
		}
		sig := BuildSignal(spec)
		transports, alpn, weights, received := oldOperatorSignal(t, s)
		if !slices.Equal(sig.Transports, transports) || !slices.Equal(sig.Alpn, alpn) || !reflect.DeepEqual(sig.Weights, weights) ||
			!reflect.DeepEqual(sig.Received.Weights, received) || sig.Received.Source != "operator" {
			t.Errorf("%q: got %v %v %v %v, want %v %v %v %v", s, sig.Transports, sig.Alpn, sig.Weights, sig.Received.Weights,
				transports, alpn, weights, received)
		}
	}
	if _, unknown, _ := ParseSignalString("operator", "foo:10,dot:5,bar:1"); !slices.Equal(unknown, []string{"bar", "foo"}) {
		t.Errorf("unknown %v, want [bar foo]", unknown)
	}
	if _, _, err := ParseSignalString("operator", "dot"); err == nil {
		t.Error("a malformed string parsed")
	}
}

// A stub's configuration gives its server one signal: the transport string by
// weight, else do53 alone with nothing configured, which a received signal
// may replace. "dot:100" is what the refusal of an old alpn: list names in its
// place: DoT at 100, first among the transports.
func TestAddStubSignal(t *testing.T) {
	c := NewRRsetCache(log.New(io.Discard, "", 0), false, false)
	if err := c.AddStub("stub.example.", []AuthServer{
		{Name: "weighted.stub.example.", Addrs: []string{"192.0.2.1"}, TransportSignal: "doq:30,dot:70"},
		{Name: "dot.stub.example.", Addrs: []string{"192.0.2.2"}, TransportSignal: "dot:100"},
		{Name: "bare.stub.example.", Addrs: []string{"192.0.2.3"}},
	}); err != nil {
		t.Fatalf("AddStub: %v", err)
	}
	sm, _ := c.ServerMap.Get("stub.example.")
	for _, tc := range []struct {
		name       string
		transports []core.Transport
		alpn       []string
		weights    map[core.Transport]uint8
		configured bool
	}{
		{"weighted.stub.example.", []core.Transport{core.TransportDo53, core.TransportDoT, core.TransportDoQ, core.TransportDoH},
			[]string{"do53", "dot", "doq", "doh"},
			map[core.Transport]uint8{core.TransportDo53: 100, core.TransportDo53TCP: 100, core.TransportDoT: 70, core.TransportDoQ: 30, core.TransportDoH: 0},
			true},
		{"dot.stub.example.", []core.Transport{core.TransportDoT, core.TransportDo53, core.TransportDoH, core.TransportDoQ},
			[]string{"dot", "do53", "doh", "doq"},
			map[core.Transport]uint8{core.TransportDo53: 100, core.TransportDo53TCP: 100, core.TransportDoT: 100, core.TransportDoQ: 0, core.TransportDoH: 0},
			true},
		{"bare.stub.example.", []core.Transport{core.TransportDo53}, []string{"do53"},
			map[core.Transport]uint8{core.TransportDo53: 100}, false},
	} {
		s := sm[ServerKey(tc.name)]
		if s == nil {
			t.Fatalf("%s: not in the stub's server map", tc.name)
		}
		sig := s.Signal()
		if !slices.Equal(sig.Transports, tc.transports) || !slices.Equal(sig.Alpn, tc.alpn) || !reflect.DeepEqual(sig.Weights, tc.weights) {
			t.Errorf("%s: %v %v %v, want %v %v %v", tc.name, sig.Transports, sig.Alpn, sig.Weights, tc.transports, tc.alpn, tc.weights)
		}
		if sig.Configured() != tc.configured {
			t.Errorf("%s: configured %v, want %v", tc.name, sig.Configured(), tc.configured)
		}
		received := BuildSignal(SignalSpec{Source: "oots", Weights: map[core.Transport]uint8{core.TransportDoQ: 90}})
		if installed := s.InstallSignal(func(held *ServerSignal) bool { return !held.Configured() }, received); installed == tc.configured {
			t.Errorf("%s: a received signal installed %v over configured %v", tc.name, installed, tc.configured)
		}
	}
}

// The guard runs under the install lock against the signal held then: of
// installs racing to replace "nothing received", exactly one wins, and no
// reader ever sees a snapshot whose received weights disagree with its
// selection weights.
func TestInstallSignalGuardRace(t *testing.T) {
	for round := 0; round < 50; round++ {
		as := NewAuthServer("ns.example.")
		var wg sync.WaitGroup
		var mu sync.Mutex
		wins := 0
		for i := 0; i < 8; i++ {
			wg.Add(2)
			go func(w uint8) {
				defer wg.Done()
				sig := BuildSignal(SignalSpec{Source: "oots", Weights: map[core.Transport]uint8{core.TransportDoT: w}})
				if as.InstallSignal(func(held *ServerSignal) bool { return held.Received == nil }, sig) {
					mu.Lock()
					wins++
					mu.Unlock()
				}
			}(uint8(10 + i))
			go func() {
				defer wg.Done()
				sig := as.Signal()
				if sig.Received != nil && sig.Weights[core.TransportDoT] != sig.Received.Weights[core.TransportDoT] {
					t.Errorf("snapshot pairs received %v with weights %v", sig.Received.Weights, sig.Weights)
				}
			}()
		}
		wg.Wait()
		if wins != 1 {
			t.Fatalf("round %d: %d installs replaced nothing received, want 1", round, wins)
		}
	}
}
