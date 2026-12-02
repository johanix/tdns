/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package discovery

import (
	"maps"
	"testing"

	core "github.com/johanix/tdns/v2/core"
)

// TransportPool is the one copy of the share rule: tdns-imr draws by it and
// discovery shares by it. Pins the rule as the design note's table has it,
// and what encryptedOnly does to it.
func TestTransportPool(t *testing.T) {
	const (
		do53 = core.TransportDo53
		dot  = core.TransportDoT
		doq  = core.TransportDoQ
		doh  = core.TransportDoH
		tcp  = core.TransportDo53TCP
	)
	for _, c := range []struct {
		name    string
		weights map[core.Transport]uint8
		encOnly bool
		want    map[core.Transport]uint8 // nil: empty pool
	}{
		{"doq:50", map[core.Transport]uint8{doq: 50}, false,
			map[core.Transport]uint8{do53: 50, doq: 50}},
		{"udp default", map[core.Transport]uint8{do53: 100, dot: 30, doq: 30}, false,
			map[core.Transport]uint8{do53: 40, dot: 30, doq: 30}},
		{"over 100", map[core.Transport]uint8{dot: 80, doq: 60}, false,
			map[core.Transport]uint8{dot: 57, doq: 43}},
		{"udp cap", map[core.Transport]uint8{do53: 20, dot: 60}, false,
			map[core.Transport]uint8{do53: 20, dot: 80}},
		{"udp:0", map[core.Transport]uint8{do53: 0, dot: 30}, false,
			map[core.Transport]uint8{dot: 100}},
		{"weight 1", map[core.Transport]uint8{dot: 1}, false,
			map[core.Transport]uint8{do53: 100}},
		{"tcp not drawn", map[core.Transport]uint8{tcp: 100, doh: 30}, false,
			map[core.Transport]uint8{do53: 70, doh: 30}},
		{"encrypted only", map[core.Transport]uint8{do53: 100, dot: 30, doq: 10}, true,
			map[core.Transport]uint8{dot: 75, doq: 25}},
		{"encrypted only, none", map[core.Transport]uint8{do53: 100, dot: 1}, true, nil},
	} {
		got := Shares(TransportPool(nil, c.weights, c.encOnly))
		if !maps.Equal(got, c.want) {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}

// A transport listed but without a weight is in the pool only with a
// weight above 1, and a transport listed and weighted counts once.
func TestTransportPoolListedOnce(t *testing.T) {
	pool := TransportPool([]core.Transport{core.TransportDoT, core.TransportDoT,
		core.TransportDoQ}, map[core.Transport]uint8{core.TransportDoT: 40}, false)
	if len(pool) != 2 || pool[0].Transport != core.TransportDo53 ||
		pool[1].Transport != core.TransportDoT || pool[1].Weight != 40*PoolScale ||
		pool[0].Weight != 60*PoolScale {
		t.Errorf("pool %+v", pool)
	}
}
