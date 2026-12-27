/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */
package tdns

import (
	"fmt"
	"runtime"
	"testing"

	"github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

// The cost of a query must not grow with the number of zones. A debug line
// listed them all for every query whose name is not a zone's, at every log
// level. 5000 names take 80 kB as strings alone; the query itself takes a few.
func TestQueryCostDoesNotGrowWithZones(t *testing.T) {
	prev := Zones
	t.Cleanup(func() { Zones = prev })
	Zones = core.NewNameMap[*ZoneData]()
	for i := range 5000 {
		name := fmt.Sprintf("zone%d.example.", i)
		zd := &ZoneData{}
		zd.ZoneName = name
		Zones.Set(name, zd)
	}

	const queries = 100
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	for range queries {
		ask(t, "www.elsewhere.test.", dns.TypeA)
	}
	runtime.ReadMemStats(&after)
	if per := (after.TotalAlloc - before.TotalAlloc) / queries; per > 32*1024 {
		t.Errorf("a query allocates %d bytes with %d zones, want at most 32 kB", per, Zones.Count())
	}
}
