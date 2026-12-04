/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 *
 * How long a validation failure is cached: imrengine.tuning.bogus-ttl.
 */
package tdns

import (
	"context"
	"testing"

	"github.com/johanix/tdns/v2/cache"
)

// The join: the bogus-ttl set in the config is the one the cache runs on.
func TestBogusTTLReachesTheCache(t *testing.T) {
	addr, port, _, stop := startTestUpstream(t)
	defer stop()

	savedImr := Globals.ImrEngine
	savedLimits := cache.GetTTLLimits()
	savedBogusTTL := cache.BogusTTL()
	t.Cleanup(func() {
		Globals.ImrEngine = savedImr
		cache.SetTTLLimits(savedLimits)
		cache.SetZoneStateRecheck(0)
		cache.SetBogusTTL(savedBogusTTL)
	})

	conf := &Config{}
	conf.Imr.Forward = []ImrForwardConf{fwdConf(".", addr, port)}
	conf.Imr.Tuning.BogusTTL = 15
	if err := conf.InitImrEngine(context.Background()); err != nil {
		t.Fatalf("InitImrEngine: %v", err)
	}
	if got := cache.BogusTTL(); got != 15 {
		t.Errorf("the cache holds a failure for %d s, want the configured 15", got)
	}
}
