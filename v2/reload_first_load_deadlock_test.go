/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 *
 * Regression test for #1149: a zone reload could deadlock with the refresh
 * engine's first load of a secondary.
 *
 * The engine runs a zone's first load on its own goroutine, and for a
 * secondary that reaches DoTransfer, which took confMu's read lock. A reload
 * holds confMu's write lock while ParseZones sends one refresher per zone on
 * the channel only that goroutine drains. Once the channel was full the
 * reload waited for the engine, and the engine waited for the lock.
 */

package tdns

import (
	"context"
	"net"
	"testing"
	"time"
)

// TestReloadDoesNotDeadlockTheFirstLoadOfASecondary reloads a config with more
// zones than the refresh channel holds, all of them secondaries that load for
// the first time, and so go through the engine's inline first load, while the
// engine is running. The real ReloadZoneConfig is the reload.
//
// The first zone's refresher is taken by the engine, whose first load of it
// gets to DoTransfer and the config lock; the second fills the channel; the
// reload's send of the third has to wait for the engine, and does so with the
// config lock held. If the engine's first load needs that lock, neither side
// moves.
func TestReloadDoesNotDeadlockTheFirstLoadOfASecondary(t *testing.T) {
	authApp(t)
	kdb := Conf.Internal.KeyDB

	// The reload publishes a runtime-config snapshot and re-installs the
	// delegation-sync config; leave both as found.
	prevLive := liveConfig.Load()
	prevSync := delegationSyncConf.Load()
	t.Cleanup(func() {
		liveConfig.Store(prevLive)
		delegationSyncConf.Store(prevSync)
	})

	// A primary that is not there: the probe is refused at once, so each first
	// load ends in an error as soon as it has been through the lock, and the
	// engine goes on to the next refresher.
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	primary := pc.LocalAddr().String()
	pc.Close()

	// More zones than the channel holds (one) plus the one the engine is
	// working on.
	zones := []string{"one.reload1149.example.", "two.reload1149.example.", "three.reload1149.example."}
	conf := &Config{}
	conf.Internal.KeyDB = kdb
	conf.Internal.RefreshZoneCh = make(chan ZoneRefresher, 1)
	conf.Internal.BumpZoneCh = make(chan BumperData, 1)
	for _, z := range zones {
		conf.Zones = append(conf.Zones, ZoneConf{
			Name: z, Type: "secondary", Store: "map",
			Primaries: []PeerConf{{Addr: primary, Key: NOKEY}},
		})
	}
	// Registered by the reload, removed here. Before the engine starts, so
	// that it runs after the engine has stopped.
	t.Cleanup(func() {
		for _, z := range zones {
			if zd, ok := Zones.Get(z); ok {
				zd.stopPublisher()
			}
			Zones.Remove(z)
		}
	})
	runRefreshEngine(t, conf)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	reloaded := make(chan error, 1)
	go func() {
		_, err := conf.ReloadZoneConfig(ctx)
		reloaded <- err
	}()

	select {
	case err := <-reloaded:
		if err != nil {
			t.Fatalf("the reload failed: %v", err)
		}
	case <-time.After(deadlockBound):
		// Deadlocked. Cancelling the reload ends its send, so the lock it
		// holds is released, the engine gets through and the goroutines end,
		// rather than the rest of the suite hanging on them.
		cancel()
		select {
		case <-reloaded:
		case <-time.After(deadlockBound):
		}
		t.Fatal("deadlock: the reload never finished queueing its zones: it holds the config lock " +
			"while the refresh engine, which drains the channel it sends on, waits for that lock in a first load")
	}

	// The engine is not stuck on the lock the reload released, nor on
	// anything else: a refresher sent after the three is answered once it has
	// been through them all.
	//
	// The send is bounded too: if the engine is stuck, the channel still holds
	// a refresher and the send would block the suite instead of failing here.
	barrier := make(chan RefresherResponse, 1)
	stalled := time.After(deadlockBound)
	select {
	case conf.Internal.RefreshZoneCh <- ZoneRefresher{Name: "barrier.reload1149.example.", Response: barrier}:
	case <-stalled:
		t.Fatal("the refresh engine did not take the barrier refresher: its channel is still full after the reload")
	}
	select {
	case <-barrier:
	case <-stalled:
		t.Fatal("the refresh engine did not get through the zones the reload queued")
	}

	// Every zone went through the engine's first load, which is the path the
	// lock was on: each one's transfer failed against the missing primary.
	for _, z := range zones {
		zd, ok := Zones.Get(z)
		if !ok {
			t.Fatalf("zone %s is not held after the reload", z)
		}
		if !zd.HasError(RefreshError) {
			t.Errorf("zone %s: no refresh error: the engine never ran its first load", z)
		}
	}
}
