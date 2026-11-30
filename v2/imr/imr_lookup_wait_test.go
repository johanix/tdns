/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package imr

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/johanix/tdns/v2/cache"
	core "github.com/johanix/tdns/v2/core"
)

// A lookup that ends after the wait has looked at it, but before the wait
// blocks, still wakes the wait: the ends are read before the look. Without
// that the wait slept until its deadline with a usable server in hand.
func TestAwaitLookupsSeesAnEndBetweenTheLookAndTheWait(t *testing.T) {
	imr := newTestImr(t)
	imr.TransportSignalDiscovery = cache.NewDiscoveryTracker(time.Minute, 3)
	const owner = "_dns.ns1.wait.example."
	if !imr.TransportSignalDiscovery.Begin(owner) {
		t.Fatal("setup: could not mark the lookup as running")
	}
	usable := false
	looks, asks := 0, 0
	busy := func() bool {
		looks++
		running := imr.TransportSignalDiscovery.InProgress(owner)
		if looks == 2 && running {
			// The lookup ends right after the look that follows ready.
			usable = true
			imr.TransportSignalDiscovery.Succeed(owner)
		}
		return running
	}
	ready := func() bool {
		asks++
		return usable
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	start := time.Now()
	if !imr.awaitLookups(ctx, busy, ready) {
		t.Fatal("the wait ended without the server the lookup made usable")
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Errorf("waited %s for a lookup that had already ended", elapsed)
	}
	if asks != 2 {
		t.Errorf("ready asked %d times, want 2: once before the end, once after", asks)
	}
}

// An alias hop's lookup tells its waiters it has ended only once the owners
// that waited for it have been followed again: a waiter woken by it finds the
// servers in the zone server maps already holding the signal the alias leads
// to. The hop's channel used to close before the owners were followed, and
// every waiter applied the signal itself.
func TestAliasHopEndIsToldOnceItsOwnersAreInstalled(t *testing.T) {
	imr, alias, server := aliasHopImr(t)
	hookAliasHop(t, foundProvider(t))
	ends := imr.signalAliasHops.ends.Next()

	imr.applyTransportRRsetFromAnswer(pathOwner, svcbRRset(pathOwner, alias),
		cache.ValidationStateSecure)
	select {
	case <-ends:
	case <-time.After(5 * time.Second):
		t.Fatal("the hop's lookup did not end")
	}
	if ep := server.GetTransportEndpoint(core.TransportDoT); ep.Target != providerDoT {
		t.Errorf("woken with DoT endpoint %+v: the owner was not followed to the hop before the end was told", ep)
	}
	waitAliasHopsEnded(t, imr)
}

// holdHopRefollow makes the alias hop's lookup look as one does whose
// owners take a while to follow again (refollowAliasOwner installs on every
// server of the name in every zone map). The hop's lookup is let go once
// release is called, and it stops in its refollow, after done() has run and
// before it tells its end, until the test is over; the test then waits for
// it to end. refollowing is closed once it gets there.
func holdHopRefollow(t *testing.T, imr *Imr) (release func(), refollowing <-chan struct{}) {
	t.Helper()
	found := foundProvider(t)
	released := make(chan struct{})
	release = sync.OnceFunc(func() { close(released) })
	reached := make(chan struct{})
	markReached := sync.OnceFunc(func() { close(reached) })
	unblock := make(chan struct{})
	unblockRefollow := sync.OnceFunc(func() { close(unblock) })
	signalAliasHopLookupHook = func(_ context.Context, imr *Imr, target string) (*Response, error) {
		<-released
		return found(imr, target)
	}
	testHookAliasRefollowRead = func(string) {
		markReached()
		<-unblock
	}
	t.Cleanup(func() {
		release()
		unblockRefollow()
		waitAliasHopsEnded(t, imr)
		signalAliasHopLookupHook = nil
		testHookSignalWaitWatching = nil
		testHookAliasRefollowRead = nil
	})
	return release, reached
}

// awaitRefollow waits until the hop's lookup has reached its refollow.
func awaitRefollow(t *testing.T, refollowing <-chan struct{}) {
	select {
	case <-refollowing:
	case <-time.After(2 * time.Second):
		t.Error("the hop's lookup never reached its refollow")
	}
}

// An alias hop's lookup that ends while ready runs, and is still following
// its owners again when the wait next looks, has made the held server usable
// through that look: the wait asks ready again before it gives up. The held
// server is in no zone map (#1130 F41), so only the wait gives it the signal
// the alias leads to. The wait once returned false here, with the server
// usable, since the hop tells its end only after the refollow.
func TestAwaitLookupsAsksAgainOnceAHopEndsDuringReady(t *testing.T) {
	imr, _, _ := aliasHopImr(t)
	held := cache.NewAuthServer(pathNS)
	serverMap := map[string]*cache.AuthServer{cache.ServerKey(pathNS): held}
	release, refollowing := holdHopRefollow(t, imr)
	var watched atomic.Bool
	testHookSignalWaitWatching = func(_, hop string) {
		if hop != "" {
			watched.Store(true)
			release()
		}
	}

	asks := 0
	ready := func() bool {
		asks++
		if watched.Load() {
			// The hop's lookup ends while this selection runs.
			awaitRefollow(t, refollowing)
		}
		return held.GetTransportWeights()[core.TransportDoQ] > 0
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	ok := imr.awaitTransportSignalsUntil(ctx, serverMap, transportQueryReasonStrictPrivacy, ready)
	if !watched.Load() {
		t.Fatal("the wait never watched the hop's lookup")
	}
	if !ok {
		t.Errorf("the wait returned false (ready asked %d times) with the held server usable: weights %v",
			asks, held.GetTransportWeights())
	}
}

// The same, while the signal lookup of another server is still running: the
// look after ready gives the held server the signal the hop's lookup found,
// and finds the other lookup running. The wait asks ready again before it
// blocks. It used to block with the held server usable, until the other
// lookup ended, the hop's lookup told its end, or the budget ran out.
func TestAwaitLookupsAsksAgainBeforeItBlocksOnceAHopEndsDuringReady(t *testing.T) {
	imr, _, _ := aliasHopImr(t)
	held := cache.NewAuthServer(pathNS)
	const otherNS = "ns.other.p.test."
	other := cache.NewAuthServer(otherNS)
	otherOwner := transportOwnerForNS(otherNS)
	if !imr.TransportSignalDiscovery.Begin(otherOwner) {
		t.Fatal("setup: could not mark the other server's lookup as running")
	}
	serverMap := map[string]*cache.AuthServer{cache.ServerKey(pathNS): held, cache.ServerKey(otherNS): other}
	release, refollowing := holdHopRefollow(t, imr)
	var watched atomic.Bool
	testHookSignalWaitWatching = func(_, hop string) {
		if hop != "" {
			watched.Store(true)
			release()
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	var blocked atomic.Bool
	saved := testHookLookupWaitBegins
	testHookLookupWaitBegins = func() {
		blocked.Store(true)
		cancel()
	}
	t.Cleanup(func() { testHookLookupWaitBegins = saved })

	ready := func() bool {
		if watched.Load() {
			// The hop's lookup ends while this selection runs.
			awaitRefollow(t, refollowing)
		}
		return held.GetTransportWeights()[core.TransportDoQ] > 0
	}
	ok := imr.awaitTransportSignalsUntil(ctx, serverMap, transportQueryReasonStrictPrivacy, ready)
	if !watched.Load() {
		t.Fatal("the wait never watched the hop's lookup")
	}
	if !imr.TransportSignalDiscovery.InProgress(otherOwner) {
		t.Fatal("the other server's lookup is no longer running")
	}
	if !ok {
		t.Errorf("the wait returned false with the held server usable: weights %v", held.GetTransportWeights())
	}
	if blocked.Load() {
		t.Error("the wait blocked with the held server usable, for the other server's lookup")
	}
}

// The same, through the strict-privacy wait (awaitTransportSignals, ready =
// hasStrictCandidate): the hop's lookup ends just as the wait starts watching
// it. askServers fails a strict query with "no servers have encrypted
// transports available" when this wait returns false.
func TestStrictWaitSeesAHopThatEndsAsItIsWatched(t *testing.T) {
	imr, _, _ := aliasHopImr(t)
	imr.Tuning.Discovery.StrictWait = 3 * time.Second
	held := cache.NewAuthServer(pathNS)
	held.AddAddr("192.0.2.53")
	serverMap := map[string]*cache.AuthServer{cache.ServerKey(pathNS): held}
	release, refollowing := holdHopRefollow(t, imr)
	watched := false
	testHookSignalWaitWatching = func(_, hop string) {
		if hop == "" || watched {
			return
		}
		watched = true
		release()
		awaitRefollow(t, refollowing)
	}

	qname := "www." + stateZone
	start := time.Now()
	ok := imr.awaitTransportSignals(context.Background(), qname, serverMap)
	if !watched {
		t.Fatal("the wait never watched the hop's lookup")
	}
	if !ok {
		t.Errorf("the strict wait returned false after %s; strict candidate now: %v (DoQ weight %d)",
			time.Since(start), hasStrictCandidate(serverMap, qname), held.GetTransportWeights()[core.TransportDoQ])
	}
}
