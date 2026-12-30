/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package imr

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/johanix/tdns/v2/cache"
	"github.com/johanix/tdns/v2/core"
)

// testing.anchor-prefetch: false stops Start from fetching an anchored zone's
// keys. The default still fetches them and matches the DS anchor.

func TestStartWithoutAnchorPrefetchFetchesNoKeys(t *testing.T) {
	restoreProcessWideTuning(t)
	addr, port, _, stop := startTestUpstream(t)
	defer stop()
	root := newTestRoot(t, time.Now())
	off := false
	imr, err := New(context.Background(), Config{Forward: rootForward(addr, port), TrustAnchorDS: root.ds.String(),
		Testing: TestingConf{RootRefresh: &off, AnchorPrefetch: &off}}, Options{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	var fetches atomic.Int32
	imr.anchorKeysFetch = func(context.Context, string) (*core.RRset, map[string]*cache.AuthServer, string, error) {
		fetches.Add(1)
		return root.rrset, nil, "", nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	imr.Start(ctx)
	time.Sleep(200 * time.Millisecond)
	if n := fetches.Load(); n != 0 {
		t.Errorf("fetched the anchor keys %d times, want none", n)
	}
	if anchorKeyLoaded(imr, root.ksk) {
		t.Error("the DS anchor was matched at start-up")
	}
}

func TestStartPrefetchesAnchorKeys(t *testing.T) {
	restoreProcessWideTuning(t)
	addr, port, _, stop := startTestUpstream(t)
	defer stop()
	root := newTestRoot(t, time.Now())
	off := false
	imr, err := New(context.Background(), Config{Forward: rootForward(addr, port), TrustAnchorDS: root.ds.String(),
		Testing: TestingConf{RootRefresh: &off}}, Options{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	var fetches atomic.Int32
	imr.anchorKeysFetch = func(context.Context, string) (*core.RRset, map[string]*cache.AuthServer, string, error) {
		fetches.Add(1)
		return root.rrset, nil, "", nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	imr.Start(ctx)
	waitForAnchorKey(t, imr, root.ksk, &fetches)
}
