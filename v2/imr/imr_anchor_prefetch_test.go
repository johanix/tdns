/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package imr

import (
	"context"
	"log/slog"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/johanix/tdns/v2/cache"
	"github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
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
	var logged lockedBuffer
	imr.logger = slog.New(slog.NewTextHandler(&logged, &slog.HandlerOptions{Level: slog.LevelWarn}))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	imr.Start(ctx)
	deadline := time.Now().Add(5 * time.Second)
	for !strings.Contains(logged.String(), "anchor-prefetch is false") {
		if time.Now().After(deadline) {
			t.Fatal("Start did not take the skip-prefetch branch")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if n := fetches.Load(); n != 0 {
		t.Errorf("fetched the anchor keys %d times, want none", n)
	}
	if anchorKeyLoaded(imr, root.ksk) {
		t.Error("the DS anchor was matched at start-up")
	}
}

func TestStartWithoutAnchorPrefetchSelectsRootAnchorOnQuery(t *testing.T) {
	restoreProcessWideTuning(t)
	root := newTestRoot(t, time.Now())
	useTestRootAnchor(t, root)
	off := false
	imr, err := New(context.Background(), Config{Forward: rootForward("127.0.0.1", 1),
		Testing: TestingConf{RootRefresh: &off, AnchorPrefetch: &off}}, Options{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	imr.anchorKeysFetch = func(context.Context, string) (*core.RRset, map[string]*cache.AuthServer, string, error) {
		return root.rrset, nil, "", nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	imr.Start(ctx)
	if imr.Cache.HasTrustAnchors() {
		t.Fatal("a root anchor was installed at start-up")
	}
	_, _ = imr.Query(ctx, ".", dns.TypeNS, dns.ClassINET)
	deadline := time.Now().Add(5 * time.Second)
	for !imr.Cache.HasTrustAnchors() {
		if time.Now().After(deadline) {
			t.Fatal("on-demand validation did not obtain the root anchor")
		}
		time.Sleep(5 * time.Millisecond)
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
