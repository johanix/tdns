/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package tdns

import (
	"context"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// #1007: the tracker's bookkeeping, apart from any sending.

// A negative notify-retries is ignored, so the next level's setting applies.
// The server-wide half is in v2/xfr.
func TestNegativeNotifyRetriesAreIgnored(t *testing.T) {
	minus := -1
	retries, _ := zoneNotifyRetrySettings("a.example.", &ZoneConf{NotifyRetries: &minus})
	if retries != nil {
		t.Errorf("a zone's -1 was kept as %d", *retries)
	}
}

// notified has a Notifier take req on, so that tr holds state for it.
func notified(t *testing.T, tr *NotifyTracker, req NotifyRequest) {
	t.Helper()
	conf := &Config{}
	conf.Internal.NotifyTracker = tr
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	q := make(chan NotifyRequest)
	done := make(chan struct{})
	go func() { _ = Notifier(ctx, conf, q); close(done) }()
	q <- req
	close(q) // it returns once it has handled what it took
	<-done
}

// A request whose caller waits gets an answer even with no target, rather than
// waiting out its own deadline.
func TestNotifyWithAWaitingCallerAndNoTargetIsAnswered(t *testing.T) {
	_, q := runNotifier(t, 5, "30ms")
	zd := loadIxfrTestZone(t, basicZone)
	resp := make(chan NotifyResponse, 1)
	q <- NotifyRequest{ZoneName: zd.ZoneName, ZoneData: zd, RRtype: dns.TypeDNSKEY, Response: resp}
	select {
	case r := <-resp:
		if !r.Error {
			t.Errorf("a NOTIFY to no target reported success: %+v", r)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no answer for a request with no target")
	}
}

// A publish with no downstreams left tells the tracker, if it holds state for
// the zone; a zone that never had downstreams costs nothing.
func TestPublishWithNoDownstreamsTellsTheTracker(t *testing.T) {
	prev := Conf.Internal.NotifyTracker
	tr := NewNotifyTracker()
	Conf.Internal.NotifyTracker = tr
	t.Cleanup(func() { Conf.Internal.NotifyTracker = prev })

	zd := loadIxfrTestZone(t, basicZone)
	stageAndPublish(t, zd, stageAddA(t, zd, "one.example.test.", "192.0.2.11"))
	if got := tr.TakePending(); len(got) != 0 {
		t.Fatalf("a zone the tracker does not know marked %d requests", len(got))
	}
	zd.parent = "test." // a CDS NOTIFY needs one
	notified(t, tr, NotifyRequest{ZoneName: zd.ZoneName, ZoneData: zd, RRtype: dns.TypeCDS, Targets: []string{"192.0.2.53:53"}})
	if len(tr.Status(zd.ZoneName)) != 1 {
		t.Fatal("precondition: the tracker holds no CDS state")
	}
	stageAndPublish(t, zd, stageAddA(t, zd, "parent.example.test.", "192.0.2.13"))
	if got := tr.TakePending(); len(got) != 0 {
		t.Fatalf("state from a CDS NOTIFY to the parent marked %d requests", len(got))
	}
	notified(t, tr, NotifyRequest{ZoneName: zd.ZoneName, ZoneData: zd, RRtype: dns.TypeSOA, Targets: []string{aDownstream}, Downstream: true})
	stageAndPublish(t, zd, stageAddA(t, zd, "two.example.test.", "192.0.2.12"))
	got := tr.TakePending()
	if len(got) != 1 || len(got[0].Targets) != 0 {
		t.Errorf("want one empty request, got %+v", got)
	}
}

// A request marked but not yet taken counts too: a publish that removes the
// last downstream replaces it with the empty one, so the removed target is
// not sent to.
func TestPublishWithNoDownstreamsReplacesAPendingRequest(t *testing.T) {
	prev := Conf.Internal.NotifyTracker
	tr := NewNotifyTracker()
	Conf.Internal.NotifyTracker = tr
	t.Cleanup(func() { Conf.Internal.NotifyTracker = prev })

	zd := loadIxfrTestZone(t, basicZone)
	tr.Mark(soaRequest(zd, aDownstream))
	stageAndPublish(t, zd, stageAddA(t, zd, "one.example.test.", "192.0.2.11"))
	got := tr.TakePending()
	if len(got) != 1 || len(got[0].Targets) != 0 {
		t.Errorf("want the pending request replaced by an empty one, got %+v", got)
	}
}
