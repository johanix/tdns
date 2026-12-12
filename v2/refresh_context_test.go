package tdns

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"testing"
	"time"

	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

// Cancellation of the refresh/transfer chain.
//
// NOTE on what is and is not worth asserting here. The genuinely NEW behaviour
// is the envelope drain loop -- dns.Transfer.In has no context-aware variant, so
// without an explicit select the daemon would keep parsing and sorting a large
// zone long after the engine asked it to stop. That is what these tests target.
//
// This note used to give a second reason, that the SOA-probe path needed no
// test because "dns.Client.ExchangeContext honours ctx by itself" and a test
// could not tell tdns's own checks apart from the library's. That premise is
// false. ExchangeContext hands the context to the dial and then uses only
// ctx.Deadline() to tighten socket deadlines; it never watches ctx.Done(). On a
// cancellable-but-deadlineless context -- which is what a shutdown context is --
// it does not return early at all.
//
// So the probe path returns promptly BECAUSE of tdns's own ctx checks between
// probes, not in spite of needing none, and a test could tell the difference:
// remove them and a cancelled probe waits out the client's 2s default. Left as
// a correction rather than a new test, since what these tests target is
// unchanged -- but the reasoning above should not be reused to skip one.

func drainTestZone() *ZoneData {
	return &ZoneData{
		ZoneName:  "example.",
		ZoneType:  Secondary,
		ZoneStore: MapZone,
		Options:   map[ZoneOption]bool{},
		Data:      core.NewNameMap[OwnerData](),
		Logger:    log.New(io.Discard, "", 0),
	}
}

// TestDrainStopsOnCancellation is the core of this change: a stream that never
// closes (an upstream that accepted the connection and then went quiet, or
// simply a very large zone) must not pin the drain loop once ctx is cancelled.
//
// The channel is never written to, so the ONLY way this test can finish is the
// ctx branch of the select. (abort closes it, standing in for the library
// reader exiting once its connection is closed --
// TestDrainReleasesReaderOnCancellation models that reader properly.)
func TestDrainStopsOnCancellation(t *testing.T) {
	zd := drainTestZone()
	answerChan := make(chan *dns.Envelope) // never written, never closed

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	done := make(chan error, 1)
	go func() {
		_, err := zd.drainTransferEnvelopes(ctx, answerChan, "192.0.2.1:53", false, func() { close(answerChan) }, 0)
		done <- err
	}()

	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("drain returned %v, want a wrapped context.Canceled", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("drain did not stop on a cancelled context: it would keep consuming the stream")
	}
}

// TestDrainStopsWhenCancelledMidStream covers the realistic shape: the transfer
// is under way and delivering envelopes when the engine is asked to shut down.
func TestDrainStopsWhenCancelledMidStream(t *testing.T) {
	zd := drainTestZone()
	answerChan := make(chan *dns.Envelope)
	ctx, cancel := context.WithCancel(context.Background())

	aborted := make(chan struct{})
	go func() {
		rr, _ := dns.NewRR("example. 3600 IN TXT \"one\"")
		answerChan <- &dns.Envelope{RR: []dns.RR{rr}}
		cancel() // engine shuts down mid-stream
		// Mimic the library reader: it exits only once the connection is
		// closed, and closing the channel is its last act.
		<-aborted
		close(answerChan)
	}()

	done := make(chan error, 1)
	go func() {
		_, err := zd.drainTransferEnvelopes(ctx, answerChan, "192.0.2.1:53", false, func() { close(aborted) }, 0)
		done <- err
	}()

	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("drain returned %v, want a wrapped context.Canceled", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("drain did not stop after mid-stream cancellation")
	}
}

// TestDrainCompletesNormally guards the other direction: the ctx branch must not
// short-circuit an ordinary, uncancelled transfer.
func TestDrainCompletesNormally(t *testing.T) {
	zd := drainTestZone()
	answerChan := make(chan *dns.Envelope, 2)

	soa, _ := dns.NewRR("example. 3600 IN SOA ns.example. hm.example. 42 3600 600 86400 3600")
	txt, _ := dns.NewRR("example. 3600 IN TXT \"one\"")
	answerChan <- &dns.Envelope{RR: []dns.RR{soa, txt}}
	close(answerChan)

	count, err := zd.drainTransferEnvelopes(context.Background(), answerChan, "192.0.2.1:53", false, nil, 0)
	if err != nil {
		t.Fatalf("normal drain returned an error: %v", err)
	}
	if count != 2 {
		t.Errorf("counted %d RRs, want 2", count)
	}
}

// TestDrainPropagatesEnvelopeError keeps the pre-existing failure path intact:
// an error carried on an envelope must still surface, clarified.
func TestDrainPropagatesEnvelopeError(t *testing.T) {
	zd := drainTestZone()
	answerChan := make(chan *dns.Envelope, 1)
	answerChan <- &dns.Envelope{Error: errors.New("bad TSIG")}
	close(answerChan)

	_, err := zd.drainTransferEnvelopes(context.Background(), answerChan, "192.0.2.1:53", false, nil, 0)
	if err == nil {
		t.Fatal("an envelope error must surface")
	}
}

// TestDrainReleasesReaderOnCancellation is the regression test for the leak the
// first version of this change introduced.
//
// dns.Transfer's reader goroutine sends on an UNBUFFERED channel, so simply
// abandoning the drain parks it forever on its next send: its deferred
// t.Close()/close(c) never run and the goroutine AND socket are retained for
// the life of the process, once per cancelled transfer. Stopping promptly but
// leaking is worse than not cancelling at all.
//
// The fake reader below reproduces that shape exactly -- it blocks on an
// unbuffered send and only exits once its "connection" is closed -- and the
// test asserts it actually finishes.
func TestDrainReleasesReaderOnCancellation(t *testing.T) {
	zd := drainTestZone()
	answerChan := make(chan *dns.Envelope) // unbuffered, like the library's
	connClosed := make(chan struct{})
	readerDone := make(chan struct{})

	go func() { // stand-in for dns.Transfer.inAxfr
		defer close(readerDone)
		defer close(answerChan) // the deferred close(c) that must be reachable
		rr, _ := dns.NewRR("example. 3600 IN TXT \"one\"")
		for {
			select {
			case answerChan <- &dns.Envelope{RR: []dns.RR{rr}}:
				// keeps streaming while anyone receives
			case <-connClosed:
				return // ReadMsg fails once the socket is closed
			}
		}
	}()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, err := zd.drainTransferEnvelopes(ctx, answerChan, "192.0.2.1:53", false,
		func() { close(connClosed) }, 0)
	if !errors.Is(err, context.Canceled) {
		t.Errorf("drain returned %v, want a wrapped context.Canceled", err)
	}

	select {
	case <-readerDone:
		// reader exited: its deferred cleanup ran, no goroutine or socket leak
	case <-time.After(2 * time.Second):
		t.Fatal("reader goroutine still parked after cancellation: goroutine and socket leaked")
	}
}

// TestDrainRemainderGivesUp bounds the failure mode: if the reader does not
// exit even after its connection is closed, the drain must not hang forever
// waiting for it.
func TestDrainRemainderGivesUp(t *testing.T) {
	stuck := make(chan *dns.Envelope) // never written, never closed

	start := time.Now()
	if drained := drainRemainder(stuck, 50*time.Millisecond); drained {
		t.Error("drainRemainder claimed the channel closed when it never did")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Errorf("drainRemainder blocked for %v; the grace period is not bounding it", elapsed)
	}
}

// TestCancelledRefreshDoesNotStrandZoneStatus: a cancelled refresh has changed
// nothing, so it must leave the zone reporting the status it had before.
//
// Getting this wrong is quiet but lasting: the zone keeps serving correctly
// while `zone list` shows it stuck in `loading` for the life of the process,
// which is exactly the sort of thing an operator chases for an afternoon.
func TestCancelledRefreshDoesNotStrandZoneStatus(t *testing.T) {
	zd := &ZoneData{
		ZoneName:  "example.",
		ZoneType:  Secondary,
		Options:   map[ZoneOption]bool{},
		Upstreams: []PeerConf{{Addr: "192.0.2.1:53", Key: NOKEY}},
		Data:      core.NewNameMap[OwnerData](),
		Logger:    log.New(io.Discard, "", 0),
	}
	zd.SetStatus(ZoneStatusReady)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	if _, err := zd.FetchFromUpstream(ctx, false, false, false, nil, &Config{}); err == nil {
		t.Fatal("a cancelled FetchFromUpstream should report the cancellation")
	}
	if got := zd.GetStatus(); got != ZoneStatusReady {
		t.Errorf("zone left in status %v after a cancelled refresh, want %v (unchanged)",
			ZoneStatusToString[got], ZoneStatusToString[ZoneStatusReady])
	}
}

// TestNoteRefreshFailureIgnoresCancellation: a cancelled refresh is a shutdown,
// not a sick zone. Flagging it RefreshError leaves a healthy zone marked failed
// -- invisible at process death, wrong the moment ctx bounds a single refresh.
func TestNoteRefreshFailureIgnoresCancellation(t *testing.T) {
	realErr := errors.New("upstream refused the transfer")

	zd := &ZoneData{ZoneName: "example.", Options: map[ZoneOption]bool{}}
	if failed := noteRefreshFailure(zd, "example.", realErr, "zone refresh failed"); !failed {
		t.Error("a real refresh failure should be reported as a failure")
	}
	if !zd.HasError(RefreshError) {
		t.Error("a real refresh failure should set RefreshError")
	}

	zd2 := &ZoneData{ZoneName: "example.", Options: map[ZoneOption]bool{}}
	if failed := noteRefreshFailure(zd2, "example.", context.Canceled, "zone refresh failed"); failed {
		t.Error("cancellation should not be reported as a refresh failure")
	}
	if zd2.HasError(RefreshError) {
		t.Error("a cancelled refresh must not flag the zone RefreshError")
	}

	// Wrapped cancellation counts too -- that is how it arrives from the chain.
	zd3 := &ZoneData{ZoneName: "example.", Options: map[ZoneOption]bool{}}
	wrapped := fmt.Errorf("AXFR of example.: %w", context.Canceled)
	if noteRefreshFailure(zd3, "example.", wrapped, "zone refresh failed") {
		t.Error("wrapped cancellation should not be reported as a refresh failure")
	}
	if zd3.HasError(RefreshError) {
		t.Error("wrapped cancellation must not flag the zone RefreshError")
	}
}
