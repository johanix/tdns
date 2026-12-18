package keylifecycle

import (
	"context"
	"errors"
	"testing"
	"time"

	tdns "github.com/johanix/tdns/v2"
	"github.com/miekg/dns"
)

// The engine's push is a SYNC-DS to the syncher, carrying the snapshot and
// the policy, with the engine's deadline; the syncher's answer is the
// engine's result.
func TestRequestDSSyncForRolloverGoesThroughTheSyncher(t *testing.T) {
	kdb := newTestKeyDB(t)
	zd := dsSyncTestZone(t)
	zd.KeyDB = kdb
	keyid := seedKeyWithIndex(t, kdb, zd.ZoneName, tdns.DnskeyStateActive, pubA, 2)
	pol := dsSyncPolicy(tdns.DsyncSchemePreferenceAuto)
	q := make(chan tdns.DelegationSyncRequest, 1)
	deps := RolloverEngineDeps{KDB: kdb, Zone: zd, Policy: pol, DelegationSyncQ: q}

	var seen tdns.DelegationSyncRequest
	go func() {
		seen = <-q
		seen.DSResponse <- tdns.DSSyncResponse{Result: tdns.KSKDSPushResult{Rcode: dns.RcodeSuccess, Scheme: "UPDATE"}}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	res, err := requestDSSyncForRollover(ctx, deps)
	if err != nil {
		t.Fatalf("requestDSSyncForRollover: %v", err)
	}
	if res.Rcode != dns.RcodeSuccess || res.Scheme != "UPDATE" {
		t.Errorf("result %+v, want the syncher's answer", res)
	}
	if seen.Command != "SYNC-DS" || seen.ZoneData != zd || seen.DSSync == nil {
		t.Fatalf("the syncher was asked %+v, want a SYNC-DS for the zone", seen)
	}
	if seen.DSSync.Policy != pol || seen.DSSync.Deadline.IsZero() {
		t.Errorf("the request carries policy %p deadline %v, want the engine's policy and deadline", seen.DSSync.Policy, seen.DSSync.Deadline)
	}
	snap := seen.DSSync.Target
	if snap == nil || len(snap.Keys) != 1 || snap.Keys[0].KeyID != keyid || !snap.IndexRangeKnown || snap.IndexLow != 2 {
		t.Errorf("the request's target is %+v, want the one target key with index 2", snap)
	}

	t.Run("no syncher", func(t *testing.T) {
		res, err := requestDSSyncForRollover(ctx, RolloverEngineDeps{KDB: kdb, Zone: zd, Policy: pol})
		if err == nil || res.Category != tdns.SoftfailChildConfigLocalError {
			t.Errorf("without a syncher: res %+v err %v, want a local error", res, err)
		}
	})

	t.Run("no answer in time", func(t *testing.T) {
		q := make(chan tdns.DelegationSyncRequest, 1)
		short, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		defer cancel()
		res, err := requestDSSyncForRollover(short, RolloverEngineDeps{KDB: kdb, Zone: zd, Policy: pol, DelegationSyncQ: q})
		if !errors.Is(err, context.DeadlineExceeded) || res.Category != tdns.SoftfailTransport {
			t.Errorf("unanswered: res %+v err %v, want a transport failure at the deadline", res, err)
		}
	})
}
