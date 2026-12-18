package tdns

import (
	"testing"

	"github.com/miekg/dns"
)

func gateTestKeyDB(t *testing.T) *KeyDB {
	t.Helper()
	kdb, err := NewKeyDBInMemory(t.Name())
	if err != nil {
		t.Fatalf("NewKeyDBInMemory: %v", err)
	}
	t.Cleanup(func() { kdb.Close() })
	return kdb
}

// The update path defers to the rollover engine for the same reason the
// analysis path does.
//
// The keystore intent excludes `created` keys, which is right outside a
// rollover and exactly wrong during one: the engine has already sent the DS for
// a key that is still `created`, so an authoritative set computed here omits it
// and replace mode deletes it. AnalyseZoneDelegation was gated; this path was
// the other way in, reached by an ordinary UPDATE that happens to touch a
// DNSKEY while a DS-work phase is in flight.
func TestComputeNewDSDefersWhileTheEngineOwnsTheDS(t *testing.T) {
	const zone = "child.example."

	newDss := func() *DelegationSyncStatus {
		return &DelegationSyncStatus{
			ZoneName:      zone,
			DNSKEYRemoves: []dns.RR{&dns.DNSKEY{Hdr: dns.RR_Header{Name: zone, Rrtype: dns.TypeDNSKEY}}},
		}
	}

	t.Run("during a DS-work phase: no DS opinion", func(t *testing.T) {
		lifecycleUnderTest(t).ownDS(zone)
		kdb := gateTestKeyDB(t)
		// An active key MUST be seeded, or this test proves nothing: with no
		// keystore rows DSIntentForZone reports an unknown intent anyway, and
		// NewDSKnown stays false whether the deferral is there or not. The
		// first version of this test omitted it and passed with the deferral
		// removed.
		seedKey(t, kdb, zone, DnskeyStateActive, 257, pubA)
		zd := &ZoneData{ZoneName: zone, KeyDB: kdb}

		dss := newDss()
		computeNewDS(dss, zd)

		if dss.NewDSKnown {
			t.Fatal("the update path claimed an authoritative DS set while the engine" +
				" owned the DS; replace mode would delete the pre-published record")
		}
		if len(dss.NewDS) != 0 {
			t.Errorf("NewDS carried %d records", len(dss.NewDS))
		}
	})

	t.Run("idle: the update path answers as usual", func(t *testing.T) {
		lifecycleUnderTest(t)
		kdb := gateTestKeyDB(t)
		seedKey(t, kdb, zone, DnskeyStateActive, 257, pubA)
		zd := &ZoneData{ZoneName: zone, KeyDB: kdb}

		dss := newDss()
		computeNewDS(dss, zd)

		if !dss.NewDSKnown {
			t.Fatal("an idle zone produced no DS answer; the DS change would be dropped")
		}
	})
}
