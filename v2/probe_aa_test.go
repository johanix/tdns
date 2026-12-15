/*
 * Copyright (c) 2026 Johan Stenstam, johani@johani.org
 */
package tdns

import (
	"context"
	"strings"
	"testing"

	"github.com/miekg/dns"
)

// A primary that answers the SOA query without AA does not hold the zone: it
// answers from a cache, or has lost the zone. Its SOA confirms nothing, so the
// copy's SOA EXPIRE clock does not move, and the serial probe says why.
func TestSOAWithoutAAConfirmsNothing(t *testing.T) {
	kdb := newTestKeyDB(t)
	addr, stop := startTestSOAServerAA(t, "example.", 7, dns.RcodeSuccess, false)
	defer stop()

	zd := &ZoneData{
		ZoneName: "example.", Logger: discardLogger(), KeyDB: kdb,
		IncomingSerial: 7,
		Upstreams:      []PeerConf{{Addr: addr}},
	}
	xfr, _, err := zd.DoTransfer(context.Background(), &Config{})
	if err != nil || xfr {
		t.Fatalf("DoTransfer: transfer %v, err %v; want neither", xfr, err)
	}
	if !zd.LatestRefresh.IsZero() {
		t.Error("an SOA without AA renewed the expire clock")
	}
	if _, ok, _ := kdb.GetZoneRefreshState("example."); ok {
		t.Error("an SOA without AA was persisted as a confirmation")
	}

	got := zd.ProbeUpstreamSerials(context.Background(), &Config{})
	if len(got) != 1 || got[0].Serial != 0 || !strings.Contains(got[0].Err, "without AA") {
		t.Errorf("serial probe: %+v, want the missing AA reported", got)
	}
}
