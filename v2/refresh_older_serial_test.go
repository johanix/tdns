/*
 * Copyright (c) 2026 Johan Stenstam, johani@johani.org
 */
package tdns

import (
	"context"
	"fmt"
	"testing"
	"time"
)

// olderPrimary serves example. at serial, with a name that tells which serial
// a secondary's copy came from.
func olderPrimary(t *testing.T, serial uint32) PeerConf {
	t.Helper()
	_, addr, stop := ixfrTestPrimary(t, olderSerialZone(serial, fmt.Sprintf("s%d", serial)))
	t.Cleanup(stop)
	return PeerConf{Addr: addr}
}

// Only the serial held, or a newer one, renews a secondary's SOA EXPIRE clock.
// A primary that is behind is passed over, until the copy has expired and no
// primary has anything else.
func TestAnOlderSerialDoesNotRenewTheCopy(t *testing.T) {
	const held = 7
	for _, tc := range []struct {
		what        string
		primaries   []uint32
		expired     bool
		wantSerial  uint32
		wantName    string
		wantRenewed bool
	}{
		{"only an older one", []uint32{5}, false, held, "held", false},
		{"older first, equal second", []uint32{5, held}, false, held, "held", true},
		{"older first, newer second", []uint32{5, 9}, false, 9, "s9", true},
		{"expired, only an older one", []uint32{5}, true, 5, "s5", true},
		{"expired, older first, equal second", []uint32{5, held}, true, held, "held", true},
	} {
		for xfr, opts := range map[string]map[ZoneOption]bool{"ixfr": nil, "axfr": {OptNoRequestIxfr: true}} {
			t.Run(tc.what+", "+xfr, func(t *testing.T) {
				authApp(t)
				var ups []PeerConf
				for _, serial := range tc.primaries {
					ups = append(ups, olderPrimary(t, serial))
				}
				zd := ixfrTestSecondary(t, olderSerialZone(held, "held"), ups[0].Addr, opts)
				zd.Upstreams = ups
				zd.IncomingSerial, zd.CurrentSerial = held, held
				last := time.Now().Add(-time.Hour)
				if tc.expired {
					last = time.Now().Add(-8 * 24 * time.Hour)
				}
				zd.LatestRefresh = last

				if _, err := zd.Refresh(context.Background(), false, false, false, &Config{}); err != nil {
					t.Fatalf("Refresh: %v", err)
				}
				if zd.IncomingSerial != tc.wantSerial {
					t.Errorf("serial %d, want %d", zd.IncomingSerial, tc.wantSerial)
				}
				if owner, err := zd.GetOwner(tc.wantName + ".example."); err != nil || owner == nil {
					t.Errorf("%s.example. is not served (err %v)", tc.wantName, err)
				}
				if renewed := zd.lastRefresh().After(last); renewed != tc.wantRenewed {
					t.Errorf("expire clock renewed: %v, want %v", renewed, tc.wantRenewed)
				}
			})
		}
	}
}

// A signing secondary's saved copy carries the serial it served, not its
// primary's. If the first transfer after a restart fails, "older" says nothing
// about that copy, and the primary's zone is taken as soon as it answers. A
// mirroring secondary's saved copy carries the primary's serial and is kept.
func TestASavedCopyWithItsOwnSerialGivesWayToThePrimary(t *testing.T) {
	for _, tc := range []struct {
		what       string
		signing    bool
		wantSerial uint32
	}{
		{"signing", true, 5},
		{"mirroring", false, 7},
	} {
		t.Run(tc.what, func(t *testing.T) {
			kdb := newTestKeyDB(t)
			conf, dir := persistentConf(t, kdb)
			zd := persistedSecondary(t, kdb, dir, "127.0.0.1:1") // the copy is at serial 7
			zd.Options[OptInlineSigning] = tc.signing

			if _, err := zd.Refresh(context.Background(), false, false, true, conf); err == nil {
				t.Fatal("precondition: the transfer against a dead primary should fail")
			}
			if zd.publishedSnapshot() == nil {
				t.Fatal("precondition: the saved copy should have been adopted")
			}

			zd.Upstreams = []PeerConf{olderPrimary(t, 5)}
			if _, err := zd.Refresh(context.Background(), false, false, false, conf); err != nil {
				t.Fatalf("Refresh: %v", err)
			}
			if zd.IncomingSerial != tc.wantSerial {
				t.Errorf("serial %d, want %d", zd.IncomingSerial, tc.wantSerial)
			}
		})
	}
}
