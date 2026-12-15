package tdns

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// olderSerialZone is example. at serial, with one name that tells the versions
// apart.
func olderSerialZone(serial uint32, marker string) string {
	return fmt.Sprintf(`example.	3600	IN	SOA	ns.example. hostmaster.example. %d 7200 1800 604800 7200
example.	3600	IN	NS	ns.example.
ns.example.	3600	IN	A	10.0.0.1
%s.example.	3600	IN	A	10.0.0.3
`, serial, marker)
}

// serveDeafToSOA serves pzd's transfers over TCP and answers no other query: a
// primary whose SOA probes are lost.
func serveDeafToSOA(t *testing.T, pzd *ZoneData) string {
	t.Helper()
	ln, pc := listenTCPAndUDP(t, "127.0.0.1:0")
	mux := dns.NewServeMux()
	mux.HandleFunc("example.", func(w dns.ResponseWriter, r *dns.Msg) {
		switch r.Question[0].Qtype {
		case dns.TypeAXFR, dns.TypeIXFR:
			_, _ = pzd.ZoneTransferOut(context.Background(), w, r, nil)
		}
	})
	started := make(chan struct{}, 2)
	notify := func() { started <- struct{}{} }
	servers := []*dns.Server{
		{Listener: ln, Handler: mux, MsgAcceptFunc: MsgAcceptFunc, NotifyStartedFunc: notify},
		{PacketConn: pc, Handler: mux, NotifyStartedFunc: notify},
	}
	for _, srv := range servers {
		go func() { _ = srv.ActivateAndServe() }()
		t.Cleanup(func() { _ = srv.Shutdown() })
	}
	for range servers {
		select {
		case <-started:
		case <-time.After(3 * time.Second):
			t.Fatal("test primary did not start")
		}
	}
	return ln.Addr().String()
}

// A secondary with several primaries does not go back to an older version of
// its zone unless the transfer is forced. The probe is answered by whichever
// primary answers first, and the transfer then walks them from the top, so a
// primary that is behind can be asked for the zone a sibling announced.
func TestAnUnforcedTransferNeverGoesBack(t *testing.T) {
	const held = 7
	// Just under the wrap: in RFC 1982 order 9 is newer than it, and nearWrap-4
	// is older.
	const nearWrap uint32 = 1<<32 - 16

	// A primary that is behind and whose probes are lost, and one at 9.
	behindThenAhead := func(behind uint32) func(t *testing.T) []string {
		return func(t *testing.T) []string {
			old, _, stopOld := ixfrTestPrimary(t, olderSerialZone(behind, "behind"))
			t.Cleanup(stopOld)
			_, ahead, stopAhead := ixfrTestPrimary(t, olderSerialZone(9, "nine"))
			t.Cleanup(stopAhead)
			return []string{serveDeafToSOA(t, old), ahead}
		}
	}
	// A primary that announces serial 9 and cannot transfer it, then one at 5.
	announcedThenBehind := func(t *testing.T) []string {
		soaOnly, stopSOA := startTestSOAServer(t, "example.", 9, dns.RcodeSuccess)
		t.Cleanup(stopSOA)
		_, old, stopOld := ixfrTestPrimary(t, olderSerialZone(5, "five"))
		t.Cleanup(stopOld)
		return []string{soaOnly, old}
	}
	axfrOnly := map[ZoneOption]bool{OptNoRequestIxfr: true}

	for _, tc := range []struct {
		what       string
		primaries  func(t *testing.T) []string
		held       uint32
		opts       map[ZoneOption]bool
		force      bool
		wantSerial uint32
		wantName   string
		wantErr    bool
	}{
		{"behind first, AXFR", behindThenAhead(5), held, axfrOnly, false, 9, "nine", false},
		{"behind first, IXFR says up to date", behindThenAhead(5), held, nil, false, 9, "nine", false},
		{"behind second, AXFR", announcedThenBehind, held, axfrOnly, false, held, "held", true},
		{"behind second, IXFR", announcedThenBehind, held, nil, false, held, "held", true},
		{"forced takes the first, older or not", behindThenAhead(5), held, nil, true, 5, "behind", false},
		{"across the serial wrap", behindThenAhead(nearWrap - 4), nearWrap, axfrOnly, false, 9, "nine", false},
	} {
		t.Run(tc.what, func(t *testing.T) {
			authApp(t)
			withRefreshBudgets(t, 1, 10)
			addrs := tc.primaries(t)

			zd := ixfrTestSecondary(t, olderSerialZone(tc.held, "held"), addrs[0], tc.opts)
			zd.Upstreams = []PeerConf{{Addr: addrs[0]}, {Addr: addrs[1]}}
			zd.IncomingSerial, zd.CurrentSerial = tc.held, tc.held

			_, err := zd.Refresh(context.Background(), false, false, tc.force, &Config{})
			if (err != nil) != tc.wantErr {
				t.Errorf("Refresh: %v, want an error: %v", err, tc.wantErr)
			}
			if zd.IncomingSerial != tc.wantSerial {
				t.Errorf("serial %d, want %d", zd.IncomingSerial, tc.wantSerial)
			}
			if owner, err := zd.GetOwner(tc.wantName + ".example."); err != nil || owner == nil {
				t.Errorf("%s.example. is not served (err %v)", tc.wantName, err)
			}
		})
	}
}
