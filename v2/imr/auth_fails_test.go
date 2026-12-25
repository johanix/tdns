/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package imr

import (
	"context"
	"net"
	"testing"

	"github.com/johanix/tdns/v2/cache"
	core "github.com/johanix/tdns/v2/core"
	"github.com/johanix/tdns/v2/edns0"
	"github.com/miekg/dns"
)

// A query that times out is kept with the zone its server was asked for, and
// the backoff probe after it counts as the same fail, and as a probe.
func TestAFailIsKeptWithItsZoneAndAsAProbe(t *testing.T) {
	probeBackoffPolicy(t)
	const nsname = "ns.probe.test."
	port := startRefDouble(t, net.IPv4(127, 0, 0, 1), 0, func(dns.ResponseWriter, *dns.Msg) {})
	imr, servers := probeImr(t, port, nsname)
	n := 10
	imr.SetAuthFailDetails(&n)
	for range 2 {
		if _, _, _, _, err := imr.IterativeDNSQuery(context.Background(), probeQname, dns.TypeA, nil, false, edns0.PrivacyNone); err == nil {
			t.Fatal("no error from a server that does not answer")
		}
	}
	ts := servers[cache.ServerKey(nsname)].SnapshotTransportStats()
	if len(ts.Fails) != 1 {
		t.Fatalf("fails %+v, want one", ts.Fails)
	}
	want := cache.FailKey{Zone: probeZone, Transport: core.TransportDo53, Addr: "127.0.0.1", Kind: cache.FailTimeout}
	if f := ts.Fails[0]; f.FailKey != want || f.Count != 2 || f.Probes != 1 || f.Error == "" {
		t.Errorf("fail %+v, want %+v twice, once as a probe, with its error", f, want)
	}
}

// A reply to another question is a fail of its own kind.
func TestAWrongReplyIsKeptAsOne(t *testing.T) {
	probeBackoffPolicy(t)
	const nsname = "ns.probe.test."
	port := startRefDouble(t, net.IPv4(127, 0, 0, 1), 0, func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		m.Question[0].Name = "other.test."
		_ = w.WriteMsg(m)
	})
	imr, servers := probeImr(t, port, nsname)
	imr.SetAuthFailDetails(nil)
	_, _, _, _, _ = imr.IterativeDNSQuery(context.Background(), probeQname, dns.TypeA, nil, false, edns0.PrivacyNone)
	ts := servers[cache.ServerKey(nsname)].SnapshotTransportStats()
	if len(ts.Fails) != 1 || ts.Fails[0].Kind != cache.FailWrongReply || ts.Fails[0].Zone != probeZone {
		t.Errorf("fails %+v, want one wrong-reply for %s", ts.Fails, probeZone)
	}
}
