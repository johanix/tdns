/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 *
 * DoH over HTTP/3 toward authoritative servers (the DoH design of 2026-12-09,
 * R9 and Q5): h3 first where the signal offers it, its failure backed off
 * apart from h2, h2 after it where offered, and none for a server that
 * offers h3 alone while h3 fails.
 */

package imr

import (
	"context"
	"errors"
	"testing"

	"github.com/johanix/tdns/v2/cache"
	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

const h3Addr = "192.0.2.53"

func h3Query() *dns.Msg {
	m := new(dns.Msg)
	m.SetQuestion("example.", dns.TypeA)
	return m
}

// fakeDoH is a fake DoH client that answers the query at h3Addr, or fails.
func fakeDoH(fail bool) *core.FakeDNSClient {
	c := core.NewFakeDNSClient(core.TransportDoH)
	resp := core.FakeResponse{Msg: new(dns.Msg).SetReply(h3Query())}
	if fail {
		resp = core.FakeResponse{Err: errors.New("no route over QUIC")}
	}
	c.Set("example.", h3Addr, resp)
	return c
}

// An h3 attempt that answers is the answer, with no h2 sent (tryServer counts
// it, by xres.HTTP3). One that fails is booked against h3 at the endpoint,
// not against doh, counted as an h3 failure, and h2 answers in the same
// attempt; with no h2 (h3 offered alone) the attempt fails.
func TestH3FirstClient(t *testing.T) {
	for _, c := range []struct {
		name            string
		h3Fails, withH2 bool
		wantErr         bool
		wantH2Calls     int
		wantFail        uint64
	}{
		{"h3 answers", false, true, false, 0, 0},
		{"h3 fails, h2 answers", true, true, false, 1, 1},
		{"h3 alone fails", true, false, true, 0, 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			server := cache.NewAuthServer("ns.example.")
			h3, h2 := fakeDoH(c.h3Fails), fakeDoH(false)
			fc := &h3FirstClient{h3: h3, server: server, addr: h3Addr}
			if c.withH2 {
				fc.h2 = h2
			}
			r, _, xres, err := fc.ExchangeContextWithResult(context.Background(), h3Query(), h3Addr, false)
			if (err != nil) != c.wantErr || (err == nil && r == nil) {
				t.Fatalf("answer %v, err %v", r, err)
			}
			if n := len(h2.Calls()); n != c.wantH2Calls {
				t.Errorf("%d h2 exchanges, want %d", n, c.wantH2Calls)
			}
			if xres.WireTransport != core.TransportDoH && err == nil {
				t.Errorf("wire transport %v", xres.WireTransport)
			}
			ts := server.SnapshotTransportStats()
			if ts.H3Used() != 0 || ts.H3Failed != c.wantFail {
				t.Errorf("h3 used %d failed %d, want 0 and %d", ts.H3Used(), ts.H3Failed, c.wantFail)
			}
			h3Avail := server.IsEndpointAddrAvailable(h3Addr, 0, core.TransportDoH3)
			if h3Avail == c.h3Fails {
				t.Errorf("h3 available %v after h3 failing %v", h3Avail, c.h3Fails)
			}
			if !server.IsEndpointAddrAvailable(h3Addr, 0, core.TransportDoH) {
				t.Error("an h3 failure held doh (h2) back")
			}
		})
	}
}

// Which client a DoH attempt goes through, by the versions the signal
// offers, the preference, and h3's backoff.
func TestDoHVersionClient(t *testing.T) {
	base := core.NewDNSClient(core.TransportDoH, "443", nil)
	h2 := fakeDoH(false)
	kind := func(c core.DNSClienter) string {
		switch v := c.(type) {
		case *h3FirstClient:
			if v.h2 == nil {
				return "h3"
			}
			return "h3+h2"
		case failingClient:
			return "none"
		}
		if c == core.DNSClienter(h2) {
			return "h2"
		}
		return "?"
	}
	for _, c := range []struct {
		name        string
		h3, noH2    bool
		noPrefer    bool
		h3BackedOff bool
		want        string
	}{
		{"h2 only", false, false, false, false, "h2"},
		{"h2 and h3", true, false, false, false, "h3+h2"},
		{"h3 only", true, true, false, false, "h3"},
		{"h2 and h3, preference off", true, false, true, false, "h2"},
		{"h3 only, preference off", true, true, true, false, "h3"},
		{"h2 and h3, h3 backed off", true, false, false, true, "h2"},
		{"h3 only, h3 backed off", true, true, false, true, "none"},
	} {
		t.Run(c.name, func(t *testing.T) {
			imr := newTestImr(t)
			if c.noPrefer {
				imr.Options[OptPreferDoHH3] = "false"
			}
			server := cache.NewAuthServer("ns.example.")
			if c.h3BackedOff {
				server.RecordEndpointAddrFailure(h3Addr, 0, core.TransportDoH3, errors.New("timeout"))
			}
			d := endpointDial{server: server, addr: h3Addr, dohH3: c.h3, dohNoH2: c.noH2}
			if got := kind(imr.dohVersionClient(base, h2, d)); got != c.want {
				t.Errorf("client %s, want %s", got, c.want)
			}
		})
	}
	// A fake base gives no HTTP/3 client: h2 where offered.
	imr := newTestImr(t)
	d := endpointDial{server: cache.NewAuthServer("ns.example."), addr: h3Addr, dohH3: true}
	if got := kind(imr.dohVersionClient(fakeDoH(false), h2, d)); got != "h2" {
		t.Errorf("fake base: %s, want h2", got)
	}
}

// The signal's HTTP versions reach the doh endpoint and its dial: h3 and h2
// from alpn, at the nameserver itself and at a target.
func TestDoHVersionsReachTheDial(t *testing.T) {
	server, ok := installSignal(t, pathOwner+` 300 IN SVCB 1 . oots="doh:50" alpn="h3" dohpath="/q{?dns}"`)
	if !ok {
		t.Fatal("no signal installed from doh over h3 alone")
	}
	ep := server.GetTransportEndpoint(core.TransportDoH)
	if !ep.H3 || !ep.NoH2 || ep.DoHPath != "/q{?dns}" {
		t.Errorf("doh endpoint %+v, want h3 alone at /q{?dns}", ep)
	}
	d, err := newTestImr(t).resolveEndpoint(server, nil, "192.0.2.1", core.TransportDoH, false)
	if err != nil || !d.dohH3 || !d.dohNoH2 {
		t.Errorf("dial %+v (%v), want h3 alone", d, err)
	}
	if td := targetDial(cache.NewAuthServer(dohFront), "192.0.2.80", cache.Endpoint{Target: dohFront, H3: true}, core.TransportDoH); !td.dohH3 || td.dohNoH2 {
		t.Errorf("target dial %+v, want h2 and h3", td)
	}
}

// A forward upstream with doh-h3 speaks DoH over HTTP/3, and says so in its
// label; doh-h3 on another transport is refused.
func TestForwardUpstreamDoHH3(t *testing.T) {
	forwards, diags := BuildForwards([]ForwardConf{{Zone: "h3.example.", Upstreams: []UpstreamConf{
		{Addr: "192.0.2.4", Transport: "doh", DoHH3: true},
		{Addr: "192.0.2.5", Transport: "doh"},
	}}})
	if len(diags) != 0 || len(forwards) != 1 || len(forwards[0].Upstreams) != 2 {
		t.Fatalf("forwards %+v, diags %v", forwards, diags)
	}
	h3, h2 := forwards[0].Upstreams[0], forwards[0].Upstreams[1]
	if c, ok := h3.Client.(*core.DNSClient); !ok || !c.HTTP3 || h3.Label != "192.0.2.4:443/doh-h3" {
		t.Errorf("doh-h3 upstream %s: %+v", h3.Label, h3.Client)
	}
	if c, ok := h2.Client.(*core.DNSClient); !ok || c.HTTP3 {
		t.Errorf("doh upstream speaks HTTP/3: %+v", h2.Client)
	}
	if _, diags := BuildForwards([]ForwardConf{{Zone: "h3.example.", Upstreams: []UpstreamConf{
		{Addr: "192.0.2.4", Transport: "dot", DoHH3: true}}}}); len(diags) == 0 {
		t.Error("doh-h3 on a dot upstream was accepted")
	}
}
