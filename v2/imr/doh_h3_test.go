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
	"time"

	"github.com/johanix/tdns/v2/cache"
	core "github.com/johanix/tdns/v2/core"
	"github.com/johanix/tdns/v2/edns0"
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

// A reload that only turns doh-h3 on or off gives the upstream a new client
// in that HTTP version, and counts as a change to the zone; a reload that
// changes nothing keeps the live upstream and its client.
func TestForwardReloadSwapsTheClientOnDoHH3(t *testing.T) {
	build := func(h3 bool) []*ForwardZone {
		t.Helper()
		forwards, diags := BuildForwards([]ForwardConf{{Zone: "h3.example.", Upstreams: []UpstreamConf{
			{Addr: "192.0.2.4", Transport: "doh", DoHH3: h3}}}})
		if len(diags) != 0 || len(forwards) != 1 || len(forwards[0].Upstreams) != 1 {
			t.Fatalf("forwards %+v, diags %v", forwards, diags)
		}
		return forwards
	}
	for _, tc := range []struct {
		name     string
		from, to bool
	}{
		{"h3 turned on", false, true},
		{"h3 turned off", true, false},
		{"unchanged h3", true, true},
		{"unchanged h2", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			old, next := build(tc.from), build(tc.to)
			live := old[0].Upstreams[0]
			carryForwardUpstreams(old, next)
			var res ZoneReloadResult
			diffForwardZones(old, next, &res)
			up := next[0].Upstreams[0]
			c, ok := up.Client.(*core.DNSClient)
			if !ok || c.HTTP3 != tc.to {
				t.Errorf("client after the reload speaks HTTP/3: %v, want %v", ok && c.HTTP3, tc.to)
			}
			changed := len(res.ForwardsChanged) == 1
			if tc.from == tc.to {
				if up != live || changed {
					t.Errorf("unchanged config: live upstream kept %v, zone reported changed %v", up == live, changed)
				}
				return
			}
			if up == live || !changed {
				t.Errorf("doh-h3 changed: live upstream kept %v, zone reported changed %v", up == live, changed)
			}
		})
	}
}

// An attempt to a server that offers DoH over h3 alone books its failure
// against h3, not against doh, whose backoff is h2's: a later signal that
// offers h2 as well finds h2 free. While h3 is backed off, no attempt is
// made at all: nothing is sent, so nothing is booked against the server,
// its address family or doh, and selection leaves the endpoint out.
func TestH3OnlyFailureLeavesH2Alone(t *testing.T) {
	imr := newTestImr(t)
	// An HTTP/3 client restricted to IPv6 fails at once toward an IPv4
	// address, sending nothing over the network.
	imr.Cache.DNSClient[core.TransportDoH] = core.NewDNSClient(core.TransportDoH, "443", nil,
		core.WithAddrFamily(core.FamilyIPv6), core.WithTimeout(time.Second))
	server, ok := installSignal(t, pathOwner+` 300 IN SVCB 1 . oots="doh:100" alpn="h3" dohpath="/q{?dns}"`)
	if !ok {
		t.Fatal("no signal installed from doh over h3 alone")
	}
	server.SetAddrs([]string{h3Addr})
	offersDoH := func() bool {
		t.Helper()
		_, _, tuples := imr.prioritizeServersFor(context.Background(), "example.", dns.TypeA,
			map[string]*cache.AuthServer{pathNS: server}, edns0.PrivacyNone)
		for _, tup := range tuples {
			if tup.Transport == core.TransportDoH {
				return true
			}
		}
		return false
	}
	if !offersDoH() {
		t.Fatal("selection offers no doh before h3 is backed off")
	}
	try := func() error {
		t.Helper()
		_, _, _, _, err := imr.tryServer(context.Background(), server, nil, h3Addr, core.TransportDoH, h3Query(),
			"example.", dns.TypeA, false, cache.ClassNone, attemptSelection{})
		return err
	}

	if err := try(); err == nil {
		t.Fatal("an HTTP/3 attempt that cannot dial answered")
	}
	if server.IsEndpointAddrAvailable(h3Addr, 0, core.TransportDoH3) {
		t.Error("the failure over h3 was not booked against h3")
	}
	if !server.IsEndpointAddrAvailable(h3Addr, 0, core.TransportDoH) {
		t.Error("the failure over h3 alone was booked against doh (h2)")
	}
	ts := server.SnapshotTransportStats()
	_, v6 := imr.FamilyTracker.Snapshot()
	v4, _ := imr.FamilyTracker.Snapshot()

	err := try()
	if !errors.Is(err, errDoHH3Unavailable) {
		t.Errorf("with h3 backed off: %v, want %v", err, errDoHH3Unavailable)
	}
	after := server.SnapshotTransportStats()
	if after.Attempted[core.TransportDoH] != ts.Attempted[core.TransportDoH] || after.Failed[core.TransportDoH] != ts.Failed[core.TransportDoH] {
		t.Errorf("an attempt not made was counted: attempted %d -> %d, failed %d -> %d",
			ts.Attempted[core.TransportDoH], after.Attempted[core.TransportDoH], ts.Failed[core.TransportDoH], after.Failed[core.TransportDoH])
	}
	if a4, a6 := imr.FamilyTracker.Snapshot(); a4.RecentFailures != v4.RecentFailures || a6.RecentFailures != v6.RecentFailures {
		t.Errorf("an attempt not made was booked against the address family: v4 %d -> %d, v6 %d -> %d",
			v4.RecentFailures, a4.RecentFailures, v6.RecentFailures, a6.RecentFailures)
	}
	if !server.IsEndpointAddrAvailable(h3Addr, 0, core.TransportDoH) {
		t.Error("an attempt not made was booked against doh")
	}

	if offersDoH() {
		t.Error("selection offers doh with h3, the only HTTP version, backed off")
	}
}

// hangingDoH is a DoH client toward a server that never answers: each
// exchange ends with its context, or after its own timeout.
type hangingDoH struct {
	timeout time.Duration
	took    []time.Duration
}

func (c *hangingDoH) TransportKind() core.Transport { return core.TransportDoH }

func (c *hangingDoH) Exchange(m *dns.Msg, s string, d bool) (*dns.Msg, time.Duration, error) {
	r, rtt, _, err := c.ExchangeContextWithResult(context.Background(), m, s, d)
	return r, rtt, err
}

func (c *hangingDoH) ExchangeWithResult(m *dns.Msg, s string, d bool) (*dns.Msg, time.Duration, core.ExchangeResult, error) {
	return c.ExchangeContextWithResult(context.Background(), m, s, d)
}

func (c *hangingDoH) ExchangeContextWithResult(ctx context.Context, _ *dns.Msg, _ string, _ bool) (*dns.Msg, time.Duration, core.ExchangeResult, error) {
	start := time.Now()
	select {
	case <-ctx.Done():
	case <-time.After(c.timeout):
	}
	c.took = append(c.took, time.Since(start))
	return nil, 0, core.ExchangeResult{WireTransport: core.TransportDoH}, errors.New("no answer")
}

// h3 and h2 after it are one exchange, bounded by one client timeout: h3
// gets half of it and h2 what is left, not a full timeout of its own.
func TestH3FirstClientOneDeadline(t *testing.T) {
	const timeout = 400 * time.Millisecond
	h3, h2 := &hangingDoH{timeout: time.Minute}, &hangingDoH{timeout: timeout}
	fc := &h3FirstClient{h3: h3, h2: h2, server: cache.NewAuthServer("ns.example."), addr: h3Addr, timeout: timeout}
	start := time.Now()
	if _, _, _, err := fc.ExchangeContextWithResult(context.Background(), h3Query(), h3Addr, false); err == nil {
		t.Fatal("an exchange with no answer succeeded")
	}
	if took := time.Since(start); took > timeout+timeout/2 {
		t.Errorf("h3 then h2 took %v, want about the client timeout %v", took, timeout)
	}
	if len(h3.took) != 1 || len(h2.took) != 1 {
		t.Fatalf("%d h3 and %d h2 exchanges, want one each", len(h3.took), len(h2.took))
	}
	if h3.took[0] > timeout*3/4 || h2.took[0] > timeout*3/4 {
		t.Errorf("h3 took %v and h2 %v, want about half of %v each", h3.took[0], h2.took[0], timeout)
	}
}

// The stub probe reaches a DoH endpoint over the HTTP version a query would
// take, h3 first where the signal offers it, through a client that books
// nothing on the server: the probe only reports. Where a query would send
// nothing (h3 offered alone and backed off), the probe says so, unsent.
func TestDoHProbeClient(t *testing.T) {
	imr := newTestImr(t)
	base := core.NewDNSClient(core.TransportDoH, "443", nil)
	server := cache.NewAuthServer("ns.example.")
	d := endpointDial{server: server, addr: h3Addr, dohH3: true}
	if c, ok := imr.dohProbeClient(base, d).(*h3FirstClient); !ok || c.server != nil || c.h2 == nil {
		t.Errorf("h2 and h3: probe client %+v, want h3 then h2, booking nothing", c)
	}
	d.dohNoH2 = true
	if c, ok := imr.dohProbeClient(base, d).(*h3FirstClient); !ok || c.server != nil || c.h2 != nil {
		t.Errorf("h3 alone: probe client %+v, want h3 alone, booking nothing", c)
	}
	server.RecordEndpointAddrFailure(h3Addr, 0, core.TransportDoH3, errors.New("timeout"))
	if _, ok := imr.dohProbeClient(base, d).(failingClient); !ok {
		t.Error("h3 alone and backed off: the probe would send")
	}
	if _, ok := imr.dohProbeClient(base, endpointDial{server: server, addr: h3Addr}).(*h3FirstClient); ok {
		t.Error("h2 alone: the probe goes over h3")
	}
}

func TestProbeStubServersOverH3BooksNothing(t *testing.T) {
	const zone = "stubh3.example."
	imr := newTestImr(t)
	for tr := range imr.Cache.DNSClient {
		delete(imr.Cache.DNSClient, tr)
	}
	// IPv6 only toward an IPv4 address: the HTTP/3 dial fails at once.
	imr.Cache.DNSClient[core.TransportDoH] = core.NewDNSClient(core.TransportDoH, "443", nil,
		core.WithAddrFamily(core.FamilyIPv6), core.WithTimeout(time.Second))
	if err := imr.Cache.AddStub(zone, []cache.AuthServer{{Name: pathNS, Addrs: []string{h3Addr}}}); err != nil {
		t.Fatalf("AddStub: %v", err)
	}
	imr.setZoneTable(nil, []string{zone}, nil)
	servers := imr.stubServers(zone)
	if len(servers) != 1 {
		t.Fatalf("stub servers %v", servers)
	}
	server := servers[0]
	set := &svcbSignalSet{}
	set.add(mustRR(t, pathOwner+` 300 IN SVCB 1 . oots="doh:100" alpn="h3" dohpath="/q{?dns}"`).(*dns.SVCB))
	set.via = cache.SignalViaLookup
	set.path = []cache.SignalHop{{Owner: pathOwner, State: cache.ValidationStateSecure}}
	if !imr.installSVCBSignal(server, set, notConfigured).installed {
		t.Fatal("no signal installed on the stub's server")
	}
	probe := func() StubProbeResult {
		t.Helper()
		results, err := imr.ProbeStubServers(context.Background(), zone)
		if err != nil || len(results) != 1 {
			t.Fatalf("ProbeStubServers: %v %+v", err, results)
		}
		return results[0]
	}
	if res := probe(); res.OK || res.Error == "" {
		t.Errorf("an HTTP/3 probe that cannot dial: %+v", res)
	}
	if ts := server.SnapshotTransportStats(); ts.H3Failed != 0 || !server.IsEndpointAddrAvailable(h3Addr, 0, core.TransportDoH3) {
		t.Errorf("the probe booked its failure: h3 failed %d, h3 available %v", ts.H3Failed, server.IsEndpointAddrAvailable(h3Addr, 0, core.TransportDoH3))
	}
	server.RecordEndpointAddrFailure(h3Addr, 0, core.TransportDoH3, errors.New("timeout"))
	if res := probe(); res.OK || res.Error != errDoHH3Unavailable.Error() {
		t.Errorf("h3 alone and backed off: %+v, want %q", res, errDoHH3Unavailable)
	}
}

// h3WrongReplyDoH answers every query, as over HTTP/3, with a reply to
// another question.
type h3WrongReplyDoH struct{}

func (h3WrongReplyDoH) TransportKind() core.Transport { return core.TransportDoH }

func (c h3WrongReplyDoH) Exchange(m *dns.Msg, s string, d bool) (*dns.Msg, time.Duration, error) {
	r, rtt, _, err := c.ExchangeWithResult(m, s, d)
	return r, rtt, err
}

func (h3WrongReplyDoH) ExchangeWithResult(m *dns.Msg, _ string, _ bool) (*dns.Msg, time.Duration, core.ExchangeResult, error) {
	return wrongReply(m), time.Millisecond, core.ExchangeResult{WireTransport: core.TransportDoH, HTTP3: true}, nil
}

// wrongReply is a reply to another question than q's, with q's id.
func wrongReply(q *dns.Msg) *dns.Msg {
	other := new(dns.Msg)
	other.SetQuestion("other.example.", dns.TypeA)
	r := new(dns.Msg).SetReply(other)
	r.Id = q.Id
	return r
}

// A reply over HTTP/3 to some other question is an h3 failure in h3's own
// counters too, not only in doh's failed count: it is booked against h3,
// and counted in H3Failed.
func TestWrongReplyOverH3CountsAsAnH3Failure(t *testing.T) {
	imr := newTestImr(t)
	imr.Cache.DNSClient[core.TransportDoH] = h3WrongReplyDoH{}
	server, ok := installSignal(t, pathOwner+` 300 IN SVCB 1 . oots="doh:100"`)
	if !ok {
		t.Fatal("no signal installed")
	}
	server.SetAddrs([]string{h3Addr})
	_, _, _, _, err := imr.tryServer(context.Background(), server, nil, h3Addr, core.TransportDoH, h3Query(),
		"example.", dns.TypeA, false, cache.ClassNone, attemptSelection{})
	if err == nil {
		t.Fatal("a reply to another question was taken")
	}
	ts := server.SnapshotTransportStats()
	if ts.H3Failed != 1 || ts.Failed[core.TransportDoH] != 1 {
		t.Errorf("h3 failed %d, doh failed %d; want 1 and 1", ts.H3Failed, ts.Failed[core.TransportDoH])
	}
	if server.IsEndpointAddrAvailable(h3Addr, 0, core.TransportDoH3) || !server.IsEndpointAddrAvailable(h3Addr, 0, core.TransportDoH) {
		t.Error("the bad reply over h3 was not booked against h3 alone")
	}
}

// An h3 reply to some other question does not clear h3's backoff before
// tryServer books it: consecutive bad replies would otherwise each start the
// backoff afresh, and never back off further than the first. A reply that
// answers the query clears it.
func TestH3WrongReplyKeepsTheBackoff(t *testing.T) {
	server := cache.NewAuthServer("ns.example.")
	server.RecordEndpointAddrFailure(h3Addr, 0, core.TransportDoH3, errors.New("an earlier h3 failure"))
	bad := core.NewFakeDNSClient(core.TransportDoH)
	bad.Set("example.", h3Addr, core.FakeResponse{Msg: wrongReply(h3Query())})
	fc := &h3FirstClient{h3: bad, server: server, addr: h3Addr}
	if r, _, _, err := fc.ExchangeContextWithResult(context.Background(), h3Query(), h3Addr, false); err != nil || r == nil {
		t.Fatalf("exchange: %v, %v", r, err)
	}
	if server.IsEndpointAddrAvailable(h3Addr, 0, core.TransportDoH3) {
		t.Error("a reply to another question cleared h3's backoff")
	}
	fc.h3 = fakeDoH(false)
	if _, _, _, err := fc.ExchangeContextWithResult(context.Background(), h3Query(), h3Addr, false); err != nil {
		t.Fatalf("exchange: %v", err)
	}
	if !server.IsEndpointAddrAvailable(h3Addr, 0, core.TransportDoH3) {
		t.Error("a reply that answers the query did not clear h3's backoff")
	}
}

// An h3 reply to some other question, where h2 is offered too, is h3's
// failure like any other: booked against h3, counted in H3Failed, and h2
// answers in the same exchange.
func TestH3WrongReplyFallsBackToH2(t *testing.T) {
	server := cache.NewAuthServer("ns.example.")
	bad := core.NewFakeDNSClient(core.TransportDoH)
	bad.Set("example.", h3Addr, core.FakeResponse{Msg: wrongReply(h3Query())})
	fc := &h3FirstClient{h3: bad, h2: fakeDoH(false), server: server, addr: h3Addr}
	q := h3Query()
	r, _, _, err := fc.ExchangeContextWithResult(context.Background(), q, h3Addr, false)
	if err != nil || r == nil {
		t.Fatalf("h2 did not answer after a wrong h3 reply: %v, %v", r, err)
	}
	if qerr := replyMatchesQuery(r, q); qerr != nil {
		t.Errorf("the reply does not answer the query: %v", qerr)
	}
	if server.IsEndpointAddrAvailable(h3Addr, 0, core.TransportDoH3) {
		t.Error("the wrong h3 reply was not booked against h3")
	}
	if !server.IsEndpointAddrAvailable(h3Addr, 0, core.TransportDoH) {
		t.Error("the wrong h3 reply was booked against h2")
	}
	if n := server.SnapshotTransportStats().H3Failed; n != 1 {
		t.Errorf("h3 failed %d, want 1", n)
	}
}

// When h2 fails after an h3 reply to some other question, the exchange fails
// with h2's error, but the host did answer: the family tracker counts it as
// reached (hostReached). An h3 that failed outright before h2 did is no
// such evidence.
func TestH3WrongReplyThenH2FailureReachedTheHost(t *testing.T) {
	bad := core.NewFakeDNSClient(core.TransportDoH)
	bad.Set("example.", h3Addr, core.FakeResponse{Msg: wrongReply(h3Query())})
	h2 := fakeDoH(true)
	fc := &h3FirstClient{h3: bad, h2: h2, server: cache.NewAuthServer("ns.example."), addr: h3Addr}
	r, _, _, err := fc.ExchangeContextWithResult(context.Background(), h3Query(), h3Addr, false)
	if err == nil {
		t.Fatalf("a failing h2 answered: %v", r)
	}
	_, _, _, h2err := h2.ExchangeWithResult(h3Query(), h3Addr, false)
	if err.Error() != h2err.Error() {
		t.Errorf("error %q, want h2's %q", err, h2err)
	}
	if !hostReached(r, err) {
		t.Error("h2 failing after h3's reply booked the host as unreached")
	}
	fc.h3 = fakeDoH(true)
	r, _, _, err = fc.ExchangeContextWithResult(context.Background(), h3Query(), h3Addr, false)
	if err == nil || hostReached(r, err) {
		t.Errorf("h3 and h2 both failing reached the host: %v, %v", r, err)
	}
}

// pastDeadline is a context whose deadline has passed and whose timer has
// not yet marked it done: Err is still nil.
type pastDeadline struct{ context.Context }

func (pastDeadline) Deadline() (time.Time, bool) { return time.Now().Add(-time.Millisecond), true }

// An h3 failure at the caller's deadline is the query given up, not h3, even
// before ctx's timer has fired (ctxEnded): nothing is booked against h3.
func TestH3FailureAtTheCallersDeadlineBooksNothing(t *testing.T) {
	server := cache.NewAuthServer("ns.example.")
	fc := &h3FirstClient{h3: fakeDoH(true), server: server, addr: h3Addr}
	if _, _, _, err := fc.ExchangeContextWithResult(pastDeadline{context.Background()}, h3Query(), h3Addr, false); err == nil {
		t.Fatal("a failing h3 answered")
	}
	if !server.IsEndpointAddrAvailable(h3Addr, 0, core.TransportDoH3) {
		t.Error("an h3 failure at the caller's deadline was booked against h3")
	}
	if n := server.SnapshotTransportStats().H3Failed; n != 0 {
		t.Errorf("h3 failed %d at the caller's deadline, want 0", n)
	}
}
