/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package imr

import (
	"strings"
	"testing"

	"github.com/johanix/tdns/v2/cache"
	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

const dohFront = "doh.front.test."

// installSignal installs the signal records rrs give the server pathNS on a
// Secure path, and returns the server and whether it was installed.
func installSignal(t *testing.T, rrs ...string) (*cache.AuthServer, bool) {
	t.Helper()
	set := &svcbSignalSet{}
	for _, s := range rrs {
		set.add(mustRR(t, s).(*dns.SVCB))
	}
	set.via = cache.SignalViaLookup
	set.path = []cache.SignalHop{{Owner: pathOwner, State: cache.ValidationStateSecure}}
	server := cache.NewAuthServer(pathNS)
	res := newTestImr(t).installSVCBSignal(server, set, notConfigured)
	return server, res.installed
}

// An ALPN-only record names DoH by the HTTP version's ALPN, h2 or h3, with
// the URI template in dohpath (RFC 9461 section 5, the DoH design's R4): it
// reads as doh, at weight 100, and DoH goes to the record's target at the
// dohpath. The HTTP versions are kept with the signal.
func TestALPNH2WithDoHPathIsDoH(t *testing.T) {
	server, ok := installSignal(t,
		pathOwner+` 300 IN SVCB 1 `+dohFront+` alpn="h2,h3" dohpath="/`+pathNS+`dns-query{?dns}"`)
	if !ok {
		t.Fatal("no signal installed from alpn=h2,h3 with a dohpath")
	}
	if w := server.GetTransportWeights(); w[core.TransportDoH] != 100 {
		t.Errorf("weights %v: want doh 100", w)
	}
	ep := server.GetTransportEndpoint(core.TransportDoH)
	if ep.Target != dohFront || ep.DoHPath != "/"+pathNS+"dns-query{?dns}" {
		t.Errorf("DoH endpoint %+v: want %s with the record's dohpath", ep, dohFront)
	}
	if r := server.Signal().Received; r == nil || r.Source != "alpn" ||
		strings.Join(r.DoHHTTP, ",") != "h2,h3" {
		t.Errorf("received signal %+v: want source alpn, doh over h2 and h3", r)
	}
}

// h2 without a dohpath makes the record contradict itself, and it is
// ignored whole (R5): no signal. DoH over h3 alone is installed, with its
// versions: the DoH attempt takes HTTP/3 (dohVersionClient).
func TestALPNH2WithoutDoHPathOrH3IsNothing(t *testing.T) {
	if server, ok := installSignal(t, pathOwner+` 300 IN SVCB 1 `+dohFront+` alpn="h2"`); ok {
		t.Errorf("h2 without a dohpath: installed %v", server.GetTransportWeights())
	}
	server, ok := installSignal(t, pathOwner+` 300 IN SVCB 1 `+dohFront+` alpn="h3" dohpath="/q{?dns}"`)
	if !ok || server.GetTransportWeights()[core.TransportDoH] != 100 {
		t.Fatalf("h3 alone: installed %v", ok)
	}
	if ep := server.GetTransportEndpoint(core.TransportDoH); !ep.H3 || !ep.NoH2 {
		t.Errorf("h3 alone: endpoint %+v", ep)
	}
}

// doh in an oots record goes to the record's dohpath too, at the
// nameserver's own address when the TargetName is ".".
func TestOOTSDoHTakesTheDoHPath(t *testing.T) {
	server, ok := installSignal(t, pathOwner+` 300 IN SVCB 1 . oots="doh:50" dohpath="/mine{?dns}"`)
	if !ok {
		t.Fatal("no signal installed")
	}
	ep := server.GetTransportEndpoint(core.TransportDoH)
	if ep.Target != "" || ep.DoHPath != "/mine{?dns}" {
		t.Errorf("DoH endpoint %+v: want the server itself at /mine{?dns}", ep)
	}
	if ep := server.GetTransportEndpoint(core.TransportDoT); ep.DoHPath != "" {
		t.Errorf("DoT endpoint %+v carries a dohpath", ep)
	}
}

// A record that makes dohpath mandatory is used: tdns acts on it now.
func TestMandatoryDoHPathIsSupported(t *testing.T) {
	if _, ok := installSignal(t, pathOwner+` 300 IN SVCB 1 `+dohFront+` mandatory=dohpath alpn="h2" dohpath="/q{?dns}"`); !ok {
		t.Error("a record with mandatory=dohpath is ignored")
	}
}

// In a record with oots, alpn gives doh's HTTP versions and adds no
// transport (R1, R2); with no HTTP version, doh means h2 (R3). An RRset
// with oots ignores its records without oots (R10).
func TestOOTSRecordsALPNGivesDoHVersions(t *testing.T) {
	server, ok := installSignal(t,
		pathOwner+` 300 IN SVCB 1 . oots="doh:50" alpn="dot,h2,h3" dohpath="/q{?dns}"`,
		pathOwner+` 300 IN SVCB 2 . alpn="doq"`)
	r := server.Signal().Received
	if !ok || r == nil || r.Source != "oots" || len(r.Weights) != 1 || r.Weights[core.TransportDoH] != 50 ||
		strings.Join(r.DoHHTTP, ",") != "h2,h3" {
		t.Errorf("received %+v: want oots doh:50 over h2 and h3, and nothing else", r)
	}
	server, _ = installSignal(t, pathOwner+` 300 IN SVCB 1 . oots="doh:50,dot:20" alpn="dot"`)
	if r := server.Signal().Received; r == nil || strings.Join(r.DoHHTTP, ",") != "h2" || r.DoHPath != "" {
		t.Errorf("received %+v: want doh over h2 at the default path", r)
	}
}

// DoH at a target names the target and goes to the endpoint's dohpath; the
// other transports carry neither.
func TestTargetDialNamesTheDoHService(t *testing.T) {
	target := cache.NewAuthServer(dohFront)
	ep := cache.Endpoint{Target: dohFront, DoHPath: "/q{?dns}"}
	if d := targetDial(target, "192.0.2.80", ep, core.TransportDoH); d.dohHost != dohFront || d.dohPath != "/q{?dns}" || !d.redirect {
		t.Errorf("DoH dial %+v", d)
	}
	if d := targetDial(target, "192.0.2.80", cache.Endpoint{Target: dohFront}, core.TransportDoT); d.dohHost != "" || d.dohPath != "" {
		t.Errorf("DoT dial %+v carries DoH fields", d)
	}
}

// dohClientFor keeps the shared client for an attempt that names no DoH
// service, and otherwise gives one client per service, with the name as the
// server name and Host (and the port in Host when it is not the default).
func TestDoHClientFor(t *testing.T) {
	base := core.NewDNSClient(core.TransportDoH, "443", nil)
	if c := dohClientFor(base, endpointDial{addr: "192.0.2.80"}); c != core.DNSClienter(base) {
		t.Error("an attempt that names no DoH service got another client")
	}
	d := endpointDial{addr: "192.0.2.80", dohHost: dohFront, dohPath: "/q{?dns}"}
	c, ok := dohClientFor(base, d).(*core.DNSClient)
	if !ok || c == base {
		t.Fatal("no client of its own for a named DoH service")
	}
	if c.DoHHost != "doh.front.test" || c.TLSConfig.ServerName != "doh.front.test" || c.DoHPath != "/q" {
		t.Errorf("client host %q server name %q path %q", c.DoHHost, c.TLSConfig.ServerName, c.DoHPath)
	}
	if again := dohClientFor(base, d); again != core.DNSClienter(c) {
		t.Error("a second attempt to the same service got a new client")
	}
	d.port = 8443
	if c, _ := dohClientFor(base, d).(*core.DNSClient); c == nil || c.DoHHost != "doh.front.test:8443" {
		t.Errorf("at port 8443: client %+v", c)
	}
	fake := core.NewFakeDNSClient(core.TransportDoH)
	if c := dohClientFor(fake, d); c != core.DNSClienter(fake) {
		t.Error("a client that is not a *core.DNSClient was replaced")
	}
}

// A malformed record (a mandatory list naming mandatory itself) rejects its
// whole RRset, as RFC 9460 section 2.2 has it: no signal from the valid
// record beside it, and no alias followed from an AliasMode record beside
// it.
func TestMalformedRecordRejectsTheRRset(t *testing.T) {
	bad := &dns.SVCB{Hdr: dns.RR_Header{Name: pathOwner, Rrtype: dns.TypeSVCB, Class: dns.ClassINET, Ttl: 300},
		Priority: 2, Target: ".", Value: []dns.SVCBKeyValue{
			&dns.SVCBMandatory{Code: []dns.SVCBKey{dns.SVCB_MANDATORY}},
			&dns.SVCBOots{Oots: []dns.SVCBOotsEntry{{Proto: "doq", Weight: 20}}}}}
	set := &svcbSignalSet{}
	set.add(mustRR(t, pathOwner+` 300 IN SVCB 1 . oots="dot:30"`).(*dns.SVCB))
	set.add(bad)
	set.via = cache.SignalViaLookup
	set.path = []cache.SignalHop{{Owner: pathOwner, State: cache.ValidationStateSecure}}
	server := cache.NewAuthServer(pathNS)
	if res := newTestImr(t).installSVCBSignal(server, set, notConfigured); res.installed {
		t.Errorf("a signal was installed from a malformed RRset: %v", server.GetTransportWeights())
	}

	set = &svcbSignalSet{}
	set.add(mustRR(t, pathOwner+` 300 IN SVCB 0 alias.example.`).(*dns.SVCB))
	set.add(bad)
	if set.alias || aliasTargetOf(set.rrs) != "" || hasAliasMode(set.rrs) {
		t.Errorf("an alias beside a malformed record would be followed: alias %v, target %q", set.alias, aliasTargetOf(set.rrs))
	}
}
