package xfr_test

import (
	"context"
	"fmt"
	"io"
	"log"
	"net"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	edns0 "github.com/johanix/tdns/v2/edns0"
	"github.com/johanix/tdns/v2/xfr"
	"github.com/miekg/dns"
)

// Two programs that have nothing but xfr: a primary that publishes a zone and a
// secondary that keeps a copy of it, over localhost sockets, everything signed.

const (
	zone    = "example."
	keyName = "xfr-test."
	secret  = "c2VjcmV0c2VjcmV0c2VjcmV0c2VjcmV0"
)

var (
	testKey = xfr.Key{Algorithm: dns.HmacSHA256, Secret: secret}
	keys    = new(xfr.Keys) // holds keyName
)

func init() { keys.Set(keyName, testKey) }

// sockets is one address listening on both UDP and TCP.
type sockets struct {
	addr string
	udp  net.PacketConn
	tcp  net.Listener
}

func listen(t *testing.T) sockets {
	t.Helper()
	for range 20 {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		pc, err := net.ListenPacket("udp", l.Addr().String())
		if err != nil {
			l.Close()
			continue
		}
		return sockets{addr: l.Addr().String(), udp: pc, tcp: l}
	}
	t.Fatal("no port free for both UDP and TCP")
	return sockets{}
}

// serve installs server on the sockets, as an embedding program would. wrap, if
// not nil, goes around the installed handler.
func serve(t *testing.T, s sockets, server *xfr.Server, wrap func(dns.Handler) dns.Handler) {
	t.Helper()
	for _, srv := range []*dns.Server{{PacketConn: s.udp}, {Listener: s.tcp}} {
		server.Install(srv)
		if wrap != nil {
			srv.Handler = wrap(srv.Handler)
		}
		started := make(chan struct{})
		srv.NotifyStartedFunc = func() { close(started) }
		go func() { _ = srv.ActivateAndServe() }()
		<-started
		t.Cleanup(func() { _ = srv.Shutdown() })
	}
}

// seen counts the requests a server got, by what they asked for.
type seen struct{ notify, soa, axfr, ixfr atomic.Int32 }

func (c *seen) wrap(h dns.Handler) dns.Handler {
	return dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		switch {
		case r.Opcode == dns.OpcodeNotify:
			c.notify.Add(1)
		case r.Question[0].Qtype == dns.TypeSOA:
			c.soa.Add(1)
		case r.Question[0].Qtype == dns.TypeAXFR:
			c.axfr.Add(1)
		case r.Question[0].Qtype == dns.TypeIXFR:
			c.ixfr.Add(1)
		}
		h.ServeDNS(w, r)
	})
}

func rrs(t *testing.T, text ...string) []dns.RR {
	t.Helper()
	var out []dns.RR
	for _, s := range text {
		rr, err := dns.NewRR(s)
		if err != nil {
			t.Fatalf("%q: %v", s, err)
		}
		out = append(out, rr)
	}
	return out
}

type update struct {
	snap    *xfr.Snapshot
	changed []string
}

func addresses(snap *xfr.Snapshot, name string) []string {
	owner := snap.Owner(name)
	if owner == nil {
		return nil
	}
	var out []string
	for _, rr := range owner.RRtypes.GetOnlyRRSet(dns.TypeA).RRs {
		out = append(out, rr.(*dns.A).A.String())
	}
	return out
}

func wait(t *testing.T, ch <-chan update, what string) update {
	t.Helper()
	select {
	case u := <-ch:
		return u
	case <-time.After(10 * time.Second):
		t.Fatalf("timed out waiting for %s", what)
		return update{}
	}
}

// axfrRecords asks for the zone, signed with secret unless it is "", and
// returns how many records came.
func axfrRecords(addr, secret string) int {
	m := new(dns.Msg)
	m.SetAxfr(zone)
	tr := new(dns.Transfer)
	if secret != "" {
		m.SetTsig(keyName, dns.HmacSHA256, 300, time.Now().Unix())
		tr.TsigSecret = map[string]string{keyName: secret}
	}
	ch, err := tr.In(m, addr)
	if err != nil {
		return 0
	}
	n := 0
	for env := range ch {
		if env.Error == nil {
			n += len(env.RR)
		}
	}
	return n
}

// The Server keeps copies of its own: a caller may reuse its slices for the next
// zone without changing one it has added.
func TestAddZoneCopiesPeersAndSources(t *testing.T) {
	const pin = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	s := xfr.NewServer(xfr.ServerConfig{Security: keys, Logger: log.New(io.Discard, "", 0)})
	peers := []xfr.PeerConf{{Addr: "192.0.2.1", Key: xfr.NOKEY, Transport: "dot", TLSAuth: "pin", Pins: []string{pin}}}
	sources := []string{"192.0.2.10"}
	z, err := s.AddZone(xfr.ZoneConfig{Name: zone, Upstreams: peers, Notify: peers, Sources: sources})
	if err != nil {
		t.Fatal(err)
	}
	peers[0].Pins[0], sources[0] = "changed", "192.0.2.99"
	for what, got := range map[string]string{"upstream": z.Upstreams[0].Pins[0], "notify target": z.Notify[0].Pins[0]} {
		if got != pin {
			t.Errorf("the %s's pin changed with the caller's: %q", what, got)
		}
	}
	if got, _ := z.NotifySources(); len(got) != 1 || got[0] != "192.0.2.10" {
		t.Errorf("the source addresses changed with the caller's: %v", got)
	}
}

// A Server given no Tsig, and a Security that is not *Keys, must not take a
// signature on trust.
func TestServerWithoutTsigRejectsSignedRequests(t *testing.T) {
	sock := listen(t)
	own := struct{ xfr.Security }{keys}
	s := xfr.NewServer(xfr.ServerConfig{Security: own, Logger: log.New(io.Discard, "", 0)})
	z, err := s.AddZone(xfr.ZoneConfig{Name: zone, Downstreams: []xfr.AclEntry{{Prefix: "127.0.0.1/32", Key: keyName}}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := z.Publish(rrs(t, "example. 3600 IN SOA ns.example. host.example. 1 3600 600 86400 300")); err != nil {
		t.Fatal(err)
	}
	serve(t, sock, s, nil)
	if n := axfrRecords(sock.addr, secret); n != 0 {
		t.Errorf("a signed AXFR got %d records", n)
	}

	if _, err := s.AddZone(xfr.ZoneConfig{Name: "other.", Downstreams: []xfr.AclEntry{{Prefix: "127.0.0.1/32"}}}); err == nil {
		t.Error("an ACL entry without a key was accepted")
	}
}

func TestPrimaryAndSecondary(t *testing.T) {
	quiet := log.New(io.Discard, "", 0)
	primarySock, secondarySock := listen(t), listen(t)
	acl := []xfr.AclEntry{{Prefix: "127.0.0.1/32", Key: keyName}}
	store := xfr.FileSerials{Dir: t.TempDir()}

	primary := xfr.NewServer(xfr.ServerConfig{Security: keys, Serials: store, Logger: quiet})
	pz, err := primary.AddZone(xfr.ZoneConfig{
		Name:        zone,
		Notify:      []xfr.PeerConf{{Addr: secondarySock.addr, Key: keyName}},
		Downstreams: acl,
	})
	if err != nil {
		t.Fatal(err)
	}

	updates := make(chan update, 4)
	secondary := xfr.NewServer(xfr.ServerConfig{Security: keys, Logger: quiet})
	sz, err := secondary.AddZone(xfr.ZoneConfig{
		Name:        zone,
		Upstreams:   []xfr.PeerConf{{Addr: primarySock.addr, Key: keyName}},
		AllowNotify: acl,
		OnUpdate:    func(s *xfr.Snapshot, changed []string) { updates <- update{s, changed} },
	})
	if err != nil {
		t.Fatal(err)
	}

	var atPrimary, atSecondary seen
	serve(t, primarySock, primary, atPrimary.wrap)
	serve(t, secondarySock, secondary, atSecondary.wrap)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{}, 2)
	for _, s := range []*xfr.Server{primary, secondary} {
		go func() { _ = s.Run(ctx); done <- struct{}{} }()
	}
	t.Cleanup(func() { cancel(); <-done; <-done })

	// The secondary's first look finds nothing published; from then on only a
	// NOTIFY would make it look again soon.
	for deadline := time.Now().Add(5 * time.Second); sz.Status().Err == nil; {
		if time.Now().After(deadline) {
			t.Fatal("the secondary's first look did not fail")
		}
		time.Sleep(10 * time.Millisecond)
	}

	soa := "example. 3600 IN SOA ns.example. host.example. 100 3600 600 86400 300"
	ns := "example. 3600 IN NS ns.example."
	first, err := pz.Publish(rrs(t, soa, ns, "a.example. 60 IN A 192.0.2.1", "gone.example. 60 IN A 192.0.2.9"))
	if err != nil {
		t.Fatal(err)
	}
	if first != 100 {
		t.Errorf("first serial %d, want the SOA's 100", first)
	}

	u := wait(t, updates, "the first copy")
	if u.changed != nil || u.snap.Serial != first {
		t.Errorf("first copy: changed=%v serial=%d, want a full transfer at %d", u.changed, u.snap.Serial, first)
	}
	if got := addresses(u.snap, "a.example."); len(got) != 1 || got[0] != "192.0.2.1" {
		t.Errorf("a.example. is %v", got)
	}
	if n, a, i := atSecondary.notify.Load(), atPrimary.axfr.Load(), atPrimary.ixfr.Load(); n != 1 || a != 1 || i != 0 {
		t.Errorf("after the first publish: %d NOTIFY, %d AXFR, %d IXFR, want 1, 1, 0", n, a, i)
	}

	// The same input again, its SOA serial unchanged: the serial moves on.
	second, err := pz.Publish(rrs(t, soa, ns, "a.example. 60 IN A 192.0.2.2", "new.example. 60 IN A 192.0.2.3"))
	if err != nil {
		t.Fatal(err)
	}
	if second != first+1 {
		t.Errorf("second serial %d, want %d", second, first+1)
	}

	u = wait(t, updates, "the change")
	if u.changed == nil || u.snap.Serial != second {
		t.Errorf("change: changed=%v serial=%d, want a delta at %d", u.changed, u.snap.Serial, second)
	}
	// The owners the delta reached, the one it emptied included, and the apex
	// for its SOA.
	if want := []string{"a.example.", "example.", "gone.example.", "new.example."}; !slices.Equal(u.changed, want) {
		t.Errorf("changed owners %v, want %v", u.changed, want)
	}
	if got := addresses(u.snap, "a.example."); len(got) != 1 || got[0] != "192.0.2.2" {
		t.Errorf("a.example. is %v", got)
	}
	if got := addresses(u.snap, "new.example."); len(got) != 1 {
		t.Errorf("new.example. is %v", got)
	}
	if u.snap.Owner("gone.example.") != nil {
		t.Error("gone.example. is still there")
	}
	if a, i := atPrimary.axfr.Load(), atPrimary.ixfr.Load(); a != 1 || i != 1 {
		t.Errorf("after the change: %d AXFR, %d IXFR, want 1 and 1", a, i)
	}
	if s := sz.Snapshot(); s == nil || s.Serial != second {
		t.Error("the secondary is not serving the new version")
	}
	// Nobody may transfer from the secondary, so it keeps no IXFR history.
	if n := len(u.snap.IxfrChain); n != 0 {
		t.Errorf("the secondary kept %d links of IXFR history", n)
	}

	// The saved serial survives a restart of the primary.
	if last, ok, err := store.Load(zone); err != nil || !ok || last != second {
		t.Errorf("saved serial %d (%v, %v), want %d", last, ok, err, second)
	}

	// Without the key there is no transfer, and nothing but the zone's SOA and
	// transfers is answered at all.
	if n := axfrRecords(primarySock.addr, ""); n != 0 {
		t.Errorf("an unsigned AXFR got %d records", n)
	}
	if n := axfrRecords(primarySock.addr, "d3Jvbmd3cm9uZ3dyb25nd3Jvbmc="); n != 0 {
		t.Errorf("an AXFR signed with the wrong secret got %d records", n)
	}
	query := new(dns.Msg)
	query.SetQuestion("a.example.", dns.TypeA)
	resp, err := dns.Exchange(query, primarySock.addr)
	if err != nil || resp.Rcode != dns.RcodeRefused {
		t.Errorf("an A query: %v, %v; want REFUSED", resp, err)
	}
}

// run runs server until the test ends.
func run(t *testing.T, server *xfr.Server) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = server.Run(ctx); close(done) }()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Error("Run did not return")
		}
	})
}

func soaRcode(t *testing.T, addr string) int {
	t.Helper()
	q := new(dns.Msg)
	q.SetQuestion(zone, dns.TypeSOA)
	resp, err := dns.Exchange(q, addr)
	if err != nil {
		t.Fatalf("SOA query to %s: %v", addr, err)
	}
	return resp.Rcode
}

func TestAddAndRemoveWhileRunning(t *testing.T) {
	quiet := log.New(io.Discard, "", 0)
	primarySock, secondarySock := listen(t), listen(t)
	acl := []xfr.AclEntry{{Prefix: "127.0.0.1/32", Key: keyName}}
	primary := xfr.NewServer(xfr.ServerConfig{Security: keys, Tsig: keys.Provider(), Serials: xfr.FileSerials{Dir: t.TempDir()}, Logger: quiet})
	secondary := xfr.NewServer(xfr.ServerConfig{Security: keys, Tsig: keys.Provider(), Logger: quiet})
	serve(t, primarySock, primary, nil)
	serve(t, secondarySock, secondary, nil)
	run(t, primary)
	run(t, secondary)

	primaryZone := xfr.ZoneConfig{Name: zone, Notify: []xfr.PeerConf{{Addr: secondarySock.addr, Key: keyName}}, Downstreams: acl}
	pz, err := primary.AddZone(primaryZone)
	if err != nil {
		t.Fatal(err)
	}
	version := rrs(t, "example. 3600 IN SOA ns.example. host.example. 100 3600 600 86400 300",
		"example. 3600 IN NS ns.example.", "a.example. 60 IN A 192.0.2.1")
	first, err := pz.Publish(version)
	if err != nil {
		t.Fatal(err)
	}

	// OnUpdate of the first copy stays until released.
	updates := make(chan update, 8)
	release := make(chan struct{})
	secondaryZone := xfr.ZoneConfig{
		Name:        zone,
		Upstreams:   []xfr.PeerConf{{Addr: primarySock.addr, Key: keyName}},
		AllowNotify: acl,
		OnUpdate: func(s *xfr.Snapshot, changed []string) {
			updates <- update{s, changed}
			<-release
		},
	}
	// Added while Run runs, and pulled with no NOTIFY to prompt it.
	if _, err := secondary.AddZone(secondaryZone); err != nil {
		t.Fatal(err)
	}
	if u := wait(t, updates, "the added zone's first copy"); u.snap.Serial != first {
		t.Errorf("first copy at %d, want %d", u.snap.Serial, first)
	}

	removed := make(chan error, 1)
	go func() { removed <- secondary.RemoveZone("EXAMPLE") }()
	// The removal has begun once the zone is no longer answered for.
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		rcode := soaRcode(t, secondarySock.addr)
		if rcode == dns.RcodeRefused {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("SOA of a zone being removed: %s, want REFUSED", dns.RcodeToString[rcode])
		}
	}
	select {
	case <-removed:
		t.Fatal("RemoveZone returned while OnUpdate was running")
	case <-time.After(200 * time.Millisecond):
	}
	// The name stays taken until the removal is over.
	if _, err := secondary.AddZone(secondaryZone); err == nil {
		t.Error("the zone was added again while it was being removed")
	}
	close(release)
	select {
	case err := <-removed:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("RemoveZone did not return")
	}
	if rcode := soaRcode(t, secondarySock.addr); rcode != dns.RcodeRefused {
		t.Errorf("SOA of the removed zone: %s, want REFUSED", dns.RcodeToString[rcode])
	}
	if err := secondary.RemoveZone(zone); err == nil {
		t.Error("removing a zone twice was not an error")
	}
	second, err := pz.Publish(version)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case u := <-updates:
		t.Errorf("an update for a removed zone, serial %d", u.snap.Serial)
	case <-time.After(300 * time.Millisecond):
	}

	// Added again, it starts from nothing.
	if _, err := secondary.AddZone(secondaryZone); err != nil {
		t.Fatal(err)
	}
	if u := wait(t, updates, "the copy of the zone added again"); u.changed != nil || u.snap.Serial != second {
		t.Errorf("added again: changed=%v serial=%d, want a full transfer at %d", u.changed, u.snap.Serial, second)
	}

	if err := primary.RemoveZone(zone); err != nil {
		t.Fatal(err)
	}
	if _, err := pz.Publish(version); err == nil {
		t.Error("a removed zone accepted a new version")
	}
	// Only a send still on the wire may be listed.
	for _, s := range pz.NotifyStatus() {
		if s.State != "sending" {
			t.Errorf("NOTIFY state left after removal: %+v", s)
		}
	}
	if n := axfrRecords(primarySock.addr, secret); n != 0 {
		t.Errorf("an AXFR of the removed zone got %d records", n)
	}
	// The saved serial stays: the zone added again moves on from it. Nobody to
	// NOTIFY, so that no send outlives the test.
	primaryZone.Notify = nil
	again, err := primary.AddZone(primaryZone)
	if err != nil {
		t.Fatal(err)
	}
	third, err := again.Publish(version)
	if err != nil {
		t.Fatal(err)
	}
	if third != second+1 {
		t.Errorf("serial after adding again %d, want %d", third, second+1)
	}
}

// An upstream that never answers must not hold RemoveZone for the probe's five
// seconds.
func TestRemoveZoneAbandonsWhatIsUnderWay(t *testing.T) {
	silent, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { silent.Close() })

	s := xfr.NewServer(xfr.ServerConfig{Logger: log.New(io.Discard, "", 0)})
	run(t, s)
	if _, err := s.AddZone(xfr.ZoneConfig{Name: zone, Upstreams: []xfr.PeerConf{{Addr: silent.LocalAddr().String()}}}); err != nil {
		t.Fatal(err)
	}
	if err := silent.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := silent.ReadFrom(make([]byte, 512)); err != nil {
		t.Fatalf("the zone never asked its upstream: %v", err)
	}

	start := time.Now()
	if err := s.RemoveZone(zone); err != nil {
		t.Fatal(err)
	}
	if took := time.Since(start); took > time.Second {
		t.Errorf("RemoveZone took %v", took)
	}
}

// A transfer that stalls is abandoned by RemoveZone, and not tried again another
// way.
func TestRemoveZoneAbandonsATransfer(t *testing.T) {
	for _, stallOn := range []uint16{dns.TypeAXFR, dns.TypeIXFR} {
		t.Run(dns.TypeToString[stallOn], func(t *testing.T) {
			// REFRESH 1: the second look needs no NOTIFY.
			older := rrs(t, "example. 3600 IN SOA ns.example. host.example. 100 1 1 86400 300", "example. 3600 IN NS ns.example.")
			newer := rrs(t, "example. 3600 IN SOA ns.example. host.example. 101 1 1 86400 300")[0]
			stalled, release := make(chan struct{}, 1), make(chan struct{})
			var copied atomic.Bool
			var axfrs atomic.Int32
			upstream := dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
				qtype := r.Question[0].Qtype
				if qtype == dns.TypeAXFR {
					axfrs.Add(1)
				}
				m := new(dns.Msg)
				m.SetReply(r)
				m.Authoritative = true
				switch {
				case qtype == stallOn:
					m.Answer = []dns.RR{newer, older[1]} // a start, and no end
					_ = w.WriteMsg(m)
					stalled <- struct{}{}
					<-release
					return
				case qtype == dns.TypeAXFR:
					m.Answer = []dns.RR{older[0], older[1], older[0]}
					copied.Store(true)
				case copied.Load():
					m.Answer = []dns.RR{newer}
				default:
					m.Answer = older[:1]
				}
				_ = w.WriteMsg(m)
			})

			quiet := log.New(io.Discard, "", 0)
			sock := listen(t)
			serve(t, sock, xfr.NewServer(xfr.ServerConfig{Logger: quiet}), func(dns.Handler) dns.Handler { return upstream })
			t.Cleanup(func() { close(release) }) // runs before the shutdowns, which wait for the handler

			s := xfr.NewServer(xfr.ServerConfig{Logger: quiet, Timing: xfr.Timing{MinRefresh: 1}})
			run(t, s)
			if _, err := s.AddZone(xfr.ZoneConfig{Name: zone, Upstreams: []xfr.PeerConf{{Addr: sock.addr}}}); err != nil {
				t.Fatal(err)
			}
			select {
			case <-stalled:
			case <-time.After(10 * time.Second):
				t.Fatal("the transfer never started")
			}

			start := time.Now()
			if err := s.RemoveZone(zone); err != nil {
				t.Fatal(err)
			}
			if took := time.Since(start); took > time.Second {
				t.Errorf("RemoveZone took %v", took)
			}
			time.Sleep(200 * time.Millisecond) // long enough for another request to arrive
			if n := axfrs.Load(); n != 1 {
				t.Errorf("%d AXFR requests, want 1", n)
			}
		})
	}
}

// Servers running with no keys take them later, and a zone added then can use
// them.
func TestKeySetWhileRunning(t *testing.T) {
	quiet := log.New(io.Discard, "", 0)
	primarySock := listen(t)
	primaryKeys, secondaryKeys := new(xfr.Keys), new(xfr.Keys)
	primary := xfr.NewServer(xfr.ServerConfig{Security: primaryKeys, Logger: quiet})
	secondary := xfr.NewServer(xfr.ServerConfig{Security: secondaryKeys, Logger: quiet})
	serve(t, primarySock, primary, nil)
	run(t, primary)
	run(t, secondary)

	primaryZone := xfr.ZoneConfig{Name: zone, Downstreams: []xfr.AclEntry{{Prefix: "127.0.0.1/32", Key: keyName}}}
	if _, err := primary.AddZone(primaryZone); err == nil {
		t.Fatal("a zone naming a key not yet set was added")
	}
	primaryKeys.Set(keyName, testKey)
	secondaryKeys.Set(keyName, testKey)
	pz, err := primary.AddZone(primaryZone)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pz.Publish(rrs(t, "example. 3600 IN SOA ns.example. host.example. 100 3600 600 86400 300")); err != nil {
		t.Fatal(err)
	}
	updates := make(chan update, 1)
	if _, err := secondary.AddZone(xfr.ZoneConfig{
		Name:      zone,
		Upstreams: []xfr.PeerConf{{Addr: primarySock.addr, Key: keyName}},
		OnUpdate:  func(s *xfr.Snapshot, changed []string) { updates <- update{s, changed} },
	}); err != nil {
		t.Fatal(err)
	}
	wait(t, updates, "the copy signed with the new key")

	primaryKeys.Delete(keyName)
	if n := axfrRecords(primarySock.addr, secret); n != 0 {
		t.Errorf("an AXFR signed with a deleted key got %d records", n)
	}
}

func TestAddZoneChecksKeyNames(t *testing.T) {
	s := xfr.NewServer(xfr.ServerConfig{Security: keys, Logger: log.New(io.Discard, "", 0)})
	peer := []xfr.PeerConf{{Addr: "192.0.2.1", Key: "mistyped."}}
	acl := []xfr.AclEntry{{Prefix: "192.0.2.1/32", Key: "mistyped."}}
	for what, conf := range map[string]xfr.ZoneConfig{
		"upstream":     {Name: zone, Upstreams: peer},
		"notify":       {Name: zone, Notify: peer},
		"allow-notify": {Name: zone, AllowNotify: acl},
		"downstream":   {Name: zone, Downstreams: acl},
	} {
		if _, err := s.AddZone(conf); err == nil || !strings.Contains(err.Error(), "mistyped.") {
			t.Errorf("%s: %v, want an error naming the key", what, err)
		}
	}
	// NOKEY and BLOCKED are not the names of keys.
	if _, err := s.AddZone(xfr.ZoneConfig{Name: zone, Downstreams: []xfr.AclEntry{
		{Prefix: "192.0.2.1/32", Key: xfr.NOKEY}, {Prefix: "192.0.2.2/32", Key: xfr.BLOCKED},
	}}); err != nil {
		t.Error(err)
	}
}

// The one-shot AxfrIn needs neither a Logger, a ZoneStore nor a Security, and
// what it cannot do is an error.
func TestAxfrInOnABareZone(t *testing.T) {
	sock := listen(t)
	s := xfr.NewServer(xfr.ServerConfig{Logger: log.New(io.Discard, "", 0)})
	z, err := s.AddZone(xfr.ZoneConfig{Name: zone, Downstreams: []xfr.AclEntry{{Prefix: "127.0.0.1/32", Key: xfr.NOKEY}}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := z.Publish(rrs(t, "example. 3600 IN SOA ns.example. host.example. 100 3600 600 86400 300")); err != nil {
		t.Fatal(err)
	}
	serve(t, sock, s, nil)

	ctx := context.Background()
	up := xfr.PeerConf{Addr: sock.addr}
	if serial, records, err := (&xfr.Zone{ZoneName: zone}).AxfrIn(ctx, up, xfr.Inbound{}); err != nil || serial != 100 || records != 1 {
		t.Errorf("a bare Zone: serial %d, %d records, %v; want serial 100, its SOA alone", serial, records, err)
	}
	for what, c := range map[string]struct {
		zone xfr.Zone
		up   xfr.PeerConf
	}{
		"a store that keeps no records": {xfr.Zone{ZoneName: zone, ZoneStore: xfr.XfrZone}, up},
		"a refused transfer":            {xfr.Zone{ZoneName: "other."}, up},
		"nothing listening":             {xfr.Zone{ZoneName: zone}, xfr.PeerConf{Addr: "127.0.0.1:1"}},
	} {
		if _, _, err := c.zone.AxfrIn(ctx, c.up, xfr.Inbound{}); err == nil {
			t.Errorf("%s: no error", what)
		}
	}
}

// A secondary says why it has no copy, that it has one, that the copy expired and
// that it is back.
func TestZoneStatusAndExpiry(t *testing.T) {
	xfr.ShortenExpireMargin(t, 5*time.Second)
	// EXPIRE falls between two retries: it is reported without waiting for the
	// next one.
	const soa = "example. 3600 IN SOA ns.example. host.example. 100 1 4 10 300"
	quiet := log.New(io.Discard, "", 0)
	sock := listen(t)
	primary := xfr.NewServer(xfr.ServerConfig{Logger: quiet})
	conf := xfr.ZoneConfig{Name: zone, Downstreams: []xfr.AclEntry{{Prefix: "127.0.0.1/32", Key: xfr.NOKEY}}}
	serve(t, sock, primary, nil)

	events := make(chan xfr.ZoneStatus, 16)
	secondary := xfr.NewServer(xfr.ServerConfig{Logger: quiet, Timing: xfr.Timing{MinRefresh: 1}})
	z, err := secondary.AddZone(xfr.ZoneConfig{Name: zone, Upstreams: []xfr.PeerConf{{Addr: sock.addr}},
		OnStatus: func(st xfr.ZoneStatus) { events <- st }})
	if err != nil {
		t.Fatal(err)
	}
	if st := z.Status(); st.State != xfr.ZoneUnloaded || st.Err != nil || st.Zone != zone {
		t.Errorf("before Run: %+v", st)
	}
	next := func(what string, state xfr.ZoneState, errText string) xfr.ZoneStatus {
		t.Helper()
		select {
		case st := <-events:
			if st.State != state || (errText == "") != (st.Err == nil) || (errText != "" && !strings.Contains(st.Err.Error(), errText)) {
				t.Fatalf("%s: state %s, err %v", what, st.State, st.Err)
			}
			return st
		case <-time.After(15 * time.Second):
			t.Fatalf("no event: %s", what)
			return xfr.ZoneStatus{}
		}
	}

	// The primary has no such zone yet.
	run(t, secondary)
	next("refused", xfr.ZoneUnloaded, "REFUSED")

	publish := func() {
		t.Helper()
		p, err := primary.AddZone(conf)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := p.Publish(rrs(t, soa)); err != nil {
			t.Fatal(err)
		}
	}
	// Do not sit out the wait before the next round.
	nsock := listen(t)
	serve(t, nsock, secondary, nil)
	wake := func() {
		t.Helper()
		notify := new(dns.Msg)
		notify.SetNotify(zone)
		if _, _, err := new(dns.Client).Exchange(notify, nsock.addr); err != nil {
			t.Fatal(err)
		}
	}
	publish()
	wake()
	loaded := next("loaded", xfr.ZoneCurrent, "")
	if loaded.Serial != 100 || loaded.Expires.Sub(loaded.Confirmed) != 10*time.Second || !loaded.Next.After(loaded.Checked) {
		t.Errorf("loaded: %+v", loaded)
	}

	if err := primary.RemoveZone(zone); err != nil {
		t.Fatal(err)
	}
	next("failing", xfr.ZoneCurrent, "REFUSED")
	gone := next("expired", xfr.ZoneExpired, "REFUSED")
	if late := time.Since(gone.Expires); z.Snapshot() != nil || late < 0 || late > time.Second {
		t.Errorf("expired: snapshot %v, expires %v", z.Snapshot(), gone.Expires)
	}

	publish()
	wake()
	next("back", xfr.ZoneCurrent, "")
	if z.Snapshot() == nil {
		t.Error("back, but no snapshot")
	}
	select {
	case st := <-events:
		t.Errorf("an event with nothing changed: %+v", st)
	case <-time.After(2500 * time.Millisecond):
	}
}

// A transfer that does not end is cut off at TransferTimeout, and a zone never
// loaded is tried again after FirstRetry.
func TestTransferDeadlineAndFirstRetry(t *testing.T) {
	soa := rrs(t, "example. 3600 IN SOA ns.example. host.example. 100 3600 600 86400 300")[0]
	stalled, release := make(chan struct{}, 8), make(chan struct{})
	upstream := dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		m.Authoritative = true
		m.Answer = []dns.RR{soa}
		_ = w.WriteMsg(m)
		if r.Question[0].Qtype == dns.TypeAXFR { // a start, and no end
			stalled <- struct{}{}
			<-release
		}
	})
	quiet := log.New(io.Discard, "", 0)
	sock := listen(t)
	serve(t, sock, xfr.NewServer(xfr.ServerConfig{Logger: quiet}), func(dns.Handler) dns.Handler { return upstream })
	t.Cleanup(func() { close(release) }) // runs before the shutdowns, which wait for the handler

	s := xfr.NewServer(xfr.ServerConfig{Logger: quiet,
		Timing: xfr.Timing{TransferTimeout: 300 * time.Millisecond, FirstRetry: time.Second}})
	failed := make(chan xfr.ZoneStatus, 8)
	run(t, s)
	if _, err := s.AddZone(xfr.ZoneConfig{Name: zone, Upstreams: []xfr.PeerConf{{Addr: sock.addr}},
		OnStatus: func(st xfr.ZoneStatus) { failed <- st }}); err != nil {
		t.Fatal(err)
	}
	wait := func(ch <-chan struct{}, what string) {
		t.Helper()
		select {
		case <-ch:
		case <-time.After(10 * time.Second):
			t.Fatal(what)
		}
	}

	wait(stalled, "the transfer never started")
	start := time.Now()
	select {
	case st := <-failed:
		// Well under the 2s the transfer's own read timeout would take.
		if took := time.Since(start); took > 1500*time.Millisecond || st.Err == nil || st.State != xfr.ZoneUnloaded {
			t.Errorf("after %v: state %s, err %v", took, st.State, st.Err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the transfer was not cut off")
	}
	wait(stalled, "not tried again after FirstRetry")
}

// The probe sees a newer serial and the transfer brings an older one (two
// servers behind one address, say): the copy held stays.
func TestSecondaryDoesNotStepBack(t *testing.T) {
	soa := func(serial int) dns.RR {
		return rrs(t, fmt.Sprintf("example. 3600 IN SOA ns.example. host.example. %d 1 1 86400 300", serial))[0]
	}
	ns := rrs(t, "example. 3600 IN NS ns.example.")[0]
	held, older, newer := soa(100), soa(99), soa(101)
	for what, ixfrAnswer := range map[string][]dns.RR{
		"a whole zone": {older, ns, older},
		"up to date":   {older},
	} {
		t.Run(what, func(t *testing.T) {
			var copied atomic.Bool
			var axfrs atomic.Int32
			upstream := dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
				m := new(dns.Msg)
				m.SetReply(r)
				m.Authoritative = true
				switch qtype := r.Question[0].Qtype; {
				case qtype == dns.TypeIXFR:
					m.Answer = ixfrAnswer
				case qtype == dns.TypeAXFR && !copied.Load():
					axfrs.Add(1)
					m.Answer = []dns.RR{held, ns, held}
					copied.Store(true)
				case qtype == dns.TypeAXFR:
					axfrs.Add(1)
					m.Answer = []dns.RR{older, ns, older}
				case copied.Load():
					m.Answer = []dns.RR{newer}
				default:
					m.Answer = []dns.RR{held}
				}
				_ = w.WriteMsg(m)
			})
			quiet := log.New(io.Discard, "", 0)
			sock := listen(t)
			serve(t, sock, xfr.NewServer(xfr.ServerConfig{Logger: quiet}), func(dns.Handler) dns.Handler { return upstream })

			s := xfr.NewServer(xfr.ServerConfig{Logger: quiet, Timing: xfr.Timing{MinRefresh: 1}})
			events := make(chan xfr.ZoneStatus, 8)
			run(t, s)
			z, err := s.AddZone(xfr.ZoneConfig{Name: zone, Upstreams: []xfr.PeerConf{{Addr: sock.addr}},
				OnStatus: func(st xfr.ZoneStatus) { events <- st }})
			if err != nil {
				t.Fatal(err)
			}
			for _, failing := range []bool{false, true} {
				select {
				case st := <-events:
					if st.Serial != 100 || (st.Err != nil) != failing {
						t.Fatalf("serial %d, err %v", st.Serial, st.Err)
					}
					if failing && !strings.Contains(st.Err.Error(), "older") {
						t.Errorf("err %v", st.Err)
					}
				case <-time.After(10 * time.Second):
					t.Fatalf("no event; the zone is at serial %d", z.Status().Serial)
				}
			}
			if n := axfrs.Load(); n != 1 {
				t.Errorf("%d AXFR requests, want only the first copy", n)
			}
		})
	}
}

// soaPrimary answers SOA and AXFR with the serial it is set to, and counts the
// SOA queries.
func soaPrimary(t *testing.T, expire int, serial, asked *atomic.Int32) xfr.PeerConf {
	t.Helper()
	ns := rrs(t, "example. 3600 IN NS ns.example.")[0]
	h := dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		soa, err := dns.NewRR(fmt.Sprintf("example. 3600 IN SOA ns.example. host.example. %d 1 1 %d 300", serial.Load(), expire))
		if err != nil {
			panic(err)
		}
		m := new(dns.Msg)
		m.SetReply(r)
		m.Authoritative = true
		if r.Question[0].Qtype == dns.TypeAXFR {
			m.Answer = []dns.RR{soa, ns, soa}
		} else {
			m.Answer = []dns.RR{soa}
			asked.Add(1)
		}
		_ = w.WriteMsg(m)
	})
	sock := listen(t)
	serve(t, sock, xfr.NewServer(xfr.ServerConfig{Logger: log.New(io.Discard, "", 0)}), func(dns.Handler) dns.Handler { return h })
	return xfr.PeerConf{Addr: sock.addr}
}

// secondaryOf runs a secondary of the upstreams. next returns its next status
// event.
func secondaryOf(t *testing.T, upstreams ...xfr.PeerConf) (z *xfr.Served, next func(what string) xfr.ZoneStatus) {
	t.Helper()
	s := xfr.NewServer(xfr.ServerConfig{Logger: log.New(io.Discard, "", 0), Timing: xfr.Timing{MinRefresh: 1}})
	events := make(chan xfr.ZoneStatus, 16)
	run(t, s)
	z, err := s.AddZone(xfr.ZoneConfig{Name: zone, Upstreams: upstreams,
		OnStatus: func(st xfr.ZoneStatus) { events <- st }})
	if err != nil {
		t.Fatal(err)
	}
	return z, func(what string) xfr.ZoneStatus {
		t.Helper()
		select {
		case st := <-events:
			return st
		case <-time.After(10 * time.Second):
			t.Fatalf("no event: %s", what)
			return xfr.ZoneStatus{}
		}
	}
}

// Only the serial held, or a newer one, confirms a copy. An upstream that has
// gone back does not renew it, and the next one is asked.
func TestSecondaryIsNotConfirmedByAnOlderSerial(t *testing.T) {
	for what, second := range map[string]bool{"alone": false, "before a current one": true} {
		t.Run(what, func(t *testing.T) {
			var first, current, asked, askedCurrent atomic.Int32
			first.Store(100)
			current.Store(100)
			upstreams := []xfr.PeerConf{soaPrimary(t, 86400, &first, &asked)}
			if second {
				upstreams = append(upstreams, soaPrimary(t, 86400, &current, &askedCurrent))
			}
			z, next := secondaryOf(t, upstreams...)
			if st := next("loaded"); st.Serial != 100 || st.Err != nil {
				t.Fatalf("serial %d, err %v", st.Serial, st.Err)
			}
			first.Store(99)

			if !second {
				if st := next("a round with an older serial"); st.Err == nil || !strings.Contains(st.Err.Error(), "older") {
					t.Errorf("err %v", st.Err)
				}
				return
			}
			confirmed := z.Status().Confirmed
			for end := time.Now().Add(10 * time.Second); askedCurrent.Load() == 0 || !z.Status().Confirmed.After(confirmed); time.Sleep(20 * time.Millisecond) {
				if time.Now().After(end) {
					t.Fatalf("not confirmed by the current upstream, asked %d times", askedCurrent.Load())
				}
			}
			if st := z.Status(); st.Err != nil {
				t.Errorf("err %v", st.Err)
			}
		})
	}
}

// Past EXPIRE the copy stands for nothing, so what an upstream has then is
// taken, older or not: a primary restored from a backup does not leave its
// secondaries dark.
func TestExpiredCopyIsReplacedByAnOlderSerial(t *testing.T) {
	xfr.ShortenExpireMargin(t, 5*time.Second)
	var serial, asked atomic.Int32
	serial.Store(100)
	z, next := secondaryOf(t, soaPrimary(t, 4, &serial, &asked))
	next("loaded")
	serial.Store(99)

	expired := false
	for {
		st := next("the older zone")
		if st.State == xfr.ZoneExpired {
			expired = true
		}
		if st.Serial == 99 {
			break
		}
	}
	if !expired {
		t.Error("the older zone was taken before the copy expired")
	}
	if snap := z.Snapshot(); snap == nil || snap.Serial != 99 {
		t.Errorf("serving %v, want serial 99", snap)
	}
}

// A copy that expires while a round is on, and that the round then confirms, is
// reported expired and back: the zone did not answer in between.
func TestExpiryDuringARoundIsReported(t *testing.T) {
	xfr.ShortenExpireMargin(t, time.Second)
	soa := rrs(t, "example. 3600 IN SOA ns.example. host.example. 100 1 1 1 300")[0]
	ns := rrs(t, "example. 3600 IN NS ns.example.")[0]
	var probes atomic.Int32
	upstream := dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		m.Authoritative = true
		m.Answer = []dns.RR{soa}
		if r.Question[0].Qtype != dns.TypeSOA {
			m.Answer = []dns.RR{soa, ns, soa}
		} else if probes.Add(1) == 2 {
			time.Sleep(3500 * time.Millisecond) // past the expiry, within the probe's budget
		}
		_ = w.WriteMsg(m)
	})
	sock := listen(t)
	serve(t, sock, xfr.NewServer(xfr.ServerConfig{Logger: log.New(io.Discard, "", 0)}), func(dns.Handler) dns.Handler { return upstream })

	_, next := secondaryOf(t, xfr.PeerConf{Addr: sock.addr})
	for _, want := range []xfr.ZoneState{xfr.ZoneCurrent, xfr.ZoneExpired, xfr.ZoneCurrent} {
		if st := next(want.String()); st.State != want {
			t.Fatalf("state %s, want %s", st.State, want)
		}
	}
}

// A transfer that does not go past the copy held leaves that copy in place,
// whatever serial the probe saw.
func TestTransferAtTheHeldSerialKeepsTheCopy(t *testing.T) {
	soa := func(serial int) dns.RR {
		return rrs(t, fmt.Sprintf("example. 3600 IN SOA ns.example. host.example. %d 1 1 86400 300", serial))[0]
	}
	held, newer := soa(100), soa(101)
	ns := rrs(t, "example. 3600 IN NS ns.example.")[0]
	first, other := rrs(t, "www.example. 60 IN A 192.0.2.1")[0], rrs(t, "www.example. 60 IN A 192.0.2.2")[0]
	for what, refuseIxfr := range map[string]bool{"a whole zone to IXFR": false, "AXFR": true} {
		t.Run(what, func(t *testing.T) {
			var copied atomic.Bool
			var pulls, updates atomic.Int32
			upstream := dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
				m := new(dns.Msg)
				m.SetReply(r)
				m.Authoritative = true
				switch qtype := r.Question[0].Qtype; {
				case qtype == dns.TypeAXFR && !copied.Load():
					m.Answer = []dns.RR{held, ns, first, held}
					copied.Store(true)
				case qtype == dns.TypeIXFR && refuseIxfr:
					pulls.Add(1)
					m.Rcode = dns.RcodeRefused
				case qtype == dns.TypeIXFR, qtype == dns.TypeAXFR:
					pulls.Add(1)
					m.Answer = []dns.RR{held, ns, other, held}
				case copied.Load():
					m.Answer = []dns.RR{newer}
				default:
					m.Answer = []dns.RR{held}
				}
				_ = w.WriteMsg(m)
			})
			quiet := log.New(io.Discard, "", 0)
			sock := listen(t)
			serve(t, sock, xfr.NewServer(xfr.ServerConfig{Logger: quiet}), func(dns.Handler) dns.Handler { return upstream })

			s := xfr.NewServer(xfr.ServerConfig{Logger: quiet, Timing: xfr.Timing{MinRefresh: 1}})
			run(t, s)
			z, err := s.AddZone(xfr.ZoneConfig{Name: zone, Upstreams: []xfr.PeerConf{{Addr: sock.addr}},
				OnUpdate: func(*xfr.Snapshot, []string) { updates.Add(1) }})
			if err != nil {
				t.Fatal(err)
			}
			// The third pull means a whole round has gone by.
			for end := time.Now().Add(15 * time.Second); pulls.Load() < 3; time.Sleep(20 * time.Millisecond) {
				if time.Now().After(end) {
					t.Fatalf("%d pulls", pulls.Load())
				}
			}
			if got := addresses(z.Snapshot(), "www.example."); len(got) != 1 || got[0] != "192.0.2.1" {
				t.Errorf("www.example. is %v under the held serial, want the first copy's", got)
			}
			if n := updates.Load(); n != 1 {
				t.Errorf("%d updates, want the first copy only", n)
			}
		})
	}
}

// An upstream given by name may NOTIFY from the addresses it resolves to, with
// AllowNotify left empty.
func TestNotifyFromAnUpstreamGivenByName(t *testing.T) {
	var serial, asked atomic.Int32
	serial.Store(100)
	up := soaPrimary(t, 86400, &serial, &asked)
	_, port, err := net.SplitHostPort(up.Addr)
	if err != nil {
		t.Fatal(err)
	}
	secondary := xfr.NewServer(xfr.ServerConfig{Logger: log.New(io.Discard, "", 0)})
	if _, err := secondary.AddZone(xfr.ZoneConfig{Name: zone, Upstreams: []xfr.PeerConf{{Addr: "localhost:" + port}}}); err != nil {
		t.Fatal(err)
	}
	nsock := listen(t)
	serve(t, nsock, secondary, nil)
	run(t, secondary)

	notify := new(dns.Msg)
	notify.SetNotify(zone)
	for end := time.Now().Add(5 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		r, _, err := new(dns.Client).Exchange(notify, nsock.addr)
		if err == nil && r.Rcode == dns.RcodeSuccess {
			return
		}
		if time.Now().After(end) {
			t.Fatalf("NOTIFY from the upstream's address: %v, %v", r, err)
		}
	}
}

func TestRunOnlyOnce(t *testing.T) {
	s := xfr.NewServer(xfr.ServerConfig{Logger: log.New(io.Discard, "", 0)})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := s.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if err := s.Run(ctx); err == nil {
		t.Error("a second Run was not an error")
	}
}

// What the caller does with its slices afterwards changes no zone's ACL.
func TestAddZoneCopiesItsACLs(t *testing.T) {
	s := xfr.NewServer(xfr.ServerConfig{Logger: log.New(io.Discard, "", 0)})
	allow := []xfr.AclEntry{{Prefix: "192.0.2.1/32", Key: xfr.NOKEY}}
	identity := &xfr.TLSIdentity{Name: "a.", Pins: []string{"pin"}}
	downstreams := []xfr.AclEntry{{Prefix: "192.0.2.2/32", Key: xfr.NOKEY, TLSIdentity: identity}}
	mechs := []string{xfr.MechPrefix}
	z, err := s.AddZone(xfr.ZoneConfig{Name: zone, Upstreams: []xfr.PeerConf{{Addr: "192.0.2.9"}},
		AllowNotify: allow, Downstreams: downstreams, DownstreamAuth: mechs})
	if err != nil {
		t.Fatal(err)
	}
	allow[0].Key = xfr.BLOCKED
	downstreams[0].Prefix = "0.0.0.0/0"
	identity.Name, identity.Pins[0] = "b.", "other"
	mechs[0] = xfr.MechAny
	if z.AllowNotify[0].Key != xfr.NOKEY || z.Downstreams[0].Prefix != "192.0.2.2/32" || z.DownstreamAuth[0] != xfr.MechPrefix {
		t.Errorf("the zone's ACLs changed: %v %v %v", z.AllowNotify, z.Downstreams, z.DownstreamAuth)
	}
	if id := z.Downstreams[0].TLSIdentity; id.Name != "a." || id.Pins[0] != "pin" {
		t.Errorf("the zone's TLS identity changed: %+v", id)
	}
}

// A signed SOA cannot be given another serial: the signature is over the old one.
func TestPublishRefusesToRewriteASignedSOA(t *testing.T) {
	store := xfr.FileSerials{Dir: t.TempDir()}
	s := xfr.NewServer(xfr.ServerConfig{Serials: store, Logger: log.New(io.Discard, "", 0)})
	z, err := s.AddZone(xfr.ZoneConfig{Name: zone})
	if err != nil {
		t.Fatal(err)
	}
	signed := func(serial int) []dns.RR {
		return rrs(t, "example. 3600 IN RRSIG SOA 13 1 3600 20270101000000 20260101000000 1 example. AAAA",
			fmt.Sprintf("example. 3600 IN SOA ns.example. host.example. %d 3600 600 86400 300", serial))
	}
	if serial, err := z.Publish(signed(100)); err != nil || serial != 100 {
		t.Fatalf("serial %d, %v", serial, err)
	}
	for _, serial := range []int{100, 99} {
		if got, err := z.Publish(signed(serial)); err == nil {
			t.Errorf("published signed SOA %d as %d", serial, got)
		}
	}
	if last, _, err := store.Load(zone); err != nil || last != 100 || z.Snapshot().Serial != 100 {
		t.Errorf("after the refusals: saved %d (%v), served %d", last, err, z.Snapshot().Serial)
	}
	if serial, err := z.Publish(signed(101)); err != nil || serial != 101 {
		t.Errorf("a newer signed SOA: serial %d, %v", serial, err)
	}
}

// A refused NOTIFY says why to a sender that speaks EDNS.
func TestRefusedNotifyCarriesItsReason(t *testing.T) {
	s := xfr.NewServer(xfr.ServerConfig{Logger: log.New(io.Discard, "", 0)})
	if _, err := s.AddZone(xfr.ZoneConfig{Name: zone, Upstreams: []xfr.PeerConf{{Addr: "192.0.2.1"}},
		AllowNotify: []xfr.AclEntry{{Prefix: "127.0.0.1/32", Key: xfr.BLOCKED}}}); err != nil {
		t.Fatal(err)
	}
	sock := listen(t)
	serve(t, sock, s, nil)
	for _, withEdns := range []bool{true, false} {
		notify := new(dns.Msg)
		notify.SetNotify(zone)
		if withEdns {
			notify.SetEdns0(1232, false)
		}
		resp, err := dns.Exchange(notify, sock.addr)
		if err != nil {
			t.Fatal(err)
		}
		var codes []uint16
		if opt := resp.IsEdns0(); opt != nil {
			for _, o := range opt.Option {
				if e, ok := o.(*dns.EDNS0_EDE); ok {
					codes = append(codes, e.InfoCode)
				}
			}
		}
		if resp.Rcode != dns.RcodeRefused {
			t.Errorf("rcode %s", dns.RcodeToString[resp.Rcode])
		}
		if withEdns && (len(codes) != 1 || codes[0] != edns0.EDENotifyNotPermitted) {
			t.Errorf("EDE codes %v, want %d", codes, edns0.EDENotifyNotPermitted)
		}
		if !withEdns && resp.IsEdns0() != nil {
			t.Error("an OPT in the reply to a request without one")
		}
	}
}
