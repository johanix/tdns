package xfr_test

import (
	"context"
	"io"
	"log"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/johanix/tdns/v2/xfr"
	"github.com/miekg/dns"
)

// Two programs that have nothing but xfr: a primary that publishes a zone and a
// secondary that keeps a copy of it, over localhost sockets, everything signed.

const (
	zone    = "example."
	keyName = "xfr-test."
)

var keys = xfr.Keys{keyName: {Algorithm: dns.HmacSHA256, Secret: "c2VjcmV0c2VjcmV0c2VjcmV0c2VjcmV0"}}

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
	snap        *xfr.Snapshot
	incremental bool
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

// A Server given no Tsig must not take a signature on trust.
func TestServerWithoutTsigRejectsSignedRequests(t *testing.T) {
	sock := listen(t)
	s := xfr.NewServer(xfr.ServerConfig{Logger: log.New(io.Discard, "", 0)})
	z, err := s.AddZone(xfr.ZoneConfig{Name: zone, Downstreams: []xfr.AclEntry{{Prefix: "127.0.0.1/32", Key: keyName}}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := z.Publish(rrs(t, "example. 3600 IN SOA ns.example. host.example. 1 3600 600 86400 300")); err != nil {
		t.Fatal(err)
	}
	serve(t, sock, s, nil)
	if n := axfrRecords(sock.addr, keys[keyName].Secret); n != 0 {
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

	primary := xfr.NewServer(xfr.ServerConfig{Security: keys, Tsig: keys.Provider(), Serials: store, Logger: quiet})
	pz, err := primary.AddZone(xfr.ZoneConfig{
		Name:        zone,
		Notify:      []xfr.PeerConf{{Addr: secondarySock.addr, Key: keyName}},
		Downstreams: acl,
	})
	if err != nil {
		t.Fatal(err)
	}

	updates := make(chan update, 4)
	secondary := xfr.NewServer(xfr.ServerConfig{Security: keys, Tsig: keys.Provider(), Logger: quiet})
	sz, err := secondary.AddZone(xfr.ZoneConfig{
		Name:        zone,
		Upstreams:   []xfr.PeerConf{{Addr: primarySock.addr, Key: keyName}},
		AllowNotify: acl,
		OnUpdate:    func(s *xfr.Snapshot, incremental bool) { updates <- update{s, incremental} },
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
	// NOTIFY would make it look again within the minute.
	for deadline := time.Now().Add(5 * time.Second); atPrimary.soa.Load() == 0; {
		if time.Now().After(deadline) {
			t.Fatal("the secondary never asked for the SOA")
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
	if u.incremental || u.snap.Serial != first {
		t.Errorf("first copy: incremental=%v serial=%d, want a full transfer at %d", u.incremental, u.snap.Serial, first)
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
	if !u.incremental || u.snap.Serial != second {
		t.Errorf("change: incremental=%v serial=%d, want a delta at %d", u.incremental, u.snap.Serial, second)
	}
	if got := addresses(u.snap, "a.example."); len(got) != 1 || got[0] != "192.0.2.2" {
		t.Errorf("a.example. is %v", got)
	}
	if got := addresses(u.snap, "new.example."); len(got) != 1 {
		t.Errorf("new.example. is %v", got)
	}
	if owner := u.snap.Owner("gone.example."); owner != nil && len(owner.RRtypes.GetOnlyRRSet(dns.TypeA).RRs) > 0 {
		t.Error("gone.example. is still there")
	}
	if a, i := atPrimary.axfr.Load(), atPrimary.ixfr.Load(); a != 1 || i != 1 {
		t.Errorf("after the change: %d AXFR, %d IXFR, want 1 and 1", a, i)
	}
	if s := sz.Snapshot(); s == nil || s.Serial != second {
		t.Error("the secondary is not serving the new version")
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
