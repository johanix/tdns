package interop

import (
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/johanix/tdns/v2/xfr"
	"github.com/miekg/dns"
)

// A primary restarted with FileSerials goes on from the serial it was at, though
// the program publishes serial 1 every time, and the secondaries follow.
func TestPrimaryRestart(t *testing.T) {
	const zone = "restart.test."
	r := newPair(t, zone, t.TempDir(), nil)
	conf := xfr.ZoneConfig{Name: zone, Notify: notifyList(r.key, r.bind, r.nsd), Downstreams: downstreams(r.key)}
	lines := with(baseZone(zone), hosts(zone, "h", 30)...)
	serial := r.publish(lines)
	r.start()
	r.converged(serial, lines)
	for i := range 2 {
		lines = with(lines, fmt.Sprintf("pre%d.%s 300 IN A 192.0.2.50", i, zone))
		serial = r.publish(lines)
	}
	r.converged(serial, lines)
	if serial != 3 {
		t.Fatalf("serial %d after three publishes of serial 1, want 3", serial)
	}

	restart := func(next []string, want uint32) {
		t.Helper()
		r.p.stop()
		r.p.start()
		r.zone = r.p.addZone(conf)
		if _, rcode, ok := served(r.p.addrs["bind"], zone); ok || rcode != dns.RcodeServerFailure {
			t.Errorf("before the first publish the primary answers SOA with %s, want SERVFAIL", dns.RcodeToString[rcode])
		}
		mark := r.p.rec.mark()
		serial = r.publish(next)
		if serial != want {
			t.Errorf("serial %d after the restart, want %d", serial, want)
		}
		lines = next
		r.converged(serial, lines)
		sent(t, r.p, mark, "full", r.secondaries()...) // the history went with the process
	}

	t.Log("restart, then different content")
	restart(with(without(t, lines, "h0.restart.test. 300 IN A 10.0.0.0"), "post.restart.test. 300 IN A 192.0.2.51"), 4)

	t.Log("a small change after the restart is a delta")
	mark := r.p.rec.mark()
	lines = with(lines, "post2.restart.test. 300 IN A 192.0.2.52")
	serial = r.publish(lines)
	r.converged(serial, lines)
	sent(t, r.p, mark, "delta", r.secondaries()...)

	t.Log("restart, then the same content")
	restart(lines, serial+1)
}

// A secondary stopped while the zone moves on, and started again with the files
// it left.
func TestSecondaryRestart(t *testing.T) {
	const zone = "secrestart.test."
	r := newPair(t, zone, "", nil)
	lines := with(baseZone(zone), hosts(zone, "h", 30)...)
	serial := r.publish(lines)
	r.start()
	r.converged(serial, lines)
	lines = with(lines, "a.secrestart.test. 300 IN A 192.0.2.50")
	serial = r.publish(lines)
	r.converged(serial, lines)

	r.bind.stop()
	r.nsd.stop()
	for i := range 3 {
		lines = with(lines, fmt.Sprintf("down%d.%s 300 IN A 192.0.2.60", i, zone))
		serial = r.publish(lines)
	}
	lines = without(t, lines, "h1.secrestart.test. 300 IN A 10.0.0.1")
	serial = r.publish(lines)
	mark := r.p.rec.mark()
	r.start()
	r.converged(serial, lines)
	for _, q := range r.p.rec.since(mark, "") {
		t.Logf("primary saw %s", q) // what it asks with depends on what it saved
	}
}

// Zones added and removed while the Server runs.
func TestAddRemoveZone(t *testing.T) {
	requireRig(t)
	const a, b = "a.test.", "b.test."
	key := newKey("rig-key.", "hmac-sha256")
	p := newPrimary(t, t.TempDir(), "bind", "nsd")
	p.setKey(key)
	bind := newBIND(t, "bind", p.secZone("bind", a, key), p.secZone("bind", b, key))
	nsd := newNSD(t, "nsd", p.secZone("nsd", a, key), p.secZone("nsd", b, key))
	secs := []*secondary{bind, nsd}
	conf := func(name string) xfr.ZoneConfig {
		return xfr.ZoneConfig{Name: name, Notify: notifyList(key, bind, nsd), Downstreams: downstreams(key)}
	}
	content := map[string][]string{a: baseZone(a), b: baseZone(b)}
	serial := map[string]uint32{}
	zones := map[string]*xfr.Served{}
	pub := func(name string) {
		t.Helper()
		serial[name] = publish(t, zones[name], records(t, name, content[name]))
	}
	converged := func(name string) {
		t.Helper()
		for _, s := range secs {
			mustServe(t, s, name, serial[name], records(t, name, content[name]))
		}
	}

	zones[a] = p.addZone(conf(a))
	pub(a)
	bind.start()
	nsd.start()
	converged(a)
	time.Sleep(time.Second)
	for _, s := range secs {
		if _, _, ok := served(s.addr(), b); ok {
			t.Errorf("%s serves %s, which the primary does not have", s.Label, b)
		}
	}

	t.Log("AddZone and Publish while running")
	zones[b] = p.addZone(conf(b))
	pub(b)
	converged(b)

	t.Log("RemoveZone")
	old := zones[a]
	if err := p.srv.RemoveZone(a); err != nil {
		t.Fatal(err)
	}
	if err := p.srv.RemoveZone(a); err == nil {
		t.Error("removing a zone twice was accepted")
	}
	if _, err := p.srv.AddZone(conf(b)); err == nil {
		t.Error("adding a zone twice was accepted")
	}
	if _, err := old.Publish(records(t, a, content[a])); err == nil {
		t.Error("a removed zone took a Publish")
	}
	for _, addr := range []string{p.addrs["bind"], p.addrs["nsd"]} {
		if _, rcode, _ := served(addr, a); rcode != dns.RcodeRefused {
			t.Errorf("SOA of the removed zone answered %s, want REFUSED", dns.RcodeToString[rcode])
		}
		if got, err := axfr(addr, a); err == nil || len(got) > 0 {
			t.Errorf("AXFR of the removed zone: %d records, %v", len(got), err)
		}
	}
	for _, s := range secs {
		mustServe(t, s, a, serial[a], records(t, a, content[a])) // it keeps its copy
	}
	content[b] = with(content[b], "after-remove.b.test. 300 IN A 192.0.2.3")
	pub(b)
	converged(b)

	t.Log("the zone added again goes on from the saved serial")
	zones[a] = p.addZone(conf(a))
	content[a] = with(content[a], "back.a.test. 300 IN A 192.0.2.4")
	before, mark := serial[a], p.rec.mark()
	pub(a)
	if serial[a] != before+1 {
		t.Errorf("serial %d after adding again, want %d", serial[a], before+1)
	}
	converged(a)
	sent(t, p, mark, "full", secs...)

	t.Log("twenty rounds of remove, add and publish without waiting")
	for i := range 20 {
		if err := p.srv.RemoveZone(a); err != nil {
			t.Fatal(err)
		}
		zones[a] = p.addZone(conf(a))
		content[a] = with(content[a], fmt.Sprintf("churn%d.a.test. 300 IN A 192.0.2.5", i))
		pub(a)
		content[b] = with(content[b], fmt.Sprintf("churn%d.b.test. 300 IN A 192.0.2.5", i))
		pub(b)
		time.Sleep(5 * time.Millisecond)
	}
	converged(a)
	converged(b)
}

// A transfer under way when the zone is published again and then removed gets the
// whole of the version it started on. The client is this test, not a nameserver.
func TestTransferPinnedAcrossPublishAndRemove(t *testing.T) {
	requireRig(t)
	const zone = "pinned.test."
	p := newPrimary(t, "", "client")
	z := p.addZone(xfr.ZoneConfig{Name: zone, Downstreams: []xfr.AclEntry{{Prefix: "127.0.0.1/32", Key: xfr.NOKEY}}})
	lines := with(baseZone(zone), hosts(zone, "h", 30000)...)
	serial := publish(t, z, records(t, zone, lines))
	want := recordSet(records(t, zone, lines), serial)
	next := records(t, zone, baseZone(zone))

	// The primary waits after its first message until the zone has been
	// published and removed, so the transfer is under way for both.
	release := make(chan struct{})
	free := sync.OnceFunc(func() { close(release) })
	t.Cleanup(free) // a failed test must not leave the server waiting
	p.rec.mu.Lock()
	p.rec.hold = release
	p.rec.mu.Unlock()

	m := new(dns.Msg)
	m.SetAxfr(zone)
	ch, err := (&dns.Transfer{ReadTimeout: time.Minute}).In(m, p.addrs["client"])
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	messages := 0
	for env := range ch {
		if env.Error != nil {
			t.Fatal(env.Error)
		}
		for _, rr := range env.RR {
			got[canon(rr)] = true
		}
		if messages++; messages == 1 {
			publish(t, z, next)
			if err := p.srv.RemoveZone(zone); err != nil {
				t.Fatal(err)
			}
			free()
		}
	}
	if messages < 2 {
		t.Fatalf("%d messages; the zone is too small for this test", messages)
	}
	missing, extra := differences(want, got)
	if len(missing)+len(extra) > 0 {
		t.Errorf("after %d messages: %d missing, %d extra\n%s", messages, len(missing), len(extra), first(missing, 5))
	}
}

// Two BINDs and two NSDs, and fifty versions published back to back.
func TestBurstToSeveralSecondaries(t *testing.T) {
	requireRig(t)
	const zone = "burst.test."
	key := newKey("rig-key.", "hmac-sha256")
	p := newPrimary(t, "", "bind1", "bind2", "nsd1", "nsd2")
	p.setKey(key)
	var secs []*secondary
	for _, label := range []string{"bind1", "bind2"} {
		secs = append(secs, newBIND(t, label, p.secZone(label, zone, key)))
	}
	for _, label := range []string{"nsd1", "nsd2"} {
		secs = append(secs, newNSD(t, label, p.secZone(label, zone, key)))
	}
	z := p.addZone(xfr.ZoneConfig{Name: zone, Notify: notifyList(key, secs...), Downstreams: downstreams(key)})
	lines := with(baseZone(zone), hosts(zone, "h", 2000)...)
	serial := publish(t, z, records(t, zone, lines))
	for _, s := range secs {
		s.start()
	}
	for _, s := range secs {
		mustServe(t, s, zone, serial, records(t, zone, lines))
	}
	for i := range 50 {
		// Each version drops one record and adds one, under an old name or a new.
		lines = with(lines[:len(lines)-1:len(lines)-1], fmt.Sprintf("b%d.burst.test. 300 IN A 192.0.2.%d", i%7, i))
		lines = with(lines, fmt.Sprintf("n%d.burst.test. 300 IN A 192.0.2.1", i))
		serial = publish(t, z, records(t, zone, lines))
		time.Sleep(time.Duration(i%5) * time.Millisecond)
	}
	for _, s := range secs {
		mustServe(t, s, zone, serial, records(t, zone, lines))
	}
	count := map[string]int{}
	for _, q := range p.rec.since(0, "") {
		count[q.Label+" "+q.Kind()]++
	}
	t.Logf("transfers: %v", count)
}
