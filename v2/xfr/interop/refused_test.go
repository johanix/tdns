package interop

import (
	"testing"
	"time"

	"github.com/johanix/tdns/v2/xfr"
	"github.com/miekg/dns"
)

// neverServes checks that s holds no copy of zone, and that the primary sent it
// none.
func neverServes(t *testing.T, p *primary, s *secondary, zone string) {
	t.Helper()
	if serial, _, ok := served(s.addr(), zone); ok {
		t.Errorf("%s serves %s at serial %d; it should have been refused", s.Label, zone, serial)
	}
	for _, q := range p.rec.since(0, s.Label) {
		if q.Zone == zone && (q.Kind() == "full" || q.Kind() == "delta") {
			t.Errorf("the primary sent %s to %s: %s", zone, s.Label, q)
		}
	}
}

// refusedFor logs how the primary answered s about zone, and fails when it saw
// no request from s answered with rcode.
func refusedFor(t *testing.T, p *primary, s *secondary, zone string, rcode int) {
	t.Helper()
	for _, q := range p.rec.since(0, s.Label) {
		if q.Zone == zone && q.Rcode == rcode {
			t.Logf("primary: %s", q)
			return
		}
	}
	t.Errorf("%s: no request for %s answered %s", s.Label, zone, dns.RcodeToString[rcode])
}

// A wrong secret, an unknown key, a key the ACL does not name and no key at all,
// beside a secondary with the right one.
func TestRefusedKeys(t *testing.T) {
	requireRig(t)
	const zone = "keys.test."
	good := newKey("rig-key.", "hmac-sha256")
	other := newKey("other-key.", "hmac-sha256") // the primary has it; the ACL does not
	wrong := newKey("rig-key.", "hmac-sha256")   // the name of the good one, another secret
	unknown := newKey("nobody-key.", "hmac-sha256")
	cases := []struct {
		name string
		key  tsigKey
	}{{"good", good}, {"wrongsecret", wrong}, {"unknownkey", unknown}, {"notinacl", other}, {"unsigned", tsigKey{}}}

	var labels []string
	for _, c := range cases {
		labels = append(labels, c.name+"-bind", c.name+"-nsd")
	}
	p := newPrimary(t, "", labels...)
	p.setKey(good)
	p.setKey(other)
	secs := map[string]*secondary{}
	var targets []*secondary
	for _, c := range cases {
		b := newBIND(t, c.name+"-bind", p.secZone(c.name+"-bind", zone, c.key))
		n := newNSD(t, c.name+"-nsd", p.secZone(c.name+"-nsd", zone, c.key))
		secs[b.Label], secs[n.Label] = b, n
		targets = append(targets, b, n)
	}
	z := p.addZone(xfr.ZoneConfig{Name: zone, Notify: notifyList(good, targets...), Downstreams: downstreams(good)})
	lines := baseZone(zone)
	serial := publish(t, z, records(t, zone, lines))
	for _, s := range targets {
		s.start()
	}
	mustServe(t, secs["good-bind"], zone, serial, records(t, zone, lines))
	mustServe(t, secs["good-nsd"], zone, serial, records(t, zone, lines))

	// A second version, so that a NOTIFY reaches every one of them.
	lines = with(lines, "v2.keys.test. 300 IN A 192.0.2.2")
	serial = publish(t, z, records(t, zone, lines))
	mustServe(t, secs["good-bind"], zone, serial, records(t, zone, lines))
	mustServe(t, secs["good-nsd"], zone, serial, records(t, zone, lines))
	time.Sleep(3 * time.Second) // time for the others to have tried

	notified := map[string]string{}
	for _, st := range z.NotifyStatus() {
		notified[st.Target] = st.State + " " + st.LastError
	}
	for _, c := range cases {
		for _, kind := range []string{"-bind", "-nsd"} {
			s := secs[c.name+kind]
			t.Logf("%s: NOTIFY %s", s.Label, notified[s.addr()])
			if c.name == "good" {
				if notified[s.addr()] != "ok " {
					t.Errorf("%s: NOTIFY not acknowledged: %s", s.Label, notified[s.addr()])
				}
				continue
			}
			neverServes(t, p, s, zone)
			for _, line := range firstLines(s.grep(0, `failure|failed|unexpected rcode|indicates error|REFUSED|bad tsig|tsig error`), 2) {
				t.Logf("%s log: %s", s.Label, line)
			}
		}
	}
	// What reaches the transfer ACL is refused there; a failed TSIG does not get
	// that far.
	for _, c := range []struct {
		name  string
		rcode int
	}{{"wrongsecret", dns.RcodeNotAuth}, {"unknownkey", dns.RcodeNotAuth}, {"notinacl", dns.RcodeRefused}, {"unsigned", dns.RcodeRefused}} {
		refusedFor(t, p, secs[c.name+"-bind"], zone, c.rcode)
		refusedFor(t, p, secs[c.name+"-nsd"], zone, c.rcode)
	}
	for _, reason := range []string{"BADSIG", "BADKEY"} {
		if len(grepString(libLog.String(), `failed verification.*`+reason)) == 0 {
			t.Errorf("the library rejected nothing as %s", reason)
		}
	}
	for _, line := range firstLines(grepString(libLog.String(), `failed verification|refusing transfer`), 8) {
		t.Logf("library log: %s", line)
	}
}

// The right key from a source the downstream ACL does not admit.
func TestRefusedSources(t *testing.T) {
	requireRig(t)
	const (
		open    = "open.test."    // 127.0.0.1 admitted: the control
		outside = "outside.test." // only 192.0.2.0/24
		blocked = "blocked.test." // 127.0.0.0/8, but 127.0.0.1 BLOCKED
		nobody  = "nobody.test."  // no ACL at all
	)
	key := newKey("rig-key.", "hmac-sha256")
	p := newPrimary(t, "", "bind", "nsd", "v6-bind", "v6-nsd")
	p.setKey(key)
	acls := map[string][]xfr.AclEntry{
		open:    downstreams(key),
		outside: {{Prefix: "192.0.2.0/24", Key: key.Name}},
		blocked: {{Prefix: "127.0.0.0/8", Key: key.Name}, {Prefix: "127.0.0.1/32", Key: xfr.BLOCKED}},
		nobody:  nil,
	}
	// The same zones for each secondary; open2 is open, pulled over ::1.
	const overV6 = "open2.test."
	acls[overV6] = downstreams(key)
	conf := func(kind string) []secZone {
		return []secZone{
			p.secZone(kind, open, key), p.secZone(kind, outside, key), p.secZone(kind, blocked, key),
			p.secZone(kind, nobody, key), p.secZone("v6-"+kind, overV6, key),
		}
	}
	bind, nsd := newBIND(t, "bind", conf("bind")...), newNSD(t, "nsd", conf("nsd")...)
	serials := map[string]uint32{}
	for name, acl := range acls {
		z := p.addZone(xfr.ZoneConfig{Name: name, Downstreams: acl})
		serials[name] = publish(t, z, records(t, name, baseZone(name)))
	}
	bind.start()
	nsd.start()
	for _, s := range []*secondary{bind, nsd} {
		mustServe(t, s, open, serials[open], records(t, open, baseZone(open)))
	}
	time.Sleep(3 * time.Second)
	for _, s := range []*secondary{bind, nsd} {
		for _, name := range []string{outside, blocked, nobody, overV6} {
			neverServes(t, p, s, name)
		}
		for _, name := range []string{outside, blocked, nobody} {
			refusedFor(t, p, s, name, dns.RcodeRefused)
		}
		v6 := &secondary{Label: "v6-" + s.Kind}
		refusedFor(t, p, v6, overV6, dns.RcodeRefused)
	}
	for _, line := range firstLines(grepString(libLog.String(), `refusing transfer`), 6) {
		t.Logf("library log: %s", line)
	}
}

// A key of another algorithm, for transfers and NOTIFY both.
func TestHmacSHA512(t *testing.T) {
	requireRig(t)
	const zone = "sha512.test."
	key := newKey("rig-key512.", "hmac-sha512")
	p := newPrimary(t, "", "bind", "nsd")
	p.setKey(key)
	bind := newBIND(t, "bind", p.secZone("bind", zone, key))
	nsd := newNSD(t, "nsd", p.secZone("nsd", zone, key))
	z := p.addZone(xfr.ZoneConfig{Name: zone, Notify: notifyList(key, bind, nsd), Downstreams: downstreams(key)})
	lines := baseZone(zone)
	serial := publish(t, z, records(t, zone, lines))
	bind.start()
	nsd.start()
	for _, s := range []*secondary{bind, nsd} {
		mustServe(t, s, zone, serial, records(t, zone, lines))
	}
	mark := p.rec.mark()
	lines = with(lines, "v2.sha512.test. 300 IN A 192.0.2.2")
	serial = publish(t, z, records(t, zone, lines))
	for _, s := range []*secondary{bind, nsd} {
		mustServe(t, s, zone, serial, records(t, zone, lines))
		logShows(t, s, 0, notifyLogged(s, zone, key))
	}
	sent(t, p, mark, "delta", bind, nsd)
}
