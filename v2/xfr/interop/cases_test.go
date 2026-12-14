package interop

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/johanix/tdns/v2/xfr"
	"github.com/miekg/dns"
)

// pair is a primary with one zone, and a BIND and an NSD secondary of it.
type pair struct {
	t    *testing.T
	p    *primary
	bind *secondary
	nsd  *secondary
	zone *xfr.Served
	name string
	key  tsigKey
}

// newPair makes the three; serials is the primary's FileSerials directory or "",
// and tweak may change its zone configuration. The secondaries are not started.
func newPair(t *testing.T, zone, serials string, tweak func(*xfr.ZoneConfig)) *pair {
	t.Helper()
	requireRig(t)
	r := &pair{t: t, name: zone, key: newKey("rig-key.", "hmac-sha256")}
	r.p = newPrimary(t, serials, "bind", "nsd")
	r.p.setKey(r.key)
	r.bind = newBIND(t, "bind", r.p.secZone("bind", zone, r.key))
	r.nsd = newNSD(t, "nsd", r.p.secZone("nsd", zone, r.key))
	conf := xfr.ZoneConfig{Name: zone, Notify: notifyList(r.key, r.bind, r.nsd), Downstreams: downstreams(r.key)}
	if tweak != nil {
		tweak(&conf)
	}
	r.zone = r.p.addZone(conf)
	return r
}

func (r *pair) secondaries() []*secondary { return []*secondary{r.bind, r.nsd} }

func (r *pair) start() {
	for _, s := range r.secondaries() {
		s.start()
	}
}

func (r *pair) publish(lines []string) uint32 {
	r.t.Helper()
	return publish(r.t, r.zone, records(r.t, r.name, lines))
}

// converged checks that both secondaries come to serve lines at serial.
func (r *pair) converged(serial uint32, lines []string) {
	r.t.Helper()
	recs := records(r.t, r.name, lines)
	for _, s := range r.secondaries() {
		mustServe(r.t, s, r.name, serial, recs)
	}
}

// sent checks that each secondary got the zone by one transfer of the kind
// wanted since mark, and returns those transfers by label.
func sent(t *testing.T, p *primary, mark int, kind string, secs ...*secondary) map[string]request {
	t.Helper()
	out := map[string]request{}
	for _, s := range secs {
		var data []request
		for _, q := range p.rec.since(mark, s.Label) {
			t.Logf("primary saw %s", q)
			if q.Kind() == "delta" || q.Kind() == "full" {
				data = append(data, q)
			}
		}
		if len(data) != 1 || data[0].Kind() != kind {
			t.Errorf("%s: want one %q transfer, got %v", s.Label, kind, data)
			continue
		}
		out[s.Label] = data[0]
	}
	return out
}

// What BIND logs of the shape of a transfer. NSD says which it asked for, and
// that it took the new serial; the shape is what the primary's recorder saw.
const (
	bindIncremental = `got incremental response`
	bindFull        = `got nonincremental response`
	nsdAskedIXFR    = `request incremental zone transfer \(IXFR\)`
)

// notifyLogged is what s logs of a NOTIFY for zone signed with key. NSD does not
// name the key, but its allow-notify takes nothing that is not signed with it.
func notifyLogged(s *secondary, zone string, key tsigKey) string {
	name := strings.TrimSuffix(zone, ".")
	if s.Kind == "bind" {
		return fmt.Sprintf(`received notify for zone '%s': TSIG '%s'`, name, strings.TrimSuffix(key.Name, "."))
	}
	return fmt.Sprintf(`notify for %s from .* serial \d+`, regexp.QuoteMeta(zone))
}

// nsdTook is what NSD logs once it has applied serial.
func nsdTook(zone string, serial uint32) string {
	return fmt.Sprintf(`zone %s received update to serial %d at .* TSIG verified`, regexp.QuoteMeta(zone), serial)
}

func logShows(t *testing.T, s *secondary, from int, pattern string) {
	t.Helper()
	// The log line can trail the answer to our SOA query by a moment.
	var lines []string
	for range 100 {
		if lines = s.grep(from, pattern); len(lines) > 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if len(lines) == 0 {
		t.Errorf("%s log has no line matching %q", s.Label, pattern)
		return
	}
	t.Logf("%s log: %s", s.Label, lines[0])
}

func TestLifecycle(t *testing.T) {
	const zone = "life.test."
	r := newPair(t, zone, "", nil)
	lines := with(baseZone(zone), hosts(zone, "h", 300)...)
	mark := r.p.rec.mark()
	serial := r.publish(lines)
	r.start()

	step := func(name string, f func(t *testing.T)) {
		if !t.Run(name, func(t *testing.T) { r.t = t; f(t) }) {
			t.FailNow()
		}
	}

	step("first load by AXFR", func(t *testing.T) {
		r.converged(serial, lines)
		sent(t, r.p, mark, "full", r.secondaries()...)
	})

	// change publishes next and checks how it arrived.
	change := func(t *testing.T, next []string, kind string) map[string]request {
		t.Helper()
		mark := r.p.rec.mark()
		bindAt, nsdAt := r.bind.logAt(), r.nsd.logAt()
		prev := serial
		began := time.Now()
		serial = r.publish(next)
		if !dnsNewer(serial, prev) {
			t.Fatalf("serial %d after %d", serial, prev)
		}
		lines = next
		r.converged(serial, lines)
		t.Logf("serial %d, %d records, converged and compared in %s", serial, len(lines)+1, time.Since(began).Round(time.Millisecond))
		got := sent(t, r.p, mark, kind, r.secondaries()...)
		if kind == "delta" {
			logShows(t, r.bind, bindAt, bindIncremental)
			logShows(t, r.nsd, nsdAt, nsdAskedIXFR)
		} else {
			logShows(t, r.bind, bindAt, bindFull)
		}
		logShows(t, r.nsd, nsdAt, nsdTook(zone, serial))
		return got
	}

	step("small change: NOTIFY then IXFR delta", func(t *testing.T) {
		next := with(without(t, lines, "h1.life.test. 300 IN A 10.0.0.1"),
			"h1.life.test. 300 IN A 10.9.9.1", "new.life.test. 300 IN A 192.0.2.99")
		change(t, next, "delta")
		for _, s := range r.secondaries() {
			logShows(t, s, 0, notifyLogged(s, zone, r.key))
		}
		// A secondary can have the zone before its answer is recorded.
		unacked := func(st xfr.NotifyTargetStatus) bool { return st.State != "ok" || st.LastSuccess.IsZero() }
		var status []xfr.NotifyTargetStatus
		for end := time.Now().Add(10 * time.Second); ; time.Sleep(10 * time.Millisecond) {
			status = r.zone.NotifyStatus()
			if len(status) == 2 && !slices.ContainsFunc(status, unacked) || time.Now().After(end) {
				break
			}
		}
		for _, st := range status {
			t.Logf("NOTIFY %+v", st)
			if unacked(st) {
				t.Errorf("NOTIFY to %s not acknowledged: %+v", st.Target, st)
			}
		}
		if len(status) != 2 {
			t.Errorf("NOTIFY status of %d targets, want 2", len(status))
		}
	})

	step("remove single records and names", func(t *testing.T) {
		next := without(t, lines,
			"multi.life.test. 300 IN A 192.0.2.12",          // one of an RRset
			"multi.life.test. 300 IN MX 10 mail.life.test.", // a whole RRset
			"h3.life.test. 300 IN A 10.0.0.3",               // a whole name, three types
			"h3.life.test. 300 IN AAAA 2001:db8::4",         //
			"h3.life.test. 300 IN TXT \"host 3\"",           //
			"h4.life.test. 300 IN A 10.0.0.4",               // a name with one record
			"mail.life.test. 300 IN A 192.0.2.25",           //
			"ns2.life.test. 3600 IN A 192.0.2.2",            // glue of an apex NS
			"life.test. 3600 IN NS ns2.life.test.")          // and the apex NS
		change(t, next, "delta")
		for _, s := range r.secondaries() {
			for _, name := range []string{"h3.life.test.", "h4.life.test.", "mail.life.test."} {
				if m, err := query(s.addr(), name, dns.TypeA); err != nil || m.Rcode != dns.RcodeNameError {
					t.Errorf("%s: %s should be NXDOMAIN: %v %v", s.Label, name, m, err)
				}
			}
		}
	})

	step("TTL only, and an RRset replaced by a CNAME", func(t *testing.T) {
		next := with(without(t, lines,
			"h5.life.test. 300 IN A 10.0.0.5",
			"h6.life.test. 300 IN A 10.0.0.6", "h6.life.test. 300 IN AAAA 2001:db8::7", "h6.life.test. 300 IN TXT \"host 6\""),
			"h5.life.test. 600 IN A 10.0.0.5",
			"h6.life.test. 300 IN CNAME h5.life.test.")
		change(t, next, "delta")
		step2 := with(without(t, next, "h6.life.test. 300 IN CNAME h5.life.test."), "h6.life.test. 300 IN A 10.0.0.66")
		change(t, step2, "delta")
	})

	step("same SOA serial and same content again", func(t *testing.T) {
		change(t, lines, "delta") // an empty difference sequence
	})

	step("large change within the history: 5000 names added", func(t *testing.T) {
		got := change(t, with(lines, hosts(zone, "big", 5000)...), "delta")
		for label, q := range got {
			if q.Msgs < 2 {
				t.Errorf("%s: delta in %d message, want several", label, q.Msgs)
			}
		}
	})

	step("large change past the history: 30000 names added", func(t *testing.T) {
		r.zone.SetIxfrLimits(xfr.IxfrLimits{Records: 30000})
		change(t, with(lines, hosts(zone, "huge", 30000)...), "full")
	})

	step("small change after the reset is a delta again", func(t *testing.T) {
		change(t, with(lines, "after.life.test. 300 IN A 192.0.2.100"), "delta")
	})

	step("large removal: back to the base zone", func(t *testing.T) {
		change(t, baseZone(zone), "full")
	})
}

func dnsNewer(a, b uint32) bool { return xfr.SerialNewer(a, b) }

// A secondary that asks for IXFR over UDP first gets one SOA back, and has to
// come again over TCP.
func TestIXFRAskedOverUDP(t *testing.T) {
	requireRig(t)
	const zone = "udp.test."
	key := newKey("rig-key.", "hmac-sha256")
	p := newPrimary(t, "", "nsd")
	p.setKey(key)
	conf := p.secZone("nsd", zone, key)
	conf.UDP = true
	nsd := newNSD(t, "nsd", conf)
	z := p.addZone(xfr.ZoneConfig{Name: zone, Notify: notifyList(key, nsd), Downstreams: downstreams(key)})
	lines := baseZone(zone)
	serial := publish(t, z, records(t, zone, lines))
	nsd.start()
	mustServe(t, nsd, zone, serial, records(t, zone, lines))

	mark := p.rec.mark()
	lines = with(lines, "v2.udp.test. 300 IN A 192.0.2.2")
	serial = publish(t, z, records(t, zone, lines))
	mustServe(t, nsd, zone, serial, records(t, zone, lines))
	got := p.rec.since(mark, "")
	for _, q := range got {
		t.Logf("primary saw %s", q)
	}
	if len(got) != 2 || got[0].Kind() != "soa" || got[1].Kind() != "delta" {
		t.Errorf("want one SOA over UDP and then a delta, got %v", got)
	}
}

// Two NOTIFY targets on one address with different keys are each signed with
// their own.
func TestNotifyKeyOfTwoTargetsOnOneAddress(t *testing.T) {
	requireRig(t)
	const zone = "twokeys.test."
	bindKey, nsdKey := newKey("bind-key.", "hmac-sha256"), newKey("nsd-key.", "hmac-sha256")
	p := newPrimary(t, "", "bind", "nsd")
	p.setKey(bindKey)
	p.setKey(nsdKey)
	bind := newBIND(t, "bind", p.secZone("bind", zone, bindKey))
	nsd := newNSD(t, "nsd", p.secZone("nsd", zone, nsdKey))
	z := p.addZone(xfr.ZoneConfig{
		Name:        zone,
		Notify:      append(notifyList(bindKey, bind), notifyList(nsdKey, nsd)...),
		Downstreams: downstreams(bindKey, nsdKey),
	})
	lines := baseZone(zone)
	serial := publish(t, z, records(t, zone, lines))
	bind.start()
	nsd.start()
	for _, s := range []*secondary{bind, nsd} {
		mustServe(t, s, zone, serial, records(t, zone, lines))
	}
	lines = with(lines, "v2.twokeys.test. 300 IN A 192.0.2.2")
	serial = publish(t, z, records(t, zone, lines))
	// Within 10s: only the NOTIFY drives these secondaries.
	for _, s := range []*secondary{bind, nsd} {
		if _, ok := waitSerial(t, s, zone, serial, 10*time.Second); ok {
			sameContent(t, s.Label, s.addr(), zone, serial, records(t, zone, lines))
		}
	}
	for _, st := range z.NotifyStatus() {
		t.Logf("NOTIFY to %s: %s %s", st.Target, st.State, st.LastError)
	}
	for _, line := range firstLines(nsd.grep(0, `bad tsig|tsig error`), 2) {
		t.Logf("nsd log: %s", line)
	}
}
