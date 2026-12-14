package interop

import (
	"testing"

	"github.com/johanix/tdns/v2/xfr"
	"github.com/miekg/dns"
)

// The secondaries follow a zone changed with PublishDelta: each version reaches
// them as one IXFR delta, and they come to hold what the changes say.
func TestPublishDelta(t *testing.T) {
	const zone = "pdelta.test."
	lines := with(baseZone(zone),
		"alias."+zone+" 300 IN CNAME mail."+zone,
		"txt."+zone+" 300 IN TXT \"one\"",
		"below.txt."+zone+" 300 IN A 192.0.2.30",
		"gone."+zone+" 300 IN A 192.0.2.31",
	)
	r := newPair(t, zone, "", nil)
	serial := r.publish(lines)
	r.start()
	r.converged(serial, lines)
	rr := func(text string) dns.RR { return records(t, zone, []string{text})[1] }

	step := func(want []string, change func(c *xfr.Changes)) {
		t.Helper()
		var changes xfr.Changes
		change(&changes)
		mark, bindAt := r.p.rec.mark(), r.bind.logAt()
		next, err := r.zone.PublishDelta(changes)
		if err != nil {
			t.Fatal(err)
		}
		if next != serial+1 {
			t.Fatalf("serial %d after %d", next, serial)
		}
		serial, lines = next, want
		r.converged(serial, lines)
		for label, q := range sent(t, r.p, mark, "delta", r.secondaries()...) {
			if q.Steps() != 1 {
				t.Errorf("%s: delta of %d steps, want 1", label, q.Steps())
			}
		}
		logShows(t, r.bind, bindAt, bindIncremental)
	}

	t.Log("add a record, a name and replace a CNAME")
	step(with(without(t, lines, "alias."+zone+" 300 IN CNAME mail."+zone),
		"multi."+zone+" 300 IN A 192.0.2.14",
		"new."+zone+" 300 IN A 192.0.2.32",
		"alias."+zone+" 300 IN CNAME multi."+zone,
	), func(c *xfr.Changes) {
		c.AddRR(rr("multi." + zone + " 300 IN A 192.0.2.14"))
		c.AddRR(rr("new." + zone + " 300 IN A 192.0.2.32"))
		c.AddRR(rr("alias." + zone + " 300 IN CNAME multi." + zone))
	})

	t.Log("delete a record, an RRset and a name")
	step(without(t, lines,
		"multi."+zone+" 300 IN A 192.0.2.11",
		"multi."+zone+" 300 IN MX 10 mail."+zone,
		"txt."+zone+" 300 IN TXT \"one\"",
		"gone."+zone+" 300 IN A 192.0.2.31",
	), func(c *xfr.Changes) {
		c.DeleteRR(rr("multi." + zone + " 300 IN A 192.0.2.11"))
		c.DeleteRRset("multi."+zone, dns.TypeMX)
		c.DeleteName("txt." + zone)
		c.DeleteName("gone." + zone)
	})

	t.Log("another TTL for an RRset")
	step(with(without(t, lines,
		"multi."+zone+" 300 IN A 192.0.2.12",
		"multi."+zone+" 300 IN A 192.0.2.13",
		"multi."+zone+" 300 IN A 192.0.2.14",
	),
		"multi."+zone+" 60 IN A 192.0.2.12",
		"multi."+zone+" 60 IN A 192.0.2.13",
		"multi."+zone+" 60 IN A 192.0.2.14",
	), func(c *xfr.Changes) {
		c.AddRR(rr("multi." + zone + " 60 IN A 192.0.2.12"))
	})

	t.Log("changes that change nothing")
	var changes xfr.Changes
	changes.DeleteName("never." + zone)
	changes.AddRR(rr("new." + zone + " 300 IN A 192.0.2.32"))
	if next, err := r.zone.PublishDelta(changes); err != nil || next != serial {
		t.Errorf("serial %d, %v; want %d still", next, err, serial)
	}
}
