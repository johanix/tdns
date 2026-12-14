package interop

import (
	"fmt"
	"testing"
	"time"

	"github.com/johanix/tdns/v2/xfr"
	"github.com/miekg/dns"
)

// nudge sends s a signed NOTIFY, for a zone the primary does not NOTIFY of, so
// that the test decides when a secondary looks again.
func nudge(t *testing.T, s *secondary, zone string, key tsigKey) {
	t.Helper()
	m := new(dns.Msg)
	m.SetNotify(zone)
	m.SetTsig(key.Name, dns.Fqdn(key.Alg), 300, time.Now().Unix())
	c := &dns.Client{Timeout: 2 * time.Second, TsigSecret: map[string]string{key.Name: key.Secret}}
	r, _, err := c.Exchange(m, s.addr())
	if err != nil || r.Rcode != dns.RcodeSuccess {
		t.Fatalf("NOTIFY to %s: %v %v", s.Label, err, r)
	}
}

// silentPair is a pair whose primary sends no NOTIFY: the secondaries fall behind
// until the test nudges them.
type silentPair struct {
	*pair
	lines  []string
	serial uint32
}

func newSilentPair(t *testing.T, zone string, limits xfr.IxfrLimits) *silentPair {
	t.Helper()
	r := &silentPair{pair: newPair(t, zone, "", func(c *xfr.ZoneConfig) {
		c.Notify = nil
		c.IxfrLimits = limits
	}), lines: baseZone(zone)}
	r.serial = r.publish(r.lines)
	r.start()
	r.converged(r.serial, r.lines)
	return r
}

// addNames publishes versions new versions, each with perVersion names more.
func (r *silentPair) addNames(versions, perVersion int) {
	r.t.Helper()
	for range versions {
		for range perVersion {
			r.lines = with(r.lines, fmt.Sprintf("v%d.%s 300 IN A 192.0.2.200", len(r.lines), r.name))
		}
		r.serial = r.publish(r.lines)
	}
}

// catchUp nudges both secondaries and checks content and the kind of transfer.
// steps is the number of difference sequences of a delta.
func (r *silentPair) catchUp(kind string, steps int) {
	r.t.Helper()
	mark := r.p.rec.mark()
	bindAt := r.bind.logAt()
	for _, s := range r.secondaries() {
		nudge(r.t, s, r.name, r.key)
	}
	r.converged(r.serial, r.lines)
	got := sent(r.t, r.p, mark, kind, r.secondaries()...)
	for label, q := range got {
		if kind == "delta" && q.Steps() != steps {
			r.t.Errorf("%s: delta of %d steps, want %d", label, q.Steps(), steps)
		}
	}
	if kind == "delta" {
		logShows(r.t, r.bind, bindAt, bindIncremental)
	} else {
		logShows(r.t, r.bind, bindAt, bindFull)
	}
}

// A secondary behind by less than the history gets the steps; one further behind
// gets the whole zone, and deltas again after that.
func TestHistoryRecordLimit(t *testing.T) {
	r := newSilentPair(t, "hist.test.", xfr.IxfrLimits{Records: 20})

	t.Log("two versions behind, inside 20 records of history")
	r.addNames(2, 1)
	r.catchUp("delta", 2)

	t.Log("forty versions behind, past the history")
	r.addNames(40, 1)
	r.catchUp("full", 0)
	if lines := grepString(libLog.String(), `no contiguous IXFR history`); len(lines) == 0 {
		t.Error("the library did not log the missing history")
	} else {
		t.Logf("library log: %s", lines[0])
	}

	t.Log("one version behind again")
	r.addNames(1, 1)
	r.catchUp("delta", 1)

	t.Log("one change bigger than the whole history")
	r.addNames(1, 100)
	r.catchUp("full", 0)

	t.Log("and a delta after that reset")
	r.addNames(1, 1)
	r.catchUp("delta", 1)
}

// The history is also limited in versions, whatever their size, and the limit can
// be changed while the zone is served.
func TestHistoryDeltaLimit(t *testing.T) {
	r := newSilentPair(t, "cap.test.", xfr.IxfrLimits{})

	t.Log("50 versions behind: the whole default")
	r.addNames(50, 1)
	r.catchUp("delta", 50)

	t.Log("51 versions behind: one past it")
	r.addNames(51, 1)
	r.catchUp("full", 0)

	t.Log("120 versions behind, with room for 200")
	r.zone.SetIxfrLimits(xfr.IxfrLimits{Deltas: 200})
	r.addNames(120, 1)
	r.catchUp("delta", 120)
}

func TestHistoryNegativeLimit(t *testing.T) {
	r := newSilentPair(t, "nohist.test.", xfr.IxfrLimits{Records: -1})
	for range 3 {
		r.addNames(1, 1)
		r.catchUp("full", 0)
	}
}
