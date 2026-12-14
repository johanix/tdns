package xfr

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"
)

// ZoneState says whether a zone of a Server has a version to serve.
type ZoneState int

const (
	ZoneUnloaded ZoneState = iota // no copy yet; a primary: nothing published
	ZoneCurrent                   // serving a version
	ZoneExpired                   // a secondary past SOA EXPIRE: the copy is not served
)

func (s ZoneState) String() string {
	switch s {
	case ZoneCurrent:
		return "current"
	case ZoneExpired:
		return "expired"
	}
	return "unloaded"
}

// ZoneStatus is where a zone stands. Of a primary only Zone, State and Serial say
// anything; the rest is about pulling a secondary.
type ZoneStatus struct {
	Zone      string
	State     ZoneState
	Serial    uint32    // of the copy held, 0 with none
	Checked   time.Time // when the upstreams were last asked
	Confirmed time.Time // when an upstream last showed the copy current
	Next      time.Time // when they are asked again, unless a NOTIFY comes first
	Expires   time.Time // when the copy stops being served, unless confirmed before
	Err       error     // why the last round failed, nil when it did not
	Records   int64     // of the copy held, 0 with none (Snapshot.Records)
	// Refused is the last transfer the record cap refused, nil if none
	// (ZoneConfig.MaxRecords); Waiting while the zone is held back by it.
	Refused *CapRefusal
}

// round is what the last round of the refresh loop left behind.
type round struct {
	checked, next time.Time
	err           error
}

// Status is safe to call at any time; it does not wait for a transfer.
func (z *Served) Status() ZoneStatus {
	st := ZoneStatus{Zone: z.ZoneName}
	if r := z.last.Load(); r != nil {
		st.Checked, st.Next, st.Err = r.checked, r.next, r.err
	}
	// Before the copy: a zone the cap refused at its first transfer has none.
	if r := z.refusal.Load(); r != nil {
		own := *r
		st.Refused = &own
	}
	cur := z.current()
	if cur.snap == nil {
		return st
	}
	st.State, st.Serial, st.Records = ZoneCurrent, cur.snap.Serial, cur.snap.Records
	if len(z.Upstreams) == 0 {
		return st
	}
	st.Confirmed = time.Unix(0, cur.confirmed)
	if at, ok := z.expiresAt(cur); ok {
		st.Expires = at
		if time.Now().After(at) {
			st.State = ZoneExpired
		}
	}
	return st
}

// reported is what OnStatus was last told.
type reported struct {
	state   ZoneState
	failing bool
}

// report calls OnStatus when the state has changed, or the zone has started or
// stopped failing. The text of the error is not compared: it carries port numbers
// that differ on every attempt. Called from the zone's refresh loop only.
func (z *Served) report(told *reported) {
	if z.conf.OnStatus == nil {
		return
	}
	st := z.Status()
	now := reported{state: st.State, failing: st.Err != nil}
	if now == *told {
		return
	}
	*told = now
	z.conf.OnStatus(st)
}

// lapsed reports a copy that expired while a round ran which has just confirmed
// or replaced it: the status read from now on does not show that the zone went
// unserved. before is the status as the round began. Called from the zone's
// refresh loop only.
func (z *Served) lapsed(before ZoneStatus, told *reported) {
	if z.conf.OnStatus == nil || before.Expires.IsZero() || told.state == ZoneExpired ||
		!z.Status().Confirmed.After(before.Expires) {
		return
	}
	before.State = ZoneExpired
	told.state = ZoneExpired
	z.conf.OnStatus(before)
}

// sleep waits for the next round or a NOTIFY, and reports the copy expiring on
// the way. false: ctx ended.
func (z *Served) sleep(ctx context.Context, next time.Time, told *reported) bool {
	due := time.NewTimer(time.Until(next))
	defer due.Stop()
	var expiry <-chan time.Time
	// Armed for a copy already expired too: the last report may have outlasted it.
	if st := z.Status(); !st.Expires.IsZero() {
		t := time.NewTimer(time.Until(st.Expires) + time.Millisecond)
		defer t.Stop()
		expiry = t.C
	}
	for {
		select {
		case <-ctx.Done():
			return false
		case <-z.wake:
			z.report(told) // the round may confirm the copy again
			return true
		case <-due.C:
			z.report(told)
			return true
		case <-expiry:
			z.report(told)
		}
	}
}

// probeError says why no upstream gave an SOA.
func probeError(res ProbeResult) error {
	var errs []error
	for _, f := range slices.Concat(res.Failures, res.Unusable) {
		errs = append(errs, fmt.Errorf("%s: %w", f.Addr, f.Err))
	}
	if len(errs) == 0 {
		return errors.New("no upstream gave an SOA")
	}
	return errors.Join(errs...)
}
