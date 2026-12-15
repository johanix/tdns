package xfr_test

import (
	"errors"
	"fmt"
	"io"
	"log"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/johanix/tdns/v2/xfr"
	"github.com/miekg/dns"
)

// The record cap of a Server's secondary (ZoneConfig.MaxRecords), against a
// primary scripted to send what each step needs.

// scripted is a primary that answers what it was last given.
type scripted struct {
	mu   sync.Mutex
	soa  dns.RR   // what an SOA query gets
	full []dns.RR // what an AXFR gets, and an IXFR when ixfr is nil
	ixfr []dns.RR

	axfrs, ixfrs atomic.Int32
}

func (p *scripted) set(soa dns.RR, full, ixfr []dns.RR) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.soa, p.full, p.ixfr = soa, full, ixfr
}

func (p *scripted) ServeDNS(w dns.ResponseWriter, r *dns.Msg) {
	p.mu.Lock()
	soa, full, ixfr := p.soa, p.full, p.ixfr
	p.mu.Unlock()
	m := new(dns.Msg)
	m.SetReply(r)
	m.Authoritative = true
	switch r.Question[0].Qtype {
	case dns.TypeAXFR:
		p.axfrs.Add(1)
		m.Answer = full
	case dns.TypeIXFR:
		p.ixfrs.Add(1)
		m.Answer = ixfr
		if ixfr == nil {
			m.Answer = full
		}
	default:
		m.Answer = []dns.RR{soa}
	}
	_ = w.WriteMsg(m)
}

func soaAt(t *testing.T, serial int) dns.RR {
	t.Helper()
	return rrs(t, fmt.Sprintf("example. 3600 IN SOA ns.example. host.example. %d 3600 600 86400 300", serial))[0]
}

func addr(t *testing.T, last int) dns.RR {
	t.Helper()
	return rrs(t, fmt.Sprintf("x.example. 60 IN A 192.0.2.%d", last))[0]
}

// version is the zone at serial with an A record for each of last: its SOA,
// and its AXFR, of 2+len(last) records.
func version(t *testing.T, serial int, last ...int) (dns.RR, []dns.RR) {
	t.Helper()
	soa := soaAt(t, serial)
	full := append([]dns.RR{soa}, rrs(t, "example. 3600 IN NS ns.example.")...)
	for _, n := range last {
		full = append(full, addr(t, n))
	}
	return soa, append(full, soa)
}

type capRig struct {
	t      *testing.T
	server *xfr.Server
	z      *xfr.Served
	notify string // where the secondary takes NOTIFY
}

// newCapRig is a secondary with a cap of limit, pulling from up, not yet
// running.
func newCapRig(t *testing.T, up dns.Handler, limit int) *capRig {
	t.Helper()
	quiet := log.New(io.Discard, "", 0)
	upSock, nsock := listen(t), listen(t)
	serve(t, upSock, xfr.NewServer(xfr.ServerConfig{Logger: quiet}), func(dns.Handler) dns.Handler { return up })
	s := xfr.NewServer(xfr.ServerConfig{Logger: quiet})
	z, err := s.AddZone(xfr.ZoneConfig{Name: zone, Upstreams: []xfr.PeerConf{{Addr: upSock.addr}}, MaxRecords: limit})
	if err != nil {
		t.Fatal(err)
	}
	if z.MaxRecords() != limit {
		t.Fatalf("MaxRecords %d, want %d", z.MaxRecords(), limit)
	}
	serve(t, nsock, s, nil)
	return &capRig{t: t, server: s, z: z, notify: nsock.addr}
}

// round sets off a round -- with wake, or with a NOTIFY when wake is nil --
// and returns the zone's status once it has ended. The SOA timers are long:
// nothing else starts one.
func (r *capRig) round(wake func()) xfr.ZoneStatus {
	r.t.Helper()
	before := r.z.Status().Checked
	if wake != nil {
		wake()
	} else {
		m := new(dns.Msg)
		m.SetNotify(zone)
		if _, _, err := new(dns.Client).Exchange(m, r.notify); err != nil {
			r.t.Fatal(err)
		}
	}
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if st := r.z.Status(); st.Checked.After(before) {
			return st
		}
		if time.Now().After(deadline) {
			r.t.Fatal("no round")
		}
	}
}

func (r *capRig) start() { run(r.t, r.server) }

// A zone over the cap is refused, and its serial is not transferred again
// until the primary has a newer one or the cap is raised.
func TestCapHoldsARefusedSerial(t *testing.T) {
	up := &scripted{}
	soa, full := version(t, 100, 1, 2, 3) // 5 records
	up.set(soa, full, nil)
	rig := newCapRig(t, up, 4)

	st := rig.round(rig.start)
	var capErr *xfr.CapError
	if st.State != xfr.ZoneUnloaded || !errors.As(st.Err, &capErr) ||
		capErr.Serial != 100 || capErr.Max != 4 || capErr.Records != 5 || capErr.Delta || capErr.Result {
		t.Fatalf("over the cap: state %s, err %v", st.State, st.Err)
	}
	if r := st.Refused; r == nil || !r.Waiting || r.Serial != 100 || r.Max != 4 || r.Records != 5 {
		t.Fatalf("refused: %+v", st.Refused)
	}

	// The primary still has it: nothing is transferred.
	st = rig.round(nil)
	var held *xfr.CapHeldError
	if !errors.As(st.Err, &held) || held.Refusal.Serial != 100 {
		t.Fatalf("held: err %v", st.Err)
	}
	if n := up.axfrs.Load(); n != 1 {
		t.Errorf("%d AXFR, want only the one refused", n)
	}

	// A newer serial that fits.
	soa, full = version(t, 101, 1, 2) // 4 records: the cap itself
	up.set(soa, full, nil)
	st = rig.round(nil)
	if st.State != xfr.ZoneCurrent || st.Err != nil || st.Serial != 101 || st.Records != 4 {
		t.Fatalf("newer: state %s, serial %d, records %d, err %v", st.State, st.Serial, st.Records, st.Err)
	}
	if r := st.Refused; r == nil || r.Waiting || r.Serial != 100 {
		t.Errorf("after a transfer under the cap: %+v, want the refusal still reported, not waiting", r)
	}

	// An IXFR answered with the whole zone, over the cap: that is the zone's
	// size, so no AXFR follows, and the copy held stays.
	soa, full = version(t, 102, 1, 2, 3, 4) // 6 records
	up.set(soa, full, nil)
	axfrs := up.axfrs.Load()
	st = rig.round(nil)
	if st.State != xfr.ZoneCurrent || st.Serial != 101 || !errors.As(st.Err, &capErr) ||
		capErr.Delta || capErr.Result || capErr.Serial != 102 {
		t.Fatalf("whole zone over the cap: state %s, serial %d, err %v", st.State, st.Serial, st.Err)
	}
	if up.axfrs.Load() != axfrs {
		t.Error("an AXFR after an IXFR answer that was the whole zone over the cap")
	}
	if snap := rig.z.Snapshot(); snap == nil || snap.Serial != 101 || snap.Records != 4 {
		t.Errorf("serving %+v, want serial 101 of 4 records", snap)
	}

	ixfrs := up.ixfrs.Load()
	if st = rig.round(nil); !errors.As(st.Err, &held) || held.Refusal.Serial != 102 {
		t.Fatalf("held at 102: err %v", st.Err)
	}
	if up.ixfrs.Load() != ixfrs {
		t.Error("asked again for a serial the cap refused")
	}

	// A cap raised to what the zone has lets the serial in, at once.
	st = rig.round(func() { rig.z.SetMaxRecords(6) })
	if st.Err != nil || st.Serial != 102 || st.Records != 6 || st.Refused == nil || st.Refused.Waiting {
		t.Fatalf("cap raised: serial %d, records %d, refused %+v, err %v", st.Serial, st.Records, st.Refused, st.Err)
	}
}

// An IXFR is held to the cap by the zone it leaves, and a delta that streams
// past the cap without the zone being over it falls back to AXFR.
func TestCapOnDeltas(t *testing.T) {
	up := &scripted{}
	soa100, full := version(t, 100, 1, 2) // 4 records
	up.set(soa100, full, nil)
	rig := newCapRig(t, up, 5)
	if st := rig.round(rig.start); st.Err != nil || st.Serial != 100 || st.Records != 4 {
		t.Fatalf("first copy: serial %d, records %d, err %v", st.Serial, st.Records, st.Err)
	}

	// Adds one: 5, the cap.
	soa101 := soaAt(t, 101)
	up.set(soa101, nil, []dns.RR{soa101, soa100, soa101, addr(t, 3), soa101})
	if st := rig.round(nil); st.Err != nil || st.Serial != 101 || st.Records != 5 {
		t.Fatalf("delta to the cap: serial %d, records %d, err %v", st.Serial, st.Records, st.Err)
	}

	// Adds one more: the zone would have 6.
	soa102 := soaAt(t, 102)
	up.set(soa102, nil, []dns.RR{soa102, soa101, soa102, addr(t, 4), soa102})
	st := rig.round(nil)
	var capErr *xfr.CapError
	if !errors.As(st.Err, &capErr) || !capErr.Delta || !capErr.Result || capErr.Records != 6 || capErr.Serial != 102 {
		t.Fatalf("delta over the cap: err %v", st.Err)
	}
	if st.Serial != 101 || st.Records != 5 || st.Refused == nil || !st.Refused.Waiting || st.Refused.Serial != 102 {
		t.Fatalf("after the refusal: serial %d, records %d, refused %+v", st.Serial, st.Records, st.Refused)
	}
	if n := up.axfrs.Load(); n != 1 {
		t.Errorf("%d AXFR, want only the first copy's: an AXFR brings the same zone", n)
	}

	// Takes three out and puts one in, in more records than the cap: a change,
	// not the zone, so the whole zone is asked for, and fits.
	soa103, full := version(t, 103, 5) // 3 records
	up.set(soa103, full, []dns.RR{soa103, soa101, addr(t, 1), addr(t, 2), addr(t, 3), soa103, addr(t, 5), soa103})
	st = rig.round(nil)
	if st.Err != nil || st.Serial != 103 || st.Records != 3 || st.Refused == nil || st.Refused.Waiting {
		t.Fatalf("big delta, small zone: serial %d, records %d, refused %+v, err %v", st.Serial, st.Records, st.Refused, st.Err)
	}
	if n := up.axfrs.Load(); n != 2 {
		t.Errorf("%d AXFR, want 2", n)
	}
}

// A primary's version counts what it was given; the cap is not applied to it.
func TestPublishCountsItsRecords(t *testing.T) {
	s := xfr.NewServer(xfr.ServerConfig{Logger: log.New(io.Discard, "", 0)})
	z, err := s.AddZone(xfr.ZoneConfig{Name: zone, MaxRecords: 1})
	if err != nil {
		t.Fatal(err)
	}
	_, full := version(t, 1, 1, 2)
	if _, err := z.Publish(full[:len(full)-1]); err != nil {
		t.Fatal(err)
	}
	if snap, st := z.Snapshot(), z.Status(); snap == nil || snap.Records != 4 || st.Records != 4 {
		t.Errorf("snapshot %+v, status records %d, want 4", snap, st.Records)
	}
}
