package interop

import (
	"fmt"
	"hash/fnv"
	"io"
	"log"
	"net"
	"os"
	"runtime"
	"runtime/metrics"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/johanix/tdns/v2/xfr"
	"github.com/miekg/dns"
)

const (
	scaleZone    = "scale.test."
	minScaleSize = 100
)

// scaleSizes are the zone sizes in records: XFR_INTEROP_SIZES, a comma
// separated list, or 100000. "0" runs none. The smallest size is
// minScaleSize: below it the changes made to the zone would reach its apex.
func scaleSizes(t *testing.T) []int {
	list := os.Getenv("XFR_INTEROP_SIZES")
	if list == "" {
		list = "100000"
	}
	var out []int
	for _, f := range strings.Split(list, ",") {
		n, err := strconv.Atoi(strings.TrimSpace(f))
		if err != nil {
			t.Fatalf("XFR_INTEROP_SIZES: %v", err)
		}
		if n == 0 {
			continue
		}
		if n < minScaleSize {
			t.Fatalf("XFR_INTEROP_SIZES: %d records is too few; the smallest is %d", n, minScaleSize)
		}
		out = append(out, n)
	}
	return out
}

// scaleRecords is a zone of n records: an SOA, two NS with their addresses, and
// names with one record each, A, AAAA, TXT and CNAME in turn.
func scaleRecords(t *testing.T, n int) []dns.RR {
	out := records(t, scaleZone, []string{
		scaleZone + " 3600 IN NS ns1." + scaleZone,
		scaleZone + " 3600 IN NS ns2." + scaleZone,
		"ns1." + scaleZone + " 3600 IN A 192.0.2.1",
		"ns2." + scaleZone + " 3600 IN A 192.0.2.2",
	})
	for i := 0; len(out) < n; i++ {
		hdr := dns.RR_Header{Name: fmt.Sprintf("n%07d.%s", i, scaleZone), Class: dns.ClassINET, Ttl: 300}
		var rr dns.RR
		switch i % 4 {
		case 0:
			hdr.Rrtype = dns.TypeA
			rr = &dns.A{Hdr: hdr, A: net.IPv4(10, byte(i>>16), byte(i>>8), byte(i))}
		case 1:
			hdr.Rrtype = dns.TypeAAAA
			rr = &dns.AAAA{Hdr: hdr, AAAA: net.ParseIP(fmt.Sprintf("2001:db8::%x:%x", i>>16, i&0xffff))}
		case 2:
			hdr.Rrtype = dns.TypeTXT
			rr = &dns.TXT{Hdr: hdr, Txt: []string{fmt.Sprintf("record %d", i)}}
		case 3:
			hdr.Rrtype = dns.TypeCNAME
			rr = &dns.CNAME{Hdr: hdr, Target: "."}
		}
		out = append(out, rr)
	}
	return out
}

// fewChanges changes five records, removes five and adds five.
func fewChanges(records []dns.RR) []dns.RR {
	out := append([]dns.RR(nil), records...)
	step := len(out) / 20
	for i := 1; i <= 5; i++ {
		rr := dns.Copy(out[i*step])
		rr.Header().Ttl = 600
		out[i*step] = rr
	}
	for i := 6; i <= 10; i++ {
		out[i*step] = &dns.A{Hdr: dns.RR_Header{Name: fmt.Sprintf("added%d.%s", i, scaleZone),
			Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300}, A: net.IPv4(192, 0, 2, byte(i))}
	}
	for i := 11; i <= 15; i++ {
		rr := dns.Copy(out[i*step])
		rr.Header().Name = fmt.Sprintf("renamed%d.%s", i, scaleZone)
		out[i*step] = rr
	}
	return out
}

// digest identifies a set of distinct records without holding it: their number
// and the sum of their hashes.
type digest struct {
	n   int
	sum uint64
}

func (d *digest) add(rr dns.RR) {
	h := fnv.New64a()
	h.Write([]byte(canon(rr)))
	d.n++
	d.sum += h.Sum64()
}

func digestOf(records []dns.RR, serial uint32) digest {
	var d digest
	for _, rr := range records {
		if soa, ok := rr.(*dns.SOA); ok {
			soa = dns.Copy(soa).(*dns.SOA)
			soa.Serial = serial
			rr = soa
		}
		d.add(rr)
	}
	return d
}

func digestAXFR(addr string) (digest, error) {
	var d digest
	var opening, last dns.RR
	soas := 0
	err := axfrEach(addr, scaleZone, func(rr dns.RR) {
		last = rr
		if rr.Header().Rrtype == dns.TypeSOA {
			if soas++; soas > 1 {
				return // the closing SOA, compared below
			}
			opening = rr
		}
		d.add(rr)
	})
	if err == nil && (soas != 2 || canon(last) != canon(opening)) {
		err = fmt.Errorf("the transfer opened with %v and closed with %v", opening, last)
	}
	return d, err
}

func heapNow() (objects, mapped uint64) {
	s := []metrics.Sample{
		{Name: "/memory/classes/heap/objects:bytes"},
		{Name: "/memory/classes/total:bytes"},
		{Name: "/memory/classes/heap/released:bytes"},
	}
	metrics.Read(s)
	return s[0].Value.Uint64(), s[1].Value.Uint64() - s[2].Value.Uint64()
}

// watchMemory samples until the returned function is called, which gives the
// peaks: heap objects, and all memory the Go runtime holds.
func watchMemory() func() (objects, mapped uint64) {
	var peakObjects, peakMapped uint64
	sample := func() {
		o, m := heapNow()
		peakObjects, peakMapped = max(peakObjects, o), max(peakMapped, m)
	}
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		tick := time.NewTicker(5 * time.Millisecond)
		defer tick.Stop()
		for {
			sample()
			select {
			case <-stop:
				return
			case <-tick.C:
			}
		}
	}()
	// Safe to call again: a phase that fails leaves the stop to a defer.
	var once sync.Once
	return func() (uint64, uint64) {
		once.Do(func() {
			close(stop)
			wg.Wait()
			sample()
		})
		return peakObjects, peakMapped
	}
}

func liveHeap() uint64 {
	runtime.GC()
	o, _ := heapNow()
	return o
}

func maxRSS() uint64 {
	var u syscall.Rusage
	_ = syscall.Getrusage(syscall.RUSAGE_SELF, &u)
	if runtime.GOOS == "darwin" {
		return uint64(u.Maxrss) // bytes
	}
	return uint64(u.Maxrss) * 1024
}

func mb(b uint64) string { return fmt.Sprintf("%d MB", b>>20) }

// convergence waits for every secondary at once and logs how long each took,
// counted from began.
func convergence(t *testing.T, began time.Time, serial uint32, secs ...*secondary) {
	t.Helper()
	var wg sync.WaitGroup
	took := make([]time.Duration, len(secs))
	for i, s := range secs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for time.Since(began) < 30*time.Minute {
				if have, _, ok := served(s.addr(), scaleZone); ok && have == serial {
					took[i] = time.Since(began)
					return
				}
				time.Sleep(50 * time.Millisecond)
			}
		}()
	}
	wg.Wait()
	for i, s := range secs {
		if took[i] == 0 {
			t.Fatalf("%s did not reach serial %d", s.Label, serial)
		}
		t.Logf("%s serves serial %d %s after Publish was called", s.Label, serial, took[i].Round(10*time.Millisecond))
	}
}

// discard is a transport that takes every message and sends none, so that what
// SendZone itself costs can be timed.
type discard struct{ msgs int }

func (d *discard) LocalAddr() net.Addr         { return &net.TCPAddr{} }
func (d *discard) RemoteAddr() net.Addr        { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)} }
func (d *discard) WriteMsg(*dns.Msg) error     { d.msgs++; return nil }
func (d *discard) Write(b []byte) (int, error) { return len(b), nil }
func (d *discard) Close() error                { return nil }
func (d *discard) TsigStatus() error           { return nil }
func (d *discard) TsigTimersOnly(bool)         {}
func (d *discard) Hijack()                     {}

// What it costs to send a zone, with no network, client or nameserver, beside
// what it costs to pack each of its records once. It only reports.
func TestSendCost(t *testing.T) {
	requireRig(t)
	const n = 20000
	z, err := xfr.NewServer(xfr.ServerConfig{}).AddZone(xfr.ZoneConfig{Name: scaleZone})
	if err != nil {
		t.Fatal(err)
	}
	rrs := scaleRecords(t, n)
	publish(t, z, rrs)
	m := new(dns.Msg)
	m.SetAxfr(scaleZone)
	d := &discard{}
	began := time.Now()
	if _, err := xfr.SendZone(d, m, xfr.Outbound{ZoneName: scaleZone, Snapshot: z.Snapshot(), Logger: log.New(io.Discard, "", 0)}); err != nil {
		t.Fatal(err)
	}
	send := time.Since(began)
	buf := make([]byte, dns.MaxMsgSize)
	began = time.Now()
	for _, rr := range rrs {
		if _, err := dns.PackRR(rr, buf, 0, nil, false); err != nil {
			t.Fatal(err)
		}
	}
	t.Logf("%d records: SendZone %s in %d messages (%d us a record); packing each record once %s",
		n, send.Round(time.Millisecond), d.msgs, send.Microseconds()/n, time.Since(began).Round(time.Millisecond))
}

func TestScale(t *testing.T) {
	requireRig(t)
	for _, n := range scaleSizes(t) {
		t.Run(strconv.Itoa(n), func(t *testing.T) { scale(t, n) })
	}
}

func scale(t *testing.T, n int) {
	key := newKey("rig-key.", "hmac-sha256")
	p := newPrimary(t, "", "bind", "nsd", "client")
	p.setKey(key)
	bind := newBIND(t, "bind", p.secZone("bind", scaleZone, key))
	nsd := newNSD(t, "nsd", p.secZone("nsd", scaleZone, key))
	acl := append(downstreams(key), xfr.AclEntry{Prefix: "127.0.0.1/32", Key: xfr.NOKEY}) // for the client
	z := p.addZone(xfr.ZoneConfig{Name: scaleZone, Notify: notifyList(key, bind, nsd), Downstreams: acl})
	v1 := scaleRecords(t, n)
	bind.start()
	nsd.start()

	publishTimed := func(z *xfr.Served, records []dns.RR, what string) (uint32, time.Time) {
		t.Helper()
		before := liveHeap()
		stop := watchMemory()
		defer stop()
		began := time.Now()
		serial := publish(t, z, records)
		took := time.Since(began)
		objects, mapped := stop()
		t.Logf("%s: Publish %s; heap %s before, peak %s (runtime %s); process max RSS so far %s",
			what, took.Round(time.Millisecond), mb(before), mb(objects), mb(mapped), mb(maxRSS()))
		return serial, began
	}
	transfers := func(mark int) {
		t.Helper()
		for _, q := range p.rec.since(mark, "") {
			t.Logf("primary saw %s; sent in %s", q, q.Took.Round(time.Millisecond))
		}
	}

	t.Logf("%d records", len(v1))
	mark := p.rec.mark()
	serial, began := publishTimed(z, v1, "first version")
	stop := watchMemory()
	defer stop()
	convergence(t, began, serial, bind, nsd)
	objects, mapped := stop()
	transfers(mark)
	t.Logf("while both transferred: heap peak %s (runtime %s); after GC, records and zone held: %s", mb(objects), mb(mapped), mb(liveHeap()))

	mark, began = p.rec.mark(), time.Now()
	got := 0
	if err := axfrEach(p.addrs["client"], scaleZone, func(dns.RR) { got++ }); err != nil {
		t.Fatal(err)
	}
	t.Logf("AXFR by a client that only counts: %d RRs in %s", got, time.Since(began).Round(time.Millisecond))

	v2 := fewChanges(v1)
	mark = p.rec.mark()
	serial, began = publishTimed(z, v2, "15 records changed")
	convergence(t, began, serial, bind, nsd)
	sent(t, p, mark, "delta", bind, nsd) // one from each
	want := digestOf(v2, serial)
	for _, s := range []*secondary{bind, nsd} {
		have, err := digestAXFR(s.addr())
		if err != nil {
			t.Fatalf("%s: %v", s.Label, err)
		}
		if have != want {
			t.Errorf("%s serves %d records, digest %x; published %d, %x", s.Label, have.n, have.sum, want.n, want.sum)
		} else {
			t.Logf("%s serves exactly what was published: %d records", s.Label, have.n)
		}
	}

	// The same change with no IXFR history, to see what building the history costs.
	if err := p.srv.RemoveZone(scaleZone); err != nil {
		t.Fatal(err)
	}
	z = p.addZone(xfr.ZoneConfig{Name: scaleZone, Downstreams: acl, IxfrLimits: xfr.IxfrLimits{Records: -1}})
	publishTimed(z, v1, "history off, first version")
	publishTimed(z, v2, "history off, 15 records changed")
}
