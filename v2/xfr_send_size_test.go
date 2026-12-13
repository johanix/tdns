package tdns

import (
	"fmt"
	"io"
	"log"
	"runtime"
	"strings"
	"testing"

	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

// Filling the messages of a transfer must not pack the pending batch over and
// over: with that, 20000 records allocated more than a gigabyte.
func TestTransferMessagesAreFilledWithoutRepacking(t *testing.T) {
	const n = 20000
	sets := make([]core.RRset, n)
	for i := range sets {
		name := fmt.Sprintf("host%05d.send.test.", i)
		rrs := []dns.RR{mustRR(t, name+" 300 IN A 192.0.2.1")}
		var sigs []dns.RR
		if i%4 == 0 {
			sigs = []dns.RR{mustRR(t, name+" 300 IN RRSIG A 13 3 300 20270101000000 20261201000000 12345 send.test. "+
				"mdsswUyr3DPW132mOi8V9xESWE8jTo0dxCjjnopKl+GqJxpVXckHAeF+KkxLbxILfDLUT0rAK9iUzy1L53eKGQ==")}
		}
		sets[i] = core.RRset{Name: name, RRtype: dns.TypeA, RRs: rrs, RRSIGs: sigs}
	}
	soa := mustRR(t, "send.test. 300 IN SOA ns.send.test. host.send.test. 1 3600 600 86400 300").(*dns.SOA)

	out := make(chan *dns.Envelope, n) // never blocks
	done := make(chan struct{})
	var count, total, size int
	batch := 1
	rrs := []dns.RR{}
	zd := &ZoneData{ZoneName: "send.test.", Logger: log.New(io.Discard, "", 0)}
	bs := &batchState{rrs: &rrs, count: &count, estimatedSize: &size, batchNum: &batch,
		totalSent: &total, outbound: out, done: done, zd: zd}

	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	for _, set := range sets {
		if !appendRRset(bs, set) {
			t.Fatal("transfer aborted")
		}
	}
	sent, err := zd.finishTransferWithTrailingSOA(bs, soa)
	runtime.ReadMemStats(&after)
	if err != nil {
		t.Fatal(err)
	}
	close(out)

	if got := (after.TotalAlloc - before.TotalAlloc) >> 20; got > 20 {
		t.Errorf("filling %d records allocated %d MB, want at most 20", n, got)
	}
	var records, messages int
	var last []dns.RR
	for env := range out {
		m := new(dns.Msg)
		m.Answer = env.RR
		wire, err := m.Pack()
		if err != nil {
			t.Fatal(err)
		}
		messages++
		records += len(env.RR)
		last = env.RR
		if len(wire) >= safeMessageSize {
			t.Errorf("message %d is %d bytes", messages, len(wire))
		}
		if messages < batch && len(wire) < safeMessageSize*9/10 {
			t.Errorf("message %d is only %d bytes", messages, len(wire))
		}
	}
	if want := n + n/4 + 1; records != want || sent != want {
		t.Errorf("sent %d, reported %d, want %d", records, sent, want)
	}
	if last[len(last)-1] != dns.RR(soa) {
		t.Errorf("the transfer does not end with the SOA")
	}
}

// dns.Len counts an escaped byte of text data as it is written, so such a
// record can look four times its size. It is measured before it is refused,
// and a set that really is too large still is.
func TestTransferSendsRRsetThatOnlyLooksTooLarge(t *testing.T) {
	txt := func(strs int, chunk string) core.RRset {
		rr := &dns.TXT{Hdr: dns.RR_Header{Name: "x.send.test.", Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 300}}
		for range strs {
			rr.Txt = append(rr.Txt, chunk)
		}
		return core.RRset{Name: rr.Hdr.Name, RRtype: dns.TypeTXT, RRs: []dns.RR{rr}}
	}
	out := make(chan *dns.Envelope, 8) // never blocks
	var count, total, size int
	batch := 1
	rrs := []dns.RR{}
	zd := &ZoneData{ZoneName: "send.test.", Logger: log.New(io.Discard, "", 0)}
	bs := &batchState{rrs: &rrs, count: &count, estimatedSize: &size, batchNum: &batch,
		totalSent: &total, outbound: out, done: make(chan struct{}), zd: zd}

	escaped := txt(64, strings.Repeat(`\000`, 250))
	if got := dns.Len(escaped.RRs[0]); got < safeMessageSize {
		t.Fatalf("dns.Len no longer overestimates the record (%d), so this tests nothing", got)
	}
	if !appendRRset(bs, escaped) {
		t.Fatal("a record of 16 kB was refused")
	}
	if size >= safeMessageSize/2 {
		t.Errorf("the message is counted as %d bytes, want the record's measured size", size)
	}
	two := txt(140, strings.Repeat("a", 250))
	two.RRs = append(two.RRs, txt(140, strings.Repeat("b", 250)).RRs...)
	if appendRRset(bs, two) {
		t.Error("a set too large for a message was accepted")
	}
}
