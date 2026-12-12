package xfr

import (
	"fmt"
	"io"
	"log"
	"runtime"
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
	bs := &batchState{rrs: &rrs, count: &count, estimatedSize: &size, batchNum: &batch,
		totalSent: &total, outbound: out, done: done,
		zone: "send.test.", logger: log.New(io.Discard, "", 0)}

	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	for _, set := range sets {
		if !appendRRset(bs, set) {
			t.Fatal("transfer aborted")
		}
	}
	sent, err := finishTransferWithTrailingSOA(bs, soa)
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
		if len(wire) >= SafeMessageSize {
			t.Errorf("message %d is %d bytes", messages, len(wire))
		}
		if messages < batch && len(wire) < SafeMessageSize*9/10 {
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

func mustRR(t *testing.T, s string) dns.RR {
	t.Helper()
	rr, err := dns.NewRR(s)
	if err != nil {
		t.Fatalf("%q: %v", s, err)
	}
	return rr
}
