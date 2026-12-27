/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package tdns

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/johanix/tdns/v2/cache"
	core "github.com/johanix/tdns/v2/core"
	"github.com/miekg/dns"
)

// The report carries the fails only when asked, says how many are kept, and
// counts what they leave out of FAIL.
func TestAuthTransportsFails(t *testing.T) {
	imr := runningImr(t, ImrEngineConf{})
	if got := imr.AuthFailDetails(); got != cache.DefaultAuthFailDetails {
		t.Fatalf("%d fails kept by default, want %d", got, cache.DefaultAuthFailDetails)
	}
	as := imr.Cache.GetOrCreateAuthServer("ns1.example.net.")
	as.IncrementFailedCounter(core.TransportDoT)
	for _, zone := range []string{"a.example.", "b.example.", "b.example."} {
		as.RecordFail(cache.FailKey{Zone: zone, Transport: core.TransportDo53, Addr: "192.0.2.1", Kind: cache.FailTimeout},
			cache.FailQuery{Sent: cache.Question{Name: "www." + zone, Type: dns.TypeA},
				ClientQ: cache.Question{Name: "alias.example.", Type: dns.TypeHTTPS}, Client: "192.0.2.99"},
			false, errors.New("i/o timeout"), 10)
	}
	filter := []string{"ns1.example.net."}

	raw, err := json.Marshal(imr.AuthTransportsSnapshot(filter, "", false, false))
	if err != nil || strings.Contains(string(raw), `"fail`+`s`) || strings.Contains(string(raw), "fail_details") {
		t.Errorf("not asked for, the report is %s (%v)", raw, err)
	}

	rep := imr.AuthTransportsSnapshot(filter, "", false, true)
	if rep.FailDetails == nil || *rep.FailDetails != 10 || len(rep.Rows) != 1 {
		t.Fatalf("report %+v, want one row and 10 fails kept", rep)
	}
	row := rep.Rows[0]
	if row.FailedTotal != 4 || len(row.Fails) != 2 || row.FailsNotItemised != 1 {
		t.Fatalf("row %+v, want 4 failed, 2 fails, 1 not itemised", row)
	}
	if f := row.Fails[0]; f.Zone != "b.example." || f.Transport != "do53/udp" || f.Count != 2 || f.Error != "i/o timeout" {
		t.Errorf("first fail %+v, want b.example. over do53/udp twice", f)
	}

	if f := row.Fails[0]; f.Qname != "www.b.example." || f.Qtype != "A" ||
		f.ClientQname != "alias.example." || f.ClientQtype != "HTTPS" || f.Client != "192.0.2.99" {
		t.Errorf("first fail %+v, want its query and the client's", f)
	}

	// The cache-only report has no way to ask for them, and does not have them.
	if rep := ImrAuthTransportsSnapshot(imr.Cache, filter, "", false); len(rep.Rows) != 1 || rep.Rows[0].Fails != nil {
		t.Errorf("the cache-only report is %+v, want one row without fails", rep)
	}

	// A smaller number holds for the report at once, and 0 leaves only the count.
	for n, notItemised := range map[int]uint64{1: 2, 0: 4} {
		imr.SetAuthFailDetails(&n)
		rep := imr.AuthTransportsSnapshot(filter, "", false, true)
		if *rep.FailDetails != n || len(rep.Rows[0].Fails) != n || rep.Rows[0].FailsNotItemised != notItemised {
			t.Errorf("with %d kept: %+v, want %d not itemised", n, rep.Rows[0], notItemised)
		}
	}
}

func TestAuthFailDetailsReloads(t *testing.T) {
	boot := ImrEngineConf{}
	imr := runningImr(t, boot)
	conf := writeImrConfig(t, `imrengine:
   tuning:
      auth-fail-details: 0
   forward:
      - zone: .
        upstreams:
           - addr: 192.0.2.1
`)
	conf.Internal.ImrEngine = imr
	conf.Imr = boot
	res, err := conf.applyImrEngineReload()
	if err != nil {
		t.Fatalf("applyImrEngineReload: %v", err)
	}
	if len(res.RestartRequired) != 0 || imr.AuthFailDetails() != 0 {
		t.Errorf("restart required %v, %d fails kept; want none and 0", res.RestartRequired, imr.AuthFailDetails())
	}
}

func TestValidateAuthFailDetails(t *testing.T) {
	for n, ok := range map[int]bool{-1: false, 0: true, 10: true, cache.MaxAuthFailDetails: true, cache.MaxAuthFailDetails + 1: false} {
		if err := (ImrTuningConf{AuthFailDetails: &n}).ValidateAuthFailDetails(); (err == nil) != ok {
			t.Errorf("auth-fail-details %d: error %v, want ok=%v", n, err, ok)
		}
	}
	if err := (ImrTuningConf{}).ValidateAuthFailDetails(); err != nil {
		t.Errorf("unset: %v", err)
	}
}

// A value from an embedding program, which nothing validated, is moved into
// the range: the report with a negative one panicked.
func TestSetAuthFailDetailsOutOfRange(t *testing.T) {
	imr := runningImr(t, ImrEngineConf{})
	imr.Cache.GetOrCreateAuthServer("ns1.example.net.")
	for n, want := range map[int]int{-1: 0, cache.MaxAuthFailDetails + 1: cache.MaxAuthFailDetails} {
		imr.SetAuthFailDetails(&n)
		if rep := imr.AuthTransportsSnapshot(nil, "", false, true); rep.FailDetails == nil || *rep.FailDetails != want {
			t.Errorf("set to %d: the report says %v, want %d", n, rep.FailDetails, want)
		}
	}
}

// An evicted server's fails stay in the report under its name, when they are
// asked for, and a selection applies to them.
func TestEvictedFailsAreReported(t *testing.T) {
	imr := runningImr(t, ImrEngineConf{})
	imr.Cache.SetAuthServerSlots(1)
	imr.Cache.SetAuthServerHold(0)
	for _, ns := range []string{"ns1.example.net.", "ns2.example.net.", "ns3.example.net."} {
		imr.Cache.GetOrCreateAuthServer(ns).RecordFail(cache.FailKey{Zone: "a.example.", Transport: core.TransportDo53, Addr: "192.0.2.1",
			Kind: cache.FailTimeout}, cache.FailQuery{}, false, errors.New("i/o timeout"), 10)
	}
	rep := imr.AuthTransportsSnapshot(nil, "", false, true)
	if ev := rep.Evicted; ev == nil || ev.FailedTotal == 0 || uint64(len(rep.EvictedFails)) != ev.FailedTotal || ev.FailsNotItemised != 0 {
		t.Fatalf("evicted row %+v, fails %+v, want each fail listed", ev, rep.EvictedFails)
	}
	first := rep.EvictedFails[len(rep.EvictedFails)-1]
	if first.Server != "ns1.example.net." || first.Zone != "a.example." || first.Kind != cache.FailTimeout {
		t.Errorf("fail %+v, want ns1's", first)
	}
	for _, tc := range []struct {
		filter []string
		zone   string
		want   int
	}{
		{[]string{"ns1.example.net."}, "", 1},
		{[]string{"example.org."}, "", 0},
		{nil, "a.example.", len(rep.EvictedFails)},
		{nil, "b.example.", 0},
	} {
		if got := imr.AuthTransportsSnapshot(tc.filter, tc.zone, false, true).EvictedFails; len(got) != tc.want {
			t.Errorf("filter %v zone %q: %d evicted fails, want %d", tc.filter, tc.zone, len(got), tc.want)
		}
	}
	if got := imr.AuthTransportsSnapshot(nil, "", false, false).EvictedFails; got != nil {
		t.Errorf("evicted fails %+v in a report that did not ask for them", got)
	}
	if got := ImrAuthTransportsSnapshot(imr.Cache, nil, "", false).EvictedFails; got != nil {
		t.Errorf("evicted fails %+v from the cache-only helper", got)
	}
	off := 0
	imr.SetAuthFailDetails(&off)
	if got := imr.AuthTransportsSnapshot(nil, "", false, true).EvictedFails; got != nil {
		t.Errorf("evicted fails %+v with auth-fail-details 0", got)
	}
}
