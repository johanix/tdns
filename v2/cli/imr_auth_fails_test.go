/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package cli

import (
	"strings"
	"testing"
	"time"

	tdns "github.com/johanix/tdns/v2"
)

func TestFormatAuthFails(t *testing.T) {
	kept := 10
	rep := tdns.ImrAuthTransportsReport{FailDetails: &kept, Rows: []tdns.ImrAuthTransportsRow{
		{Server: "ok.example.", Shared: true},
		{Server: "ns.example.", Shared: true, FailedTotal: 9, FailsNotItemised: 2, Fails: []tdns.ImrAuthFail{
			{Zone: "a.example.", Transport: "do53/udp", Addr: "192.0.2.1", Kind: "timeout", Count: 7, Probes: 5, Last: time.Now(), Error: "i/o timeout",
				Qname: "www.a.example.", Qtype: "A", Client: "192.0.2.99", ClientQname: "alias.example.", ClientQtype: "HTTPS"},
			{Zone: "b.example.", Transport: "do53/udp", Addr: "192.0.2.1", Kind: "refused", Count: 1, Last: time.Now(), Qname: "b.example.", Qtype: "NS"},
		}},
	}}
	out := formatAuthFails(rep, "label")
	line := strings.Join(strings.Fields(lineStarting(out, "ns.example.")), " ")
	if !strings.HasPrefix(line, "ns.example. a.example. do53/udp 192.0.2.1 timeout 7 5 ") || !strings.HasSuffix(line, " www.a.example. A alias.example. HTTPS from 192.0.2.99 i/o timeout") {
		t.Errorf("line %q in\n%s", line, out)
	}
	if !strings.Contains(out, "internal") {
		t.Errorf("a fail without a client is not said to be internal:\n%s", out)
	}
	if !strings.Contains(out, "(not itemised)") || strings.Contains(out, "ok.example.") {
		t.Errorf("want the rest counted, and no line for a server without fails:\n%s", out)
	}

	// The evicted servers' fails are listed under their names, and the rest
	// counted, also when there are no others.
	evicted := tdns.ImrAuthTransportsReport{FailDetails: &kept, EvictedServers: 3, Evicted: &tdns.ImrAuthTransportsRow{FailedTotal: 9, FailsNotItemised: 7},
		EvictedFails: []tdns.ImrEvictedFail{{Server: "gone.example.", ImrAuthFail: tdns.ImrAuthFail{Zone: "c.example.", Transport: "do53/udp",
			Addr: "192.0.2.3", Kind: "timeout", Count: 2, Last: time.Now()}}}}
	if out := formatAuthFails(evicted, "label"); strings.Join(strings.Fields(lineStarting(out, "(3 evicted)")), " ") != "(3 evicted) (not itemised) 7" ||
		!strings.HasPrefix(strings.Join(strings.Fields(lineStarting(out, "gone.example.")), " "), "gone.example. (evicted) c.example. do53/udp 192.0.2.3 timeout 2 ") {
		t.Errorf("evicted fails only:\n%s", out)
	}
	// A name asked for over the API can hold anything.
	raw := tdns.ImrAuthTransportsReport{FailDetails: &kept, Rows: []tdns.ImrAuthTransportsRow{{Server: "ns.example.", Shared: true, FailedTotal: 1,
		Fails: []tdns.ImrAuthFail{{Zone: "a.example.", Count: 1, Qname: "a\tb\n.", Qtype: "A", ClientQname: "\x1b[2J.", ClientQtype: "A", Client: "imr query"}}}}}
	if out := formatAuthFails(raw, "label"); strings.ContainsAny(out, "\t\x1b") || !strings.Contains(out, "a?b?. A") || !strings.Contains(out, "?[2J. A from imr query") {
		t.Errorf("control characters in names: %q", out)
	}

	kept = 0
	if out := formatAuthFails(rep, "label"); !strings.Contains(out, "keeps no fail details") {
		t.Errorf("with 0 kept: %q", out)
	}
	rep.FailDetails = nil
	if out := formatAuthFails(rep, "label"); !strings.Contains(out, "predates") {
		t.Errorf("from an older resolver: %q", out)
	}
}
