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
			{Zone: "a.example.", Transport: "do53/udp", Addr: "192.0.2.1", Kind: "timeout", Count: 7, Probes: 5, Last: time.Now(), Error: "i/o timeout"},
		}},
	}}
	out := formatAuthFails(rep, "label")
	line := strings.Join(strings.Fields(lineStarting(out, "ns.example.")), " ")
	if !strings.HasPrefix(line, "ns.example. a.example. do53/udp 192.0.2.1 timeout 7 5 ") || !strings.HasSuffix(line, "i/o timeout") {
		t.Errorf("line %q in\n%s", line, out)
	}
	if !strings.Contains(out, "(not itemised)") || strings.Contains(out, "ok.example.") {
		t.Errorf("want the rest counted, and no line for a server without fails:\n%s", out)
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
