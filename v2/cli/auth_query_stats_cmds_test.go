/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package cli

import (
	"strings"
	"testing"
	"time"

	tdns "github.com/johanix/tdns/v2"
	"github.com/spf13/cobra"
)

func TestFormatAuthCounters(t *testing.T) {
	out := formatAuthCounters(tdns.StatsResponse{State: &tdns.AuthStatsState{Level: "basic", ConfigLevel: "off"}, Queries: &tdns.AuthCountersReport{
		Since: time.Unix(0, 0), Queries: 4, NoReply: 1, Truncated: 2, Reset: true,
		Transports: map[string]uint64{"do53/udp": 3, "doh/3": 1},
		Rcodes:     map[string]uint64{"NOERROR": 3},
	}})
	var rows []string
	for _, l := range strings.Split(out, "\n") {
		rows = append(rows, strings.Join(strings.Fields(l), " "))
	}
	got := strings.Join(rows, "\n")
	for _, want := range []string{"4 queries since", "\ndo53/udp 3 75.0%\n", "\ndoq 0 0.0%\n", "\ndoh/3 1 25.0%\n",
		"\nNOERROR 3 75.0%\n", "\nno reply 1 25.0%\n", "\nTC 2 50.0%\n", "were reset", "basic is not saved: the config says off"} {
		if !strings.Contains(got, want) {
			t.Errorf("no %q in:\n%s", want, out)
		}
	}
	if out := formatAuthCounters(tdns.StatsResponse{State: &tdns.AuthStatsState{Level: "off", ConfigLevel: "basic"}}); !strings.Contains(out, "not counted") || !strings.Contains(out, "off is not saved") {
		t.Errorf("level off: %q, want it to say that nothing is counted, and that this is not saved", out)
	}
}

// A level that a restart will change back says so.
func TestFormatAuthStatsState(t *testing.T) {
	out := formatAuthStatsState(tdns.AuthStatsState{Level: "basic", ConfigLevel: "off"})
	if !strings.Contains(out, "basic (not saved: the config says off)") || !strings.Contains(out, "client-stats: off\n") {
		t.Errorf("got:\n%s", out)
	}
}

func TestAuthTreesHaveQueryStats(t *testing.T) {
	for name, tree := range map[string]*cobra.Command{"canonical": AuthCmd, "instance": NewAuthTree("auth2", "auth2")} {
		for _, sub := range []string{"queries", "level"} {
			if found, _, err := tree.Find([]string{"stats", sub}); err != nil || found.Name() != sub {
				t.Errorf("%s auth tree: stats %s not found (%v)", name, sub, err)
			}
		}
	}
}
