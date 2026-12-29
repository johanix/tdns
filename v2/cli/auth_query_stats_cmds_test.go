/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package cli

import (
	"slices"
	"strings"
	"testing"
	"time"

	tdns "github.com/johanix/tdns/v2"
	"github.com/spf13/cobra"
)

func TestFormatAuthCounters(t *testing.T) {
	out := formatAuthCounters(tdns.StatsResponse{State: &tdns.AuthStatsState{Level: "basic", ConfigLevel: "off"}, Queries: &tdns.AuthCountersReport{
		Since: time.Unix(0, 0), Reset: true, AuthCounters: tdns.AuthCounters{
			Queries: 4, NoReply: 1, Truncated: 2,
			Transports: map[string]uint64{"do53/udp": 3, "doh/3": 1},
			Rcodes:     map[string]uint64{"NOERROR": 3},
		}}})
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

// The busiest zone first, then the queries for no zone and the total; with
// zones named, only those.
func TestFormatAuthZoneCounters(t *testing.T) {
	counters := func(n uint64, rcode string) tdns.AuthCounters {
		return tdns.AuthCounters{Queries: n, Transports: map[string]uint64{"dot": n}, Rcodes: map[string]uint64{rcode: n}}
	}
	noZone := counters(1, "REFUSED")
	resp := tdns.StatsResponse{Queries: &tdns.AuthCountersReport{AuthCounters: counters(9, "NOERROR"), NoZone: &noZone,
		Zones: []tdns.AuthZoneCounters{{Zone: "a.example.", AuthCounters: counters(3, "NXDOMAIN")}, {Zone: "b.example.", AuthCounters: counters(5, "NOERROR")}}}}
	table := func(out string) string {
		var rows []string
		for _, l := range strings.Split(out, "\n")[2:] {
			rows = append(rows, strings.Join(strings.Fields(l), " "))
		}
		return strings.Join(rows, "\n")
	}
	const want = `QUERIES do53/udp do53/tcp dot doq doh/2 doh/3 ZONE
5 0 0 5 0 0 0 b.example.
3 0 0 3 0 0 0 a.example.
1 0 0 1 0 0 0 (no zone)
9 0 0 9 0 0 0 TOTAL

NOERROR FORMERR SERVFAIL NXDOMAIN NOTIMP REFUSED BADVERS other no reply TC ZONE
5 0 0 0 0 0 0 0 0 0 b.example.
0 0 0 3 0 0 0 0 0 0 a.example.
0 0 0 0 0 1 0 0 0 0 (no zone)
9 0 0 0 0 0 0 0 0 0 TOTAL
`
	if got := table(formatAuthZoneCounters(resp, false)); got != want {
		t.Errorf("got:\n%s\nwant:\n%s", got, want)
	}
	if out := formatAuthZoneCounters(resp, true); strings.Contains(out, "TOTAL") || strings.Contains(out, "(no zone)") || !strings.Contains(out, "9 queries to the whole server since") {
		t.Errorf("zones asked for by name: want no other rows, and the count named as the server's:\n%s", out)
	}
	resp.State = &tdns.AuthStatsState{Level: "zones", ConfigLevel: "basic"}
	if out := formatAuthZoneCounters(resp, false); !strings.Contains(out, "zones is not saved: the config says basic") {
		t.Errorf("a level that is not the config's:\n%s", out)
	}
	if out := formatAuthZoneCounters(tdns.StatsResponse{}, false); !strings.Contains(out, "stats level zones") {
		t.Errorf("level off: %q, want it to name the level zones", out)
	}
	// A reset clears the counters also when there is nothing to show.
	resp.Queries.Zones, resp.Queries.Reset = nil, true
	if out := formatAuthZoneCounters(resp, true); !strings.Contains(out, "None of the zones") || !strings.Contains(out, "were reset") {
		t.Errorf("no such zone: %q", out)
	}
	resp.Queries.NoZone = nil
	resp.State.Level = "off"
	if out := formatAuthZoneCounters(resp, false); !strings.Contains(out, "not counted per zone") || !strings.Contains(out, "off is not saved") || !strings.Contains(out, "were reset") {
		t.Errorf("level basic: %q", out)
	}
}

// An empty -z goes to the server, which refuses it: it must not ask for
// every zone.
func TestAuthQueriesPost(t *testing.T) {
	c := newAuthQueriesCmd("auth")
	if err := c.ParseFlags([]string{"-z", "a.example, b.example. ", "-z", ""}); err != nil {
		t.Fatal(err)
	}
	zones, _ := c.Flags().GetStringArray("zone")
	sp := authQueriesPost(zones, false, true)
	if !slices.Equal(sp.Zones, []string{"a.example.", "b.example.", ""}) || !sp.Reset || sp.Command != "queries" {
		t.Errorf("request %+v", sp)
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
