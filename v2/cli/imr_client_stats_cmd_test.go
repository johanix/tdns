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

func TestFormatClientStats(t *testing.T) {
	at := time.Date(2026, 9, 28, 9, 41, 13, 0, time.UTC)
	rep := tdns.ImrClientStatsReport{
		Since: at.Add(-time.Hour), Clients: 3, EvictedClients: 1,
		EvictedCounts: map[string]uint64{"do53/udp": 5},
		Rows: []tdns.ImrClientStatsRow{
			{Client: "192.0.2.10", Counts: map[string]uint64{"do53/udp": 12, "dot": 340}, Total: 352,
				LastSeen: map[string]time.Time{"do53/udp": at.Add(-time.Minute), "dot": at}, LastAny: at},
			{Client: "2001:db8::53", Counts: map[string]uint64{"doq": 118}, Total: 118,
				LastSeen: map[string]time.Time{"doq": at.Add(-15 * time.Second)}, LastAny: at.Add(-15 * time.Second)},
		},
		Reset: true,
	}
	out := formatClientStats(rep, "total", false, false)
	for _, want := range []string{
		"3 clients held, 2 shown, 1 evicted",
		"53/UDP", "DOH/2",
		"192.0.2.10", "09:41:13 (dot)",
		"(1 evicted)",
		"a new period starts now",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	// No query came over HTTP/3, so there is no DOH/3 column.
	if strings.Contains(out, "DOH/3") {
		t.Errorf("DOH/3 shown without HTTP/3 queries:\n%s", out)
	}
	// The TOTAL line adds the evicted counts: 12+5 over Do53/UDP.
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "TOTAL") && !strings.Contains(line, "17") {
			t.Errorf("TOTAL line %q lacks the Do53/UDP total 17", line)
		}
	}
	// --sort total puts the busiest client first.
	if strings.Index(out, "192.0.2.10") > strings.Index(out, "2001:db8::53") {
		t.Errorf("sort by total: 192.0.2.10 (352) should come before 2001:db8::53 (118):\n%s", out)
	}
}

// #855's example: a client that uses all three levels is three rows, one that
// never asks for privacy stays one.
func TestFormatClientStatsPrivacy(t *testing.T) {
	at := time.Date(2026, 9, 30, 9, 16, 42, 0, time.UTC)
	rep := tdns.ImrClientStatsReport{
		Since: at.Add(-time.Hour), Clients: 2,
		Rows: []tdns.ImrClientStatsRow{
			{Client: "192.0.2.1", Counts: map[string]uint64{"do53/udp": 1500}, Total: 1500,
				ByPrivacy: map[string]map[string]uint64{"none": {"do53/udp": 1500}},
				LastSeen:  map[string]time.Time{"do53/udp": at}, LastAny: at},
			{Client: "192.0.2.6", Counts: map[string]uint64{"do53/udp": 99, "doh": 901}, Total: 1000,
				ByPrivacy: map[string]map[string]uint64{
					"none":          {"do53/udp": 99, "doh": 541},
					"opportunistic": {"doh": 230},
					"strict":        {"doh": 130},
				},
				LastSeen: map[string]time.Time{"doh": at}, LastAny: at},
		},
	}
	out := formatClientStats(rep, "addr", false, true)
	if f := strings.Fields(lineStarting(out, "192.0.2.6")); len(f) < 9 || f[1] != "none" || f[2] != "99" || f[6] != "541" || f[7] != "640" {
		t.Errorf("192.0.2.6 none row %v, want 99 over Do53/UDP, 541 over DoH, 640", f)
	}
	next := linesAfter(out, "192.0.2.6", 2)
	if len(next) != 2 || !strings.HasPrefix(strings.TrimSpace(next[0]), "opp.") || !strings.HasPrefix(strings.TrimSpace(next[1]), "strict") {
		t.Errorf("rows after 192.0.2.6: %q, want opp. then strict", next)
	}
	if f := strings.Fields(next[1]); len(f) != 7 || f[5] != "130" || f[6] != "130" {
		t.Errorf("strict row %v, want 130 over DoH", f)
	}
	// A client that never asked for privacy is one row.
	if after := linesAfter(out, "192.0.2.1", 1); len(after) != 1 || !strings.HasPrefix(after[0], "192.0.2.6") {
		t.Errorf("192.0.2.1 is followed by %q, want the next client", after)
	}
	// TOTAL: none 1640, opp. 230, strict 130.
	if f := strings.Fields(lineStarting(out, "TOTAL")); len(f) < 8 || f[1] != "none" || f[7] != "2140" {
		t.Errorf("TOTAL none row %v, want 2140", f)
	}

	out = formatClientStats(rep, "addr", true, false)
	if f := strings.Fields(lineStarting(out, "192.0.2.6")); len(f) < 7 || f[1] != "10%" || f[5] != "90%" || f[6] != "1000" {
		t.Errorf("192.0.2.6 --pct fields %v, want 10%% Do53/UDP, 90%% DoH, 1000", f)
	}
}

// DoH queries over HTTP/3 move from DOH/2 to DOH/3, per client, per PRIVACY
// level, for the evicted clients and in TOTAL.
func TestFormatClientStatsH3(t *testing.T) {
	at := time.Date(2026, 12, 9, 20, 27, 33, 0, time.UTC)
	rep := tdns.ImrClientStatsReport{
		Since: at.Add(-time.Minute), Clients: 2, EvictedClients: 1,
		EvictedCounts: map[string]uint64{"doh": 4}, EvictedH3Used: 3,
		Rows: []tdns.ImrClientStatsRow{
			{Client: "192.0.2.1", Counts: map[string]uint64{"do53/udp": 22}, Total: 22,
				LastSeen: map[string]time.Time{"do53/udp": at}, LastAny: at},
			{Client: "192.0.2.2", Counts: map[string]uint64{"doh": 10}, Total: 10,
				ByPrivacy: map[string]map[string]uint64{"none": {"doh": 6}, "strict": {"doh": 4}},
				H3Used:    7, H3ByPrivacy: map[string]uint64{"none": 3, "strict": 4},
				LastSeen: map[string]time.Time{"doh": at}, LastAny: at},
		},
	}
	out := formatClientStats(rep, "addr", false, false)
	header := strings.Fields(lineStarting(out, "CLIENT"))
	want := []string{"CLIENT", "53/UDP", "53/TCP", "DOT", "DOQ", "DOH/2", "DOH/3", "TOTAL", "LAST", "SEEN"}
	if strings.Join(header, " ") != strings.Join(want, " ") {
		t.Errorf("header %v, want %v", header, want)
	}
	for _, c := range []struct {
		line       string
		doh2, doh3 string
		total      string
	}{
		{"192.0.2.1", "0", "0", "22"},
		{"192.0.2.2", "3", "7", "10"},
		{"(1 evicted)", "1", "3", "4"},
		{"TOTAL", "4", "10", "36"},
	} {
		f := strings.Fields(lineStarting(out, c.line))
		if c.line == "(1 evicted)" {
			f = append([]string{c.line}, f[2:]...)
		}
		if len(f) < 8 || f[5] != c.doh2 || f[6] != c.doh3 || f[7] != c.total {
			t.Errorf("%s row %v, want DOH/2 %s, DOH/3 %s, TOTAL %s", c.line, f, c.doh2, c.doh3, c.total)
		}
	}

	// --privacy splits DOH/3 by level too.
	out = formatClientStats(rep, "addr", false, true)
	if f := strings.Fields(lineStarting(out, "192.0.2.2")); len(f) < 9 || f[1] != "none" || f[6] != "3" || f[7] != "3" || f[8] != "6" {
		t.Errorf("192.0.2.2 none row %v, want DOH/2 3, DOH/3 3, TOTAL 6", f)
	}
	if next := linesAfter(out, "192.0.2.2", 1); len(next) != 1 {
		t.Errorf("no strict row after 192.0.2.2:\n%s", out)
	} else if f := strings.Fields(next[0]); len(f) != 8 || f[0] != "strict" || f[5] != "0" || f[6] != "4" || f[7] != "4" {
		t.Errorf("192.0.2.2 strict row %v, want DOH/2 0, DOH/3 4, TOTAL 4", f)
	}
}
