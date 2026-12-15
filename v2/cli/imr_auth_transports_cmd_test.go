/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */
package cli

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	tdns "github.com/johanix/tdns/v2"
)

func authTransportsTestReport() tdns.ImrAuthTransportsReport {
	at := time.Date(2026, 9, 29, 11, 23, 47, 0, time.UTC)
	return tdns.ImrAuthTransportsReport{
		Since: at.Add(-time.Hour), Servers: 4,
		Rows: []tdns.ImrAuthTransportsRow{
			{Server: "ns1.example.net.", Shared: true, Zones: []string{"example.net."},
				Signal: map[string]uint8{"doh": 0, "dot": 40, "do53": 100, "doq": 30}, SignalSource: "oots",
				Counts: map[string]uint64{"do53/udp": 345, "dot": 12, "doq": 1},
				ByPrivacy: map[string]map[string]uint64{
					"none":     {"do53/udp": 300, "dot": 2},
					"strict":   {"dot": 10, "doq": 1},
					"internal": {"do53/udp": 45},
				},
				Expected: map[string]map[string]uint8{
					"none":          {"do53": 30, "dot": 40, "doq": 30},
					"opportunistic": {"dot": 57, "doq": 43},
					"strict":        {"dot": 57, "doq": 43},
				},
				LastUsed: map[string]time.Time{"do53/udp": at.Add(-time.Minute), "dot": at}, LastAny: at,
				Total: 358, FailedTotal: 7, Truncated: 2},
			{Server: "ns2.example.net.", Shared: true, Zones: []string{"example.net.", "sub.example.net."},
				Counts:    map[string]uint64{"do53/udp": 900},
				ByPrivacy: map[string]map[string]uint64{"none": {"do53/udp": 900}},
				Expected:  map[string]map[string]uint8{"none": {"do53": 100}, "opportunistic": {"do53": 100}},
				LastUsed:  map[string]time.Time{"do53/udp": at.Add(-time.Hour)}, LastAny: at.Add(-time.Hour),
				Total: 900},
			{Server: "ns1.example.net.", Src: "stub", Zones: []string{"stub.test."},
				Signal: map[string]uint8{"do53": 100}, SignalSource: "config", Counts: map[string]uint64{}},
		},
		Reset: true,
	}
}

// lineStarting is the first line of out that starts with prefix.
func lineStarting(out, prefix string) string {
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, prefix) {
			return line
		}
	}
	return ""
}

// linesAfter is the n lines that follow the first line starting with prefix.
func linesAfter(out, prefix string, n int) []string {
	lines := strings.Split(out, "\n")
	for i, line := range lines {
		if strings.HasPrefix(line, prefix) && i+n < len(lines) {
			return lines[i+1 : i+1+n]
		}
	}
	return nil
}

func TestFormatAuthTransports(t *testing.T) {
	out := formatAuthTransports(authTransportsTestReport(), "name", false, false)
	for _, want := range []string{
		"4 auth servers held, 3 shown, 0 evicted",
		"counters since 2026-09-29 10:23:47",
		"AUTH SERVER", "ZONES", "53/UDP", "53/TCP", "DOH/2", "FAIL", "TC", "LAST USED", "OOTS",
		"11:23:47 (dot)",
		"ns1.example.net. (stub)",
		"a new period starts now",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	for _, unwanted := range []string{"EXPECTED", "PRIVACY"} {
		if strings.Contains(out, unwanted) {
			t.Errorf("output has %s without --pct/--privacy:\n%s", unwanted, out)
		}
	}
	// The signal as given, in column order, with the zero the server sent.
	if !strings.Contains(out, "do53:100 dot:40 doq:30 doh:0") {
		t.Errorf("signal not in column order with its zero:\n%s", out)
	}
	// No signal says so, rather than looking like an explicit do53:100.
	if line := lineStarting(out, "ns2.example.net."); !strings.HasSuffix(strings.TrimSpace(line), "none") {
		t.Errorf("ns2 line %q, want the signal none", line)
	}
	// ns2 serves two zones; TOTAL adds Do53/UDP over the rows.
	if f := strings.Fields(lineStarting(out, "ns2.example.net.")); len(f) < 3 || f[1] != "2" {
		t.Errorf("ns2 fields %v, want ZONES 2", f)
	}
	if f := strings.Fields(lineStarting(out, "TOTAL")); len(f) != 9 || f[1] != "1245" || f[6] != "1258" || f[7] != "7" || f[8] != "2" {
		t.Errorf("TOTAL fields %v, want do53/udp 1245, total 1258, fail 7, tc 2", f)
	}
}

func TestFormatAuthTransportsPct(t *testing.T) {
	out := formatAuthTransports(authTransportsTestReport(), "name", true, false)
	f := strings.Fields(lineStarting(out, "ns1.example.net. "))
	// ns1.example.net. 1 | 96% 0% 3% <1% 0% | 358 7 2 ...
	if len(f) < 10 || f[2] != "96%" || f[3] != "0%" || f[4] != "3%" || f[5] != "<1%" || f[6] != "0%" || f[7] != "358" {
		t.Errorf("ns1 --pct fields %v, want 96%% 0%% 3%% <1%% 0%% then the count 358", f)
	}
	// EXPECTED is the no-PRIVACY shares, the transports that get none left out.
	if !strings.Contains(out, "EXPECTED") || !strings.Contains(lineStarting(out, "ns1.example.net. "), "do53:30 dot:40 doq:30") {
		t.Errorf("ns1 --pct lacks EXPECTED do53:30 dot:40 doq:30:\n%s", out)
	}
	if f := strings.Fields(lineStarting(out, "ns2.example.net.")); len(f) < 3 || f[2] != "100%" {
		t.Errorf("ns2 --pct fields %v, want 100%% do53/udp", f)
	}
	if f := strings.Fields(lineStarting(out, "ns1.example.net. (stub)")); len(f) < 4 || f[3] != "-" {
		t.Errorf("stub --pct fields %v, want - for a server with no answers", f)
	}
	if got := countOrShare(999, 1000, true); got != ">99%" {
		t.Errorf("999 of 1000 = %q, want >99%%", got)
	}
}

// The evicted servers (#1233): the header says how many and the slots, in
// lines of at most 72 columns, verdict first; their counts are a row of their
// own, under the servers' rows and in the TOTAL, split by class with
// --privacy.
func TestFormatAuthTransportsEvicted(t *testing.T) {
	rep := authTransportsTestReport()
	rep.Zone = "example.net."
	rep.Slots, rep.EvictedServers = 512, 88
	rep.Evicted = &tdns.ImrAuthTransportsRow{
		Counts:    map[string]uint64{"do53/udp": 40, "dot": 2},
		ByPrivacy: map[string]map[string]uint64{"none": {"do53/udp": 40}, "internal": {"dot": 2}},
		LastUsed:  map[string]time.Time{"dot": rep.Since},
		Total:     42, FailedTotal: 3, Truncated: 1,
	}
	out := formatAuthTransports(rep, "name", false, false)
	lines := strings.Split(out, "\n")
	if lines[0] != "4 auth servers held, 3 shown, 88 evicted (512 slots)" {
		t.Errorf("first line %q, want the counts first", lines[0])
	}
	if lines[1] != "counters for zone example.net. since 2026-09-29 10:23:47" {
		t.Errorf("second line %q, want the zone and the period", lines[1])
	}
	for _, l := range lines[:2] {
		if len(l) > 72 {
			t.Errorf("header line of %d columns: %q", len(l), l)
		}
	}
	// (88 evicted)  42 do53/udp ... 42 total, FAIL 3, TC 1, and no OOTS.
	f := strings.Fields(lineStarting(out, "(88 evicted)"))
	if len(f) != 12 || f[2] != "40" || f[4] != "2" || f[7] != "42" || f[8] != "3" || f[9] != "1" {
		t.Errorf("evicted row %v, want 40 do53/udp, 2 dot, 42 total, FAIL 3, TC 1, nothing after LAST USED", f)
	}
	// TOTAL adds them: 1245+40 do53/udp, 1258+42, FAIL 7+3, TC 2+1.
	if f := strings.Fields(lineStarting(out, "TOTAL")); len(f) != 9 || f[1] != "1285" || f[6] != "1300" || f[7] != "10" || f[8] != "3" {
		t.Errorf("TOTAL fields %v, want do53/udp 1285, total 1300, fail 10, tc 3", f)
	}
	out = formatAuthTransports(rep, "name", false, true)
	rows := linesAfter(out, "(88 evicted)", 1)
	if f := strings.Fields(lineStarting(out, "(88 evicted)")); len(f) < 3 || f[2] != "none" ||
		len(rows) != 1 || !strings.HasPrefix(strings.TrimSpace(rows[0]), "internal") {
		t.Errorf("--privacy evicted rows %v then %v, want none then internal", f, rows)
	}
	// From a resolver that predates the slots: no slots said.
	rep.Slots = 0
	if first := strings.Split(formatAuthTransports(rep, "name", false, false), "\n")[0]; strings.Contains(first, "slots") {
		t.Errorf("first line %q names slots the resolver did not report", first)
	}
}

// --privacy: a row per class used, in order, the server's own columns on the
// first; with --pct each row's EXPECTED is its level's, and none for internal.
func TestFormatAuthTransportsPrivacy(t *testing.T) {
	out := formatAuthTransports(authTransportsTestReport(), "name", true, true)
	first := strings.Fields(lineStarting(out, "ns1.example.net. "))
	// ns1.example.net. 1 none 99% 0% <1% 0% 0% 302 7 2 11:23:47 (dot) do53:30 dot:40 doq:30 ...
	if len(first) < 10 || first[2] != "none" || first[3] != "99%" || first[8] != "302" || first[9] != "7" {
		t.Errorf("ns1 first row %v, want none, 99%% do53/udp, 302 answers, FAIL 7", first)
	}
	next := linesAfter(out, "ns1.example.net. ", 2)
	if len(next) != 2 {
		t.Fatalf("no rows after ns1's first:\n%s", out)
	}
	strict, internal := strings.Fields(next[0]), strings.Fields(next[1])
	// strict 0% 0% 91% 9% 0% 11 dot:57 doq:43
	if len(strict) != 9 || strict[0] != "strict" || strict[3] != "91%" || strict[6] != "11" || strict[7] != "dot:57" {
		t.Errorf("ns1 strict row %v, want 91%% DoT of 11, EXPECTED dot:57 doq:43", strict)
	}
	// internal 100% 0% 0% 0% 0% 45 -- no EXPECTED
	if len(internal) != 7 || internal[0] != "internal" || internal[6] != "45" {
		t.Errorf("ns1 internal row %v, want 45 answers and no EXPECTED", internal)
	}
	// TOTAL rows per class: none 1200, strict 11, internal 45.
	if f := strings.Fields(lineStarting(out, "TOTAL")); len(f) < 8 || f[1] != "none" || f[7] != "1202" {
		t.Errorf("TOTAL none row %v, want 1202", f)
	}
	// The stub, with no answers, is one row.
	if f := strings.Fields(lineStarting(out, "ns1.example.net. (stub)")); len(f) < 4 || f[3] != "-" {
		t.Errorf("stub row %v, want one row with privacy -", f)
	}
}

// A resolver that predates the split: --privacy says so instead of making up
// rows.
func TestFormatAuthTransportsPrivacyFromAnOlderResolver(t *testing.T) {
	rep := authTransportsTestReport()
	for i := range rep.Rows {
		rep.Rows[i].ByPrivacy, rep.Rows[i].Expected = nil, nil
	}
	out := formatAuthTransports(rep, "name", true, true)
	if !strings.Contains(out, "predates --privacy") {
		t.Errorf("no note that the resolver predates the split:\n%s", out)
	}
	if f := strings.Fields(lineStarting(out, "ns2.example.net.")); len(f) < 3 || f[2] != "-" {
		t.Errorf("ns2 fields %v, want one unsplit row", f)
	}
}

// The OOTS column: the signal as given, a weight of 1 marked, an ALPN-only
// signal and an override said as such, and no signal told from an empty one.
func TestFormatOOTSSignal(t *testing.T) {
	for _, tc := range []struct {
		signal map[string]uint8
		source string
		want   string
	}{
		{nil, "", "none"},
		{nil, "oots", "empty"},
		{map[string]uint8{"do53": 100, "dot": 10, "doq": 10, "doh": 1}, "oots", "do53:100 dot:10 doq:10 doh:1 (ignored)"},
		// udp and tcp apart, cleartext first; a cleartext weight of 1 is
		// not a share, so not marked.
		{map[string]uint8{"udp": 100, "tcp": 1, "dot": 50}, "oots", "udp:100 tcp:1 dot:50"},
		{map[string]uint8{"udp": 100, "tcp": 100, "doq": 100}, "alpn", "alpn: udp:100 tcp:100 doq:100"},
		{map[string]uint8{"doq": 50, "doh": 30}, "oots", "doq:50 doh:30"},
		{map[string]uint8{"doq": 100, "dot": 100}, "alpn", "alpn: dot:100 doq:100"},
		{map[string]uint8{"dot": 50}, "operator", "set: dot:50"},
	} {
		if got := formatOOTSSignal(tc.signal, nil, tc.source, "", nil); got != tc.want {
			t.Errorf("formatOOTSSignal(%v, %q) = %q, want %q", tc.signal, tc.source, got, tc.want)
		}
	}
	got := formatOOTSSignal(
		map[string]uint8{"dot": 30, "doq": 20},
		map[string]uint16{"dot": 1234, "doq": 1235},
		"oots", "", nil,
	)
	if got != "dot:30 port:1234 doq:20 port:1235" {
		t.Errorf("formatOOTSSignal with ports = %q", got)
	}
	got = formatOOTSSignal(
		map[string]uint8{"dot": 100, "doh": 100},
		map[string]uint16{"dot": 1234},
		"alpn", "", []string{"h2"},
	)
	if got != "alpn: dot:100 port:1234 doh:100" {
		t.Errorf("formatOOTSSignal alpn with ports = %q", got)
	}
	// alpn=h2 with a dohpath reads as doh at 100, the path beside it.
	got = formatOOTSSignal(map[string]uint8{"doh": 100}, nil, "alpn", "/ns1.example.net/dns-query{?dns}", nil)
	if got != "alpn: doh:100 path:/ns1.example.net/dns-query{?dns}" {
		t.Errorf("formatOOTSSignal alpn h2 with a dohpath = %q", got)
	}
	// h3 beside h2 is shown; h2 alone is what DoH means and is not.
	got = formatOOTSSignal(map[string]uint8{"doh": 40}, nil, "oots", "/q{?dns}", []string{"h2", "h3"})
	if got != "doh:40 path:/q{?dns} http:h2,h3" {
		t.Errorf("formatOOTSSignal doh over h2 and h3 = %q", got)
	}
}

// ootsTestRows are nameservers whose signals send transports to other hosts
// (SVCB targets), through an alias too, with records ignored, and the
// targets' own rows.
func ootsTestRows() []tdns.ImrAuthTransportsRow {
	return []tdns.ImrAuthTransportsRow{
		// All of its DoH at a front: no transport kept.
		{Server: "kakapo.example.", Shared: true, Signal: map[string]uint8{"doh": 100}, SignalSource: "alpn",
			SignalTargets: map[string]string{"doh": "doh.example."}, SignalDoHPath: "/kakapo.example/dns-query{?dns}",
			SignalDoHHTTP: []string{"h2", "h3"}},
		{Server: "doh.example.", Src: "target", Target: true},
		// udp, tcp and doq kept, dot at a target with a port; a second
		// nameserver sends the same there, a third something else.
		{Server: "ns2.prov.example.", Shared: true, Signal: map[string]uint8{"udp": 10, "tcp": 10, "dot": 40, "doq": 50},
			SignalSource: "oots", SignalTargets: map[string]string{"dot": "dot.prov.example."}, SignalPorts: map[string]uint16{"dot": 8853}},
		{Server: "ns2.brand.example.", Shared: true, Signal: map[string]uint8{"dot": 40}, SignalSource: "oots",
			SignalTargets: map[string]string{"dot": "DOT.prov.example"}, SignalPorts: map[string]uint16{"dot": 8853}},
		{Server: "dot.prov.example.", Src: "target", Target: true},
		{Server: "ns1.odd.example.", Shared: true, Signal: map[string]uint8{"dot": 30}, SignalSource: "oots",
			SignalTargets: map[string]string{"dot": "dot2.prov.example."}},
		{Server: "ns2.odd.example.", Shared: true, Signal: map[string]uint8{"dot": 20}, SignalSource: "oots",
			SignalTargets: map[string]string{"dot": "dot2.prov.example."}},
		{Server: "dot2.prov.example.", Src: "target", Target: true},
		// Read through an alias: its "." records go to the alias host, a
		// record of its own to another target.
		{Server: "ns2.vanity.example.", Shared: true, Signal: map[string]uint8{"dot": 30, "doq": 60}, SignalSource: "oots",
			SignalAlias:   []string{"_dns.ns2.prov-a.example."},
			SignalTargets: map[string]string{"dot": "ns2.prov-a.example.", "doq": "doq.prov-a.example."}},
		{Server: "ns2.prov-a.example.", Src: "target", Target: true},
		{Server: "doq.prov-a.example.", Src: "target", Target: true},
		// A target that its own nameserver names stays its own; one record
		// ignored; and a signal of which every record was ignored.
		{Server: "ns3.example.", Shared: true, Signal: map[string]uint8{"dot": 30}, SignalSource: "oots",
			SignalTargets: map[string]string{"dot": "NS3.example."}, IgnoredRedirects: 1},
		{Server: "ns4.example.", Shared: true, IgnoredRedirects: 3},
		// A target that no nameserver in the report sends to now.
		{Server: "old.example.", Src: "target", Target: true},
	}
}

// The OOTS column as webby has it: REDIRECT on the nameserver, TARGET and
// what is sent there on the target's row, ALIAS for a signal read through
// one, and the ignored records counted.
func TestOOTSCell(t *testing.T) {
	rows := ootsTestRows()
	into, rowed := redirectsInto(rows), targetRows(rows)
	want := map[string]string{
		"kakapo.example.":     "REDIRECT: doh.example.",
		"doh.example.":        "TARGET: doh:100 path:/kakapo.example/dns-query{?dns} http:h2,h3",
		"ns2.prov.example.":   "udp:10 tcp:10 doq:50 + REDIRECT: dot.prov.example.",
		"ns2.brand.example.":  "REDIRECT: DOT.prov.example",
		"dot.prov.example.":   "TARGET: dot:40 port:8853",
		"dot2.prov.example.":  "TARGET: dot:30 (from ns1.odd.example); dot:20 (from ns2.odd.example)",
		"ns2.vanity.example.": "ALIAS: ns2.prov-a.example. + REDIRECT: doq.prov-a.example.",
		"ns2.prov-a.example.": "TARGET: dot:30",
		"doq.prov-a.example.": "TARGET: doq:60",
		"ns3.example.":        "dot:30 + IGNORED: 1 unvalidated redirect",
		"ns4.example.":        "IGNORED: 3 unvalidated redirects",
		"old.example.":        "TARGET",
	}
	for _, r := range rows {
		w, ok := want[r.Server]
		if !ok {
			continue
		}
		if got := ootsCell(r, into, rowed); got != w {
			t.Errorf("%s: OOTS %q, want %q", r.Server, got, w)
		}
	}
	// A target's row has no "(target)" by its name: its OOTS says so.
	if got := authServerLabel(rows[1]); got != "doh.example." {
		t.Errorf("target label %q", got)
	}
}

// A report without the target's row (a zone's report, or a -s that selects
// only the nameserver) keeps what is sent there on the nameserver's row, in
// parentheses after the host; a host that has its row keeps the split.
func TestOOTSCellWithoutTheTargetRow(t *testing.T) {
	var rows []tdns.ImrAuthTransportsRow
	for _, r := range ootsTestRows() {
		if !r.Target || r.Server == "dot.prov.example." {
			rows = append(rows, r)
		}
	}
	into, rowed := redirectsInto(rows), targetRows(rows)
	want := map[string]string{
		"kakapo.example.":     "REDIRECT: doh.example. (doh:100 path:/kakapo.example/dns-query{?dns} http:h2,h3)",
		"ns2.prov.example.":   "udp:10 tcp:10 doq:50 + REDIRECT: dot.prov.example.",
		"ns1.odd.example.":    "REDIRECT: dot2.prov.example. (dot:30)",
		"ns2.vanity.example.": "ALIAS: ns2.prov-a.example. (dot:30) + REDIRECT: doq.prov-a.example. (doq:60)",
	}
	for _, r := range rows {
		w, ok := want[r.Server]
		if !ok {
			continue
		}
		if got := ootsCell(r, into, rowed); got != w {
			t.Errorf("%s: OOTS %q, want %q", r.Server, got, w)
		}
	}
}

func TestFormatAuthTransportsSort(t *testing.T) {
	out := formatAuthTransports(authTransportsTestReport(), "total", false, false)
	if strings.Index(out, "ns2.example.net.") > strings.Index(out, "ns1.example.net.") {
		t.Errorf("sort by total: ns2 (900) should come before ns1 (358):\n%s", out)
	}
	out = formatAuthTransports(authTransportsTestReport(), "last", false, false)
	if strings.Index(out, "ns1.example.net.") > strings.Index(out, "ns2.example.net.") {
		t.Errorf("sort by last: ns1 (11:23:47) should come before ns2 (10:23:47):\n%s", out)
	}
}

// sortTestRows is auth servers in no order: the root and gtld servers a
// resolver always has, a stub whose name is a single label (a TLD of its own),
// and a provider's servers one label deeper. Those that give a signal: all
// kinds of it (a weighted one, ALPN only, an operator's override, one that
// names no transport).
func sortTestRows() []tdns.ImrAuthTransportsRow {
	rows := []tdns.ImrAuthTransportsRow{
		{Server: "ns1.ts.example.net.", Shared: true, Total: 5},
		{Server: "ns1.prov-b.ts.example.net.", Shared: true, Total: 9,
			Signal: map[string]uint8{"dot": 20, "doq": 40}, SignalSource: "oots"},
		{Server: "a.root-servers.net.", Shared: true, Total: 7},
		{Server: "h.root-servers-net.", Src: "stub", Total: 1},
		{Server: "a.gtld-servers.net.", Shared: true, Total: 7},
		{Server: "b.root-servers.net.", Shared: true, Total: 3,
			Signal: map[string]uint8{"dot": 50}, SignalSource: "operator"},
		{Server: "b.gtld-servers.net.", Shared: true, Total: 2, SignalSource: "oots"},
		{Server: "ns2.ts.example.net.", Shared: true, Total: 4,
			Signal: map[string]uint8{"udp": 100, "doq": 100}, SignalSource: "alpn"},
	}
	for i := range rows {
		n := rows[i].Total
		rows[i].Counts = map[string]uint64{"do53/udp": n}
		// Split by privacy level, so that --privacy shows the rows and not a
		// note that the resolver does not split them; some servers have two.
		rows[i].ByPrivacy = map[string]map[string]uint64{"none": {"do53/udp": n}}
		if i%2 == 0 {
			rows[i].ByPrivacy["internal"] = map[string]uint64{"do53/udp": 1}
		}
	}
	return rows
}

// tableServers is the servers of a formatted table, in the order of its rows:
// the first word of each line from the header to the TOTAL row, which must be
// the last. The lines under a server (--privacy) have an empty first cell.
func tableServers(t *testing.T, out string) []string {
	t.Helper()
	var names []string
	inTable, total := false, false
	for _, line := range strings.Split(strings.TrimRight(out, "\n"), "\n") {
		f := strings.Fields(line)
		switch {
		case len(f) == 0:
		case strings.HasPrefix(line, " "):
		case total:
			t.Errorf("line %q follows the TOTAL row:\n%s", line, out)
		case f[0] == "AUTH" && len(f) > 1 && f[1] == "SERVER":
			inTable = true
		case !inTable:
		case f[0] == "TOTAL":
			total = true
		default:
			names = append(names, f[0])
		}
	}
	if !total {
		t.Errorf("no TOTAL row:\n%s", out)
	}
	return names
}

func TestFormatAuthTransportsSortOrders(t *testing.T) {
	for _, tc := range []struct {
		name   string
		sortBy string
		want   []string
	}{
		// From the TLD down: every *.example.net. server together, the gtld
		// servers, the root servers; within a domain by the labels to the
		// left. The stub's name has a TLD of its own, root-servers-net., which
		// sorts after net. like any other.
		{"label", "label", []string{
			"ns1.ts.example.net.", "ns2.ts.example.net.", "ns1.prov-b.ts.example.net.",
			"a.gtld-servers.net.", "b.gtld-servers.net.",
			"a.root-servers.net.", "b.root-servers.net.",
			"h.root-servers-net.",
		}},
		// The servers that gave a signal first, whatever its kind and even if
		// it names no transport; label order within both groups.
		{"oots", "oots", []string{
			"ns2.ts.example.net.", "ns1.prov-b.ts.example.net.",
			"b.gtld-servers.net.", "b.root-servers.net.",
			"ns1.ts.example.net.", "a.gtld-servers.net.", "a.root-servers.net.",
			"h.root-servers-net.",
		}},
		{"name", "name", []string{
			"a.gtld-servers.net.", "a.root-servers.net.",
			"b.gtld-servers.net.", "b.root-servers.net.",
			"h.root-servers-net.",
			"ns1.prov-b.ts.example.net.", "ns1.ts.example.net.", "ns2.ts.example.net.",
		}},
		// The busiest first; a.gtld and a.root, 7 each, by name.
		{"total", "total", []string{
			"ns1.prov-b.ts.example.net.",
			"a.gtld-servers.net.", "a.root-servers.net.",
			"ns1.ts.example.net.", "ns2.ts.example.net.",
			"b.root-servers.net.", "b.gtld-servers.net.",
			"h.root-servers-net.",
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rep := tdns.ImrAuthTransportsReport{Servers: len(sortTestRows()), Rows: sortTestRows()}
			got := tableServers(t, formatAuthTransports(rep, tc.sortBy, false, false))
			if !slices.Equal(got, tc.want) {
				t.Errorf("--sort %s:\n got %v\nwant %v", tc.sortBy, got, tc.want)
			}
			// The order the rows arrive in does not matter.
			rev := slices.Clone(sortTestRows())
			slices.Reverse(rev)
			rep.Rows = rev
			if again := tableServers(t, formatAuthTransports(rep, tc.sortBy, false, false)); !slices.Equal(again, tc.want) {
				t.Errorf("--sort %s on the rows reversed:\n got %v\nwant %v", tc.sortBy, again, tc.want)
			}
			// Nor does --privacy, which adds rows under a server.
			rep.Rows = sortTestRows()
			if priv := tableServers(t, formatAuthTransports(rep, tc.sortBy, false, true)); !slices.Equal(priv, tc.want) {
				t.Errorf("--sort %s --privacy:\n got %v\nwant %v", tc.sortBy, priv, tc.want)
			}
		})
	}
}

// The stub row is marked and sorts by its name; a name found by resolution and
// the same name in a stub zone are two rows, the shared one first, in any mode.
func TestFormatAuthTransportsSortStubAndCase(t *testing.T) {
	rep := tdns.ImrAuthTransportsReport{Rows: []tdns.ImrAuthTransportsRow{
		{Server: "h.root-servers-net.", Src: "stub"},
		{Server: "ns.example.net.", Src: "stub"},
		{Server: "ns.example.net.", Shared: true},
		{Server: "b.example.net.", Shared: true},
		{Server: "A.example.net.", Shared: true},
	}}
	out := formatAuthTransports(rep, "label", false, false)
	// Case is folded in label order: A sorts with a, before b.
	if got, want := tableServers(t, out), []string{
		"A.example.net.", "b.example.net.", "ns.example.net.", "ns.example.net.", "h.root-servers-net.",
	}; !slices.Equal(got, want) {
		t.Errorf("label order %v, want %v", got, want)
	}
	lines := strings.Split(out, "\n")
	var ns []string
	for _, l := range lines {
		if strings.HasPrefix(l, "ns.example.net.") {
			ns = append(ns, l)
		}
	}
	if len(ns) != 2 || strings.Contains(ns[0], "(stub)") || !strings.Contains(ns[1], "(stub)") {
		t.Errorf("want the shared ns.example.net. row, then the stub's:\n%s", out)
	}
	if !strings.Contains(out, "h.root-servers-net. (stub)") {
		t.Errorf("the stub row is not marked (stub):\n%s", out)
	}
	// Case is folded: B sorts between a and C, not before a.
	rows := []tdns.ImrAuthTransportsRow{{Server: "B.example."}, {Server: "a.example."}, {Server: "C.example."}}
	sortAuthTransportRows(rows, "label")
	if got := []string{rows[0].Server, rows[1].Server, rows[2].Server}; !slices.Equal(got, []string{"a.example.", "B.example.", "C.example."}) {
		t.Errorf("label order with mixed case %v, want a, B, C", got)
	}
}

// advertisesOOTS is the OOTS column's "none", seen from the row.
func TestAdvertisesOOTSMatchesTheColumn(t *testing.T) {
	rows := append(sortTestRows(), ootsTestRows()...)
	into, rowed := redirectsInto(rows), targetRows(rows)
	for _, r := range rows {
		col := ootsCell(r, into, rowed)
		if got, want := advertisesOOTS(r), col != "none"; got != want {
			t.Errorf("%s: advertisesOOTS = %v, but the OOTS column says %q", r.Server, got, col)
		}
	}
}

func TestCheckAuthTransportsSort(t *testing.T) {
	for _, tc := range []struct {
		value   string
		wantErr bool
	}{
		{"label", false}, {"oots", false}, {"name", false}, {"total", false}, {"last", false},
		{"", true}, {"Label", true}, {"lable", true}, {"labels", true}, {"addr", true},
	} {
		err := checkAuthTransportsSort(tc.value)
		if (err != nil) != tc.wantErr {
			t.Errorf("--sort %q: error %v, want error: %v", tc.value, err, tc.wantErr)
			continue
		}
		if err == nil {
			continue
		}
		// The error names the value, and every value there is.
		for _, want := range []string{fmt.Sprintf("%q", tc.value), "label", "oots", "name", "total", "last"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("--sort %q: error %q lacks %s", tc.value, err, want)
			}
		}
	}
	if got := authTransportsSortFlagDefault(); got != "label" {
		t.Errorf("--sort defaults to %q, want label", got)
	}
}

// authTransportsSortFlagDefault is --sort's default as the command declares it.
func authTransportsSortFlagDefault() string {
	return imrStatsAuthTransportsCmd.Flags().Lookup("sort").DefValue
}

// DoH is split by HTTP version: DOH/2, and DOH/3 after it, before TOTAL,
// only when some server was asked over HTTP/3. DOH/2 is the DoH answers less
// those over HTTP/3; DOH/3 those, and after a slash on a server's first row
// the HTTP/3 attempts that failed. The TOTAL row sums them, and --privacy
// splits them by level as the other columns.
func TestFormatAuthTransportsH3Column(t *testing.T) {
	rep := authTransportsTestReport()
	if out := formatAuthTransports(rep, "", false, false); strings.Contains(out, "DOH/3") || strings.Contains(out, " DOH ") {
		t.Errorf("DOH/3 without HTTP/3 traffic, or the old DOH header:\n%s", out)
	}
	r0, r1 := &rep.Rows[0], &rep.Rows[1]
	r0.Counts["doh"], r0.Total, r0.ByPrivacy["none"]["doh"] = 9, 367, 9
	r0.H3Used, r0.H3ByPrivacy, r0.H3Failed = 7, map[string]uint64{"none": 7}, 2
	r1.Counts["doh"], r1.Total, r1.ByPrivacy["none"]["doh"] = 3, 903, 3
	r1.H3Used, r1.H3ByPrivacy = 3, map[string]uint64{"none": 3}

	cells := func(out string, prefixes ...string) map[string][]string {
		lines := strings.Split(out, "\n")
		header := ""
		for _, l := range lines {
			if strings.HasPrefix(l, "AUTH SERVER") {
				header = l
			}
		}
		h2, h3, tot := strings.Index(header, "DOH/2"), strings.Index(header, "DOH/3"), strings.Index(header, "TOTAL")
		if h2 < 0 || h3 < h2 || tot < h3 {
			t.Fatalf("DOH/2 %d, DOH/3 %d, TOTAL %d: want them in that order:\n%s", h2, h3, tot, out)
		}
		got := map[string][]string{}
		for _, p := range prefixes {
			for _, l := range lines {
				if strings.HasPrefix(l, p) && len(l) > h3 {
					got[p] = []string{strings.Fields(l[h2:])[0], strings.Fields(l[h3:])[0]}
					break
				}
			}
		}
		return got
	}
	out := formatAuthTransports(rep, "name", false, false)
	got := cells(out, "ns1.example.net.  ", "ns2.example.net.", "TOTAL")
	for p, want := range map[string][]string{
		"ns1.example.net.  ": {"2", "7/2"},
		"ns2.example.net.":   {"0", "3"},
		"TOTAL":              {"2", "10/2"},
	} {
		if strings.Join(got[p], " ") != strings.Join(want, " ") {
			t.Errorf("%s DOH/2, DOH/3 %q, want %q:\n%s", p, got[p], want, out)
		}
	}

	out = formatAuthTransports(rep, "name", false, true)
	if got := cells(out, "ns1.example.net.  "); strings.Join(got["ns1.example.net.  "], " ") != "2 7/2" {
		t.Errorf("--privacy, ns1's none row DOH/2, DOH/3 %q, want 2 and 7/2:\n%s", got, out)
	}

	// With --pct the answers are shares, and the failed HTTP/3 attempts
	// stay a count after the slash.
	out = formatAuthTransports(rep, "name", true, false)
	got = cells(out, "ns1.example.net.  ", "TOTAL")
	for _, p := range []string{"ns1.example.net.  ", "TOTAL"} {
		if c := got[p]; len(c) != 2 || !strings.HasSuffix(c[1], "%/2") {
			t.Errorf("--pct, %s DOH/3 %q, want a share and /2:\n%s", p, c, out)
		}
	}
}
