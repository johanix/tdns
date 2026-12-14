/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package cli

import (
	"fmt"
	"sort"
	"strings"

	tdns "github.com/johanix/tdns/v2"
)

// What "imr stats auth-transports" and "imr stats client-transports" share:
// the transport columns, --pct, and the per-privacy-level rows of --privacy.

// privacyRowOrder is the order of the rows --privacy shows under a server or
// client. "internal" (the resolver's own lookups) occurs on the auth side only.
var privacyRowOrder = []string{"none", "opportunistic", "strict", "internal"}

// privacyLabel is a level's name in the PRIVACY column.
func privacyLabel(level string) string {
	if level == "opportunistic" {
		return "opp."
	}
	return level
}

// countRow is one row's counts: all of a server's or client's, or with
// --privacy those of one level.
type countRow struct {
	level  string // "" without --privacy
	counts map[string]uint64
	total  uint64
}

// countRows is the rows to show for one server or client: one with the totals,
// or with privacy one per level it used, in privacyRowOrder. A server or client
// with nothing counted per level (no answers, or a resolver that predates the
// split) gets one row, level "-".
func countRows(counts map[string]uint64, total uint64, byPrivacy map[string]map[string]uint64, privacy bool) []countRow {
	if !privacy {
		return []countRow{{counts: counts, total: total}}
	}
	var rows []countRow
	for _, level := range privacyRowOrder {
		c, ok := byPrivacy[level]
		if !ok {
			continue
		}
		var n uint64
		for _, v := range c {
			n += v
		}
		rows = append(rows, countRow{level: level, counts: c, total: n})
	}
	if len(rows) == 0 {
		return []countRow{{level: "-", counts: counts, total: total}}
	}
	return rows
}

// The transport columns of the transport tables (auth-transports and
// client-transports) are the counters' (Do53 over UDP and TCP apart, DoT,
// DoQ, DoH), DoH split by HTTP version: DOH/2 is the DoH queries less those
// over HTTP/3, and DOH/3 those, after it, when there are any. The data keeps
// all DoH queries under "doh" (and the HTTP/3 ones in doh_h3_used besides),
// as API readers expect.
const dohH3Key = "doh/h3"

// transportColumns are the keys of a row's counts (splitH3) and the headers
// of the transport columns.
func transportColumns(showH3 bool) (keys, headers []string) {
	for _, t := range tdns.ImrClientTransports {
		keys = append(keys, t)
		headers = append(headers, transportHeader(t))
	}
	if showH3 {
		keys = append(keys, dohH3Key)
		headers = append(headers, "DOH/3")
	}
	return keys, headers
}

// transportHeader is the header of the column of transport t: short, the
// tables being wide.
func transportHeader(t string) string {
	switch t {
	case "do53/udp":
		return "53/UDP"
	case "do53/tcp":
		return "53/TCP"
	case "doh":
		return "DOH/2"
	}
	return strings.ToUpper(t)
}

// splitH3 is counts with h3 of its DoH queries, those carried over HTTP/3,
// moved from "doh" to dohH3Key. counts is left as it is.
func splitH3(counts map[string]uint64, h3 uint64) map[string]uint64 {
	out := make(map[string]uint64, len(counts)+1)
	for k, v := range counts {
		out[k] = v
	}
	if h3 > 0 {
		h3 = min(h3, out["doh"])
		out["doh"] -= h3
		out[dohH3Key] = h3
	}
	return out
}

// transportCells is a row's transport columns, counts or with pct shares of
// the row's total, in the order of keys.
func transportCells(keys []string, counts map[string]uint64, total uint64, pct bool) []string {
	cells := make([]string, 0, len(keys))
	for _, k := range keys {
		cells = append(cells, countOrShare(counts[k], total, pct))
	}
	return cells
}

// levelTotals adds rows up per level, for the TOTAL rows.
type levelTotals struct {
	order  []string
	counts map[string]map[string]uint64
	total  map[string]uint64
}

// newLevelTotals is an empty set of TOTAL rows.
func newLevelTotals() *levelTotals {
	return &levelTotals{counts: map[string]map[string]uint64{}, total: map[string]uint64{}}
}

// add counts a row into the TOTAL row of its level.
func (lt *levelTotals) add(r countRow) {
	if r.level == "-" && r.total == 0 {
		return // a row with nothing counted, split or not: no TOTAL row of its own
	}
	if _, ok := lt.counts[r.level]; !ok {
		lt.counts[r.level] = map[string]uint64{}
		lt.order = append(lt.order, r.level)
	}
	for t, n := range r.counts {
		lt.counts[r.level][t] += n
	}
	lt.total[r.level] += r.total
}

// rows is the TOTAL rows: one per level seen, in privacyRowOrder, or the one
// row without --privacy.
func (lt *levelTotals) rows() []countRow {
	rank := map[string]int{"": -1, "-": len(privacyRowOrder)}
	for i, l := range privacyRowOrder {
		rank[l] = i
	}
	order := append([]string(nil), lt.order...)
	sort.SliceStable(order, func(i, j int) bool { return rank[order[i]] < rank[order[j]] })
	if len(order) == 0 {
		order = []string{""}
	}
	out := make([]countRow, 0, len(order))
	for _, l := range order {
		out = append(out, countRow{level: l, counts: lt.counts[l], total: lt.total[l]})
	}
	return out
}

// countOrShare is n, or with pct n's share of total. A share that rounds to 0
// or 100 without being either says so, so that a few queries are not hidden.
func countOrShare(n, total uint64, pct bool) string {
	if !pct {
		return fmt.Sprint(n)
	}
	if total == 0 {
		return "-"
	}
	p := (n*100 + total/2) / total
	switch {
	case n > 0 && p == 0:
		return "<1%"
	case n < total && p == 100:
		return ">99%"
	}
	return fmt.Sprintf("%d%%", p)
}

// signalOrder is the order of the transports in the OOTS and EXPECTED columns:
// that of the table's transport columns. The OOTS column names cleartext udp
// and tcp, as a signal does; EXPECTED names do53, the transport selection
// picks (UDP, retried over TCP after truncation).
var signalOrder = []string{"udp", "tcp", "do53", "dot", "doq", "doh"}

// orderedTransports is the transports of m in signalOrder, then any others
// sorted.
func orderedTransports[V any](m map[string]V) []string {
	known := map[string]bool{}
	var out []string
	for _, t := range signalOrder {
		known[t] = true
		if _, ok := m[t]; ok {
			out = append(out, t)
		}
	}
	var rest []string
	for t := range m {
		if !known[t] {
			rest = append(rest, t)
		}
	}
	sort.Strings(rest)
	return append(out, rest...)
}

// joinCells joins a row's cells for the tabwriter, padded with empty cells to
// n. Every row has every cell: tabwriter aligns a column only over an unbroken
// run of lines that have it, so a short row would split the table. The padding
// this leaves at the ends of lines goes in trimLineEnds.
func joinCells(cols []string, n int) string {
	for len(cols) < n {
		cols = append(cols, "")
	}
	return strings.Join(cols, "\t")
}

// trimLineEnds removes the spaces at the ends of the lines of s.
func trimLineEnds(s string) string {
	lines := strings.Split(s, "\n")
	for i, l := range lines {
		lines[i] = strings.TrimRight(l, " ")
	}
	return strings.Join(lines, "\n")
}
