/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"slices"
	"sort"
	"strings"
	"text/tabwriter"
	"unicode"

	tdns "github.com/johanix/tdns/v2"
	"github.com/miekg/dns"
	"github.com/spf13/cobra"
)

var (
	authTransportsServers []string
	authTransportsReset   bool
	authTransportsSort    string
	authTransportsJSON    bool
	authTransportsPct     bool
	authTransportsPrivacy bool
	authTransportsFails   bool
)

// imrStatsAuthTransportsCmd shows, per auth server, which transports a running
// tdns-imr's own queries went over, next to the transport signal the server
// gave. Like client-transports it works in-process (the tdns-imr REPL) and
// remotely (tdns-cli, over the /imr API).
var imrStatsAuthTransportsCmd = &cobra.Command{
	Use:     "auth-transports [zone]",
	Aliases: []string{"auth-servers"},
	Short:   "Show which transports this resolver uses to reach each auth server",
	Long: `Show, per authoritative server, how many of the resolver's queries were
answered over each transport (53/UDP and 53/TCP for Do53, DOT, DOQ, and
DOH/2 for DoH over HTTP/2), how many attempts failed (FAIL), how many Do53/UDP
answers were truncated and retried over TCP (TC), and when the server last
answered -- next to the transport signal the server gave (OOTS), so that the
two can be compared. DOH/3, after DOH/2 and shown when some server was asked
over HTTP/3, is how many DoH answers came over HTTP/3 (DOH/2 counts the rest),
and after a slash how many HTTP/3 attempts failed (HTTP/2 may have answered
those), a count with --pct too: "3%/2".

OOTS is the signal as the server gave it: only the transports it named, with
their weights. "none" means it gave none. "alpn:" is an SVCB with an ALPN list
and no weights (each counts as 100), and "set:" an operator's override (imr set
server transport). A stub's row shows its configured signal. Cleartext is udp
and tcp, apart; an older signal's do53:N is shown as what it means, udp:N
tcp:N, and an explicit udp or tcp wins over it. A weight of 1 is marked
(ignored): selection uses only weights above 1. Nor are the udp and tcp
weights shares: Do53 gets what the encrypted weights leave of 100, and tcp
only caps the TCP the resolver would choose on its own, which is none (TCP
after truncation, or forced, ignores it). A port the signal assigns follows
that transport (dot:30 port:1234), udp and tcp included. A record's port
applies to every transport the record names; an older signal's do53 never
takes one. The retry over TCP after truncation goes to the address and port
that truncated, and forced TCP to the tcp port, or 53 when there is none.

The OOTS column is laid out as webby's. A transport the signal sends to
another host (an SVCB record's target) is not in the nameserver's cell: the
cell ends "REDIRECT: <host>", and that host's own row says "TARGET:" and what
is sent there, with weights, ports and paths, once when the nameservers that
send there agree and else each "(from <nameserver>)". When the report has no
row for that host (a zone's report, or a -s that leaves it out), what is
sent there follows it in parentheses: "REDIRECT: <host> (doh:100 path:...)".
The answers sent there are counted in that host's row. A signal read
through an alias (_dns.<ns> SVCB 0 <owner>) starts "ALIAS:" and the names it
led to; the "." in the records there is the last one's host, so what they
send is on its TARGET row, or in parentheses after it when it has none.
"IGNORED: N unvalidated redirects" counts the records with a target left out
because the path to them did not validate Secure, each time the signal was
read.

--pct shows each transport's share of the row's answers instead of a count,
and adds EXPECTED: the shares selection gives a query without PRIVACY (with
--privacy, at the row's level). Without PRIVACY, each encrypted transport gets
its weight as a percentage and Do53 the rest; with PRIVACY (opportunistic or
strict) only the encrypted transports are drawn, in proportion to their
weights. A server's shares still differ from EXPECTED when:
  - its zone has several nameservers. Each server's pick for a query competes
    with the others' on round-trip time, so a pick of a slower transport tends
    to lose the query to another server: the shares lean to the faster ones;
  - few names are asked for. A name always gets the same pick at a server;
  - queries fail and fall back, and when answers come from the cache (they
    send no query).

--privacy shows one row per class of query under each server: "none", "opp."
and "strict" for a client's PRIVACY level, and "internal" for the resolver's
own lookups (DNSKEY and DS for validation, nameserver addresses, transport
signals, priming, and lookups by the scanner, the DSYNC code and the in-process
"imr query"). "tdns-cli imr query", sent over the API, counts as a client's
query without PRIVACY: "none". FAIL and TC are the server's, on its first row.

Each server is one row, however many zones it serves (ZONES); [zone] shows only
the servers of that zone. The per-zone listing of the same counters, attempted
and failed per transport included, is "transport-stats". A stub zone's server
is counted apart from the same name found by resolution, and is marked (stub).

Once the resolver holds more servers that no cached zone lists than
imrengine.tuning.auth-server-slots (default 512), it evicts the least recently
used of them, and keeps what they counted in one row, "(N evicted)", which
TOTAL includes. A server a cached zone lists takes no slot and is not
evicted, nor is one used within twice the query budget, so the servers held
may exceed the slots. [zone] and -s leave that row out.

-s selects servers by name, and may be given more than once: a name selects
that server and every server below it. With none, all servers are shown.
--reset clears the counters after showing them -- ALL of them, every server
and the evicted row, whatever [zone] and -s selected, including those
transport-stats shows -- so the next run covers a new period.

--fails lists, after the table, what the failed attempts were: per server the
latest distinct fails, the latest first, each with the zone asked for, the
transport, the address, the kind of error (timeout, refused, unreachable,
reset, tls, wrong-reply or other), how many there were (COUNT), when the
latest was, what it asked (QUERY), the DNS client's question that led to it
and that client's address (FOR, "internal" when no client's query did), and
its error. PROBES is how many of COUNT were the resolver's own
probes: when every server of a zone is held back after failures, it still
sends a query to one of them now and then. The resolver keeps
imrengine.tuning.auth-fail-details of them per server (default 10, 0 for
none), and the fails in none of them are counted on a line of their own. Of
the servers it has evicted it keeps the 100 latest fails, for all of them
together, marked "(evicted)" after the others. The
HTTP/3 attempts that HTTP/2 was tried after are not in FAIL, nor here.

--sort orders the rows (the TOTAL row is always last):
  label   by the server's DNS labels from the right, TLD first, so that all
          *.root-servers.net. rows are together, and so are all
          *.gtld-servers.net. rows (the default)
  oots    the servers that gave an OOTS signal (anything but "none" in the
          OOTS column) first, then the rest; label order within each group
  name    by name, plain alphabetical
  total   the busiest server first (ties by name)
  last    the most recently used server first (ties by name)
--sort orders the table only; --json prints the rows as the resolver sends them.`,
	Args: cobra.MaximumNArgs(1),
	Run: func(cmd *cobra.Command, args []string) {
		var zone string
		if len(args) == 1 {
			zone = dns.Fqdn(args[0])
		}
		runAuthTransports(cmd.Context(), imrRoleFor(cmd), zone)
	},
}

// runAuthTransports fetches the report -- from the live cache in the tdns-imr
// shell, over the /imr API from tdns-cli -- and prints it as the flags say.
// role names the daemon the API call goes to.
func runAuthTransports(ctx context.Context, role, zone string) {
	if err := checkAuthTransportsSort(authTransportsSort); err != nil {
		// Refused before anything is fetched: a typo must not cost a --reset.
		fmt.Printf("Error: %v\n", err)
		return
	}
	var rep tdns.ImrAuthTransportsReport
	if imr := tdns.Globals.Imr(); imr != nil && imr.Cache != nil {
		// In-process: the REPL has no reason to call its own API.
		filter, err := tdns.ParseServerFilter(authTransportsServers)
		if err != nil {
			fmt.Printf("Error: %v\n", err)
			return
		}
		rep = imr.AuthTransportsSnapshot(filter, zone, authTransportsReset, authTransportsFails)
	} else {
		data := map[string]interface{}{"reset": authTransportsReset, "fails": authTransportsFails}
		if len(authTransportsServers) > 0 {
			data["servers"] = authTransportsServers
		}
		if zone != "" {
			data["zone"] = zone
		}
		amr, err := SendImrMgmtCmd(ctx, role, &tdns.ImrMgmtPost{Command: "imr-auth-transports", Data: data})
		if err != nil {
			fmt.Printf("Error: %v\n", err)
			os.Exit(1)
		}
		if amr.Error {
			fmt.Printf("Error: %s\n", amr.ErrorMsg)
			os.Exit(1)
		}
		raw, err := json.Marshal(amr.Data)
		if err != nil {
			log.Fatalf("failed to read response: %v", err)
		}
		if err := json.Unmarshal(raw, &rep); err != nil {
			log.Fatalf("failed to parse response: %v", err)
		}
	}
	if authTransportsJSON {
		out, _ := json.MarshalIndent(rep, "", "  ")
		fmt.Println(string(out))
		return
	}
	fmt.Print(formatAuthTransports(rep, authTransportsSort, authTransportsPct, authTransportsPrivacy))
	if authTransportsFails {
		fmt.Print(formatAuthFails(rep, authTransportsSort))
	}
}

// authTransportsSortModes are the values of --sort, the default first.
var authTransportsSortModes = []string{"label", "oots", "name", "total", "last"}

// checkAuthTransportsSort is nil for a --sort value, and otherwise an error
// that names the values there are.
func checkAuthTransportsSort(mode string) error {
	for _, m := range authTransportsSortModes {
		if m == mode {
			return nil
		}
	}
	last := len(authTransportsSortModes) - 1
	return fmt.Errorf("--sort %q: use %s or %s", mode,
		strings.Join(authTransportsSortModes[:last], ", "), authTransportsSortModes[last])
}

// advertisesOOTS reports whether the row goes with the signals in the "oots"
// order: anything but "none" in the OOTS column. A signal that named no
// transport ("empty"), a stub's configured or an operator's set one, one read
// through an alias, one with records ignored, and a redirect target (whose
// cell is what is sent to it) count.
func advertisesOOTS(r tdns.ImrAuthTransportsRow) bool {
	return len(r.Signal) > 0 || r.SignalSource != "" || len(r.SignalAlias) > 0 || r.IgnoredRedirects > 0 || r.Target
}

// lessByLabel orders rows by server name from the right-hand label (TLD first),
// as the "dump" listings do, so that every server of a parent domain is
// together. Rows of one name: the shared instance, then the others in the order
// they came.
func lessByLabel(a, b tdns.ImrAuthTransportsRow) bool {
	if lessByReverseLabels(a.Server, b.Server) {
		return true
	}
	if lessByReverseLabels(b.Server, a.Server) {
		return false
	}
	return a.Shared && !b.Shared
}

// lessByName orders rows by plain name, as the resolver lists them: the shared
// instance of a name first.
func lessByName(a, b tdns.ImrAuthTransportsRow) bool {
	if a.Server != b.Server {
		return a.Server < b.Server
	}
	return a.Shared && !b.Shared
}

// sortAuthTransportRows orders rows in place as --sort sortBy says (see
// checkAuthTransportsSort); an unknown mode leaves them as they are.
func sortAuthTransportRows(rows []tdns.ImrAuthTransportsRow, sortBy string) {
	switch sortBy {
	case "label":
		sort.SliceStable(rows, func(i, j int) bool { return lessByLabel(rows[i], rows[j]) })
	case "oots":
		sort.SliceStable(rows, func(i, j int) bool {
			if si, sj := advertisesOOTS(rows[i]), advertisesOOTS(rows[j]); si != sj {
				return si
			}
			return lessByLabel(rows[i], rows[j])
		})
	case "name":
		sort.SliceStable(rows, func(i, j int) bool { return lessByName(rows[i], rows[j]) })
	case "total":
		sortAuthTransportRows(rows, "name")
		sort.SliceStable(rows, func(i, j int) bool { return rows[i].Total > rows[j].Total })
	case "last":
		sortAuthTransportRows(rows, "name")
		sort.SliceStable(rows, func(i, j int) bool { return rows[i].LastAny.After(rows[j].LastAny) })
	}
}

// formatAuthTransports renders a report as a table, sorted as sortBy says (by
// label, oots signal, name, total or last used). With pct the transport columns
// are shares of each row's TOTAL, and EXPECTED shows what selection would give;
// with privacy each server has a row per class of query.
func formatAuthTransports(rep tdns.ImrAuthTransportsReport, sortBy string, pct, privacy bool) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%d auth servers held, %d shown, %d evicted", rep.Servers, len(rep.Rows), rep.EvictedServers)
	if rep.Slots > 0 {
		fmt.Fprintf(&b, " (%d slots)", rep.Slots)
	}
	var of string
	if rep.Zone != "" {
		of = " for zone " + rep.Zone
	}
	fmt.Fprintf(&b, "\ncounters%s since %s\n\n", of, rep.Since.Format("2006-01-02 15:04:05"))

	rows := append([]tdns.ImrAuthTransportsRow(nil), rep.Rows...)
	sortAuthTransportRows(rows, sortBy)

	tw := tabwriter.NewWriter(&b, 0, 2, 2, ' ', 0)
	header := []string{"AUTH SERVER", "ZONES"}
	if privacy {
		header = append(header, "PRIVACY")
	}
	showH3 := false
	for _, r := range rep.Rows {
		showH3 = showH3 || r.H3Used+r.H3Failed > 0
	}
	if ev := rep.Evicted; ev != nil {
		showH3 = showH3 || ev.H3Used+ev.H3Failed > 0
	}
	keys, names := transportColumns(showH3)
	header = append(header, names...)
	header = append(header, "TOTAL", "FAIL", "TC", "LAST USED")
	if pct {
		header = append(header, "EXPECTED")
	}
	header = append(header, "OOTS")
	fmt.Fprintln(tw, strings.Join(header, "\t"))

	totals := newLevelTotals()
	var failed, truncated, h3Failed uint64
	unsplit := false
	// group writes the rows of one server, or of the evicted servers, under
	// label: one, or with privacy one per class of query.
	group := func(r tdns.ImrAuthTransportsRow, label, zones, oots string) {
		if privacy && r.Total > 0 && r.ByPrivacy == nil {
			unsplit = true
		}
		failed += r.FailedTotal
		truncated += r.Truncated
		h3Failed += r.H3Failed
		for i, cr := range countRows(r.Counts, r.Total, r.ByPrivacy, privacy) {
			h3 := r.H3Used
			if cr.level != "" && cr.level != "-" {
				h3 = r.H3ByPrivacy[cr.level]
			}
			cr.counts = splitH3(cr.counts, h3)
			totals.add(cr)
			first := i == 0
			cols := []string{"", ""}
			if first {
				cols = []string{label, zones}
			}
			if privacy {
				cols = append(cols, privacyLabel(cr.level))
			}
			cells := transportCells(keys, cr.counts, cr.total, pct)
			// The failed HTTP/3 attempts stay a count with --pct: they
			// are no share of the row's answers.
			if showH3 && first && r.H3Failed > 0 {
				cells[len(cells)-1] += fmt.Sprintf("/%d", r.H3Failed)
			}
			cols = append(cols, cells...)
			cols = append(cols, fmt.Sprint(cr.total))
			if first {
				cols = append(cols, fmt.Sprint(r.FailedTotal), fmt.Sprint(r.Truncated), lastOver(r.LastUsed))
			} else {
				cols = append(cols, "", "", "")
			}
			if pct {
				cols = append(cols, formatExpected(r.Expected, cr.level))
			}
			if first {
				cols = append(cols, oots)
			}
			fmt.Fprintln(tw, joinCells(cols, len(header)))
		}
	}
	into, rowed := redirectsInto(rows), targetRows(rows)
	for _, r := range rows {
		group(r, authServerLabel(r), fmt.Sprint(len(r.Zones)), ootsCell(r, into, rowed))
	}
	// The evicted servers' counts, folded together, under the servers' rows
	// and in the TOTAL, as client-transports shows its evicted clients'.
	if ev := rep.Evicted; ev != nil {
		label := "(evicted)"
		if rep.EvictedServers > 0 {
			label = fmt.Sprintf("(%d evicted)", rep.EvictedServers)
		}
		group(*ev, label, "", "")
	}
	for i, cr := range totals.rows() {
		cols := []string{"", ""}
		if i == 0 {
			cols[0] = "TOTAL"
		}
		if privacy {
			cols = append(cols, privacyLabel(cr.level))
		}
		cells := transportCells(keys, cr.counts, cr.total, pct)
		if showH3 && i == 0 && h3Failed > 0 {
			cells[len(cells)-1] += fmt.Sprintf("/%d", h3Failed)
		}
		cols = append(cols, cells...)
		cols = append(cols, fmt.Sprint(cr.total))
		if i == 0 {
			cols = append(cols, fmt.Sprint(failed), fmt.Sprint(truncated))
		}
		fmt.Fprintln(tw, joinCells(cols, len(header)))
	}
	tw.Flush()
	table := trimLineEnds(b.String())
	b.Reset()
	b.WriteString(table)

	if unsplit {
		b.WriteString("\nThe resolver does not count answers by privacy level (it predates --privacy): its rows are not split.\n")
	}
	if rep.Reset {
		b.WriteString("\nThe counters were reset after this snapshot: a new period starts now.\n")
	}
	return b.String()
}

// formatAuthFails renders what the failed attempts were, server by server in
// the order of the table above it.
func formatAuthFails(rep tdns.ImrAuthTransportsReport, sortBy string) string {
	if rep.FailDetails == nil {
		return "\nThe resolver reports no fail details (it predates --fails).\n"
	}
	if *rep.FailDetails == 0 {
		return "\nThe resolver keeps no fail details (imrengine.tuning.auth-fail-details is 0).\n"
	}
	rows := append([]tdns.ImrAuthTransportsRow(nil), rep.Rows...)
	sortAuthTransportRows(rows, sortBy)
	var b strings.Builder
	tw := tabwriter.NewWriter(&b, 0, 2, 2, ' ', 0)
	fmt.Fprintln(tw, "AUTH SERVER\tZONE\tTRANSPORT\tADDRESS\tKIND\tCOUNT\tPROBES\tLATEST\tQUERY\tFOR\tERROR")
	any := false
	line := func(label string, f tdns.ImrAuthFail) {
		zone := f.Zone
		if zone == "" {
			zone = "?"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%d\t%d\t%s\t%s %s\t%s\t%s\n", label, printable(zone), f.Transport, f.Addr, f.Kind,
			f.Count, f.Probes, f.Last.Format("2006-01-02 15:04:05"), printable(f.Qname), f.Qtype, authFailFor(f), f.Error)
		any = true
	}
	for _, r := range rows {
		label := authServerLabel(r)
		for _, f := range r.Fails {
			line(label, f)
			label = ""
		}
		if r.FailsNotItemised > 0 {
			fmt.Fprintf(tw, "%s\t(not itemised)\t\t\t\t%d\t\t\t\t\t\n", label, r.FailsNotItemised)
			any = true
		}
	}
	for _, f := range rep.EvictedFails {
		line(f.Server+" (evicted)", f.ImrAuthFail)
	}
	if ev := rep.Evicted; ev != nil && ev.FailsNotItemised > 0 {
		fmt.Fprintf(tw, "(%d evicted)\t(not itemised)\t\t\t\t%d\t\t\t\t\t\n", rep.EvictedServers, ev.FailsNotItemised)
		any = true
	}
	if !any {
		return "\nNo failed attempts.\n"
	}
	tw.Flush()
	return "\n" + trimLineEnds(b.String())
}

// printable is s with what does not print replaced, so that a name cannot
// break the table or reach the terminal as control codes. Names off the wire
// are escaped already; one asked for over the API is as it was typed.
func printable(s string) string {
	return strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) {
			return '?'
		}
		return r
	}, s)
}

// authFailFor says whose question the latest attempt of a fail was for.
func authFailFor(f tdns.ImrAuthFail) string {
	if f.ClientQname == "" {
		return "internal"
	}
	client := f.Client
	if client == "" {
		client = "?"
	}
	return fmt.Sprintf("%s %s from %s", printable(f.ClientQname), f.ClientQtype, printable(client))
}

// authServerLabel is the server's name, marked when the row is a stub zone's
// private instance rather than the one resolution shares. A redirect
// target's own instance says so in its OOTS cell (TARGET:), as webby has it.
func authServerLabel(r tdns.ImrAuthTransportsRow) string {
	if r.Shared || r.Target {
		return r.Server
	}
	src := r.Src
	if src == "" {
		src = "private"
	}
	return fmt.Sprintf("%s (%s)", r.Server, src)
}

// formatOOTSSignal renders a server's transport signal as it was given, in the
// order of the table's columns: only the transports it named, an explicit zero
// included, each with its weight (ootsPart). An ALPN-only signal names each
// transport at 100, as oots would, and is marked "alpn:"; an override is
// marked "set:". "none" when there was no signal, and "empty" when there was
// one that named no transport (an oots SvcParam without entries).
func formatOOTSSignal(signal map[string]uint8, ports map[string]uint16, source, dohPath string, dohHTTP []string) string {
	if len(signal) == 0 {
		if source != "" {
			return "empty"
		}
		return "none"
	}
	var parts []string
	for _, t := range orderedTransports(signal) {
		parts = append(parts, ootsPart(t, signal[t], ports[t], dohPath, dohHTTP))
	}
	out := strings.Join(parts, " ")
	switch source {
	case "alpn":
		out = "alpn: " + out
	case "operator":
		out = "set: " + out
	}
	return out
}

// ootsPart is one transport of a signal: its weight, then a non-default port,
// and for doh the dohpath and the HTTP versions when they are more than h2,
// which DoH means without them. An encrypted transport's weight of 1 is
// marked: selection uses only weights above 1.
func ootsPart(t string, w uint8, port uint16, dohPath string, dohHTTP []string) string {
	part := fmt.Sprintf("%s:%d", t, w)
	if port != 0 {
		part += fmt.Sprintf(" port:%d", port)
	}
	if t == "doh" && dohPath != "" {
		part += " path:" + dohPath
	}
	if t == "doh" && len(dohHTTP) > 0 && !slices.Equal(dohHTTP, []string{"h2"}) {
		part += " http:" + strings.Join(dohHTTP, ",")
	}
	if w == 1 && !cleartextToken(t) {
		part += " (ignored)"
	}
	return part
}

// The OOTS column is laid out as webby lays it out. A nameserver's cell is
// its signal with the transports it keeps (formatOOTSSignal), then
// "REDIRECT:" and the hosts it sends the others to (SVCB targets), each once:
// "dot:20 doq:40 + REDIRECT: doh.example.", or "REDIRECT: doh.example." when
// it keeps none. What it sends there, with weights, ports and paths, is on
// that host's own row, as "TARGET:" (redirectsInto). A signal read through an
// alias starts with "ALIAS:" and the names it led to, without their _dns
// label; the "." in the records there is the last one's host, so the
// transports they send it are on its TARGET row and it is no REDIRECT here.
// Records whose target was left out for want of a Secure path end the cell,
// "IGNORED: N unvalidated redirects": the resolver counts them each time it
// reads the signal, and keeps no names.
//
// rowed holds the hosts that have a TARGET row in the report (targetRows). A
// host without one (a zone's report, or a -s that selects the nameserver and
// not the host) has what this nameserver sends there in parentheses after
// it, so that the cell still shows it: "REDIRECT: doh.example. (doh:100
// path:/q{?dns})". The same goes for the last host of an alias.
func ootsCell(r tdns.ImrAuthTransportsRow, into map[string]string, rowed map[string]bool) string {
	if r.Target {
		if s := into[nameKey(r.Server)]; s != "" {
			return "TARGET: " + s
		}
		return "TARGET" // no nameserver in the report sends anything here now
	}
	own, hosts := splitRedirects(r)
	sent := sentTo(r)
	// withSent is host, followed by what r sends there when the report has
	// no TARGET row for it.
	withSent := func(host string) string {
		if s := sent[nameKey(host)]; s != "" && !rowed[nameKey(host)] {
			return host + " (" + s + ")"
		}
		return host
	}
	var alias []string
	for _, owner := range r.SignalAlias {
		alias = append(alias, withoutDNSLabel(owner))
	}
	if n := len(alias); n > 0 {
		hosts = slices.DeleteFunc(hosts, func(h string) bool { return sameName(h, alias[n-1]) })
	}
	var parts []string
	if n := len(alias); n > 0 {
		last := slices.Clone(alias)
		last[n-1] = withSent(last[n-1])
		parts = append(parts, "ALIAS: "+strings.Join(last, " -> "))
	}
	switch {
	case len(own) > 0:
		parts = append(parts, formatOOTSSignal(own, r.SignalPorts, r.SignalSource, r.SignalDoHPath, r.SignalDoHHTTP))
	case len(hosts) == 0 && len(alias) == 0:
		// "none" or "empty"; a signal of which every record was ignored
		// shows only that.
		if sig := formatOOTSSignal(r.Signal, r.SignalPorts, r.SignalSource, r.SignalDoHPath, r.SignalDoHHTTP); sig != "none" || r.IgnoredRedirects == 0 {
			parts = append(parts, sig)
		}
	}
	if len(hosts) > 0 {
		shown := make([]string, len(hosts))
		for i, h := range hosts {
			shown[i] = withSent(h)
		}
		parts = append(parts, "REDIRECT: "+strings.Join(shown, ", "))
	}
	switch n := r.IgnoredRedirects; {
	case n == 1:
		parts = append(parts, "IGNORED: 1 unvalidated redirect")
	case n > 1:
		parts = append(parts, fmt.Sprintf("IGNORED: %d unvalidated redirects", n))
	}
	return strings.Join(parts, " + ")
}

// splitRedirects splits r's signal into the transports it keeps and the
// hosts, in transport order and each once, it sends the others to.
func splitRedirects(r tdns.ImrAuthTransportsRow) (own map[string]uint8, hosts []string) {
	own = map[string]uint8{}
	for _, t := range orderedTransports(r.Signal) {
		h := r.SignalTargets[t]
		if h == "" || sameName(h, r.Server) {
			own[t] = r.Signal[t]
			continue
		}
		if !slices.ContainsFunc(hosts, func(x string) bool { return sameName(x, h) }) {
			hosts = append(hosts, h)
		}
	}
	return own, hosts
}

// redirectsInto is, per redirect target (nameKey), its row's OOTS cell after
// "TARGET: ": the transports the nameservers in rows send there, each with
// its weight, port and paths (ootsPart). Nameservers that send the same are
// shown once; when they differ, each with the nameserver it is from:
// "dot:40 (from ns1.example); dot:20 (from ns2.example)".
func redirectsInto(rows []tdns.ImrAuthTransportsRow) map[string]string {
	type from struct{ text, server string }
	byTarget := map[string][]from{}
	for _, r := range rows {
		if r.Target {
			continue
		}
		for k, text := range sentTo(r) {
			byTarget[k] = append(byTarget[k], from{text: text, server: r.Server})
		}
	}
	out := map[string]string{}
	for k, fs := range byTarget {
		same := true
		for _, f := range fs[1:] {
			same = same && f.text == fs[0].text
		}
		if same {
			out[k] = fs[0].text
			continue
		}
		sort.Slice(fs, func(i, j int) bool { return fs[i].server < fs[j].server })
		var l []string
		for _, f := range fs {
			l = append(l, f.text+" (from "+strings.TrimSuffix(f.server, ".")+")")
		}
		out[k] = strings.Join(l, "; ")
	}
	return out
}

// sentTo is, per host r's signal sends transports to (nameKey), those
// transports with their weights, ports and paths (ootsPart), in the order of
// the table's columns. None for a target's row.
func sentTo(r tdns.ImrAuthTransportsRow) map[string]string {
	if r.Target {
		return nil
	}
	parts := map[string][]string{}
	for _, t := range orderedTransports(r.Signal) {
		h := r.SignalTargets[t]
		if h == "" || sameName(h, r.Server) {
			continue
		}
		k := nameKey(h)
		parts[k] = append(parts[k], ootsPart(t, r.Signal[t], r.SignalPorts[t], r.SignalDoHPath, r.SignalDoHHTTP))
	}
	out := make(map[string]string, len(parts))
	for k, p := range parts {
		out[k] = strings.Join(p, " ")
	}
	return out
}

// targetRows is the hosts (nameKey) that have a TARGET row in rows.
func targetRows(rows []tdns.ImrAuthTransportsRow) map[string]bool {
	out := map[string]bool{}
	for _, r := range rows {
		if r.Target {
			out[nameKey(r.Server)] = true
		}
	}
	return out
}

// nameKey is a domain name as a map key: lower case, no final dot.
func nameKey(name string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
}

// sameName is whether a and b are one domain name, case and final dot aside.
func sameName(a, b string) bool { return nameKey(a) == nameKey(b) }

// withoutDNSLabel is owner without a leading _dns label: the host an alias
// owner names.
func withoutDNSLabel(owner string) string {
	if len(owner) > 5 && strings.EqualFold(owner[:5], "_dns.") {
		return owner[5:]
	}
	return owner
}

// formatExpected renders the shares selection gives a query at level (the
// row's; "none" without --privacy), leaving out the transports that get none.
// "-" when the server cannot carry such a query; empty for the resolver's own
// lookups, which follow no one client's level, and for a resolver that
// predates EXPECTED.
// cleartextToken reports whether t names cleartext DNS: udp, tcp, or the do53
// transport. Their weights are not shares, so a weight of 1 is not marked
// (ignored).
func cleartextToken(t string) bool {
	return t == "udp" || t == "tcp" || t == "do53"
}

func formatExpected(expected map[string]map[string]uint8, level string) string {
	if len(expected) == 0 || level == "internal" {
		return ""
	}
	if level == "" || level == "-" {
		level = "none"
	}
	shares, ok := expected[level]
	if !ok {
		return "-"
	}
	var parts []string
	for _, t := range orderedTransports(shares) {
		if shares[t] > 0 {
			parts = append(parts, fmt.Sprintf("%s:%d", t, shares[t]))
		}
	}
	return strings.Join(parts, " ")
}

func init() {
	imrStatsAuthTransportsCmd.Flags().StringSliceVarP(&authTransportsServers, "server", "s", nil, "Server name, selecting it and every server below it; may be repeated")
	imrStatsAuthTransportsCmd.Flags().BoolVar(&authTransportsReset, "reset", false, "Clear ALL auth-server counters after showing them")
	imrStatsAuthTransportsCmd.Flags().StringVar(&authTransportsSort, "sort", "label", "Sort the rows by label (DNS labels from the TLD down), oots (servers with an OOTS signal first), name, total or last")
	imrStatsAuthTransportsCmd.Flags().BoolVar(&authTransportsJSON, "json", false, "Print the report as JSON")
	imrStatsAuthTransportsCmd.Flags().BoolVar(&authTransportsPct, "pct", false, "Show each transport's share of the row's answers instead of counts, and what selection would give (EXPECTED)")
	imrStatsAuthTransportsCmd.Flags().BoolVar(&authTransportsFails, "fails", false, "List what the failed attempts were: zone, transport, address and error")
	imrStatsAuthTransportsCmd.Flags().BoolVar(&authTransportsPrivacy, "privacy", false, "One row per class of query: a client's PRIVACY level (none, opp., strict) or internal")
	ImrStatsCmd.AddCommand(imrStatsAuthTransportsCmd)
}
