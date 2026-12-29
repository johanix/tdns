/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package cli

import (
	"cmp"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"
	"text/tabwriter"

	tdns "github.com/johanix/tdns/v2"
	"github.com/miekg/dns"
	"github.com/spf13/cobra"
)

// runAuthStats sends sp to role's daemon and prints the reply: as JSON, or as
// format renders it. It exits on an error.
func runAuthStats(role string, sp tdns.StatsPost, asJSON bool, format func(tdns.StatsResponse) string) {
	api, err := GetApiClient(role, true)
	if err != nil {
		fmt.Printf("Error: creating API client: %v\n", err)
		os.Exit(1)
	}
	resp, err := postAuthStats(api, sp)
	if err == nil && resp.State == nil {
		err = fmt.Errorf("from %s: no state in the reply", resp.AppName)
	}
	if err != nil {
		fmt.Printf("Error: %v\n", err)
		os.Exit(1)
	}
	if asJSON {
		out, _ := json.MarshalIndent(resp, "", "  ")
		fmt.Println(string(out))
		return
	}
	fmt.Print(format(resp))
}

// newAuthQueriesCmd is `stats queries`: the server's own query counters.
func newAuthQueriesCmd(role string) *cobra.Command {
	var reset, byZone, asJSON bool
	var zones []string
	c := &cobra.Command{
		Use:   "queries",
		Short: "Show how many queries this auth server got and how it answered",
		Long: `Show how many queries arrived over each transport, and how many replies had
each response code, since the counting started or the counters were last reset.
doh/3 is DoH over HTTP/3, and doh/2 every other DoH query. NODATA is a
NOERROR. TC is the replies with the TC bit set, which tell the client to ask
again over TCP. "no reply" is the queries that were not answered.

Queries only: NOTIFY and UPDATE are not counted. A zone transfer is one query.

--by-zone shows the same for each zone that has had a query, busiest first, and
-z for the zones named. Both need the level zones. A query counts for the zone
its name is in, whatever the answer, and a query for a zone's DS for the parent
zone when this server has it. "(no zone)" is the queries for names in none of
the server's zones, most of them REFUSED, and those answered without looking
for a zone: for authoritative.arpa, and all that debug-do53-queries-refused
refuses.

Nothing is counted when the level is off: see "stats level".`,
		Args: cobra.NoArgs,
		Run: func(cmd *cobra.Command, args []string) {
			runAuthStats(role, authQueriesPost(zones, byZone, reset), asJSON, func(resp tdns.StatsResponse) string {
				if byZone || len(zones) > 0 {
					return formatAuthZoneCounters(resp, len(zones) > 0)
				}
				return formatAuthCounters(resp)
			})
		},
	}
	c.Flags().BoolVar(&byZone, "by-zone", false, "Show each zone's counters")
	c.Flags().StringArrayVarP(&zones, "zone", "z", nil, "Show only this zone's counters; may be repeated, or a list with commas")
	c.Flags().BoolVar(&reset, "reset", false, "Clear all the counters after showing them, of the zones not shown too")
	c.Flags().BoolVar(&asJSON, "json", false, "Print the report as JSON")
	return c
}

// authQueriesPost is the request for the queries report.
func authQueriesPost(zones []string, byZone, reset bool) tdns.StatsPost {
	sp := tdns.StatsPost{Command: "queries", ByZone: byZone, Reset: reset}
	for _, arg := range zones {
		for _, z := range strings.Split(arg, ",") {
			if z = strings.TrimSpace(z); z != "" {
				z = dns.Fqdn(z)
			}
			sp.Zones = append(sp.Zones, z) // the server refuses an empty one
		}
	}
	return sp
}

// newAuthStatsLevelCmd is `stats level`: what the server collects.
func newAuthStatsLevelCmd(role string) *cobra.Command {
	var clients, asJSON bool
	c := &cobra.Command{
		Use:   "level [off|basic|zones]",
		Short: "Show or set what this auth server collects statistics about",
		Long: `Show what the server collects, or change it while the server runs.

  off     nothing
  basic   queries per transport, replies per response code, and replies with
          the TC bit, for the whole server ("stats queries")
  zones   the same, and for each zone ("stats queries --by-zone")

A new level starts its counters from zero.

--client-stats turns the counters per client address on ("stats
client-transports"), and --client-stats=false off. The two are independent.

A change is not saved. It lasts until the server restarts, or its config is
reloaded with another value: authengine.stats.level and
authengine.client-stats.enabled.`,
		Args: cobra.MaximumNArgs(1),
		Run: func(cmd *cobra.Command, args []string) {
			sp := tdns.StatsPost{Command: "level"}
			if len(args) > 0 {
				sp.Command, sp.Level = "set-level", &args[0]
			}
			if cmd.Flags().Changed("client-stats") {
				sp.Command, sp.ClientStats = "set-level", &clients
			}
			runAuthStats(role, sp, asJSON, func(resp tdns.StatsResponse) string { return formatAuthStatsState(*resp.State) })
		},
	}
	c.Flags().BoolVar(&clients, "client-stats", false, "Turn the counters per client address on, or off with =false")
	c.Flags().BoolVar(&asJSON, "json", false, "Print the reply as JSON")
	return c
}

// formatAuthStatsState says what is collected, and where that is not what the
// config says.
func formatAuthStatsState(st tdns.AuthStatsState) string {
	onOff := func(b bool) string {
		if b {
			return "on"
		}
		return "off"
	}
	line := func(name, now, conf string) string {
		if now == conf {
			return fmt.Sprintf("%-13s %s\n", name+":", now)
		}
		return fmt.Sprintf("%-13s %s (not saved: the config says %s)\n", name+":", now, conf)
	}
	return line("level", st.Level, st.ConfigLevel) + line("client-stats", onOff(st.ClientStats), onOff(st.ConfigClientStats))
}

// authCountersResetNote says that the counters were reset, if they were.
func authCountersResetNote(rep *tdns.AuthCountersReport) string {
	if !rep.Reset {
		return ""
	}
	return "\nThe counters were reset after this snapshot.\n"
}

// formatAuthCounters renders the queries report.
func formatAuthCounters(resp tdns.StatsResponse) string {
	rep := resp.Queries
	var b strings.Builder
	b.WriteString(authLevelNote(resp.State))
	if rep == nil {
		return b.String() + "Queries are not counted: the level is off. \"stats level basic\" turns it on.\n"
	}
	fmt.Fprintf(&b, "%d queries since %s\n\n", rep.Queries, rep.Since.Format("2006-01-02 15:04:05"))
	tw := tabwriter.NewWriter(&b, 0, 2, 2, ' ', 0)
	row := func(name string, n uint64) {
		pct := 0.0
		if rep.Queries > 0 {
			pct = 100 * float64(n) / float64(rep.Queries)
		}
		fmt.Fprintf(tw, "%s\t%d\t%.1f%%\n", name, n, pct)
	}
	fmt.Fprintln(tw, "TRANSPORT\tQUERIES\t")
	for _, t := range tdns.AuthCounterTransports {
		row(t, rep.Transports[t])
	}
	fmt.Fprintln(tw, "\t\t\nRESPONSE\tQUERIES\t")
	for _, r := range tdns.AuthCounterRcodes {
		row(r, rep.Rcodes[r])
	}
	row("no reply", rep.NoReply)
	fmt.Fprintln(tw, "\t\t")
	row("TC", rep.Truncated)
	tw.Flush()
	return b.String() + authCountersResetNote(rep)
}

// authLevelNote says that the running level is not the config's, if so.
func authLevelNote(st *tdns.AuthStatsState) string {
	if st == nil || st.Level == st.ConfigLevel {
		return ""
	}
	return fmt.Sprintf("The level %s is not saved: the config says %s.\n", st.Level, st.ConfigLevel)
}

// formatAuthZoneCounters renders the zones of the queries report: a line per
// zone, busiest first, in one table for the transports and one for the
// answers. filtered says the zones were asked for by name; without it the
// queries for no zone and the server's total are shown too.
func formatAuthZoneCounters(resp tdns.StatsResponse, filtered bool) string {
	rep := resp.Queries
	var b strings.Builder
	b.WriteString(authLevelNote(resp.State))
	if rep == nil {
		return b.String() + "Queries are not counted: the level is off. \"stats level zones\" turns it on for each zone.\n"
	}
	if rep.NoZone == nil {
		return b.String() + "Queries are not counted per zone: \"stats level zones\" turns it on.\n" + authCountersResetNote(rep)
	}
	if filtered && len(rep.Zones) == 0 {
		return b.String() + "None of the zones asked for is on this server\n" + authCountersResetNote(rep)
	}
	rows := slices.Clone(rep.Zones)
	slices.SortStableFunc(rows, func(a, b tdns.AuthZoneCounters) int { return cmp.Compare(b.Queries, a.Queries) })
	if !filtered {
		rows = append(rows, tdns.AuthZoneCounters{Zone: "(no zone)", AuthCounters: *rep.NoZone},
			tdns.AuthZoneCounters{Zone: "TOTAL", AuthCounters: rep.AuthCounters})
	}
	scope := ""
	if filtered {
		scope = " to the whole server"
	}
	fmt.Fprintf(&b, "%d queries%s since %s\n\n", rep.Queries, scope, rep.Since.Format("2006-01-02 15:04:05"))
	table := func(head []string, cells func(tdns.AuthCounters) []uint64) {
		tw := tabwriter.NewWriter(&b, 0, 2, 2, ' ', tabwriter.AlignRight)
		fmt.Fprintf(tw, "%s\t  ZONE\n", strings.Join(head, "\t"))
		for _, r := range rows {
			for _, n := range cells(r.AuthCounters) {
				fmt.Fprintf(tw, "%d\t", n)
			}
			fmt.Fprintf(tw, "  %s\n", r.Zone)
		}
		tw.Flush()
	}
	table(append([]string{"QUERIES"}, tdns.AuthCounterTransports[:]...), func(c tdns.AuthCounters) []uint64 {
		n := []uint64{c.Queries}
		for _, t := range tdns.AuthCounterTransports {
			n = append(n, c.Transports[t])
		}
		return n
	})
	b.WriteString("\n")
	table(append(slices.Clone(tdns.AuthCounterRcodes[:]), "no reply", "TC"), func(c tdns.AuthCounters) []uint64 {
		var n []uint64
		for _, r := range tdns.AuthCounterRcodes {
			n = append(n, c.Rcodes[r])
		}
		return append(n, c.NoReply, c.Truncated)
	})
	return b.String() + authCountersResetNote(rep)
}
