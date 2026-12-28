/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package cli

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"text/tabwriter"

	tdns "github.com/johanix/tdns/v2"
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
	var reset, asJSON bool
	c := &cobra.Command{
		Use:   "queries",
		Short: "Show how many queries this auth server got and how it answered",
		Long: `Show how many queries arrived over each transport, and how many replies had
each response code, since the counting started or the counters were last reset.
doh/3 is DoH over HTTP/3, and doh/2 every other DoH query. NODATA is a
NOERROR. TC is the replies with the TC bit set, which tell the client to ask
again over TCP. "no reply" is the queries that were not answered.

Queries only: NOTIFY and UPDATE are not counted. A zone transfer is one query.

Nothing is counted when the level is off: see "stats level".`,
		Args: cobra.NoArgs,
		Run: func(cmd *cobra.Command, args []string) {
			runAuthStats(role, tdns.StatsPost{Command: "queries", Reset: reset}, asJSON, formatAuthCounters)
		},
	}
	c.Flags().BoolVar(&reset, "reset", false, "Clear the counters after showing them")
	c.Flags().BoolVar(&asJSON, "json", false, "Print the report as JSON")
	return c
}

// newAuthStatsLevelCmd is `stats level`: what the server collects.
func newAuthStatsLevelCmd(role string) *cobra.Command {
	var clients, asJSON bool
	c := &cobra.Command{
		Use:   "level [off|basic]",
		Short: "Show or set what this auth server collects statistics about",
		Long: `Show what the server collects, or change it while the server runs.

  off     nothing
  basic   queries per transport, replies per response code, and replies with
          the TC bit, for the whole server ("stats queries")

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

// formatAuthCounters renders the queries report.
func formatAuthCounters(resp tdns.StatsResponse) string {
	rep := resp.Queries
	var b strings.Builder
	if st := resp.State; st != nil && st.Level != st.ConfigLevel {
		fmt.Fprintf(&b, "The level %s is not saved: the config says %s.\n", st.Level, st.ConfigLevel)
	}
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
	if rep.Reset {
		b.WriteString("\nThe counters were reset after this snapshot.\n")
	}
	return b.String()
}
