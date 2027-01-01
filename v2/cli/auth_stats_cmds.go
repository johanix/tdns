/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package cli

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"

	tdns "github.com/johanix/tdns/v2"
	"github.com/spf13/cobra"
)

// NewAuthStatsCmd is tdns-auth's `stats`: the daemon's query counters
// (tdns#1228), its NOTIFY record, its zones' sizes (tdns#1321) and its
// summary. Bare, it lists its subcommands.
func NewAuthStatsCmd(role string) *cobra.Command {
	c := &cobra.Command{
		Use:   "stats",
		Short: "Show the query counters, NOTIFY record, zone sizes and summary of tdns-" + role,
	}
	c.AddCommand(newAuthQueriesCmd(role))
	c.AddCommand(newAuthStatsLevelCmd(role))
	c.AddCommand(newAuthClientTransportsCmd(role))
	c.AddCommand(newAuthNotifyReceivedCmd(role))
	c.AddCommand(newAuthZoneSizesCmd(role))
	c.AddCommand(newAuthSummaryCmd(role))
	return c
}

// authClientTransportsOpts are the flags of `stats client-transports`.
type authClientTransportsOpts struct {
	clients []string
	reset   bool
	sortBy  string
	json    bool
	pct     bool
	privacy bool
}

// newAuthClientTransportsCmd is tdns-imr's `stats client-transports` for the
// auth server: the queries it answers per transport, with the same table and
// flags. The per-client rows are only for the first clients seen, and only
// when the server keeps any (authengine.client-stats). The flags
// are the command's own, not package variables, so that every instance tree
// gets a command of its own.
func newAuthClientTransportsCmd(role string) *cobra.Command {
	var o authClientTransportsOpts
	c := &cobra.Command{
		Use:     "client-transports",
		Aliases: []string{"client-stats"},
		Short:   "Show which transports clients use to reach this auth server",
		Long: `Show how many queries arrived over each transport (53/UDP and 53/TCP
for Do53, DOT, DOQ, and DOH/2 for DoH over HTTP/2), since the counting started
or the counters were last reset. DOH/3, after DOH/2 and shown when some query
came over HTTP/3, is the DoH queries over HTTP/3 (DOH/2 counts the rest).
Queries only: NOTIFY and UPDATE are not counted; zone transfers are.

They are counted only when client-stats is on: authengine.client-stats.enabled,
or "stats level --client-stats" on a running server. There are rows only for
the first clients seen, as many as authengine.tuning.client-stats-slots says
(default 8). A client seen after the rows are taken is counted under
"(other clients)". This is for showing how different resolvers reach the
server, not for production traffic: "stats queries" has the server's own
counters.

--pct shows each transport's share of the row's queries instead of a count.
--privacy shows one row per PRIVACY level a client's queries carried.

-c selects held client rows by address or prefix, and may be given more than
once. With -c only those rows are shown, and TOTAL adds up only them: the
queries of clients without a row cannot be selected and are left out. Without
-c, every held row, "(other clients)" and a TOTAL of every query are shown.
--reset starts a new period after showing the counters -- ALL of them, every
row freed, whatever -c selected.

No query names are recorded.`,
		Args: cobra.NoArgs,
		Run: func(cmd *cobra.Command, args []string) {
			rep, err := fetchAuthClientTransports(role, o.clients, o.reset)
			if err != nil {
				fmt.Printf("Error: %v\n", err)
				os.Exit(1)
			}
			if o.json {
				out, _ := json.MarshalIndent(rep, "", "  ")
				fmt.Println(string(out))
				return
			}
			fmt.Print(formatAuthQueryStats(rep, o.sortBy, o.pct, o.privacy))
		},
	}
	c.Flags().StringSliceVarP(&o.clients, "client", "c", nil, "Show only the held client rows of this address or prefix (TOTAL then adds only those); may be repeated")
	c.Flags().BoolVar(&o.reset, "reset", false, "Clear ALL counters after showing them")
	c.Flags().StringVar(&o.sortBy, "sort", "addr", "Sort by addr, total or last")
	c.Flags().BoolVar(&o.json, "json", false, "Print the report as JSON")
	c.Flags().BoolVar(&o.pct, "pct", false, "Show each transport's share of the row's queries instead of counts")
	c.Flags().BoolVar(&o.privacy, "privacy", false, "One row per PRIVACY level a client's queries carried (none, opp., strict)")
	return c
}

// fetchAuthClientTransports asks the daemon of role for its client-transports
// report over /stats.
func fetchAuthClientTransports(role string, clients []string, reset bool) (tdns.AuthQueryStatsReport, error) {
	api, err := GetApiClient(role, true)
	if err != nil {
		return tdns.AuthQueryStatsReport{}, fmt.Errorf("creating API client: %w", err)
	}
	return postAuthClientTransports(api, clients, reset)
}

// postAuthClientTransports is fetchAuthClientTransports with the client in
// hand.
func postAuthClientTransports(api *tdns.ApiClient, clients []string, reset bool) (tdns.AuthQueryStatsReport, error) {
	resp, err := postAuthStats(api, tdns.StatsPost{Command: "client-transports", Clients: clients, Reset: reset})
	if err != nil {
		return tdns.AuthQueryStatsReport{}, err
	}
	if resp.ClientTransports == nil {
		if resp.State != nil && !resp.State.ClientStats {
			return tdns.AuthQueryStatsReport{}, fmt.Errorf("from %s: client-stats is off, so nothing is counted per client; \"stats level --client-stats\" turns it on", resp.AppName)
		}
		return tdns.AuthQueryStatsReport{}, fmt.Errorf("from %s: no report in the reply", resp.AppName)
	}
	return *resp.ClientTransports, nil
}

// postAuthStats sends sp to /stats and returns the reply, or the daemon's
// refusal as an error.
func postAuthStats(api *tdns.ApiClient, sp tdns.StatsPost) (tdns.StatsResponse, error) {
	var resp tdns.StatsResponse
	body, err := json.Marshal(sp)
	if err != nil {
		return resp, err
	}
	_, buf, err := api.Post("/stats", body)
	if err != nil {
		return resp, fmt.Errorf("error from api post: %w", err)
	}
	if err := json.Unmarshal(buf, &resp); err != nil {
		return resp, fmt.Errorf("error from unmarshal: %v", err)
	}
	if resp.Error {
		return resp, fmt.Errorf("from %s: %s", resp.AppName, resp.ErrorMsg)
	}
	return resp, nil
}

// formatAuthQueryStats renders tdns-auth's report: the held clients' rows,
// the other clients' counts, and the totals, as `imr stats client-transports`
// renders the resolver's.
func formatAuthQueryStats(rep tdns.AuthQueryStatsReport, sortBy string, pct, privacy bool) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Query counters since %s: %d of %d client rows taken, %d shown\n\n",
		rep.Since.Format("2006-01-02 15:04:05"), rep.Clients, rep.MaxClients, len(rep.Rows))
	var tail *clientTableTail
	if len(rep.Others) > 0 {
		tail = &clientTableTail{label: "(other clients)", counts: rep.Others, byPrivacy: rep.OthersByPrivacy,
			h3: rep.OthersH3Used, h3ByPrivacy: rep.OthersH3ByPrivacy, last: lastOver(rep.OthersLastSeen)}
	}
	table, _ := clientTable(rep.Rows, tail, sortBy, pct, privacy)
	b.WriteString(table)
	if rep.Reset {
		b.WriteString("\nThe counters were reset after this snapshot: a new period starts now, every row free.\n")
	}
	return b.String()
}
