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

// newAuthSummaryCmd is `stats summary` for tdns-auth.
func newAuthSummaryCmd(role string) *cobra.Command {
	return newSummaryCmd(role, "Show memory, zone counts and records of tdns-"+role)
}

// newImrSummaryCmd is `stats summary` for tdns-imr.
func newImrSummaryCmd() *cobra.Command {
	var asJSON bool
	c := &cobra.Command{
		Use:   "summary",
		Short: "Show uptime, cache counts, trust anchors, forwarding, and transports",
		Args:  cobra.NoArgs,
		Run: func(cmd *cobra.Command, args []string) {
			printSummary(imrRoleFor(cmd), asJSON)
		},
	}
	c.Flags().BoolVar(&asJSON, "json", false, "Print the report as JSON")
	return c
}

func newSummaryCmd(role, short string) *cobra.Command {
	var asJSON bool
	c := &cobra.Command{
		Use:   "summary",
		Short: short,
		Args:  cobra.NoArgs,
		Run: func(cmd *cobra.Command, args []string) {
			printSummary(role, asJSON)
		},
	}
	c.Flags().BoolVar(&asJSON, "json", false, "Print the report as JSON")
	return c
}

func printSummary(role string, asJSON bool) {
	rep, err := fetchSummary(role)
	if err != nil {
		fmt.Printf("Error: %v\n", err)
		os.Exit(1)
	}
	if asJSON {
		out, _ := json.MarshalIndent(rep, "", "  ")
		fmt.Println(string(out))
		return
	}
	fmt.Print(formatSummary(rep))
}

func fetchSummary(role string) (tdns.SummaryReport, error) {
	api, err := GetApiClient(role, true)
	if err != nil {
		return tdns.SummaryReport{}, fmt.Errorf("creating API client: %w", err)
	}
	return postSummary(api)
}

func postSummary(api *tdns.ApiClient) (tdns.SummaryReport, error) {
	body, err := json.Marshal(tdns.StatsPost{Command: "summary"})
	if err != nil {
		return tdns.SummaryReport{}, err
	}
	_, buf, err := api.Post("/stats", body)
	if err != nil {
		return tdns.SummaryReport{}, fmt.Errorf("error from api post: %w", err)
	}
	var resp tdns.StatsResponse
	if err := json.Unmarshal(buf, &resp); err != nil {
		return tdns.SummaryReport{}, fmt.Errorf("error from unmarshal: %v", err)
	}
	if resp.Error {
		return tdns.SummaryReport{}, fmt.Errorf("from %s: %s", resp.AppName, resp.ErrorMsg)
	}
	if resp.Summary == nil {
		return tdns.SummaryReport{}, fmt.Errorf("from %s: no report in the reply", resp.AppName)
	}
	return *resp.Summary, nil
}

func formatSummary(rep tdns.SummaryReport) string {
	s := fmt.Sprintf("memory %d\n", rep.Memory)
	if rep.Zones != nil {
		errn := 0
		if rep.ZonesError != nil {
			errn = *rep.ZonesError
		}
		s += fmt.Sprintf("zones %d (%d in error)\n", *rep.Zones, errn)
	}
	if rep.Records != nil {
		s += fmt.Sprintf("records %d\n", *rep.Records)
	}
	if rep.Uptime != nil {
		s += fmt.Sprintf("uptime %d\n", *rep.Uptime)
	}
	if rep.CacheRRsets != nil {
		s += fmt.Sprintf("cache rrsets %d\n", *rep.CacheRRsets)
	}
	if rep.CacheRRs != nil {
		s += fmt.Sprintf("cache rrs %d\n", *rep.CacheRRs)
	}
	for _, ta := range rep.TrustAnchors {
		s += fmt.Sprintf("trust anchor %s %s %s\n", ta.Name, ta.Algorithm, ta.PublicKey)
	}
	for _, fwd := range rep.Forward {
		s += fmt.Sprintf("forward %s %s\n", fwd.Zone, strings.Join(fwd.Upstreams, " "))
	}
	for _, in := range rep.Inbound {
		s += fmt.Sprintf("inbound %s %s:%d\n", in.Protocol, in.Address, in.Port)
	}
	if len(rep.Outbound) > 0 {
		s += fmt.Sprintf("outbound %s\n", strings.Join(rep.Outbound, " "))
	}
	return s
}

func init() {
	ImrStatsCmd.AddCommand(newImrSummaryCmd())
}
