/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package cli

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"

	tdns "github.com/johanix/tdns/v2"
	"github.com/spf13/cobra"
)

// notifyReceivedWidth is the widest line `stats notify-received` prints.
const notifyReceivedWidth = 72

// newAuthNotifyReceivedCmd is `stats notify-received`: per zone, the last
// NOTIFY(SOA) the server accepted and the ones it refused, by source.
func newAuthNotifyReceivedCmd(role string) *cobra.Command {
	var zones []string
	var asJSON bool
	c := &cobra.Command{
		Use:   "notify-received",
		Short: "Show which NOTIFYs each zone accepted and which it refused",
		Long: `Show, per zone, the NOTIFY(SOA)s this server received: the last one it
accepted, how many it accepted, and the refused ones by source address, with
the reason (acl, tsig or other) and the refusal as logged.

A secondary refuses a NOTIFY that comes from an address its allow-notify does
not permit, which by default is any address that is not one of its primaries:
a primary with more than one address, or one that sends over the other address
family, or a signer in front of it. This is where that shows.

Only zones that received a NOTIFY are shown. A zone's refused sources are
listed most recently seen first. At most 16 are kept per zone: a new source
beyond that replaces the one seen least recently. NOTIFYs for zones this
server does not have are not kept. The record is in memory and starts again
when the server restarts.

-z selects zones, and may be given more than once.`,
		Args: cobra.NoArgs,
		Run: func(cmd *cobra.Command, args []string) {
			rep, err := fetchAuthNotifyReceived(role, zones)
			if err != nil {
				fmt.Printf("Error: %v\n", err)
				os.Exit(1)
			}
			if asJSON {
				out, _ := json.MarshalIndent(rep, "", "  ")
				fmt.Println(string(out))
				return
			}
			fmt.Print(formatNotifyReceived(rep))
		},
	}
	c.Flags().StringSliceVarP(&zones, "zone", "z", nil, "Show only this zone; may be repeated")
	c.Flags().BoolVar(&asJSON, "json", false, "Print the report as JSON")
	return c
}

// fetchAuthNotifyReceived asks the daemon of role for its notify-received
// report over /stats.
func fetchAuthNotifyReceived(role string, zones []string) (tdns.NotifyReceivedReport, error) {
	api, err := GetApiClient(role, true)
	if err != nil {
		return tdns.NotifyReceivedReport{}, fmt.Errorf("creating API client: %w", err)
	}
	return postAuthNotifyReceived(api, zones)
}

// postAuthNotifyReceived is fetchAuthNotifyReceived with the client in hand.
func postAuthNotifyReceived(api *tdns.ApiClient, zones []string) (tdns.NotifyReceivedReport, error) {
	fqdns := make([]string, 0, len(zones))
	for _, z := range zones {
		if z = strings.TrimSpace(z); z != "" && !strings.HasSuffix(z, ".") {
			z += "."
		}
		fqdns = append(fqdns, z)
	}
	body, err := json.Marshal(tdns.StatsPost{Command: "notify-received", Zones: fqdns})
	if err != nil {
		return tdns.NotifyReceivedReport{}, err
	}
	_, buf, err := api.Post("/stats", body)
	if err != nil {
		return tdns.NotifyReceivedReport{}, fmt.Errorf("error from api post: %w", err)
	}
	var resp tdns.StatsResponse
	if err := json.Unmarshal(buf, &resp); err != nil {
		return tdns.NotifyReceivedReport{}, fmt.Errorf("error from unmarshal: %v", err)
	}
	if resp.Error {
		return tdns.NotifyReceivedReport{}, fmt.Errorf("from %s: %s", resp.AppName, resp.ErrorMsg)
	}
	if resp.NotifyReceived == nil {
		return tdns.NotifyReceivedReport{}, fmt.Errorf("from %s: no report in the reply", resp.AppName)
	}
	return *resp.NotifyReceived, nil
}

const notifyTimeFormat = "2006-01-02 15:04:05"

// formatNotifyReceived renders the report, verdict first: how many zones
// refused NOTIFYs, then the zones that did, then the rest. No line is wider
// than notifyReceivedWidth, except a zone name or address too long for it.
func formatNotifyReceived(rep tdns.NotifyReceivedReport) string {
	var b strings.Builder
	var refusing, accepting []tdns.NotifyZoneRecord
	for _, z := range rep.Zones {
		if len(z.Refused) > 0 {
			refusing = append(refusing, z)
		} else {
			accepting = append(accepting, z)
		}
	}
	since := rep.Since.Format(notifyTimeFormat)
	switch {
	case len(rep.Zones) == 0:
		fmt.Fprintf(&b, "No zone has received a NOTIFY since %s\n", since)
		return b.String()
	case len(refusing) == 0:
		fmt.Fprintf(&b, "No refused NOTIFYs: %d %s accepted all they received\n",
			len(accepting), plural(len(accepting), "zone", "zones"))
	default:
		fmt.Fprintf(&b, "%d %s refused NOTIFYs (%d %s received any)\n",
			len(refusing), plural(len(refusing), "zone has", "zones have"),
			len(rep.Zones), plural(len(rep.Zones), "zone", "zones"))
	}
	fmt.Fprintf(&b, "Since %s (kept in memory, reset at restart)\n", since)
	sortZones := func(zs []tdns.NotifyZoneRecord) {
		sort.SliceStable(zs, func(i, j int) bool { return zs[i].Zone < zs[j].Zone })
	}
	sortZones(refusing)
	sortZones(accepting)
	for _, z := range append(refusing, accepting...) {
		b.WriteString("\n")
		writeNotifyZone(&b, z)
	}
	return b.String()
}

// writeNotifyZone renders one zone: its refused sources, most recently seen
// first, then what it accepted.
func writeNotifyZone(b *strings.Builder, z tdns.NotifyZoneRecord) {
	const lead, indent = "  ", "    "
	b.WriteString(z.Zone + "\n")
	for _, r := range z.Refused {
		phrases := [][]string{
			{fmt.Sprintf("refused %d", r.Count), "from " + r.Source, "(" + r.Reason + ")"},
			{"last " + r.Last.Format(notifyTimeFormat)},
		}
		if r.Count > 1 {
			phrases = append(phrases, []string{"first " + r.First.Format(notifyTimeFormat)})
		}
		if r.Serial != nil {
			phrases = append(phrases, []string{fmt.Sprintf("serial %d", *r.Serial)})
		}
		packPhrases(b, lead, indent, phrases, notifyReceivedWidth)
		for _, l := range wrapDetail(r.Detail, notifyReceivedWidth-len(indent)) {
			b.WriteString(indent + l + "\n")
		}
	}
	phrases := [][]string{{fmt.Sprintf("accepted %d", z.AcceptedCount)}}
	if a := z.Accepted; a != nil {
		phrases = append(phrases, []string{"last " + a.Time.Format(notifyTimeFormat), "from " + a.Source})
		if a.Serial != nil {
			phrases = append(phrases, []string{fmt.Sprintf("serial %d", *a.Serial)})
		}
	}
	packPhrases(b, lead, indent, phrases, notifyReceivedWidth)
}

// wrapDetail wraps a refusal's detail text in lines of at most width columns.
// Words wrap as in wrapText. A word too long for a line of its own, such as an
// approved key name of two long labels, is cut into pieces that fit.
func wrapDetail(s string, width int) []string {
	var out []string
	for _, l := range wrapText(s, width) {
		for len(l) > width {
			out = append(out, l[:width])
			l = l[width:]
		}
		out = append(out, l)
	}
	return out
}

// packPhrases writes phrases, joined by ", ", in lines of at most width
// columns: the first line starts with lead, the ones after with indent. A
// phrase is a run of atoms joined by spaces; a line may break between atoms,
// never inside one, and an atom too long for a line of its own gets one.
func packPhrases(b *strings.Builder, lead, indent string, phrases [][]string, width int) {
	line := lead
	empty := true
	for i, phrase := range phrases {
		for j, atom := range phrase {
			if j == len(phrase)-1 && i < len(phrases)-1 {
				atom += ","
			}
			switch {
			case empty:
				line += atom
				empty = false
			case len(line)+1+len(atom) > width:
				b.WriteString(line + "\n")
				line = indent + atom
			default:
				line += " " + atom
			}
		}
	}
	b.WriteString(line + "\n")
}
