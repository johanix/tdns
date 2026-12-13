/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package cli

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"

	tdns "github.com/johanix/tdns/v2"
	"github.com/spf13/cobra"
)

// zoneSizesWidth is the widest line `stats zone-sizes` prints.
const zoneSizesWidth = 72

// newAuthZoneSizesCmd is `stats zone-sizes`: per zone, the serial it serves,
// that version's record count, and the last transfer the cap refused.
func newAuthZoneSizesCmd(role string) *cobra.Command {
	var zones []string
	var asJSON bool
	c := &cobra.Command{
		Use:   "zone-sizes",
		Short: "Show each zone's record count and the transfers the cap refused",
		Long: `Show, per zone, the serial the server serves, how many records that version
has, and the last incoming transfer that service.maxtransferrecords refused.

The count is what arrived: every record of a transfer or of the zone file,
signatures and the SOA included. It is kept, not recounted: a transfer sets
it, an incremental one moves it, and a refresh adds the records it carries
over. Records this server adds itself (its own signatures) and changes made by
DNS UPDATE are not in it. A zone whose content came some other way shows "-".

A transfer that passes the cap is stopped, and one that would leave the zone
with more records than the cap (an IXFR that grows it, say) is refused; the
zone keeps serving the copy it has. The serial it offered is not transferred
again until the primary has a newer one, or the cap is raised. The record of
refusals is in memory and starts again when the server restarts.

Zones are listed largest first. -z selects zones, and may be given more than
once.`,
		Args: cobra.NoArgs,
		Run: func(cmd *cobra.Command, args []string) {
			rep, err := fetchAuthZoneSizes(role, zones)
			if err != nil {
				fmt.Printf("Error: %v\n", err)
				os.Exit(1)
			}
			if asJSON {
				out, _ := json.MarshalIndent(rep, "", "  ")
				fmt.Println(string(out))
				return
			}
			fmt.Print(formatZoneSizes(rep, len(zones) > 0))
		},
	}
	c.Flags().StringSliceVarP(&zones, "zone", "z", nil, "Show only this zone; may be repeated")
	c.Flags().BoolVar(&asJSON, "json", false, "Print the report as JSON")
	return c
}

// fetchAuthZoneSizes asks the daemon of role for its zone-sizes report over
// /stats.
func fetchAuthZoneSizes(role string, zones []string) (tdns.ZoneSizesReport, error) {
	api, err := GetApiClient(role, true)
	if err != nil {
		return tdns.ZoneSizesReport{}, fmt.Errorf("creating API client: %w", err)
	}
	return postAuthZoneSizes(api, zones)
}

// postAuthZoneSizes is fetchAuthZoneSizes with the client in hand.
func postAuthZoneSizes(api *tdns.ApiClient, zones []string) (tdns.ZoneSizesReport, error) {
	fqdns := make([]string, 0, len(zones))
	for _, z := range zones {
		if z = strings.TrimSpace(z); z != "" && !strings.HasSuffix(z, ".") {
			z += "."
		}
		fqdns = append(fqdns, z)
	}
	body, err := json.Marshal(tdns.StatsPost{Command: "zone-sizes", Zones: fqdns})
	if err != nil {
		return tdns.ZoneSizesReport{}, err
	}
	_, buf, err := api.Post("/stats", body)
	if err != nil {
		return tdns.ZoneSizesReport{}, fmt.Errorf("error from api post: %w", err)
	}
	var resp tdns.StatsResponse
	if err := json.Unmarshal(buf, &resp); err != nil {
		return tdns.ZoneSizesReport{}, fmt.Errorf("error from unmarshal: %v", err)
	}
	if resp.Error {
		return tdns.ZoneSizesReport{}, fmt.Errorf("from %s: %s", resp.AppName, resp.ErrorMsg)
	}
	if resp.ZoneSizes == nil {
		return tdns.ZoneSizesReport{}, fmt.Errorf("from %s: no report in the reply", resp.AppName)
	}
	return *resp.ZoneSizes, nil
}

// formatZoneSizes renders the report, verdict first: the zones waiting for a
// newer serial because the cap refused their transfer, then the totals and
// the cap, then each refusal, then a table of every zone, largest first. No
// line is wider than zoneSizesWidth, except a zone name or address too long
// for it. filtered says the zones were asked for by name.
func formatZoneSizes(rep tdns.ZoneSizesReport, filtered bool) string {
	var b strings.Builder
	if len(rep.Zones) == 0 {
		if filtered {
			b.WriteString("None of the zones asked for is on this server\n")
		} else {
			b.WriteString("No zones\n")
		}
		return b.String()
	}

	var refused []tdns.ZoneSizeRecord
	waiting, uncounted := 0, 0
	var total int64
	for _, z := range rep.Zones {
		if z.Refused != nil {
			refused = append(refused, z)
			if capHolds(z.Refused, rep.MaxTransferRecords) {
				waiting++
			}
		}
		if z.Records == nil {
			uncounted++
		} else {
			total += *z.Records
		}
	}

	switch {
	case waiting > 0:
		fmt.Fprintf(&b, "%d %s waiting for a newer serial: the cap refused %s\n",
			waiting, plural(waiting, "zone is", "zones are"),
			plural(waiting, "its transfer", "their transfers"))
	case len(refused) > 0:
		fmt.Fprintf(&b, "No zone is waiting; the cap refused a transfer of %d %s earlier\n",
			len(refused), plural(len(refused), "zone", "zones"))
	default:
		b.WriteString("No transfer refused by the cap\n")
	}
	fmt.Fprintf(&b, "%d %s, %d records counted", len(rep.Zones),
		plural(len(rep.Zones), "zone", "zones"), total)
	if uncounted > 0 {
		fmt.Fprintf(&b, ", %d not counted", uncounted)
	}
	b.WriteString("\n")
	if rep.MaxTransferRecords > 0 {
		fmt.Fprintf(&b, "Cap: %d records per transfer (service.maxtransferrecords)\n", rep.MaxTransferRecords)
	} else {
		b.WriteString("Cap: none (service.maxtransferrecords is 0)\n")
	}

	// The refusals: the zones still waiting first, then by name.
	sort.SliceStable(refused, func(i, j int) bool {
		wi := capHolds(refused[i].Refused, rep.MaxTransferRecords)
		wj := capHolds(refused[j].Refused, rep.MaxTransferRecords)
		if wi != wj {
			return wi
		}
		return refused[i].Zone < refused[j].Zone
	})
	for _, z := range refused {
		b.WriteString("\n")
		writeZoneRefusal(&b, z, rep.MaxTransferRecords)
	}

	b.WriteString("\n")
	writeZoneSizesTable(&b, rep.Zones)
	return b.String()
}

// capHolds reports whether the refusal r still holds its zone under the cap
// now in force, as the server's transferCapHold decides: it waits, and the
// cap has been neither turned off nor raised above the one that refused it.
func capHolds(r *tdns.TransferCapRefusal, capNow int) bool {
	return r.Waiting && capNow > 0 && capNow <= r.Max
}

// writeZoneRefusal renders the last transfer of z that the cap refused, and
// whether it still holds the zone under capNow, the cap now in force.
func writeZoneRefusal(b *strings.Builder, z tdns.ZoneSizeRecord, capNow int) {
	const lead, indent = "  ", "    "
	r := z.Refused
	b.WriteString(z.Zone + "\n")
	var state string
	switch {
	case !r.Waiting:
		state = "no longer waiting: a transfer has completed since"
	case capHolds(r, capNow):
		state = "waiting for a newer serial"
	case capNow <= 0:
		state = "no longer held: the cap has been turned off since"
	default:
		state = "no longer held: the cap has been raised since"
	}
	phrases := [][]string{
		{"refused", fmt.Sprintf("serial %d", r.Serial), "from " + r.Upstream,
			"at " + r.Time.Format(notifyTimeFormat)},
		{fmt.Sprintf("more than %d records", r.Max)},
		{state},
	}
	packPhrases(b, lead, indent, phrases, zoneSizesWidth)
}

// writeZoneSizesTable renders a line per zone: its record count, its serial
// and its name, largest first, a zone nothing counted last. "-" stands for a
// count or a serial there is none of.
func writeZoneSizesTable(b *strings.Builder, zones []tdns.ZoneSizeRecord) {
	rows := append([]tdns.ZoneSizeRecord(nil), zones...)
	sort.SliceStable(rows, func(i, j int) bool {
		ri, rj := rows[i].Records, rows[j].Records
		switch {
		case ri == nil && rj == nil:
		case ri == nil:
			return false
		case rj == nil:
			return true
		case *ri != *rj:
			return *ri > *rj
		}
		return rows[i].Zone < rows[j].Zone
	})
	cell := func(z tdns.ZoneSizeRecord) (string, string) {
		rec, ser := "-", "-"
		if z.Records != nil {
			rec = strconv.FormatInt(*z.Records, 10)
		}
		if z.Serial != nil {
			ser = strconv.FormatUint(uint64(*z.Serial), 10)
		}
		return rec, ser
	}
	recW, serW := len("RECORDS"), len("SERIAL")
	for _, z := range rows {
		rec, ser := cell(z)
		recW, serW = max(recW, len(rec)), max(serW, len(ser))
	}
	fmt.Fprintf(b, "%*s  %*s  %s\n", recW, "RECORDS", serW, "SERIAL", "ZONE")
	for _, z := range rows {
		rec, ser := cell(z)
		fmt.Fprintf(b, "%*s  %*s  %s\n", recW, rec, serW, ser, z.Zone)
	}
}
