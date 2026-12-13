/*
 * Copyright (c) 2026 Johan Stenstam, johan.stenstam@internetstiftelsen.se
 */

package cli

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	tdns "github.com/johanix/tdns/v2"
	"github.com/spf13/cobra"
)

func i64p(v int64) *int64 { return &v }

// `stats zone-sizes` posts zone-sizes to /stats on its own daemon, with the
// zones as FQDNs, and returns the report; a daemon that does not know the
// command comes back as an error.
func TestAuthZoneSizesGoesToItsOwnDaemon(t *testing.T) {
	withCleanRoleRegistry(t)
	RegisterRole("auth2", "auth2")

	var mu sync.Mutex
	var posts []tdns.StatsPost
	serve := func(reply tdns.StatsResponse) *httptest.Server {
		return httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var sp tdns.StatsPost
			_ = json.NewDecoder(r.Body).Decode(&sp)
			mu.Lock()
			posts = append(posts, sp)
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(reply)
		}))
	}
	rep := tdns.ZoneSizesReport{MaxTransferRecords: 1000, Zones: []tdns.ZoneSizeRecord{
		{Zone: "example.com.", Serial: u32p(7), Records: i64p(12)},
	}}
	sOld := serve(tdns.StatsResponse{AppName: "tdns-auth", Error: true, ErrorMsg: "unknown stats command: zone-sizes"})
	sNew := serve(tdns.StatsResponse{AppName: "tdns-auth", ZoneSizes: &rep})
	defer sOld.Close()
	defer sNew.Close()
	saved := tdns.Globals.ApiClients
	tdns.Globals.ApiClients = map[string]*tdns.ApiClient{
		"auth":  tdns.NewClientWithOptions("auth", sOld.URL+"/api/v1", tdns.ClientOptions{Pins: []string{tdns.SPKISHA256(sOld.Certificate())}}),
		"auth2": tdns.NewClientWithOptions("auth2", sNew.URL+"/api/v1", tdns.ClientOptions{Pins: []string{tdns.SPKISHA256(sNew.Certificate())}}),
	}
	t.Cleanup(func() { tdns.Globals.ApiClients = saved })

	got, err := fetchAuthZoneSizes("auth2", []string{"example.com", "example.net."})
	if err != nil {
		t.Fatalf("auth2: %v", err)
	}
	if !reflect.DeepEqual(got, rep) {
		t.Errorf("report %+v, want %+v", got, rep)
	}
	mu.Lock()
	sent := posts[len(posts)-1]
	mu.Unlock()
	want := tdns.StatsPost{Command: "zone-sizes", Zones: []string{"example.com.", "example.net."}}
	if !reflect.DeepEqual(sent, want) {
		t.Errorf("posted %+v, want %+v", sent, want)
	}

	if _, err := fetchAuthZoneSizes("auth", nil); err == nil || !strings.Contains(err.Error(), "unknown stats command") {
		t.Errorf("a daemon without the command: err %v, want its refusal", err)
	}
}

// Both auth trees have the command.
func TestAuthTreesHaveStatsZoneSizes(t *testing.T) {
	for name, tree := range map[string]*cobra.Command{
		"canonical": AuthCmd,
		"instance":  NewAuthTree("auth2", "auth2"),
	} {
		found, _, err := tree.Find([]string{"stats", "zone-sizes"})
		if err != nil || found.Name() != "zone-sizes" {
			t.Errorf("%s auth tree: stats zone-sizes not found (%v)", name, err)
		}
	}
}

func checkZoneSizesWidth(t *testing.T, out string) {
	t.Helper()
	for _, l := range strings.Split(out, "\n") {
		if len(l) > zoneSizesWidth {
			t.Errorf("line of %d columns (max %d): %q", len(l), zoneSizesWidth, l)
		}
	}
}

// The verdict first, then the totals and the cap, the refusals (the zones
// still waiting first), and a table largest first, an uncounted zone last; no
// line wider than 72 columns, with the longest IPv6 upstream and the largest
// serial and count.
func TestFormatZoneSizes(t *testing.T) {
	t0 := time.Date(2026, 12, 12, 10, 15, 2, 0, time.UTC)
	long := "[2001:db8:ffff:ffff:ffff:ffff:ffff:ffff]:65535"
	rep := tdns.ZoneSizesReport{
		MaxTransferRecords: 250000,
		Zones: []tdns.ZoneSizeRecord{
			{Zone: "a.example.", Serial: u32p(10), Records: i64p(40)},
			{Zone: "big.example.", Serial: u32p(4294967295), Records: i64p(249999),
				Refused: &tdns.TransferCapRefusal{Time: t0, Serial: 4294967295, Upstream: long, Records: 250001, Max: 250000}},
			{Zone: "new.example.",
				Refused: &tdns.TransferCapRefusal{Time: t0, Serial: 3, Upstream: "192.0.2.1:53", Records: 250001, Max: 250000, Waiting: true}},
			{Zone: "uncounted.example.", Serial: u32p(5)},
			{Zone: "b.example.", Serial: u32p(11), Records: i64p(40)},
		},
	}
	out := formatZoneSizes(rep, false)
	checkZoneSizesWidth(t, out)
	lines := strings.Split(out, "\n")
	if lines[0] != "1 zone is held: the cap refused its transfer" {
		t.Errorf("verdict %q", lines[0])
	}
	if lines[1] != "5 zones, 250079 records counted, 2 not counted" {
		t.Errorf("totals %q", lines[1])
	}
	if lines[2] != "Cap: 250000 records per transfer (service.maxtransferrecords)" {
		t.Errorf("cap %q", lines[2])
	}
	if i, j := strings.Index(out, "\nnew.example.\n"), strings.Index(out, "\nbig.example.\n"); i < 0 || j < 0 || i > j {
		t.Errorf("the waiting refusal is not listed before the earlier one:\n%s", out)
	}
	if !strings.Contains(out, "waiting for a newer serial\n") || !strings.Contains(out, "a transfer has completed since\n") {
		t.Errorf("the refusals do not say whether the zone waits:\n%s", out)
	}
	if !strings.Contains(out, "refused serial 4294967295") || !strings.Contains(out, long) ||
		!strings.Contains(out, "at 2026-12-12 10:15:02") || !strings.Contains(out, "more than 250000 records") {
		t.Errorf("a refusal is missing its serial, upstream, time or cap:\n%s", out)
	}

	table := out[strings.Index(out, "RECORDS"):]
	var order []string
	for _, l := range strings.Split(strings.TrimSpace(table), "\n")[1:] {
		f := strings.Fields(l)
		order = append(order, f[len(f)-1])
	}
	wantOrder := []string{"big.example.", "a.example.", "b.example.", "new.example.", "uncounted.example."}
	if !reflect.DeepEqual(order, wantOrder) {
		t.Errorf("table order %v, want %v", order, wantOrder)
	}
	if !strings.Contains(table, "\n      -           -  new.example.\n") {
		t.Errorf("a zone with no serial and no count is not shown with dashes:\n%s", table)
	}
}

func TestFormatZoneSizesVerdicts(t *testing.T) {
	if out := formatZoneSizes(tdns.ZoneSizesReport{}, false); out != "No zones\n" {
		t.Errorf("no zones: %q", out)
	}
	if out := formatZoneSizes(tdns.ZoneSizesReport{}, true); out != "None of the zones asked for is on this server\n" {
		t.Errorf("none of those asked for: %q", out)
	}

	one := tdns.ZoneSizeRecord{Zone: "example.com.", Serial: u32p(1), Records: i64p(3)}
	out := formatZoneSizes(tdns.ZoneSizesReport{Zones: []tdns.ZoneSizeRecord{one}}, false)
	want := "No transfer refused by the cap\n" +
		"1 zone, 3 records counted\n" +
		"Cap: none (service.maxtransferrecords is 0)\n" +
		"\n" +
		"RECORDS  SERIAL  ZONE\n" +
		"      3       1  example.com.\n"
	if out != want {
		t.Errorf("one zone:\n%s\nwant:\n%s", out, want)
	}

	one.Refused = &tdns.TransferCapRefusal{Serial: 2, Upstream: "192.0.2.1:53", Max: 2}
	out = formatZoneSizes(tdns.ZoneSizesReport{MaxTransferRecords: 2, Zones: []tdns.ZoneSizeRecord{one}}, false)
	if !strings.HasPrefix(out, "No zone is waiting; the cap refused a transfer of 1 zone earlier\n") {
		t.Errorf("an earlier refusal: %q", out)
	}
	checkZoneSizesWidth(t, out)

	two := tdns.ZoneSizeRecord{Zone: "example.net.", Refused: &tdns.TransferCapRefusal{Serial: 9, Max: 2, Waiting: true}}
	three := tdns.ZoneSizeRecord{Zone: "example.org.", Refused: &tdns.TransferCapRefusal{Serial: 9, Max: 2, Waiting: true}}
	out = formatZoneSizes(tdns.ZoneSizesReport{MaxTransferRecords: 2, Zones: []tdns.ZoneSizeRecord{one, two, three}}, false)
	if !strings.HasPrefix(out, "2 zones are held: the cap refused their transfers\n") {
		t.Errorf("two waiting: %q", out)
	}

	// The verdicts stay within the width for a large count: 100,000 zones
	// held, and 100,000 refused earlier with none held now.
	many := make([]tdns.ZoneSizeRecord, 100000)
	for i := range many {
		many[i] = tdns.ZoneSizeRecord{Zone: "example.net.", Refused: &tdns.TransferCapRefusal{Serial: 9, Max: 2, Waiting: true}}
	}
	for _, capNow := range []int{2, 0} {
		out = formatZoneSizes(tdns.ZoneSizesReport{MaxTransferRecords: capNow, Zones: many}, false)
		verdict, _, _ := strings.Cut(out, "\n")
		if len(verdict) > zoneSizesWidth {
			t.Errorf("cap %d: verdict of %d columns (max %d): %q", capNow, len(verdict), zoneSizesWidth, verdict)
		}
	}

	// A refusal still marked waiting, but the cap has been turned off or
	// raised past it since: the server no longer holds the zone, and no
	// transfer has completed either.
	for _, c := range []struct {
		capNow int
		state  string
	}{
		{0, "no longer held: the cap has been turned off since\n"},
		{3, "no longer held: the cap has been raised since\n"},
	} {
		out = formatZoneSizes(tdns.ZoneSizesReport{MaxTransferRecords: c.capNow, Zones: []tdns.ZoneSizeRecord{two}}, false)
		if !strings.HasPrefix(out, "No zone is waiting; the cap refused a transfer of 1 zone earlier\n") {
			t.Errorf("cap %d, a released refusal: %q", c.capNow, out)
		}
		if !strings.Contains(out, c.state) || strings.Contains(out, "waiting for a newer serial") ||
			strings.Contains(out, "a transfer has completed") {
			t.Errorf("cap %d: the refusal does not say the cap released it:\n%s", c.capNow, out)
		}
		checkZoneSizesWidth(t, out)
	}
}
