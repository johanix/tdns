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

// `stats notify-received` posts notify-received to /stats on its own daemon,
// with the zones as FQDNs, and returns the report; a daemon that does not
// know the command comes back as an error.
func TestAuthNotifyReceivedGoesToItsOwnDaemon(t *testing.T) {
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
	rep := tdns.NotifyReceivedReport{
		Since: time.Unix(0, 0).UTC(),
		Zones: []tdns.NotifyZoneRecord{{Zone: "example.com.", AcceptedCount: 1,
			Accepted: &tdns.NotifyAccepted{Time: time.Unix(10, 0).UTC(), Source: "192.0.2.1"}}},
	}
	sOld := serve(tdns.StatsResponse{AppName: "tdns-auth", Error: true, ErrorMsg: "unknown stats command: notify-received"})
	sNew := serve(tdns.StatsResponse{AppName: "tdns-auth", NotifyReceived: &rep})
	defer sOld.Close()
	defer sNew.Close()
	saved := tdns.Globals.ApiClients
	tdns.Globals.ApiClients = map[string]*tdns.ApiClient{
		"auth":  tdns.NewClientWithOptions("auth", sOld.URL+"/api/v1", tdns.ClientOptions{Pins: []string{tdns.SPKISHA256(sOld.Certificate())}}),
		"auth2": tdns.NewClientWithOptions("auth2", sNew.URL+"/api/v1", tdns.ClientOptions{Pins: []string{tdns.SPKISHA256(sNew.Certificate())}}),
	}
	t.Cleanup(func() { tdns.Globals.ApiClients = saved })

	got, err := fetchAuthNotifyReceived("auth2", []string{"example.com", "example.net."})
	if err != nil {
		t.Fatalf("auth2: %v", err)
	}
	if !reflect.DeepEqual(got, rep) {
		t.Errorf("report %+v, want %+v", got, rep)
	}
	mu.Lock()
	sent := posts[len(posts)-1]
	mu.Unlock()
	want := tdns.StatsPost{Command: "notify-received", Zones: []string{"example.com.", "example.net."}}
	if !reflect.DeepEqual(sent, want) {
		t.Errorf("posted %+v, want %+v", sent, want)
	}

	if _, err := fetchAuthNotifyReceived("auth", nil); err == nil || !strings.Contains(err.Error(), "unknown stats command") {
		t.Errorf("a daemon without the command: err %v, want its refusal", err)
	}
}

// Both auth trees have the command.
func TestAuthTreesHaveStatsNotifyReceived(t *testing.T) {
	for name, tree := range map[string]*cobra.Command{
		"canonical": AuthCmd,
		"instance":  NewAuthTree("auth2", "auth2"),
	} {
		found, _, err := tree.Find([]string{"stats", "notify-received"})
		if err != nil || found.Name() != "notify-received" {
			t.Errorf("%s auth tree: stats notify-received not found (%v)", name, err)
		}
	}
}

func checkNotifyWidth(t *testing.T, out string) {
	t.Helper()
	for _, l := range strings.Split(out, "\n") {
		if len(l) > notifyReceivedWidth {
			t.Errorf("line of %d columns (max %d): %q", len(l), notifyReceivedWidth, l)
		}
	}
}

func u32p(v uint32) *uint32 { return &v }

// The verdict comes first, the zones that refused NOTIFYs before the ones
// that did not, and no line is wider than 72 columns, with the longest IPv6
// address, a long refusal text and the largest serial.
func TestFormatNotifyReceived(t *testing.T) {
	t0 := time.Date(2026, 12, 6, 10, 15, 2, 0, time.UTC)
	long := "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff"
	rep := tdns.NotifyReceivedReport{
		Since: time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC),
		Zones: []tdns.NotifyZoneRecord{
			{Zone: "a.example.com.", AcceptedCount: 4, Accepted: &tdns.NotifyAccepted{Time: t0, Source: long, Serial: u32p(4294967295)}},
			{
				Zone: "b.example.com.", AcceptedCount: 18446744073709551615,
				Accepted: &tdns.NotifyAccepted{Time: t0, Source: long, Serial: u32p(4294967295)},
				Refused: []tdns.NotifyRefused{
					{Source: long, Count: 18446744073709551615, First: t0.Add(-time.Hour), Last: t0, Reason: "tsig",
						Detail: `TSIG signed with key "a-rather-long-key-name.example.com.", not approved for this source (approved keys: [first-key.example.com. second-key.example.com.])`,
						Serial: u32p(4294967295)},
					{Source: "198.51.100.7", Count: 1, First: t0, Last: t0, Reason: "acl", Detail: "source 198.51.100.7 not permitted by allow-notify"},
				},
			},
			{Zone: "c.example.net.", AcceptedCount: 0, Refused: []tdns.NotifyRefused{
				{Source: "192.0.2.9", Count: 2, First: t0, Last: t0, Reason: "other", Detail: "zone c.example.net. in error state: broken"},
			}},
		},
	}
	out := formatNotifyReceived(rep)
	checkNotifyWidth(t, out)
	lines := strings.Split(out, "\n")
	if lines[0] != "2 zones have refused NOTIFYs (3 zones received any)" {
		t.Errorf("verdict %q", lines[0])
	}
	if !strings.HasPrefix(lines[1], "Since 2026-12-06 10:00:00") {
		t.Errorf("second line %q, want when the record started", lines[1])
	}
	ib, ic, ia := strings.Index(out, "\nb.example.com.\n"), strings.Index(out, "\nc.example.net.\n"), strings.Index(out, "\na.example.com.\n")
	if ib < 0 || ic < 0 || ia < 0 || !(ib < ic && ic < ia) {
		t.Errorf("zone order b, c, a wanted (refusing first, by name):\n%s", out)
	}
	for _, want := range []string{
		"  refused 18446744073709551615\n    from " + long + " (tsig),\n",
		"refused 1 from 198.51.100.7 (acl)",
		"source 198.51.100.7 not permitted by allow-notify",
		"first 2026-12-06 09:15:02",
		"serial 4294967295",
		"from " + long,
		"accepted 0",
		"second-key.example.com.])",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	// A source refused once has no separate first time. Rendered alone, so
	// the check finds the label wherever the line breaks.
	var single strings.Builder
	writeNotifyZone(&single, tdns.NotifyZoneRecord{Zone: "d.example.org.", Refused: []tdns.NotifyRefused{
		{Source: "198.51.100.7", Count: 1, First: t0, Last: t0, Reason: "acl", Detail: "source 198.51.100.7 not permitted by allow-notify"},
	}})
	if strings.Contains(single.String(), "first ") {
		t.Errorf("a single refusal shows a first time:\n%s", single.String())
	}
}

// A detail word too long for a line, here an approved key of two 50-character
// labels, is cut to fit, and no character of it is lost.
func TestWriteNotifyZoneCutsLongDetailWords(t *testing.T) {
	t0 := time.Date(2026, 12, 6, 10, 15, 2, 0, time.UTC)
	key := strings.Repeat("k", 50) + "." + strings.Repeat("l", 50) + "."
	var b strings.Builder
	writeNotifyZone(&b, tdns.NotifyZoneRecord{Zone: "example.com.", Refused: []tdns.NotifyRefused{
		{Source: "192.0.2.9", Count: 1, First: t0, Last: t0, Reason: "tsig",
			Detail: "unsigned, approved keys: [" + key + "]"},
	}})
	out := b.String()
	checkNotifyWidth(t, out)
	if joined := strings.Join(strings.Fields(out), ""); !strings.Contains(joined, "["+key+"]") {
		t.Errorf("the key is not all there:\n%s", out)
	}
}

func TestWrapDetail(t *testing.T) {
	for _, tc := range []struct {
		in    string
		width int
		want  []string
	}{
		{"", 10, nil},
		{"short words wrap as usual", 12, []string{"short words", "wrap as", "usual"}},
		{"abcdefghijklmnopqrstuvwxy", 10, []string{"abcdefghij", "klmnopqrst", "uvwxy"}},
		{"a abcdefghij b", 10, []string{"a", "abcdefghij", "b"}},
	} {
		if got := wrapDetail(tc.in, tc.width); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("wrapDetail(%q, %d) = %q, want %q", tc.in, tc.width, got, tc.want)
		}
	}
}

func TestFormatNotifyReceivedVerdicts(t *testing.T) {
	since := time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)
	out := formatNotifyReceived(tdns.NotifyReceivedReport{Since: since})
	if out != "No zone has received a NOTIFY since 2026-12-06 10:00:00\n" {
		t.Errorf("no zones: %q", out)
	}
	one := tdns.NotifyZoneRecord{Zone: "example.com.", AcceptedCount: 1, Accepted: &tdns.NotifyAccepted{Time: since, Source: "192.0.2.1"}}
	out = formatNotifyReceived(tdns.NotifyReceivedReport{Since: since, Zones: []tdns.NotifyZoneRecord{one}})
	if !strings.HasPrefix(out, "No refused NOTIFYs: 1 zone accepted all they received\n") {
		t.Errorf("all accepted: %q", out)
	}
	checkNotifyWidth(t, out)
	one.Refused = []tdns.NotifyRefused{{Source: "198.51.100.7", Count: 1, First: since, Last: since, Reason: "acl"}}
	out = formatNotifyReceived(tdns.NotifyReceivedReport{Since: since, Zones: []tdns.NotifyZoneRecord{one}})
	if !strings.HasPrefix(out, "1 zone has refused NOTIFYs (1 zone received any)\n") {
		t.Errorf("one refusing: %q", out)
	}
}
